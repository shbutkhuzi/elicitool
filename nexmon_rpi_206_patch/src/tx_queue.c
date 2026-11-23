/***************************************************************************
 *                                                                         *
 *          ###########   ###########   ##########    ##########           *
 *         ############  ############  ############  ############          *
 *         ##            ##            ##   ##   ##  ##        ##          *
 *         ##            ##            ##   ##   ##  ##        ##          *
 *         ###########   ####  ######  ##   ##   ##  ##    ######          *
 *          ###########  ####  #       ##   ##   ##  ##    #    #          *
 *                   ##  ##    ######  ##   ##   ##  ##    #    #          *
 *                   ##  ##    #       ##   ##   ##  ##    #    #          *
 *         ############  ##### ######  ##   ##   ##  ##### ######          *
 *         ###########    ###########  ##   ##   ##   ##########           *
 *                                                                         *
 *            S E C U R E   M O B I L E   N E T W O R K I N G              *
 *                                                                         *
 * This file is part of NexMon.                                            *
 *                                                                         *
 * Copyright (c) 2020 NexMon Team                                          *
 *                                                                         *
 * NexMon is free software: you can redistribute it and/or modify          *
 * it under the terms of the GNU General Public License as published by    *
 * the Free Software Foundation, either version 3 of the License, or       *
 * (at your option) any later version.                                     *
 *                                                                         *
 * NexMon is distributed in the hope that it will be useful,               *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of          *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the           *
 * GNU General Public License for more details.                            *
 *                                                                         *
 * You should have received a copy of the GNU General Public License       *
 * along with NexMon. If not, see <http://www.gnu.org/licenses/>.          *
 *                                                                         *
 **************************************************************************/

#pragma NEXMON targetregion "patch"

#include <firmware_version.h>
#include <wrapper.h>
#include <structs.h>
#include <patcher.h>
#include <tx_queue.h>

typedef char tx_link_id_offset_check[
    __builtin_offsetof(struct sk_buff, field16) == 0x16 ? 1 : -1];

/* BCM43455c0 7.45.206 wl_send, 0x1A1F5A..0x1A1F68:
 * field16 is a packet-list ID. The RAM word at 0x1986C0 holds the
 * base pointer of the firmware's live ID-to-packet table.
 * nextby4 at offset 0x14 links buffers within a single packet.
 */
static struct sk_buff *
tx_list_next(const struct sk_buff *p)
{
    if (p->field16 == 0)
        return 0;

    struct sk_buff **map = *(struct sk_buff **volatile *)0x1986C0;
    return map[p->field16];
}

static int
is_injection_packet(const struct sk_buff *p)
{
    const uint8 *data = p->data;
    return data && p->len >= 2 && data[0] == 0 && data[1] == 0;
}

/*
 * BCM43455c0 / 7.45.206 callback-driven submission queue.
 *
 * Every injected packet, seeded or unseeded, waits for the preceding injected
 * packet's terminal TX/free callback. Ordinary packets entering this hook also
 * wait while an injection is pending. This does not stop firmware-generated
 * traffic that bypasses wl_send_hook(). The optional seed is copied into
 * the callback context; this file does not change PHY registers.
 *
 * Keep complete arrival batches in a bounded FIFO. Never repurpose field16 or
 * nextby4 as private queue links: native code uses both. Saving src/dev also
 * preserves the native forwarding context when an ordinary batch is delayed.
 *
 * No busy wait and no blocking mutex: short IRQ-save sections protect the
 * bookkeeping on this single ARM core. Do not call packet consumers with IRQs
 * masked. The dispatcher owns each removed packet until it hands it off once.
 */
#define NEXMON_TX_QUEUE_BATCHES   64U
#define NEXMON_TX_QUEUE_BUDGET    32U
#define NEXMON_WLC_PCBI_OFFSET    0x49CU

struct nexmon_tx_batch {
    struct hndrte_dev *src;
    struct hndrte_dev *dev;
    struct sk_buff *p;
    unsigned int monitor;
};

struct nexmon_tx_callback_context {
    unsigned int token;
    uint16 reg_040;
    uint16 reg_042;
};

static struct nexmon_tx_batch tx_queue[NEXMON_TX_QUEUE_BATCHES];
static unsigned int tx_queue_head;
static unsigned int tx_queue_count;
static unsigned int tx_queue_running;
static unsigned int tx_queue_deferred;
static unsigned int tx_queue_rejected;
static unsigned int tx_queue_next_token;
static unsigned int tx_queue_pending; /* Zero = no injection outstanding. */
static struct wlc_info *tx_queue_pending_wlc;
static struct nexmon_tx_callback_context *tx_queue_context;
static struct hndrte_timer *tx_queue_timer;

typedef char tx_queue_timer_fun_offset_check[
    __builtin_offsetof(struct hndrte_timer, t.fun) == 0x18 ? 1 : -1];

/* The shared wrapper lacks this particular firmware's add_timer mapping.
 * A unique local binding avoids changing patches/common/wrapper.c and avoids
 * accidentally linking its unmapped weak hndrte_add_timer placeholder.
 * Keep this binding weak, as in wrapper.c: calls must not be optimized using
 * the empty placeholder body in this translation unit.
 * Native 0x19A560 returns hndrte_timeout(&t->t, ms, hndrte_rte_timer, t).
 */
__attribute__((weak, at(0x19A560, "dummy", CHIP_VER_BCM43455c0, FW_VER_7_45_206)))
int
nexmon_tx_queue_add_timer(void *t, unsigned int ms, int periodic)
{
    return 0;
}

static unsigned int
tx_queue_irq_save(void)
{
    unsigned int state;
    asm volatile("mrs %0, cpsr\n\tcpsid i" : "=r"(state) : : "memory", "cc");
    return state;
}

static void
tx_queue_irq_restore(unsigned int state)
{
    asm volatile("msr cpsr_c, %0" : : "r"(state) : "memory", "cc");
}

static int tx_queue_drain(void);

static void
tx_queue_timer_fn(struct hndrte_timer *timer)
{
    unsigned int state = tx_queue_irq_save();
    int run;

    (void)timer;
    /* The native one-shot timer has already been removed from its list. */
    tx_queue_deferred = 0;
    run = !tx_queue_pending && !tx_queue_running && tx_queue_count;
    if (run)
        tx_queue_running = 1;
    tx_queue_irq_restore(state);
    if (run)
        (void)tx_queue_drain();
}

/* Called with IRQs masked, with an allocated timer and no active dispatcher.
 * hndrte_timeout fails only for NULL or an already-linked timer. Guard both.
 * Use the native main-loop timer dispatcher, not a recursive send from PCB.
 */
static void
tx_queue_wake_locked(void)
{
    tx_queue_deferred = 1;
    if (!tx_queue_timer->t.fun)
        (void)nexmon_tx_queue_add_timer(tx_queue_timer, 0, 0);
}

static void
tx_queue_done(void *wlc, uint txs, void *arg)
{
    struct nexmon_tx_callback_context *context = arg;
    struct nexmon_tx_callback_context values;
    unsigned int state = tx_queue_irq_save();

    /* Compare the pointer BEFORE dereferencing it. Only our current context
     * may finish our outstanding packet; unexpected callback arguments are
     * ignored. Native PCB invokes each registered callback once.
     */
    if (!context || context != tx_queue_context || !tx_queue_pending ||
        wlc != tx_queue_pending_wlc || context->token != tx_queue_pending) {
        tx_queue_irq_restore(state);
        return;
    }

    /* Copy the saved VALUES before releasing their storage. */
    values = *context;
    tx_queue_context = 0;
    tx_queue_pending = 0;
    tx_queue_pending_wlc = 0;
    if (!tx_queue_running) {
        /* Defer even if the queue is empty: a new host arrival must not
         * dispatch before native PCB callback cleanup has finished.
         */
        tx_queue_wake_locked();
    }
    tx_queue_irq_restore(state);

    /* Callback registration transferred ownership of context to this callback.
     * The native PCB dispatcher does not use our argument after we return.
     */
    free(context);

    struct wlc_info *ctx = (struct wlc_info *)wlc;

    wlc_phyreg_enter(ctx->band->pi);
    phy_reg_mod(ctx->band->pi, 0x040, 0xffff, values.reg_040);
    phy_reg_mod(ctx->band->pi, 0x042, 0xffff, values.reg_042);
    wlc_phyreg_exit(ctx->band->pi);
    // printf("After done modif --- Reg 40: %x, Reg 42: %x\n", values.reg_040, values.reg_042);
    (void)txs;
    /* Never dereference the completed packet or submit the next one here.
     * Do not keep &values after returning; copy needed values elsewhere.
     */
}

int
tx_queue_register(struct wlc_info *wlc, struct sk_buff *p,
    uint16 reg_040, uint16 reg_042)
{
    void *pcbi = *(void **)((uint8 *)wlc + NEXMON_WLC_PCBI_OFFSET);
    struct nexmon_tx_callback_context *context;
    unsigned int state;
    unsigned int token;
    int status;

    /* sendframe() uses enqueue-only mode when the hardware is down. Reject
     * that case instead of waiting for a transmission that cannot start yet.
     */
    if (!tx_queue_timer || !wlc->hw || !wlc->hw->up || !pcbi) {
        printf("TXQUEUE: no timer, hardware down, or missing pcbi; dropping\n");
        return -1;
    }

    context = mallocz(sizeof(*context));
    if (!context) {
        printf("TXQUEUE: callback context allocation failed; dropping\n");
        return -1;
    }
    context->reg_040 = reg_040;
    context->reg_042 = reg_042;

    state = tx_queue_irq_save();
    if (tx_queue_pending) {
        tx_queue_irq_restore(state);
        free(context);
        return -1;
    }
    token = ++tx_queue_next_token;
    if (!token)
        token = ++tx_queue_next_token;
    context->token = token;
    tx_queue_pending = token;
    tx_queue_pending_wlc = wlc;
    tx_queue_context = context;
    status = wlc_pcb_fn_register(pcbi, tx_queue_done, context, p);
    if (status != 0) {
        tx_queue_context = 0;
        tx_queue_pending = 0;
        tx_queue_pending_wlc = 0;
    }
    tx_queue_irq_restore(state);
    if (status != 0) {
        free(context);
        printf("TXQUEUE: callback registration failed (%d); dropping\n", status);
    }
    return status;
}

static void
tx_queue_free_batch(struct hndrte_dev *dev, struct sk_buff *p)
{
    struct wl_info *wl = (struct wl_info *)dev->softc;

    while (p) {
        struct sk_buff *next = tx_list_next(p);
        p->field16 = 0;
        pkt_buf_free_skb(wl->wlc->osh, p, 1);
        p = next;
    }
}

/* One dispatcher at a time owns this function. It runs without masked IRQs
 * except while changing shared state. Pending completion stops the drain.
 */
static int
tx_queue_drain(void)
{
    unsigned int state;
    unsigned int processed = 0;
    int result = 0;

    if (!tx_queue_timer) {
        tx_queue_timer = hndrte_init_timer(0, 0, tx_queue_timer_fn, 0);
        if (!tx_queue_timer)
            printf("TXQUEUE: timer allocation failed; dropping queued batches\n");
    }

    for (;;) {
        struct nexmon_tx_batch batch;
        struct nexmon_tx_batch *slot;
        struct sk_buff *next;
        struct wl_info *wl;
        int injection;
        int status;

        state = tx_queue_irq_save();
        if (tx_queue_pending || !tx_queue_count ||
            (tx_queue_timer && processed >= NEXMON_TX_QUEUE_BUDGET)) {
            tx_queue_running = 0;
            if (!tx_queue_pending && tx_queue_count)
                tx_queue_wake_locked();
            tx_queue_irq_restore(state);
            return result;
        }

        slot = &tx_queue[tx_queue_head];
        batch = *slot;
        tx_queue_irq_restore(state);

        /* Producers only append; the active head remains ours until the
         * remainder is published below. Parsing/logging need no IRQ mask.
         */
        next = tx_list_next(batch.p);
        injection = batch.monitor && is_injection_packet(batch.p);
        if (!tx_queue_timer || !batch.monitor) {
            /* No timer: release the whole batch instead of leaving it stuck.
             * Monitor off: preserve the complete native batch unchanged.
             */
            next = 0;
        } else if (!injection) {
            struct sk_buff *tail = batch.p;
            while (next && !is_injection_packet(next)) {
                tail = next;
                next = tx_list_next(tail);
            }
            tail->field16 = 0;
        } else {
            batch.p->field16 = 0;
        }

        /* Save the remainder before any consumer can free/reuse batch.p. */
        state = tx_queue_irq_save();
        slot->p = next;
        if (!next) {
            tx_queue_head = (tx_queue_head + 1U) % NEXMON_TX_QUEUE_BATCHES;
            --tx_queue_count;
        }
        tx_queue_irq_restore(state);

        wl = (struct wl_info *)batch.dev->softc;
        if (!tx_queue_timer) {
            tx_queue_free_batch(batch.dev, batch.p);
            status = -1;
        } else if (injection) {
            status = inject_frame(wl, batch.p);
        } else {
            status = wl_send(batch.src, batch.dev, batch.p);
        }
        /* p belongs to the native consumer after the calls above. An inline
         * packet-free callback can have cleared pending already; in that case
         * continuing here is safe because the consumer has now returned.
         */
        if (result == 0)
            result = status;
        ++processed;
    }
}

int
wl_send_hook(struct hndrte_dev *src, struct hndrte_dev *dev, struct sk_buff *p)
{
    struct wl_info *wl = (struct wl_info *)dev->softc;
    struct nexmon_tx_batch *slot;
    unsigned int state;
    unsigned int rejected;
    int run;

    state = tx_queue_irq_save();
    if (!p) {
        tx_queue_irq_restore(state);
        return wl_send(src, dev, p);
    }
    if (tx_queue_count == NEXMON_TX_QUEUE_BATCHES) {
        rejected = ++tx_queue_rejected;
        tx_queue_irq_restore(state);
        if (rejected == 1U || rejected % 64U == 0)
            printf("TXQUEUE: full; rejected arrival batches=%u\n", rejected);
        tx_queue_free_batch(dev, p);
        return -1;
    }
    slot = &tx_queue[(tx_queue_head + tx_queue_count) % NEXMON_TX_QUEUE_BATCHES];
    slot->src = src;
    slot->dev = dev;
    slot->p = p;
    slot->monitor = wl->wlc->monitor != 0;
    ++tx_queue_count;

    run = !tx_queue_pending && !tx_queue_running && !tx_queue_deferred;
    if (run)
        tx_queue_running = 1;
    tx_queue_irq_restore(state);
    if (run)
        return tx_queue_drain();
    /* Accepted into our queue. This is not a confirmation of transmission. */
    return 0;
}

__attribute__((at(0x2037C0, "", CHIP_VER_BCM43455c0, FW_VER_7_45_206)))
GenericPatch4(wl_send_hook, wl_send_hook + 1);
