/*
 * Interface between the Radiotap parser (src/injection.c) and the transmitter
 * queue (src/tx_queue.c), for BCM43455c0 firmware 7.45.206.
 */
#ifndef NEXMON_TX_QUEUE_H
#define NEXMON_TX_QUEUE_H

#include <types.h>

struct wl_info;
struct wlc_info;
struct sk_buff;

/* Called by the queue dispatcher for one detached incoming injection packet. */
int inject_frame(struct wl_info *wl, struct sk_buff *p);

/* Copy scalar values into a callback-owned context and mark one injection
 * pending. Failure leaves ownership of p with the caller.
 * The caller must transfer p to sendframe() after successful registration.
 */
int tx_queue_register(struct wlc_info *wlc, struct sk_buff *p,
    uint16 value1, uint16 value2);

#endif /* NEXMON_TX_QUEUE_H */
