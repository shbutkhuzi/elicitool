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
#include <wrapper.h>    // wrapper definitions for functions that already exist in the firmware
#include <structs.h>    // structures that are used by the code in the firmware
#include <patcher.h>
#include <helper.h>
#include <ieee80211_radiotap.h>
#include <sendframe.h>
#include <rates.h>
#include <vendor_radiotap.h>
#include <tx_queue.h>

/* BCM43455c0 / 7.45.206 Radiotap parser and NOACK descriptor hook.
 * Batch walking, callback contexts and dispatch live in src/tx_queue.c.
 */

/* Native per-packet metadata; it stays with p while p is queued. */
#define NEXMON_WLF_WME_NOACK       0x00040000U
#define NEXMON_D11AC_TXC_IACK      0x0080U
#define NEXMON_RTAP_ITER_DONE      (-2) /* -ENOENT in common/radiotap.c */

/* Fail compilation if these target-specific descriptor assumptions change. */
typedef char noack_pkttag_offset_check[
    __builtin_offsetof(struct sk_buff, pkttag_flags) == 0x18 ? 1 : -1];
typedef char noack_mactx_offset_check[
    __builtin_offsetof(struct d11actxh, PktInfo.MacTxControlLow) == 2 ? 1 : -1];
typedef char noack_txhdr_size_check[sizeof(struct d11actxh) == 124 ? 1 : -1];

typedef uint16 (*wlc_d11ac_hdrs_7_45_206_fn)(
    struct wlc_info *, struct sk_buff *, void *, unsigned int,
    unsigned int, unsigned int, unsigned int, unsigned int,
    void *, unsigned int);

/*
 * 7.45.206: wlc_d11hdrs at 0x1A63EC calls the native AC descriptor
 * builder at 0x1A547C, then may prepend a TOE/TSO header.  Intercept
 * that call, so p->data still points directly to the 124-byte D11 header.
 * The original builder keeps all ten arguments and its frame-ID result.
 *
 * This also respects native packets already carrying WLF_WME_NOACK;
 * injection only adds the flag when radiotap explicitly requests NOACK.
 */
uint16
wlc_d11ac_hdrs_noack_hook(struct wlc_info *wlc, struct sk_buff *p,
    void *scb, unsigned int txparams_flags, unsigned int frag,
    unsigned int nfrags, unsigned int fifo, unsigned int next_frag_len,
    void *key, unsigned int rspec_override)
{
    uint16 frameid;
    struct d11actxh *txh;

    frameid = ((wlc_d11ac_hdrs_7_45_206_fn) 0x1A547D)(wlc, p, scb,
        txparams_flags, frag, nfrags, fifo, next_frag_len, key,
        rspec_override);

    if (p->pkttag_flags & NEXMON_WLF_WME_NOACK) {
        txh = (struct d11actxh *) p->data;
        /* BCM43455c0 is little-endian.  Preserve every other control bit. */
        txh->PktInfo.MacTxControlLow &= (uint16) ~NEXMON_D11AC_TXC_IACK;

        /*Clear RTS/CTS flags*/
        for (unsigned int i = 0; i < D11AC_TXH_NUM_RATES; ++i) {
            // printf("RateCtsControl[%d]: 0x%x\n", i, txh->RateInfo[i].RtsCtsControl);
            txh->RateInfo[i].RtsCtsControl &=
                (uint16)~(0x0004U | 0x0008U);
        }
    }

    return frameid;
}

/* Original instruction: ff f7 2a f8, BL 0x1A547C. */
__attribute__((at(0x1A6424, "", CHIP_VER_BCM43455c0, FW_VER_7_45_206)))
BLPatch(wlc_d11ac_hdrs_noack, wlc_d11ac_hdrs_noack_hook);

/* Byte-wise reads also work when the radiotap buffer is unaligned. */
static uint32
nexmon_read_le32(const uint8 *arg)
{
    return (uint32)arg[0] | ((uint32)arg[1] << 8) |
        ((uint32)arg[2] << 16) | ((uint32)arg[3] << 24);
}

/* Conservative BCM43455c0 subset: one spatial stream, at most 80 MHz.
 * The operating chanspec must already accommodate the requested width.
 * PHY options remain subject to the native firmware's configuration.
 */
static int
nexmon_ratespec_valid(struct wlc_info *wlc, uint32 rspec)
{
    uint32 encoding = rspec & RATES_ENCODING_MASK;
    uint32 bandwidth = rspec & RATES_BW_MASK;
    uint32 rate = rspec & RATES_RATE_MASK;
    uint32 allowed = RATES_RATE_MASK | RATES_BW_MASK | RATES_ENCODING_MASK |
        RATES_LDPC_CODING | RATES_SHORT_GI |
        RATES_OVERRIDE_RATE | RATES_OVERRIDE_MODE;
    int cck = 0;

    if (rspec & ~allowed)
        return 0;
    if (bandwidth != RATES_BW_20MHZ && bandwidth != RATES_BW_40MHZ &&
        bandwidth != RATES_BW_80MHZ)
        return 0;

    switch (encoding) {
    case RATES_ENCODE_RATE:
        switch (rate) {
        case RATES_RATE_1M:
        case RATES_RATE_2M:
        case RATES_RATE_5M5:
        case RATES_RATE_11M:
            cck = 1;
            break;
        case RATES_RATE_6M:
        case RATES_RATE_9M:
        case RATES_RATE_12M:
        case RATES_RATE_18M:
        case RATES_RATE_24M:
        case RATES_RATE_36M:
        case RATES_RATE_48M:
        case RATES_RATE_54M:
            break;
        default:
            return 0;
        }
        if (rspec & RATES_LDPC_CODING)
            return 0;
        if (cck) {
            if (wlc->band->bandtype == WLC_BAND_5G ||
                bandwidth != RATES_BW_20MHZ)
                return 0;
            if (rate == RATES_RATE_1M && (rspec & RATES_SHORT_PREAMBLE))
                return 0;
        } else if (rspec & RATES_SHORT_GI) {
            return 0;
        }
        return 1;
    case RATES_ENCODE_HT:
        /* HT MCS 0..7 = one spatial stream; HT does not use 80 MHz. */
        return rate <= 7 && bandwidth != RATES_BW_80MHZ;
    case RATES_ENCODE_VHT:
        if ((rate & RATES_VHT_NSS_MASK) != RATES_VHT_NSS(1) ||
            (rate & RATES_VHT_MCS_MASK) > 9)
            return 0;
        /* VHT MCS 9 at 20 MHz is not a supported one-stream combination. */
        return bandwidth != RATES_BW_20MHZ ||
            (rate & RATES_VHT_MCS_MASK) != 9;
    default:
        return 0;
    }
}

int
inject_frame(struct wl_info *wl, sk_buff *p)
{
    struct wlc_info *wlc = wl->wlc;
    struct ieee80211_radiotap_iterator iterator;
    struct ieee80211_radiotap_header *rtap_header;
    int rtap_len;
    int ret;
    unsigned int data_rate = 0;
    uint32 vendor_ratespec = 0;
    uint16 tx_flags = 0;
    uint8 requested_seed = 0; /* Zero means the optional field was absent. */
    int have_vendor_ratespec = 0;
    int have_standard_phy = 0;

    if (p->len < sizeof(*rtap_header))
        goto malformed;
    rtap_len = ((uint8 *)p->data)[2] | (((uint8 *)p->data)[3] << 8);
    if (rtap_len < sizeof(*rtap_header) || rtap_len >= p->len ||
        p->len - rtap_len < 10)
        goto malformed;

    rtap_header = (struct ieee80211_radiotap_header *)p->data;
    ret = ieee80211_radiotap_iterator_init(&iterator, rtap_header,
        rtap_len, &rtap_vendor_namespaces);
    if (ret)
        goto malformed;

    while ((ret = ieee80211_radiotap_iterator_next(&iterator)) == 0) {
        if (iterator.current_namespace == &rtap_vendor_namespaces.ns[0]) {
            /* Check the vendor skip length as well as the whole header. */
            if (iterator._next_ns_data < iterator.this_arg + iterator.this_arg_size ||
                iterator._next_ns_data > (uint8 *)rtap_header + rtap_len)
                goto malformed;
            switch (iterator.this_arg_index) {
            case RADIOTAP_NEX_RATESPEC:
                if (have_vendor_ratespec || iterator.this_arg_size != 4)
                    goto malformed;
                vendor_ratespec = nexmon_read_le32(iterator.this_arg);
                have_vendor_ratespec = 1;
                break;
            case RADIOTAP_NEX_SCRAMBLER_SEED:
                if (requested_seed || iterator.this_arg_size != 1)
                    goto malformed;
                requested_seed = iterator.this_arg[0];
                if (!requested_seed || requested_seed > 0x7f)
                    goto malformed;
                break;
            default:
                goto malformed;
            }
        } else if (iterator.current_namespace == &radiotap_ns) {
            switch (iterator.this_arg_index) {
            case IEEE80211_RADIOTAP_RATE:
                data_rate = iterator.this_arg[0];
                break;
            case IEEE80211_RADIOTAP_TX_FLAGS:
                tx_flags = iterator.this_arg[0] |
                    ((uint16)iterator.this_arg[1] << 8);
                break;
            case IEEE80211_RADIOTAP_MCS:
            case IEEE80211_RADIOTAP_VHT:
                /* This patch implements vendor ratespec, not these decoders. */
                have_standard_phy = 1;
                break;
            default:
                break;
            }
        }
    }
    if (ret != NEXMON_RTAP_ITER_DONE)
        goto malformed;
    if (have_vendor_ratespec) {
        vendor_ratespec |= RATES_OVERRIDE_RATE | RATES_OVERRIDE_MODE;
        if (!nexmon_ratespec_valid(wlc, vendor_ratespec))
            goto malformed;
        data_rate = vendor_ratespec;
    } else if (have_standard_phy) {
        /* Avoid silently transmitting an unsupported HT/VHT request as legacy. */
        goto malformed;
    }

    skb_pull(p, rtap_len);
    if (tx_flags & IEEE80211_RADIOTAP_F_TX_NOACK)
        p->pkttag_flags |= NEXMON_WLF_WME_NOACK;

    if (requested_seed){
        uint16 reg_040, reg_042;

        wlc_phyreg_enter(wlc->band->pi);
        reg_040 = phy_reg_read(wlc->band->pi, 0x040);
        reg_042 = phy_reg_read(wlc->band->pi, 0x042);

        phy_reg_mod(wlc->band->pi, 0x040, 0x01ff, 0x0080U | (requested_seed & 0x007fU));
        phy_reg_mod(wlc->band->pi, 0x042, 0x8000, 0x0);

        // uint16 read_040, read_042;
        // read_040 = phy_reg_read(wlc->band->pi, 0x040);
        // read_042 = phy_reg_read(wlc->band->pi, 0x042);
        // printf("Before send modif --- Reg 40: %x, Reg 42: %x\n", read_040, read_042);

        wlc_phyreg_exit(wlc->band->pi);

        if (tx_queue_register(wlc, p, reg_040, reg_042) != 0)
            goto malformed;
    }

    /* sendframe's rate argument is 32-bit; wlc_sendctl queues the ratespec
     * with this packet. No global override or second ratespec hook is used.
     */
    sendframe(wlc, p, 1, data_rate);
    return 0;

malformed:
    pkt_buf_free_skb(wlc->osh, p, 1);
    return -1;
}
