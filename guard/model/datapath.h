/*
 * datapath.h -- the bit-exact model of one guard's datapath
 * (SPEC/PROTOCOL-guard.md sections 1, 5 and 6): the part that is hardware.
 *
 *                 local PCIe side                         tunnel hop
 *
 *   dp_push_tlp --> [governor] --> to_tunnel --> pack --> seal --> dp_tx_cell
 *                   (accelerator guard,                    ^
 *                    guarded profile)            CTRL and FILL cells
 *
 *   dp_pop_tlp <-- [unseal] <-- from_tunnel <-- [filter] <-- unpack <-- open <-- dp_rx_cell
 *
 * At an accelerator guard under a guarded policy the allow-list judges each
 * inbound TLP as it arrives, and the credit for inbound bytes goes back as
 * they arrive, not when the accelerator takes them: so nothing the host sees
 * depends on when the accelerator takes its TLPs (SPEC/PROTOCOL-guard.md 5.3,
 * 6.4).  The price: what the accelerator does not take in time is lost.
 * Elsewhere the filter, if any, judges a TLP when the local side takes it,
 * and credit goes back then, so no TLP is ever lost.
 *
 * Four calls are the datapath's whole outside: a cell out and a cell in on
 * the tunnel hop, a TLP in and a TLP out on the local side.  Everything
 * firmware may do goes through fw/csr.h, implemented for this model in
 * csr.c.
 *
 * One cell goes out per cell time whatever the load: DATA when TLPs wait and
 * the far guard has room, a control message when firmware queued one, FILL
 * otherwise, and before a run has keys the HELLO.  The cell counter of each
 * direction is never sent: the PCIe link layer under the cells delivers in
 * order, exactly once, so a cell that is dropped, repeated, reordered or
 * altered fails its tag, and that ends the run.
 *
 * No allocation, no system calls, single-threaded.  A datapath_t is about
 * 3 MiB (three TLP queues): give it static storage.  See datapath.c,
 * governor.c, csr.c.
 */

#ifndef DATAPATH_H
#define DATAPATH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "byteq.h"
#include "cell.h"
#include "csr.h"
#include "guard_constants.h"
#include "policy.h"
#include "tlp.h"

/* One direction's keys. */
typedef struct {
    key_slot_t cur, next;
    bool       established;     /* receive: a cell has opened in this run; from here a failure ends the run   */
    bool       dead;            /* receive: the run has ended; nothing more is accepted until RESTART         */
    uint8_t    epoch;           /* the epoch bit of `cur`.  1 after a restart, so a run's first key is epoch 0 */
    uint64_t   counter;         /* cells sealed or opened under `cur`: what the key limit counts              */
    uint64_t   position;        /* cells sealed or opened in this run and direction, under any key: the       */
                                /* nonce's counter.  It does not restart with a key, so a cell missing just   */
                                /* before a key change fails the next cell's tag (formal/CdsLink/Guard/Tunnel) */
} lane_t;

/* Which root the cached restore key was derived from (governor_t.restore_root). */
enum { RESTORE_KEY_NONE = 0, RESTORE_KEY_SEAL = 1, RESTORE_KEY_UNSEAL = 2 };

/* The accelerator guard's governor, and the seal keys (governor.c). */
typedef struct {
    policy_t        policy;
    bool            loaded;
    uint32_t        interval_cells;     /* cell times per release interval: the era over the intervals, rounded up */
    uint32_t        into_interval;      /* cell times into the current one                                    */
    uint32_t        refill;             /* bytes the bucket gains per interval, the pattern charge taken off  */
    uint32_t        tokens;             /* the bucket: readable bytes that may leave                          */
    key_slot_t      seal;               /* this run's seal root, and the records' nonce salt                  */
    uint8_t         seal_run_id[32];
    uint64_t        seal_sequence;      /* records sealed in this run                                         */
    aes256gcm_key_t seal_epoch_key;     /* the key of the epoch records are being sealed in                   */
    uint64_t        seal_epoch;         /* which epoch that is, if seal_epoch_valid                           */
    bool            seal_epoch_valid;
    uint64_t        seal_position;      /* records released to the window since power-on: where the next goes */
    key_slot_t      unseal;             /* the seal root of the run whose records are being restored          */
    uint8_t         unseal_run_id[32];
    bool            unseal_refused;     /* firmware could not derive that run's root                          */
    bool            unseal_wanted;      /* a record waits for another run's root                              */
    uint8_t         unseal_wanted_run_id[32];
    aes256gcm_key_t restore_key;        /* the epoch key the last restored record needed, kept for the next   */
    uint64_t        restore_epoch;
    uint8_t         restore_root;       /* RESTORE_KEY_*: the root it came from; NONE if nothing is cached    */
    byteq_t         held;               /* outbound TLPs waiting for release: class (1) || 0 (1) || length (2) ||
                                           the TLP; for a sealed record, the record, made a TLP on release    */
} governor_t;

struct datapath {
    dp_config_t    cfg;
    lane_t         tx, rx;
    bool           data_enabled;
    uint32_t       alarms;
    uint64_t       cell_times;

    hello_t        hello_tx, hello_rx;
    bool           hello_tx_valid, hello_rx_valid;

    ctrl_msg_t     ctrl_tx[CTRL_QUEUE_SLOTS], ctrl_rx[CTRL_QUEUE_SLOTS];
    unsigned       ctrl_tx_head, ctrl_tx_count, ctrl_rx_head, ctrl_rx_count;

    /* Flow control across the tunnel. */
    size_t         tx_credit;           /* bytes this guard may still send before the far guard returns credit */
    size_t         rx_outstanding;      /* bytes received and not yet returned as credit                       */
    size_t         credit_owed;         /* bytes freed since the last credit return: taken by the local side,  */
                                        /* or, where gov_active(), received                                    */

    byteq_t        to_tunnel;           /* inner TLPs waiting for DATA cells                                   */
    size_t         pack_remaining;      /* bytes of the TLP now being sent that are still queued               */
    byteq_t        from_tunnel;         /* inner TLPs received, waiting for the local side                     */
    uint8_t        assembly[TLP_BYTES_MAX];
    size_t         assembly_have, assembly_need;

    governor_t     gov;
    csr_counters_t n;
    uint64_t       rx_opened;
};

/**
 * Powers the datapath on: no keys, no HELLO, nothing queued, an empty bucket.
 *
 * @param dp   the datapath
 * @param cfg  its fixed configuration; copied
 */
void dp_init(datapath_t *dp, const dp_config_t *cfg);

/**
 * One cell time on the tunnel hop: the next cell to send.
 *
 * @param dp   the datapath
 * @param out  receives CELL_WIRE_BYTES
 * @return false only when there is nothing to send: no key and no HELLO set
 */
bool dp_tx_cell(datapath_t *dp, uint8_t out[CELL_WIRE_BYTES]);

/**
 * One TLP arrived on the tunnel hop.
 *
 * @param dp  the datapath
 * @param in  the TLP: CELL_WIRE_BYTES.  Anything that is not a cell, or does not open, is dropped
 */
void dp_rx_cell(datapath_t *dp, const uint8_t in[CELL_WIRE_BYTES]);

/**
 * One TLP from the local side, bound for the far side of the tunnel.
 *
 * @param dp      the datapath
 * @param tlp     the TLP
 * @param length  its length
 * @return true if taken; false if the link is not up, the TLP is malformed, or there is no room
 *         (the local side's flow control then holds it back)
 */
bool dp_push_tlp(datapath_t *dp, const uint8_t *tlp, size_t length);

/**
 * The next TLP for the local side.
 *
 * @param dp   the datapath
 * @param out  receives the TLP; TLP_BYTES_MAX bytes of room
 * @return its length, or 0 if none is ready or the link is not up
 */
size_t dp_pop_tlp(datapath_t *dp, uint8_t out[TLP_BYTES_MAX]);

/* ------------------------------------------------------------------------ */
/* Between datapath.c, governor.c and csr.c                                 */
/* ------------------------------------------------------------------------ */

/** RESTART (csr.h): ends the run. */
void dp_restart(datapath_t *dp);

/** SLOT_ARM (csr.h): the transmit lane's next key becomes the key in use, if there is one. */
void dp_tx_switch(datapath_t *dp);

/** Whether TLPs are flowing: a policy loaded, data enabled, both lanes on era keys, the run not ended. */
bool dp_link_up(const datapath_t *dp);

/** A new run: what the governor forgets (held TLPs, seal keys) and what it keeps (bucket, clock, window position). */
void gov_restart(datapath_t *dp);

/** Wipes the cached restore key: a seal root it may come from was written (SEAL_KEY, UNSEAL_KEY). */
void gov_forget_restore_key(governor_t *g);

/**
 * Whether the governor stands between the tunnel and the local side: an accelerator guard under a
 * guarded policy.  Outbound TLPs then go through the governor, and inbound TLPs are judged, and
 * their credit returned, as they arrive.
 */
bool gov_active(const datapath_t *dp);

/**
 * Takes one outbound TLP: seals it into records if it writes into the sealed window, and holds it
 * for the next release.
 *
 * @return false if there is no room
 */
bool gov_submit(datapath_t *dp, const uint8_t *tlp, const tlp_info_t *info);

/** One cell time of the governor's clock: at each interval, releases what the cap allows into to_tunnel. */
void gov_tick(datapath_t *dp);

typedef enum {
    GOV_PASS,        /* deliver the TLP as it is                                    */
    GOV_REPLACED,    /* deliver `out` in its place (a restored record)              */
    GOV_DROP,        /* refused or consumed: drop it                                */
    GOV_WAIT         /* cannot be decided yet: leave it queued                      */
} gov_verdict_t;

/**
 * Judges one inbound TLP as it arrives from the tunnel, where gov_active(): kept for the accelerator
 * (allowed, or a record offered for restore) or refused.  A refused request that needs an answer gets
 * it at once, into to_tunnel; if there is no room there it gets none, and the refusal is counted as
 * dropped.  What this decides, and when, depends on the TLP and on to_tunnel only, never on how fast
 * the accelerator takes what is kept.
 *
 * @param tlp     the TLP
 * @param length  its length, which unpack has checked
 * @return true to keep it
 */
bool gov_arrival(datapath_t *dp, const uint8_t *tlp, size_t length);

/**
 * Judges one inbound TLP as the local side takes it: the restore of sealed records; and at a host
 * guard with allow-list rows, the allow-list, a refused request that needs an answer getting one
 * back through the tunnel.  Where gov_active() the allow-list has already judged it (gov_arrival).
 *
 * @param tlp      the TLP
 * @param info     tlp_parse of it
 * @param out      receives the replacement for GOV_REPLACED
 * @param out_len  receives its length
 */
gov_verdict_t gov_inbound(datapath_t *dp, const uint8_t *tlp, const tlp_info_t *info,
                          uint8_t out[TLP_BYTES_MAX], size_t *out_len);

#endif /* DATAPATH_H */
