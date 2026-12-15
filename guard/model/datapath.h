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
 * At an accelerator guard under a guarded policy, inbound TLPs are judged by
 * the allow-list, and their credit returned, as they arrive rather than when
 * the accelerator takes them, so nothing the host sees depends on the
 * accelerator's timing (SPEC/PROTOCOL-guard.md 5.3, 6.4).  The price: what
 * the accelerator does not take in time is lost.  Elsewhere both happen when
 * the local side takes a TLP, and no TLP is ever lost.
 *
 * The datapath's whole outside is four calls (a cell out and in on the
 * tunnel hop, a TLP in and out on the local side) plus the firmware's
 * register interface, fw/csr.h, implemented for this model in csr.c.
 *
 * One cell goes out per cell time whatever the load: before a run has keys
 * the HELLO; then a control message if firmware queued one, else DATA if
 * TLPs wait and the far guard has room, else FILL.  The cell counter is never
 * sent: the PCIe link layer delivers in order, exactly once, so a cell that
 * is dropped, repeated, reordered or altered fails its tag and ends the run.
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
 * Runs one cell time on the tunnel hop: ticks the governor's clock and produces the next cell to send.
 *
 * A transmit key that has reached key_cells_max is wiped first (ALARM_KEY_EXHAUSTED).
 *
 * @param dp   the datapath
 * @param out  receives CELL_WIRE_BYTES
 * @return false only when there is nothing to send: no key and no HELLO set
 */
bool dp_tx_cell(datapath_t *dp, uint8_t out[CELL_WIRE_BYTES]);

/**
 * Takes one cell (a TLP on the tunnel hop) from the far guard.
 *
 * A HELLO is stored for firmware.  A cell that is not a cell or does not open is dropped and counted
 * until the run is established; after that it ends the run (ALARM_TAG), as does any protocol breach.
 *
 * @param dp  the datapath
 * @param in  the cell: CELL_WIRE_BYTES
 */
void dp_rx_cell(datapath_t *dp, const uint8_t in[CELL_WIRE_BYTES]);

/**
 * Takes one TLP from the local side, bound for the far side of the tunnel.
 *
 * Where gov_active() it goes to the governor (gov_submit), else straight to to_tunnel.
 *
 * @param dp      the datapath
 * @param tlp     the TLP
 * @param length  its length
 * @return true if taken; false if the link is not up, the TLP is malformed, or there is no room
 *         (the local side's flow control then holds it back)
 */
bool dp_push_tlp(datapath_t *dp, const uint8_t *tlp, size_t length);

/**
 * Delivers the next TLP for the local side.
 *
 * TLPs the governor refuses are dropped on the way (gov_inbound); a restored record is delivered in
 * place of the write that carried it.
 *
 * @param dp   the datapath
 * @param out  receives the TLP; TLP_BYTES_MAX bytes of room
 * @return its length, or 0 if none is ready or the link is not up
 */
size_t dp_pop_tlp(datapath_t *dp, uint8_t out[TLP_BYTES_MAX]);

/* ------------------------------------------------------------------------ */
/* Between datapath.c, governor.c and csr.c                                 */
/* ------------------------------------------------------------------------ */

/**
 * Ends the run (the RESTART register, csr.h): wipes both lanes' keys, the received HELLO, the control
 * queues and the TLP queues, disables data and restarts the governor (gov_restart).
 *
 * @param dp  the datapath
 */
void dp_restart(datapath_t *dp);

/**
 * Makes the transmit lane's next key the key in use, if there is one (the SLOT_ARM register, csr.h).
 *
 * @param dp  the datapath
 */
void dp_tx_switch(datapath_t *dp);

/**
 * Tells whether TLPs are flowing: a policy loaded, data enabled, both lanes on era keys, the run not ended.
 *
 * @param dp  the datapath
 * @return true if the link is up
 */
bool dp_link_up(const datapath_t *dp);

/**
 * Starts a new run in the governor: forgets the held TLPs, the seal keys and the loaded policy; keeps
 * the bucket, the release clock and the sealed window's position.
 *
 * @param dp  the datapath
 */
void gov_restart(datapath_t *dp);

/**
 * Wipes the cached restore key; called when a seal root it may come from is written (SEAL_KEY, UNSEAL_KEY).
 *
 * @param g  the governor
 */
void gov_forget_restore_key(governor_t *g);

/**
 * Tells whether the governor stands between the tunnel and the local side: an accelerator guard under
 * a loaded guarded policy.  Outbound TLPs then go through the governor, and inbound TLPs are judged,
 * and their credit returned, as they arrive.
 *
 * @param dp  the datapath
 * @return true if the governor is active
 */
bool gov_active(const datapath_t *dp);

/**
 * Takes one outbound TLP and holds it for release: as sealed records if it is a memory write into the
 * sealed window and this run has a seal key, else as it is, to be charged as readable.
 *
 * @param dp    the datapath
 * @param tlp   the TLP
 * @param info  tlp_parse of it
 * @return false if the governor has no room to hold it
 */
bool gov_submit(datapath_t *dp, const uint8_t *tlp, const tlp_info_t *info);

/**
 * Advances the governor's clock by one cell time.  At each release interval it refills the bucket and,
 * while gov_active(), releases held TLPs into to_tunnel in order, as far as the cap and room allow.
 *
 * @param dp  the datapath
 */
void gov_tick(datapath_t *dp);

typedef enum {
    GOV_PASS,        /* deliver the TLP as it is                                    */
    GOV_REPLACED,    /* deliver `out` in its place (a restored record)              */
    GOV_DROP,        /* refused or consumed: drop it                                */
    GOV_WAIT         /* cannot be decided yet: leave it queued                      */
} gov_verdict_t;

/**
 * Judges one inbound TLP as it arrives from the tunnel, where gov_active(): kept if the allow-list
 * allows it or it is a record offered for restore, else refused.
 *
 * A refused non-posted request is answered at once through to_tunnel; with no room there it gets no
 * answer and is counted in refusals_dropped.  The verdict depends on the TLP, the policy and to_tunnel
 * only, never on how fast the accelerator takes what is kept.
 *
 * @param dp      the datapath
 * @param tlp     the TLP
 * @param length  its length, which unpack has checked
 * @return true to keep it
 */
bool gov_arrival(datapath_t *dp, const uint8_t *tlp, size_t length);

/**
 * Judges one inbound TLP as the local side takes it.  Without a loaded guarded policy every TLP passes.
 *
 * At an accelerator guard the allow-list has already judged it (gov_arrival), so only the restore of
 * a record written into the unseal window remains; a record of a run whose seal root firmware has not
 * yet written waits (GOV_WAIT).  At a host guard the allow-list judges it now; a
 * refused non-posted request is answered through the tunnel, and waits (GOV_WAIT) while to_tunnel has
 * no room.
 *
 * @param dp       the datapath
 * @param tlp      the TLP
 * @param info     tlp_parse of it
 * @param out      receives the replacement for GOV_REPLACED
 * @param out_len  receives its length
 * @return what to do with the TLP
 */
gov_verdict_t gov_inbound(datapath_t *dp, const uint8_t *tlp, const tlp_info_t *info,
                          uint8_t out[TLP_BYTES_MAX], size_t *out_len);

#endif /* DATAPATH_H */
