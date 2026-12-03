/*
 * receiver.h -- the receive thread: authenticates, decrypts and reassembles
 * the packets of the channel this peer receives, writing the recovered byte
 * stream to standard output, and hands completed key objects to the engine.
 *
 * The peer (peer.h) starts a receiver with receiver_start(), runs
 * receiver_run() on a thread of its own, and closes it with receiver_stop()
 * once receiver->stop_requested is set.  The rules are PROTOCOL-edge.md 4.2
 * and 5.3; the only cryptography here is one AEAD per packet and, for a run
 * of the peer not seen before, two HKDFs within a budget.  Era keys come from
 * the engine through a mailbox and are never derived here.  See
 * src/receiver.c.
 */

#ifndef RECEIVER_H
#define RECEIVER_H

#include <stdatomic.h>
#include <stdint.h>

#include "block.h"
#include "constants.h"
#include "era.h"
#include "keyframe.h"
#include "rs.h"
#include "session.h"

/* Chosen by the caller of receiver_start(). */
typedef struct {
    uint16_t         port;           /* UDP port to receive on                                  */
    const channel_t *channel;        /* the channel this peer receives on                       */
    unsigned         key_rows;       /* rows of every block of it that carry key frames          */
    uint8_t          psk[32];        /* the pre-shared key                                       */
    uint8_t          static_ss[32];  /* X25519 with the peer identity                           */
    uint8_t          own_run_id[RUN_ID_BYTES]; /* this end's own run: its packets reflected back are dropped */
    bool             have_high;      /* whether `high` holds a persisted high-water mark         */
    uint64_t         high;           /* the highest peer counter spent before this start         */
    uint32_t         peer_interval_us; /* the peer's packet interval, for timing a silent peer in
                                          eras; 0: the channel's preset (constants.h section 4) */
    ring_t          *objects_out;    /* key objects to the engine (key_object_t)                 */
    ring_t          *keys_in;        /* era keys from the engine (era_key_t)                     */
} receiver_config_t;

/* Receiver totals.  Read only after receiver_run() has returned. */
typedef struct {
    uint64_t packets;            /* authenticated and accepted                                  */
    uint64_t data_symbols;       /* source symbols delivered as data                            */
    uint64_t dummy_symbols;      /* decoy source symbols, discarded                             */
    uint64_t key_symbols;        /* key-row symbols                                             */
    uint64_t delivered_bytes;    /* application bytes written to stdout                         */
    uint64_t delivered_blocks;   /* blocks delivered with every source present                  */
    uint64_t recovered_blocks;   /* blocks rebuilt from repairs after some loss                 */
    uint64_t lost_blocks;        /* blocks given up on, too much missing                        */
    uint64_t late;               /* packets for a block already delivered or lost               */
    uint64_t repeated;           /* packets for a symbol already present                        */
    uint64_t not_ready;          /* data packets of an era whose key is not held                */
    uint64_t bootstrap_packets;  /* data packets opened under K0                                */
    uint64_t era_packets;        /* data packets opened under an era key                        */
    uint64_t eras_keyed;         /* era keys received from the engine                           */
    uint64_t key_objects;        /* key objects completed and handed to the engine              */
    uint64_t old_run;            /* packets of another run at or below the high-water mark      */
    uint64_t untried;            /* packets of another run over the trial budget                */
    uint64_t own_run;            /* packets carrying this end's own run id: reflected, dropped  */
    uint64_t runs;               /* peer runs adopted                                           */
    uint64_t rejoin;             /* counter jumps that restarted the window                     */
    uint64_t wrong_size;         /* not the channel's packet size                               */
    uint64_t bad_version;        /* version field not WIRE_VERSION                              */
    uint64_t bad_reserved;       /* reserved bytes not zero                                     */
    uint64_t auth_failed;        /* did not authenticate                                        */
    uint64_t stall_alarms;       /* stall alarms raised: more than STALL_ERAS eras without an era key
                                    (by era number of the peer's data, by packets received, or by silence) */
    uint64_t silence_alarms;     /* of those, raised because nothing at all arrived for STALL_ERAS eras */
    uint64_t k0_data_dropped;    /* application symbols in a block with a K0 row, or in a key row: never delivered */
    uint64_t era_keys_retired;   /* era keys wiped as older than KEEP_ERAS eras                 */
} receiver_stats_t;

/* An era key the engine delivered. */
typedef struct {
    bool     valid;
    uint64_t era;
    uint8_t  key[32];
} era_key_slot_t;

/* One receiver: its settings, its socket, and the state shared with the peer. */
typedef struct {
    receiver_config_t config;
    const channel_t  *channel;
    rs_t              rs;
    run_keys_t        keys;            /* the peer's current run                                 */
    bool              have_run;
    _Atomic uint64_t  high;            /* the highest peer counter spent (PROTOCOL-edge.md 4.2)    */
    _Atomic bool      have_high;
    _Atomic uint64_t  adoptions;       /* bumps on each adoption, for the peer to persist `high` */
    uint64_t          seen;            /* packets of any kind received, for the trial budgets    */
    uint64_t          last_trial[2];   /* `seen` at the last key-row and data-row trials         */
    era_key_slot_t    era_keys[KEEP_ERAS];
    uint64_t          last_keyed_era;  /* the newest era a packet of the current run opened under an era key */
    bool              have_keyed_era;
    uint64_t          alarmed_era;     /* the era the stall alarm last fired in (UINT64_MAX: none) */
    uint64_t          stall_seen;      /* `seen` when a new packet last opened under an era key, a run was adopted,
                                          or the alarm fired: the stall clock, in packets          */
    uint64_t          idle_polls;      /* recv() timeouts since the last datagram: the silence clock */
    uint64_t          silence_polls;   /* timeouts that make STALL_ERAS eras of the peer's channel */
    rx_window_t       window;
    kf_reasm_t        reasm;
    uint8_t           symbol[PAYLOAD_BYTES_MAX];
    uint8_t           object[REASM_BYTES];
    int               socket_fd;
    atomic_bool       stop_requested;
    receiver_stats_t  stats;
} receiver_t;

/**
 * Opens the socket.
 *
 * @param receiver  caller-owned storage, overwritten; must not move until receiver_stop() returns
 * @param config    copied
 * @return 0 if the socket is open; -1, with nothing left open, if it cannot be
 */
int receiver_start(receiver_t *receiver, const receiver_config_t *config);

/**
 * Receives packets, writing the recovered byte stream to standard output,
 * until receiver->stop_requested is set (noticed within RECEIVE_POLL_US).
 * Blocks the calling thread.
 *
 * @return 0 once stopped; 1 if receiving failed, after printing the reason
 */
int receiver_run(receiver_t *receiver);

/**
 * Closes the socket and wipes the keys.  Call after receiver_run() has
 * returned.  Statistics are final afterward.
 */
void receiver_stop(receiver_t *receiver);

#endif /* RECEIVER_H */
