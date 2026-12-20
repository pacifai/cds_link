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
 * the engine through a mailbox and are never derived here.
 *
 * The code is in two files.  src/receiver.c handles each datagram and has no
 * operating-system code in it.  src/receiver_thread.c has the socket, the
 * clock, standard output and standard error.
 */

#ifndef RECEIVER_H
#define RECEIVER_H

#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>   /* ssize_t */

#include "block.h"
#include "chacha20.h"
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
    long             peer_packets_per_second; /* the peer's packet rate, which times the silence
                                          alarm in eras of its channel; 0: the channel's preset
                                          (constants.h section 4)                                 */
    uint8_t          trial_key[32];  /* fresh random bytes from the engine: key the spacing of the
                                          trials of unknown runs (PROTOCOL-edge.md 5.3)           */
    const _Atomic uint64_t *own_counter; /* this end's transmit counter (sender_t.tx_counter), read
                                          when a key object completes, to stamp when it arrived;
                                          NULL: not stamped                                       */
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
    uint64_t key_objects;        /* key objects completed                                       */
    uint64_t key_objects_dropped; /* of those, refused by the engine's full mailbox: forgotten, so the
                                    carousel's next copy completes them again                   */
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
    uint64_t silence_alarms;     /* of those, raised because no new packet of the peer's run arrived for
                                    STALL_ERAS eras of its channel, whatever else did              */
    uint64_t k0_data_dropped;    /* application symbols in a block with a K0 row, or in a key row: never delivered */
    uint64_t era_keys_retired;   /* era keys wiped: older than KEEP_ERAS eras, or by a stall alarm */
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
    uint64_t          seen;            /* datagrams of any kind received: the trial budgets and the
                                          stall clock in packets                                  */
    uint64_t          next_trial[2];   /* `seen` from which the next key-row and data-row trial of an
                                          unknown run may be made                                 */
    uint8_t           trial_stream[CHACHA20_BLOCK_BYTES]; /* keystream under config.trial_key: the
                                          random part of each trial's spacing                     */
    unsigned          trial_used;      /* bytes of trial_stream used                              */
    uint32_t          trial_block;     /* the next keystream block                                */
    era_key_slot_t    era_keys[KEEP_ERAS];
    uint64_t          last_keyed_era;  /* the newest era a packet of the current run opened under an era key */
    bool              have_keyed_era;
    uint64_t          alarmed_era;     /* the era the stall alarm last fired in (UINT64_MAX: none) */
    uint64_t          stall_seen;      /* `seen` when a new packet last opened under an era key, a run was adopted,
                                          or the alarm fired: the stall clock, in packets          */
    uint64_t          fresh_seen;      /* `seen` at the last new packet of the peer's current run (as for
                                          fresh_ns): whether the alarm by count wipes era keys     */
    int64_t           fresh_ns;        /* the silence clock: when a packet of the peer's current run last
                                          authenticated and was new, the receiver started, or the
                                          silence alarm last fired (now_ns)                       */
    int64_t           silence_ns;      /* STALL_ERAS eras of the peer's channel at its rate        */
    rx_window_t       window;
    kf_reasm_t        reasm;
    uint8_t           symbol[PAYLOAD_BYTES_MAX];
    uint8_t           object[REASM_BYTES];
    int               socket_fd;
    atomic_bool       stop_requested;
    bool              output_failed;   /* standard output could not be written: the run is ending */
    receiver_stats_t  stats;
} receiver_t;

/**
 * Sets up a receiver and opens its socket.  Call before receiver_run().
 *
 * @param receiver  caller-owned storage, overwritten; must not move until receiver_stop() returns
 * @param config    copied
 * @return 0 if the socket is open; -1, with nothing left open and the copied
 *         secrets wiped, if the erasure code or the socket cannot be set up
 */
int receiver_start(receiver_t *receiver, const receiver_config_t *config);

/**
 * Runs the receive thread: receives packets and writes the recovered byte
 * stream to standard output until receiver->stop_requested is set (noticed
 * within RECEIVE_POLL_US).  If standard output cannot be written, the failure
 * is reported once and the receiver stops itself, so the run ends through
 * peer_stop() rather than by a signal.
 *
 * @param receiver  a receiver for which receiver_start() returned 0
 * @return 0 once stopped; 1 if receiving or writing the output failed, after printing the reason
 */
int receiver_run(receiver_t *receiver);

/**
 * Closes the socket and wipes the keys and any decrypted data held.  Call
 * after receiver_run() has returned.  Statistics are final afterward.
 *
 * @param receiver  a receiver for which receiver_start() returned 0
 */
void receiver_stop(receiver_t *receiver);

/**
 * Gives how long the silence alarm waits: STALL_ERAS eras of a channel at
 * the peer's packet rate.
 *
 * @param channel                  the channel this peer receives on
 * @param peer_packets_per_second  the peer's rate; 0 for the channel's preset rate
 * @return the wait in nanoseconds
 */
int64_t receiver_silence_ns(const channel_t *channel, long peer_packets_per_second);

/* ------------------------------------------------------------------------ */
/* The per-packet code (src/receiver.c), which the receive thread calls     */
/* (src/receiver_thread.c), and the tests' simulator in its place           */
/* ------------------------------------------------------------------------ */

/**
 * One turn of the receive loop: handles one datagram, or a poll timeout.
 *
 * @param receiver    a started receiver
 * @param bytes       the datagram; not read if `size` is negative
 * @param size        its size in bytes; negative for a poll timeout
 * @param read_clock  gives the time in nanoseconds, for the silence alarm:
 *                    now_ns in the receive thread, the simulation's clock in
 *                    the tests
 */
void receive_turn(receiver_t *receiver, const uint8_t *bytes, ssize_t size, int64_t (*read_clock)(void));

/* ------------------------------------------------------------------------ */
/* What the per-packet code hands back.  cdslink implements these in        */
/* src/receiver_thread.c, with standard output and standard error.          */
/* ------------------------------------------------------------------------ */

/**
 * Takes application bytes of a delivered block, in order.  If they cannot be
 * written, the failure is reported once and receiver->stop_requested is set.
 *
 * @param receiver  the receiver delivering
 * @param bytes     the bytes
 * @param length    how many; not 0
 */
void receiver_write_output(receiver_t *receiver, const uint8_t *bytes, size_t length);

/**
 * Called when every block that could be delivered has been: nothing more
 * follows until the next datagram.
 *
 * @param receiver  the receiver delivering
 */
void receiver_flush_output(receiver_t *receiver);

/**
 * Reports a stall alarm (PROTOCOL-edge.md 5.6).  Called for every alarm, in
 * every build.
 *
 * @param receiver  the receiver raising the alarm
 * @param format    what happened, as a printf format
 * @param args      the format's arguments
 */
void receiver_print_alarm(const receiver_t *receiver, const char *format, va_list args);

#endif /* RECEIVER_H */
