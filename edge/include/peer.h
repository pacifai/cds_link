/*
 * peer.h -- one end of the link: the transmit thread, the receive thread and
 * the engine, and the mailboxes between them (PROTOCOL-edge.md section 6).
 *
 *   standard input --> feeder --> stream --> transmit thread --> UDP (the channel this role sends)
 *   UDP (the channel this role receives) --> receive thread --> standard output
 *
 *   engine (the thread that calls peer_run):
 *     prepares the snapshot for the transmit thread's next era   (era_box_t)
 *     turns the receive thread's completed key objects           (objects ring)
 *       into era keys for it                                      (keys ring)
 *     keeps the counter file ahead of the transmit thread and the
 *       high-water file up to date                                (persist.h)
 *
 * The transmit thread never waits for anything; the receive thread never
 * does cryptography beyond one AEAD per packet (and two HKDFs within a
 * budget); the engine, which does the key work, sits between the two with
 * lock-free mailboxes.  See src/peer.c.
 */

#ifndef PEER_H
#define PEER_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "era.h"
#include "receiver.h"
#include "ring.h"
#include "sender.h"
#include "session.h"

enum {
    OBJECT_RING_SLOTS = 8,       /* key objects waiting for the engine (a power of two) */
    KEY_RING_SLOTS    = 8        /* era keys waiting for the receive thread              */
};

/* Chosen by the caller of peer_start(). */
typedef struct {
    role_t       role;
    link_mode_t  mode;
    const char  *passphrase;           /* testing only: every key from one phrase (Python --secret) */
    const char  *key_file;             /* this end's key file (production; with psk_share_file)  */
    const char  *psk_share_file;       /* the PSK's second share, kept apart from the key file   */
    uint16_t     listen_port;          /* UDP port to receive on                                 */
    const char  *destination_ip;
    uint16_t     destination_port;
    long         packets_per_second;
    long         peer_packets_per_second;  /* the peer's rate: sets the era length of the channel it sends
                                              (it must equal the peer's packets_per_second) and times its
                                              silence; 0: the preset of that channel (constants.h section 4) */
    int          cpu;                  /* core for the transmit thread; -1: none                */
    const char  *counter_file;         /* persists the counter (PROTOCOL-edge.md 5.1); NULL: clock  */
    const char  *high_water_file;      /* persists the peer's high-water mark; NULL: none         */
    bool         insecure_k0_data;     /* testing only: send data before an era key (under K0)   */
} peer_config_t;

/* Engine totals.  Read only after peer_stop(). */
typedef struct {
    uint64_t eras_prepared;
    uint64_t prepare_failed;           /* ML-KEM key generation hit its sampling cap: retried      */
    uint64_t random_failures;          /* the randomness source failed: retried                    */
    uint64_t objects;                  /* key objects taken from the receive thread                */
    uint64_t keys_delivered;           /* era keys handed to the receive thread                    */
    uint64_t keys_dropped;             /* era keys the keys ring had no room for                   */
    uint64_t counter_reservations;
    uint64_t high_water_writes;
    uint64_t file_errors;
    uint64_t peer_eks;                 /* the engine's own totals, copied out before it is wiped   */
    uint64_t peer_cts;
    uint64_t cts_unknown_key;
    uint64_t cts_rejected;
    uint64_t own_eras_keyed;           /* own eras whose data key came from an exchange            */
    uint64_t stale_peer_eks;           /* peer EKs dropped as not heard for KEEP_DK - 1 eras        */
} peer_stats_t;

typedef struct {
    peer_config_t    config;
    channel_t        send_at_rate;     /* the presets with era_blocks for each channel's rate (era_channel_at_rate) */
    channel_t        recv_at_rate;
    const channel_t *send_channel;     /* &send_at_rate                                            */
    const channel_t *recv_channel;     /* &recv_at_rate                                            */
    unsigned         send_key_rows;
    unsigned         recv_key_rows;
    identity_t       id;               /* the long-term secrets: PSK and identities               */
    run_keys_t       keys;             /* this run                                                */
    uint64_t         first_counter;
    uint64_t         reserved_to;      /* the counter file's value: counters below it are ours     */
    engine_t         engine;
    uint64_t         engine_epoch;     /* the receiver's adoption count the engine's peer EK belongs to */
    era_box_t        box;
    uint64_t         prepared_era;     /* the newest era a snapshot was published for              */
    key_object_t     object_slots[OBJECT_RING_SLOTS];
    era_key_t        key_slots[KEY_RING_SLOTS];
    ring_t           objects;          /* receive thread -> engine                                 */
    ring_t           keys_ring;        /* engine -> receive thread                                 */
    sender_t         sender;
    bool             sender_started;   /* sender_start() succeeded and sender_stop() is still due  */
    receiver_t       receiver;
    pthread_t        receive_thread;
    bool             receive_thread_started;
    int              receive_status;
    atomic_bool      receive_thread_done;  /* the receive loop returned: receive_status is final  */
    uint64_t         high_persisted;   /* the last value written to the high-water file            */
    uint64_t         high_persisted_era;
    bool             have_high_persisted;
    uint64_t         adoptions_seen;
    atomic_bool      stop_requested;
    peer_stats_t     stats;
} peer_t;

/**
 * Derives the keys, picks the first counter, publishes the first era's
 * snapshot, and starts the receive and transmit threads.  Prints what it
 * got on standard error.
 *
 * @param peer    caller-owned storage (large: keep it off the stack), overwritten
 * @param config  copied; the strings must outlive the peer
 * @return 0, or -1 with nothing left running, after printing the reason
 */
int peer_start(peer_t *peer, const peer_config_t *config);

/**
 * One pass of the engine: prepares the next era if the transmit thread has
 * entered a new one, turns received key objects into era keys, keeps the
 * counter and high-water files current.  Call about every millisecond from
 * one thread (the one that called peer_start()).
 */
void peer_step(peer_t *peer);

/**
 * Runs peer_step() until peer->stop_requested is set.  Blocks the caller.
 */
void peer_run(peer_t *peer);

/** Stops both threads, closes the sockets and wipes every secret.  Statistics are final afterward. */
void peer_stop(peer_t *peer);

/** Sleeps for one packet interval of the sending channel. */
static inline void peer_sleep_interval(const peer_t *peer)
{
    sleep_one_interval(&peer->sender);
}

#endif /* PEER_H */
