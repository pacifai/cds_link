/*
 * receiver.h -- the receiver: authenticates, decrypts and reassembles the
 * packets the sender produces, writing the recovered byte stream to standard
 * output.
 *
 * The caller starts a receiver with receiver_start(), runs it with
 * receiver_run(), which returns once receiver->stop_requested is set, and
 * closes it with receiver_stop().  Shaped like sender.h, so that features
 * land the same way on both ends of the link.  See src/receiver.c.
 */

#ifndef RECEIVER_H
#define RECEIVER_H

#include <stdatomic.h>
#include <stdint.h>

#include "block.h"
#include "constants.h"
#include "rs.h"
#include "session.h"

/* Chosen by the caller of receiver_start(). */
typedef struct {
    uint16_t    port;         /* UDP port to receive on                  */
    const char *passphrase;   /* shared secret the keys are derived from */
    role_t      role;         /* this end's role (fixes the channel)     */
} receiver_config_t;

/* Receiver totals.  Read only after receiver_run() has returned. */
typedef struct {
    uint64_t packets;            /* authenticated and accepted                         */
    uint64_t data_symbols;       /* source symbols delivered as data                   */
    uint64_t dummy_symbols;      /* decoy source symbols, discarded                    */
    uint64_t delivered_bytes;    /* application bytes written to stdout                */
    uint64_t delivered_blocks;   /* blocks delivered with every source present         */
    uint64_t recovered_blocks;   /* blocks rebuilt from repairs after some loss        */
    uint64_t lost_blocks;        /* blocks given up on, too much missing               */
    uint64_t late;               /* packets for a block already delivered or lost      */
    uint64_t repeated;           /* packets for a symbol already present               */
    uint64_t not_ready;          /* packets under a generation with no key (not GEN_NONE) */
    uint64_t wrong_size;         /* not the channel's packet size                      */
    uint64_t bad_version;        /* version field not WIRE_VERSION                      */
    uint64_t bad_reserved;       /* reserved bytes not zero                            */
    uint64_t auth_failed;        /* did not authenticate                               */
    uint64_t sessions;           /* distinct sender sessions adopted                   */
} receiver_stats_t;

/* One receiver: its settings, its socket, and the state shared with main. */
typedef struct {
    receiver_config_t config;          /* settings passed to receiver_start()         */
    const channel_t  *channel;         /* the channel this role receives on           */
    uint8_t           psk[32];         /* from the passphrase                         */
    uint8_t           static_ss[32];   /* X25519 with the peer identity               */
    rs_t              rs;              /* the channel's erasure code                   */
    session_keys_t    keys;            /* the current sender session's keys           */
    bool              have_session;    /* whether a session has been adopted          */
    rx_window_t       window;          /* the reorder window for the current session  */
    uint8_t           symbol[PAYLOAD_BYTES_MAX];   /* one opened symbol                */
    int               socket_fd;       /* UDP socket, bound to config.port            */
    atomic_bool       stop_requested;  /* set by main (from a signal handler)         */
    receiver_stats_t  stats;           /* totals; final once receiver_run() returns   */
} receiver_t;

/**
 * Opens the socket and derives this end's long-term secrets.
 *
 * @param receiver  caller-owned storage, overwritten; must not move until
 *                  receiver_stop() returns
 * @param config    copied; passphrase and role set
 * @return 0 if the socket is open; call receiver_run(), then receiver_stop().
 *         -1, with nothing left open, if the socket cannot be opened.
 */
int receiver_start(receiver_t *receiver, const receiver_config_t *config);

/**
 * Receives packets, writing the recovered byte stream to standard output,
 * until receiver->stop_requested is set.  Blocks the calling thread.
 *
 * @param receiver  a receiver for which receiver_start() returned 0
 * @return 0 once stopped; 1 if receiving failed, after printing the reason
 */
int receiver_run(receiver_t *receiver);

/**
 * Closes the socket and wipes the keys.  Statistics are final afterward.
 *
 * @param receiver  a receiver for which receiver_start() returned 0
 */
void receiver_stop(receiver_t *receiver);

#endif /* RECEIVER_H */
