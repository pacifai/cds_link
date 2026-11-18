/*
 * sender.h -- the fixed-rate sender: one fixed-size, encrypted UDP packet at
 * every tick.
 *
 * The caller starts a sender with sender_start(), writes a byte stream to it
 * with sender->stream (see stream.h), and stops it with sender_stop().  The
 * sender thread builds an erasure-coded block of m packets from the stream,
 * seals one packet per tick under the session's bootstrap key, and sends it;
 * when the stream is empty the symbols are decoys, so a packet goes out at
 * every tick regardless.  See src/sender.c for how the rate is held.
 */

#ifndef SENDER_H
#define SENDER_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "block.h"
#include "constants.h"
#include "platform.h"
#include "rs.h"
#include "session.h"
#include "stream.h"

/* Chosen by the caller of sender_start(). */
typedef struct {
    const char *destination_ip;
    uint16_t    destination_port;
    long        packets_per_second;   /* in the range PACKETS_PER_SECOND_MIN ... _MAX */
    int         cpu;                  /* core for the sender thread; -1: none         */
    const char *passphrase;           /* shared secret the keys are derived from      */
    role_t      role;                 /* this end's role (fixes the channel)          */
} sender_config_t;

/* Sender thread totals.  Not thread-safe: read only after sender_stop(). */
typedef struct {
    uint64_t packets;            /* packets sent (including failed sends)             */
    uint64_t data_symbols;       /* source symbols carrying application data           */
    uint64_t dummy_symbols;      /* source symbols that were decoys                    */
    uint64_t repair_packets;     /* packets carrying a repair symbol                   */
    uint64_t app_bytes;          /* application bytes taken from the stream            */
    uint64_t late_packets;       /* packets sent over half an interval late            */
    uint64_t missed_ticks;       /* ticks skipped with no packet sent                  */
    int64_t  worst_lateness_ns;  /* the greatest delay of any packet sent, in ns       */
    uint64_t send_errors;        /* failed or incomplete sends                         */
} sender_stats_t;

/* One sender: its settings, its thread, and the state shared with main. */
typedef struct {
    sender_config_t   config;             /* settings passed to sender_start()           */
    const channel_t  *channel;            /* the channel this role sends on              */
    stream_t          stream;             /* data to send: main writes, sender takes     */
    rs_t              rs;                  /* the channel's erasure code                  */
    tx_block_t        block;              /* the block being sent                        */
    session_keys_t    keys;               /* root, mask key and bootstrap key            */
    uint64_t          counter;            /* next tick number                            */
    uint8_t           packet[PACKET_BYTES_MAX_CHANNEL];  /* the packet prepared for the next tick */
    int               socket_fd;          /* UDP socket, connected to the destination    */
    pthread_t         thread;             /* the sender thread                           */
    atomic_bool       started;            /* set by the sender once realtime_status is ready */
    atomic_bool       stop_requested;     /* set by main to tell the sender to stop      */
    realtime_status_t realtime_status;    /* the core and priority the sender got        */
    sender_stats_t    stats;              /* totals; read only after sender_stop()       */
} sender_t;

/**
 * Opens the socket, derives the session keys and starts the sender thread.
 * Call from the thread that will write the stream; it is kept off config->cpu.
 * Prints to stderr what it got.
 *
 * @param sender  caller-owned storage, overwritten; must not move until
 *                sender_stop() returns
 * @param config  copied; packets_per_second in range, destination_ip an IPv4
 *                address, passphrase and role set
 * @return 0 if running with real-time priority and locked memory; call
 *         sender_stop() later.  -1, with nothing left open, if the rate is
 *         out of range, keys or entropy are unavailable, the socket or thread
 *         cannot be created, or real-time priority or locked memory is denied.
 */
int sender_start(sender_t *sender, const sender_config_t *config);

/**
 * Stops the sender thread, closes the socket and wipes the keys.  Statistics
 * are final afterward.
 *
 * @param sender  a sender for which sender_start() returned 0
 */
void sender_stop(sender_t *sender);

/**
 * @param sender  a started sender
 * @return whole nanoseconds per packet interval, rounded down
 */
long whole_interval_ns(const sender_t *sender);

/**
 * Sleeps for one packet interval.  Here rather than in util.h because it
 * needs the sender's interval.
 *
 * @param sender  the sender whose interval to sleep for
 */
static inline void sleep_one_interval(const sender_t *sender)
{
    sleep_until(now_ns() + whole_interval_ns(sender));
}

#endif /* SENDER_H */
