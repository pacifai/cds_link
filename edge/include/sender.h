/*
 * sender.h -- the transmit thread: one fixed-size, encrypted UDP packet at
 * every tick, on the channel this peer sends.
 *
 * The peer (peer.h) starts a sender with sender_start(), writes the byte
 * stream to sender->stream (see stream.h), and stops it with sender_stop().
 * The thread builds an erasure-coded block of m packets from the stream and
 * the current era's carousel, seals one packet per tick, and sends it; when
 * the stream is empty the data rows are decoys, so a packet goes out at
 * every tick regardless.  Key rows are sealed under K0, data rows and
 * repairs under the era key from the engine's snapshot (era.h), which the
 * thread reads once at each era boundary and never waits for.
 *
 * The code is in two files.  src/sender.c makes the packet for each counter
 * and has no operating-system code in it.  src/sender_thread.c has the
 * socket, the clock and the thread, and says how the rate is held.
 */

#ifndef SENDER_H
#define SENDER_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "block.h"
#include "constants.h"
#include "era.h"
#include "platform.h"
#include "rs.h"
#include "session.h"
#include "stream.h"

/* Chosen by the caller of sender_start(). */
typedef struct {
    const char      *destination_ip;
    uint16_t         destination_port;
    long             packets_per_second;   /* in the range PACKETS_PER_SECOND_MIN ... _MAX */
    int              cpu;                  /* core for the transmit thread; -1: none       */
    const channel_t *channel;              /* the channel this peer sends on               */
    unsigned         key_rows;             /* rows of every block that carry key frames    */
    uint64_t         first_counter;        /* the run's first counter: an era boundary     */
    uint64_t         counter_limit;        /* first counter the counter file has not reserved;
                                              UINT64_MAX without a counter file (PROTOCOL-edge.md 5.1) */
    run_keys_t       keys;                 /* this run's id and K0 (the root is not needed) */
    era_box_t       *box;                  /* where the engine publishes era snapshots     */
    bool             insecure_k0_data;     /* testing only: data rows under K0 carry data   */
} sender_config_t;

/* Transmit thread totals.  Not thread-safe: read only after sender_stop(). */
typedef struct {
    uint64_t packets;            /* packets sent (including failed sends)             */
    uint64_t data_symbols;       /* source symbols carrying application data           */
    uint64_t dummy_symbols;      /* source symbols that were decoys                    */
    uint64_t key_symbols;        /* source symbols carrying key frames                 */
    uint64_t repair_packets;     /* packets carrying a repair symbol                   */
    uint64_t app_bytes;          /* application bytes taken from the stream            */
    uint64_t eras;               /* era boundaries passed                              */
    uint64_t snapshot_late;      /* eras begun before the engine's snapshot was ready  */
    uint64_t late_packets;       /* packets sent over half an interval late            */
    uint64_t missed_ticks;       /* ticks skipped with no packet sent                  */
    int64_t  worst_lateness_ns;  /* the greatest delay of any packet sent, in ns       */
    uint64_t send_errors;        /* failed or incomplete sends                         */
    uint64_t unreserved_ticks;   /* ticks not sent: the counter file was not ahead     */
} sender_stats_t;

/* One sender: its settings, its thread, and the state shared with the peer. */
typedef struct {
    sender_config_t   config;             /* settings passed to sender_start()           */
    const channel_t  *channel;            /* the channel this role sends on              */
    stream_t          stream;             /* data to send: main writes, thread takes     */
    rs_t              rs;                 /* the channel's erasure code                  */
    tx_block_t        block;              /* the block being sent                        */
    era_snapshot_t    snap;               /* the snapshot held: its carousel and next_key (its
                                             data key is wiped once read)                */
    bool              have_snap;
    bool              snap_late;          /* this era's snapshot was not ready: retried per block */
    uint64_t          era;                /* the era the block being built belongs to    */
    uint8_t           data_key[32];       /* the key the data rows are sealed under: chosen at
                                             the era's first block, kept to its end      */
    unsigned          carousel_pos;       /* the next carousel fragment to send          */
    unsigned          carousel_sent;      /* fragments of the held carousel put in blocks since
                                             it was taken, up to its length: a full pass has
                                             carried the next era's CT                   */
    uint8_t           packet[PACKET_BYTES_MAX_CHANNEL];  /* the packet prepared for the next tick */
    int               socket_fd;          /* UDP socket, connected to the destination    */
    pthread_t         thread;             /* the transmit thread                         */
    atomic_bool       started;            /* set by the thread once realtime_status is ready */
    atomic_bool       stop_requested;     /* set by the peer to tell the thread to stop  */
    _Atomic uint64_t  tx_era;             /* the era in progress, for the engine         */
    _Atomic uint64_t  tx_counter;         /* the next counter, for the counter file      */
    _Atomic uint64_t  counter_limit;      /* raised by the engine as it reserves more    */
    bool              thread_running;     /* the thread is started and not joined        */
    realtime_status_t realtime_status;    /* the core and priority the thread got        */
    sender_stats_t    stats;              /* totals; read only after sender_stop()       */
} sender_t;

/**
 * Opens the socket, starts the transmit thread and locks its memory.  Call
 * from the thread that will write the stream; that thread is kept off
 * config->cpu.  The snapshot for the first era must already be published.
 * Prints to stderr what it got.
 *
 * @param sender  caller-owned storage, overwritten; must not move until
 *                sender_stop() returns
 * @param config  copied
 * @return 0 if running (with a warning on stderr if real-time priority or
 *         locked memory was denied); call sender_stop() later.  -1, with
 *         nothing left open, if the rate is out of range or the erasure code,
 *         socket or thread cannot be set up.
 */
int sender_start(sender_t *sender, const sender_config_t *config);

/**
 * Stops the transmit thread, closes the socket, and wipes the keys and any
 * plaintext held.  Statistics are final afterward.  Safe to call more than
 * once.
 *
 * @param sender  a sender for which sender_start() returned 0
 */
void sender_stop(sender_t *sender);

/**
 * Gives the packet interval of a sender's configured rate.
 *
 * @param sender  a started sender
 * @return whole nanoseconds per packet interval, rounded down
 */
long whole_interval_ns(const sender_t *sender);

/* ------------------------------------------------------------------------ */
/* The per-packet code (src/sender.c), which the transmit thread calls      */
/* (src/sender_thread.c), and the tests' simulator in its place             */
/* ------------------------------------------------------------------------ */

/**
 * Gives the length of the next packet interval, so that packets_per_second
 * intervals always add up to exactly one second (see src/sender.c).
 *
 * @param sender   a started sender
 * @param carried  leftover fraction of a nanosecond, in units of
 *                 1/packets_per_second ns; start at 0 and pass the same
 *                 variable to every call
 * @return the interval, in nanoseconds
 */
long next_interval_ns(const sender_t *sender, long *carried);

/**
 * Prepares the packet for one counter into sender->packet: builds the block
 * if this counter starts a new one, and seals the symbol at the counter's
 * index.  Transmit thread only.
 *
 * @param sender   a started sender
 * @param counter  the counter of the packet; counters are prepared in rising order
 */
void prepare(sender_t *sender, uint64_t counter);

/**
 * Counts, in sender->stats, the packet about to be sent.  Call after
 * prepare() for the same counter and before preparing the next.
 *
 * @param sender   a started sender
 * @param counter  the counter of the packet
 */
void count_sent_symbol(sender_t *sender, uint64_t counter);

/**
 * Sleeps for one packet interval.
 *
 * @param sender  a started sender
 */
static inline void sleep_one_interval(const sender_t *sender)
{
    sleep_until(now_ns() + whole_interval_ns(sender));
}

#endif /* SENDER_H */
