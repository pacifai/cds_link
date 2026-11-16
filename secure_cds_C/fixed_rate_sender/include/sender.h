/*
 * sender.h -- the fixed-rate sender: one fixed-size UDP packet at every tick.
 *
 * The caller starts a sender with sender_start(), enqueues items on its FIFO
 * (sender->fifo, see fifo.h), and stops it with sender_stop().  The sender
 * thread dequeues one item per tick and sends it, or a dummy when the FIFO is
 * empty.  See src/sender.c for how the rate is held.
 */

#ifndef SENDER_H
#define SENDER_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "fifo.h"
#include "platform.h"

/* Chosen by the caller of sender_start(). */
typedef struct {
    const char *destination_ip;
    uint16_t    destination_port;
    long        packets_per_second;   /* in the range PACKETS_PER_SECOND_MIN ... _MAX       */
    int         cpu;                  /* core for the sender thread; -1: none */
} sender_config_t;

/* Sender thread totals.  Not thread-safe: read only after sender_stop(). */
typedef struct {
    uint64_t packets;            /* # of packets sent so far (including failed sends) */
    uint64_t data_packets;       /* # of packets carrying queued data                 */
    uint64_t dummy_packets;      /* # of dummy packets sent when the FIFO was empty   */
    uint64_t late_packets;       /* # of packets sent over half an interval late      */
    uint64_t missed_ticks;       /* # of ticks skipped with no packet sent            */
    int64_t  worst_lateness_ns;  /* the greatest delay of any packet sent, in ns      */
    uint64_t send_errors;        /* # of  failed or incomplete sends                  */
} sender_stats_t;

/* One sender: its settings, its thread, and the state shared with main. */
typedef struct {
    sender_config_t   config;             /* settings passed to sender_start()           */
    fifo_t            fifo;               /* data to send: main adds, sender removes     */
    int               socket_fd;          /* UDP socket, connected to the destination    */
    pthread_t         thread;             /* the sender thread                           */
    atomic_bool       started;            /* set by the sender once realtime_status
                                             is ready to read                            */
    atomic_bool       stop_requested;     /* set by main to tell the sender to stop      */
    realtime_status_t realtime_status;    /* the core and priority the sender got        */
    sender_stats_t    stats;              /* totals; read only after sender_stop()       */
} sender_t;

/**
 * Opens the socket and starts the sender thread.  Call from the thread that
 * will enqueue; it is kept off config->cpu.  Prints to stderr what it got.
 *
 * @param sender  caller-owned storage, overwritten; must not move until
 *                sender_stop() returns
 * @param config  copied; packets_per_second in PACKETS_PER_SECOND_MIN ... _MAX,
 *                destination_ip an IPv4 address
 * @return 0 if running with real-time priority and locked memory; call
 *         sender_stop() later.
 *         -1, with nothing left open, if the rate is out
 *         of range, the socket or thread cannot be created, or real-time
 *         priority or locked memory is denied; the reason is printed.
 */
int sender_start(sender_t *sender, const sender_config_t *config);

/**
 * Stops the sender thread and closes the socket.  Statistics are final afterwards.
 *
 * @param sender  a sender for which sender_start() returned 0
 */
void sender_stop(sender_t *sender);

/**
 * @param sender  a started sender
 * @return whole nanoseconds per packet interval, rounded down
 */
long whole_interval_ns(const sender_t *sender);

#endif /* SENDER_H */
