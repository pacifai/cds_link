/*
 * receiver.h -- the receiver: decodes the packets the sender produces.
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

/* Chosen by the caller of receiver_start(). */
typedef struct {
    uint16_t port;                    /* UDP port to receive on */
} receiver_config_t;

/* Receiver totals.  Read only after receiver_run() has returned. */
typedef struct {
    uint64_t packets;             /* decoded successfully                      */
    uint64_t data_packets;
    uint64_t dummy_packets;
    uint64_t lost_packets;        /* counters that never arrived: lost in the  */
                                  /* network, or ticks the sender skipped      */
    uint64_t late_packets;        /* counter already passed: late or repeated  */
    uint64_t wrong_size;
    uint64_t unknown_kind;
    uint64_t length_out_of_range;
} receiver_stats_t;

/* One receiver: its settings, its socket, and the state shared with main. */
typedef struct {
    receiver_config_t config;          /* settings passed to receiver_start()        */
    int               socket_fd;       /* UDP socket, bound to config.port           */
    atomic_bool       stop_requested;  /* set by main (from a signal handler) to
                                          make receiver_run() return               */
    receiver_stats_t  stats;           /* totals; final once receiver_run() returns  */
} receiver_t;

/**
 * Opens the socket.
 *
 * @param receiver  caller-owned storage, overwritten; must not move until
 *                  receiver_stop() returns
 * @param config    copied
 * @return 0 if the socket is open; call receiver_run(), then receiver_stop().
 *         -1, with nothing left open, if the socket cannot be opened; the
 *         reason is printed.
 */
int receiver_start(receiver_t *receiver, const receiver_config_t *config);

/**
 * Receives packets, writing the payload of each data packet to standard
 * output as one line, until receiver->stop_requested is set.  Blocks the
 * calling thread.  Statistics are counted as it goes.
 *
 * @param receiver  a receiver for which receiver_start() returned 0
 * @return 0 once stopped; 1 if receiving failed, after printing the reason
 */
int receiver_run(receiver_t *receiver);

/**
 * Closes the socket.  Statistics are final afterwards.  (There is no thread
 * to stop today; if one is added, this is where it is joined.)
 *
 * @param receiver  a receiver for which receiver_start() returned 0
 */
void receiver_stop(receiver_t *receiver);

#endif /* RECEIVER_H */
