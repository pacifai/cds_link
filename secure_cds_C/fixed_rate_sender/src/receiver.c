/*
 * receiver.c -- receives the packets sender.c produces, and decodes them.
 *
 * The payload of each data packet is written to standard output as one line.
 * Dummies are counted and discarded.  Packets that are the wrong size, or
 * whose fields are out of range, are rejected (the decoding is in
 * src/packet.c).  Gaps in the packet counter are counted as lost packets.
 *
 *     UDP --> receive --> decode --> check the counter --> standard output
 *
 * The caller (see main.c) owns the receiver_t, decides when to stop (on
 * Ctrl-C) by setting stop_requested, and reports the statistics.  The
 * interface is in include/receiver.h.
 *
 * There is no receive thread and no user-space queue: the receiver has no
 * timing to hold, and the operating system's socket buffer
 * (SOCKET_BUFFER_BYTES) is where packets wait while this program is busy.
 * Packets dropped there show up as gaps in the counter, so lost_packets
 * covers them.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "constants.h"
#include "packet.h"
#include "receiver.h"

/* ------------------------------------------------------------------------ */
/* Socket                                                                   */
/* ------------------------------------------------------------------------ */

/**
 * Opens a UDP socket that receives on every network interface.
 *
 * @param port  port to bind
 * @return the socket, or -1 after printing the reason
 */
static int open_receiving_socket(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    /* Room for packets to wait while this program is busy.  Best effort: the system may grant less. */
    int buffer_bytes = SOCKET_BUFFER_BYTES;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer_bytes, sizeof buffer_bytes);

    struct sockaddr_in local = {0};
    local.sin_family      = AF_INET;
    local.sin_port        = htons(port);
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&local, sizeof local) != 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    return fd;
}

/* ------------------------------------------------------------------------ */
/* Receive loop                                                             */
/* ------------------------------------------------------------------------ */

/**
 * Receives packets, writing the payload of each data packet to standard
 * output as one line, until receiver->stop_requested is set.  Blocks the
 * calling thread.  Statistics are counted as it goes.
 *
 * @param receiver  a receiver for which receiver_start() returned 0
 * @return 0 once stopped; 1 if receiving failed, after printing the reason
 */
int receiver_run(receiver_t *receiver)
{
    receiver_stats_t *stats = &receiver->stats;
    uint8_t  bytes[RECEIVE_BYTES_MAX];
    uint64_t expected_counter = 0;
    bool     first_packet = true;

    while (!atomic_load(&receiver->stop_requested)) {
        ssize_t size = recv(receiver->socket_fd, bytes, sizeof bytes, 0);
        if (size < 0) {
            if (errno == EINTR) {
                continue;   /* a signal: the loop condition decides */
            }
            perror("recv");
            return 1;
        }

        packet_t packet;
        switch (packet_decode(bytes, (size_t)size, &packet)) {
        case PACKET_DECODED:             break;
        case PACKET_WRONG_SIZE:          stats->wrong_size++;          continue;
        case PACKET_UNKNOWN_KIND:        stats->unknown_kind++;        continue;
        case PACKET_LENGTH_OUT_OF_RANGE: stats->length_out_of_range++; continue;
        }
        stats->packets++;

        /*
         * Check the counter.  The first packet seen sets the starting point,
         * so joining a sender that is already running is not counted as loss.
         * After that, a jump ahead means packets were lost; a counter already
         * passed is a late or repeated packet, and is dropped.  (This simple
         * receiver does not put late packets back in order.)
         *
         * Consequence: a sender that is restarted counts from 0 again, so all
         * its packets look repeated and are dropped.  Restart the receiver
         * with the sender.  (The full link avoids this by putting a session
         * identifier in every packet.)
         */
        if (first_packet) {
            expected_counter = packet.counter;
            first_packet = false;
        }
        if (packet.counter < expected_counter) {
            stats->late_packets++;
            continue;
        }
        stats->lost_packets += packet.counter - expected_counter;
        expected_counter = packet.counter + 1;

        if (packet.kind == KIND_DUMMY) {
            stats->dummy_packets++;
            continue;
        }

        /* Data: one line of output per packet, flushed so it appears at once. */
        stats->data_packets++;
        fwrite(packet.payload, 1, packet.length, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Starting and stopping                                                    */
/* ------------------------------------------------------------------------ */

/**
 * Closes the socket.  Statistics are final afterwards.  (There is no thread
 * to stop today; if one is added, this is where it is joined.)
 *
 * @param receiver  a receiver for which receiver_start() returned 0
 */
void receiver_stop(receiver_t *receiver)
{
    atomic_store(&receiver->stop_requested, true);
    close(receiver->socket_fd);
}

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
int receiver_start(receiver_t *receiver, const receiver_config_t *config)
{
    memset(receiver, 0, sizeof *receiver);
    receiver->config = *config;

    receiver->socket_fd = open_receiving_socket(config->port);
    if (receiver->socket_fd < 0) {
        return -1;
    }
    return 0;
}
