/*
 * receiver.c -- receives the packets sender.c produces, and decodes them.
 *
 * The payload of each data packet is written to standard output as one line.
 * Dummies are counted and discarded.  Packets that are the wrong size, or
 * whose fields are out of range, are rejected.  Gaps in the packet counter
 * are counted as lost packets.  Ctrl-C stops the program and prints the
 * statistics on standard error.
 *
 *     UDP --> receive --> decode --> check the counter --> standard output
 *
 * Build:  cc -std=c11 -O2 -Wall -Wextra receiver.c -o receiver
 * Run:    ./receiver PORT > output.txt
 */

#define _POSIX_C_SOURCE 200809L /* for sigaction() */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "constants.h"

/* ------------------------------------------------------------------------ */
/* Packet decoder                                                           */
/* ------------------------------------------------------------------------ */

static uint16_t read_u16_big_endian(const uint8_t *source)
{
    return (uint16_t)((source[0] << 8) | source[1]);
}

static uint64_t read_u64_big_endian(const uint8_t *source)
{
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        value = (value << 8) | source[i];
    }
    return value;
}

/* The fields of one packet.  `payload` points into the buffer that was decoded. */
typedef struct {
    uint64_t       counter;
    uint8_t        kind;       /* KIND_DATA or KIND_DUMMY           */
    uint16_t       length;     /* payload bytes that are real data  */
    const uint8_t *payload;
} packet_t;

typedef enum {
    DECODED,
    WRONG_SIZE,           /* not exactly PACKET_BYTES long              */
    UNKNOWN_KIND,         /* kind is neither KIND_DATA nor KIND_DUMMY   */
    LENGTH_OUT_OF_RANGE   /* length is more than PAYLOAD_BYTES          */
} decode_result_t;

/*
 * Decodes `size` received bytes (see constants.h, section 2, for the layout).
 * Every field is checked before use; `*packet` is valid only on DECODED.
 */
static decode_result_t decode_packet(const uint8_t *bytes, size_t size, packet_t *packet)
{
    if (size != PACKET_BYTES) {
        return WRONG_SIZE;
    }

    packet->counter = read_u64_big_endian(bytes + OFFSET_COUNTER);
    packet->kind    = bytes[OFFSET_KIND];
    packet->length  = read_u16_big_endian(bytes + OFFSET_LENGTH);
    packet->payload = bytes + OFFSET_PAYLOAD;

    /*
     * DECRYPTION GOES HERE, before the checks below: once the sender
     * encrypts, kind and length are unreadable until the packet has been
     * authenticated and decrypted.
     */

    if (packet->kind != KIND_DATA && packet->kind != KIND_DUMMY) {
        return UNKNOWN_KIND;
    }
    if (packet->length > PAYLOAD_BYTES) {
        return LENGTH_OUT_OF_RANGE;
    }
    return DECODED;
}

/* ------------------------------------------------------------------------ */
/* Socket                                                                   */
/* ------------------------------------------------------------------------ */

/*
 * Opens a UDP socket that receives on `port`, on every network interface.
 * Returns the socket, or -1 after printing the reason.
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
/* Main loop                                                                */
/* ------------------------------------------------------------------------ */

static volatile sig_atomic_t stop_requested = 0;

static void request_stop(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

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

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s PORT > output\n", argv[0]);
        return 2;
    }
    long port = strtol(argv[1], NULL, 10);
    if (port < 1 || port > 65535) {
        fprintf(stderr, "PORT must be between 1 and 65535\n");
        return 2;
    }

    int fd = open_receiving_socket((uint16_t)port);
    if (fd < 0) {
        return 1;
    }

    /* Ctrl-C and "kill" end the loop below.  No SA_RESTART, so a waiting recv() returns at once. */
    struct sigaction on_stop = {0};
    on_stop.sa_handler = request_stop;
    sigaction(SIGINT, &on_stop, NULL);
    sigaction(SIGTERM, &on_stop, NULL);

    receiver_stats_t stats = {0};
    uint8_t  bytes[RECEIVE_BYTES_MAX];
    uint64_t expected_counter = 0;
    bool     first_packet = true;

    while (!stop_requested) {
        ssize_t size = recv(fd, bytes, sizeof bytes, 0);
        if (size < 0) {
            if (errno == EINTR) {
                continue;   /* a signal: the loop condition decides */
            }
            perror("recv");
            break;
        }

        packet_t packet;
        switch (decode_packet(bytes, (size_t)size, &packet)) {
        case DECODED:             break;
        case WRONG_SIZE:          stats.wrong_size++;          continue;
        case UNKNOWN_KIND:        stats.unknown_kind++;        continue;
        case LENGTH_OUT_OF_RANGE: stats.length_out_of_range++; continue;
        }
        stats.packets++;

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
            stats.late_packets++;
            continue;
        }
        stats.lost_packets += packet.counter - expected_counter;
        expected_counter = packet.counter + 1;

        if (packet.kind == KIND_DUMMY) {
            stats.dummy_packets++;
            continue;
        }

        /* Data: one line of output per packet, flushed so it appears at once. */
        stats.data_packets++;
        fwrite(packet.payload, 1, packet.length, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }
    close(fd);

    fprintf(stderr, "received %llu packets: %llu data, %llu dummy\n",
            (unsigned long long)stats.packets,
            (unsigned long long)stats.data_packets, (unsigned long long)stats.dummy_packets);
    fprintf(stderr, "lost %llu, late or repeated %llu\n",
            (unsigned long long)stats.lost_packets, (unsigned long long)stats.late_packets);
    fprintf(stderr, "rejected: %llu wrong size, %llu unknown kind, %llu length out of range\n",
            (unsigned long long)stats.wrong_size, (unsigned long long)stats.unknown_kind,
            (unsigned long long)stats.length_out_of_range);
    return 0;
}
