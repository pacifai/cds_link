/*
 * main.c -- the fixed-rate link: runs as the sender or as the receiver.
 *
 * Sender (--sender): reads lines from standard input and enqueues each as
 * one item.  The sender thread (src/sender.c) dequeues one item per tick and
 * sends it as one fixed-size UDP packet, never fragmented.  When nothing is
 * queued, the FIFO supplies a dummy (all zeros), so a packet goes out at
 * every tick regardless.  The program ends at end of input, once every
 * queued line has been sent.
 *
 *     standard input --> main --> FIFO --> sender thread --> UDP
 *                                           (one packet per tick,
 *                                            on its own CPU core)
 *
 * Receiver (--receiver): receives and decodes the packets (src/receiver.c),
 * writing the payload of each data packet to standard output as one line.
 * Ctrl-C stops it; built with DEBUG, it also prints the statistics on
 * standard error.
 *
 *     UDP --> receive --> decode --> check the counter --> standard output
 *
 * The packet layout, shared by both, is in src/packet.c.
 *
 * Build:  cc -std=c11 -O2 -Wall -Wextra -pthread -Iinclude \
 *            main.c src/sender.c src/receiver.c src/packet.c src/fifo.c \
 *            src/platform/sender_linux.c src/platform/sender_mac.c -o cdslink
 *         (or: make)
 *         Add -DDEBUG (or: make DEBUG=1) to compile in the packet statistics
 *         printed on standard error.  A production build has none: output
 *         that depends on the traffic is a side channel (see README.md).
 * Run:    ./cdslink --receiver PORT > output.txt
 *         ./cdslink --sender DEST_IP DEST_PORT PACKETS_PER_SECOND [CPU] < input.txt
 *         ./cdslink --sender 127.0.0.1 5000 1000 < input.txt    (CPU chosen automatically)
 *         ./cdslink --sender 127.0.0.1 5000 1000 3 < input.txt  (sender on CPU 3; Linux only)
 * On Linux, the sender's real-time priority and locked memory usually need
 * root, or CAP_SYS_NICE and CAP_IPC_LOCK, or matching "ulimit -r" and
 * "ulimit -l" limits.  On macOS an ordinary user can have both.
 */

#if defined(__linux__)
#define _GNU_SOURCE /* for getline() and sigaction() */
#endif

#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "constants.h"
#include "fifo.h"
#include "platform.h"
#include "receiver.h"
#include "sender.h"
#include "util.h"

/* ------------------------------------------------------------------------ */
/* Sender: standard input to the FIFO                                       */
/* ------------------------------------------------------------------------ */

/* The sender holds the whole FIFO (about 260 KB), so it is not put on the stack. */
static sender_t sender;

/**
 * Enqueues one line, waiting while the FIFO is full.
 *
 * @param line    the bytes, without newline
 * @param length  bytes in `line`
 * @return true once queued; false if longer than PAYLOAD_BYTES
 */
static bool enqueue_line(const char *line, size_t length)
{
    for (;;) {
        switch (fifo_enqueue(&sender.fifo, (const uint8_t *)line, length)) {
        case FIFO_ENQUEUED: return true;
        case DATA_TOO_LONG: return false;
        case FIFO_FULL:     sleep_one_interval(&sender); break;
        }
    }
}

/**
 * Reports an input line that was skipped for being too long.  Compiled in
 * only with DEBUG: a production build prints nothing that depends on the data.
 *
 * @param line_number  the line, counting from 1
 */
static void report_line_skipped(unsigned long line_number)
{
#ifdef DEBUG
    fprintf(stderr, "line %lu skipped: longer than %d bytes\n", line_number, PAYLOAD_BYTES);
#else
    (void)line_number; // mention the parameter to avoid a compilation warning
#endif
}

/**
 * Prints the sender's totals on standard error.  Compiled in only with
 * DEBUG: packet statistics are a side channel, so a production build has none.
 *
 * @param stats           the totals, final after sender_stop()
 * @param lines_too_long  input lines skipped for being longer than PAYLOAD_BYTES
 */
static void report_sender_stats(const sender_stats_t *stats, unsigned long lines_too_long)
{
#ifdef DEBUG
    fprintf(stderr, "sent %llu packets of %d bytes: %llu data, %llu dummy\n",
            (unsigned long long)stats->packets, PACKET_BYTES,
            (unsigned long long)stats->data_packets, (unsigned long long)stats->dummy_packets);
    fprintf(stderr, "missed ticks %llu, late %llu, worst lateness %.3f ms, send errors %llu, lines too long %lu\n",
            (unsigned long long)stats->missed_ticks,
            (unsigned long long)stats->late_packets, (double)stats->worst_lateness_ns / 1e6,
            (unsigned long long)stats->send_errors, lines_too_long);
#else
    (void)stats;          // mention the parameters to avoid a compilation warning
    (void)lines_too_long;
#endif
}

/**
 * Runs the sender: enqueues stdin lines until end of input, then stops.
 *
 * @param program  program name, for the usage message
 * @param argc     count of `argv`
 * @param argv     "--sender", DEST_IP, DEST_PORT, PACKETS_PER_SECOND [, CPU]
 * @return exit status: 0, 1 if the sender cannot start, 2 on bad arguments
 */
static int run_sender(const char *program, int argc, char **argv)
{
    if (argc != 4 && argc != 5) {
        fprintf(stderr, "usage: %s --sender DEST_IP DEST_PORT PACKETS_PER_SECOND [CPU] < input\n", program);
        return 2;
    }

    sender_config_t config = { .destination_ip = argv[1] };
    long port, rate, cpu;
    if (!parse_number(argv[2], 1, 65535, &port)) {
        fprintf(stderr, "DEST_PORT must be a number from 1 to 65535\n");
        return 2;
    }
    if (!parse_number(argv[3], PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX, &rate)) {
        fprintf(stderr, "PACKETS_PER_SECOND must be a number from %d to %d\n",
                PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX);
        return 2;
    }
    if (argc == 5) {
        if (!parse_number(argv[4], 0, INT32_MAX, &cpu) || !cpu_is_usable(cpu)) {
            fprintf(stderr, "CPU must be one this process may use (%s)\n", no_separate_core_reason);
            return 2;
        }
    } else {
        cpu = choose_cpu();
    }
    config.destination_port   = (uint16_t)port;
    config.packets_per_second = rate;
    config.cpu                = (int)cpu;

    if (sender_start(&sender, &config) != 0) {
        return 1;
    }

    /* Each input line, without its newline, becomes one item. */
    char         *line = NULL;
    size_t        line_capacity = 0;
    ssize_t       line_length;
    unsigned long line_number = 0, lines_too_long = 0;

    while ((line_length = getline(&line, &line_capacity, stdin)) != -1) {
        line_number++;
        if (line_length > 0 && line[line_length - 1] == '\n') {
            line_length--;
        }
        if (!enqueue_line(line, (size_t)line_length)) {
            lines_too_long++;
            report_line_skipped(line_number);
        }
    }
    free(line);

    /*
     * End of input.  Let the sender empty the FIFO and send the last item:
     * once the FIFO is empty the last item is prepared for the next tick,
     * so two more intervals see it sent.
     */
    while (fifo_count(&sender.fifo) > 0) {
        sleep_one_interval(&sender);
    }
    sleep_one_interval(&sender);
    sleep_one_interval(&sender);
    sender_stop(&sender);

    report_sender_stats(&sender.stats, lines_too_long);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Receiver: UDP to standard output                                         */
/* ------------------------------------------------------------------------ */

/* File scope, like `sender`, so the signal handler below can reach it. */
static receiver_t receiver;

/* The handler writes an atomic_bool; that is only signal-safe if it is lock-free. */
_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2, "atomic_bool must be lock-free to be set from a signal handler");

/**
 * Signal handler: asks receiver_run() to return.
 *
 * @param signal_number  ignored
 */
static void request_receiver_stop(int signal_number)
{
    (void)signal_number;
    atomic_store(&receiver.stop_requested, true);
}

/**
 * Prints the receiver's totals on standard error.  Compiled in only with
 * DEBUG: packet statistics are a side channel, so a production build has none.
 *
 * @param stats  the totals, final after receiver_stop()
 */
static void report_receiver_stats(const receiver_stats_t *stats)
{
#ifdef DEBUG
    fprintf(stderr, "received %llu packets: %llu data, %llu dummy\n",
            (unsigned long long)stats->packets,
            (unsigned long long)stats->data_packets, (unsigned long long)stats->dummy_packets);
    fprintf(stderr, "lost %llu, late or repeated %llu\n",
            (unsigned long long)stats->lost_packets, (unsigned long long)stats->late_packets);
    fprintf(stderr, "rejected: %llu wrong size, %llu unknown kind, %llu length out of range\n",
            (unsigned long long)stats->wrong_size, (unsigned long long)stats->unknown_kind,
            (unsigned long long)stats->length_out_of_range);
#else
    (void)stats; // mention the parameter to avoid a compilation warning
#endif
}

/**
 * Runs the receiver: writes received lines to stdout until SIGINT or SIGTERM,
 * then stops.
 *
 * @param program  program name, for the usage message
 * @param argc     count of `argv`
 * @param argv     "--receiver", PORT
 * @return exit status: 0, 1 if the receiver cannot start or receiving fails,
 *         2 on bad arguments
 */
static int run_receiver(const char *program, int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s --receiver PORT > output\n", program);
        return 2;
    }
    long port;
    if (!parse_number(argv[1], 1, 65535, &port)) {
        fprintf(stderr, "PORT must be a number from 1 to 65535\n");
        return 2;
    }
    receiver_config_t config = { .port = (uint16_t)port };

    if (receiver_start(&receiver, &config) != 0) {
        return 1;
    }

    /* Ctrl-C and "kill" end receiver_run().  No SA_RESTART, so a waiting recv() returns at once. */
    struct sigaction on_stop = {0};
    on_stop.sa_handler = request_receiver_stop;
    sigaction(SIGINT, &on_stop, NULL);
    sigaction(SIGTERM, &on_stop, NULL);

    int status = receiver_run(&receiver);
    receiver_stop(&receiver);

    report_receiver_stats(&receiver.stats);
    return status;
}

/* ------------------------------------------------------------------------ */
/* Mode selection                                                           */
/* ------------------------------------------------------------------------ */

/**
 * Runs as the sender or the receiver, chosen by the first argument.
 *
 * @param argc  argument count
 * @param argv  program name, "--sender" or "--receiver", then that mode's arguments
 * @return exit status: 0, 1 on a runtime failure, 2 on bad arguments
 */
int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--sender") == 0) {
        return run_sender(argv[0], argc - 1, argv + 1);
    }
    if (argc >= 2 && strcmp(argv[1], "--receiver") == 0) {
        return run_receiver(argv[0], argc - 1, argv + 1);
    }
    fprintf(stderr,
            "usage: %s --sender DEST_IP DEST_PORT PACKETS_PER_SECOND [CPU] < input\n"
            "       %s --receiver PORT > output\n",
            argv[0], argv[0]);
    return 2;
}
