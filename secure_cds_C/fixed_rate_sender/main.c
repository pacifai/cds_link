/*
 * main.c -- the secure link: runs as the sender or the receiver.
 *
 * Sender (--sender): reads a byte stream from standard input and hands it to
 * the sender thread (src/sender.c), which groups it into erasure-coded blocks,
 * seals one fixed-size UDP packet per tick and sends it.  When the stream is
 * empty the packets carry decoys, so a packet goes out at every tick.
 *
 *     standard input --> main --> stream --> sender thread --> UDP
 *                                             (one packet per tick, encrypted)
 *
 * Receiver (--receiver): authenticates, decrypts and reassembles the packets
 * (src/receiver.c) and writes the recovered byte stream to standard output.
 *
 *     UDP --> check --> open --> reorder window --> standard output
 *
 * Both ends derive their keys from a shared passphrase (--secret) and a role
 * (--role enclave|external); the role fixes which channel each sends and
 * receives.  The wire format is version 8, shared with ../compare_py.
 *
 * Build:  make           (production: no packet statistics)
 *         make DEBUG=1   (adds the statistics on standard error)
 * Run:    ./cdslink --receiver PORT --secret PHRASE --role enclave > output
 *         ./cdslink --sender DEST_IP DEST_PORT PPS [CPU] --secret PHRASE --role external < input
 * The passphrase is visible to other users in `ps`; this is a testing
 * convenience, matching the Python reference's --secret.
 * On Linux the sender's real-time priority and locked memory usually need
 * root, CAP_SYS_NICE and CAP_IPC_LOCK, or matching ulimits.  On macOS an
 * ordinary user can have both.
 */

#if defined(__linux__)
#define _GNU_SOURCE /* for sigaction() */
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
#include "platform.h"
#include "receiver.h"
#include "sender.h"
#include "session.h"
#include "util.h"

/* ------------------------------------------------------------------------ */
/* Option parsing                                                           */
/* ------------------------------------------------------------------------ */

/**
 * Finds "--name VALUE" in the arguments and removes the pair, so what is left
 * is the positional arguments.
 *
 * @param argc   count of `argv`; lowered by 2 if the option is found
 * @param argv   the arguments; the pair is removed in place
 * @param name   the option, e.g. "--secret"
 * @param value  receives the value if found
 * @return true if the option was present with a value
 */
static bool take_option(int *argc, char **argv, const char *name, const char **value)
{
    for (int i = 0; i < *argc; i++) {
        if (strcmp(argv[i], name) == 0 && i + 1 < *argc) {
            *value = argv[i + 1];
            for (int j = i; j + 2 < *argc; j++) {
                argv[j] = argv[j + 2];
            }
            *argc -= 2;
            return true;
        }
    }
    return false;
}

/**
 * Reads --secret and --role, required by both modes.
 *
 * @param argc        count of `argv`; lowered for each option removed
 * @param argv        the arguments; the options are removed in place
 * @param passphrase  receives the --secret value
 * @param role        receives the --role value
 * @return true if both were present and valid
 */
static bool take_secret_and_role(int *argc, char **argv, const char **passphrase, role_t *role)
{
    const char *role_text;
    if (!take_option(argc, argv, "--secret", passphrase)) {
        fprintf(stderr, "--secret PHRASE is required\n");
        return false;
    }
    if (!take_option(argc, argv, "--role", &role_text)) {
        fprintf(stderr, "--role enclave|external is required\n");
        return false;
    }
    if (strcmp(role_text, "enclave") == 0) {
        *role = ROLE_ENCLAVE;
    } else if (strcmp(role_text, "external") == 0) {
        *role = ROLE_EXTERNAL;
    } else {
        fprintf(stderr, "--role must be enclave or external\n");
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------ */
/* Sender: standard input to the stream                                     */
/* ------------------------------------------------------------------------ */

/* The sender holds the stream and a block (about 280 KB), so it is not on the stack. */
static sender_t sender;

/**
 * Prints the sender's totals on standard error.  Compiled in only with
 * DEBUG: packet statistics are a side channel, so a production build has none.
 *
 * @param stats  the totals, final after sender_stop()
 */
static void report_sender_stats(const sender_stats_t *stats)
{
#ifdef DEBUG
    fprintf(stderr, "sent %llu packets of %u bytes: %llu data, %llu dummy, %llu repair; %llu app bytes\n",
            (unsigned long long)stats->packets, sender.channel->packet_bytes,
            (unsigned long long)stats->data_symbols, (unsigned long long)stats->dummy_symbols,
            (unsigned long long)stats->repair_packets, (unsigned long long)stats->app_bytes);
    fprintf(stderr, "missed ticks %llu, late %llu, worst lateness %.3f ms, send errors %llu\n",
            (unsigned long long)stats->missed_ticks, (unsigned long long)stats->late_packets,
            (double)stats->worst_lateness_ns / 1e6, (unsigned long long)stats->send_errors);
#else
    (void)stats;
#endif
}

/**
 * Runs the sender: feeds stdin into the stream until end of input, then stops.
 *
 * @param program  program name, for the usage message
 * @param argc     count of `argv`
 * @param argv     "--sender", DEST_IP, DEST_PORT, PPS [, CPU], with --secret and --role removed
 * @return exit status: 0, 1 if the sender cannot start, 2 on bad arguments
 */
static int run_sender(const char *program, int argc, char **argv)
{
    sender_config_t config = {0};
    if (!take_secret_and_role(&argc, argv, &config.passphrase, &config.role)) {
        return 2;
    }
    if (argc != 4 && argc != 5) {
        fprintf(stderr, "usage: %s --sender DEST_IP DEST_PORT PPS [CPU] --secret PHRASE --role enclave|external < input\n",
                program);
        return 2;
    }

    config.destination_ip = argv[1];
    long port, rate, cpu;
    if (!parse_number(argv[2], 1, 65535, &port)) {
        fprintf(stderr, "DEST_PORT must be a number from 1 to 65535\n");
        return 2;
    }
    if (!parse_number(argv[3], PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX, &rate)) {
        fprintf(stderr, "PPS must be a number from %d to %d\n", PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX);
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

    /* Feed standard input into the stream, waiting when it is full. */
    uint8_t chunk[4096];
    size_t  n;
    while ((n = fread(chunk, 1, sizeof chunk, stdin)) > 0) {
        size_t off = 0;
        while (off < n) {
            off += stream_write(&sender.stream, chunk + off, n - off);
            if (off < n) {
                sleep_one_interval(&sender);   /* the stream is full: let the sender drain it */
            }
        }
    }

    /*
     * End of input.  Let the sender empty the stream, then run on for one
     * block plus the one tick of look-ahead, so the last bytes, which may sit
     * in a block that is still being sent, go out.
     */
    while (stream_count(&sender.stream) > 0) {
        sleep_one_interval(&sender);
    }
    for (unsigned i = 0; i < sender.channel->m + 2; i++) {
        sleep_one_interval(&sender);
    }
    sender_stop(&sender);

    report_sender_stats(&sender.stats);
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
    fprintf(stderr, "received %llu packets: %llu data, %llu dummy symbols; %llu app bytes\n",
            (unsigned long long)stats->packets, (unsigned long long)stats->data_symbols,
            (unsigned long long)stats->dummy_symbols, (unsigned long long)stats->delivered_bytes);
    fprintf(stderr, "blocks: %llu delivered, %llu recovered, %llu lost; %llu sessions\n",
            (unsigned long long)stats->delivered_blocks, (unsigned long long)stats->recovered_blocks,
            (unsigned long long)stats->lost_blocks, (unsigned long long)stats->sessions);
    fprintf(stderr, "dropped: %llu late, %llu repeated, %llu not ready\n",
            (unsigned long long)stats->late, (unsigned long long)stats->repeated,
            (unsigned long long)stats->not_ready);
    fprintf(stderr, "rejected: %llu wrong size, %llu bad version, %llu bad reserved, %llu did not authenticate\n",
            (unsigned long long)stats->wrong_size, (unsigned long long)stats->bad_version,
            (unsigned long long)stats->bad_reserved, (unsigned long long)stats->auth_failed);
#else
    (void)stats;
#endif
}

/**
 * Runs the receiver: writes the recovered stream to stdout until SIGINT or
 * SIGTERM, then stops.
 *
 * @param program  program name, for the usage message
 * @param argc     count of `argv`
 * @param argv     "--receiver", PORT, with --secret and --role removed
 * @return exit status: 0, 1 if the receiver cannot start or receiving fails,
 *         2 on bad arguments
 */
static int run_receiver(const char *program, int argc, char **argv)
{
    receiver_config_t config = {0};
    if (!take_secret_and_role(&argc, argv, &config.passphrase, &config.role)) {
        return 2;
    }
    if (argc != 2) {
        fprintf(stderr, "usage: %s --receiver PORT --secret PHRASE --role enclave|external > output\n", program);
        return 2;
    }
    long port;
    if (!parse_number(argv[1], 1, 65535, &port)) {
        fprintf(stderr, "PORT must be a number from 1 to 65535\n");
        return 2;
    }
    config.port = (uint16_t)port;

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
            "usage: %s --sender DEST_IP DEST_PORT PPS [CPU] --secret PHRASE --role enclave|external < input\n"
            "       %s --receiver PORT --secret PHRASE --role enclave|external > output\n",
            argv[0], argv[0]);
    return 2;
}
