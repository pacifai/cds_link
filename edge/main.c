/*
 * main.c -- the secure link: one end of it, as one program.
 *
 * Each end sends one channel and receives the other (PROTOCOL-edge.md section 4):
 * the enclave sends the backward channel and receives the forward one, the
 * external the reverse.  Bytes on standard input go out on the channel this
 * role sends; bytes recovered from the channel it receives come out on
 * standard output.  When standard input is empty the packets carry decoys,
 * so a packet goes out at every tick regardless.
 *
 *     standard input --> feeder --> stream --> transmit thread --> UDP
 *     UDP --> receive thread --> standard output
 *     engine (this thread): era keys, key objects, the persisted counters
 *
 * Build:  make           (production: no packet statistics)
 *         make DEBUG=1   (adds the statistics on standard error)
 * Run:    ./cdslink --role enclave|external --key-file F --psk-share-file F
 *                   --listen PORT --dest IP:PORT --pps N
 *                   [--mode pq] [--cpu N] [--counter-file F] [--high-water-file F]
 *                   [--peer-pps N] [--exit-after-eof] < input > output
 *
 * Options ("pps" is packets per second):
 *   [REQUIRED]  the program will not start without it.
 *   [DEPLOY]    optional to the program, but always give it in deployment.
 *   [OPTIONAL]  has a sensible default.
 *   [TESTING]   never use in deployment.
 *
 *   --role             [REQUIRED] enclave or external.  The enclave sends the
 *                      backward channel (256-byte packets) and receives the
 *                      forward one (1024-byte); the external the reverse.
 *   --key-file, --psk-share-file
 *                      [REQUIRED, or --secret] this end's identity key and PSK
 *                      share, from `../ref_python/secure_link.py --keygen DIR`.
 *   --listen           [REQUIRED] local UDP port to receive on.
 *   --dest             [REQUIRED] IP:PORT of the other end.
 *   --pps              [REQUIRED] this end's send rate, fixed (decoys fill the
 *                      gaps).  Presets: 2000 forward, 500 backward.
 *   --peer-pps         [OPTIONAL] the other end's --pps; must match it, or the
 *                      ends change keys at different packets.  Default: the
 *                      received channel's preset.
 *   --counter-file     [DEPLOY] persists this end's packet counter (5.1).
 *                      Without it, replay protection is lost on a restart.
 *   --high-water-file  [DEPLOY] persists the highest counter accepted from the
 *                      peer.  Without it, after a restart a replayed packet of
 *                      the peer's earlier run locks the real peer out.
 *   --mode             [OPTIONAL] pq (quantum-safe), the default.  classical is
 *                      deprecated, refused unless built with CLASSICAL_MODE.
 *   --cpu              [OPTIONAL, Linux only] core to pin the transmit thread
 *                      to.  Default: the highest-numbered usable core.
 *   --exit-after-eof   [OPTIONAL] exit once standard input is sent, instead of
 *                      sending decoys until a signal.
 *   --secret           [TESTING] derives every key from one phrase, which can
 *                      be guessed offline and shows briefly in `ps`.
 *   --insecure-k0-data [TESTING] sends data under K0 before any era key exists,
 *                      readable by anyone with the static keys.
 *
 * On Linux the transmit thread's real-time priority and locked memory
 * usually need root, CAP_SYS_NICE and CAP_IPC_LOCK, or matching ulimits.  On
 * macOS an ordinary user can have both.
 */

#if defined(__linux__)
#define _GNU_SOURCE /* for sigaction() */
#endif

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif
#include <sys/resource.h>
#include <unistd.h>

#include "bytes.h"     /* byte-order, rotation and constant-time helpers */
#include "constants.h" /* every tunable number and channel preset of the link */
#include "peer.h"      /* one end of the link: transmit/receive threads and engine */
#include "platform.h"  /* OS-specific sender support (Linux / macOS) */
#include "session.h"   /* long-term identities and per-run key derivation */
#include "util.h"      /* command-line number parsing */

/* The peer holds the stream, blocks and key tables (about a megabyte), so it is not on the stack. */
static peer_t peer;

/* A private copy of --secret, wiped once the keys are derived (testing mode only). */
static char passphrase[512];

/* The handler writes an atomic_bool; that is only signal-safe if it is lock-free. */
_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2, "atomic_bool must be lock-free to be set from a signal handler");

/** Signal handler: asks peer_run() to return. */
static void request_stop(int signal_number)
{
    (void)signal_number;
    atomic_store(&peer.stop_requested, true);
}

/* ------------------------------------------------------------------------ */
/* Option parsing                                                           */
/* ------------------------------------------------------------------------ */

static void usage(const char *program)
{
    fprintf(stderr,
            "usage: %s --role enclave|external (--key-file F --psk-share-file F | --secret PHRASE)\n"
            "          --listen PORT --dest IP:PORT --pps N\n"
            "          [--mode pq] [--cpu N] [--counter-file F] [--high-water-file F] [--exit-after-eof]\n"
            "          [--peer-pps N] [--insecure-k0-data] < input > output\n",
            program);
}

/** Removes `count` arguments starting at argv[at]. */
static void remove_arguments(int *argc, char **argv, int at, int count)
{
    for (int j = at; j + count < *argc; j++) {
        argv[j] = argv[j + count];
    }
    *argc -= count;
}

/**
 * Finds "--name VALUE" in the arguments and removes the pair.
 *
 * @return true if the option was present with a value
 */
static bool take_option(int *argc, char **argv, const char *name, const char **value)
{
    for (int i = 1; i < *argc; i++) {
        if (strcmp(argv[i], name) == 0 && i + 1 < *argc) {
            *value = argv[i + 1];
            remove_arguments(argc, argv, i, 2);
            return true;
        }
    }
    return false;
}

/** Finds "--name" alone and removes it. */
static bool take_flag(int *argc, char **argv, const char *name)
{
    for (int i = 1; i < *argc; i++) {
        if (strcmp(argv[i], name) == 0) {
            remove_arguments(argc, argv, i, 1);
            return true;
        }
    }
    return false;
}

/**
 * Reads the command line into a peer configuration.
 *
 * @return true if every required option was present and valid
 */
static bool parse_arguments(int argc, char **argv, peer_config_t *config, bool *exit_after_eof)
{
    const char *text;
    long        number;

    memset(config, 0, sizeof *config);
    config->cpu  = -1;
    config->mode = MODE_PQ;                      /* the quantum-safe exchange: the default, and the only mode to deploy */
    *exit_after_eof = take_flag(&argc, argv, "--exit-after-eof");
    config->insecure_k0_data = take_flag(&argc, argv, "--insecure-k0-data");

    if (!take_option(&argc, argv, "--role", &text)) {
        fprintf(stderr, "--role enclave|external is required\n");
        return false;
    }
    if (strcmp(text, "enclave") == 0) {
        config->role = ROLE_ENCLAVE;
    } else if (strcmp(text, "external") == 0) {
        config->role = ROLE_EXTERNAL;
    } else {
        fprintf(stderr, "--role must be enclave or external\n");
        return false;
    }
    bool have_key_file = take_option(&argc, argv, "--key-file", &config->key_file);
    bool have_share    = take_option(&argc, argv, "--psk-share-file", &config->psk_share_file);
    bool have_secret   = take_option(&argc, argv, "--secret", &config->passphrase);
    if (have_key_file != have_share || have_key_file == have_secret) {
        fprintf(stderr, "give either --key-file F and --psk-share-file F, or (testing only) --secret PHRASE\n");
        return false;
    }
    if (have_secret) {
        /* Keep a private copy and blank the argument, so the phrase is not left in ps for the whole run. */
        size_t n = strlen(config->passphrase);
        if (n >= sizeof passphrase) {
            fprintf(stderr, "--secret is longer than %zu bytes\n", sizeof passphrase - 1);
            return false;
        }
        memcpy(passphrase, config->passphrase, n + 1);
        secure_zero((char *)config->passphrase, n);
        config->passphrase = passphrase;
    }
    if (!take_option(&argc, argv, "--listen", &text) || !parse_number(text, 1, 65535, &number)) {
        fprintf(stderr, "--listen PORT is required, a number from 1 to 65535\n");
        return false;
    }
    config->listen_port = (uint16_t)number;
    if (!take_option(&argc, argv, "--dest", &text)) {
        fprintf(stderr, "--dest IP:PORT is required\n");
        return false;
    }
    static char destination[64];
    const char *colon = strrchr(text, ':');
    if (colon == NULL || colon == text || (size_t)(colon - text) >= sizeof destination ||
        !parse_number(colon + 1, 1, 65535, &number)) {
        fprintf(stderr, "--dest must be IP:PORT with a port from 1 to 65535\n");
        return false;
    }
    memcpy(destination, text, (size_t)(colon - text));
    destination[colon - text]  = '\0';
    config->destination_ip     = destination;
    config->destination_port   = (uint16_t)number;
    if (!take_option(&argc, argv, "--pps", &text) ||
        !parse_number(text, PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX, &number)) {
        fprintf(stderr, "--pps N is required, a number from %d to %d\n", PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX);
        return false;
    }
    config->packets_per_second = number;
    if (take_option(&argc, argv, "--peer-pps", &text)) {
        if (!parse_number(text, PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX, &number)) {
            fprintf(stderr, "--peer-pps N must be a number from %d to %d\n", PACKETS_PER_SECOND_MIN,
                    PACKETS_PER_SECOND_MAX);
            return false;
        }
        config->peer_packets_per_second = number;   /* else the preset of the channel the peer sends */
    }
    if (take_option(&argc, argv, "--mode", &text)) {
        if (strcmp(text, "pq") == 0) {
            config->mode = MODE_PQ;
        } else if (strcmp(text, "classical") == 0) {
            /* Deprecated, and off unless this build switched it on (constants.h section 8). */
            if (!CLASSICAL_MODE) {
                fprintf(stderr, "--mode classical is deprecated and switched off in this build: use --mode pq "
                                "(CLASSICAL_MODE, constants.h section 8)\n");
                return false;
            }
            config->mode = MODE_CLASSICAL;
        } else {
            fputs(CLASSICAL_MODE ? "--mode must be pq, or classical (deprecated)\n" : "--mode must be pq\n", stderr);
            return false;
        }
    }
    if (take_option(&argc, argv, "--cpu", &text)) {
        if (!parse_number(text, 0, INT32_MAX, &number) || !cpu_is_usable(number)) {
            fprintf(stderr, "--cpu must name a core this process may use (%s)\n", no_separate_core_reason);
            return false;
        }
        config->cpu = (int)number;
    } else {
        config->cpu = choose_cpu();
    }
    take_option(&argc, argv, "--counter-file", &config->counter_file);
    take_option(&argc, argv, "--high-water-file", &config->high_water_file);
    if (argc != 1) {
        fprintf(stderr, "unexpected argument: %s\n", argv[1]);
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------ */
/* Standard input to the stream                                             */
/* ------------------------------------------------------------------------ */

static atomic_bool input_ended;

/**
 * Feeds standard input into the stream, waiting when it is full, until end of
 * input or a stop.  Standard input is polled with a timeout rather than read
 * blindly, so a stop is seen within FEEDER_POLL_MS even when no input comes
 * (a terminal or an idle pipe) and the thread can always be joined.
 */
static void *feeder_thread(void *arg)
{
    (void)arg;
    enum { FEEDER_POLL_MS = 100 };
    uint8_t chunk[4096];
    while (!atomic_load(&peer.stop_requested)) {
        struct pollfd in = {.fd = STDIN_FILENO, .events = POLLIN};
        int ready = poll(&in, 1, FEEDER_POLL_MS);
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready == 0) {
            continue;                                  /* nothing yet: check the stop flag again */
        }
        ssize_t n = ready > 0 ? read(STDIN_FILENO, chunk, sizeof chunk) : -1;
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;                                     /* end of input, or an error */
        }
        size_t off = 0;
        while (off < (size_t)n && !atomic_load(&peer.stop_requested)) {
            off += stream_write(&peer.sender.stream, chunk + off, (size_t)n - off);
            if (off < (size_t)n) {
                peer_sleep_interval(&peer);   /* the stream is full: let the transmit thread drain it */
            }
        }
    }
    secure_zero(chunk, sizeof chunk);
    atomic_store(&input_ended, true);
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* Statistics                                                               */
/* ------------------------------------------------------------------------ */

/**
 * Prints the totals on standard error.  Compiled in only with DEBUG: packet
 * statistics are a side channel, so a production build has none.
 */
static void report_stats(void)
{
#ifdef DEBUG
    const sender_stats_t   *tx = &peer.sender.stats;
    const receiver_stats_t *rx = &peer.receiver.stats;
    const peer_stats_t     *en = &peer.stats;
    fprintf(stderr, "sent %llu packets of %u bytes: %llu data, %llu decoy, %llu key, %llu repair; %llu app bytes; "
                    "%llu eras (%llu with a late snapshot)\n",
            (unsigned long long)tx->packets, peer.send_channel->packet_bytes, (unsigned long long)tx->data_symbols,
            (unsigned long long)tx->dummy_symbols, (unsigned long long)tx->key_symbols,
            (unsigned long long)tx->repair_packets, (unsigned long long)tx->app_bytes, (unsigned long long)tx->eras,
            (unsigned long long)tx->snapshot_late);
    fprintf(stderr, "  missed ticks %llu, late %llu, worst lateness %.3f ms, send errors %llu, unreserved ticks %llu\n",
            (unsigned long long)tx->missed_ticks, (unsigned long long)tx->late_packets,
            (double)tx->worst_lateness_ns / 1e6, (unsigned long long)tx->send_errors,
            (unsigned long long)tx->unreserved_ticks);
    fprintf(stderr, "received %llu packets: %llu data, %llu decoy, %llu key symbols; %llu app bytes; "
                    "%llu under K0, %llu under era keys\n",
            (unsigned long long)rx->packets, (unsigned long long)rx->data_symbols,
            (unsigned long long)rx->dummy_symbols, (unsigned long long)rx->key_symbols,
            (unsigned long long)rx->delivered_bytes, (unsigned long long)rx->bootstrap_packets,
            (unsigned long long)rx->era_packets);
    fprintf(stderr, "  blocks: %llu delivered, %llu recovered, %llu lost; %llu runs, %llu rejoins, "
                    "%llu key objects, %llu eras keyed (%llu retired), %llu stall alarms (%llu for silence)\n",
            (unsigned long long)rx->delivered_blocks, (unsigned long long)rx->recovered_blocks,
            (unsigned long long)rx->lost_blocks, (unsigned long long)rx->runs, (unsigned long long)rx->rejoin,
            (unsigned long long)rx->key_objects, (unsigned long long)rx->eras_keyed,
            (unsigned long long)rx->era_keys_retired, (unsigned long long)rx->stall_alarms,
            (unsigned long long)rx->silence_alarms);
    fprintf(stderr, "  dropped: %llu late, %llu repeated, %llu not ready, %llu old run, %llu untried, "
                    "%llu own run, %llu data symbols under K0 or in a key row, %llu key objects the engine's "
                    "full mailbox refused (completed again later)\n",
            (unsigned long long)rx->late, (unsigned long long)rx->repeated, (unsigned long long)rx->not_ready,
            (unsigned long long)rx->old_run, (unsigned long long)rx->untried, (unsigned long long)rx->own_run,
            (unsigned long long)rx->k0_data_dropped, (unsigned long long)rx->key_objects_dropped);
    fprintf(stderr, "  rejected: %llu wrong size, %llu bad version, %llu bad reserved, %llu did not authenticate\n",
            (unsigned long long)rx->wrong_size, (unsigned long long)rx->bad_version,
            (unsigned long long)rx->bad_reserved, (unsigned long long)rx->auth_failed);
    fprintf(stderr, "engine: %llu eras prepared (%llu retried after a key-generation failure, %llu after a "
                    "randomness failure), %llu key objects, %llu keys delivered (%llu dropped), "
                    "%llu counter reservations, %llu high-water writes, %llu file errors\n",
            (unsigned long long)en->eras_prepared, (unsigned long long)en->prepare_failed,
            (unsigned long long)en->random_failures, (unsigned long long)en->objects,
            (unsigned long long)en->keys_delivered, (unsigned long long)en->keys_dropped,
            (unsigned long long)en->counter_reservations, (unsigned long long)en->high_water_writes,
            (unsigned long long)en->file_errors);
    fprintf(stderr, "  exchange: %llu peer EKs (%llu dropped as stale), %llu peer CTs (%llu for a key not held, "
                    "%llu rejected), %llu own eras keyed\n",
            (unsigned long long)en->peer_eks, (unsigned long long)en->stale_peer_eks,
            (unsigned long long)en->peer_cts, (unsigned long long)en->cts_unknown_key,
            (unsigned long long)en->cts_rejected, (unsigned long long)en->own_eras_keyed);
#endif
}

/* ------------------------------------------------------------------------ */
/* Main                                                                     */
/* ------------------------------------------------------------------------ */

/**
 * @return exit status: 0; 1 if the peer cannot start or receiving failed; 2 on bad arguments
 */
int main(int argc, char **argv)
{
    peer_config_t config;
    bool          exit_after_eof;
    if (!parse_arguments(argc, argv, &config, &exit_after_eof)) {
        usage(argv[0]);
        return 2;
    }
    /* A reader of standard output that goes away must not kill the process, which would skip peer_stop
     * (the final high-water mark, the keys wiped): the write fails with EPIPE instead, and the receiver
     * ends the run. */
    signal(SIGPIPE, SIG_IGN);
    /* The process holds the PSK and the identity keys: no core file, and (Linux) no ptrace or
     * /proc/PID/mem by other processes of this user. */
    setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
#if defined(__linux__)
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
    /* Ctrl-C, "kill", a closed terminal or SSH session (SIGHUP) and Ctrl-\ end the run through peer_stop,
     * which writes the last high-water mark and wipes the keys.  They are blocked while peer_start runs:
     * its threads inherit the mask, so the signals reach only this thread, and one sent during start-up
     * waits until the handler is in place, instead of killing the process or being cleared by
     * peer_start.  No SA_RESTART, so a waiting read returns at once. */
    static const int stop_signals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
    sigset_t         stops;
    sigemptyset(&stops);
    for (size_t i = 0; i < sizeof stop_signals / sizeof stop_signals[0]; i++) {
        sigaddset(&stops, stop_signals[i]);
    }
    pthread_sigmask(SIG_BLOCK, &stops, NULL);
    int started = peer_start(&peer, &config);
    secure_zero(passphrase, sizeof passphrase);      /* the keys are derived: the phrase is no longer needed */
    if (started != 0) {
        return 1;
    }
    struct sigaction on_stop = {0};
    on_stop.sa_handler = request_stop;
    for (size_t i = 0; i < sizeof stop_signals / sizeof stop_signals[0]; i++) {
        sigaction(stop_signals[i], &on_stop, NULL);
    }

    pthread_t feeder;
    if (pthread_create(&feeder, NULL, feeder_thread, NULL) != 0) {
        perror("cannot start the input thread");
        peer_stop(&peer);
        return 1;
    }
    pthread_sigmask(SIG_UNBLOCK, &stops, NULL);      /* the input thread too has the signals blocked */

    /* The engine, until a stop is requested; with --exit-after-eof, until the input has all been sent. */
    while (!atomic_load(&peer.stop_requested)) {
        peer_step(&peer);
        if (atomic_load(&peer.receive_thread_done)) {
            fprintf(stderr, "the receive thread stopped (status %d); ending the run\n", peer.receive_status);
            break;
        }
        if (exit_after_eof && atomic_load(&input_ended) && stream_count(&peer.sender.stream) == 0) {
            break;
        }
        sleep_until(now_ns() + ENGINE_STEP_NS);
    }
    if (exit_after_eof && !atomic_load(&peer.stop_requested)) {
        /* Let the last bytes, which may sit in a block still being sent, go out; keep the engine running meanwhile. */
        int64_t until = now_ns() + (int64_t)(peer.send_channel->m + 2) * whole_interval_ns(&peer.sender);
        while (now_ns() < until && !atomic_load(&peer.stop_requested)) {
            peer_step(&peer);
            sleep_until(now_ns() + ENGINE_STEP_NS);
        }
    }
    atomic_store(&peer.stop_requested, true);
    pthread_join(feeder, NULL);
    peer_stop(&peer);
    fflush(stdout);
    report_stats();
    return peer.receive_status;
}
