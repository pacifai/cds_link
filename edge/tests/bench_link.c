/*
 * bench_link.c -- processor time per packet on the link's own paths: the C
 * counterpart of `ref_python/link_tests.py bench`, printed as the
 * processing-cost tables of Overview.pptx (Table 1 classical, Table 3
 * quantum-safe).
 *
 * Both ends are built in this process from the program's sources, with no
 * sockets and no threads (link_sim.h, shared with the threat suite).  For each
 * direction the link first runs until both directions are under era keys;
 * then, as in the Python, it times
 *   - sending: the transmit thread's work per tick, count_sent_symbol() and
 *     prepare() (error-correction coding and sealing of the next packet; the
 *     send() system call is not included);
 *   - receiving with no loss: the receive path, drain_keys() and
 *     process_packet() (check, decrypt, reassemble and deliver);
 *   - receiving with 10 percent of packets dropped at random, so that
 *     Reed-Solomon decoding rebuilds the missing symbols.
 * The other direction keeps running between packets (4 forward to 1
 * backward, the presets' rates) and the engines step every millisecond of
 * simulated time, outside the timed regions.  Each figure is the median of
 * ROUNDS rounds of N packets.
 *
 * Unlike the Python reference, the C does the era's key exchange on the main
 * thread, not on the packet path, so it is not in the per-packet figures; it
 * is timed on its own (one key generation, encapsulation and decapsulation,
 * as exchange.c does them once per era per direction).
 *
 * Usage:  bench_link [pq|classical ...]      (`make bench-link` in this directory)
 * With no mode named it measures quantum-safe mode; classical mode, which is
 * deprecated and switched off, only when named (`make CLASSICAL=1 bench-link`).
 * Run it on an otherwise idle machine; it needs no privileges.
 */
#if defined(__linux__)
#define _GNU_SOURCE
#endif
#define _DEFAULT_SOURCE

#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "bytes.h"
#include "constants.h"
#include "exchange.h"
#include "session.h"

#define TEST_INPUTS_FIXED 1   /* a benchmark measures the same work each run (test_seed.h) */
#include "link_sim.h"

#ifndef CRYPTO_BACKEND
#define CRYPTO_BACKEND "unknown (not built by the Makefile)"
#endif

enum {
    N_FORWARD    = 1200,   /* packets per round, forward (the Python's N)         */
    N_BACKWARD   = 800,    /* packets per round, backward                         */
    ROUNDS       = 7,      /* rounds per figure; the median is reported           */
    BATCH        = 40,     /* packets sent before they are received               */
    KEX_REPS     = 40,     /* key exchanges timed per mode                         */
    LOSS_PERCENT = 10
};

/** @return the monotonic clock in nanoseconds */
static int64_t mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int compare_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double median(double *v, size_t n)
{
    qsort(v, n, sizeof *v, compare_double);
    return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
}

/* ------------------------------------------------------------------------ */
/* Keeping the link running between timed packets                           */
/* ------------------------------------------------------------------------ */

/**
 * What the rest of the link does around one timed packet in `forward`'s
 * direction, untimed: the simulated clock moves on, the engines step every
 * ENGINE_EVERY forward packets, and the other direction keeps its 4:1 share,
 * its packets delivered.
 */
static void around_packet(sim_t *sim, bool forward)
{
    if (forward) {
        sim->clock_ns += (uint64_t)sim->external->peer.send_channel->interval_us * 1000;
        if (++sim->fwd_sent % ENGINE_EVERY == 0) {
            node_step(sim->enclave);
            node_step(sim->external);
        }
        if (sim->fwd_sent % FWD_PER_TICK == 0) {
            sim_bwd(sim, NONE);
            sim->ticks++;
        }
    } else {
        sim_fwd(sim, FWD_PER_TICK, NONE, NULL);   /* steps the engines as it goes */
        sim->ticks++;
    }
}

/**
 * One timed send: the transmit thread's work for one tick after send(), as in
 * sender_thread(): count the packet just sent, then prepare the next one.  The
 * packet that "goes out" is copied to `out` first, untimed, as is the feeder's
 * topping up of the stream (the main thread's work).
 *
 * @return the nanoseconds the transmit thread spent
 */
static int64_t timed_send(node_t *n, uint8_t *out)
{
    sender_t *s = &n->peer.sender;
    uint64_t  c = atomic_load(&s->tx_counter);
    memcpy(out, s->packet, s->channel->packet_bytes);
    if (n->pending_pos < n->pending.len) {
        n->pending_pos += stream_write(&s->stream, n->pending.b + n->pending_pos, n->pending.len - n->pending_pos);
    }
    int64_t t0 = mono_ns();
    s->stats.packets++;
    count_sent_symbol(s, c);
    atomic_store(&s->tx_counter, c + 1);
    prepare(s, c + 1);
    return mono_ns() - t0;
}

/** One timed receive, as receiver_run() hands a datagram over.  @return nanoseconds */
static int64_t timed_receive(node_t *n, const uint8_t *packet, size_t size)
{
    int64_t t0 = mono_ns();
    node_receive(n, packet, size);
    return mono_ns() - t0;
}

/* ------------------------------------------------------------------------ */
/* One direction                                                            */
/* ------------------------------------------------------------------------ */

typedef struct {
    double   send_us, recv_us, recv_loss_us;            /* medians over the rounds            */
    double   send_lo, send_hi, loss_lo, loss_hi;        /* their range over the rounds        */
    unsigned packet_bytes;
    bool     keyed;                                     /* both directions under era keys     */
    uint64_t data_symbols, symbols;                     /* what the timed sends carried       */
    uint64_t refused, lost_blocks;                      /* receive-side trouble, for the note */
    double   expected_lost;                             /* blocks the random loss should cost */
    unsigned m, r;                                      /* the channel's block                */
} direction_t;

/**
 * @return the blocks that dropping each packet with probability p should cost
 *         over `blocks` blocks of m packets that repair up to r losses each
 */
static double expected_lost_blocks(double blocks, unsigned m, unsigned r, double p)
{
    double within = 0, choose = 1;                      /* P(at most r of m lost); C(m, i) */
    for (unsigned i = 0; i <= r; i++) {
        within += choose * pow(p, i) * pow(1 - p, m - i);
        choose  = choose * (m - i) / (i + 1);
    }
    return blocks * (1 - within);
}

static direction_t measure(sim_t *sim, bool forward, rng_t *rng)
{
    node_t          *tx   = forward ? sim->external : sim->enclave;
    node_t          *rx   = forward ? sim->enclave : sim->external;
    const channel_t *ch   = tx->peer.send_channel;
    unsigned         n    = forward ? N_FORWARD : N_BACKWARD;
    size_t           size = ch->packet_bytes;
    direction_t      d    = { .packet_bytes = ch->packet_bytes };

    /* Data for every timed send, so data rows carry data, not decoys (the Python feeds the same way). */
    size_t   fed  = (size_t)2 * ROUNDS * n * ch->app_per_symbol;
    uint8_t *data = random_message(rng, fed);
    node_feed(tx, data, fed);
    free(data);

    uint8_t *packets = malloc((size_t)BATCH * size);
    if (packets == NULL) {
        perror("malloc");
        exit(2);
    }
    double send_us[ROUNDS], recv_us[ROUNDS], loss_us[ROUNDS];
    rng_t  drop = { .s = 3 };     /* the Python's random.Random(3), in spirit: a fixed loss pattern */
    const sender_stats_t   *ts      = &tx->peer.sender.stats;
    const receiver_stats_t *rs      = rx_stats(rx);
    uint64_t                data0   = ts->data_symbols, sent0 = ts->packets;
    uint64_t                refused0 = refused(rs), lost0 = rs->lost_blocks;

    for (unsigned r = 0; r < ROUNDS; r++) {
        /*
         * n packets, sent and then received complete, in order; then n more, of which LOSS_PERCENT
         * are dropped at random.  Both go in batches of BATCH: held back longer, the key rows that
         * carry the next era's CT would arrive after that era began (a backward round is 1.6 s,
         * longer than an era), and its packets could not be opened.
         */
        int64_t  send_ns = 0, recv_ns = 0, loss_ns = 0;
        unsigned kept    = 0;
        for (unsigned done = 0; done < n; done += BATCH) {
            unsigned b = n - done < BATCH ? n - done : BATCH;
            for (unsigned i = 0; i < b; i++) {
                send_ns += timed_send(tx, packets + (size_t)i * size);
                around_packet(sim, forward);
            }
            for (unsigned i = 0; i < b; i++) {
                recv_ns += timed_receive(rx, packets + (size_t)i * size, size);
            }
        }
        for (unsigned done = 0; done < n; done += BATCH) {
            unsigned b = n - done < BATCH ? n - done : BATCH;
            for (unsigned i = 0; i < b; i++) {
                (void)timed_send(tx, packets + (size_t)i * size);
                around_packet(sim, forward);
            }
            for (unsigned i = 0; i < b; i++) {
                if (rng_unit(&drop) * 100 < LOSS_PERCENT) {
                    continue;
                }
                loss_ns += timed_receive(rx, packets + (size_t)i * size, size);
                kept++;
            }
        }
        send_us[r] = (double)send_ns / n / 1000.0;
        recv_us[r] = (double)recv_ns / n / 1000.0;
        loss_us[r] = (double)loss_ns / kept / 1000.0;
        rx->got.len = 0;          /* what was delivered is not kept: only its cost matters */
    }
    free(packets);

    d.send_lo = d.send_hi = send_us[0];
    d.loss_lo = d.loss_hi = loss_us[0];
    for (unsigned r = 1; r < ROUNDS; r++) {
        d.send_lo = fmin(d.send_lo, send_us[r]);
        d.send_hi = fmax(d.send_hi, send_us[r]);
        d.loss_lo = fmin(d.loss_lo, loss_us[r]);
        d.loss_hi = fmax(d.loss_hi, loss_us[r]);
    }
    d.send_us      = median(send_us, ROUNDS);
    d.recv_us      = median(recv_us, ROUNDS);
    d.recv_loss_us = median(loss_us, ROUNDS);
    d.keyed        = sim->enclave->peer.receiver.have_keyed_era && sim->external->peer.receiver.have_keyed_era;
    d.data_symbols = ts->data_symbols - data0;
    d.symbols      = ts->packets - sent0;
    d.refused      = refused(rs) - refused0;
    d.lost_blocks  = rs->lost_blocks - lost0;
    d.m            = ch->m;
    d.r            = ch->r;
    d.expected_lost = expected_lost_blocks((double)ROUNDS * n / ch->m, ch->m, ch->r, LOSS_PERCENT / 100.0);
    return d;
}

/* ------------------------------------------------------------------------ */
/* The era's key exchange                                                   */
/* ------------------------------------------------------------------------ */

typedef struct {
    double keygen_us, encaps_us, decaps_us;
} exchange_cost_t;

/**
 * Times one era's exchange for one direction as exchange.c does it: the
 * receiver's key generation, the sender's encapsulation and the receiver's
 * decapsulation (forward channel: the enclave receives, the external sends).
 */
static exchange_cost_t measure_exchange(link_mode_t mode, rng_t *rng)
{
    identity_t enclave, external;
    if (!session_identity((const uint8_t *)PASSPHRASE, strlen(PASSPHRASE), ROLE_ENCLAVE, mode, &enclave) ||
        !session_identity((const uint8_t *)PASSPHRASE, strlen(PASSPHRASE), ROLE_EXTERNAL, mode, &external)) {
        fprintf(stderr, "cannot derive the identity keys\n");
        exit(2);
    }
    double  kg[KEX_REPS], en[KEX_REPS], de[KEX_REPS];
    uint8_t keygen_seeds[EX_SEEDS_KEYGEN_PQ][32], encaps_seeds[EX_SEEDS_ENCAPS_PQ][32];
    static uint8_t ek[EX_EK_PQ_BYTES], ct[EX_CT_PQ_BYTES];
    static dk_t    dk;
    uint8_t        ss_sender[32], ss_receiver[32];
    for (unsigned i = 0; i < KEX_REPS; i++) {
        rng_bytes(rng, &keygen_seeds[0][0], sizeof keygen_seeds);
        rng_bytes(rng, &encaps_seeds[0][0], sizeof encaps_seeds);
        int64_t t0 = mono_ns();
        bool    ok = exchange_keygen(mode, keygen_seeds, &enclave.ex, ek, &dk);
        int64_t t1 = mono_ns();
        ok = ok && exchange_encaps(mode, ek, &external.ex, encaps_seeds, ct, ss_sender);
        int64_t t2 = mono_ns();
        ok = ok && exchange_decaps(mode, &dk, ct, &enclave.ex, ss_receiver);
        int64_t t3 = mono_ns();
        if (!ok || memcmp(ss_sender, ss_receiver, 32) != 0) {
            fprintf(stderr, "the key exchange failed or the two ends disagree\n");
            exit(2);
        }
        kg[i] = (double)(t1 - t0) / 1000.0;
        en[i] = (double)(t2 - t1) / 1000.0;
        de[i] = (double)(t3 - t2) / 1000.0;
    }
    return (exchange_cost_t){ median(kg, KEX_REPS), median(en, KEX_REPS), median(de, KEX_REPS) };
}

/* ------------------------------------------------------------------------ */
/* The table                                                                */
/* ------------------------------------------------------------------------ */

/** Formats a whole number with thousands separators, as the slides write them. */
static const char *thousands(double x, char *buf, size_t size)
{
    char     digits[32];
    unsigned long long v = (unsigned long long)llround(x);
    int      len = snprintf(digits, sizeof digits, "%llu", v);
    size_t   at  = 0;
    for (int i = 0; i < len && at + 2 < size; i++) {
        if (i > 0 && (len - i) % 3 == 0) {
            buf[at++] = ',';
        }
        buf[at++] = digits[i];
    }
    buf[at] = '\0';
    return buf;
}

enum { LABEL_COLUMNS = 44, VALUE_COLUMNS = 17 };   /* 2 + 44 + 17 + 17: the table fits in 80 columns */

/** Prints `text` padded to `columns` on screen (UTF-8: a continuation byte takes no column). */
static void padded(const char *text, int columns)
{
    int shown = 0;
    for (const char *c = text; *c != '\0'; c++) {
        shown += ((unsigned char)*c & 0xC0) != 0x80;
    }
    printf("%s%*s", text, columns > shown ? columns - shown : 0, "");
}

static void row(const char *label, const char *forward, const char *backward)
{
    printf("  ");
    padded(label, LABEL_COLUMNS);
    padded(forward, VALUE_COLUMNS);
    printf("%s\n", backward);
}

static void row_us(const char *label, double forward_us, double backward_us)
{
    char a[32], b[32];
    snprintf(a, sizeof a, "%.2f µs", forward_us);
    snprintf(b, sizeof b, "%.2f µs", backward_us);
    row(label, a, b);
}

static void print_table(link_mode_t mode, const direction_t *fwd, const direction_t *bwd, const exchange_cost_t *kx)
{
    bool pq = mode == MODE_PQ;
    printf("\n=== Table %d — %s mode: processing cost (C, micro-benchmarks) ===\n", pq ? 3 : 1,
           pq ? "Quantum-safe" : "Classical");
    printf("Processor time on one processor core, with no network involved.\n\n");

    char a[48], b[48], n1[32], n2[32];
    row("Measure", "Forward", "Backward");
    snprintf(a, sizeof a, "(%s bytes)", thousands(fwd->packet_bytes, n1, sizeof n1));
    snprintf(b, sizeof b, "(%s bytes)", thousands(bwd->packet_bytes, n2, sizeof n2));
    row("", a, b);
    row_us("Send one packet", fwd->send_us, bwd->send_us);
    row_us("Receive one packet, no packets lost", fwd->recv_us, bwd->recv_us);
    row_us("Receive one packet, 10 percent lost", fwd->recv_loss_us, bwd->recv_loss_us);

    /* As the Python: one core's ceiling is set by the slower of sending and receiving with loss. */
    double frate = 1e6 / fmax(fwd->send_us, fwd->recv_loss_us);
    double brate = 1e6 / fmax(bwd->send_us, bwd->recv_loss_us);
    snprintf(a, sizeof a, "~ %s pkt/s", thousands(round(frate / 100) * 100, n1, sizeof n1));
    snprintf(b, sizeof b, "~ %s pkt/s", thousands(round(brate / 100) * 100, n2, sizeof n2));
    row("Max packet rate", a, b);
    snprintf(a, sizeof a, "%s Mbps", thousands(frate * fwd->packet_bytes * 8 / 1e6, n1, sizeof n1));
    snprintf(b, sizeof b, "%s Mbps", thousands(brate * bwd->packet_bytes * 8 / 1e6, n2, sizeof n2));
    row("Max raw transmission rate", a, b);

    double total = kx->keygen_us + kx->encaps_us + kx->decaps_us;
    if (total >= 1000) {
        snprintf(a, sizeof a, "about %.1f milliseconds", total / 1000);
    } else {
        snprintf(a, sizeof a, "about %.0f microseconds", total);
    }
    row("Key exchange per era", a, "");
    size_t ek = exchange_ek_bytes(mode), ct = exchange_ct_bytes(mode);
    snprintf(a, sizeof a, "%s bytes", thousands((double)(ek + 8 + ct), n1, sizeof n1));
    row("Key material sent per era (each direction)", a, "");

    printf("\nNotes\n");
    printf("  Forward: External to Enclave.  Backward: Enclave to External.\n");
    printf("  Medians of %d rounds of %s (forward) and %d (backward) packets; range\n", ROUNDS,
           thousands(N_FORWARD, n1, sizeof n1), N_BACKWARD);
    printf("  over the rounds: send %.2f-%.2f / %.2f-%.2f µs, receive with loss\n", fwd->send_lo, fwd->send_hi,
           bwd->send_lo, bwd->send_hi);
    printf("  %.2f-%.2f / %.2f-%.2f µs (forward / backward).\n", fwd->loss_lo, fwd->loss_hi, bwd->loss_lo,
           bwd->loss_hi);
    printf("  Key exchange: key pair %s µs, ", thousands(kx->keygen_us, n1, sizeof n1));
    printf("encapsulation %s µs, ", thousands(kx->encaps_us, n2, sizeof n2));
    printf("decapsulation %s µs;\n", thousands(kx->decaps_us, a, sizeof a));
    printf("  both peers together, once per era per direction.  It runs on the main\n"
           "  thread, not on the packet path, so it is not in the per-packet figures.\n");
    printf("  Key material: EK %s bytes, CT 8 + %s bytes.\n", thousands((double)ek, n1, sizeof n1),
           thousands((double)ct, n2, sizeof n2));
    const direction_t *dirs[2] = { fwd, bwd };
    for (int i = 0; i < 2; i++) {
        const direction_t *d = dirs[i];
        printf("  %s: %s; %.0f %% of the packets carried data; %llu refused%s\n"
               "    %llu blocks lost to the %d %% loss (%.1f expected by chance: more than\n"
               "    r = %u of a block's m = %u packets lost).\n",
               i == 0 ? "Forward" : "Backward", d->keyed ? "under era keys" : "NOT under era keys (unexpected)",
               d->symbols ? 100.0 * (double)d->data_symbols / (double)d->symbols : 0.0, (unsigned long long)d->refused,
               d->refused ? " (unexpected)." : ".", (unsigned long long)d->lost_blocks, LOSS_PERCENT,
               d->expected_lost, d->r, d->m);
    }
}

/* ------------------------------------------------------------------------ */
/* Main                                                                     */
/* ------------------------------------------------------------------------ */

static void bench_mode(link_mode_t mode, uint64_t seed)
{
    rng_t  rng = { .s = seed };
    sim_t *sim = sim_new(mode, seed);
    if (!sim_run_until(sim, both_keyed, NULL, 8 * era_ticks(sim), 10, NONE, NONE)) {
        fprintf(stderr, "warning: %s mode: the link did not key up in eight eras\n", mode_name(mode));
    }
    direction_t     fwd = measure(sim, true, &rng);
    direction_t     bwd = measure(sim, false, &rng);
    exchange_cost_t kx  = measure_exchange(mode, &rng);
    print_table(mode, &fwd, &bwd, &kx);
    sim_free(sim);
}

int main(int argc, char **argv)
{
    bool want[2] = { false, argc < 2 };        /* classical, quantum-safe */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "classical") == 0) {
            want[0] = true;
        } else if (strcmp(argv[i], "pq") == 0) {
            want[1] = true;
        } else {
            fprintf(stderr, "usage: %s [pq|classical ...]\n", argv[0]);
            return 2;
        }
    }
    sim_stdout = fopen("/dev/null", "w");
    sim_stderr = sim_stdout;
    if (sim_stdout == NULL) {
        perror("/dev/null");
        return 2;
    }
    printf("Backend: %s\n", CRYPTO_BACKEND);
    if (want[0]) {
        bench_mode(MODE_CLASSICAL, 1);
    }
    if (want[1]) {
        bench_mode(MODE_PQ, 2);
    }
    return 0;
}
