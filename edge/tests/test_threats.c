/*
 * test_threats.c -- the threat suite: the C counterpart of
 * `ref_python/link_tests.py threats`, one scenario per adversary
 * capability.  It runs against quantum-safe mode; classical mode, which is
 * deprecated and switched off, is run only when it is named.
 *
 *   PASS  the protocol held
 *   GAP   a documented, expected weakness (printed so it stays visible)
 *   FAIL  unexpected
 *
 * The first 27 scenarios of each mode run offline, in the simulator of
 * link_sim.h: both ends in this process, built from the program's own
 * sources, with an adversary hook between them and no sockets or threads.
 * The channels, eras and protocol constants are the presets of constants.h.
 * These scenarios are deterministic apart from the key material.
 *
 * The last two of each mode are live: real `cdslink` peers (the DEBUG build,
 * which reports its statistics) over loopback in real time.
 *
 * Where the C receiver differs from the Python's, the scenario tests what the
 * C does, and says so:
 *   - it reads no clock in handling a packet (its receive loop reads one
 *     only for the silence alarm), so an incomplete block is given up after
 *     LOSS_TIMEOUT_BLOCKS blocks' worth of later packets, not after a time
 *     ("Loss detection");
 *   - it has no delay alarm; a delayed stream is checked for intact delivery
 *     only ("Delaying the stream").
 *
 * Usage:  test_threats PATH_TO_CDSLINK_DBG [--offline] [pq|classical ...]
 *         (`make threats` in this directory; `make CLASSICAL=1 threats` for
 *         classical mode, whose two live scenarios need a program built with
 *         the switch on, constants.h section 8)
 * The live scenarios need real-time priority and locked memory, as `make link`
 * does.  THREATS_VERBOSE=1 shows the receivers' alarms and the peers' reports.
 */
#if defined(__linux__)
#define _GNU_SOURCE
#endif
#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "bytes.h"
#include "constants.h"
#include "kdf.h"
#include "keyframe.h"
#include "mlkem768.h"
#include "wire.h"
#include "x25519.h"

#include "link_sim.h"

/* ------------------------------------------------------------------------ */
/* Parameters                                                               */
/* ------------------------------------------------------------------------ */

enum {
    KEYED_TICKS   = 300,           /* ticks of attack once the forward channel is keyed               */
    LIVE_RATE_MS  = 1500,          /* each half of the rate comparison                                  */
    LIVE_ATTACK_S = 8,             /* the live attack: long enough for both directions to key and drain */
    LIVE_SETTLE_MS = 500,
    LIVE_HISTORY  = 256            /* packets each live relay keeps for replay                          */
};


/* ------------------------------------------------------------------------ */
/* Results                                                                  */
/* ------------------------------------------------------------------------ */

typedef struct {
    const char *name;
    const char *status;
    char        evidence[1536];
} result_t;

static result_t results[32];
static int      n_results;

/* Prints `text` in lines of at most `width` characters, each indented by `indent`, breaking at spaces. */
static void print_wrapped(const char *text, int indent, size_t width)
{
    const char *p = text;
    for (;;) {
        while (*p == ' ') {
            p++;
        }
        if (*p == '\0') {
            return;
        }
        size_t take = strlen(p);
        if (take > width) {
            take = width;
            while (take > 0 && p[take] != ' ') {
                take--;
            }
            if (take == 0) {
                take = width;                                   /* one word longer than a line */
            }
        }
        printf("%*s%.*s\n", indent, "", (int)take, p);
        p += take;
    }
}

/** Records one scenario.  Evidence states what a pass looks like; on a FAIL it is marked as the expectation. */
static void rec(const char *name, bool ok, const char *fail_or_gap, const char *fmt, ...)
{
    result_t *r = &results[n_results++];
    r->name     = name;
    r->status   = ok ? "PASS" : fail_or_gap;
    size_t at   = 0;
    if (strcmp(r->status, "FAIL") == 0) {
        at = (size_t)snprintf(r->evidence, sizeof r->evidence, "expected: ");
    }
    va_list args;
    va_start(args, fmt);
    vsnprintf(r->evidence + at, sizeof r->evidence - at, fmt, args);
    va_end(args);
}

static void pass_fail(const char *name, bool ok, const char *fmt, ...)
{
    char text[sizeof results[0].evidence];
    va_list args;
    va_start(args, fmt);
    vsnprintf(text, sizeof text, fmt, args);
    va_end(args);
    rec(name, ok, "FAIL", "%s", text);
}

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

static double entropy(const uint8_t *p, size_t n)
{
    size_t counts[256] = {0};
    for (size_t i = 0; i < n; i++) {
        counts[p[i]]++;
    }
    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double q = (double)counts[i] / (double)n;
            h -= q * log2(q);
        }
    }
    return h;
}

static double seconds_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Where a packet sits on its channel. */
typedef struct {
    uint64_t counter, block, era;
    unsigned index;
} pos_t;

static pos_t pos_of(const channel_t *ch, const uint8_t *packet)
{
    pos_t at;
    at.counter = load_u64_be(packet + OFFSET_COUNTER);
    at.block   = at.counter / ch->m;
    at.index   = (unsigned)(at.counter % ch->m);
    at.era     = at.block / ch->era_blocks;
    return at;
}

/** Sends forward packets, delivered, until one of era g in a data row or repair goes out.  @return whether one did */
static bool fwd_data_row_of(sim_t *sim, uint64_t g, uint8_t *out)
{
    const channel_t *ch   = sim->external->peer.send_channel;
    unsigned         rows = sim->external->peer.send_key_rows;
    for (uint64_t i = 0; i < 3 * era_packets(ch); i++) {
        sim_fwd(sim, 1, NONE, out);
        pos_t at = pos_of(ch, out);
        if (at.era == g && at.index >= rows) {
            return true;
        }
        if (at.era > g) {
            return false;
        }
    }
    return false;
}

static bool got_equals(const node_t *n, size_t from, const uint8_t *msg, size_t len)
{
    return n->got.len >= from && n->got.len - from == len && memcmp(n->got.b + from, msg, len) == 0;
}

/* ------------------------------------------------------------------------ */
/* Adversaries                                                              */
/* ------------------------------------------------------------------------ */

typedef struct {
    buf_t  wire;
    size_t packets, wrong_size, expect;
} log_ctx_t;

static void hook_log(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    log_ctx_t *c = ctx;
    buf_add(&c->wire, p, size);
    c->packets++;
    c->wrong_size += size != c->expect;
    node_receive(to, p, size);
}

typedef struct {
    rng_t   *rng;
    double   rate;
    unsigned n;
} inject_ctx_t;

/** Random bytes of the channel's packet size beside 30 % of the packets. */
static void hook_inject_random(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    inject_ctx_t *c = ctx;
    node_receive(to, p, size);
    if (rng_unit(c->rng) < c->rate) {
        uint8_t junk[PACKET_BYTES_MAX_CHANNEL];
        rng_bytes(c->rng, junk, size);
        node_receive(to, junk, size);
        c->n++;
    }
}

/** Beside every packet, one with its genuine header and a counter 1 to 63 ahead, and a made-up body. */
static void hook_forge_header(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    inject_ctx_t *c = ctx;
    uint8_t       forged[PACKET_BYTES_MAX_CHANNEL];
    node_receive(to, p, size);
    memcpy(forged, p, HEADER_BYTES);
    store_u64_be(forged + OFFSET_COUNTER, load_u64_be(p + OFFSET_COUNTER) + 1 + rng_below(c->rng, 63));
    rng_bytes(c->rng, forged + HEADER_BYTES, size - HEADER_BYTES);
    node_receive(to, forged, size);
    c->n++;
}

typedef struct {
    rng_t           *rng;
    bool             corrupting;
    unsigned         n;
    const channel_t *ch;
    uint64_t         block;
    unsigned         in_block;
} corrupt_ctx_t;

/**
 * 8 % of packets get one bit flipped anywhere, header included; or, in the control run, are dropped.  Never
 * more than r packets of one block, which is what the erasure code repairs (s_drop goes beyond it).
 */
static void hook_corrupt(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    corrupt_ctx_t *c  = ctx;
    pos_t          at = pos_of(c->ch, p);
    if (at.block != c->block) {
        c->block    = at.block;
        c->in_block = 0;
    }
    if (c->in_block < c->ch->r && rng_unit(c->rng) < 0.08) {
        c->in_block++;
        uint8_t  b[PACKET_BYTES_MAX_CHANNEL];
        uint32_t at = rng_below(c->rng, (uint32_t)size), bit = rng_below(c->rng, 8);
        if (c->corrupting) {
            memcpy(b, p, size);
            b[at] ^= (uint8_t)(1u << bit);
            node_receive(to, b, size);
            c->n++;
        }
        return;
    }
    node_receive(to, p, size);
}

typedef struct {
    rng_t           *rng;
    const channel_t *ch;
    uint64_t         block;
    unsigned         in_block, max_in_block, n;
} drop_ctx_t;

/** 12 % random loss, never more than r packets of one block. */
static void hook_drop_within(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    drop_ctx_t *c   = ctx;
    pos_t       at  = pos_of(c->ch, p);
    if (at.block != c->block) {
        c->block    = at.block;
        c->in_block = 0;
    }
    if (c->in_block < c->ch->r && rng_unit(c->rng) < 0.12) {
        c->n++;
        if (++c->in_block > c->max_in_block) {
            c->max_in_block = c->in_block;
        }
        return;
    }
    node_receive(to, p, size);
}

/** Bursts of 9 consecutive packets every 60 (more than r = 6 of one block). */
static void hook_burst(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    unsigned *count = ctx;
    if ((*count)++ % 60 < 9) {
        return;
    }
    node_receive(to, p, size);
}

typedef struct {
    uint8_t  early[40][PACKET_BYTES_MAX_CHANNEL];
    unsigned n;
} dup_ctx_t;

/** Every packet delivered twice; the first 40 kept for a replay much later. */
static void hook_duplicate(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    dup_ctx_t *c = ctx;
    if (c->n < 40) {
        memcpy(c->early[c->n++], p, size);
    }
    node_receive(to, p, size);
    node_receive(to, p, size);
}

typedef struct {
    rng_t   *rng;
    uint8_t  pending[25][PACKET_BYTES_MAX_CHANNEL];
    unsigned n;
} reorder_ctx_t;

/** 24-deep random reordering: a packet joins a pool and a random one of 25 leaves. */
static void hook_reorder(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    reorder_ctx_t *c = ctx;
    memcpy(c->pending[c->n++], p, size);
    if (c->n > 24) {
        unsigned i = rng_below(c->rng, c->n);
        uint8_t  out[PACKET_BYTES_MAX_CHANNEL];
        memcpy(out, c->pending[i], size);
        memmove(c->pending[i], c->pending[i + 1], (size_t)(c->n - i - 1) * sizeof c->pending[0]);
        c->n--;
        node_receive(to, out, size);
    }
}

typedef struct {
    const channel_t *ch;
    unsigned         rows;
    bool             repairs_too;
    uint64_t         last_block;
    unsigned         blocks;
} kill_ctx_t;

/** Destroys every key row (and, with repairs_too, every repair that could rebuild one). */
static void hook_kill_key_rows(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    kill_ctx_t *c  = ctx;
    pos_t       at = pos_of(c->ch, p);
    if (at.index < c->rows || (c->repairs_too && at.index >= c->ch->k)) {
        if (at.block != c->last_block) {
            c->last_block = at.block;
            c->blocks++;
        }
        return;
    }
    node_receive(to, p, size);
}

static void hook_drop_all(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    (void)ctx;
    (void)to;
    (void)p;
    (void)size;
}

/* ------------------------------------------------------------------------ */
/* The offline scenarios                                                    */
/* ------------------------------------------------------------------------ */

/* 1, 2: reading the traffic; packet size and volume do not depend on the data. */
static void s_reading_and_volume(link_mode_t mode)
{
    sim_t     *sim = sim_new(mode, 11);
    node_t    *enc = sim->enclave, *ext = sim->external;
    size_t     n   = 60000;
    uint8_t   *msg = malloc(n);
    const char *word = "WEIGHT-ENCLAVE-SECRET-";
    for (size_t i = 0; i < n; i++) {
        msg[i] = (uint8_t)word[i % strlen(word)];
    }
    log_ctx_t lf = {.expect = ext->peer.send_channel->packet_bytes};
    log_ctx_t lb = {.expect = enc->peer.send_channel->packet_bytes};
    node_feed(ext, msg, n);
    sim_drain(sim, (adversary_t){hook_log, &lf}, (adversary_t){hook_log, &lb});
    bool leak = false;
    for (size_t i = 0; i < 2000; i += 97) {
        leak = leak || memmem(lf.wire.b, lf.wire.len, msg + i, 16) != NULL;
    }
    size_t sample = lf.wire.len < 200000 ? lf.wire.len : 200000;
    double h      = entropy(lf.wire.b, sample);
    bool   intact = got_equals(enc, 0, msg, n);
    bool   keyed  = enc->peer.receiver.have_keyed_era;
    pass_fail("Reading the traffic", !leak && h > 7.9 && intact && keyed,
              "no plaintext on the wire; ciphertext entropy %.2f bits/byte; forward delivered intact, eras up to %llu "
              "of the run under era keys", h,
              (unsigned long long)(enc->peer.receiver.last_keyed_era - node_first_era(ext)));

    /* The same number of ticks with nothing fed. */
    sim_t    *idle = sim_new(mode, 12);
    log_ctx_t idf = {.expect = lf.expect}, idb = {.expect = lb.expect};
    uint64_t  busy_ticks = sim->ticks;
    sim_run(idle, (unsigned)busy_ticks, (adversary_t){hook_log, &idf}, (adversary_t){hook_log, &idb});
    const sender_stats_t *busy_tx = &ext->peer.sender.stats, *idle_tx = &idle->external->peer.sender.stats;
    bool ok = lf.wrong_size == 0 && lb.wrong_size == 0 && idf.wrong_size == 0 && idb.wrong_size == 0 &&
              idf.packets == lf.packets && idb.packets == lb.packets && idle_tx->key_symbols == busy_tx->key_symbols &&
              idle_tx->app_bytes == 0 && busy_tx->app_bytes == n;
    pass_fail("Watching packet size and volume", ok,
              "every forward packet %zu B, every backward %zu B; idle link emits %zu packets where the busy one emits "
              "%zu, key rows in both (%llu and %llu)", lf.expect, lb.expect, idf.packets + idb.packets,
              lf.packets + lb.packets, (unsigned long long)idle_tx->key_symbols,
              (unsigned long long)busy_tx->key_symbols);
    buf_free(&lf.wire);
    buf_free(&lb.wire);
    buf_free(&idf.wire);
    buf_free(&idb.wire);
    sim_free(idle);
    sim_free(sim);
    free(msg);
}

/* The receiver's accepted and refused counts for an attack-free run of the same length and data. */
static void control_run(link_mode_t mode, uint64_t seed, const uint8_t *msg, size_t n, unsigned ticks,
                        uint64_t *accepted, uint64_t *refused_count)
{
    sim_t *c = sim_new(mode, seed);
    node_feed(c->external, msg, n);
    sim_run(c, ticks, NONE, NONE);
    *accepted      = rx_stats(c->enclave)->packets;
    *refused_count = refused(rx_stats(c->enclave));
    sim_free(c);
}

/* 3. Injecting random packets. */
static void s_inject_random(link_mode_t mode)
{
    size_t   n   = 40000;
    uint8_t *msg = calloc(1, n);
    sim_t   *sim = sim_new(mode, 13);
    unsigned ticks = 5 * era_ticks(sim);
    uint64_t ctrl_acc, ctrl_ref;
    control_run(mode, 13, msg, n, ticks, &ctrl_acc, &ctrl_ref);
    inject_ctx_t c = {&sim->rng, 0.3, 0};
    node_feed(sim->external, msg, n);
    sim_run(sim, ticks, (adversary_t){hook_inject_random, &c}, NONE);
    receiver_stats_t *s = rx_stats(sim->enclave);
    pass_fail("Injecting random packets",
              got_equals(sim->enclave, 0, msg, n) && s->packets == ctrl_acc && refused(s) - ctrl_ref == c.n,
              "%u random forgeries: all rejected (%llu bad version, %llu bad reserved bytes, %llu failed tags), none "
              "accepted (accepted count equals an attack-free control run); data intact", c.n,
              (unsigned long long)s->bad_version, (unsigned long long)s->bad_reserved,
              (unsigned long long)s->auth_failed);
    sim_free(sim);
    free(msg);
}

/* 4. Injecting packets with a genuine header. */
static void s_forge_header(link_mode_t mode)
{
    size_t   n   = 40000;
    uint8_t *msg = calloc(1, n);
    sim_t   *sim = sim_new(mode, 14);
    unsigned ticks = 5 * era_ticks(sim);
    uint64_t ctrl_acc, ctrl_ref;
    control_run(mode, 14, msg, n, ticks, &ctrl_acc, &ctrl_ref);
    inject_ctx_t c = {&sim->rng, 1.0, 0};
    node_feed(sim->external, msg, n);
    sim_run(sim, ticks, (adversary_t){hook_forge_header, &c}, NONE);
    receiver_stats_t *s = rx_stats(sim->enclave);
    pass_fail("Forging with a genuine header",
              got_equals(sim->enclave, 0, msg, n) && s->packets == ctrl_acc && s->runs == 1,
              "%u forgeries carrying the real run id and a plausible counter (key, data and repair rows): none "
              "accepted, data intact", c.n);
    sim_free(sim);
    free(msg);
}

/* 5. Corrupting packets: exactly as good to the attacker as losing them. */
static void s_corrupt(link_mode_t mode)
{
    rng_t    mr  = rng_stream(0x5eed15);
    size_t   n   = 40000;
    uint8_t *msg = random_message(&mr, n);
    uint64_t counts[2][5];
    unsigned n_cor = 0;
    for (int corrupting = 1; corrupting >= 0; corrupting--) {
        sim_t *sim = sim_new(mode, 15);
        sim_key_up(sim);
        corrupt_ctx_t c = {&sim->rng, corrupting, 0, sim->external->peer.send_channel, UINT64_MAX, 0};
        node_feed(sim->external, msg, n);
        sim_run(sim, KEYED_TICKS, (adversary_t){hook_corrupt, &c}, NONE);
        sim_drain(sim, NONE, NONE);
        receiver_stats_t *s = rx_stats(sim->enclave);
        uint64_t row[5] = {got_equals(sim->enclave, 0, msg, n), s->lost_blocks, s->packets, s->recovered_blocks,
                           s->delivered_bytes};
        memcpy(counts[corrupting], row, sizeof row);
        n_cor += c.n;
        sim_free(sim);
    }
    bool ok = counts[1][0] == 1 && counts[1][1] == 0 && memcmp(counts[0], counts[1], sizeof counts[0]) == 0;
    pass_fail("Corrupting packets", ok,
              "%u single-bit corruptions (8 %%, header bytes included, at most r of a block): none accepted; the receiver's accepted (%llu), "
              "recovered (%llu) and delivered counts equal a run that dropped those packets instead; FEC rebuilt every "
              "block, data intact, no block lost", n_cor, (unsigned long long)counts[1][2],
              (unsigned long long)counts[1][3]);
    free(msg);
}

/* 6. Dropping packets: within the budget, and beyond it. */
static void s_drop(link_mode_t mode)
{
    rng_t    mr  = rng_stream(0x5eed16);
    size_t   n   = 40000;
    uint8_t *msg = random_message(&mr, n);
    sim_t   *sim = sim_new(mode, 16);
    sim_key_up(sim);
    drop_ctx_t c = {&sim->rng, sim->external->peer.send_channel, UINT64_MAX, 0, 0, 0};
    node_feed(sim->external, msg, n);
    sim_run(sim, KEYED_TICKS, (adversary_t){hook_drop_within, &c}, NONE);
    sim_drain(sim, (adversary_t){hook_drop_within, &c}, NONE);
    bool within = got_equals(sim->enclave, 0, msg, n) && rx_stats(sim->enclave)->lost_blocks == 0;

    size_t   n2   = 200000;
    uint8_t *msg2 = random_message(&mr, n2);
    sim_t   *sim2 = sim_new(mode, 17);
    sim_key_up(sim2);
    unsigned burst = 0;
    node_feed(sim2->external, msg2, n2);
    sim_drain(sim2, (adversary_t){hook_burst, &burst}, NONE);
    const buf_t *got   = &sim2->enclave->got;
    bool         clean = true;
    for (size_t i = 0; i + 64 <= got->len; i += 977) {
        clean = clean && memmem(msg2, n2, got->b + i, 64) != NULL;
    }
    uint64_t lost   = rx_stats(sim2->enclave)->lost_blocks;
    bool     beyond = lost > 0 && clean && got->len < n2;
    pass_fail("Dropping packets", within && beyond,
              "12 %% random loss (%u pkts, at most %u of a block, r=%u): intact, no block lost.  Bursts of 9 > r: "
              "%llu blocks reported lost, no corrupted bytes delivered (%zu of %zu bytes)", c.n, c.max_in_block,
              (unsigned)c.ch->r, (unsigned long long)lost, got->len, n2);
    sim_free(sim);
    sim_free(sim2);
    free(msg);
    free(msg2);
}

/* 7. Replaying packets within a run. */
static void s_replay_within(link_mode_t mode)
{
    rng_t      mr  = rng_stream(0x5eed18);
    size_t     n   = 40000;
    uint8_t   *msg = random_message(&mr, n);
    sim_t     *sim = sim_new(mode, 18);
    sim_key_up(sim);
    dup_ctx_t *c = calloc(1, sizeof *c);
    node_feed(sim->external, msg, n);
    sim_run(sim, 200, (adversary_t){hook_duplicate, c}, NONE);
    receiver_stats_t *s = rx_stats(sim->enclave);
    uint64_t acc0 = s->packets, late0 = s->late, opens0 = sim_aead_opens;
    size_t   size = sim->external->peer.send_channel->packet_bytes;
    for (unsigned i = 0; i < c->n; i++) {
        node_receive(sim->enclave, c->early[i], size);     /* packets of blocks delivered long ago */
    }
    bool replays_late = s->packets == acc0 && s->late == late0 + c->n && sim_aead_opens == opens0;
    sim_drain(sim, NONE, NONE);
    pass_fail("Replaying packets", got_equals(sim->enclave, 0, msg, n) && replays_late,
              "every packet sent twice and %u old packets replayed: delivered exactly once, replays counted late "
              "without cryptography", c->n);
    free(c);
    sim_free(sim);
    free(msg);
}

/* 8. Reordering. */
static void s_reorder(link_mode_t mode)
{
    rng_t          mr  = rng_stream(0x5eed19);
    size_t         n   = 40000;
    uint8_t       *msg = random_message(&mr, n);
    sim_t         *sim = sim_new(mode, 19);
    sim_key_up(sim);
    reorder_ctx_t *c = calloc(1, sizeof *c);
    c->rng           = &sim->rng;
    node_feed(sim->external, msg, n);
    sim_run(sim, KEYED_TICKS, (adversary_t){hook_reorder, c}, NONE);
    size_t size = sim->external->peer.send_channel->packet_bytes;
    for (unsigned i = 0; i < c->n; i++) {
        node_receive(sim->enclave, c->pending[i], size);
    }
    sim_drain(sim, NONE, NONE);
    pass_fail("Reordering packets", got_equals(sim->enclave, 0, msg, n) && rx_stats(sim->enclave)->lost_blocks == 0,
              "24-deep random reordering: data intact, %llu blocks lost",
              (unsigned long long)rx_stats(sim->enclave)->lost_blocks);
    free(c);
    sim_free(sim);
    free(msg);
}

/* What a receiver's run and window look like, to show a packet changed none of it. */
typedef struct {
    uint64_t       next_block, high_block, high;
    uint8_t        run_id[RUN_ID_BYTES];
    era_key_slot_t keys[KEEP_ERAS];
} rx_state_t;

static void rx_state(node_t *n, rx_state_t *st)
{
    receiver_t *rx = &n->peer.receiver;
    memset(st, 0, sizeof *st);
    st->next_block = rx->window.next_block;
    st->high_block = rx->window.high_block;
    st->high       = atomic_load(&rx->high);
    memcpy(st->run_id, rx->keys.run_id, RUN_ID_BYTES);
    memcpy(st->keys, rx->era_keys, sizeof st->keys);
}

/* 9. Spoofed far-future counters of the real run id. */
static void s_far_future(link_mode_t mode)
{
    sim_t *sim = sim_new(mode, 20);
    sim_key_up(sim);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    uint8_t          fut[PACKET_BYTES_MAX_CHANNEL];
    wire_pack_header(fut, ext->peer.keys.run_id, atomic_load(&ext->peer.sender.tx_counter) + 10000000);
    rng_bytes(&sim->rng, fut + HEADER_BYTES, ch->packet_bytes - HEADER_BYTES);
    rx_state_t before, after;
    rx_state(enc, &before);
    receiver_stats_t *s = rx_stats(enc);
    uint64_t ref0 = refused(s), acc0 = s->packets, opens0 = sim_aead_opens;
    double   t    = seconds_now();
    for (int i = 0; i < 500; i++) {
        node_receive(enc, fut, ch->packet_bytes);
    }
    double us = (seconds_now() - t) / 500 * 1e6;
    rx_state(enc, &after);
    bool untouched = memcmp(&before, &after, sizeof before) == 0;
    bool ok = refused(s) == ref0 + 500 && s->packets == acc0 && sim_aead_opens == opens0 + 500 && s->rejoin == 0 &&
              untouched && us < 100;
    pass_fail("Spoofing far-future counters", ok,
              "500 spoofs of the real run id 10 million counters ahead: each costs one failed AEAD (%.1f us) and "
              "nothing else; no rejoin, window, high-water mark, run and keys untouched (nothing reacts to a counter "
              "before authentication)", us);
    sim_free(sim);
}

/* 10. Flooding with unknown run ids (bounded cost). */
static void s_unknown_runs(link_mode_t mode)
{
    sim_t *sim = sim_new(mode, 21);
    sim_key_up(sim);
    node_t          *enc = sim->enclave;
    const channel_t *ch  = sim->external->peer.send_channel;
    unsigned         m   = ch->m, N = 10 * m;
    receiver_stats_t *s  = rx_stats(enc);
    receiver_stats_t  b  = *s;
    rx_state_t        before, after;
    rx_state(enc, &before);
    uint64_t high   = before.high;
    uint64_t opens0 = sim_aead_opens;
    uint8_t  p[PACKET_BYTES_MAX_CHANNEL], run[RUN_ID_BYTES];
    double   t = seconds_now();
    for (unsigned i = 0; i < N; i++) {
        rng_bytes(&sim->rng, run, sizeof run);
        wire_pack_header(p, run, (high / m + 1 + i) * m);     /* a key row above the mark: the only kind ever tried */
        rng_bytes(&sim->rng, p + HEADER_BYTES, ch->packet_bytes - HEADER_BYTES);
        node_receive(enc, p, ch->packet_bytes);
    }
    double   us      = (seconds_now() - t) / N * 1e6;
    uint64_t tried   = s->auth_failed - b.auth_failed;
    uint64_t untried = s->untried - b.untried;
    rx_state(enc, &after);
    bool bounded = tried <= N / m + 1 && tried + untried == N && sim_aead_opens - opens0 == tried && s->runs == 1 &&
                   memcmp(&before, &after, sizeof before) == 0;
    uint64_t opens1 = sim_aead_opens;
    for (unsigned i = 0; i < 200; i++) {
        rng_bytes(&sim->rng, run, sizeof run);
        wire_pack_header(p, run, high - rng_below(&sim->rng, 1000));
        rng_bytes(&sim->rng, p + HEADER_BYTES, ch->packet_bytes - HEADER_BYTES);
        node_receive(enc, p, ch->packet_bytes);
    }
    bool old = s->old_run == b.old_run + 200 && sim_aead_opens == opens1 && s->runs == 1;
    pass_fail("Flooding with unknown run ids", bounded && old,
              "%u packets with random run ids above the high-water mark: %llu tried (at most one per %u packets), %llu "
              "dropped untried, %.1f us each, nothing adopted; 200 below the mark: all dropped as old_run, no "
              "cryptography", N, (unsigned long long)tried, m, (unsigned long long)untried, us);
    sim_free(sim);
}

static node_t *sim_restart_external(sim_t *sim)
{
    return sim_replace(sim, &sim->external);
}

static bool runs_two(sim_t *sim, void *ctx)
{
    (void)ctx;
    return rx_stats(sim->enclave)->runs == 2;
}

/* 11. Replaying a recorded earlier run. */
static void s_replay_old_run(link_mode_t mode)
{
    rng_t    mr  = rng_stream(0x5eed22);
    sim_t   *sim = sim_new(mode, 22);
    node_t  *enc = sim->enclave;
    sim_key_up(sim);
    uint8_t *first = random_message(&mr, 20000);
    node_feed(sim->external, first, 20000);
    log_ctx_t rec_a = {.expect = sim->external->peer.send_channel->packet_bytes};
    sim_run(sim, 200, (adversary_t){hook_log, &rec_a}, NONE);
    node_t *fresh = sim_restart_external(sim);
    sim_run_until(sim, runs_two, NULL, 200, 1, NONE, NONE);
    bool adopted = rx_stats(enc)->runs == 2 && memcmp(enc->peer.receiver.keys.run_id, fresh->peer.keys.run_id,
                                                      RUN_ID_BYTES) == 0;

    receiver_stats_t b = *rx_stats(enc);
    rx_state_t       before, after;
    rx_state(enc, &before);
    size_t   got0   = enc->got.len;
    uint64_t opens0 = sim_aead_opens;
    size_t   size   = rec_a.expect;
    unsigned count  = (unsigned)(rec_a.wire.len / size);
    unsigned *order = malloc(count * sizeof *order);
    for (unsigned i = 0; i < count; i++) {
        order[i] = i;
    }
    for (unsigned i = 0; i < 300 && i < count; i++) {           /* 300 recorded packets, each once, in random order */
        unsigned j = i + rng_below(&sim->rng, count - i), tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
        node_receive(enc, rec_a.wire.b + (size_t)order[i] * size, size);
    }
    rx_state(enc, &after);
    const receiver_stats_t *s = rx_stats(enc);
    bool untouched = sim_aead_opens == opens0 && s->old_run == b.old_run + 300 && s->packets == b.packets &&
                     memcmp(after.keys, before.keys, sizeof before.keys) == 0 && enc->got.len == got0 &&
                     memcmp(after.run_id, fresh->peer.keys.run_id, RUN_ID_BYTES) == 0 && s->runs == 2;
    uint8_t *second = random_message(&mr, 20000);
    node_feed(fresh, second, 20000);
    sim_drain(sim, NONE, NONE);
    bool intact = got_equals(enc, got0, second, 20000);
    pass_fail("Replaying a recorded earlier run", adopted && untouched && intact,
              "300 packets of run A replayed into the live run B: all dropped as old_run before any cryptography, "
              "keys and eras untouched, B's data intact");
    free(order);
    buf_free(&rec_a.wire);
    free(first);
    free(second);
    sim_free(sim);
}

/* The forward era in flight is keyed by an exchange, and the enclave holds its key. */
static bool current_era_keyed(sim_t *sim, void *ctx)
{
    (void)ctx;
    uint64_t g = node_era(sim->external);
    return ct_record(sim->external, g) != NULL && era_key(&sim->enclave->peer.receiver, g) != NULL;
}

typedef struct {
    uint64_t g0, j0;
} gone_ctx_t;

static bool key_and_dk_gone(sim_t *sim, void *ctx)
{
    gone_ctx_t *c = ctx;
    return era_key(&sim->enclave->peer.receiver, c->g0) == NULL && engine_dk(sim->enclave, c->j0) == NULL;
}

/* 12. Recording now, decrypting later (forward secrecy). */
static void s_forward_secrecy(link_mode_t mode)
{
    rng_t            mr  = rng_stream(0x5eed23);
    sim_t           *sim = sim_new(mode, 23);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    uint8_t         *big = random_message(&mr, 1000000);
    node_feed(ext, big, 1000000);
    sim_run_until(sim, current_era_keyed, NULL, 8 * era_ticks(sim), 10, NONE, NONE);
    uint64_t           g0 = node_era(ext);
    const ct_record_t *r  = ct_record(ext, g0);
    const uint8_t     *k  = era_key(&enc->peer.receiver, g0);
    if (r == NULL || k == NULL) {
        pass_fail("Recording now, decrypting later", false, "the forward channel keyed within 8 eras");
        sim_free(sim);
        free(big);
        return;
    }
    ct_record_t ct_g0 = *r;
    uint8_t     k_g0[32];
    memcpy(k_g0, k, 32);
    gone_ctx_t gc = {g0, load_u64_be(ct_g0.obj)};
    uint8_t    cap[6][PACKET_BYTES_MAX_CHANNEL];
    unsigned   n_cap = 0;
    uint8_t    p[PACKET_BYTES_MAX_CHANNEL];
    while (node_era(ext) == g0 && n_cap < 6) {
        sim_fwd(sim, 1, NONE, p);
        if (pos_of(ch, p).index >= ext->peer.send_key_rows) {
            memcpy(cap[n_cap++], p, ch->packet_bytes);
        }
    }
    bool readable_now = n_cap > 0 && engine_dk(enc, gc.j0) != NULL;
    for (unsigned i = 0; i < n_cap; i++) {
        readable_now = readable_now && opens(k_g0, cap[i], ch);
    }
    sim_run_until(sim, key_and_dk_gone, &gc, 8 * era_ticks(sim), 30, NONE, NONE);
    bool gone = key_and_dk_gone(sim, &gc);

    /* The attacker now breaks into both ends and tries everything they still hold. */
    uint8_t  keys[16][32];
    unsigned n_keys = 0;
    for (unsigned i = 0; i < KEEP_ERAS; i++) {
        if (enc->peer.receiver.era_keys[i].valid) {
            memcpy(keys[n_keys++], enc->peer.receiver.era_keys[i].key, 32);
        }
    }
    memcpy(keys[n_keys++], enc->peer.receiver.keys.K0, 32);
    memcpy(keys[n_keys++], ext->peer.keys.K0, 32);
    memcpy(keys[n_keys++], ext->peer.sender.data_key, 32);
    memcpy(keys[n_keys++], ext->peer.sender.snap.next_key, 32);
    if (ext->peer.engine.sch.have_next) {
        memcpy(keys[n_keys++], ext->peer.engine.next_key, 32);
    }
    for (unsigned i = 0; i < SCH_KEEP_DK + 1; i++) {
        uint8_t ss[32];
        if (enc->peer.engine.sch.dks[i].used &&
            exchange_decaps(mode, &enc->peer.engine.sch.dks[i].dk, ct_g0.obj + 8, &enc->peer.id.ex, ss)) {
            kdf_packet_key(enc->peer.receiver.keys.root, ss, keys[n_keys++]);
        }
    }
    unsigned opened = 0;
    for (unsigned i = 0; i < n_cap; i++) {
        for (unsigned j = 0; j < n_keys; j++) {
            opened += opens(keys[j], cap[i], ch);
        }
    }
    pass_fail("Recording now, decrypting later", readable_now && gone && opened == 0,
              "%u data packets of era %llu of the run recorded (readable then); %llu eras later K_g and dk_j are wiped: "
              "none of the %u keys and decapsulations both ends still hold opens them", n_cap,
              (unsigned long long)(g0 - node_first_era(ext)),
              (unsigned long long)(enc->peer.receiver.last_keyed_era - g0), n_keys);
    sim_free(sim);
    free(big);
}

typedef struct {
    uint64_t jT;
} heal_ctx_t;

static bool healed(sim_t *sim, void *ctx)
{
    heal_ctx_t        *c = ctx;
    uint64_t           g = node_era(sim->external);
    const ct_record_t *r = ct_record(sim->external, g);
    return r != NULL && load_u64_be(r->obj) > c->jT && era_key(&sim->enclave->peer.receiver, g) != NULL;
}

/* 13. Breaking into a peer (post-compromise security). */
static void s_break_in(link_mode_t mode)
{
    sim_t           *sim = sim_new(mode, 24);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    sim_run_until(sim, fwd_keyed, NULL, 8 * era_ticks(sim), 10, NONE, NONE);
    uint64_t       T = enc->peer.receiver.last_keyed_era;
    era_key_slot_t snap_keys[KEEP_ERAS];
    memcpy(snap_keys, enc->peer.receiver.era_keys, sizeof snap_keys);
    __typeof__(enc->peer.engine.sch.dks) snap_dks;
    memcpy(snap_dks, enc->peer.engine.sch.dks, sizeof snap_dks);
    heal_ctx_t hc = {0};
    unsigned   n_dks = 0;
    for (unsigned i = 0; i < SCH_KEEP_DK + 1; i++) {
        if (snap_dks[i].used) {
            n_dks++;
            hc.jT = snap_dks[i].j > hc.jT ? snap_dks[i].j : hc.jT;
        }
    }
    sim_run_until(sim, healed, &hc, 10 * era_ticks(sim), 20, NONE, NONE);
    bool               ok   = healed(sim, &hc);
    uint64_t           g    = node_era(ext);
    const ct_record_t *ct   = ct_record(ext, g);
    const uint8_t     *live = era_key(&enc->peer.receiver, g);
    uint8_t            live_key[32] = {0}, p[PACKET_BYTES_MAX_CHANNEL];
    if (ok) {
        memcpy(live_key, live, 32);
        ct_record_t ct_copy = *ct;
        ok = fwd_data_row_of(sim, g, p);
        bool opened = false;
        for (unsigned i = 0; i < SCH_KEEP_DK + 1; i++) { /* the copy's decapsulation keys against the current CT */
            uint8_t ss[32], key[32];
            if (snap_dks[i].used && exchange_decaps(mode, &snap_dks[i].dk, ct_copy.obj + 8, &enc->peer.id.ex, ss)) {
                kdf_packet_key(enc->peer.receiver.keys.root, ss, key);
                opened = opened || opens(key, p, ch);
            }
        }
        bool in_copy = false;
        for (unsigned i = 0; i < KEEP_ERAS; i++) {
            if (snap_keys[i].valid) {
                opened  = opened || opens(snap_keys[i].key, p, ch);
                in_copy = in_copy || memcmp(snap_keys[i].key, live_key, 32) == 0;
            }
        }
        ok = ok && !in_copy && !opened && opens(live_key, p, ch);
    }
    pass_fail("Breaking into a peer", ok,
              "receiver state copied at era %llu of the run; %llu eras later the data key is not in the copy and the "
              "copy's %u decapsulation keys do not yield it (fresh key pair since)",
              (unsigned long long)(T - node_first_era(ext)), (unsigned long long)(g - T), n_dks);
    sim_free(sim);
}

typedef struct {
    const channel_t *ch;
    unsigned         rows;
    const uint8_t   *K0;
    uint8_t          boot[3][PACKET_BYTES_MAX_CHANNEL];
    uint8_t          estab[3][PACKET_BYTES_MAX_CHANNEL];
    unsigned         n_boot, n_estab;
} capture_ctx_t;

/** Keeps the first three data rows sealed under K0 (bootstrap) and the last three under an era key. */
static void hook_capture(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    capture_ctx_t *c = ctx;
    if (pos_of(c->ch, p).index >= c->rows) {
        if (opens(c->K0, p, c->ch)) {
            if (c->n_boot < 3) {
                memcpy(c->boot[c->n_boot++], p, size);
            }
        } else {
            memcpy(c->estab[c->n_estab++ % 3], p, size);
        }
    }
    node_receive(to, p, size);
}

/* 14, 15. Stealing the pre-shared key: decryption, then impersonation (a spoofed new run). */
static void s_stolen_psk(link_mode_t mode)
{
    rng_t            mr  = rng_stream(0x5eed25);
    sim_t           *sim = sim_new(mode, 25);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    uint8_t         *big = random_message(&mr, 1000000);
    node_feed(ext, big, 1000000);
    capture_ctx_t *c = calloc(1, sizeof *c);
    c->ch   = ch;
    c->rows = ext->peer.send_key_rows;
    c->K0   = ext->peer.keys.K0;
    sim_run_until(sim, fwd_keyed, NULL, 8 * era_ticks(sim), 10, (adversary_t){hook_capture, c}, NONE);
    sim_run(sim, 100, (adversary_t){hook_capture, c}, NONE);
    const uint8_t *psk = ext->peer.id.psk, *run_id = ext->peer.keys.run_id;
    unsigned       fails = 0, tries = 0;
    unsigned       n_estab = c->n_estab < 3 ? c->n_estab : 3;
    for (unsigned i = 0; i < c->n_boot + n_estab; i++) {
        const uint8_t *p = i < c->n_boot ? c->boot[i] : c->estab[i - c->n_boot];
        for (int g = 0; g < 2; g++) {                        /* the thief lacks the identity secrets */
            uint8_t guess_ss[32], root[32];
            if (g == 0) {
                memset(guess_ss, 0, 32);
            } else {
                rng_bytes(&sim->rng, guess_ss, 32);
            }
            kdf_root(psk, run_id, guess_ss, root);
            for (int s = 0; s < 2; s++) {
                uint8_t S[32], key[32];
                if (s == 0) {
                    memset(S, 0, 32);
                } else {
                    rng_bytes(&sim->rng, S, 32);
                }
                kdf_packet_key(root, S, key);
                tries++;
                fails += !opens(key, p, ch);
            }
        }
    }
    bool legit = false;
    if (c->n_boot > 0 && c->n_estab > 0) {
        const uint8_t *last = c->estab[(c->n_estab - 1) % 3];
        const uint8_t *k    = era_key(&enc->peer.receiver, pos_of(ch, last).era);
        legit = opens(ext->peer.keys.K0, c->boot[0], ch) && k != NULL && opens(k, last, ch);
    }
    pass_fail("Stealing the pre-shared key (decrypt)", c->n_boot == 3 && n_estab == 3 && fails == tries && tries == 24 &&
              legit,
              "with the pre-shared key alone, %u attempts on bootstrap (K0) and era-keyed packets all fail; the real "
              "keys open them", tries);

    /* 15: a spoofed new run without the identity key, then one by the identity holder. */
    receiver_t       *rx = &enc->peer.receiver;
    receiver_stats_t *s  = &rx->stats;
    unsigned          m  = ch->m;
    uint64_t runs0 = s->runs, acc0 = s->packets, rej0 = s->auth_failed;
    uint8_t  fake_run[RUN_ID_BYTES], bad_ss[32], root[32], key[32], p[PACKET_BYTES_MAX_CHANNEL];
    rng_bytes(&sim->rng, fake_run, sizeof fake_run);
    rng_bytes(&sim->rng, bad_ss, sizeof bad_ss);
    kdf_root(psk, fake_run, bad_ss, root);
    kdf_packet_key(root, ZERO32, key);
    seal_by_hand(p, key, fake_run, (atomic_load(&rx->high) / m + 2) * m, T_APP, "takeover", 8, ch);
    node_receive(enc, p, ch->packet_bytes);
    bool spoof_rejected = s->auth_failed == rej0 + 1 && s->runs == runs0 && s->packets == acc0 &&
                          memcmp(rx->keys.run_id, run_id, RUN_ID_BYTES) == 0;
    sim_run(sim, 2 * m / FWD_PER_TICK, NONE, NONE);               /* the trial budget: the next trial within 2m - 1 */
    uint8_t good_run[RUN_ID_BYTES];
    rng_bytes(&sim->rng, good_run, sizeof good_run);
    kdf_root(psk, good_run, enc->peer.id.static_ss, root);         /* the identity holder */
    kdf_packet_key(root, ZERO32, key);
    seal_by_hand(p, key, good_run, (atomic_load(&rx->high) / m + 2) * m, T_APP, "legit", 5, ch);
    acc0 = s->packets;
    node_receive(enc, p, ch->packet_bytes);
    bool adopted = s->runs == runs0 + 1 && s->packets == acc0 + 1 && memcmp(rx->keys.run_id, good_run, RUN_ID_BYTES) == 0;
    pass_fail("Stealing the pre-shared key (impersonate)", spoof_rejected && adopted,
              "a spoofed new run without the identity key is rejected and nothing is adopted; one by the identity "
              "holder is adopted");
    free(c);
    sim_free(sim);
    free(big);
}

/* 16. A peer restart recovers. */
static void s_restart(link_mode_t mode)
{
    rng_t   mr  = rng_stream(0x5eed26);
    sim_t  *sim = sim_new(mode, 26);
    node_t *enc = sim->enclave;
    sim_run_until(sim, both_keyed, NULL, 10 * era_ticks(sim), 10, NONE, NONE);
    uint64_t keyed_e0 = rx_stats(enc)->eras_keyed;
    __typeof__(enc->peer.engine.sch.dks) dks0;
    memcpy(dks0, enc->peer.engine.sch.dks, sizeof dks0);
    node_t  *fresh = sim_restart_external(sim);
    uint64_t runs0 = rx_stats(enc)->runs;
    uint8_t  p[PACKET_BYTES_MAX_CHANNEL];
    for (unsigned i = 0; i < fresh->peer.send_channel->m; i++) {
        node_send(fresh, p);
        node_receive(enc, p, fresh->peer.send_channel->packet_bytes);
    }
    bool adopted = rx_stats(enc)->runs == runs0 + 1 &&
                   memcmp(enc->peer.receiver.keys.run_id, fresh->peer.keys.run_id, RUN_ID_BYTES) == 0 &&
                   memcmp(enc->peer.engine.sch.dks, dks0, sizeof dks0) == 0;
    const channel_t *bwd = fresh->peer.recv_channel;
    sim_run(sim, 2 * bwd->era_blocks * bwd->m + era_ticks(sim), NONE, NONE);   /* two backward eras and a forward one */
    sim_run(sim, (REORDER_WINDOW + 1) * bwd->m, NONE, NONE);   /* blocks of the transition still in the window are given up */
    uint64_t window = rx_stats(fresh)->lost_blocks;
    bool rekeyed = rx_stats(fresh)->eras_keyed >= 1 && fresh->peer.receiver.have_keyed_era &&
                   rx_stats(enc)->eras_keyed > keyed_e0 && enc->peer.receiver.have_keyed_era &&
                   enc->peer.receiver.last_keyed_era + 1 >= node_era(fresh) &&
                   window <= 2u * bwd->era_blocks + 2u * REORDER_WINDOW;
    size_t   got_e0 = enc->got.len, got_x0 = fresh->got.len;
    uint8_t *msg_f = random_message(&mr, 20000), *msg_b = random_message(&mr, 3000);
    node_feed(fresh, msg_f, 20000);
    node_feed(enc, msg_b, 3000);
    sim_drain(sim, NONE, NONE);
    bool intact = got_equals(enc, got_e0, msg_f, 20000) && got_equals(fresh, got_x0, msg_b, 3000) &&
                  rx_stats(fresh)->lost_blocks == window;
    pass_fail("Peer restart", adopted && rekeyed && intact,
              "external restarted with a new run id: adopted within one block, own keys kept; both directions under "
              "fresh era keys again within two eras (%llu backward blocks lost meanwhile), then data intact both ways",
              (unsigned long long)window);
    free(msg_f);
    free(msg_b);
    sim_free(sim);
}

/* An identity made up by an attacker: a fresh X25519 secret and, for pq, a fresh ML-KEM key pair. */
typedef struct {
    uint8_t x_sk[32];
    uint8_t kem_ek[MLKEM768_EK_BYTES];
    uint8_t kem_dk[MLKEM768_DK_BYTES];
} made_up_t;
_Static_assert(sizeof ((made_up_t *)0)->kem_dk <= sizeof ((exchange_identity_t *)0)->own_kem_dk,
               "a made-up ML-KEM-768 key fits the identity's decapsulation-key field");

static void made_up_identity(rng_t *rng, made_up_t *id)
{
    uint8_t d[32], z[32];
    rng_bytes(rng, id->x_sk, 32);
    rng_bytes(rng, d, 32);
    rng_bytes(rng, z, 32);
    mlkem768_keygen(d, z, id->kem_ek, id->kem_dk);
}

static void seeds_from(rng_t *rng, uint8_t seeds[EX_SEEDS_MAX][32])
{
    rng_bytes(rng, &seeds[0][0], EX_SEEDS_MAX * 32);
}

/* 17. A stolen identity key and the pre-shared key (documented: a denial of service, no data). */
static void s_stolen_identity(link_mode_t mode)
{
    sim_t           *sim = sim_new(mode, 27);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    receiver_t      *rx  = &enc->peer.receiver;
    unsigned         m   = ch->m, rows = ext->peer.send_key_rows;
    sim_run(sim, 60, NONE, NONE);
    sim_run(sim, 2 * m / FWD_PER_TICK, NONE, NONE);

    /* What a thief of the enclave's identity key, holding the PSK, can compute. */
    uint8_t fake_run[RUN_ID_BYTES], rt[32], K0f[32], p[PACKET_BYTES_MAX_CHANNEL];
    rng_bytes(&sim->rng, fake_run, sizeof fake_run);
    kdf_root(enc->peer.id.psk, fake_run, enc->peer.id.static_ss, rt);
    kdf_packet_key(rt, ZERO32, K0f);
    uint64_t c0 = (atomic_load(&rx->high) / m + 2) * m;
    seal_by_hand(p, K0f, fake_run, c0, T_APP, "x", 1, ch);
    uint64_t runs0 = rx->stats.runs;
    node_receive(enc, p, ch->packet_bytes);
    bool hijacked = rx->stats.runs == runs0 + 1 && memcmp(rx->keys.run_id, fake_run, RUN_ID_BYTES) == 0;

    /* The adopted fake run is under K0, which carries no data (PROTOCOL-edge.md 4.1).  To carry data the thief
     * must key an era: a CT to the enclave's EK whose secret the enclave also derives.  That secret binds
     * the sender's identity (the external's secret key), which the thief of the ENCLAVE's key does not
     * hold: the enclave derives another key and the thief's data never opens. */
    uint8_t  ek[EX_EK_PQ_BYTES];
    uint64_t j;
    bool     have_ek = current_ek(enc, ek, &j) > 0;
    made_up_t mal;
    made_up_identity(&sim->rng, &mal);
    exchange_identity_t thief;
    memset(&thief, 0, sizeof thief);
    memcpy(thief.own_sk, mal.x_sk, 32);
    x25519_base(thief.peer_pk, enc->peer.id.ex.own_sk);                 /* the enclave's public identity */
    memcpy(thief.own_kem_dk, mal.kem_dk, sizeof mal.kem_dk);                   /* an ML-KEM-768 key: the rest stays zero */
    memcpy(thief.peer_kem_ek, ext->peer.id.ex.peer_kem_ek, sizeof thief.peer_kem_ek);   /* the enclave's static ek */
    uint8_t seeds[EX_SEEDS_MAX][32], ct[EX_CT_PQ_BYTES], ss_thief[32];
    seeds_from(&sim->rng, seeds);
    bool made = have_ek && exchange_encaps(mode, ek, &thief, (const uint8_t (*)[32])seeds, ct, ss_thief);

    /* Its key frames, sealed under the fake run's K0 in the key rows of the next blocks. */
    uint64_t g_fake = c0 / m / ch->era_blocks + 1;
    uint8_t  obj[EX_CT_OBJ_PQ_BYTES];
    store_u64_be(obj, j);
    memcpy(obj + 8, ct, exchange_ct_bytes(mode));
    static uint8_t bodies[CAROUSEL_FRAGS_MAX][FRAG_BODY_BYTES_MAX];
    uint16_t       lens[CAROUSEL_FRAGS_MAX];
    unsigned       frags = kf_fragment(K_CT, g_fake, obj, 8 + exchange_ct_bytes(mode), ch->frag_per_symbol, bodies,
                                       lens, CAROUSEL_FRAGS_MAX);
    for (unsigned i = 0; i < frags; i++) {
        seal_by_hand(p, K0f, fake_run, (c0 / m + 1 + i) * m, T_KEY, bodies[i], lens[i], ch);
        node_receive(enc, p, ch->packet_bytes);
    }
    node_step(enc);                                   /* the engine turns the CT into an era key */
    drain_keys(rx);
    const uint8_t *enc_key = era_key(rx, g_fake);
    uint8_t        thief_key[32];
    kdf_packet_key(rt, ss_thief, thief_key);
    seal_by_hand(p, thief_key, fake_run, g_fake * ch->era_blocks * m + rows, T_APP, "x", 1, ch);
    uint64_t delivered0 = rx->stats.delivered_bytes, rejected0 = rx->stats.auth_failed;
    node_receive(enc, p, ch->packet_bytes);
    bool data_forgery_fails = made && enc_key != NULL && memcmp(enc_key, thief_key, 32) != 0 &&
                              rx->stats.delivered_bytes == delivered0 && rx->stats.auth_failed == rejected0 + 1;
    pass_fail("Stolen identity key + pre-shared key", hijacked && data_forgery_fails,
              "a thief holding the enclave's identity key and the pre-shared key can start a run the enclave adopts (a "
              "denial of service: the window resets), but every era key also needs the external's identity secret, so "
              "the thief's CT yields the enclave a different key and the thief's data packet is rejected, none "
              "delivered");
    sim_free(sim);
}

/* 18. Key rows at public positions: targeted loss, with and without the era key held. */
static void s_key_rows(link_mode_t mode)
{
    rng_t mr = rng_stream(0x5eed28);

    /* (a) The receiver holds the era key: every key row of half an era destroyed. */
    sim_t           *sim = sim_new(mode, 28);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    sim_run_until(sim, fwd_keyed, NULL, 8 * era_ticks(sim), 10, NONE, NONE);
    uint64_t   keyed0 = rx_stats(enc)->eras_keyed, lost0 = rx_stats(enc)->lost_blocks;
    kill_ctx_t ka     = {ch, ext->peer.send_key_rows, false, UINT64_MAX, 0};
    uint8_t   *msg    = random_message(&mr, 60000);
    node_feed(ext, msg, 60000);
    sim_run(sim, era_ticks(sim) / 2, (adversary_t){hook_kill_key_rows, &ka}, NONE);
    unsigned n_killed_a = ka.blocks;
    sim_drain(sim, NONE, NONE);
    sim_run(sim, 200, NONE, NONE);
    bool held_ok = got_equals(enc, 0, msg, 60000) && rx_stats(enc)->lost_blocks == lost0 &&
                   n_killed_a >= ch->era_blocks / 2 && rx_stats(enc)->eras_keyed > keyed0 &&
                   rx_stats(enc)->stall_alarms == 0;
    /* PROTOCOL-edge.md 5.2: a receiver holding the key is unaffected however long the drops last, because
     * key rows rebuilt by the erasure code reach the reassembler (4.2 step 5). */
    uint64_t keyed1 = rx_stats(enc)->eras_keyed;
    sim_run(sim, 2 * era_ticks(sim), (adversary_t){hook_kill_key_rows, &ka}, NONE);
    held_ok = held_ok && rx_stats(enc)->eras_keyed > keyed1 && rx_stats(enc)->lost_blocks == lost0;
    sim_free(sim);

    /* (b) The receiver does not hold the era key (a run's first eras): key rows AND the repairs that
     *     could rebuild them destroyed until the alarm (dropping the key rows alone starves nothing). */
    sim = sim_new(mode, 29);
    enc = sim->enclave;
    ext = sim->external;
    ch  = ext->peer.send_channel;                     /* the first simulation's channel went with it */
    sim_run(sim, 20, NONE, NONE);                     /* adopted; the first era is under K0, no era key yet */
    unsigned   stall_ticks = STALL_ERAS * era_ticks(sim);
    kill_ctx_t kb          = {ch, ext->peer.send_key_rows, true, UINT64_MAX, 0};
    sim_run(sim, stall_ticks * 3 / 4, (adversary_t){hook_kill_key_rows, &kb}, NONE);
    uint8_t *msg1 = random_message(&mr, 60000);
    node_feed(ext, msg1, 60000);                     /* data sent while the receiver has no key */
    sim_run(sim, stall_ticks, (adversary_t){hook_kill_key_rows, &kb}, NONE);
    receiver_stats_t *s = rx_stats(enc);
    uint64_t not_ready = s->not_ready, alarms = s->stall_alarms;
    bool starved = s->eras_keyed == 0 && not_ready > 0 && enc->got.len == 0 && alarms >= 1;
    sim_run_until(sim, fwd_keyed, NULL, 8 * era_ticks(sim), 10, NONE, NONE);   /* drops stop */
    bool     recovered_keys = s->eras_keyed >= 1 && enc->peer.receiver.have_keyed_era;
    uint8_t *msg2           = random_message(&mr, 20000);
    node_feed(ext, msg2, 20000);
    size_t got0 = enc->got.len;
    sim_drain(sim, NONE, NONE);
    bool recovered = recovered_keys && enc->got.len >= got0 + 20000 &&
                     memcmp(enc->got.b + enc->got.len - 20000, msg2, 20000) == 0;
    pass_fail("Key rows at public positions", held_ok && starved && recovered,
              "key held: %u blocks' key rows destroyed, FEC repaired them all, data intact, eras keyed on (two more "
              "eras of drops included), no alarm; key not held: key rows and repairs of %u blocks destroyed, 0 era "
              "keys, %llu packets unreadable, nothing delivered, stall alarm x%llu; drops stopped: keyed again, data "
              "intact", n_killed_a, kb.blocks, (unsigned long long)not_ready, (unsigned long long)alarms);
    sim_free(sim);
    free(msg);
    free(msg1);
    free(msg2);
}

/* 19. Loss detection: a half-delivered block is given up once the stream has moved on, not never. */
static void s_loss_detection(link_mode_t mode)
{
    rng_t            mr  = rng_stream(0x5eed30);
    sim_t           *sim = sim_new(mode, 30);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    unsigned         m   = ch->m, wait = LOSS_TIMEOUT_BLOCKS * m;
    sim_key_up(sim);
    uint8_t *msg = random_message(&mr, 30000);
    node_feed(ext, msg, 30000);
    sim_run(sim, 60, NONE, NONE);
    while (atomic_load(&ext->peer.sender.tx_counter) % m != 0) {    /* finish the block in flight */
        sim_fwd(sim, 1, NONE, NULL);
    }
    uint64_t    victim = atomic_load(&ext->peer.sender.tx_counter) / m;
    receiver_t *rx     = &enc->peer.receiver;
    sim_fwd(sim, ch->k / 2, NONE, NULL);                              /* this block is half delivered... */
    sim_fwd(sim, m - ch->k / 2, (adversary_t){hook_drop_all, NULL}, NULL);   /* ...and the rest never arrives */
    uint64_t lost0 = rx->stats.lost_blocks;
    sim_fwd(sim, wait - 1, NONE, NULL);                               /* one packet short of the threshold */
    bool premature = rx->stats.lost_blocks != lost0 || rx->window.next_block != victim;
    sim_fwd(sim, 1, NONE, NULL);
    bool timed_out = rx->stats.lost_blocks == lost0 + 1 && rx->window.next_block > victim;
    sim_run(sim, 10 * m, NONE, NONE);                                 /* the stream carries on */
    bool phantom = rx->stats.lost_blocks != lost0 + 1;
    bool ok      = timed_out && !premature && !phantom;
    char ev[400];
    if (ok) {
        snprintf(ev, sizeof ev, "half-delivered block kept until %u packets of later blocks had arrived "
                 "(LOSS_TIMEOUT_BLOCKS blocks' worth: the C receiver reads no clock in handling a packet), then given up; "
                 "the stream carrying on gives up nothing further: delivery does not wait indefinitely", wait);
    } else if (premature) {
        snprintf(ev, sizeof ev, "the half-delivered block was given up BEFORE %u later packets had arrived", wait);
    } else if (phantom) {
        snprintf(ev, sizeof ev, "blocks that were sent whole were reported lost");
    } else {
        snprintf(ev, sizeof ev, "the half-delivered block was still awaited after %u later packets", wait);
    }
    rec("Loss detection", ok, "FAIL", "%s", ev);
    sim_free(sim);
    free(msg);
}

typedef struct {
    const channel_t *ch;
    uint8_t          held[3 * FWD_M][PACKET_BYTES_MAX_CHANNEL];
    unsigned         n;
} hold_ctx_t;

/** Holds the stream back and releases it three blocks at a time, in order. */
static void hook_hold_blocks(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    hold_ctx_t *c = ctx;
    memcpy(c->held[c->n++], p, size);
    if (c->n == 3 * c->ch->m) {
        for (unsigned i = 0; i < c->n; i++) {
            node_receive(to, c->held[i], size);
        }
        c->n = 0;
    }
}

/* 20. Delaying the stream: late packets are still delivered. */
static void s_delay(link_mode_t mode)
{
    rng_t            mr  = rng_stream(0x5eed31);
    sim_t           *sim = sim_new(mode, 31);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    sim_key_up(sim);
    uint8_t *msg = random_message(&mr, 15000);
    node_feed(ext, msg, 15000);
    sim_fwd(sim, 3 * ch->m, NONE, NULL);                              /* on time at first */
    hold_ctx_t *c = calloc(1, sizeof *c);
    c->ch         = ch;
    sim_fwd(sim, 12 * ch->m, (adversary_t){hook_hold_blocks, c}, NULL);   /* then held back, released in bursts */
    sim_drain(sim, NONE, NONE);
    bool ok = got_equals(enc, 0, msg, 15000) && rx_stats(enc)->lost_blocks == 0;
    pass_fail("Delaying the stream", ok,
              "every block held back and released three blocks late in a burst: data intact, %llu blocks lost (the C "
              "receiver has no delay alarm: it reads no clock in handling a packet; only silence for STALL_ERAS eras "
              "raises an alarm)", (unsigned long long)rx_stats(enc)->lost_blocks);
    free(c);
    sim_free(sim);
    free(msg);
}

/* 21. A quantum adversary who also has the pre-shared key: passive. */
static void s_quantum_passive(link_mode_t mode)
{
    rng_t            mr  = rng_stream(0x5eed32);
    sim_t           *sim = sim_new(mode, 32);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    uint8_t         *big = random_message(&mr, 1000000);
    node_feed(ext, big, 1000000);
    const char *name = "Quantum adversary + leaked pre-shared key";
    if (!sim_run_until(sim, current_era_keyed, NULL, 8 * era_ticks(sim), 10, NONE, NONE)) {
        pass_fail(name, false, "the forward channel keyed within 8 eras");
        sim_free(sim);
        free(big);
        return;
    }
    uint64_t    g  = node_era(ext);
    ct_record_t ct = *ct_record(ext, g);
    const dk_t *found = engine_dk(enc, load_u64_be(ct.obj));
    dk_t        dk;
    uint8_t     p[PACKET_BYTES_MAX_CHANNEL];
    bool        have = found != NULL;
    memset(&dk, 0, sizeof dk);
    if (have) {
        dk   = *found;
        have = fwd_data_row_of(sim, g, p);
    }
    /* PSK leaked; the static X25519 secret solved from the public keys.  In quantum-safe mode that is not
     * the static secret (the pair secret is mixed in): the attacker's root is wrong from the start. */
    const exchange_identity_t *id = &enc->peer.id.ex;
    uint8_t x_static[32], root[32], ee[32], es[32], se[32], S[32], key[32];
    x25519(x_static, id->own_sk, id->peer_pk);
    kdf_root(enc->peer.id.psk, ext->peer.keys.run_id, x_static, root);
    const uint8_t *fresh = ct.obj + 8;
    x25519(ee, dk.xs, fresh);                 /* every X25519 term solved: the era's fresh x EK ...      */
    x25519(es, id->own_sk, fresh);            /* ... fresh x the receiver's identity ...                 */
    x25519(se, dk.xs, id->peer_pk);           /* ... and the sender's identity x EK                       */
    kdf_era_secret(ee, es, se, NULL, 0, S);
    kdf_packet_key(root, S, key);
    bool broken = have && opens(key, p, ch);
    if (mode == MODE_CLASSICAL) {
        rec(name, false, broken ? "GAP" : "FAIL",
            "with every X25519 secret solvable, root and the era secret follow from the CT: a classical-mode data "
            "packet decrypts (expected: needs the quantum-safe mode)");
    } else {
        uint8_t kem[KDF_ERA_KEM_TERMS][32];
        mlkem768_decaps(dk.kem, fresh + 32, kem[0]);
        mlkem768_decaps(id->own_kem_dk, fresh + 32 + MLKEM768_CT_BYTES, kem[1]);
        memcpy(kem[2], dk.kem_se, 32);
        kdf_era_secret(ee, es, se, (const uint8_t (*)[32])kem, KDF_ERA_KEM_TERMS, S);
        kdf_packet_key(root, S, key);
        bool also_kem = have && opens(key, p, ch);
        kdf_packet_key(enc->peer.receiver.keys.root, S, key);
        bool sanity = have && opens(key, p, ch);
        pass_fail(name, have && !broken && !also_kem && sanity,
                  "every X25519 secret handed to the attacker: the era key still needs the ML-KEM shared secrets and "
                  "the root the pair secret; the packet does not decrypt even with the ML-KEM secrets (and does with "
                  "both, so the attempt was otherwise right)");
    }
    sim_free(sim);
    free(big);
}

typedef struct {
    uint64_t j_b;
    uint64_t g_b;
} made_ctx_t;

static bool ct_to_substitute(sim_t *sim, void *ctx)
{
    made_ctx_t *c = ctx;
    for (unsigned i = 0; i < CT_RECORDS; i++) {
        const ct_record_t *r = &sim->external->cts[i];
        if (r->valid && load_u64_be(r->obj) == c->j_b) {
            c->g_b = r->era;
            return true;
        }
    }
    return false;
}

/* 22. A quantum adversary with the pre-shared key, active: posing as either end. */
static void s_quantum_active(link_mode_t mode)
{
    rng_t            mr  = rng_stream(0x5eed33);
    sim_t           *sim = sim_new(mode, 33);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    bool             pq  = mode == MODE_PQ;
    uint8_t         *big = random_message(&mr, 1000000);
    node_feed(ext, big, 1000000);
    sim_run_until(sim, both_keyed, NULL, 10 * era_ticks(sim), 10, NONE, NONE);

    /* The attacker holds the whole PSK and every X25519 secret (a quantum computer recovers both
     * identities' from their public keys), but neither end's static ML-KEM key: it uses its own. */
    made_up_t mal;
    made_up_identity(&sim->rng, &mal);
    exchange_identity_t as_ext = ext->peer.id.ex, as_enc = enc->peer.id.ex;
    if (pq) {
        memcpy(as_ext.own_kem_dk, mal.kem_dk, sizeof mal.kem_dk);              /* an ML-KEM-768 key, smaller than the field */
        memcpy(as_enc.own_kem_dk, mal.kem_dk, sizeof mal.kem_dk);
    }
    /* The attacker's root: the PSK and the X25519 static secret.  Classically that IS the root; in
     * quantum-safe mode the pair secret is missing, so its K0 is wrong and it cannot seal or open a key
     * row at all.  The scenario hands its objects straight to the engines regardless, to show that the
     * era secrets' ML-KEM identity terms stop it as well. */
    uint8_t x_static[32], root[32], k0[32];
    x25519(x_static, enc->peer.id.ex.own_sk, enc->peer.id.ex.peer_pk);
    kdf_root(enc->peer.id.psk, ext->peer.keys.run_id, x_static, root);
    kdf_packet_key(root, ZERO32, k0);
    bool           k0_known  = memcmp(k0, ext->peer.keys.K0, 32) == 0;
    const uint8_t *real_root = enc->peer.receiver.keys.root;

    /* (a) Posing as the external to the enclave: a CT to the enclave's current EK for a later era. */
    uint8_t  ek[EX_EK_PQ_BYTES], seeds[EX_SEEDS_MAX][32], ct_a[EX_CT_PQ_BYTES], ss_a[32], obj[EX_CT_OBJ_PQ_BYTES], key[32];
    uint64_t j_enc;
    bool     impersonated = false;
    if (current_ek(enc, ek, &j_enc) > 0) {
        seeds_from(&sim->rng, seeds);
        if (exchange_encaps(mode, ek, &as_ext, (const uint8_t (*)[32])seeds, ct_a, ss_a)) {
            uint64_t g_a = node_era(ext) + 2;
            store_u64_be(obj, j_enc);
            memcpy(obj + 8, ct_a, exchange_ct_bytes(mode));
            inject_object(enc, K_CT, g_a, obj, 8 + exchange_ct_bytes(mode));
            node_step(enc);
            drain_keys(&enc->peer.receiver);
            const uint8_t *k = era_key(&enc->peer.receiver, g_a);
            if (k != NULL) {
                kdf_packet_key(root, ss_a, key);
                impersonated = memcmp(k, key, 32) == 0;
                kdf_packet_key(real_root, ss_a, key);
                impersonated = impersonated || memcmp(k, key, 32) == 0;
            }
        }
    }

    /* (b) Posing as the enclave to the external: a substituted EK, newer than any real one, handed to the
     *     external (classically the attacker holds K0 and could carry it in a key row); the external
     *     encapsulates to it at its next era start. */
    made_ctx_t mc = {enc->peer.engine.sch.era + 10000, 0};
    uint8_t    ek_b[EX_EK_PQ_BYTES];
    dk_t       dk_b;
    exchange_identity_t kg;
    memset(&kg, 0, sizeof kg);
    memcpy(kg.peer_kem_ek, enc->peer.id.ex.peer_kem_ek, sizeof kg.peer_kem_ek);   /* the external's static ek */
    seeds_from(&sim->rng, seeds);
    exchange_keygen(mode, (const uint8_t (*)[32])seeds, &kg, ek_b, &dk_b);
    inject_object(ext, K_EK, mc.j_b, ek_b, exchange_ek_bytes(mode));
    node_step(ext);
    bool took = ext->peer.engine.sch.peer_ek.valid && ext->peer.engine.sch.peer_ek.j == mc.j_b;
    bool read = false, sanity_b = false;
    if (sim_run_until(sim, ct_to_substitute, &mc, 2 * era_ticks(sim), 1, NONE, NONE)) {
        ct_record_t    ct = *ct_record(ext, mc.g_b);
        const uint8_t *ct_b = ct.obj + 8;
        uint8_t        p[PACKET_BYTES_MAX_CHANNEL], ss_b[32];
        if (fwd_data_row_of(sim, mc.g_b, p)) {
            if (exchange_decaps(mode, &dk_b, ct_b, &as_enc, ss_b)) {
                kdf_packet_key(root, ss_b, key);
                read = opens(key, p, ch);
                kdf_packet_key(real_root, ss_b, key);
                read = read || opens(key, p, ch);
            }
            if (exchange_decaps(mode, &dk_b, ct_b, &enc->peer.id.ex, ss_b)) {   /* the enclave's own keys and root */
                kdf_packet_key(real_root, ss_b, key);
                sanity_b = opens(key, p, ch);
            }
        }
    }
    const char *name = "Quantum adversary + leaked pre-shared key (active)";
    if (!pq) {
        rec(name, false, k0_known && impersonated && read ? "GAP" : "FAIL",
            "with the PSK and every X25519 secret the attacker holds K0 and poses as either end: its CT keys an era of "
            "the enclave and it reads the external's data sealed to its substituted EK (expected: needs the "
            "quantum-safe mode)");
    } else {
        pass_fail(name, !k0_known && took && !impersonated && !read && sanity_b,
                  "the PSK and every X25519 secret held, but no key file: K0 needs the pair secret, so no key row can "
                  "be forged; and even with its objects handed straight to the engines, its CT gives the enclave a "
                  "different era key and the external, which took its substituted EK, seals data it cannot read (it "
                  "can with the enclave's keys, so the attempt was otherwise right): reading, injecting or altering "
                  "needs an identity key");
    }
    sim_free(sim);
    free(big);
}

/* 23. Replaying a packet the window still waits on, to keep the stall alarm quiet (PROTOCOL-edge.md 5.6). */
static void s_replay_awaited(link_mode_t mode)
{
    sim_t            *sim = sim_new(mode, 31);
    node_t           *enc = sim->enclave, *ext = sim->external;
    const channel_t  *ch  = ext->peer.send_channel;
    receiver_t       *rx  = &enc->peer.receiver;
    receiver_stats_t *s   = rx_stats(enc);
    sim_key_up(sim);
    for (uint64_t i = 0; i < 10 * era_packets(ch); i++) {   /* to a block boundary in an era keyed at both ends */
        uint64_t c = atomic_load(&ext->peer.sender.tx_counter);
        if (c % ch->m == 0 && era_key(rx, c / ch->m / ch->era_blocks) != NULL) {
            break;
        }
        sim_fwd(sim, 1, NONE, NULL);
    }
    uint8_t recorded[PACKET_BYTES_MAX_CHANNEL];
    sim_fwd(sim, ext->peer.send_key_rows, NONE, NULL);     /* the next block's key rows... */
    uint64_t era0 = s->era_packets;
    sim_fwd(sim, 1, NONE, recorded);                        /* ...and its first data row; then nothing gets through */
    bool keyed = s->era_packets == era0 + 1;                /* it opened under the era key */

    /* The block stays short of k and nothing later arrives, so the window waits on it: every replay
     * passes the late check and opens under the era key, and the window then finds it a repeat, until
     * the alarm by count fires and wipes the key (5.6); from then on the replays open under nothing.
     * The simulated time stands still, so this is the alarm by count alone. */
    uint64_t threshold = (uint64_t)STALL_ERAS * era_packets(ch);
    uint64_t n         = threshold * 5 / 2;
    uint64_t era       = pos_of(ch, recorded).era;
    uint64_t late0 = s->late, repeated0 = s->repeated, unready0 = s->not_ready, alarms0 = s->stall_alarms;
    for (uint64_t i = 0; i < n; i++) {
        node_receive(enc, recorded, ch->packet_bytes);
    }
    uint64_t repeated = s->repeated - repeated0, unready = s->not_ready - unready0;
    bool     waits    = s->late == late0 && repeated == threshold && unready == n - threshold;
    bool     wiped    = era_key(rx, era) == NULL;
    uint64_t alarms   = s->stall_alarms - alarms0;
    pass_fail("Replaying a packet the window waits on", keyed && waits && wiped && alarms == 2,
              "everything dropped but one recorded data row of a block short of k, replayed %llu times (2.5 stall "
              "thresholds of %llu datagrams): the first %llu opened under the era key and were counted repeats, "
              "none restarted the stall clock; the alarm by count then wiped the era key, so the other %llu opened "
              "under nothing; stall alarm x%llu",
              (unsigned long long)n, (unsigned long long)threshold, (unsigned long long)repeated,
              (unsigned long long)unready, (unsigned long long)alarms);
    sim_free(sim);
}

/** @return how many era keys a receiver holds */
static unsigned held_keys(const receiver_t *rx)
{
    unsigned n = 0;
    for (unsigned i = 0; i < KEEP_ERAS; i++) {
        n += rx->era_keys[i].valid;
    }
    return n;
}

/** Whether the external's forward counter is within [lo, hi) packets of its era's start. */
typedef struct {
    uint64_t lo, hi;
} era_pos_t;

static bool fwd_at_era_pos(sim_t *sim, void *ctx)
{
    const era_pos_t *w   = ctx;
    const channel_t *ch  = sim->external->peer.send_channel;
    uint64_t         pos = atomic_load(&sim->external->peer.sender.tx_counter) % era_packets(ch);
    return pos >= w->lo && pos < w->hi;
}

/**
 * Sends forward packets until the last one was a data row, which in a keyed era opens under the era key:
 * a flood that follows it is the first thing the receiver's count measures.
 */
static void end_on_data_row(sim_t *sim)
{
    const channel_t *ch = sim->external->peer.send_channel;
    uint8_t          p[PACKET_BYTES_MAX_CHANNEL];
    wire_header_t    h;
    do {
        sim_fwd(sim, 1, NONE, p);
        wire_unpack_header(p, ch->packet_bytes, ch->packet_bytes, &h);
    } while (h.counter % ch->m < sim->external->peer.send_key_rows);
}

/*
 * Ahead of every genuine packet, `copies` copies of it under made-up run ids with the counter one higher:
 * the flood of test_link's cost comparison, which keeps the receiver's alarm by count firing while the link
 * keys up.
 */
typedef struct {
    rng_t   *rng;
    unsigned copies;
} copies_ctx_t;

static void hook_copies(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    copies_ctx_t *c = ctx;
    wire_header_t h;
    wire_unpack_header(p, size, size, &h);
    for (unsigned i = 0; i < c->copies; i++) {
        uint8_t copy[PACKET_BYTES_MAX_CHANNEL], run[RUN_ID_BYTES];
        memcpy(copy, p, size);
        rng_bytes(c->rng, run, sizeof run);
        wire_pack_header(copy, run, h.counter + 1);
        node_receive(to, copy, size);
    }
    node_receive(to, p, size);
}

/** Whether the external's forward counter has passed era `*ctx`. */
static bool fwd_era_past(sim_t *sim, void *ctx)
{
    const channel_t *ch = sim->external->peer.send_channel;
    return atomic_load(&sim->external->peer.sender.tx_counter) / era_packets(ch) > *(const uint64_t *)ctx;
}

/*
 * The forward channel as the enclave's receive loop meets it: genuine packets let through or dropped, a
 * datagram injected every `every_ns` of simulated time, and a poll timeout of the loop (node_idle)
 * whenever nothing has arrived for RECEIVE_POLL_US, as recv() times out in receiver_run().
 */
typedef struct {
    bool           pass;                  /* genuine packets get through                               */
    uint64_t       every_ns;              /* 0: nothing injected                                       */
    const uint8_t *inject[3];             /* injected in turn                                          */
    size_t         inject_size[3];
    unsigned       n_inject;
    uint64_t       injected, timeouts;
    uint64_t       next_ns, heard_ns;     /* the next injection; the last datagram or timeout          */
    uint64_t       alarms0, alarm_ns;     /* silence alarms before; when the first one fired (0: none) */
} quiet_ctx_t;

static void hook_quiet(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    quiet_ctx_t *c   = ctx;
    uint64_t     now = *to->clock;
    if (c->pass) {
        node_receive(to, p, size);
        c->heard_ns = now;
    }
    if (c->every_ns != 0 && now >= c->next_ns) {
        unsigned i = (unsigned)(c->injected++ % c->n_inject);
        node_receive(to, c->inject[i], c->inject_size[i]);
        c->heard_ns = now;
        c->next_ns  = now + c->every_ns;
    }
    if (now - c->heard_ns >= (uint64_t)RECEIVE_POLL_US * 1000) {
        node_idle(to);
        c->timeouts++;
        c->heard_ns = now;
    }
    if (c->alarm_ns == 0 && rx_stats(to)->silence_alarms > c->alarms0) {
        c->alarm_ns = now;
    }
}

/**
 * Runs `seconds` of simulated time with the forward channel as `c` says, from the last packet the enclave
 * received.  @return when the first silence alarm fired, in seconds after that packet (-1: none)
 */
static double run_quiet(sim_t *sim, quiet_ctx_t *c, double seconds)
{
    uint64_t t0 = sim->clock_ns;
    c->heard_ns = t0;
    c->next_ns  = t0 + c->every_ns;
    c->alarms0  = rx_stats(sim->enclave)->silence_alarms;
    double tick = FWD_PER_TICK * sim->external->peer.send_channel->interval_us * 1e-6;
    sim_run(sim, (unsigned)(seconds / tick + 0.5), (adversary_t){hook_quiet, c}, NONE);
    return c->alarm_ns != 0 ? (double)(c->alarm_ns - t0) / 1e9 : -1.0;
}

/** A datagram of the forward channel's size and the current run id whose body does not open. */
static void junk_of_run(sim_t *sim, uint8_t *p, uint64_t counter)
{
    const channel_t *ch = sim->external->peer.send_channel;
    wire_pack_header(p, sim->external->peer.keys.run_id, counter);
    rng_bytes(&sim->rng, p + HEADER_BYTES, ch->packet_bytes - HEADER_BYTES);
}

/* 24. Junk and replays against the silence alarm (PROTOCOL-edge.md 4.2 step 6, 5.6). */
static void s_silence(link_mode_t mode)
{
    const channel_t *ch     = channel_for(ROLE_EXTERNAL, true);
    double           limit  = (double)receiver_silence_ns(ch, preset_pps(ch)) / 1e9;   /* 2.97 s forward */
    double           poll   = RECEIVE_POLL_US / 1e6;
    uint64_t         thresh = (uint64_t)STALL_ERAS * era_packets(ch);
    char             part[7][256];
    bool             ok = true;

    /* A: true silence.  B: a replay every 2.9 s, alternately of a data row of a block the window still
     * waits on, which opens under the era key and is a repeat, and of a packet of a delivered block,
     * late; poll timeouts in between.  C: junk every 20 ms, so the poll never times out: a datagram of
     * the wrong size, one of a made-up run (a key row above the mark: tried), one of the current run
     * that does not open. */
    for (unsigned which = 0; which < 3; which++) {
        sim_t      *sim = sim_new(mode, 50 + which);
        node_t     *enc = sim->enclave, *ext = sim->external;
        receiver_t *rx  = &enc->peer.receiver;
        sim_key_up(sim);
        sim_run(sim, era_ticks(sim), NONE, NONE);
        quiet_ctx_t c = {0};
        uint8_t     a[PACKET_BYTES_MAX_CHANNEL], b[PACKET_BYTES_MAX_CHANNEL], d[PACKET_BYTES_MAX_CHANNEL];
        if (which == 1) {
            sim_fwd(sim, 1, NONE, b);                           /* a packet of a block that will be delivered */
            while (atomic_load(&ext->peer.sender.tx_counter) % ch->m != 0) {
                sim_fwd(sim, 1, NONE, NULL);
            }
            sim_fwd(sim, ext->peer.send_key_rows, NONE, NULL);  /* the next block's key rows... */
            sim_fwd(sim, 1, NONE, a);                           /* ...and one data row: then nothing gets through */
            c = (quiet_ctx_t){.every_ns = UINT64_C(2900000000), .inject = {a, b},
                              .inject_size = {ch->packet_bytes, ch->packet_bytes}, .n_inject = 2};
        } else if (which == 2) {
            uint8_t run[RUN_ID_BYTES];
            memset(a, 0xA5, 100);
            rng_bytes(&sim->rng, run, sizeof run);
            wire_pack_header(b, run, (atomic_load(&rx->high) / ch->m + 1000) * ch->m);
            rng_bytes(&sim->rng, b + HEADER_BYTES, ch->packet_bytes - HEADER_BYTES);
            junk_of_run(sim, d, atomic_load(&ext->peer.sender.tx_counter) + 1);
            c = (quiet_ctx_t){.every_ns = UINT64_C(20000000), .inject = {a, b, d},
                              .inject_size = {100, ch->packet_bytes, ch->packet_bytes}, .n_inject = 3};
        }
        unsigned         keys0  = held_keys(rx);
        receiver_stats_t before = *rx_stats(enc);
        double           at     = run_quiet(sim, &c, 6.5);
        const receiver_stats_t *s = rx_stats(enc);
        bool in_time = at > limit && at <= limit + poll + 0.001 && keys0 > 0 && held_keys(rx) == 0;
        if (which == 0) {
            ok = ok && in_time && c.timeouts > 0;
            snprintf(part[0], sizeof part[0], "true silence: the alarm %.3f s after the last packet, era keys %u -> %u",
                     at, keys0, held_keys(rx));
        } else if (which == 1) {
            ok = ok && in_time && c.injected == 2 && s->repeated == before.repeated + 1 && s->late == before.late + 1;
            snprintf(part[1], sizeof part[1], "a replay every 2.9 s (one a repeat that opens under the era key, one "
                     "late), poll timeouts between: %.3f s, keys %u -> %u", at, keys0, held_keys(rx));
        } else {
            ok = ok && in_time && c.timeouts == 0 && s->wrong_size > before.wrong_size &&
                 s->auth_failed > before.auth_failed;
            snprintf(part[2], sizeof part[2], "junk every 20 ms (wrong size, a made-up run, the run's id with a body "
                     "that does not open), so no poll timeout at all: %.3f s, keys %u -> %u", at, keys0,
                     held_keys(rx));
        }
        sim_free(sim);
    }

    /* D: a flood of junk with no time passing: the alarm by count wipes the keys of every era up to the
     * peer's newest, keeping a key that came in ahead of its era; the silence alarm takes that one later. */
    {
        sim_t      *sim = sim_new(mode, 53);
        node_t     *enc = sim->enclave;
        receiver_t *rx  = &enc->peer.receiver;
        sim_key_up(sim);
        sim_run(sim, era_ticks(sim), NONE, NONE);
        end_on_data_row(sim);
        uint8_t  d[PACKET_BYTES_MAX_CHANNEL];
        unsigned keys0    = held_keys(rx);
        uint64_t stall0   = rx_stats(enc)->stall_alarms, silence0 = rx_stats(enc)->silence_alarms;
        uint64_t high_era = atomic_load(&rx->high) / era_packets(ch);
        junk_of_run(sim, d, atomic_load(&sim->external->peer.sender.tx_counter) + 1);
        for (uint64_t i = 0; i <= thresh; i++) {
            node_receive(enc, d, ch->packet_bytes);
        }
        bool up_to_high_gone = true;
        for (unsigned i = 0; i < KEEP_ERAS; i++) {
            up_to_high_gone = up_to_high_gone && !(rx->era_keys[i].valid && rx->era_keys[i].era <= high_era);
        }
        unsigned    kept     = held_keys(rx);
        bool        by_count = rx_stats(enc)->stall_alarms == stall0 + 1 && rx_stats(enc)->silence_alarms == silence0;
        quiet_ctx_t c        = {0};
        double      at       = run_quiet(sim, &c, 3.5);
        ok = ok && keys0 > 0 && up_to_high_gone && by_count && at > limit && held_keys(rx) == 0;
        snprintf(part[3], sizeof part[3], "%llu junk datagrams at one instant: the alarm by count, keys %u -> %u "
                 "(none for an era up to the peer's), then the silence alarm -> %u", (unsigned long long)(thresh + 1),
                 keys0, kept, held_keys(rx));
        sim_free(sim);
    }

    /* F: the same flood a few blocks into an era, the genuine traffic going on either side of it: the
     * alarm wipes the key of the era under way, whose CT was reassembled before the era began.  The
     * carousel's next copy of that CT brings the key back, since forget_era_keys forgets the finished CTs
     * with the keys; kept as done, the copies would be ignored and the rest of the era would not open. */
    {
        sim_t      *sim = sim_new(mode, 55);
        node_t     *enc = sim->enclave, *ext = sim->external;
        receiver_t *rx  = &enc->peer.receiver;
        sim_key_up(sim);
        sim_run(sim, era_ticks(sim), NONE, NONE);
        era_pos_t early = {3u * ch->m, 6u * ch->m};
        sim_run_until(sim, fwd_at_era_pos, &early, era_ticks(sim) + 1, 1, NONE, NONE);
        end_on_data_row(sim);
        uint64_t g      = atomic_load(&rx->high) / era_packets(ch);
        uint64_t stall0 = rx_stats(enc)->stall_alarms;
        uint8_t  d[PACKET_BYTES_MAX_CHANNEL];
        junk_of_run(sim, d, atomic_load(&ext->peer.sender.tx_counter) + 1);
        for (uint64_t i = 0; i <= thresh; i++) {
            node_receive(enc, d, ch->packet_bytes);
        }
        bool     wiped = era_key(rx, g) == NULL && rx_stats(enc)->stall_alarms == stall0 + 1;
        uint64_t nr0   = rx_stats(enc)->not_ready;
        sim_run_until(sim, fwd_era_past, &g, era_ticks(sim) + 1, 1, NONE, NONE);
        uint64_t unopened = rx_stats(enc)->not_ready - nr0;
        unsigned rows     = ext->peer.send_key_rows;
        uint64_t pass     = (era_carousel_fragments(ch, mode) + rows - 1) / rows;   /* blocks per carousel pass */
        bool     back     = era_key(rx, g) != NULL;
        ok = ok && wiped && back && unopened <= 2 * pass * ch->m;
        snprintf(part[5], sizeof part[5], "the same flood a few blocks into an era, traffic going on: the era's key "
                 "%s, %llu of its data packets unopened (at most %llu, two carousel passes)",
                 back ? "came back with the carousel's next copy of its CT" : "did not come back",
                 (unsigned long long)unopened, (unsigned long long)(2 * pass * ch->m));
        sim_free(sim);
    }

    /* G: twenty made-up runs ahead of every genuine packet from the start, as in test_link's cost comparison:
     * the alarm by count fires again and again while the link keys up, but new packets of the run, its key
     * rows, keep coming among the datagrams it counts, so it wipes nothing, and the key of the first keyed
     * era, which came in ahead of it, opens that era's data.  (Wiping at every alarm by count once took that
     * key just after the era's first key row, and its data was lost.) */
    {
        rng_t        mr  = rng_stream(0x5eed56);
        sim_t       *sim = sim_new(mode, 56);
        node_t      *enc = sim->enclave;
        size_t       n   = 100000, got0 = enc->got.len;
        uint8_t     *msg = random_message(&mr, n);
        copies_ctx_t c   = {&sim->rng, 20};
        node_feed(sim->external, msg, n);
        for (unsigned t = 0; t < 10 * era_ticks(sim) && enc->got.len - got0 < n; t += 10) {
            sim_run(sim, 10, (adversary_t){hook_copies, &c}, NONE);
        }
        const receiver_stats_t *s = rx_stats(enc);
        bool intact = got_equals(enc, got0, msg, n);
        ok = ok && s->stall_alarms > 0 && s->era_keys_retired == 0 && s->not_ready == 0 && intact;
        snprintf(part[6], sizeof part[6], "twenty made-up runs ahead of every packet from the start: %llu alarms by "
                 "count while the link keyed up, %llu era keys wiped, %llu data packets unopened, data %s",
                 (unsigned long long)s->stall_alarms, (unsigned long long)s->era_keys_retired,
                 (unsigned long long)s->not_ready, intact ? "intact" : "lost");
        free(msg);
        sim_free(sim);
    }

    /* E: the control.  Genuine traffic with junk every 20 ms: no alarm, data intact. */
    {
        rng_t    mr  = rng_stream(0x5eed50);
        sim_t   *sim = sim_new(mode, 54);
        node_t  *enc = sim->enclave;
        sim_key_up(sim);
        uint8_t  a[100], d[PACKET_BYTES_MAX_CHANNEL];
        memset(a, 0xA5, sizeof a);
        junk_of_run(sim, d, atomic_load(&sim->external->peer.sender.tx_counter) + 7);
        size_t   n      = 2000000, got0 = enc->got.len;
        uint8_t *msg    = random_message(&mr, n);
        uint64_t stall0 = rx_stats(enc)->stall_alarms;
        quiet_ctx_t c   = {.pass = true, .every_ns = UINT64_C(20000000), .inject = {a, d},
                           .inject_size = {sizeof a, ch->packet_bytes}, .n_inject = 2};
        node_feed(sim->external, msg, n);
        run_quiet(sim, &c, 4.0);
        sim_drain(sim, NONE, NONE);
        bool control = rx_stats(enc)->stall_alarms == stall0 && got_equals(enc, got0, msg, n);
        ok = ok && control;
        snprintf(part[4], sizeof part[4], "genuine traffic with junk every 20 ms for 4 s: %s",
                 control ? "no alarm, data intact" : "an alarm, or data lost");
        free(msg);
        sim_free(sim);
    }
    pass_fail("Junk and replays against the silence alarm", ok,
              "forward channel cut, silence limit %.2f s (STALL_ERAS eras): %s; %s; %s; %s; %s; %s; %s", limit,
              part[0], part[1], part[2], part[3], part[5], part[6], part[4]);
}

/* One tick, with the external's engine stepped or held up. */
static void tick_holding(sim_t *sim, bool external_engine)
{
    uint8_t p[PACKET_BYTES_MAX_CHANNEL];
    node_t *ext = sim->external, *enc = sim->enclave;
    for (unsigned i = 0; i < FWD_PER_TICK; i++) {
        node_send(ext, p);
        sim->clock_ns += (uint64_t)ext->peer.send_channel->interval_us * 1000;
        if (++sim->fwd_sent % ENGINE_EVERY == 0) {
            node_step(enc);
            if (external_engine) {
                node_step(ext);
            }
        }
        node_receive(enc, p, ext->peer.send_channel->packet_bytes);
    }
    node_send(enc, p);
    node_receive(ext, p, enc->peer.send_channel->packet_bytes);
    sim->ticks++;
}

/* 25. The sending engine held up (a slow disk write, or no CPU) with data queued (PROTOCOL-edge.md 4.1, 6.3). */
static void s_engine_held(link_mode_t mode)
{
    static const double stalls[] = {1.8, 2.0, 2.5, 3.0, 4.0};
    char                each[128] = "";
    bool                ok        = true;
    for (unsigned v = 0; v < sizeof stalls / sizeof stalls[0]; v++) {
        rng_t       mr  = rng_stream(0x5eed60 + v);
        sim_t      *sim = sim_new(mode, 60 + v);
        node_t     *enc = sim->enclave, *ext = sim->external;
        receiver_t *rx  = &enc->peer.receiver;
        sim_key_up(sim);
        sim_run(sim, 200, NONE, NONE);
        for (uint64_t g = node_era(ext); node_era(ext) == g;) {     /* from the start of an era */
            sim_run(sim, 1, NONE, NONE);
        }
        size_t   n     = 6000000, got0 = enc->got.len;
        uint8_t *msg   = random_message(&mr, n);
        uint64_t nr0   = rx->stats.not_ready, lost0 = rx->stats.lost_blocks;
        uint64_t late0 = ext->peer.sender.stats.snapshot_late;
        node_feed(ext, msg, n);
        for (unsigned t = 0; t < (unsigned)(stalls[v] * era_ticks(sim)); t++) {
            tick_holding(sim, false);
        }
        sim_drain(sim, NONE, NONE);
        uint64_t unopened = rx->stats.not_ready - nr0;
        bool     intact   = got_equals(enc, got0, msg, n) && enc->got.len == got0 + n &&
                            rx->stats.lost_blocks == lost0 && unopened == 0 &&
                            ext->peer.sender.stats.snapshot_late > late0;
        ok = ok && intact;
        size_t used = strlen(each);
        snprintf(each + used, sizeof each - used, "%s%.1f%s", v == 0 ? "" : ", ", stalls[v],
                 intact ? "" : " (lost)");
        free(msg);
        sim_free(sim);
    }
    pass_fail("Holding up the sending engine", ok,
              "the external's engine held up for %s eras with 6 MB queued (its snapshots late), then let go: the "
              "data waited and was delivered intact, no block lost and no data packet sealed under a key the "
              "enclave could not have (0 unopened)", each);
}

/*
 * An injector that cannot drop: ahead of every genuine forward packet it puts a packet of a made-up run at
 * a data-row position, then one at a key-row position, so a trial of either kind goes to one of its
 * packets unless the trial's spacing lands exactly on the genuine one.
 */
typedef struct {
    rng_t   *rng;
    bool     on;
    uint64_t injected;
} starve_ctx_t;

static void hook_starve(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    starve_ctx_t    *c  = ctx;
    const channel_t *ch = to->peer.receiver.channel;
    if (c->on) {
        for (int kind = 1; kind >= 0; kind--) {
            uint8_t j[PACKET_BYTES_MAX_CHANNEL], run[RUN_ID_BYTES];
            rng_bytes(c->rng, run, sizeof run);
            wire_pack_header(j, run, (UINT64_C(1) << 62) / ch->m * ch->m + (kind == 0 ? 0 : ch->m - 1));
            rng_bytes(c->rng, j + HEADER_BYTES, size - HEADER_BYTES);
            node_receive(to, j, size);
            c->injected++;
        }
    }
    node_receive(to, p, size);
}

static bool enclave_adopted(sim_t *sim, void *ctx)
{
    (void)ctx;
    return rx_stats(sim->enclave)->runs >= 1;
}

/* 26. Starving the trials of a new run (PROTOCOL-edge.md 5.3). */
static void s_trial_starve(link_mode_t mode)
{
    uint64_t packets[2], injected = 0, tried = 0;
    for (unsigned attack = 0; attack < 2; attack++) {
        sim_t *sim = sim_new(mode, 70);
        sim_key_up(sim);
        sim_run(sim, 300, NONE, NONE);
        sim_replace(sim, &sim->enclave);                       /* the enclave restarts: no run of the peer yet */
        starve_ctx_t c    = {&sim->rng, attack == 1, 0};
        uint64_t     fwd0 = sim->fwd_sent;
        sim_run_until(sim, enclave_adopted, NULL, 10 * era_ticks(sim), 1, (adversary_t){hook_starve, &c}, NONE);
        packets[attack] = enclave_adopted(sim, NULL) ? sim->fwd_sent - fwd0 : UINT64_MAX;
        if (attack) {
            injected = c.injected;
            tried    = rx_stats(sim->enclave)->auth_failed;
        }
        sim_free(sim);
    }
    const channel_t *ch = channel_for(ROLE_EXTERNAL, true);
    bool ok = packets[0] <= ch->m && packets[1] <= 3 * era_packets(ch);    /* the trials once starved it for good */
    pass_fail("Starving the trials of a new run", ok,
              "the enclave restarted; ahead of every genuine forward packet an injector puts a packet of a made-up "
              "run at a data-row and at a key-row position, to take every trial: the trials' random spacing still "
              "lands on a genuine key row, and the external's run is adopted after %llu forward blocks (%llu packets "
              "injected, %llu tried and failed; without the injector, after %llu packets)",
              (unsigned long long)(packets[1] / ch->m), (unsigned long long)injected, (unsigned long long)tried,
              (unsigned long long)packets[0]);
}

/* ------------------------------------------------------------------------ */
/* The live scenarios: real peers over loopback                             */
/* ------------------------------------------------------------------------ */

static const char *cdslink_path;
static bool        verbose;

static void sleep_ms(long ms)
{
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

/** A loopback UDP socket bound to a free port, with a receive timeout. */
static int bound_socket(uint16_t *port, int timeout_ms)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    struct timeval timeout = {.tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    int buffer_bytes = SOCKET_BUFFER_BYTES;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer_bytes, sizeof buffer_bytes);
    struct sockaddr_in local = {0};
    local.sin_family      = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length      = sizeof local;
    if (bind(fd, (struct sockaddr *)&local, sizeof local) != 0 ||
        getsockname(fd, (struct sockaddr *)&local, &length) != 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    *port = ntohs(local.sin_port);
    return fd;
}

static uint16_t free_port(void)
{
    uint16_t port = 0;
    int      fd   = bound_socket(&port, 1);
    if (fd >= 0) {
        close(fd);
    }
    return port;
}

typedef struct {
    role_t      role;
    link_mode_t mode;
    uint16_t    listen, dest;
    int         stdin_fd, stdout_fd, stderr_fd;   /* -1: /dev/null */
    bool        insecure_k0_data;
} spawn_t;

/** Starts one `cdslink` peer.  @return its pid, or -1 */
static pid_t spawn_peer(const spawn_t *s)
{
    char listen_text[8], dest_text[32], pps_text[16];
    snprintf(listen_text, sizeof listen_text, "%u", s->listen);
    snprintf(dest_text, sizeof dest_text, "127.0.0.1:%u", s->dest);
    snprintf(pps_text, sizeof pps_text, "%ld", preset_pps(channel_for(s->role, true)));
    const char *argv[20];
    int         n = 0;
    argv[n++] = cdslink_path;
    argv[n++] = "--role";   argv[n++] = role_name(s->role);
    argv[n++] = "--secret"; argv[n++] = PASSPHRASE;
    argv[n++] = "--listen"; argv[n++] = listen_text;
    argv[n++] = "--dest";   argv[n++] = dest_text;
    argv[n++] = "--pps";    argv[n++] = pps_text;
    argv[n++] = "--mode";   argv[n++] = mode_name(s->mode);
    if (s->insecure_k0_data) {
        argv[n++] = "--insecure-k0-data";
    }
    argv[n] = NULL;

    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        int null_fd = open("/dev/null", O_RDWR);
        dup2(s->stdin_fd >= 0 ? s->stdin_fd : null_fd, STDIN_FILENO);
        dup2(s->stdout_fd >= 0 ? s->stdout_fd : null_fd, STDOUT_FILENO);
        if (s->stderr_fd >= 0) {
            dup2(s->stderr_fd, STDERR_FILENO);
        } else if (!verbose) {
            dup2(null_fd, STDERR_FILENO);
        }
        for (int fd = 3; fd < 1024; fd++) {
            close(fd);
        }
        execv(cdslink_path, (char *const *)argv);
        _exit(127);
    }
    return pid;
}

static void stop_peer(pid_t pid, int *status)
{
    kill(pid, SIGINT);
    waitpid(pid, status, 0);
}

/** A temporary file, already unlinked.  @return its descriptor */
static int temp_file(void)
{
    char path[] = "/tmp/cdslink-threats-XXXXXX";
    int  fd     = mkstemp(path);
    if (fd < 0) {
        perror("mkstemp");
        exit(2);
    }
    unlink(path);
    return fd;
}

static void read_file(int fd, buf_t *out)
{
    uint8_t chunk[65536];
    lseek(fd, 0, SEEK_SET);
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n <= 0) {
            break;
        }
        buf_add(out, chunk, (size_t)n);
    }
}

typedef struct {
    int            fd;
    const uint8_t *data;       /* NULL: random bytes until the pipe breaks */
    size_t         length;
    atomic_bool   *stop;
} feed_t;

static void *feed_thread(void *arg)
{
    feed_t *f = arg;
    if (f->data != NULL) {
        size_t off = 0;
        while (off < f->length) {
            ssize_t n = write(f->fd, f->data + off, f->length - off);
            if (n <= 0 && errno != EINTR) {
                break;
            }
            off += n > 0 ? (size_t)n : 0;
        }
    } else {
        rng_t   r = rng_stream(0xfeed);
        uint8_t chunk[4096];
        while (!atomic_load(f->stop)) {
            rng_bytes(&r, chunk, sizeof chunk);
            if (write(f->fd, chunk, sizeof chunk) <= 0 && errno != EINTR) {
                break;
            }
        }
    }
    close(f->fd);
    return NULL;
}

/* The ticks a DEBUG peer reported missing at exit, from its standard error in `fd`; -1 if not found. */
static long long missed_ticks(int fd)
{
    buf_t     err    = {0};
    long long missed = -1;
    read_file(fd, &err);
    buf_add(&err, "", 1);
    const char *line = strstr((const char *)err.b, "missed ticks ");
    if (line == NULL || sscanf(line, "missed ticks %lld", &missed) != 1) {
        missed = -1;
    }
    if (verbose) {
        fprintf(stderr, "%s", (const char *)err.b);    /* as when the peer wrote to this terminal */
    }
    buf_free(&err);
    return missed;
}

/*
 * 27. The send rate does not depend on the data: a lone external peer, idle and then busy.  For each half it
 * also reports the peer's missed ticks and the longest the reading loop went without a packet, so a short
 * count can be traced to the sender (missed ticks) or to this process (a long wait with none missed).
 */
static void live_rate(link_mode_t mode)
{
    const channel_t *ch = &CHANNEL_FORWARD;
    identity_t       id;
    session_identity((const uint8_t *)PASSPHRASE, strlen(PASSPHRASE), ROLE_ENCLAVE, mode, &id);
    long      counts[2] = {0, 0}, data[2] = {0, 0};
    long long missed[2] = {-1, -1};
    double    wait_ms[2] = {0, 0};
    bool      started   = true;
    for (int busy = 0; busy < 2; busy++) {
        uint16_t port;
        int      fd = bound_socket(&port, 100);
        int      in[2];
        if (fd < 0 || pipe(in) != 0) {
            started = false;
            break;
        }
        int err_fd = temp_file();
        /* With no partner the peer stays under K0; --insecure-k0-data lets it send its data there. */
        spawn_t spec = {ROLE_EXTERNAL, mode, free_port(), port, in[0], -1, err_fd, true};
        pid_t   pid  = spawn_peer(&spec);
        close(in[0]);
        atomic_bool stop = false;
        feed_t      f    = {in[1], NULL, 0, &stop};
        pthread_t   feeder;
        if (busy) {
            pthread_create(&feeder, NULL, feed_thread, &f);
        }
        sleep_ms(LIVE_SETTLE_MS);
        uint8_t    p[PACKET_BYTES_MAX_CHANNEL + 1], symbol[PAYLOAD_BYTES_MAX];
        run_keys_t keys;
        bool       have_run = false;
        while (recv(fd, p, sizeof p, MSG_DONTWAIT) > 0) {           /* what queued while it started */
        }
        double end = seconds_now() + LIVE_RATE_MS / 1000.0, last = seconds_now();
        while (seconds_now() < end) {
            ssize_t n = recv(fd, p, sizeof p, 0);
            if (n != ch->packet_bytes) {
                continue;
            }
            double now = seconds_now();
            if ((now - last) * 1000.0 > wait_ms[busy]) {
                wait_ms[busy] = (now - last) * 1000.0;
            }
            last = now;
            counts[busy]++;
            if (!have_run) {
                run_keys_derive(id.psk, id.static_ss, p + OFFSET_RUN_ID, &keys);
                have_run = true;
            }
            uint8_t        type;
            const uint8_t *body;
            size_t         len;
            if (wire_open(keys.K0, p, ch->packet_bytes, symbol) &&
                symbol_parse(symbol, ch->payload_bytes, &type, &body, &len) && type == T_APP && len > 0) {
                data[busy]++;
            }
        }
        int status;
        stop_peer(pid, &status);
        missed[busy] = missed_ticks(err_fd);
        close(err_fd);
        atomic_store(&stop, true);
        if (busy) {
            pthread_join(feeder, NULL);
        } else {
            close(in[1]);
        }
        close(fd);
        started = started && counts[busy] > 0;
    }
    double ratio = counts[0] > 0 ? (double)counts[1] / (double)counts[0] : 0.0;
    pass_fail("Send rate independent of data", started && ratio >= 0.97 && ratio <= 1.03 && data[0] == 0 && data[1] > 0,
              "idle %ld packets vs busy %ld (%ld carrying data) in %.1f s (ratio %.3f); peer's missed ticks %lld and "
              "%lld, longest wait for a packet %.1f and %.1f ms%s",
              counts[0], counts[1], data[1], LIVE_RATE_MS / 1000.0, ratio, missed[0], missed[1], wait_ms[0], wait_ms[1],
              started ? "" : "; a peer did not start (real-time priority?)");
}

typedef struct {
    int                in_fd, out_fd;
    struct sockaddr_in to;
    const channel_t   *ch;
    double             inject;     /* chance of an injected packet per genuine one */
    atomic_bool        stop;
    rng_t              rng;
    uint64_t           block;
    unsigned           in_block;
    uint8_t            history[LIVE_HISTORY][PACKET_BYTES_MAX_CHANNEL];
    unsigned           n_history, kind;
    unsigned           forwarded, dropped, corrupted, forged, future, unknown, replayed;
} relay_t;

static void relay_send(relay_t *r, const uint8_t *p)
{
    sendto(r->out_fd, p, r->ch->packet_bytes, 0, (struct sockaddr *)&r->to, sizeof r->to);
}

/** One genuine packet: dropped or corrupted within r - 1 of its block, and an injection beside it now and then. */
static void relay_packet(relay_t *r, uint8_t *p)
{
    size_t size = r->ch->packet_bytes;
    pos_t  at   = pos_of(r->ch, p);
    if (at.block != r->block) {
        r->block    = at.block;
        r->in_block = 0;
    }
    bool sent = false;
    if (r->in_block < r->ch->r - 1u) {               /* never more than the code promises to repair */
        double x = rng_unit(&r->rng);
        if (x < 0.04) {
            r->in_block++;
            r->dropped++;
            sent = true;
        } else if (x < 0.06) {
            uint8_t b[PACKET_BYTES_MAX_CHANNEL];
            memcpy(b, p, size);
            b[rng_below(&r->rng, (uint32_t)size)] ^= 1;
            relay_send(r, b);
            r->in_block++;
            r->corrupted++;
            sent = true;
        }
    }
    if (!sent) {
        relay_send(r, p);
        memcpy(r->history[r->n_history++ % LIVE_HISTORY], p, size);
        r->forwarded++;
    }
    if (rng_unit(&r->rng) < r->inject) {
        uint8_t q[PACKET_BYTES_MAX_CHANNEL];
        switch (r->kind++ % 4) {
        case 0:                                         /* random bytes */
            rng_bytes(&r->rng, q, size);
            r->forged++;
            break;
        case 1:                                         /* the real run id, 10 million counters ahead */
            memcpy(q, p, HEADER_BYTES);
            store_u64_be(q + OFFSET_COUNTER, at.counter + 10000000);
            rng_bytes(&r->rng, q + HEADER_BYTES, size - HEADER_BYTES);
            r->future++;
            break;
        case 2: {                                       /* a run id never seen, above the high-water mark */
            uint8_t run[RUN_ID_BYTES];
            rng_bytes(&r->rng, run, sizeof run);
            wire_pack_header(q, run, at.counter + 10u * r->ch->m);
            rng_bytes(&r->rng, q + HEADER_BYTES, size - HEADER_BYTES);
            r->unknown++;
            break;
        }
        default:                                        /* a recent packet again */
            if (r->n_history == 0) {
                return;
            }
            memcpy(q, r->history[rng_below(&r->rng, r->n_history < LIVE_HISTORY ? r->n_history : LIVE_HISTORY)],
                   size);
            r->replayed++;
            break;
        }
        relay_send(r, q);
    }
}

static void *relay_thread(void *arg)
{
    relay_t *r = arg;
    uint8_t  p[PACKET_BYTES_MAX_CHANNEL + 1];
    while (!atomic_load(&r->stop)) {
        ssize_t n = recv(r->in_fd, p, sizeof p, 0);
        if (n == (ssize_t)r->ch->packet_bytes) {
            relay_packet(r, p);
        }
    }
    return NULL;
}

/* What a DEBUG peer reported about its receive side at exit. */
typedef struct {
    bool               found;
    unsigned long long lost, runs, eras_keyed;
} peer_report_t;

static peer_report_t parse_report(int fd)
{
    peer_report_t rep = {0};
    buf_t         err = {0};
    read_file(fd, &err);
    buf_add(&err, "", 1);
    const char *line = strstr((const char *)err.b, "  blocks: ");
    unsigned long long delivered, recovered, rejoins, objects;
    if (line != NULL &&
        sscanf(line, "  blocks: %llu delivered, %llu recovered, %llu lost; %llu runs, %llu rejoins, %llu key objects, "
                     "%llu eras keyed", &delivered, &recovered, &rep.lost, &rep.runs, &rejoins, &objects,
               &rep.eras_keyed) == 7) {
        rep.found = true;
    }
    if (verbose) {
        fprintf(stderr, "%s", (const char *)err.b);
    }
    buf_free(&err);
    return rep;
}

static int relay_open(relay_t *r, const channel_t *ch, uint16_t to_port, double inject, uint64_t seed, uint16_t *port)
{
    memset(r, 0, sizeof *r);
    r->in_fd  = bound_socket(port, 50);
    r->out_fd = socket(AF_INET, SOCK_DGRAM, 0);
    r->to.sin_family      = AF_INET;
    r->to.sin_port        = htons(to_port);
    r->to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    r->ch     = ch;
    r->inject = inject;
    r->rng    = rng_stream(seed);
    r->block  = UINT64_MAX;
    atomic_init(&r->stop, false);
    return r->in_fd >= 0 && r->out_fd >= 0 ? 0 : -1;
}

/* 28. A live attack on both directions at once. */
static void live_attack(link_mode_t mode)
{
    rng_t    mr    = rng_stream(0x11fe);
    size_t   n_f   = 300000, n_b = 30000;
    uint8_t *msg_f = random_message(&mr, n_f), *msg_b = random_message(&mr, n_b);
    relay_t *rf = calloc(1, sizeof *rf), *rb = calloc(1, sizeof *rb);
    uint16_t enc_port = free_port(), ext_port = free_port(), rf_port, rb_port;
    /* Injections at about the Python's rate: some 170 a second into each direction. */
    if (relay_open(rf, &CHANNEL_FORWARD, enc_port, 0.08, 7, &rf_port) != 0 ||
        relay_open(rb, &CHANNEL_BACKWARD, ext_port, 0.33, 8, &rb_port) != 0) {
        pass_fail("Live attack, both directions", false, "the relays could be set up");
        return;
    }
    int out_e = temp_file(), out_x = temp_file(), err_e = temp_file(), err_x = temp_file();
    int in_e[2], in_x[2];
    if (pipe(in_e) != 0 || pipe(in_x) != 0) {
        perror("pipe");
        exit(2);
    }
    spawn_t se = {ROLE_ENCLAVE, mode, enc_port, rb_port, in_e[0], out_e, err_e, false};
    spawn_t sx = {ROLE_EXTERNAL, mode, ext_port, rf_port, in_x[0], out_x, err_x, false};
    pthread_t tf, tb, fe, fx;
    pthread_create(&tf, NULL, relay_thread, rf);
    pthread_create(&tb, NULL, relay_thread, rb);
    pid_t pe = spawn_peer(&se), px = spawn_peer(&sx);
    close(in_e[0]);
    close(in_x[0]);
    atomic_bool never = false;
    feed_t      f_e   = {in_e[1], msg_b, n_b, &never}, f_x = {in_x[1], msg_f, n_f, &never};
    pthread_create(&fe, NULL, feed_thread, &f_e);
    pthread_create(&fx, NULL, feed_thread, &f_x);
    sleep_ms(LIVE_ATTACK_S * 1000L);
    int st_e, st_x;
    stop_peer(px, &st_x);
    stop_peer(pe, &st_e);
    pthread_join(fe, NULL);
    pthread_join(fx, NULL);
    atomic_store(&rf->stop, true);
    atomic_store(&rb->stop, true);
    pthread_join(tf, NULL);
    pthread_join(tb, NULL);

    buf_t got_e = {0}, got_x = {0};
    read_file(out_e, &got_e);
    read_file(out_x, &got_x);
    peer_report_t re = parse_report(err_e), rx = parse_report(err_x);
    bool intact = got_e.len == n_f && memcmp(got_e.b, msg_f, n_f) == 0 && got_x.len == n_b &&
                  memcmp(got_x.b, msg_b, n_b) == 0;
    /* A sender puts data only under era keys, and a receiver delivers only what opened under one, so
     * intact data both ways means both directions were keyed; the peers' reports say how many eras. */
    bool keyed = re.found && rx.found && re.eras_keyed >= 1 && rx.eras_keyed >= 1;
    pass_fail("Live attack, both directions", intact && keyed,
              "drop %u, corrupt %u, forged %u, far-future %u, unknown run %u, replay %u; delivered fwd %zu/%zu bwd "
              "%zu/%zu bytes; lost blocks fwd %llu bwd %llu; eras keyed fwd %llu bwd %llu; runs adopted fwd %llu "
              "bwd %llu%s",
              rf->dropped + rb->dropped, rf->corrupted + rb->corrupted, rf->forged + rb->forged,
              rf->future + rb->future, rf->unknown + rb->unknown, rf->replayed + rb->replayed, got_e.len, n_f,
              got_x.len, n_b, re.lost, rx.lost, re.eras_keyed, rx.eras_keyed, re.runs, rx.runs,
              re.found && rx.found ? "" : "; no statistics (a peer did not start, or not a DEBUG build)");
    close(rf->in_fd);
    close(rf->out_fd);
    close(rb->in_fd);
    close(rb->out_fd);
    close(out_e);
    close(out_x);
    close(err_e);
    close(err_x);
    buf_free(&got_e);
    buf_free(&got_x);
    free(rf);
    free(rb);
    free(msg_f);
    free(msg_b);
}

/* ------------------------------------------------------------------------ */
/* Main                                                                     */
/* ------------------------------------------------------------------------ */

/* 29 (run with the offline scenarios). Replaying the blocks a re-adoption resets the window back to
 *     (C only).  An attacker on the path holds K0 (one end's long-term keys, as in PROTOCOL-edge.md
 *     5.6) and has recorded the live run.  It gets a made-up run adopted just above the high-water
 *     mark, so the live run's next packet is adopted again; adoption resets the reorder window
 *     REORDER_WINDOW blocks back.  Recorded packets of those blocks belong to the current run, so
 *     they are checked against the window, not the mark: replaying them (key rows first, which
 *     rebuild the era key, then data rows) delivers their data a second time.  A documented
 *     weakness against a key holder; no new data is exposed. */
static void s_window_reset_replay(link_mode_t mode)
{
    sim_t           *sim = sim_new(mode, 41);
    node_t          *enc = sim->enclave, *ext = sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    receiver_t      *rx  = &enc->peer.receiver;
    unsigned         m   = ch->m, kr = rx->config.key_rows;
    size_t           pb  = ch->packet_bytes;
    sim_key_up(sim);

    size_t    N = 4000000;                                      /* enough that the reset-back blocks carry data, not decoys */
    uint8_t  *msg = random_message(&sim->rng, N);
    node_feed(ext, msg, N);                                    /* node_feed copies it */
    free(msg);
    log_ctx_t tap = {.expect = pb};
    sim_run(sim, 3 * era_ticks(sim) / 2, (adversary_t){hook_log, &tap}, NONE);

    /* A second run adopted just above the mark, then the live run re-adopted. */
    uint8_t  run2[RUN_ID_BYTES], rt[32], k0[32], p[PACKET_BYTES_MAX_CHANNEL];
    rng_bytes(&sim->rng, run2, sizeof run2);
    kdf_root(enc->peer.id.psk, run2, enc->peer.id.static_ss, rt);
    kdf_packet_key(rt, ZERO32, k0);
    uint64_t c0 = (atomic_load(&rx->high) / m + 1) * m;
    seal_by_hand(p, k0, run2, c0, T_APP, "x", 1, ch);
    node_receive(enc, p, pb);
    uint64_t runs1  = rx_stats(enc)->runs;
    unsigned waited = 0;
    while (rx_stats(enc)->runs < runs1 + 1 && waited < 10 * m) {
        sim_fwd(sim, 1, (adversary_t){hook_log, &tap}, NULL);
        node_step(enc);
        waited++;
    }
    bool     readopted = rx_stats(enc)->runs == runs1 + 1;
    unsigned recorded  = (unsigned)(tap.wire.len / pb);
    uint64_t nb   = rx->window.next_block;

    /* Replay the region's key rows, stepping the engine, to rebuild the era keys. */
    for (unsigned i = 0; i < recorded; i++) {
        const uint8_t *pk = tap.wire.b + (size_t)i * pb;
        uint64_t cnt = load_u64_be(pk + OFFSET_COUNTER);
        if (cnt / m >= nb && cnt % m < kr) {
            node_receive(enc, pk, pb);
            node_step(enc);
        }
    }
    for (int t = 0; t < 8; t++) {
        node_step(enc);
    }
    drain_keys(rx);

    /* Replay the region block by block, oldest first, so each completes before the next advances the stream. */
    size_t   got_before = enc->got.len;
    uint64_t blocks0 = rx_stats(enc)->delivered_blocks + rx_stats(enc)->recovered_blocks;
    uint64_t top = atomic_load(&rx->high) / m;
    for (uint64_t b = nb; b <= top; b++) {
        for (unsigned i = 0; i < recorded; i++) {
            const uint8_t *pk = tap.wire.b + (size_t)i * pb;
            if (load_u64_be(pk + OFFSET_COUNTER) / m == b) {
                node_receive(enc, pk, pb);
            }
        }
        node_step(enc);
    }
    node_step(enc);
    drain_keys(rx);

    size_t   got_after = enc->got.len;
    uint64_t blocks1   = rx_stats(enc)->delivered_blocks + rx_stats(enc)->recovered_blocks;

    /* The re-delivered bytes repeat data delivered live: find their first 256 bytes in the earlier output. */
    bool redelivered = readopted && got_after > got_before && blocks1 > blocks0;
    bool duplicate   = false;
    if (redelivered) {
        size_t grew  = got_after - got_before;
        size_t probe = grew < 256 ? grew : 256;
        for (size_t o = 0; o + probe <= got_before; o++) {
            if (memcmp(enc->got.b + o, enc->got.b + got_before, probe) == 0) {
                duplicate = true;
                break;
            }
        }
    }
    rec("Replaying the window-reset blocks", false, redelivered && duplicate ? "GAP" : "FAIL",
        "a party holding K0 adopts a second run above the mark; the live run is re-adopted and its window "
        "resets %u blocks back; replaying the recorded reset-back blocks delivers %llu blocks (%zu bytes) a "
        "second time, a repeat of data delivered live, with no new data (PROTOCOL-edge.md 5.6)",
        (unsigned)REORDER_WINDOW, (unsigned long long)(blocks1 - blocks0), got_after - got_before);
    buf_free(&tap.wire);
    sim_free(sim);
}

static void (*const offline[])(link_mode_t) = {
    s_reading_and_volume, s_inject_random, s_forge_header, s_corrupt, s_drop, s_replay_within, s_reorder,
    s_far_future, s_unknown_runs, s_replay_old_run, s_forward_secrecy, s_break_in, s_stolen_psk, s_restart,
    s_stolen_identity, s_key_rows, s_loss_detection, s_delay, s_quantum_passive, s_quantum_active, s_replay_awaited,
    s_silence, s_engine_held, s_trial_starve, s_window_reset_replay,
};

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s PATH_TO_CDSLINK_DBG [--offline] [pq|classical ...]\n", argv[0]);
        return 2;
    }
    cdslink_path = argv[1];
    verbose      = getenv("THREATS_VERBOSE") != NULL;
    bool        live = true;
    link_mode_t modes[2];
    int         n_modes = 0;
    for (int i = 2; i < argc; i++) {
        bool classical = strcmp(argv[i], "classical") == 0;
        if (strcmp(argv[i], "--offline") == 0) {
            live = false;
        } else if (classical || strcmp(argv[i], "pq") == 0) {
            link_mode_t mode = classical ? MODE_CLASSICAL : MODE_PQ;
            if (n_modes == 0 || modes[0] != mode) {            /* a mode named twice runs once */
                if (n_modes < 2) {
                    modes[n_modes++] = mode;
                }
            }
        } else {
            fprintf(stderr, "usage: %s PATH_TO_CDSLINK_DBG [--offline] [pq|classical ...]\n", argv[0]);
            return 2;
        }
    }
    if (n_modes == 0) {
        modes[n_modes++] = MODE_PQ;        /* classical mode is deprecated and switched off: only when named */
    }
    signal(SIGPIPE, SIG_IGN);
    sim_stdout = fopen("/dev/null", "w");
    sim_stderr = verbose ? stderr : sim_stdout;
    if (sim_stdout == NULL) {
        perror("/dev/null");
        return 2;
    }

    printf("host: %ld CPU core(s) visible\n", sysconf(_SC_NPROCESSORS_ONLN));
    int total_fail = 0;
    for (int mi = 0; mi < n_modes; mi++) {
        link_mode_t mode = modes[mi];
        printf("\n=== THREAT SUITE - %s mode ===\n", mode_name(mode));
        fflush(stdout);
        n_results = 0;
        for (size_t i = 0; i < sizeof offline / sizeof offline[0]; i++) {
            offline[i](mode);
        }
        if (live) {
            live_rate(mode);
            live_attack(mode);
        }
        if (mi == 0) {
            printf("One scenario per adversary capability.  PASS: the stated outcome was measured.  GAP: a weakness\n"
                   "the specification documents.  FAIL: an outcome other than the one stated.\n");
        }
        int n_fail = 0, n_gap = 0;
        for (int i = 0; i < n_results; i++) {
            printf("\n  %-4s  %s\n", results[i].status, results[i].name);
            print_wrapped(results[i].evidence, 8, 92);
            n_fail += strcmp(results[i].status, "FAIL") == 0;
            n_gap += strcmp(results[i].status, "GAP") == 0;
        }
        printf("\n  -> %d scenarios, %d unexpected failures, %d documented gaps%s\n", n_results, n_fail, n_gap,
               live ? "" : " (offline only: the two live scenarios were skipped)");
        fflush(stdout);
        test_seed_report("  ");
        total_fail += n_fail;
    }
    return total_fail == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
