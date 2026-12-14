/*
 * link_sim.h -- both ends of the link in one process, without sockets or
 * threads, built from the program's own sources: peer.c, sender.c and
 * receiver.c are #included here, so their static per-packet functions can be
 * called.  A simulator plays the network: it takes each packet one end's
 * transmit side prepares and hands it, through an optional adversary hook, to
 * the other end's receive path, stepping each end's engine every millisecond
 * of simulated time.  Forward and backward packets go 4:1, the ratio of the
 * two presets' rates (2,000 and 500 a second).  The receive path reads the
 * simulated time where the real loop reads the clock (the silence alarm);
 * the real loop's poll timeouts happen only where a scenario calls
 * node_idle().
 *
 * Shared by the threat suite (test_threats.c), the per-packet benchmark
 * (bench_link.c), the demo recorder (demo_record.c) and the receive path's
 * unit test (test_receiver.c).  Include it once per
 * program, after the system headers.
 * Its functions are static inline, so a program need not use them all.
 */
#ifndef LINK_SIM_H
#define LINK_SIM_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bytes.h"
#include "constants.h"
#include "kdf.h"
#include "keyframe.h"
#include "wire.h"


/* ------------------------------------------------------------------------ */
/* The program's sources, compiled into this file                           */
/* ------------------------------------------------------------------------ */

typedef struct {
    uint8_t *b;
    size_t   len, cap;
} buf_t;

static inline void buf_add(buf_t *x, const void *p, size_t n)
{
    if (x->len + n > x->cap) {
        size_t cap = x->cap ? x->cap : 4096;
        while (cap < x->len + n) {
            cap *= 2;
        }
        x->b = realloc(x->b, cap);
        if (x->b == NULL) {
            perror("realloc");
            exit(2);
        }
        x->cap = cap;
    }
    memcpy(x->b + x->len, p, n);
    x->len += n;
}

static inline void buf_free(buf_t *x)
{
    free(x->b);
    memset(x, 0, sizeof *x);
}

/*
 * The receive path writes delivered bytes with fwrite(..., stdout) and its
 * alarms with fprintf(stderr, ...).  Inside receiver.c both are redirected:
 * delivered bytes go to the receiving end's buffer (sim_sink), alarms to
 * /dev/null unless THREATS_VERBOSE is set.  Every AEAD open it makes is
 * counted, so a scenario can show that a packet was dropped before any
 * cryptography (the Python suite swaps in a counting AEAD for the same).
 */
static buf_t   *sim_sink;
static FILE    *sim_stdout, *sim_stderr;
static uint64_t sim_aead_opens;

static inline size_t sim_fwrite(const void *p, size_t size, size_t n, FILE *f)
{
    (void)f;
    if (sim_sink != NULL) {
        buf_add(sim_sink, p, size * n);
    }
    return n;
}

static inline bool sim_wire_open(const uint8_t key[32], const uint8_t *packet, size_t packet_bytes, uint8_t *symbol)
{
    sim_aead_opens++;
    return wire_open(key, packet, packet_bytes, symbol);
}

#include "../src/peer.c"
#include "../src/sender.c"

#pragma push_macro("stdout")
#pragma push_macro("stderr")
#undef stdout
#undef stderr
#define stdout    sim_stdout
#define stderr    sim_stderr
#define fwrite    sim_fwrite
#define wire_open sim_wire_open
/* receiver.c opens with its own #define _DEFAULT_SOURCE; glibc's <features.h> has already set it to 1
 * (under _GNU_SOURCE), and two different definitions draw a warning.  The system headers are read
 * by now, so the macro has done its work: drop it and let receiver.c define it afresh. */
#undef _DEFAULT_SOURCE
#include "../src/receiver.c"
#undef wire_open
#undef fwrite
#undef stdout
#undef stderr
#pragma pop_macro("stdout")
#pragma pop_macro("stderr")

/* ------------------------------------------------------------------------ */
/* Packets made and opened by hand                                          */
/* ------------------------------------------------------------------------ */

/** @return whether a packet of channel `ch` opens under `key` (an uncounted AEAD open) */
static inline bool opens(const uint8_t key[32], const uint8_t *packet, const channel_t *ch)
{
    uint8_t symbol[PAYLOAD_BYTES_MAX];
    return wire_open(key, packet, ch->packet_bytes, symbol);
}

/** Seals one symbol of `type` carrying `body` into a packet of channel `ch`, as an attacker with `key` could. */
static inline void seal_by_hand(uint8_t *out, const uint8_t key[32], const uint8_t run_id[RUN_ID_BYTES],
                                uint64_t counter, uint8_t type, const void *body, size_t length, const channel_t *ch)
{
    uint8_t symbol[PAYLOAD_BYTES_MAX];
    symbol_make(symbol, ch->payload_bytes, type, body, length);
    wire_seal(key, run_id, counter, symbol, ch->payload_bytes, out);
}

/* ------------------------------------------------------------------------ */
/* Parameters of the simulation                                             */
/* ------------------------------------------------------------------------ */

#define PASSPHRASE "threat-suite passphrase"

enum {
    FWD_PER_TICK  = 4,             /* forward packets per tick: 2,000 a second against 500 backward    */
    ENGINE_EVERY  = 2,             /* forward packets per engine step: 1 ms at 2,000 a second          */
    CT_RECORDS    = 16,            /* CT objects remembered per end, by era                             */
    SETTLE_TICKS  = 4 * BWD_M      /* after the last byte is taken: four backward blocks, ten forward   */
};

/* ------------------------------------------------------------------------ */
/* Seeded randomness                                                        */
/* ------------------------------------------------------------------------ */

/** xorshift64*: every scenario's adversary draws from a fixed seed. */
typedef struct {
    uint64_t s;
} rng_t;

static inline uint64_t rng_next(rng_t *r)
{
    uint64_t x = r->s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * UINT64_C(2685821657736338717);
}

static inline double rng_unit(rng_t *r)
{
    return (double)(rng_next(r) >> 11) / 9007199254740992.0;
}

static inline uint32_t rng_below(rng_t *r, uint32_t n)
{
    return (uint32_t)(rng_next(r) % n);
}

static inline void rng_bytes(rng_t *r, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        out[i] = (uint8_t)(rng_next(r) >> 56);
    }
}

static inline uint8_t *random_message(rng_t *r, size_t n)
{
    uint8_t *m = malloc(n);
    if (m == NULL) {
        perror("malloc");
        exit(2);
    }
    rng_bytes(r, m, n);
    return m;
}

/* ------------------------------------------------------------------------ */
/* One end of the link, without sockets or threads                          */
/* ------------------------------------------------------------------------ */

typedef struct {
    bool     valid;
    uint64_t era;
    size_t   len;
    uint8_t  obj[CT_OBJ_PQ_BYTES];     /* j(8) || CT */
} ct_record_t;

typedef struct {
    peer_t          peer;
    buf_t           got;               /* what its receive path delivered                       */
    buf_t           pending;           /* bytes fed and not yet in the stream                    */
    size_t          pending_pos;
    ct_record_t     cts[CT_RECORDS];   /* the CT(g) objects it sent, by era g                      */
    const uint64_t *clock;             /* the simulated time its receive path reads (sim_new and
                                          sim_replace set it); NULL: always 0, so no silence alarm */
} node_t;

/**
 * Sets up one end as peer_start() does (identity, run keys, engine, first
 * era's snapshot, receive state, transmit state), but opens no socket and
 * starts no thread.  The first counter comes from `clock_ns`, as from the wall
 * clock, at an era boundary; the run id from `rng`.
 */
static inline node_t *node_new(role_t role, link_mode_t mode, uint64_t clock_ns, rng_t *rng)
{
    node_t *n = calloc(1, sizeof *n);
    if (n == NULL) {
        perror("calloc");
        exit(2);
    }
    peer_t *p = &n->peer;
    p->config.role               = role;
    p->config.mode               = mode;
    p->config.passphrase         = PASSPHRASE;
    p->config.cpu                = -1;
    const channel_t *send_preset = channel_for(role, true);
    const channel_t *recv_preset = channel_for(role, false);
    p->config.packets_per_second = preset_pps(send_preset);
    if (!era_channel_at_rate(send_preset, preset_pps(send_preset), &p->send_at_rate) ||
        !era_channel_at_rate(recv_preset, preset_pps(recv_preset), &p->recv_at_rate)) {
        fprintf(stderr, "internal error: the presets do not fit the era schedule\n");
        exit(2);
    }
    p->send_channel  = &p->send_at_rate;
    p->recv_channel  = &p->recv_at_rate;
    p->send_key_rows = channel_key_rows(p->send_channel, mode);
    p->recv_key_rows = channel_key_rows(p->recv_channel, mode);
    atomic_init(&p->stop_requested, false);
    atomic_init(&p->receive_thread_done, false);
    ring_init(&p->objects, p->object_slots, OBJECT_RING_SLOTS, sizeof(key_object_t));
    ring_init(&p->keys_ring, p->key_slots, KEY_RING_SLOTS, sizeof(era_key_t));
    snapshot_box_init(&p->box);

    if (!session_identity((const uint8_t *)PASSPHRASE, strlen(PASSPHRASE), role, mode, &p->id)) {
        fprintf(stderr, "cannot derive the identity keys\n");
        exit(2);
    }
    uint8_t run_id[RUN_ID_BYTES];
    rng_bytes(rng, run_id, sizeof run_id);
    run_keys_derive(p->id.psk, p->id.static_ss, run_id, &p->keys);
    engine_init(&p->engine, mode, p->send_channel, &p->keys, &p->id.ex);

    uint64_t per_era   = era_packets(p->send_channel);
    p->first_counter   = (clock_ns + per_era - 1) / per_era * per_era;
    uint64_t first_era = p->first_counter / per_era;
    p->prepared_era    = first_era - 1;
    for (int attempt = 0; attempt < 8 && p->prepared_era != first_era; attempt++) {
        publish_era(p, first_era);
    }
    if (p->prepared_era != first_era) {
        fprintf(stderr, "cannot prepare the first era\n");
        exit(2);
    }

    /* The receive side, as receiver_start() sets it up. */
    receiver_t *rx = &p->receiver;
    rx->config.channel     = p->recv_channel;
    rx->config.key_rows    = p->recv_key_rows;
    memcpy(rx->config.psk, p->id.psk, 32);
    memcpy(rx->config.static_ss, p->id.static_ss, 32);
    memcpy(rx->config.own_run_id, p->keys.run_id, RUN_ID_BYTES);
    rx->config.objects_out = &p->objects;
    rx->config.keys_in     = &p->keys_ring;
    rx->channel            = p->recv_channel;
    if (!rs_init(&rx->rs, rx->channel->k, rx->channel->m)) {
        fprintf(stderr, "internal error: bad erasure-code parameters\n");
        exit(2);
    }
    atomic_init(&rx->high, 0);
    atomic_init(&rx->have_high, false);
    atomic_init(&rx->adoptions, 0);
    atomic_init(&rx->stop_requested, false);
    rx->config.peer_packets_per_second = preset_pps(recv_preset);
    rx->config.own_counter             = &p->sender.tx_counter;
    /* The key of the trials' spacing, deterministic: from the run id, so the simulator's random stream,
     * and with it every scenario's key material, is what it was before the spacing was random. */
    memcpy(rx->config.trial_key, p->keys.run_id, RUN_ID_BYTES);
    memcpy(rx->config.trial_key + RUN_ID_BYTES, p->keys.run_id, RUN_ID_BYTES);
    rx->trial_used    = sizeof rx->trial_stream;
    rx->alarmed_era   = UINT64_MAX;
    rx->stall_seen    = rx->seen;
    rx->fresh_seen    = rx->seen;
    rx->fresh_ns      = (int64_t)clock_ns;
    rx->silence_ns    = receiver_silence_ns(rx->channel, rx->config.peer_packets_per_second);
    rx->socket_fd     = -1;

    /* The transmit side, as sender_start() and the start of the transmit thread set it up. */
    sender_t *s = &p->sender;
    s->socket_fd                 = -1;
    s->config.packets_per_second = p->config.packets_per_second;
    s->config.cpu                = -1;
    s->config.channel            = p->send_channel;
    s->config.key_rows           = p->send_key_rows;
    s->config.first_counter      = p->first_counter;
    s->config.counter_limit      = UINT64_MAX;
    s->config.keys               = p->keys;
    s->config.box                = &p->box;
    s->channel                   = p->send_channel;
    s->block.block_id            = UINT64_MAX;
    atomic_init(&s->tx_counter, p->first_counter);
    atomic_init(&s->counter_limit, UINT64_MAX);
    atomic_init(&s->tx_era, first_era);
    atomic_init(&s->started, true);
    atomic_init(&s->stop_requested, false);
    stream_init(&s->stream);
    if (!rs_init(&s->rs, s->channel->k, s->channel->m)) {
        fprintf(stderr, "internal error: bad erasure-code parameters\n");
        exit(2);
    }
    prepare(s, p->first_counter);
    return n;
}

static inline void node_free(node_t *n)
{
    if (n != NULL) {
        buf_free(&n->got);
        buf_free(&n->pending);
        free(n);
    }
}

static inline void node_feed(node_t *n, const uint8_t *data, size_t length)
{
    buf_add(&n->pending, data, length);
}

static inline bool node_drained(node_t *n)
{
    return n->pending_pos == n->pending.len && stream_count(&n->peer.sender.stream) == 0;
}

/**
 * One tick of the transmit thread: the packet prepared for this counter goes
 * out (copied to `out`), then the next one is prepared.  The feeder keeps the
 * stream topped up from what was fed.
 */
static inline void node_send(node_t *n, uint8_t *out)
{
    sender_t *s = &n->peer.sender;
    uint64_t  c = atomic_load(&s->tx_counter);
    memcpy(out, s->packet, s->channel->packet_bytes);
    s->stats.packets++;
    count_sent_symbol(s, c);
    if (n->pending_pos < n->pending.len) {
        n->pending_pos += stream_write(&s->stream, n->pending.b + n->pending_pos, n->pending.len - n->pending_pos);
    }
    atomic_store(&s->tx_counter, c + 1);
    prepare(s, c + 1);
}

/* The simulated time, for the receive path's silence clock: the clock of the node being served. */
static const uint64_t *sim_time;

static inline int64_t sim_now_ns(void)
{
    return sim_time != NULL ? (int64_t)*sim_time : 0;
}

/** One datagram into the receive path, as receiver_run() hands it over. */
static inline void node_receive(node_t *n, const uint8_t *packet, size_t size)
{
    sim_sink = &n->got;
    sim_time = n->clock;
    receive_turn(&n->peer.receiver, packet, (ssize_t)size, sim_now_ns);
    sim_sink = NULL;
}

/** A poll timeout of the receive loop: nothing arrived for RECEIVE_POLL_US. */
static inline void node_idle(node_t *n)
{
    sim_sink = &n->got;
    sim_time = n->clock;
    receive_turn(&n->peer.receiver, NULL, -1, sim_now_ns);
    sim_sink = NULL;
}

/** One pass of the engine; remembers the CT(g) object it prepared, for the scenarios that attack it. */
static inline void node_step(node_t *n)
{
    peer_step(&n->peer);
    engine_t *e = &n->peer.engine;
    if (e->sch.have_next) {
        ct_record_t *r = &n->cts[e->sch.next_era % CT_RECORDS];
        if (!r->valid || r->era != e->sch.next_era) {
            r->valid = true;
            r->era   = e->sch.next_era;
            r->len   = e->sch.ct_next_len;
            memcpy(r->obj, e->sch.ct_next, e->sch.ct_next_len);
        }
    }
}

static inline const ct_record_t *ct_record(const node_t *n, uint64_t era)
{
    const ct_record_t *r = &n->cts[era % CT_RECORDS];
    return r->valid && r->era == era ? r : NULL;
}

/** @return the era of the next packet this end sends */
static inline uint64_t node_era(node_t *n)
{
    const channel_t *ch = n->peer.send_channel;
    return atomic_load(&n->peer.sender.tx_counter) / ch->m / ch->era_blocks;
}

static inline uint64_t node_first_era(const node_t *n)
{
    return n->peer.first_counter / era_packets(n->peer.send_channel);
}

static inline receiver_stats_t *rx_stats(node_t *n)
{
    return &n->peer.receiver.stats;
}

/** Packets the receive path turned away, for any reason. */
static inline uint64_t refused(const receiver_stats_t *s)
{
    return s->wrong_size + s->bad_version + s->bad_reserved + s->auth_failed + s->not_ready + s->untried
         + s->old_run + s->own_run;
}

/** @return whether the engine still holds the decapsulation key made in own era j */
static inline const dk_t *engine_dk(const node_t *n, uint64_t j)
{
    const engine_t *e = &n->peer.engine;
    for (unsigned i = 0; i < KEEP_DK + 1; i++) {
        if (e->sch.dks[i].used && e->sch.dks[i].j == j) {
            return &e->sch.dks[i].dk;
        }
    }
    return NULL;
}

/** The EK this end is publishing this era, reassembled from its carousel.  @return its length, 0 if none */
static inline size_t current_ek(node_t *n, uint8_t ek[EK_PQ_BYTES], uint64_t *era)
{
    static era_snapshot_t snap;
    bool                  ok;
    snapshot_box_read(&n->peer.box, &snap, ok);
    if (!ok) {
        return 0;
    }
    uint16_t fps = n->peer.send_channel->frag_per_symbol;
    size_t   len = 0;
    for (unsigned i = 0; i < snap.frag_count; i++) {
        uint8_t        kind, idx, total;
        uint64_t       num;
        const uint8_t *slice;
        size_t         slen;
        if (kf_parse(snap.frags[i], snap.frag_len[i], &kind, &num, &idx, &total, &slice, &slen) && kind == K_EK &&
            num == snap.era) {
            memcpy(ek + (size_t)idx * fps, slice, slen);
            len += slen;
        }
    }
    *era = snap.era;
    return len == exchange_ek_bytes(n->peer.config.mode) ? len : 0;
}

/** Hands a completed key object straight to an end's engine, as if its reassembler had completed it now. */
static inline void inject_object(node_t *n, uint8_t kind, uint64_t num, const uint8_t *bytes, size_t length)
{
    receiver_t  *rx = &n->peer.receiver;
    key_object_t obj;
    memset(&obj, 0, sizeof obj);
    memcpy(obj.run_id, rx->keys.run_id, RUN_ID_BYTES);
    memcpy(obj.peer_root, rx->keys.root, 32);
    obj.run_epoch     = atomic_load(&rx->adoptions);
    obj.heard_counter = atomic_load(&n->peer.sender.tx_counter);
    obj.kind          = kind;
    obj.num       = num;
    obj.length    = (uint16_t)length;
    memcpy(obj.bytes, bytes, length);
    ring_put(&n->peer.objects, &obj);
}

/* ------------------------------------------------------------------------ */
/* The simulator                                                            */
/* ------------------------------------------------------------------------ */

/* An adversary on one channel: it is handed every packet and delivers what it likes to `to`. */
typedef void (*hook_t)(void *ctx, node_t *to, const uint8_t *packet, size_t size);

typedef struct {
    hook_t fn;
    void  *ctx;
} adversary_t;

static const adversary_t NONE = {NULL, NULL};

typedef struct {
    link_mode_t mode;
    node_t     *enclave, *external;
    rng_t       rng;
    uint64_t    clock_ns;    /* simulated time: one forward interval per forward packet */
    uint64_t    fwd_sent;
    uint64_t    ticks;
} sim_t;

static inline sim_t *sim_new(link_mode_t mode, uint64_t seed)
{
    sim_t *sim = calloc(1, sizeof *sim);
    if (sim == NULL) {
        perror("calloc");
        exit(2);
    }
    sim->mode     = mode;
    sim->rng.s    = seed * UINT64_C(0x9E3779B97F4A7C15) | 1;
    sim->clock_ns = UINT64_C(1000) * NANOSECONDS_PER_SECOND;
    sim->enclave  = node_new(ROLE_ENCLAVE, mode, sim->clock_ns, &sim->rng);
    sim->external = node_new(ROLE_EXTERNAL, mode, sim->clock_ns, &sim->rng);
    sim->enclave->clock  = &sim->clock_ns;
    sim->external->clock = &sim->clock_ns;
    return sim;
}

/** Restarts one end (`*slot` is sim->enclave or sim->external) as a fresh run.  @return the new end */
static inline node_t *sim_replace(sim_t *sim, node_t **slot)
{
    node_t *old = *slot;
    node_t *n   = node_new(old->peer.config.role, sim->mode, sim->clock_ns, &sim->rng);
    n->clock    = &sim->clock_ns;
    *slot       = n;
    node_free(old);
    return n;
}

static inline void sim_free(sim_t *sim)
{
    node_free(sim->enclave);
    node_free(sim->external);
    free(sim);
}

static inline void deliver(const adversary_t *a, node_t *to, const uint8_t *p, size_t size)
{
    if (a->fn != NULL) {
        a->fn(a->ctx, to, p, size);
    } else {
        node_receive(to, p, size);
    }
}

/** n forward packets (external -> enclave); the engines step every millisecond.  `last` receives the last one. */
static inline void sim_fwd(sim_t *sim, unsigned n, adversary_t a, uint8_t *last)
{
    uint8_t p[PACKET_BYTES_MAX_CHANNEL];
    size_t  size = sim->external->peer.send_channel->packet_bytes;
    for (unsigned i = 0; i < n; i++) {
        node_send(sim->external, p);
        sim->clock_ns += (uint64_t)sim->external->peer.send_channel->interval_us * 1000;
        if (++sim->fwd_sent % ENGINE_EVERY == 0) {
            node_step(sim->enclave);
            node_step(sim->external);
        }
        deliver(&a, sim->enclave, p, size);
        if (last != NULL) {
            memcpy(last, p, size);
        }
    }
}

static inline void sim_bwd(sim_t *sim, adversary_t a)
{
    uint8_t p[PACKET_BYTES_MAX_CHANNEL];
    node_send(sim->enclave, p);
    deliver(&a, sim->external, p, sim->enclave->peer.send_channel->packet_bytes);
}

static inline void sim_run(sim_t *sim, unsigned ticks, adversary_t fwd, adversary_t bwd)
{
    for (unsigned t = 0; t < ticks; t++) {
        sim_fwd(sim, FWD_PER_TICK, fwd, NULL);
        sim_bwd(sim, bwd);
        sim->ticks++;
    }
}

typedef bool (*pred_t)(sim_t *sim, void *ctx);

/** sim_run() in steps until pred() holds; @return whether it did within max_ticks */
static inline bool sim_run_until(sim_t *sim, pred_t pred, void *ctx, unsigned max_ticks, unsigned step, adversary_t fwd,
                          adversary_t bwd)
{
    for (unsigned t = 0; t < max_ticks; t += step) {
        if (pred(sim, ctx)) {
            return true;
        }
        sim_run(sim, step, fwd, bwd);
    }
    return pred(sim, ctx);
}

static inline bool fwd_keyed(sim_t *sim, void *ctx)
{
    (void)ctx;
    return sim->enclave->peer.receiver.have_keyed_era;
}

static inline bool both_keyed(sim_t *sim, void *ctx)
{
    return fwd_keyed(sim, ctx) && sim->external->peer.receiver.have_keyed_era;
}

static inline bool both_drained(sim_t *sim, void *ctx)
{
    (void)ctx;
    return node_drained(sim->enclave) && node_drained(sim->external);
}

/** Ticks in one forward era. */
static inline unsigned era_ticks(const sim_t *sim)
{
    const channel_t *ch = sim->external->peer.send_channel;
    return (unsigned)(era_packets(ch) / FWD_PER_TICK);
}

/**
 * Runs until the forward channel carries data under an era key (PROTOCOL-edge.md
 * 4.1: nothing is sent under K0) and the external is at a block boundary, so
 * a scenario that feeds bytes starts from a whole, keyed block.
 */
static inline bool sim_key_up(sim_t *sim)
{
    bool ok = sim_run_until(sim, fwd_keyed, NULL, 8 * era_ticks(sim), 10, NONE, NONE);
    while (atomic_load(&sim->external->peer.sender.tx_counter) % sim->external->peer.send_channel->m != 0) {
        sim_fwd(sim, 1, NONE, NULL);
    }
    return ok;
}

/** Runs until every byte fed to either end has gone out, then SETTLE_TICKS more.  @return the ticks run */
static inline uint64_t sim_drain(sim_t *sim, adversary_t fwd, adversary_t bwd)
{
    uint64_t t0 = sim->ticks;
    sim_run_until(sim, both_drained, NULL, 12 * era_ticks(sim), 5, fwd, bwd);
    sim_run(sim, SETTLE_TICKS, fwd, bwd);
    return sim->ticks - t0;
}

#endif /* LINK_SIM_H */
