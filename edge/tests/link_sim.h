/*
 * link_sim.h -- both ends of the link in one process, without sockets or
 * threads, built from the program's own sources: peer.c, sender.c and
 * receiver.c are #included here, so their static per-packet functions can be
 * called (with sender_thread.c and receiver_thread.c, which peer.c calls
 * and receiver.c hands its output to).  A simulator plays the network: it
 * takes each packet one end's transmit side prepares and hands it, through
 * an optional adversary hook, to the other end's receive path, stepping each
 * end's engine every millisecond of simulated time.  Forward and backward
 * packets go 4:1, the ratio of the two presets' rates (2,000 and 500 a
 * second).  The receive path reads the simulated time where the real loop
 * reads the clock (the silence alarm); the real loop's poll timeouts happen
 * only where a scenario calls node_idle().
 *
 * The engine reaches the other two parts through engine_io.h.  By default
 * that is cdslink's implementation, the mailboxes (engine_io_threads.c).
 * Built with -DENGINE_IO_LINKS it is the model of the FPGA's fixed-rate
 * links (engine_io_links.c), whose slots node_links() keeps up to date.
 *
 * Shared by the threat suite (test_threats.c), the per-packet benchmark
 * (bench_link.c), the demo recorder (demo_record.c) and the receive path's
 * unit test (test_receiver.c).  Include it once per program, after the system
 * headers.  Its functions are static inline, so a program need not use them all.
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

#include "test_seed.h"


/* ------------------------------------------------------------------------ */
/* The program's sources, compiled into this file                           */
/* ------------------------------------------------------------------------ */

typedef struct {
    uint8_t *b;
    size_t   len, cap;
} buf_t;

/**
 * Appends bytes to a growable buffer.  Exits the program if memory runs out.
 *
 * @param x  the buffer (all zero when empty)
 * @param p  the bytes
 * @param n  how many
 */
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

/**
 * Frees a buffer's storage and leaves it empty.
 *
 * @param x  the buffer
 */
static inline void buf_free(buf_t *x)
{
    free(x->b);
    memset(x, 0, sizeof *x);
}

/*
 * The receive path writes delivered bytes with fwrite(..., stdout) and its
 * alarms with fprintf(stderr, ...), both in receiver_thread.c.  Inside it and
 * receiver.c both are redirected:
 * delivered bytes go to the receiving end's buffer (sim_sink), alarms to
 * /dev/null unless THREATS_VERBOSE is set.  Every AEAD open it makes is
 * counted, so a scenario can show that a packet was dropped before any
 * cryptography (the Python suite swaps in a counting AEAD for the same).
 */
static buf_t   *sim_sink;
static FILE    *sim_stdout, *sim_stderr;
static uint64_t sim_aead_opens;

/**
 * Stands in for fwrite() inside receiver_thread.c: appends the bytes to sim_sink, if set.
 *
 * @param p     the bytes
 * @param size  bytes per item
 * @param n     items
 * @param f     ignored
 * @return n, as if every item were written
 */
static inline size_t sim_fwrite(const void *p, size_t size, size_t n, FILE *f)
{
    (void)f;
    if (sim_sink != NULL) {
        buf_add(sim_sink, p, size * n);
    }
    return n;
}

/**
 * Stands in for wire_open() inside receiver.c, counting every call in sim_aead_opens.
 *
 * @param key           the key to try
 * @param packet        the packet
 * @param packet_bytes  its size
 * @param symbol        receives the plaintext
 * @return true if the packet authenticated
 */
static inline bool sim_wire_open(const uint8_t key[32], const uint8_t *packet, size_t packet_bytes, uint8_t *symbol)
{
    sim_aead_opens++;
    return wire_open(key, packet, packet_bytes, symbol);
}

#include "../src/peer.c"
#include "../src/sender.c"
#include "../src/sender_thread.c"

#pragma push_macro("stdout")
#pragma push_macro("stderr")
#undef stdout
#undef stderr
#define stdout    sim_stdout
#define stderr    sim_stderr
#define fwrite    sim_fwrite
#define wire_open sim_wire_open
/* receiver_thread.c opens with its own #define _DEFAULT_SOURCE; glibc's <features.h> has already set it
 * to 1 (under _GNU_SOURCE), and two different definitions draw a warning.  The system headers are read
 * by now, so the macro has done its work: drop it and let receiver_thread.c define it afresh. */
#undef _DEFAULT_SOURCE
#include "../src/receiver.c"
#include "../src/receiver_thread.c"
#undef wire_open
#undef fwrite
#undef stdout
#undef stderr
#pragma pop_macro("stdout")
#pragma pop_macro("stderr")

/* ------------------------------------------------------------------------ */
/* Parameters of the simulation                                             */
/* ------------------------------------------------------------------------ */

/* The passphrase every simulated end derives its keys from. */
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

/** xorshift64*.  rng_stream() makes one; every scenario's adversary draws from its own stream. */
typedef struct {
    uint64_t s;
} rng_t;

/**
 * A generator for stream number `stream`, with the run's seed mixed in (test_seed.h): a
 * scenario's draws differ from run to run, and TEST_SEED repeats them.  With fixed inputs the
 * state is `stream` itself.
 *
 * @param stream  names the stream; not 0
 * @return the generator
 */
static inline rng_t rng_stream(uint64_t stream)
{
    uint64_t seed = test_seed_or_zero();
    rng_t    r    = {seed != 0 ? test_seed_mix(stream ^ seed) | 1 : stream};
    return r;
}

/**
 * @param r  the generator
 * @return the next 64-bit value
 */
static inline uint64_t rng_next(rng_t *r)
{
    uint64_t x = r->s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * UINT64_C(2685821657736338717);
}

/**
 * @param r  the generator
 * @return a value uniform in [0, 1)
 */
static inline double rng_unit(rng_t *r)
{
    return (double)(rng_next(r) >> 11) / 9007199254740992.0;
}

/**
 * @param r  the generator
 * @param n  the bound; not 0
 * @return a value in [0, n) (by modulo, so very slightly biased)
 */
static inline uint32_t rng_below(rng_t *r, uint32_t n)
{
    return (uint32_t)(rng_next(r) % n);
}

/**
 * Fills a buffer with random bytes.
 *
 * @param r    the generator
 * @param out  receives the bytes
 * @param n    how many
 */
static inline void rng_bytes(rng_t *r, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        out[i] = (uint8_t)(rng_next(r) >> 56);
    }
}

/**
 * Allocates a random message.  Exits the program if memory runs out.
 *
 * @param r  the generator
 * @param n  its length
 * @return the message; the caller frees it
 */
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

/* A CT(g) object an end sent, remembered by node_step(). */
typedef struct {
    bool     valid;
    uint64_t era;
    size_t   len;
    uint8_t  obj[EX_CT_OBJ_PQ_BYTES];  /* j(8) || CT */
} ct_record_t;

/* One simulated end: its peer, what it delivered, and what is still to be sent. */
typedef struct {
    peer_t          peer;
    buf_t           got;               /* what its receive path delivered                       */
    buf_t           pending;           /* bytes fed and not yet in the stream                    */
    size_t          pending_pos;
    ct_record_t     cts[CT_RECORDS];   /* the CT(g) objects it sent, by era g                      */
    const uint64_t *clock;             /* the simulated time its receive path reads (sim_new and
                                          sim_replace set it); NULL: always 0, so no silence alarm */
#ifdef ENGINE_IO_LINKS
    uint64_t        links_ahead_ns;    /* how far its links' time is ahead of the simulated time   */
    uint64_t        stepped_ns;        /* the simulated time of its engine's last step              */
    bool            stepped;           /* its engine has stepped                                    */
    bool            slot_after_step;   /* a slot has passed since that step                         */
#endif
} node_t;

/**
 * Creates one end as peer_start() would (keys from PASSPHRASE, engine, first
 * era's snapshot, receive and transmit state), but opens no socket and starts
 * no thread.  Exits the program on failure.  Its clock is NULL until set.
 *
 * @param role      enclave or external
 * @param mode      classical or pq
 * @param clock_ns  the simulated time; the first counter is it rounded up to
 *                  an era boundary, as peer_start() does with the wall clock
 * @param rng       supplies the run id
 * @return the new end; free it with node_free()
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
#ifdef ENGINE_IO_LINKS
    engine_io_links_tx_init(&p->tx_io, &p->box, &p->sender, clock_ns);
    engine_io_links_rx_init(&p->rx_io, &p->keys_ring, &p->objects, &p->receiver, &p->tx_io,
                            preset_pps(send_preset), clock_ns);
#else
    engine_io_threads_tx_init(&p->tx_io, &p->box, &p->sender);
    engine_io_threads_rx_init(&p->rx_io, &p->keys_ring, &p->objects, &p->receiver);
#endif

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
#ifdef ENGINE_IO_LINKS
    rx->config.own_counter             = &p->rx_io.slot;       /* the receive diode stamps its own slot count */
#else
    rx->config.own_counter             = &p->sender.tx_counter;
#endif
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
#ifdef ENGINE_IO_LINKS
    engine_io_links_tx_start(&p->tx_io);                      /* the first snapshot crosses before the first packet */
#endif
    prepare(s, p->first_counter);
    return n;
}

/**
 * Frees an end made by node_new().
 *
 * @param n  the end, or NULL
 */
static inline void node_free(node_t *n)
{
    if (n != NULL) {
        buf_free(&n->got);
        buf_free(&n->pending);
        free(n);
    }
}

/**
 * Queues bytes for an end to send; node_send() moves them into its stream as
 * room allows.
 *
 * @param n       the end
 * @param data    the bytes; copied
 * @param length  how many
 */
static inline void node_feed(node_t *n, const uint8_t *data, size_t length)
{
    buf_add(&n->pending, data, length);
}

/**
 * @param n  the end
 * @return whether every byte fed to it has left its stream for a block
 */
static inline bool node_drained(node_t *n)
{
    return n->pending_pos == n->pending.len && stream_count(&n->peer.sender.stream) == 0;
}

/**
 * With the link model, handles every slot boundary of the end's two diodes
 * up to its simulated time.  Called before anything reads or changes either
 * side of a link.  With the mailboxes, does nothing.
 *
 * @param n  the end
 */
static inline void node_links(node_t *n)
{
#ifdef ENGINE_IO_LINKS
    uint64_t now_ns = (n->clock != NULL ? *n->clock : 0) + n->links_ahead_ns;
    engine_io_links_tx_tick(&n->peer.tx_io, now_ns);
    engine_io_links_rx_tick(&n->peer.rx_io, now_ns);
#else
    (void)n;
#endif
}

/**
 * One tick of the transmit thread: the packet prepared for this counter goes
 * out, the stream is topped up from what was fed, and the next packet is
 * prepared.
 *
 * @param n    the end
 * @param out  receives the packet (the channel's packet_bytes)
 */
static inline void node_send(node_t *n, uint8_t *out)
{
    node_links(n);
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

/**
 * The receive path's clock in the simulation.
 *
 * @return the simulated time of the end being served, or 0 if it has no clock
 */
static inline int64_t sim_now_ns(void)
{
    return sim_time != NULL ? (int64_t)*sim_time : 0;
}

/**
 * Hands one datagram to an end's receive path, as receiver_run() does.
 *
 * @param n       the end
 * @param packet  the datagram
 * @param size    its length in bytes
 */
static inline void node_receive(node_t *n, const uint8_t *packet, size_t size)
{
    node_links(n);
    sim_sink = &n->got;
    sim_time = n->clock;
    receive_turn(&n->peer.receiver, packet, (ssize_t)size, sim_now_ns);
    sim_sink = NULL;
}

/**
 * A poll timeout of an end's receive loop (nothing arrived for
 * RECEIVE_POLL_US): takes era keys from the engine and checks the silence alarm.
 *
 * @param n  the end
 */
static inline void node_idle(node_t *n)
{
    node_links(n);
    sim_sink = &n->got;
    sim_time = n->clock;
    receive_turn(&n->peer.receiver, NULL, -1, sim_now_ns);
    sim_sink = NULL;
}

/**
 * One pass of an end's engine; also remembers the CT object it prepared for
 * the next era, for the scenarios that attack it (see ct_record()).
 *
 * With the link model, a step taken while the simulated time stands still
 * (a scenario stepping the engine by hand) still takes a slot of the end's
 * links: one slot passes before the first such step and one after each, so
 * that what the step is meant to pick up or hand on can cross.
 *
 * @param n  the end
 */
static inline void node_step(node_t *n)
{
#ifdef ENGINE_IO_LINKS
    uint64_t sim_ns = n->clock != NULL ? *n->clock : 0;
    bool     still  = n->stepped && n->stepped_ns == sim_ns;
    if (still && !n->slot_after_step) {
        n->links_ahead_ns += LINK_SLOT_NS;
    }
    node_links(n);
    peer_step(&n->peer);
    n->slot_after_step = still;
    if (still) {
        n->links_ahead_ns += LINK_SLOT_NS;
        node_links(n);
    }
    n->stepped    = true;
    n->stepped_ns = sim_ns;
#else
    peer_step(&n->peer);
#endif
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

/**
 * @param n    the end
 * @param era  the era the CT is for
 * @return the CT object the end sent for `era`, or NULL if not remembered
 *         (only the last CT_RECORDS eras are kept)
 */
static inline const ct_record_t *ct_record(const node_t *n, uint64_t era)
{
    const ct_record_t *r = &n->cts[era % CT_RECORDS];
    return r->valid && r->era == era ? r : NULL;
}

/**
 * @param n  the end
 * @return the era of the next packet it sends
 */
static inline uint64_t node_era(node_t *n)
{
    const channel_t *ch = n->peer.send_channel;
    return atomic_load(&n->peer.sender.tx_counter) / ch->m / ch->era_blocks;
}

/**
 * @param n  the end
 * @return the era of its first packet
 */
static inline uint64_t node_first_era(const node_t *n)
{
    return n->peer.first_counter / era_packets(n->peer.send_channel);
}

/**
 * @param n  the end
 * @return its receive statistics (live, not a copy)
 */
static inline receiver_stats_t *rx_stats(node_t *n)
{
    return &n->peer.receiver.stats;
}

/**
 * Counts the packets the receive path refused: wrong size, bad header, failed
 * authentication, no key yet, another run's packets (old or over the trial
 * budget) and its own run's.
 *
 * @param s  the receive statistics
 * @return the total
 */
static inline uint64_t refused(const receiver_stats_t *s)
{
    return s->wrong_size + s->bad_version + s->bad_reserved + s->auth_failed + s->not_ready + s->untried
         + s->old_run + s->own_run;
}

/**
 * @param n  the end
 * @param j  one of its own eras
 * @return the decapsulation key its engine made in era j, or NULL if no
 *         longer held
 */
static inline const dk_t *engine_dk(const node_t *n, uint64_t j)
{
    const engine_t *e = &n->peer.engine;
    for (unsigned i = 0; i < SCH_KEEP_DK + 1; i++) {
        if (e->sch.dks[i].used && e->sch.dks[i].j == j) {
            return &e->sch.dks[i].dk;
        }
    }
    return NULL;
}

/**
 * Reassembles the EK in the end's latest published snapshot from its
 * carousel.  Not reentrant (a static buffer holds the snapshot).
 *
 * @param n    the end
 * @param ek   receives the EK
 * @param era  receives the snapshot's era, if one was read
 * @return the EK's length, or 0 if no snapshot was read or the EK is incomplete
 */
static inline size_t current_ek(node_t *n, uint8_t ek[EX_EK_PQ_BYTES], uint64_t *era)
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

/**
 * Puts a key object in an end's mailbox to its engine, as if its reassembler
 * had just completed it under the current peer run.  Dropped if the mailbox
 * is full.  With the link model it goes straight into the engine's queue,
 * whose oldest object is dropped if the queue is full.
 *
 * @param n       the end
 * @param kind    K_EK or K_CT
 * @param num     the object's number
 * @param bytes   the object
 * @param length  its length, at most KEY_OBJ_MAX_BYTES
 */
static inline void inject_object(node_t *n, uint8_t kind, uint64_t num, const uint8_t *bytes, size_t length)
{
    receiver_t  *rx = &n->peer.receiver;
    key_object_t obj;
    memset(&obj, 0, sizeof obj);
    memcpy(obj.run_id, rx->keys.run_id, RUN_ID_BYTES);
    memcpy(obj.peer_root, rx->keys.root, 32);
    obj.run_epoch     = atomic_load(&rx->adoptions);
#ifdef ENGINE_IO_LINKS
    obj.heard_counter = atomic_load(&n->peer.rx_io.slot);
#else
    obj.heard_counter = atomic_load(&n->peer.sender.tx_counter);
#endif
    obj.kind          = kind;
    obj.num       = num;
    obj.length    = (uint16_t)length;
    memcpy(obj.bytes, bytes, length);
#ifdef ENGINE_IO_LINKS
    engine_io_links_hand_object(&n->peer.rx_io, &obj);       /* straight to the engine: no slot to wait for */
#else
    ring_put(&n->peer.objects, &obj);
#endif
}

/* ------------------------------------------------------------------------ */
/* The simulator                                                            */
/* ------------------------------------------------------------------------ */

/* An adversary on one channel: it is handed every packet and delivers what it likes to `to`. */
typedef void (*hook_t)(void *ctx, node_t *to, const uint8_t *packet, size_t size);

/* A hook and its context.  NONE: no adversary, every packet is delivered as sent. */
typedef struct {
    hook_t fn;
    void  *ctx;
} adversary_t;

static const adversary_t NONE = {NULL, NULL};

/* The simulation: both ends and the simulated clock. */
typedef struct {
    link_mode_t mode;
    node_t     *enclave, *external;
    rng_t       rng;
    uint64_t    clock_ns;    /* simulated time: one forward interval per forward packet */
    uint64_t    fwd_sent;
    uint64_t    ticks;
} sim_t;

/**
 * Creates both ends of a link at simulated time 1,000 s.  Exits the program
 * on failure.
 *
 * @param mode  classical or pq
 * @param seed  seeds sim->rng, which gives the run ids and the adversaries' draws
 * @return the simulation; free it with sim_free()
 */
static inline sim_t *sim_new(link_mode_t mode, uint64_t seed)
{
    sim_t *sim = calloc(1, sizeof *sim);
    if (sim == NULL) {
        perror("calloc");
        exit(2);
    }
    sim->mode     = mode;
    sim->rng      = rng_stream(seed * UINT64_C(0x9E3779B97F4A7C15) | 1);
    sim->clock_ns = UINT64_C(1000) * NANOSECONDS_PER_SECOND;
    sim->enclave  = node_new(ROLE_ENCLAVE, mode, sim->clock_ns, &sim->rng);
    sim->external = node_new(ROLE_EXTERNAL, mode, sim->clock_ns, &sim->rng);
    sim->enclave->clock  = &sim->clock_ns;
    sim->external->clock = &sim->clock_ns;
    return sim;
}

/**
 * Restarts one end as a fresh run, freeing the old one.
 *
 * @param sim   the simulation
 * @param slot  &sim->enclave or &sim->external; receives the new end
 * @return the new end
 */
static inline node_t *sim_replace(sim_t *sim, node_t **slot)
{
    node_t *old = *slot;
    node_t *n   = node_new(old->peer.config.role, sim->mode, sim->clock_ns, &sim->rng);
    n->clock    = &sim->clock_ns;
    *slot       = n;
    node_free(old);
    return n;
}

/**
 * Frees the simulation and both ends.
 *
 * @param sim  the simulation
 */
static inline void sim_free(sim_t *sim)
{
    node_free(sim->enclave);
    node_free(sim->external);
    free(sim);
}

/**
 * Hands a packet to the adversary, or straight to `to` if there is none.
 *
 * @param a     the adversary
 * @param to    the receiving end
 * @param p     the packet
 * @param size  its length
 */
static inline void deliver(const adversary_t *a, node_t *to, const uint8_t *p, size_t size)
{
    if (a->fn != NULL) {
        a->fn(a->ctx, to, p, size);
    } else {
        node_receive(to, p, size);
    }
}

/**
 * Sends forward packets (external to enclave).  Each advances the clock one
 * forward interval; both engines step every ENGINE_EVERY packets (1 ms).
 *
 * @param sim   the simulation
 * @param n     how many packets
 * @param a     the adversary on the forward channel
 * @param last  receives a copy of the last packet; NULL: not wanted
 */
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

/**
 * Sends one backward packet (enclave to external).  The clock does not move.
 *
 * @param sim  the simulation
 * @param a    the adversary on the backward channel
 */
static inline void sim_bwd(sim_t *sim, adversary_t a)
{
    uint8_t p[PACKET_BYTES_MAX_CHANNEL];
    node_send(sim->enclave, p);
    deliver(&a, sim->external, p, sim->enclave->peer.send_channel->packet_bytes);
}

/**
 * Runs ticks of the link: FWD_PER_TICK forward packets, then one backward.
 *
 * @param sim    the simulation
 * @param ticks  how many ticks
 * @param fwd    the adversary on the forward channel
 * @param bwd    the adversary on the backward channel
 */
static inline void sim_run(sim_t *sim, unsigned ticks, adversary_t fwd, adversary_t bwd)
{
    for (unsigned t = 0; t < ticks; t++) {
        sim_fwd(sim, FWD_PER_TICK, fwd, NULL);
        sim_bwd(sim, bwd);
        sim->ticks++;
    }
}

/* A condition for sim_run_until(). */
typedef bool (*pred_t)(sim_t *sim, void *ctx);

/**
 * Runs `step` ticks at a time until pred() holds, for at most max_ticks
 * (rounded up to whole steps).
 *
 * @param sim        the simulation
 * @param pred       the condition, checked before each step and at the end
 * @param ctx        passed to pred()
 * @param max_ticks  the limit
 * @param step       ticks between checks
 * @param fwd        the adversary on the forward channel
 * @param bwd        the adversary on the backward channel
 * @return whether pred() held
 */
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

/** pred_t: the enclave has opened a forward data row or repair under an era key.  `ctx` unused. */
static inline bool fwd_keyed(sim_t *sim, void *ctx)
{
    (void)ctx;
    return sim->enclave->peer.receiver.have_keyed_era;
}

/** pred_t: both ends have opened a data row or repair under an era key. */
static inline bool both_keyed(sim_t *sim, void *ctx)
{
    return fwd_keyed(sim, ctx) && sim->external->peer.receiver.have_keyed_era;
}

/** pred_t: both ends are drained (node_drained()). */
static inline bool both_drained(sim_t *sim, void *ctx)
{
    (void)ctx;
    return node_drained(sim->enclave) && node_drained(sim->external);
}

/**
 * @param sim  the simulation
 * @return the ticks in one forward era
 */
static inline unsigned era_ticks(const sim_t *sim)
{
    const channel_t *ch = sim->external->peer.send_channel;
    return (unsigned)(era_packets(ch) / FWD_PER_TICK);
}

/**
 * Runs until the enclave opens forward packets under an era key (data is
 * never sent under K0, PROTOCOL-edge.md 2.5), then to the external's next
 * block boundary, so a scenario that feeds bytes starts from a whole, keyed
 * block.  No adversary.
 *
 * @param sim  the simulation
 * @return whether the forward channel was keyed within 8 forward eras
 */
static inline bool sim_key_up(sim_t *sim)
{
    bool ok = sim_run_until(sim, fwd_keyed, NULL, 8 * era_ticks(sim), 10, NONE, NONE);
    while (atomic_load(&sim->external->peer.sender.tx_counter) % sim->external->peer.send_channel->m != 0) {
        sim_fwd(sim, 1, NONE, NULL);
    }
    return ok;
}

/**
 * Runs until every byte fed to either end has left its stream (or 12 forward
 * eras pass), then SETTLE_TICKS more.
 *
 * @param sim  the simulation
 * @param fwd  the adversary on the forward channel
 * @param bwd  the adversary on the backward channel
 * @return the ticks run
 */
static inline uint64_t sim_drain(sim_t *sim, adversary_t fwd, adversary_t bwd)
{
    uint64_t t0 = sim->ticks;
    sim_run_until(sim, both_drained, NULL, 12 * era_ticks(sim), 5, fwd, bwd);
    sim_run(sim, SETTLE_TICKS, fwd, bwd);
    return sim->ticks - t0;
}

/* ------------------------------------------------------------------------ */
/* Packets made and opened by hand                                          */
/* ------------------------------------------------------------------------ */

/**
 * Tells whether a packet opens under a key.  Not counted in sim_aead_opens.
 *
 * @param key     the key to try
 * @param packet  a packet of channel `ch`
 * @param ch      the channel
 * @return true if the packet authenticates under `key`
 */
static inline bool opens(const uint8_t key[32], const uint8_t *packet, const channel_t *ch)
{
    uint8_t symbol[PAYLOAD_BYTES_MAX];
    return wire_open(key, packet, ch->packet_bytes, symbol);
}

/**
 * Seals one symbol into a packet of channel `ch`, as anyone holding `key` could.
 *
 * @param out      receives ch->packet_bytes bytes
 * @param key      the key to seal under
 * @param run_id   the run id for the header
 * @param counter  the packet counter
 * @param type     T_APP, T_KEY or T_DUMMY (a decoy)
 * @param body     the symbol's data
 * @param length   bytes of data, at most ch->app_per_symbol
 * @param ch       the channel
 */
static inline void seal_by_hand(uint8_t *out, const uint8_t key[32], const uint8_t run_id[RUN_ID_BYTES],
                                uint64_t counter, uint8_t type, const void *body, size_t length, const channel_t *ch)
{
    uint8_t symbol[PAYLOAD_BYTES_MAX];
    symbol_make(symbol, ch->payload_bytes, type, body, length);
    wire_seal(key, run_id, counter, symbol, ch->payload_bytes, out);
}

#endif /* LINK_SIM_H */
