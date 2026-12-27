/*
 * test_receiver.c -- unit tests for the receive path (src/receiver.c) around
 * the reorder window: what happens to the blocks it holds when it restarts.
 * Both ends run in this process through link_sim.h (no sockets or threads),
 * packet by packet; the window's own rules are tested in test_block.c.
 *
 * A complete block is always delivered (PROTOCOL-edge.md 4.2 step 5), and a
 * restart of the window must not undo that: a counter jump (a rejoin, 5.3)
 * and the adoption of a new run of the peer both deliver a complete block
 * still waiting behind an incomplete one before the window starts again.
 */

#if defined(__linux__)
#define _GNU_SOURCE   /* memmem */
#else
#define _DEFAULT_SOURCE
#endif

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_main.h"

#include "link_sim.h"

#define MESSAGE_BYTES 100000

/* Drops every packet of block `block` but its first, so it stays short of k. */
typedef struct {
    uint64_t         block;
    const channel_t *channel;
} hold_ctx_t;

static void hook_starve_block(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    hold_ctx_t   *c = ctx;
    wire_header_t h;
    if (wire_unpack_header(p, size, c->channel->packet_bytes, &h) == WIRE_OK &&
        h.counter / c->channel->m == c->block && h.counter % c->channel->m != 0) {
        return;
    }
    node_receive(to, p, size);
}

/* The state a test starts from: block B incomplete, block B + 1 complete and waiting behind it. */
typedef struct {
    sim_t           *sim;
    uint8_t         *msg;
    uint64_t         block;        /* B */
    size_t           got0;         /* what the enclave had delivered before */
    receiver_stats_t stats0;
} held_t;

/**
 * Keys the link up, feeds the external a message, and sends two blocks: all
 * of B + 1, but only one packet of B.  Both blocks lie in one era whose key
 * the enclave holds, so B + 1 carries data under an era key.  Then nothing
 * more is sent: B + 1 waits in the window for B, which never completes.
 */
static void hold_complete_block(held_t *h, uint64_t seed)
{
    rng_t mr = rng_stream(seed * 7 + 1);
    if (sim_stdout == NULL) {
        sim_stdout = sim_stderr = fopen("/dev/null", "w");   /* the receive path's flushes and alarms */
        CHECK(sim_stdout != NULL);
    }
    h->sim = sim_new(MODE_PQ, seed);
    CHECK(sim_key_up(h->sim));
    node_t          *ext = h->sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    h->msg               = random_message(&mr, MESSAGE_BYTES);
    node_feed(ext, h->msg, MESSAGE_BYTES);
    /* B + 1 must not open a new era, whose key may not have come yet. */
    while ((atomic_load(&ext->peer.sender.tx_counter) / ch->m + 1) % ch->era_blocks == 0) {
        sim_fwd(h->sim, ch->m, NONE, NULL);
    }
    h->block = atomic_load(&ext->peer.sender.tx_counter) / ch->m;
    receiver_t *rx = &h->sim->enclave->peer.receiver;
    CHECK(era_key(rx, h->block / ch->era_blocks) != NULL);

    h->got0   = h->sim->enclave->got.len;
    hold_ctx_t c = {h->block, ch};
    sim_fwd(h->sim, 2 * ch->m, (adversary_t){hook_starve_block, &c}, NULL);
    h->stats0 = rx->stats;
    CHECK_EQ(h->sim->enclave->got.len, h->got0);          /* B + 1 is held, not delivered */
    CHECK_EQ((long long)rx->window.next_block, (long long)h->block);
    CHECK_EQ((long long)rx->window.high_block, (long long)h->block + 1);
}

/* Checks that exactly block B + 1's data came out since hold_complete_block(), and B was not counted lost. */
static void check_complete_block_delivered(const held_t *h)
{
    node_t          *enc  = h->sim->enclave;
    receiver_t      *rx   = &enc->peer.receiver;
    const channel_t *ch   = enc->peer.recv_channel;
    size_t           data = (size_t)(ch->k - rx->config.key_rows) * ch->app_per_symbol;
    CHECK_EQ(rx->stats.delivered_blocks, h->stats0.delivered_blocks + 1);
    CHECK_EQ(rx->stats.lost_blocks, h->stats0.lost_blocks);
    CHECK_EQ(enc->got.len - h->got0, data);
    CHECK(enc->got.len - h->got0 == data && memmem(h->msg, MESSAGE_BYTES, enc->got.b + h->got0, data) != NULL);
}

static void free_held(held_t *h)
{
    free(h->msg);
    sim_free(h->sim);
}

/**
 * A counter jump of more than REJOIN_BLOCKS within the run restarts the
 * window; the complete block waiting in it is delivered first.  The jump is a
 * key row of the run, sealed under its K0 as the sender would.
 */
static void test_rejoin_delivers_complete_block(void)
{
    held_t h;
    hold_complete_block(&h, 41);
    node_t          *enc = h.sim->enclave, *ext = h.sim->external;
    const channel_t *ch  = ext->peer.send_channel;
    uint8_t          p[PACKET_BYTES_MAX_CHANNEL];
    uint64_t         far = (h.block + 1 + REJOIN_BLOCKS + 10) * ch->m;   /* index 0: a key row */
    seal_by_hand(p, ext->peer.keys.K0, ext->peer.keys.run_id, far, T_DUMMY, NULL, 0, ch);
    node_receive(enc, p, ch->packet_bytes);

    receiver_t *rx = &enc->peer.receiver;
    CHECK_EQ(rx->stats.rejoin, h.stats0.rejoin + 1);
    CHECK_EQ((long long)rx->window.first_block, (long long)(far / ch->m));
    check_complete_block_delivered(&h);
    free_held(&h);
}

/**
 * The adoption of a new run of the peer restarts the window; the complete
 * block of the old run waiting in it is delivered first, under the old run's
 * keys.
 */
static void test_adoption_delivers_complete_block(void)
{
    held_t h;
    hold_complete_block(&h, 42);
    node_t     *enc   = h.sim->enclave;
    receiver_t *rx    = &enc->peer.receiver;
    node_t     *fresh = sim_replace(h.sim, &h.sim->external);   /* the external restarts: a new run */
    uint8_t     p[PACKET_BYTES_MAX_CHANNEL];
    for (unsigned i = 0; i < 3 * fresh->peer.send_channel->m && rx->stats.runs == h.stats0.runs; i++) {
        node_send(fresh, p);
        node_receive(enc, p, fresh->peer.send_channel->packet_bytes);
    }
    CHECK_EQ(rx->stats.runs, h.stats0.runs + 1);
    CHECK(memcmp(rx->keys.run_id, fresh->peer.keys.run_id, RUN_ID_BYTES) == 0);
    check_complete_block_delivered(&h);   /* the new run's first era is under K0: no data of its own */
    free_held(&h);
}

/* Drops all of block `block` but its first packet, and the last r packets of block `block` + 1. */
static void hook_starve_and_trim(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    hold_ctx_t   *c = ctx;
    wire_header_t h;
    if (wire_unpack_header(p, size, c->channel->packet_bytes, &h) == WIRE_OK) {
        uint64_t block = h.counter / c->channel->m, index = h.counter % c->channel->m;
        if ((block == c->block && index != 0) || (block == c->block + 1 && index >= c->channel->k)) {
            return;
        }
    }
    node_receive(to, p, size);
}

/**
 * Adopting a new run never lowers the high-water mark.  Block B + 1 arrives
 * with k of its m packets, enough to rebuild it, so it waits behind B with
 * its last r counters unseen.  A new run whose first counter lies among
 * those r is adopted; the flush delivers B + 1, which spends every counter
 * of it, and the mark must stay at the end of B + 1, not fall back to the
 * new run's counter.
 */
static void test_adoption_keeps_high_water(void)
{
    rng_t mr = rng_stream(11);
    if (sim_stdout == NULL) {
        sim_stdout = sim_stderr = fopen("/dev/null", "w");
        CHECK(sim_stdout != NULL);
    }
    sim_t *sim = sim_new(MODE_PQ, 43);
    CHECK(sim_key_up(sim));
    node_t          *ext = sim->external, *enc = sim->enclave;
    const channel_t *ch  = ext->peer.send_channel;          /* same parameters as the new run's below */
    uint8_t         *msg = random_message(&mr, MESSAGE_BYTES);
    node_feed(ext, msg, MESSAGE_BYTES);
    while ((atomic_load(&ext->peer.sender.tx_counter) / ch->m + 1) % ch->era_blocks == 0) {
        sim_fwd(sim, ch->m, NONE, NULL);
    }
    uint64_t   block = atomic_load(&ext->peer.sender.tx_counter) / ch->m;
    receiver_t *rx   = &enc->peer.receiver;
    hold_ctx_t  c    = {block, ch};
    sim_fwd(sim, 2 * ch->m, (adversary_t){hook_starve_and_trim, &c}, NULL);
    CHECK_EQ((long long)rx->window.next_block, (long long)block);
    CHECK_EQ((long long)atomic_load(&rx->high), (long long)((block + 1) * ch->m + ch->k - 1));

    uint64_t runs0 = rx->stats.runs, end = (block + 2) * ch->m - 1;
    node_t  *fresh = sim_replace(sim, &sim->external);   /* frees the old external, and its channel */
    uint8_t  p[PACKET_BYTES_MAX_CHANNEL];
    ch             = fresh->peer.send_channel;
    seal_by_hand(p, fresh->peer.keys.K0, fresh->peer.keys.run_id, (block + 1) * ch->m + ch->k, T_DUMMY, NULL, 0, ch);
    for (unsigned i = 0; i < 4 * ch->m && rx->stats.runs == runs0; i++) {
        node_receive(enc, p, ch->packet_bytes);
    }
    CHECK_EQ(rx->stats.runs, runs0 + 1);
    CHECK(atomic_load(&rx->high) >= end);
    free(msg);
    sim_free(sim);
}

static const test_case_t tests[] = {
    TEST(test_rejoin_delivers_complete_block),
    TEST(test_adoption_delivers_complete_block),
    TEST(test_adoption_keeps_high_water),
};

TEST_MAIN(tests)
