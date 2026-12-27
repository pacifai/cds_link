/*
 * test_golden.c -- a recorded trace of the link: every packet two simulated
 * ends send in one fixed run, as a SHA-256 digest compared with a recorded
 * value.  It fails when a change to the C changes any byte the link sends.
 *
 * It exists for the FPGA work (docs/FPGA-PLAN-edge.md, Phase 0), whose
 * refactoring of the C must change no packet.  The vectors of `make vectors`
 * come from the Python and cannot show that; the threat suite is
 * deterministic "apart from the key material", since each era's seeds come
 * from the operating system.  Here they come from a fixed generator
 * (golden_random, in place of platform_random), so the whole run repeats:
 * run ids, key pairs, ciphertexts, era keys, and with them every packet.
 *
 * The run (both ends in this process, through link_sim.h):
 *   1. the link keys up, in both directions
 *   2. data both ways on a clean wire
 *   3. data both ways with 5 % of the packets of each direction dropped
 *   4. the external end restarts as a new run, which the enclave adopts
 *
 * Two digests are checked:
 *   packets  every packet as sent, with its direction, before any loss
 *   state    both ends' receive and engine totals at the end of each stage
 *
 * A change that is meant to alter the packets (a new protocol version) or
 * the totals (a counter added or removed) must replace the recorded digest
 * below with the one the failing test prints, and say so in its commit.
 */

#if defined(__linux__)
#define _GNU_SOURCE
#else
#define _DEFAULT_SOURCE
#endif

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_INPUTS_FIXED 1   /* the trace is recorded (test_seed.h) */
#include "test_main.h"

/* Every call the peer's sources make to platform_random() goes to golden_random() instead. */
#define platform_random golden_random

#include "link_sim.h"
#include "sha256.h"

/* The recorded digests: of the tagged commit fpga-phase0-base. */
#define GOLDEN_PACKETS "cc65c7ceb22b7e9cffb55e03c66d3c0fc81da803d7f546aa22daf857ac60c205"
#define GOLDEN_STATE   "c2a32d324b77549f8890907915be39c2370999392845edb16b66c165dc83157e"

enum {
    GOLDEN_SEED      = 2026,       /* the simulation's: run ids */
    FORWARD_BYTES    = 300000,     /* external to enclave, per stage */
    BACKWARD_BYTES   = 30000,      /* enclave to external, per stage */
    LOSS_PERCENT     = 5,
    RESTART_ERAS     = 3           /* forward eras run after the external end restarts */
};

/* The generator behind golden_random(): the seeds of every era's key pair and encapsulation. */
static rng_t golden_rng = {UINT64_C(0x243F6A8885A308D3)};

/**
 * Stands in for platform_random(): repeatable bytes, never an error.
 *
 * @param out     receives the bytes
 * @param length  how many
 * @return 0
 */
int golden_random(uint8_t *out, size_t length)
{
    rng_bytes(&golden_rng, out, length);
    return 0;
}

/* The trace: both digests, and what the wire does to a packet after it is recorded. */
typedef struct {
    sha256_t packets;
    sha256_t state;
    uint64_t count;            /* packets recorded */
    rng_t    loss;             /* draws for the dropped packets */
    unsigned loss_percent;     /* 0: every packet is delivered */
} trace_t;

/* One direction of the trace, as an adversary's context. */
typedef struct {
    trace_t *trace;
    uint8_t  direction;        /* 'F': external to enclave; 'B': enclave to external */
} lane_t;

/**
 * hook_t: records the packet as sent, then delivers it unless the trace's
 * loss draws it.
 */
static void hook_record(void *ctx, node_t *to, const uint8_t *packet, size_t size)
{
    lane_t  *lane    = ctx;
    trace_t *trace   = lane->trace;
    uint8_t  head[3] = {lane->direction, (uint8_t)(size >> 8), (uint8_t)size};
    sha256_update(&trace->packets, head, sizeof head);
    sha256_update(&trace->packets, packet, size);
    trace->count++;
    if (trace->loss_percent != 0 && rng_below(&trace->loss, 100) < trace->loss_percent) {
        return;
    }
    node_receive(to, packet, size);
}

/** Adds both ends' receive and engine totals to the state digest. */
static void record_state(trace_t *trace, sim_t *sim)
{
    node_t *ends[2] = {sim->enclave, sim->external};
    for (int i = 0; i < 2; i++) {
        sha256_update(&trace->state, (const uint8_t *)&ends[i]->peer.receiver.stats, sizeof(receiver_stats_t));
        sha256_update(&trace->state, (const uint8_t *)&ends[i]->peer.stats, sizeof(peer_stats_t));
    }
}

/** Writes a digest as 64 hexadecimal digits and a terminating zero. */
static void to_hex(const uint8_t digest[SHA256_DIGEST_BYTES], char hex[2 * SHA256_DIGEST_BYTES + 1])
{
    for (int i = 0; i < SHA256_DIGEST_BYTES; i++) {
        snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    }
}

/**
 * Sends a message each way and checks that both arrive whole and in order.
 *
 * @param sim    the simulation, keyed in both directions
 * @param fwd    the adversary on the forward channel
 * @param bwd    the adversary on the backward channel
 * @param bytes  draws the two messages
 */
static void exchange_data(sim_t *sim, adversary_t fwd, adversary_t bwd, rng_t *bytes)
{
    node_t  *ext = sim->external, *enc = sim->enclave;
    size_t   enc0 = enc->got.len, ext0 = ext->got.len;
    uint8_t *forward  = random_message(bytes, FORWARD_BYTES);
    uint8_t *backward = random_message(bytes, BACKWARD_BYTES);
    node_feed(ext, forward, FORWARD_BYTES);
    node_feed(enc, backward, BACKWARD_BYTES);
    sim_drain(sim, fwd, bwd);
    CHECK_EQ((long long)(enc->got.len - enc0), (long long)FORWARD_BYTES);
    CHECK_EQ((long long)(ext->got.len - ext0), (long long)BACKWARD_BYTES);
    if (enc->got.len - enc0 == FORWARD_BYTES && ext->got.len - ext0 == BACKWARD_BYTES) {
        CHECK_BYTES(enc->got.b + enc0, forward, FORWARD_BYTES);
        CHECK_BYTES(ext->got.b + ext0, backward, BACKWARD_BYTES);
    }
    free(forward);
    free(backward);
}

static void test_packets_unchanged(void)
{
    sim_stdout = sim_stderr = fopen("/dev/null", "w");   /* the receive path's flushes and alarms */
    CHECK(sim_stdout != NULL);

    trace_t trace;
    memset(&trace, 0, sizeof trace);
    sha256_init(&trace.packets);
    sha256_init(&trace.state);
    trace.loss.s = UINT64_C(0x13198A2E03707344);
    lane_t      forward = {&trace, 'F'}, backward = {&trace, 'B'};
    adversary_t fwd = {hook_record, &forward}, bwd = {hook_record, &backward};
    rng_t       bytes = {UINT64_C(0xA4093822299F31D0)};

    /* 1. Both directions under era keys. */
    sim_t *sim = sim_new(MODE_PQ, GOLDEN_SEED);
    CHECK(sim_run_until(sim, both_keyed, NULL, 8 * era_ticks(sim), 10, fwd, bwd));
    record_state(&trace, sim);

    /* 2. A clean wire. */
    exchange_data(sim, fwd, bwd, &bytes);
    record_state(&trace, sim);

    /* 3. Loss within the repair budget. */
    trace.loss_percent = LOSS_PERCENT;
    exchange_data(sim, fwd, bwd, &bytes);
    trace.loss_percent = 0;
    record_state(&trace, sim);

    /* 4. A new run of the external end. */
    uint64_t runs0 = sim->enclave->peer.receiver.stats.runs;
    sim_replace(sim, &sim->external);
    sim_run(sim, RESTART_ERAS * era_ticks(sim), fwd, bwd);
    CHECK_EQ(sim->enclave->peer.receiver.stats.runs, runs0 + 1);
    record_state(&trace, sim);
    sim_free(sim);

    uint8_t digest[SHA256_DIGEST_BYTES];
    char    packets[2 * SHA256_DIGEST_BYTES + 1], state[2 * SHA256_DIGEST_BYTES + 1];
    sha256_final(&trace.packets, digest);
    to_hex(digest, packets);
    sha256_final(&trace.state, digest);
    to_hex(digest, state);
    CHECK(trace.count > 10000);
    if (strcmp(packets, GOLDEN_PACKETS) != 0) {
        printf("    the packets sent have changed (%llu packets):\n      recorded %s\n      now      %s\n",
               (unsigned long long)trace.count, GOLDEN_PACKETS, packets);
    }
    CHECK(strcmp(packets, GOLDEN_PACKETS) == 0);
    if (strcmp(state, GOLDEN_STATE) != 0) {
        printf("    the receive or engine totals have changed:\n      recorded %s\n      now      %s\n", GOLDEN_STATE,
               state);
    }
    CHECK(strcmp(state, GOLDEN_STATE) == 0);
}

static const test_case_t tests[] = {
    TEST(test_packets_unchanged),
};

TEST_MAIN(tests)
