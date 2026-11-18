/*
 * test_ratchet.c -- unit tests for src/ratchet.c: the generation schedule and
 * the key-object queue, against the rules of the Python reference's
 * Peer._block_start, _next_symbol, _enqueue and the peer-reset part of
 * process.  The exchange is a seeded classical one (test_kx.c covers the
 * exchanges themselves), so every secret here is reproducible.
 */

#include "test_main.h"

#include "constants.h"
#include "kdf.h"
#include "keyframe.h"
#include "kx.h"
#include "ratchet.h"
#include "session.h"

#include "vectors/kdf_vectors.h"

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

/* The sending side under test (E) and the peer it talks to (X), each with a classical exchange. */
typedef struct {
    kx_t      kx;
    ratchet_t rt;
    uint32_t  seed;             /* the next key pair's seed */
} side_t;

static void side_init(side_t *s, role_t role, const kx_params_t *params, uint32_t first_seed)
{
    kx_init(&s->kx, KX_CLASSICAL, role, NULL, NULL);
    ratchet_init(&s->rt, params);
    s->seed = first_seed;
}

/** A fresh key pair from the side's running seed. */
static void next_keypair(side_t *s, kx_own_t *own)
{
    uint8_t seeds[KX_SEEDS_MAX][32];
    fill_pattern(seeds[0], 32, s->seed++);
    CHECK(kx_keygen(KX_CLASSICAL, (const uint8_t (*)[32])seeds, own));
}

/* What one block start produced. */
typedef struct {
    bool     consumed;
    uint32_t used, beacon_gen;
    uint8_t  S[32], beacon_S[32];
} start_t;

/** ratchet_block_start with a ready key pair always available. */
static start_t start_block(side_t *s, uint64_t block_id)
{
    start_t  r;
    kx_own_t own;
    next_keypair(s, &own);
    ratchet_block_start(&s->rt, &s->kx, block_id, &own, &r.consumed, &r.used, r.S, &r.beacon_gen, r.beacon_S);
    if (!r.consumed) {
        s->seed--;                                           /* unused: the seed is still the next one */
    }
    return r;
}

/** Drains every pending key frame of a block (key_allowed always), returning how many there were. */
static unsigned drain_key_frames(side_t *s, uint64_t block_id, unsigned k, uint8_t *last_body, size_t *last_len)
{
    unsigned n = 0;
    uint8_t  body[KF_HEADER_BYTES + 1024];
    for (unsigned j = 0; j < k; j++) {
        size_t len = ratchet_next_key_body(&s->rt, block_id, true, body);
        if (len == 0) {
            break;
        }
        if (last_body != NULL) {
            memcpy(last_body, body, len);
            *last_len = len;
        }
        n++;
    }
    return n;
}

/** Hands E's advert for `gen` to X, as the receive side would after reassembly. */
static void deliver_advert(side_t *from, side_t *to, uint32_t gen)
{
    uint8_t advert[KX_ADVERT_PQ_BYTES], resp[KX_RESP_MAX_BYTES];
    size_t  len = kx_advert(&from->kx, gen, advert), rlen;
    CHECK_EQ(len, 32);
    kx_on_peer_advert(&to->kx, gen, advert, len, false, NULL, NULL, resp, &rlen);
    if ((int64_t)gen > to->rt.gen_target) {
        to->rt.gen_target = gen;                             /* _key_frame: gen_target = max */
    }
}

/* ------------------------------------------------------------------------ */
/* The schedule                                                             */
/* ------------------------------------------------------------------------ */

/** own_gen = block / era_blocks from a fresh start; each new generation queues exactly one advert. */
static void test_own_gen_and_adverts(void)
{
    side_t E;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 1000);          /* era 40 */
    CHECK_EQ(E.rt.own_gen, -1);

    start_t r = start_block(&E, 0);
    CHECK(r.consumed);
    CHECK_EQ(E.rt.own_gen, 0);
    CHECK_EQ(r.used, GEN_NONE);                              /* nothing established yet */
    CHECK_BYTES(r.S, ZERO32, 32);
    CHECK_EQ(r.beacon_gen, GEN_NONE);
    CHECK(ratchet_has_obj(&E.rt, K_ADVERT, 0));
    CHECK_EQ(E.rt.keyq_count, 1);

    for (uint64_t b = 1; b < 40; b++) {
        r = start_block(&E, b);
        CHECK(!r.consumed);
        CHECK_EQ(E.rt.own_gen, 0);
    }
    r = start_block(&E, 40);
    CHECK(r.consumed);
    CHECK_EQ(E.rt.own_gen, 1);
    CHECK(kx_has_own(&E.kx, 0) && kx_has_own(&E.kx, 1));
    r = start_block(&E, 80);
    CHECK_EQ(E.rt.own_gen, 2);
    r = start_block(&E, 127);
    CHECK_EQ(E.rt.own_gen, 3);
    CHECK_EQ(E.rt.stats.gen_jumps, 0);
}

/** A higher peer target is adopted at the next block start, re-anchoring the schedule there. */
static void test_target_adoption(void)
{
    side_t E;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 1100);
    start_block(&E, 0);
    start_block(&E, 10);
    E.rt.gen_target = 7;                                     /* the peer announced generation 7 */
    start_t r = start_block(&E, 11);
    CHECK(r.consumed);
    CHECK_EQ(E.rt.own_gen, 7);
    CHECK_EQ(E.rt.gen_base, 7);
    CHECK_EQ(E.rt.gen_anchor, 11);
    CHECK_EQ(E.rt.stats.gen_jumps, 1);
    CHECK(ratchet_has_obj(&E.rt, K_ADVERT, 7));
    start_block(&E, 50);                                     /* 11 + 40 - 1: still 7 */
    CHECK_EQ(E.rt.own_gen, 7);
    start_block(&E, 51);
    CHECK_EQ(E.rt.own_gen, 8);
    E.rt.gen_target = 3;                                     /* a lower target changes nothing */
    start_block(&E, 52);
    CHECK_EQ(E.rt.own_gen, 8);
    CHECK_EQ(E.rt.stats.gen_jumps, 1);
}

/** Without a ready key pair a generation change is held, counted, and happens at the next chance. */
static void test_hold_without_keypair(void)
{
    side_t E;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 1200);
    start_block(&E, 0);
    bool     consumed;
    uint32_t used, bg;
    uint8_t  S[32], bS[32];
    ratchet_block_start(&E.rt, &E.kx, 40, NULL, &consumed, &used, S, &bg, bS);
    CHECK(!consumed);
    CHECK_EQ(E.rt.own_gen, 0);                               /* held */
    CHECK_EQ(E.rt.stats.no_keypair_holds, 1);
    CHECK(!kx_has_own(&E.kx, 1));
    start_t r = start_block(&E, 41);
    CHECK(r.consumed);
    CHECK_EQ(E.rt.own_gen, 1);
    CHECK_EQ(E.rt.gen_anchor, 0);                            /* the schedule itself did not move */

    /* A jump held for want of a key pair is still a jump when it happens. */
    E.rt.gen_target = 9;
    ratchet_block_start(&E.rt, &E.kx, 42, NULL, &consumed, &used, S, &bg, bS);
    CHECK_EQ(E.rt.own_gen, 1);
    CHECK_EQ(E.rt.stats.gen_jumps, 0);
    r = start_block(&E, 43);
    CHECK_EQ(E.rt.own_gen, 9);
    CHECK_EQ(E.rt.gen_anchor, 43);
    CHECK_EQ(E.rt.stats.gen_jumps, 1);
}

/* ------------------------------------------------------------------------ */
/* The queue and fragments                                                  */
/* ------------------------------------------------------------------------ */

/** The queued advert comes out as one key frame; first_sent is the block it was fragmented in. */
static void test_next_key_body_and_first_sent(void)
{
    side_t E;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 1300);
    start_block(&E, 0);
    uint8_t body[KF_HEADER_BYTES + 1024];
    CHECK_EQ(ratchet_next_key_body(&E.rt, 0, false, body), 0);        /* not allowed: nothing */
    CHECK_EQ(E.rt.keyq_count, 1);
    size_t len = ratchet_next_key_body(&E.rt, 3, true, body);         /* fragmented in "block 3" */
    CHECK_EQ(len, KF_HEADER_BYTES + 32);
    uint8_t kind, idx, total; uint32_t gen; const uint8_t *slice; size_t slen;
    CHECK(kf_parse(body, len, &kind, &gen, &idx, &total, &slice, &slen));
    CHECK_EQ(kind, K_ADVERT);
    CHECK_EQ(gen, 0);
    CHECK_EQ(idx, 0);
    CHECK_EQ(total, 1);
    uint8_t advert[KX_ADVERT_PQ_BYTES];
    kx_advert(&E.kx, 0, advert);
    CHECK_BYTES(slice, advert, 32);
    CHECK_EQ(ratchet_next_key_body(&E.rt, 3, true, body), 0);         /* queue empty */
    CHECK_EQ(E.rt.stats.key_symbols, 1);
    CHECK_EQ(E.rt.stats.key_bytes, len);

    bool found = false;
    for (unsigned i = 0; i < 2 * OBJ_GENS; i++) {
        if (E.rt.objs[i].used && E.rt.objs[i].kind == K_ADVERT && E.rt.objs[i].gen == 0) {
            found = true;
            CHECK(E.rt.objs[i].first_sent_set);
            CHECK_EQ(E.rt.objs[i].first_sent, 3);
        }
    }
    CHECK(found);
}

/** A large object spans blocks: fragments continue where they left off; first_sent stays. */
static void test_multi_fragment_object(void)
{
    side_t E;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 1350);         /* fps 198 */
    uint8_t obj[1097];
    fill_pattern(obj, sizeof obj, 9);
    ratchet_enqueue(&E.rt, K_RESP, 5, obj, sizeof obj);      /* 6 fragments */
    uint8_t body[KF_HEADER_BYTES + 1024];
    unsigned n = 0;
    for (uint64_t b = 20; b < 23; b++) {                     /* 4 key symbols a block */
        for (unsigned j = 0; j < 4; j++) {
            if (ratchet_next_key_body(&E.rt, b, true, body) > 0) {
                n++;
            }
        }
    }
    CHECK_EQ(n, 6);
    uint8_t kind, idx, total; uint32_t gen; const uint8_t *slice; size_t slen;
    kf_parse(body, KF_HEADER_BYTES + 107, &kind, &gen, &idx, &total, &slice, &slen);
    CHECK_EQ(idx, 5);
    CHECK_EQ(total, 6);
    CHECK_BYTES(slice, obj + 5 * 198, 107);
}

/** At block % 6 == 0 the current and previous generation's objects are re-queued, unless already queued. */
static void test_repeat_schedule(void)
{
    side_t E;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 1400);
    start_block(&E, 0);                                      /* ADVERT 0 queued */
    CHECK_EQ(E.rt.keyq_count, 1);
    start_block(&E, 6);                                      /* already queued: not twice */
    CHECK_EQ(E.rt.keyq_count, 1);
    drain_key_frames(&E, 6, 8, NULL, NULL);
    CHECK_EQ(E.rt.keyq_count, 0);
    start_block(&E, 7);
    CHECK_EQ(E.rt.keyq_count, 0);                            /* 7 % 6 != 0 */
    start_block(&E, 12);
    CHECK_EQ(E.rt.keyq_count, 1);                            /* repeated */
    drain_key_frames(&E, 12, 8, NULL, NULL);

    /* Generation 1 arrives: its advert is queued once; at the next repeat both 0 and 1 go. */
    start_block(&E, 40);
    CHECK_EQ(E.rt.keyq_count, 1);
    drain_key_frames(&E, 40, 8, NULL, NULL);
    uint8_t obj[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    ratchet_enqueue(&E.rt, K_RESP, 1, obj, sizeof obj);      /* as the receive side would, in pq */
    drain_key_frames(&E, 41, 8, NULL, NULL);
    start_block(&E, 42);
    CHECK_EQ(E.rt.keyq_count, 3);                            /* ADVERT 0, ADVERT 1, RESP 1 */
    CHECK(ratchet_has_obj(&E.rt, K_RESP, 1));
}

/** The queue is bounded: a ninth object is dropped and counted; a repeat of a queued one is not. */
static void test_queue_capacity(void)
{
    side_t E;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 1450);
    uint8_t obj[4] = {0};
    for (uint32_t g = 0; g < KEYQ_SLOTS + 1; g++) {
        ratchet_enqueue(&E.rt, K_ADVERT, g, obj, sizeof obj);
    }
    CHECK_EQ(E.rt.keyq_count, KEYQ_SLOTS);
    CHECK_EQ(E.rt.stats.keyq_full_drops, 1);
    CHECK(ratchet_has_obj(&E.rt, K_ADVERT, KEYQ_SLOTS));     /* recorded, just not queued */
}

/* ------------------------------------------------------------------------ */
/* used, keys and pruning                                                   */
/* ------------------------------------------------------------------------ */

/** The gate: used needs the advert sent key_switch_blocks ago AND the exchange established. */
static void test_used_gate_classical(void)
{
    side_t E, X;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 1500);
    side_init(&X, ROLE_EXTERNAL, &KX_FORWARD, 1600);
    start_block(&E, 0);
    start_block(&X, 0);
    drain_key_frames(&E, 0, 8, NULL, NULL);                  /* ADVERT 0 first sent in block 0 */
    CHECK_EQ(start_block(&E, 11).used, GEN_NONE);            /* 11 blocks: not yet, and not established */
    CHECK_EQ(start_block(&E, 12).used, GEN_NONE);            /* 12 blocks but not established */
    deliver_advert(&X, &E, 0);
    CHECK(kx_established(&E.kx, 0));
    start_t r = start_block(&E, 13);
    CHECK_EQ(r.used, 0);
    CHECK_EQ(E.rt.out_used, 0);
    CHECK_EQ(E.rt.stats.max_used_gen_out, 0);
    uint8_t S[32];
    kx_secret(&E.kx, 0, S);
    CHECK_BYTES(r.S, S, 32);
    CHECK_EQ(r.beacon_gen, GEN_NONE);                        /* classical: never a beacon */

    /* Established but never sent (first_sent cleared by a peer reset): back to bootstrap. */
    ratchet_on_new_peer_session(&E.rt);
    kx_reset_peer(&E.kx);
    r = start_block(&E, 14);
    CHECK_EQ(r.used, GEN_NONE);
    CHECK_EQ(E.rt.out_used, -1);
}

/** The highest qualifying generation is used, not merely the newest; an unestablished newer one is skipped. */
static void test_used_picks_highest_qualifying(void)
{
    side_t E, X;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 1700);
    side_init(&X, ROLE_EXTERNAL, &KX_FORWARD, 1800);
    for (uint64_t b = 0; b <= 80; b++) {                     /* gens 0, 1, 2 announced at 0, 40, 80 */
        start_block(&E, b);
        drain_key_frames(&E, b, 8, NULL, NULL);
    }
    start_block(&X, 0); start_block(&X, 90); start_block(&X, 180);
    deliver_advert(&X, &E, 0);
    deliver_advert(&X, &E, 1);                               /* 2 stays unestablished */
    start_t r = start_block(&E, 92);                         /* 2's advert went out at 80: 12 blocks ago */
    CHECK_EQ(r.used, 1);
    deliver_advert(&X, &E, 2);
    r = start_block(&E, 93);
    CHECK_EQ(r.used, 2);
    CHECK_EQ(E.rt.stats.max_used_gen_out, 2);
}

/** floor = min(out_used, in_used_max) - keep + 1, or own_gen - keep + 1 with neither; -1 sentinels. */
static void test_prune_floor(void)
{
    side_t E, X;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 1900);
    side_init(&X, ROLE_EXTERNAL, &KX_FORWARD, 2000);
    /* Nothing in use: generations below own_gen - 3 go.  Run to own_gen 6 (block 240). */
    for (uint64_t b = 0; b <= 240; b += 40) {
        start_block(&E, b);
    }
    CHECK_EQ(E.rt.own_gen, 6);
    CHECK(!kx_has_own(&E.kx, 2) && kx_has_own(&E.kx, 3) && kx_has_own(&E.kx, 6));   /* floor 3 */
    CHECK(!ratchet_has_obj(&E.rt, K_ADVERT, 2) && ratchet_has_obj(&E.rt, K_ADVERT, 3));

    /* The peer uses generation 4 for data: floor = 4 - 3 = 1 ... but 2 is already gone; 3 stays. */
    ratchet_note_peer_used(&E.rt, 4);
    CHECK_EQ(E.rt.in_used_max, 4);
    start_block(&E, 241);
    CHECK(kx_has_own(&E.kx, 3));

    /* This side uses 6 while the peer is at 4: min is 4, floor 1; then the peer reaches 8: floor 5. */
    for (uint32_t g = 3; g <= 6; g++) {
        start_block(&X, 90 * g);
        deliver_advert(&X, &E, g);
    }
    drain_key_frames(&E, 241, 8, NULL, NULL);
    for (uint64_t b = 242; b < 254; b++) {
        start_block(&E, b);
    }
    start_t r = start_block(&E, 254);
    CHECK_EQ(r.used, 6);
    CHECK(kx_has_own(&E.kx, 3));
    ratchet_note_peer_used(&E.rt, 8);
    start_block(&E, 255);
    CHECK(!kx_has_own(&E.kx, 4) && kx_has_own(&E.kx, 5) && kx_has_own(&E.kx, 6));
    CHECK(!ratchet_has_obj(&E.rt, K_ADVERT, 4));
}

/** note_peer_used: a real generation raises in_used_max and sets peer_has_beacon; GEN_NONE does neither; GEN_BEACON only the flag. */
static void test_note_peer_used(void)
{
    ratchet_t rt;
    ratchet_init(&rt, &KX_FORWARD);
    ratchet_note_peer_used(&rt, GEN_NONE);
    CHECK(!rt.peer_has_beacon);
    CHECK_EQ(rt.in_used_max, -1);
    ratchet_note_peer_used(&rt, GEN_BEACON);
    CHECK(rt.peer_has_beacon);
    CHECK_EQ(rt.in_used_max, -1);
    ratchet_note_peer_used(&rt, 5);
    CHECK_EQ(rt.in_used_max, 5);
    ratchet_note_peer_used(&rt, 2);
    CHECK_EQ(rt.in_used_max, 5);
}

/** The packet keys: bootstrap and generation keys as the kdf vectors give them; cached by generation. */
static void test_packet_keys(void)
{
    ratchet_t    rt;
    block_keys_t keys;
    ratchet_init(&rt, &KX_FORWARD);
    uint8_t S[32];
    fill_pattern(S, 32, 5);
    ratchet_packet_keys(&rt, PYV_KDF_ROOT, GEN_NONE, ZERO32, GEN_NONE, ZERO32, &keys);
    CHECK_EQ(keys.data_gen, GEN_NONE);
    CHECK_BYTES(keys.data_key, PYV_KDF_PACKET_KEY_BOOTSTRAP, 32);
    CHECK_BYTES(keys.beacon_key, PYV_KDF_PACKET_KEY_BOOTSTRAP, 32);
    uint8_t expect[32];
    kdf_packet_key(PYV_KDF_ROOT, S, expect);
    ratchet_packet_keys(&rt, PYV_KDF_ROOT, 3, S, GEN_BEACON, S, &keys);
    CHECK_EQ(keys.data_gen, 3);
    CHECK_EQ(keys.beacon_gen, GEN_BEACON);
    CHECK_BYTES(keys.data_key, expect, 32);
    CHECK_BYTES(keys.beacon_key, expect, 32);
    CHECK(rt.okey_data.valid && rt.okey_data.gen == 3);
    /* The cache answers for the same generation even with a different S (as the Python's _okey.get). */
    uint8_t other[32];
    fill_pattern(other, 32, 6);
    ratchet_packet_keys(&rt, PYV_KDF_ROOT, 3, other, GEN_BEACON, other, &keys);
    CHECK_BYTES(keys.data_key, expect, 32);
    rt.okey_invalidate = true;                               /* a peer reset: recomputed */
    ratchet_packet_keys(&rt, PYV_KDF_ROOT, 3, other, GEN_BEACON, other, &keys);
    kdf_packet_key(PYV_KDF_ROOT, other, expect);
    CHECK_BYTES(keys.data_key, expect, 32);
    CHECK(!rt.okey_invalidate);
}

/* ------------------------------------------------------------------------ */
/* A new peer session                                                       */
/* ------------------------------------------------------------------------ */

/** Reset: responses go (objects, queue, fragment in progress); adverts of own_gen-1, own_gen are re-queued; marks cleared. */
static void test_new_peer_session(void)
{
    side_t E;
    side_init(&E, ROLE_ENCLAVE, &KX_BACKWARD, 2100);
    for (uint64_t b = 0; b <= 40; b++) {
        start_block(&E, b);
        drain_key_frames(&E, b, 8, NULL, NULL);
    }
    CHECK_EQ(E.rt.own_gen, 1);
    uint8_t resp[1097];
    fill_pattern(resp, sizeof resp, 3);
    ratchet_enqueue(&E.rt, K_RESP, 0, resp, sizeof resp);
    ratchet_enqueue(&E.rt, K_RESP, 1, resp, sizeof resp);
    uint8_t body[KF_HEADER_BYTES + 1024];
    CHECK(ratchet_next_key_body(&E.rt, 41, true, body) > 0); /* RESP 0 now in progress (6 fragments) */
    CHECK(E.rt.frag.active && E.rt.frag.kind == K_RESP);
    E.rt.gen_target = 1;
    ratchet_note_peer_used(&E.rt, 1);
    CHECK(E.rt.peer_has_beacon && E.rt.in_used_max == 1);

    ratchet_on_new_peer_session(&E.rt);
    CHECK(!E.rt.frag.active);
    CHECK(!ratchet_has_obj(&E.rt, K_RESP, 0) && !ratchet_has_obj(&E.rt, K_RESP, 1));
    CHECK(ratchet_has_obj(&E.rt, K_ADVERT, 0) && ratchet_has_obj(&E.rt, K_ADVERT, 1));
    CHECK_EQ(E.rt.keyq_count, 2);                            /* ADVERT 0 and ADVERT 1, nothing else */
    for (unsigned i = 0; i < E.rt.keyq_count; i++) {
        CHECK_EQ(E.rt.keyq[(E.rt.keyq_head + i) % KEYQ_SLOTS].kind, K_ADVERT);
    }
    CHECK_EQ(E.rt.gen_target, -1);
    CHECK_EQ(E.rt.in_used_max, -1);
    CHECK(!E.rt.peer_has_beacon);
    CHECK(E.rt.okey_invalidate);
    for (unsigned i = 0; i < 2 * OBJ_GENS; i++) {
        CHECK(!E.rt.objs[i].first_sent_set);                 /* _first_sent.clear() */
    }
}

static const test_case_t tests[] = {
    TEST(test_own_gen_and_adverts),
    TEST(test_target_adoption),
    TEST(test_hold_without_keypair),
    TEST(test_next_key_body_and_first_sent),
    TEST(test_multi_fragment_object),
    TEST(test_repeat_schedule),
    TEST(test_queue_capacity),
    TEST(test_used_gate_classical),
    TEST(test_used_picks_highest_qualifying),
    TEST(test_prune_floor),
    TEST(test_note_peer_used),
    TEST(test_packet_keys),
    TEST(test_new_peer_session),
};

TEST_MAIN(tests)
