/*
 * test_era.c -- unit tests for src/era.c, the engine: the schedule of
 * PROTOCOL-edge.md 4.1 driven from two engines that stand for the two ends of
 * a link, in both modes.  Key objects cross between them the way the peer
 * carries them: as carousel fragments reassembled by keyframe.c.
 */

#include <math.h>

#include "test_main.h"

#include "bytes.h"
#include "constants.h"
#include "era.h"
#include "exchange.h"
#include "kdf.h"
#include "keyframe.h"
#include "session.h"
#include "x25519.h"

/* ---- helpers ------------------------------------------------------------- */

static uint32_t seed_counter;

/** Fresh deterministic seeds for one engine_prepare(). */
static void fresh_seeds(uint8_t keygen[EX_SEEDS_MAX][32], uint8_t encaps[EX_SEEDS_MAX][32])
{
    for (int i = 0; i < EX_SEEDS_MAX; i++) {
        fill_pattern(keygen[i], 32, ++seed_counter);
        fill_pattern(encaps[i], 32, ++seed_counter);
    }
}

static bool prepare(engine_t *e, uint64_t era, era_snapshot_t *out)
{
    uint8_t kg[EX_SEEDS_MAX][32], en[EX_SEEDS_MAX][32];
    fresh_seeds(kg, en);
    return engine_prepare(e, era, kg, en, out);
}

/* The two ends' identities: A sends the backward channel (the enclave), B the forward one.  ID_A and
 * ID_B are each end's view: its own secrets and the other's public keys, X25519 and ML-KEM. */
static uint8_t             A_SK[32], A_PK[32], B_SK[32], B_PK[32];
static exchange_identity_t ID_A, ID_B;

static void make_identities(void)
{
    static bool made;
    if (made) {
        return;
    }
    made = true;
    fill_pattern(A_SK, 32, 9001);
    fill_pattern(B_SK, 32, 9002);
    x25519_base(A_PK, A_SK);
    x25519_base(B_PK, B_SK);
    uint8_t d[32], z[32];
    static uint8_t a_ek[MLKEM768_EK_BYTES], b_ek[MLKEM768_EK_BYTES];
    fill_pattern(d, 32, 9003); fill_pattern(z, 32, 9004);
    CHECK(mlkem768_keygen(d, z, a_ek, ID_A.own_kem_dk));
    fill_pattern(d, 32, 9005); fill_pattern(z, 32, 9006);
    CHECK(mlkem768_keygen(d, z, b_ek, ID_B.own_kem_dk));
    memcpy(ID_A.own_sk, A_SK, 32);
    memcpy(ID_A.peer_pk, B_PK, 32);
    memcpy(ID_A.peer_kem_ek, b_ek, sizeof b_ek);
    memcpy(ID_B.own_sk, B_SK, 32);
    memcpy(ID_B.peer_pk, A_PK, 32);
    memcpy(ID_B.peer_kem_ek, a_ek, sizeof a_ek);
}

static void make_keys(run_keys_t *keys, uint32_t seed)
{
    make_identities();
    uint8_t psk[32], ss[32], run_id[RUN_ID_BYTES];
    fill_pattern(psk, 32, seed);
    fill_pattern(ss, 32, seed + 1);
    fill_pattern(run_id, RUN_ID_BYTES, seed + 2);
    run_keys_derive(psk, ss, run_id, keys);
}

/**
 * Reassembles every object in a snapshot's carousel (fed through a fresh
 * reassembler at the channel's frag_per_symbol) and returns how many
 * completed; the last object of `kind` and its number are copied out.
 */
static unsigned objects_in(const era_snapshot_t *s, const channel_t *ch, uint8_t want_kind,
                           uint8_t *object, size_t *olen, uint64_t *num_out)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    unsigned completed = 0;
    for (unsigned i = 0; i < s->frag_count; i++) {
        uint8_t  kind; uint64_t num; size_t n;
        static uint8_t obj[REASM_BYTES];
        if (kf_reasm_feed(&r, s->frags[i], s->frag_len[i], ch->frag_per_symbol, &kind, &num, obj, &n) == KF_COMPLETE) {
            completed++;
            if (kind == want_kind) {
                memcpy(object, obj, n);
                *olen = n;
                *num_out = num;
            }
        }
    }
    return completed;
}

static bool is_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (p[i] != 0) return false;
    }
    return true;
}

/* ---- tests --------------------------------------------------------------- */

/** The carousel cycle lengths of PROTOCOL-edge.md 3.3 for the two presets. */
static void test_carousel_fragments(void)
{
    CHECK_EQ(era_carousel_fragments(&CHANNEL_FORWARD, MODE_CLASSICAL), 3);
    CHECK_EQ(era_carousel_fragments(&CHANNEL_FORWARD, MODE_PQ), 9);
    CHECK_EQ(era_carousel_fragments(&CHANNEL_BACKWARD, MODE_CLASSICAL), 3);
    CHECK_EQ(era_carousel_fragments(&CHANNEL_BACKWARD, MODE_PQ), 36);
    CHECK(era_carousel_fragments(&CHANNEL_BACKWARD, MODE_PQ) <= CAROUSEL_FRAGS_MAX);
}

/** @return era_blocks of `preset` at `pps`, or 0 if refused */
static unsigned blocks_at(const channel_t *preset, long pps)
{
    channel_t c;
    return era_channel_at_rate(preset, pps, &c) ? c.era_blocks : 0;
}

/**
 * Eras at other rates (PROTOCOL-edge.md 3.1): the preset's length in seconds, rounded half up, never
 * below two carousel passes in the more demanding mode (18 blocks forward, 36 backward).  The
 * same values are checked against the Python's era_blocks_at_rate (TestProtocolConfig).
 */
static void test_eras_at_other_rates(void)
{
    CHECK_EQ(blocks_at(&CHANNEL_FORWARD, 2000), 90);       /* the presets are unchanged */
    CHECK_EQ(blocks_at(&CHANNEL_BACKWARD, 500), 40);
    CHECK_EQ(blocks_at(&CHANNEL_FORWARD, 1000), 45);
    CHECK_EQ(blocks_at(&CHANNEL_FORWARD, 4000), 180);
    CHECK_EQ(blocks_at(&CHANNEL_FORWARD, 8000), 360);
    CHECK_EQ(blocks_at(&CHANNEL_FORWARD, 16000), 720);
    CHECK_EQ(blocks_at(&CHANNEL_FORWARD, 3333), 150);      /* 149.985 */
    CHECK_EQ(blocks_at(&CHANNEL_FORWARD, 500), 23);        /* 22.5: half up, not to even */
    CHECK_EQ(blocks_at(&CHANNEL_FORWARD, 100), 18);        /* 4.5, raised to two pq passes */
    CHECK_EQ(blocks_at(&CHANNEL_BACKWARD, 1000), 80);
    CHECK_EQ(blocks_at(&CHANNEL_BACKWARD, 449), 36);       /* 35.92 */
    CHECK_EQ(blocks_at(&CHANNEL_BACKWARD, 250), 36);       /* 20, raised to two pq passes */
    CHECK_EQ(blocks_at(&CHANNEL_FORWARD, 1456000), 65520);
    CHECK_EQ(blocks_at(&CHANNEL_FORWARD, 1457000), 0);     /* would not fit era_blocks */

    /* The era's length in seconds stays the preset's, within one block. */
    const long rates[] = {1000, 2000, 5000, 8000, 20000, 100000};
    for (size_t i = 0; i < sizeof rates / sizeof rates[0]; i++) {
        double era_s = (double)blocks_at(&CHANNEL_FORWARD, rates[i]) * CHANNEL_FORWARD.m / (double)rates[i];
        CHECK(fabs(era_s - 0.99) <= (double)CHANNEL_FORWARD.m / (double)rates[i]);
    }
    /* Everything else is the preset's. */
    channel_t c;
    CHECK(era_channel_at_rate(&CHANNEL_BACKWARD, 2000, &c));
    CHECK_EQ(c.packet_bytes, CHANNEL_BACKWARD.packet_bytes);
    CHECK_EQ(c.k, CHANNEL_BACKWARD.k);
    CHECK_EQ(c.key_rows_pq, CHANNEL_BACKWARD.key_rows_pq);
    CHECK_EQ(c.interval_us, CHANNEL_BACKWARD.interval_us);
}

/** With no peer key, an era is under K0 and the carousel holds only EK(g). */
static void test_first_era_without_peer_key(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    for (int mi = 0; mi < 2; mi++) {
        engine_t  e;
        run_keys_t keys;
        make_keys(&keys, 10);
        engine_init(&e, modes[mi], &CHANNEL_FORWARD, &keys, &ID_A);
        era_snapshot_t s;
        CHECK(prepare(&e, 1000, &s));
        CHECK_EQ(s.era, 1000);
        CHECK_BYTES(s.data_key, keys.K0, 32);
        CHECK_BYTES(s.next_key, keys.K0, 32);
        unsigned ek_frags = (unsigned)((exchange_ek_bytes(modes[mi]) + CHANNEL_FORWARD.frag_per_symbol - 1)
                                       / CHANNEL_FORWARD.frag_per_symbol);
        CHECK_EQ(s.frag_count, ek_frags);
        uint8_t  ek[REASM_BYTES]; size_t n; uint64_t num = 0;
        CHECK_EQ(objects_in(&s, &CHANNEL_FORWARD, K_EK, ek, &n, &num), 1);
        CHECK_EQ(n, exchange_ek_bytes(modes[mi]));
        CHECK_EQ(num, 1000);
        CHECK(e.sch.dks[1000 % (SCH_KEEP_DK + 1)].used && e.sch.dks[1000 % (SCH_KEEP_DK + 1)].j == 1000);
        engine_wipe(&e);
    }
}

/**
 * The full exchange between two engines: A publishes EK(j); B encapsulates
 * at its next era start, so B's era after that is under a key A can derive
 * from CT(g+1) with dk_j; the carousel then carries EK, CT(g) and CT(g+1).
 */
static void test_two_engines_agree_on_era_keys(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    for (int mi = 0; mi < 2; mi++) {
        engine_t   a, b;                                /* a sends backward, b sends forward */
        run_keys_t ka, kb;
        make_keys(&ka, 20);
        make_keys(&kb, 30);
        engine_init(&a, modes[mi], &CHANNEL_BACKWARD, &ka, &ID_A);
        engine_init(&b, modes[mi], &CHANNEL_FORWARD, &kb, &ID_B);

        /* A's era 500: EK(500) for the channel A receives (forward). */
        era_snapshot_t sa, sb0, sb1, sb2;
        CHECK(prepare(&a, 500, &sa));
        uint8_t ek[REASM_BYTES]; size_t eklen; uint64_t j = 0;
        CHECK_EQ(objects_in(&sa, &CHANNEL_BACKWARD, K_EK, ek, &eklen, &j), 1);
        CHECK_EQ(j, 500);

        /* B holds no peer key at era 7: under K0. */
        CHECK(prepare(&b, 7, &sb0));
        CHECK_BYTES(sb0.data_key, kb.K0, 32);
        engine_on_peer_ek(&b, ka.run_id, j, ek, eklen);
        CHECK(b.sch.peer_ek.valid && b.sch.peer_ek.j == 500);

        /* B's era 8: still under K0 (prepared with nothing), but CT(9) is made and K_9 is ready. */
        CHECK(prepare(&b, 8, &sb1));
        CHECK_BYTES(sb1.data_key, kb.K0, 32);
        CHECK(memcmp(sb1.next_key, kb.K0, 32) != 0);
        uint8_t ct[REASM_BYTES]; size_t ctlen; uint64_t g = 0;
        CHECK_EQ(objects_in(&sb1, &CHANNEL_FORWARD, K_CT, ct, &ctlen, &g), 2);   /* EK(8), CT(9) */
        CHECK_EQ(g, 9);
        CHECK_EQ(ctlen, 8 + exchange_ct_bytes(modes[mi]));
        CHECK(load_u64_be(ct) == 500);

        /* A derives K_9 from CT(9) with dk_500 under B's root. */
        uint8_t key[32];
        CHECK(engine_on_peer_ct(&a, ct, ctlen, kb.root, key));
        CHECK_BYTES(key, sb1.next_key, 32);

        /* B's era 9 is under that key; its carousel is EK(9), CT(9), CT(10). */
        CHECK(prepare(&b, 9, &sb2));
        CHECK_BYTES(sb2.data_key, key, 32);
        CHECK(memcmp(sb2.next_key, sb2.data_key, 32) != 0);
        uint8_t ct2[REASM_BYTES]; size_t ct2len; uint64_t g2 = 0;
        CHECK_EQ(objects_in(&sb2, &CHANNEL_FORWARD, K_CT, ct2, &ct2len, &g2), 3);
        CHECK_EQ(g2, 10);                                        /* the last CT completed is CT(10) */
        uint8_t key10[32];
        CHECK(engine_on_peer_ct(&a, ct2, ct2len, kb.root, key10));
        CHECK_BYTES(key10, sb2.next_key, 32);
        CHECK(memcmp(key10, key, 32) != 0);

        CHECK_EQ(a.sch.stats.peer_cts, 2);
        CHECK_EQ(a.sch.stats.cts_unknown_key, 0);
        CHECK_EQ(b.sch.stats.peer_eks, 1);
        CHECK_EQ(b.sch.stats.eras_keyed, 2);
        engine_wipe(&a);
        engine_wipe(&b);
    }
}

/** Only the newest peer EK is kept; an EK of the wrong length is ignored. */
static void test_newest_peer_ek_wins(void)
{
    engine_t e;
    run_keys_t k;
    make_keys(&k, 40);
    engine_init(&e, MODE_CLASSICAL, &CHANNEL_FORWARD, &k, &ID_A);
    uint8_t ek1[32], ek2[32], ek3[32];
    fill_pattern(ek1, 32, 1); fill_pattern(ek2, 32, 2); fill_pattern(ek3, 32, 3);
    engine_on_peer_ek(&e, k.run_id, 5, ek1, 32);
    engine_on_peer_ek(&e, k.run_id, 7, ek2, 32);
    engine_on_peer_ek(&e, k.run_id, 6, ek3, 32);                       /* older than the one held */
    CHECK(e.sch.peer_ek.valid && e.sch.peer_ek.j == 7);
    CHECK_BYTES(e.sch.peer_ek.ek, ek2, 32);
    engine_on_peer_ek(&e, k.run_id, 9, ek3, 31);                       /* wrong length */
    CHECK_EQ(e.sch.peer_ek.j, 7);
    CHECK_EQ(e.sch.stats.peer_eks, 3);
    engine_wipe(&e);
}

/** A CT for a key not held (too old, or never made), or of the wrong length, yields nothing. */
static void test_ct_for_unknown_key_is_dropped(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    for (int mi = 0; mi < 2; mi++) {
        engine_t a, b;
        run_keys_t ka, kb;
        make_keys(&ka, 50);
        make_keys(&kb, 60);
        engine_init(&a, modes[mi], &CHANNEL_BACKWARD, &ka, &ID_A);
        engine_init(&b, modes[mi], &CHANNEL_FORWARD, &kb, &ID_B);
        era_snapshot_t s;
        CHECK(prepare(&a, 100, &s));
        uint8_t ek[REASM_BYTES]; size_t eklen; uint64_t j;
        objects_in(&s, &CHANNEL_BACKWARD, K_EK, ek, &eklen, &j);
        engine_on_peer_ek(&b, ka.run_id, j, ek, eklen);
        CHECK(prepare(&b, 1, &s));
        uint8_t ct[REASM_BYTES]; size_t ctlen; uint64_t g;
        objects_in(&s, &CHANNEL_FORWARD, K_CT, ct, &ctlen, &g);

        uint8_t key[32];
        CHECK(!engine_on_peer_ct(&a, ct, ctlen - 1, kb.root, key));      /* wrong length */
        /* A moves on SCH_KEEP_DK eras: dk_100 is wiped once A's transmit reaches era 103, so CT(…, 100) is useless. */
        for (uint64_t era = 101; era < 101 + SCH_KEEP_DK; era++) {
            CHECK(prepare(&a, era, &s));
            engine_retire(&a, era);
        }
        CHECK(!engine_on_peer_ct(&a, ct, ctlen, kb.root, key));
        CHECK_EQ(a.sch.stats.cts_unknown_key, 1);
        /* A j that was never ours. */
        store_u64_be(ct, 999);
        CHECK(!engine_on_peer_ct(&a, ct, ctlen, kb.root, key));
        CHECK_EQ(a.sch.stats.cts_unknown_key, 2);
        engine_wipe(&a);
        engine_wipe(&b);
    }
}

/** The era key depends on the peer's root: the same CT under another run's root is another key. */
static void test_era_key_is_bound_to_the_run(void)
{
    engine_t a, b;
    run_keys_t ka, kb, other;
    make_keys(&ka, 70);
    make_keys(&kb, 80);
    make_keys(&other, 90);
    engine_init(&a, MODE_CLASSICAL, &CHANNEL_BACKWARD, &ka, &ID_A);
    engine_init(&b, MODE_CLASSICAL, &CHANNEL_FORWARD, &kb, &ID_B);
    era_snapshot_t s;
    CHECK(prepare(&a, 3, &s));
    uint8_t ek[REASM_BYTES]; size_t eklen; uint64_t j;
    objects_in(&s, &CHANNEL_BACKWARD, K_EK, ek, &eklen, &j);
    engine_on_peer_ek(&b, ka.run_id, j, ek, eklen);
    CHECK(prepare(&b, 1, &s));
    uint8_t ct[REASM_BYTES]; size_t ctlen; uint64_t g;
    objects_in(&s, &CHANNEL_FORWARD, K_CT, ct, &ctlen, &g);
    uint8_t k1[32], k2[32];
    CHECK(engine_on_peer_ct(&a, ct, ctlen, kb.root, k1));
    CHECK(engine_on_peer_ct(&a, ct, ctlen, other.root, k2));
    CHECK(memcmp(k1, k2, 32) != 0);
    CHECK_BYTES(k1, s.next_key, 32);
    engine_wipe(&a);
    engine_wipe(&b);
}

/** Preparing an era out of order (skipping one) falls back to K0 for the data key and drops the stale CT. */
static void test_skipped_era_falls_back_to_k0(void)
{
    engine_t a, b;
    run_keys_t ka, kb;
    make_keys(&ka, 110);
    make_keys(&kb, 120);
    engine_init(&a, MODE_CLASSICAL, &CHANNEL_BACKWARD, &ka, &ID_A);
    engine_init(&b, MODE_CLASSICAL, &CHANNEL_FORWARD, &kb, &ID_B);
    era_snapshot_t s;
    CHECK(prepare(&a, 1, &s));
    uint8_t ek[REASM_BYTES]; size_t eklen; uint64_t j;
    objects_in(&s, &CHANNEL_BACKWARD, K_EK, ek, &eklen, &j);
    engine_on_peer_ek(&b, ka.run_id, j, ek, eklen);
    CHECK(prepare(&b, 1, &s));                                /* makes K_2, CT(2) */
    engine_on_peer_ek(&b, ka.run_id, j, ek, eklen);           /* the carousel repeats A's EK: still current */
    CHECK(prepare(&b, 3, &s));                                /* era 2 never prepared: K_2 is not for era 3 */
    CHECK_BYTES(s.data_key, kb.K0, 32);
    uint8_t ct[REASM_BYTES]; size_t ctlen; uint64_t g = 0;
    CHECK_EQ(objects_in(&s, &CHANNEL_FORWARD, K_CT, ct, &ctlen, &g), 2);   /* EK(3), CT(4): no CT(3) */
    CHECK_EQ(g, 4);
    engine_wipe(&a);
    engine_wipe(&b);
}

/**
 * An EK the peer stopped repeating is dropped after SCH_KEEP_DK - 1 eras, and that
 * era is prepared under K0 (its data waits) instead of a key the peer has
 * wiped; an EK from a new run of the peer is taken even if its j is lower.
 */
static void test_stale_and_new_run_eks(void)
{
    engine_t   e;
    run_keys_t k, peer_run1, peer_run2;
    make_keys(&k, 140);
    make_keys(&peer_run1, 150);
    make_keys(&peer_run2, 160);
    engine_init(&e, MODE_CLASSICAL, &CHANNEL_FORWARD, &k, &ID_B);
    era_snapshot_t s;
    uint8_t ek[32];
    x25519_base(ek, A_SK);                                    /* any valid point will do */
    CHECK(prepare(&e, 10, &s));
    engine_on_peer_ek(&e, peer_run1.run_id, 500, ek, 32);    /* heard in era 10 */
    CHECK(prepare(&e, 11, &s));
    CHECK_MSG(e.sch.have_next, "an EK heard one era ago was not used");
    CHECK(prepare(&e, 10 + SCH_KEEP_DK, &s));                 /* SCH_KEEP_DK eras without a repeat */
    CHECK_MSG(!e.sch.peer_ek.valid && !e.sch.have_next, "a stale EK was still encapsulated to");
    CHECK_BYTES(s.next_key, k.K0, 32);
    CHECK_EQ(e.sch.stats.stale_peer_eks, 1);

    engine_on_peer_ek(&e, peer_run1.run_id, 600, ek, 32);
    engine_on_peer_ek(&e, peer_run2.run_id, 3, ek, 32);      /* a restarted peer: lower j, new run */
    CHECK_MSG(e.sch.peer_ek.valid && e.sch.peer_ek.j == 3, "a new run's EK was refused for its lower j (held j=%llu)",
              (unsigned long long)e.sch.peer_ek.j);
    engine_wipe(&e);
}

/**
 * The age of the peer's EK runs on the engine's clock, the era the transmit
 * thread has reached, not on the eras prepared (PROTOCOL-edge.md 4.1): an
 * engine held up for two eras that then catches up drops the EK it heard
 * before the stall, which the peer has likely wiped, rather than reply to
 * it; an EK that arrived during the stall ages from its arrival, however
 * late the engine takes it.  At the engine's pace the clock equals the era
 * prepared and nothing changes.
 */
static void test_peer_ek_ages_on_the_clock(void)
{
    engine_t   e;
    run_keys_t k, peer;
    make_keys(&k, 170);
    make_keys(&peer, 180);
    engine_init(&e, MODE_CLASSICAL, &CHANNEL_FORWARD, &k, &ID_B);
    era_snapshot_t s;
    uint8_t ek[32];
    x25519_base(ek, A_SK);

    /* At the engine's pace: the clock is the era prepared; an EK heard in era 10 is used up to era 12. */
    engine_set_clock(&e, 10);
    CHECK(prepare(&e, 10, &s));
    engine_on_peer_ek(&e, peer.run_id, 500, ek, 32);          /* stamped now: era 10 */
    CHECK_EQ(e.sch.peer_ek.heard_era, 10);
    engine_set_clock(&e, 11);
    CHECK(prepare(&e, 11, &s));
    CHECK_MSG(e.sch.have_next, "an EK heard one era ago was not used");

    /* The engine stalls: the transmit thread is in era 13 when era 12 is prepared.  Counted in eras prepared the
     * EK would be one era younger and still used; on the clock it is three eras old, and dropped. */
    engine_set_clock(&e, 13);
    CHECK(prepare(&e, 12, &s));
    CHECK_MSG(!e.sch.peer_ek.valid && !e.sch.have_next, "an EK heard before a stall was replied to after it");
    CHECK_BYTES(s.next_key, k.K0, 32);
    CHECK_EQ(e.sch.stats.stale_peer_eks, 1);

    /* An EK that arrived in era 12, during the stall, taken only now: aged from its arrival, so it is used. */
    engine_on_peer_ek_at(&e, peer.run_id, 502, ek, 32, 12);
    CHECK_EQ(e.sch.peer_ek.heard_era, 12);
    CHECK(prepare(&e, 13, &s));
    CHECK_MSG(e.sch.have_next, "an EK heard one era ago (by the clock) was not used");

    /* A copy of the same EK that arrived earlier does not make it look older; one that arrived later, younger. */
    engine_on_peer_ek_at(&e, peer.run_id, 502, ek, 32, 11);
    CHECK_EQ(e.sch.peer_ek.heard_era, 12);
    engine_on_peer_ek_at(&e, peer.run_id, 502, ek, 32, 13);
    CHECK_EQ(e.sch.peer_ek.heard_era, 13);

    /* The clock never goes back. */
    engine_set_clock(&e, 5);
    CHECK_EQ(e.sch.clock, 13);
    engine_wipe(&e);
}

/** engine_wipe leaves no key material; the snapshot's fragments are bounded. */
static void test_wipe_and_bounds(void)
{
    engine_t e;
    run_keys_t k;
    make_keys(&k, 130);
    engine_init(&e, MODE_PQ, &CHANNEL_BACKWARD, &k, &ID_A);
    era_snapshot_t s;
    uint8_t ek[REASM_BYTES]; size_t eklen; uint64_t j;
    CHECK(prepare(&e, 1, &s));
    objects_in(&s, &CHANNEL_BACKWARD, K_EK, ek, &eklen, &j);
    engine_on_peer_ek(&e, k.run_id, j, ek, eklen);                     /* talking to itself is fine for bounds */
    CHECK(prepare(&e, 2, &s));
    CHECK(prepare(&e, 3, &s));
    CHECK_EQ(s.frag_count, era_carousel_fragments(&CHANNEL_BACKWARD, MODE_PQ));
    for (unsigned i = 0; i < s.frag_count; i++) {
        CHECK(s.frag_len[i] <= KF_HEADER_BYTES + CHANNEL_BACKWARD.frag_per_symbol);
        CHECK(s.frag_len[i] >= KF_HEADER_BYTES);
    }
    engine_wipe(&e);
    CHECK(is_zero((const uint8_t *)&e, sizeof e));
}

static const test_case_t tests[] = {
    TEST(test_stale_and_new_run_eks),
    TEST(test_peer_ek_ages_on_the_clock),
    TEST(test_carousel_fragments),
    TEST(test_eras_at_other_rates),
    TEST(test_first_era_without_peer_key),
    TEST(test_two_engines_agree_on_era_keys),
    TEST(test_newest_peer_ek_wins),
    TEST(test_ct_for_unknown_key_is_dropped),
    TEST(test_era_key_is_bound_to_the_run),
    TEST(test_skipped_era_falls_back_to_k0),
    TEST(test_wipe_and_bounds),
};

TEST_MAIN(tests)
