/*
 * test_keyframe.c -- unit tests for src/keyframe.c: fragmenting key objects
 * and reassembling them, against the Python reference's Peer._fragment
 * output (kx_vectors.h) and the rules of Peer._key_frame.
 */

#include "test_main.h"

#include "constants.h"
#include "kdf.h"
#include "keyframe.h"

#include "vectors/kx_vectors.h"

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

/** Fragments `length` pattern bytes at `fps` and returns the fragment count. */
static unsigned fragment_count(size_t length, uint16_t fps, size_t *last_len)
{
    static uint8_t data[KX_OBJ_MAX_BYTES];
    fill_pattern(data, length, 3);
    kf_frag_t f;
    kf_frag_begin(&f, K_RESP, 7, data, length, fps);
    unsigned n = 0;
    uint8_t  body[KF_HEADER_BYTES + 1024];
    while (kf_frag_pending(&f)) {
        *last_len = kf_frag_next(&f, body) - KF_HEADER_BYTES;
        n++;
    }
    return n;
}

/* ------------------------------------------------------------------------ */
/* Fragmenting                                                              */
/* ------------------------------------------------------------------------ */

/** frag_per_symbol is 966 forward and 198 backward (payload - 3 - 7). */
static void test_frag_per_symbol(void)
{
    CHECK_EQ(KX_FORWARD.frag_per_symbol, 966);
    CHECK_EQ(KX_BACKWARD.frag_per_symbol, 198);
    CHECK_EQ(KX_FORWARD.key_cap, 8);
    CHECK_EQ(KX_BACKWARD.key_cap, 4);
}

/** Each object kind splits into the Python's fragment counts, with the right last fragment. */
static void test_fragment_counts(void)
{
    static const struct { size_t length; uint16_t fps; unsigned count; size_t last; } cases[] = {
        { 32, 966, 1, 32 },   { 32, 198, 1, 32 },
        { 1216, 966, 2, 250 }, { 1216, 198, 7, 28 },
        { 1097, 966, 2, 131 }, { 1097, 198, 6, 107 },
        { 2185, 966, 3, 253 }, { 2185, 198, 12, 7 },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        size_t last = 0;
        CHECK_EQ(fragment_count(cases[i].length, cases[i].fps, &last), cases[i].count);
        CHECK_EQ(last, cases[i].last);
    }
}

/** The fragments of the gen-0 response equal the Python's, byte for byte, on both channels. */
static void test_fragments_match_python(void)
{
    static const struct { uint16_t fps; const uint8_t *frags; const uint16_t *lens; unsigned count; } cases[] = {
        { 198, PYV_KX_FRAGS_198, PYV_KX_FRAGS_198_LEN, PYV_KX_FRAGS_198_COUNT },
        { 966, PYV_KX_FRAGS_966, PYV_KX_FRAGS_966_LEN, PYV_KX_FRAGS_966_COUNT },
    };
    for (size_t c = 0; c < sizeof cases / sizeof cases[0]; c++) {
        kf_frag_t f;
        kf_frag_begin(&f, K_RESP, PYV_KX_FRAG_GEN, PYV_KX_PQ_X_RESP_G0, sizeof PYV_KX_PQ_X_RESP_G0, cases[c].fps);
        size_t offset = 0;
        for (unsigned i = 0; i < cases[c].count; i++) {
            uint8_t body[KF_HEADER_BYTES + 1024];
            CHECK(kf_frag_pending(&f));
            size_t n = kf_frag_next(&f, body);
            CHECK_EQ(n, cases[c].lens[i]);
            CHECK_BYTES(body, cases[c].frags + offset, n);
            offset += n;

            uint8_t kind, idx, total; uint32_t gen; const uint8_t *slice; size_t slen;
            CHECK(kf_parse(body, n, &kind, &gen, &idx, &total, &slice, &slen));
            CHECK_EQ(kind, K_RESP);
            CHECK_EQ(gen, PYV_KX_FRAG_GEN);
            CHECK_EQ(idx, i);
            CHECK_EQ(total, cases[c].count);
        }
        CHECK(!kf_frag_pending(&f));
    }
}

/** An empty object is one empty fragment: KF.pack(kind, gen, 0, 1). */
static void test_empty_object_one_fragment(void)
{
    kf_frag_t f;
    kf_frag_begin(&f, K_ADVERT, 3, NULL, 0, 966);
    uint8_t body[KF_HEADER_BYTES + 8];
    CHECK(kf_frag_pending(&f));
    CHECK_EQ(kf_frag_next(&f, body), KF_HEADER_BYTES);
    CHECK_BYTES(body, PYV_KX_FRAG_EMPTY, KF_HEADER_BYTES);
    CHECK(!kf_frag_pending(&f));
}

/* ------------------------------------------------------------------------ */
/* Reassembly                                                               */
/* ------------------------------------------------------------------------ */

/** Feeds fragment i of the 198-byte vector into a reassembler. */
static kf_feed_t feed198(kf_reasm_t *r, unsigned i, uint8_t *object, size_t *olen)
{
    size_t offset = 0;
    for (unsigned j = 0; j < i; j++) {
        offset += PYV_KX_FRAGS_198_LEN[j];
    }
    uint8_t kind; uint32_t gen;
    return kf_reasm_feed(r, PYV_KX_FRAGS_198 + offset, PYV_KX_FRAGS_198_LEN[i], 198, &kind, &gen, object, olen);
}

/** All 12 fragments, in order and in a shuffled order, rebuild the object exactly once. */
static void test_reassembly_in_order_and_shuffled(void)
{
    static const unsigned shuffled[12] = { 5, 0, 11, 3, 7, 1, 9, 2, 10, 4, 8, 6 };
    for (int order = 0; order < 2; order++) {
        kf_reasm_t r;
        kf_reasm_clear(&r);
        r.evictions = 0;
        uint8_t object[REASM_BYTES];
        size_t  olen = 0;
        unsigned completions = 0;
        for (unsigned i = 0; i < 12; i++) {
            kf_feed_t res = feed198(&r, order ? shuffled[i] : i, object, &olen);
            if (res == KF_COMPLETE) {
                completions++;
            } else {
                CHECK_EQ(res, KF_STORED);
            }
        }
        CHECK_EQ(completions, 1);
        CHECK_EQ(olen, sizeof PYV_KX_PQ_X_RESP_G0);
        CHECK_BYTES(object, PYV_KX_PQ_X_RESP_G0, olen);
        CHECK_EQ(r.evictions, 0);

        /* done: every later fragment is ignored */
        CHECK_EQ(feed198(&r, 3, object, &olen), KF_IGNORED);
    }
}

/** A repeated index overwrites, and completion counts distinct indices. */
static void test_duplicate_overwrites(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    uint8_t object[REASM_BYTES];
    size_t  olen;
    uint8_t body[KF_HEADER_BYTES + 4] = {0};
    uint8_t kind; uint32_t gen;
    kf_pack_header(body, K_ADVERT, 9, 0, 2);
    body[7] = 0xAA;
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_STORED);
    body[7] = 0xBB;                                          /* the same index again, new content */
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_STORED);
    kf_pack_header(body, K_ADVERT, 9, 1, 2);
    body[7] = 0xCC;
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_COMPLETE);
    CHECK_EQ(olen, 2);
    CHECK_EQ(object[0], 0xBB);                               /* the later copy won */
    CHECK_EQ(object[1], 0xCC);
}

/** The first fragment fixes total; idx >= total, total 0 or > 64, and reserved gens are ignored. */
static void test_rejections(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    uint8_t object[REASM_BYTES];
    size_t  olen;
    uint8_t body[KF_HEADER_BYTES + 1] = {0};
    uint8_t kind; uint32_t gen;

    kf_pack_header(body, K_RESP, 20, 0, 0);                  /* total 0 */
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_IGNORED);
    kf_pack_header(body, K_RESP, 20, 0, 65);                 /* total > 64 */
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_IGNORED);
    kf_pack_header(body, K_RESP, MAX_GEN, 0, 1);             /* reserved generation */
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_IGNORED);
    kf_pack_header(body, K_RESP, GEN_BEACON, 0, 1);
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_IGNORED);

    kf_pack_header(body, K_RESP, 20, 0, 3);                  /* the first fragment fixes total = 3 */
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_STORED);
    kf_pack_header(body, K_RESP, 20, 3, 3);                  /* idx >= total */
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_IGNORED);
    kf_pack_header(body, K_RESP, 20, 1, 9);                  /* a different total is judged against the first */
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_STORED);
    kf_pack_header(body, K_RESP, 20, 2, 3);
    CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_COMPLETE);
    CHECK_EQ(olen, 3);

    uint8_t        idx, total;
    const uint8_t *slice;
    CHECK(!kf_parse(body, KF_HEADER_BYTES - 1, &kind, &gen, &idx, &total, &slice, &olen));   /* short body */
}

/** Dropping a completed slot lets a later copy complete again. */
static void test_drop_allows_retry(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    uint8_t object[REASM_BYTES];
    size_t  olen;
    for (unsigned i = 0; i < 12; i++) {
        feed198(&r, i, object, &olen);
    }
    CHECK_EQ(feed198(&r, 0, object, &olen), KF_IGNORED);     /* done */
    kf_reasm_drop(&r, K_RESP, PYV_KX_FRAG_GEN);
    unsigned completions = 0;
    for (unsigned i = 0; i < 12; i++) {
        completions += feed198(&r, i, object, &olen) == KF_COMPLETE;
    }
    CHECK_EQ(completions, 1);
    CHECK_BYTES(object, PYV_KX_PQ_X_RESP_G0, olen);
}

/** Pruning below a generation removes those slots, done or not, and leaves the rest. */
static void test_prune(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    uint8_t object[REASM_BYTES];
    size_t  olen;
    uint8_t body[KF_HEADER_BYTES + 1] = {0};
    uint8_t kind; uint32_t gen;
    for (uint32_t g = 10; g < 16; g++) {                     /* partial objects for gens 10..15 */
        kf_pack_header(body, K_ADVERT, g, 0, 2);
        CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_STORED);
    }
    kf_reasm_prune(&r, 15 - 3);                              /* the Python: slots with gen < gen - 3 */
    unsigned live = 0;
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        if (r.slots[i].used) {
            live++;
            CHECK(r.slots[i].gen >= 12);
        }
    }
    CHECK_EQ(live, 4);                                       /* 12, 13, 14, 15 */
}

/** A full table evicts its lowest generation and counts it. */
static void test_slot_capacity(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    r.evictions = 0;
    uint8_t object[REASM_BYTES];
    size_t  olen;
    uint8_t body[KF_HEADER_BYTES + 1] = {0};
    uint8_t kind; uint32_t gen;
    for (uint32_t g = 100; g < 100 + REASM_SLOTS + 2; g++) {
        kf_pack_header(body, K_ADVERT, g, 0, 2);
        CHECK_EQ(kf_reasm_feed(&r, body, 8, 198, &kind, &gen, object, &olen), KF_STORED);
    }
    CHECK_EQ(r.evictions, 2);
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        CHECK(r.slots[i].used && r.slots[i].gen >= 102);     /* 100 and 101 went */
    }
}

static const test_case_t tests[] = {
    TEST(test_frag_per_symbol),
    TEST(test_fragment_counts),
    TEST(test_fragments_match_python),
    TEST(test_empty_object_one_fragment),
    TEST(test_reassembly_in_order_and_shuffled),
    TEST(test_duplicate_overwrites),
    TEST(test_rejections),
    TEST(test_drop_allows_retry),
    TEST(test_prune),
    TEST(test_slot_capacity),
};

TEST_MAIN(tests)
