/*
 * test_keyframe.c -- unit tests for src/keyframe.c: fragmenting key objects
 * and reassembling them, against the Python reference's Peer._fragments
 * output (exchange_vectors.h) and the rules of Peer._key_frame.
 */

#include "test_main.h"

#include "constants.h"
#include "keyframe.h"

#include "vectors/exchange_vectors.h"

/* ------------------------------------------------------------------------ */
/* Fragmenting                                                              */
/* ------------------------------------------------------------------------ */

/** frag_per_symbol is 962 forward and 194 backward (payload - 3 - 11). */
static void test_frag_per_symbol(void)
{
    CHECK_EQ(KF_HEADER_BYTES, 11);
    CHECK_EQ(CHANNEL_FORWARD.frag_per_symbol, 962);
    CHECK_EQ(CHANNEL_BACKWARD.frag_per_symbol, 194);
    CHECK_EQ(FRAG_BODY_BYTES_MAX, KF_HEADER_BYTES + 962);
}

/** Each object size splits into the right number of fragments, with the right last fragment. */
static void test_fragment_counts(void)
{
    static const struct { size_t length; uint16_t fps; unsigned count; size_t last; } cases[] = {
        { 32, 962, 1, 32 },     { 32, 194, 1, 32 },          /* classical EK, CT */
        { 40, 962, 1, 40 },     { 40, 194, 1, 40 },          /* classical CT object: j || CT */
        { 2304, 962, 3, 380 },  { 2304, 194, 12, 170 },      /* pq EK */
        { 2216, 962, 3, 292 },  { 2216, 194, 12, 82 },       /* pq CT object */
    };
    _Static_assert(EK_PQ_BYTES == 2304 && CT_OBJ_PQ_BYTES == 2216, "the table's pq object sizes");
    static uint8_t data[KEY_OBJ_MAX_BYTES];
    static uint8_t bodies[CAROUSEL_FRAGS_MAX][FRAG_BODY_BYTES_MAX];
    uint16_t lens[CAROUSEL_FRAGS_MAX];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        fill_pattern(data, cases[i].length, 3);
        unsigned n = kf_fragment(K_CT, 7, data, cases[i].length, cases[i].fps, bodies, lens, CAROUSEL_FRAGS_MAX);
        CHECK_EQ(n, cases[i].count);
        CHECK_EQ(lens[n - 1] - KF_HEADER_BYTES, cases[i].last);
        for (unsigned f = 0; f + 1 < n; f++) {
            CHECK_EQ(lens[f], KF_HEADER_BYTES + cases[i].fps);
        }
    }
    /* Too little room: nothing is produced. */
    CHECK_EQ(kf_fragment(K_CT, 7, data, 2304, 194, bodies, lens, 11), 0);
}

/** The Python's fragments of the pq CT object and EK, byte for byte, on both channels. */
static void test_fragments_match_python(void)
{
    static const struct {
        uint16_t fps; uint8_t kind; uint64_t num; const uint8_t *object; size_t olen;
        const uint8_t *frags; const uint16_t *lens; unsigned count;
    } cases[] = {
        { 194, K_CT, PYV_KF_CT_ERA, NULL, 8 + sizeof PYV_X_PQ_CT, PYV_KF_CT_194, PYV_KF_CT_194_LEN, PYV_KF_CT_194_COUNT },
        { 962, K_CT, PYV_KF_CT_ERA, NULL, 8 + sizeof PYV_X_PQ_CT, PYV_KF_CT_962, PYV_KF_CT_962_LEN, PYV_KF_CT_962_COUNT },
        { 194, K_EK, PYV_KF_EK_J, PYV_X_PQ_EK, sizeof PYV_X_PQ_EK, PYV_KF_EK_194, PYV_KF_EK_194_LEN, PYV_KF_EK_194_COUNT },
        { 962, K_EK, PYV_KF_EK_J, PYV_X_PQ_EK, sizeof PYV_X_PQ_EK, PYV_KF_EK_962, PYV_KF_EK_962_LEN, PYV_KF_EK_962_COUNT },
    };
    static uint8_t ct_object[8 + sizeof PYV_X_PQ_CT];
    static uint8_t bodies[CAROUSEL_FRAGS_MAX][FRAG_BODY_BYTES_MAX];
    uint16_t lens[CAROUSEL_FRAGS_MAX];
    memset(ct_object, 0, 8);
    ct_object[7] = PYV_KF_CT_J;                                 /* j = 7, 8 bytes big-endian */
    memcpy(ct_object + 8, PYV_X_PQ_CT, sizeof PYV_X_PQ_CT);

    for (size_t c = 0; c < sizeof cases / sizeof cases[0]; c++) {
        const uint8_t *object = cases[c].object != NULL ? cases[c].object : ct_object;
        unsigned n = kf_fragment(cases[c].kind, cases[c].num, object, cases[c].olen, cases[c].fps, bodies, lens,
                                 CAROUSEL_FRAGS_MAX);
        CHECK_EQ(n, cases[c].count);
        size_t offset = 0;
        for (unsigned i = 0; i < n && i < cases[c].count; i++) {
            CHECK_EQ(lens[i], cases[c].lens[i]);
            CHECK_BYTES(bodies[i], cases[c].frags + offset, lens[i]);
            offset += lens[i];

            uint8_t kind, idx, total; uint64_t num; const uint8_t *slice; size_t slen;
            CHECK(kf_parse(bodies[i], lens[i], &kind, &num, &idx, &total, &slice, &slen));
            CHECK_EQ(kind, cases[c].kind);
            CHECK_EQ(num, cases[c].num);
            CHECK_EQ(idx, i);
            CHECK_EQ(total, cases[c].count);
            CHECK_EQ(slen, lens[i] - KF_HEADER_BYTES);
        }
    }
}

/** The header packs kind, an 8-byte big-endian number, idx and total, and parses back; a short body fails. */
static void test_header(void)
{
    uint8_t body[KF_HEADER_BYTES + 3] = {0};
    kf_pack_header(body, K_EK, UINT64_C(0x0102030405060708), 3, 9);
    static const uint8_t want[KF_HEADER_BYTES] = { K_EK, 1, 2, 3, 4, 5, 6, 7, 8, 3, 9 };
    CHECK_BYTES(body, want, KF_HEADER_BYTES);
    uint8_t kind, idx, total; uint64_t num; const uint8_t *slice; size_t slen;
    CHECK(kf_parse(body, sizeof body, &kind, &num, &idx, &total, &slice, &slen));
    CHECK_EQ(kind, K_EK);
    CHECK(num == UINT64_C(0x0102030405060708));
    CHECK_EQ(idx, 3);
    CHECK_EQ(total, 9);
    CHECK_EQ(slen, 3);
    CHECK(slice == body + KF_HEADER_BYTES);
    CHECK(!kf_parse(body, KF_HEADER_BYTES - 1, &kind, &num, &idx, &total, &slice, &slen));
    CHECK(kf_parse(body, KF_HEADER_BYTES, &kind, &num, &idx, &total, &slice, &slen));   /* an empty slice is fine */
    CHECK_EQ(slen, 0);
}

/** An empty object is one empty fragment: KF.pack(kind, num, 0, 1). */
static void test_empty_object_one_fragment(void)
{
    static uint8_t bodies[2][FRAG_BODY_BYTES_MAX];
    uint16_t lens[2];
    CHECK_EQ(kf_fragment(K_EK, 3, NULL, 0, 962, bodies, lens, 2), 1);
    CHECK_EQ(lens[0], KF_HEADER_BYTES);
    uint8_t kind, idx, total; uint64_t num; const uint8_t *slice; size_t slen;
    CHECK(kf_parse(bodies[0], lens[0], &kind, &num, &idx, &total, &slice, &slen));
    CHECK_EQ(total, 1);
    CHECK_EQ(slen, 0);
}

/* ------------------------------------------------------------------------ */
/* Reassembly                                                               */
/* ------------------------------------------------------------------------ */

/** Feeds fragment i of the 194-byte EK vector into a reassembler. */
static kf_feed_t feed194(kf_reasm_t *r, unsigned i, uint8_t *object, size_t *olen)
{
    size_t offset = 0;
    for (unsigned j = 0; j < i; j++) {
        offset += PYV_KF_EK_194_LEN[j];
    }
    uint8_t kind; uint64_t num;
    return kf_reasm_feed(r, PYV_KF_EK_194 + offset, PYV_KF_EK_194_LEN[i], 194, &kind, &num, object, olen);
}

/** All 12 fragments, in order and shuffled, rebuild the object exactly once; then repeats are ignored. */
static void test_reassembly_in_order_and_shuffled(void)
{
    static const unsigned shuffled[] = { 5, 0, 11, 3, 8, 6, 1, 10, 4, 9, 2, 7 };
    _Static_assert(sizeof shuffled / sizeof shuffled[0] == PYV_KF_EK_194_COUNT, "one entry per fragment");
    for (int order = 0; order < 2; order++) {
        kf_reasm_t r;
        kf_reasm_clear(&r);
        uint8_t object[REASM_BYTES];
        size_t  olen = 0;
        unsigned completions = 0;
        for (unsigned i = 0; i < PYV_KF_EK_194_COUNT; i++) {
            kf_feed_t res = feed194(&r, order ? shuffled[i] : i, object, &olen);
            if (res == KF_COMPLETE) {
                completions++;
            } else {
                CHECK_EQ(res, KF_STORED);
            }
        }
        CHECK_EQ(completions, 1);
        CHECK_EQ(olen, sizeof PYV_X_PQ_EK);
        CHECK_BYTES(object, PYV_X_PQ_EK, olen);
        CHECK_EQ(r.evictions, 0);
        CHECK_EQ(feed194(&r, 3, object, &olen), KF_IGNORED);   /* done */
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
    uint8_t kind; uint64_t num;
    kf_pack_header(body, K_EK, 9, 0, 2);
    body[KF_HEADER_BYTES] = 0xAA;
    CHECK_EQ(kf_reasm_feed(&r, body, KF_HEADER_BYTES + 1, 194, &kind, &num, object, &olen), KF_STORED);
    body[KF_HEADER_BYTES] = 0xBB;                               /* the same index again, new content */
    CHECK_EQ(kf_reasm_feed(&r, body, KF_HEADER_BYTES + 1, 194, &kind, &num, object, &olen), KF_STORED);
    kf_pack_header(body, K_EK, 9, 1, 2);
    body[KF_HEADER_BYTES] = 0xCC;
    CHECK_EQ(kf_reasm_feed(&r, body, KF_HEADER_BYTES + 1, 194, &kind, &num, object, &olen), KF_COMPLETE);
    CHECK_EQ(olen, 2);
    CHECK_EQ(object[0], 0xBB);                                  /* the later copy won */
    CHECK_EQ(object[1], 0xCC);
    CHECK_EQ(kind, K_EK);
    CHECK_EQ(num, 9);
}

/** The first fragment fixes total; idx >= total, total 0 or beyond the table, and an unknown kind are ignored. */
static void test_rejections(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    uint8_t object[REASM_BYTES];
    size_t  olen;
    uint8_t body[KF_HEADER_BYTES + 1] = {0};
    uint8_t kind; uint64_t num;

    kf_pack_header(body, K_CT, 20, 0, 0);                       /* total 0 */
    CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_IGNORED);
    kf_pack_header(body, K_CT, 20, 0, REASM_PARTS_MAX + 1);     /* total beyond the table */
    CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_IGNORED);
    kf_pack_header(body, 7, 20, 0, 1);                          /* unknown kind */
    CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_IGNORED);
    CHECK_EQ(kf_reasm_feed(&r, body, KF_HEADER_BYTES - 1, 194, &kind, &num, object, &olen), KF_IGNORED);   /* short */

    kf_pack_header(body, K_CT, 20, 0, 3);                       /* the first fragment fixes total = 3 */
    CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_STORED);
    kf_pack_header(body, K_CT, 20, 3, 3);                       /* idx >= total */
    CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_IGNORED);
    kf_pack_header(body, K_CT, 20, 1, 9);                       /* a different total is judged against the first */
    CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_STORED);
    kf_pack_header(body, K_CT, 20, 2, 3);
    CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_COMPLETE);
    CHECK_EQ(olen, 3);

    /* A slice longer than fps cannot be stored at idx * fps: ignored rather than overrun. */
    kf_reasm_clear(&r);
    static uint8_t big[KF_HEADER_BYTES + 200];
    kf_pack_header(big, K_CT, 21, 0, 2);
    CHECK_EQ(kf_reasm_feed(&r, big, sizeof big, 194, &kind, &num, object, &olen), KF_IGNORED);
}

/** Dropping a completed slot lets a later copy complete again. */
static void test_drop_allows_retry(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    uint8_t object[REASM_BYTES];
    size_t  olen;
    for (unsigned i = 0; i < PYV_KF_EK_194_COUNT; i++) {
        feed194(&r, i, object, &olen);
    }
    CHECK_EQ(feed194(&r, 0, object, &olen), KF_IGNORED);       /* done */
    kf_reasm_drop(&r, K_EK, PYV_KF_EK_J);
    unsigned completions = 0;
    for (unsigned i = 0; i < PYV_KF_EK_194_COUNT; i++) {
        completions += feed194(&r, i, object, &olen) == KF_COMPLETE;
    }
    CHECK_EQ(completions, 1);
    CHECK_BYTES(object, PYV_X_PQ_EK, olen);
}

/**
 * Forgetting the finished CTs up to a number (the receiver's stall alarm, which wipes those eras' keys)
 * lets their next copies complete again; later CTs, EKs and CTs still being filled are kept as they were.
 */
static void test_forget_done(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    uint8_t object[REASM_BYTES];
    size_t  olen;
    uint8_t one[KF_HEADER_BYTES + 1] = {0}, half[KF_HEADER_BYTES + 1] = {0};
    uint8_t kind; uint64_t num;
    kf_pack_header(one, K_CT, 5, 0, 1);
    CHECK_EQ(kf_reasm_feed(&r, one, sizeof one, 194, &kind, &num, object, &olen), KF_COMPLETE);
    kf_pack_header(half, K_CT, 6, 0, 2);
    CHECK_EQ(kf_reasm_feed(&r, half, sizeof half, 194, &kind, &num, object, &olen), KF_STORED);
    kf_pack_header(one, K_CT, 7, 0, 1);
    CHECK_EQ(kf_reasm_feed(&r, one, sizeof one, 194, &kind, &num, object, &olen), KF_COMPLETE);
    kf_pack_header(one, K_EK, 5, 0, 1);
    CHECK_EQ(kf_reasm_feed(&r, one, sizeof one, 194, &kind, &num, object, &olen), KF_COMPLETE);

    kf_reasm_forget_done(&r, K_CT, 6);
    kf_pack_header(one, K_CT, 5, 0, 1);
    CHECK_EQ(kf_reasm_feed(&r, one, sizeof one, 194, &kind, &num, object, &olen), KF_COMPLETE);   /* forgotten */
    kf_pack_header(one, K_CT, 7, 0, 1);
    CHECK_EQ(kf_reasm_feed(&r, one, sizeof one, 194, &kind, &num, object, &olen), KF_IGNORED);    /* above 6 */
    kf_pack_header(one, K_EK, 5, 0, 1);
    CHECK_EQ(kf_reasm_feed(&r, one, sizeof one, 194, &kind, &num, object, &olen), KF_IGNORED);    /* an EK */
    kf_pack_header(half, K_CT, 6, 1, 2);
    CHECK_EQ(kf_reasm_feed(&r, half, sizeof half, 194, &kind, &num, object, &olen), KF_COMPLETE); /* kept its half */
}

/** Pruning below a number removes those slots, done or not, and leaves the rest. */
static void test_prune(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    uint8_t object[REASM_BYTES];
    size_t  olen;
    uint8_t body[KF_HEADER_BYTES + 1] = {0};
    uint8_t kind; uint64_t num;
    for (uint64_t g = 10; g < 16; g++) {                        /* partial objects for 10..15 */
        kf_pack_header(body, K_EK, g, 0, 2);
        CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_STORED);
    }
    kf_reasm_prune(&r, 15 - 3);                                 /* the Python: slots with num < num - 3 */
    unsigned live = 0;
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        if (r.slots[i].used) {
            live++;
            CHECK(r.slots[i].num >= 12);
        }
    }
    CHECK_EQ(live, 4);                                          /* 12, 13, 14, 15 */
}

/** A full table evicts its lowest number and counts it. */
static void test_slot_capacity(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    uint8_t object[REASM_BYTES];
    size_t  olen;
    uint8_t body[KF_HEADER_BYTES + 1] = {0};
    uint8_t kind; uint64_t num;
    for (uint64_t g = 100; g < 100 + REASM_SLOTS + 2; g++) {
        kf_pack_header(body, K_EK, g, 0, 2);
        CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_STORED);
    }
    CHECK_EQ(r.evictions, 2);
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        CHECK(r.slots[i].used && r.slots[i].num >= 102);        /* 100 and 101 went */
    }
}

/** EK and CT with the same number are different objects. */
static void test_kinds_are_separate(void)
{
    kf_reasm_t r;
    kf_reasm_clear(&r);
    uint8_t object[REASM_BYTES];
    size_t  olen;
    uint8_t body[KF_HEADER_BYTES + 1] = {0};
    uint8_t kind; uint64_t num;
    kf_pack_header(body, K_EK, 5, 0, 1);
    body[KF_HEADER_BYTES] = 1;
    CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_COMPLETE);
    CHECK_EQ(kind, K_EK);
    kf_pack_header(body, K_CT, 5, 0, 1);
    body[KF_HEADER_BYTES] = 2;
    CHECK_EQ(kf_reasm_feed(&r, body, sizeof body, 194, &kind, &num, object, &olen), KF_COMPLETE);
    CHECK_EQ(kind, K_CT);
    CHECK_EQ(object[0], 2);
}

static const test_case_t tests[] = {
    TEST(test_frag_per_symbol),
    TEST(test_fragment_counts),
    TEST(test_fragments_match_python),
    TEST(test_header),
    TEST(test_empty_object_one_fragment),
    TEST(test_reassembly_in_order_and_shuffled),
    TEST(test_duplicate_overwrites),
    TEST(test_rejections),
    TEST(test_drop_allows_retry),
    TEST(test_forget_done),
    TEST(test_prune),
    TEST(test_slot_capacity),
    TEST(test_kinds_are_separate),
};

TEST_MAIN(tests)
