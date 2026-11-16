/*
 * test_rs.c -- unit tests for src/rs.c: the Python's matrices and repair
 * symbols, and the MDS property checked exhaustively for both channel
 * presets.
 */

#include "test_main.h"
#include "gf256.h"
#include "rs.h"
#include "vectors/rs_vectors.h"

enum { LENGTH = 40 };   /* bytes per symbol in these tests (the vectors use 40) */

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

/* A block: storage for every coded symbol plus the pointer arrays the API takes. */
typedef struct {
    uint8_t        storage[RS_M_MAX][LENGTH];
    const uint8_t *source[RS_K_MAX];     /* -> storage[0 .. k) */
    uint8_t       *repair[RS_R_MAX];     /* -> storage[k .. m) */
    const uint8_t *coded[RS_M_MAX];      /* -> storage[0 .. m), or NULL for an erasure */
} block_t;

/**
 * Fills a block's sources with patterns and encodes it.
 *
 * @param rs    the code
 * @param blk   the block
 * @param seed  pattern seed (source j gets seed + j)
 */
static void make_block(const rs_t *rs, block_t *blk, uint32_t seed)
{
    for (unsigned j = 0; j < rs->k; j++) {
        fill_pattern(blk->storage[j], LENGTH, seed + j);
        blk->source[j] = blk->storage[j];
    }
    for (unsigned i = 0; i < rs->r; i++) {
        blk->repair[i] = blk->storage[rs->k + i];
    }
    rs_encode(rs, blk->source, blk->repair, LENGTH);
    for (unsigned i = 0; i < rs->m; i++) {
        blk->coded[i] = blk->storage[i];
    }
}

/**
 * Decodes a block with the symbols in `present` (a bitmask over m) and
 * checks the sources come back.
 *
 * @param rs       the code
 * @param blk      an encoded block
 * @param present  bit i set if coded symbol i is available
 * @return true if rs_decode succeeded and every source matched
 */
static bool decodes_to_sources(const rs_t *rs, const block_t *blk, uint32_t present)
{
    const uint8_t *received[RS_M_MAX];
    uint8_t        out_storage[RS_K_MAX][LENGTH];
    uint8_t       *out[RS_K_MAX];
    for (unsigned i = 0; i < rs->m; i++) {
        received[i] = (present >> i) & 1 ? blk->coded[i] : NULL;
    }
    for (unsigned j = 0; j < rs->k; j++) {
        memset(out_storage[j], 0xA5, LENGTH);
        out[j] = out_storage[j];
    }
    if (!rs_decode(rs, received, LENGTH, out)) {
        return false;
    }
    for (unsigned j = 0; j < rs->k; j++) {
        if (memcmp(out[j], blk->source[j], LENGTH) != 0) {
            return false;
        }
    }
    return true;
}

/**
 * @param x  a word
 * @return the number of set bits
 */
static unsigned popcount(uint32_t x)
{
    unsigned n = 0;
    for (; x != 0; x &= x - 1) {
        n++;
    }
    return n;
}

/**
 * Decodes from every subset of exactly k coded symbols.
 *
 * @param k  sources
 * @param r  repairs
 * @return the number of subsets tried, if every one decoded correctly; 0 otherwise
 */
static unsigned long every_k_subset_decodes(unsigned k, unsigned r)
{
    rs_t    rs;
    block_t blk;
    CHECK(rs_init(&rs, k, k + r));
    make_block(&rs, &blk, 1000 * k);
    unsigned long tried = 0;
    for (uint32_t present = 0; present < (1u << (k + r)); present++) {
        if (popcount(present) != k) {
            continue;
        }
        if (!decodes_to_sources(&rs, &blk, present)) {
            fprintf(stderr, "    (%u, %u): subset 0x%x failed\n", k, r, present);
            return 0;
        }
        tried++;
    }
    return tried;
}

/* ------------------------------------------------------------------------ */
/* Parameters                                                               */
/* ------------------------------------------------------------------------ */

/** rs_init rejects what RSCode.__init__ raises on, plus this library's limits. */
static void test_init_rejects_bad_parameters(void)
{
    rs_t rs;
    CHECK(!rs_init(&rs, 0, 5));                          /* k must be at least 1   */
    CHECK(!rs_init(&rs, 10, 5));                         /* k must not exceed m    */
    CHECK(!rs_init(&rs, RS_K_MAX + 1, RS_K_MAX + 1));    /* k too large            */
    CHECK(!rs_init(&rs, 1, 1 + RS_R_MAX + 1));           /* r too large            */
    CHECK(rs_init(&rs, 1, 1));                           /* boundaries are allowed */
    CHECK_EQ(rs.r, 0);
    CHECK(rs_init(&rs, RS_K_MAX, RS_M_MAX));
    CHECK_EQ(rs.k, RS_K_MAX);
    CHECK_EQ(rs.r, RS_R_MAX);
    CHECK(rs_init(&rs, 16, 22));
    CHECK_EQ(rs.k, 16);
    CHECK_EQ(rs.r, 6);
    CHECK_EQ(rs.m, 22);
}

/** The matrix is the Cauchy definition and the Python's, for both presets. */
static void test_matrix_matches_definition_and_python(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, 16, 22));
    for (unsigned i = 0; i < 6; i++) {
        for (unsigned j = 0; j < 16; j++) {
            CHECK_EQ(rs.C[i][j], gf_inv((uint8_t)((16 + i) ^ j)));
        }
        CHECK_BYTES(rs.C[i], PYV_RS_16_22_C[i], 16);
    }
    CHECK(rs_init(&rs, 8, 12));
    for (unsigned i = 0; i < 4; i++) {
        CHECK_BYTES(rs.C[i], PYV_RS_8_12_C[i], 8);
    }
}

/* ------------------------------------------------------------------------ */
/* Encoding                                                                 */
/* ------------------------------------------------------------------------ */

/**
 * Encodes the Python's sources and compares with the Python's repairs.
 *
 * @param k        sources
 * @param r        repairs
 * @param source   the vector's sources
 * @param expected the vector's repairs
 */
static void check_encode_vector(unsigned k, unsigned r, const uint8_t (*source)[LENGTH],
                                const uint8_t (*expected)[LENGTH])
{
    rs_t           rs;
    const uint8_t *src[RS_K_MAX];
    uint8_t        repair_storage[RS_R_MAX][LENGTH];
    uint8_t       *repair[RS_R_MAX];
    CHECK(rs_init(&rs, k, k + r));
    for (unsigned j = 0; j < k; j++) {
        src[j] = source[j];
    }
    for (unsigned i = 0; i < r; i++) {
        repair[i] = repair_storage[i];
    }
    rs_encode(&rs, src, repair, LENGTH);
    for (unsigned i = 0; i < r; i++) {
        CHECK_BYTES(repair[i], expected[i], LENGTH);
    }
}

/** Repair symbols equal RSCode.encode's for the forward preset (16, 6). */
static void test_encode_matches_python_16_22(void)
{
    CHECK_EQ(PYV_RS_16_22_LENGTH, LENGTH);
    check_encode_vector(16, 6, PYV_RS_16_22_SOURCE, PYV_RS_16_22_REPAIR);
}

/** Repair symbols equal RSCode.encode's for the backward preset (8, 4). */
static void test_encode_matches_python_8_12(void)
{
    CHECK_EQ(PYV_RS_8_12_LENGTH, LENGTH);
    check_encode_vector(8, 4, PYV_RS_8_12_SOURCE, PYV_RS_8_12_REPAIR);
}

/** Repair symbol i is the definition: XOR over j of C[i][j] * source[j], byte by byte. */
static void test_encode_follows_cauchy_definition(void)
{
    rs_t    rs;
    block_t blk;
    CHECK(rs_init(&rs, 5, 8));
    make_block(&rs, &blk, 77);
    for (unsigned i = 0; i < rs.r; i++) {
        for (size_t b = 0; b < LENGTH; b++) {
            uint8_t expected = 0;
            for (unsigned j = 0; j < rs.k; j++) {
                expected ^= gf_mul_bitwise(gf_inv((uint8_t)((rs.k + i) ^ j)), blk.source[j][b]);
            }
            CHECK_EQ(blk.repair[i][b], expected);
        }
    }
}

/** encode(a XOR b) == encode(a) XOR encode(b): the code is linear. */
static void test_encode_is_linear(void)
{
    rs_t    rs;
    block_t a, b, axb;
    CHECK(rs_init(&rs, 16, 22));
    make_block(&rs, &a, 1);
    make_block(&rs, &b, 2);
    for (unsigned j = 0; j < rs.k; j++) {
        for (size_t i = 0; i < LENGTH; i++) {
            axb.storage[j][i] = a.storage[j][i] ^ b.storage[j][i];
        }
        axb.source[j] = axb.storage[j];
    }
    for (unsigned i = 0; i < rs.r; i++) {
        axb.repair[i] = axb.storage[rs.k + i];
    }
    rs_encode(&rs, axb.source, axb.repair, LENGTH);
    for (unsigned i = 0; i < rs.r; i++) {
        for (size_t p = 0; p < LENGTH; p++) {
            CHECK_EQ(axb.repair[i][p], a.repair[i][p] ^ b.repair[i][p]);
        }
    }
}

/* ------------------------------------------------------------------------ */
/* Decoding                                                                 */
/* ------------------------------------------------------------------------ */

/** Every subset of exactly k of the 12 symbols rebuilds the (8, 4) block: 495 subsets. */
static void test_every_k_subset_decodes_8_12(void)
{
    CHECK_EQ(every_k_subset_decodes(8, 4), 495);
}

/** Every subset of exactly k of the 22 symbols rebuilds the (16, 6) block: 74,613 subsets. */
static void test_every_k_subset_decodes_16_22(void)
{
    CHECK_EQ(every_k_subset_decodes(16, 6), 74613);
}

/** More than k symbols present, including none lost, decodes too. */
static void test_decode_with_more_than_k_present(void)
{
    rs_t    rs;
    block_t blk;
    CHECK(rs_init(&rs, 16, 22));
    make_block(&rs, &blk, 5);
    CHECK(decodes_to_sources(&rs, &blk, 0x3FFFFF));              /* all 22                      */
    CHECK(decodes_to_sources(&rs, &blk, 0x3FFFFF & ~0x1u));      /* source 0 lost, 21 present   */
    CHECK(decodes_to_sources(&rs, &blk, 0x3FFFFF & ~0x3F0000u)); /* all repairs lost: fast path */
    CHECK(decodes_to_sources(&rs, &blk, 0x3FFFFF & ~0x00000Fu)); /* 4 sources lost, 18 present  */
}

/** With k - 1 symbols the decoder refuses and leaves the output alone. */
static void test_fewer_than_k_symbols_refused(void)
{
    rs_t    rs;
    block_t blk;
    CHECK(rs_init(&rs, 8, 12));
    make_block(&rs, &blk, 9);

    const uint8_t *received[RS_M_MAX];
    uint8_t        out_storage[RS_K_MAX][LENGTH];
    uint8_t       *out[RS_K_MAX];
    for (unsigned i = 0; i < rs.m; i++) {
        received[i] = i < 7 ? blk.coded[i] : NULL;   /* 7 present, k = 8 */
    }
    for (unsigned j = 0; j < rs.k; j++) {
        memset(out_storage[j], 0xA5, LENGTH);
        out[j] = out_storage[j];
    }
    CHECK(!rs_decode(&rs, received, LENGTH, out));
    for (unsigned j = 0; j < rs.k; j++) {
        CHECK_EQ(out_storage[j][0], 0xA5);
        CHECK_EQ(out_storage[j][LENGTH - 1], 0xA5);
    }
    for (unsigned i = 0; i < rs.m; i++) {
        received[i] = NULL;                          /* none present */
    }
    CHECK(!rs_decode(&rs, received, LENGTH, out));
}

/** A source left in place (out[j] == symbol[j]) survives decoding, in both paths. */
static void test_decode_in_place(void)
{
    rs_t    rs;
    block_t blk;
    CHECK(rs_init(&rs, 8, 12));
    make_block(&rs, &blk, 21);

    uint8_t        work[RS_M_MAX][LENGTH];
    const uint8_t *received[RS_M_MAX];
    uint8_t       *out[RS_K_MAX];
    memcpy(work, blk.storage, sizeof work);

    /* Slow path: sources 1 and 4 missing, decoded into their own slots; the rest in place. */
    for (unsigned i = 0; i < rs.m; i++) {
        received[i] = (i == 1 || i == 4) ? NULL : work[i];
    }
    for (unsigned j = 0; j < rs.k; j++) {
        out[j] = work[j];
    }
    CHECK(rs_decode(&rs, received, LENGTH, out));
    for (unsigned j = 0; j < rs.k; j++) {
        CHECK_BYTES(work[j], blk.source[j], LENGTH);
    }

    /* Fast path: everything present and in place. */
    for (unsigned i = 0; i < rs.m; i++) {
        received[i] = work[i];
    }
    CHECK(rs_decode(&rs, received, LENGTH, out));
    for (unsigned j = 0; j < rs.k; j++) {
        CHECK_BYTES(work[j], blk.source[j], LENGTH);
    }
}

/** The edge codes work: k = 1 (any one of the four symbols restores the source) and r = 0 (no repair). */
static void test_degenerate_codes(void)
{
    rs_t    rs;
    block_t blk;
    CHECK(rs_init(&rs, 1, 4));
    make_block(&rs, &blk, 3);
    CHECK_BYTES(blk.repair[0], blk.source[0], LENGTH);   /* C[0][0] = 1 / (1 XOR 0) = 1: a plain repeat */
    for (unsigned i = 0; i < rs.m; i++) {
        CHECK(decodes_to_sources(&rs, &blk, 1u << i));
    }
    CHECK(!decodes_to_sources(&rs, &blk, 0));

    CHECK(rs_init(&rs, 4, 4));                           /* r = 0: encode does nothing, decode copies */
    make_block(&rs, &blk, 4);
    CHECK(decodes_to_sources(&rs, &blk, 0xF));
    CHECK(!decodes_to_sources(&rs, &blk, 0x7));
}

static const test_case_t tests[] = {
    TEST(test_init_rejects_bad_parameters),
    TEST(test_matrix_matches_definition_and_python),
    TEST(test_encode_matches_python_16_22),
    TEST(test_encode_matches_python_8_12),
    TEST(test_encode_follows_cauchy_definition),
    TEST(test_encode_is_linear),
    TEST(test_every_k_subset_decodes_8_12),
    TEST(test_every_k_subset_decodes_16_22),
    TEST(test_decode_with_more_than_k_present),
    TEST(test_fewer_than_k_symbols_refused),
    TEST(test_decode_in_place),
    TEST(test_degenerate_codes),
};

TEST_MAIN(tests)
