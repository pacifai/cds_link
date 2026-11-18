/*
 * test_rs.c -- unit tests for src/rs.c: the Python's matrices and repair
 * symbols, the MDS property checked exhaustively for both channel presets,
 * and hard-coded generator / parity-check matrices derived from a published
 * GF(256) table.
 *
 * The erasure code is a punctured extended Reed-Solomon code over GF(256)
 * (polynomial 0x11D, generator 2), evaluated at the points 0 ... n-1, with
 * the repairs scaled by a constant (so strictly a generalized RS code).  It
 * is computed in Cauchy form, G = [I_k | C^T], H = [C | I_r], with
 * C[i][j] = 1 / ((k + i) XOR j).  It is MDS, d = n - k + 1.  It is not the
 * cyclic RS(255, k), so the textbook vectors do not apply.
 *
 * External source of the hard-coded matrix entries: the LOG_TABLE / EXP_TABLE
 * in Backblaze JavaReedSolomon Galois.java (generating polynomial 29 = 0x11D),
 * https://github.com/Backblaze/JavaReedSolomon/blob/master/src/main/java/com/backblaze/erasure/Galois.java
 * which agrees entry for entry with the QR-code table at
 * https://www.thonky.com/qr-code-tutorial/log-antilog-table and with Lin &
 * Costello, Error Control Coding, Appendix A.  Each entry is the lookup
 * 1/x = EXP[255 - LOG[x]]; the lookups are listed next to the matrices.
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
/* Hard-coded matrices                                                      */
/* ------------------------------------------------------------------------ */

/*
 * Parity-check matrices H = [C | I_r], r rows of m.  Column j < k holds
 * C[i][j] = 1 / ((k + i) XOR j); columns k .. m-1 are the identity.
 *
 * Because k is a power of two and i, j < k, (k + i) XOR j = k + (i XOR j):
 * only the inverses of k .. 2k-1 occur, and row i is row 0 with column j
 * moved to column j XOR i.  The lookups, from the published tables:
 *
 *   x    LOG[x]  255-LOG   EXP[..]        x    LOG[x]  255-LOG   EXP[..]
 *   4      2      253      0x47           16     4      251      0xd8
 *   5     50      205      0xa7           17   100      155      0x72
 *   6     26      229      0x7a           18   224       31      0xc0
 *   7    198       57      0xba           19    14      241      0x58
 *   8      3      252      0xad           20    52      203      0xe0
 *   9    223       32      0x9d           21   141      114      0x3e
 *  10     51      204      0xdd           22   239       16      0x4c
 *  11    238       17      0x98           23   129      126      0x66
 *  12     27      228      0x3d           24    28      227      0x90
 *  13    104      151      0xaa           25   193       62      0xde
 *  14    199       56      0x5d           26   105      150      0x55
 *  15     75      180      0x96           27   248        7      0x80
 *                                         28   200       55      0xa0
 *                                         29     8      247      0x83
 *                                         30    76      179      0x4b
 *                                         31   113      142      0x2a
 */
static const uint8_t H_6_4[2][6] = {
    { 0x47, 0xa7, 0x7a, 0xba, 0x01, 0x00 },   /* 1/(4 XOR j) */
    { 0xa7, 0x47, 0xba, 0x7a, 0x00, 0x01 },   /* 1/(5 XOR j) */
};

static const uint8_t H_12_8[4][12] = {
    { 0xad, 0x9d, 0xdd, 0x98, 0x3d, 0xaa, 0x5d, 0x96, 0x01, 0x00, 0x00, 0x00 },   /* 1/(8 XOR j)  */
    { 0x9d, 0xad, 0x98, 0xdd, 0xaa, 0x3d, 0x96, 0x5d, 0x00, 0x01, 0x00, 0x00 },   /* 1/(9 XOR j)  */
    { 0xdd, 0x98, 0xad, 0x9d, 0x5d, 0x96, 0x3d, 0xaa, 0x00, 0x00, 0x01, 0x00 },   /* 1/(10 XOR j) */
    { 0x98, 0xdd, 0x9d, 0xad, 0x96, 0x5d, 0xaa, 0x3d, 0x00, 0x00, 0x00, 0x01 },   /* 1/(11 XOR j) */
};

static const uint8_t H_22_16[6][22] = {
    { 0xd8, 0x72, 0xc0, 0x58, 0xe0, 0x3e, 0x4c, 0x66, 0x90, 0xde, 0x55, 0x80, 0xa0, 0x83, 0x4b, 0x2a,
      0x01, 0x00, 0x00, 0x00, 0x00, 0x00 },                                        /* 1/(16 XOR j) */
    { 0x72, 0xd8, 0x58, 0xc0, 0x3e, 0xe0, 0x66, 0x4c, 0xde, 0x90, 0x80, 0x55, 0x83, 0xa0, 0x2a, 0x4b,
      0x00, 0x01, 0x00, 0x00, 0x00, 0x00 },                                        /* 1/(17 XOR j) */
    { 0xc0, 0x58, 0xd8, 0x72, 0x4c, 0x66, 0xe0, 0x3e, 0x55, 0x80, 0x90, 0xde, 0x4b, 0x2a, 0xa0, 0x83,
      0x00, 0x00, 0x01, 0x00, 0x00, 0x00 },                                        /* 1/(18 XOR j) */
    { 0x58, 0xc0, 0x72, 0xd8, 0x66, 0x4c, 0x3e, 0xe0, 0x80, 0x55, 0xde, 0x90, 0x2a, 0x4b, 0x83, 0xa0,
      0x00, 0x00, 0x00, 0x01, 0x00, 0x00 },                                        /* 1/(19 XOR j) */
    { 0xe0, 0x3e, 0x4c, 0x66, 0xd8, 0x72, 0xc0, 0x58, 0xa0, 0x83, 0x4b, 0x2a, 0x90, 0xde, 0x55, 0x80,
      0x00, 0x00, 0x00, 0x00, 0x01, 0x00 },                                        /* 1/(20 XOR j) */
    { 0x3e, 0xe0, 0x66, 0x4c, 0x72, 0xd8, 0x58, 0xc0, 0x83, 0xa0, 0x2a, 0x4b, 0xde, 0x90, 0x80, 0x55,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x01 },                                        /* 1/(21 XOR j) */
};

/* Generator matrix G = [I_4 | C^T] of the (6, 4, 3) code, transposed by hand from H_6_4. */
static const uint8_t G_6_4[4][6] = {
    { 0x01, 0x00, 0x00, 0x00, 0x47, 0xa7 },
    { 0x00, 0x01, 0x00, 0x00, 0xa7, 0x47 },
    { 0x00, 0x00, 0x01, 0x00, 0x7a, 0xba },
    { 0x00, 0x00, 0x00, 0x01, 0xba, 0x7a },
};

enum { CW_LENGTH = 8 };   /* bytes per symbol of the hand-checked (6, 4) codeword */

/*
 * A complete (6, 4, 3) codeword: rows 0-3 are the sources, rows 4-5 the repairs.
 * Each byte position was chosen so the repair bytes follow from the tables
 * without a multiplication routine:
 *
 *   byte 0-3  source j is 1 at byte j, else 0:  repair[i] = C[i][byte]
 *   byte 4    every source is 0x01:             repair[i] = XOR of row i of C
 *                                               = 0x47 ^ 0xa7 ^ 0x7a ^ 0xba = 0x20
 *   byte 5    every source is 0x02:             repair[i] = 2 * 0x20 = 0x40 (no reduction)
 *   byte 6    source 2 is 0x53, others 0:       repair[i] = C[i][2] * 0x53
 *                 row 0: EXP[(LOG 0x7a + LOG 0x53) mod 255] = EXP[(229 + 206) mod 255] = EXP[180] = 0x96
 *                 row 1: EXP[(LOG 0xba + LOG 0x53) mod 255] = EXP[(57 + 206) mod 255]  = EXP[8]   = 0x1d
 *   byte 7    every source is 0:                repair[i] = 0
 */
static const uint8_t CW_6_4[6][CW_LENGTH] = {
    { 0x01, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00 },
    { 0x00, 0x01, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00 },
    { 0x00, 0x00, 0x01, 0x00, 0x01, 0x02, 0x53, 0x00 },
    { 0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x00, 0x00 },
    { 0x47, 0xa7, 0x7a, 0xba, 0x20, 0x40, 0x96, 0x00 },
    { 0xa7, 0x47, 0xba, 0x7a, 0x20, 0x40, 0x1d, 0x00 },
};

typedef struct {
    const char    *name;   /* for failure messages */
    unsigned       k, m;
    const uint8_t *H;      /* row-major, stride m */
} matrix_code_t;

static const matrix_code_t MATRIX_CODES[] = {
    { "(6, 4)",    4,  6, &H_6_4[0][0]   },
    { "(12, 8)",   8, 12, &H_12_8[0][0]  },
    { "(22, 16)", 16, 22, &H_22_16[0][0] },
};

enum { N_MATRIX_CODES = sizeof MATRIX_CODES / sizeof MATRIX_CODES[0] };

#define H_AT(code, i, c) ((code)->H[(i) * (code)->m + (c)])

/**
 * Copies a hard-coded codeword into a block without calling rs_encode.  The
 * symbols are zero-padded to LENGTH, which keeps them a codeword (0 encodes
 * to 0), so decodes_to_sources applies unchanged.
 *
 * @param blk  the block
 * @param k    sources
 * @param m    coded symbols
 * @param cw   m rows of CW_LENGTH bytes
 */
static void load_block(block_t *blk, unsigned k, unsigned m, const uint8_t (*cw)[CW_LENGTH])
{
    memset(blk->storage, 0, sizeof blk->storage);
    for (unsigned i = 0; i < m; i++) {
        memcpy(blk->storage[i], cw[i], CW_LENGTH);
        blk->coded[i] = blk->storage[i];
    }
    for (unsigned j = 0; j < k; j++) {
        blk->source[j] = blk->storage[j];
    }
    for (unsigned i = k; i < m; i++) {
        blk->repair[i - k] = blk->storage[i];
    }
}

/**
 * Syndrome H * c of a received word, byte position by byte position, using
 * only the table-free multiplier (so no library table is trusted).
 *
 * @param code    which hard-coded matrix
 * @param coded   the m symbols
 * @param length  bytes per symbol
 * @param out     r rows of `length` bytes
 */
static void syndrome_bitwise(const matrix_code_t *code, const uint8_t *const coded[], size_t length,
                             uint8_t out[RS_R_MAX][LENGTH])
{
    unsigned r = code->m - code->k;
    for (unsigned i = 0; i < r; i++) {
        memset(out[i], 0, length);
        for (unsigned c = 0; c < code->m; c++) {
            for (size_t b = 0; b < length; b++) {
                out[i][b] ^= gf_mul_bitwise(H_AT(code, i, c), coded[c][b]);
            }
        }
    }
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
        CHECK_BYTES(rs.C[i], PYV_RS_22_16_C[i], 16);
    }
    CHECK(rs_init(&rs, 8, 12));
    for (unsigned i = 0; i < 4; i++) {
        CHECK_BYTES(rs.C[i], PYV_RS_12_8_C[i], 8);
    }
}

/* ------------------------------------------------------------------------ */
/* Matrices                                                                 */
/* ------------------------------------------------------------------------ */

/**
 * Guards the hand-typed data before anything depends on it, with the
 * table-free multiplier only: every C entry really is the inverse of
 * (k + i) XOR j, the identity block is literal, row i is row 0 permuted,
 * and G_6_4 * H_6_4^T = 0 (in characteristic 2 that is just "the hand
 * transpose agrees with C", which is the typo it guards against).
 */
static void test_hardcoded_matrices_are_consistent(void)
{
    for (size_t n = 0; n < N_MATRIX_CODES; n++) {
        const matrix_code_t *code = &MATRIX_CODES[n];
        unsigned k = code->k, r = code->m - code->k;
        for (unsigned i = 0; i < r; i++) {
            for (unsigned j = 0; j < k; j++) {
                CHECK_EQ(gf_mul_bitwise(H_AT(code, i, j), (uint8_t)((k + i) ^ j)), 1);
                CHECK_EQ(H_AT(code, i, j), H_AT(code, 0, j ^ i));
            }
            for (unsigned c = 0; c < r; c++) {
                CHECK_EQ(H_AT(code, i, k + c), c == i ? 1 : 0);
            }
        }
    }
    for (unsigned j = 0; j < 4; j++) {
        for (unsigned c = 0; c < 4; c++) {
            CHECK_EQ(G_6_4[j][c], c == j ? 1 : 0);
        }
        for (unsigned i = 0; i < 2; i++) {
            uint8_t dot = 0;
            for (unsigned c = 0; c < 6; c++) {
                dot ^= gf_mul_bitwise(G_6_4[j][c], H_6_4[i][c]);
            }
            CHECK_EQ(dot, 0);
        }
    }
}

/** rs_init builds exactly the hard-coded C blocks for all three codes. */
static void test_matrix_matches_hardcoded(void)
{
    for (size_t n = 0; n < N_MATRIX_CODES; n++) {
        const matrix_code_t *code = &MATRIX_CODES[n];
        rs_t rs;
        CHECK(rs_init(&rs, code->k, code->m));
        for (unsigned i = 0; i < rs.r; i++) {
            CHECK_BYTES(rs.C[i], &H_AT(code, i, 0), code->k);
        }
    }
}

/**
 * Encoding the unit source e_j (source j all 0x01, the rest 0) yields
 * column j of C in every repair byte: row j of the generator matrix beyond
 * the identity.  No field multiplication is needed to predict this.
 */
static void test_generator_rows_from_unit_sources(void)
{
    for (size_t n = 0; n < N_MATRIX_CODES; n++) {
        const matrix_code_t *code = &MATRIX_CODES[n];
        rs_t    rs;
        block_t blk;
        CHECK(rs_init(&rs, code->k, code->m));
        for (unsigned j = 0; j < rs.k; j++) {
            for (unsigned s = 0; s < rs.k; s++) {
                memset(blk.storage[s], s == j ? 0x01 : 0x00, LENGTH);
                blk.source[s] = blk.storage[s];
            }
            for (unsigned i = 0; i < rs.r; i++) {
                blk.repair[i] = blk.storage[rs.k + i];
            }
            rs_encode(&rs, blk.source, blk.repair, LENGTH);
            for (unsigned i = 0; i < rs.r; i++) {
                for (size_t b = 0; b < LENGTH; b++) {
                    CHECK_EQ(blk.repair[i][b], H_AT(code, i, j));
                }
                if (code->k == 4) {
                    CHECK_EQ(blk.repair[i][0], G_6_4[j][4 + i]);   /* the literal row of G */
                }
            }
        }
    }
}

/**
 * H * c = 0 for every codeword: ones the library encodes, the Python
 * reference's vectors, and the hand-derived CW_6_4 (data against data,
 * before any library call).
 */
static void test_parity_check_annihilates_codewords(void)
{
    uint8_t syndrome[RS_R_MAX][LENGTH];

    for (size_t n = 0; n < N_MATRIX_CODES; n++) {
        const matrix_code_t *code = &MATRIX_CODES[n];
        rs_t    rs;
        block_t blk;
        CHECK(rs_init(&rs, code->k, code->m));
        for (uint32_t seed = 1; seed <= 3; seed++) {
            make_block(&rs, &blk, seed * 11);
            syndrome_bitwise(code, blk.coded, LENGTH, syndrome);
            for (unsigned i = 0; i < rs.r; i++) {
                for (size_t b = 0; b < LENGTH; b++) {
                    CHECK_EQ(syndrome[i][b], 0);
                }
            }
        }
    }

    const uint8_t *coded[RS_M_MAX];
    for (unsigned j = 0; j < 8; j++) {
        coded[j] = PYV_RS_12_8_SOURCE[j];
    }
    for (unsigned i = 0; i < 4; i++) {
        coded[8 + i] = PYV_RS_12_8_REPAIR[i];
    }
    syndrome_bitwise(&MATRIX_CODES[1], coded, LENGTH, syndrome);
    for (unsigned i = 0; i < 4; i++) {
        for (size_t b = 0; b < LENGTH; b++) {
            CHECK_EQ(syndrome[i][b], 0);
        }
    }
    for (unsigned j = 0; j < 16; j++) {
        coded[j] = PYV_RS_22_16_SOURCE[j];
    }
    for (unsigned i = 0; i < 6; i++) {
        coded[16 + i] = PYV_RS_22_16_REPAIR[i];
    }
    syndrome_bitwise(&MATRIX_CODES[2], coded, LENGTH, syndrome);
    for (unsigned i = 0; i < 6; i++) {
        for (size_t b = 0; b < LENGTH; b++) {
            CHECK_EQ(syndrome[i][b], 0);
        }
    }

    for (unsigned c = 0; c < 6; c++) {
        coded[c] = CW_6_4[c];
    }
    syndrome_bitwise(&MATRIX_CODES[0], coded, CW_LENGTH, syndrome);
    for (unsigned i = 0; i < 2; i++) {
        for (size_t b = 0; b < CW_LENGTH; b++) {
            CHECK_EQ(syndrome[i][b], 0);
        }
    }
}

/**
 * The syndrome of a single error is the matching column of H scaled by the
 * error, in that byte position only -- so the check above is not vacuous.
 * One source column and one repair column per code.
 */
static void test_parity_check_detects_single_errors(void)
{
    static const uint8_t delta = 0x5c;
    uint8_t syndrome[RS_R_MAX][LENGTH];

    for (size_t n = 0; n < N_MATRIX_CODES; n++) {
        const matrix_code_t *code = &MATRIX_CODES[n];
        rs_t    rs;
        block_t blk;
        CHECK(rs_init(&rs, code->k, code->m));
        make_block(&rs, &blk, 99);
        unsigned columns[2] = { code->k - 1, code->m - 1 };   /* last source, last repair */
        for (unsigned t = 0; t < 2; t++) {
            unsigned c = columns[t];
            size_t   b = 7;
            blk.storage[c][b] ^= delta;
            syndrome_bitwise(code, blk.coded, LENGTH, syndrome);
            for (unsigned i = 0; i < rs.r; i++) {
                for (size_t p = 0; p < LENGTH; p++) {
                    uint8_t expected = p == b ? gf_mul_bitwise(H_AT(code, i, c), delta) : 0;
                    CHECK_EQ(syndrome[i][p], expected);
                }
            }
            blk.storage[c][b] ^= delta;                     /* undo */
        }
    }
}

/* ------------------------------------------------------------------------ */
/* Encoding                                                                 */
/* ------------------------------------------------------------------------ */

/** rs_encode on the hand-derived sources reproduces the hand-derived repairs. */
static void test_hardcoded_codeword_6_4_encodes(void)
{
    rs_t           rs;
    const uint8_t *src[4];
    uint8_t        repair_storage[2][CW_LENGTH];
    uint8_t       *repair[2] = { repair_storage[0], repair_storage[1] };
    CHECK(rs_init(&rs, 4, 6));
    for (unsigned j = 0; j < 4; j++) {
        src[j] = CW_6_4[j];
    }
    rs_encode(&rs, src, repair, CW_LENGTH);
    CHECK_BYTES(repair[0], CW_6_4[4], CW_LENGTH);
    CHECK_BYTES(repair[1], CW_6_4[5], CW_LENGTH);
}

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

/** Repair symbols equal RSCode.encode's for the forward preset (22, 16). */
static void test_encode_matches_python_22_16(void)
{
    CHECK_EQ(PYV_RS_22_16_LENGTH, LENGTH);
    check_encode_vector(16, 6, PYV_RS_22_16_SOURCE, PYV_RS_22_16_REPAIR);
}

/** Repair symbols equal RSCode.encode's for the backward preset (12, 8). */
static void test_encode_matches_python_12_8(void)
{
    CHECK_EQ(PYV_RS_12_8_LENGTH, LENGTH);
    check_encode_vector(8, 4, PYV_RS_12_8_SOURCE, PYV_RS_12_8_REPAIR);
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
/**
 * rs_encode_add: k single-source additions, in forward and in reverse
 * order, give rs_encode's repairs; adding an all-zero source changes nothing.
 */
static void test_encode_add_equals_encode(void)
{
    rs_t    rs;
    block_t a, acc;
    uint8_t zero[LENGTH] = {0};
    CHECK(rs_init(&rs, 16, 22));
    make_block(&rs, &a, 3);
    for (unsigned i = 0; i < rs.r; i++) {
        acc.repair[i] = acc.storage[rs.k + i];
    }

    memset(acc.storage, 0, sizeof acc.storage);
    for (unsigned j = 0; j < rs.k; j++) {
        rs_encode_add(&rs, j, a.source[j], acc.repair, LENGTH);
    }
    for (unsigned i = 0; i < rs.r; i++) {
        CHECK(memcmp(acc.repair[i], a.repair[i], LENGTH) == 0);
    }

    memset(acc.storage, 0, sizeof acc.storage);          /* reverse order: XOR commutes */
    for (unsigned j = rs.k; j-- > 0;) {
        rs_encode_add(&rs, j, a.source[j], acc.repair, LENGTH);
    }
    rs_encode_add(&rs, 5, zero, acc.repair, LENGTH);     /* a zero source adds nothing */
    for (unsigned i = 0; i < rs.r; i++) {
        CHECK(memcmp(acc.repair[i], a.repair[i], LENGTH) == 0);
    }
}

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

/** Every subset of exactly k of the 12 symbols rebuilds the (12, 8, 5) block: 495 subsets. */
static void test_every_k_subset_decodes_12_8(void)
{
    CHECK_EQ(every_k_subset_decodes(8, 4), 495);
}

/** Every subset of exactly k of the 22 symbols rebuilds the (22, 16, 7) block: 74,613 subsets. */
static void test_every_k_subset_decodes_22_16(void)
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

/**
 * The hand-derived codeword, which the library never produced, decodes from
 * named erasure patterns and from all 15 four-of-six subsets; every
 * three-of-six subset is refused.
 */
static void test_hardcoded_codeword_6_4_decodes(void)
{
    rs_t    rs;
    block_t blk;
    CHECK(rs_init(&rs, 4, 6));
    load_block(&blk, 4, 6, CW_6_4);
    CHECK(decodes_to_sources(&rs, &blk, 0x3C));   /* sources 0, 1 lost: both repairs, full 4x4 inversion */
    CHECK(decodes_to_sources(&rs, &blk, 0x2E));   /* source 0 and repair 0 lost                          */
    CHECK(decodes_to_sources(&rs, &blk, 0x17));   /* source 3 and repair 1 lost                          */
    CHECK(decodes_to_sources(&rs, &blk, 0x0F));   /* both repairs lost: fast path                        */
    CHECK(decodes_to_sources(&rs, &blk, 0x3B));   /* only source 2 lost, five present                    */
    CHECK(decodes_to_sources(&rs, &blk, 0x3F));   /* nothing lost                                        */
    unsigned decoded = 0, refused = 0;
    for (uint32_t present = 0; present < 0x40; present++) {
        if (popcount(present) == 4) {
            decoded += decodes_to_sources(&rs, &blk, present);
        } else if (popcount(present) == 3) {
            refused += !decodes_to_sources(&rs, &blk, present);
        }
    }
    CHECK_EQ(decoded, 15);
    CHECK_EQ(refused, 20);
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
    TEST(test_hardcoded_matrices_are_consistent),
    TEST(test_matrix_matches_hardcoded),
    TEST(test_generator_rows_from_unit_sources),
    TEST(test_parity_check_annihilates_codewords),
    TEST(test_parity_check_detects_single_errors),
    TEST(test_encode_matches_python_22_16),
    TEST(test_encode_matches_python_12_8),
    TEST(test_encode_follows_cauchy_definition),
    TEST(test_encode_is_linear),
    TEST(test_hardcoded_codeword_6_4_encodes),
    TEST(test_every_k_subset_decodes_12_8),
    TEST(test_every_k_subset_decodes_22_16),
    TEST(test_encode_add_equals_encode),
    TEST(test_decode_with_more_than_k_present),
    TEST(test_fewer_than_k_symbols_refused),
    TEST(test_decode_in_place),
    TEST(test_hardcoded_codeword_6_4_decodes),
    TEST(test_degenerate_codes),
};

TEST_MAIN(tests)
