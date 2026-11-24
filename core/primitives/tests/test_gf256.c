/*
 * test_gf256.c -- unit tests for src/gf256.c against the Python tables, the
 * definition of the field, and published tables and products for GF(256)
 * with polynomial 0x11D and generator 2.
 *
 * External sources of the hard-coded values below (none computed by this
 * library or by the Python reference):
 *
 *  [BB]  Backblaze JavaReedSolomon, Galois.java: hard-coded LOG_TABLE and
 *        EXP_TABLE for generating polynomial 29 (= 0x11D with the x^8 bit),
 *        https://github.com/Backblaze/JavaReedSolomon/blob/master/src/main/java/com/backblaze/erasure/Galois.java
 *        and the products in its GaloisTest.java,
 *        https://github.com/Backblaze/JavaReedSolomon/blob/master/src/test/java/com/backblaze/erasure/GaloisTest.java
 *  [TH]  Thonky QR-code tutorial log/antilog table (QR codes use the same
 *        field, ISO/IEC 18004).  Agrees with [BB] on every entry; cited as
 *        corroboration only.  https://www.thonky.com/qr-code-tutorial/log-antilog-table
 *  [LC]  Lin & Costello, Error Control Coding, Appendix A: GF(2^8) generated
 *        by 1 + X^2 + X^3 + X^4 + X^8 (the same polynomial).
 *  [WV]  Wikiversity, "Reed-Solomon codes for coders", worked multiplication
 *        examples with the prime polynomial 0x11D,
 *        https://en.wikiversity.org/wiki/Reed%E2%80%93Solomon_codes_for_coders
 */

#include "test_main.h"
#include "gf256.h"
#include "vectors/gf256_vectors.h"

/* ------------------------------------------------------------------------ */
/* Published tables                                                         */
/* ------------------------------------------------------------------------ */

/* [BB] EXP_TABLE, first copy (255 entries), Java signed bytes made unsigned.  2^i. */
static const uint8_t BACKBLAZE_EXP[255] = {
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1d, 0x3a, 0x74, 0xe8, 0xcd, 0x87, 0x13, 0x26,
    0x4c, 0x98, 0x2d, 0x5a, 0xb4, 0x75, 0xea, 0xc9, 0x8f, 0x03, 0x06, 0x0c, 0x18, 0x30, 0x60, 0xc0,
    0x9d, 0x27, 0x4e, 0x9c, 0x25, 0x4a, 0x94, 0x35, 0x6a, 0xd4, 0xb5, 0x77, 0xee, 0xc1, 0x9f, 0x23,
    0x46, 0x8c, 0x05, 0x0a, 0x14, 0x28, 0x50, 0xa0, 0x5d, 0xba, 0x69, 0xd2, 0xb9, 0x6f, 0xde, 0xa1,
    0x5f, 0xbe, 0x61, 0xc2, 0x99, 0x2f, 0x5e, 0xbc, 0x65, 0xca, 0x89, 0x0f, 0x1e, 0x3c, 0x78, 0xf0,
    0xfd, 0xe7, 0xd3, 0xbb, 0x6b, 0xd6, 0xb1, 0x7f, 0xfe, 0xe1, 0xdf, 0xa3, 0x5b, 0xb6, 0x71, 0xe2,
    0xd9, 0xaf, 0x43, 0x86, 0x11, 0x22, 0x44, 0x88, 0x0d, 0x1a, 0x34, 0x68, 0xd0, 0xbd, 0x67, 0xce,
    0x81, 0x1f, 0x3e, 0x7c, 0xf8, 0xed, 0xc7, 0x93, 0x3b, 0x76, 0xec, 0xc5, 0x97, 0x33, 0x66, 0xcc,
    0x85, 0x17, 0x2e, 0x5c, 0xb8, 0x6d, 0xda, 0xa9, 0x4f, 0x9e, 0x21, 0x42, 0x84, 0x15, 0x2a, 0x54,
    0xa8, 0x4d, 0x9a, 0x29, 0x52, 0xa4, 0x55, 0xaa, 0x49, 0x92, 0x39, 0x72, 0xe4, 0xd5, 0xb7, 0x73,
    0xe6, 0xd1, 0xbf, 0x63, 0xc6, 0x91, 0x3f, 0x7e, 0xfc, 0xe5, 0xd7, 0xb3, 0x7b, 0xf6, 0xf1, 0xff,
    0xe3, 0xdb, 0xab, 0x4b, 0x96, 0x31, 0x62, 0xc4, 0x95, 0x37, 0x6e, 0xdc, 0xa5, 0x57, 0xae, 0x41,
    0x82, 0x19, 0x32, 0x64, 0xc8, 0x8d, 0x07, 0x0e, 0x1c, 0x38, 0x70, 0xe0, 0xdd, 0xa7, 0x53, 0xa6,
    0x51, 0xa2, 0x59, 0xb2, 0x79, 0xf2, 0xf9, 0xef, 0xc3, 0x9b, 0x2b, 0x56, 0xac, 0x45, 0x8a, 0x09,
    0x12, 0x24, 0x48, 0x90, 0x3d, 0x7a, 0xf4, 0xf5, 0xf7, 0xf3, 0xfb, 0xeb, 0xcb, 0x8b, 0x0b, 0x16,
    0x2c, 0x58, 0xb0, 0x7d, 0xfa, 0xe9, 0xcf, 0x83, 0x1b, 0x36, 0x6c, 0xd8, 0xad, 0x47, 0x8e,
};

/* [BB] LOG_TABLE.  Entry 0 is -1 ("undefined") in the source; this library stores 0 there. */
static const uint8_t BACKBLAZE_LOG[256] = {
    0x00, 0x00, 0x01, 0x19, 0x02, 0x32, 0x1a, 0xc6, 0x03, 0xdf, 0x33, 0xee, 0x1b, 0x68, 0xc7, 0x4b,
    0x04, 0x64, 0xe0, 0x0e, 0x34, 0x8d, 0xef, 0x81, 0x1c, 0xc1, 0x69, 0xf8, 0xc8, 0x08, 0x4c, 0x71,
    0x05, 0x8a, 0x65, 0x2f, 0xe1, 0x24, 0x0f, 0x21, 0x35, 0x93, 0x8e, 0xda, 0xf0, 0x12, 0x82, 0x45,
    0x1d, 0xb5, 0xc2, 0x7d, 0x6a, 0x27, 0xf9, 0xb9, 0xc9, 0x9a, 0x09, 0x78, 0x4d, 0xe4, 0x72, 0xa6,
    0x06, 0xbf, 0x8b, 0x62, 0x66, 0xdd, 0x30, 0xfd, 0xe2, 0x98, 0x25, 0xb3, 0x10, 0x91, 0x22, 0x88,
    0x36, 0xd0, 0x94, 0xce, 0x8f, 0x96, 0xdb, 0xbd, 0xf1, 0xd2, 0x13, 0x5c, 0x83, 0x38, 0x46, 0x40,
    0x1e, 0x42, 0xb6, 0xa3, 0xc3, 0x48, 0x7e, 0x6e, 0x6b, 0x3a, 0x28, 0x54, 0xfa, 0x85, 0xba, 0x3d,
    0xca, 0x5e, 0x9b, 0x9f, 0x0a, 0x15, 0x79, 0x2b, 0x4e, 0xd4, 0xe5, 0xac, 0x73, 0xf3, 0xa7, 0x57,
    0x07, 0x70, 0xc0, 0xf7, 0x8c, 0x80, 0x63, 0x0d, 0x67, 0x4a, 0xde, 0xed, 0x31, 0xc5, 0xfe, 0x18,
    0xe3, 0xa5, 0x99, 0x77, 0x26, 0xb8, 0xb4, 0x7c, 0x11, 0x44, 0x92, 0xd9, 0x23, 0x20, 0x89, 0x2e,
    0x37, 0x3f, 0xd1, 0x5b, 0x95, 0xbc, 0xcf, 0xcd, 0x90, 0x87, 0x97, 0xb2, 0xdc, 0xfc, 0xbe, 0x61,
    0xf2, 0x56, 0xd3, 0xab, 0x14, 0x2a, 0x5d, 0x9e, 0x84, 0x3c, 0x39, 0x53, 0x47, 0x6d, 0x41, 0xa2,
    0x1f, 0x2d, 0x43, 0xd8, 0xb7, 0x7b, 0xa4, 0x76, 0xc4, 0x17, 0x49, 0xec, 0x7f, 0x0c, 0x6f, 0xf6,
    0x6c, 0xa1, 0x3b, 0x52, 0x29, 0x9d, 0x55, 0xaa, 0xfb, 0x60, 0x86, 0xb1, 0xbb, 0xcc, 0x3e, 0x5a,
    0xcb, 0x59, 0x5f, 0xb0, 0x9c, 0xa9, 0xa0, 0x51, 0x0b, 0xf5, 0x16, 0xeb, 0x7a, 0x75, 0x2c, 0xd7,
    0x4f, 0xae, 0xd5, 0xe9, 0xe6, 0xe7, 0xad, 0xe8, 0x74, 0xd6, 0xf4, 0xea, 0xa8, 0x50, 0x58, 0xaf,
};

/** The tables are the Python's, byte for byte. */
static void test_tables_match_python(void)
{
    gf256_init();
    CHECK_BYTES(GF_EXP, PYV_GF_EXP, 256);
    CHECK_BYTES(GF_LOG, PYV_GF_LOG, 256);
    /* The second copy makes an index up to 508 valid. */
    for (int i = 255; i < 510; i++) {
        CHECK_EQ(GF_EXP[i], GF_EXP[i - 255]);
    }
}

/** 2 is a primitive element: its powers reach 1 again only at 255. */
static void test_two_is_primitive(void)
{
    gf256_init();
    CHECK_EQ(GF_EXP[0], 1);
    CHECK_EQ(GF_EXP[1], 2);
    for (int i = 1; i < 255; i++) {
        CHECK(GF_EXP[i] != 1);
    }
    CHECK_EQ(GF_EXP[255], 1);
}

/** exp and log are inverse tables. */
static void test_log_and_exp_are_inverses(void)
{
    gf256_init();
    for (int a = 1; a < 256; a++) {
        CHECK_EQ(GF_EXP[GF_LOG[a]], a);
    }
    for (int i = 0; i < 255; i++) {
        CHECK_EQ(GF_LOG[GF_EXP[i]], i);
    }
}

/** The table multiply equals the bitwise definition for every pair. */
static void test_table_multiply_matches_bitwise(void)
{
    gf256_init();
    for (int a = 0; a < 256; a++) {
        for (int b = 0; b < 256; b++) {
            CHECK_EQ(gf_mul((uint8_t)a, (uint8_t)b), gf_mul_bitwise((uint8_t)a, (uint8_t)b));
        }
    }
}

/** Zero and one behave as they must. */
static void test_zero_and_one(void)
{
    gf256_init();
    for (int a = 0; a < 256; a++) {
        CHECK_EQ(gf_mul((uint8_t)a, 0), 0);
        CHECK_EQ(gf_mul(0, (uint8_t)a), 0);
        CHECK_EQ(gf_mul((uint8_t)a, 1), a);
        CHECK_EQ(gf_mul_bitwise((uint8_t)a, 1), a);
    }
    /* x * x = x^2, and 0x80 * 2 wraps through the polynomial: 0x100 XOR 0x11D = 0x1D. */
    CHECK_EQ(gf_mul(2, 2), 4);
    CHECK_EQ(gf_mul(0x80, 2), 0x1D);
}

/** a * inv(a) = 1 for every non-zero a, matching the Python gf_inv. */
static void test_inverse(void)
{
    gf256_init();
    for (int a = 1; a < 256; a++) {
        uint8_t inv = gf_inv((uint8_t)a);
        CHECK_EQ(gf_mul((uint8_t)a, inv), 1);
        CHECK_EQ(inv, PYV_GF_EXP[(255 - PYV_GF_LOG[a]) % 255]);   /* the Python's formula */
    }
    CHECK_EQ(gf_inv(1), 1);
}

/* ------------------------------------------------------------------------ */
/* Published values                                                         */
/* ------------------------------------------------------------------------ */

/** The tables equal the published [BB] tables ([TH] and [LC] agree), entry for entry. */
static void test_tables_match_backblaze(void)
{
    gf256_init();
    CHECK_BYTES(GF_EXP, BACKBLAZE_EXP, 255);
    CHECK_BYTES(GF_LOG + 1, BACKBLAZE_LOG + 1, 255);   /* entry 0 is undefined in the source */
    CHECK_EQ(GF_EXP[255], 1);                          /* 2^255 = 2^0 */
}

/**
 * Multiplication against published products: [BB] GaloisTest (3*4 = 12,
 * 7*7 = 21, 23*45 = 41, 5^20 = 235, 13^7 = 43) and [WV] (10001001 * 00101010
 * = 11000011, i.e. 0x89 * 0x2A = 0xC3; 0x12 * 0x36 = 0x2B).  Addition in a
 * field of characteristic 2 is XOR, e.g. [WV]'s reduction step
 * 1010001111010 XOR 100011101 shifted left by 4: no carries anywhere.
 */
static void test_multiplication_known_answers(void)
{
    static const struct { uint8_t a, b, product; } products[] = {
        {   3,    4,   12 },   /* [BB] */
        {   7,    7,   21 },   /* [BB] */
        {  23,   45,   41 },   /* [BB] */
        { 0x89, 0x2a, 0xc3 },  /* [WV] */
        { 0x12, 0x36, 0x2b },  /* [WV] */
        /* 2^a * 2^b = 2^((a + b) mod 255), read from [BB] EXP_TABLE with the exponent wrapping */
        { 0x1c, 0x11, 0xc1 },  /* 2^200 * 2^100 = 2^45  */
        { 0x8e, 0x8e, 0x47 },  /* 2^254 * 2^254 = 2^253 */
        { 0x85, 0xcc, 0x01 },  /* 2^128 * 2^127 = 2^0   */
        { 0x6c, 0x74, 0x20 },  /* 2^250 * 2^10  = 2^5   */
    };
    gf256_init();
    for (size_t i = 0; i < sizeof products / sizeof products[0]; i++) {
        CHECK_EQ(gf_mul(products[i].a, products[i].b), products[i].product);
        CHECK_EQ(gf_mul(products[i].b, products[i].a), products[i].product);
        CHECK_EQ(gf_mul_bitwise(products[i].a, products[i].b), products[i].product);
    }

    /* [BB] exp(5, 20) = 235 and exp(13, 7) = 43, by repeated multiplication. */
    uint8_t p = 1;
    for (int i = 0; i < 20; i++) {
        p = gf_mul(p, 5);
    }
    CHECK_EQ(p, 235);
    p = 1;
    for (int i = 0; i < 7; i++) {
        p = gf_mul(p, 13);
    }
    CHECK_EQ(p, 43);

    /*
     * Addition is XOR ([WV], "addition and subtraction are both XOR"); the
     * library spells it `^` at every call site (see rs_encode).  Carry-less:
     * 10001001 + 00101010 = 10100011, and a + a = 0.
     */
    CHECK_EQ((uint8_t)(0x89 ^ 0x2a), 0xa3);
    CHECK_EQ((uint8_t)(0xff ^ 0x01), 0xfe);
    CHECK_EQ((uint8_t)(0x80 ^ 0x80), 0x00);
    /* Distributivity ties the two operations together: (a + b) * c = a*c + b*c. */
    CHECK_EQ(gf_mul(0x89 ^ 0x2a, 0x36), gf_mul(0x89, 0x36) ^ gf_mul(0x2a, 0x36));
}

/**
 * Inverses read from the published tables: 1/a = EXP[255 - LOG[a]] (the
 * index wraps to 0 for a = 1).  Each lookup is spelled out so it can be
 * redone with [BB] or [TH] in hand.
 */
static void test_inverse_known_answers(void)
{
    static const struct { uint8_t a, inverse; } inverses[] = {
        { 0x01, 0x01 },   /* LOG = 0,   EXP[0]   */
        { 0x02, 0x8e },   /* LOG = 1,   EXP[254] */
        { 0x03, 0xf4 },   /* LOG = 25,  EXP[230] */
        { 0x04, 0x47 },   /* LOG = 2,   EXP[253] */
        { 0x05, 0xa7 },   /* LOG = 50,  EXP[205] */
        { 0x07, 0xba },   /* LOG = 198, EXP[57]  */
        { 0x08, 0xad },   /* LOG = 3,   EXP[252] */
        { 0x10, 0xd8 },   /* LOG = 4,   EXP[251] */
        { 0x1d, 0x83 },   /* LOG = 8,   EXP[247] */
        { 0x53, 0x8c },   /* LOG = 206, EXP[49]  */
        { 0x80, 0x1b },   /* LOG = 7,   EXP[248] */
        { 0xca, 0x62 },   /* LOG = 73,  EXP[182] */
        { 0xff, 0xfd },   /* LOG = 175, EXP[80]  */
    };
    gf256_init();
    for (size_t i = 0; i < sizeof inverses / sizeof inverses[0]; i++) {
        CHECK_EQ(gf_inv(inverses[i].a), inverses[i].inverse);
        CHECK_EQ(gf_mul_bitwise(inverses[i].a, inverses[i].inverse), 1);
    }
    /* And every inverse, by the same lookup in the published tables. */
    for (int a = 1; a < 256; a++) {
        CHECK_EQ(gf_inv((uint8_t)a), BACKBLAZE_EXP[(255 - BACKBLAZE_LOG[a]) % 255]);
    }
}

static const test_case_t tests[] = {
    TEST(test_tables_match_python),
    TEST(test_two_is_primitive),
    TEST(test_log_and_exp_are_inverses),
    TEST(test_table_multiply_matches_bitwise),
    TEST(test_zero_and_one),
    TEST(test_inverse),
    TEST(test_tables_match_backblaze),
    TEST(test_multiplication_known_answers),
    TEST(test_inverse_known_answers),
};

TEST_MAIN(tests)
