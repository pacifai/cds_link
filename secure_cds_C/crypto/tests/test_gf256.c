/*
 * test_gf256.c -- unit tests for src/gf256.c against the Python tables and
 * the definition of the field.
 */

#include "test_main.h"
#include "gf256.h"
#include "vectors/gf256_vectors.h"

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

static const test_case_t tests[] = {
    TEST(test_tables_match_python),
    TEST(test_two_is_primitive),
    TEST(test_log_and_exp_are_inverses),
    TEST(test_table_multiply_matches_bitwise),
    TEST(test_zero_and_one),
    TEST(test_inverse),
};

TEST_MAIN(tests)
