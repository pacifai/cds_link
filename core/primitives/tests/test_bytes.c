/*
 * test_bytes.c -- unit tests for include/bytes.h: the byte-order, rotation
 * and constant-time helpers every module builds on.
 */

#include "test_main.h"
#include "bytes.h"

/** Loads read the stated byte order; stores reproduce the input bytes. */
static void test_load_store_round_trips(void)
{
    static const uint8_t bytes[8] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    uint8_t out[8];

    CHECK(load_u32_le(bytes) == 0x04030201u);
    CHECK(load_u32_be(bytes) == 0x01020304u);
    CHECK(load_u16_be(bytes) == 0x0102u);
    CHECK(load_u64_le(bytes) == UINT64_C(0x0807060504030201));
    CHECK(load_u64_be(bytes) == UINT64_C(0x0102030405060708));

    store_u32_le(out, 0x04030201u);          CHECK_BYTES(out, bytes, 4);
    store_u32_be(out, 0x01020304u);          CHECK_BYTES(out, bytes, 4);
    store_u16_be(out, 0x0102u);              CHECK_BYTES(out, bytes, 2);
    store_u64_le(out, UINT64_C(0x0807060504030201)); CHECK_BYTES(out, bytes, 8);
    store_u64_be(out, UINT64_C(0x0102030405060708)); CHECK_BYTES(out, bytes, 8);
}

/** Every 8-byte value survives a store and load in both orders. */
static void test_store_then_load_identity(void)
{
    uint8_t  buf[8];
    uint64_t v = UINT64_C(0x9e3779b97f4a7c15);
    for (int i = 0; i < 200; i++) {
        v = v * UINT64_C(6364136223846793005) + 1442695040888963407u;
        store_u64_le(buf, v);  CHECK(load_u64_le(buf) == v);
        store_u64_be(buf, v);  CHECK(load_u64_be(buf) == v);
        store_u32_le(buf, (uint32_t)v);  CHECK(load_u32_le(buf) == (uint32_t)v);
        store_u32_be(buf, (uint32_t)v);  CHECK(load_u32_be(buf) == (uint32_t)v);
        store_u16_be(buf, (uint16_t)v);  CHECK(load_u16_be(buf) == (uint16_t)v);
    }
}

/** Rotations, including the by-zero case the rotation macro must define. */
static void test_rotations(void)
{
    CHECK(rotl32(0x80000001u, 1) == 0x00000003u);
    CHECK(rotl32(0x12345678u, 0) == 0x12345678u);
    CHECK(rotl32(0x12345678u, 8) == 0x34567812u);
    CHECK(rotl32(0x12345678u, 31) == 0x091a2b3cu);
    CHECK(rotl64(UINT64_C(0x8000000000000001), 1) == UINT64_C(3));
    CHECK(rotl64(UINT64_C(0x0123456789abcdef), 0) == UINT64_C(0x0123456789abcdef));
    CHECK(rotl64(UINT64_C(0x0123456789abcdef), 32) == UINT64_C(0x89abcdef01234567));
    CHECK(rotl64(UINT64_C(0x0123456789abcdef), 63) == UINT64_C(0x8091a2b3c4d5e6f7));
    /* rotating by the full width in two halves returns the value */
    for (unsigned b = 0; b < 32; b++) {
        CHECK(rotl32(rotl32(0xdeadbeefu, b), (32 - b) & 31) == 0xdeadbeefu);
    }
}

/** ct_equal: equal buffers, a difference at the first byte, at the last, and the empty case. */
static void test_ct_equal(void)
{
    uint8_t a[32], b[32];
    fill_pattern(a, sizeof a, 1);
    memcpy(b, a, sizeof b);
    CHECK(ct_equal(a, b, sizeof a));
    CHECK(ct_equal(a, b, 0));
    b[0] ^= 0x80;
    CHECK(!ct_equal(a, b, sizeof a));
    CHECK(ct_equal(a + 1, b + 1, sizeof a - 1));
    memcpy(b, a, sizeof b);
    b[31] ^= 0x01;
    CHECK(!ct_equal(a, b, sizeof a));
    CHECK(ct_equal(a, b, 31));
}

/** secure_zero clears every byte and nothing beyond. */
static void test_secure_zero(void)
{
    uint8_t buf[40];
    memset(buf, 0xAB, sizeof buf);
    secure_zero(buf + 4, 32);
    for (size_t i = 0; i < sizeof buf; i++) {
        CHECK_EQ(buf[i], (i >= 4 && i < 36) ? 0 : 0xAB);
    }
    secure_zero(buf, 0);                     /* a zero length touches nothing */
    CHECK_EQ(buf[0], 0xAB);
}

static const test_case_t tests[] = {
    TEST(test_load_store_round_trips),
    TEST(test_store_then_load_identity),
    TEST(test_rotations),
    TEST(test_ct_equal),
    TEST(test_secure_zero),
};

TEST_MAIN(tests)
