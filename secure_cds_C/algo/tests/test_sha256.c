/*
 * test_sha256.c -- unit tests for src/sha256.c against the FIPS 180-4
 * examples (NIST's "SHA-256 examples" document) and the streaming contract.
 */

#include "test_main.h"
#include "sha256.h"

/**
 * Hashes `text` and compares with a hex digest.
 *
 * @param text          the message
 * @param length        its length
 * @param expected_hex  the FIPS digest
 */
static void check_digest(const uint8_t *text, size_t length, const char *expected_hex)
{
    uint8_t expected[SHA256_DIGEST_BYTES], digest[SHA256_DIGEST_BYTES];
    CHECK_EQ(hex_to_bytes(expected_hex, expected), SHA256_DIGEST_BYTES);
    sha256(text, length, digest);
    CHECK_BYTES(digest, expected, SHA256_DIGEST_BYTES);
}

/** The empty message. */
static void test_empty(void)
{
    check_digest((const uint8_t *)"", 0,
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

/** FIPS 180-4 example 1: "abc", one block. */
static void test_abc(void)
{
    check_digest((const uint8_t *)"abc", 3,
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

/** FIPS 180-4 example 2: 56 bytes, so the length does not fit and a second block is needed. */
static void test_two_blocks(void)
{
    const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    check_digest((const uint8_t *)m, strlen(m),
                 "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

/** 112 bytes: two full blocks of message plus a padding block. */
static void test_three_blocks(void)
{
    const char *m = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                    "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    check_digest((const uint8_t *)m, strlen(m),
                 "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");
}

/** One million 'a', streamed in odd-sized pieces. */
static void test_million_a_streamed(void)
{
    uint8_t  chunk[1000];
    uint8_t  expected[SHA256_DIGEST_BYTES], digest[SHA256_DIGEST_BYTES];
    sha256_t ctx;
    memset(chunk, 'a', sizeof chunk);
    sha256_init(&ctx);
    size_t remaining = 1000000, piece = 1;
    while (remaining > 0) {
        size_t n = piece > remaining ? remaining : piece;
        sha256_update(&ctx, chunk, n);
        remaining -= n;
        piece = piece % 997 + 1;    /* 1, 2, ... so that every block boundary is crossed mid-call */
    }
    sha256_final(&ctx, digest);
    CHECK_EQ(hex_to_bytes("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", expected), 32);
    CHECK_BYTES(digest, expected, SHA256_DIGEST_BYTES);
}

/** Splitting the input at any point gives the same digest as one call. */
static void test_streaming_matches_one_shot(void)
{
    uint8_t message[300];
    uint8_t one_shot[SHA256_DIGEST_BYTES], streamed[SHA256_DIGEST_BYTES];
    fill_pattern(message, sizeof message, 42);
    sha256(message, sizeof message, one_shot);
    for (size_t split = 0; split <= sizeof message; split += 7) {
        sha256_t ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, message, split);
        sha256_update(&ctx, message + split, sizeof message - split);
        sha256_final(&ctx, streamed);
        CHECK_BYTES(streamed, one_shot, SHA256_DIGEST_BYTES);
    }
}

/** The boundary cases of the padding: 55, 56, 63, 64 and 65 bytes agree between one-shot and streamed. */
static void test_padding_boundaries(void)
{
    static const size_t lengths[] = { 55, 56, 63, 64, 65, 119, 120, 128 };
    uint8_t message[128];
    fill_pattern(message, sizeof message, 7);
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        uint8_t  a[SHA256_DIGEST_BYTES], b[SHA256_DIGEST_BYTES];
        sha256_t ctx;
        sha256(message, lengths[i], a);
        sha256_init(&ctx);
        for (size_t j = 0; j < lengths[i]; j++) {
            sha256_update(&ctx, message + j, 1);
        }
        sha256_final(&ctx, b);
        CHECK_BYTES(a, b, SHA256_DIGEST_BYTES);
    }
}

static const test_case_t tests[] = {
    TEST(test_empty),
    TEST(test_abc),
    TEST(test_two_blocks),
    TEST(test_three_blocks),
    TEST(test_million_a_streamed),
    TEST(test_streaming_matches_one_shot),
    TEST(test_padding_boundaries),
};

TEST_MAIN(tests)
