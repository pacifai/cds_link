/*
 * test_sha256.c -- unit tests for src/sha256.c against the FIPS 180-4
 * examples (NIST's "SHA-256 examples" document), NIST's "SHA-2 Additional
 * Algorithm Examples", and the streaming contract.
 *
 * External sources of the hard-coded digests:
 *  - NIST, Example Values, SHA256.pdf (FIPS 180-4 examples "abc", the 448-bit
 *    and 896-bit messages) and the one-million-'a' message:
 *    https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
 *  - NIST, SHA-2 Additional Algorithm Examples (SHA2_Additional.pdf), SHA-256
 *    test data #1 - #10, and #11 - #13 under `make longtest`:
 *    https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA2_Additional.pdf
 *  - Python's hashlib, for the one-call digest of 2^32 + 3 zero bytes
 *    under `make longtest`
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

/**
 * NIST SHA-2 Additional Algorithm Examples, SHA-256 cases #1 - #10.  Cases
 * #11 - #13 (512 MiB and more) run only under `make longtest`, in
 * test_nist_long_messages.  The lengths
 * straddle the padding boundaries (55, 56, 57, 64) and the multi-block
 * paths; #10 is streamed in 1000-byte pieces.
 */
static void test_nist_additional_examples(void)
{
    static const struct { uint8_t fill; size_t length; const char *digest; } cases[] = {
        { 0x00,       55, "02779466cdec163811d078815c633f21901413081449002f24aa3e80f0b88ef7" },   /* #3  */
        { 0x00,       56, "d4817aa5497628e7c77e6b606107042bbba3130888c5f47a375e6179be789fbb" },   /* #4  */
        { 0x00,       57, "65a16cb7861335d5ace3c60718b5052e44660726da4cd13bb745381b235a1785" },   /* #5  */
        { 0x00,       64, "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b" },   /* #6  */
        { 0x00,     1000, "541b3e9daa09b20bf85fa273e5cbd3e80185aa4ec298e765db87742b70138a53" },   /* #7  */
        { 0x41,     1000, "c2e686823489ced2017f6059b8b239318b6364f6dcd835d0a519105a1eadd6e4" },   /* #8  */
        { 0x55,     1005, "f4d62ddec0f3dd90ea1380fa16a5ff8dc4c54b21740650f24afc4120903552b0" },   /* #9  */
    };
    static uint8_t message[1005];

    /* #1: the single byte 0xbd.  #2: the four bytes c98c8e55. */
    const uint8_t one[1] = { 0xbd }, four[4] = { 0xc9, 0x8c, 0x8e, 0x55 };
    check_digest(one, 1, "68325720aabd7c82f30f554b313d0570c95accbb7dc4b5aae11204c08ffe732b");
    check_digest(four, 4, "7abc22c0ae5af26ce93dbb94433a0e0b2e119d014f8e7f65bd56c61ccccd9504");

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        memset(message, cases[i].fill, cases[i].length);
        check_digest(message, cases[i].length, cases[i].digest);
    }

    /* #10: one million zero bytes. */
    uint8_t  expected[SHA256_DIGEST_BYTES], digest[SHA256_DIGEST_BYTES];
    sha256_t ctx;
    memset(message, 0, 1000);
    sha256_init(&ctx);
    for (int i = 0; i < 1000; i++) {
        sha256_update(&ctx, message, 1000);
    }
    sha256_final(&ctx, digest);
    CHECK_EQ(hex_to_bytes("d29751f2649b32ff572b5e0a9f541ea660a50f94ff0beedfb0b692b924cc8025", expected), 32);
    CHECK_BYTES(digest, expected, SHA256_DIGEST_BYTES);
}

#if LONG_TEST
/**
 * NIST SHA-2 Additional Algorithm Examples, SHA-256 cases #11 - #13: 512 MiB
 * to 1.5 GiB of one repeated byte, streamed 1 MiB at a time.  #13's length
 * is not a multiple of the block size, so its last call is partial.
 */
static void test_nist_long_messages(void)
{
    static const struct { uint8_t fill; size_t length; const char *digest; } cases[] = {
        { 0x5a,  536870912, "15a1868c12cc53951e182344277447cd0979536badcc512ad24c67e9b2d4f3dd" },   /* #11 */
        { 0x00, 1090519040, "461c19a93bd4344f9215f5ec64357090342bc66b15a148317d276e31cbc20b53" },   /* #12 */
        { 0x42, 1610612798, "c23ce8a7895f4b21ec0daf37920ac0a262a220045a03eb2dfed48ef9b05aabea" },   /* #13 */
    };
    static uint8_t chunk[1 << 20];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t  expected[SHA256_DIGEST_BYTES], digest[SHA256_DIGEST_BYTES];
        sha256_t ctx;
        memset(chunk, cases[i].fill, sizeof chunk);
        sha256_init(&ctx);
        for (size_t remaining = cases[i].length; remaining > 0;) {
            size_t n = remaining < sizeof chunk ? remaining : sizeof chunk;
            sha256_update(&ctx, chunk, n);
            remaining -= n;
        }
        sha256_final(&ctx, digest);
        CHECK_EQ(hex_to_bytes(cases[i].digest, expected), 32);
        CHECK_BYTES(digest, expected, SHA256_DIGEST_BYTES);
    }
}

/**
 * One call over 2^32 + 3 bytes, a length 32 bits cannot hold: sha256() takes any size_t (the
 * default backend hands RFC 6234's code, whose lengths are 32-bit, the message in pieces).
 * The message is zeros from calloc, which most systems map lazily.  Hashing it whole takes
 * about ten seconds; it is skipped where size_t has 32 bits or the memory is not there.
 */
static void test_one_call_over_4_gib(void)
{
#if SIZE_MAX > UINT32_MAX
    const size_t length = ((size_t)1 << 32) + 3;
    uint8_t     *zeros  = calloc(length, 1);
    if (zeros == NULL) {
        printf("    (skipped: %zu bytes could not be allocated)\n", length);
        return;
    }
    uint8_t expected[SHA256_DIGEST_BYTES], digest[SHA256_DIGEST_BYTES];
    sha256(zeros, length, digest);
    CHECK_EQ(hex_to_bytes("930fa067940ff8d9f427e3a116b7598503c70ce7380d66ff65f8de33d558f7f3", expected), 32);
    CHECK_BYTES(digest, expected, SHA256_DIGEST_BYTES);
    free(zeros);
#endif
}
#endif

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
    TEST(test_nist_additional_examples),
#if LONG_TEST
    TEST(test_nist_long_messages),
    TEST(test_one_call_over_4_gib),
#endif
    TEST(test_streaming_matches_one_shot),
    TEST(test_padding_boundaries),
};

TEST_MAIN(tests)
