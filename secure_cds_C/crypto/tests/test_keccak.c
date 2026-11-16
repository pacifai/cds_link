/*
 * test_keccak.c -- unit tests for src/keccak.c against FIPS 202 known
 * answers (NIST's SHA-3 example files) and the squeezing contract.
 */

#include "test_main.h"
#include "keccak.h"

/**
 * @param expected_hex  the digest as hex
 * @param digest        the computed digest
 * @param length        bytes
 */
static void check_hex(const char *expected_hex, const uint8_t *digest, size_t length)
{
    uint8_t expected[64];
    CHECK_EQ(hex_to_bytes(expected_hex, expected), length);
    CHECK_BYTES(digest, expected, length);
}

/** SHA3-256 of the empty message and of "abc". */
static void test_sha3_256(void)
{
    uint8_t digest[32];
    sha3_256((const uint8_t *)"", 0, digest);
    check_hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", digest, 32);
    sha3_256((const uint8_t *)"abc", 3, digest);
    check_hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", digest, 32);
}

/** SHA3-512 of the empty message and of "abc". */
static void test_sha3_512(void)
{
    uint8_t digest[64];
    sha3_512((const uint8_t *)"", 0, digest);
    check_hex("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
              "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26", digest, 64);
    sha3_512((const uint8_t *)"abc", 3, digest);
    check_hex("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
              "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0", digest, 64);
}

/** A message longer than the rate (multi-block absorption): SHA3-256 of one million 'a'. */
static void test_sha3_256_million_a(void)
{
    static uint8_t message[1000000];
    uint8_t digest[32];
    memset(message, 'a', sizeof message);
    sha3_256(message, sizeof message, digest);
    check_hex("5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1", digest, 32);
}

/** SHAKE128 and SHAKE256 of the empty message. */
static void test_shake_empty(void)
{
    uint8_t out[64];
    shake_t ctx;

    shake128_init(&ctx);
    shake_squeeze(&ctx, out, 32);
    check_hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26", out, 32);

    shake256_init(&ctx);
    shake_squeeze(&ctx, out, 64);
    check_hex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
              "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be", out, 64);
}

/** Squeezing in pieces gives the same stream as squeezing at once, across a rate boundary. */
static void test_shake_squeeze_in_pieces(void)
{
    uint8_t message[300], at_once[400], in_pieces[400];
    shake_t ctx;
    fill_pattern(message, sizeof message, 9);

    shake128_init(&ctx);
    shake_absorb(&ctx, message, sizeof message);
    shake_squeeze(&ctx, at_once, sizeof at_once);

    shake128_init(&ctx);
    shake_absorb(&ctx, message, 100);                       /* absorbed in pieces too */
    shake_absorb(&ctx, message + 100, 200);
    size_t done = 0, piece = 1;
    while (done < sizeof in_pieces) {
        size_t n = piece > sizeof in_pieces - done ? sizeof in_pieces - done : piece;
        shake_squeeze(&ctx, in_pieces + done, n);
        done += n;
        piece = piece * 3 % 97 + 1;
    }
    CHECK_BYTES(in_pieces, at_once, sizeof at_once);

    /* Absorbing after squeezing has begun is ignored: the stream continues unchanged. */
    uint8_t more_at_once[8], more_in_pieces[8];
    shake_absorb(&ctx, message, 1);
    shake_squeeze(&ctx, more_in_pieces, sizeof more_in_pieces);
    shake128_init(&ctx);
    shake_absorb(&ctx, message, sizeof message);
    shake_squeeze(&ctx, at_once, sizeof at_once);
    shake_squeeze(&ctx, more_at_once, sizeof more_at_once);
    CHECK_BYTES(more_in_pieces, more_at_once, sizeof more_at_once);
}

/** The permutation applied to the all-zero state gives the published lane values. */
static void test_permutation_of_zero_state(void)
{
    uint64_t state[25] = {0};
    keccak_f1600(state);
    /* Lanes of Keccak-f[1600] applied to the zero state, from the Keccak team's
     * KeccakF-1600-IntermediateValues.txt ("state after permutation"). */
    CHECK(state[0] == UINT64_C(0xF1258F7940E1DDE7));
    CHECK(state[1] == UINT64_C(0x84D5CCF933C0478A));
    CHECK(state[2] == UINT64_C(0xD598261EA65AA9EE));
    CHECK(state[3] == UINT64_C(0xBD1547306F80494D));
    CHECK(state[24] == UINT64_C(0xEAF1FF7B5CECA249));
}

static const test_case_t tests[] = {
    TEST(test_sha3_256),
    TEST(test_sha3_512),
    TEST(test_sha3_256_million_a),
    TEST(test_shake_empty),
    TEST(test_shake_squeeze_in_pieces),
    TEST(test_permutation_of_zero_state),
};

TEST_MAIN(tests)
