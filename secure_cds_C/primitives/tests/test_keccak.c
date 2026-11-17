/*
 * test_keccak.c -- unit tests for src/keccak.c against FIPS 202 known
 * answers (NIST's SHA-3 example files), the Keccak team's permutation
 * intermediate values, and the squeezing contract.
 *
 * External sources of the hard-coded values:
 *  - NIST, Example Values, SHA3-256_Msg0 / SHA3-512_Msg0 / SHAKE128_Msg0 /
 *    SHAKE256_Msg0 (empty message), SHA3-*_1600 and SHAKE*_Msg1600 (the
 *    1600-bit message 0xA3 x 200), and the FIPS 202 "abc" examples:
 *    https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
 *  - XKCP, KeccakF-1600-IntermediateValues.txt, "After iota" of round 23 for
 *    the all-zero input:
 *    https://github.com/XKCP/XKCP/blob/master/tests/TestVectors/KeccakF-1600-IntermediateValues.txt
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

/** NIST SHA3-256_1600 and SHA3-512_1600: the 200-byte message 0xA3 x 200, two blocks for both rates. */
static void test_sha3_1600_bit_message(void)
{
    uint8_t message[200], digest[64];
    memset(message, 0xa3, sizeof message);
    sha3_256(message, sizeof message, digest);
    check_hex("79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787", digest, 32);
    sha3_512(message, sizeof message, digest);
    check_hex("e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca8"
              "1b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00", digest, 64);
}

/**
 * NIST SHAKE128_Msg1600 and SHAKE256_Msg1600: the first 200 of the 512
 * output bytes, squeezed at once and in pieces; 200 bytes crosses both
 * rates (168 and 136), so a second permutation is needed to finish.
 */
static void test_shake_1600_bit_message(void)
{
    static const char *const shake128 =
        "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037"
        "cf232ef7164a6d1eb448c8908186ad852d3f85a5cf28da1ab6fe343817197846"
        "7f1c05d58c7ef38c284c41f6c2221a76f12ab1c04082660250802294fb871802"
        "13fdef5b0ecb7df50ca1f8555be14d32e10f6edcde892c09424b29f597afc270"
        "c904556bfcb47a7d40778d390923642b3cbd0579e60908d5a000c1d08b98ef93"
        "3f806445bf87f8b009ba9e94f7266122ed7ac24e5e266c42a82fa1bbefb7b8db"
        "0066e16a85e0493f";
    static const char *const shake256 =
        "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d"
        "2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b"
        "1048a7f64e1074cd629e85ad7566048efc4fb500b486a3309a8f26724c0ed628"
        "001a1099422468de726f1061d99eb9e93604d5aa7467d4b1bd6484582a384317"
        "d7f47d750b8f5499512bb85a226c4243556e696f6bd072c5aa2d9b69730244b5"
        "6853d16970ad817e213e470618178001c9fb56c54fefa5fee67d2da524bb3b0b"
        "61ef0e9114a92cdb";
    uint8_t message[200], expected[200], out[200];
    shake_t ctx;
    memset(message, 0xa3, sizeof message);

    CHECK_EQ(hex_to_bytes(shake128, expected), 200);
    shake128_init(&ctx);
    shake_absorb(&ctx, message, sizeof message);
    shake_squeeze(&ctx, out, 200);
    CHECK_BYTES(out, expected, 200);
    shake128_init(&ctx);
    shake_absorb(&ctx, message, 150);
    shake_absorb(&ctx, message + 150, 50);
    shake_squeeze(&ctx, out, 167);
    shake_squeeze(&ctx, out + 167, 33);
    CHECK_BYTES(out, expected, 200);

    CHECK_EQ(hex_to_bytes(shake256, expected), 200);
    shake256_init(&ctx);
    shake_absorb(&ctx, message, sizeof message);
    shake_squeeze(&ctx, out, 200);
    CHECK_BYTES(out, expected, 200);
    shake256_init(&ctx);
    shake_absorb(&ctx, message, sizeof message);
    shake_squeeze(&ctx, out, 135);
    shake_squeeze(&ctx, out + 135, 65);
    CHECK_BYTES(out, expected, 200);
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

/** All 25 lanes after one permutation of the zero state (XKCP intermediate values, round 23 "After iota"). */
static void test_permutation_of_zero_state_all_lanes(void)
{
    static const uint64_t expected[25] = {
        UINT64_C(0xF1258F7940E1DDE7), UINT64_C(0x84D5CCF933C0478A), UINT64_C(0xD598261EA65AA9EE),
        UINT64_C(0xBD1547306F80494D), UINT64_C(0x8B284E056253D057),
        UINT64_C(0xFF97A42D7F8E6FD4), UINT64_C(0x90FEE5A0A44647C4), UINT64_C(0x8C5BDA0CD6192E76),
        UINT64_C(0xAD30A6F71B19059C), UINT64_C(0x30935AB7D08FFC64),
        UINT64_C(0xEB5AA93F2317D635), UINT64_C(0xA9A6E6260D712103), UINT64_C(0x81A57C16DBCF555F),
        UINT64_C(0x43B831CD0347C826), UINT64_C(0x01F22F1A11A5569F),
        UINT64_C(0x05E5635A21D9AE61), UINT64_C(0x64BEFEF28CC970F2), UINT64_C(0x613670957BC46611),
        UINT64_C(0xB87C5A554FD00ECB), UINT64_C(0x8C3EE88A1CCF32C8),
        UINT64_C(0x940C7922AE3A2614), UINT64_C(0x1841F924A2C509E4), UINT64_C(0x16F53526E70465C2),
        UINT64_C(0x75F644E97F30A13B), UINT64_C(0xEAF1FF7B5CECA249),
    };
    uint64_t state[25] = {0};
    keccak_f1600(state);
    for (int i = 0; i < 25; i++) {
        CHECK(state[i] == expected[i]);
    }
    /* The same state as the file's 200 "State after permutation" bytes: lane 0 is E7 DD E1 40 79 8F 25 F1, little-endian. */
    CHECK_EQ((uint8_t)(state[0] & 0xff), 0xE7);
    CHECK_EQ((uint8_t)(state[0] >> 56), 0xF1);
}

static const test_case_t tests[] = {
    TEST(test_sha3_256),
    TEST(test_sha3_512),
    TEST(test_sha3_256_million_a),
    TEST(test_sha3_1600_bit_message),
    TEST(test_shake_empty),
    TEST(test_shake_1600_bit_message),
    TEST(test_shake_squeeze_in_pieces),
    TEST(test_permutation_of_zero_state),
    TEST(test_permutation_of_zero_state_all_lanes),
};

TEST_MAIN(tests)
