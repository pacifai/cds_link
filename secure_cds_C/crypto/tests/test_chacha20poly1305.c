/*
 * test_chacha20poly1305.c -- unit tests for src/chacha20.c, src/poly1305.c
 * and src/chacha20poly1305.c against the RFC 8439 vectors, tampering, and a
 * packet sealed by the Python reference.
 */

#include "test_main.h"
#include "chacha20.h"
#include "chacha20poly1305.h"
#include "poly1305.h"
#include "vectors/aead_vectors.h"

/* The 114-byte message used throughout RFC 8439 §2. */
static const char SUNSCREEN[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
    "for the future, sunscreen would be it.";

/* ------------------------------------------------------------------------ */
/* ChaCha20                                                                 */
/* ------------------------------------------------------------------------ */

/** RFC 8439 §2.3.2: the block function on the given key, nonce and counter 1. */
static void test_chacha20_block_vector(void)
{
    uint8_t key[32], nonce[12], expected[64], block[64];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    hex_to_bytes("000000090000004a00000000", nonce);
    hex_to_bytes("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                 "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", expected);
    chacha20_block(key, 1, nonce, block);
    CHECK_BYTES(block, expected, 64);
}

/** RFC 8439 §2.4.2: encrypting the sunscreen message. */
static void test_chacha20_encrypt_vector(void)
{
    uint8_t key[32], nonce[12], expected[114], out[114];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    hex_to_bytes("000000000000004a00000000", nonce);
    CHECK_EQ(hex_to_bytes(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d", expected), 114);
    chacha20_xor(key, 1, nonce, (const uint8_t *)SUNSCREEN, out, 114);
    CHECK_BYTES(out, expected, 114);
    /* Decrypting is the same operation. */
    chacha20_xor(key, 1, nonce, out, out, 114);
    CHECK_BYTES(out, SUNSCREEN, 114);
}

/* ------------------------------------------------------------------------ */
/* Poly1305                                                                 */
/* ------------------------------------------------------------------------ */

/** RFC 8439 §2.5.2: the tag of "Cryptographic Forum Research Group". */
static void test_poly1305_vector(void)
{
    uint8_t key[32], expected[16], tag[16];
    const char *msg = "Cryptographic Forum Research Group";
    hex_to_bytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key);
    hex_to_bytes("a8061dc1305136c6c22b8baf0c0127a9", expected);
    poly1305(key, (const uint8_t *)msg, strlen(msg), tag);
    CHECK_BYTES(tag, expected, 16);

    /* Streamed in pieces that straddle the 16-byte blocks. */
    poly1305_t ctx;
    poly1305_init(&ctx, key);
    poly1305_update(&ctx, (const uint8_t *)msg, 5);
    poly1305_update(&ctx, (const uint8_t *)msg + 5, 20);
    poly1305_update(&ctx, (const uint8_t *)msg + 25, strlen(msg) - 25);
    poly1305_final(&ctx, tag);
    CHECK_BYTES(tag, expected, 16);
}

/** RFC 8439 §2.6.2: the one-time key is ChaCha20 block 0 under the key and nonce. */
static void test_poly1305_key_generation_vector(void)
{
    uint8_t key[32], nonce[12], expected[32], block[64];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)(0x80 + i);
    }
    hex_to_bytes("000000000001020304050607", nonce);
    hex_to_bytes("8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646", expected);
    chacha20_block(key, 0, nonce, block);
    CHECK_BYTES(block, expected, 32);
}

/**
 * The final reduction wraps past 2^130 - 5.  With r = 2, s = 0 and one
 * block of 0xff: h = (2^128 - 1 + 2^128) * 2 = 2^130 - 2 = 3 (mod p), so
 * the tag is 3.  A reduction that forgot the "- 5" would give 2^130 - 2.
 */
static void test_poly1305_wraparound(void)
{
    uint8_t key[32] = {0}, msg[16], tag[16], expected[16];
    key[0] = 2;                 /* r = 2 (the clamp leaves it), s = 0 */
    memset(msg, 0xff, sizeof msg);
    poly1305(key, msg, sizeof msg, tag);
    hex_to_bytes("03000000000000000000000000000000", expected);
    CHECK_BYTES(tag, expected, 16);
}

/* ------------------------------------------------------------------------ */
/* AEAD                                                                     */
/* ------------------------------------------------------------------------ */

/** RFC 8439 §2.8.2: sealing the sunscreen message. */
static void test_aead_seal_vector(void)
{
    uint8_t key[32], nonce[12], aad[12], expected_ct[114], expected_tag[16], ct[114], tag[16];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)(0x80 + i);
    }
    hex_to_bytes("070000004041424344454647", nonce);
    hex_to_bytes("50515253c0c1c2c3c4c5c6c7", aad);
    CHECK_EQ(hex_to_bytes(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116", expected_ct), 114);
    hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691", expected_tag);

    chacha20poly1305_seal(key, nonce, aad, sizeof aad, (const uint8_t *)SUNSCREEN, 114, ct, tag);
    CHECK_BYTES(ct, expected_ct, 114);
    CHECK_BYTES(tag, expected_tag, 16);

    /* And it opens again. */
    uint8_t pt[114];
    CHECK(chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, 114, tag, pt));
    CHECK_BYTES(pt, SUNSCREEN, 114);
}

/** Any change to ciphertext, tag or associated data is rejected and the output zeroed. */
static void test_aead_rejects_tampering(void)
{
    uint8_t key[32], nonce[12], aad[33], pt[100], ct[100], tag[16], out[100];
    fill_pattern(key, sizeof key, 1);
    fill_pattern(nonce, sizeof nonce, 2);
    fill_pattern(aad, sizeof aad, 3);
    fill_pattern(pt, sizeof pt, 4);
    chacha20poly1305_seal(key, nonce, aad, sizeof aad, pt, sizeof pt, ct, tag);

    for (size_t i = 0; i < sizeof ct; i += 13) {        /* a flipped ciphertext bit */
        ct[i] ^= 0x01;
        memset(out, 0xEE, sizeof out);
        CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, out));
        CHECK_EQ(out[0], 0);
        CHECK_EQ(out[sizeof out - 1], 0);
        ct[i] ^= 0x01;
    }
    for (size_t i = 0; i < sizeof tag; i++) {           /* every tag bit, one at a time (first bit of each byte) */
        tag[i] ^= 0x80;
        CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, out));
        tag[i] ^= 0x80;
    }
    aad[7] ^= 0x10;                                     /* associated data altered */
    CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, out));
    aad[7] ^= 0x10;
    nonce[0] ^= 0x01;                                   /* wrong nonce */
    CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, out));
    nonce[0] ^= 0x01;
    key[31] ^= 0x01;                                    /* wrong key */
    CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, out));
    key[31] ^= 0x01;

    CHECK(chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, out));   /* untouched: opens */
    CHECK_BYTES(out, pt, sizeof pt);
}

/** Empty plaintext, empty aad, and in-place operation all work. */
static void test_aead_edge_cases(void)
{
    uint8_t key[32], nonce[12], tag[16], buf[70], copy[70];
    fill_pattern(key, sizeof key, 5);
    fill_pattern(nonce, sizeof nonce, 6);

    chacha20poly1305_seal(key, nonce, NULL, 0, NULL, 0, NULL, tag);
    CHECK(chacha20poly1305_open(key, nonce, NULL, 0, NULL, 0, tag, NULL));
    tag[3] ^= 1;
    CHECK(!chacha20poly1305_open(key, nonce, NULL, 0, NULL, 0, tag, NULL));

    /* In place: ciphertext overwrites plaintext, then plaintext overwrites ciphertext. */
    fill_pattern(buf, sizeof buf, 7);
    memcpy(copy, buf, sizeof buf);
    chacha20poly1305_seal(key, nonce, copy, 10, buf, sizeof buf, buf, tag);
    CHECK(memcmp(buf, copy, sizeof buf) != 0);
    CHECK(chacha20poly1305_open(key, nonce, copy, 10, buf, sizeof buf, tag, buf));
    CHECK_BYTES(buf, copy, sizeof buf);
}

/** A packet sealed by the Python reference (ChaCha20Poly1305 from `cryptography`) opens here and re-seals identically. */
static void test_python_sealed_packet(void)
{
    uint8_t pt[sizeof PYV_AEAD_PLAINTEXT], ct[sizeof PYV_AEAD_CIPHERTEXT], tag[16];

    CHECK(chacha20poly1305_open(PYV_AEAD_KEY, PYV_AEAD_NONCE, PYV_AEAD_AAD, sizeof PYV_AEAD_AAD,
                                PYV_AEAD_CIPHERTEXT, sizeof PYV_AEAD_CIPHERTEXT, PYV_AEAD_TAG, pt));
    CHECK_BYTES(pt, PYV_AEAD_PLAINTEXT, sizeof pt);

    chacha20poly1305_seal(PYV_AEAD_KEY, PYV_AEAD_NONCE, PYV_AEAD_AAD, sizeof PYV_AEAD_AAD,
                          PYV_AEAD_PLAINTEXT, sizeof PYV_AEAD_PLAINTEXT, ct, tag);
    CHECK_BYTES(ct, PYV_AEAD_CIPHERTEXT, sizeof ct);
    CHECK_BYTES(tag, PYV_AEAD_TAG, 16);

    /* The associated data is the 29-byte header followed by the true generation. */
    CHECK_EQ(sizeof PYV_AEAD_AAD, 29 + 4);
    CHECK_BYTES(PYV_AEAD_AAD, PYV_AEAD_HEADER, 29);
    CHECK_EQ(PYV_AEAD_HEADER[0], 7);                   /* VERSION */
}

static const test_case_t tests[] = {
    TEST(test_chacha20_block_vector),
    TEST(test_chacha20_encrypt_vector),
    TEST(test_poly1305_vector),
    TEST(test_poly1305_key_generation_vector),
    TEST(test_poly1305_wraparound),
    TEST(test_aead_seal_vector),
    TEST(test_aead_rejects_tampering),
    TEST(test_aead_edge_cases),
    TEST(test_python_sealed_packet),
};

TEST_MAIN(tests)
