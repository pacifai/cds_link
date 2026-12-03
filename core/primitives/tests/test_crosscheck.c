/*
 * test_crosscheck.c -- this library's primitives (src/) against the
 * vendored third-party libraries (third_party/libprims.h), on many inputs
 * of many lengths.
 *
 * The other test programs check each module against fixed vectors; this
 * one checks that two independent implementations agree everywhere the
 * vectors do not reach: every message length across block boundaries,
 * streaming in odd-sized pieces, random keys and seeds.  It is always
 * built from src/ (never from the shims), whatever BACKEND the rest of the
 * suite uses.
 *
 * `make longtest` runs the same checks with longer inputs (MAX_LEN) and
 * more keys and seeds; see SHORT_OR_LONG in test_main.h.
 */

#include "test_main.h"
#include "chacha20.h"
#include "chacha20poly1305.h"
#include "hkdf_sha256.h"
#include "hmac_sha256.h"
#include "keccak.h"
#include "mlkem768.h"
#include "poly1305.h"
#include "sha256.h"
#include "x25519.h"
#include "libprims.h"

enum { MAX_LEN = SHORT_OR_LONG(300, 4096) };   /* longest input tested, in bytes; spans several SHA-256 and Keccak blocks */

/** Feeds `data` to a SHA-256 context in pieces of growing size. */
static void sha256_in_pieces(sha256_t *ctx, const uint8_t *data, size_t length, size_t first_piece)
{
    size_t piece = first_piece;
    while (length > 0) {
        size_t n = piece < length ? piece : length;
        sha256_update(ctx, data, n);
        data += n;
        length -= n;
        piece = piece * 2 + 1;
    }
}

/** SHA-256, one-shot and streamed, for every length up to MAX_LEN. */
static void test_sha256_agrees(void)
{
    uint8_t data[MAX_LEN], ours[32], theirs[32];
    fill_pattern(data, sizeof data, 1);
    for (size_t len = 0; len <= MAX_LEN; len++) {
        sha256(data, len, ours);
        lib_sha256(data, len, theirs);
        CHECK_BYTES(ours, theirs, 32);

        sha256_t ctx;
        sha256_init(&ctx);
        sha256_in_pieces(&ctx, data, len, len % 7);
        sha256_final(&ctx, ours);
        CHECK_BYTES(ours, theirs, 32);

        /* The library's streaming form, with the state in our fields. */
        uint32_t state[8];
        uint8_t  block[64];
        size_t   used;
        uint64_t total;
        lib_sha256_init(state, block, &used, &total);
        lib_sha256_update(state, block, &used, &total, data, len / 2);
        lib_sha256_update(state, block, &used, &total, data + len / 2, len - len / 2);
        lib_sha256_final(state, block, &used, &total, theirs);
        CHECK_BYTES(ours, theirs, 32);
    }
}

/** HMAC-SHA256 for key lengths across the block size and data lengths across blocks. */
static void test_hmac_agrees(void)
{
    uint8_t key[200], data[MAX_LEN], ours[32], theirs[32];
    fill_pattern(key, sizeof key, 2);
    fill_pattern(data, sizeof data, 3);
    static const size_t key_lens[] = { 0, 1, 20, 63, 64, 65, 100, 200 };
    for (size_t k = 0; k < sizeof key_lens / sizeof key_lens[0]; k++) {
        for (size_t len = 0; len <= MAX_LEN; len += 13) {
            hmac_sha256(key, key_lens[k], data, len, ours);
            lib_hmac_sha256(key, key_lens[k], data, len, theirs);
            CHECK_BYTES(ours, theirs, 32);

            hmac_sha256_t ctx;
            hmac_sha256_init(&ctx, key, key_lens[k]);
            hmac_sha256_update(&ctx, data, len / 3);
            hmac_sha256_update(&ctx, data + len / 3, len - len / 3);
            hmac_sha256_final(&ctx, ours);
            CHECK_BYTES(ours, theirs, 32);
        }
    }
}

/** HKDF-SHA256 for every output length this library allows, with and without salt and info (a salt past the block size included). */
static void test_hkdf_agrees(void)
{
    uint8_t salt[99], ikm[80], info[50], ours[32], theirs[32];
    fill_pattern(salt, sizeof salt, 4);
    fill_pattern(ikm, sizeof ikm, 5);
    fill_pattern(info, sizeof info, 6);
    for (size_t salt_len = 0; salt_len <= sizeof salt; salt_len += 33) {
        for (size_t info_len = 0; info_len <= sizeof info; info_len += 25) {
            for (size_t okm_len = 1; okm_len <= 32; okm_len++) {
                memset(ours, 0xAA, sizeof ours);
                memset(theirs, 0x55, sizeof theirs);
                CHECK(hkdf_sha256(salt, salt_len, ikm, sizeof ikm, info, info_len, ours, okm_len));
                CHECK(lib_hkdf_sha256(salt, salt_len, ikm, sizeof ikm, info, info_len, theirs, okm_len));
                CHECK_BYTES(ours, theirs, okm_len);
            }
        }
    }
}

/** ChaCha20 keystream blocks and XOR for many counters and lengths. */
static void test_chacha20_agrees(void)
{
    uint8_t key[32], nonce[12], in[MAX_LEN], ours[MAX_LEN], theirs[MAX_LEN];
    fill_pattern(key, sizeof key, 7);
    fill_pattern(nonce, sizeof nonce, 8);
    fill_pattern(in, sizeof in, 9);
    /*
     * Counters stay far enough below 2^32 that no message here crosses it:
     * RFC 8439 does not define what happens when the 32-bit block counter
     * overflows, and the two implementations differ there (ours wraps, Monocypher
     * carries into the nonce).  The protocol encrypts at most one packet per nonce.
     */
    static const uint32_t counters[] = { 0, 1, 7, 0xFFFFFFFFu - (MAX_LEN / 64 + 1) };   /* the last: as high as MAX_LEN allows */
    for (size_t c = 0; c < sizeof counters / sizeof counters[0]; c++) {
        chacha20_block(key, counters[c], nonce, ours);
        lib_chacha20_block(key, counters[c], nonce, theirs);
        CHECK_BYTES(ours, theirs, 64);
        for (size_t len = 0; len <= MAX_LEN; len += 17) {
            chacha20_xor(key, counters[c], nonce, in, ours, len);
            lib_chacha20_xor(key, counters[c], nonce, in, theirs, len);
            CHECK_BYTES(ours, theirs, len);
        }
    }
}

/** Poly1305 one-shot and streamed, for every length up to MAX_LEN, with several keys. */
static void test_poly1305_agrees(void)
{
    uint8_t key[32], data[MAX_LEN], ours[16], theirs[16];
    fill_pattern(data, sizeof data, 10);
    for (uint32_t seed = 11; seed < 11 + SHORT_OR_LONG(4, 16); seed++) {
        fill_pattern(key, sizeof key, seed);
        if (seed == 13) {
            memset(key, 0xFF, 16);         /* an unclamped r of all ones: the clamping must agree */
        }
        for (size_t len = 0; len <= MAX_LEN; len++) {
            poly1305(key, data, len, ours);
            lib_poly1305(key, data, len, theirs);
            CHECK_BYTES(ours, theirs, 16);

            poly1305_t ctx;
            poly1305_init(&ctx, key);
            poly1305_update(&ctx, data, len / 2);
            poly1305_update(&ctx, data + len / 2, len - len / 2);
            poly1305_final(&ctx, ours);
            CHECK_BYTES(ours, theirs, 16);

            uint64_t lib_ctx[(LIB_POLY1305_CTX_BYTES + 7) / 8];   /* room for the library's context, rounded up to whole words */
            lib_poly1305_init(lib_ctx, key);
            lib_poly1305_update(lib_ctx, data, len % 5);
            lib_poly1305_update(lib_ctx, data + len % 5, len - len % 5);
            lib_poly1305_final(lib_ctx, theirs);
            CHECK_BYTES(ours, theirs, 16);
        }
    }
}

/** The AEAD: equal ciphertext and tag; each opens the other's output; both reject the same tampering. */
static void test_aead_agrees(void)
{
    uint8_t key[32], nonce[12], aad[40], pt[MAX_LEN], ct1[MAX_LEN], ct2[MAX_LEN], tag1[16], tag2[16], back[MAX_LEN];
    fill_pattern(key, sizeof key, 20);
    fill_pattern(nonce, sizeof nonce, 21);
    fill_pattern(aad, sizeof aad, 22);
    fill_pattern(pt, sizeof pt, 23);
    for (size_t len = 0; len <= MAX_LEN; len += 11) {
        for (size_t aad_len = 0; aad_len <= sizeof aad; aad_len += 20) {
            chacha20poly1305_seal(key, nonce, aad, aad_len, pt, len, ct1, tag1);
            lib_chacha20poly1305_seal(key, nonce, aad, aad_len, pt, len, ct2, tag2);
            CHECK_BYTES(ct1, ct2, len);
            CHECK_BYTES(tag1, tag2, 16);

            CHECK(chacha20poly1305_open(key, nonce, aad, aad_len, ct2, len, tag2, back));
            CHECK_BYTES(back, pt, len);
            CHECK(lib_chacha20poly1305_open(key, nonce, aad, aad_len, ct1, len, tag1, back));
            CHECK_BYTES(back, pt, len);

            tag1[len % 16] ^= 1;
            CHECK(!chacha20poly1305_open(key, nonce, aad, aad_len, ct1, len, tag1, back));
            CHECK(!lib_chacha20poly1305_open(key, nonce, aad, aad_len, ct1, len, tag1, back));
        }
    }
}

/** X25519: shared secrets and public keys for many scalars and points, including unclamped and high-bit inputs. */
static void test_x25519_agrees(void)
{
    uint8_t scalar[32], point[32], ours[32], theirs[32];
    for (uint32_t seed = 30; seed < 30 + SHORT_OR_LONG(16, 30000); seed++) {
        fill_pattern(scalar, sizeof scalar, seed);
        fill_pattern(point, sizeof point, seed + 100);
        if (seed % 3 == 0) {
            point[31] |= 0x80;             /* the top bit must be ignored by both */
        }
        x25519(ours, scalar, point);
        lib_x25519(theirs, scalar, point);
        CHECK_BYTES(ours, theirs, 32);
        x25519_base(ours, scalar);
        lib_x25519_base(theirs, scalar);
        CHECK_BYTES(ours, theirs, 32);
    }
}

/** Keccak-f[1600] on random states; SHA3-256/512 for every length; SHAKE128/256 streamed and squeezed in pieces. */
static void test_keccak_agrees(void)
{
    uint64_t s1[25], s2[25];
    uint8_t  data[MAX_LEN], ours[64], theirs[64];
    fill_pattern((uint8_t *)s1, sizeof s1, 50);
    memcpy(s2, s1, sizeof s2);
    for (int round = 0; round < SHORT_OR_LONG(4, 10000); round++) {
        keccak_f1600(s1);
        lib_keccak_f1600(s2);
        CHECK_BYTES(s1, s2, sizeof s1);
    }

    fill_pattern(data, sizeof data, 51);
    for (size_t len = 0; len <= MAX_LEN; len++) {
        sha3_256(data, len, ours);
        lib_sha3_256(data, len, theirs);
        CHECK_BYTES(ours, theirs, 32);
        sha3_512(data, len, ours);
        lib_sha3_512(data, len, theirs);
        CHECK_BYTES(ours, theirs, 64);
    }

    uint8_t out1[400], out2[400];
    for (size_t len = 0; len <= MAX_LEN; len += 19) {
        for (int which = 0; which < 2; which++) {
            shake_t ctx;
            if (which == 0) {
                shake128_init(&ctx);
            } else {
                shake256_init(&ctx);
            }
            shake_absorb(&ctx, data, len / 3);
            shake_absorb(&ctx, data + len / 3, len - len / 3);
            shake_squeeze(&ctx, out1, 100);          /* across the rate boundary, in two pieces */
            shake_squeeze(&ctx, out1 + 100, 300);

            uint64_t lanes[25];
            unsigned position, rate = which == 0 ? SHAKE128_RATE_BYTES : SHAKE256_RATE_BYTES;
            lib_shake_init(lanes, &position);
            lib_shake_absorb(lanes, &position, rate, data, len);
            lib_shake_finalize(lanes, &position, rate);
            lib_shake_squeeze(lanes, &position, rate, out2, 250);
            lib_shake_squeeze(lanes, &position, rate, out2 + 250, 150);
            CHECK_BYTES(out1, out2, sizeof out1);
        }
    }
}

/** ML-KEM-768: identical keys, ciphertexts and secrets for many seeds; each side decapsulates the other's ciphertext; implicit rejection agrees. */
static void test_mlkem768_agrees(void)
{
    uint8_t d[32], z[32], m[32], ek1[1184], ek2[1184], dk1[2400], dk2[2400], ct1[1088], ct2[1088], ss1[32], ss2[32];
    for (uint32_t seed = 60; seed < 60 + SHORT_OR_LONG(12, 20000); seed++) {
        fill_pattern(d, 32, seed);
        fill_pattern(z, 32, seed + 100);
        fill_pattern(m, 32, seed + 200);
        CHECK(mlkem768_keygen(d, z, ek1, dk1));
        lib_mlkem768_keygen(d, z, ek2, dk2);
        CHECK_BYTES(ek1, ek2, 1184);
        CHECK_BYTES(dk1, dk2, 2400);

        CHECK(mlkem768_encaps(ek1, m, ct1, ss1));
        lib_mlkem768_encaps(ek2, m, ct2, ss2);
        CHECK_BYTES(ct1, ct2, 1088);
        CHECK_BYTES(ss1, ss2, 32);

        CHECK(mlkem768_decaps(dk1, ct2, ss1));     /* ours opens theirs ... */
        CHECK_BYTES(ss1, ss2, 32);
        lib_mlkem768_decaps(dk2, ct1, ss2);        /* ... and theirs opens ours */
        CHECK_BYTES(ss1, ss2, 32);

        ct1[seed % 1088] ^= 0x40;                  /* implicit rejection: both derive the same K_bar */
        CHECK(mlkem768_decaps(dk1, ct1, ss1));
        lib_mlkem768_decaps(dk2, ct1, ss2);
        CHECK_BYTES(ss1, ss2, 32);
    }
}

static const test_case_t tests[] = {
    TEST(test_sha256_agrees),
    TEST(test_hmac_agrees),
    TEST(test_hkdf_agrees),
    TEST(test_chacha20_agrees),
    TEST(test_poly1305_agrees),
    TEST(test_aead_agrees),
    TEST(test_x25519_agrees),
    TEST(test_keccak_agrees),
    TEST(test_mlkem768_agrees),
};

TEST_MAIN(tests)
