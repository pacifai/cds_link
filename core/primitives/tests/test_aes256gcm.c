/*
 * test_aes256gcm.c -- unit tests for src/aes256gcm.c.
 *
 * External sources:
 *   - FIPS 197 appendix C.3 (the AES-256 example block)
 *   - the GCM specification's test cases 13 and 14 (all-zero key and nonce)
 *   - OpenSSL, through Python's `cryptography` package: vectors/aes256gcm_vectors.h,
 *     written by tests/gen_vectors_v10.py, covers empty, partial-block,
 *     whole-block and cell-sized (4,080-byte) messages with and without
 *     associated data
 */

#include "test_main.h"
#include "aes256gcm.h"
#include "vectors/aes256gcm_vectors.h"

/** FIPS 197 appendix C.3, and the round-key count. */
static void test_block_fips197(void)
{
    static const uint8_t expected[16] = { 0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
                                          0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89 };
    aes256gcm_key_t k;
    uint8_t out[16];
    aes256gcm_init(&k, AESV_BLOCK_KEY);
    aes256_encrypt_block(&k, AESV_BLOCK_PT, out);
    CHECK_BYTES(out, expected, 16);                   /* the standard's own value ... */
    CHECK_BYTES(out, AESV_BLOCK_CT, 16);              /* ... and OpenSSL's            */
    memcpy(out, AESV_BLOCK_PT, 16);
    aes256_encrypt_block(&k, out, out);               /* in place */
    CHECK_BYTES(out, expected, 16);
    CHECK_EQ(sizeof k.round_keys / sizeof k.round_keys[0], 60);
}

/** The GCM specification's test cases 13 (empty message) and 14 (one zero block) for a 256-bit key. */
static void test_gcm_specification_cases(void)
{
    static const uint8_t tag13[16] = { 0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9,
                                       0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b };
    static const uint8_t ct14[16]  = { 0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
                                       0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18 };
    static const uint8_t tag14[16] = { 0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
                                       0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19 };
    static const uint8_t zero[32] = {0};
    aes256gcm_key_t k;
    uint8_t ct[16], tag[16];
    aes256gcm_init(&k, zero);
    aes256gcm_seal(&k, zero, NULL, 0, NULL, 0, ct, tag);
    CHECK_BYTES(tag, tag13, 16);
    aes256gcm_seal(&k, zero, NULL, 0, zero, 16, ct, tag);
    CHECK_BYTES(ct, ct14, 16);
    CHECK_BYTES(tag, tag14, 16);
}

/** Every OpenSSL case: seal gives its ciphertext and tag, open gives the plaintext back, also in place. */
static void test_gcm_matches_openssl(void)
{
    static uint8_t ct[4096], pt[4096];
    for (int c = 0; c < AESV_GCM_CASES; c++) {
        aes256gcm_key_t k;
        uint8_t tag[16];
        unsigned n = AESV_GCM[c].pt_len;
        aes256gcm_init(&k, AESV_GCM[c].key);
        aes256gcm_seal(&k, AESV_GCM[c].nonce, AESV_GCM[c].aad, AESV_GCM[c].aad_len, AESV_GCM[c].pt, n, ct, tag);
        CHECK_BYTES(ct, AESV_GCM[c].sealed, n);
        CHECK_BYTES(tag, AESV_GCM[c].sealed + n, 16);
        CHECK(aes256gcm_open(&k, AESV_GCM[c].nonce, AESV_GCM[c].aad, AESV_GCM[c].aad_len, ct, n, tag, pt));
        CHECK_BYTES(pt, AESV_GCM[c].pt, n);
        memcpy(pt, AESV_GCM[c].pt, n);
        aes256gcm_seal(&k, AESV_GCM[c].nonce, AESV_GCM[c].aad, AESV_GCM[c].aad_len, pt, n, pt, tag);   /* in place */
        CHECK_BYTES(pt, AESV_GCM[c].sealed, n);
        CHECK(aes256gcm_open(&k, AESV_GCM[c].nonce, AESV_GCM[c].aad, AESV_GCM[c].aad_len, pt, n, tag, pt));
        CHECK_BYTES(pt, AESV_GCM[c].pt, n);
    }
}

/**
 * A change to any one bit of the ciphertext, the tag, the associated data or
 * the nonce is refused, and nothing is released: the output is all zeros.
 * Every 13th ciphertext byte and each tag byte's top bit; every bit under
 * `make longtest`.
 */
static void test_gcm_rejects_tampering(void)
{
    enum { N = 300, AAD = 12 };
    static const uint8_t zeros[N] = {0};
    aes256gcm_key_t k;
    uint8_t key[32], nonce[12], aad[AAD], pt[N], ct[N], out[N], tag[16];
    fill_pattern(key, 32, 1);
    fill_pattern(nonce, 12, 2);
    fill_pattern(aad, AAD, 3);
    fill_pattern(pt, N, 4);
    aes256gcm_init(&k, key);
    aes256gcm_seal(&k, nonce, aad, AAD, pt, N, ct, tag);
    unsigned accepted = 0, leaked = 0, trials = 0;
    for (unsigned i = 0; i < N; i += SHORT_OR_LONG(13, 1)) {
        for (unsigned bit = 0; bit < 8; bit += SHORT_OR_LONG(8, 1)) {
            ct[i] ^= (uint8_t)(1u << bit);
            memset(out, 0xEE, N);
            accepted += aes256gcm_open(&k, nonce, aad, AAD, ct, N, tag, out);
            leaked   += memcmp(out, zeros, N) != 0;
            ct[i] ^= (uint8_t)(1u << bit);
            trials++;
        }
    }
    for (unsigned i = 0; i < 16; i++) {
        for (unsigned bit = SHORT_OR_LONG(7, 0); bit < 8; bit++) {
            tag[i] ^= (uint8_t)(1u << bit);
            memset(out, 0xEE, N);
            accepted += aes256gcm_open(&k, nonce, aad, AAD, ct, N, tag, out);
            leaked   += memcmp(out, zeros, N) != 0;
            tag[i] ^= (uint8_t)(1u << bit);
            trials++;
        }
    }
    for (unsigned i = 0; i < AAD; i++) {
        aad[i] ^= 1;
        memset(out, 0xEE, N);
        accepted += aes256gcm_open(&k, nonce, aad, AAD, ct, N, tag, out);
        leaked   += memcmp(out, zeros, N) != 0;
        aad[i] ^= 1;
        nonce[i] ^= 1;
        memset(out, 0xEE, N);
        accepted += aes256gcm_open(&k, nonce, aad, AAD, ct, N, tag, out);
        leaked   += memcmp(out, zeros, N) != 0;
        nonce[i] ^= 1;
        trials += 2;
    }
    accepted += aes256gcm_open(&k, nonce, aad, AAD - 1, ct, N, tag, out);      /* a shorter aad      */
    accepted += aes256gcm_open(&k, nonce, aad, AAD, ct, N - 1, tag, out);      /* a truncated message */
    CHECK_EQ(accepted, 0);
    CHECK_EQ(leaked, 0);
    CHECK(trials > 60);
    CHECK(aes256gcm_open(&k, nonce, aad, AAD, ct, N, tag, out));               /* untouched, it still opens */
    CHECK_BYTES(out, pt, N);
}

/** Different keys and different nonces give unrelated ciphertexts and tags; the same inputs give the same output. */
static void test_gcm_key_and_nonce_separate(void)
{
    aes256gcm_key_t k1, k2;
    uint8_t key[32], nonce[12], pt[64], a[64], b[64], ta[16], tb[16];
    fill_pattern(key, 32, 9);
    fill_pattern(nonce, 12, 10);
    fill_pattern(pt, 64, 11);
    aes256gcm_init(&k1, key);
    key[31] ^= 1;
    aes256gcm_init(&k2, key);
    aes256gcm_seal(&k1, nonce, NULL, 0, pt, 64, a, ta);
    aes256gcm_seal(&k1, nonce, NULL, 0, pt, 64, b, tb);
    CHECK_BYTES(a, b, 64);
    CHECK_BYTES(ta, tb, 16);
    aes256gcm_seal(&k2, nonce, NULL, 0, pt, 64, b, tb);
    CHECK(memcmp(a, b, 64) != 0);
    CHECK(memcmp(ta, tb, 16) != 0);
    CHECK(!aes256gcm_open(&k2, nonce, NULL, 0, a, 64, ta, b));
    nonce[11] ^= 1;
    aes256gcm_seal(&k1, nonce, NULL, 0, pt, 64, b, tb);
    CHECK(memcmp(a, b, 64) != 0);
    CHECK(memcmp(ta, tb, 16) != 0);
}

/**
 * Associated data longer than AES256GCM_AAD_BYTES_MAX is refused: seal gives an all-zero
 * ciphertext and tag, open fails with the output zeroed.  The refusal comes before anything is
 * read, so the length can be claimed without the buffer (on a 64-bit target).  A message over
 * AES256GCM_MESSAGE_BYTES_MAX meets the same check, but its output buffer would be written.
 */
static void test_gcm_refuses_overlong_aad(void)
{
#if SIZE_MAX > AES256GCM_AAD_BYTES_MAX
    static const uint8_t zeros[32] = {0};
    aes256gcm_key_t k;
    uint8_t key[32], nonce[12], aad[16], pt[32], ct[32], out[32], tag[16];
    const size_t too_long = (size_t)AES256GCM_AAD_BYTES_MAX + 1;
    fill_pattern(key, 32, 12);
    fill_pattern(nonce, 12, 13);
    fill_pattern(aad, 16, 14);
    fill_pattern(pt, 32, 15);
    aes256gcm_init(&k, key);

    memset(ct, 0xEE, 32);
    memset(tag, 0xEE, 16);
    aes256gcm_seal(&k, nonce, aad, too_long, pt, 32, ct, tag);
    CHECK_BYTES(ct, zeros, 32);
    CHECK_BYTES(tag, zeros, 16);

    aes256gcm_seal(&k, nonce, aad, 16, pt, 32, ct, tag);
    memset(out, 0xEE, 32);
    CHECK(!aes256gcm_open(&k, nonce, aad, too_long, ct, 32, tag, out));
    CHECK_BYTES(out, zeros, 32);
    CHECK(aes256gcm_open(&k, nonce, aad, 16, ct, 32, tag, out));               /* the right length opens */
    CHECK_BYTES(out, pt, 32);
#endif
}

static const test_case_t tests[] = {
    TEST(test_block_fips197),
    TEST(test_gcm_specification_cases),
    TEST(test_gcm_matches_openssl),
    TEST(test_gcm_rejects_tampering),
    TEST(test_gcm_key_and_nonce_separate),
    TEST(test_gcm_refuses_overlong_aad),
};

TEST_MAIN(tests)
