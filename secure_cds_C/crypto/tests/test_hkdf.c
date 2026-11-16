/*
 * test_hkdf.c -- unit tests for src/hmac_sha256.c (RFC 4231 test cases) and
 * src/hkdf_sha256.c (RFC 5869 test cases).
 */

#include "test_main.h"
#include "hkdf_sha256.h"
#include "hmac_sha256.h"

/* ------------------------------------------------------------------------ */
/* HMAC, RFC 4231 §4                                                        */
/* ------------------------------------------------------------------------ */

/**
 * Checks one HMAC test case.
 *
 * @param key           the key
 * @param key_len       its length
 * @param data          the message
 * @param data_len      its length
 * @param expected_hex  the RFC's HMAC-SHA-256 value
 */
static void check_hmac(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                       const char *expected_hex)
{
    uint8_t expected[32], mac[32];
    CHECK_EQ(hex_to_bytes(expected_hex, expected), 32);
    hmac_sha256(key, key_len, data, data_len, mac);
    CHECK_BYTES(mac, expected, 32);

    /* The same, one byte at a time. */
    hmac_sha256_t ctx;
    hmac_sha256_init(&ctx, key, key_len);
    for (size_t i = 0; i < data_len; i++) {
        hmac_sha256_update(&ctx, data + i, 1);
    }
    hmac_sha256_final(&ctx, mac);
    CHECK_BYTES(mac, expected, 32);
}

/** Test case 1: 20-byte key of 0x0b, "Hi There". */
static void test_hmac_case_1(void)
{
    uint8_t key[20];
    memset(key, 0x0b, sizeof key);
    check_hmac(key, sizeof key, (const uint8_t *)"Hi There", 8,
               "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
}

/** Test case 2: key shorter than the hash output. */
static void test_hmac_case_2(void)
{
    const char *data = "what do ya want for nothing?";
    check_hmac((const uint8_t *)"Jefe", 4, (const uint8_t *)data, strlen(data),
               "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
}

/** Test case 3: 20 bytes of 0xaa, 50 bytes of 0xdd. */
static void test_hmac_case_3(void)
{
    uint8_t key[20], data[50];
    memset(key, 0xaa, sizeof key);
    memset(data, 0xdd, sizeof data);
    check_hmac(key, sizeof key, data, sizeof data,
               "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
}

/** Test case 4: 25-byte key 01 02 ... 19, 50 bytes of 0xcd. */
static void test_hmac_case_4(void)
{
    uint8_t key[25], data[50];
    for (int i = 0; i < 25; i++) {
        key[i] = (uint8_t)(i + 1);
    }
    memset(data, 0xcd, sizeof data);
    check_hmac(key, sizeof key, data, sizeof data,
               "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
}

/** Test case 6: a 131-byte key, longer than the block, so it is hashed first. */
static void test_hmac_case_6(void)
{
    uint8_t key[131];
    const char *data = "Test Using Larger Than Block-Size Key - Hash Key First";
    memset(key, 0xaa, sizeof key);
    check_hmac(key, sizeof key, (const uint8_t *)data, strlen(data),
               "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

/** Test case 7: a 131-byte key and a message longer than a block. */
static void test_hmac_case_7(void)
{
    uint8_t key[131];
    const char *data = "This is a test using a larger than block-size key and a larger than "
                       "block-size data. The key needs to be hashed before being used by the "
                       "HMAC algorithm.";
    memset(key, 0xaa, sizeof key);
    check_hmac(key, sizeof key, (const uint8_t *)data, strlen(data),
               "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
}

/* ------------------------------------------------------------------------ */
/* HKDF, RFC 5869 Appendix A                                                */
/* ------------------------------------------------------------------------ */

/**
 * Checks the first `okm_len` bytes of an HKDF test case (the RFC's outputs
 * are 42 or 82 bytes; this library produces at most 32, the first block).
 *
 * @param salt      salt, or NULL
 * @param salt_len  its length
 * @param ikm       input keying material
 * @param ikm_len   its length
 * @param info      info
 * @param info_len  its length
 * @param okm_hex   the RFC's OKM, at least 32 bytes of it
 */
static void check_hkdf(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *info, size_t info_len, const char *okm_hex)
{
    uint8_t expected[64], okm[32];
    CHECK(hex_to_bytes(okm_hex, expected) >= 32);
    hkdf_sha256(salt, salt_len, ikm, ikm_len, info, info_len, okm, 32);
    CHECK_BYTES(okm, expected, 32);
    /* A shorter request is a prefix of the longer one (used for the 4-byte generation mask). */
    uint8_t four[4];
    hkdf_sha256(salt, salt_len, ikm, ikm_len, info, info_len, four, 4);
    CHECK_BYTES(four, expected, 4);
}

/** Test case 1: basic. */
static void test_hkdf_case_1(void)
{
    uint8_t ikm[22], salt[13], info[10];
    memset(ikm, 0x0b, sizeof ikm);
    for (int i = 0; i < 13; i++) {
        salt[i] = (uint8_t)i;
    }
    for (int i = 0; i < 10; i++) {
        info[i] = (uint8_t)(0xf0 + i);
    }
    check_hkdf(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info,
               "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
               "34007208d5b887185865");
}

/** Test case 2: longer inputs. */
static void test_hkdf_case_2(void)
{
    uint8_t ikm[80], salt[80], info[80];
    for (int i = 0; i < 80; i++) {
        ikm[i]  = (uint8_t)i;
        salt[i] = (uint8_t)(0x60 + i);
        info[i] = (uint8_t)(0xb0 + i);
    }
    check_hkdf(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info,
               "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
               "59045a99cae7ff1b");
}

/** Test case 3: zero-length salt and info. */
static void test_hkdf_case_3(void)
{
    uint8_t ikm[22];
    memset(ikm, 0x0b, sizeof ikm);
    check_hkdf(NULL, 0, ikm, sizeof ikm, NULL, 0,
               "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
               "9d201395faa4b61a96c8");
}

/** Requests beyond one block are refused and write nothing. */
static void test_hkdf_refuses_long_output(void)
{
    uint8_t ikm[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t okm[40];
    memset(okm, 0xEE, sizeof okm);
    hkdf_sha256(NULL, 0, ikm, sizeof ikm, NULL, 0, okm, 33);
    for (size_t i = 0; i < sizeof okm; i++) {
        CHECK_EQ(okm[i], 0xEE);
    }
    hkdf_sha256(NULL, 0, ikm, sizeof ikm, NULL, 0, okm, 0);
    CHECK_EQ(okm[0], 0xEE);
}

static const test_case_t tests[] = {
    TEST(test_hmac_case_1),
    TEST(test_hmac_case_2),
    TEST(test_hmac_case_3),
    TEST(test_hmac_case_4),
    TEST(test_hmac_case_6),
    TEST(test_hmac_case_7),
    TEST(test_hkdf_case_1),
    TEST(test_hkdf_case_2),
    TEST(test_hkdf_case_3),
    TEST(test_hkdf_refuses_long_output),
};

TEST_MAIN(tests)
