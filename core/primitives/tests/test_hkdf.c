/*
 * test_hkdf.c -- unit tests for src/hmac_sha256.c (RFC 4231 test cases) and
 * src/hkdf_sha256.c (RFC 5869 test cases and Wycheproof vectors).
 *
 * External sources of the hard-coded values:
 *  - RFC 4231 §4, HMAC-SHA-256 test cases 1-7: https://www.rfc-editor.org/rfc/rfc4231#section-4
 *  - RFC 5869 Appendix A, test cases 1-3 (SHA-256): https://www.rfc-editor.org/rfc/rfc5869#appendix-A
 *  - Wycheproof (C2SP) hkdf_sha256_test.json, tcId 4, 7, 10, 13:
 *    https://github.com/C2SP/wycheproof/blob/master/testvectors_v1/hkdf_sha256_test.json
 *  - Python's hashlib and hmac, for the inputs over 2 GiB under `make longtest`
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

/** Test case 5: 20-byte key of 0x0c, "Test With Truncation"; the RFC gives the first 128 bits. */
static void test_hmac_case_5_truncated(void)
{
    uint8_t key[20], expected[16], mac[32];
    const char *data = "Test With Truncation";
    memset(key, 0x0c, sizeof key);
    CHECK_EQ(hex_to_bytes("a3b6167473100ee06e0c796c2955552b", expected), 16);
    hmac_sha256(key, sizeof key, (const uint8_t *)data, strlen(data), mac);
    CHECK_BYTES(mac, expected, 16);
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
    CHECK(hkdf_sha256(salt, salt_len, ikm, ikm_len, info, info_len, okm, 32));
    CHECK_BYTES(okm, expected, 32);
    /* A shorter request is a prefix of the longer one. */
    uint8_t four[4];
    CHECK(hkdf_sha256(salt, salt_len, ikm, ikm_len, info, info_len, four, 4));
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

/* ------------------------------------------------------------------------ */
/* HKDF, Wycheproof                                                         */
/* ------------------------------------------------------------------------ */

/**
 * Wycheproof hkdf_sha256_test.json, the 20-byte cases with every combination
 * of empty and non-empty salt and info.  Unlike the RFC cases these fit in
 * one block, so the whole OKM is compared.
 */
static void test_hkdf_wycheproof(void)
{
    static const struct { int tc; const char *ikm, *salt, *info, *okm; } cases[] = {
        {  4, "24aeff2645e3e0f5494a9a102778c43a", "", "",
              "d4cca5e416c3d9eb58bd562e922691daff76aa4d" },
        {  7, "06eb26f8ccf28580c8f28d5b4dc47a49", "", "d5f081e81e8cf9ded199f3ae43c80a2dfe3d9cf2",
              "ae538577a14df1ab170ec01a9ceceabcebdd584f" },
        { 10, "c27718560fae2515acb17a874991d357", "4487f538b65c9058625057b4bbdd93e7", "",
              "19eb8ba1cc7e10498d8c3b3256f66d6ee6b2296f" },
        { 13, "c360e16084cfd13cb44b0dc02d8665de", "685ac7df93701d6c78babd847861bb3c",
              "e0ddfaaaa7afb53f59a007a205c7149b5b5a72be",
              "506669208fcfd6d27336099b6551c683f4f2eba2" },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t ikm[16], salt[16], info[20], expected[20], okm[20];
        size_t  ikm_len = hex_to_bytes(cases[i].ikm, ikm);
        size_t  salt_len = hex_to_bytes(cases[i].salt, salt);
        size_t  info_len = hex_to_bytes(cases[i].info, info);
        CHECK_EQ(hex_to_bytes(cases[i].okm, expected), 20);
        CHECK(hkdf_sha256(salt_len ? salt : NULL, salt_len, ikm, ikm_len, info_len ? info : NULL, info_len, okm, 20));
        CHECK_BYTES(okm, expected, 20);
    }
}

#if LONG_TEST
/**
 * Inputs longer than the int and unsigned lengths of RFC 6234's code, which the default
 * backend hands them to in pieces: HMAC over 2^32 + 3 zero bytes in one call (the key of
 * RFC 4231 case 1, 0x0b x 20), and HKDF with a salt and an info of 2^31 zero bytes each (the
 * ikm of RFC 5869 case 1, 0x0b x 22).  The inputs are zeros from calloc, which most systems
 * map lazily; a part is skipped where its input cannot be allocated, or for 2^32 + 3 bytes
 * where size_t has 32 bits.  About 15 seconds in all.
 */
static void test_inputs_over_2_gib(void)
{
    uint8_t key[22], expected[32], out[32];
    memset(key, 0x0b, sizeof key);
#if SIZE_MAX > UINT32_MAX
    const size_t length = ((size_t)1 << 32) + 3;
    uint8_t     *zeros  = calloc(length, 1);
    if (zeros == NULL) {
        printf("    (HMAC skipped: %zu bytes could not be allocated)\n", length);
    } else {
        hmac_sha256(key, 20, zeros, length, out);
        CHECK_EQ(hex_to_bytes("f8f5590f9c366b8d1ca7aade83cd78c2d0656b4437ebe702cd627f11d82d0ed0", expected), 32);
        CHECK_BYTES(out, expected, 32);
        free(zeros);
    }
#endif
    const size_t half      = (size_t)1 << 31;
    uint8_t     *salt_info = calloc(half, 1);         /* the salt and the info: the same zeros */
    if (salt_info == NULL) {
        printf("    (HKDF skipped: %zu bytes could not be allocated)\n", half);
        return;
    }
    memset(out, 0xEE, sizeof out);
    CHECK(hkdf_sha256(salt_info, half, key, 22, salt_info, half, out, 32));
    CHECK_EQ(hex_to_bytes("5878928d3555a36889381ebfead79d1a2816dee97263132714a6bfd67f626ac8", expected), 32);
    CHECK_BYTES(out, expected, 32);
    free(salt_info);
}
#endif

/** Requests beyond one block are refused: false, and the requested bytes zeroed rather than left as they were. */
static void test_hkdf_refuses_long_output(void)
{
    uint8_t ikm[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t okm[40];
    memset(okm, 0xEE, sizeof okm);
    CHECK(!hkdf_sha256(NULL, 0, ikm, sizeof ikm, NULL, 0, okm, 33));
    for (size_t i = 0; i < 33; i++) {
        CHECK_MSG(okm[i] == 0, "okm[%zu] = 0x%02x after a refused request (want 0)", i, okm[i]);
    }
    CHECK_EQ(okm[33], 0xEE);                                     /* nothing past the request */
    memset(okm, 0xEE, sizeof okm);
    CHECK(!hkdf_sha256(NULL, 0, ikm, sizeof ikm, NULL, 0, okm, 0));
    CHECK_EQ(okm[0], 0xEE);
    CHECK(hkdf_sha256(NULL, 0, ikm, sizeof ikm, NULL, 0, okm, 32));
}

static const test_case_t tests[] = {
    TEST(test_hmac_case_1),
    TEST(test_hmac_case_2),
    TEST(test_hmac_case_3),
    TEST(test_hmac_case_4),
    TEST(test_hmac_case_5_truncated),
    TEST(test_hmac_case_6),
    TEST(test_hmac_case_7),
    TEST(test_hkdf_case_1),
    TEST(test_hkdf_case_2),
    TEST(test_hkdf_case_3),
    TEST(test_hkdf_wycheproof),
    TEST(test_hkdf_refuses_long_output),
#if LONG_TEST
    TEST(test_inputs_over_2_gib),
#endif
};

TEST_MAIN(tests)
