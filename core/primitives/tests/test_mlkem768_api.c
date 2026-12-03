/*
 * test_mlkem768_api.c -- ML-KEM-768 through the public API of
 * libcdscrypto.a, so under whichever backend it was built with.
 *
 * test_mlkem768.c includes src/mlkem768.c to reach its static functions, so
 * it tests the in-house code whatever BACKEND is.  This program links the
 * archive instead: under the default backend it runs the vendored reference
 * behind third_party/shims.c, including the FIPS 203 §7.2 and §7.3 input
 * checks that the shims add because the reference omits them.
 *
 * External sources:
 *   - NIST ACVP-Server, gen-val/json-files/ML-KEM-keyGen-FIPS203 and
 *     ML-KEM-encapDecap-FIPS203, internalProjection.json, ML-KEM-768 groups
 *     (vectors/mlkem768_acvp.h records the commit and case ids)
 *   - the Python reference's ML-KEM (kyber-py), vectors/mlkem768_vectors.h
 */

#include "test_main.h"
#include "mlkem768.h"
#include "vectors/mlkem768_acvp.h"
#include "vectors/mlkem768_vectors.h"

static const uint8_t zeros[MLKEM768_CT_BYTES];

/**
 * Decodes a hex vector into `out`, checking that it has the expected length.
 *
 * @param hex     the text
 * @param out     receives the bytes
 * @param expect  the length the vector must have
 */
static void unhex(const char *hex, uint8_t *out, size_t expect)
{
    CHECK_EQ(hex_to_bytes(hex, out), expect);
}

/** KeyGen, Encaps and Decaps give the ACVP values, the modified-ciphertext case included. */
static void test_acvp(void)
{
    static const char *const keygen[ACVP_KEYGEN_CASES][4] = {
        { ACVP_KEYGEN_0_D, ACVP_KEYGEN_0_Z, ACVP_KEYGEN_0_EK, ACVP_KEYGEN_0_DK },
        { ACVP_KEYGEN_1_D, ACVP_KEYGEN_1_Z, ACVP_KEYGEN_1_EK, ACVP_KEYGEN_1_DK },
        { ACVP_KEYGEN_2_D, ACVP_KEYGEN_2_Z, ACVP_KEYGEN_2_EK, ACVP_KEYGEN_2_DK },
    };
    static const char *const encaps[ACVP_ENCAPS_CASES][4] = {
        { ACVP_ENCAPS_0_EK, ACVP_ENCAPS_0_M, ACVP_ENCAPS_0_C, ACVP_ENCAPS_0_K },
        { ACVP_ENCAPS_1_EK, ACVP_ENCAPS_1_M, ACVP_ENCAPS_1_C, ACVP_ENCAPS_1_K },
        { ACVP_ENCAPS_2_EK, ACVP_ENCAPS_2_M, ACVP_ENCAPS_2_C, ACVP_ENCAPS_2_K },
    };
    static const char *const decaps[ACVP_DECAPS_CASES][3] = {
        { ACVP_DECAPS_0_DK, ACVP_DECAPS_0_C, ACVP_DECAPS_0_K },
        { ACVP_DECAPS_1_DK, ACVP_DECAPS_1_C, ACVP_DECAPS_1_K },
        { ACVP_DECAPS_2_DK, ACVP_DECAPS_2_C, ACVP_DECAPS_2_K },   /* "modified ciphertext" */
    };
    uint8_t d[32], z[32], m[32], ek[1184], dk[2400], ct[1088], ss[32];
    uint8_t ek_expected[1184], dk_expected[2400], ct_expected[1088], ss_expected[32];
    for (int c = 0; c < ACVP_KEYGEN_CASES; c++) {
        unhex(keygen[c][0], d, 32);
        unhex(keygen[c][1], z, 32);
        unhex(keygen[c][2], ek_expected, 1184);
        unhex(keygen[c][3], dk_expected, 2400);
        CHECK(mlkem768_keygen(d, z, ek, dk));
        CHECK_BYTES(ek, ek_expected, 1184);
        CHECK_BYTES(dk, dk_expected, 2400);
    }
    for (int c = 0; c < ACVP_ENCAPS_CASES; c++) {
        unhex(encaps[c][0], ek, 1184);
        unhex(encaps[c][1], m, 32);
        unhex(encaps[c][2], ct_expected, 1088);
        unhex(encaps[c][3], ss_expected, 32);
        CHECK(mlkem768_encaps(ek, m, ct, ss));
        CHECK_BYTES(ct, ct_expected, 1088);
        CHECK_BYTES(ss, ss_expected, 32);
    }
    for (int c = 0; c < ACVP_DECAPS_CASES; c++) {
        unhex(decaps[c][0], dk, 2400);
        unhex(decaps[c][1], ct, 1088);
        unhex(decaps[c][2], ss_expected, 32);
        CHECK(mlkem768_decaps(dk, ct, ss));
        CHECK_BYTES(ss, ss_expected, 32);
    }
}

/** The ACVP key-check cases: an ek with a coefficient out of range and a dk with a modified hash are refused, outputs zeroed. */
static void test_key_checks_acvp(void)
{
    uint8_t ek[1184], dk[2400], ct[1088], ss[32], m[32];
    fill_pattern(m, sizeof m, 1);
    unhex(ACVP_EK_CHECK_BAD_EK, ek, 1184);
    memset(ct, 0xEE, sizeof ct);
    memset(ss, 0xEE, sizeof ss);
    CHECK(!mlkem768_encaps(ek, m, ct, ss));
    CHECK_BYTES(ct, zeros, sizeof ct);
    CHECK_BYTES(ss, zeros, sizeof ss);

    unhex(ACVP_DK_CHECK_BAD_DK, dk, 2400);
    memset(ct, 0, sizeof ct);
    memset(ss, 0xEE, sizeof ss);
    CHECK(!mlkem768_decaps(dk, ct, ss));
    CHECK_BYTES(ss, zeros, sizeof ss);
}

/** The Python reference's key pair, encapsulation, and decapsulation of a good and a damaged ciphertext. */
static void test_matches_python(void)
{
    uint8_t ek[1184], dk[2400], ct[1088], ss[32];
    CHECK(mlkem768_keygen(PYV_MLKEM_D, PYV_MLKEM_Z, ek, dk));
    CHECK_BYTES(ek, PYV_MLKEM_EK, 1184);
    CHECK_BYTES(dk, PYV_MLKEM_DK, 2400);
    CHECK(mlkem768_encaps(PYV_MLKEM_EK, PYV_MLKEM_M, ct, ss));
    CHECK_BYTES(ct, PYV_MLKEM_CT, 1088);
    CHECK_BYTES(ss, PYV_MLKEM_SS, 32);
    CHECK(mlkem768_decaps(PYV_MLKEM_DK, PYV_MLKEM_CT, ss));
    CHECK_BYTES(ss, PYV_MLKEM_SS, 32);
    CHECK(mlkem768_decaps(PYV_MLKEM_DK, PYV_MLKEM_CT_BAD, ss));   /* implicit rejection */
    CHECK_BYTES(ss, PYV_MLKEM_SS_BAD, 32);
}

/**
 * §7.2: an ek whose first or last coefficient is 3329 or 4095 is refused with the outputs
 * zeroed; 3328, the largest valid value, is accepted.  Coefficients are 12 bits, two to
 * every 3 bytes, little-endian: the first is byte 0 and the low nibble of byte 1, the last
 * (number 767) the high nibble of byte 1150 and byte 1151.
 */
static void test_encaps_rejects_unreduced_ek(void)
{
    static const unsigned values[] = { 3329, 4095, 3328 };
    uint8_t ek[1184], ct[1088], ss[32];
    for (size_t v = 0; v < sizeof values / sizeof values[0]; v++) {
        for (int last = 0; last <= 1; last++) {
            memcpy(ek, PYV_MLKEM_EK, sizeof ek);
            if (!last) {
                ek[0] = (uint8_t)(values[v] & 0xFF);
                ek[1] = (uint8_t)((ek[1] & 0xF0) | (values[v] >> 8));
            } else {
                ek[1150] = (uint8_t)((ek[1150] & 0x0F) | ((values[v] & 0x0F) << 4));
                ek[1151] = (uint8_t)(values[v] >> 4);
            }
            memset(ct, 0xEE, sizeof ct);
            memset(ss, 0xEE, sizeof ss);
            bool valid = values[v] < 3329;
            CHECK_MSG(mlkem768_encaps(ek, PYV_MLKEM_M, ct, ss) == valid,
                      "%s coefficient %u: want %s", last ? "last" : "first", values[v], valid ? "accepted" : "refused");
            if (!valid) {
                CHECK_BYTES(ct, zeros, sizeof ct);
                CHECK_BYTES(ss, zeros, sizeof ss);
            }
        }
    }
}

/** §7.3: a dk whose stored ek or hash is damaged is refused with ss zeroed; a damaged z is not checked. */
static void test_decaps_rejects_bad_hash(void)
{
    static const size_t damaged[] = { 1152, 2335, 2336, 2367 };   /* first and last byte of ek, of H(ek) */
    uint8_t dk[2400], ss[32], ss_honest[32];
    for (size_t i = 0; i < sizeof damaged / sizeof damaged[0]; i++) {
        memcpy(dk, PYV_MLKEM_DK, sizeof dk);
        dk[damaged[i]] ^= 1;
        memset(ss, 0xEE, sizeof ss);
        CHECK_MSG(!mlkem768_decaps(dk, PYV_MLKEM_CT, ss), "dk byte %zu damaged, yet accepted", damaged[i]);
        CHECK_BYTES(ss, zeros, sizeof ss);
    }

    CHECK(mlkem768_decaps(PYV_MLKEM_DK, PYV_MLKEM_CT_BAD, ss_honest));
    memcpy(dk, PYV_MLKEM_DK, sizeof dk);
    dk[2368] ^= 1;                                /* a byte of z: changes only the rejection secret */
    CHECK(mlkem768_decaps(dk, PYV_MLKEM_CT_BAD, ss));
    CHECK(memcmp(ss, ss_honest, 32) != 0);
    CHECK(mlkem768_decaps(dk, PYV_MLKEM_CT, ss));
    CHECK_BYTES(ss, PYV_MLKEM_SS, 32);
}

static const test_case_t tests[] = {
    TEST(test_acvp),
    TEST(test_key_checks_acvp),
    TEST(test_matches_python),
    TEST(test_encaps_rejects_unreduced_ek),
    TEST(test_decaps_rejects_bad_hash),
};

TEST_MAIN(tests)
