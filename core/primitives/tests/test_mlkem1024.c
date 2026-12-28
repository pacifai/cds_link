/*
 * test_mlkem1024.c -- unit tests for src/mlkem1024.c, the file gen_mlkem1024.py
 * writes from src/mlkem768.c.
 *
 * The 768 source is tested function by function in test_mlkem768.c, and the
 * algorithm is the same.  What changes for ML-KEM-1024 is the module rank and
 * the two compression widths (FIPS 203 Table 2: k = 4, du = 11, dv = 5), so
 * this file tests what those touch, then the whole scheme against three
 * sources that share no code with it:
 *
 *   - NIST ACVP-Server, ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203,
 *     the ML-KEM-1024 groups: every keyGen, decapsulation and key-check case
 *     (vectors/mlkem1024_acvp.h records the commit)
 *   - kyber-py's seeded internal forms (vectors/mlkem1024_vectors.h)
 *   - the vendored pq-crystals reference built with KYBER_K = 4, over many seeds
 *
 * This file includes the module's source so that its static functions can be
 * tested directly; the Makefile links it with keccak, sha256 and the vendored
 * reference only.
 */

#include "test_main.h"
#include "../src/mlkem1024.c"
#include "sha256.h"
#include "vectors/mlkem1024_acvp.h"
#include "vectors/mlkem1024_vectors.h"

/* The vendored reference, built with -DKYBER_K=4 (third_party/kyber/kem.h). */
int pqcrystals_kyber1024_ref_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
int pqcrystals_kyber1024_ref_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
int pqcrystals_kyber1024_ref_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

enum { EK = MLKEM1024_EK_BYTES, DK = MLKEM1024_DK_BYTES, CT = MLKEM1024_CT_BYTES };

static void unhex(const char *hex, uint8_t *out, size_t expect)
{
    CHECK_EQ(strlen(hex), 2 * expect);
    CHECK_EQ(hex_to_bytes(hex, out), expect);
}

/* ------------------------------------------------------------------------ */
/* What the three changed parameters touch                                  */
/* ------------------------------------------------------------------------ */

/** The parameter set is FIPS 203 Table 2's, and the sizes follow from it. */
static void test_parameters(void)
{
    CHECK_EQ(K, 4);
    CHECK_EQ(ETA, 2);
    CHECK_EQ(DU, 11);
    CHECK_EQ(DV, 5);
    CHECK_EQ(MLKEM1024_EK_BYTES, 1568);
    CHECK_EQ(MLKEM1024_DK_BYTES, 3168);
    CHECK_EQ(MLKEM1024_CT_BYTES, 1568);
    CHECK_EQ(U_BYTES, 1408);
    CHECK_EQ(V_BYTES, 160);
}

/**
 * For d = 1, 5, 11: compress equals round(2^d x / q) mod 2^d for every x (the
 * multiply-and-shift that replaces the division was argued for d <= 10 in the
 * 768 source, so d = 11 is checked here value by value); the FIPS 203 §4.2.1
 * bound on Decompress(Compress(x)) holds; and Compress(Decompress(y)) = y.
 */
static void test_compress_decompress(void)
{
    static const unsigned ds[] = { 1, 5, 11 };
    for (size_t t = 0; t < sizeof ds / sizeof ds[0]; t++) {
        unsigned d     = ds[t];
        uint32_t mask  = (1u << d) - 1;
        uint32_t bound = (Q + (1u << d)) >> (d + 1);
        unsigned mismatches = 0, out_of_bound = 0;
        for (uint32_t x = 0; x < Q; x++) {
            uint32_t expected = ((2 * (x << d) + Q) / (2 * Q)) & mask;
            uint16_t y        = compress((uint16_t)x, d);
            mismatches += y != expected;
            uint32_t back = decompress(y, d);
            uint32_t diff = (back + Q - x) % Q;
            if (diff > Q / 2) {
                diff = Q - diff;
            }
            out_of_bound += diff > bound;
        }
        CHECK_EQ(mismatches, 0);
        CHECK_EQ(out_of_bound, 0);
        for (uint32_t y = 0; y <= mask; y++) {
            CHECK_EQ(compress(decompress((uint16_t)y, d), d), y);
            CHECK(decompress((uint16_t)y, d) < Q);
        }
    }
}

/** byte_encode and byte_decode are inverses for d = 5, 11 and 12, and fill exactly 32 d bytes. */
static void test_byte_encode_decode(void)
{
    static const unsigned ds[] = { 5, 11, 12 };
    for (size_t t = 0; t < sizeof ds / sizeof ds[0]; t++) {
        unsigned d = ds[t];
        poly     f, g;
        uint8_t  raw[2 * N], bytes[32 * 12 + 1];
        fill_pattern(raw, sizeof raw, 7 + d);
        for (unsigned i = 0; i < N; i++) {
            f[i] = (uint16_t)(((raw[2 * i] << 8) | raw[2 * i + 1]) & ((1u << d) - 1));
        }
        bytes[32 * d] = 0xA5;                                   /* a guard byte just past the output */
        byte_encode(bytes, f, d);
        CHECK_EQ(bytes[32 * d], 0xA5);
        byte_decode(g, bytes, d);
        CHECK_BYTES((const uint8_t *)f, (const uint8_t *)g, sizeof f);
    }
}

/* ------------------------------------------------------------------------ */
/* NIST ACVP vectors                                                        */
/* ------------------------------------------------------------------------ */

/** ML-KEM.KeyGen_internal(d, z) gives NIST's ek and dk, compared by SHA-256, for all 25 cases. */
static void test_keygen_acvp(void)
{
    for (int c = 0; c < ACVP1024_KEYGEN_CASES; c++) {
        uint8_t d[32], z[32], ek[EK], dk[DK], digest[32], expected[32];
        unhex(ACVP1024_KEYGEN[c].d, d, 32);
        unhex(ACVP1024_KEYGEN[c].z, z, 32);
        CHECK(mlkem1024_keygen(d, z, ek, dk));
        sha256(ek, EK, digest);
        unhex(ACVP1024_KEYGEN[c].ek_sha256, expected, 32);
        CHECK_BYTES(digest, expected, 32);
        sha256(dk, DK, digest);
        unhex(ACVP1024_KEYGEN[c].dk_sha256, expected, 32);
        CHECK_BYTES(digest, expected, 32);
    }
}

/** ML-KEM.Encaps_internal(ek, m) gives NIST's ciphertext and secret. */
static void test_encaps_acvp(void)
{
    for (int c = 0; c < ACVP1024_ENCAPS_CASES; c++) {
        uint8_t ek[EK], m[32], ct[CT], ss[32], ct_expected[CT], ss_expected[32];
        unhex(ACVP1024_ENCAPS[c][0], ek, EK);
        unhex(ACVP1024_ENCAPS[c][1], m, 32);
        unhex(ACVP1024_ENCAPS[c][2], ct_expected, CT);
        unhex(ACVP1024_ENCAPS[c][3], ss_expected, 32);
        CHECK(mlkem1024_encaps(ek, m, ct, ss));
        CHECK_BYTES(ct, ct_expected, CT);
        CHECK_BYTES(ss, ss_expected, 32);
    }
}

/** ML-KEM.Decaps_internal(dk, c) gives NIST's secret for valid and for modified ciphertexts (implicit rejection). */
static void test_decaps_acvp(void)
{
    for (int c = 0; c < ACVP1024_DECAPS_CASES; c++) {
        static uint8_t dk[DK], ct[CT];
        uint8_t ss[32], ss_expected[32];
        unhex(ACVP1024_DECAPS[c][0], dk, DK);
        unhex(ACVP1024_DECAPS[c][1], ct, CT);
        unhex(ACVP1024_DECAPS[c][2], ss_expected, 32);
        CHECK(mlkem1024_decaps(dk, ct, ss));
        CHECK_BYTES(ss, ss_expected, 32);
    }
}

/** NIST's key-check cases: each ek and dk is accepted or refused as NIST says. */
static void test_key_checks_acvp(void)
{
    uint8_t ek[EK], ct[CT], ss[32], m[32];
    static uint8_t dk[DK];
    unsigned refused = 0;
    fill_pattern(m, sizeof m, 1);
    for (int c = 0; c < ACVP1024_EK_CHECK_CASES; c++) {
        unhex(ACVP1024_EK_CHECK[c].key, ek, EK);
        CHECK_EQ(ek_is_reduced(ek), ACVP1024_EK_CHECK[c].valid != 0);
        CHECK_EQ(mlkem1024_encaps(ek, m, ct, ss), ACVP1024_EK_CHECK[c].valid != 0);
        refused += !ACVP1024_EK_CHECK[c].valid;
    }
    memset(ct, 0, sizeof ct);
    for (int c = 0; c < ACVP1024_DK_CHECK_CASES; c++) {
        unhex(ACVP1024_DK_CHECK[c].key, dk, DK);
        CHECK_EQ(mlkem1024_decaps(dk, ct, ss), ACVP1024_DK_CHECK[c].valid != 0);
        refused += !ACVP1024_DK_CHECK[c].valid;
    }
    CHECK(refused >= 2);                                        /* the files hold cases of both kinds */
}

/* ------------------------------------------------------------------------ */
/* kyber-py                                                                 */
/* ------------------------------------------------------------------------ */

/** _keygen_internal, _encaps_internal and _decaps_internal, the last also on a damaged ciphertext. */
static void test_matches_python(void)
{
    uint8_t ek[EK], dk[DK], ct[CT], ss[32];
    CHECK(mlkem1024_keygen(PYV_MLKEM1024_D, PYV_MLKEM1024_Z, ek, dk));
    CHECK_BYTES(ek, PYV_MLKEM1024_EK, EK);
    CHECK_BYTES(dk, PYV_MLKEM1024_DK, DK);
    CHECK(mlkem1024_encaps(PYV_MLKEM1024_EK, PYV_MLKEM1024_M, ct, ss));
    CHECK_BYTES(ct, PYV_MLKEM1024_CT, CT);
    CHECK_BYTES(ss, PYV_MLKEM1024_SS, 32);
    CHECK(mlkem1024_decaps(PYV_MLKEM1024_DK, PYV_MLKEM1024_CT, ss));
    CHECK_BYTES(ss, PYV_MLKEM1024_SS, 32);
    CHECK(mlkem1024_decaps(PYV_MLKEM1024_DK, PYV_MLKEM1024_CT_BAD, ss));
    CHECK_BYTES(ss, PYV_MLKEM1024_SS_BAD, 32);
}

/** Two dozen more seeds against kyber-py, by the digest of everything produced. */
static void test_matches_python_digests(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these inputs */
    for (uint32_t i = 0; i < PYV_MLKEM1024_DIGESTS; i++) {
        uint8_t  d[32], z[32], m[32], ss[32], digest[32];
        static uint8_t all[EK + DK + CT + 32];
        sha256_t h;
        fill_pattern(d, 32, 500 + i);
        fill_pattern(z, 32, 600 + i);
        fill_pattern(m, 32, 700 + i);
        CHECK(mlkem1024_keygen(d, z, all, all + EK));
        CHECK(mlkem1024_encaps(all, m, all + EK + DK, ss));
        memcpy(all + EK + DK + CT, ss, 32);
        sha256_init(&h);
        sha256_update(&h, all, sizeof all);
        sha256_final(&h, digest);
        CHECK_BYTES(digest, PYV_MLKEM1024_DIGEST[i], 32);
    }
}

/* ------------------------------------------------------------------------ */
/* The vendored pq-crystals reference                                       */
/* ------------------------------------------------------------------------ */

/** Key pair, ciphertext and both secrets agree with the reference byte for byte (20000 seeds under `make longtest`). */
static void test_matches_reference(void)
{
    for (uint32_t seed = 3000; seed < 3000 + SHORT_OR_LONG(40, 20000); seed++) {
        uint8_t coins[64], m[32], ek[EK], ek_ref[EK], ct[CT], ct_ref[CT], ss[32], ss_ref[32];
        static uint8_t dk[DK], dk_ref[DK];
        fill_pattern(coins, 64, seed);
        fill_pattern(m, 32, seed + 50000);
        CHECK(mlkem1024_keygen(coins, coins + 32, ek, dk));
        pqcrystals_kyber1024_ref_keypair_derand(ek_ref, dk_ref, coins);
        CHECK_BYTES(ek, ek_ref, EK);
        CHECK_BYTES(dk, dk_ref, DK);
        CHECK(mlkem1024_encaps(ek, m, ct, ss));
        pqcrystals_kyber1024_ref_enc_derand(ct_ref, ss_ref, ek, m);
        CHECK_BYTES(ct, ct_ref, CT);
        CHECK_BYTES(ss, ss_ref, 32);
        ct[seed % CT] ^= (uint8_t)(1u << (seed % 8));           /* a damaged ciphertext: implicit rejection */
        CHECK(mlkem1024_decaps(dk, ct, ss));
        pqcrystals_kyber1024_ref_dec(ss_ref, ct, dk);
        CHECK_BYTES(ss, ss_ref, 32);
    }
}

/* ------------------------------------------------------------------------ */
/* Properties of the whole scheme                                           */
/* ------------------------------------------------------------------------ */

/** Both sides get the same non-zero secret, and different messages give different ciphertexts and secrets. */
static void test_roundtrip_seeds(void)
{
    static const uint8_t zero[32] = {0};
    for (uint32_t seed = 200; seed < 200 + SHORT_OR_LONG(8, 20000); seed++) {
        uint8_t d[32], z[32], m[32], m2[32], ek[EK], ct[CT], ct2[CT], ss[32], ss2[32];
        static uint8_t dk[DK];
        fill_pattern(d, 32, seed);
        fill_pattern(z, 32, seed + 1000);
        fill_pattern(m, 32, seed + 2000);
        fill_pattern(m2, 32, seed + 3000);
        CHECK(mlkem1024_keygen(d, z, ek, dk));
        CHECK(mlkem1024_encaps(ek, m, ct, ss));
        CHECK(mlkem1024_decaps(dk, ct, ss2));
        CHECK_BYTES(ss2, ss, 32);
        CHECK(memcmp(ss, zero, 32) != 0);
        CHECK(mlkem1024_encaps(ek, m2, ct2, ss2));
        CHECK(memcmp(ct, ct2, CT) != 0);
        CHECK(memcmp(ss, ss2, 32) != 0);
    }
}

/** dk = dk_PKE || ek || H(ek) || z (Algorithm 16), at the offsets for k = 4. */
static void test_dk_layout(void)
{
    uint8_t h[32];
    CHECK_BYTES(PYV_MLKEM1024_DK + 1536, PYV_MLKEM1024_EK, EK);
    sha3_256(PYV_MLKEM1024_EK, EK, h);
    CHECK_BYTES(PYV_MLKEM1024_DK + 3104, h, 32);
    CHECK_BYTES(PYV_MLKEM1024_DK + 3136, PYV_MLKEM1024_Z, 32);
}

static const test_case_t tests[] = {
    TEST(test_parameters),
    TEST(test_compress_decompress),
    TEST(test_byte_encode_decode),
    TEST(test_keygen_acvp),
    TEST(test_encaps_acvp),
    TEST(test_decaps_acvp),
    TEST(test_key_checks_acvp),
    TEST(test_matches_python),
    TEST(test_matches_python_digests),
    TEST(test_matches_reference),
    TEST(test_roundtrip_seeds),
    TEST(test_dk_layout),
};

TEST_MAIN(tests)
