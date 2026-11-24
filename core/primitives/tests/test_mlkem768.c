/*
 * test_mlkem768.c -- unit tests for src/mlkem768.c: the internal arithmetic
 * against its definitions, the whole scheme against NIST's ACVP vectors and
 * against the Python reference's ML-KEM (kyber-py), and the input checks.
 *
 * External sources:
 *   - NIST ACVP-Server, gen-val/json-files/ML-KEM-keyGen-FIPS203 and
 *     ML-KEM-encapDecap-FIPS203, internalProjection.json, ML-KEM-768 groups
 *     (vectors/mlkem768_acvp.h records the commit and case ids)
 *   - FIPS 203 itself for the zeta table's rule, the compression bound
 *     (§4.2.1) and the key layout (Algorithm 16)
 *
 * This file includes the module's source so that its static functions can
 * be tested directly; the Makefile therefore links it with keccak alone.
 */

#include "test_main.h"
#include "../src/mlkem768.c"
#include "vectors/mlkem768_acvp.h"
#include "vectors/mlkem768_vectors.h"

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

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

/** A polynomial with pseudo-random coefficients below q, from fill_pattern. */
static void pattern_poly(poly f, uint32_t seed)
{
    uint8_t bytes[2 * N];
    fill_pattern(bytes, sizeof bytes, seed);
    for (unsigned i = 0; i < N; i++) {
        f[i] = (uint16_t)((bytes[2 * i] | (bytes[2 * i + 1] << 8)) % Q);
    }
}

/** @return base^e mod q, by square-and-multiply (public values; speed irrelevant). */
static uint16_t pow_mod_q(uint32_t base, unsigned e)
{
    uint32_t r = 1;
    for (; e != 0; e >>= 1) {
        if (e & 1) {
            r = r * base % Q;
        }
        base = base * base % Q;
    }
    return (uint16_t)r;
}

/** @return the 7-bit reversal of i (FIPS 203 §2.3, BitRev7). */
static unsigned bitrev7(unsigned i)
{
    unsigned r = 0;
    for (unsigned b = 0; b < 7; b++) {
        r |= ((i >> b) & 1u) << (6 - b);
    }
    return r;
}

/* ------------------------------------------------------------------------ */
/* The arithmetic against its definitions                                   */
/* ------------------------------------------------------------------------ */

/** ZETAS[i] = 17^BitRev7(i) mod q for all 128 entries, the gamma identity, 17^128 = -1 and 128 * INV_128 = 1. */
static void test_zeta_table_rule(void)
{
    for (unsigned i = 0; i < 128; i++) {
        CHECK_EQ(ZETAS[i], pow_mod_q(17, bitrev7(i)));
    }
    for (unsigned i = 0; i < 128; i++) {   /* gamma_i = 17^(2 BitRev7(i) + 1), as multiply_ntts_acc derives it */
        uint16_t gamma    = pow_mod_q(17, 2 * bitrev7(i) + 1);
        uint16_t expected = (i & 1) ? (uint16_t)(Q - ZETAS[64 + i / 2]) : ZETAS[64 + i / 2];
        CHECK_EQ(gamma, expected);
    }
    CHECK_EQ(pow_mod_q(17, 128), Q - 1);
    CHECK_EQ((128u * INV_128) % Q, 1);
}

/** fq_reduce(x) == x mod q over [0, 2^20) (every 32-bit x under `make longtest`), near every multiple of q up to 2^32, and at 2^32 - 1; fq_add and fq_sub on a grid. */
static void test_barrett_reduce(void)
{
    unsigned mismatches = 0;
    for (uint64_t x = 0; x < SHORT_OR_LONG(UINT64_C(1) << 20, UINT64_C(1) << 32); x++) {
        uint32_t v = (uint32_t)x;
        mismatches += fq_reduce(v) != v % Q;
    }
    CHECK_EQ(mismatches, 0);
    for (uint64_t k = 0; k * Q < (UINT64_C(1) << 32); k += 997) {
        for (int e = -1; e <= 1; e++) {
            uint64_t x = k * Q + (uint64_t)e;
            if (x < (UINT64_C(1) << 32)) {
                mismatches += fq_reduce((uint32_t)x) != x % Q;
            }
        }
    }
    CHECK_EQ(mismatches, 0);
    CHECK_EQ(fq_reduce(UINT32_MAX), UINT32_MAX % Q);
    CHECK_EQ(fq_reduce((uint32_t)(Q - 1) * (Q - 1)), ((uint32_t)(Q - 1) * (Q - 1)) % Q);

    for (uint32_t a = 0; a < Q; a += 7) {
        for (uint32_t b = 0; b < Q; b += 7) {
            mismatches += fq_add((uint16_t)a, (uint16_t)b) != (a + b) % Q;
            mismatches += fq_sub((uint16_t)a, (uint16_t)b) != (a + Q - b) % Q;
            mismatches += fq_mul((uint16_t)a, (uint16_t)b) != (a * b) % Q;
        }
    }
    CHECK_EQ(mismatches, 0);
    CHECK_EQ(fq_csub(0), 0);
    CHECK_EQ(fq_csub(Q - 1), Q - 1);
    CHECK_EQ(fq_csub(Q), 0);
    CHECK_EQ(fq_csub(2 * Q - 1), Q - 1);
}

/**
 * For d = 1, 4, 10: compress equals the integer definition round(2^d x / q)
 * mod 2^d for every x; the FIPS 203 §4.2.1 bound |Decompress(Compress(x)) - x|
 * <= round(q / 2^(d+1)) holds; and Compress(Decompress(y)) = y for every y.
 */
static void test_compress_decompress(void)
{
    static const unsigned ds[] = { 1, 4, 10 };
    for (size_t t = 0; t < sizeof ds / sizeof ds[0]; t++) {
        unsigned d     = ds[t];
        uint32_t mask  = (1u << d) - 1;
        uint32_t bound = (Q + (1u << d)) >> (d + 1);   /* round(q / 2^(d+1)): 832, 104, 2 */
        unsigned mismatches = 0, out_of_bound = 0;
        for (uint32_t x = 0; x < Q; x++) {
            uint32_t expected = ((2 * (x << d) + Q) / (2 * Q)) & mask;   /* round half up, then mod 2^d */
            uint16_t y        = compress((uint16_t)x, d);
            mismatches += y != expected;
            uint32_t back = decompress(y, d);
            uint32_t diff = (back + Q - x) % Q;             /* signed distance mod q */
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
    CHECK_EQ(decompress(1, 1), 1665);                        /* round(q / 2): the message bit's value */
    CHECK_EQ(compress(832, 1), 0);                           /* nearer 0 ...        */
    CHECK_EQ(compress(833, 1), 1);                           /* ... nearer q / 2 ... */
    CHECK_EQ(compress(2496, 1), 1);
    CHECK_EQ(compress(2497, 1), 0);                          /* ... nearer q = 0    */
}

/** byte_encode and byte_decode are inverses for d = 1, 4, 10, 12, and a hand-worked d = 12 example. */
static void test_byte_encode_decode(void)
{
    static const unsigned ds[] = { 1, 4, 10, 12 };
    for (size_t t = 0; t < sizeof ds / sizeof ds[0]; t++) {
        unsigned d = ds[t];
        poly     f, g;
        uint8_t  bytes[32 * 12];
        pattern_poly(f, 50 + (uint32_t)d);
        for (unsigned i = 0; i < N; i++) {
            f[i] &= (uint16_t)((1u << d) - 1);
        }
        byte_encode(bytes, f, d);
        byte_decode(g, bytes, d);
        CHECK_BYTES(g, f, sizeof f);
    }

    /* Algorithm 5 by hand: values 1, 2, 3 in 12 bits each, little-endian bits: 01 20 00 03 00 ... */
    poly    f = { 1, 2, 3 };
    uint8_t bytes[POLY_BYTES], expected[POLY_BYTES] = { 0x01, 0x20, 0x00, 0x03 };
    byte_encode(bytes, f, 12);
    CHECK_BYTES(bytes, expected, sizeof bytes);

    /* decode_poly reduces modulo q: 4095 -> 766. */
    poly g;
    memset(bytes, 0, sizeof bytes);
    memset(bytes, 0xFF, 3);   /* values 0 and 1 both 4095 */
    decode_poly(g, bytes);
    CHECK_EQ(g[0], 4095 - Q);
    CHECK_EQ(g[1], 4095 - Q);
    CHECK_EQ(g[2], 0);
}

/** NTT^-1(NTT(f)) = f. */
static void test_ntt_inverse_roundtrip(void)
{
    for (uint32_t seed = 60; seed < 64; seed++) {
        poly f, g;
        pattern_poly(f, seed);
        memcpy(g, f, sizeof g);
        ntt(g);
        CHECK(memcmp(f, g, sizeof f) != 0);
        ntt_inverse(g);
        CHECK_BYTES(g, f, sizeof f);
    }
}

/** NTT^-1(NTT(f) o NTT(g)) equals the schoolbook product f * g in Z_q[X] / (X^256 + 1). */
static void test_multiply_ntts_is_schoolbook(void)
{
    for (uint32_t seed = 70; seed < 73; seed++) {
        poly    f, g, h, expected;
        int64_t acc[N] = {0};
        pattern_poly(f, seed);
        pattern_poly(g, seed + 100);
        for (unsigned i = 0; i < N; i++) {
            for (unsigned j = 0; j < N; j++) {
                int64_t  p   = (int64_t)f[i] * g[j];
                unsigned idx = i + j;
                if (idx >= N) {
                    acc[idx - N] -= p;      /* X^256 = -1 */
                } else {
                    acc[idx] += p;
                }
            }
        }
        for (unsigned i = 0; i < N; i++) {
            expected[i] = (uint16_t)(((acc[i] % Q) + Q) % Q);
        }
        ntt(f);
        ntt(g);
        memset(h, 0, sizeof h);
        multiply_ntts_acc(h, f, g);
        ntt_inverse(h);
        CHECK_BYTES(h, expected, sizeof h);

        /* Accumulating twice in the NTT domain gives twice the product: the function adds, it does not overwrite. */
        memset(h, 0, sizeof h);
        multiply_ntts_acc(h, f, g);
        multiply_ntts_acc(h, f, g);
        ntt_inverse(h);
        for (unsigned i = 0; i < N; i++) {
            CHECK_MSG(h[i] == (uint16_t)((2u * expected[i]) % Q), "coefficient %u: got %u, want 2 * %u mod q = %u",
                      i, h[i], expected[i], (2u * expected[i]) % Q);
        }
    }
}

/**
 * sample_poly_cbd against Algorithm 8 written out bit by bit over the same
 * SHAKE256 output, and the coefficients' range and rough distribution
 * (P(0) = 6/16, P(+-1) = 4/16 each, P(+-2) = 1/16 each).
 */
static void test_sample_poly_cbd(void)
{
    unsigned zeros = 0, twos = 0, total = 0;
    for (uint8_t nonce = 0; nonce < 4; nonce++) {
        uint8_t sigma[32], bytes[64 * ETA];
        poly    f, expected;
        shake_t prf;
        fill_pattern(sigma, sizeof sigma, 80);
        sample_poly_cbd(f, sigma, nonce);

        shake256_init(&prf);
        shake_absorb(&prf, sigma, sizeof sigma);
        shake_absorb(&prf, &nonce, 1);
        shake_squeeze(&prf, bytes, sizeof bytes);
        for (unsigned i = 0; i < N; i++) {
            int x = 0, y = 0;
            for (unsigned j = 0; j < ETA; j++) {
                unsigned bx = 2 * i * ETA + j, by = 2 * i * ETA + ETA + j;
                x += (bytes[bx >> 3] >> (bx & 7)) & 1;
                y += (bytes[by >> 3] >> (by & 7)) & 1;
            }
            expected[i] = (uint16_t)((x - y + Q) % Q);
        }
        CHECK_BYTES(f, expected, sizeof f);

        for (unsigned i = 0; i < N; i++) {
            uint16_t c = f[i];
            CHECK(c <= 2 || c >= Q - 2);
            zeros += c == 0;
            twos  += c == 2 || c == Q - 2;
            total++;
        }
    }
    CHECK_EQ(total, 1024);
    CHECK(zeros > 300 && zeros < 470);   /* mean 384, sd 15.5 */
    CHECK(twos > 70 && twos < 190);      /* mean 128, sd 10.6 */
}

/**
 * sample_ntt against Algorithm 7 written out over an unbounded SHAKE128
 * stream, for 16 seeds (2000 under `make longtest`) and all 9 index pairs: it succeeds, every
 * coefficient is below q, and the values agree.  And the cap is as
 * documented.
 */
static void test_sample_ntt_bound(void)
{
    CHECK_EQ(XOF_BLOCKS_MAX, 5);
    for (uint32_t seed = 90; seed < 90 + SHORT_OR_LONG(16, 2000); seed++) {
        uint8_t rho[32];
        fill_pattern(rho, sizeof rho, seed);
        for (uint8_t i = 0; i < K; i++) {
            for (uint8_t j = 0; j < K; j++) {
                poly    a, expected;
                shake_t xof;
                CHECK(sample_ntt(a, rho, j, i));
                shake128_init(&xof);
                shake_absorb(&xof, rho, sizeof rho);
                shake_absorb(&xof, &j, 1);
                shake_absorb(&xof, &i, 1);
                for (unsigned n = 0; n < N;) {
                    uint8_t c[3];
                    shake_squeeze(&xof, c, 3);
                    uint16_t d1 = (uint16_t)(c[0] + 256 * (c[1] % 16));
                    uint16_t d2 = (uint16_t)(c[1] / 16 + 16 * c[2]);
                    if (d1 < Q) {
                        expected[n++] = d1;
                    }
                    if (d2 < Q && n < N) {
                        expected[n++] = d2;
                    }
                }
                CHECK_BYTES(a, expected, sizeof a);
                for (unsigned n = 0; n < N; n++) {
                    CHECK(a[n] < Q);
                }
            }
        }
    }
}

/* ------------------------------------------------------------------------ */
/* NIST ACVP vectors                                                        */
/* ------------------------------------------------------------------------ */

/** ML-KEM.KeyGen_internal(d, z) gives the ACVP ek and dk. */
static void test_keygen_acvp(void)
{
    static const char *const cases[ACVP_KEYGEN_CASES][4] = {
        { ACVP_KEYGEN_0_D, ACVP_KEYGEN_0_Z, ACVP_KEYGEN_0_EK, ACVP_KEYGEN_0_DK },
        { ACVP_KEYGEN_1_D, ACVP_KEYGEN_1_Z, ACVP_KEYGEN_1_EK, ACVP_KEYGEN_1_DK },
        { ACVP_KEYGEN_2_D, ACVP_KEYGEN_2_Z, ACVP_KEYGEN_2_EK, ACVP_KEYGEN_2_DK },
    };
    for (int c = 0; c < ACVP_KEYGEN_CASES; c++) {
        uint8_t d[32], z[32], ek[1184], dk[2400], ek_expected[1184], dk_expected[2400];
        unhex(cases[c][0], d, 32);
        unhex(cases[c][1], z, 32);
        unhex(cases[c][2], ek_expected, 1184);
        unhex(cases[c][3], dk_expected, 2400);
        CHECK(mlkem768_keygen(d, z, ek, dk));
        CHECK_BYTES(ek, ek_expected, 1184);
        CHECK_BYTES(dk, dk_expected, 2400);
    }
}

/** ML-KEM.Encaps_internal(ek, m) gives the ACVP ciphertext and secret. */
static void test_encaps_acvp(void)
{
    static const char *const cases[ACVP_ENCAPS_CASES][4] = {
        { ACVP_ENCAPS_0_EK, ACVP_ENCAPS_0_M, ACVP_ENCAPS_0_C, ACVP_ENCAPS_0_K },
        { ACVP_ENCAPS_1_EK, ACVP_ENCAPS_1_M, ACVP_ENCAPS_1_C, ACVP_ENCAPS_1_K },
        { ACVP_ENCAPS_2_EK, ACVP_ENCAPS_2_M, ACVP_ENCAPS_2_C, ACVP_ENCAPS_2_K },
    };
    for (int c = 0; c < ACVP_ENCAPS_CASES; c++) {
        uint8_t ek[1184], m[32], ct[1088], ss[32], ct_expected[1088], ss_expected[32];
        unhex(cases[c][0], ek, 1184);
        unhex(cases[c][1], m, 32);
        unhex(cases[c][2], ct_expected, 1088);
        unhex(cases[c][3], ss_expected, 32);
        CHECK(mlkem768_encaps(ek, m, ct, ss));
        CHECK_BYTES(ct, ct_expected, 1088);
        CHECK_BYTES(ss, ss_expected, 32);
    }
}

/** ML-KEM.Decaps_internal(dk, c) gives the ACVP secret, for valid ciphertexts and a modified one (implicit rejection). */
static void test_decaps_acvp(void)
{
    static const char *const cases[ACVP_DECAPS_CASES][3] = {
        { ACVP_DECAPS_0_DK, ACVP_DECAPS_0_C, ACVP_DECAPS_0_K },
        { ACVP_DECAPS_1_DK, ACVP_DECAPS_1_C, ACVP_DECAPS_1_K },
        { ACVP_DECAPS_2_DK, ACVP_DECAPS_2_C, ACVP_DECAPS_2_K },   /* "modified ciphertext" */
    };
    for (int c = 0; c < ACVP_DECAPS_CASES; c++) {
        uint8_t dk[2400], ct[1088], ss[32], ss_expected[32];
        unhex(cases[c][0], dk, 2400);
        unhex(cases[c][1], ct, 1088);
        unhex(cases[c][2], ss_expected, 32);
        CHECK(mlkem768_decaps(dk, ct, ss));
        CHECK_BYTES(ss, ss_expected, 32);
    }
}

/** The ACVP key-check cases: an ek with a coefficient out of range and a dk with a modified hash are both refused. */
static void test_key_checks_acvp(void)
{
    uint8_t ek[1184], dk[2400], ct[1088], ss[32], m[32];
    fill_pattern(m, sizeof m, 1);
    unhex(ACVP_EK_CHECK_BAD_EK, ek, 1184);
    CHECK(!ek_is_reduced(ek));
    CHECK(!mlkem768_encaps(ek, m, ct, ss));
    unhex(ACVP_DK_CHECK_BAD_DK, dk, 2400);
    memset(ct, 0, sizeof ct);
    CHECK(!mlkem768_decaps(dk, ct, ss));
}

/* ------------------------------------------------------------------------ */
/* The Python reference's ML-KEM (kyber-py)                                 */
/* ------------------------------------------------------------------------ */

/** _keygen_internal(d, z). */
static void test_keygen_matches_python(void)
{
    uint8_t ek[1184], dk[2400];
    CHECK(mlkem768_keygen(PYV_MLKEM_D, PYV_MLKEM_Z, ek, dk));
    CHECK_BYTES(ek, PYV_MLKEM_EK, 1184);
    CHECK_BYTES(dk, PYV_MLKEM_DK, 2400);
}

/** _encaps_internal(ek, m), decaps of the result, and decaps of a damaged ciphertext (implicit rejection). */
static void test_encaps_decaps_match_python(void)
{
    uint8_t ct[1088], ss[32];
    CHECK(mlkem768_encaps(PYV_MLKEM_EK, PYV_MLKEM_M, ct, ss));
    CHECK_BYTES(ct, PYV_MLKEM_CT, 1088);
    CHECK_BYTES(ss, PYV_MLKEM_SS, 32);
    CHECK(mlkem768_decaps(PYV_MLKEM_DK, PYV_MLKEM_CT, ss));
    CHECK_BYTES(ss, PYV_MLKEM_SS, 32);
    CHECK(mlkem768_decaps(PYV_MLKEM_DK, PYV_MLKEM_CT_BAD, ss));
    CHECK_BYTES(ss, PYV_MLKEM_SS_BAD, 32);
}

/* ------------------------------------------------------------------------ */
/* Properties of the whole scheme                                           */
/* ------------------------------------------------------------------------ */

/** Both sides get the same non-zero secret for several seeds (20000 under `make longtest`), and different messages give different ciphertexts. */
static void test_roundtrip_seeds(void)
{
    static const uint8_t zero[32] = {0};
    for (uint32_t seed = 200; seed < 200 + SHORT_OR_LONG(8, 20000); seed++) {
        uint8_t d[32], z[32], m[32], m2[32], ek[1184], dk[2400], ct[1088], ct2[1088], ss[32], ss2[32];
        fill_pattern(d, 32, seed);
        fill_pattern(z, 32, seed + 1000);
        fill_pattern(m, 32, seed + 2000);
        fill_pattern(m2, 32, seed + 3000);
        CHECK(mlkem768_keygen(d, z, ek, dk));
        CHECK(mlkem768_encaps(ek, m, ct, ss));
        CHECK(mlkem768_decaps(dk, ct, ss2));
        CHECK_BYTES(ss2, ss, 32);
        CHECK(memcmp(ss, zero, 32) != 0);
        CHECK(mlkem768_encaps(ek, m2, ct2, ss2));
        CHECK(memcmp(ct, ct2, 1088) != 0);
        CHECK(memcmp(ss, ss2, 32) != 0);
    }
}

/** A ciphertext with one bit flipped decapsulates to J(z || c'), SHAKE256 of z and the damaged ciphertext, not to the honest secret. */
static void test_implicit_rejection(void)
{
    static const size_t positions[] = { 0, 500, 1087 };
    uint8_t ct[1088], ss[32], expected[32];
    for (size_t t = 0; t < sizeof positions / sizeof positions[0]; t++) {
        memcpy(ct, PYV_MLKEM_CT, sizeof ct);
        ct[positions[t]] ^= 0x80;
        CHECK(mlkem768_decaps(PYV_MLKEM_DK, ct, ss));
        CHECK(memcmp(ss, PYV_MLKEM_SS, 32) != 0);

        shake_t j;
        shake256_init(&j);
        shake_absorb(&j, PYV_MLKEM_DK + 2368, 32);   /* z */
        shake_absorb(&j, ct, sizeof ct);
        shake_squeeze(&j, expected, sizeof expected);
        CHECK_BYTES(ss, expected, 32);
    }
}

/** An ek whose first coefficient is 3329 or 4095 is refused (§7.2); the untouched ek is accepted. */
static void test_encaps_rejects_unreduced_ek(void)
{
    uint8_t ek[1184], ct[1088], ss[32];
    memcpy(ek, PYV_MLKEM_EK, sizeof ek);
    CHECK(mlkem768_encaps(ek, PYV_MLKEM_M, ct, ss));

    ek[0] = 0x01;                                 /* coefficient 0 = 3329 = 0xD01: low byte, then low nibble of byte 1 */
    ek[1] = (uint8_t)((ek[1] & 0xF0) | 0x0D);
    CHECK(!mlkem768_encaps(ek, PYV_MLKEM_M, ct, ss));
    for (size_t i = 0; i < sizeof ct; i++) {
        CHECK_EQ(ct[i], 0);
    }
    for (size_t i = 0; i < sizeof ss; i++) {
        CHECK_EQ(ss[i], 0);
    }

    ek[0] = 0xFF;                                 /* coefficient 0 = 4095 */
    ek[1] |= 0x0F;
    CHECK(!mlkem768_encaps(ek, PYV_MLKEM_M, ct, ss));

    ek[0] = 0x00;                                 /* coefficient 0 = 3328 = 0xD00: the largest valid value */
    ek[1] = (uint8_t)((ek[1] & 0xF0) | 0x0D);
    CHECK(mlkem768_encaps(ek, PYV_MLKEM_M, ct, ss));
}

/** A dk whose ek or stored hash is damaged is refused (§7.3); a damaged z is accepted but changes the rejection secret. */
static void test_decaps_rejects_bad_hash(void)
{
    uint8_t dk[2400], ss[32], ss_honest[32];
    CHECK(mlkem768_decaps(PYV_MLKEM_DK, PYV_MLKEM_CT_BAD, ss_honest));

    memcpy(dk, PYV_MLKEM_DK, sizeof dk);
    dk[1152] ^= 1;                                /* a byte of the stored ek */
    CHECK(!mlkem768_decaps(dk, PYV_MLKEM_CT, ss));
    for (size_t i = 0; i < sizeof ss; i++) {
        CHECK_EQ(ss[i], 0);
    }

    memcpy(dk, PYV_MLKEM_DK, sizeof dk);
    dk[2336] ^= 1;                                /* a byte of h */
    CHECK(!mlkem768_decaps(dk, PYV_MLKEM_CT, ss));

    memcpy(dk, PYV_MLKEM_DK, sizeof dk);
    dk[2368] ^= 1;                                /* a byte of z: not checked, but changes K_bar */
    CHECK(mlkem768_decaps(dk, PYV_MLKEM_CT_BAD, ss));
    CHECK(memcmp(ss, ss_honest, 32) != 0);
    CHECK(mlkem768_decaps(dk, PYV_MLKEM_CT, ss));  /* a valid ciphertext does not use z */
    CHECK_BYTES(ss, PYV_MLKEM_SS, 32);
}

/** dk = dk_PKE || ek || H(ek) || z (Algorithm 16), and ek ends with rho = G(d || 3)[0..32). */
static void test_dk_layout(void)
{
    uint8_t h[32], g[64], seed[33];
    CHECK_BYTES(PYV_MLKEM_DK + 1152, PYV_MLKEM_EK, 1184);
    sha3_256(PYV_MLKEM_EK, 1184, h);
    CHECK_BYTES(PYV_MLKEM_DK + 2336, h, 32);
    CHECK_BYTES(PYV_MLKEM_DK + 2368, PYV_MLKEM_Z, 32);
    memcpy(seed, PYV_MLKEM_D, 32);
    seed[32] = 3;
    sha3_512(seed, sizeof seed, g);
    CHECK_BYTES(PYV_MLKEM_EK + 1152, g, 32);
    CHECK_EQ(MLKEM768_EK_BYTES, 1184);
    CHECK_EQ(MLKEM768_DK_BYTES, 2400);
    CHECK_EQ(MLKEM768_CT_BYTES, 1088);
    CHECK_EQ(MLKEM768_SS_BYTES, 32);
}

static const test_case_t tests[] = {
    TEST(test_zeta_table_rule),
    TEST(test_barrett_reduce),
    TEST(test_compress_decompress),
    TEST(test_byte_encode_decode),
    TEST(test_ntt_inverse_roundtrip),
    TEST(test_multiply_ntts_is_schoolbook),
    TEST(test_sample_poly_cbd),
    TEST(test_sample_ntt_bound),
    TEST(test_keygen_acvp),
    TEST(test_encaps_acvp),
    TEST(test_decaps_acvp),
    TEST(test_key_checks_acvp),
    TEST(test_keygen_matches_python),
    TEST(test_encaps_decaps_match_python),
    TEST(test_roundtrip_seeds),
    TEST(test_implicit_rejection),
    TEST(test_encaps_rejects_unreduced_ek),
    TEST(test_decaps_rejects_bad_hash),
    TEST(test_dk_layout),
};

TEST_MAIN(tests)
