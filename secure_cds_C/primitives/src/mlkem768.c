/*
 * mlkem768.c -- ML-KEM-768 key encapsulation.
 *
 * See mlkem768.h.  Algorithm and section numbers are those of FIPS 203
 * (August 2024), and the code follows the standard's order: §4.2.1
 * conversions and compression, §4.2.2 sampling, §4.3 the number-theoretic
 * transform, §5 the public-key encryption scheme K-PKE, §6 the KEM built
 * on it, §7 the input checks.
 *
 * How it works.  Everything lives in the ring R_q = Z_q[X] / (X^256 + 1)
 * with q = 3329: a "polynomial" is 256 coefficients modulo q, and the
 * product of two polynomials is reduced so that X^256 = -1.  The hard
 * problem is Module-LWE: given a public 3 x 3 matrix A of polynomials and
 * t = A s + e, where s and e have small coefficients (-2 ... 2), find s.
 *
 *   - Key generation (Algorithm 13): a seed d is hashed into rho, which
 *     generates A, and sigma, which generates s and e.  ek = (t, rho),
 *     dk_PKE = s.
 *   - Encryption (Algorithm 14): with fresh small y, e1, e2, send
 *     u = A^T y + e1 and v = t^T y + e2 + mu, where mu is the 256-bit
 *     message with each bit scaled to 0 or round(q / 2).
 *   - Decryption (Algorithm 15): v - s^T u = e^T y + e2 - s^T e1 + mu, and
 *     since the error terms are small, rounding each coefficient to 0 or
 *     round(q / 2) recovers the message bit.
 *   - u and v are "compressed" (Compress_d, §4.2.1) to 10 and 4 bits per
 *     coefficient before transmission; the rounding error this adds is
 *     small enough for decryption to absorb.
 *   - The KEM (§6) wraps this in the Fujisaki-Okamoto transform: the shared
 *     secret K and the encryption randomness r are both hashed from the
 *     message m and the key, so the receiver can re-encrypt the decrypted
 *     message and check that it gets the same ciphertext.  If not, the
 *     ciphertext was not honestly made, and the receiver answers with a
 *     pseudorandom secret derived from z instead ("implicit rejection"),
 *     chosen by mask so that the two cases take the same time.
 *
 * Polynomial multiplication is done in the NTT domain (§4.3): a polynomial
 * is transformed, in place, into 128 pairs of coefficients, and products of
 * transformed polynomials are 128 independent products of degree-1
 * polynomials (Algorithm 12).  The transform's constants are the 128 values
 * zeta^BitRev7(i) in ZETAS below.  Keys and ciphertext parts marked with a
 * hat (s_hat, t_hat) are stored in this domain, exactly as the standard
 * does, so the byte encodings match any other implementation.
 *
 * Coefficients are held in uint16_t in [0, q).  Products are at most
 * 2^24 and sums of a few of them stay well below 2^32; fq_reduce brings a
 * 32-bit value back below q with a Barrett multiply by floor(2^32 / q) and
 * a masked final subtraction, never a division or a branch on the value.
 * Compress_d is the same trick with a rounding term.  The matrix A is never
 * held whole: each of its nine polynomials is sampled when it is needed and
 * discarded, so no function here uses more than about 4 KB of stack.
 */

#include <string.h>

#include "mlkem768.h"
#include "bytes.h"
#include "keccak.h"

/* ------------------------------------------------------------------------ */
/* Parameters: FIPS 203 Table 2, ML-KEM-768                                 */
/* ------------------------------------------------------------------------ */

enum {
    N   = 256,      /* coefficients per polynomial                 */
    Q   = 3329,     /* the modulus, prime, 13 bits                 */
    K   = 3,        /* module rank: A is K x K, vectors have K     */
    ETA = 2,        /* s, e, y, e1, e2 have coefficients in -2..2  */
    DU  = 10,       /* bits per coefficient of u in the ciphertext */
    DV  = 4,        /* bits per coefficient of v                   */

    SEED_BYTES   = MLKEM768_SEED_BYTES,
    POLY_BYTES   = N * 12 / 8,                   /* 384: ByteEncode_12 of one polynomial     */
    EK_PKE_BYTES = K * POLY_BYTES + SEED_BYTES,  /* 1184: t_hat then rho                     */
    DK_PKE_BYTES = K * POLY_BYTES,               /* 1152: s_hat                              */
    U_BYTES      = K * N * DU / 8,               /* 960: the K compressed u polynomials      */
    V_BYTES      = N * DV / 8,                   /* 128: the compressed v                    */

    /* Offsets within dk = dk_PKE || ek || H(ek) || z (Algorithm 16 step 3). */
    DK_EK_OFFSET = DK_PKE_BYTES,                 /* 1152 */
    DK_H_OFFSET  = DK_EK_OFFSET + EK_PKE_BYTES,  /* 2336 */
    DK_Z_OFFSET  = DK_H_OFFSET + 32,             /* 2368 */

    /*
     * SampleNTT (Algorithm 7) draws 12-bit candidates from SHAKE128 and keeps
     * those below q, so the standard's loop has no fixed length.  This is the
     * cap.  Each 168-byte block gives 112 candidates, each kept with
     * probability q / 4096 = 0.813, so 256 coefficients need 2.8 blocks on
     * average.  The chance that 5 blocks (560 candidates) yield fewer than
     * 256 is about 2^-261 (4 blocks: 2^-105; 6 blocks: 2^-445).
     */
    XOF_BLOCKS_MAX = 5,

    INV_128 = 3303  /* 128^-1 mod q, the scaling at the end of NTT^-1 (Algorithm 10 step 15) */
};

_Static_assert(EK_PKE_BYTES == MLKEM768_EK_BYTES, "ek size");
_Static_assert(DK_Z_OFFSET + SEED_BYTES == MLKEM768_DK_BYTES, "dk size");
_Static_assert(U_BYTES + V_BYTES == MLKEM768_CT_BYTES, "ciphertext size");
_Static_assert(SHAKE128_RATE_BYTES % 3 == 0, "SampleNTT reads whole 3-byte groups from each block");

typedef uint16_t poly[N];   /* coefficients in [0, q) */

/* ------------------------------------------------------------------------ */
/* §4.2.1  Arithmetic modulo q, compression, byte encoding                  */
/* ------------------------------------------------------------------------ */

/**
 * r mod q for r in [0, 2q): subtracts q, and adds it back by mask if that
 * went below zero.  A careless version writes `if (r >= q) r -= q`.
 *
 * @param r  a value below 2q
 * @return r mod q
 */
static uint16_t fq_csub(uint32_t r)
{
    r -= Q;
    r += Q & (0u - (r >> 31));   /* r >> 31 is 1 exactly when the subtraction wrapped */
    return (uint16_t)r;
}

/**
 * x mod q for any 32-bit x, by Barrett reduction: x * floor(2^32 / q) >> 32
 * is floor(x / q) or one less, so subtracting that many q leaves a value
 * in [0, 2q), which fq_csub finishes.
 *
 * @param x  any 32-bit value (callers pass products and short sums of them)
 * @return x mod q
 */
static uint16_t fq_reduce(uint32_t x)
{
    uint32_t quotient = (uint32_t)(((uint64_t)x * 1290167u) >> 32);   /* 1290167 = floor(2^32 / 3329) */
    return fq_csub(x - quotient * Q);
}

static uint16_t fq_add(uint16_t a, uint16_t b) { return fq_csub((uint32_t)a + b); }
static uint16_t fq_sub(uint16_t a, uint16_t b) { return fq_csub((uint32_t)a + Q - b); }
static uint16_t fq_mul(uint16_t a, uint16_t b) { return fq_reduce((uint32_t)a * b); }

/**
 * Compress_d (equation 4.7): round(2^d x / q) mod 2^d, with halves rounded
 * up.  round(n / q) = floor((n + floor(q / 2)) / q), and the division by q
 * is a multiply by ceil(2^32 / q) and a shift, which is exact for every
 * x < q and d <= 10 (test_compress_decompress checks each x).  No
 * division instruction, whose timing could depend on the operand.
 *
 * @param x  a coefficient, below q
 * @param d  1, 4 or 10
 * @return the d-bit compressed value
 */
static uint16_t compress(uint16_t x, unsigned d)
{
    uint32_t numerator = ((uint32_t)x << d) + Q / 2;                              /* below 2^22 */
    uint32_t quotient  = (uint32_t)(((uint64_t)numerator * 1290168u) >> 32);      /* 1290168 = ceil(2^32 / 3329) */
    return (uint16_t)(quotient & ((1u << d) - 1));
}

/**
 * Decompress_d (equation 4.8): round(q y / 2^d).
 *
 * @param y  a d-bit value
 * @param d  1, 4 or 10
 * @return a coefficient, below q
 */
static uint16_t decompress(uint16_t y, unsigned d)
{
    return (uint16_t)(((uint32_t)Q * y + (1u << (d - 1))) >> d);
}

/**
 * ByteEncode_d (Algorithm 5): 256 d-bit values packed little-endian, bit
 * i * d + j of the output being bit j of value i, into 32 d bytes.  The
 * bit positions depend only on the loop counters.
 *
 * @param out  receives 32 * d bytes
 * @param f    256 values, each below 2^d
 * @param d    bits per value: 1, 4, 10 or 12
 */
static void byte_encode(uint8_t *out, const poly f, unsigned d)
{
    memset(out, 0, 32 * d);
    for (unsigned i = 0; i < N; i++) {
        for (unsigned j = 0; j < d; j++) {
            unsigned bit = i * d + j;
            out[bit >> 3] |= (uint8_t)(((f[i] >> j) & 1u) << (bit & 7));
        }
    }
}

/**
 * ByteDecode_d (Algorithm 6): the inverse of byte_encode, giving the raw
 * d-bit values.  For d = 12 the standard reduces each value modulo q; the
 * callers that need that do it themselves (decode_poly), and the one that
 * must not (the §7.2 modulus check) reads the raw values.
 *
 * @param f   receives 256 values
 * @param in  32 * d bytes
 * @param d   bits per value
 */
static void byte_decode(poly f, const uint8_t *in, unsigned d)
{
    for (unsigned i = 0; i < N; i++) {
        uint32_t value = 0;
        for (unsigned j = 0; j < d; j++) {
            unsigned bit = i * d + j;
            value |= (uint32_t)((in[bit >> 3] >> (bit & 7)) & 1u) << j;
        }
        f[i] = (uint16_t)value;
    }
}

/** ByteDecode_12 with the standard's reduction modulo q (a 12-bit value is below 2q). */
static void decode_poly(poly f, const uint8_t in[POLY_BYTES])
{
    byte_decode(f, in, 12);
    for (unsigned i = 0; i < N; i++) {
        f[i] = fq_csub(f[i]);
    }
}

/** ByteEncode_d(Compress_d(f)): how u and v enter the ciphertext and how the message leaves decryption. */
static void compress_encode(uint8_t *out, const poly f, unsigned d)
{
    poly c;
    for (unsigned i = 0; i < N; i++) {
        c[i] = compress(f[i], d);
    }
    byte_encode(out, c, d);
    secure_zero(c, sizeof c);
}

/** Decompress_d(ByteDecode_d(in)): how u and v leave the ciphertext and how the message enters encryption. */
static void decode_decompress(poly f, const uint8_t *in, unsigned d)
{
    byte_decode(f, in, d);
    for (unsigned i = 0; i < N; i++) {
        f[i] = decompress(f[i], d);
    }
}

/* ------------------------------------------------------------------------ */
/* §4.2.2  Sampling                                                         */
/* ------------------------------------------------------------------------ */

/**
 * SampleNTT (Algorithm 7): one polynomial of the public matrix, already in
 * the NTT domain, from SHAKE128(rho || b1 || b2).  Every 3 bytes of output
 * give two 12-bit candidates, and those below q are kept in order.  The
 * branches here are on public data (rho is in ek), so they leak nothing;
 * see XOF_BLOCKS_MAX for the cap on the standard's open-ended loop.
 *
 * @param a    receives the polynomial
 * @param rho  the 32-byte matrix seed
 * @param b1   the first index byte (the column, j, in Algorithm 13)
 * @param b2   the second index byte (the row, i)
 * @return true, or false if XOF_BLOCKS_MAX blocks gave fewer than 256 coefficients
 */
static bool sample_ntt(poly a, const uint8_t rho[SEED_BYTES], uint8_t b1, uint8_t b2)
{
    shake_t  xof;
    uint8_t  block[SHAKE128_RATE_BYTES];
    unsigned n = 0;

    shake128_init(&xof);
    shake_absorb(&xof, rho, SEED_BYTES);
    shake_absorb(&xof, &b1, 1);
    shake_absorb(&xof, &b2, 1);
    for (unsigned b = 0; b < XOF_BLOCKS_MAX && n < N; b++) {
        shake_squeeze(&xof, block, sizeof block);
        for (unsigned k = 0; k < sizeof block && n < N; k += 3) {
            uint16_t d1 = (uint16_t)(block[k] | ((block[k + 1] & 0x0F) << 8));   /* low 12 bits of the 24 */
            uint16_t d2 = (uint16_t)((block[k + 1] >> 4) | (block[k + 2] << 4)); /* high 12 bits          */
            if (d1 < Q) {
                a[n++] = d1;
            }
            if (d2 < Q && n < N) {
                a[n++] = d2;
            }
        }
    }
    secure_zero(&xof, sizeof xof);
    secure_zero(block, sizeof block);
    return n == N;
}

/**
 * SamplePolyCBD_2 of PRF_2(sigma, nonce) (Algorithm 8 and equation 4.3):
 * a polynomial with coefficients in -2 ... 2 from 128 bytes of
 * SHAKE256(sigma || nonce).  Each coefficient is (b0 + b1) - (b2 + b3) for
 * four consecutive bits; the adjacent-bit sums are formed for 16 pairs at
 * once by masking alternate bits.
 *
 * @param f      receives the polynomial, coefficients reduced into [0, q)
 * @param sigma  the 32-byte seed
 * @param nonce  the counter N of Algorithms 13 and 14
 */
static void sample_poly_cbd(poly f, const uint8_t sigma[SEED_BYTES], uint8_t nonce)
{
    shake_t prf;
    uint8_t bytes[64 * ETA];

    shake256_init(&prf);
    shake_absorb(&prf, sigma, SEED_BYTES);
    shake_absorb(&prf, &nonce, 1);
    shake_squeeze(&prf, bytes, sizeof bytes);
    for (unsigned i = 0; i < N / 8; i++) {                               /* 4 bytes -> 8 coefficients */
        uint32_t t = load_u32_le(bytes + 4 * i);
        uint32_t d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);        /* bits 2m, 2m+1 of d = b[2m] + b[2m+1] */
        for (unsigned j = 0; j < 8; j++) {
            uint16_t x = (uint16_t)((d >> (4 * j)) & 3);                  /* b[4j] + b[4j+1]     */
            uint16_t y = (uint16_t)((d >> (4 * j + 2)) & 3);              /* b[4j+2] + b[4j+3]   */
            f[8 * i + j] = fq_sub(x, y);
        }
    }
    secure_zero(&prf, sizeof prf);
    secure_zero(bytes, sizeof bytes);
}

/* ------------------------------------------------------------------------ */
/* §4.3  The number-theoretic transform                                     */
/* ------------------------------------------------------------------------ */

/*
 * ZETAS[i] = 17^BitRev7(i) mod q (FIPS 203 Appendix A), i = 0 ... 127,
 * where 17 is the 256th root of unity the transform is built on and
 * BitRev7 reverses the seven bits of i (BitRev7(1) = 64, so ZETAS[1] =
 * 17^64 = 1729).  Algorithm 9 reads them in order 1 ... 127, Algorithm 10
 * in reverse.  Algorithm 12's gamma_i = 17^(2 BitRev7(i) + 1) comes from
 * the same table: gamma_2j = ZETAS[64 + j] and gamma_2j+1 = q - ZETAS[64 + j],
 * because BitRev7(2j + 1) = BitRev7(2j) + 64 and 17^128 = -1.  The test
 * test_zeta_table_rule regenerates every entry from this rule.
 */
static const uint16_t ZETAS[128] = {
       1, 1729, 2580, 3289, 2642,  630, 1897,  848,
    1062, 1919,  193,  797, 2786, 3260,  569, 1746,
     296, 2447, 1339, 1476, 3046,   56, 2240, 1333,
    1426, 2094,  535, 2882, 2393, 2879, 1974,  821,
     289,  331, 3253, 1756, 1197, 2304, 2277, 2055,
     650, 1977, 2513,  632, 2865,   33, 1320, 1915,
    2319, 1435,  807,  452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481,  648, 2474, 3110, 1227,  910,
      17, 2761,  583, 2649, 1637,  723, 2288, 1100,
    1409, 2662, 3281,  233,  756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847,  952, 1461, 2687,
     939, 2308, 2437, 2388,  733, 2337,  268,  641,
    1584, 2298, 2037, 3220,  375, 2549, 2090, 1645,
    1063,  319, 2773,  757, 2099,  561, 2466, 2594,
    2804, 1092,  403, 1026, 1143, 2150, 2775,  886,
    1722, 1212, 1874, 1029, 2110, 2935,  885, 2154,
};

/**
 * NTT (Algorithm 9), in place: seven layers of Cooley-Tukey butterflies,
 * the span halving from 128 to 2.  All loop bounds are fixed.
 *
 * @param f  the polynomial, replaced by its transform f_hat
 */
static void ntt(poly f)
{
    unsigned i = 1;
    for (unsigned len = 128; len >= 2; len >>= 1) {
        for (unsigned start = 0; start < N; start += 2 * len) {
            uint16_t zeta = ZETAS[i++];
            for (unsigned j = start; j < start + len; j++) {
                uint16_t t   = fq_mul(zeta, f[j + len]);
                f[j + len]   = fq_sub(f[j], t);
                f[j]         = fq_add(f[j], t);
            }
        }
    }
}

/**
 * NTT^-1 (Algorithm 10), in place: the Gentleman-Sande butterflies in the
 * reverse order, then every coefficient times 128^-1.
 *
 * @param f  a transform f_hat, replaced by the polynomial
 */
static void ntt_inverse(poly f)
{
    unsigned i = 127;
    for (unsigned len = 2; len <= 128; len <<= 1) {
        for (unsigned start = 0; start < N; start += 2 * len) {
            uint16_t zeta = ZETAS[i--];
            for (unsigned j = start; j < start + len; j++) {
                uint16_t t   = f[j];
                f[j]         = fq_add(t, f[j + len]);
                f[j + len]   = fq_mul(zeta, fq_sub(f[j + len], t));
            }
        }
    }
    for (unsigned j = 0; j < N; j++) {
        f[j] = fq_mul(f[j], INV_128);
    }
}

/**
 * BaseCaseMultiply (Algorithm 12): the product of two degree-1 polynomials
 * modulo X^2 - gamma, added into c.
 *
 *     c0 += a0 b0 + a1 b1 gamma
 *     c1 += a0 b1 + a1 b0
 *
 * @param c      two coefficients, accumulated into
 * @param a      two coefficients of f_hat
 * @param b      two coefficients of g_hat
 * @param gamma  the root for this pair
 */
static void base_case_multiply_acc(uint16_t c[2], const uint16_t a[2], const uint16_t b[2], uint16_t gamma)
{
    uint32_t a1b1 = fq_reduce((uint32_t)a[1] * b[1]);
    c[0] = fq_add(c[0], fq_reduce((uint32_t)a[0] * b[0] + a1b1 * gamma));          /* each product below 2^24 */
    c[1] = fq_add(c[1], fq_reduce((uint32_t)a[0] * b[1] + (uint32_t)a[1] * b[0]));
}

/**
 * MultiplyNTTs (Algorithm 11), accumulating: h_hat += f_hat o g_hat, as 128
 * base-case products with gamma_i = 17^(2 BitRev7(i) + 1) (see ZETAS).
 * Accumulating saves a scratch polynomial: the callers all sum products.
 *
 * @param h  the accumulator, in the NTT domain
 * @param f  a transform
 * @param g  a transform
 */
static void multiply_ntts_acc(poly h, const poly f, const poly g)
{
    for (unsigned j = 0; j < 64; j++) {
        uint16_t gamma = ZETAS[64 + j];
        base_case_multiply_acc(h + 4 * j,     f + 4 * j,     g + 4 * j,     gamma);                  /* pair 2j     */
        base_case_multiply_acc(h + 4 * j + 2, f + 4 * j + 2, g + 4 * j + 2, (uint16_t)(Q - gamma));  /* pair 2j + 1 */
    }
}

/* ------------------------------------------------------------------------ */
/* §5  K-PKE, the public-key encryption scheme                              */
/* ------------------------------------------------------------------------ */

/**
 * K-PKE.KeyGen (Algorithm 13).  (rho, sigma) = G(d || k); A from rho, s and
 * e from sigma; t_hat = A_hat o s_hat + e_hat.  A is sampled one entry at a
 * time inside the product: row i of t needs A[i][j] = SampleNTT(rho, j, i)
 * for each j (the standard's byte order is column then row).
 *
 * @param d   the 32-byte seed
 * @param ek  receives ByteEncode_12(t_hat) || rho
 * @param dk  receives ByteEncode_12(s_hat)
 * @return false if SampleNTT exceeded its cap (the outputs are then unusable)
 */
static bool pke_keygen(const uint8_t d[SEED_BYTES], uint8_t ek[EK_PKE_BYTES], uint8_t dk[DK_PKE_BYTES])
{
    uint8_t  seed[SEED_BYTES + 1], g[SHA3_512_DIGEST_BYTES];
    poly     s_hat[K], t, a;
    bool     ok = true;

    memcpy(seed, d, SEED_BYTES);
    seed[SEED_BYTES] = K;                  /* step 1: G(d || k), the domain separator the final standard added */
    sha3_512(seed, sizeof seed, g);
    const uint8_t *rho = g, *sigma = g + 32;

    for (unsigned i = 0; i < K; i++) {     /* steps 8-11, 16: s_hat */
        sample_poly_cbd(s_hat[i], sigma, (uint8_t)i);
        ntt(s_hat[i]);
    }
    for (unsigned i = 0; i < K; i++) {     /* steps 12-15, 17, 18: t_hat_i = e_hat_i + sum_j A_hat[i][j] o s_hat_j */
        sample_poly_cbd(t, sigma, (uint8_t)(K + i));
        ntt(t);
        for (unsigned j = 0; j < K; j++) {
            ok &= sample_ntt(a, rho, (uint8_t)j, (uint8_t)i);   /* step 6: A_hat[i, j] <- SampleNTT(rho || j || i) */
            multiply_ntts_acc(t, a, s_hat[j]);
        }
        byte_encode(ek + i * POLY_BYTES, t, 12);                 /* step 19 */
    }
    memcpy(ek + K * POLY_BYTES, rho, SEED_BYTES);
    for (unsigned i = 0; i < K; i++) {
        byte_encode(dk + i * POLY_BYTES, s_hat[i], 12);          /* step 20 */
    }

    secure_zero(seed, sizeof seed);
    secure_zero(g, sizeof g);
    secure_zero(s_hat, sizeof s_hat);
    secure_zero(t, sizeof t);
    secure_zero(a, sizeof a);
    return ok;
}

/**
 * K-PKE.Encrypt (Algorithm 14).  u = A^T y + e1 and v = t^T y + e2 + mu,
 * with y, e1, e2 from PRF(r, N) for N = 0 ... 6.  Entry (i, j) of A^T is
 * A[j][i] = SampleNTT(rho, i, j), again sampled inside the product.
 *
 * @param ek  the encryption key, t_hat || rho (already checked, §7.2)
 * @param m   the 32-byte message
 * @param r   the 32-byte randomness
 * @param c   receives the ciphertext: c1 (u, 960 bytes) || c2 (v, 128 bytes)
 * @return false if SampleNTT exceeded its cap
 */
static bool pke_encrypt(const uint8_t ek[EK_PKE_BYTES], const uint8_t m[SEED_BYTES], const uint8_t r[SEED_BYTES],
                        uint8_t c[U_BYTES + V_BYTES])
{
    const uint8_t *rho = ek + K * POLY_BYTES;
    poly           y_hat[K], acc, a, e;
    bool           ok = true;

    for (unsigned i = 0; i < K; i++) {     /* steps 9-12, 17: y_hat */
        sample_poly_cbd(y_hat[i], r, (uint8_t)i);
        ntt(y_hat[i]);
    }
    for (unsigned i = 0; i < K; i++) {     /* steps 13-15, 18, 21: u_i = NTT^-1(sum_j A_hat[j][i] o y_hat_j) + e1_i */
        memset(acc, 0, sizeof acc);
        for (unsigned j = 0; j < K; j++) {
            ok &= sample_ntt(a, rho, (uint8_t)i, (uint8_t)j);   /* A_hat[j, i] = SampleNTT(rho || i || j) */
            multiply_ntts_acc(acc, a, y_hat[j]);
        }
        ntt_inverse(acc);
        sample_poly_cbd(e, r, (uint8_t)(K + i));
        for (unsigned n = 0; n < N; n++) {
            acc[n] = fq_add(acc[n], e[n]);
        }
        compress_encode(c + i * (N * DU / 8), acc, DU);
    }

    memset(acc, 0, sizeof acc);            /* steps 16, 19, 20, 22: v = NTT^-1(t_hat^T o y_hat) + e2 + mu */
    for (unsigned j = 0; j < K; j++) {
        decode_poly(a, ek + j * POLY_BYTES);                     /* step 2: t_hat_j */
        multiply_ntts_acc(acc, a, y_hat[j]);
    }
    ntt_inverse(acc);
    sample_poly_cbd(e, r, (uint8_t)(2 * K));
    for (unsigned n = 0; n < N; n++) {
        uint16_t mu = (uint16_t)(((m[n >> 3] >> (n & 7)) & 1u) * decompress(1, 1));   /* Decompress_1(ByteDecode_1(m)): 0 or 1665 */
        acc[n] = fq_add(fq_add(acc[n], e[n]), mu);
    }
    compress_encode(c + U_BYTES, acc, DV);

    secure_zero(y_hat, sizeof y_hat);
    secure_zero(acc, sizeof acc);
    secure_zero(a, sizeof a);
    secure_zero(e, sizeof e);
    return ok;
}

/**
 * K-PKE.Decrypt (Algorithm 15).  w = v - NTT^-1(s_hat^T o NTT(u)), and each
 * message bit is Compress_1 of a coefficient of w: 1 if it is nearer to
 * q / 2 than to 0.
 *
 * @param dk  s_hat, encoded
 * @param c   the ciphertext
 * @param m   receives the 32-byte message
 */
static void pke_decrypt(const uint8_t dk[DK_PKE_BYTES], const uint8_t c[U_BYTES + V_BYTES], uint8_t m[SEED_BYTES])
{
    poly acc, u, s;

    memset(acc, 0, sizeof acc);
    for (unsigned i = 0; i < K; i++) {     /* steps 3, 5, 6: s_hat^T o NTT(u) */
        decode_decompress(u, c + i * (N * DU / 8), DU);
        ntt(u);
        decode_poly(s, dk + i * POLY_BYTES);
        multiply_ntts_acc(acc, s, u);
    }
    ntt_inverse(acc);
    decode_decompress(u, c + U_BYTES, DV);                       /* step 4: v */
    for (unsigned n = 0; n < N; n++) {
        u[n] = fq_sub(u[n], acc[n]);                             /* w = v - s^T u */
    }
    compress_encode(m, u, 1);                                    /* step 7 */

    secure_zero(acc, sizeof acc);
    secure_zero(u, sizeof u);
    secure_zero(s, sizeof s);
}

/* ------------------------------------------------------------------------ */
/* §6 and §7  ML-KEM                                                        */
/* ------------------------------------------------------------------------ */

bool mlkem768_keygen(const uint8_t d[MLKEM768_SEED_BYTES], const uint8_t z[MLKEM768_SEED_BYTES],
                     uint8_t ek[MLKEM768_EK_BYTES], uint8_t dk[MLKEM768_DK_BYTES])
{
    /* Algorithm 16: dk = dk_PKE || ek || H(ek) || z */
    bool ok = pke_keygen(d, ek, dk);
    memcpy(dk + DK_EK_OFFSET, ek, EK_PKE_BYTES);
    sha3_256(ek, EK_PKE_BYTES, dk + DK_H_OFFSET);
    memcpy(dk + DK_Z_OFFSET, z, SEED_BYTES);
    if (!ok) {
        secure_zero(ek, MLKEM768_EK_BYTES);
        secure_zero(dk, MLKEM768_DK_BYTES);
    }
    return ok;
}

/**
 * The encapsulation key check of §7.2: ByteEncode_12(ByteDecode_12(ek))
 * must give ek back, which is to say every 12-bit value is below q.  ek is
 * public, so the outcome may be branched on.
 */
static bool ek_is_reduced(const uint8_t ek[EK_PKE_BYTES])
{
    poly     t;
    uint32_t out_of_range = 0;
    for (unsigned i = 0; i < K; i++) {
        byte_decode(t, ek + i * POLY_BYTES, 12);
        for (unsigned n = 0; n < N; n++) {
            out_of_range |= ((uint32_t)Q - 1 - t[n]) >> 31;      /* wraps, setting the top bit, when t[n] >= q */
        }
    }
    return out_of_range == 0;
}

bool mlkem768_encaps(const uint8_t ek[MLKEM768_EK_BYTES], const uint8_t m[MLKEM768_SEED_BYTES],
                     uint8_t ct[MLKEM768_CT_BYTES], uint8_t ss[MLKEM768_SS_BYTES])
{
    if (!ek_is_reduced(ek)) {
        memset(ct, 0, MLKEM768_CT_BYTES);
        memset(ss, 0, MLKEM768_SS_BYTES);
        return false;
    }

    /* Algorithm 17: (K, r) = G(m || H(ek)); c = K-PKE.Encrypt(ek, m, r) */
    uint8_t in[2 * SEED_BYTES], g[SHA3_512_DIGEST_BYTES];
    memcpy(in, m, SEED_BYTES);
    sha3_256(ek, EK_PKE_BYTES, in + SEED_BYTES);
    sha3_512(in, sizeof in, g);
    bool ok = pke_encrypt(ek, m, g + 32, ct);
    memcpy(ss, g, MLKEM768_SS_BYTES);
    if (!ok) {
        secure_zero(ct, MLKEM768_CT_BYTES);
        secure_zero(ss, MLKEM768_SS_BYTES);
    }

    secure_zero(in, sizeof in);
    secure_zero(g, sizeof g);
    return ok;
}

bool mlkem768_decaps(const uint8_t dk[MLKEM768_DK_BYTES], const uint8_t ct[MLKEM768_CT_BYTES],
                     uint8_t ss[MLKEM768_SS_BYTES])
{
    const uint8_t *dk_pke = dk, *ek = dk + DK_EK_OFFSET, *h = dk + DK_H_OFFSET, *z = dk + DK_Z_OFFSET;

    /* §7.3 hash check: H(ek) must be the stored h, or dk is corrupt.  (The key is the caller's own, so a mismatch is not secret.) */
    uint8_t hash[SHA3_256_DIGEST_BYTES];
    sha3_256(ek, EK_PKE_BYTES, hash);
    if (!ct_equal(hash, h, sizeof hash)) {
        memset(ss, 0, MLKEM768_SS_BYTES);
        return false;
    }

    /* Algorithm 18 */
    uint8_t in[2 * SEED_BYTES], g[SHA3_512_DIGEST_BYTES], k_bar[MLKEM768_SS_BYTES], c2[MLKEM768_CT_BYTES];
    shake_t j;

    pke_decrypt(dk_pke, ct, in);                                 /* step 5: m'                 */
    memcpy(in + SEED_BYTES, h, SEED_BYTES);
    sha3_512(in, sizeof in, g);                                  /* step 6: (K', r') = G(m' || h) */
    shake256_init(&j);                                           /* step 7: K_bar = J(z || c)   */
    shake_absorb(&j, z, SEED_BYTES);
    shake_absorb(&j, ct, MLKEM768_CT_BYTES);
    shake_squeeze(&j, k_bar, sizeof k_bar);
    bool ok = pke_encrypt(ek, in, g + 32, c2);                   /* step 8: c' = Encrypt(ek, m', r') */

    /*
     * Steps 9-10, implicit rejection: K' if c' == c, else K_bar.  The
     * comparison is constant-time and the choice is made by a mask over all
     * 32 bytes, so a forged ciphertext takes the same time as a valid one.
     * A careless version writes `if (memcmp(c, c2, ...) != 0)`.
     */
    uint8_t mask = (uint8_t)(0u - (unsigned)!ct_equal(ct, c2, MLKEM768_CT_BYTES));   /* all ones if they differ */
    for (unsigned i = 0; i < MLKEM768_SS_BYTES; i++) {
        ss[i] = (uint8_t)((g[i] & (uint8_t)~mask) | (k_bar[i] & mask));
    }
    if (!ok) {
        secure_zero(ss, MLKEM768_SS_BYTES);
    }

    secure_zero(in, sizeof in);
    secure_zero(g, sizeof g);
    secure_zero(k_bar, sizeof k_bar);
    secure_zero(c2, sizeof c2);
    secure_zero(&j, sizeof j);
    secure_zero(hash, sizeof hash);
    return ok;
}
