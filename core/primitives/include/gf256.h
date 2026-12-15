/*
 * gf256.h -- arithmetic in GF(2^8), the field the Reed-Solomon code works in.
 *
 * A field element is one byte.  Addition is XOR.  Multiplication is
 * polynomial multiplication modulo the primitive polynomial
 *
 *     x^8 + x^4 + x^3 + x^2 + 1       (0x11D)
 *
 * with 2 (the polynomial x) as the generator: its powers 2^0, 2^1, ... 2^254
 * run through every non-zero element once.  These are the same choices as
 * the Python reference (secure_link.py, `_PRIM` and `_init_gf`),
 * so the two implementations compute identical repair symbols.
 *
 * Three multiplications are provided:
 *   gf_mul          by logarithm tables, as the Python does.  It branches on
 *                   a zero operand and indexes tables by the operands, so
 *                   its timing depends on them: use it on public values only
 *                   (the code's coefficients, the decoder's matrix).
 *   gf_mul_bitwise  shift-and-reduce, eight fixed steps of AND, XOR and
 *                   shift with no tables.  This is the form that maps
 *                   directly onto hardware, and the reference the tests
 *                   check gf_mul against.
 *   gf_mul_add_row  dest ^= c * src over a row of bytes, constant-time in
 *                   the bytes of src: what the Reed-Solomon code runs on
 *                   plaintext symbols.
 *
 * See src/gf256.c.
 */

#ifndef GF256_H
#define GF256_H

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------------ */
/* Constants                                                                */
/* ------------------------------------------------------------------------ */

enum {
    GF_PRIMITIVE_POLYNOMIAL = 0x11D,  /* x^8 + x^4 + x^3 + x^2 + 1; the 0x100 bit is x^8 */
    GF_ORDER                = 256,    /* elements in the field                            */
    GF_MULTIPLICATIVE_ORDER = 255     /* non-zero elements: 2^255 == 1                    */
};

/* ------------------------------------------------------------------------ */
/* Tables                                                                   */
/* ------------------------------------------------------------------------ */

/*
 * GF_EXP[i] = 2^i for i in 0 ... 254, repeated once more in 255 ... 509 so
 * that GF_EXP[GF_LOG[a] + GF_LOG[b]] never needs a reduction modulo 255
 * (the sum of two logarithms is at most 508).  GF_LOG[GF_EXP[i]] = i;
 * GF_LOG[0] is unused and left 0.  Filled by gf256_init().
 */
extern uint8_t GF_EXP[2 * GF_ORDER];
extern uint8_t GF_LOG[GF_ORDER];

/* ------------------------------------------------------------------------ */
/* Functions                                                                */
/* ------------------------------------------------------------------------ */

/**
 * Fills GF_EXP and GF_LOG.  Call once before gf_mul or gf_inv (the other
 * functions use no tables); later calls do nothing.  Mirrors `_init_gf` in
 * secure_link.py.
 */
void gf256_init(void);

/**
 * Adds a scaled row: dest[b] ^= c * src[b] for every b < length.  Constant
 * time in src (no table lookup indexed by, and no branch on, its bytes); c is
 * public.
 *
 * @param dest    the row to add into
 * @param src     the row to scale (may be secret)
 * @param c       the coefficient
 * @param length  bytes in each row
 */
void gf_mul_add_row(uint8_t *dest, const uint8_t *src, uint8_t c, size_t length);

/**
 * Multiplies by table lookup: 2^(log a + log b), or 0 if either factor is 0.
 * Not constant-time: public values only.  Mirrors `_gf_mul` in secure_link.py.
 *
 * @param a  a field element
 * @param b  a field element
 * @return the product
 */
uint8_t gf_mul(uint8_t a, uint8_t b);

/**
 * Returns the multiplicative inverse, 2^(255 - log a), by table lookup.
 * Mirrors `gf_inv` in secure_link.py.
 *
 * @param a  a non-zero field element (0 has no inverse; gf_inv(0) returns a
 *           meaningless 1, as in the Python)
 * @return the inverse
 */
uint8_t gf_inv(uint8_t a);

/**
 * Multiplies without tables, in constant time: for each bit of `b`, from the
 * lowest, XOR in `a` if the bit is set, then shift `a` left and reduce by the
 * primitive polynomial if it overflowed 8 bits.  The reference gf_mul is
 * tested against.
 *
 * @param a  a field element
 * @param b  a field element
 * @return the product
 */
uint8_t gf_mul_bitwise(uint8_t a, uint8_t b);

#endif /* GF256_H */
