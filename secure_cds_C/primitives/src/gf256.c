/*
 * gf256.c -- GF(2^8) arithmetic (polynomial 0x11D) for the Reed-Solomon code.
 *
 * See gf256.h for what the field is.  This file is how.
 */

#include <stdbool.h>

#include "gf256.h"

uint8_t GF_EXP[2 * GF_ORDER];
uint8_t GF_LOG[GF_ORDER];

/* ------------------------------------------------------------------------ */
/* Tables                                                                   */
/* ------------------------------------------------------------------------ */

void gf256_init(void)
{
    static bool built;   /* the tables are built once: later calls change nothing */
    if (built) {
        return;
    }
    /*
     * Walk the powers of 2: x starts at 2^0 = 1, and each step multiplies by
     * 2 (shift left), reducing by the primitive polynomial when the x^8 bit
     * appears.  The same loop as `_init_gf` in secure_link.py.
     */
    uint32_t x = 1;
    for (int i = 0; i < GF_MULTIPLICATIVE_ORDER; i++) {
        GF_EXP[i] = (uint8_t)x;
        GF_LOG[x] = (uint8_t)i;
        x <<= 1;
        if (x & 0x100) {
            x ^= GF_PRIMITIVE_POLYNOMIAL;
        }
    }
    /* Second copy, so that an index up to 508 needs no reduction. */
    for (int i = GF_MULTIPLICATIVE_ORDER; i < 2 * GF_ORDER; i++) {
        GF_EXP[i] = GF_EXP[i - GF_MULTIPLICATIVE_ORDER];
    }
    GF_LOG[0] = 0;   /* no logarithm of 0; never read by the functions below */
    built = true;
}

/* ------------------------------------------------------------------------ */
/* Arithmetic                                                               */
/* ------------------------------------------------------------------------ */

uint8_t gf_mul(uint8_t a, uint8_t b)
{
    if (a == 0 || b == 0) {
        return 0;   /* 0 has no logarithm, so the table cannot express this case */
    }
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

uint8_t gf_mul_bitwise(uint8_t a, uint8_t b)
{
    uint32_t product = 0;
    uint32_t shifted = a;
    for (int bit = 0; bit < 8; bit++) {
        /* Add `a * x^bit` to the product if bit `bit` of b is set.  The mask
         * (0 or 0xFF) replaces a branch, so every step costs the same. */
        uint32_t mask = 0u - ((b >> bit) & 1u);
        product ^= shifted & mask;
        /* a * x^(bit+1), reduced: if the x^8 term appeared, subtract (XOR) the polynomial. */
        shifted <<= 1;
        shifted ^= GF_PRIMITIVE_POLYNOMIAL & (0u - ((shifted >> 8) & 1u));
    }
    return (uint8_t)product;
}

void gf_mul_add_row(uint8_t *dest, const uint8_t *src, uint8_t c, size_t length)
{
    /* c * x for each byte x of src, as the XOR of c * 2^bit over the set bits of x.  The eight
     * multiples of the public coefficient are computed once; each byte then costs eight masked
     * XORs, with no table indexed by, and no branch on, the (secret) data. */
    uint8_t multiple[8];
    for (int bit = 0; bit < 8; bit++) {
        multiple[bit] = gf_mul_bitwise(c, (uint8_t)(1u << bit));
    }
    for (size_t b = 0; b < length; b++) {
        uint8_t x = src[b], product = 0;
        for (int bit = 0; bit < 8; bit++) {
            product ^= multiple[bit] & (uint8_t)(0u - ((x >> bit) & 1u));
        }
        dest[b] ^= product;
    }
}

uint8_t gf_inv(uint8_t a)
{
    /* a = 2^log a, so a^-1 = 2^(255 - log a); GF_EXP[255] = GF_EXP[0] = 1 when log a is 0. */
    return GF_EXP[GF_MULTIPLICATIVE_ORDER - GF_LOG[a]];
}
