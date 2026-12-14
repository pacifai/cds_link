/*
 * poly1305.c -- Poly1305 one-time authenticator (the AEAD's MAC).
 *
 * See poly1305.h.  RFC 8439 §2.5, in the 26-bit-limb form of
 * poly1305-donna-32.
 *
 * How it works.  Poly1305 computes a 16-byte tag from a 32-byte one-time key
 * and a message; without the key, a valid tag can be guessed only with
 * negligible probability.  All numbers are little-endian, and arithmetic is
 * modulo the prime p = 2^130 - 5.
 *
 *   - Split the key into two 16-byte numbers: r (bytes 0-15), with 22 fixed
 *     bits cleared ("clamping", which keeps the arithmetic fast), and
 *     s (bytes 16-31).
 *   - Start an accumulator h at 0.
 *   - For each 16-byte block of the message (the last may be shorter), read
 *     the block as a number, add 2^(8 * block length) (a 1 byte just past
 *     its end, so trailing zeros count), add it to h, and set
 *     h = h * r mod p.
 *   - The tag is (h + s) mod 2^128.
 *
 * In effect the message is a polynomial evaluated at the secret point r,
 * then hidden by adding s.  A key must authenticate only one message (two
 * tags under one key reveal r), so the AEAD derives a fresh key per nonce.
 *
 * Numbers are five 26-bit limbs: n = h0 + h1*2^26 + ... + h4*2^104.
 * Since 2^130 = 5 (mod p), a carry out of h4 re-enters h0 times 5, and
 * product terms past 2^130 use 5*r_j instead of r_j (the s1..s4 locals in
 * absorb(); unrelated to ctx->s, the key's s half).
 *
 * Constant time: no data-dependent branches or lookups.
 */

#include <stdbool.h>
#include <string.h>

#include "poly1305.h"
#include "bytes.h"

enum { LIMB_BITS = 26 };
#define LIMB_MASK 0x3ffffffu

/* ------------------------------------------------------------------------ */
/* Setup                                                                    */
/* ------------------------------------------------------------------------ */

/** Splits the key into the clamped multiplier r and the addend s; zeroes the accumulator h. */
void poly1305_init(poly1305_t *ctx, const uint8_t key[POLY1305_KEY_BYTES])
{
    /*
     * r, clamped (§2.5: the top four bits of bytes 3, 7, 11, 15 and the
     * bottom two of bytes 4, 8, 12 are cleared), read directly into 26-bit
     * limbs.  The masks below are the clamp and the limb split combined.
     */
    ctx->r[0] = (load_u32_le(key + 0))       & 0x3ffffff;
    ctx->r[1] = (load_u32_le(key + 3) >> 2)  & 0x3ffff03;
    ctx->r[2] = (load_u32_le(key + 6) >> 4)  & 0x3ffc0ff;
    ctx->r[3] = (load_u32_le(key + 9) >> 6)  & 0x3f03fff;
    ctx->r[4] = (load_u32_le(key + 12) >> 8) & 0x00fffff;

    for (int i = 0; i < 4; i++) {
        ctx->s[i] = load_u32_le(key + 16 + 4 * i);
    }
    memset(ctx->h, 0, sizeof ctx->h);
    ctx->block_used = 0;
}

/* ------------------------------------------------------------------------ */
/* Absorbing                                                                */
/* ------------------------------------------------------------------------ */

/**
 * Mixes one 16-byte message block into the running value ctx->h:
 *
 *     ctx->h = (ctx->h + m) * ctx->r   mod (2^130 - 5)
 *
 * where m is the block read as a little-endian number, plus one extra 1 bit
 * just above its last byte.  That bit keeps a block that ends in zero bytes
 * from looking the same as a shorter one.
 *
 * @param ctx         holds r (read) and h (updated)
 * @param block       the 16 message bytes
 * @param full_block  true for a full block: adds the extra bit (2^128);
 *                    false for the short last block, which poly1305_final()
 *                    has already padded with a 1 byte right after the data
 *                    that serves as the extra bit
 */
static void absorb(poly1305_t *ctx, const uint8_t block[POLY1305_BLOCK_BYTES], bool full_block)
{
    uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2], r3 = ctx->r[3], r4 = ctx->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;   /* r_i * 2^130 == r_i * 5 */
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];

    /*
     * h += m, with the block split into 26-bit limbs.  The top limb holds
     * bits 104 and up, so bytes 13-15 fill its bits 0-23 and the extra
     * 2^128 bit is its bit 24.
     */
    h0 += (load_u32_le(block + 0))       & LIMB_MASK;
    h1 += (load_u32_le(block + 3) >> 2)  & LIMB_MASK;
    h2 += (load_u32_le(block + 6) >> 4)  & LIMB_MASK;
    h3 += (load_u32_le(block + 9) >> 6)  & LIMB_MASK;
    h4 += (load_u32_le(block + 12) >> 8) | ((uint32_t)full_block << 24);

    /* h *= r, schoolbook, with the terms that would pass 2^130 wrapped by 5. */
    uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

    /* Partial carry: each limb back below 2^26 (plus a small excess that the next block absorbs). */
    uint32_t c;
    c = (uint32_t)(d0 >> LIMB_BITS); h0 = (uint32_t)d0 & LIMB_MASK; d1 += c;
    c = (uint32_t)(d1 >> LIMB_BITS); h1 = (uint32_t)d1 & LIMB_MASK; d2 += c;
    c = (uint32_t)(d2 >> LIMB_BITS); h2 = (uint32_t)d2 & LIMB_MASK; d3 += c;
    c = (uint32_t)(d3 >> LIMB_BITS); h3 = (uint32_t)d3 & LIMB_MASK; d4 += c;
    c = (uint32_t)(d4 >> LIMB_BITS); h4 = (uint32_t)d4 & LIMB_MASK;
    h0 += c * 5;                                        /* the carry out of 2^130 wraps as 5 */
    c = h0 >> LIMB_BITS; h0 &= LIMB_MASK; h1 += c;

    ctx->h[0] = h0; ctx->h[1] = h1; ctx->h[2] = h2; ctx->h[3] = h3; ctx->h[4] = h4;
}

/** Folds each complete 16-byte block into the accumulator; holds any leftover bytes for the next call. */
void poly1305_update(poly1305_t *ctx, const uint8_t *data, size_t length)
{
    /* Finish a partial block left from the previous call. */
    if (ctx->block_used > 0) {
        size_t take = POLY1305_BLOCK_BYTES - ctx->block_used;
        if (take > length) {
            take = length;
        }
        memcpy(ctx->block + ctx->block_used, data, take);
        ctx->block_used += take;
        data   += take;
        length -= take;
        if (ctx->block_used < POLY1305_BLOCK_BYTES) {
            return;
        }
        absorb(ctx, ctx->block, true);
        ctx->block_used = 0;
    }

    /* Whole blocks straight from the input. */
    while (length >= POLY1305_BLOCK_BYTES) {
        absorb(ctx, data, true);
        data   += POLY1305_BLOCK_BYTES;
        length -= POLY1305_BLOCK_BYTES;
    }

    /* Keep the remainder for next time. */
    if (length > 0) {
        memcpy(ctx->block, data, length);
        ctx->block_used = length;
    }
}

/* ------------------------------------------------------------------------ */
/* Finishing                                                                */
/* ------------------------------------------------------------------------ */

/** Folds in the padded leftover bytes, reduces the accumulator mod p, adds s to get the tag, wipes ctx. */
void poly1305_final(poly1305_t *ctx, uint8_t tag[POLY1305_TAG_BYTES])
{
    /* A partial last block: append the 1 byte, pad with zeros, no high bit. */
    if (ctx->block_used > 0) {
        ctx->block[ctx->block_used++] = 1;
        memset(ctx->block + ctx->block_used, 0, POLY1305_BLOCK_BYTES - ctx->block_used);
        absorb(ctx, ctx->block, false);
    }

    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];
    uint32_t c;

    /* Full carry, so that each limb is below 2^26 and h < 2 * p. */
    c = h1 >> LIMB_BITS; h1 &= LIMB_MASK; h2 += c;
    c = h2 >> LIMB_BITS; h2 &= LIMB_MASK; h3 += c;
    c = h3 >> LIMB_BITS; h3 &= LIMB_MASK; h4 += c;
    c = h4 >> LIMB_BITS; h4 &= LIMB_MASK; h0 += c * 5;
    c = h0 >> LIMB_BITS; h0 &= LIMB_MASK; h1 += c;

    /*
     * Reduce to h mod p: compute g = h - p = h + 5 - 2^130 and pick g if it
     * did not go negative (h >= p), else keep h.  The pick is by mask, not
     * by branch, so the time does not depend on h.
     */
    uint32_t g0, g1, g2, g3, g4;
    g0 = h0 + 5; c = g0 >> LIMB_BITS; g0 &= LIMB_MASK;
    g1 = h1 + c; c = g1 >> LIMB_BITS; g1 &= LIMB_MASK;
    g2 = h2 + c; c = g2 >> LIMB_BITS; g2 &= LIMB_MASK;
    g3 = h3 + c; c = g3 >> LIMB_BITS; g3 &= LIMB_MASK;
    g4 = h4 + c - (1u << LIMB_BITS);                    /* subtract 2^130: bit 26 of the top limb */

    uint32_t select_g = (g4 >> 31) - 1;                 /* all ones if g4 did not borrow (h >= p) */
    uint32_t select_h = ~select_g;
    h0 = (h0 & select_h) | (g0 & select_g);
    h1 = (h1 & select_h) | (g1 & select_g);
    h2 = (h2 & select_h) | (g2 & select_g);
    h3 = (h3 & select_h) | (g3 & select_g);
    h4 = (h4 & select_h) | (g4 & select_g);

    /* Repack the low 128 bits of h as four 32-bit words. */
    uint32_t w0 = (h0        | (h1 << 26));
    uint32_t w1 = ((h1 >> 6) | (h2 << 20));
    uint32_t w2 = ((h2 >> 12) | (h3 << 14));
    uint32_t w3 = ((h3 >> 18) | (h4 << 8));

    /* tag = (h + s) mod 2^128, with carries between the words. */
    uint64_t f;
    f = (uint64_t)w0 + ctx->s[0];             w0 = (uint32_t)f;
    f = (uint64_t)w1 + ctx->s[1] + (f >> 32); w1 = (uint32_t)f;
    f = (uint64_t)w2 + ctx->s[2] + (f >> 32); w2 = (uint32_t)f;
    f = (uint64_t)w3 + ctx->s[3] + (f >> 32); w3 = (uint32_t)f;

    store_u32_le(tag + 0,  w0);
    store_u32_le(tag + 4,  w1);
    store_u32_le(tag + 8,  w2);
    store_u32_le(tag + 12, w3);

    secure_zero(ctx, sizeof *ctx);
}

/** Tags a whole message in one call (init, update, final). */
void poly1305(const uint8_t key[POLY1305_KEY_BYTES], const uint8_t *data, size_t length,
              uint8_t tag[POLY1305_TAG_BYTES])
{
    poly1305_t ctx;
    poly1305_init(&ctx, key);
    poly1305_update(&ctx, data, length);
    poly1305_final(&ctx, tag);
}
