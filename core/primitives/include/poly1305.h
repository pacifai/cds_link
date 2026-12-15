/*
 * poly1305.h -- the Poly1305 one-time authenticator (RFC 8439 §2.5).
 *
 * The message is read as 16-byte blocks, each with a 1 appended as a 17th
 * byte, and evaluated as a polynomial at the secret point r modulo the
 * prime 2^130 - 5; the secret s is added at the end and the low 128 bits
 * are the tag.  The key (r, s) must be used for one message only, which
 * the AEAD guarantees by deriving it from the nonce.
 *
 * Arithmetic is in five 26-bit limbs, so that every product of two limbs
 * fits a 64-bit word with room for the sums: 32 x 32 -> 64-bit multiplies
 * are the only wide operation, and there are no data-dependent branches.
 *
 * See src/poly1305.c.
 */

#ifndef POLY1305_H
#define POLY1305_H

#include <stddef.h>
#include <stdint.h>

enum {
    POLY1305_KEY_BYTES   = 32,   /* r (16 bytes, clamped) then s (16 bytes) */
    POLY1305_TAG_BYTES   = 16,
    POLY1305_BLOCK_BYTES = 16
};

/* Authenticator in progress.  Set up with poly1305_init(); treat the fields as private. */
typedef struct {
    uint32_t r[5];                          /* the point, clamped, in 26-bit limbs     */
    uint32_t s[4];                          /* the final addend, as 32-bit words       */
    uint32_t h[5];                          /* the accumulator, in 26-bit limbs        */
    uint8_t  block[POLY1305_BLOCK_BYTES];   /* bytes received but not yet absorbed     */
    size_t   block_used;                    /* how many of block[] are filled          */
} poly1305_t;

/**
 * Computes the tag of one buffer: init, update, final.
 *
 * @param key     the one-time key
 * @param data    the message
 * @param length  bytes of message
 * @param tag     receives POLY1305_TAG_BYTES bytes
 */
void poly1305(const uint8_t key[POLY1305_KEY_BYTES], const uint8_t *data, size_t length,
              uint8_t tag[POLY1305_TAG_BYTES]);

/**
 * Starts an authenticator under a one-time key (RFC 8439 §2.5: r is
 * clamped, s is kept).
 *
 * @param ctx  the authenticator to set up
 * @param key  POLY1305_KEY_BYTES bytes, used for this one message only
 */
void poly1305_init(poly1305_t *ctx, const uint8_t key[POLY1305_KEY_BYTES]);

/**
 * Feeds message bytes.  May be called any number of times.
 *
 * @param ctx     an authenticator started with poly1305_init()
 * @param data    the bytes; not read if `length` is 0
 * @param length  how many
 */
void poly1305_update(poly1305_t *ctx, const uint8_t *data, size_t length);

/**
 * Absorbs any partial last block, reduces, adds s and writes the tag.  The
 * context is zeroed afterward.
 *
 * @param ctx  the authenticator
 * @param tag  receives POLY1305_TAG_BYTES bytes
 */
void poly1305_final(poly1305_t *ctx, uint8_t tag[POLY1305_TAG_BYTES]);

#endif /* POLY1305_H */
