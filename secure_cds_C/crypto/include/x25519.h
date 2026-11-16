/*
 * x25519.h -- X25519 key agreement (RFC 7748): the classical half of the
 * protocol's key exchange.
 *
 * Each side has a 32-byte secret scalar; its public key is the scalar times
 * the base point (u = 9) on Curve25519, and the shared secret is one side's
 * scalar times the other's public key.  The protocol uses it for the static
 * identity keys and for each generation's ephemeral keys (secure_link.py,
 * `x25519_keypair` and `x25519`, lines 167-174).
 *
 * The implementation is the TweetNaCl form: a field element is sixteen
 * 16-bit limbs held in int64_t, so that products fit with room to spare,
 * and the scalar multiplication is a Montgomery ladder of exactly 255 steps
 * whose swaps are done by mask.  Nothing branches on, or indexes memory by,
 * a secret.  It is about a hundred lines and meant to be read against the
 * RFC; it is not fast, and does not need to be (a few operations per key
 * generation, about once a second).
 *
 * See src/x25519.c.
 */

#ifndef X25519_H
#define X25519_H

#include <stdint.h>

enum { X25519_BYTES = 32 };   /* scalars, public keys and shared secrets are all 32 bytes */

/**
 * Scalar multiplication (RFC 7748 §5): the shared secret, or any point times
 * a scalar.  The scalar is clamped as the RFC requires, so any 32 random
 * bytes are a valid secret key.
 *
 * @param out     receives the 32-byte result
 * @param scalar  the secret key
 * @param point   the other side's public key (a u-coordinate)
 */
void x25519(uint8_t out[X25519_BYTES], const uint8_t scalar[X25519_BYTES], const uint8_t point[X25519_BYTES]);

/**
 * The public key for a secret key: x25519 with the base point u = 9
 * (RFC 7748 §6.1).
 *
 * @param public_key  receives 32 bytes
 * @param secret_key  the secret scalar
 */
void x25519_base(uint8_t public_key[X25519_BYTES], const uint8_t secret_key[X25519_BYTES]);

#endif /* X25519_H */
