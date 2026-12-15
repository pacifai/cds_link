/*
 * chacha20.h -- the ChaCha20 stream cipher (RFC 8439 §2.1-2.4).
 *
 * A 32-byte key, a 12-byte nonce and a 32-bit block counter select a 64-byte
 * block of keystream; the ciphertext is plaintext XOR keystream.  There are
 * no lookup tables and no data-dependent branches: twenty rounds of 32-bit
 * add, rotate and XOR, which is why its timing cannot leak the key and why
 * it maps cleanly onto hardware.
 *
 * On its own ChaCha20 gives confidentiality only; chacha20poly1305.h adds
 * authentication, and is what the protocol uses.
 *
 * See src/chacha20.c.
 */

#ifndef CHACHA20_H
#define CHACHA20_H

#include <stddef.h>
#include <stdint.h>

enum {
    CHACHA20_KEY_BYTES   = 32,
    CHACHA20_NONCE_BYTES = 12,
    CHACHA20_BLOCK_BYTES = 64
};

/**
 * Encrypts or decrypts (the same operation) by XOR with the keystream
 * starting at block `counter` (RFC 8439 §2.4).  The keystream is wiped
 * before returning.
 *
 * @param key      the key
 * @param counter  first block number
 * @param nonce    the nonce; never reuse a (key, nonce) pair for two messages
 * @param in       input bytes
 * @param out      receives `length` output bytes; may equal `in`
 * @param length   bytes to process
 */
void chacha20_xor(const uint8_t key[CHACHA20_KEY_BYTES], uint32_t counter,
                  const uint8_t nonce[CHACHA20_NONCE_BYTES],
                  const uint8_t *in, uint8_t *out, size_t length);

/**
 * Produces one 64-byte block of keystream (RFC 8439 §2.3).  The AEAD
 * calls this directly for the Poly1305 key.
 *
 * @param key      the key
 * @param counter  block number; the AEAD uses 0 for the Poly1305 key and
 *                 1, 2, ... for the message
 * @param nonce    the nonce
 * @param block    receives CHACHA20_BLOCK_BYTES bytes of keystream
 */
void chacha20_block(const uint8_t key[CHACHA20_KEY_BYTES], uint32_t counter,
                    const uint8_t nonce[CHACHA20_NONCE_BYTES], uint8_t block[CHACHA20_BLOCK_BYTES]);

#endif /* CHACHA20_H */
