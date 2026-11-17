/*
 * chacha20poly1305.c -- see chacha20poly1305.h.  RFC 8439 §2.6 (the one-time
 * key) and §2.8 (the construction).
 */

#include "chacha20poly1305.h"

#include <string.h>

#include "bytes.h"

/* ------------------------------------------------------------------------ */
/* The tag                                                                  */
/* ------------------------------------------------------------------------ */

/**
 * Computes the Poly1305 tag of §2.8: over aad, zero padding to 16 bytes,
 * ciphertext, zero padding to 16 bytes, then the two lengths as 64-bit
 * little-endian numbers.
 *
 * @param key         the AEAD key
 * @param nonce       the nonce
 * @param aad         associated data
 * @param aad_len     bytes of aad
 * @param ciphertext  the ciphertext
 * @param length      bytes of ciphertext
 * @param tag         receives the tag
 */
static void compute_tag(const uint8_t key[AEAD_KEY_BYTES], const uint8_t nonce[AEAD_NONCE_BYTES],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ciphertext, size_t length,
                        uint8_t tag[AEAD_TAG_BYTES])
{
    static const uint8_t zeros[16] = {0};
    uint8_t    lengths[16];
    uint8_t    block0[CHACHA20_BLOCK_BYTES];
    poly1305_t mac;

    /* One-time key (§2.6): the first 32 bytes of ChaCha20 block 0. */
    chacha20_block(key, 0, nonce, block0);
    poly1305_init(&mac, block0);
    secure_zero(block0, sizeof block0);

    poly1305_update(&mac, aad, aad_len);
    poly1305_update(&mac, zeros, (16 - aad_len % 16) % 16);
    poly1305_update(&mac, ciphertext, length);
    poly1305_update(&mac, zeros, (16 - length % 16) % 16);
    store_u64_le(lengths, (uint64_t)aad_len);
    store_u64_le(lengths + 8, (uint64_t)length);
    poly1305_update(&mac, lengths, sizeof lengths);
    poly1305_final(&mac, tag);
}

/* ------------------------------------------------------------------------ */
/* Public functions                                                         */
/* ------------------------------------------------------------------------ */

void chacha20poly1305_seal(const uint8_t key[AEAD_KEY_BYTES], const uint8_t nonce[AEAD_NONCE_BYTES],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *plaintext, size_t length,
                           uint8_t *ciphertext, uint8_t tag[AEAD_TAG_BYTES])
{
    chacha20_xor(key, 1, nonce, plaintext, ciphertext, length);   /* blocks 1, 2, ...; block 0 is the MAC key */
    compute_tag(key, nonce, aad, aad_len, ciphertext, length, tag);
}

bool chacha20poly1305_open(const uint8_t key[AEAD_KEY_BYTES], const uint8_t nonce[AEAD_NONCE_BYTES],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ciphertext, size_t length,
                           const uint8_t tag[AEAD_TAG_BYTES], uint8_t *plaintext)
{
    uint8_t expected[AEAD_TAG_BYTES];
    compute_tag(key, nonce, aad, aad_len, ciphertext, length, expected);

    /* Constant-time compare: a forger must not learn how many tag bytes were right. */
    bool ok = ct_equal(expected, tag, AEAD_TAG_BYTES);
    secure_zero(expected, sizeof expected);
    if (!ok) {
        if (plaintext != ciphertext) {
            memset(plaintext, 0, length);
        }
        return false;
    }
    chacha20_xor(key, 1, nonce, ciphertext, plaintext, length);
    return true;
}
