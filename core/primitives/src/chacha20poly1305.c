/*
 * chacha20poly1305.c -- ChaCha20-Poly1305 AEAD: seal and open packets.
 *
 * See chacha20poly1305.h.  RFC 8439 §2.6 (the one-time
 * key) and §2.8 (the construction).
 *
 * How it works.  Authenticated encryption with associated data (AEAD) keeps
 * a message secret and detects any change to it.  Its inputs are a 32-byte
 * key, a 12-byte nonce (a value that must never be used twice with the same
 * key), the plaintext to encrypt, and the "associated data": bytes that are
 * sent in the clear, such as a packet header, but still protected against
 * change.  It combines two primitives:
 *
 *   - ChaCha20 (chacha20.c): from the key, the nonce and a 32-bit block
 *     counter, it produces a 64-byte block of pseudorandom "keystream".
 *   - Poly1305 (poly1305.c): from a 32-byte one-time key and a message, it
 *     produces a 16-byte tag that cannot be forged without that key.
 *
 * Seal (encrypt):
 *
 *   - One-time key: the first 32 bytes of ChaCha20 block 0.  A fresh nonce
 *     gives a fresh Poly1305 key, as Poly1305 requires.
 *   - Ciphertext: plaintext XOR the keystream of ChaCha20 blocks 1, 2, ...
 *     (the same length as the plaintext).
 *   - Tag: Poly1305, under the one-time key, of
 *       associated data, zero-padded to a multiple of 16 bytes,
 *       ciphertext, zero-padded to a multiple of 16 bytes,
 *       length of the associated data (8 bytes, little-endian),
 *       length of the ciphertext (8 bytes, little-endian).
 *     The lengths stop bytes being shifted between the two fields.
 *   - Send the nonce (here, rebuilt from the packet counter), the associated
 *     data, the ciphertext and the tag.
 *
 * Open (decrypt):
 *
 *   - Recompute the tag from what arrived, as in Seal.
 *   - Compare it with the received tag in constant time, so a forger cannot
 *     learn how many bytes matched.
 *   - If they differ, return false without decrypting; a separate output
 *     buffer is zeroed.
 *   - Otherwise decrypt: ciphertext XOR the same keystream gives back the
 *     plaintext.
 */
#include <string.h>

#include "chacha20poly1305.h"
#include "bytes.h"

/* ------------------------------------------------------------------------ */
/* The tag                                                                  */
/* ------------------------------------------------------------------------ */

/**
 * Computes the §2.8 Poly1305 tag over
 *   aad || pad16 || ciphertext || pad16 || le64(aad_len) || le64(length),
 * where pad16 zero-fills to a 16-byte boundary.
 *
 * @param key         the AEAD key
 * @param nonce       the nonce
 * @param aad         data authenticated but not encrypted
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
    if ((uint64_t)length > AEAD_MESSAGE_BYTES_MAX) {
        /* The 32-bit block counter would wrap onto block 0, the MAC key.  Refuse: an all-zero
         * tag and ciphertext, which no receiver accepts. */
        memset(ciphertext, 0, length);
        memset(tag, 0, AEAD_TAG_BYTES);
        return;
    }
    chacha20_xor(key, 1, nonce, plaintext, ciphertext, length);   /* blocks 1, 2, ...; block 0 is the MAC key */
    compute_tag(key, nonce, aad, aad_len, ciphertext, length, tag);
}

bool chacha20poly1305_open(const uint8_t key[AEAD_KEY_BYTES], const uint8_t nonce[AEAD_NONCE_BYTES],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ciphertext, size_t length,
                           const uint8_t tag[AEAD_TAG_BYTES], uint8_t *plaintext)
{
    if ((uint64_t)length > AEAD_MESSAGE_BYTES_MAX) {
        if (plaintext != ciphertext) {      /* longer than RFC 8439 allows (P_MAX): refused like a bad tag */
            memset(plaintext, 0, length);
        }
        return false;
    }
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
