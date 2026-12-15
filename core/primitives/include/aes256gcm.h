/*
 * aes256gcm.h -- AES-256 in Galois/Counter Mode: the AEAD of protocol
 * version 10 (the guard, SPEC/PROTOCOL-guard.md), where ChaCha20-Poly1305
 * is the AEAD of version 9 (the edge link).
 *
 *   AES-256        FIPS 197: 14 rounds, a 32-byte key
 *   GCM            NIST SP 800-38D, with the 96-bit nonce and 128-bit tag
 *                  that the standard recommends and the protocol fixes
 *
 * This is the reference the guard's hardware is checked against, written
 * to be read beside the two standards.  It is not the datapath: a guard
 * seals cells in hardware engines.  Two consequences:
 *
 *   - SubBytes is a table lookup, as in the standard's own description.
 *     A table indexed by secret bytes can leak through the data cache on a
 *     shared processor.  That is acceptable for a model run in tests and in
 *     softguard on a test bench, and is the reason softguard must not carry
 *     production traffic.
 *   - GHASH multiplies bit by bit, with no tables and no secret-dependent
 *     branch: slow, and simple to check against section 6.3 of the standard.
 *
 * A key is expanded once (aes256gcm_init) into the form a key slot holds:
 * the round keys and the hash subkey H.  Under one key every nonce must be
 * used at most once; the protocol's cell counter guarantees it.
 *
 * See src/aes256gcm.c.
 */

#ifndef AES256GCM_H
#define AES256GCM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    AES256GCM_KEY_BYTES   = 32,
    AES256GCM_NONCE_BYTES = 12,
    AES256GCM_TAG_BYTES   = 16,
    AES256_BLOCK_BYTES    = 16,
    AES256_ROUND_KEY_WORDS = 60    /* Nb (Nr + 1) = 4 x 15 */
};

/*
 * Longest plaintext one nonce may protect (SP 800-38D 5.2.1.1: 2^39 - 256 bits), and longest
 * associated data (2^64 - 1 bits, so that its length in bits fits the 64-bit field GHASH ends with).
 * seal refuses longer input (all-zero ciphertext and tag), open returns false.
 */
#define AES256GCM_MESSAGE_BYTES_MAX UINT64_C(68719476704)
#define AES256GCM_AAD_BYTES_MAX     UINT64_C(2305843009213693951)   /* 2^61 - 1 */

/* An expanded key: what a key slot holds.  Wipe it with secure_zero when the key is retired. */
typedef struct {
    uint32_t round_keys[AES256_ROUND_KEY_WORDS];
    uint8_t  h[AES256_BLOCK_BYTES];              /* the hash subkey: AES_K(0^128) */
} aes256gcm_key_t;

/**
 * Expands a key (FIPS 197 section 5.2) and derives the hash subkey.  Call
 * once per key; wipe `k` with secure_zero when the key is retired.
 *
 * @param k    receives the expanded key
 * @param key  the 32-byte key
 */
void aes256gcm_init(aes256gcm_key_t *k, const uint8_t key[AES256GCM_KEY_BYTES]);

/**
 * Authenticated encryption (SP 800-38D Algorithm 4).  A message or
 * associated data longer than the standard allows is refused: the
 * ciphertext and the tag are all zeros, which no receiver accepts.
 *
 * @param k           an expanded key
 * @param nonce       12 bytes, never repeated under this key
 * @param aad         data authenticated but not encrypted; may be NULL if aad_len is 0
 * @param aad_len     its length, at most AES256GCM_AAD_BYTES_MAX
 * @param plaintext   the message
 * @param length      its length, at most AES256GCM_MESSAGE_BYTES_MAX
 * @param ciphertext  receives `length` bytes; may be `plaintext`
 * @param tag         receives the 16-byte tag
 */
void aes256gcm_seal(const aes256gcm_key_t *k, const uint8_t nonce[AES256GCM_NONCE_BYTES],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *plaintext, size_t length,
                    uint8_t *ciphertext, uint8_t tag[AES256GCM_TAG_BYTES]);

/**
 * Authenticated decryption (SP 800-38D Algorithm 5).  The tag is compared in
 * constant time before anything is decrypted; on failure, which includes a
 * length beyond the limits above, `plaintext` is filled with zeros.
 *
 * @param k           an expanded key
 * @param nonce       the 12 bytes used to seal
 * @param aad         the associated data used to seal
 * @param aad_len     its length
 * @param ciphertext  the sealed message
 * @param length      its length
 * @param tag         the 16-byte tag
 * @param plaintext   receives `length` bytes; may be `ciphertext`
 * @return true if the tag verified
 */
bool aes256gcm_open(const aes256gcm_key_t *k, const uint8_t nonce[AES256GCM_NONCE_BYTES],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *ciphertext, size_t length,
                    const uint8_t tag[AES256GCM_TAG_BYTES], uint8_t *plaintext);

/**
 * AES-256 on one block (FIPS 197 section 5.1).  Used by the tests and by
 * the guard's key governor (guard/model/governor.c).
 *
 * @param k    an expanded key
 * @param in   16 bytes
 * @param out  receives 16 bytes; may be `in`
 */
void aes256_encrypt_block(const aes256gcm_key_t *k, const uint8_t in[AES256_BLOCK_BYTES],
                          uint8_t out[AES256_BLOCK_BYTES]);

#endif /* AES256GCM_H */
