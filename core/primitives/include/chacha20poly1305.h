/*
 * chacha20poly1305.h -- authenticated encryption with associated data
 * (AEAD), RFC 8439 §2.8: the construction every packet is sealed with.
 *
 * seal:  encrypt the plaintext with ChaCha20 (blocks 1, 2, ...), then tag
 *        the associated data and the ciphertext with Poly1305 under a
 *        one-time key taken from ChaCha20 block 0.
 * open:  recompute the tag over what arrived (compared in constant time)
 *        and decrypt only if it matches.  A packet whose tag fails is
 *        discarded unread and treated as lost, an erasure the receiver
 *        rebuilds.
 *
 * The associated data is sent in the clear but covered by the tag: the
 * protocol puts the packet header there (secure_link.py, Peer._next_packet),
 * so a header altered in flight fails the tag too.
 *
 * A (key, nonce) pair must never be reused.  The protocol's nonce is the
 * packet counter (kdf.h, nonce_from_counter), which the sender never repeats,
 * even across restarts (PROTOCOL-edge.md 5.1), and every era has its own key.
 *
 * See src/chacha20poly1305.c.
 */

#ifndef CHACHA20POLY1305_H
#define CHACHA20POLY1305_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "chacha20.h"
#include "poly1305.h"

enum {
    AEAD_KEY_BYTES   = CHACHA20_KEY_BYTES,     /* 32 */
    AEAD_NONCE_BYTES = CHACHA20_NONCE_BYTES,   /* 12 */
    AEAD_TAG_BYTES   = POLY1305_TAG_BYTES      /* 16 */
};

/* Longest message (RFC 8439 2.8, P_MAX = 2^38 - 64): beyond it the 32-bit block
 * counter would wrap onto block 0, the Poly1305 key.  seal refuses (an all-zero
 * ciphertext and tag), and open fails as it does for a wrong tag. */
#define AEAD_MESSAGE_BYTES_MAX UINT64_C(274877906880)

/**
 * Encrypts and authenticates (RFC 8439 §2.8.1).  A message longer than
 * AEAD_MESSAGE_BYTES_MAX is refused: ciphertext and tag are all zero.
 *
 * @param key         the key
 * @param nonce       the nonce, unique for this key
 * @param aad         associated data: authenticated, not encrypted; may be
 *                    NULL with aad_len 0
 * @param aad_len     bytes of aad
 * @param plaintext   the message
 * @param length      bytes of plaintext (and of ciphertext)
 * @param ciphertext  receives `length` bytes; may equal `plaintext`
 * @param tag         receives AEAD_TAG_BYTES bytes
 */
void chacha20poly1305_seal(const uint8_t key[AEAD_KEY_BYTES], const uint8_t nonce[AEAD_NONCE_BYTES],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *plaintext, size_t length,
                           uint8_t *ciphertext, uint8_t tag[AEAD_TAG_BYTES]);

/**
 * Authenticates and, if the tag is right, decrypts (RFC 8439 §2.8.2).  The
 * tag is compared in constant time.
 *
 * @param key         the key
 * @param nonce       the nonce the sender used
 * @param aad         the associated data the sender used
 * @param aad_len     bytes of aad
 * @param ciphertext  the received ciphertext
 * @param length      bytes of ciphertext (and of plaintext)
 * @param tag         the received tag
 * @param plaintext   receives `length` bytes on success; may equal
 *                    `ciphertext`.  On failure nothing is decrypted: a
 *                    separate buffer is zeroed; an in-place one keeps the
 *                    ciphertext.
 * @return true if the tag matched and `plaintext` is valid; false for a
 *         wrong tag or a message longer than AEAD_MESSAGE_BYTES_MAX
 */
bool chacha20poly1305_open(const uint8_t key[AEAD_KEY_BYTES], const uint8_t nonce[AEAD_NONCE_BYTES],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ciphertext, size_t length,
                           const uint8_t tag[AEAD_TAG_BYTES], uint8_t *plaintext);

#endif /* CHACHA20POLY1305_H */
