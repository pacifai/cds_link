/*
 * hmac_sha256.h -- HMAC (RFC 2104) over SHA-256: a keyed hash.
 *
 *     HMAC(K, m) = H( (K' XOR opad) || H( (K' XOR ipad) || m ) )
 *
 * where K' is the key padded with zeros to the 64-byte block (or hashed
 * first, if longer than a block), ipad is 0x36 repeated and opad 0x5c
 * repeated.  HKDF (hkdf_sha256.h) is built from it; the protocol uses
 * nothing else from it directly.
 *
 * Streaming interface, so that HKDF-Extract can MAC a concatenation such as
 * `psk || static_secret` without a scratch buffer.
 *
 * See src/hmac_sha256.c.
 */

#ifndef HMAC_SHA256_H
#define HMAC_SHA256_H

#include <stddef.h>
#include <stdint.h>

#include "sha256.h"

/* ------------------------------------------------------------------------ */
/* Types                                                                    */
/* ------------------------------------------------------------------------ */

/* MAC in progress.  Set up with hmac_sha256_init(); treat the fields as private. */
typedef struct {
    sha256_t inner;                       /* H((K' XOR ipad) || m), being fed m            */
    uint8_t  outer_key[SHA256_BLOCK_BYTES]; /* K' XOR opad, kept for hmac_sha256_final()    */
} hmac_sha256_t;

/* ------------------------------------------------------------------------ */
/* Functions                                                                */
/* ------------------------------------------------------------------------ */

/**
 * Starts a MAC under `key`.
 *
 * @param ctx      the MAC to set up
 * @param key      the key; any length (longer than 64 bytes is hashed first)
 * @param key_len  bytes of key
 */
void hmac_sha256_init(hmac_sha256_t *ctx, const uint8_t *key, size_t key_len);

/**
 * Feeds message bytes.  May be called any number of times.
 *
 * @param ctx     a MAC started with hmac_sha256_init()
 * @param data    the bytes; not read if `length` is 0
 * @param length  how many
 */
void hmac_sha256_update(hmac_sha256_t *ctx, const uint8_t *data, size_t length);

/**
 * Finishes the MAC.  The context is zeroed afterwards.
 *
 * @param ctx  the MAC
 * @param mac  receives SHA256_DIGEST_BYTES bytes
 */
void hmac_sha256_final(hmac_sha256_t *ctx, uint8_t mac[SHA256_DIGEST_BYTES]);

/**
 * MACs one buffer: init, update, final.
 *
 * @param key      the key
 * @param key_len  bytes of key
 * @param data     the message
 * @param length   bytes of message
 * @param mac      receives SHA256_DIGEST_BYTES bytes
 */
void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t length,
                 uint8_t mac[SHA256_DIGEST_BYTES]);

#endif /* HMAC_SHA256_H */
