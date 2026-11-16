/*
 * hmac_sha256.c -- see hmac_sha256.h.  RFC 2104 §2, with SHA-256 as H.
 */

#include "hmac_sha256.h"

#include <string.h>

#include "bytes.h"

enum { IPAD = 0x36, OPAD = 0x5c };   /* RFC 2104 §2 */

void hmac_sha256_init(hmac_sha256_t *ctx, const uint8_t *key, size_t key_len)
{
    /* K': the key, hashed if it is longer than a block, then zero-padded to a block. */
    uint8_t padded_key[SHA256_BLOCK_BYTES];
    memset(padded_key, 0, sizeof padded_key);
    if (key_len > SHA256_BLOCK_BYTES) {
        sha256(key, key_len, padded_key);
    } else {
        memcpy(padded_key, key, key_len);
    }

    /* Inner hash starts on K' XOR ipad; K' XOR opad is kept for the end. */
    uint8_t inner_key[SHA256_BLOCK_BYTES];
    for (int i = 0; i < SHA256_BLOCK_BYTES; i++) {
        inner_key[i]      = padded_key[i] ^ IPAD;
        ctx->outer_key[i] = padded_key[i] ^ OPAD;
    }
    sha256_init(&ctx->inner);
    sha256_update(&ctx->inner, inner_key, sizeof inner_key);

    secure_zero(padded_key, sizeof padded_key);
    secure_zero(inner_key, sizeof inner_key);
}

void hmac_sha256_update(hmac_sha256_t *ctx, const uint8_t *data, size_t length)
{
    sha256_update(&ctx->inner, data, length);
}

void hmac_sha256_final(hmac_sha256_t *ctx, uint8_t mac[SHA256_DIGEST_BYTES])
{
    uint8_t  inner_digest[SHA256_DIGEST_BYTES];
    sha256_t outer;

    sha256_final(&ctx->inner, inner_digest);
    sha256_init(&outer);
    sha256_update(&outer, ctx->outer_key, sizeof ctx->outer_key);
    sha256_update(&outer, inner_digest, sizeof inner_digest);
    sha256_final(&outer, mac);

    secure_zero(inner_digest, sizeof inner_digest);
    secure_zero(ctx, sizeof *ctx);
}

void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t length,
                 uint8_t mac[SHA256_DIGEST_BYTES])
{
    hmac_sha256_t ctx;
    hmac_sha256_init(&ctx, key, key_len);
    hmac_sha256_update(&ctx, data, length);
    hmac_sha256_final(&ctx, mac);
}
