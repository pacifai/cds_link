/*
 * shims.c -- this library's public API (the headers in include/) over
 * vendored third-party code instead of the code in src/.
 *
 * This is the default backend: `make` (BACKEND=lib) builds libcdscrypto.a
 * from this file, and `make BACKEND=src` from src/ instead; the tests in
 * tests/ run unchanged against either.  As a result:
 *   - a test vector that passes under both backends has been matched by
 *     two independent implementations;
 *   - a test that fails under only one backend shows that they disagree.
 *
 * Contents of the BACKEND=lib build:
 *   - this file, which wraps each API function around a libprims.h call;
 *   - libprims.c and the vendored sources (Monocypher, RFC 6234, XKCP,
 *     the Kyber reference);
 *   - gf256, rs, kdf, aes256gcm and mlkem1024 from src/, for which no
 *     vendored library stands in (kdf then runs over the library-backed
 *     HKDF and SHA-256, and mlkem1024 over the library-backed Keccak).
 *
 * Context structs: the shims keep this library's layouts (sha256_t,
 * shake_t, ...) and pass their fields to the library functions, so no
 * header changes.  A context started under one backend therefore cannot
 * be continued under the other.
 *
 * Where this library's API promises more than the vendored code does,
 * the shim adds the difference:
 *   - HMAC streaming is built on the library's SHA-256 streaming, because
 *     the RFC 6234 HMAC context does not fit in hmac_sha256_t;
 *   - hkdf_sha256 refuses outputs longer than one block
 *     (HKDF_OUTPUT_BYTES_MAX), as src/ does, and zeroes the output and
 *     returns false if the library reports an error;
 *   - the AEAD refuses messages longer than RFC 8439's P_MAX
 *     (AEAD_MESSAGE_BYTES_MAX), and open zeroes a separate plaintext
 *     buffer when the tag is bad, as src/ does;
 *   - ML-KEM gets the FIPS 203 §7.2 (encapsulation key) and §7.3
 *     (decapsulation key) input checks that the reference code omits.
 * libprims.c takes lengths of any size_t, and wipes the copies of secret
 * state it makes.
 */

#include <string.h>

#include "bytes.h"
#include "chacha20.h"
#include "chacha20poly1305.h"
#include "hkdf_sha256.h"
#include "hmac_sha256.h"
#include "keccak.h"
#include "mlkem768.h"
#include "poly1305.h"
#include "sha256.h"
#include "x25519.h"

#include "libprims.h"

/* ------------------------------------------------------------------------ */
/* SHA-256                                                                  */
/* ------------------------------------------------------------------------ */

void sha256_init(sha256_t *ctx)
{
    lib_sha256_init(ctx->state, ctx->block, &ctx->block_used, &ctx->total_bytes);
}

void sha256_update(sha256_t *ctx, const uint8_t *data, size_t length)
{
    lib_sha256_update(ctx->state, ctx->block, &ctx->block_used, &ctx->total_bytes, data, length);
}

void sha256_final(sha256_t *ctx, uint8_t digest[SHA256_DIGEST_BYTES])
{
    lib_sha256_final(ctx->state, ctx->block, &ctx->block_used, &ctx->total_bytes, digest);
    secure_zero(ctx, sizeof *ctx);
}

void sha256(const uint8_t *data, size_t length, uint8_t digest[SHA256_DIGEST_BYTES])
{
    lib_sha256(data, length, digest);
}

/* ------------------------------------------------------------------------ */
/* HMAC-SHA256 (RFC 2104): one-shot from the library, streaming over it     */
/* ------------------------------------------------------------------------ */

void hmac_sha256_init(hmac_sha256_t *ctx, const uint8_t *key, size_t key_len)
{
    uint8_t k[SHA256_BLOCK_BYTES] = {0};
    if (key_len > SHA256_BLOCK_BYTES) {
        lib_sha256(key, key_len, k);       /* K' = H(K) for a long key */
    } else {
        memcpy(k, key, key_len);
    }
    uint8_t ipad[SHA256_BLOCK_BYTES];
    for (size_t i = 0; i < SHA256_BLOCK_BYTES; i++) {
        ipad[i]           = (uint8_t)(k[i] ^ 0x36);
        ctx->outer_key[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    sha256_init(&ctx->inner);
    sha256_update(&ctx->inner, ipad, sizeof ipad);
    secure_zero(k, sizeof k);
    secure_zero(ipad, sizeof ipad);
}

void hmac_sha256_update(hmac_sha256_t *ctx, const uint8_t *data, size_t length)
{
    sha256_update(&ctx->inner, data, length);
}

void hmac_sha256_final(hmac_sha256_t *ctx, uint8_t mac[SHA256_DIGEST_BYTES])
{
    uint8_t  inner[SHA256_DIGEST_BYTES];
    sha256_t outer;
    sha256_final(&ctx->inner, inner);
    sha256_init(&outer);
    sha256_update(&outer, ctx->outer_key, SHA256_BLOCK_BYTES);
    sha256_update(&outer, inner, sizeof inner);
    sha256_final(&outer, mac);
    secure_zero(inner, sizeof inner);
    secure_zero(ctx, sizeof *ctx);
}

void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t length,
                 uint8_t mac[SHA256_DIGEST_BYTES])
{
    lib_hmac_sha256(key, key_len, data, length, mac);
}

/* ------------------------------------------------------------------------ */
/* HKDF-SHA256                                                              */
/* ------------------------------------------------------------------------ */

bool hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                 const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len)
{
    if (okm_len == 0 || okm_len > HKDF_OUTPUT_BYTES_MAX                      /* the one-block limit (hkdf_sha256.h) */
        || !lib_hkdf_sha256(salt, salt_len, ikm, ikm_len, info, info_len, okm, okm_len)) {
        secure_zero(okm, okm_len);
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------ */
/* ChaCha20, Poly1305, AEAD                                                 */
/* ------------------------------------------------------------------------ */

void chacha20_block(const uint8_t key[CHACHA20_KEY_BYTES], uint32_t counter,
                    const uint8_t nonce[CHACHA20_NONCE_BYTES], uint8_t block[CHACHA20_BLOCK_BYTES])
{
    lib_chacha20_block(key, counter, nonce, block);
}

void chacha20_xor(const uint8_t key[CHACHA20_KEY_BYTES], uint32_t counter,
                  const uint8_t nonce[CHACHA20_NONCE_BYTES], const uint8_t *in, uint8_t *out, size_t length)
{
    lib_chacha20_xor(key, counter, nonce, in, out, length);
}

_Static_assert(sizeof (poly1305_t) >= LIB_POLY1305_CTX_BYTES, "poly1305_t cannot hold the library's context");

void poly1305_init(poly1305_t *ctx, const uint8_t key[POLY1305_KEY_BYTES])
{
    lib_poly1305_init(ctx, key);
}

void poly1305_update(poly1305_t *ctx, const uint8_t *data, size_t length)
{
    lib_poly1305_update(ctx, data, length);
}

void poly1305_final(poly1305_t *ctx, uint8_t tag[POLY1305_TAG_BYTES])
{
    lib_poly1305_final(ctx, tag);
    secure_zero(ctx, sizeof *ctx);
}

void poly1305(const uint8_t key[POLY1305_KEY_BYTES], const uint8_t *data, size_t length,
              uint8_t tag[POLY1305_TAG_BYTES])
{
    lib_poly1305(key, data, length, tag);
}

void chacha20poly1305_seal(const uint8_t key[AEAD_KEY_BYTES], const uint8_t nonce[AEAD_NONCE_BYTES],
                           const uint8_t *aad, size_t aad_len, const uint8_t *plaintext, size_t length,
                           uint8_t *ciphertext, uint8_t tag[AEAD_TAG_BYTES])
{
    if ((uint64_t)length > AEAD_MESSAGE_BYTES_MAX) {
        memset(ciphertext, 0, length);    /* longer than RFC 8439 allows (P_MAX): refused as src/ does */
        memset(tag, 0, AEAD_TAG_BYTES);
        return;
    }
    lib_chacha20poly1305_seal(key, nonce, aad, aad_len, plaintext, length, ciphertext, tag);
}

bool chacha20poly1305_open(const uint8_t key[AEAD_KEY_BYTES], const uint8_t nonce[AEAD_NONCE_BYTES],
                           const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext, size_t length,
                           const uint8_t tag[AEAD_TAG_BYTES], uint8_t *plaintext)
{
    if ((uint64_t)length > AEAD_MESSAGE_BYTES_MAX) {
        if (plaintext != ciphertext) {
            memset(plaintext, 0, length);
        }
        return false;
    }
    return lib_chacha20poly1305_open(key, nonce, aad, aad_len, ciphertext, length, tag, plaintext);
}

/* ------------------------------------------------------------------------ */
/* X25519                                                                   */
/* ------------------------------------------------------------------------ */

void x25519(uint8_t out[X25519_BYTES], const uint8_t scalar[X25519_BYTES], const uint8_t point[X25519_BYTES])
{
    lib_x25519(out, scalar, point);
}

void x25519_base(uint8_t public_key[X25519_BYTES], const uint8_t secret_key[X25519_BYTES])
{
    lib_x25519_base(public_key, secret_key);
}

/* ------------------------------------------------------------------------ */
/* Keccak, SHA-3, SHAKE                                                     */
/* ------------------------------------------------------------------------ */

void keccak_f1600(uint64_t state[KECCAK_LANES])
{
    lib_keccak_f1600(state);
}

void sha3_256(const uint8_t *data, size_t length, uint8_t digest[SHA3_256_DIGEST_BYTES])
{
    lib_sha3_256(data, length, digest);
}

void sha3_512(const uint8_t *data, size_t length, uint8_t digest[SHA3_512_DIGEST_BYTES])
{
    lib_sha3_512(data, length, digest);
}

void shake128_init(shake_t *ctx)
{
    lib_shake_init(ctx->state, &ctx->position);
    ctx->rate      = SHAKE128_RATE_BYTES;
    ctx->squeezing = false;
}

void shake256_init(shake_t *ctx)
{
    lib_shake_init(ctx->state, &ctx->position);
    ctx->rate      = SHAKE256_RATE_BYTES;
    ctx->squeezing = false;
}

bool shake_absorb(shake_t *ctx, const uint8_t *data, size_t length)
{
    if (ctx->squeezing) {
        return false;                      /* keccak.h: absorbing after squeezing has begun is refused */
    }
    lib_shake_absorb(ctx->state, &ctx->position, ctx->rate, data, length);
    return true;
}

void shake_squeeze(shake_t *ctx, uint8_t *out, size_t length)
{
    if (!ctx->squeezing) {
        lib_shake_finalize(ctx->state, &ctx->position, ctx->rate);
        ctx->squeezing = true;
    }
    lib_shake_squeeze(ctx->state, &ctx->position, ctx->rate, out, length);
}

/* ------------------------------------------------------------------------ */
/* ML-KEM-768, with the FIPS 203 §7 input checks the reference leaves out   */
/* ------------------------------------------------------------------------ */

bool mlkem768_keygen(const uint8_t d[MLKEM768_SEED_BYTES], const uint8_t z[MLKEM768_SEED_BYTES],
                     uint8_t ek[MLKEM768_EK_BYTES], uint8_t dk[MLKEM768_DK_BYTES])
{
    lib_mlkem768_keygen(d, z, ek, dk);
    return true;                           /* the reference's rejection sampling is unbounded, so it cannot fail */
}

/** §7.2: every 12-bit coefficient of ek below q = 3329. */
static bool ek_is_reduced(const uint8_t ek[MLKEM768_EK_BYTES])
{
    for (size_t i = 0; i < 3 * 384; i += 3) {    /* 3 bytes hold two 12-bit values, little-endian bits */
        unsigned a = ek[i] | ((ek[i + 1] & 0x0F) << 8);
        unsigned b = (ek[i + 1] >> 4) | (ek[i + 2] << 4);
        if (a >= 3329 || b >= 3329) {
            return false;
        }
    }
    return true;
}

bool mlkem768_encaps(const uint8_t ek[MLKEM768_EK_BYTES], const uint8_t m[MLKEM768_SEED_BYTES],
                     uint8_t ct[MLKEM768_CT_BYTES], uint8_t ss[MLKEM768_SS_BYTES])
{
    if (!ek_is_reduced(ek)) {
        memset(ct, 0, MLKEM768_CT_BYTES);
        memset(ss, 0, MLKEM768_SS_BYTES);
        return false;
    }
    lib_mlkem768_encaps(ek, m, ct, ss);
    return true;
}

bool mlkem768_decaps(const uint8_t dk[MLKEM768_DK_BYTES], const uint8_t ct[MLKEM768_CT_BYTES],
                     uint8_t ss[MLKEM768_SS_BYTES])
{
    uint8_t h[32];
    lib_sha3_256(dk + 1152, 1184, h);          /* §7.3: H(ek) must equal the hash stored in dk */
    if (!ct_equal(h, dk + 2336, sizeof h)) {
        memset(ss, 0, MLKEM768_SS_BYTES);
        return false;
    }
    lib_mlkem768_decaps(dk, ct, ss);
    return true;
}
