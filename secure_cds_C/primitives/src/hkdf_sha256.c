/*
 * hkdf_sha256.c -- HKDF-SHA256 key derivation (one output block).
 *
 * See hkdf_sha256.h.  RFC 5869 §2.2 (Extract) and §2.3
 * (Expand, first block only).
 *
 * How it works.  HKDF turns secret input material (which may be unevenly
 * random, such as a Diffie-Hellman result) into a key of up to 32 bytes.  It
 * takes three inputs: the secret material, a salt (non-secret randomness or
 * context; may be empty), and an info string (a label naming what the key
 * is for).  It is two HMAC-SHA256 computations, written HMAC(key, message):
 *
 *   - Extract:  pseudorandom key = HMAC(salt, secret material).  This
 *     concentrates the secret's randomness into a uniform 32-byte key.  An
 *     empty salt is replaced by 32 zero bytes.
 *   - Expand:   output = HMAC(pseudorandom key, info followed by byte 0x01),
 *     truncated to the requested length.  Different info strings give
 *     independent keys from the same secret.
 *
 * The RFC repeats Expand (with 0x02, 0x03, ...) for outputs longer than 32
 * bytes; the protocol never needs that, so such requests are refused.
 */

#include <string.h>

#include "hkdf_sha256.h"
#include "bytes.h"
#include "hmac_sha256.h"

bool hkdf_sha256(const uint8_t *salt, size_t salt_len,
                 const uint8_t *ikm, size_t ikm_len,
                 const uint8_t *info, size_t info_len,
                 uint8_t *okm, size_t okm_len)
{
    if (okm_len == 0 || okm_len > HKDF_OUTPUT_BYTES_MAX) {
        secure_zero(okm, okm_len);
        return false;
    }

    /* Extract (§2.2): PRK = HMAC-Hash(salt, IKM).  An absent salt is 32 zero bytes. */
    static const uint8_t zero_salt[SHA256_DIGEST_BYTES] = {0};
    uint8_t prk[SHA256_DIGEST_BYTES];
    if (salt == NULL || salt_len == 0) {
        salt     = zero_salt;
        salt_len = sizeof zero_salt;
    }
    hmac_sha256(salt, salt_len, ikm, ikm_len, prk);

    /* Expand (§2.3): T(1) = HMAC-Hash(PRK, T(0) || info || 0x01), with T(0) empty. */
    static const uint8_t block_number_one = 0x01;
    uint8_t       t1[SHA256_DIGEST_BYTES];
    hmac_sha256_t mac;
    hmac_sha256_init(&mac, prk, sizeof prk);
    hmac_sha256_update(&mac, info, info_len);
    hmac_sha256_update(&mac, &block_number_one, 1);
    hmac_sha256_final(&mac, t1);

    memcpy(okm, t1, okm_len);
    secure_zero(prk, sizeof prk);
    secure_zero(t1, sizeof t1);
    return true;
}
