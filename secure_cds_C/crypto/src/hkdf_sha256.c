/*
 * hkdf_sha256.c -- see hkdf_sha256.h.  RFC 5869 §2.2 (Extract) and §2.3
 * (Expand, first block only).
 */

#include "hkdf_sha256.h"

#include <string.h>

#include "bytes.h"
#include "hmac_sha256.h"

void hkdf_sha256(const uint8_t *salt, size_t salt_len,
                 const uint8_t *ikm, size_t ikm_len,
                 const uint8_t *info, size_t info_len,
                 uint8_t *okm, size_t okm_len)
{
    if (okm_len == 0 || okm_len > HKDF_OUTPUT_BYTES_MAX) {
        return;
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
}
