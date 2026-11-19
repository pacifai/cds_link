/*
 * hkdf_sha256.h -- HKDF (RFC 5869) over HMAC-SHA256: turns secret material
 * into a key.
 *
 *     PRK = HMAC(salt, ikm)                     Extract: concentrate the entropy
 *     OKM = HMAC(PRK, info || 0x01)             Expand:  first (and here only) block
 *
 * The protocol derives every key this way (kdf.h), with the Python
 * reference's exact salt and info strings.  Every derivation asks for at
 * most 32 bytes, one SHA-256 output, so Expand needs a single HMAC and the
 * loop over blocks that the RFC describes is not implemented: the limit is
 * enforced instead.
 *
 * See src/hkdf_sha256.c.
 */

#ifndef HKDF_SHA256_H
#define HKDF_SHA256_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

#include "sha256.h"

enum {
    /*
     * HKDF_OUTPUT_BYTES_MAX   Longest key this HKDF produces.
     *   Range:   up to 255 * 32 in the RFC.
     *   Present: 32, one Expand block.  Every protocol key is 32 bytes;
     *            nothing longer is derived.
     */
    HKDF_OUTPUT_BYTES_MAX = SHA256_DIGEST_BYTES
};

/**
 * Derives `okm_len` bytes of key material.
 *
 * @param salt      Extract salt; may be NULL with salt_len 0 (RFC: then a
 *                  string of 32 zero bytes is used)
 * @param salt_len  bytes of salt
 * @param ikm       input keying material
 * @param ikm_len   bytes of ikm
 * @param info      context string, bound into the output
 * @param info_len  bytes of info
 * @param okm       receives the output keying material
 * @param okm_len   1 to HKDF_OUTPUT_BYTES_MAX
 * @return true; false for a length out of range, in which case all okm_len
 *         bytes of okm are zeroed rather than left holding whatever was there
 *         (every caller in this project passes a constant 32)
 */
bool hkdf_sha256(const uint8_t *salt, size_t salt_len,
                 const uint8_t *ikm, size_t ikm_len,
                 const uint8_t *info, size_t info_len,
                 uint8_t *okm, size_t okm_len);

#endif /* HKDF_SHA256_H */
