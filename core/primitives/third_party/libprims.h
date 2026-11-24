/*
 * libprims.h -- the primitives of this library as implemented by the
 * vendored third-party libraries, behind `lib_`-prefixed names that mirror
 * the library's own API (the headers in include/) argument for argument.
 *
 * Three well-known, permissively licensed C libraries stand in for the
 * modules in src/ (see README.md in this directory):
 *
 *   Monocypher 4.0.3          ChaCha20 (IETF), Poly1305, ChaCha20-Poly1305, X25519
 *   RFC 6234 reference code   SHA-256, HMAC-SHA256, HKDF-SHA256
 *   pq-crystals ML-KEM ref    SHA3-256/512, SHAKE128/256, ML-KEM-768
 *   XKCP compact FIPS 202     the Keccak-f[1600] permutation itself
 *
 * This header includes none of their headers, so a file may include it
 * next to this library's own headers without name clashes (the Kyber
 * reference, for one, defines `shake128_init` as a macro).  Only
 * libprims.c sees the libraries.
 *
 * Two uses:
 *   - shims.c implements the library's public API over these functions,
 *     so `make BACKEND=lib` runs the whole test suite against independent
 *     implementations;
 *   - tests/test_crosscheck.c links both and compares them on many inputs.
 *
 * Streaming functions take the state in the caller's fields (the hash
 * words, the Keccak lanes and so on) rather than in a library context, so
 * that this library's context types can hold the state unchanged.
 */

#ifndef LIBPRIMS_H
#define LIBPRIMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>


/* ---- SHA-256, HMAC, HKDF: RFC 6234 ------------------------------------- */

void lib_sha256(const uint8_t *data, size_t length, uint8_t digest[32]);

/*
 * Streaming SHA-256 with the state in the caller's fields, which are
 * exactly those of this library's sha256_t: the eight hash words, the
 * partial block and how much of it is used, and the total length so far.
 */
void lib_sha256_init(uint32_t state[8], uint8_t block[64], size_t *block_used, uint64_t *total_bytes);
void lib_sha256_update(uint32_t state[8], uint8_t block[64], size_t *block_used, uint64_t *total_bytes,
                       const uint8_t *data, size_t length);
void lib_sha256_final(uint32_t state[8], uint8_t block[64], size_t *block_used, uint64_t *total_bytes,
                      uint8_t digest[32]);

void lib_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t length, uint8_t mac[32]);

/** HKDF-SHA256 extract-and-expand; any okm_len the RFC allows (up to 255 * 32). */
void lib_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                     const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len);


/* ---- ChaCha20, Poly1305, AEAD, X25519: Monocypher ---------------------- */

void lib_chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t block[64]);
void lib_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                      const uint8_t *in, uint8_t *out, size_t length);

void lib_poly1305(const uint8_t key[32], const uint8_t *data, size_t length, uint8_t tag[16]);

/* Streaming Poly1305: `ctx` is caller storage of at least LIB_POLY1305_CTX_BYTES, 8-byte aligned. */
enum { LIB_POLY1305_CTX_BYTES = 80 };
void lib_poly1305_init(void *ctx, const uint8_t key[32]);
void lib_poly1305_update(void *ctx, const uint8_t *data, size_t length);
void lib_poly1305_final(void *ctx, uint8_t tag[16]);

void lib_chacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                               const uint8_t *plaintext, size_t length, uint8_t *ciphertext, uint8_t tag[16]);
/** @return true if the tag verifies; on failure the plaintext buffer is zeroed */
bool lib_chacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                               const uint8_t *ciphertext, size_t length, const uint8_t tag[16], uint8_t *plaintext);

void lib_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void lib_x25519_base(uint8_t public_key[32], const uint8_t secret_key[32]);


/* ---- Keccak, SHA-3, SHAKE, ML-KEM-768: pq-crystals reference ---------- */

void lib_keccak_f1600(uint64_t state[25]);
void lib_sha3_256(const uint8_t *data, size_t length, uint8_t digest[32]);
void lib_sha3_512(const uint8_t *data, size_t length, uint8_t digest[64]);

/*
 * Streaming SHAKE with the state in the caller's fields: the 25 lanes and
 * the byte position within the current block.  `rate` is 168 for SHAKE128
 * and 136 for SHAKE256.  finalize pads and ends the input; the first
 * squeeze must follow a finalize.
 */
void lib_shake_init(uint64_t lanes[25], unsigned *position);
void lib_shake_absorb(uint64_t lanes[25], unsigned *position, unsigned rate, const uint8_t *data, size_t length);
void lib_shake_finalize(uint64_t lanes[25], unsigned *position, unsigned rate);
void lib_shake_squeeze(uint64_t lanes[25], unsigned *position, unsigned rate, uint8_t *out, size_t length);

/*
 * ML-KEM-768 in FIPS 203's internal forms.  The reference implements no
 * input checks (FIPS 203 §7.2, §7.3); the shim adds them.
 */
void lib_mlkem768_keygen(const uint8_t d[32], const uint8_t z[32], uint8_t ek[1184], uint8_t dk[2400]);
void lib_mlkem768_encaps(const uint8_t ek[1184], const uint8_t m[32], uint8_t ct[1088], uint8_t ss[32]);
void lib_mlkem768_decaps(const uint8_t dk[2400], const uint8_t ct[1088], uint8_t ss[32]);

#endif /* LIBPRIMS_H */
