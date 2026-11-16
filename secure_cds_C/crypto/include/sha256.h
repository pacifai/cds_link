/*
 * sha256.h -- SHA-256 (FIPS 180-4), the protocol's only hash function.
 *
 * Used directly for the quantum-safe key-exchange secrets and the response
 * binding (kdf.h), and through HMAC and HKDF for every key derivation.  Its
 * 256-bit output keeps 128 bits of preimage resistance against a quantum
 * adversary (Grover's algorithm halves the exponent), which is why the
 * protocol does not need a different hash in its quantum-safe variant.
 *
 * Streaming interface (init / update / final) so that callers can hash the
 * concatenation of several buffers without copying them together; the
 * one-shot sha256() wraps the three for convenience.
 *
 * See src/sha256.c.
 */

#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------------ */
/* Constants                                                                */
/* ------------------------------------------------------------------------ */

enum {
    SHA256_BLOCK_BYTES  = 64,   /* the compression function eats 512 bits at a time */
    SHA256_DIGEST_BYTES = 32    /* 256-bit output                                    */
};

/* ------------------------------------------------------------------------ */
/* Types                                                                    */
/* ------------------------------------------------------------------------ */

/* Hash in progress.  Set up with sha256_init(); treat the fields as private. */
typedef struct {
    uint32_t state[8];                   /* the eight working words H0 ... H7       */
    uint8_t  block[SHA256_BLOCK_BYTES];  /* bytes received but not yet compressed   */
    size_t   block_used;                 /* how many of block[] are filled          */
    uint64_t total_bytes;                /* message length so far, for the padding  */
} sha256_t;

/* ------------------------------------------------------------------------ */
/* Functions                                                                */
/* ------------------------------------------------------------------------ */

/**
 * Starts a hash (FIPS 180-4 §5.3.3: the initial hash value).
 *
 * @param ctx  the hash to set up
 */
void sha256_init(sha256_t *ctx);

/**
 * Feeds bytes to the hash.  May be called any number of times.
 *
 * @param ctx     a hash started with sha256_init()
 * @param data    the bytes; not read if `length` is 0
 * @param length  how many
 */
void sha256_update(sha256_t *ctx, const uint8_t *data, size_t length);

/**
 * Pads (FIPS 180-4 §5.1.1), compresses the last block and writes the digest.
 * The context is zeroed afterwards.
 *
 * @param ctx     the hash
 * @param digest  receives SHA256_DIGEST_BYTES bytes
 */
void sha256_final(sha256_t *ctx, uint8_t digest[SHA256_DIGEST_BYTES]);

/**
 * Hashes one buffer: init, update, final.
 *
 * @param data    the bytes
 * @param length  how many
 * @param digest  receives SHA256_DIGEST_BYTES bytes
 */
void sha256(const uint8_t *data, size_t length, uint8_t digest[SHA256_DIGEST_BYTES]);

#endif /* SHA256_H */
