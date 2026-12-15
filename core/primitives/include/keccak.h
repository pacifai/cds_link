/*
 * keccak.h -- the Keccak-f[1600] permutation and the sponge functions built
 * on it: SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202).
 *
 * The protocol itself hashes with SHA-256 (sha256.h).  Keccak is here for
 * the quantum-safe key exchange, ML-KEM (mlkem768.h and mlkem1024.h,
 * FIPS 203), which uses all four of these functions internally.
 *
 * The sponge: a 1600-bit state (25 lanes of 64 bits) absorbs the message
 * `rate` bytes at a time, permuting between blocks, then squeezes output
 * `rate` bytes at a time.  The rate is what differs between the functions
 * (SHA3-256: 136 bytes; SHA3-512: 72; SHAKE128: 168; SHAKE256: 136), plus
 * the padding byte (0x06 for SHA3, 0x1F for SHAKE).  Everything is 64-bit
 * XOR, AND, NOT and rotation with no tables beyond the 24 round constants
 * and 25 rotation offsets.
 *
 * See src/keccak.c.
 */

#ifndef KECCAK_H
#define KECCAK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    KECCAK_LANES       = 25,    /* 5 x 5 lanes of 64 bits = 1600 bits    */
    KECCAK_STATE_BYTES = 200,
    KECCAK_ROUNDS      = 24,

    SHA3_256_DIGEST_BYTES = 32,
    SHA3_512_DIGEST_BYTES = 64,
    SHA3_256_RATE_BYTES   = 136,   /* 200 - 2 * 32 */
    SHA3_512_RATE_BYTES   = 72,    /* 200 - 2 * 64 */
    SHAKE128_RATE_BYTES   = 168,   /* 200 - 2 * 16 */
    SHAKE256_RATE_BYTES   = 136    /* 200 - 2 * 32 */
};

/* ------------------------------------------------------------------------ */
/* Types                                                                    */
/* ------------------------------------------------------------------------ */

/* A sponge in progress.  Set up with shake128_init() or shake256_init(); treat the fields as private. */
typedef struct {
    uint64_t state[KECCAK_LANES];  /* lane x + 5*y holds the (x, y) lane            */
    unsigned rate;                 /* bytes absorbed or squeezed per permutation    */
    unsigned position;             /* bytes of the current block used so far        */
    bool     squeezing;            /* false while absorbing; true once padded        */
} shake_t;

/* ------------------------------------------------------------------------ */
/* SHA3: fixed-length output                                                */
/* ------------------------------------------------------------------------ */

/**
 * Computes SHA3-256 (FIPS 202 §6.1) of one buffer.
 *
 * @param data    the bytes
 * @param length  how many
 * @param digest  receives SHA3_256_DIGEST_BYTES bytes
 */
void sha3_256(const uint8_t *data, size_t length, uint8_t digest[SHA3_256_DIGEST_BYTES]);

/**
 * Computes SHA3-512 (FIPS 202 §6.1) of one buffer.
 *
 * @param data    the bytes
 * @param length  how many
 * @param digest  receives SHA3_512_DIGEST_BYTES bytes
 */
void sha3_512(const uint8_t *data, size_t length, uint8_t digest[SHA3_512_DIGEST_BYTES]);

/* ------------------------------------------------------------------------ */
/* SHAKE: output of any length                                              */
/* ------------------------------------------------------------------------ */

/**
 * Starts a SHAKE128 computation (FIPS 202 §6.2).
 *
 * @param ctx  the sponge to set up
 */
void shake128_init(shake_t *ctx);

/**
 * Starts a SHAKE256 computation (FIPS 202 §6.2).
 *
 * @param ctx  the sponge to set up
 */
void shake256_init(shake_t *ctx);

/**
 * Feeds input bytes.  May be called any number of times, but not after
 * shake_squeeze().
 *
 * @param ctx     a sponge started with shake128_init() or shake256_init()
 * @param data    the bytes; not read if `length` is 0
 * @param length  how many
 * @return true; false, absorbing nothing, if squeezing has already begun
 *         (a caller error)
 */
bool shake_absorb(shake_t *ctx, const uint8_t *data, size_t length);

/**
 * Produces output bytes.  The first call pads and ends the input; later
 * calls continue the same output stream, so squeezing in pieces gives the
 * same bytes as squeezing at once.
 *
 * @param ctx     the sponge
 * @param out     receives `length` bytes
 * @param length  how many
 */
void shake_squeeze(shake_t *ctx, uint8_t *out, size_t length);

/* ------------------------------------------------------------------------ */
/* The permutation                                                          */
/* ------------------------------------------------------------------------ */

/**
 * Applies Keccak-f[1600] (FIPS 202 §3.3): 24 rounds of theta, rho, pi, chi,
 * iota.  Called by the sponge functions above; exposed for the tests.
 *
 * @param state  25 lanes, permuted in place
 */
void keccak_f1600(uint64_t state[KECCAK_LANES]);

#endif /* KECCAK_H */
