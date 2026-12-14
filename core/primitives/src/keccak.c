/*
 * keccak.c -- Keccak-f[1600] and its sponges: SHA3-256/512, SHAKE128/256.
 *
 * See keccak.h.  FIPS 202 §3 (the permutation) and §4 (the sponge), with
 * each step mapping of §3.2 as one named function.
 *
 * How it works.  The state is 200 bytes (1600 bits), viewed as a 5 x 5 grid
 * of 64-bit words ("lanes"), and starts at all zeros.  The permutation
 * scrambles the whole state through 24 rounds, each of five steps:
 *
 *   - theta: XOR each bit with the parities of two neighboring columns;
 *   - rho:   rotate each lane by its own fixed amount;
 *   - pi:    move the lanes to new positions in the grid;
 *   - chi:   the only non-linear step, b ^= (~next) & (the one after next)
 *            along each row;
 *   - iota:  XOR a per-round constant into lane (0, 0).
 *
 * Each function is a "sponge" over this permutation, with a block size (the
 * "rate") of 136 bytes for SHA3-256, 72 for SHA3-512, 168 for SHAKE128 and
 * 136 for SHAKE256:
 *
 *   - Absorb: XOR the message into the first `rate` bytes of the state, one
 *     block at a time, permuting after each block.
 *   - Pad:    XOR a domain byte after the message (0x06 for SHA3, 0x1F for
 *     SHAKE, so the two families never collide) and 0x80 into the last byte
 *     of the block, then permute.
 *   - Squeeze: read output from the first `rate` bytes, permuting whenever
 *     more is needed.  SHA3 reads a fixed-size digest; SHAKE reads any length.
 *
 * The remaining 200 - rate bytes are never directly written or read; their
 * size sets the security level.
 *
 * Lane (x, y) of the 5 x 5 state is state[x + 5*y]; the 1600 bits are
 * little-endian within each lane, so byte i of the state is byte i % 8 of
 * lane i / 8 (FIPS 202 §3.1.2).
 */

#include <string.h>

#include "keccak.h"
#include "bytes.h"

/* ------------------------------------------------------------------------ */
/* Constants                                                                */
/* ------------------------------------------------------------------------ */

/*
 * Round constants (FIPS 202 §3.2.5).  RC[i] has bit 2^j - 1 set to rc(j + 7i)
 * for j = 0 ... 6, where rc is the output of the 8-bit LFSR x^8 + x^6 + x^5
 * + x^4 + 1 started at 1; hence bits 0, 1, 3, 7, 15, 31 and 63 only.
 */
static const uint64_t RC[KECCAK_ROUNDS] = {
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
};

/*
 * Rotation offsets for rho (FIPS 202 §3.2.2, Table 2), indexed x + 5*y:
 * offset (t+1)(t+2)/2 mod 64 along the path (x, y) -> (y, 2x+3y) from (1, 0).
 */
static const unsigned RHO[KECCAK_LANES] = {
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14
};

/* ------------------------------------------------------------------------ */
/* The five step mappings, §3.2                                             */
/* ------------------------------------------------------------------------ */

/* Theta (§3.2.1): XOR each lane with the parities of two neighboring columns. */
static void theta(uint64_t A[KECCAK_LANES])
{
    uint64_t C[5], D[5];
    for (int x = 0; x < 5; x++) {
        C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
    }
    for (int x = 0; x < 5; x++) {
        D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    }
    for (int i = 0; i < KECCAK_LANES; i++) {
        A[i] ^= D[i % 5];
    }
    secure_zero(C, sizeof C);   /* the state may be secret (ML-KEM seeds, keys) */
    secure_zero(D, sizeof D);
}

/* Rho (§3.2.2) and pi (§3.2.3) together: rotate each lane, then move it to (y, 2x+3y). */
static void rho_pi(uint64_t A[KECCAK_LANES])
{
    uint64_t B[KECCAK_LANES];
    for (int x = 0; x < 5; x++) {
        for (int y = 0; y < 5; y++) {
            B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(A[x + 5 * y], RHO[x + 5 * y]);
        }
    }
    memcpy(A, B, sizeof B);
    secure_zero(B, sizeof B);
}

/* Chi (§3.2.4): the only non-linear step; each lane XORs the AND of NOT its right neighbor and the one past it. */
static void chi(uint64_t A[KECCAK_LANES])
{
    for (int y = 0; y < 5; y++) {
        uint64_t row[5];
        memcpy(row, A + 5 * y, sizeof row);
        for (int x = 0; x < 5; x++) {
            A[x + 5 * y] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5]);
        }
        secure_zero(row, sizeof row);
    }
}

/* Iota (§3.2.5): break the symmetry between rounds. */
static void iota(uint64_t A[KECCAK_LANES], int round)
{
    A[0] ^= RC[round];
}

void keccak_f1600(uint64_t state[KECCAK_LANES])
{
    for (int round = 0; round < KECCAK_ROUNDS; round++) {
        theta(state);
        rho_pi(state);
        chi(state);
        iota(state, round);
    }
}

/* ------------------------------------------------------------------------ */
/* The sponge, §4                                                           */
/* ------------------------------------------------------------------------ */

/**
 * Starts a sponge of the given rate.
 *
 * @param ctx   the sponge
 * @param rate  bytes per block
 */
static void sponge_init(shake_t *ctx, unsigned rate)
{
    memset(ctx->state, 0, sizeof ctx->state);
    ctx->rate      = rate;
    ctx->position  = 0;
    ctx->squeezing = false;
}

/**
 * XORs one byte into the state.
 *
 * @param ctx    the sponge
 * @param index  byte position in the state, 0 to 199
 * @param value  the byte
 */
static inline void xor_byte(shake_t *ctx, unsigned index, uint8_t value)
{
    ctx->state[index / 8] ^= (uint64_t)value << (8 * (index % 8));
}

/**
 * @param ctx    the sponge
 * @param index  byte position in the state, 0 to 199
 * @return that byte of the state
 */
static inline uint8_t get_byte(const shake_t *ctx, unsigned index)
{
    return (uint8_t)(ctx->state[index / 8] >> (8 * (index % 8)));
}

/**
 * Absorbs bytes (§4, the absorbing phase).
 *
 * @param ctx     the sponge
 * @param data    the bytes
 * @param length  how many
 */
static void sponge_absorb(shake_t *ctx, const uint8_t *data, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        xor_byte(ctx, ctx->position++, data[i]);
        if (ctx->position == ctx->rate) {
            keccak_f1600(ctx->state);
            ctx->position = 0;
        }
    }
}

/**
 * Pads (§5.1, pad10*1 after the domain bits) and switches to squeezing.
 *
 * @param ctx     the sponge
 * @param domain  0x06 for SHA3 (suffix 01 then the first pad bit), 0x1F for
 *                SHAKE (suffix 1111 then the first pad bit)
 */
static void sponge_finalize(shake_t *ctx, uint8_t domain)
{
    xor_byte(ctx, ctx->position, domain);
    xor_byte(ctx, ctx->rate - 1, 0x80);   /* the final 1 bit of the padding */
    keccak_f1600(ctx->state);
    ctx->position  = 0;
    ctx->squeezing = true;
}

/**
 * Squeezes bytes (§4, the squeezing phase); the sponge must be finalized.
 *
 * @param ctx     the sponge
 * @param out     receives the bytes
 * @param length  how many
 */
static void sponge_squeeze(shake_t *ctx, uint8_t *out, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        if (ctx->position == ctx->rate) {
            keccak_f1600(ctx->state);
            ctx->position = 0;
        }
        out[i] = get_byte(ctx, ctx->position++);
    }
}

/* ------------------------------------------------------------------------ */
/* Public functions                                                         */
/* ------------------------------------------------------------------------ */

enum { SHA3_DOMAIN = 0x06, SHAKE_DOMAIN = 0x1F };

/** A SHA3 digest: one sponge of the given rate, absorbed, padded and squeezed for digest_len bytes. */
static void sha3(unsigned rate, const uint8_t *data, size_t length, uint8_t *digest, size_t digest_len)
{
    shake_t ctx;
    sponge_init(&ctx, rate);
    sponge_absorb(&ctx, data, length);
    sponge_finalize(&ctx, SHA3_DOMAIN);
    sponge_squeeze(&ctx, digest, digest_len);
    secure_zero(&ctx, sizeof ctx);
}

void sha3_256(const uint8_t *data, size_t length, uint8_t digest[SHA3_256_DIGEST_BYTES])
{
    sha3(SHA3_256_RATE_BYTES, data, length, digest, SHA3_256_DIGEST_BYTES);
}

void sha3_512(const uint8_t *data, size_t length, uint8_t digest[SHA3_512_DIGEST_BYTES])
{
    sha3(SHA3_512_RATE_BYTES, data, length, digest, SHA3_512_DIGEST_BYTES);
}

void shake128_init(shake_t *ctx)
{
    sponge_init(ctx, SHAKE128_RATE_BYTES);
}

void shake256_init(shake_t *ctx)
{
    sponge_init(ctx, SHAKE256_RATE_BYTES);
}

bool shake_absorb(shake_t *ctx, const uint8_t *data, size_t length)
{
    if (ctx->squeezing) {
        return false;
    }
    sponge_absorb(ctx, data, length);
    return true;
}

void shake_squeeze(shake_t *ctx, uint8_t *out, size_t length)
{
    if (!ctx->squeezing) {
        sponge_finalize(ctx, SHAKE_DOMAIN);
    }
    sponge_squeeze(ctx, out, length);
}
