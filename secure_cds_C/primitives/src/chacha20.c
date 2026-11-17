/*
 * chacha20.c -- ChaCha20 stream cipher: keystream blocks and XOR encryption.
 *
 * See chacha20.h.  RFC 8439 §2.1 (quarter round), §2.3 (block
 * function) and §2.4 (encryption).
 */

#include <string.h>

#include "chacha20.h"
#include "bytes.h"

/* ------------------------------------------------------------------------ */
/* The quarter round, §2.1                                                  */
/* ------------------------------------------------------------------------ */

/* Mixes four words of the state in place: four add-rotate-xor steps. */
#define QUARTER_ROUND(a, b, c, d)                       \
    do {                                                \
        a += b; d ^= a; d = rotl32(d, 16);              \
        c += d; b ^= c; b = rotl32(b, 12);              \
        a += b; d ^= a; d = rotl32(d, 8);               \
        c += d; b ^= c; b = rotl32(b, 7);               \
    } while (0)

/* ------------------------------------------------------------------------ */
/* The block function, §2.3                                                 */
/* ------------------------------------------------------------------------ */

void chacha20_block(const uint8_t key[CHACHA20_KEY_BYTES], uint32_t counter,
                    const uint8_t nonce[CHACHA20_NONCE_BYTES], uint8_t block[CHACHA20_BLOCK_BYTES])
{
    /*
     * The 16-word initial state, as a 4 x 4 matrix:
     *
     *     "expa"  "nd 3"  "2-by"  "te k"      the constant, ASCII, little-endian
     *     key0    key1    key2    key3
     *     key4    key5    key6    key7
     *     counter nonce0  nonce1  nonce2
     */
    uint32_t initial[16];
    initial[0] = 0x61707865;
    initial[1] = 0x3320646e;
    initial[2] = 0x79622d32;
    initial[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) {
        initial[4 + i] = load_u32_le(key + 4 * i);
    }
    initial[12] = counter;
    for (int i = 0; i < 3; i++) {
        initial[13 + i] = load_u32_le(nonce + 4 * i);
    }

    /* Twenty rounds: ten of (four column rounds, four diagonal rounds). */
    uint32_t x[16];
    memcpy(x, initial, sizeof x);
    for (int i = 0; i < 10; i++) {
        QUARTER_ROUND(x[0], x[4], x[8],  x[12]);   /* columns   */
        QUARTER_ROUND(x[1], x[5], x[9],  x[13]);
        QUARTER_ROUND(x[2], x[6], x[10], x[14]);
        QUARTER_ROUND(x[3], x[7], x[11], x[15]);
        QUARTER_ROUND(x[0], x[5], x[10], x[15]);   /* diagonals */
        QUARTER_ROUND(x[1], x[6], x[11], x[12]);
        QUARTER_ROUND(x[2], x[7], x[8],  x[13]);
        QUARTER_ROUND(x[3], x[4], x[9],  x[14]);
    }

    /* Add the initial state back in (so the rounds cannot be undone) and serialize. */
    for (int i = 0; i < 16; i++) {
        store_u32_le(block + 4 * i, x[i] + initial[i]);
    }

    secure_zero(x, sizeof x);
    secure_zero(initial, sizeof initial);
}

/* ------------------------------------------------------------------------ */
/* Encryption, §2.4                                                         */
/* ------------------------------------------------------------------------ */

void chacha20_xor(const uint8_t key[CHACHA20_KEY_BYTES], uint32_t counter,
                  const uint8_t nonce[CHACHA20_NONCE_BYTES],
                  const uint8_t *in, uint8_t *out, size_t length)
{
    uint8_t keystream[CHACHA20_BLOCK_BYTES];
    size_t  offset = 0;

    while (offset < length) {
        chacha20_block(key, counter, nonce, keystream);
        counter++;
        size_t take = length - offset;
        if (take > CHACHA20_BLOCK_BYTES) {
            take = CHACHA20_BLOCK_BYTES;
        }
        for (size_t i = 0; i < take; i++) {
            out[offset + i] = in[offset + i] ^ keystream[i];
        }
        offset += take;
    }
    secure_zero(keystream, sizeof keystream);
}
