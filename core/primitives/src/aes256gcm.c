/*
 * aes256gcm.c -- see aes256gcm.h.
 *
 * AES-256 follows FIPS 197 section by section (KeyExpansion 5.2, Cipher 5.1
 * with SubBytes, ShiftRows, MixColumns and AddRoundKey); GCM follows NIST
 * SP 800-38D (GHASH 6.4, GCTR 6.5, GCM-AE and GCM-AD 7.1 and 7.2).
 */

#include <string.h>

#include "aes256gcm.h"
#include "bytes.h"

enum {
    NK = 8,     /* key length in 32-bit words  */
    NR = 14     /* rounds                      */
};

/* ------------------------------------------------------------------------ */
/* AES-256 (FIPS 197)                                                       */
/* ------------------------------------------------------------------------ */

/* The S-box (FIPS 197 Figure 7): the inverse in GF(2^8), then an affine map. */
static const uint8_t SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

/** SubWord (5.2): the S-box on each byte of a word. */
static uint32_t sub_word(uint32_t w)
{
    return ((uint32_t)SBOX[w >> 24] << 24) | ((uint32_t)SBOX[(w >> 16) & 0xff] << 16)
         | ((uint32_t)SBOX[(w >> 8) & 0xff] << 8) | SBOX[w & 0xff];
}

/** xtime (4.2.1): multiplication by x in GF(2^8), modulo x^8 + x^4 + x^3 + x + 1, without a branch. */
static uint8_t xtime(uint8_t b)
{
    return (uint8_t)((b << 1) ^ ((0u - (b >> 7)) & 0x1b));
}

/** KeyExpansion (5.2, Algorithm 2) for Nk = 8: 60 words from the 32-byte key. */
static void key_expansion(const uint8_t key[AES256GCM_KEY_BYTES], uint32_t w[AES256_ROUND_KEY_WORDS])
{
    uint8_t rcon = 0x01;                                  /* x^(i/Nk - 1) */
    for (unsigned i = 0; i < NK; i++) {
        w[i] = load_u32_be(key + 4 * i);
    }
    for (unsigned i = NK; i < AES256_ROUND_KEY_WORDS; i++) {
        uint32_t temp = w[i - 1];
        if (i % NK == 0) {
            temp = sub_word((temp << 8) | (temp >> 24)) ^ ((uint32_t)rcon << 24);   /* SubWord(RotWord) xor Rcon */
            rcon = xtime(rcon);
        } else if (i % NK == 4) {
            temp = sub_word(temp);
        }
        w[i] = w[i - NK] ^ temp;
    }
}

void aes256_encrypt_block(const aes256gcm_key_t *k, const uint8_t in[AES256_BLOCK_BYTES],
                          uint8_t out[AES256_BLOCK_BYTES])
{
    /* The state is held column by column: s[4 c + r] is row r of column c, the order of the input bytes. */
    uint8_t s[16], t[16];
    const uint32_t *w = k->round_keys;

    for (unsigned c = 0; c < 4; c++) {                    /* AddRoundKey with round key 0 */
        store_u32_be(s + 4 * c, load_u32_be(in + 4 * c) ^ w[c]);
    }
    for (unsigned round = 1; round <= NR; round++) {
        for (unsigned c = 0; c < 4; c++) {                /* SubBytes, then ShiftRows: row r moves left by r */
            for (unsigned r = 0; r < 4; r++) {
                t[4 * c + r] = SBOX[s[4 * ((c + r) % 4) + r]];
            }
        }
        for (unsigned c = 0; c < 4; c++) {
            uint8_t *col = t + 4 * c;
            if (round < NR) {                             /* MixColumns (5.1.3), omitted in the last round */
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                col[0] = (uint8_t)(a0 ^ all ^ xtime((uint8_t)(a0 ^ a1)));
                col[1] = (uint8_t)(a1 ^ all ^ xtime((uint8_t)(a1 ^ a2)));
                col[2] = (uint8_t)(a2 ^ all ^ xtime((uint8_t)(a2 ^ a3)));
                col[3] = (uint8_t)(a3 ^ all ^ xtime((uint8_t)(a3 ^ a0)));
            }
            store_u32_be(s + 4 * c, load_u32_be(col) ^ w[4 * round + c]);   /* AddRoundKey */
        }
    }
    memcpy(out, s, 16);
    secure_zero(s, sizeof s);
    secure_zero(t, sizeof t);
}

/* ------------------------------------------------------------------------ */
/* GCM (SP 800-38D)                                                         */
/* ------------------------------------------------------------------------ */

/**
 * X <- X . H in GF(2^128) (SP 800-38D Algorithm 1).  Bit 0 of a block is the
 * most significant bit of its first byte; R = 11100001 || 0^120.  Every
 * iteration does the same work whatever the bits are.
 */
static void ghash_multiply(uint8_t x[16], const uint8_t h[16])
{
    uint64_t zh = 0, zl = 0, vh = load_u64_be(h), vl = load_u64_be(h + 8);
    for (unsigned i = 0; i < 16; i++) {
        for (int bit = 7; bit >= 0; bit--) {
            uint64_t take = 0 - (uint64_t)((x[i] >> bit) & 1u);    /* all ones if this bit of X is set */
            zh ^= vh & take;
            zl ^= vl & take;
            uint64_t reduce = 0 - (vl & 1u);                       /* V's last bit: V >> 1, xor R if it was set */
            vl = (vl >> 1) | (vh << 63);
            vh = (vh >> 1) ^ (reduce & UINT64_C(0xE100000000000000));
        }
    }
    store_u64_be(x, zh);
    store_u64_be(x + 8, zl);
}

/** GHASH over `length` bytes, zero-padded to whole blocks, continuing from y. */
static void ghash_update(uint8_t y[16], const uint8_t h[16], const uint8_t *data, size_t length)
{
    while (length > 0) {
        size_t n = length < 16 ? length : 16;
        for (size_t i = 0; i < n; i++) {
            y[i] ^= data[i];
        }
        ghash_multiply(y, h);
        data   += n;
        length -= n;
    }
}

/** The tag: E_K(J0) xor GHASH_H(A || 0* || C || 0* || [len(A)]_64 || [len(C)]_64) (7.1 steps 4 to 6). */
static void compute_tag(const aes256gcm_key_t *k, const uint8_t j0[16], const uint8_t *aad, size_t aad_len,
                        const uint8_t *ciphertext, size_t length, uint8_t tag[AES256GCM_TAG_BYTES])
{
    uint8_t y[16] = {0}, lengths[16], mask[16];
    ghash_update(y, k->h, aad, aad_len);
    ghash_update(y, k->h, ciphertext, length);
    store_u64_be(lengths, (uint64_t)aad_len * 8);
    store_u64_be(lengths + 8, (uint64_t)length * 8);
    ghash_update(y, k->h, lengths, 16);
    aes256_encrypt_block(k, j0, mask);
    for (unsigned i = 0; i < 16; i++) {
        tag[i] = (uint8_t)(y[i] ^ mask[i]);
    }
    secure_zero(mask, sizeof mask);
    secure_zero(y, sizeof y);
}

/** GCTR (Algorithm 3) starting from inc32(J0): out = in xor the key stream. */
static void gctr(const aes256gcm_key_t *k, const uint8_t j0[16], const uint8_t *in, size_t length, uint8_t *out)
{
    uint8_t  block[16], stream[16];
    uint32_t counter = load_u32_be(j0 + 12);
    memcpy(block, j0, 12);
    while (length > 0) {
        size_t n = length < 16 ? length : 16;
        counter++;                                        /* inc32: the first data block uses J0 + 1 */
        store_u32_be(block + 12, counter);
        aes256_encrypt_block(k, block, stream);
        for (size_t i = 0; i < n; i++) {
            out[i] = (uint8_t)(in[i] ^ stream[i]);
        }
        in     += n;
        out    += n;
        length -= n;
    }
    secure_zero(stream, sizeof stream);
}

/** J0 for a 96-bit nonce (7.1 step 2): the nonce, then the 32-bit value 1. */
static void initial_counter(const uint8_t nonce[AES256GCM_NONCE_BYTES], uint8_t j0[16])
{
    memcpy(j0, nonce, AES256GCM_NONCE_BYTES);
    store_u32_be(j0 + 12, 1);
}

void aes256gcm_init(aes256gcm_key_t *k, const uint8_t key[AES256GCM_KEY_BYTES])
{
    static const uint8_t zero[16] = {0};
    key_expansion(key, k->round_keys);
    aes256_encrypt_block(k, zero, k->h);
}

/** The limits of SP 800-38D 5.2.1.1: beyond them the 32-bit counter would wrap, or a length in bits would not fit 64 bits. */
static bool lengths_allowed(size_t aad_len, size_t length)
{
    return (uint64_t)length <= AES256GCM_MESSAGE_BYTES_MAX && (uint64_t)aad_len <= AES256GCM_AAD_BYTES_MAX;
}

void aes256gcm_seal(const aes256gcm_key_t *k, const uint8_t nonce[AES256GCM_NONCE_BYTES],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *plaintext, size_t length,
                    uint8_t *ciphertext, uint8_t tag[AES256GCM_TAG_BYTES])
{
    if (!lengths_allowed(aad_len, length)) {
        memset(ciphertext, 0, length);                    /* refused: zeros, which no receiver accepts */
        memset(tag, 0, AES256GCM_TAG_BYTES);
        return;
    }
    uint8_t j0[16];
    initial_counter(nonce, j0);
    gctr(k, j0, plaintext, length, ciphertext);
    compute_tag(k, j0, aad, aad_len, ciphertext, length, tag);
}

bool aes256gcm_open(const aes256gcm_key_t *k, const uint8_t nonce[AES256GCM_NONCE_BYTES],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *ciphertext, size_t length,
                    const uint8_t tag[AES256GCM_TAG_BYTES], uint8_t *plaintext)
{
    if (!lengths_allowed(aad_len, length)) {
        memset(plaintext, 0, length);
        return false;
    }
    uint8_t j0[16], expected[AES256GCM_TAG_BYTES];
    initial_counter(nonce, j0);
    compute_tag(k, j0, aad, aad_len, ciphertext, length, expected);
    bool ok = ct_equal(expected, tag, AES256GCM_TAG_BYTES);
    if (ok) {
        gctr(k, j0, ciphertext, length, plaintext);
    } else {
        memset(plaintext, 0, length);                     /* nothing unauthenticated is ever released */
    }
    secure_zero(expected, sizeof expected);
    return ok;
}
