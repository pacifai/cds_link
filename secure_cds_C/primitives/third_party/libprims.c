/*
 * libprims.c -- see libprims.h.  The only file that includes the vendored
 * libraries' headers.
 */

#include <string.h>

#include "libprims.h"

#include "monocypher/monocypher.h"
#include "rfc6234/sha.h"
#include "kyber/fips202.h"
#include "kyber/kem.h"
#include "kyber/params.h"

/* xkcp/Keccak-readable-and-compact.c has no header; this is its permutation, on 200 bytes of little-endian lanes. */
void KeccakF1600_StatePermute(void *state);

/* ------------------------------------------------------------------------ */
/* RFC 6234                                                                 */
/* ------------------------------------------------------------------------ */

/*
 * The RFC's SHA256Context keeps the message length as two 32-bit words of
 * bits, the partial block with a 16-bit index, and two status flags.  These
 * two helpers move between that and the caller's fields.
 */
static void sha256_ctx_load(SHA256Context *c, const uint32_t state[8], const uint8_t block[64],
                            size_t block_used, uint64_t total_bytes)
{
    memset(c, 0, sizeof *c);
    memcpy(c->Intermediate_Hash, state, 32);
    memcpy(c->Message_Block, block, 64);
    c->Message_Block_Index = (int_least16_t)block_used;
    c->Length_Low  = (uint32_t)(total_bytes << 3);
    c->Length_High = (uint32_t)(total_bytes >> 29);
    c->Computed  = 0;
    c->Corrupted = shaSuccess;
}

static void sha256_ctx_store(const SHA256Context *c, uint32_t state[8], uint8_t block[64],
                             size_t *block_used, uint64_t *total_bytes)
{
    memcpy(state, c->Intermediate_Hash, 32);
    memcpy(block, c->Message_Block, 64);
    *block_used  = (size_t)c->Message_Block_Index;
    *total_bytes = (((uint64_t)c->Length_High << 32) | c->Length_Low) >> 3;
}

void lib_sha256_init(uint32_t state[8], uint8_t block[64], size_t *block_used, uint64_t *total_bytes)
{
    SHA256Context c;
    SHA256Reset(&c);
    sha256_ctx_store(&c, state, block, block_used, total_bytes);
}

void lib_sha256_update(uint32_t state[8], uint8_t block[64], size_t *block_used, uint64_t *total_bytes,
                       const uint8_t *data, size_t length)
{
    SHA256Context c;
    sha256_ctx_load(&c, state, block, *block_used, *total_bytes);
    while (length > 0) {                          /* the RFC's length argument is an unsigned int */
        unsigned int piece = length > 0x40000000u ? 0x40000000u : (unsigned int)length;
        SHA256Input(&c, data, piece);
        data   += piece;
        length -= piece;
    }
    sha256_ctx_store(&c, state, block, block_used, total_bytes);
}

void lib_sha256_final(uint32_t state[8], uint8_t block[64], size_t *block_used, uint64_t *total_bytes,
                      uint8_t digest[32])
{
    SHA256Context c;
    sha256_ctx_load(&c, state, block, *block_used, *total_bytes);
    SHA256Result(&c, digest);
    sha256_ctx_store(&c, state, block, block_used, total_bytes);
}

void lib_sha256(const uint8_t *data, size_t length, uint8_t digest[32])
{
    SHA256Context c;
    SHA256Reset(&c);
    SHA256Input(&c, data, (unsigned int)length);
    SHA256Result(&c, digest);
}

void lib_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t length, uint8_t mac[32])
{
    hmac(SHA256, data, (int)length, key, (int)key_len, mac);
}

void lib_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                     const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len)
{
    hkdf(SHA256, salt, (int)salt_len, ikm, (int)ikm_len, info, (int)info_len, okm, (int)okm_len);
}

/* ------------------------------------------------------------------------ */
/* Monocypher                                                               */
/* ------------------------------------------------------------------------ */

void lib_chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t block[64])
{
    crypto_chacha20_ietf(block, NULL, 64, key, nonce, counter);   /* a NULL plaintext gives the raw keystream */
}

void lib_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                      const uint8_t *in, uint8_t *out, size_t length)
{
    crypto_chacha20_ietf(out, in, length, key, nonce, counter);
}

void lib_poly1305(const uint8_t key[32], const uint8_t *data, size_t length, uint8_t tag[16])
{
    crypto_poly1305(tag, data, length, key);
}

_Static_assert(sizeof (crypto_poly1305_ctx) <= LIB_POLY1305_CTX_BYTES, "LIB_POLY1305_CTX_BYTES too small for Monocypher");

void lib_poly1305_init(void *ctx, const uint8_t key[32])
{
    crypto_poly1305_ctx c;
    crypto_poly1305_init(&c, key);
    memcpy(ctx, &c, sizeof c);
}

void lib_poly1305_update(void *ctx, const uint8_t *data, size_t length)
{
    crypto_poly1305_ctx c;
    memcpy(&c, ctx, sizeof c);
    crypto_poly1305_update(&c, data, length);
    memcpy(ctx, &c, sizeof c);
}

void lib_poly1305_final(void *ctx, uint8_t tag[16])
{
    crypto_poly1305_ctx c;
    memcpy(&c, ctx, sizeof c);
    crypto_poly1305_final(&c, tag);
    memcpy(ctx, &c, sizeof c);
}

/*
 * Monocypher's one-shot AEAD is XChaCha20 (24-byte nonce); the RFC 8439
 * construction with a 12-byte nonce is its incremental interface's "ietf"
 * variant, whose first message is exactly RFC 8439.
 */
void lib_chacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                               const uint8_t *plaintext, size_t length, uint8_t *ciphertext, uint8_t tag[16])
{
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, nonce);
    crypto_aead_write(&ctx, ciphertext, tag, aad, aad_len, plaintext, length);
    crypto_wipe(&ctx, sizeof ctx);
}

bool lib_chacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                               const uint8_t *ciphertext, size_t length, const uint8_t tag[16], uint8_t *plaintext)
{
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, nonce);
    int bad = crypto_aead_read(&ctx, plaintext, tag, aad, aad_len, ciphertext, length);
    crypto_wipe(&ctx, sizeof ctx);
    if (bad != 0) {
        memset(plaintext, 0, length);
        return false;
    }
    return true;
}

void lib_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    crypto_x25519(out, scalar, point);
}

void lib_x25519_base(uint8_t public_key[32], const uint8_t secret_key[32])
{
    crypto_x25519_public_key(public_key, secret_key);
}

/* ------------------------------------------------------------------------ */
/* XKCP compact FIPS 202 (the permutation), and the pq-crystals reference:  */
/* fips202.c and the ML-KEM-768 KEM                                         */
/* ------------------------------------------------------------------------ */

/*
 * The Kyber reference keeps its permutation static, so the permutation
 * alone comes from the Keccak team's compact implementation, which works
 * on the state as 200 bytes (lane i at bytes 8i ... 8i+7, little-endian).
 * The lanes are converted explicitly so that this is right on any host.
 */
void lib_keccak_f1600(uint64_t state[25])
{
    uint8_t bytes[200];
    for (int i = 0; i < 25; i++) {
        for (int b = 0; b < 8; b++) {
            bytes[8 * i + b] = (uint8_t)(state[i] >> (8 * b));
        }
    }
    KeccakF1600_StatePermute(bytes);
    for (int i = 0; i < 25; i++) {
        uint64_t lane = 0;
        for (int b = 7; b >= 0; b--) {
            lane = (lane << 8) | bytes[8 * i + b];
        }
        state[i] = lane;
    }
}

void lib_sha3_256(const uint8_t *data, size_t length, uint8_t digest[32])
{
    sha3_256(digest, data, length);
}

void lib_sha3_512(const uint8_t *data, size_t length, uint8_t digest[64])
{
    sha3_512(digest, data, length);
}

/* The reference's keccak_state is the 25 lanes and a position; move between it and the caller's fields. */
static void shake_load(keccak_state *s, const uint64_t lanes[25], unsigned position)
{
    memcpy(s->s, lanes, 200);
    s->pos = position;
}

static void shake_store(const keccak_state *s, uint64_t lanes[25], unsigned *position)
{
    memcpy(lanes, s->s, 200);
    *position = s->pos;
}

void lib_shake_init(uint64_t lanes[25], unsigned *position)
{
    keccak_state s;
    shake128_init(&s);          /* identical for SHAKE256: zero lanes, position 0 */
    shake_store(&s, lanes, position);
}

void lib_shake_absorb(uint64_t lanes[25], unsigned *position, unsigned rate, const uint8_t *data, size_t length)
{
    keccak_state s;
    shake_load(&s, lanes, *position);
    if (rate == SHAKE128_RATE) {
        shake128_absorb(&s, data, length);
    } else {
        shake256_absorb(&s, data, length);
    }
    shake_store(&s, lanes, position);
}

void lib_shake_finalize(uint64_t lanes[25], unsigned *position, unsigned rate)
{
    keccak_state s;
    shake_load(&s, lanes, *position);
    if (rate == SHAKE128_RATE) {
        shake128_finalize(&s);
    } else {
        shake256_finalize(&s);
    }
    shake_store(&s, lanes, position);
}

void lib_shake_squeeze(uint64_t lanes[25], unsigned *position, unsigned rate, uint8_t *out, size_t length)
{
    keccak_state s;
    shake_load(&s, lanes, *position);
    if (rate == SHAKE128_RATE) {
        shake128_squeeze(out, length, &s);
    } else {
        shake256_squeeze(out, length, &s);
    }
    shake_store(&s, lanes, position);
}

_Static_assert(KYBER_K == 3, "the Kyber reference must be built with -DKYBER_K=3 for ML-KEM-768");
_Static_assert(KYBER_PUBLICKEYBYTES == 1184 && KYBER_SECRETKEYBYTES == 2400 && KYBER_CIPHERTEXTBYTES == 1088
               && KYBER_SSBYTES == 32, "ML-KEM-768 sizes");

void lib_mlkem768_keygen(const uint8_t d[32], const uint8_t z[32], uint8_t ek[1184], uint8_t dk[2400])
{
    uint8_t coins[64];          /* the reference takes d || z as one 64-byte coin string */
    memcpy(coins, d, 32);
    memcpy(coins + 32, z, 32);
    crypto_kem_keypair_derand(ek, dk, coins);
    crypto_wipe(coins, sizeof coins);
}

void lib_mlkem768_encaps(const uint8_t ek[1184], const uint8_t m[32], uint8_t ct[1088], uint8_t ss[32])
{
    crypto_kem_enc_derand(ct, ss, ek, m);
}

void lib_mlkem768_decaps(const uint8_t dk[2400], const uint8_t ct[1088], uint8_t ss[32])
{
    crypto_kem_dec(ss, ct, dk);
}
