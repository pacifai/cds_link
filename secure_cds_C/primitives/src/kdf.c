/*
 * kdf.c -- the protocol's named key derivations and nonce.
 *
 * See kdf.h.  Each function is one line of secure_link.py made
 * explicit (the label strings like "udp-link/v6 session root"
 * follow the Python code byte-for-byte to maintain interoperability).
 *
 * How it works.  Each key is derived from a parent secret, either by
 * HKDF-SHA256 (written HKDF(salt, secret, label); see hkdf_sha256.c) or by
 * SHA-256 of a label followed by the inputs.  The labels are fixed strings
 * that name the key's purpose, so no two derivations can produce the same
 * key.  "||" means concatenation.
 *
 *   - Session root (one per run of the link):
 *       HKDF(salt = session id, secret = pre-shared key || static secret,
 *            "udp-link/v6 session root").
 *     The session id is 16 random bytes the sender picks at start-up; the
 *     static secret is the X25519 shared secret of the two sides' long-term
 *     identity keys.
 *   - Packet key (the encryption key, one per key generation):
 *       HKDF(salt = generation secret, secret = session root,
 *            "udp-link/v6 packet key").
 *     The generation secret comes from the latest key exchange; before the
 *     first exchange it is 32 zero bytes.
 *   - Mask key (one per session):
 *       HKDF(salt = empty, secret = session root, "udp-link/v8 mask key").
 *   - Generation mask (4 bytes per packet, XORed over the packet header's
 *     generation number to hide it):
 *       first 4 bytes of the ChaCha20 keystream block with block counter 0,
 *       the packet's nonce (below) and the mask key.  One cipher block, on
 *       the same cipher the packet is sealed with, rather than an HKDF per
 *       packet: the per-packet path then involves no SHA-256 at all.
 *   - Nonce (12 bytes per packet): 4 zero bytes, then the packet counter as
 *     8 big-endian bytes.  The counter never repeats within a session, so
 *     neither does the nonce.
 *   - Quantum-safe exchange (plain SHA-256):
 *       generation secret = SHA-256("udp-link/pq-gen" || X25519 result
 *                                   || the four ML-KEM shared secrets);
 *       beacon secret     = SHA-256("udp-link/pq-beacon" || the two static
 *                                   ML-KEM shared secrets);
 *       response binding  = first 8 bytes of SHA-256("udp-link/v7 response
 *                                   bind" || advert || response).
 *   - Testing only: the pre-shared key and identity keys from a passphrase,
 *       HKDF(salt = "secure-link/derive", secret = passphrase,
 *            "psk", "id/x25519/" || role, or for the ML-KEM seeds
 *            "id/mlkem-d/" || role and "id/mlkem-z/" || role).
 */

#include <string.h>

#include "kdf.h"
#include "bytes.h"
#include "chacha20.h"
#include "hkdf_sha256.h"
#include "mlkem768.h"
#include "sha256.h"
#include "x25519.h"

/* A string literal as (pointer, length) without its terminating NUL. */
#define LABEL(s) ((const uint8_t *)(s)), (sizeof (s) - 1)

const uint8_t ZERO32[KDF_KEY_BYTES] = {0};

/* ------------------------------------------------------------------------ */
/* Session and packet keys                                                  */
/* ------------------------------------------------------------------------ */

void kdf_session_root(const uint8_t psk[KDF_KEY_BYTES], const uint8_t session_id[KDF_SESSION_ID_BYTES],
                      const uint8_t static_ss[KDF_KEY_BYTES], uint8_t root[KDF_KEY_BYTES])
{
    /* HKDF(salt=session_id, info="udp-link/v6 session root").derive(psk + static_ss)   line 426 */
    uint8_t ikm[2 * KDF_KEY_BYTES];
    memcpy(ikm, psk, KDF_KEY_BYTES);
    memcpy(ikm + KDF_KEY_BYTES, static_ss, KDF_KEY_BYTES);
    hkdf_sha256(session_id, KDF_SESSION_ID_BYTES, ikm, sizeof ikm,
                LABEL("udp-link/v6 session root"), root, KDF_KEY_BYTES);
    secure_zero(ikm, sizeof ikm);
}

void kdf_packet_key(const uint8_t root[KDF_KEY_BYTES], const uint8_t S[KDF_KEY_BYTES], uint8_t key[KDF_KEY_BYTES])
{
    /* HKDF(salt=S, info="udp-link/v6 packet key").derive(session_root)   line 431 */
    hkdf_sha256(S, KDF_KEY_BYTES, root, KDF_KEY_BYTES,
                LABEL("udp-link/v6 packet key"), key, KDF_KEY_BYTES);
}

void kdf_mask_key(const uint8_t root[KDF_KEY_BYTES], uint8_t mask_key[KDF_KEY_BYTES])
{
    /* HKDF(salt=None, info=b"udp-link/v8 mask key").derive(session_root): an empty salt is HMAC's
     * zero-padded key, the same as the 32 zero bytes RFC 5869 prescribes for "no salt" */
    hkdf_sha256(NULL, 0, root, KDF_KEY_BYTES, LABEL("udp-link/v8 mask key"), mask_key, KDF_KEY_BYTES);
}

uint32_t kdf_gen_mask(const uint8_t mask_key[KDF_KEY_BYTES], uint64_t counter)
{
    /* ChaCha20(mask_key, NONCE_PREFIX + _nonce(counter)).encryptor().update(b"\x00" * 4): block 0 of
     * the keystream under the packet's own nonce, with the 32-bit block counter 0 */
    uint8_t nonce[KDF_NONCE_BYTES], block[CHACHA20_BLOCK_BYTES];
    nonce_from_counter(counter, nonce);
    chacha20_block(mask_key, 0, nonce, block);
    uint32_t mask = load_u32_be(block);   /* int.from_bytes(..., "big") */
    secure_zero(block, sizeof block);
    return mask;
}

void nonce_from_counter(uint64_t counter, uint8_t nonce[KDF_NONCE_BYTES])
{
    /* NONCE_PREFIX (4 zero bytes) + counter.to_bytes(8, "big")   lines 414, 422 */
    memset(nonce, 0, 4);
    store_u64_be(nonce + 4, counter);
}

/* ------------------------------------------------------------------------ */
/* Quantum-safe exchange                                                    */
/* ------------------------------------------------------------------------ */

void kdf_pq_gen_secret(const uint8_t dh[KDF_KEY_BYTES], const uint8_t by_e[KDF_KEY_BYTES],
                       const uint8_t by_x[KDF_KEY_BYTES], const uint8_t s_e[KDF_KEY_BYTES],
                       const uint8_t s_x[KDF_KEY_BYTES], uint8_t S[KDF_KEY_BYTES])
{
    /* sha256(b"udp-link/pq-gen" + dh + by_e + by_x + s_e + s_x)   line 380 */
    sha256_t h;
    sha256_init(&h);
    sha256_update(&h, LABEL("udp-link/pq-gen"));
    sha256_update(&h, dh, KDF_KEY_BYTES);
    sha256_update(&h, by_e, KDF_KEY_BYTES);
    sha256_update(&h, by_x, KDF_KEY_BYTES);
    sha256_update(&h, s_e, KDF_KEY_BYTES);
    sha256_update(&h, s_x, KDF_KEY_BYTES);
    sha256_final(&h, S);
}

void kdf_pq_beacon_secret(const uint8_t s_e[KDF_KEY_BYTES], const uint8_t s_x[KDF_KEY_BYTES],
                          uint8_t out[KDF_KEY_BYTES])
{
    /* sha256(b"udp-link/pq-beacon" + s_e + s_x)   line 389 */
    sha256_t h;
    sha256_init(&h);
    sha256_update(&h, LABEL("udp-link/pq-beacon"));
    sha256_update(&h, s_e, KDF_KEY_BYTES);
    sha256_update(&h, s_x, KDF_KEY_BYTES);
    sha256_final(&h, out);
}

void kdf_response_bind(const uint8_t *advert, size_t advert_len, const uint8_t *core, size_t core_len,
                       uint8_t bind[KDF_BIND_BYTES])
{
    /* sha256(b"udp-link/v7 response bind" + advert + core).digest()[:BIND]   line 331 */
    uint8_t  digest[SHA256_DIGEST_BYTES];
    sha256_t h;
    sha256_init(&h);
    sha256_update(&h, LABEL("udp-link/v7 response bind"));
    sha256_update(&h, advert, advert_len);
    sha256_update(&h, core, core_len);
    sha256_final(&h, digest);
    memcpy(bind, digest, KDF_BIND_BYTES);
}

/* ------------------------------------------------------------------------ */
/* Deterministic keys from a passphrase (testing only)                      */
/* ------------------------------------------------------------------------ */

/**
 * _kdf (line 1196): HKDF(salt=b"secure-link/derive", info=info).derive(secret).
 *
 * @param secret    the passphrase bytes
 * @param length    their length
 * @param info      the info string
 * @param info_len  its length
 * @param out       receives 32 bytes
 */
static void demo_kdf(const uint8_t *secret, size_t length, const uint8_t *info, size_t info_len,
                     uint8_t out[KDF_KEY_BYTES])
{
    hkdf_sha256(LABEL("secure-link/derive"), secret, length, info, info_len, out, KDF_KEY_BYTES);
}

void kdf_demo_psk(const uint8_t *secret, size_t length, uint8_t psk[KDF_KEY_BYTES])
{
    /* _kdf(secret, b"psk")   line 1201 */
    demo_kdf(secret, length, LABEL("psk"), psk);
}

/**
 * _kdf(secret, prefix + label): one identity-key derivation, the info
 * string being a fixed prefix followed by the role.
 *
 * @param secret      the passphrase bytes
 * @param length      their length
 * @param prefix      "id/x25519/", "id/mlkem-d/" or "id/mlkem-z/"
 * @param prefix_len  its length
 * @param label       the role
 * @param label_len   its length
 * @param out         receives 32 bytes
 */
static void demo_identity_kdf(const uint8_t *secret, size_t length, const uint8_t *prefix, size_t prefix_len,
                              const uint8_t *label, size_t label_len, uint8_t out[KDF_KEY_BYTES])
{
    enum { PREFIX_BYTES_MAX = 16, LABEL_BYTES_MAX = 32 };
    uint8_t info[PREFIX_BYTES_MAX + LABEL_BYTES_MAX];
    if (prefix_len > PREFIX_BYTES_MAX) {
        prefix_len = PREFIX_BYTES_MAX;   /* the prefixes above are 10 and 11 bytes */
    }
    if (label_len > LABEL_BYTES_MAX) {
        label_len = LABEL_BYTES_MAX;     /* roles are "enclave" and "external"; anything longer is a caller error */
    }
    memcpy(info, prefix, prefix_len);
    memcpy(info + prefix_len, label, label_len);
    demo_kdf(secret, length, info, prefix_len + label_len, out);
}

void kdf_demo_x25519_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                              uint8_t secret_key[KDF_KEY_BYTES], uint8_t public_key[KDF_KEY_BYTES])
{
    /* x_sk = _kdf(secret, b"id/x25519/" + label); x_pk = its public key   lines 1206-1209 */
    demo_identity_kdf(secret, length, LABEL("id/x25519/"), label, label_len, secret_key);
    x25519_base(public_key, secret_key);
}

bool kdf_demo_pq_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                          uint8_t secret_key[KDF_PQ_SK_BYTES], uint8_t public_key[KDF_PQ_PK_BYTES])
{
    /*
     * ek, dk = K._keygen_internal(_kdf(secret, b"id/mlkem-d/" + label), _kdf(secret, b"id/mlkem-z/" + label))
     * return x_sk + bytes(dk), x_pk + bytes(ek)                                              lines 1218-1219
     */
    uint8_t d[MLKEM768_SEED_BYTES], z[MLKEM768_SEED_BYTES];
    kdf_demo_x25519_identity(secret, length, label, label_len, secret_key, public_key);
    demo_identity_kdf(secret, length, LABEL("id/mlkem-d/"), label, label_len, d);
    demo_identity_kdf(secret, length, LABEL("id/mlkem-z/"), label, label_len, z);
    bool ok = mlkem768_keygen(d, z, public_key + X25519_BYTES, secret_key + X25519_BYTES);
    secure_zero(d, sizeof d);
    secure_zero(z, sizeof z);
    return ok;
}
