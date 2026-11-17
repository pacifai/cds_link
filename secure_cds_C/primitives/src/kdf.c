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
 *   - Generation mask (4 bytes per packet, XORed over the packet header's
 *     generation number to hide it):
 *       first 4 bytes of HKDF(salt = packet counter as 8 big-endian bytes,
 *                             secret = session root, "udp-link/v6 gen mask").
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
 *            "psk" or "id/x25519/" || role).
 */

#include <string.h>

#include "kdf.h"
#include "bytes.h"
#include "hkdf_sha256.h"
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

uint32_t kdf_gen_mask(const uint8_t root[KDF_KEY_BYTES], uint64_t counter)
{
    /* HKDF(length=4, salt=counter.to_bytes(8, "big"), info="udp-link/v6 gen mask").derive(session_root)   line 440 */
    uint8_t salt[8], mask[4];
    store_u64_be(salt, counter);
    hkdf_sha256(salt, sizeof salt, root, KDF_KEY_BYTES,
                LABEL("udp-link/v6 gen mask"), mask, sizeof mask);
    return load_u32_be(mask);   /* int.from_bytes(..., "big"), line 445 */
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

void kdf_demo_x25519_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                              uint8_t secret_key[KDF_KEY_BYTES], uint8_t public_key[KDF_KEY_BYTES])
{
    /* x_sk = _kdf(secret, b"id/x25519/" + label); x_pk = its public key   lines 1206-1209 */
    enum { PREFIX_BYTES = 10, LABEL_BYTES_MAX = 32 };
    uint8_t info[PREFIX_BYTES + LABEL_BYTES_MAX];
    if (label_len > LABEL_BYTES_MAX) {
        label_len = LABEL_BYTES_MAX;   /* roles are "enclave" and "external"; anything longer is a caller error */
    }
    memcpy(info, "id/x25519/", PREFIX_BYTES);
    memcpy(info + PREFIX_BYTES, label, label_len);
    demo_kdf(secret, length, info, PREFIX_BYTES + label_len, secret_key);
    x25519_base(public_key, secret_key);
}
