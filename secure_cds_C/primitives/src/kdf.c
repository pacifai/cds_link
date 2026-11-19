/*
 * kdf.c -- the protocol's named key derivations and nonce.
 *
 * See kdf.h.  Each function is one line of secure_link.py made explicit; the
 * label strings follow the Python byte for byte, which is what makes the two
 * implementations interoperate.
 *
 *   - Root (one per sender run):
 *       HKDF(salt = run id, ikm = pre-shared key || static secret, "udp-link/v9 root").
 *   - Packet key:
 *       HKDF(salt = era secret, ikm = root, "udp-link/v9 packet key"); K0 uses an all-zero secret.
 *   - Era secret:
 *       SHA-256("udp-link/v9 era secret" || X25519 result [|| ML-KEM secret]).
 *   - Nonce (12 bytes per packet): 4 zero bytes, then the counter as 8 big-endian bytes.
 *     The counter never repeats within a run, and runs have distinct roots.
 *   - Testing only: the pre-shared key and identity keys from a passphrase,
 *       HKDF(salt = "secure-link/derive", ikm = passphrase, "psk" or "id/x25519/" || role).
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
/* Run and era keys                                                         */
/* ------------------------------------------------------------------------ */

void kdf_root(const uint8_t psk[KDF_KEY_BYTES], const uint8_t run_id[KDF_RUN_ID_BYTES],
              const uint8_t static_ss[KDF_KEY_BYTES], uint8_t root[KDF_KEY_BYTES])
{
    /* HKDF(salt=run_id, info=b"udp-link/v9 root").derive(psk + static_ss) */
    uint8_t ikm[2 * KDF_KEY_BYTES];
    memcpy(ikm, psk, KDF_KEY_BYTES);
    memcpy(ikm + KDF_KEY_BYTES, static_ss, KDF_KEY_BYTES);
    hkdf_sha256(run_id, KDF_RUN_ID_BYTES, ikm, sizeof ikm, LABEL("udp-link/v9 root"), root, KDF_KEY_BYTES);
    secure_zero(ikm, sizeof ikm);
}

void kdf_packet_key(const uint8_t root[KDF_KEY_BYTES], const uint8_t S[KDF_KEY_BYTES], uint8_t key[KDF_KEY_BYTES])
{
    /* HKDF(salt=S, info=b"udp-link/v9 packet key").derive(root) */
    hkdf_sha256(S, KDF_KEY_BYTES, root, KDF_KEY_BYTES, LABEL("udp-link/v9 packet key"), key, KDF_KEY_BYTES);
}

void kdf_era_secret(const uint8_t ee[KDF_KEY_BYTES], const uint8_t es[KDF_KEY_BYTES], const uint8_t se[KDF_KEY_BYTES],
                    const uint8_t *kem_ss, uint8_t S[KDF_KEY_BYTES])
{
    /* sha256(b"udp-link/v9 era secret" + ee + es + se + kem_ss) */
    sha256_t h;
    sha256_init(&h);
    sha256_update(&h, LABEL("udp-link/v9 era secret"));
    sha256_update(&h, ee, KDF_KEY_BYTES);
    sha256_update(&h, es, KDF_KEY_BYTES);
    sha256_update(&h, se, KDF_KEY_BYTES);
    if (kem_ss != NULL) {
        sha256_update(&h, kem_ss, KDF_KEY_BYTES);
    }
    sha256_final(&h, S);
}

void kdf_psk_from_shares(const uint8_t share_a[KDF_KEY_BYTES], const uint8_t share_b[KDF_KEY_BYTES],
                         uint8_t psk[KDF_KEY_BYTES])
{
    /* HKDF(salt=None, info=b"udp-link/v9 psk").derive(share_a + share_b) */
    uint8_t ikm[2 * KDF_KEY_BYTES];
    memcpy(ikm, share_a, KDF_KEY_BYTES);
    memcpy(ikm + KDF_KEY_BYTES, share_b, KDF_KEY_BYTES);
    hkdf_sha256(NULL, 0, ikm, sizeof ikm, LABEL("udp-link/v9 psk"), psk, KDF_KEY_BYTES);
    secure_zero(ikm, sizeof ikm);
}

void nonce_from_counter(uint64_t counter, uint8_t nonce[KDF_NONCE_BYTES])
{
    /* NONCE_PREFIX (4 zero bytes) + counter.to_bytes(8, "big") */
    memset(nonce, 0, 4);
    store_u64_be(nonce + 4, counter);
}

/* ------------------------------------------------------------------------ */
/* Deterministic keys from a passphrase (testing only)                      */
/* ------------------------------------------------------------------------ */

/** _kdf: HKDF(salt=b"secure-link/derive", info=info).derive(secret). */
static void demo_kdf(const uint8_t *secret, size_t length, const uint8_t *info, size_t info_len,
                     uint8_t out[KDF_KEY_BYTES])
{
    hkdf_sha256(LABEL("secure-link/derive"), secret, length, info, info_len, out, KDF_KEY_BYTES);
}

void kdf_demo_psk(const uint8_t *secret, size_t length, uint8_t psk[KDF_KEY_BYTES])
{
    demo_kdf(secret, length, LABEL("psk"), psk);
}

void kdf_demo_x25519_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                              uint8_t secret_key[KDF_KEY_BYTES], uint8_t public_key[KDF_KEY_BYTES])
{
    /* x_sk = _kdf(secret, b"id/x25519/" + label); x_pk = its public key */
    enum { PREFIX_BYTES = 10, LABEL_BYTES_MAX = 32 };
    uint8_t info[PREFIX_BYTES + LABEL_BYTES_MAX];
    if (label_len > LABEL_BYTES_MAX) {
        label_len = LABEL_BYTES_MAX;     /* roles are "enclave" and "external"; anything longer is a caller error */
    }
    memcpy(info, "id/x25519/", PREFIX_BYTES);
    memcpy(info + PREFIX_BYTES, label, label_len);
    demo_kdf(secret, length, info, PREFIX_BYTES + label_len, secret_key);
    x25519_base(public_key, secret_key);
}
