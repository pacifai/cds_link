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
 *       SHA-256("udp-link/v9 era secret" || ee || es || se [|| kem_ee || kem_es || kem_se]).
 *   - Nonce (12 bytes per packet): 4 zero bytes, then the counter as 8 big-endian bytes.
 *     The counter never repeats within a run, and runs have distinct roots.
 *   - Testing only: the pre-shared key and identity keys from a passphrase,
 *       HKDF(salt = "secure-link/derive", ikm = passphrase, "psk" or "id/x25519/" || role),
 *       and the ML-KEM identity from the seeds "id/mlkem-d/" || role and "id/mlkem-z/" || role.
 */

#include <string.h>

#include "kdf.h"
#include "bytes.h"
#include "hkdf_sha256.h"
#include "mlkem1024.h"
#include "mlkem768.h"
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
                    const uint8_t kem[][KDF_KEY_BYTES], unsigned kem_terms, uint8_t S[KDF_KEY_BYTES])
{
    /* sha256(b"udp-link/v9 era secret" + ee + es + se + kem_ee + kem_es + kem_se) */
    sha256_t h;
    sha256_init(&h);
    sha256_update(&h, LABEL("udp-link/v9 era secret"));
    sha256_update(&h, ee, KDF_KEY_BYTES);
    sha256_update(&h, es, KDF_KEY_BYTES);
    sha256_update(&h, se, KDF_KEY_BYTES);
    for (unsigned i = 0; kem != NULL && i < kem_terms && i < KDF_ERA_KEM_TERMS; i++) {
        sha256_update(&h, kem[i], KDF_KEY_BYTES);
    }
    sha256_final(&h, S);
}

void kdf_pq_static_secret(const uint8_t x25519_static[KDF_KEY_BYTES], const uint8_t pair[KDF_KEY_BYTES],
                          uint8_t out[KDF_KEY_BYTES])
{
    /* HKDF(salt=None, info=b"udp-link/v9 pq static").derive(x25519_static + pair) */
    uint8_t ikm[2 * KDF_KEY_BYTES];
    memcpy(ikm, x25519_static, KDF_KEY_BYTES);
    memcpy(ikm + KDF_KEY_BYTES, pair, KDF_KEY_BYTES);
    hkdf_sha256(NULL, 0, ikm, sizeof ikm, LABEL("udp-link/v9 pq static"), out, KDF_KEY_BYTES);
    secure_zero(ikm, sizeof ikm);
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

void kdf_demo_pair_secret(const uint8_t *secret, size_t length, uint8_t pair[KDF_KEY_BYTES])
{
    demo_kdf(secret, length, LABEL("pair"), pair);
}

bool kdf_demo_x25519_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                              uint8_t secret_key[KDF_KEY_BYTES], uint8_t public_key[KDF_KEY_BYTES])
{
    /* x_sk = _kdf(secret, b"id/x25519/" + label); x_pk = its public key */
    enum { PREFIX_BYTES = 10 };
    uint8_t info[PREFIX_BYTES + KDF_ROLE_BYTES_MAX];
    if (label_len > KDF_ROLE_BYTES_MAX) {
        secure_zero(secret_key, KDF_KEY_BYTES);   /* refused rather than cut short: another label, another key */
        secure_zero(public_key, KDF_KEY_BYTES);
        return false;
    }
    memcpy(info, "id/x25519/", PREFIX_BYTES);
    memcpy(info + PREFIX_BYTES, label, label_len);
    demo_kdf(secret, length, info, PREFIX_BYTES + label_len, secret_key);
    x25519_base(public_key, secret_key);
    return true;
}

bool kdf_demo_mlkem_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                             uint8_t *ek, uint8_t *dk)
{
    /* d = _kdf(secret, b"id/mlkem-d/" + label); z = _kdf(secret, b"id/mlkem-z/" + label); KeyGen_internal(d, z) */
    enum { PREFIX_BYTES = 11 };
    uint8_t info[PREFIX_BYTES + KDF_ROLE_BYTES_MAX], d[KDF_KEY_BYTES], z[KDF_KEY_BYTES];
    if (label_len > KDF_ROLE_BYTES_MAX) {
        secure_zero(ek, MLKEM768_EK_BYTES);
        secure_zero(dk, MLKEM768_DK_BYTES);
        return false;
    }
    memcpy(info + PREFIX_BYTES, label, label_len);
    memcpy(info, "id/mlkem-d/", PREFIX_BYTES);
    demo_kdf(secret, length, info, PREFIX_BYTES + label_len, d);
    memcpy(info, "id/mlkem-z/", PREFIX_BYTES);
    demo_kdf(secret, length, info, PREFIX_BYTES + label_len, z);
    bool ok = mlkem768_keygen(d, z, ek, dk);
    secure_zero(d, sizeof d);
    secure_zero(z, sizeof z);
    return ok;
}

/* ------------------------------------------------------------------------ */
/* Protocol version 10: the guard (SPEC/PROTOCOL-guard.md section 2)        */
/* ------------------------------------------------------------------------ */

void kdf10_psk_from_shares(const uint8_t share_a[KDF_KEY_BYTES], const uint8_t share_b[KDF_KEY_BYTES],
                           uint8_t psk[KDF_KEY_BYTES])
{
    uint8_t ikm[2 * KDF_KEY_BYTES];
    memcpy(ikm, share_a, KDF_KEY_BYTES);
    memcpy(ikm + KDF_KEY_BYTES, share_b, KDF_KEY_BYTES);
    hkdf_sha256(NULL, 0, ikm, sizeof ikm, LABEL("cds-link/v10 psk"), psk, KDF_KEY_BYTES);
    secure_zero(ikm, sizeof ikm);
}

void kdf10_static_secret(const uint8_t x25519_static[KDF_KEY_BYTES], const uint8_t pair[KDF_KEY_BYTES],
                         uint8_t out[KDF_KEY_BYTES])
{
    uint8_t ikm[2 * KDF_KEY_BYTES];
    memcpy(ikm, x25519_static, KDF_KEY_BYTES);
    memcpy(ikm + KDF_KEY_BYTES, pair, KDF_KEY_BYTES);
    hkdf_sha256(NULL, 0, ikm, sizeof ikm, LABEL("cds-link/v10 static"), out, KDF_KEY_BYTES);
    secure_zero(ikm, sizeof ikm);
}

void kdf10_root(const uint8_t psk[KDF_KEY_BYTES], const uint8_t run_id[KDF10_RUN_ID_BYTES],
                const uint8_t static_ss[KDF_KEY_BYTES], kdf10_direction_t direction, uint8_t root[KDF_KEY_BYTES])
{
    uint8_t ikm[2 * KDF_KEY_BYTES];
    memcpy(ikm, psk, KDF_KEY_BYTES);
    memcpy(ikm + KDF_KEY_BYTES, static_ss, KDF_KEY_BYTES);
    if (direction == KDF10_HOST_TO_ACCELERATOR) {
        hkdf_sha256(run_id, KDF10_RUN_ID_BYTES, ikm, sizeof ikm, LABEL("cds-link/v10 root h2a"), root, KDF_KEY_BYTES);
    } else {
        hkdf_sha256(run_id, KDF10_RUN_ID_BYTES, ikm, sizeof ikm, LABEL("cds-link/v10 root a2h"), root, KDF_KEY_BYTES);
    }
    secure_zero(ikm, sizeof ikm);
}

void kdf10_cell_key(const uint8_t root[KDF_KEY_BYTES], const uint8_t S[KDF_KEY_BYTES],
                    uint8_t key[KDF_KEY_BYTES], uint8_t salt[KDF10_CELL_SALT_BYTES])
{
    /* Two one-block derivations under two labels: hkdf_sha256 gives at most 32 bytes a call. */
    hkdf_sha256(S, KDF_KEY_BYTES, root, KDF_KEY_BYTES, LABEL("cds-link/v10 cell key"), key, KDF_KEY_BYTES);
    hkdf_sha256(S, KDF_KEY_BYTES, root, KDF_KEY_BYTES, LABEL("cds-link/v10 cell salt"), salt, KDF10_CELL_SALT_BYTES);
}

void kdf10_era_secret(const uint8_t ee[KDF_KEY_BYTES], const uint8_t es[KDF_KEY_BYTES], const uint8_t se[KDF_KEY_BYTES],
                      const uint8_t kem[][KDF_KEY_BYTES], uint8_t S[KDF_KEY_BYTES])
{
    sha256_t h;
    sha256_init(&h);
    sha256_update(&h, LABEL("cds-link/v10 era secret"));
    sha256_update(&h, ee, KDF_KEY_BYTES);
    sha256_update(&h, es, KDF_KEY_BYTES);
    sha256_update(&h, se, KDF_KEY_BYTES);
    for (unsigned i = 0; i < KDF_ERA_KEM_TERMS; i++) {
        sha256_update(&h, kem[i], KDF_KEY_BYTES);
    }
    sha256_final(&h, S);
}

void kdf10_seal_key(const uint8_t storage_key[KDF_KEY_BYTES], const uint8_t run_id[KDF10_RUN_ID_BYTES],
                    uint8_t key[KDF_KEY_BYTES], uint8_t salt[KDF10_CELL_SALT_BYTES])
{
    hkdf_sha256(run_id, KDF10_RUN_ID_BYTES, storage_key, KDF_KEY_BYTES, LABEL("cds-link/v10 seal key"),
                key, KDF_KEY_BYTES);
    hkdf_sha256(run_id, KDF10_RUN_ID_BYTES, storage_key, KDF_KEY_BYTES, LABEL("cds-link/v10 seal salt"),
                salt, KDF10_CELL_SALT_BYTES);
}

void kdf10_nonce(const uint8_t salt[KDF10_CELL_SALT_BYTES], uint64_t counter, uint8_t nonce[KDF_NONCE_BYTES])
{
    memcpy(nonce, salt, KDF10_CELL_SALT_BYTES);
    store_u64_be(nonce + KDF10_CELL_SALT_BYTES, counter);
}

void kdf10_demo_psk(const uint8_t *secret, size_t length, uint8_t psk[KDF_KEY_BYTES])
{
    demo_kdf(secret, length, LABEL("v10/psk"), psk);
}

void kdf10_demo_pair_secret(const uint8_t *secret, size_t length, uint8_t pair[KDF_KEY_BYTES])
{
    demo_kdf(secret, length, LABEL("v10/pair"), pair);
}

void kdf10_demo_storage_key(const uint8_t *secret, size_t length, uint8_t key[KDF_KEY_BYTES])
{
    demo_kdf(secret, length, LABEL("v10/storage"), key);
}

/** _kdf(secret, prefix || label), where prefix is one of the role prefixes below: false for a label longer than KDF_ROLE_BYTES_MAX. */
static bool demo_kdf_role(const uint8_t *secret, size_t length, const char *prefix, const uint8_t *label,
                          size_t label_len, uint8_t out[KDF_KEY_BYTES])
{
    enum { PREFIX_BYTES_MAX = 20 };
    uint8_t info[PREFIX_BYTES_MAX + KDF_ROLE_BYTES_MAX];
    size_t  prefix_len = strlen(prefix);
    if (prefix_len > PREFIX_BYTES_MAX || label_len > KDF_ROLE_BYTES_MAX) {
        return false;
    }
    memcpy(info, prefix, prefix_len);
    memcpy(info + prefix_len, label, label_len);
    demo_kdf(secret, length, info, prefix_len + label_len, out);
    return true;
}

bool kdf10_demo_x25519_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                                uint8_t secret_key[KDF_KEY_BYTES], uint8_t public_key[KDF_KEY_BYTES])
{
    if (!demo_kdf_role(secret, length, "v10/id/x25519/", label, label_len, secret_key)) {
        secure_zero(secret_key, KDF_KEY_BYTES);
        secure_zero(public_key, KDF_KEY_BYTES);
        return false;
    }
    x25519_base(public_key, secret_key);
    return true;
}

bool kdf10_demo_mlkem_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                               uint8_t *ek, uint8_t *dk)
{
    uint8_t d[KDF_KEY_BYTES], z[KDF_KEY_BYTES];
    bool ok = demo_kdf_role(secret, length, "v10/id/mlkem-d/", label, label_len, d)
           && demo_kdf_role(secret, length, "v10/id/mlkem-z/", label, label_len, z);
    if (ok) {
        ok = mlkem1024_keygen(d, z, ek, dk);     /* zeroes ek and dk itself if it fails */
    } else {
        secure_zero(ek, MLKEM1024_EK_BYTES);
        secure_zero(dk, MLKEM1024_DK_BYTES);
    }
    secure_zero(d, sizeof d);
    secure_zero(z, sizeof z);
    return ok;
}
