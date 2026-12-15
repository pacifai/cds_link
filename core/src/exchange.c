/*
 * exchange.c -- see exchange.h.  Exchange.keygen, encaps and decaps of the
 * Python reference, with every random draw taken from the caller's seeds.
 * One exchange serves both links: the edge link's two modes, and the guard's
 * (the quantum-safe exchange with ML-KEM-1024 and the version-10 label).
 */

#include <string.h>

#include "bytes.h"
#include "exchange.h"
#include "kdf.h"
#include "x25519.h"

/*
 * The ML-KEM parameter set of a mode.  The two quantum-safe modes run the same exchange; they
 * differ in the KEM's sizes and functions, and in the label the era secret is hashed with.
 */
static bool is_pq(link_mode_t mode)
{
    return mode == MODE_PQ || mode == MODE_PQ1024;
}

static size_t kem_ek_bytes(link_mode_t mode)
{
    return mode == MODE_PQ1024 ? (size_t)MLKEM1024_EK_BYTES : (size_t)MLKEM768_EK_BYTES;
}

static size_t kem_ct_bytes(link_mode_t mode)
{
    return mode == MODE_PQ1024 ? (size_t)MLKEM1024_CT_BYTES : (size_t)MLKEM768_CT_BYTES;
}

static bool kem_keygen(link_mode_t mode, const uint8_t d[32], const uint8_t z[32], uint8_t *ek, uint8_t *dk)
{
    return mode == MODE_PQ1024 ? mlkem1024_keygen(d, z, ek, dk) : mlkem768_keygen(d, z, ek, dk);
}

static bool kem_encaps(link_mode_t mode, const uint8_t *ek, const uint8_t m[32], uint8_t *ct, uint8_t ss[32])
{
    return mode == MODE_PQ1024 ? mlkem1024_encaps(ek, m, ct, ss) : mlkem768_encaps(ek, m, ct, ss);
}

static bool kem_decaps(link_mode_t mode, const uint8_t *dk, const uint8_t *ct, uint8_t ss[32])
{
    return mode == MODE_PQ1024 ? mlkem1024_decaps(dk, ct, ss) : mlkem768_decaps(dk, ct, ss);
}

/** The era secret under the mode's label: version 10 for the guard's mode, version 9 otherwise. */
static void era_secret(link_mode_t mode, const uint8_t ee[32], const uint8_t es[32], const uint8_t se[32],
                       const uint8_t kem[][32], uint8_t ss[32])
{
    if (mode == MODE_PQ1024) {
        kdf10_era_secret(ee, es, se, kem, ss);
    } else {
        kdf_era_secret(ee, es, se, kem, mode == MODE_PQ ? KDF_ERA_KEM_TERMS : 0, ss);
    }
}

/*
 * Offsets of the ML-KEM parts within a quantum-safe EK and CT:
 *   EK = X25519 public (32) || ephemeral ML-KEM ek || ciphertext to the sender's static key
 *   CT = X25519 public (32) || ciphertext to the ephemeral ek || ciphertext to the receiver's static key
 */
enum { EK_KEM_EK = 32, CT_KEM_EE = 32 };
static size_t ek_kem_se(link_mode_t mode) { return 32 + kem_ek_bytes(mode); }
static size_t ct_kem_es(link_mode_t mode) { return 32 + kem_ct_bytes(mode); }

size_t exchange_ek_bytes(link_mode_t mode)
{
    return is_pq(mode) ? 32 + kem_ek_bytes(mode) + kem_ct_bytes(mode) : (size_t)EX_EK_CLASSICAL_BYTES;
}

size_t exchange_ct_bytes(link_mode_t mode)
{
    return is_pq(mode) ? 32 + 2 * kem_ct_bytes(mode) : (size_t)EX_CT_CLASSICAL_BYTES;
}

/** X25519, rejecting a low-order point (an all-zero result), in constant time. */
static bool dh_or_fail(uint8_t out[32], const uint8_t secret[32], const uint8_t point[32])
{
    x25519(out, secret, point);
    return !ct_equal(out, ZERO32, 32);
}

bool exchange_keygen(link_mode_t mode, const uint8_t seeds[][32], const exchange_identity_t *id,
                     uint8_t *ek, dk_t *dk)
{
    secure_zero(dk, sizeof *dk);
    memcpy(dk->xs, seeds[0], 32);
    x25519_base(ek, dk->xs);
    if (is_pq(mode)) {
        /* The ephemeral ML-KEM key pair, then an encapsulation to the sender's static key: its
         * secret (kem_se) is ours to keep with dk, and only the real sender can recover it. */
        bool ok = kem_keygen(mode, seeds[1], seeds[2], ek + EK_KEM_EK, dk->kem)
               && kem_encaps(mode, id->peer_kem_ek, seeds[3], ek + ek_kem_se(mode), dk->kem_se);
        if (!ok) {
            secure_zero(dk, sizeof *dk);           /* no half-made key pair is left behind */
            return false;
        }
    }
    return true;
}

bool exchange_encaps(link_mode_t mode, const uint8_t *ek, const exchange_identity_t *id,
                     const uint8_t seeds[][32], uint8_t *ct, uint8_t ss[32])
{
    uint8_t fresh[32], ee[32], es[32], se[32], kem[KDF_ERA_KEM_TERMS][32];
    bool    ok;

    memcpy(fresh, seeds[0], 32);
    x25519_base(ct, fresh);                        /* the fresh public key is the first 32 bytes of CT */
    ok = dh_or_fail(ee, fresh, ek);                /* fresh x EK                   */
    ok = dh_or_fail(es, fresh, id->peer_pk) && ok; /* fresh x receiver identity    */
    ok = dh_or_fail(se, id->own_sk, ek) && ok;     /* sender identity x EK         */
    if (ok && is_pq(mode)) {
        ok = kem_encaps(mode, ek + EK_KEM_EK, seeds[1], ct + CT_KEM_EE, kem[0])              /* kem_ee */
          && kem_encaps(mode, id->peer_kem_ek, seeds[2], ct + ct_kem_es(mode), kem[1])       /* kem_es */
          && kem_decaps(mode, id->own_kem_dk, ek + ek_kem_se(mode), kem[2]);                 /* kem_se */
    }
    if (ok) {
        era_secret(mode, ee, es, se, (const uint8_t (*)[32])kem, ss);
    } else {
        secure_zero(ct, exchange_ct_bytes(mode));
        secure_zero(ss, 32);
    }
    secure_zero(fresh, sizeof fresh);
    secure_zero(ee, sizeof ee);
    secure_zero(es, sizeof es);
    secure_zero(se, sizeof se);
    secure_zero(kem, sizeof kem);
    return ok;
}

bool exchange_decaps(link_mode_t mode, const dk_t *dk, const uint8_t *ct, const exchange_identity_t *id,
                     uint8_t ss[32])
{
    uint8_t ee[32], es[32], se[32], kem[KDF_ERA_KEM_TERMS][32];
    bool    ok = dh_or_fail(ee, dk->xs, ct);           /* EK secret x fresh public      */
    ok = dh_or_fail(es, id->own_sk, ct) && ok;         /* own identity x fresh public   */
    ok = dh_or_fail(se, dk->xs, id->peer_pk) && ok;    /* EK secret x sender identity   */
    if (ok && is_pq(mode)) {
        ok = kem_decaps(mode, dk->kem, ct + CT_KEM_EE, kem[0])                               /* kem_ee */
          && kem_decaps(mode, id->own_kem_dk, ct + ct_kem_es(mode), kem[1]);                 /* kem_es */
        memcpy(kem[2], dk->kem_se, 32);                                                      /* kem_se */
    }
    if (ok) {
        era_secret(mode, ee, es, se, (const uint8_t (*)[32])kem, ss);
    } else {
        secure_zero(ss, 32);
    }
    secure_zero(ee, sizeof ee);
    secure_zero(es, sizeof es);
    secure_zero(se, sizeof se);
    secure_zero(kem, sizeof kem);
    return ok;
}
