/*
 * exchange.c -- see exchange.h.  Exchange.keygen, encaps and decaps of the
 * Python reference, with every random draw taken from the caller's seeds.
 */

#include <string.h>

#include "bytes.h"
#include "exchange.h"
#include "kdf.h"
#include "x25519.h"

/* Offsets of the ML-KEM parts within the pq EK and CT. */
enum {
    EK_KEM_EK = 32,                                  /* the ephemeral ML-KEM ek                     */
    EK_KEM_SE = 32 + MLKEM768_EK_BYTES,              /* the ciphertext to the sender's static key   */
    CT_KEM_EE = 32,                                  /* the ciphertext to the ephemeral ek          */
    CT_KEM_ES = 32 + MLKEM768_CT_BYTES               /* the ciphertext to the receiver's static key */
};
_Static_assert(EK_KEM_SE + MLKEM768_CT_BYTES == EK_PQ_BYTES && CT_KEM_ES + MLKEM768_CT_BYTES == CT_PQ_BYTES,
               "the pq EK and CT layouts");

size_t exchange_ek_bytes(link_mode_t mode)
{
    return mode == MODE_PQ ? EK_PQ_BYTES : EK_CLASSICAL_BYTES;
}

size_t exchange_ct_bytes(link_mode_t mode)
{
    return mode == MODE_PQ ? CT_PQ_BYTES : CT_CLASSICAL_BYTES;
}

/** X25519, rejecting a low-order point (an all-zero result), in constant time. */
static bool dh_or_fail(uint8_t out[32], const uint8_t secret[32], const uint8_t point[32])
{
    x25519(out, secret, point);
    return !ct_equal(out, ZERO32, 32);
}

bool exchange_keygen(link_mode_t mode, const uint8_t seeds[][32], const exchange_identity_t *id,
                     uint8_t ek[EK_PQ_BYTES], dk_t *dk)
{
    secure_zero(dk, sizeof *dk);
    memcpy(dk->xs, seeds[0], 32);
    x25519_base(ek, dk->xs);
    if (mode == MODE_PQ) {
        /* The ephemeral ML-KEM key pair, then an encapsulation to the sender's static key: its
         * secret (kem_se) is ours to keep with dk, and only the real sender can recover it. */
        bool ok = mlkem768_keygen(seeds[1], seeds[2], ek + EK_KEM_EK, dk->kem)
               && mlkem768_encaps(id->peer_kem_ek, seeds[3], ek + EK_KEM_SE, dk->kem_se);
        if (!ok) {
            secure_zero(dk, sizeof *dk);           /* no half-made key pair is left behind */
            return false;
        }
    }
    return true;
}

bool exchange_encaps(link_mode_t mode, const uint8_t *ek, const exchange_identity_t *id,
                     const uint8_t seeds[][32], uint8_t ct[CT_PQ_BYTES], uint8_t ss[32])
{
    uint8_t fresh[32], ee[32], es[32], se[32], kem[KDF_ERA_KEM_TERMS][32];
    bool    ok;

    memcpy(fresh, seeds[0], 32);
    x25519_base(ct, fresh);                        /* the fresh public key is the first 32 bytes of CT */
    ok = dh_or_fail(ee, fresh, ek);                /* fresh x EK                   */
    ok = dh_or_fail(es, fresh, id->peer_pk) && ok; /* fresh x receiver identity    */
    ok = dh_or_fail(se, id->own_sk, ek) && ok;     /* sender identity x EK         */
    if (ok && mode == MODE_PQ) {
        ok = mlkem768_encaps(ek + EK_KEM_EK, seeds[1], ct + CT_KEM_EE, kem[0])          /* kem_ee */
          && mlkem768_encaps(id->peer_kem_ek, seeds[2], ct + CT_KEM_ES, kem[1])         /* kem_es */
          && mlkem768_decaps(id->own_kem_dk, ek + EK_KEM_SE, kem[2]);                   /* kem_se */
    }
    if (ok) {
        kdf_era_secret(ee, es, se, (const uint8_t (*)[32])kem, mode == MODE_PQ ? KDF_ERA_KEM_TERMS : 0, ss);
    } else {
        secure_zero(ct, CT_PQ_BYTES);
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
    if (ok && mode == MODE_PQ) {
        ok = mlkem768_decaps(dk->kem, ct + CT_KEM_EE, kem[0])                           /* kem_ee */
          && mlkem768_decaps(id->own_kem_dk, ct + CT_KEM_ES, kem[1]);                   /* kem_es */
        memcpy(kem[2], dk->kem_se, 32);                                                 /* kem_se */
    }
    if (ok) {
        kdf_era_secret(ee, es, se, (const uint8_t (*)[32])kem, mode == MODE_PQ ? KDF_ERA_KEM_TERMS : 0, ss);
    } else {
        secure_zero(ss, 32);
    }
    secure_zero(ee, sizeof ee);
    secure_zero(es, sizeof es);
    secure_zero(se, sizeof se);
    secure_zero(kem, sizeof kem);
    return ok;
}
