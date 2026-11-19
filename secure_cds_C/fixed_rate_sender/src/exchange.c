/*
 * exchange.c -- see exchange.h.  Exchange.keygen, encaps and decaps of the
 * Python reference, with every random draw taken from the caller's seeds.
 */

#include <string.h>

#include "bytes.h"
#include "exchange.h"
#include "kdf.h"
#include "x25519.h"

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

bool exchange_keygen(link_mode_t mode, const uint8_t seeds[][32], uint8_t ek[EK_PQ_BYTES], dk_t *dk)
{
    secure_zero(dk, sizeof *dk);
    memcpy(dk->xs, seeds[0], 32);
    x25519_base(ek, dk->xs);
    if (mode == MODE_PQ && !mlkem768_keygen(seeds[1], seeds[2], ek + 32, dk->kem)) {
        secure_zero(dk, sizeof *dk);               /* no half-made key pair is left behind */
        return false;
    }
    return true;
}

bool exchange_encaps(link_mode_t mode, const uint8_t *ek, const uint8_t own_sk[32], const uint8_t peer_pk[32],
                     const uint8_t seeds[][32], uint8_t ct[CT_PQ_BYTES], uint8_t ss[32])
{
    uint8_t fresh[32], ee[32], es[32], se[32], kem_ss[32];
    bool    ok;

    memcpy(fresh, seeds[0], 32);
    x25519_base(ct, fresh);                        /* the fresh public key is the first 32 bytes of CT */
    ok = dh_or_fail(ee, fresh, ek);                /* fresh x EK                   */
    ok = dh_or_fail(es, fresh, peer_pk) && ok;     /* fresh x receiver identity    */
    ok = dh_or_fail(se, own_sk, ek) && ok;         /* sender identity x EK         */
    if (ok && mode == MODE_PQ) {
        ok = mlkem768_encaps(ek + 32, seeds[1], ct + 32, kem_ss);
    }
    if (ok) {
        kdf_era_secret(ee, es, se, mode == MODE_PQ ? kem_ss : NULL, ss);
    } else {
        secure_zero(ct, CT_PQ_BYTES);
        secure_zero(ss, 32);
    }
    secure_zero(fresh, sizeof fresh);
    secure_zero(ee, sizeof ee);
    secure_zero(es, sizeof es);
    secure_zero(se, sizeof se);
    secure_zero(kem_ss, sizeof kem_ss);
    return ok;
}

bool exchange_decaps(link_mode_t mode, const dk_t *dk, const uint8_t *ct, const uint8_t own_sk[32],
                     const uint8_t peer_pk[32], uint8_t ss[32])
{
    uint8_t ee[32], es[32], se[32], kem_ss[32];
    bool    ok = dh_or_fail(ee, dk->xs, ct);       /* EK secret x fresh public      */
    ok = dh_or_fail(es, own_sk, ct) && ok;         /* own identity x fresh public   */
    ok = dh_or_fail(se, dk->xs, peer_pk) && ok;    /* EK secret x sender identity   */
    if (ok && mode == MODE_PQ) {
        ok = mlkem768_decaps(dk->kem, ct + 32, kem_ss);
    }
    if (ok) {
        kdf_era_secret(ee, es, se, mode == MODE_PQ ? kem_ss : NULL, ss);
    } else {
        secure_zero(ss, 32);
    }
    secure_zero(ee, sizeof ee);
    secure_zero(es, sizeof es);
    secure_zero(se, sizeof se);
    secure_zero(kem_ss, sizeof kem_ss);
    return ok;
}
