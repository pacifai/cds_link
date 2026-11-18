/*
 * kx.c -- see kx.h.  ClassicalExchange and PQHybridExchange from the Python
 * reference, each method named in the comment of the function that mirrors
 * it; the dicts keyed by generation become one fixed table.
 */

#include <string.h>

#include "bytes.h"
#include "kdf.h"
#include "kx.h"
#include "x25519.h"

/* ------------------------------------------------------------------------ */
/* The generation table                                                     */
/* ------------------------------------------------------------------------ */

/** The entry for `gen`, or NULL. */
static kx_gen_t *find_gen(kx_t *kx, uint32_t gen)
{
    for (unsigned i = 0; i < KX_GENS; i++) {
        if (kx->gens[i].used && kx->gens[i].gen == gen) {
            return &kx->gens[i];
        }
    }
    return NULL;
}

static const kx_gen_t *find_gen_const(const kx_t *kx, uint32_t gen)
{
    return find_gen((kx_t *)kx, gen);
}

/** The entry for `gen`, created (evicting the lowest generation if the table is full) if absent. */
static kx_gen_t *get_gen(kx_t *kx, uint32_t gen)
{
    kx_gen_t *g = find_gen(kx, gen);
    if (g != NULL) {
        return g;
    }
    kx_gen_t *lowest = NULL;
    for (unsigned i = 0; i < KX_GENS; i++) {
        if (!kx->gens[i].used) {
            g = &kx->gens[i];
            break;
        }
        if (lowest == NULL || kx->gens[i].gen < lowest->gen) {
            lowest = &kx->gens[i];
        }
    }
    if (g == NULL) {
        kx->evictions++;
        g = lowest;
    }
    secure_zero(g, sizeof *g);
    g->used = true;
    g->gen  = gen;
    return g;
}

/* ------------------------------------------------------------------------ */
/* Set-up                                                                   */
/* ------------------------------------------------------------------------ */

void kx_init(kx_t *kx, kx_mode_t mode, role_t role, const uint8_t *static_sk, const uint8_t *peer_static_pk)
{
    secure_zero(kx, sizeof *kx);
    kx->mode = mode;
    kx->role = role;
    if (mode == KX_PQ) {
        /* PQHybridExchange.__init__: _static_kem_sk = static_sk[32:], _peer_static_kem_pk = peer_static_pk[32:] */
        memcpy(kx->static_dk, static_sk + 32, MLKEM768_DK_BYTES);
        memcpy(kx->peer_static_ek, peer_static_pk + 32, MLKEM768_EK_BYTES);
    }
}

void kx_reset_peer(kx_t *kx)
{
    /* reset_peer: clear peer / peer_adv, kss_mine, kss_peer, _resp, _S; sss_mine = sss_peer = None;
     * _ct_static_mine = None.  own is kept. */
    for (unsigned i = 0; i < KX_GENS; i++) {
        kx_gen_t *g = &kx->gens[i];
        if (!g->used) {
            continue;
        }
        g->have_peer = g->have_kss_mine = g->have_kss_peer = g->have_resp = g->have_S = false;
        secure_zero(g->peer_xpk, sizeof g->peer_xpk);
        secure_zero(g->peer_ek, sizeof g->peer_ek);
        secure_zero(g->kss_mine, sizeof g->kss_mine);
        secure_zero(g->kss_peer, sizeof g->kss_peer);
        secure_zero(g->resp, sizeof g->resp);
        g->resp_len = 0;
        secure_zero(g->S, sizeof g->S);
        if (!g->have_own) {
            g->used = false;           /* nothing of ours here: the slot is free */
        }
    }
    kx->have_sss_mine = kx->have_sss_peer = kx->have_ct_static = false;
    secure_zero(kx->sss_mine, sizeof kx->sss_mine);
    secure_zero(kx->sss_peer, sizeof kx->sss_peer);
    secure_zero(kx->ct_static_mine, sizeof kx->ct_static_mine);
}

/* ------------------------------------------------------------------------ */
/* This side's keys                                                         */
/* ------------------------------------------------------------------------ */

bool kx_keygen(kx_mode_t mode, const uint8_t seeds[][32], kx_own_t *out)
{
    /* advert(): xs, xp = x25519_keypair(); pq: kp, ks = kem().keygen() (d, then z) */
    secure_zero(out, sizeof *out);
    memcpy(out->xs, seeds[0], 32);
    x25519_base(out->xp, out->xs);
    if (mode == KX_PQ) {
        return mlkem768_keygen(seeds[1], seeds[2], out->ek, out->dk);
    }
    return true;
}

bool kx_install_own(kx_t *kx, uint32_t gen, const kx_own_t *own)
{
    kx_gen_t *g = get_gen(kx, gen);
    if (g->have_own) {
        return false;                  /* "if gen not in self.own": already have keys */
    }
    g->own      = *own;
    g->have_own = true;
    return true;
}

bool kx_has_own(const kx_t *kx, uint32_t gen)
{
    const kx_gen_t *g = find_gen_const(kx, gen);
    return g != NULL && g->have_own;
}

size_t kx_advert(const kx_t *kx, uint32_t gen, uint8_t out[KX_ADVERT_PQ_BYTES])
{
    const kx_gen_t *g = find_gen_const(kx, gen);
    if (g == NULL || !g->have_own) {
        return 0;
    }
    memcpy(out, g->own.xp, 32);
    if (kx->mode == KX_CLASSICAL) {
        return KX_ADVERT_CLASSICAL_BYTES;             /* own[gen][1] */
    }
    memcpy(out + 32, g->own.ek, MLKEM768_EK_BYTES);   /* o[1] + o[3] */
    return KX_ADVERT_PQ_BYTES;
}

/* ------------------------------------------------------------------------ */
/* The peer's keys                                                          */
/* ------------------------------------------------------------------------ */

bool kx_on_peer_advert(kx_t *kx, uint32_t gen, const uint8_t *data, size_t length, bool peer_has_statics,
                       const uint8_t m_eph[32], const uint8_t m_static[32],
                       uint8_t resp[KX_RESP_MAX_BYTES], size_t *resp_len)
{
    if (kx->mode == KX_CLASSICAL) {
        /* ClassicalExchange.on_peer_advert: len 32; peer.setdefault(gen, data); no response */
        if (length != KX_ADVERT_CLASSICAL_BYTES) {
            return false;
        }
        kx_gen_t *g = get_gen(kx, gen);
        if (!g->have_peer) {
            memcpy(g->peer_xpk, data, 32);
            g->have_peer = true;
        }
        return false;
    }

    /* PQHybridExchange.on_peer_advert */
    if (length != KX_ADVERT_PQ_BYTES) {
        return false;
    }
    kx_gen_t *g = get_gen(kx, gen);
    if (g->have_resp) {                                /* idempotent: resend the same response */
        memcpy(resp, g->resp, g->resp_len);
        *resp_len = g->resp_len;
        return true;
    }
    uint8_t ct[MLKEM768_CT_BYTES];
    if (!mlkem768_encaps(data + 32, m_eph, ct, g->kss_mine)) {
        return false;                                  /* the ek failed its check; the Python would raise */
    }
    memcpy(g->peer_xpk, data, 32);
    memcpy(g->peer_ek, data + 32, MLKEM768_EK_BYTES);
    g->have_peer     = true;
    g->have_kss_mine = true;
    if (!kx->have_ct_static) {                         /* once per peer session */
        if (!mlkem768_encaps(kx->peer_static_ek, m_static, kx->ct_static_mine, kx->sss_mine)) {
            return false;
        }
        kx->have_ct_static = kx->have_sss_mine = true;
    }

    /* core = flag || ct || (ct_static if flag); resp = core[0] || bind(advert, core) || core[1:] */
    bool    include_static = !peer_has_statics;
    uint8_t core[1 + 2 * MLKEM768_CT_BYTES];
    size_t  core_len = 1 + MLKEM768_CT_BYTES;
    core[0] = include_static ? 1 : 0;
    memcpy(core + 1, ct, MLKEM768_CT_BYTES);
    if (include_static) {
        memcpy(core + 1 + MLKEM768_CT_BYTES, kx->ct_static_mine, MLKEM768_CT_BYTES);
        core_len += MLKEM768_CT_BYTES;
    }
    g->resp[0] = core[0];
    kdf_response_bind(data, length, core, core_len, g->resp + 1);
    memcpy(g->resp + 1 + KX_BIND_BYTES, core + 1, core_len - 1);
    g->resp_len  = (uint16_t)(core_len + KX_BIND_BYTES);
    g->have_resp = true;

    memcpy(resp, g->resp, g->resp_len);
    *resp_len = g->resp_len;
    secure_zero(ct, sizeof ct);
    return true;
}

kx_resp_result_t kx_on_peer_resp(kx_t *kx, uint32_t gen, const uint8_t *data, size_t length)
{
    if (kx->mode == KX_CLASSICAL) {
        return KX_RESP_IGNORED;                        /* on_peer_resp: pass */
    }
    /* PQHybridExchange.on_peer_resp */
    kx_gen_t *g = find_gen(kx, gen);
    if (g == NULL || !g->have_own || length < KX_RESP_MIN_BYTES) {
        return KX_RESP_IGNORED;                        /* None */
    }

    /* The fingerprint is over OUR advert and the response without its bind bytes. */
    uint8_t advert[KX_ADVERT_PQ_BYTES], core[KX_RESP_MAX_BYTES], bind[KX_BIND_BYTES];
    size_t  core_len = length - KX_BIND_BYTES;
    if (core_len > sizeof core) {
        core_len = sizeof core;                        /* longer than any genuine response: bind cannot match */
    }
    kx_advert(kx, gen, advert);
    core[0] = data[0];
    memcpy(core + 1, data + 1 + KX_BIND_BYTES, core_len - 1);
    kdf_response_bind(advert, KX_ADVERT_PQ_BYTES, core, core_len, bind);
    if (!ct_equal(bind, data + 1, KX_BIND_BYTES)) {
        kx->stale_resps++;
        return KX_RESP_STALE;                          /* False */
    }

    if (!g->have_kss_peer) {
        mlkem768_decaps(g->own.dk, data + 1 + KX_BIND_BYTES, g->kss_peer);
        g->have_kss_peer = true;
    }
    if (data[0] == 1 && !kx->have_sss_peer && length >= KX_RESP_MAX_BYTES) {
        mlkem768_decaps(kx->static_dk, data + 1 + KX_BIND_BYTES + MLKEM768_CT_BYTES, kx->sss_peer);
        kx->have_sss_peer = true;
    }
    return KX_RESP_ACCEPTED;                           /* True */
}

/* ------------------------------------------------------------------------ */
/* Secrets                                                                  */
/* ------------------------------------------------------------------------ */

bool kx_established(const kx_t *kx, uint32_t gen)
{
    const kx_gen_t *g = find_gen_const(kx, gen);
    if (g == NULL || !g->have_own || !g->have_peer) {
        return false;
    }
    if (kx->mode == KX_CLASSICAL) {
        return true;                                   /* gen in own and gen in peer */
    }
    return g->have_kss_mine && g->have_kss_peer && kx->have_sss_mine && kx->have_sss_peer;
}

bool kx_secret(kx_t *kx, uint32_t gen, uint8_t S[32])
{
    if (!kx_established(kx, gen)) {
        return false;
    }
    kx_gen_t *g = find_gen(kx, gen);
    if (!g->have_S) {
        uint8_t dh[32];
        x25519(dh, g->own.xs, g->peer_xpk);
        if (kx->mode == KX_CLASSICAL) {
            memcpy(g->S, dh, 32);                      /* ClassicalExchange.secret: the raw X25519 result */
        } else {
            /* PQHybridExchange.secret: canonical order (by enclave, by external) */
            const uint8_t *by_e, *by_x, *s_e, *s_x;
            if (kx->role == ROLE_ENCLAVE) {
                by_e = g->kss_mine; by_x = g->kss_peer; s_e = kx->sss_mine; s_x = kx->sss_peer;
            } else {
                by_e = g->kss_peer; by_x = g->kss_mine; s_e = kx->sss_peer; s_x = kx->sss_mine;
            }
            kdf_pq_gen_secret(dh, by_e, by_x, s_e, s_x, g->S);
        }
        g->have_S = true;
        secure_zero(dh, sizeof dh);
    }
    memcpy(S, g->S, 32);
    return true;
}

bool kx_beacon_secret(const kx_t *kx, uint8_t out[32])
{
    if (kx->mode == KX_CLASSICAL || !kx->have_sss_mine || !kx->have_sss_peer) {
        return false;                                  /* beacon_secret(): None */
    }
    if (kx->role == ROLE_ENCLAVE) {
        kdf_pq_beacon_secret(kx->sss_mine, kx->sss_peer, out);
    } else {
        kdf_pq_beacon_secret(kx->sss_peer, kx->sss_mine, out);
    }
    return true;
}

void kx_prune(kx_t *kx, int64_t floor)
{
    for (unsigned i = 0; i < KX_GENS; i++) {
        if (kx->gens[i].used && (int64_t)kx->gens[i].gen < floor) {
            secure_zero(&kx->gens[i], sizeof kx->gens[i]);
        }
    }
}

bool kx_needs_resp(const kx_t *kx)
{
    return kx->mode == KX_PQ;
}
