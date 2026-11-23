/*
 * era.c -- see era.h.  Peer._era_start and the key-object half of
 * Peer._key_frame from the Python reference, with fixed tables in place of
 * its dicts.
 */

#include <string.h>

#include "bytes.h"
#include "era.h"
#include "kdf.h"
#include "keyframe.h"

static unsigned frags_for(size_t object_bytes, uint16_t fps)
{
    return (unsigned)((object_bytes + fps - 1) / fps);
}

unsigned era_carousel_fragments(const channel_t *channel, link_mode_t mode)
{
    uint16_t fps = channel->frag_per_symbol;
    return frags_for(exchange_ek_bytes(mode), fps) + 2 * frags_for(8 + exchange_ct_bytes(mode), fps);
}

bool era_channel_at_rate(const channel_t *preset, long pps, channel_t *out)
{
    *out = *preset;
    uint64_t preset_pps = 1000000u / preset->interval_us;
    uint64_t blocks     = ((uint64_t)preset->era_blocks * (uint64_t)pps + preset_pps / 2) / preset_pps;
    /* Two carousel passes per era in either mode (3.1): the floor does not depend on the mode in use. */
    const link_mode_t modes[2] = {MODE_CLASSICAL, MODE_PQ};
    for (int i = 0; i < 2; i++) {
        uint64_t rows  = channel_key_rows(preset, modes[i]);
        uint64_t floor = (2u * era_carousel_fragments(preset, modes[i]) + rows - 1) / rows;
        if (blocks < floor) {
            blocks = floor;
        }
    }
    if (blocks > UINT16_MAX) {
        return false;
    }
    out->era_blocks = (uint16_t)blocks;
    return true;
}

void engine_init(engine_t *e, link_mode_t mode, const channel_t *send, const run_keys_t *keys,
                 const exchange_identity_t *ident)
{
    secure_zero(e, sizeof *e);
    e->mode  = mode;
    e->send  = send;
    e->keys  = *keys;
    e->ident = *ident;
}

void engine_retire(engine_t *e, uint64_t era)
{
    for (unsigned i = 0; i < KEEP_DK + 1; i++) {
        if (e->dks[i].used && e->dks[i].j + (KEEP_DK - 1) < era) {
            secure_zero(&e->dks[i], sizeof e->dks[i]);
        }
    }
}

void engine_wipe(engine_t *e)
{
    secure_zero(e, sizeof *e);
}

bool engine_prepare(engine_t *e, uint64_t era, const uint8_t keygen_seeds[][32], const uint8_t encaps_seeds[][32],
                    era_snapshot_t *out)
{
    uint8_t ek[EK_PQ_BYTES], ct_cur[CT_OBJ_PQ_BYTES];
    size_t  ct_cur_len = 0;
    bool    ok;

    secure_zero(out, sizeof *out);
    out->era = era;

    /* 1. A fresh key pair for the channel we receive; keep the last KEEP_DK (and the one prepared ahead). */
    e->era = era;
    unsigned slot = (unsigned)(era % (KEEP_DK + 1));
    secure_zero(&e->dks[slot], sizeof e->dks[slot]);
    ok = exchange_keygen(e->mode, keygen_seeds, &e->ident, ek, &e->dks[slot].dk);
    if (!ok) {
        return false;
    }
    e->dks[slot].used = true;
    e->dks[slot].j    = era;

    /* 2, 3. This era's data key and CT(era) were prepared one era ago, if a peer key was known then. */
    if (e->have_next && e->next_era == era) {
        memcpy(out->data_key, e->next_key, 32);
        memcpy(ct_cur, e->ct_next, e->ct_next_len);
        ct_cur_len = e->ct_next_len;
    } else {
        memcpy(out->data_key, e->keys.K0, 32);
    }
    secure_zero(e->next_key, sizeof e->next_key);
    secure_zero(e->ct_next, sizeof e->ct_next);
    e->have_next = false;

    /* The next era: encapsulate to the peer's newest key, if we hold one that is still current. */
    if (e->peer_ek.valid && era > e->peer_ek.heard_era + (KEEP_DK - 1)) {
        secure_zero(&e->peer_ek, sizeof e->peer_ek);   /* not heard for KEEP_DK - 1 eras: likely wiped */
        e->stats.stale_peer_eks++;
    }
    if (e->peer_ek.valid) {
        uint8_t ct[CT_PQ_BYTES], ss[32];
        if (exchange_encaps(e->mode, e->peer_ek.ek, &e->ident, encaps_seeds, ct, ss)) {
            kdf_packet_key(e->keys.root, ss, e->next_key);
            store_u64_be(e->ct_next, e->peer_ek.j);
            memcpy(e->ct_next + 8, ct, exchange_ct_bytes(e->mode));
            e->ct_next_len = 8 + exchange_ct_bytes(e->mode);
            e->next_era    = era + 1;
            e->have_next   = true;
            e->stats.eras_keyed++;
        }
        secure_zero(ct, sizeof ct);
        secure_zero(ss, sizeof ss);
    }
    memcpy(out->next_key, e->have_next ? e->next_key : e->keys.K0, 32);

    /* 4. The carousel: EK(era), CT(era), CT(era + 1). */
    uint16_t fps = e->send->frag_per_symbol;
    unsigned n = kf_fragment(K_EK, era, ek, exchange_ek_bytes(e->mode), fps, out->frags, out->frag_len,
                             CAROUSEL_FRAGS_MAX);
    if (ct_cur_len > 0) {
        n += kf_fragment(K_CT, era, ct_cur, ct_cur_len, fps, out->frags + n, out->frag_len + n,
                         CAROUSEL_FRAGS_MAX - n);
    }
    if (e->have_next) {
        n += kf_fragment(K_CT, era + 1, e->ct_next, e->ct_next_len, fps, out->frags + n, out->frag_len + n,
                         CAROUSEL_FRAGS_MAX - n);
    }
    out->frag_count = n;
    e->stats.eras++;

    secure_zero(ek, sizeof ek);
    secure_zero(ct_cur, sizeof ct_cur);
    return n > 0;
}

void engine_on_peer_ek(engine_t *e, const uint8_t run_id[RUN_ID_BYTES], uint64_t j, const uint8_t *ek, size_t length)
{
    if (length != exchange_ek_bytes(e->mode)) {
        return;
    }
    e->stats.peer_eks++;
    bool other_run = e->peer_ek.valid && memcmp(run_id, e->peer_ek.run_id, RUN_ID_BYTES) != 0;
    if (!e->peer_ek.valid || other_run || j > e->peer_ek.j) {
        e->peer_ek.valid = true;
        e->peer_ek.j     = j;
        memcpy(e->peer_ek.run_id, run_id, RUN_ID_BYTES);
        memcpy(e->peer_ek.ek, ek, length);
        e->peer_ek.heard_era = e->era;
    } else if (j == e->peer_ek.j) {
        e->peer_ek.heard_era = e->era;                /* a repeat: the peer still holds that key */
    }
}

void engine_forget_peer_ek(engine_t *e)
{
    secure_zero(&e->peer_ek, sizeof e->peer_ek);
}

bool engine_on_peer_ct(engine_t *e, const uint8_t *obj, size_t length, const uint8_t peer_root[32], uint8_t key[32])
{
    if (length != 8 + exchange_ct_bytes(e->mode)) {
        return false;
    }
    e->stats.peer_cts++;
    uint64_t j = load_u64_be(obj);
    const dk_t *dk = NULL;
    for (unsigned i = 0; i < KEEP_DK + 1; i++) {
        if (e->dks[i].used && e->dks[i].j == j) {
            dk = &e->dks[i].dk;
        }
    }
    if (dk == NULL) {
        e->stats.cts_unknown_key++;
        return false;
    }
    uint8_t ss[32];
    bool ok = exchange_decaps(e->mode, dk, obj + 8, &e->ident, ss);
    if (ok) {
        kdf_packet_key(peer_root, ss, key);
    } else {
        e->stats.cts_rejected++;
    }
    secure_zero(ss, sizeof ss);
    return ok;
}
