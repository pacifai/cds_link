/*
 * schedule.c -- see schedule.h.  Peer._era_start and the key-object half of
 * Peer._key_frame from the Python reference, with fixed tables in place of
 * its dicts, and without anything that depends on how a link carries its
 * key objects or derives its keys.
 */

#include <string.h>

#include "bytes.h"
#include "schedule.h"

void schedule_init(schedule_t *s, link_mode_t mode, const exchange_identity_t *ident)
{
    secure_zero(s, sizeof *s);
    s->mode  = mode;
    s->ident = *ident;
}

void schedule_retire(schedule_t *s, uint64_t era)
{
    for (unsigned i = 0; i < KEEP_DK + 1; i++) {
        if (s->dks[i].used && s->dks[i].j + (KEEP_DK - 1) < era) {
            secure_zero(&s->dks[i], sizeof s->dks[i]);
        }
    }
}

void schedule_wipe(schedule_t *s)
{
    secure_zero(s, sizeof *s);
}

void schedule_set_clock(schedule_t *s, uint64_t era)
{
    if (era > s->clock) {
        s->clock = era;
    }
}

/** @return this end's era now: the newest era prepared, or the clock if that is later */
static uint64_t schedule_now(const schedule_t *s)
{
    return s->clock > s->era ? s->clock : s->era;
}

bool schedule_prepare(schedule_t *s, uint64_t era, const uint8_t keygen_seeds[][32],
                      const uint8_t encaps_seeds[][32], schedule_step_t *out)
{
    secure_zero(out, sizeof *out);
    out->era = era;

    /* 1. A fresh key pair for the direction we receive; keep the last KEEP_DK (and the one prepared ahead). */
    s->era = era;
    unsigned slot = (unsigned)(era % (KEEP_DK + 1));
    secure_zero(&s->dks[slot], sizeof s->dks[slot]);
    if (!exchange_keygen(s->mode, keygen_seeds, &s->ident, out->ek, &s->dks[slot].dk)) {
        return false;
    }
    out->ek_len       = exchange_ek_bytes(s->mode);
    s->dks[slot].used = true;
    s->dks[slot].j    = era;

    /* This era's own key was replied for one era ago, if a peer key was known then: hand back its CT. */
    if (s->have_next && s->next_era == era) {
        memcpy(out->ct_cur, s->ct_next, s->ct_next_len);
        out->ct_cur_len = s->ct_next_len;
    }
    secure_zero(s->next_ss, sizeof s->next_ss);
    secure_zero(s->ct_next, sizeof s->ct_next);
    s->have_next = false;

    /* 2. A peer key not heard for KEEP_DK - 1 eras has likely been wiped at the peer: drop it.  The age runs on
     *    the caller's clock when it keeps one.  The edge link's engine sets it to the era it would be preparing
     *    given where its transmit thread is, which is the era it does prepare whenever it keeps up, so the
     *    threshold is the one counted in eras prepared, unchanged; when the engine falls behind, the clock runs
     *    on with the transmit thread, and a stall neither keeps a key alive nor stops its age (PROTOCOL-edge.md
     *    4.1).  The guard keeps no clock: it prepares each era at its start, so eras prepared are its time. */
    if (s->peer_ek.valid && schedule_now(s) > s->peer_ek.heard_era + (KEEP_DK - 1)) {
        secure_zero(&s->peer_ek, sizeof s->peer_ek);
        s->stats.stale_peer_eks++;
    }

    /* 3. The next era: reply to the peer's newest key, if one is held. */
    if (s->peer_ek.valid) {
        uint8_t ct[CT_MAX_BYTES], ss[32];
        if (exchange_encaps(s->mode, s->peer_ek.ek, &s->ident, encaps_seeds, ct, ss)) {
            memcpy(s->next_ss, ss, 32);
            store_u64_be(s->ct_next, s->peer_ek.j);
            memcpy(s->ct_next + 8, ct, exchange_ct_bytes(s->mode));
            s->ct_next_len = 8 + exchange_ct_bytes(s->mode);
            s->next_era    = era + 1;
            s->have_next   = true;
            s->stats.eras_keyed++;
        }
        secure_zero(ct, sizeof ct);
        secure_zero(ss, sizeof ss);
    }
    if (s->have_next) {
        out->have_next = true;
        memcpy(out->next_ss, s->next_ss, 32);
        memcpy(out->ct_next, s->ct_next, s->ct_next_len);
        out->ct_next_len = s->ct_next_len;
    }
    s->stats.eras++;
    return true;
}

void schedule_on_peer_ek(schedule_t *s, const uint8_t run_tag[SCHEDULE_RUN_TAG_BYTES], uint64_t j,
                         const uint8_t *ek, size_t length)
{
    schedule_on_peer_ek_at(s, run_tag, j, ek, length, schedule_now(s));
}

void schedule_on_peer_ek_at(schedule_t *s, const uint8_t run_tag[SCHEDULE_RUN_TAG_BYTES], uint64_t j,
                            const uint8_t *ek, size_t length, uint64_t heard_era)
{
    if (length != exchange_ek_bytes(s->mode)) {
        return;
    }
    s->stats.peer_eks++;
    bool other_run = s->peer_ek.valid && memcmp(run_tag, s->peer_ek.run_tag, SCHEDULE_RUN_TAG_BYTES) != 0;
    if (!s->peer_ek.valid || other_run || j > s->peer_ek.j) {
        s->peer_ek.valid = true;
        s->peer_ek.j     = j;
        memcpy(s->peer_ek.run_tag, run_tag, SCHEDULE_RUN_TAG_BYTES);
        memcpy(s->peer_ek.ek, ek, length);
        s->peer_ek.heard_era = heard_era;
    } else if (j == s->peer_ek.j && heard_era > s->peer_ek.heard_era) {
        s->peer_ek.heard_era = heard_era;             /* a repeat: the peer still holds that key */
    }
}

void schedule_forget_peer_ek(schedule_t *s)
{
    secure_zero(&s->peer_ek, sizeof s->peer_ek);
}

bool schedule_on_peer_ct(schedule_t *s, const uint8_t *obj, size_t length, uint8_t ss[32])
{
    if (length != 8 + exchange_ct_bytes(s->mode)) {
        return false;
    }
    s->stats.peer_cts++;
    uint64_t    j  = load_u64_be(obj);
    const dk_t *dk = NULL;
    for (unsigned i = 0; i < KEEP_DK + 1; i++) {
        if (s->dks[i].used && s->dks[i].j == j) {
            dk = &s->dks[i].dk;
        }
    }
    if (dk == NULL) {
        s->stats.cts_unknown_key++;
        return false;
    }
    bool ok = exchange_decaps(s->mode, dk, obj + 8, &s->ident, ss);
    if (!ok) {
        s->stats.cts_rejected++;
    }
    return ok;
}
