/*
 * era.c -- see era.h.  The once-per-era schedule itself (Peer._era_start and
 * the key-object half of Peer._key_frame in the Python reference) is shared
 * with the guard and lives in ../../core/src/schedule.c.  This file is what
 * the edge link adds to it: packet keys from era secrets under this run's
 * root, and the carousel of key-row fragments.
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
    uint64_t design_pps = (uint64_t)preset_pps(preset);
    uint64_t blocks     = ((uint64_t)preset->era_blocks * (uint64_t)pps + design_pps / 2) / design_pps;   /* rounded */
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
    schedule_init(&e->sch, mode, ident);
    e->send = send;
    e->keys = *keys;
}

void engine_retire(engine_t *e, uint64_t era)
{
    schedule_retire(&e->sch, era);
}

void engine_wipe(engine_t *e)
{
    secure_zero(e, sizeof *e);
}

bool engine_prepare(engine_t *e, uint64_t era, const uint8_t keygen_seeds[][32], const uint8_t encaps_seeds[][32],
                    era_snapshot_t *out)
{
    schedule_step_t step;
    uint8_t         data_key[32];

    secure_zero(out, sizeof *out);
    out->era = era;

    /* 2, 3. This era's data key was prepared one era ago, if a peer key was known then; else K0. */
    bool keyed = e->sch.have_next && e->sch.next_era == era;
    memcpy(data_key, keyed ? e->next_key : e->keys.K0, 32);

    /* 1 and 4: a fresh key pair for the channel we receive, and the reply for the next era (schedule.c). */
    if (!schedule_prepare(&e->sch, era, keygen_seeds, encaps_seeds, &step)) {
        secure_zero(data_key, sizeof data_key);
        secure_zero(&step, sizeof step);
        return false;
    }
    memcpy(out->data_key, data_key, 32);
    secure_zero(e->next_key, sizeof e->next_key);
    if (step.have_next) {
        kdf_packet_key(e->keys.root, step.next_ss, e->next_key);
    }
    memcpy(out->next_key, step.have_next ? e->next_key : e->keys.K0, 32);

    /* 5. The carousel: EK(era), CT(era), CT(era + 1). */
    uint16_t fps = e->send->frag_per_symbol;
    unsigned n = kf_fragment(K_EK, era, step.ek, step.ek_len, fps, out->frags, out->frag_len, CAROUSEL_FRAGS_MAX);
    if (step.ct_cur_len > 0) {
        n += kf_fragment(K_CT, era, step.ct_cur, step.ct_cur_len, fps, out->frags + n, out->frag_len + n,
                         CAROUSEL_FRAGS_MAX - n);
    }
    if (step.have_next) {
        n += kf_fragment(K_CT, era + 1, step.ct_next, step.ct_next_len, fps, out->frags + n, out->frag_len + n,
                         CAROUSEL_FRAGS_MAX - n);
    }
    out->frag_count = n;

    secure_zero(data_key, sizeof data_key);
    secure_zero(&step, sizeof step);
    return n > 0;
}

void engine_set_clock(engine_t *e, uint64_t era)
{
    schedule_set_clock(&e->sch, era);
}

/** The schedule's run tag for a run id: the 16-byte run id, zero-padded. */
static void run_tag_of(const uint8_t run_id[RUN_ID_BYTES], uint8_t run_tag[SCHEDULE_RUN_TAG_BYTES])
{
    memset(run_tag, 0, SCHEDULE_RUN_TAG_BYTES);
    memcpy(run_tag, run_id, RUN_ID_BYTES);
}

void engine_on_peer_ek(engine_t *e, const uint8_t run_id[RUN_ID_BYTES], uint64_t j, const uint8_t *ek, size_t length)
{
    uint8_t run_tag[SCHEDULE_RUN_TAG_BYTES];
    run_tag_of(run_id, run_tag);
    schedule_on_peer_ek(&e->sch, run_tag, j, ek, length);
}

void engine_on_peer_ek_at(engine_t *e, const uint8_t run_id[RUN_ID_BYTES], uint64_t j, const uint8_t *ek,
                          size_t length, uint64_t heard_era)
{
    uint8_t run_tag[SCHEDULE_RUN_TAG_BYTES];
    run_tag_of(run_id, run_tag);
    schedule_on_peer_ek_at(&e->sch, run_tag, j, ek, length, heard_era);
}

void engine_forget_peer_ek(engine_t *e)
{
    schedule_forget_peer_ek(&e->sch);
}

bool engine_on_peer_ct(engine_t *e, const uint8_t *obj, size_t length, const uint8_t peer_root[32], uint8_t key[32])
{
    uint8_t ss[32];
    bool    ok = schedule_on_peer_ct(&e->sch, obj, length, ss);
    if (ok) {
        kdf_packet_key(peer_root, ss, key);
    }
    secure_zero(ss, sizeof ss);
    return ok;
}
