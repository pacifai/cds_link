/*
 * ratchet.c -- see ratchet.h.  Each function names the Python code it
 * mirrors; the order of operations inside ratchet_block_start is
 * _block_start's, line for line.
 */

#include <string.h>

#include "bytes.h"
#include "kdf.h"
#include "ratchet.h"

/* ------------------------------------------------------------------------ */
/* Objects and the queue                                                    */
/* ------------------------------------------------------------------------ */

static obj_t *find_obj(ratchet_t *rt, uint8_t kind, uint32_t gen)
{
    for (unsigned i = 0; i < 2 * OBJ_GENS; i++) {
        if (rt->objs[i].used && rt->objs[i].kind == kind && rt->objs[i].gen == gen) {
            return &rt->objs[i];
        }
    }
    return NULL;
}

bool ratchet_has_obj(const ratchet_t *rt, uint8_t kind, uint32_t gen)
{
    return find_obj((ratchet_t *)rt, kind, gen) != NULL;
}

/** A free object slot, or the live one with the lowest generation (evicted). */
static obj_t *take_obj(ratchet_t *rt)
{
    obj_t *lowest = NULL;
    for (unsigned i = 0; i < 2 * OBJ_GENS; i++) {
        if (!rt->objs[i].used) {
            return &rt->objs[i];
        }
        if (lowest == NULL || rt->objs[i].gen < lowest->gen) {
            lowest = &rt->objs[i];
        }
    }
    rt->stats.obj_evictions++;
    secure_zero(lowest, sizeof *lowest);
    return lowest;
}

static bool keyq_has(const ratchet_t *rt, uint8_t kind, uint32_t gen)
{
    for (unsigned i = 0; i < rt->keyq_count; i++) {
        const keyq_item_t *it = &rt->keyq[(rt->keyq_head + i) % KEYQ_SLOTS];
        if (it->kind == kind && it->gen == gen) {
            return true;
        }
    }
    return false;
}

static void keyq_push(ratchet_t *rt, uint8_t kind, uint32_t gen, const uint8_t *data, size_t length)
{
    if (rt->keyq_count >= KEYQ_SLOTS) {
        rt->stats.keyq_full_drops++;
        return;
    }
    keyq_item_t *it = &rt->keyq[(rt->keyq_head + rt->keyq_count) % KEYQ_SLOTS];
    it->kind   = kind;
    it->gen    = gen;
    it->length = (uint16_t)length;
    memcpy(it->data, data, length);
    rt->keyq_count++;
}

static bool keyq_pop(ratchet_t *rt, keyq_item_t *out)
{
    if (rt->keyq_count == 0) {
        return false;
    }
    keyq_item_t *it = &rt->keyq[rt->keyq_head];
    *out = *it;
    secure_zero(it, sizeof *it);
    rt->keyq_head = (rt->keyq_head + 1) % KEYQ_SLOTS;
    rt->keyq_count--;
    return true;
}

/** Removes every queued item of `kind`, keeping the order of the rest. */
static void keyq_remove_kind(ratchet_t *rt, uint8_t kind)
{
    keyq_item_t kept[KEYQ_SLOTS];
    unsigned    n = 0;
    for (unsigned i = 0; i < rt->keyq_count; i++) {
        keyq_item_t *it = &rt->keyq[(rt->keyq_head + i) % KEYQ_SLOTS];
        if (it->kind != kind) {
            kept[n++] = *it;
        }
    }
    secure_zero(rt->keyq, sizeof rt->keyq);
    for (unsigned i = 0; i < n; i++) {
        rt->keyq[i] = kept[i];
    }
    rt->keyq_head  = 0;
    rt->keyq_count = n;
    secure_zero(kept, sizeof kept);
}

void ratchet_enqueue(ratchet_t *rt, uint8_t kind, uint32_t gen, const uint8_t *data, size_t length)
{
    /* _enqueue: self._objs[(kind, gen)] = data; self._keyq.append((kind, gen, data)) */
    if (length > KX_OBJ_MAX_BYTES) {
        length = KX_OBJ_MAX_BYTES;
    }
    obj_t *o = find_obj(rt, kind, gen);
    if (o == NULL) {
        o = take_obj(rt);
        o->used = true;
        o->kind = kind;
        o->gen  = gen;
        o->first_sent_set = false;
    }
    o->length = (uint16_t)length;
    memcpy(o->data, data, length);
    keyq_push(rt, kind, gen, data, length);
}

/* ------------------------------------------------------------------------ */
/* Set-up                                                                   */
/* ------------------------------------------------------------------------ */

void ratchet_init(ratchet_t *rt, const kx_params_t *params)
{
    secure_zero(rt, sizeof *rt);
    rt->params      = params;
    rt->own_gen     = -1;    /* Peer.__init__: _own_gen = -1, _gen_base = _gen_anchor = 0 */
    rt->gen_target  = -1;
    rt->in_used_max = -1;
    rt->out_used    = -1;
    rt->stats.max_used_gen_out = -1;
}

/* ------------------------------------------------------------------------ */
/* Block start                                                              */
/* ------------------------------------------------------------------------ */

void ratchet_block_start(ratchet_t *rt, kx_t *kx, uint64_t block_id, const kx_own_t *ready, bool *consumed,
                         uint32_t *used, uint8_t S[32], uint32_t *beacon_gen, uint8_t beacon_S[32])
{
    const kx_params_t *p = rt->params;
    *consumed = false;

    /* own_gen = _gen_base + (block_id - _gen_anchor) // era_blocks; adopt a higher peer target */
    int64_t own_gen   = rt->gen_base + (int64_t)((block_id - (uint64_t)rt->gen_anchor) / p->era_blocks);
    int64_t new_base = rt->gen_base, new_anchor = rt->gen_anchor;
    bool    jumped   = false;
    if (rt->gen_target > own_gen) {
        own_gen    = rt->gen_target;
        new_base   = rt->gen_target;
        new_anchor = (int64_t)block_id;
        jumped     = true;
    }

    if (own_gen != rt->own_gen) {
        if (ready == NULL) {
            /* No key pair to announce the new generation with: hold the old one this block
             * (the Python never lacks randomness; the main thread refills the pool). */
            rt->stats.no_keypair_holds++;
            own_gen = rt->own_gen;
        } else {
            rt->gen_base   = new_base;
            rt->gen_anchor = new_anchor;
            if (jumped) {
                rt->stats.gen_jumps++;
            }
            rt->own_gen = own_gen;
            kx_install_own(kx, (uint32_t)own_gen, ready);   /* advert(): "if gen not in own" */
            *consumed = true;
            uint8_t advert[KX_ADVERT_PQ_BYTES];
            size_t  len = kx_advert(kx, (uint32_t)own_gen, advert);
            ratchet_enqueue(rt, K_ADVERT, (uint32_t)own_gen, advert, len);
        }
    } else if (block_id % p->key_repeat_blocks == 0) {
        /* Repeat the current objects, unless they are already queued. */
        for (int d = -1; d <= 0; d++) {
            int64_t g = own_gen + d;
            if (g < 0) {
                continue;
            }
            for (uint8_t kind = K_ADVERT; kind <= K_RESP; kind++) {
                obj_t *o = find_obj(rt, kind, (uint32_t)g);
                if (o != NULL && !keyq_has(rt, kind, (uint32_t)g)) {
                    keyq_push(rt, kind, (uint32_t)g, o->data, o->length);
                }
            }
        }
    }

    /* used = the highest g <= own_gen whose gate object went out >= key_switch_blocks ago and is established */
    uint8_t gate     = kx_needs_resp(kx) ? K_RESP : K_ADVERT;
    int64_t chosen   = -1;
    for (unsigned i = 0; i < 2 * OBJ_GENS; i++) {
        const obj_t *o = &rt->objs[i];
        if (!o->used || o->kind != gate || !o->first_sent_set || (int64_t)o->gen > own_gen || (int64_t)o->gen <= chosen) {
            continue;
        }
        if (block_id - o->first_sent >= p->key_switch_blocks && kx_established(kx, o->gen)) {
            chosen = o->gen;
        }
    }
    if (chosen >= 0 && kx_secret(kx, (uint32_t)chosen, S)) {
        *used = (uint32_t)chosen;
        rt->out_used = chosen;
        if (chosen > rt->stats.max_used_gen_out) {
            rt->stats.max_used_gen_out = chosen;
        }
    } else {
        *used = GEN_NONE;
        memcpy(S, ZERO32, 32);
        rt->out_used = -1;
    }

    /* floor = min(generations in use) - keep_generations + 1, or own_gen - keep + 1 if none; prune */
    int64_t low = -1;
    if (rt->out_used >= 0) {
        low = rt->out_used;
    }
    if (rt->in_used_max >= 0 && (low < 0 || rt->in_used_max < low)) {
        low = rt->in_used_max;
    }
    int64_t floor = (low >= 0 ? low : own_gen) - p->keep_generations + 1;
    kx_prune(kx, floor);
    for (unsigned i = 0; i < 2 * OBJ_GENS; i++) {
        if (rt->objs[i].used && (int64_t)rt->objs[i].gen < floor) {
            secure_zero(&rt->objs[i], sizeof rt->objs[i]);
        }
    }

    /* Key frames go under the beacon key once the peer has shown it holds the statics. */
    if (rt->peer_has_beacon && kx_beacon_secret(kx, beacon_S)) {
        *beacon_gen = GEN_BEACON;
    } else {
        *beacon_gen = GEN_NONE;
        memcpy(beacon_S, ZERO32, 32);
    }
}

size_t ratchet_next_key_body(ratchet_t *rt, uint64_t block_id, bool key_allowed, uint8_t *body)
{
    /* _next_symbol: if key_allowed: fragment the next queued object when none is pending; pop a fragment */
    if (!key_allowed) {
        return 0;
    }
    if (!kf_frag_pending(&rt->frag)) {
        keyq_item_t item;
        if (!keyq_pop(rt, &item)) {
            return 0;
        }
        obj_t *o = find_obj(rt, item.kind, item.gen);
        if (o != NULL && !o->first_sent_set) {           /* _first_sent.setdefault((kind, gen), block_id) */
            o->first_sent_set = true;
            o->first_sent     = block_id;
        }
        kf_frag_begin(&rt->frag, item.kind, item.gen, item.data, item.length, rt->params->frag_per_symbol);
        secure_zero(&item, sizeof item);
    }
    size_t len = kf_frag_next(&rt->frag, body);
    rt->stats.key_symbols++;
    rt->stats.key_bytes += len;
    return len;
}

/* ------------------------------------------------------------------------ */
/* What the receive side tells the schedule                                 */
/* ------------------------------------------------------------------------ */

void ratchet_on_new_peer_session(ratchet_t *rt)
{
    /* process, on a new authenticated sid (send-side part): drop RESP objects, their queue entries
     * and the fragment in progress; clear _first_sent; re-queue ADVERT(own_gen - 1), ADVERT(own_gen);
     * _gen_target = _in_used_max = -1; _peer_has_beacon = False; the key cache is rebuilt. */
    for (unsigned i = 0; i < 2 * OBJ_GENS; i++) {
        if (rt->objs[i].used && rt->objs[i].kind == K_RESP) {
            secure_zero(&rt->objs[i], sizeof rt->objs[i]);
        } else if (rt->objs[i].used) {
            rt->objs[i].first_sent_set = false;
        }
    }
    keyq_remove_kind(rt, K_RESP);
    if (rt->frag.active && rt->frag.kind == K_RESP) {
        kf_frag_drop(&rt->frag);
    }
    for (int d = -1; d <= 0; d++) {
        int64_t g = rt->own_gen + d;
        if (g < 0) {
            continue;
        }
        obj_t *o = find_obj(rt, K_ADVERT, (uint32_t)g);
        if (o != NULL && !keyq_has(rt, K_ADVERT, (uint32_t)g)) {
            keyq_push(rt, K_ADVERT, (uint32_t)g, o->data, o->length);
        }
    }
    rt->gen_target      = -1;
    rt->in_used_max     = -1;
    rt->peer_has_beacon = false;
    rt->okey_invalidate = true;
}

void ratchet_note_peer_used(ratchet_t *rt, uint32_t used)
{
    if (used != GEN_NONE) {
        rt->peer_has_beacon = true;                      /* beacon or established gen => peer has the statics */
    }
    if (used < MAX_GEN && (int64_t)used > rt->in_used_max) {
        rt->in_used_max = used;
    }
}

/* ------------------------------------------------------------------------ */
/* Packet keys                                                              */
/* ------------------------------------------------------------------------ */

static void cached_key(okey_t *cache, bool invalidate, const uint8_t root[32], uint32_t gen, const uint8_t S[32],
                       uint8_t key[32])
{
    if (!invalidate && cache->valid && cache->gen == gen) {
        memcpy(key, cache->key, 32);
        return;
    }
    kdf_packet_key(root, S, key);
    cache->valid = true;
    cache->gen   = gen;
    memcpy(cache->key, key, 32);
}

void ratchet_packet_keys(ratchet_t *rt, const uint8_t root[32], uint32_t used, const uint8_t S[32],
                         uint32_t beacon_gen, const uint8_t beacon_S[32], block_keys_t *out)
{
    /* _block_start's tail: keys[u] = _okey.get(u) or packet_key(root, secret), for used and beacon */
    cached_key(&rt->okey_data, rt->okey_invalidate, root, used, S, out->data_key);
    out->data_gen = used;
    cached_key(&rt->okey_beacon, rt->okey_invalidate, root, beacon_gen, beacon_S, out->beacon_key);
    out->beacon_gen = beacon_gen;
    rt->okey_invalidate = false;
}
