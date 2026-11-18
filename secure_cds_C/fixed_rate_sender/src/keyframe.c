/*
 * keyframe.c -- see keyframe.h.  Peer._fragment and the reassembly half of
 * Peer._key_frame, with fixed tables in place of the Python's deque and dicts.
 */

#include <string.h>

#include "bytes.h"
#include "kdf.h"        /* MAX_GEN */
#include "keyframe.h"

/* ------------------------------------------------------------------------ */
/* Fragment header                                                          */
/* ------------------------------------------------------------------------ */

void kf_pack_header(uint8_t out[KF_HEADER_BYTES], uint8_t kind, uint32_t gen, uint8_t idx, uint8_t total)
{
    out[0] = kind;                     /* KF = struct.Struct(">BIBB") */
    store_u32_be(out + 1, gen);
    out[5] = idx;
    out[6] = total;
}

bool kf_parse(const uint8_t *body, size_t length, uint8_t *kind, uint32_t *gen, uint8_t *idx, uint8_t *total,
              const uint8_t **slice, size_t *slen)
{
    if (length < KF_HEADER_BYTES) {
        return false;                  /* process: `len(body) >= KF.size` */
    }
    *kind  = body[0];
    *gen   = load_u32_be(body + 1);
    *idx   = body[5];
    *total = body[6];
    *slice = body + KF_HEADER_BYTES;
    *slen  = length - KF_HEADER_BYTES;
    return true;
}

/* ------------------------------------------------------------------------ */
/* Fragmenting                                                              */
/* ------------------------------------------------------------------------ */

void kf_frag_begin(kf_frag_t *f, uint8_t kind, uint32_t gen, const uint8_t *data, size_t length, uint16_t fps)
{
    if (length > KX_OBJ_MAX_BYTES) {
        length = KX_OBJ_MAX_BYTES;     /* never for a genuine object; caller's error */
    }
    f->active = true;
    f->kind   = kind;
    f->gen    = gen;
    f->length = (uint16_t)length;
    memcpy(f->data, data, length);
    f->next   = 0;
    f->total  = length == 0 ? 1 : (uint8_t)((length + fps - 1) / fps);   /* parts = slices "or [b'']" */
    f->fps    = fps;
}

bool kf_frag_pending(const kf_frag_t *f)
{
    return f->active && f->next < f->total;
}

size_t kf_frag_next(kf_frag_t *f, uint8_t *body)
{
    size_t offset = (size_t)f->next * f->fps;
    size_t slice  = offset < f->length ? f->length - offset : 0;
    if (slice > f->fps) {
        slice = f->fps;
    }
    kf_pack_header(body, f->kind, f->gen, f->next, f->total);
    memcpy(body + KF_HEADER_BYTES, f->data + offset, slice);
    f->next++;
    if (f->next >= f->total) {
        f->active = false;
        secure_zero(f->data, sizeof f->data);
    }
    return KF_HEADER_BYTES + slice;
}

void kf_frag_drop(kf_frag_t *f)
{
    secure_zero(f, sizeof *f);
}

/* ------------------------------------------------------------------------ */
/* Reassembly                                                               */
/* ------------------------------------------------------------------------ */

void kf_reasm_clear(kf_reasm_t *r)
{
    secure_zero(r->slots, sizeof r->slots);
}

/** The slot holding (kind, gen), or NULL. */
static kf_slot_t *find_slot(kf_reasm_t *r, uint8_t kind, uint32_t gen)
{
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        if (r->slots[i].used && r->slots[i].kind == kind && r->slots[i].gen == gen) {
            return &r->slots[i];
        }
    }
    return NULL;
}

/** A free slot, or the live slot with the lowest generation (evicting it). */
static kf_slot_t *take_slot(kf_reasm_t *r)
{
    kf_slot_t *lowest = NULL;
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        if (!r->slots[i].used) {
            return &r->slots[i];
        }
        if (lowest == NULL || r->slots[i].gen < lowest->gen) {
            lowest = &r->slots[i];
        }
    }
    r->evictions++;
    secure_zero(lowest, sizeof *lowest);
    return lowest;
}

kf_feed_t kf_reasm_feed(kf_reasm_t *r, const uint8_t *body, size_t length, uint16_t fps,
                        uint8_t *kind, uint32_t *gen, uint8_t *object, size_t *olen)
{
    uint8_t        idx, total;
    const uint8_t *slice;
    size_t         slen;
    if (!kf_parse(body, length, kind, gen, &idx, &total, &slice, &slen)) {
        return KF_IGNORED;
    }
    if (*gen >= MAX_GEN) {
        return KF_IGNORED;             /* reserved range: never a real generation */
    }

    kf_slot_t *slot = find_slot(r, *kind, *gen);
    if (slot == NULL) {
        if (total == 0 || total > KF_TOTAL_MAX) {
            return KF_IGNORED;
        }
        if (total > REASM_PARTS_MAX || (size_t)total * fps > REASM_BYTES) {
            return KF_IGNORED;         /* beyond this table's bounds: no genuine object is */
        }
        slot = take_slot(r);
        slot->used  = true;
        slot->kind  = *kind;
        slot->gen   = *gen;
        slot->total = total;           /* the first fragment fixes the total */
    }
    if (slot->done || idx >= slot->total) {
        return KF_IGNORED;
    }
    if (slen > fps) {
        slen = fps;                    /* a slice can be no longer than the stride it is stored at */
    }

    /* parts[idx] = slice: a repeat overwrites. */
    uint8_t *at = slot->bytes + (size_t)idx * fps;
    memcpy(at, slice, slen);
    slot->part_len[idx] = (uint16_t)slen;
    if (!(slot->have & (uint16_t)(1u << idx))) {
        slot->have |= (uint16_t)(1u << idx);
        slot->count++;
    }
    if (slot->count < slot->total) {
        return KF_STORED;
    }

    /* Complete: concatenate the parts in order. */
    slot->done = true;
    size_t n = 0;
    for (unsigned i = 0; i < slot->total; i++) {
        memcpy(object + n, slot->bytes + (size_t)i * fps, slot->part_len[i]);
        n += slot->part_len[i];
    }
    *olen = n;
    return KF_COMPLETE;
}

void kf_reasm_drop(kf_reasm_t *r, uint8_t kind, uint32_t gen)
{
    kf_slot_t *slot = find_slot(r, kind, gen);
    if (slot != NULL) {
        secure_zero(slot, sizeof *slot);
    }
}

void kf_reasm_prune(kf_reasm_t *r, int64_t below)
{
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        if (r->slots[i].used && (int64_t)r->slots[i].gen < below) {
            secure_zero(&r->slots[i], sizeof r->slots[i]);
        }
    }
}
