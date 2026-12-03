/*
 * keyframe.c -- see keyframe.h.  Peer._fragments and the reassembly half of
 * Peer._key_frame, with fixed tables in place of the Python's dicts.
 */

#include <string.h>

#include "bytes.h"
#include "keyframe.h"

/* ------------------------------------------------------------------------ */
/* Fragment header                                                          */
/* ------------------------------------------------------------------------ */

void kf_pack_header(uint8_t out[KF_HEADER_BYTES], uint8_t kind, uint64_t num, uint8_t idx, uint8_t total)
{
    out[0] = kind;                     /* KF = struct.Struct(">BQBB") */
    store_u64_be(out + 1, num);
    out[9]  = idx;
    out[10] = total;
}

bool kf_parse(const uint8_t *body, size_t length, uint8_t *kind, uint64_t *num, uint8_t *idx, uint8_t *total,
              const uint8_t **slice, size_t *slen)
{
    if (length < KF_HEADER_BYTES) {
        return false;
    }
    *kind  = body[0];
    *num   = load_u64_be(body + 1);
    *idx   = body[9];
    *total = body[10];
    *slice = body + KF_HEADER_BYTES;
    *slen  = length - KF_HEADER_BYTES;
    return true;
}

unsigned kf_fragment(uint8_t kind, uint64_t num, const uint8_t *data, size_t length, uint16_t fps,
                     uint8_t bodies[][FRAG_BODY_BYTES_MAX], uint16_t *lens, unsigned max)
{
    unsigned total = length == 0 ? 1 : (unsigned)((length + fps - 1) / fps);   /* parts = slices "or [b'']" */
    if (total > max || total > KF_TOTAL_MAX || fps + KF_HEADER_BYTES > FRAG_BODY_BYTES_MAX) {
        return 0;
    }
    for (unsigned i = 0; i < total; i++) {
        size_t offset = (size_t)i * fps;
        size_t slice  = offset < length ? length - offset : 0;
        if (slice > fps) {
            slice = fps;
        }
        kf_pack_header(bodies[i], kind, num, (uint8_t)i, (uint8_t)total);
        if (slice > 0) {
            memcpy(bodies[i] + KF_HEADER_BYTES, data + offset, slice);   /* `data` may be NULL when empty */
        }
        lens[i] = (uint16_t)(KF_HEADER_BYTES + slice);
    }
    return total;
}

/* ------------------------------------------------------------------------ */
/* Reassembly                                                               */
/* ------------------------------------------------------------------------ */

void kf_reasm_clear(kf_reasm_t *r)
{
    secure_zero(r, sizeof *r);
}

/** The slot holding (kind, num), or NULL. */
static kf_slot_t *find_slot(kf_reasm_t *r, uint8_t kind, uint64_t num)
{
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        if (r->slots[i].used && r->slots[i].kind == kind && r->slots[i].num == num) {
            return &r->slots[i];
        }
    }
    return NULL;
}

/** A free slot, or the live slot with the lowest number (evicting it). */
static kf_slot_t *take_slot(kf_reasm_t *r)
{
    kf_slot_t *lowest = NULL;
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        if (!r->slots[i].used) {
            return &r->slots[i];
        }
        if (lowest == NULL || r->slots[i].num < lowest->num) {
            lowest = &r->slots[i];
        }
    }
    r->evictions++;
    secure_zero(lowest, sizeof *lowest);
    return lowest;
}

kf_feed_t kf_reasm_feed(kf_reasm_t *r, const uint8_t *body, size_t length, uint16_t fps,
                        uint8_t *kind, uint64_t *num, uint8_t *object, size_t *olen)
{
    uint8_t        idx, total;
    const uint8_t *slice;
    size_t         slen;
    if (!kf_parse(body, length, kind, num, &idx, &total, &slice, &slen)) {
        return KF_IGNORED;
    }
    if ((*kind != K_EK && *kind != K_CT) || slen > fps) {
        return KF_IGNORED;             /* not an object this protocol has, or not a fragment of one */
    }

    kf_slot_t *slot = find_slot(r, *kind, *num);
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
        slot->num   = *num;
        slot->total = total;           /* the first fragment fixes the total */
    }
    if (slot->done || idx >= slot->total) {
        return KF_IGNORED;
    }
    /* parts[idx] = slice: a repeat overwrites. */
    memcpy(slot->bytes + (size_t)idx * fps, slice, slen);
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

void kf_reasm_drop(kf_reasm_t *r, uint8_t kind, uint64_t num)
{
    kf_slot_t *slot = find_slot(r, kind, num);
    if (slot != NULL) {
        secure_zero(slot, sizeof *slot);
    }
}

void kf_reasm_forget_done(kf_reasm_t *r, uint8_t kind, uint64_t through)
{
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        kf_slot_t *slot = &r->slots[i];
        if (slot->used && slot->done && slot->kind == kind && slot->num <= through) {
            secure_zero(slot, sizeof *slot);
        }
    }
}

void kf_reasm_prune(kf_reasm_t *r, uint64_t below)
{
    for (unsigned i = 0; i < REASM_SLOTS; i++) {
        if (r->slots[i].used && r->slots[i].num < below) {
            secure_zero(&r->slots[i], sizeof r->slots[i]);
        }
    }
}
