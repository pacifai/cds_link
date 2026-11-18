/*
 * keyframe.h -- key frames: how a key object (an advert or a response) is cut
 * into fragments that ride in T_KEY symbols, and how the receiver puts the
 * fragments back together.
 *
 * Mirrors the Python's KF struct, Peer._fragment and the reassembly half of
 * Peer._key_frame.  One fragment body is
 *
 *     kind(1) || gen(4 BE) || idx(1) || total(1) || slice
 *
 * where slice is up to frag_per_symbol bytes of the object; an empty object
 * is one empty fragment.  Reassembly keeps one slot per (kind, gen): the
 * first fragment fixes `total`, later fragments fill their index (a repeat
 * overwrites), and the object is complete when every index is present.  A
 * completed slot stays "done" so repeats of the object are ignored, unless
 * the caller drops it because the object was rejected.
 *
 * No cryptography, no threads, no allocation.  See src/keyframe.c.
 */

#ifndef KEYFRAME_H
#define KEYFRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "constants.h"

/* ------------------------------------------------------------------------ */
/* Fragment header                                                          */
/* ------------------------------------------------------------------------ */

/**
 * KF.pack(kind, gen, idx, total).
 *
 * @param out    receives KF_HEADER_BYTES bytes
 * @param kind   K_ADVERT or K_RESP
 * @param gen    the generation
 * @param idx    this fragment's index
 * @param total  fragments in the object
 */
void kf_pack_header(uint8_t out[KF_HEADER_BYTES], uint8_t kind, uint32_t gen, uint8_t idx, uint8_t total);

/**
 * KF.unpack of a key-frame body.
 *
 * @param body    the symbol body (after the 3-byte symbol header)
 * @param length  its length
 * @param kind, gen, idx, total  receive the header fields
 * @param slice   receives a pointer to the slice within `body`
 * @param slen    receives the slice length
 * @return false if the body is shorter than a header (the Python ignores such a frame)
 */
bool kf_parse(const uint8_t *body, size_t length, uint8_t *kind, uint32_t *gen, uint8_t *idx, uint8_t *total,
              const uint8_t **slice, size_t *slen);

/* ------------------------------------------------------------------------ */
/* Fragmenting one object (the sender's _frags)                             */
/* ------------------------------------------------------------------------ */

/* The object being sent, fragment by fragment. */
typedef struct {
    bool     active;
    uint8_t  kind;
    uint32_t gen;
    uint16_t length;
    uint8_t  data[KX_OBJ_MAX_BYTES];
    uint8_t  next;        /* fragments handed out so far */
    uint8_t  total;
    uint16_t fps;         /* frag_per_symbol */
} kf_frag_t;

/**
 * Peer._fragment: starts cutting an object into fragments of `fps` bytes.
 * total = ceil(length / fps), or 1 for an empty object.
 *
 * @param f       the fragmenter
 * @param kind    K_ADVERT or K_RESP
 * @param gen     the object's generation
 * @param data    the object; at most KX_OBJ_MAX_BYTES, copied
 * @param length  its length
 * @param fps     the channel's frag_per_symbol
 */
void kf_frag_begin(kf_frag_t *f, uint8_t kind, uint32_t gen, const uint8_t *data, size_t length, uint16_t fps);

/** @return true while fragments remain to be handed out */
bool kf_frag_pending(const kf_frag_t *f);

/**
 * The next fragment body: header then slice.  Clears `active` after the last.
 *
 * @param f     the fragmenter, with a fragment pending
 * @param body  receives at most KF_HEADER_BYTES + fps bytes
 * @return the body length
 */
size_t kf_frag_next(kf_frag_t *f, uint8_t *body);

/** Discards the object (used when a new peer session drops queued responses). */
void kf_frag_drop(kf_frag_t *f);

/* ------------------------------------------------------------------------ */
/* Reassembly (the receiver's _reasm)                                       */
/* ------------------------------------------------------------------------ */

typedef struct {
    bool     used;
    bool     done;
    uint8_t  kind;
    uint32_t gen;
    uint8_t  total;
    uint16_t have;                          /* bit i: fragment i present                 */
    unsigned count;                         /* fragments present                         */
    uint16_t part_len[REASM_PARTS_MAX];
    uint8_t  bytes[REASM_BYTES];            /* fragment i at offset i * fps              */
} kf_slot_t;

typedef struct {
    kf_slot_t slots[REASM_SLOTS];
    uint64_t  evictions;                    /* slots taken from a live object when full  */
} kf_reasm_t;

typedef enum {
    KF_IGNORED,       /* out of range, already done, or over the table's bounds */
    KF_STORED,        /* placed; the object is not complete yet                 */
    KF_COMPLETE       /* this fragment completed the object                     */
} kf_feed_t;

/** Empties the reassembler (Peer: _reasm.clear() on a new peer session). */
void kf_reasm_clear(kf_reasm_t *r);

/**
 * The reassembly half of Peer._key_frame.
 *
 * @param r        the reassembler
 * @param body     the key-frame body
 * @param length   its length
 * @param fps      the receive channel's frag_per_symbol (fragments are stored at idx * fps)
 * @param kind     receives the kind
 * @param gen      receives the generation
 * @param object   on KF_COMPLETE, receives the object (at most KX_OBJ_MAX_BYTES; caller's buffer of REASM_BYTES)
 * @param olen     receives its length
 * @return what happened to the fragment
 */
kf_feed_t kf_reasm_feed(kf_reasm_t *r, const uint8_t *body, size_t length, uint16_t fps,
                        uint8_t *kind, uint32_t *gen, uint8_t *object, size_t *olen);

/**
 * Forgets a completed object so a later copy can complete again (the Python
 * pops the slot when on_peer_resp did not accept the response).
 */
void kf_reasm_drop(kf_reasm_t *r, uint8_t kind, uint32_t gen);

/**
 * Deletes every slot whose generation is below `below` (the Python deletes
 * slots with gen < gen - 3 whenever an object completes).
 */
void kf_reasm_prune(kf_reasm_t *r, int64_t below);

#endif /* KEYFRAME_H */
