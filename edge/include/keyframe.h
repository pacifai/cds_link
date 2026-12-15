/*
 * keyframe.h -- key frames: how a key object (an EK or a CT) is cut into
 * fragments that ride in T_KEY symbols, and how the receiver puts the
 * fragments back together (PROTOCOL-edge.md 3.2).
 *
 * One fragment body is
 *
 *     kind(1) || num(8 BE) || idx(1) || total(1) || slice
 *
 * where slice is up to frag_per_symbol bytes of the object.  Reassembly keeps
 * one slot per (kind, num): the first fragment fixes `total`, later fragments
 * fill their index (a repeat overwrites), and the object is complete when
 * every index is present.  A completed slot stays "done", so repeats are
 * ignored until the caller drops it.  Fragments of an unknown kind, or with a
 * slice longer than frag_per_symbol, are ignored.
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
/* Fragments                                                                */
/* ------------------------------------------------------------------------ */

/**
 * Cuts an object into fragment bodies of at most KF_HEADER_BYTES + fps bytes
 * each (the Python's Peer._fragments).  total = ceil(length / fps), or 1 for
 * an empty object.
 *
 * @param kind    K_EK or K_CT
 * @param num     the object's number
 * @param data    the object
 * @param length  its length, at most KEY_OBJ_MAX_BYTES
 * @param fps     the channel's frag_per_symbol
 * @param bodies  receives the fragment bodies
 * @param lens    receives their lengths
 * @param max     room in `bodies`
 * @return the number of fragments, or 0 if there would be more than `max`
 *         or KF_TOTAL_MAX, or a body would exceed FRAG_BODY_BYTES_MAX
 */
unsigned kf_fragment(uint8_t kind, uint64_t num, const uint8_t *data, size_t length, uint16_t fps,
                     uint8_t bodies[][FRAG_BODY_BYTES_MAX], uint16_t *lens, unsigned max);

/**
 * Writes a fragment header (the Python's KF.pack).
 *
 * @param out    receives KF_HEADER_BYTES bytes
 * @param kind   K_EK or K_CT
 * @param num    the key number (EK) or era (CT)
 * @param idx    this fragment's index
 * @param total  fragments in the object
 */
void kf_pack_header(uint8_t out[KF_HEADER_BYTES], uint8_t kind, uint64_t num, uint8_t idx, uint8_t total);

/**
 * Reads a fragment's header and locates its slice (the Python's KF.unpack).
 *
 * @param body    the symbol body (after the 3-byte symbol header)
 * @param length  its length
 * @param kind    receives the kind
 * @param num     receives the number
 * @param idx     receives the fragment's index
 * @param total   receives the fragment count
 * @param slice   receives a pointer to the slice within `body`
 * @param slen    receives the slice length
 * @return true, or false (outputs untouched) if the body is shorter than a header
 */
bool kf_parse(const uint8_t *body, size_t length, uint8_t *kind, uint64_t *num, uint8_t *idx, uint8_t *total,
              const uint8_t **slice, size_t *slen);

/* ------------------------------------------------------------------------ */
/* Reassembly                                                               */
/* ------------------------------------------------------------------------ */

typedef struct {
    bool     used;
    bool     done;
    uint8_t  kind;
    uint64_t num;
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
    KF_IGNORED,       /* malformed, already done, or over the table's bounds   */
    KF_STORED,        /* placed; the object is not complete yet                */
    KF_COMPLETE       /* this fragment completed the object                    */
} kf_feed_t;

/**
 * Empties the reassembler (slots and counters), wiping its contents.
 *
 * @param r  the reassembler
 */
void kf_reasm_clear(kf_reasm_t *r);

/**
 * Feeds one key-frame body.  When the table is full, a new object takes the
 * slot of the lowest-numbered one (counted in `evictions`).
 *
 * @param r        the reassembler
 * @param body     the key-frame body
 * @param length   its length
 * @param fps      the receive channel's frag_per_symbol (fragments are stored at idx * fps)
 * @param kind     receives the kind, if the header could be read
 * @param num      receives the number, if the header could be read
 * @param object   on KF_COMPLETE, receives the object (caller's buffer of REASM_BYTES)
 * @param olen     on KF_COMPLETE, receives its length
 * @return what happened to the fragment
 */
kf_feed_t kf_reasm_feed(kf_reasm_t *r, const uint8_t *body, size_t length, uint16_t fps,
                        uint8_t *kind, uint64_t *num, uint8_t *object, size_t *olen);

/**
 * Forgets one object's slot, done or not, so a later copy can complete again.
 *
 * @param r     the reassembler
 * @param kind  K_EK or K_CT
 * @param num   the object's number
 */
void kf_reasm_drop(kf_reasm_t *r, uint8_t kind, uint64_t num);

/**
 * Forgets the completed objects of a kind numbered up to `through`, so later
 * copies complete them again; slots still being filled are kept.
 *
 * @param r        the reassembler
 * @param kind     K_EK or K_CT
 * @param through  the highest number to forget
 */
void kf_reasm_forget_done(kf_reasm_t *r, uint8_t kind, uint64_t through);

/**
 * Deletes every slot, of either kind, whose number is below `below`.
 *
 * @param r      the reassembler
 * @param below  the lowest number to keep
 */
void kf_reasm_prune(kf_reasm_t *r, uint64_t below);

#endif /* KEYFRAME_H */
