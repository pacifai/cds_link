/*
 * ratchet.h -- the generation schedule and the key objects queued for
 * sending: the send side of the key exchange, as the Python's Peer keeps it
 * in _block_start, _enqueue, _next_symbol and the peer-reset part of process.
 *
 * Time is counted in blocks.  Every era_blocks blocks this side moves to a
 * new generation, publishes its keys for it (an advert), and, in pq mode,
 * answers the peer's adverts (responses).  Key objects are repeated every
 * key_repeat_blocks blocks so that loss only delays the exchange.  A
 * generation is *used* for data once this side's gate object for it (the
 * response in pq, the advert in classical) first went out key_switch_blocks
 * blocks ago and the exchange is established; data is sealed under that
 * generation's key, key frames under the beacon key (pq) or the bootstrap
 * key.  Generations below the ones in use, minus keep_generations, are
 * forgotten.
 *
 * This is a state machine with no locking of its own: the peer layer holds
 * its lock around every call, from the sender thread at block start and from
 * the receive thread when key frames arrive.  No allocation, no recursion:
 * the Python's dicts and deque are fixed tables here.
 *
 * See src/ratchet.c.
 */

#ifndef RATCHET_H
#define RATCHET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "constants.h"
#include "keyframe.h"
#include "kx.h"

/* A key object this side has produced (_objs), with when it first went out (_first_sent). */
typedef struct {
    bool     used;
    uint8_t  kind;
    uint32_t gen;
    uint16_t length;
    uint8_t  data[KX_OBJ_MAX_BYTES];
    bool     first_sent_set;
    uint64_t first_sent;             /* the block in which it was first fragmented */
} obj_t;

/* An object queued for sending (_keyq), by value as the Python's deque holds it. */
typedef struct {
    uint8_t  kind;
    uint32_t gen;
    uint16_t length;
    uint8_t  data[KX_OBJ_MAX_BYTES];
} keyq_item_t;

/* A cached packet key (_okey). */
typedef struct {
    bool     valid;
    uint32_t gen;
    uint8_t  key[32];
} okey_t;

typedef struct {
    const kx_params_t *params;       /* the sending channel's schedule          */
    int64_t own_gen;                 /* -1 until the first block                 */
    int64_t gen_base, gen_anchor;    /* own_gen = base + (block - anchor) / era  */
    int64_t gen_target;              /* highest generation the peer advertised; -1 */
    int64_t in_used_max;             /* highest generation the peer sent data under; -1 */
    int64_t out_used;                /* the generation this side sends data under; -1 = bootstrap */
    bool    peer_has_beacon;         /* the peer has used a non-bootstrap key    */

    obj_t       objs[2 * OBJ_GENS];
    keyq_item_t keyq[KEYQ_SLOTS];
    unsigned    keyq_head, keyq_count;
    kf_frag_t   frag;                /* the object being fragmented (_frags)     */
    okey_t      okey_data, okey_beacon;
    bool        okey_invalidate;

    struct {
        uint64_t gen_jumps, key_symbols, key_bytes, keyq_full_drops, obj_evictions, no_keypair_holds;
        int64_t  max_used_gen_out;
    } stats;
} ratchet_t;

/* The two (generation, key) pairs a block is sealed under. */
typedef struct {
    uint32_t data_gen;    uint8_t data_key[32];     /* app, dummy and repair symbols */
    uint32_t beacon_gen;  uint8_t beacon_key[32];   /* key-frame symbols             */
} block_keys_t;

/** Fresh state: no generation yet, nothing queued. */
void ratchet_init(ratchet_t *rt, const kx_params_t *params);

/**
 * _block_start (the part under the lock): advances the generation schedule,
 * queues this side's adverts and repeats, chooses the generation to seal data
 * under, prunes, and reports which secrets the block's keys derive from.
 *
 * @param rt         the state
 * @param kx         the exchange
 * @param block_id   the block about to be built
 * @param ready      a ready key pair for a new generation, or NULL if none is available;
 *                   with none, a generation change is held until a later block
 * @param consumed   receives whether `ready` was installed
 * @param used       receives the data generation (GEN_NONE for bootstrap)
 * @param S          receives the data generation's secret (ZERO32 for bootstrap)
 * @param beacon_gen receives GEN_BEACON or GEN_NONE
 * @param beacon_S   receives the beacon secret or ZERO32
 */
void ratchet_block_start(ratchet_t *rt, kx_t *kx, uint64_t block_id, const kx_own_t *ready, bool *consumed,
                         uint32_t *used, uint8_t S[32], uint32_t *beacon_gen, uint8_t beacon_S[32]);

/**
 * The key-frame half of _next_symbol: if a fragment is due (starting the next
 * queued object when none is in progress), writes its body.
 *
 * @param rt           the state
 * @param block_id     the block being built (recorded as first_sent when an object starts)
 * @param key_allowed  the key_cap rule's verdict for this symbol
 * @param body         receives at most KF_HEADER_BYTES + frag_per_symbol bytes
 * @return the body length, or 0 when the symbol should carry data instead
 */
size_t ratchet_next_key_body(ratchet_t *rt, uint64_t block_id, bool key_allowed, uint8_t *body);

/** _enqueue: records an object and queues it for sending. */
void ratchet_enqueue(ratchet_t *rt, uint8_t kind, uint32_t gen, const uint8_t *data, size_t length);

/** @return whether (kind, gen) is in _objs */
bool ratchet_has_obj(const ratchet_t *rt, uint8_t kind, uint32_t gen);

/**
 * The send-side part of process's reaction to a new peer session: drop the
 * responses (they answered the old instance's adverts), forget when things
 * were sent so no generation is used until announced again, re-queue the
 * current adverts, and reset what was learned from the old peer.
 */
void ratchet_on_new_peer_session(ratchet_t *rt);

/** process: a packet authenticated under `used` tells us about the peer. */
void ratchet_note_peer_used(ratchet_t *rt, uint32_t used);

/**
 * The end of _block_start, outside the lock: the two packet keys, from the
 * cache when the generations have not changed.
 */
void ratchet_packet_keys(ratchet_t *rt, const uint8_t root[32], uint32_t used, const uint8_t S[32],
                         uint32_t beacon_gen, const uint8_t beacon_S[32], block_keys_t *out);

#endif /* RATCHET_H */
