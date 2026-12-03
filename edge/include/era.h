/*
 * era.h -- the engine: the one part of a peer that holds secrets other than
 * packet keys, and the schedule of PROTOCOL-edge.md section 4.
 *
 * For the channel this peer sends, the engine prepares one snapshot per era
 * (era_snapshot_t): the era's data key, the key for the era after it (the
 * transmit thread's fallback if the next snapshot is late), and the carousel
 * of key-frame bodies the key rows cycle through: EK(g), CT(g), CT(g+1).  For
 * the channel this peer receives, it generates the key pair behind each
 * EK(g) and keeps the decapsulation keys of the last KEEP_DK eras, so that a
 * peer's CT(g', j) can be turned into that era's key.
 *
 * All randomness and all X25519, ML-KEM and HKDF work happen here, never on
 * the paced transmit thread.  The engine is single-threaded; the peer (see
 * peer.h) feeds it from mailboxes.  See src/era.c.
 */

#ifndef ERA_H
#define ERA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "channel.h"
#include "constants.h"
#include "exchange.h"
#include "ring.h"
#include "schedule.h"
#include "session.h"

/* What the transmit thread needs for one era of its channel. */
typedef struct {
    uint64_t era;
    uint8_t  data_key[32];                            /* K_era, or K0 if no peer key was known           */
    uint8_t  next_key[32];                            /* K_{era+1}, or K0: used if the next snapshot is late */
    unsigned frag_count;                              /* carousel bodies, 1 .. CAROUSEL_FRAGS_MAX          */
    uint16_t frag_len[CAROUSEL_FRAGS_MAX];
    uint8_t  frags[CAROUSEL_FRAGS_MAX][FRAG_BODY_BYTES_MAX];
} era_snapshot_t;

/* The engine publishes snapshots here; the transmit thread reads the latest at an era boundary. */
typedef SNAPSHOT_BOX(era_snapshot_t) era_box_t;

/* A completed key object, from the receive thread to the engine. */
typedef struct {
    uint8_t  run_id[RUN_ID_BYTES];                    /* the peer run it arrived under                      */
    uint8_t  peer_root[32];                           /* that run's root, for deriving the era key          */
    uint64_t run_epoch;                               /* the receiver's count of peer runs adopted when it was
                                                         completed: a lower epoch than the engine has seen
                                                         means the object belongs to a run since replaced */
    uint64_t heard_counter;                           /* this end's transmit counter when it was completed:
                                                         when it arrived, in this end's time, so that the
                                                         engine ages an EK from its arrival however late it
                                                         takes it (UINT64_MAX: not known; aged from its taking) */
    uint8_t  kind;                                    /* K_EK or K_CT                                       */
    uint64_t num;
    uint16_t length;
    uint8_t  bytes[KEY_OBJ_MAX_BYTES];
} key_object_t;

/* An era key, from the engine to the receive thread. */
typedef struct {
    uint8_t  run_id[RUN_ID_BYTES];                    /* the peer run it belongs to                         */
    uint64_t era;
    uint8_t  key[32];
} era_key_t;

/*
 * The engine is the shared schedule (../../core/include/schedule.h: the key pairs, the peer's
 * newest EK, the reply prepared for the next era, the counters) plus what belongs to this link:
 * the run's keys, which turn an era secret into a packet key, and the channel, whose key rows
 * the carousel is cut for.
 */
typedef struct {
    schedule_t       sch;
    const channel_t *send;                            /* the channel this peer sends on                     */
    run_keys_t       keys;                            /* this peer's run                                    */
    uint8_t          next_key[32];                    /* K_{sch.next_era}, while sch.have_next              */
} engine_t;

/**
 * Sets up the engine for this peer's run.
 *
 * @param e     the engine
 * @param mode  classical or pq
 * @param send  the channel this peer sends on
 * @param keys     this peer's run keys (run id, root, K0)
 * @param ident    this end's identity secrets and the peer's identity public keys
 *                 (X25519, and the static ML-KEM keys in pq mode); copied
 */
void engine_init(engine_t *e, link_mode_t mode, const channel_t *send, const run_keys_t *keys,
                 const exchange_identity_t *ident);

/**
 * Peer._era_start: prepares the snapshot for one era of the sending channel
 * (PROTOCOL-edge.md 4.1): a fresh key pair for the receive direction, an
 * encapsulation to the peer's newest EK for era + 1 if one is held, and the
 * carousel.  Eras must be prepared in order.
 *
 * @param e             the engine
 * @param era           the era to prepare
 * @param keygen_seeds  SEEDS_MAX seeds of 32 fresh random bytes
 * @param encaps_seeds  SEEDS_MAX seeds of 32 fresh random bytes
 * @param out           receives the snapshot
 * @return true, or false if key generation failed (ML-KEM's sampling cap); `out` is then unusable
 */
bool engine_prepare(engine_t *e, uint64_t era, const uint8_t keygen_seeds[][32], const uint8_t encaps_seeds[][32],
                    era_snapshot_t *out);

/**
 * Sets the engine's clock for the age of the peer's EK (schedule_set_clock):
 * the era it would be preparing now given where the transmit thread is,
 * which keeps running while the engine is held up.
 *
 * @param e    the engine
 * @param era  that era; it never goes back
 */
void engine_set_clock(engine_t *e, uint64_t era);

/**
 * A complete EK(j) arrived from the peer: kept if it is newer than the one
 * held, or from a different peer run (whose numbers may be lower); a repeat
 * of the one held marks it as still current.  An EK not heard for
 * KEEP_DK - 1 own eras is dropped at the next era start (the peer has likely
 * wiped its key), so that era is under K0 rather than a key the peer lacks.
 * It is taken as heard now (the later of the clock and the newest era
 * prepared); engine_on_peer_ek_at takes the time it arrived.
 *
 * @param e       the engine
 * @param run_id  the peer run it arrived under
 * @param j       the peer's key number
 * @param ek      the key
 * @param length  its length; must be exchange_ek_bytes(mode)
 */
void engine_on_peer_ek(engine_t *e, const uint8_t run_id[RUN_ID_BYTES], uint64_t j, const uint8_t *ek, size_t length);

/**
 * As engine_on_peer_ek, for an EK that arrived when the engine's clock read
 * `heard_era`: it ages from then, however late the engine takes it.
 */
void engine_on_peer_ek_at(engine_t *e, const uint8_t run_id[RUN_ID_BYTES], uint64_t j, const uint8_t *ek,
                          size_t length, uint64_t heard_era);

/**
 * The receiver adopted a new run of the peer: the peer's EK on hand belongs
 * to its old run, whose decapsulation keys are gone with it, so it is
 * dropped and the next era stays under K0 until the new run's EK arrives
 * (the Python's `_adopt` does the same).
 *
 * @param e  the engine
 */
void engine_forget_peer_ek(engine_t *e);

/**
 * A complete CT object (j(8) || CT) arrived from the peer: if the key j is
 * held, the era key it carries is derived under the peer's run.  Which era
 * the key is for is the frame's `num`, which the caller keeps with the key.
 *
 * @param e          the engine
 * @param obj        the object
 * @param length     its length; must be 8 + exchange_ct_bytes(mode)
 * @param peer_root  the root of the peer's current run
 * @param key        receives the 32-byte era key
 * @return true if `key` was produced
 */
bool engine_on_peer_ct(engine_t *e, const uint8_t *obj, size_t length, const uint8_t peer_root[32], uint8_t key[32]);

/**
 * The fragments of one carousel cycle on a channel (EK, CT, CT), for checking
 * that an era has room for two of them: era_blocks * key_rows >= 2 * cycle.
 *
 * @param channel  the channel
 * @param mode     the mode
 * @return fragments per cycle
 */
unsigned era_carousel_fragments(const channel_t *channel, link_mode_t mode);

/**
 * A channel preset at another packet rate (PROTOCOL-edge.md 3.1, "Eras at other rates").  Eras keep
 * the preset's length in seconds: era_blocks = round(preset era_blocks x pps / preset pps), and
 * at least the blocks two carousel passes need in the more demanding mode, so both modes and
 * both ends derive the same value.  At the preset rate it is the preset.  Both ends must derive
 * a channel's eras from the same rate: its sender's --pps, the receiver's --peer-pps.
 *
 * @param preset  CHANNEL_FORWARD or CHANNEL_BACKWARD
 * @param pps     the channel's packets per second, at least 1
 * @param out     receives the preset with era_blocks for that rate
 * @return true, or false if the eras would need more blocks than era_blocks can hold
 */
bool era_channel_at_rate(const channel_t *preset, long pps, channel_t *out);

/**
 * The transmit thread has entered own era `era`: wipes the decapsulation keys
 * of eras before era - (KEEP_DK - 1), so exactly KEEP_DK are held from here
 * on (one more exists only between preparing an era and reaching it).
 *
 * @param e    the engine
 * @param era  the era in progress
 */
void engine_retire(engine_t *e, uint64_t era);

/** Wipes every secret the engine holds. */
void engine_wipe(engine_t *e);

#endif /* ERA_H */
