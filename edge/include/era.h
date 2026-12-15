/*
 * era.h -- the engine: the one part of a peer that holds secrets other than
 * K0 and the era keys, and the schedule of PROTOCOL-edge.md section 4.
 *
 * For the channel this peer sends, the engine prepares one snapshot per era
 * (era_snapshot_t): the era's data key, the key for the era after it (the
 * transmit thread's fallback if the next snapshot is late), and the carousel
 * of key-frame bodies the key rows cycle through: EK(g), CT(g), CT(g+1).  For
 * the channel this peer receives, it generates the key pair behind each
 * EK(g) and keeps the decapsulation keys of the last SCH_KEEP_DK eras, so that a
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
    uint64_t run_epoch;                               /* peer runs the receiver had adopted at completion;
                                                         below the engine's epoch, the run was replaced     */
    uint64_t heard_counter;                           /* this end's transmit counter at completion, so an EK
                                                         ages from its arrival (UINT64_MAX: from when taken) */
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
 * The engine: the schedule shared with the guard (../../core/include/schedule.h: the key pairs,
 * the peer's newest EK, the reply prepared for the next era) plus this link's run keys, which turn
 * an era secret into an era key, and the channel the carousel is cut for.
 */
typedef struct {
    schedule_t       sch;
    const channel_t *send;                            /* the channel this peer sends on                     */
    run_keys_t       keys;                            /* this peer's run                                    */
    uint8_t          next_key[32];                    /* K_{sch.next_era}, while sch.have_next              */
} engine_t;

/**
 * Sets up the engine for this peer's run.  No era is prepared yet.
 *
 * @param e      the engine
 * @param mode   classical or pq
 * @param send   the channel this peer sends on; must outlive the engine
 * @param keys   this peer's run keys (run id, root, K0); copied
 * @param ident  this end's identity secrets and the peer's identity public
 *               keys; copied
 */
void engine_init(engine_t *e, link_mode_t mode, const channel_t *send, const run_keys_t *keys,
                 const exchange_identity_t *ident);

/**
 * Prepares everything the transmit thread needs for one era
 * (PROTOCOL-edge.md 4.1): this era's data key, a fresh key pair whose EK
 * the peer will encapsulate to, an encapsulation to the peer's newest EK
 * (if one is held) for the next era's key, and the carousel that carries
 * them.  Eras must be prepared in order.
 *
 * @param e             the engine
 * @param era           the era to prepare
 * @param keygen_seeds  EX_SEEDS_MAX fresh random 32-byte seeds
 * @param encaps_seeds  EX_SEEDS_MAX fresh random 32-byte seeds
 * @param out           receives the snapshot
 * @return true, or false if ML-KEM rejected the seeds (retry with new
 *         ones); `out` is then unusable
 */
bool engine_prepare(engine_t *e, uint64_t era, const uint8_t keygen_seeds[][32], const uint8_t encaps_seeds[][32],
                    era_snapshot_t *out);

/**
 * Sets the clock used to age the peer's EK.  The clock follows the transmit
 * thread, not the engine, so a stalled engine does not keep an old EK alive.
 *
 * @param e    the engine
 * @param era  the era the engine should be preparing now; never decreases
 */
void engine_set_clock(engine_t *e, uint64_t era);

/**
 * Takes a public key EK(j) the peer sent, timed as heard now.
 *
 * It replaces the EK held if it is newer, or from a different peer run.  A
 * repeat of the EK held just marks it as still current.  An EK not heard for
 * SCH_KEEP_DK - 1 eras is dropped (the peer has likely wiped its private
 * key), and the next era falls back to K0.
 *
 * @param e       the engine
 * @param run_id  the peer run it arrived under
 * @param j       the peer's key number
 * @param ek      the key
 * @param length  its length; must be exchange_ek_bytes(mode)
 */
void engine_on_peer_ek(engine_t *e, const uint8_t run_id[RUN_ID_BYTES], uint64_t j, const uint8_t *ek, size_t length);

/**
 * Like engine_on_peer_ek(), but timed from when the EK arrived, so a late
 * engine does not mistake an old EK for a fresh one.
 *
 * @param e          the engine
 * @param run_id     the peer run it arrived under
 * @param j          the peer's key number
 * @param ek         the key
 * @param length     its length; must be exchange_ek_bytes(mode)
 * @param heard_era  the engine clock's reading when the EK arrived
 */
void engine_on_peer_ek_at(engine_t *e, const uint8_t run_id[RUN_ID_BYTES], uint64_t j, const uint8_t *ek,
                          size_t length, uint64_t heard_era);

/**
 * Drops the peer's EK, for when the peer has restarted (a new run): its old
 * private keys are gone, so eras stay under K0 until the new run's EK arrives.
 *
 * @param e  the engine
 */
void engine_forget_peer_ek(engine_t *e);

/**
 * Decapsulates a ciphertext the peer sent to this end's EK(j), giving the
 * key for one era of the peer's traffic.  The object does not say which
 * era; the caller has that from the key object's `num`.
 *
 * @param e          the engine
 * @param obj        the object: j (8 bytes) then the ciphertext
 * @param length     its length; must be 8 + exchange_ct_bytes(mode)
 * @param peer_root  the root of the peer's current run
 * @param key        receives the 32-byte era key
 * @return true if `key` was produced, false if EK(j)'s private key is no
 *         longer held or the ciphertext was rejected
 */
bool engine_on_peer_ct(engine_t *e, const uint8_t *obj, size_t length, const uint8_t peer_root[32], uint8_t key[32]);

/**
 * Wipes the private keys of old eras once the transmit thread reaches
 * `era`, keeping only the last SCH_KEEP_DK.  CTs to an older EK then fail.
 *
 * @param e    the engine
 * @param era  the era the transmit thread is sending in
 */
void engine_retire(engine_t *e, uint64_t era);

/**
 * Wipes every secret the engine holds.
 *
 * @param e  the engine
 */
void engine_wipe(engine_t *e);

/**
 * Counts the fragments in one carousel cycle (EK, CT, CT).  An era must
 * have room for two cycles: era_blocks * key_rows >= 2 * cycle.
 *
 * @param channel  the channel
 * @param mode     classical or pq
 * @return fragments per cycle
 */
unsigned era_carousel_fragments(const channel_t *channel, link_mode_t mode);

/**
 * Scales a channel preset to another packet rate, keeping each era the
 * same length in seconds (PROTOCOL-edge.md 3.1).  Eras never shrink below
 * two carousel cycles.  Both ends must use the same rate for a channel
 * (the sender's --pps, the receiver's --peer-pps) to agree on its eras.
 *
 * @param preset  CHANNEL_FORWARD or CHANNEL_BACKWARD
 * @param pps     the channel's packets per second, at least 1
 * @param out     receives the preset with era_blocks for that rate
 * @return true, or false if an era would need more blocks than era_blocks
 *         can hold
 */
bool era_channel_at_rate(const channel_t *preset, long pps, channel_t *out);

#endif /* ERA_H */
