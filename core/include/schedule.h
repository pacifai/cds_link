/*
 * schedule.h -- the once-per-era key schedule, shared by both links
 * (SPEC/PROTOCOL-edge.md 4.1, SPEC/PROTOCOL-guard.md 4).
 *
 * One end runs one schedule.  Each of its own eras it:
 *
 *   1. makes a fresh key pair for the direction it receives, publishing the
 *      public half, EK(era), and keeping the secret half for SCH_KEEP_DK eras;
 *   2. drops the peer's EK if it was last heard more than SCH_KEEP_DK - 1 eras
 *      ago (the peer has probably wiped its secret half);
 *   3. if a peer EK is held, replies to it: the result is the secret of the
 *      next era's key for the direction it sends, and the CT that carries it.
 *
 * Whenever a CT arrives from the peer, the end turns it into the secret of
 * that era's key for the direction it receives.
 *
 * The age in step 2 is counted in eras prepared, unless the caller keeps a
 * clock of its own (schedule_set_clock): an end that prepares its eras on a
 * thread that can fall behind, as the edge link's engine does, counts it on
 * a clock that keeps running while that thread stalls.
 *
 * The schedule deals in era secrets, not keys.  Turning a secret into a key
 * needs the run's root and a label, which differ between the links: the edge
 * link derives a ChaCha20-Poly1305 era key (kdf_packet_key), the guard an
 * AES-256-GCM cell key and nonce salt (kdf10_cell_key).  How EK and CT reach
 * the peer differs too: the edge link's carousel of key rows (edge/src/era.c),
 * the guard's control cells (guard/fw).  Neither concerns this file.
 *
 * All randomness comes from the caller as seeds, so tests can replay the
 * Python reference and the caller keeps entropy out of the data path.
 * Single-threaded; no allocation; no system calls.  See ../src/schedule.c.
 */

#ifndef SCHEDULE_H
#define SCHEDULE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "exchange.h"

enum {
    /*
     * SCH_KEEP_DK   Own receive keys kept, in own eras.  A CT can be used only
     *               while the secret half of the EK it answers is still held, so
     *               (SCH_KEEP_DK - 1) x era length must exceed the round trip of
     *               an EK and its CT (PROTOCOL-edge.md 4.1; formal/,
     *               Params.keep_dk_margin).
     */
    SCH_KEEP_DK = 3,

    /* A tag naming the peer run an EK arrived under: the edge link's 16-byte run id, zero-padded, or the guard's 32. */
    SCH_RUN_TAG_BYTES = 32
};

typedef struct {
    link_mode_t         mode;
    exchange_identity_t ident;                         /* this end's identity secrets, the peer's public keys */
    uint64_t            era;                           /* the newest era prepared                             */
    uint64_t            clock;                         /* the caller's clock, in its eras (schedule_set_clock);
                                                          0 if it keeps none                                  */
    struct {
        bool     used;
        uint64_t j;                                    /* the own era the key was made in                     */
        dk_t     dk;
    } dks[SCH_KEEP_DK + 1];                            /* one spare: era + 1 may be prepared before era - 2 ends */
    struct {
        bool     valid;
        uint64_t j;
        uint64_t heard_era;                            /* own era it was last received in, on the clock       */
        uint8_t  run_tag[SCH_RUN_TAG_BYTES];           /* the peer run it came from                           */
        uint8_t  ek[EX_EK_MAX_BYTES];
    } peer_ek;                                         /* the newest key the peer published                   */
    bool     have_next;                                /* a reply for era next_era was prepared               */
    uint64_t next_era;
    uint8_t  next_ss[32];                              /* the era secret of that reply                        */
    uint8_t  ct_next[EX_CT_OBJ_MAX_BYTES];             /* its CT object: j (8) || CT                          */
    size_t   ct_next_len;
    struct {
        uint64_t eras, eras_keyed, peer_eks, peer_cts, cts_unknown_key, cts_rejected, stale_peer_eks;
    } stats;
} schedule_t;

/* What one era's preparation produced. */
typedef struct {
    uint64_t era;
    uint8_t  ek[EX_EK_MAX_BYTES];                      /* EK(era), for the direction this end receives        */
    size_t   ek_len;
    uint8_t  ct_cur[EX_CT_OBJ_MAX_BYTES];              /* the CT object of this era's own key, prepared one   */
    size_t   ct_cur_len;                               /* era ago; length 0 if there was none                 */
    bool     have_next;                                /* a reply was made for era + 1                        */
    uint8_t  next_ss[32];                              /* its era secret: derive the key, then wipe           */
    uint8_t  ct_next[EX_CT_OBJ_MAX_BYTES];             /* its CT object                                       */
    size_t   ct_next_len;
} schedule_step_t;

/**
 * Sets up a schedule, empty, with its clock at 0.
 *
 * @param s      the schedule
 * @param mode   the exchange's mode
 * @param ident  this end's identity secrets and the peer's public keys; copied
 */
void schedule_init(schedule_t *s, link_mode_t mode, const exchange_identity_t *ident);

/**
 * Runs the once-per-era steps 1 to 3 for one of this end's eras.  Eras must
 * be prepared in order.
 *
 * @param s             the schedule
 * @param era           the era to prepare
 * @param keygen_seeds  EX_SEEDS_MAX seeds of 32 fresh random bytes
 * @param encaps_seeds  EX_SEEDS_MAX seeds of 32 fresh random bytes
 * @param out           receives the step; wipe it when done (it holds an era secret)
 * @return true, or false if key generation failed (ML-KEM's sampling cap, or
 *         the peer's static ML-KEM key is malformed); `out` is then unusable
 */
bool schedule_prepare(schedule_t *s, uint64_t era, const uint8_t keygen_seeds[][32],
                      const uint8_t encaps_seeds[][32], schedule_step_t *out);

/**
 * Takes a complete EK(j) from the peer, heard now (the later of the newest
 * era prepared and the clock).  It is kept if it is newer than the one held
 * or from a different peer run (whose numbers may be lower); a repeat of the
 * one held marks it as still current.  An EK of the wrong length is ignored.
 *
 * @param s        the schedule
 * @param run_tag  the peer run it arrived under
 * @param j        the peer's key number
 * @param ek       the key
 * @param length   its length; must be exchange_ek_bytes(mode)
 */
void schedule_on_peer_ek(schedule_t *s, const uint8_t run_tag[SCH_RUN_TAG_BYTES], uint64_t j,
                         const uint8_t *ek, size_t length);

/**
 * As schedule_on_peer_ek, for an EK that arrived earlier than it is handed
 * over: it is aged from `heard_era` on the clock (schedule_set_clock), so a
 * caller that was held up does not make an old key look fresh.
 *
 * @param s          the schedule
 * @param run_tag    the peer run it arrived under
 * @param j          the peer's key number
 * @param ek         the key
 * @param length     its length; must be exchange_ek_bytes(mode)
 * @param heard_era  the clock's era when the EK arrived
 */
void schedule_on_peer_ek_at(schedule_t *s, const uint8_t run_tag[SCH_RUN_TAG_BYTES], uint64_t j,
                            const uint8_t *ek, size_t length, uint64_t heard_era);

/**
 * Drops the peer EK held, for when the peer started a new run (its secret
 * half went with the old one).
 *
 * @param s  the schedule
 */
void schedule_forget_peer_ek(schedule_t *s);

/**
 * Takes a complete CT object (j (8) || CT) from the peer and, if own key j is
 * still held, recovers the era secret it carries.
 *
 * @param s       the schedule
 * @param obj     the object
 * @param length  its length; must be 8 + exchange_ct_bytes(mode)
 * @param ss      receives the 32-byte era secret: derive the key, then wipe
 * @return true if `ss` was produced; false for a wrong length, a key no
 *         longer held, or a CT that does not decapsulate
 */
bool schedule_on_peer_ct(schedule_t *s, const uint8_t *obj, size_t length, uint8_t ss[32]);

/**
 * Wipes the receive keys made before era - (SCH_KEEP_DK - 1), once own era
 * `era` has begun, so only the last SCH_KEEP_DK (and any prepared ahead) are
 * held.
 *
 * @param s    the schedule
 * @param era  the own era that has begun
 */
void schedule_retire(schedule_t *s, uint64_t era);

/**
 * Advances the clock the peer EK's age is counted on, for an end that may
 * prepare its eras late.  "Now" is then the later of this clock and the
 * newest era prepared: a held EK is dropped once now is more than
 * SCH_KEEP_DK - 1 past the era it was heard in, and schedule_on_peer_ek
 * stamps an EK with now.  Without a call only eras prepared count.
 *
 * @param s    the schedule
 * @param era  this end's era now, by the caller's clock; a lower value than
 *             before is ignored
 */
void schedule_set_clock(schedule_t *s, uint64_t era);

/**
 * Wipes every secret the schedule holds (the whole schedule).
 *
 * @param s  the schedule
 */
void schedule_wipe(schedule_t *s);

#endif /* SCHEDULE_H */
