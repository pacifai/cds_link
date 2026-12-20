/*
 * engine_io_links.h -- the part of the link-model implementation of
 * engine_io.h that engine_io.h leaves open: what the two handles contain,
 * and how to set them up and run them.  Tests only: peer.h includes this
 * header in place of engine_io_threads.h when ENGINE_IO_LINKS is defined.
 *
 * The model is of the FPGA's fixed-rate links (PROTOCOL-edge.md 6.3;
 * formal/CdsLink/Links.lean), which join the engine to each diode in place
 * of cdslink's mailboxes:
 *
 *   - Time is cut into slots of LINKS_SLOT_NS.  Each diode counts its own.
 *   - In each slot a link moves one message from its sending side's queue
 *     to its receiving side's queue.  A full receiving queue drops its
 *     oldest message.  The sending side learns nothing of it.
 *   - A snapshot crosses in pieces of LINKS_PIECE_BYTES, one per slot.
 *   - The engine sees the status values as sampled at the last slot.
 *   - A raise of the counter limit takes effect at the next slot, one per
 *     slot.
 *   - The receive diode stamps a key object with its slot count, and the
 *     date the engine gets is the transmit counter less the object's age.
 *
 * The diode's side of each link is what the sender and receiver already
 * use: the snapshot box, the two rings and their atomic variables.  The
 * engine's side is in the handles.  The simulator calls the two tick
 * functions before anything reads or changes either side, so every slot
 * boundary is handled before the first event after it.
 */

#ifndef ENGINE_IO_LINKS_H
#define ENGINE_IO_LINKS_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "constants.h"
#include "engine_io.h"
#include "era.h"
#include "receiver.h"
#include "ring.h"
#include "sender.h"

enum {
    LINKS_SLOT_NS         = ENGINE_STEP_NS,   /* one slot: the engine's step, 1 ms                  */
    LINKS_PIECE_BYTES     = 4096,             /* of a snapshot, carried per slot                    */
    LINKS_OBJECT_QUEUE    = 4,                /* key objects the engine's queue holds, by default   */
    LINKS_KEY_QUEUE       = 4,                /* era keys the receive diode's queue holds, by default */
    LINKS_QUEUE_MAX       = 16,               /* the most either queue can be set to hold           */
    LINKS_RX_PHASE_NS     = 300 * 1000        /* the receive diode's slots start this much before the
                                                 transmit diode's: the two clocks are not aligned   */
};

/* The transmit side. */
struct engine_io_tx {
    era_box_t        *box;             /* the transmit diode's newest snapshot                        */
    _Atomic uint64_t *tx_counter;      /* sender_t.tx_counter                                         */
    _Atomic uint64_t *tx_era;          /* sender_t.tx_era                                             */
    _Atomic uint64_t *counter_limit;   /* sender_t.counter_limit                                      */
    uint64_t          slot;            /* the transmit diode's slot count                             */
    era_snapshot_t    waiting;         /* the engine's queue: the newest snapshot not yet sent        */
    bool              have_waiting;
    era_snapshot_t    crossing;        /* the snapshot on the link                                    */
    unsigned          pieces_left;     /* of `crossing`; 0: none on the link                          */
    uint64_t          seen_counter;    /* the transmit counter as sampled at the last slot            */
    uint64_t          seen_era;        /* the transmit era as sampled at the last slot                */
    unsigned          raises;          /* raises of the counter limit not yet in effect               */
    uint64_t          replaced;        /* snapshots replaced in the engine's queue before being sent  */
};

/* The receive side. */
struct engine_io_rx {
    ring_t           *keys;            /* the receive diode's queue of era keys                       */
    ring_t           *objects;         /* the receive diode's queue of key objects                    */
    _Atomic uint64_t *high;            /* receiver_t.high                                             */
    _Atomic bool     *have_high;       /* receiver_t.have_high                                        */
    _Atomic uint64_t *adoptions;       /* receiver_t.adoptions                                        */
    _Atomic uint64_t  slot;            /* the receive diode's slot count; the receiver stamps each
                                          key object with it (receiver_config_t.own_counter)          */
    unsigned          key_cap;         /* era keys the receive diode's queue holds                    */
    era_key_t         key_queue[LINKS_QUEUE_MAX];       /* the engine's queue of era keys, oldest first */
    unsigned          key_count;
    unsigned          object_cap;      /* key objects the engine's queue holds                        */
    key_object_t      object_queue[LINKS_QUEUE_MAX];    /* the engine's queue of key objects            */
    unsigned          object_count;
    uint64_t          seen_high;       /* the status values as sampled at the last slot               */
    bool              seen_have_high;
    uint64_t          seen_adoptions;
    const engine_io_tx_t *tx;          /* for dating a key object: the transmit counter as sampled    */
    long              packets_per_second;   /* this end's transmit rate, to turn an age into packets  */
    uint64_t          objects_lost;    /* key objects dropped at the engine's full queue              */
    uint64_t          keys_lost;       /* era keys dropped at the receive diode's full queue          */
};

/**
 * Points the transmit handle at the snapshot box and the sender, with
 * nothing on the link.
 *
 * @param tx      the handle to set up
 * @param box     the snapshot box the transmit side reads; initialized
 * @param sender  the sender; must outlive the handle
 * @param now_ns  the time, which fixes the slot count the diode starts at
 */
void engine_io_links_tx_init(engine_io_tx_t *tx, era_box_t *box, sender_t *sender, uint64_t now_ns);

/**
 * Points the receive handle at the two rings and the receiver, with nothing
 * on the links.  The queue lengths are LINKS_KEY_QUEUE and
 * LINKS_OBJECT_QUEUE unless the environment variables of the same names
 * give others (1 to the ring's slots, and 1 to LINKS_QUEUE_MAX).
 *
 * @param rx                  the handle to set up
 * @param keys                the ring the receive side takes era keys from
 * @param objects             the ring the receive side puts key objects in
 * @param receiver            the receiver; must outlive the handle
 * @param tx                  this end's transmit handle, read to date key objects
 * @param packets_per_second  this end's transmit rate
 * @param now_ns              the time, which fixes the slot count the diode starts at
 */
void engine_io_links_rx_init(engine_io_rx_t *rx, ring_t *keys, ring_t *objects, receiver_t *receiver,
                             const engine_io_tx_t *tx, long packets_per_second, uint64_t now_ns);

/**
 * Start-up, before the transmit side sends: delivers the snapshot the
 * engine has published and samples the status values, as the firmware waits
 * for its first snapshot to cross before it starts the transmit diode.
 *
 * @param tx  the transmit handle; the sender's counter and era are set
 */
void engine_io_links_tx_start(engine_io_tx_t *tx);

/**
 * Handles every slot boundary of the transmit diode up to now.  Call before
 * the engine steps and before the transmit side sends a packet.
 *
 * @param tx      the transmit handle
 * @param now_ns  the time
 */
void engine_io_links_tx_tick(engine_io_tx_t *tx, uint64_t now_ns);

/**
 * Handles every slot boundary of the receive diode up to now.  Call before
 * the engine steps and before the receive side takes a packet or a timeout.
 *
 * @param rx      the receive handle
 * @param now_ns  the time
 */
void engine_io_links_rx_tick(engine_io_rx_t *rx, uint64_t now_ns);

/**
 * Puts a key object straight into the engine's queue, as if it had just
 * crossed the link.  For scenarios that hand the engine an object of their
 * own making.
 *
 * @param rx      the receive handle
 * @param object  the object, stamped with the receive diode's slot count; copied
 */
void engine_io_links_hand_object(engine_io_rx_t *rx, const key_object_t *object);

#endif /* ENGINE_IO_LINKS_H */
