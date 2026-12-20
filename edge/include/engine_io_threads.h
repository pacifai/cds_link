/*
 * engine_io_threads.h -- the part of the cdslink implementation of
 * engine_io.h that engine_io.h leaves open: what the two handles contain,
 * and how to set them up.  In cdslink the engine, the transmit side and the
 * receive side are three threads of one process.
 *
 * Each handle points to what the engine shares with one thread: mailboxes
 * (ring.h) and atomic variables of sender_t or receiver_t.  The two handles
 * share nothing.
 *
 * The handle types are defined here, not in the C file, because peer_t
 * holds both by value.  Only src/engine_io_threads.c uses their fields.
 */

#ifndef ENGINE_IO_THREADS_H
#define ENGINE_IO_THREADS_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "engine_io.h"
#include "era.h"
#include "receiver.h"
#include "ring.h"
#include "sender.h"

/* The transmit side. */
struct engine_io_tx {
    era_box_t        *box;             /* engine -> transmit thread: the newest snapshot        */
    _Atomic uint64_t *tx_counter;      /* sender_t.tx_counter                                   */
    _Atomic uint64_t *tx_era;          /* sender_t.tx_era                                       */
    _Atomic uint64_t *counter_limit;   /* sender_t.counter_limit, which only the engine writes  */
};

/* The receive side. */
struct engine_io_rx {
    ring_t           *keys;            /* engine -> receive thread: era keys                    */
    ring_t           *objects;         /* receive thread -> engine: key objects                 */
    _Atomic uint64_t *high;            /* receiver_t.high                                       */
    _Atomic bool     *have_high;       /* receiver_t.have_high                                  */
    _Atomic uint64_t *adoptions;       /* receiver_t.adoptions                                  */
};

/**
 * Points the transmit handle at the snapshot box and the sender.  Call
 * before the engine's first step; the sender need not have started.
 *
 * @param tx      the handle to set up
 * @param box     the snapshot box the transmit thread reads; initialized
 * @param sender  the sender; must outlive the handle
 */
void engine_io_threads_tx_init(engine_io_tx_t *tx, era_box_t *box, sender_t *sender);

/**
 * Points the receive handle at the two rings and the receiver.  Call before
 * the engine's first step; the receiver need not have started.
 *
 * @param rx        the handle to set up
 * @param keys      the ring the receive thread takes era keys from; initialized
 * @param objects   the ring the receive thread puts key objects in; initialized
 * @param receiver  the receiver; must outlive the handle
 */
void engine_io_threads_rx_init(engine_io_rx_t *rx, ring_t *keys, ring_t *objects, receiver_t *receiver);

#endif /* ENGINE_IO_THREADS_H */
