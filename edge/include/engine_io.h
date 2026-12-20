/*
 * engine_io.h -- the engine's only access to the transmit side and the
 * receive side.
 *
 * The engine (peer_step in src/peer.c, PROTOCOL-edge.md 6.2) prepares each
 * era's keys.  It reaches the other two sides through these eight functions
 * alone.  They form two groups, one per side, which share nothing.
 *
 * Each function is one register or port of the FPGA's register map, named
 * in its comment.  None waits.
 *
 * This header is the interface, shared by every implementation.  Each
 * implementation has a header of its own, which defines the two handle
 * types and declares how to set them up, and one C file, which holds the
 * eight functions and that set-up.  A program links exactly one:
 *
 *   cdslink    engine_io_threads.h, src/engine_io_threads.c: the mailboxes
 *              of ring.h and atomic variables, shared with the transmit
 *              and receive threads
 *   the tests  tests/engine_io_links.h, tests/engine_io_links.c: a model
 *              of the FPGA's fixed-rate links (PROTOCOL-edge.md 6.3), which
 *              peer.h selects when ENGINE_IO_LINKS is defined
 *   the FPGA   (not yet written) memory-mapped registers, one block per
 *              diode; to test the RTL, a bridge to its simulation
 *              (docs/FPGA-PLAN-edge.md)
 *
 * Start-up is not here.  The keys, the first counter and its first limit
 * are set once, before either side runs (peer_start, for cdslink).
 */

#ifndef ENGINE_IO_H
#define ENGINE_IO_H

#include <stdbool.h>
#include <stdint.h>

#include "era.h"

typedef struct engine_io_tx engine_io_tx_t;   /* the transmit side, as the engine sees it */
typedef struct engine_io_rx engine_io_rx_t;   /* the receive side, as the engine sees it  */

/* ------------------------------------------------------------------------ */
/* The transmit side                                                        */
/* ------------------------------------------------------------------------ */

/**
 * Publishes an era's snapshot: the era, its data key, the next key and the
 * key material to send.  The transmit side takes the newest snapshot at an
 * era boundary and never waits for one.
 * Registers: SNAPSHOT, SNAPSHOT_PUBLISH.
 *
 * @param tx        the transmit side
 * @param snapshot  the snapshot; copied
 */
void engine_io_publish_snapshot(engine_io_tx_t *tx, const era_snapshot_t *snapshot);

/**
 * Reads the counter of the next packet to be sent.
 * Register: TX_COUNTER.
 *
 * @param tx  the transmit side
 * @return the counter
 */
uint64_t engine_io_tx_counter(const engine_io_tx_t *tx);

/**
 * Reads the era the transmit side is in.
 * Register: TX_ERA.
 *
 * @param tx  the transmit side
 * @return the era
 */
uint64_t engine_io_tx_era(const engine_io_tx_t *tx);

/**
 * Raises the counter limit by one reserve (2^COUNTER_RESERVE_LOG2
 * counters).  The transmit side sends nothing at or above the limit, and
 * nothing else moves it.  Call only once the new reserve is stored
 * (PROTOCOL-edge.md 5.1).
 * Register: COUNTER_LIMIT.
 *
 * @param tx  the transmit side
 */
void engine_io_raise_counter_limit(engine_io_tx_t *tx);

/* ------------------------------------------------------------------------ */
/* The receive side                                                         */
/* ------------------------------------------------------------------------ */

/**
 * Gives the receive side the key for one era of one run of the peer.
 * Register: ERA_KEY_PUT.
 *
 * @param rx   the receive side
 * @param key  the peer's run, the era and its key; copied
 * @return false if there was no room: the key is lost, and that era's
 *         packets will not open
 */
bool engine_io_put_era_key(engine_io_rx_t *rx, const era_key_t *key);

/**
 * Takes the next completed key object (an EK or a CT of the peer), oldest
 * first.
 * Register: KEY_OBJECT.
 *
 * @param rx      the receive side
 * @param object  receives the object; wipe it after use
 * @return false if there was none
 */
bool engine_io_take_key_object(engine_io_rx_t *rx, key_object_t *object);

/**
 * Reads the peer's high-water mark: the highest counter of the peer that
 * the receive side has spent (PROTOCOL-edge.md 4.2).
 * Register: RX_HIGH.
 *
 * @param rx    the receive side
 * @param high  receives the mark, if there is one
 * @return false if there is no mark yet
 */
bool engine_io_rx_high(const engine_io_rx_t *rx, uint64_t *high);

/**
 * Reads how many runs of the peer the receive side has adopted.
 * Register: RX_ADOPTIONS.
 *
 * @param rx  the receive side
 * @return the count, which only rises
 */
uint64_t engine_io_rx_adoptions(const engine_io_rx_t *rx);

#endif /* ENGINE_IO_H */
