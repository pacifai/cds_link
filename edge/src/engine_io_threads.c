/*
 * engine_io_threads.c -- the cdslink implementation of engine_io.h: its
 * eight functions, and the two set-up functions of engine_io_threads.h.
 * Each of the eight is one load, one store or one mailbox operation; none
 * waits or takes a lock.
 */

#include "constants.h"
#include "engine_io.h"
#include "engine_io_threads.h"

void engine_io_threads_tx_init(engine_io_tx_t *tx, era_box_t *box, sender_t *sender)
{
    tx->box           = box;
    tx->tx_counter    = &sender->tx_counter;
    tx->tx_era        = &sender->tx_era;
    tx->counter_limit = &sender->counter_limit;
}

void engine_io_threads_rx_init(engine_io_rx_t *rx, ring_t *keys, ring_t *objects, receiver_t *receiver)
{
    rx->keys      = keys;
    rx->objects   = objects;
    rx->high      = &receiver->high;
    rx->have_high = &receiver->have_high;
    rx->adoptions = &receiver->adoptions;
}

/* ------------------------------------------------------------------------ */
/* The transmit side                                                        */
/* ------------------------------------------------------------------------ */

void engine_io_publish_snapshot(engine_io_tx_t *tx, const era_snapshot_t *snapshot)
{
    snapshot_box_write(tx->box, snapshot);
}

uint64_t engine_io_tx_counter(const engine_io_tx_t *tx)
{
    return atomic_load(tx->tx_counter);
}

uint64_t engine_io_tx_era(const engine_io_tx_t *tx)
{
    return atomic_load(tx->tx_era);
}

void engine_io_raise_counter_limit(engine_io_tx_t *tx)
{
    atomic_fetch_add(tx->counter_limit, (uint64_t)1 << COUNTER_RESERVE_LOG2);
}

/* ------------------------------------------------------------------------ */
/* The receive side                                                         */
/* ------------------------------------------------------------------------ */

bool engine_io_put_era_key(engine_io_rx_t *rx, const era_key_t *key)
{
    return ring_put(rx->keys, key);
}

bool engine_io_take_key_object(engine_io_rx_t *rx, key_object_t *object)
{
    return ring_take(rx->objects, object);
}

bool engine_io_rx_high(const engine_io_rx_t *rx, uint64_t *high)
{
    if (!atomic_load(rx->have_high)) {
        return false;
    }
    *high = atomic_load(rx->high);
    return true;
}

uint64_t engine_io_rx_adoptions(const engine_io_rx_t *rx)
{
    return atomic_load(rx->adoptions);
}
