/*
 * engine_io_links.c -- the link-model implementation of engine_io.h: its
 * eight functions, and the set-up and tick functions of engine_io_links.h.
 * Single-threaded: the simulator runs the engine and both diodes in turn.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bytes.h"
#include "constants.h"
#include "engine_io.h"
#include "engine_io_links.h"

/* The slots a snapshot takes to cross: its era, two keys and carousel bodies, in pieces. */
static unsigned snapshot_pieces(const era_snapshot_t *snapshot)
{
    size_t bytes = sizeof snapshot->era + sizeof snapshot->data_key + sizeof snapshot->next_key;
    for (unsigned i = 0; i < snapshot->frag_count; i++) {
        bytes += sizeof snapshot->frag_len[i] + snapshot->frag_len[i];
    }
    return (unsigned)((bytes + LINKS_PIECE_BYTES - 1) / LINKS_PIECE_BYTES);
}

/* The transmit diode takes the snapshot that has crossed. */
static void deliver_snapshot(engine_io_tx_t *tx)
{
    snapshot_box_write(tx->box, &tx->crossing);
    secure_zero(&tx->crossing, sizeof tx->crossing);
    tx->pieces_left = 0;
}

/* The engine sees the transmit counter and era as they are now. */
static void sample_tx(engine_io_tx_t *tx)
{
    tx->seen_counter = atomic_load(tx->tx_counter);
    tx->seen_era     = atomic_load(tx->tx_era);
}

/* A queue length from the environment, or the default; exits on a value out of range. */
static unsigned queue_length(const char *name, unsigned fallback, unsigned most)
{
    const char *text = getenv(name);
    if (text == NULL) {
        return fallback;
    }
    long value = strtol(text, NULL, 10);
    if (value < 1 || value > (long)most) {
        fprintf(stderr, "%s must be from 1 to %u\n", name, most);
        exit(2);
    }
    return (unsigned)value;
}

void engine_io_links_tx_init(engine_io_tx_t *tx, era_box_t *box, sender_t *sender, uint64_t now_ns)
{
    memset(tx, 0, sizeof *tx);
    tx->box           = box;
    tx->tx_counter    = &sender->tx_counter;
    tx->tx_era        = &sender->tx_era;
    tx->counter_limit = &sender->counter_limit;
    tx->slot          = now_ns / LINKS_SLOT_NS;
}

void engine_io_links_rx_init(engine_io_rx_t *rx, ring_t *keys, ring_t *objects, receiver_t *receiver,
                             const engine_io_tx_t *tx, long packets_per_second, uint64_t now_ns)
{
    memset(rx, 0, sizeof *rx);
    rx->keys               = keys;
    rx->objects            = objects;
    rx->high               = &receiver->high;
    rx->have_high          = &receiver->have_high;
    rx->adoptions          = &receiver->adoptions;
    rx->tx                 = tx;
    rx->packets_per_second = packets_per_second;
    rx->key_cap            = queue_length("LINKS_KEY_QUEUE", LINKS_KEY_QUEUE, keys->slots);
    rx->object_cap         = queue_length("LINKS_OBJECT_QUEUE", LINKS_OBJECT_QUEUE, LINKS_QUEUE_MAX);
    atomic_init(&rx->slot, (now_ns + LINKS_RX_PHASE_NS) / LINKS_SLOT_NS);
}

void engine_io_links_tx_start(engine_io_tx_t *tx)
{
    if (tx->have_waiting) {
        tx->crossing     = tx->waiting;
        tx->have_waiting = false;
        secure_zero(&tx->waiting, sizeof tx->waiting);
        deliver_snapshot(tx);
    }
    sample_tx(tx);
}

/* One slot boundary of the transmit diode. */
static void tx_slot(engine_io_tx_t *tx)
{
    /* The snapshot link: one piece. */
    if (tx->pieces_left == 0 && tx->have_waiting) {
        tx->crossing     = tx->waiting;
        tx->pieces_left  = snapshot_pieces(&tx->crossing);
        tx->have_waiting = false;
        secure_zero(&tx->waiting, sizeof tx->waiting);
    }
    if (tx->pieces_left > 0 && --tx->pieces_left == 0) {
        deliver_snapshot(tx);
    }
    /* The counter limit: one raise. */
    if (tx->raises > 0) {
        atomic_fetch_add(tx->counter_limit, (uint64_t)1 << COUNTER_RESERVE_LOG2);
        tx->raises--;
    }
    sample_tx(tx);
    tx->slot++;
}

void engine_io_links_tx_tick(engine_io_tx_t *tx, uint64_t now_ns)
{
    while (tx->slot < now_ns / LINKS_SLOT_NS) {
        tx_slot(tx);
    }
}

void engine_io_links_hand_object(engine_io_rx_t *rx, const key_object_t *object)
{
    if (rx->object_count == rx->object_cap) {
        rx->object_count--;
        memmove(&rx->object_queue[0], &rx->object_queue[1], rx->object_count * sizeof rx->object_queue[0]);
        rx->objects_lost++;
    }
    rx->object_queue[rx->object_count++] = *object;
}

/* One slot boundary of the receive diode. */
static void rx_slot(engine_io_rx_t *rx)
{
    /* The era-key link: the engine's oldest key goes to the diode's queue, whose oldest goes if it is full. */
    if (rx->key_count > 0) {
        era_key_t key;
        if (atomic_load(&rx->keys->put_count) - atomic_load(&rx->keys->take_count) >= rx->key_cap) {
            ring_take(rx->keys, &key);
            rx->keys_lost++;
        }
        ring_put(rx->keys, &rx->key_queue[0]);
        rx->key_count--;
        memmove(&rx->key_queue[0], &rx->key_queue[1], rx->key_count * sizeof rx->key_queue[0]);
        secure_zero(&rx->key_queue[rx->key_count], sizeof rx->key_queue[0]);
        secure_zero(&key, sizeof key);
    }
    /* The key-object link: the diode's oldest object goes to the engine's queue, whose oldest goes if it is full. */
    key_object_t object;
    if (ring_take(rx->objects, &object)) {
        engine_io_links_hand_object(rx, &object);
    }
    secure_zero(&object, sizeof object);
    /* The status values. */
    rx->seen_have_high = atomic_load(rx->have_high);
    rx->seen_high      = atomic_load(rx->high);
    rx->seen_adoptions = atomic_load(rx->adoptions);
    atomic_store(&rx->slot, atomic_load(&rx->slot) + 1);
}

void engine_io_links_rx_tick(engine_io_rx_t *rx, uint64_t now_ns)
{
    while (atomic_load(&rx->slot) < (now_ns + LINKS_RX_PHASE_NS) / LINKS_SLOT_NS) {
        rx_slot(rx);
    }
}

/* ------------------------------------------------------------------------ */
/* The transmit side                                                        */
/* ------------------------------------------------------------------------ */

void engine_io_publish_snapshot(engine_io_tx_t *tx, const era_snapshot_t *snapshot)
{
    if (tx->have_waiting) {
        tx->replaced++;          /* the engine's queue holds one: the newest */
    }
    tx->waiting      = *snapshot;
    tx->have_waiting = true;
}

uint64_t engine_io_tx_counter(const engine_io_tx_t *tx)
{
    return tx->seen_counter;
}

uint64_t engine_io_tx_era(const engine_io_tx_t *tx)
{
    return tx->seen_era;
}

void engine_io_raise_counter_limit(engine_io_tx_t *tx)
{
    tx->raises++;
}

/* ------------------------------------------------------------------------ */
/* The receive side                                                         */
/* ------------------------------------------------------------------------ */

bool engine_io_put_era_key(engine_io_rx_t *rx, const era_key_t *key)
{
    if (rx->key_count == LINKS_QUEUE_MAX) {
        return false;            /* the engine's own queue is full, which it can see */
    }
    rx->key_queue[rx->key_count++] = *key;
    return true;
}

bool engine_io_take_key_object(engine_io_rx_t *rx, key_object_t *object)
{
    if (rx->object_count == 0) {
        return false;
    }
    *object = rx->object_queue[0];
    rx->object_count--;
    memmove(&rx->object_queue[0], &rx->object_queue[1], rx->object_count * sizeof rx->object_queue[0]);
    secure_zero(&rx->object_queue[rx->object_count], sizeof rx->object_queue[0]);

    /* The date.  The receive diode stamped the object with its slot count.  Its age is that diode's slot
     * count now less the stamp; the date is the transmit counter, as sampled, less the packets sent in
     * that time (rounded down, so the date is never earlier than the age gives). */
    if (object->heard_counter != UINT64_MAX) {
        uint64_t now     = atomic_load(&rx->slot);
        uint64_t age     = now > object->heard_counter ? now - object->heard_counter : 0;
        uint64_t packets = age * LINKS_SLOT_NS * (uint64_t)rx->packets_per_second / NANOSECONDS_PER_SECOND;
        uint64_t counter = rx->tx->seen_counter;
        object->heard_counter = counter > packets ? counter - packets : 0;
    }
    return true;
}

bool engine_io_rx_high(const engine_io_rx_t *rx, uint64_t *high)
{
    if (!rx->seen_have_high) {
        return false;
    }
    *high = rx->seen_high;
    return true;
}

uint64_t engine_io_rx_adoptions(const engine_io_rx_t *rx)
{
    return rx->seen_adoptions;
}
