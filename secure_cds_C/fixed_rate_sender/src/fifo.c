/*
 * fifo.c -- see fifo.h for what the FIFO does.  This file is how.
 *
 * Two counters describe the FIFO: `enqueue_count` and `dequeue_count`, the
 * number of items ever put in and ever taken out.  They only count up,
 * wrapping from the data structure max (e.g., 4,294,967,295) to 0.  From them:
 *
 *   enqueue_count - dequeue_count   items waiting (work even across a wrap)
 *   enqueue_count % FIFO_SLOTS  => location of the next write
 *   dequeue_count % FIFO_SLOTS  => location of the next read
 *
 * FIFO_SLOTS is a factor of the data structure max so that overflowing
 * on wrap-around still works.
 *
 * @requires  Each counter is written by one thread *only*, so no lock is
 *  needed: at most one thread enqueues and at most one thread dequeues at
 *  any time.  The caller guarantees this; the FIFO does not check it.  (In
 *  the sender, main enqueues and the pacer thread dequeues.)  A thread may
 *  read a stale value of the other's counter; that only makes the FIFO look
 *  fuller to the enqueuer, or emptier to the dequeuer, than it is.
 */
#include <string.h>

#include "fifo.h"

/* ------------------------------------------------------------------------ */
/* Public functions                                                         */
/* ------------------------------------------------------------------------ */

void fifo_init(fifo_t *fifo)
{
    memset(fifo->slots, 0, sizeof fifo->slots);
    atomic_init(&fifo->enqueue_count, 0);
    atomic_init(&fifo->dequeue_count, 0);
}

fifo_result_t fifo_enqueue(fifo_t *fifo, const uint8_t *data, size_t length)
{
    if (length > PAYLOAD_BYTES) {
        return DATA_TOO_LONG;
    }

    uint32_t enqueue_count = atomic_load(&fifo->enqueue_count);
    uint32_t dequeue_count = atomic_load(&fifo->dequeue_count);
    if (enqueue_count - dequeue_count >= FIFO_SLOTS) {
        return FIFO_FULL;
    }

    /*
     * Fill the slot.  The rest of data[] is zeroed, so that bytes left in
     * this slot by an earlier, longer item are never sent.
     */
    fifo_item_t *slot = &fifo->slots[enqueue_count % FIFO_SLOTS];
    slot->kind   = KIND_DATA;
    slot->length = (uint16_t)length;
    if (length > 0) {
        memcpy(slot->data, data, length);
    }
    memset(slot->data + length, 0, PAYLOAD_BYTES - length);

    /* Publish last: the dequeuer may read the slot the moment the counter moves. */
    atomic_store(&fifo->enqueue_count, enqueue_count + 1);
    return FIFO_ENQUEUED;
}

void fifo_dequeue(fifo_t *fifo, fifo_item_t *item)
{
    uint32_t dequeue_count = atomic_load(&fifo->dequeue_count);
    uint32_t enqueue_count = atomic_load(&fifo->enqueue_count);

    if (dequeue_count == enqueue_count) {
        /* Empty: produce a dummy.  Every field zero; KIND_DUMMY is 0 too. */
        memset(item, 0, sizeof *item);
        item->kind = KIND_DUMMY;
        return;
    }

    *item = fifo->slots[dequeue_count % FIFO_SLOTS];

    /* Release last: the enqueuer may reuse the slot the moment the counter moves. */
    atomic_store(&fifo->dequeue_count, dequeue_count + 1);
}

uint32_t fifo_count(fifo_t *fifo)
{
    /* Read `dequeue_count` first: if the other thread moves between the two reads, the result errs high, never negative. */
    uint32_t dequeue_count = atomic_load(&fifo->dequeue_count);
    uint32_t enqueue_count = atomic_load(&fifo->enqueue_count);
    return enqueue_count - dequeue_count;
}
