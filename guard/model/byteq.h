/*
 * byteq.h -- a fixed-size first-in, first-out queue of bytes: the model of a
 * hardware FIFO.  The datapath keeps whole TLPs in these, so a reader can
 * always look at a complete header.  Single-threaded; the caller checks
 * room before putting and content before taking.
 */

#ifndef BYTEQ_H
#define BYTEQ_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "bytes.h"
#include "guard_constants.h"

_Static_assert((TLP_QUEUE_BYTES & (TLP_QUEUE_BYTES - 1)) == 0, "the queue size is a power of two");
_Static_assert(TLP_QUEUE_BYTES >= RX_WINDOW_BYTES + TLP_BYTES_MAX, "a queue holds a full receive window");

typedef struct {
    size_t  head;                       /* index of the oldest byte */
    size_t  used;                       /* bytes held               */
    uint8_t mem[TLP_QUEUE_BYTES];
} byteq_t;

/**
 * Appends bytes at the tail.
 *
 * The caller has checked byteq_room() first; nothing here does.
 *
 * @param q    the queue
 * @param src  the bytes
 * @param n    how many; at most byteq_room(q)
 */
static inline void byteq_put(byteq_t *q, const uint8_t *src, size_t n)
{
    size_t at    = (q->head + q->used) & (TLP_QUEUE_BYTES - 1);
    size_t first = TLP_QUEUE_BYTES - at < n ? TLP_QUEUE_BYTES - at : n;
    memcpy(q->mem + at, src, first);
    memcpy(q->mem, src + first, n - first);
    q->used += n;
}

/**
 * Copies bytes out of the queue without removing them.
 *
 * @param q       the queue
 * @param offset  where to start, counted from the oldest byte
 * @param dst     receives `n` bytes
 * @param n       how many; offset + n must not exceed the bytes held
 */
static inline void byteq_peek(const byteq_t *q, size_t offset, uint8_t *dst, size_t n)
{
    size_t at    = (q->head + offset) & (TLP_QUEUE_BYTES - 1);
    size_t first = TLP_QUEUE_BYTES - at < n ? TLP_QUEUE_BYTES - at : n;
    memcpy(dst, q->mem + at, first);
    memcpy(dst + first, q->mem, n - first);
}

/**
 * Removes the oldest bytes.
 *
 * @param q  the queue
 * @param n  how many; at most the bytes held
 */
static inline void byteq_drop(byteq_t *q, size_t n)
{
    q->head = (q->head + n) & (TLP_QUEUE_BYTES - 1);
    q->used -= n;
}

/**
 * Tells how much more the queue can take.
 *
 * @param q  the queue
 * @return bytes that can still be put
 */
static inline size_t byteq_room(const byteq_t *q)
{
    return TLP_QUEUE_BYTES - q->used;
}

/**
 * Empties the queue and wipes what it held.
 *
 * @param q  the queue
 */
static inline void byteq_clear(byteq_t *q)
{
    secure_zero(q, sizeof *q);
}

#endif /* BYTEQ_H */
