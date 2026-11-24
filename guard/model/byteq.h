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

/** @return bytes that can still be put */
static inline size_t byteq_room(const byteq_t *q)
{
    return TLP_QUEUE_BYTES - q->used;
}

/** Appends `n` bytes; the caller has checked byteq_room(). */
static inline void byteq_put(byteq_t *q, const uint8_t *src, size_t n)
{
    size_t at    = (q->head + q->used) & (TLP_QUEUE_BYTES - 1);
    size_t first = TLP_QUEUE_BYTES - at < n ? TLP_QUEUE_BYTES - at : n;
    memcpy(q->mem + at, src, first);
    memcpy(q->mem, src + first, n - first);
    q->used += n;
}

/** Copies `n` bytes starting `offset` bytes from the oldest, without removing them; offset + n <= used. */
static inline void byteq_peek(const byteq_t *q, size_t offset, uint8_t *dst, size_t n)
{
    size_t at    = (q->head + offset) & (TLP_QUEUE_BYTES - 1);
    size_t first = TLP_QUEUE_BYTES - at < n ? TLP_QUEUE_BYTES - at : n;
    memcpy(dst, q->mem + at, first);
    memcpy(dst + first, q->mem, n - first);
}

/** Removes the oldest `n` bytes; n <= used. */
static inline void byteq_drop(byteq_t *q, size_t n)
{
    q->head = (q->head + n) & (TLP_QUEUE_BYTES - 1);
    q->used -= n;
}

/** Empties the queue and wipes what it held. */
static inline void byteq_clear(byteq_t *q)
{
    secure_zero(q, sizeof *q);
}

#endif /* BYTEQ_H */
