/*
 * stream.h -- the byte stream between the application and the sender.
 *
 * The link carries a byte stream: whatever the application writes is sent,
 * in order, cut into symbols at whatever boundaries the ticks happen to
 * fall on (the Python reference's `_take`).  This ring buffer is where the
 * bytes wait.  One thread writes and one thread takes; no locks are needed
 * and neither call ever blocks:
 *
 *   stream_write   stores as many of the offered bytes as fit, and says how many.
 *   stream_take    removes up to the requested number of bytes, and says how many;
 *                  0 when the stream is empty, which is how a tick becomes a decoy.
 *
 * See src/stream.c for how the two counters make this safe without locks.
 */

#ifndef STREAM_H
#define STREAM_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#include "constants.h"   /* STREAM_BYTES */

/* The stream.  Set up with stream_init(); treat the fields as private. */
typedef struct {
    uint8_t          bytes[STREAM_BYTES];
    _Atomic uint32_t write_count;   /* bytes ever written; written by the writing thread only */
    _Atomic uint32_t read_count;    /* bytes ever taken; written by the taking thread only    */
} stream_t;

/**
 * Empties the stream.  Call once, before any other thread uses it.
 *
 * @param stream  the stream to set up
 */
void stream_init(stream_t *stream);

/**
 * Appends as many of the bytes as fit.  Never blocks.  At most one thread
 * may write at a time (unchecked).
 *
 * @param stream  the stream
 * @param data    bytes to copy
 * @param length  how many are offered
 * @return how many were stored, 0 to `length`: the first that many bytes
 *         of `data`; the rest did not fit and may be offered again later
 */
size_t stream_write(stream_t *stream, const uint8_t *data, size_t length);

/**
 * Removes the oldest bytes.  Never blocks or fails.  At most one thread may
 * take at a time (unchecked).
 *
 * @param stream  the stream
 * @param out     receives the bytes
 * @param max     the most to take
 * @return how many were taken, 0 to `max`
 */
size_t stream_take(stream_t *stream, uint8_t *out, size_t max);

/**
 * Gives how many bytes are waiting.  Safe from either thread.
 *
 * @param stream  the stream
 * @return bytes written and not yet taken, 0 to STREAM_BYTES
 */
uint32_t stream_count(stream_t *stream);

#endif /* STREAM_H */
