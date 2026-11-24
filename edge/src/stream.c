/*
 * stream.c -- see stream.h for what the stream does.  This file is how.
 *
 * Two counters describe the stream: `write_count` and `read_count`, the
 * number of bytes ever written and ever taken.  They only count up, wrapping
 * from UINT32_MAX to 0.  From them:
 *
 *   write_count - read_count    bytes waiting (right even across a wrap)
 *   write_count % STREAM_BYTES  position of the next byte to write
 *   read_count  % STREAM_BYTES  position of the next byte to take
 *
 * STREAM_BYTES is a power of two, so it divides 2^32 and the positions stay
 * in step when the counters wrap.  A copy that would run past the end of
 * the array is done in two pieces.
 *
 * Each counter is written by one thread only, so no lock is needed: at most
 * one thread writes and at most one thread takes at any time.  The caller
 * guarantees this; the stream does not check it.  (In the sender, main
 * writes and the sender thread takes.)  A thread may read a stale value of
 * the other's counter; that only makes the stream look fuller to the
 * writer, or emptier to the taker, than it is.
 */

#include <string.h>

#include "stream.h"

void stream_init(stream_t *stream)
{
    memset(stream->bytes, 0, sizeof stream->bytes);
    atomic_init(&stream->write_count, 0);
    atomic_init(&stream->read_count, 0);
}

size_t stream_write(stream_t *stream, const uint8_t *data, size_t length)
{
    uint32_t write_count = atomic_load(&stream->write_count);
    uint32_t read_count  = atomic_load(&stream->read_count);
    uint32_t free_bytes  = STREAM_BYTES - (write_count - read_count);
    if (length > free_bytes) {
        length = free_bytes;
    }

    uint32_t position = write_count % STREAM_BYTES;
    size_t   first    = STREAM_BYTES - position;        /* room before the end of the array */
    if (first > length) {
        first = length;
    }
    memcpy(stream->bytes + position, data, first);
    memcpy(stream->bytes, data + first, length - first);

    /* Publish last: the taker may read the bytes the moment the counter moves. */
    atomic_store(&stream->write_count, write_count + (uint32_t)length);
    return length;
}

size_t stream_take(stream_t *stream, uint8_t *out, size_t max)
{
    uint32_t read_count  = atomic_load(&stream->read_count);
    uint32_t write_count = atomic_load(&stream->write_count);
    uint32_t available   = write_count - read_count;
    if (max > available) {
        max = available;
    }

    uint32_t position = read_count % STREAM_BYTES;
    size_t   first    = STREAM_BYTES - position;
    if (first > max) {
        first = max;
    }
    memcpy(out, stream->bytes + position, first);
    memcpy(out + first, stream->bytes, max - first);

    /* Release last: the writer may reuse the bytes the moment the counter moves. */
    atomic_store(&stream->read_count, read_count + (uint32_t)max);
    return max;
}

uint32_t stream_count(stream_t *stream)
{
    /* Read `read_count` first: if the other thread moves between the two reads, the result errs high, never negative. */
    uint32_t read_count  = atomic_load(&stream->read_count);
    uint32_t write_count = atomic_load(&stream->write_count);
    return write_count - read_count;
}
