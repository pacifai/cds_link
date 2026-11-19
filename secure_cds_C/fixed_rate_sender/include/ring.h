/*
 * ring.h -- a lock-free single-producer, single-consumer ring of fixed-size
 * items: the mailboxes between the peer's three parts (PROTOCOL.md 6.2),
 * built like stream.c with two counters, one writer each.  Capacity and item
 * size are fixed by the caller's storage; nothing is allocated.
 */

#ifndef RING_H
#define RING_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "bytes.h"   /* secure_zero */

typedef struct {
    uint8_t         *items;        /* slots * item_bytes of caller storage      */
    uint32_t         slots;        /* a power of two                            */
    size_t           item_bytes;
    _Atomic uint32_t put_count;    /* written by the producer only              */
    _Atomic uint32_t take_count;   /* written by the consumer only              */
} ring_t;

static inline void ring_init(ring_t *r, void *storage, uint32_t slots, size_t item_bytes)
{
    r->items      = storage;
    r->slots      = slots;
    r->item_bytes = item_bytes;
    atomic_init(&r->put_count, 0);
    atomic_init(&r->take_count, 0);
}

/** Producer: copies one item in.  @return false if the ring is full */
static inline bool ring_put(ring_t *r, const void *item)
{
    uint32_t put = atomic_load(&r->put_count), take = atomic_load(&r->take_count);
    if (put - take >= r->slots) {
        return false;
    }
    memcpy(r->items + (size_t)(put % r->slots) * r->item_bytes, item, r->item_bytes);
    atomic_store(&r->put_count, put + 1);     /* publish last */
    return true;
}

/** Consumer: copies the oldest item out and wipes its slot.  @return false if the ring is empty */
static inline bool ring_take(ring_t *r, void *item)
{
    uint32_t take = atomic_load(&r->take_count), put = atomic_load(&r->put_count);
    if (take == put) {
        return false;
    }
    uint8_t *slot = r->items + (size_t)(take % r->slots) * r->item_bytes;
    memcpy(item, slot, r->item_bytes);
    volatile uint8_t *v = slot;
    for (size_t i = 0; i < r->item_bytes; i++) {
        v[i] = 0;                             /* a secret left nowhere but with its owner */
    }
    atomic_store(&r->take_count, take + 1);   /* release last */
    return true;
}

/*
 * A snapshot box: the engine publishes era snapshots, the transmit thread
 * takes the latest at an era boundary.  Triple-buffered with a sequence word
 * per buffer, so neither side ever waits.  The reader announces the buffer it
 * is copying (`reading`); the writer fills a buffer that is neither the
 * published one nor the announced one (with three buffers there is always
 * one), publishes it, and then wipes every buffer that is neither, so keys
 * of eras already taken do not linger (PROTOCOL.md 4.1 step 3).  A reader
 * that sees a buffer change under it, or the published index move, retries.
 */
enum { SNAPSHOT_BUFFERS = 3 };

#define SNAPSHOT_BOX(type)                                       \
    struct {                                                     \
        type             buffers[SNAPSHOT_BUFFERS];              \
        _Atomic uint32_t seq[SNAPSHOT_BUFFERS];                  \
        _Atomic int      published;   /* -1 until the first write */ \
        _Atomic int      reading;     /* the reader's buffer, or -1 */ \
    }

#define snapshot_box_init(box)                                   \
    do {                                                         \
        for (int i_ = 0; i_ < SNAPSHOT_BUFFERS; i_++) {          \
            atomic_init(&(box)->seq[i_], 0);                     \
        }                                                        \
        atomic_init(&(box)->published, -1);                      \
        atomic_init(&(box)->reading, -1);                        \
    } while (0)

/* Writer helper: runs `action` on buffer i_ inside an odd sequence number, so a reader copying it notices. */
#define snapshot_box_change_(box, i_, action)                                           \
    do {                                                                                \
        atomic_store(&(box)->seq[i_], atomic_load(&(box)->seq[i_]) + 1);  /* odd: writing */ \
        atomic_thread_fence(memory_order_release);                                      \
        action;                                                                         \
        atomic_thread_fence(memory_order_release);                                      \
        atomic_store(&(box)->seq[i_], atomic_load(&(box)->seq[i_]) + 1);  /* even: done */   \
    } while (0)

/* Writer: publishes *value in a buffer neither published nor being read, then wipes the stale ones. */
#define snapshot_box_write(box, value)                                                  \
    do {                                                                                \
        int pub_ = atomic_load(&(box)->published);                                      \
        int rd_  = atomic_load(&(box)->reading);                                        \
        int i_   = 0;                                                                   \
        while (i_ == pub_ || i_ == rd_) {                                               \
            i_++;                                                                       \
        }                                                                               \
        snapshot_box_change_(box, i_, (box)->buffers[i_] = *(value));                   \
        atomic_store(&(box)->published, i_);                                            \
        rd_ = atomic_load(&(box)->reading);                                             \
        for (int w_ = 0; w_ < SNAPSHOT_BUFFERS; w_++) {                                 \
            if (w_ != i_ && w_ != rd_) {                                                \
                snapshot_box_change_(box, w_,                                           \
                                     secure_zero(&(box)->buffers[w_], sizeof (box)->buffers[w_])); \
            }                                                                           \
        }                                                                               \
    } while (0)

/*
 * Reader: copies the published buffer into *out; sets `ok` false if nothing
 * is published yet or no clean copy was had in four tries.  A copy counts
 * only if its buffer's sequence was even and unchanged across it and the
 * buffer was still the published one afterwards (else it may have been wiped).
 */
#define snapshot_box_read(box, out, ok)                                                 \
    do {                                                                                \
        (ok) = false;                                                                   \
        for (int try_ = 0; try_ < 4 && !(ok); try_++) {                                 \
            int pub_ = atomic_load(&(box)->published);                                  \
            if (pub_ < 0) {                                                             \
                break;                                                                  \
            }                                                                           \
            atomic_store(&(box)->reading, pub_);                                        \
            uint32_t s1_ = atomic_load(&(box)->seq[pub_]);                              \
            atomic_thread_fence(memory_order_acquire);                                  \
            *(out) = (box)->buffers[pub_];                                              \
            atomic_thread_fence(memory_order_acquire);                                  \
            uint32_t s2_ = atomic_load(&(box)->seq[pub_]);                              \
            (ok) = (s1_ == s2_) && (s1_ % 2 == 0) && atomic_load(&(box)->published) == pub_; \
        }                                                                               \
        atomic_store(&(box)->reading, -1);                                              \
    } while (0)

#endif /* RING_H */
