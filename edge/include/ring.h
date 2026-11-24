/*
 * ring.h -- a lock-free single-producer, single-consumer ring of fixed-size
 * items: the mailboxes between the peer's three parts (PROTOCOL-edge.md 6.2),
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
 * of eras already taken do not linger (PROTOCOL-edge.md 4.1 step 3).  A reader
 * that sees a buffer change under it, or the published index move, retries.
 *
 * This is a seqlock, so a reader may copy a buffer while the writer changes
 * it, and then discards the copy.  To keep that well defined in C11 (and
 * clean under ThreadSanitizer), each buffer is stored as 64-bit atomic words
 * and copied in and out with relaxed atomic loads and stores; the sequence
 * words and fences give the ordering.
 */
enum { SNAPSHOT_BUFFERS = 3 };

#define SNAPSHOT_WORDS_(type) ((sizeof(type) + 7) / 8)

#define SNAPSHOT_BOX(type)                                                       \
    struct {                                                                     \
        _Atomic uint64_t words[SNAPSHOT_BUFFERS][SNAPSHOT_WORDS_(type)];         \
        _Atomic uint32_t seq[SNAPSHOT_BUFFERS];                                  \
        _Atomic int      published;   /* -1 until the first write */            \
        _Atomic int      reading;     /* the reader's buffer, or -1 */          \
    }

/* Copies `bytes` bytes of `src` into the atomic words `dst`, zero-padding the last word. */
static inline void snapshot_store_words_(_Atomic uint64_t *dst, const void *src, size_t bytes)
{
    const uint8_t *s = src;
    for (size_t i = 0; i * 8 < bytes; i++) {
        uint64_t w = 0;
        memcpy(&w, s + i * 8, bytes - i * 8 < 8 ? bytes - i * 8 : 8);
        atomic_store_explicit(&dst[i], w, memory_order_relaxed);
    }
}

/* Copies `bytes` bytes out of the atomic words `src` into `dst`. */
static inline void snapshot_load_words_(void *dst, _Atomic uint64_t *src, size_t bytes)
{
    uint8_t *d = dst;
    for (size_t i = 0; i * 8 < bytes; i++) {
        uint64_t w = atomic_load_explicit(&src[i], memory_order_relaxed);
        memcpy(d + i * 8, &w, bytes - i * 8 < 8 ? bytes - i * 8 : 8);
    }
}

/* Wipes `count` atomic words. */
static inline void snapshot_zero_words_(_Atomic uint64_t *dst, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        atomic_store_explicit(&dst[i], 0, memory_order_relaxed);
    }
}

#define snapshot_box_init(box)                                   \
    do {                                                         \
        for (int i_ = 0; i_ < SNAPSHOT_BUFFERS; i_++) {          \
            atomic_init(&(box)->seq[i_], 0);                     \
        }                                                        \
        atomic_init(&(box)->published, -1);                      \
        atomic_init(&(box)->reading, -1);                        \
    } while (0)

/* Copies buffer i_ of the box into *out, with no synchronization: the reader's
 * helper, and the tests' way to look inside a box no other thread is using. */
#define snapshot_box_copy_out(box, i_, out) \
    snapshot_load_words_((out), (box)->words[i_], sizeof *(out))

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
        snapshot_box_change_(box, i_, snapshot_store_words_((box)->words[i_], (value), sizeof *(value))); \
        atomic_store(&(box)->published, i_);                                            \
        rd_ = atomic_load(&(box)->reading);                                             \
        for (int w_ = 0; w_ < SNAPSHOT_BUFFERS; w_++) {                                 \
            if (w_ != i_ && w_ != rd_) {                                                \
                snapshot_box_change_(box, w_,                                           \
                                     snapshot_zero_words_((box)->words[w_],             \
                                                          sizeof (box)->words[w_] / sizeof (box)->words[w_][0])); \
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
            snapshot_box_copy_out(box, pub_, out);                                      \
            atomic_thread_fence(memory_order_acquire);                                  \
            uint32_t s2_ = atomic_load(&(box)->seq[pub_]);                              \
            (ok) = (s1_ == s2_) && (s1_ % 2 == 0) && atomic_load(&(box)->published) == pub_; \
        }                                                                               \
        atomic_store(&(box)->reading, -1);                                              \
    } while (0)

#endif /* RING_H */
