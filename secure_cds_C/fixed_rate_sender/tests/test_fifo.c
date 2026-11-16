/*
 * test_fifo.c -- unit tests for fixed_rate_sender/src/fifo.c (see fifo.h).
 *
 * Self-contained: no test framework is needed.  Each test is a function
 * registered in `tests[]` at the bottom; main() runs them all and exits
 * non-zero if any check failed.  Build and run with `make` in this directory.
 */
#define _DEFAULT_SOURCE   /* POSIX declarations (fork, pipe) under -std=c11 on Linux */

#include "check.h"
#include "fifo.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

/**
 * Allocates and initialises a FIFO on the heap (it is ~260 KB); exits on failure.
 *
 * @return the FIFO; free() it when done
 */
static fifo_t *new_fifo(void)
{
    fifo_t *fifo = malloc(sizeof *fifo);
    if (fifo == NULL) {
        perror("malloc");
        exit(2);
    }
    fifo_init(fifo);
    return fifo;
}

/**
 * Fills a buffer with a pattern that depends on `seed`, so items are distinct.
 *
 * @param buf     buffer to fill
 * @param length  bytes to fill
 * @param seed    selects the pattern
 */
static void fill_pattern(uint8_t *buf, size_t length, uint32_t seed)
{
    for (size_t i = 0; i < length; i++) {
        buf[i] = (uint8_t)(seed * 31u + i * 7u + 1u);
    }
}

/**
 * @param buf     bytes to test
 * @param length  number of bytes
 * @return 1 if every byte is zero, else 0
 */
static int all_zero(const uint8_t *buf, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        if (buf[i] != 0) {
            return 0;
        }
    }
    return 1;
}

/**
 * Checks that an item is a dummy: kind KIND_DUMMY, length 0, data all zero.
 *
 * @param item  the item to check
 */
static void check_dummy(const fifo_item_t *item)
{
    CHECK_EQ(item->kind, KIND_DUMMY);
    CHECK_EQ(item->length, 0);
    CHECK(all_zero(item->data, PAYLOAD_BYTES));
}

/**
 * Checks that an item is data holding the given pattern, then zeros.
 *
 * @param item    the item to check
 * @param length  expected data length
 * @param seed    expected pattern (see fill_pattern)
 */
static void check_data(const fifo_item_t *item, size_t length, uint32_t seed)
{
    uint8_t expected[PAYLOAD_BYTES];
    fill_pattern(expected, length, seed);
    CHECK_EQ(item->kind, KIND_DATA);
    CHECK_EQ(item->length, length);
    CHECK(memcmp(item->data, expected, length) == 0);
    CHECK(all_zero(item->data + length, PAYLOAD_BYTES - length));
}

/**
 * Enqueues bytes of a pattern.
 *
 * @param fifo    the FIFO
 * @param length  bytes to enqueue
 * @param seed    the pattern (see fill_pattern)
 * @return fifo_enqueue()'s result
 */
static fifo_result_t enqueue_pattern(fifo_t *fifo, size_t length, uint32_t seed)
{
    uint8_t buf[PAYLOAD_BYTES];
    fill_pattern(buf, length, seed);
    return fifo_enqueue(fifo, buf, length);
}

/**
 * Sets both counters, as if `start` items had already passed through.
 *
 * @param fifo   an empty FIFO
 * @param start  the counter value
 */
static void set_counters(fifo_t *fifo, uint32_t start)
{
    atomic_store(&fifo->enqueue_count, start);
    atomic_store(&fifo->dequeue_count, start);
}

/* ------------------------------------------------------------------------ */
/* fifo_init                                                                */
/* ------------------------------------------------------------------------ */

/** fifo_init() on garbage memory leaves an empty FIFO with zeroed slots. */
static void test_init_empties_fifo(void)
{
    fifo_t *fifo = malloc(sizeof *fifo);
    CHECK(fifo != NULL);
    memset(fifo, 0xAB, sizeof *fifo);   /* garbage, as from malloc */
    fifo_init(fifo);

    CHECK_EQ(fifo_count(fifo), 0);
    CHECK_EQ(atomic_load(&fifo->enqueue_count), 0);
    CHECK_EQ(atomic_load(&fifo->dequeue_count), 0);
    CHECK(all_zero((const uint8_t *)fifo->slots, sizeof fifo->slots));
    free(fifo);
}

/** fifo_init() on a FIFO holding items empties it. */
static void test_init_resets_used_fifo(void)
{
    fifo_t *fifo = new_fifo();
    for (uint32_t i = 0; i < 10; i++) {
        CHECK_EQ(enqueue_pattern(fifo, 100, i), FIFO_ENQUEUED);
    }
    fifo_init(fifo);

    fifo_item_t item;
    CHECK_EQ(fifo_count(fifo), 0);
    fifo_dequeue(fifo, &item);
    check_dummy(&item);
    free(fifo);
}

/* ------------------------------------------------------------------------ */
/* fifo_dequeue on an empty FIFO                                            */
/* ------------------------------------------------------------------------ */

/** Dequeuing from an empty FIFO overwrites every field with a dummy. */
static void test_dequeue_empty_gives_dummy(void)
{
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    memset(&item, 0xCD, sizeof item);   /* every field must be overwritten */
    fifo_dequeue(fifo, &item);
    check_dummy(&item);
    CHECK_EQ(fifo_count(fifo), 0);
    free(fifo);
}

/** Repeated dummies leave the counters alone, and the FIFO still works afterwards. */
static void test_dequeue_empty_repeatedly(void)
{
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    for (int i = 0; i < 3 * FIFO_SLOTS; i++) {
        memset(&item, 0xCD, sizeof item);
        fifo_dequeue(fifo, &item);
        check_dummy(&item);
    }
    /* Dummies must not move the counters. */
    CHECK_EQ(atomic_load(&fifo->dequeue_count), 0);
    CHECK_EQ(fifo_count(fifo), 0);

    /* And the FIFO still works normally afterwards. */
    CHECK_EQ(enqueue_pattern(fifo, 5, 42), FIFO_ENQUEUED);
    fifo_dequeue(fifo, &item);
    check_data(&item, 5, 42);
    free(fifo);
}

/** Once drained, the FIFO gives a dummy, not the stale item still in the slot. */
static void test_dequeue_after_drain_gives_dummy(void)
{
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    CHECK_EQ(enqueue_pattern(fifo, PAYLOAD_BYTES, 7), FIFO_ENQUEUED);
    fifo_dequeue(fifo, &item);
    check_data(&item, PAYLOAD_BYTES, 7);

    /* The slot still holds the old item; the dummy must not echo it. */
    fifo_dequeue(fifo, &item);
    check_dummy(&item);
    free(fifo);
}

/* ------------------------------------------------------------------------ */
/* fifo_enqueue: lengths                                                    */
/* ------------------------------------------------------------------------ */

/** One item goes in and comes out intact; the count follows. */
static void test_enqueue_dequeue_one(void)
{
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    CHECK_EQ(enqueue_pattern(fifo, 100, 1), FIFO_ENQUEUED);
    CHECK_EQ(fifo_count(fifo), 1);
    fifo_dequeue(fifo, &item);
    check_data(&item, 100, 1);
    CHECK_EQ(fifo_count(fifo), 0);
    free(fifo);
}

/** A zero-length item (with NULL data) is accepted and comes out as data. */
static void test_enqueue_zero_length(void)
{
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    /* With length 0, `data` is documented as not read, so NULL is allowed. */
    CHECK_EQ(fifo_enqueue(fifo, NULL, 0), FIFO_ENQUEUED);
    CHECK_EQ(fifo_count(fifo), 1);
    fifo_dequeue(fifo, &item);
    /* A zero-length item is still data, not a dummy. */
    CHECK_EQ(item.kind, KIND_DATA);
    CHECK_EQ(item.length, 0);
    CHECK(all_zero(item.data, PAYLOAD_BYTES));
    free(fifo);
}

/** A one-byte item round-trips. */
static void test_enqueue_one_byte(void)
{
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    CHECK_EQ(enqueue_pattern(fifo, 1, 9), FIFO_ENQUEUED);
    fifo_dequeue(fifo, &item);
    check_data(&item, 1, 9);
    free(fifo);
}

/** A PAYLOAD_BYTES item round-trips. */
static void test_enqueue_max_length(void)
{
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    CHECK_EQ(enqueue_pattern(fifo, PAYLOAD_BYTES, 3), FIFO_ENQUEUED);
    fifo_dequeue(fifo, &item);
    check_data(&item, PAYLOAD_BYTES, 3);
    free(fifo);
}

/** Over-long items return DATA_TOO_LONG and leave the FIFO untouched. */
static void test_enqueue_too_long(void)
{
    fifo_t *fifo = new_fifo();
    uint8_t buf[PAYLOAD_BYTES + 1];
    fill_pattern(buf, sizeof buf, 0);

    CHECK_EQ(fifo_enqueue(fifo, buf, PAYLOAD_BYTES + 1), DATA_TOO_LONG);
    CHECK_EQ(fifo_enqueue(fifo, buf, (size_t)-1), DATA_TOO_LONG);
    CHECK_EQ(fifo_enqueue(fifo, NULL, (size_t)UINT16_MAX + 1), DATA_TOO_LONG);

    /* Nothing changed: still empty, slots untouched. */
    CHECK_EQ(fifo_count(fifo), 0);
    CHECK(all_zero((const uint8_t *)fifo->slots, sizeof fifo->slots));
    fifo_item_t item;
    fifo_dequeue(fifo, &item);
    check_dummy(&item);
    free(fifo);
}

/** An over-long item on a full FIFO returns DATA_TOO_LONG, not FIFO_FULL. */
static void test_enqueue_too_long_checked_before_full(void)
{
    /* When both errors apply, DATA_TOO_LONG wins: retrying would never help. */
    fifo_t *fifo = new_fifo();
    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        CHECK_EQ(enqueue_pattern(fifo, 1, i), FIFO_ENQUEUED);
    }
    CHECK_EQ(fifo_enqueue(fifo, NULL, PAYLOAD_BYTES + 1), DATA_TOO_LONG);
    CHECK_EQ(fifo_count(fifo), FIFO_SLOTS);
    free(fifo);
}

/** Enqueue copies the data, so the caller may reuse its buffer at once. */
static void test_enqueue_copies_data(void)
{
    /* The caller's buffer may be reused immediately after enqueue. */
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    uint8_t buf[64];
    fill_pattern(buf, sizeof buf, 11);
    CHECK_EQ(fifo_enqueue(fifo, buf, sizeof buf), FIFO_ENQUEUED);
    memset(buf, 0xEE, sizeof buf);
    fifo_dequeue(fifo, &item);
    check_data(&item, sizeof buf, 11);
    free(fifo);
}

/** Enqueue does not write to the caller's buffer. */
static void test_enqueue_does_not_modify_input(void)
{
    fifo_t *fifo = new_fifo();
    uint8_t buf[200], copy[200];
    fill_pattern(buf, sizeof buf, 13);
    memcpy(copy, buf, sizeof buf);
    CHECK_EQ(fifo_enqueue(fifo, buf, sizeof buf), FIFO_ENQUEUED);
    CHECK(memcmp(buf, copy, sizeof buf) == 0);
    free(fifo);
}

/* ------------------------------------------------------------------------ */
/* Ordering and capacity                                                    */
/* ------------------------------------------------------------------------ */

/** Items come out in the order they went in. */
static void test_fifo_order(void)
{
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    for (uint32_t i = 0; i < 50; i++) {
        CHECK_EQ(enqueue_pattern(fifo, i * 20, i), FIFO_ENQUEUED);
    }
    for (uint32_t i = 0; i < 50; i++) {
        fifo_dequeue(fifo, &item);
        check_data(&item, i * 20, i);
    }
    fifo_dequeue(fifo, &item);
    check_dummy(&item);
    free(fifo);
}

/** Exactly FIFO_SLOTS items fit; the count tracks each one. */
static void test_fill_to_capacity(void)
{
    fifo_t *fifo = new_fifo();
    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        CHECK_EQ(fifo_count(fifo), i);
        CHECK_EQ(enqueue_pattern(fifo, 8, i), FIFO_ENQUEUED);
    }
    CHECK_EQ(fifo_count(fifo), FIFO_SLOTS);
    free(fifo);
}

/** A full FIFO returns FIFO_FULL and stays byte-for-byte unchanged. */
static void test_full_rejects_and_leaves_fifo_unchanged(void)
{
    fifo_t *fifo = new_fifo();
    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        CHECK_EQ(enqueue_pattern(fifo, 16, i), FIFO_ENQUEUED);
    }
    fifo_t *snapshot = malloc(sizeof *snapshot);
    CHECK(snapshot != NULL);
    memcpy(snapshot, fifo, sizeof *fifo);

    CHECK_EQ(enqueue_pattern(fifo, 16, 9999), FIFO_FULL);
    CHECK_EQ(fifo_enqueue(fifo, NULL, 0), FIFO_FULL);
    CHECK(memcmp(snapshot, fifo, sizeof *fifo) == 0);
    CHECK_EQ(fifo_count(fifo), FIFO_SLOTS);

    /* Every original item is intact and in order. */
    fifo_item_t item;
    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        fifo_dequeue(fifo, &item);
        check_data(&item, 16, i);
    }
    fifo_dequeue(fifo, &item);
    check_dummy(&item);
    free(snapshot);
    free(fifo);
}

/** After FIFO_FULL, one dequeue frees exactly one slot for a retry. */
static void test_full_then_retry_after_dequeue(void)
{
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        CHECK_EQ(enqueue_pattern(fifo, 4, i), FIFO_ENQUEUED);
    }
    CHECK_EQ(enqueue_pattern(fifo, 4, FIFO_SLOTS), FIFO_FULL);

    fifo_dequeue(fifo, &item);
    check_data(&item, 4, 0);
    CHECK_EQ(fifo_count(fifo), FIFO_SLOTS - 1);

    /* One slot is free again: exactly one retry succeeds. */
    CHECK_EQ(enqueue_pattern(fifo, 4, FIFO_SLOTS), FIFO_ENQUEUED);
    CHECK_EQ(enqueue_pattern(fifo, 4, FIFO_SLOTS + 1), FIFO_FULL);

    for (uint32_t i = 1; i <= FIFO_SLOTS; i++) {
        fifo_dequeue(fifo, &item);
        check_data(&item, 4, i);
    }
    CHECK_EQ(fifo_count(fifo), 0);
    free(fifo);
}

/** fifo_count() stays right over a long pseudo-random mix of operations. */
static void test_count_tracks_interleaved_ops(void)
{
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    uint32_t expected = 0;
    /* Deterministic mix of enqueues and dequeues, including on empty/full. */
    uint32_t state = 12345;
    for (int step = 0; step < 20000; step++) {
        state = state * 1103515245u + 12345u;
        if ((state >> 16) % 3 != 0) {
            fifo_result_t r = enqueue_pattern(fifo, 1, (uint32_t)step);
            if (expected < FIFO_SLOTS) {
                CHECK_EQ(r, FIFO_ENQUEUED);
                expected++;
            } else {
                CHECK_EQ(r, FIFO_FULL);
            }
        } else {
            fifo_dequeue(fifo, &item);
            if (expected > 0) {
                CHECK_EQ(item.kind, KIND_DATA);
                expected--;
            } else {
                check_dummy(&item);
            }
        }
        CHECK_EQ(fifo_count(fifo), expected);
    }
    free(fifo);
}

/* ------------------------------------------------------------------------ */
/* Slot reuse and wrap-around                                               */
/* ------------------------------------------------------------------------ */

/** Items stay correct as the slot index wraps past the end of slots[]. */
static void test_slot_index_wraps(void)
{
    /* Push 5 * FIFO_SLOTS items through, keeping a few queued, so every slot
     * is reused several times and the index wraps past the end of slots[]. */
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    uint32_t next_in = 0, next_out = 0;
    for (int i = 0; i < 3; i++) {
        CHECK_EQ(enqueue_pattern(fifo, 10, next_in++), FIFO_ENQUEUED);
    }
    while (next_in < 5 * FIFO_SLOTS) {
        CHECK_EQ(enqueue_pattern(fifo, 10 + next_in % 50, next_in), FIFO_ENQUEUED);
        next_in++;
        fifo_dequeue(fifo, &item);
        check_data(&item, next_out < 3 ? 10 : 10 + next_out % 50, next_out);
        next_out++;
        CHECK_EQ(fifo_count(fifo), 3);
    }
    free(fifo);
}

/** A short item in a reused slot carries none of the previous item's bytes. */
static void test_reused_slot_has_no_stale_bytes(void)
{
    /* A long item followed, in the same slot, by a short one: the tail of the
     * long item must not leak into the short one. */
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    uint8_t ones[PAYLOAD_BYTES];
    memset(ones, 0xFF, sizeof ones);

    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        CHECK_EQ(fifo_enqueue(fifo, ones, PAYLOAD_BYTES), FIFO_ENQUEUED);
        fifo_dequeue(fifo, &item);
    }
    /* Every slot now holds 0xFF bytes.  Refill them with short items. */
    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        CHECK_EQ(enqueue_pattern(fifo, 3, i), FIFO_ENQUEUED);
    }
    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        fifo_dequeue(fifo, &item);
        check_data(&item, 3, i);
    }
    /* Zero-length data in a dirty slot must also be all zeros. */
    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        CHECK_EQ(fifo_enqueue(fifo, ones, PAYLOAD_BYTES), FIFO_ENQUEUED);
        fifo_dequeue(fifo, &item);
    }
    CHECK_EQ(fifo_enqueue(fifo, NULL, 0), FIFO_ENQUEUED);
    fifo_dequeue(fifo, &item);
    CHECK_EQ(item.kind, KIND_DATA);
    CHECK_EQ(item.length, 0);
    CHECK(all_zero(item.data, PAYLOAD_BYTES));
    free(fifo);
}

/** Order and count survive the 32-bit counters wrapping to 0. */
static void test_counter_wrap_ordering(void)
{
    /* Start the counters just below UINT32_MAX so they wrap to 0 mid-test. */
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    set_counters(fifo, UINT32_MAX - 5);
    for (uint32_t i = 0; i < 20; i++) {
        CHECK_EQ(enqueue_pattern(fifo, 30, i), FIFO_ENQUEUED);
        CHECK_EQ(fifo_count(fifo), i + 1);
    }
    CHECK(atomic_load(&fifo->enqueue_count) < atomic_load(&fifo->dequeue_count));
    for (uint32_t i = 0; i < 20; i++) {
        fifo_dequeue(fifo, &item);
        check_data(&item, 30, i);
    }
    CHECK_EQ(fifo_count(fifo), 0);
    fifo_dequeue(fifo, &item);
    check_dummy(&item);
    free(fifo);
}

/** FIFO_FULL is detected when the fill crosses the counter wrap. */
static void test_counter_wrap_full_detection(void)
{
    /* Fill across the wrap: FIFO_FULL must still be detected. */
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    set_counters(fifo, UINT32_MAX - FIFO_SLOTS / 2);
    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        CHECK_EQ(enqueue_pattern(fifo, 2, i), FIFO_ENQUEUED);
    }
    CHECK_EQ(fifo_count(fifo), FIFO_SLOTS);
    CHECK_EQ(enqueue_pattern(fifo, 2, 9999), FIFO_FULL);
    for (uint32_t i = 0; i < FIFO_SLOTS; i++) {
        fifo_dequeue(fifo, &item);
        check_data(&item, 2, i);
    }
    fifo_dequeue(fifo, &item);
    check_dummy(&item);
    free(fifo);
}

/** Counters at UINT32_MAX wrap to exactly 0 on the next operation. */
static void test_counter_wrap_exact_boundary(void)
{
    /* Both counters at UINT32_MAX: one item takes enqueue_count to 0. */
    fifo_t *fifo = new_fifo();
    fifo_item_t item;
    set_counters(fifo, UINT32_MAX);
    CHECK_EQ(fifo_count(fifo), 0);
    fifo_dequeue(fifo, &item);
    check_dummy(&item);

    CHECK_EQ(enqueue_pattern(fifo, 12, 77), FIFO_ENQUEUED);
    CHECK_EQ(atomic_load(&fifo->enqueue_count), 0);
    CHECK_EQ(fifo_count(fifo), 1);
    fifo_dequeue(fifo, &item);
    check_data(&item, 12, 77);
    CHECK_EQ(atomic_load(&fifo->dequeue_count), 0);
    CHECK_EQ(fifo_count(fifo), 0);
    free(fifo);
}

/* ------------------------------------------------------------------------ */
/* Concurrency: one producer thread, one consumer thread                    */
/* ------------------------------------------------------------------------ */

enum { STRESS_ITEMS = 200000 };

typedef struct {
    fifo_t   *fifo;
    uint32_t  start;       /* initial counter value, to cross a wrap */
    int       errors;      /* written by the consumer only */
} stress_t;

/**
 * @param n  item number; its pattern seed is also n
 * @return the length of item n, cycling through 0 ... PAYLOAD_BYTES
 */
static size_t stress_length(uint32_t n) { return n % (PAYLOAD_BYTES + 1); }

/**
 * Enqueues STRESS_ITEMS items, spinning while the FIFO is full; aborts on
 * any other error.
 *
 * @param arg  the stress_t
 * @return NULL
 */
static void *stress_producer(void *arg)
{
    stress_t *s = arg;
    uint8_t buf[PAYLOAD_BYTES];
    for (uint32_t n = 0; n < STRESS_ITEMS; n++) {
        size_t length = stress_length(n);
        fill_pattern(buf, length, n);
        fifo_result_t r;
        while ((r = fifo_enqueue(s->fifo, buf, length)) == FIFO_FULL) {
            /* spin: the consumer will make room */
        }
        if (r != FIFO_ENQUEUED) {
            fprintf(stderr, "    producer: unexpected result %d\n", (int)r);
            abort();
        }
    }
    return NULL;
}

/**
 * Dequeues until STRESS_ITEMS data items have arrived, counting any wrong
 * item or malformed dummy in s->errors.
 *
 * @param arg  the stress_t
 * @return NULL
 */
static void *stress_consumer(void *arg)
{
    stress_t *s = arg;
    fifo_item_t item;
    uint8_t expected[PAYLOAD_BYTES];
    uint32_t n = 0;
    while (n < STRESS_ITEMS) {
        fifo_dequeue(s->fifo, &item);
        if (item.kind == KIND_DUMMY) {
            if (item.length != 0 || !all_zero(item.data, PAYLOAD_BYTES)) {
                s->errors++;
            }
            continue;
        }
        size_t length = stress_length(n);
        fill_pattern(expected, length, n);
        if (item.kind != KIND_DATA
            || item.length != length
            || memcmp(item.data, expected, length) != 0
            || !all_zero(item.data + length, PAYLOAD_BYTES - length)) {
            if (s->errors++ < 5) {
                fprintf(stderr, "    consumer: item %u is wrong "
                        "(kind %u, length %u, expected %zu)\n",
                        n, item.kind, item.length, length);
            }
        }
        if (fifo_count(s->fifo) > FIFO_SLOTS) {
            s->errors++;
        }
        n++;
    }
    return NULL;
}

/**
 * Runs a producer and a consumer thread on one FIFO and checks the result.
 *
 * @param start  initial counter value, to place the run across a wrap
 */
static void run_stress(uint32_t start)
{
    stress_t s = { .fifo = new_fifo(), .start = start, .errors = 0 };
    set_counters(s.fifo, start);

    pthread_t producer, consumer;
    CHECK_EQ(pthread_create(&consumer, NULL, stress_consumer, &s), 0);
    CHECK_EQ(pthread_create(&producer, NULL, stress_producer, &s), 0);
    CHECK_EQ(pthread_join(producer, NULL), 0);
    CHECK_EQ(pthread_join(consumer, NULL), 0);

    CHECK_EQ(s.errors, 0);
    CHECK_EQ(fifo_count(s.fifo), 0);
    CHECK_EQ(atomic_load(&s.fifo->enqueue_count), (uint32_t)(start + STRESS_ITEMS));
    free(s.fifo);
}

/** One producer and one consumer thread pass every item intact. */
static void test_concurrent_spsc(void)
{
    run_stress(0);
}

/** As test_concurrent_spsc, with the counters wrapping mid-run. */
static void test_concurrent_spsc_across_wrap(void)
{
    run_stress(UINT32_MAX - STRESS_ITEMS / 2);
}

/* ------------------------------------------------------------------------ */
/* End to end: a sender process and a receiver process (fork)               */
/* ------------------------------------------------------------------------ */

/*
 * Mirrors the real link.  The child is the sender: it owns a private FIFO,
 * its main thread enqueues the data, and a pacer thread dequeues one item at
 * a time -- a dummy whenever the FIFO is empty -- and writes it to a pipe as
 * a record.  The parent is the receiver: it has no FIFO, reads the records,
 * drops the dummies, and checks that the data arrived complete, in order and
 * byte-for-byte correct.  Nothing is shared between the processes but the
 * pipe.
 */

/* One record on the pipe: kind (1 byte), length (2, big-endian), payload. */
enum {
    RECORD_BYTES = KIND_BYTES + LENGTH_BYTES + PAYLOAD_BYTES,

    /* Seconds either process may run before SIGALRM kills it, so a lost
     * record fails the test instead of hanging it. */
    E2E_TIMEOUT_SECONDS = 60
};

typedef struct {
    fifo_t      *fifo;
    int          fd;            /* write end of the pipe */
    atomic_bool  done;          /* set by main once every item is enqueued */
    int          write_failed;  /* written by the pacer only */
} e2e_sender_t;

/**
 * @param item    the item to encode
 * @param record  receives RECORD_BYTES bytes
 */
static void encode_record(const fifo_item_t *item, uint8_t *record)
{
    record[0] = item->kind;
    record[1] = (uint8_t)(item->length >> 8);
    record[2] = (uint8_t)(item->length & 0xFF);
    memcpy(record + 3, item->data, PAYLOAD_BYTES);
}

/**
 * @param record  RECORD_BYTES bytes, as written by encode_record()
 * @param item    receives the item
 */
static void decode_record(const uint8_t *record, fifo_item_t *item)
{
    item->kind   = record[0];
    item->length = (uint16_t)((record[1] << 8) | record[2]);
    memcpy(item->data, record + 3, PAYLOAD_BYTES);
}

/**
 * Writes every byte, retrying short writes.
 *
 * @param fd      where to write
 * @param buf     the bytes
 * @param length  number of bytes
 * @return 0, or -1 on error
 */
static int write_all(int fd, const uint8_t *buf, size_t length)
{
    while (length > 0) {
        ssize_t n = write(fd, buf, length);
        if (n <= 0) {
            return -1;
        }
        buf += n;
        length -= (size_t)n;
    }
    return 0;
}

/**
 * Reads exactly `length` bytes.
 *
 * @param fd      where to read
 * @param buf     receives the bytes
 * @param length  number of bytes
 * @return 1 if read, 0 at a clean end of file, -1 on error or a short record
 */
static int read_all(int fd, uint8_t *buf, size_t length)
{
    size_t got = 0;
    while (got < length) {
        ssize_t n = read(fd, buf + got, length - got);
        if (n < 0) {
            return -1;
        }
        if (n == 0) {
            return got == 0 ? 0 : -1;
        }
        got += (size_t)n;
    }
    return 1;
}

/**
 * The sender's pacer thread: dequeues and writes records until main is done
 * and the FIFO is drained.  `done` is read before the count, so an item
 * enqueued just before `done` was set is always seen.
 *
 * @param arg  the e2e_sender_t
 * @return NULL
 */
static void *e2e_pacer(void *arg)
{
    e2e_sender_t *s = arg;
    fifo_item_t item;
    uint8_t record[RECORD_BYTES];
    for (;;) {
        int done = atomic_load(&s->done);
        if (done && fifo_count(s->fifo) == 0) {
            break;
        }
        fifo_dequeue(s->fifo, &item);
        encode_record(&item, record);
        if (write_all(s->fd, record, sizeof record) != 0) {
            s->write_failed = 1;
            break;
        }
    }
    return NULL;
}

/**
 * The child: runs the sender and exits, with status 0 if every item was
 * sent without error.  Never returns.
 *
 * @param fd     write end of the pipe
 * @param start  initial counter value
 */
static void e2e_sender_process(int fd, uint32_t start)
{
    alarm(E2E_TIMEOUT_SECONDS);
    e2e_sender_t s = { .fifo = new_fifo(), .fd = fd, .write_failed = 0 };
    atomic_init(&s.done, 0);
    set_counters(s.fifo, start);

    pthread_t pacer;
    if (pthread_create(&pacer, NULL, e2e_pacer, &s) != 0) {
        _exit(2);
    }
    uint8_t buf[PAYLOAD_BYTES];
    int ok = 1;
    for (uint32_t n = 0; n < STRESS_ITEMS; n++) {
        size_t length = stress_length(n);
        fill_pattern(buf, length, n);
        fifo_result_t r;
        while ((r = fifo_enqueue(s.fifo, buf, length)) == FIFO_FULL) {
            /* spin: the pacer will make room */
        }
        if (r != FIFO_ENQUEUED) {
            ok = 0;
            break;
        }
    }
    atomic_store(&s.done, 1);
    pthread_join(pacer, NULL);
    close(fd);
    _exit(ok && !s.write_failed ? 0 : 1);
}

/**
 * Forks a sender process and checks, as the receiver, everything it sends.
 *
 * @param start  initial counter value for the sender's FIFO
 */
static void run_end_to_end(uint32_t start)
{
    int fds[2];
    CHECK_EQ(pipe(fds), 0);

    fflush(NULL);   /* so the child does not inherit and repeat buffered output */
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return;
    }
    if (pid == 0) {
        close(fds[0]);
        e2e_sender_process(fds[1], start);   /* never returns */
    }

    /* Parent: the receiver. */
    close(fds[1]);
    alarm(E2E_TIMEOUT_SECONDS);

    uint8_t record[RECORD_BYTES];
    uint8_t expected[PAYLOAD_BYTES];
    fifo_item_t item;
    uint32_t received = 0;     /* data items received */
    int errors = 0;
    int r;
    while ((r = read_all(fds[0], record, sizeof record)) == 1) {
        decode_record(record, &item);
        if (item.kind == KIND_DUMMY) {
            if (item.length != 0 || !all_zero(item.data, PAYLOAD_BYTES)) {
                errors++;
            }
            continue;
        }
        size_t length = stress_length(received);
        fill_pattern(expected, length, received);
        if (item.kind != KIND_DATA
            || received >= STRESS_ITEMS
            || item.length != length
            || memcmp(item.data, expected, length) != 0
            || !all_zero(item.data + length, PAYLOAD_BYTES - length)) {
            if (errors++ < 5) {
                fprintf(stderr, "    receiver: item %u is wrong "
                        "(kind %u, length %u, expected %zu)\n",
                        received, item.kind, item.length, length);
            }
        }
        received++;
    }
    close(fds[0]);

    int status = 0;
    CHECK_EQ(waitpid(pid, &status, 0), pid);
    alarm(0);

    CHECK_EQ(r, 0);            /* clean end of file, no partial record */
    CHECK_EQ(received, STRESS_ITEMS);
    CHECK_EQ(errors, 0);
    CHECK(WIFEXITED(status));
    CHECK_EQ(WIFEXITED(status) ? WEXITSTATUS(status) : -1, 0);
}

/** Every item crosses from a sender process to a receiver process intact. */
static void test_end_to_end(void)
{
    run_end_to_end(0);
}

/** As test_end_to_end, with the counters wrapping mid-run. */
static void test_end_to_end_across_wrap(void)
{
    run_end_to_end(UINT32_MAX - STRESS_ITEMS / 2);
}

/* ------------------------------------------------------------------------ */
/* Runner                                                                   */
/* ------------------------------------------------------------------------ */

static const test_case_t tests[] = {
    TEST(test_init_empties_fifo),
    TEST(test_init_resets_used_fifo),
    TEST(test_dequeue_empty_gives_dummy),
    TEST(test_dequeue_empty_repeatedly),
    TEST(test_dequeue_after_drain_gives_dummy),
    TEST(test_enqueue_dequeue_one),
    TEST(test_enqueue_zero_length),
    TEST(test_enqueue_one_byte),
    TEST(test_enqueue_max_length),
    TEST(test_enqueue_too_long),
    TEST(test_enqueue_too_long_checked_before_full),
    TEST(test_enqueue_copies_data),
    TEST(test_enqueue_does_not_modify_input),
    TEST(test_fifo_order),
    TEST(test_fill_to_capacity),
    TEST(test_full_rejects_and_leaves_fifo_unchanged),
    TEST(test_full_then_retry_after_dequeue),
    TEST(test_count_tracks_interleaved_ops),
    TEST(test_slot_index_wraps),
    TEST(test_reused_slot_has_no_stale_bytes),
    TEST(test_counter_wrap_ordering),
    TEST(test_counter_wrap_full_detection),
    TEST(test_counter_wrap_exact_boundary),
    TEST(test_concurrent_spsc),
    TEST(test_concurrent_spsc_across_wrap),
    TEST(test_end_to_end),
    TEST(test_end_to_end_across_wrap),
};

/**
 * Runs every test in tests[].
 *
 * @return EXIT_SUCCESS if all passed, else EXIT_FAILURE
 */
int main(void)
{
    size_t n_tests = sizeof tests / sizeof tests[0];
    size_t n_failed = 0;

    for (size_t i = 0; i < n_tests; i++) {
        checks_failed = 0;
        tests[i].fn();
        printf("[%s] %s\n", checks_failed == 0 ? "PASS" : "FAIL", tests[i].name);
        if (checks_failed != 0) {
            n_failed++;
        }
    }
    printf("\n%zu/%zu tests passed\n", n_tests - n_failed, n_tests);
    return n_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
