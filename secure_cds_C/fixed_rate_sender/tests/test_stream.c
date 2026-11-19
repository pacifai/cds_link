/*
 * test_stream.c -- unit tests for fixed_rate_sender/src/stream.c (see stream.h).
 *
 * The stream is the lock-free, single-producer / single-consumer byte ring
 * between the application, which writes, and the sender thread, which takes.
 * Self-contained: no test framework is needed.  Build and run with
 * `make stream` in this directory.
 */
#define _DEFAULT_SOURCE   /* POSIX declarations under -std=c11 on Linux */

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "stream.h"

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

/**
 * Allocates and initializes a stream on the heap (it is ~256 KB); exits on failure.
 *
 * @return the stream; free() it when done
 */
static stream_t *new_stream(void)
{
    stream_t *stream = malloc(sizeof *stream);
    if (stream == NULL) {
        perror("malloc");
        exit(2);
    }
    stream_init(stream);
    return stream;
}

/**
 * Sets both counters, as if `start` bytes had already passed through.
 *
 * @param stream  an empty stream
 * @param start   the counter value
 */
static void set_counters(stream_t *stream, uint32_t start)
{
    atomic_store(&stream->write_count, start);
    atomic_store(&stream->read_count, start);
}

/** The byte a pattern has at position i (distinct, reproducible). */
static uint8_t pattern_byte(size_t i)
{
    return (uint8_t)(i * 7u + 3u);
}

/* ------------------------------------------------------------------------ */
/* Basics                                                                   */
/* ------------------------------------------------------------------------ */

/** A fresh stream is empty. */
static void test_init_empty(void)
{
    stream_t *s = new_stream();
    CHECK_EQ(stream_count(s), 0);
    uint8_t out[16];
    CHECK_EQ(stream_take(s, out, sizeof out), 0);
    free(s);
}

/** Bytes written come back in order, byte for byte. */
static void test_write_then_take(void)
{
    stream_t *s = new_stream();
    uint8_t in[1000], out[1000];
    for (size_t i = 0; i < sizeof in; i++) {
        in[i] = pattern_byte(i);
    }
    CHECK_EQ(stream_write(s, in, sizeof in), sizeof in);
    CHECK_EQ(stream_count(s), sizeof in);
    CHECK_EQ(stream_take(s, out, sizeof out), sizeof out);
    CHECK(memcmp(in, out, sizeof in) == 0);
    CHECK_EQ(stream_count(s), 0);
    free(s);
}

/** take with a smaller max returns only that many, leaving the rest. */
static void test_partial_take(void)
{
    stream_t *s = new_stream();
    uint8_t in[100], out[100];
    for (size_t i = 0; i < sizeof in; i++) {
        in[i] = pattern_byte(i);
    }
    stream_write(s, in, sizeof in);
    CHECK_EQ(stream_take(s, out, 30), 30);
    CHECK(memcmp(in, out, 30) == 0);
    CHECK_EQ(stream_count(s), 70);
    CHECK_EQ(stream_take(s, out, 1000), 70);        /* max larger than available */
    CHECK(memcmp(in + 30, out, 70) == 0);
    free(s);
}

/** Writing more than fits stores only what fits and reports it. */
static void test_write_when_full(void)
{
    stream_t *s = new_stream();
    static uint8_t in[STREAM_BYTES + 100];
    for (size_t i = 0; i < sizeof in; i++) {
        in[i] = pattern_byte(i);
    }
    CHECK_EQ(stream_write(s, in, sizeof in), (size_t)STREAM_BYTES);   /* exactly the capacity */
    CHECK_EQ(stream_count(s), (uint32_t)STREAM_BYTES);
    CHECK_EQ(stream_write(s, in, 1), 0);            /* full: nothing more fits */

    static uint8_t out[STREAM_BYTES];
    CHECK_EQ(stream_take(s, out, sizeof out), (size_t)STREAM_BYTES);
    CHECK(memcmp(in, out, STREAM_BYTES) == 0);      /* the first STREAM_BYTES, in order */
    free(s);
}

/** A write that wraps past the end of the ring is stored contiguously in order. */
static void test_wrap(void)
{
    stream_t *s = new_stream();
    set_counters(s, STREAM_BYTES - 50);             /* next write starts 50 bytes before the end */
    uint8_t in[200], out[200];
    for (size_t i = 0; i < sizeof in; i++) {
        in[i] = pattern_byte(i + 999);
    }
    CHECK_EQ(stream_write(s, in, sizeof in), sizeof in);   /* 50 bytes, then wrap to the start */
    CHECK_EQ(stream_take(s, out, sizeof out), sizeof out);
    CHECK(memcmp(in, out, sizeof in) == 0);
    free(s);
}

/** The 32-bit counters roll over from UINT32_MAX without disturbing order. */
static void test_counter_wrap(void)
{
    stream_t *s = new_stream();
    set_counters(s, UINT32_MAX - 10);
    uint8_t in[100], out[100];
    for (size_t i = 0; i < sizeof in; i++) {
        in[i] = pattern_byte(i + 7);
    }
    CHECK_EQ(stream_write(s, in, sizeof in), sizeof in);   /* write_count wraps past UINT32_MAX partway */
    CHECK_EQ(stream_count(s), sizeof in);
    CHECK_EQ(stream_take(s, out, sizeof out), sizeof out);
    CHECK(memcmp(in, out, sizeof in) == 0);
    free(s);
}

/* ------------------------------------------------------------------------ */
/* Concurrency                                                              */
/* ------------------------------------------------------------------------ */

enum { STRESS_BYTES = 4 * 1000 * 1000 };

typedef struct {
    stream_t *stream;
    uint32_t  start;
} stress_arg_t;

/** Producer: writes STRESS_BYTES of a pattern in varying chunk sizes. */
static void *producer(void *arg)
{
    stress_arg_t *a = arg;
    size_t written = 0;
    while (written < STRESS_BYTES) {
        uint8_t  chunk[300];
        size_t   want = 1 + (written % sizeof chunk);
        if (want > STRESS_BYTES - written) {
            want = STRESS_BYTES - written;
        }
        for (size_t i = 0; i < want; i++) {
            chunk[i] = pattern_byte(written + i);
        }
        size_t off = 0;
        while (off < want) {
            off += stream_write(a->stream, chunk + off, want - off);
        }
        written += want;
    }
    return NULL;
}

/** One producer and one consumer pass STRESS_BYTES through; the consumer checks every byte. */
static void run_stress(uint32_t start)
{
    stream_t *s = new_stream();
    set_counters(s, start);
    stress_arg_t arg = { .stream = s, .start = start };
    pthread_t producer_tid;
    CHECK_EQ(pthread_create(&producer_tid, NULL, producer, &arg), 0);

    size_t read = 0, errors = 0;
    while (read < STRESS_BYTES) {
        uint8_t out[512];
        size_t  n = stream_take(s, out, sizeof out);
        for (size_t i = 0; i < n; i++) {
            if (out[i] != pattern_byte(read + i)) {
                errors++;
            }
        }
        read += n;
        CHECK(stream_count(s) <= STREAM_BYTES);
    }
    pthread_join(producer_tid, NULL);
    CHECK_EQ(errors, 0);
    CHECK_EQ(stream_count(s), 0);
    free(s);
}

/** Single-producer / single-consumer stress from counter 0. */
static void test_concurrent(void)
{
    run_stress(0);
}

/** The same, with the 32-bit counters rolling over partway through. */
static void test_concurrent_across_wrap(void)
{
    run_stress(UINT32_MAX - STRESS_BYTES / 2);
}


/** Zero-length writes and takes are no-ops, and a take into an empty stream copies nothing. */
static void test_zero_length(void)
{
    stream_t *s = new_stream();
    uint8_t in[8] = {1, 2, 3, 4, 5, 6, 7, 8}, out[8] = {0};
    CHECK_EQ(stream_write(s, in, 0), 0);
    CHECK_EQ(stream_count(s), 0);
    CHECK_EQ(stream_take(s, out, 0), 0);
    CHECK_EQ(stream_write(s, in, sizeof in), sizeof in);
    CHECK_EQ(stream_take(s, out, 0), 0);                  /* nothing taken, nothing lost */
    CHECK_EQ(stream_count(s), sizeof in);
    CHECK_EQ(stream_take(s, out, sizeof out), sizeof out);
    CHECK(memcmp(in, out, sizeof in) == 0);
    free(s);
}

/** Many small writes and takes of mismatched sizes keep every byte in order across many wraps. */
static void test_mismatched_chunks_across_wraps(void)
{
    stream_t *s = new_stream();
    set_counters(s, STREAM_BYTES - 7);                    /* wrap almost at once */
    size_t written = 0, taken = 0, errors = 0;
    const size_t total = 3 * STREAM_BYTES + 1000;         /* several wraps */
    uint8_t chunk[1000], out[777];
    while (taken < total) {
        size_t want = 1 + (written * 7919u) % sizeof chunk;
        if (want > total - written) want = total - written;
        for (size_t i = 0; i < want; i++) chunk[i] = pattern_byte(written + i);
        written += stream_write(s, chunk, want);          /* may store fewer when nearly full */
        size_t n = stream_take(s, out, sizeof out);
        for (size_t i = 0; i < n; i++) {
            if (out[i] != pattern_byte(taken + i)) errors++;
        }
        taken += n;
    }
    CHECK_EQ(errors, 0);
    CHECK_EQ(stream_count(s), 0);
    free(s);
}

static const test_case_t tests[] = {
    TEST(test_init_empty),
    TEST(test_write_then_take),
    TEST(test_partial_take),
    TEST(test_write_when_full),
    TEST(test_wrap),
    TEST(test_counter_wrap),
    TEST(test_zero_length),
    TEST(test_mismatched_chunks_across_wraps),
    TEST(test_concurrent),
    TEST(test_concurrent_across_wrap),
};

/* main(): run them all, exit non-zero if any check failed. */
int main(void)
{
    size_t failed = 0;
    for (size_t i = 0; i < sizeof tests / sizeof tests[0]; i++) {
        checks_failed = 0;
        tests[i].fn();
        printf("[%s] %s\n", checks_failed == 0 ? "PASS" : "FAIL", tests[i].name);
        if (checks_failed != 0) {
            failed++;
        }
    }
    printf("\n%zu/%zu tests passed\n", sizeof tests / sizeof tests[0] - failed, sizeof tests / sizeof tests[0]);
    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
