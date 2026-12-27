/*
 * test_main.h -- what the test programs here and in edge/tests share: the
 * CHECK macros of check.h, a byte-array check, a hex decoder for vectors
 * quoted from RFCs, a pattern filler, and the runner, so that each test file
 * is only its tests and a table of them.
 *
 * Usage:
 *     #include "test_main.h"
 *     static void test_x(void) { CHECK(...); }
 *     static const test_case_t tests[] = { TEST(test_x) };
 *     TEST_MAIN(tests)
 */

#ifndef TEST_MAIN_H
#define TEST_MAIN_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "test_seed.h"

/*
 * LONG_TEST is 1 when `make longtest` builds the tests: loops then run
 * over more inputs, longer messages and more seeds, and a few tests that
 * take seconds each are added.  Plain `make test` leaves it 0.
 */
#ifndef LONG_TEST
#define LONG_TEST 0
#endif

/**
 * Picks a bound by test length: `normal` for `make test`, `extended` for
 * `make longtest`.  Both must be integer constants, so the result can size
 * an array.
 */
#define SHORT_OR_LONG(normal, extended) (LONG_TEST ? (extended) : (normal))

/*
 * CRYPTO_BACKEND names the implementation a test program is linked
 * against.  The Makefile defines it per program, from BACKEND, and
 * TEST_MAIN prints it first, so every run shows which code it tested.
 */
#ifndef CRYPTO_BACKEND
#define CRYPTO_BACKEND "unknown (not built by the Makefile)"
#endif

/**
 * Checks two byte arrays for equality, reporting the first differing byte
 * the way CHECK reports a failure (stdout, flushed).
 *
 * @param a       first array
 * @param b       second array
 * @param length  bytes to compare
 */
#define CHECK_BYTES(a, b, length)                                              \
    do {                                                                       \
        const uint8_t *a_ = (const uint8_t *)(a), *b_ = (const uint8_t *)(b);  \
        size_t n_ = (length), i_ = 0;                                          \
        while (i_ < n_ && a_[i_] == b_[i_]) {                                  \
            i_++;                                                              \
        }                                                                      \
        if (i_ < n_) {                                                         \
            printf("    %s:%d: CHECK_BYTES failed: %s vs %s differ "           \
                   "at byte %zu (0x%02x != 0x%02x)\n", __FILE__, __LINE__,     \
                   #a, #b, i_, a_[i_], b_[i_]);                                \
            fflush(stdout);                                                    \
            checks_failed++;                                                   \
        }                                                                      \
    } while (0)

/**
 * Decodes a hex string, skipping every non-hex character (such as the spaces
 * and colons RFCs print).  An odd final digit is ignored.
 *
 * @param hex  the text
 * @param out  receives the bytes; must have room for strlen(hex) / 2
 * @return the number of bytes written
 */
static inline size_t hex_to_bytes(const char *hex, uint8_t *out)
{
    size_t n = 0;
    int    high = -1;
    for (; *hex != '\0'; hex++) {
        int v;
        if (*hex >= '0' && *hex <= '9') {
            v = *hex - '0';
        } else if (*hex >= 'a' && *hex <= 'f') {
            v = *hex - 'a' + 10;
        } else if (*hex >= 'A' && *hex <= 'F') {
            v = *hex - 'A' + 10;
        } else {
            continue;   /* separator */
        }
        if (high < 0) {
            high = v;
        } else {
            out[n++] = (uint8_t)(high << 4 | v);
            high = -1;
        }
    }
    return n;
}

/**
 * Fills a buffer with a pattern that depends on `seed`, so inputs are
 * distinct and reproducible.  With fixed inputs (test_seed.h) it is the
 * formula of tests/gen_vectors.py.  Otherwise each byte of that pattern is
 * XORed with a byte that depends on the run's seed and the byte's position
 * alone: the bytes change from run to run, and two buffers differ in a run
 * exactly where their patterns differ.
 *
 * @param buf     buffer to fill
 * @param length  bytes to fill
 * @param seed    selects the pattern
 */
static inline void fill_pattern(uint8_t *buf, size_t length, uint32_t seed)
{
    uint64_t run = test_seed_or_zero(), mask = 0;
    for (size_t i = 0; i < length; i++) {
        if (run != 0 && i % 8 == 0) {
            mask = test_seed_mix(run ^ test_seed_mix(i / 8));
        }
        buf[i] = (uint8_t)(seed * 131u + i * 7u + (i * i) / 3u) ^ (uint8_t)(mask >> (8 * (i % 8)));
    }
}

/**
 * Defines main(): prints the backend under test, runs every test in the
 * table, prints PASS or FAIL for each, and exits with EXIT_FAILURE if any
 * test failed.  Each test starts with varied inputs unless the program's
 * are fixed (test_seed.h); the run's seed is printed after a test that
 * failed and at the end, if any test used it.
 *
 * @param table  the test_case_t array
 */
#define TEST_MAIN(table)                                                       \
    int main(void)                                                             \
    {                                                                          \
        size_t n_tests = sizeof (table) / sizeof (table)[0];                   \
        size_t n_failed = 0;                                                   \
        printf("Backend: %s%s\n\n", CRYPTO_BACKEND,                            \
               LONG_TEST ? "  [long test]" : "");                              \
        for (size_t i = 0; i < n_tests; i++) {                                 \
            checks_failed = 0;                                                 \
            *test_inputs_fixed() = TEST_INPUTS_FIXED;                          \
            (table)[i].fn();                                                   \
            printf("[%s] %s\n", checks_failed == 0 ? "PASS" : "FAIL", (table)[i].name); \
            if (checks_failed != 0) {                                          \
                n_failed++;                                                    \
                test_seed_report("    ");                                      \
            }                                                                  \
        }                                                                      \
        printf("\n%zu/%zu tests passed\n", n_tests - n_failed, n_tests);       \
        test_seed_report("");                                                  \
        return n_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;                    \
    }

#endif /* TEST_MAIN_H */
