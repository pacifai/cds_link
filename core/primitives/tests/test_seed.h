/*
 * test_seed.h -- the seed of a test run's random inputs, shared by the test
 * programs here, in edge/tests and in guard/tests.
 *
 * A run has one seed: the environment's TEST_SEED (decimal or 0x hex) if it
 * is set, else a fresh one from /dev/urandom.  The tests' generators mix it
 * into their own fixed stream numbers, so a run's inputs differ from the
 * last run's and TEST_SEED=n repeats them.  `make tests` draws one seed for
 * all its suites and prints it with the summary; a test program prints it
 * after a test that failed and at its end (test_seed_report).
 *
 * Inputs whose answers are fixed (known-answer vectors, recorded traces)
 * must not vary.  A test that compares with such answers starts with
 * FIXED_INPUTS(); a program made of them defines TEST_INPUTS_FIXED as 1
 * before it includes this file.  test_seed_or_zero() then returns 0, and
 * the generators leave their streams as they are without the seed.
 */

#ifndef TEST_SEED_H
#define TEST_SEED_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifndef TEST_INPUTS_FIXED
#define TEST_INPUTS_FIXED 0
#endif

/** The finalizer of splitmix64: spreads a seed's bits over the word. */
static inline uint64_t test_seed_mix(uint64_t x)
{
    x += UINT64_C(0x9E3779B97F4A7C15);
    x = (x ^ (x >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94D049BB133111EB);
    return x ^ (x >> 31);
}

/** @return whether the test now running has asked for fixed inputs (settable) */
static inline int *test_inputs_fixed(void)
{
    static int fixed = TEST_INPUTS_FIXED;
    return &fixed;
}

/** @return whether this program has used the run's seed (settable) */
static inline int *test_seed_used(void)
{
    static int used;
    return &used;
}

/**
 * The run's seed: TEST_SEED, or a fresh one, which is then put in the
 * environment so that every part of the program and its children agree.
 * Never 0.
 */
static inline uint64_t test_run_seed(void)
{
    static uint64_t seed;
    if (seed == 0) {
        const char *text = getenv("TEST_SEED");
        if (text != NULL && *text != '\0') {
            seed = strtoull(text, NULL, 0);
        } else {
            FILE *f = fopen("/dev/urandom", "rb");
            if (f == NULL || fread(&seed, sizeof seed, 1, f) != 1) {
                fprintf(stderr, "test_seed.h: cannot read /dev/urandom; set TEST_SEED\n");
                exit(EXIT_FAILURE);
            }
            fclose(f);
            char decimal[32];
            snprintf(decimal, sizeof decimal, "%llu", (unsigned long long)seed);
            setenv("TEST_SEED", decimal, 1);
        }
        if (seed == 0) {
            seed = 1;
        }
    }
    *test_seed_used() = 1;
    return seed;
}

/** @return the run's seed, or 0 while the inputs are fixed */
static inline uint64_t test_seed_or_zero(void)
{
    return *test_inputs_fixed() ? 0 : test_run_seed();
}

/** Makes the inputs of the rest of this test fixed: its answers are. */
#define FIXED_INPUTS() (*test_inputs_fixed() = 1)

/**
 * Prints the run's seed, if this program has used it.
 *
 * @param indent  printed before it
 */
static inline void test_seed_report(const char *indent)
{
    if (*test_seed_used()) {
        printf("%sseed: TEST_SEED=%llu\n", indent, (unsigned long long)test_run_seed());
        fflush(stdout);
    }
}

#endif /* TEST_SEED_H */
