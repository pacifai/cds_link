/*
 * check.h -- the minimal test harness shared by the test programs.
 *
 * The CHECK macros record a failure and carry on, so one run reports every
 * problem.  The runner (TEST_MAIN in test_main.h, or a program's own) resets
 * `checks_failed` before each test and reads it afterward.
 */
#ifndef CHECK_H
#define CHECK_H

#include <stdio.h>

static int checks_failed;   /* failed checks in the current test */

/**
 * Records a failure if `cond` is false.  Failures go to stdout, flushed, so
 * each prints just above its test's [FAIL] line even when piped.
 */
#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("    %s:%d: CHECK failed: %s\n",                        \
                   __FILE__, __LINE__, #cond);                             \
            fflush(stdout);                                                \
            checks_failed++;                                               \
        }                                                                  \
    } while (0)

/** CHECK with a printf-style message, for conditions that say nothing on their own. */
#define CHECK_MSG(cond, ...)                                               \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("    %s:%d: CHECK failed: ", __FILE__, __LINE__);       \
            printf(__VA_ARGS__);                                           \
            printf("\n");                                                  \
            fflush(stdout);                                                \
            checks_failed++;                                               \
        }                                                                  \
    } while (0)

/** Records a failure unless a == b, both compared as long long; prints both values. */
#define CHECK_EQ(a, b)                                                     \
    do {                                                                   \
        long long a_ = (long long)(a), b_ = (long long)(b);                \
        if (a_ != b_) {                                                    \
            printf("    %s:%d: CHECK_EQ failed: %s == %s "                 \
                   "(got %lld, want %lld)\n", __FILE__, __LINE__, #a, #b, a_, b_);\
            fflush(stdout);                                                \
            checks_failed++;                                               \
        }                                                                  \
    } while (0)

/* One entry in a program's table of tests. */
typedef struct {
    const char *name;
    void (*fn)(void);
} test_case_t;

/** One test_case_t entry for the test function `fn`, named after it. */
#define TEST(fn) { #fn, fn }

#endif /* CHECK_H */
