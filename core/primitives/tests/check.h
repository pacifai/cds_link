/*
 * check.h -- the minimal test harness shared by the test programs.
 *
 * CHECK and CHECK_EQ record a failure and carry on, so one run reports every
 * problem.  A test program resets `checks_failed` before each test and reads
 * it afterward.
 */
#ifndef CHECK_H
#define CHECK_H

#include <stdio.h>

static int checks_failed;   /* failed checks in the current test */

/* Failures go to stdout, flushed, so each one prints just above its test's
 * [FAIL] line even when the output is piped. */
#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("    %s:%d: CHECK failed: %s\n",                        \
                   __FILE__, __LINE__, #cond);                             \
            fflush(stdout);                                                \
            checks_failed++;                                               \
        }                                                                  \
    } while (0)

/* CHECK with a printf-style explanation, for conditions that say nothing
 * on their own (a loop's "found a bad byte"). */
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

#define TEST(fn) { #fn, fn }

#endif /* CHECK_H */
