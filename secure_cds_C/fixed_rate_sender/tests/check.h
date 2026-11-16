/*
 * check.h -- the minimal test harness shared by the test programs.
 *
 * CHECK and CHECK_EQ record a failure and carry on, so one run reports every
 * problem.  A test program resets `checks_failed` before each test and reads
 * it afterwards.
 */
#ifndef CHECK_H
#define CHECK_H

#include <stdio.h>

static int checks_failed;   /* failed checks in the current test */

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "    %s:%d: CHECK failed: %s\n",               \
                    __FILE__, __LINE__, #cond);                            \
            checks_failed++;                                               \
        }                                                                  \
    } while (0)

#define CHECK_EQ(a, b)                                                     \
    do {                                                                   \
        long long a_ = (long long)(a), b_ = (long long)(b);                \
        if (a_ != b_) {                                                    \
            fprintf(stderr, "    %s:%d: CHECK_EQ failed: %s == %s "        \
                    "(%lld != %lld)\n", __FILE__, __LINE__, #a, #b, a_, b_);\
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
