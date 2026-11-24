/*
 * test_persist.c -- unit tests for src/persist.c: the counter files of
 * PROTOCOL-edge.md 5.1 (one 8-byte big-endian value, written atomically).
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "test_main.h"

#include "persist.h"

static char path[256];

static void fresh_path(void)
{
    snprintf(path, sizeof path, "/tmp/test_persist_%ld_%d.u64", (long)getpid(), rand());
    unlink(path);
}

/** A missing file reads as 0 without error; a value written is read back; a rewrite replaces it. */
static void test_round_trip(void)
{
    uint64_t v = 123;
    fresh_path();
    CHECK_EQ(persist_read_u64(path, &v), 0);
    CHECK_EQ(v, 0);
    CHECK_EQ(persist_write_u64(path, UINT64_C(0x0102030405060708)), 0);
    CHECK_EQ(persist_read_u64(path, &v), 0);
    CHECK(v == UINT64_C(0x0102030405060708));
    CHECK_EQ(persist_write_u64(path, UINT64_MAX), 0);
    CHECK_EQ(persist_read_u64(path, &v), 0);
    CHECK(v == UINT64_MAX);
    unlink(path);
}

/** The file holds exactly eight big-endian bytes, as the Python's write_u64_file. */
static void test_layout(void)
{
    fresh_path();
    CHECK_EQ(persist_write_u64(path, UINT64_C(0x0102030405060708)), 0);
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL);
    if (f != NULL) {
        uint8_t raw[16];
        size_t  n = fread(raw, 1, sizeof raw, f);
        fclose(f);
        CHECK_EQ(n, 8);
        static const uint8_t want[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        CHECK_BYTES(raw, want, 8);
    }
    unlink(path);
}

/** A file of the wrong size is an error (EINVAL), not a silent reset to 0. */
static void test_wrong_size_is_an_error(void)
{
    uint64_t v = 7;
    fresh_path();
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    if (f != NULL) {
        fwrite("abc", 1, 3, f);
        fclose(f);
    }
    CHECK_EQ(persist_read_u64(path, &v), EINVAL);
    unlink(path);
}

/** A write into a directory that does not exist fails with an errno, leaving no file. */
static void test_unwritable_path(void)
{
    int err = persist_write_u64("/nonexistent-dir-for-test/x.u64", 1);
    CHECK(err != 0);
}

/** No temporary file (persist.c names it "<path>.tmp.<pid>") is left behind after a write. */
static void test_no_temporary_left(void)
{
    fresh_path();
    CHECK_EQ(persist_write_u64(path, 42), 0);
    char tmp[300];
    snprintf(tmp, sizeof tmp, "%s.tmp.%ld", path, (long)getpid());
    CHECK_MSG(access(tmp, F_OK) != 0, "%s was left behind", tmp);
    unlink(path);
}

static const test_case_t tests[] = {
    TEST(test_round_trip),
    TEST(test_layout),
    TEST(test_wrong_size_is_an_error),
    TEST(test_unwritable_path),
    TEST(test_no_temporary_left),
};

TEST_MAIN(tests)
