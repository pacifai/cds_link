/*
 * test_persist.c -- unit tests for src/persist.c: the counter files of
 * PROTOCOL-edge.md 5.1 (one 8-byte big-endian value, written atomically).
 */

#define _DEFAULT_SOURCE   /* symlink() */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test_main.h"

#include "persist.h"

static char path[256];

static void fresh_path(void)
{
    snprintf(path, sizeof path, "/tmp/test_persist_%ld_%d.u64", (long)getpid(), rand());
    unlink(path);
}

/** A missing file is ENOENT, for the caller to decide about; a value written is read back; a rewrite replaces it. */
static void test_round_trip(void)
{
    uint64_t v = 123;
    fresh_path();
    CHECK_EQ(persist_read_u64(path, &v), ENOENT);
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

/** A temporary file left by an earlier writer is replaced, not written through or appended to. */
static void test_stale_temporary(void)
{
    fresh_path();
    char tmp[300];
    snprintf(tmp, sizeof tmp, "%s.tmp.%ld", path, (long)getpid());
    FILE *f = fopen(tmp, "wb");
    CHECK(f != NULL);
    if (f != NULL) {
        fwrite("stale stale", 1, 11, f);
        fclose(f);
    }
    uint64_t v = 0;
    CHECK_EQ(persist_write_u64(path, 77), 0);
    CHECK_EQ(persist_read_u64(path, &v), 0);
    CHECK(v == 77);
    CHECK_MSG(access(tmp, F_OK) != 0, "%s was left behind", tmp);
    unlink(path);
}

/** A symbolic link planted at the temporary name is removed, not followed: the file it points to is untouched. */
static void test_planted_link(void)
{
    fresh_path();
    char tmp[300], target[300];
    snprintf(tmp, sizeof tmp, "%s.tmp.%ld", path, (long)getpid());
    snprintf(target, sizeof target, "%s.target", path);
    FILE *f = fopen(target, "wb");
    CHECK(f != NULL);
    if (f != NULL) {
        fwrite("victim", 1, 6, f);
        fclose(f);
    }
    CHECK_EQ(symlink(target, tmp), 0);
    uint64_t v = 0;
    CHECK_EQ(persist_write_u64(path, 99), 0);
    CHECK_EQ(persist_read_u64(path, &v), 0);
    CHECK(v == 99);
    char    got[16] = {0};
    f = fopen(target, "rb");
    CHECK(f != NULL);
    if (f != NULL) {
        CHECK_EQ(fread(got, 1, sizeof got, f), 6);
        fclose(f);
    }
    CHECK_BYTES((const uint8_t *)got, (const uint8_t *)"victim", 6);
    unlink(target);
    unlink(tmp);
    unlink(path);
}

/** A symbolic link at the file's own name is not read through: whoever planted it would choose the value. */
static void test_read_refuses_link(void)
{
    fresh_path();
    char target[300];
    snprintf(target, sizeof target, "%s.target", path);
    CHECK_EQ(persist_write_u64(target, 5), 0);
    CHECK_EQ(symlink(target, path), 0);
    uint64_t v = 9;
    CHECK(persist_read_u64(path, &v) != 0);
    CHECK_EQ(v, 0);
    unlink(path);
    unlink(target);
}

/** A file others may write is refused: another user could lower the mark or raise the counter. */
static void test_read_refuses_writable_by_others(void)
{
    fresh_path();
    CHECK_EQ(persist_write_u64(path, 5), 0);
    uint64_t v = 9;
    CHECK_EQ(chmod(path, 0622), 0);
    CHECK_EQ(persist_read_u64(path, &v), EPERM);
    CHECK_EQ(v, 0);
    CHECK_EQ(chmod(path, 0644), 0);                    /* readable by others is fine: the value is no secret */
    CHECK_EQ(persist_read_u64(path, &v), 0);
    CHECK(v == 5);
    unlink(path);
}

static const test_case_t tests[] = {
    TEST(test_read_refuses_link),
    TEST(test_read_refuses_writable_by_others),
    TEST(test_round_trip),
    TEST(test_layout),
    TEST(test_wrong_size_is_an_error),
    TEST(test_unwritable_path),
    TEST(test_no_temporary_left),
    TEST(test_stale_temporary),
    TEST(test_planted_link),
};

TEST_MAIN(tests)
