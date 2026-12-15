/*
 * persist.c -- see persist.h.
 */

#define _DEFAULT_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bytes.h"
#include "persist.h"

int persist_read_u64(const char *path, uint64_t *value)
{
    *value = 0;
    /* Not through a symbolic link, and not a file another user may write: either would let someone
     * else choose the value (lower the high-water mark, or push the counter to the end of its range). */
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return errno;   /* ENOENT included: whether a missing file is an error is the caller's to say */
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return err;
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        close(fd);
        return EPERM;
    }
    uint8_t raw[9];
    ssize_t n = read(fd, raw, sizeof raw);
    close(fd);
    if (n != 8) {
        return n < 0 ? errno : EINVAL;
    }
    *value = load_u64_be(raw);
    return 0;
}

/** Flushes the directory holding `path`, so a rename into it survives a power loss. */
static int sync_directory(const char *path)
{
    char copy[1024];
    if (snprintf(copy, sizeof copy, "%s", path) >= (int)sizeof copy) {
        return ENAMETOOLONG;
    }
    int fd = open(dirname(copy), O_RDONLY);
    if (fd < 0) {
        return errno;
    }
    int err = fsync(fd) != 0 ? errno : 0;
    close(fd);
    return err;
}

int persist_write_u64(const char *path, uint64_t value)
{
    char tmp[1024];
    if (snprintf(tmp, sizeof tmp, "%s.tmp.%ld", path, (long)getpid()) >= (int)sizeof tmp) {
        return ENAMETOOLONG;
    }
    /* A new file, never one already there: not a symbolic link someone planted, which would turn this write
     * into one wherever it points, nor a file of another writer.  One left by a run that died between
     * creating and renaming it (or by an earlier process of the same pid) is removed once, then the
     * creation tried again. */
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0 && errno == EEXIST && unlink(tmp) == 0) {
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    }
    if (fd < 0) {
        return errno;
    }
    uint8_t raw[8];
    store_u64_be(raw, value);
    int     err     = 0;
    ssize_t written = write(fd, raw, sizeof raw);
    if (written != (ssize_t)sizeof raw) {
        err = written < 0 ? errno : EIO;                   /* a short write sets no errno */
    } else if (fsync(fd) != 0) {
        err = errno;
    }
    if (close(fd) != 0 && err == 0) {
        err = errno;
    }
    if (err == 0 && rename(tmp, path) != 0) {
        err = errno;
    }
    if (err != 0) {
        unlink(tmp);
        return err;
    }
    /* The file now holds the new value.  Flushing the directory only makes the rename survive a
     * power loss in the next moments; a filesystem that cannot flush a directory (some network and
     * overlay filesystems) must not make a successful write look like a failure, which would stop
     * the transmit thread at the old reserve for good.  An I/O error is another matter: the rename
     * may not be on the disk, and a power loss would bring back the old value. */
    if (sync_directory(path) == EIO) {
        return EIO;
    }
    return 0;
}
