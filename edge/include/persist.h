/*
 * persist.h -- the two persisted counters of PROTOCOL-edge.md 5.1: a file
 * holding one 8-byte big-endian value, written to a temporary name, flushed
 * and renamed into place, so a crash leaves the old value or the new one.
 */

#ifndef PERSIST_H
#define PERSIST_H

#include <stdbool.h>
#include <stdint.h>

/**
 * Reads the stored value.  Does not follow a symbolic link (ELOOP).
 *
 * @param path   the file
 * @param value  receives the value; 0 if it cannot be read
 * @return 0 on success; ENOENT if the file does not exist (the caller decides
 *         whether that is an error); EINVAL for a file of the wrong size;
 *         EPERM for one that is not a regular file owned by this user, or
 *         that group or others may write; otherwise the errno value
 */
int persist_read_u64(const char *path, uint64_t *value);

/**
 * Writes the value atomically: to a new temporary file "<path>.tmp.<pid>",
 * flushed, renamed into place, then the directory flushed.  A file or
 * symbolic link already at the temporary name is removed, never written
 * through.
 *
 * @param path   the file
 * @param value  the value
 * @return 0 once the file holds the new value (a directory the filesystem
 *         cannot flush is not an error); EIO if flushing the directory fails
 *         with an I/O error (the rename may not survive a power loss) or a
 *         write is short; otherwise the errno value
 */
int persist_write_u64(const char *path, uint64_t value);

#endif /* PERSIST_H */
