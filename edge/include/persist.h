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
 * Reads the value.
 *
 * @param path   the file
 * @param value  receives the value; 0 if it cannot be read
 * @return 0; ENOENT if the file does not exist, which the caller must decide
 *         about (it is not reported as a value of 0); any other errno, or
 *         EINVAL for a file of the wrong size, which is a start-up error, not
 *         a silent reset.
 */
int persist_read_u64(const char *path, uint64_t *value);

/**
 * Writes the value atomically: a temporary file, flushed, renamed into
 * place, then the directory flushed.  The temporary file ("<path>.tmp.<pid>")
 * is always created afresh: one already there, a stale file or a symbolic
 * link, is removed first, never written through.
 *
 * @param path   the file
 * @param value  the value
 * @return 0 once the file holds the new value (a failure to flush the
 *         directory afterward is not reported: the write is in place),
 *         or an errno value if it does not
 */
int persist_write_u64(const char *path, uint64_t value);

#endif /* PERSIST_H */
