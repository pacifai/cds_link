/*
 * persist.h -- the two persisted counters of PROTOCOL.md 5.1: a file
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
 * @param value  receives the value; 0 if the file does not exist
 * @return 0; ENOENT is not an error.  Any other errno, or a file of the
 *         wrong size (reported as EINVAL), is a start-up error, not a silent reset.
 */
int persist_read_u64(const char *path, uint64_t *value);

/**
 * Writes the value atomically.
 *
 * @param path   the file
 * @param value  the value
 * @return 0, or an errno value
 */
int persist_write_u64(const char *path, uint64_t value);

#endif /* PERSIST_H */
