/*
 * util.h -- small general-purpose helpers.
 *
 * The byte-order helpers that used to live here are now in the primitives'
 * bytes.h (load/store_u16/u32/u64), which the wire format uses directly.
 * What remains is command-line parsing, which depends on nothing else, so
 * this header no longer pulls in sender.h (sleep_one_interval moved there,
 * where the sender type it needs is defined).
 *
 * The one function is `static inline` so this header can be included from any
 * number of source files without a separate .c file.
 */

#ifndef UTIL_H
#define UTIL_H

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>

/**
 * Parses a whole decimal number.
 *
 * @param text   the text
 * @param min    smallest allowed value
 * @param max    largest allowed value
 * @param value  receives the number
 * @return true if `text` is entirely a number in [min, max]
 */
static inline bool parse_number(const char *text, long min, long max, long *value)
{
    char *end;
    errno  = 0;
    *value = strtol(text, &end, 10);
    return errno == 0 && end != text && *end == '\0' && *value >= min && *value <= max;
}

#endif /* UTIL_H */
