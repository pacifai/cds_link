/*
 * util.h -- command-line parsing shared by main.c and the tests.  Depends on
 * nothing else in the link; `static inline` so it needs no .c file.
 */

#ifndef UTIL_H
#define UTIL_H

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>

/**
 * Parses a decimal number that must make up the whole text.
 *
 * @param text   the text to parse
 * @param min    smallest allowed value
 * @param max    largest allowed value
 * @param value  receives the number (unspecified if false is returned)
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
