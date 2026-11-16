/*
 * util.h -- small general-purpose helpers.
 *
 * The functions are defined here as `static inline` so that this header can
 * be included from any number of source files without a separate .c file:
 * each translation unit gets its own private copy (`static`), and `inline`
 * keeps the compiler from warning about copies a file does not use.
 */

#ifndef UTIL_H
#define UTIL_H

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#include "platform.h"
#include "sender.h"

/**
 * Writes a 16-bit value, most significant byte first.
 *
 * @param dest   2 bytes to write
 * @param value  the value
 */
static inline void write_u16_big_endian(uint8_t *dest, uint16_t value)
{
    dest[0] = (uint8_t)(value >> 8);
    dest[1] = (uint8_t)(value);
}

/**
 * Writes a 64-bit value, most significant byte first.
 *
 * @param dest   8 bytes to write
 * @param value  the value
 */
static inline void write_u64_big_endian(uint8_t *dest, uint64_t value)
{
    for (int i = 0; i < 8; i++) {
        dest[i] = (uint8_t)(value >> (56 - 8 * i));
    }
}

/**
 * @param source  2 bytes, most significant first
 * @return the 16-bit value they hold
 */
static inline uint16_t read_u16_big_endian(const uint8_t *source)
{
    return (uint16_t)((source[0] << 8) | source[1]);
}

/**
 * @param source  8 bytes, most significant first
 * @return the 64-bit value they hold
 */
static inline uint64_t read_u64_big_endian(const uint8_t *source)
{
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        value = (value << 8) | source[i];
    }
    return value;
}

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

/**
 * Sleeps for one packet interval.
 *
 * @param sender  the sender whose interval to sleep for
 */
static inline void sleep_one_interval(const sender_t *sender)
{
    sleep_until(now_ns() + whole_interval_ns(sender));
}

#endif /* UTIL_H */
