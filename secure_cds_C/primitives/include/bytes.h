/*
 * bytes.h -- byte-order, rotation and constant-time helpers shared by every
 * module in this library.
 *
 * The functions are `static inline` so that this header can be included from
 * any number of source files without a separate .c file (as util.h does in
 * fixed_rate_sender).  Each is a few lines of shifts and masks: the form a
 * hardware description would take.
 */

#ifndef BYTES_H
#define BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------------ */
/* Little-endian (ChaCha20, Poly1305, Keccak, X25519)                        */
/* ------------------------------------------------------------------------ */

/**
 * @param source  4 bytes, least significant first
 * @return the 32-bit value they hold
 */
static inline uint32_t load_u32_le(const uint8_t *source)
{
    return (uint32_t)source[0]
         | (uint32_t)source[1] << 8
         | (uint32_t)source[2] << 16
         | (uint32_t)source[3] << 24;
}

/**
 * Writes a 32-bit value, least significant byte first.
 *
 * @param dest   4 bytes to write
 * @param value  the value
 */
static inline void store_u32_le(uint8_t *dest, uint32_t value)
{
    dest[0] = (uint8_t)(value);
    dest[1] = (uint8_t)(value >> 8);
    dest[2] = (uint8_t)(value >> 16);
    dest[3] = (uint8_t)(value >> 24);
}

/**
 * @param source  8 bytes, least significant first
 * @return the 64-bit value they hold
 */
static inline uint64_t load_u64_le(const uint8_t *source)
{
    uint64_t value = 0;
    for (int i = 7; i >= 0; i--) {
        value = (value << 8) | source[i];
    }
    return value;
}

/**
 * Writes a 64-bit value, least significant byte first.
 *
 * @param dest   8 bytes to write
 * @param value  the value
 */
static inline void store_u64_le(uint8_t *dest, uint64_t value)
{
    for (int i = 0; i < 8; i++) {
        dest[i] = (uint8_t)(value >> (8 * i));
    }
}

/* ------------------------------------------------------------------------ */
/* Big-endian (SHA-256, the protocol's counters and lengths)                 */
/* ------------------------------------------------------------------------ */

/**
 * @param source  2 bytes, most significant first
 * @return the 16-bit value they hold
 */
static inline uint16_t load_u16_be(const uint8_t *source)
{
    return (uint16_t)((uint16_t)source[0] << 8 | source[1]);
}

/**
 * Writes a 16-bit value, most significant byte first.
 *
 * @param dest   2 bytes to write
 * @param value  the value
 */
static inline void store_u16_be(uint8_t *dest, uint16_t value)
{
    dest[0] = (uint8_t)(value >> 8);
    dest[1] = (uint8_t)(value);
}

/**
 * @param source  4 bytes, most significant first
 * @return the 32-bit value they hold
 */
static inline uint32_t load_u32_be(const uint8_t *source)
{
    return (uint32_t)source[0] << 24
         | (uint32_t)source[1] << 16
         | (uint32_t)source[2] << 8
         | (uint32_t)source[3];
}

/**
 * Writes a 32-bit value, most significant byte first.
 *
 * @param dest   4 bytes to write
 * @param value  the value
 */
static inline void store_u32_be(uint8_t *dest, uint32_t value)
{
    dest[0] = (uint8_t)(value >> 24);
    dest[1] = (uint8_t)(value >> 16);
    dest[2] = (uint8_t)(value >> 8);
    dest[3] = (uint8_t)(value);
}

/**
 * @param source  8 bytes, most significant first
 * @return the 64-bit value they hold
 */
static inline uint64_t load_u64_be(const uint8_t *source)
{
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        value = (value << 8) | source[i];
    }
    return value;
}

/**
 * Writes a 64-bit value, most significant byte first.
 *
 * @param dest   8 bytes to write
 * @param value  the value
 */
static inline void store_u64_be(uint8_t *dest, uint64_t value)
{
    for (int i = 0; i < 8; i++) {
        dest[i] = (uint8_t)(value >> (56 - 8 * i));
    }
}

/* ------------------------------------------------------------------------ */
/* Rotation                                                                 */
/* ------------------------------------------------------------------------ */

/*
 * The right shift's count is masked to the word size so that a rotation by
 * 0 is defined (a shift by the full width is undefined in C); Keccak's lane
 * (0, 0) has rotation offset 0.  Compilers recognize the idiom as a rotate.
 */

/**
 * @param value  the word
 * @param bits   0 to 31
 * @return `value` rotated left by `bits`
 */
static inline uint32_t rotl32(uint32_t value, unsigned bits)
{
    return (value << bits) | (value >> ((32 - bits) & 31));
}

/**
 * @param value  the word
 * @param bits   0 to 63
 * @return `value` rotated left by `bits`
 */
static inline uint64_t rotl64(uint64_t value, unsigned bits)
{
    return (value << bits) | (value >> ((64 - bits) & 63));
}

/* ------------------------------------------------------------------------ */
/* Constant time                                                            */
/* ------------------------------------------------------------------------ */

/**
 * Compares two buffers in time that depends only on `length`, never on where
 * they first differ.  Use this, and not memcmp(), for authentication tags:
 * memcmp() stops at the first mismatch, and the time it takes tells an
 * attacker how many leading bytes of a forged tag were right.
 *
 * @param a       first buffer
 * @param b       second buffer
 * @param length  bytes to compare
 * @return true if every byte is equal
 */
static inline bool ct_equal(const uint8_t *a, const uint8_t *b, size_t length)
{
    uint8_t difference = 0;
    for (size_t i = 0; i < length; i++) {
        difference |= (uint8_t)(a[i] ^ b[i]);   /* OR, not early return: no data-dependent branch */
    }
    return difference == 0;
}

/**
 * Like ct_equal, but returns a mask for selecting by AND/OR: 0xFF if every
 * byte is equal, 0x00 otherwise.  The mask is computed arithmetically from
 * the accumulated difference, never from a bool, so the compiler has no
 * comparison result to turn into a branch.
 *
 * @param a       first buffer
 * @param b       second buffer
 * @param length  bytes to compare
 * @return 0xFF if equal, else 0x00
 */
static inline uint8_t ct_equal_mask(const uint8_t *a, const uint8_t *b, size_t length)
{
    uint32_t difference = 0;
    for (size_t i = 0; i < length; i++) {
        difference |= (uint32_t)(a[i] ^ b[i]);
    }
    /* difference is 0 ... 255: difference - 1 borrows into bit 8 only when it is 0. */
    return (uint8_t)(0u - (((difference - 1u) >> 8) & 1u));
}

/**
 * Zeroes memory that held a secret.  A plain memset() before a buffer goes
 * out of scope is a "dead store" that the compiler may delete; writing
 * through a volatile pointer is a store it must keep.
 *
 * @param p       the memory
 * @param length  bytes to zero
 */
static inline void secure_zero(void *p, size_t length)
{
    // avoid memset so that the compiler doesn't optimize it out
    volatile uint8_t *v = (volatile uint8_t *)p;
    for (size_t i = 0; i < length; i++) {
        v[i] = 0;
    }
}

#endif /* BYTES_H */
