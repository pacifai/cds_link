/*
 * wire.h -- the wire format: the packet header, the sealing and opening of
 * one packet, and the symbol inside it (PROTOCOL-edge.md section 1).
 *
 * Everything both ends must agree on byte for byte is here and in
 * constants.h sections 2 and 3.  The tests check this file against packets
 * the Python reference produced.
 *
 *   wire_seal    header || AEAD(symbol) || tag
 *   wire_open    the reverse, with the key the caller chose by the packet's
 *                position (key row: K0; data row or repair: the era key)
 *
 * The associated data is the 32-byte header, so no header field can be
 * altered.  The nonce is the packet counter (kdf.h, nonce_from_counter),
 * which the sender never repeats, and every run has its own keys.
 *
 * See src/wire.c.
 */

#ifndef WIRE_H
#define WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "constants.h"

/* The clear fields of one packet. */
typedef struct {
    uint8_t  run_id[RUN_ID_BYTES];
    uint64_t counter;
} wire_header_t;

/* Result of wire_unpack_header(). */
typedef enum {
    WIRE_OK,
    WIRE_WRONG_SIZE,      /* not exactly the channel's packet size */
    WIRE_BAD_VERSION,     /* byte 0 is not WIRE_VERSION            */
    WIRE_BAD_RESERVED     /* a reserved byte is not zero           */
} wire_result_t;

/* ------------------------------------------------------------------------ */
/* Sealing and opening                                                      */
/* ------------------------------------------------------------------------ */

/**
 * Builds one packet: the header, then the symbol sealed under `key` with the
 * header as associated data.
 *
 * @param key            the key for this row (K0 or the era key)
 * @param run_id         the sender's run id
 * @param counter        the packet counter, also the nonce
 * @param symbol         `payload_bytes` bytes of plaintext (from symbol_make)
 * @param payload_bytes  the channel's symbol size
 * @param packet         receives `payload_bytes` + OVERHEAD_BYTES bytes
 */
void wire_seal(const uint8_t key[32], const uint8_t run_id[RUN_ID_BYTES], uint64_t counter,
               const uint8_t *symbol, size_t payload_bytes, uint8_t *packet);

/**
 * Authenticates and decrypts one packet whose header has passed
 * wire_unpack_header().  The nonce is taken from the packet's counter.
 *
 * @param key           the key the caller chose for this row
 * @param packet        the received packet
 * @param packet_bytes  the channel's packet size
 * @param symbol        receives `packet_bytes` - OVERHEAD_BYTES bytes of plaintext;
 *                      zeroed if the packet does not authenticate
 * @return true if the packet authenticated
 */
bool wire_open(const uint8_t key[32], const uint8_t *packet, size_t packet_bytes, uint8_t *symbol);

/* ------------------------------------------------------------------------ */
/* Header                                                                   */
/* ------------------------------------------------------------------------ */

/**
 * Lays out the header: version 9, zero reserved bytes, run id, counter.
 *
 * @param out      receives HEADER_BYTES bytes
 * @param run_id   the sender's 16-byte run id
 * @param counter  the packet counter
 */
void wire_pack_header(uint8_t out[HEADER_BYTES], const uint8_t run_id[RUN_ID_BYTES], uint64_t counter);

/**
 * Checks a received packet's size, version and reserved bytes, and reads the
 * clear fields.  No cryptography: a receiver does these cheap checks before
 * any key work.
 *
 * @param packet        the received bytes
 * @param size          how many were received
 * @param packet_bytes  the channel's packet size
 * @param header        receives the fields; valid only on WIRE_OK
 * @return WIRE_OK, or why the packet was rejected
 */
wire_result_t wire_unpack_header(const uint8_t *packet, size_t size, size_t packet_bytes, wire_header_t *header);

/* ------------------------------------------------------------------------ */
/* Symbols                                                                  */
/* ------------------------------------------------------------------------ */

/**
 * Lays out one symbol: length, type, body, then zero padding (the Python's
 * make_symbol).
 *
 * @param symbol         receives `payload_bytes` bytes
 * @param payload_bytes  the channel's symbol size
 * @param type           T_APP, T_KEY or T_DUMMY (a decoy)
 * @param body           the data; not read if `length` is 0
 * @param length         bytes of data, at most payload_bytes - SYMBOL_HEADER_BYTES
 */
void symbol_make(uint8_t *symbol, size_t payload_bytes, uint8_t type, const uint8_t *body, size_t length);

/**
 * Reads a symbol's fields (the Python's parse_symbol).
 *
 * @param symbol         `payload_bytes` bytes of plaintext
 * @param payload_bytes  the channel's symbol size
 * @param type           receives the type
 * @param body           receives a pointer into `symbol` at the data
 * @param length         receives the data length
 * @return true, or false (outputs untouched) if the length field exceeds what
 *         the symbol can hold
 */
bool symbol_parse(const uint8_t *symbol, size_t payload_bytes, uint8_t *type, const uint8_t **body, size_t *length);

#endif /* WIRE_H */
