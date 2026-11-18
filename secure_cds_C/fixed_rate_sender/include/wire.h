/*
 * wire.h -- the wire format: the packet header, the generation mask, the
 * sealing and opening of one packet, and the symbol inside it.
 *
 * Everything that both ends of the link must agree on, byte for byte, is
 * here and in constants.h sections 2 and 3, so that a change to one end is
 * a change to the other.  The format is version 8 of the Python reference
 * (../compare_py/secure_link.py), and the tests check this file against
 * packets that reference produced.
 *
 *   wire_seal    header (masked generation) || AEAD(symbol) || tag
 *   wire_open    the reverse, after the caller has unmasked the generation
 *                and chosen its key
 *
 * The associated data is the 32-byte header as sent, with the masked
 * generation, followed by the true generation as 4 big-endian bytes: so the
 * header cannot be altered, and a packet cannot be made to decrypt under a
 * generation other than the one it was sealed for.  The nonce is the packet
 * counter (kdf.h, nonce_from_counter), which never repeats within a session.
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
    uint8_t  session_id[SESSION_ID_BYTES];
    uint64_t counter;
    uint32_t wire_gen;    /* the generation field as it appears on the wire: masked */
} wire_header_t;

/* Result of wire_unpack_header(). */
typedef enum {
    WIRE_OK,
    WIRE_WRONG_SIZE,      /* not exactly the channel's packet size */
    WIRE_BAD_VERSION,     /* byte 0 is not WIRE_VERSION            */
    WIRE_BAD_RESERVED     /* bytes 1-3 are not zero                */
} wire_result_t;

/* ------------------------------------------------------------------------ */
/* Header and mask                                                          */
/* ------------------------------------------------------------------------ */

/**
 * Lays out the header: version 8, zero reserved bytes, then the fields.
 *
 * @param out         receives HEADER_BYTES bytes
 * @param session_id  the sender's 16-byte session id
 * @param counter     the packet counter
 * @param wire_gen    the generation, already masked
 */
void wire_pack_header(uint8_t out[HEADER_BYTES], const uint8_t session_id[SESSION_ID_BYTES],
                      uint64_t counter, uint32_t wire_gen);

/**
 * Checks a received packet's size, version and reserved bytes, and reads the
 * clear fields.  No cryptography: this is what a receiver does before any
 * key work, and all three rejections are cheap.
 *
 * @param packet        the received bytes
 * @param size          how many were received
 * @param packet_bytes  the channel's packet size
 * @param header        receives the fields; valid only on WIRE_OK
 * @return WIRE_OK, or why the packet was rejected
 */
wire_result_t wire_unpack_header(const uint8_t *packet, size_t size, size_t packet_bytes, wire_header_t *header);

/**
 * The generation mask for one packet, applied: masking and unmasking are the
 * same XOR (the Python's _mask_gen / _unmask_gen).
 *
 * @param mask_key  the session's mask key (kdf_mask_key)
 * @param counter   the packet counter
 * @param gen       a true generation, or a wire generation
 * @return the other one
 */
uint32_t wire_mask_gen(const uint8_t mask_key[32], uint64_t counter, uint32_t gen);

/* ------------------------------------------------------------------------ */
/* Sealing and opening                                                      */
/* ------------------------------------------------------------------------ */

/**
 * Builds one packet: the header with the masked generation, then the symbol
 * sealed under `key` with the header and true generation as associated data.
 *
 * @param key            the packet key for `true_gen`
 * @param mask_key       the session's mask key
 * @param session_id     the sender's session id
 * @param counter        the packet counter, also the nonce
 * @param true_gen       the generation the key belongs to (GEN_NONE for the bootstrap key)
 * @param symbol         `payload_bytes` of plaintext (symbol_make)
 * @param payload_bytes  the channel's symbol size
 * @param packet         receives `payload_bytes` + OVERHEAD_BYTES bytes
 */
void wire_seal(const uint8_t key[32], const uint8_t mask_key[32], const uint8_t session_id[SESSION_ID_BYTES],
               uint64_t counter, uint32_t true_gen, const uint8_t *symbol, size_t payload_bytes, uint8_t *packet);

/**
 * Authenticates and decrypts one packet whose header has passed
 * wire_unpack_header().  The associated data is rebuilt from the header as
 * received and the generation the caller unmasked.
 *
 * @param key           the packet key the caller chose for `true_gen`
 * @param true_gen      the unmasked generation
 * @param packet        the received packet
 * @param packet_bytes  the channel's packet size
 * @param symbol        receives `packet_bytes` - OVERHEAD_BYTES bytes of plaintext;
 *                      zeroed if the packet does not authenticate
 * @return true if the packet authenticated
 */
bool wire_open(const uint8_t key[32], uint32_t true_gen, const uint8_t *packet, size_t packet_bytes,
               uint8_t *symbol);

/* ------------------------------------------------------------------------ */
/* Symbols                                                                  */
/* ------------------------------------------------------------------------ */

/**
 * Lays out one symbol: length, type, body, then zeros (the Python's make_symbol).
 *
 * @param symbol         receives `payload_bytes` bytes
 * @param payload_bytes  the channel's symbol size
 * @param type           T_APP, T_KEY or T_DUMMY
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
 * @return true, or false if the length field exceeds what the symbol can hold
 */
bool symbol_parse(const uint8_t *symbol, size_t payload_bytes, uint8_t *type, const uint8_t **body, size_t *length);

#endif /* WIRE_H */
