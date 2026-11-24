/*
 * wire.c -- the wire format.  See wire.h; the layout is constants.h,
 * sections 2 and 3.
 */

#include <string.h>

#include "bytes.h"
#include "chacha20poly1305.h"
#include "kdf.h"
#include "wire.h"

/* ------------------------------------------------------------------------ */
/* Header                                                                   */
/* ------------------------------------------------------------------------ */

void wire_pack_header(uint8_t out[HEADER_BYTES], const uint8_t run_id[RUN_ID_BYTES], uint64_t counter)
{
    out[OFFSET_VERSION] = WIRE_VERSION;
    memset(out + OFFSET_RESERVED, 0, RESERVED_BYTES);
    memcpy(out + OFFSET_RUN_ID, run_id, RUN_ID_BYTES);
    store_u64_be(out + OFFSET_COUNTER, counter);
    memset(out + OFFSET_RESERVED2, 0, RESERVED2_BYTES);
}

wire_result_t wire_unpack_header(const uint8_t *packet, size_t size, size_t packet_bytes, wire_header_t *header)
{
    if (size != packet_bytes) {
        return WIRE_WRONG_SIZE;
    }
    if (packet[OFFSET_VERSION] != WIRE_VERSION) {
        return WIRE_BAD_VERSION;
    }
    uint8_t reserved = 0;
    for (unsigned i = 0; i < RESERVED_BYTES; i++) {
        reserved |= packet[OFFSET_RESERVED + i];
    }
    for (unsigned i = 0; i < RESERVED2_BYTES; i++) {
        reserved |= packet[OFFSET_RESERVED2 + i];
    }
    if (reserved != 0) {
        return WIRE_BAD_RESERVED;
    }
    memcpy(header->run_id, packet + OFFSET_RUN_ID, RUN_ID_BYTES);
    header->counter = load_u64_be(packet + OFFSET_COUNTER);
    return WIRE_OK;
}

/* ------------------------------------------------------------------------ */
/* Sealing and opening                                                      */
/* ------------------------------------------------------------------------ */

void wire_seal(const uint8_t key[32], const uint8_t run_id[RUN_ID_BYTES], uint64_t counter,
               const uint8_t *symbol, size_t payload_bytes, uint8_t *packet)
{
    uint8_t nonce[KDF_NONCE_BYTES];
    wire_pack_header(packet, run_id, counter);
    nonce_from_counter(counter, nonce);
    chacha20poly1305_seal(key, nonce, packet, AAD_BYTES, symbol, payload_bytes,
                          packet + OFFSET_CIPHERTEXT, packet + OFFSET_CIPHERTEXT + payload_bytes);
}

bool wire_open(const uint8_t key[32], const uint8_t *packet, size_t packet_bytes, uint8_t *symbol)
{
    uint8_t nonce[KDF_NONCE_BYTES];
    size_t  payload_bytes = packet_bytes - OVERHEAD_BYTES;
    nonce_from_counter(load_u64_be(packet + OFFSET_COUNTER), nonce);
    return chacha20poly1305_open(key, nonce, packet, AAD_BYTES, packet + OFFSET_CIPHERTEXT, payload_bytes,
                                 packet + OFFSET_CIPHERTEXT + payload_bytes, symbol);
}

/* ------------------------------------------------------------------------ */
/* Symbols                                                                  */
/* ------------------------------------------------------------------------ */

void symbol_make(uint8_t *symbol, size_t payload_bytes, uint8_t type, const uint8_t *body, size_t length)
{
    store_u16_be(symbol, (uint16_t)length);
    symbol[SYMBOL_LENGTH_BYTES] = type;
    if (length > 0) {
        memcpy(symbol + SYMBOL_HEADER_BYTES, body, length);
    }
    memset(symbol + SYMBOL_HEADER_BYTES + length, 0, payload_bytes - SYMBOL_HEADER_BYTES - length);
}

bool symbol_parse(const uint8_t *symbol, size_t payload_bytes, uint8_t *type, const uint8_t **body, size_t *length)
{
    size_t n = load_u16_be(symbol);
    if (n > payload_bytes - SYMBOL_HEADER_BYTES) {
        return false;
    }
    *type   = symbol[SYMBOL_LENGTH_BYTES];
    *body   = symbol + SYMBOL_HEADER_BYTES;
    *length = n;
    return true;
}
