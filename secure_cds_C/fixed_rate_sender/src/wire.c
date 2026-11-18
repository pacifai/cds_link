/*
 * wire.c -- the wire format.  See wire.h; the layout is constants.h,
 * sections 2 and 3.
 *
 * Both ends of the format are here so that they change together: the
 * sender seals in wire_seal(), the receiver checks the header with
 * wire_unpack_header() and opens with wire_open(), and nothing else needs
 * to know where the bytes go.
 */

#include <string.h>

#include "bytes.h"
#include "chacha20poly1305.h"
#include "kdf.h"
#include "wire.h"

/* ------------------------------------------------------------------------ */
/* Header and mask                                                          */
/* ------------------------------------------------------------------------ */

void wire_pack_header(uint8_t out[HEADER_BYTES], const uint8_t session_id[SESSION_ID_BYTES],
                      uint64_t counter, uint32_t wire_gen)
{
    out[OFFSET_VERSION] = WIRE_VERSION;
    memset(out + OFFSET_RESERVED, 0, RESERVED_BYTES);
    memcpy(out + OFFSET_SESSION_ID, session_id, SESSION_ID_BYTES);
    store_u64_be(out + OFFSET_COUNTER, counter);
    store_u32_be(out + OFFSET_GEN, wire_gen);
}

wire_result_t wire_unpack_header(const uint8_t *packet, size_t size, size_t packet_bytes, wire_header_t *header)
{
    if (size != packet_bytes) {
        return WIRE_WRONG_SIZE;
    }
    if (packet[OFFSET_VERSION] != WIRE_VERSION) {
        return WIRE_BAD_VERSION;
    }
    if ((packet[OFFSET_RESERVED] | packet[OFFSET_RESERVED + 1] | packet[OFFSET_RESERVED + 2]) != 0) {
        return WIRE_BAD_RESERVED;
    }
    memcpy(header->session_id, packet + OFFSET_SESSION_ID, SESSION_ID_BYTES);
    header->counter  = load_u64_be(packet + OFFSET_COUNTER);
    header->wire_gen = load_u32_be(packet + OFFSET_GEN);
    return WIRE_OK;
}

uint32_t wire_mask_gen(const uint8_t mask_key[32], uint64_t counter, uint32_t gen)
{
    return gen ^ kdf_gen_mask(mask_key, counter);
}

/* ------------------------------------------------------------------------ */
/* Sealing and opening                                                      */
/* ------------------------------------------------------------------------ */

/**
 * The associated data: the header as it appears on the wire, then the true
 * generation (the Python's `hdr + used.to_bytes(4, "big")`).
 *
 * @param aad       receives AAD_BYTES bytes
 * @param header    the HEADER_BYTES clear bytes
 * @param true_gen  the generation the key belongs to
 */
static void associated_data(uint8_t aad[AAD_BYTES], const uint8_t *header, uint32_t true_gen)
{
    memcpy(aad, header, HEADER_BYTES);
    store_u32_be(aad + HEADER_BYTES, true_gen);
}

void wire_seal(const uint8_t key[32], const uint8_t mask_key[32], const uint8_t session_id[SESSION_ID_BYTES],
               uint64_t counter, uint32_t true_gen, const uint8_t *symbol, size_t payload_bytes, uint8_t *packet)
{
    uint8_t aad[AAD_BYTES], nonce[KDF_NONCE_BYTES];

    wire_pack_header(packet, session_id, counter, wire_mask_gen(mask_key, counter, true_gen));
    associated_data(aad, packet, true_gen);
    nonce_from_counter(counter, nonce);
    chacha20poly1305_seal(key, nonce, aad, sizeof aad, symbol, payload_bytes,
                          packet + OFFSET_CIPHERTEXT, packet + OFFSET_CIPHERTEXT + payload_bytes);
}

bool wire_open(const uint8_t key[32], uint32_t true_gen, const uint8_t *packet, size_t packet_bytes, uint8_t *symbol)
{
    uint8_t aad[AAD_BYTES], nonce[KDF_NONCE_BYTES];
    size_t  payload_bytes = packet_bytes - OVERHEAD_BYTES;

    associated_data(aad, packet, true_gen);
    nonce_from_counter(load_u64_be(packet + OFFSET_COUNTER), nonce);
    return chacha20poly1305_open(key, nonce, aad, sizeof aad, packet + OFFSET_CIPHERTEXT, payload_bytes,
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
