/*
 * packet.h -- the wire format: lays out one packet, and decodes one.
 *
 * packet_encode() and packet_decode() are the two ends of the same format
 * (constants.h, section 2): a change to one is a change to the other, which
 * is why they live in one file.  This is also where the cipher goes: the
 * sender encrypts in packet_encode(), the receiver authenticates and
 * decrypts in packet_decode(), and nothing else needs to know.
 *
 * See src/packet.c.
 */

#ifndef PACKET_H
#define PACKET_H

#include <stddef.h>
#include <stdint.h>

#include "constants.h"
#include "fifo.h"

/* The fields of one decoded packet.  `payload` points into the buffer that was decoded. */
typedef struct {
    uint64_t       counter;
    uint8_t        kind;       /* KIND_DATA or KIND_DUMMY           */
    uint16_t       length;     /* payload bytes that are real data  */
    const uint8_t *payload;    /* PAYLOAD_BYTES bytes               */
} packet_t;

/* Return value of packet_decode(). */
typedef enum {
    PACKET_DECODED,
    PACKET_WRONG_SIZE,           /* not exactly PACKET_BYTES long              */
    PACKET_UNKNOWN_KIND,         /* kind is neither KIND_DATA nor KIND_DUMMY   */
    PACKET_LENGTH_OUT_OF_RANGE   /* length is more than PAYLOAD_BYTES          */
} packet_result_t;

/**
 * Lays out one packet.  Data and dummy items take the same path and the
 * same time.
 *
 * @param bytes    output buffer, PACKET_BYTES long
 * @param counter  the packet's tick number
 * @param item     the kind, length and payload to send
 */
void packet_encode(uint8_t bytes[PACKET_BYTES], uint64_t counter, const fifo_item_t *item);

/**
 * Decodes and checks one received packet.
 *
 * `bytes` is const for now.  Decrypting in place, the usual way to use an
 * AEAD cipher, will want it writable; that is a one-line change here and in
 * packet.c when the cipher is added.
 *
 * @param bytes   the received bytes
 * @param size    number of bytes received
 * @param packet  receives the fields; valid only on PACKET_DECODED
 * @return PACKET_DECODED, or why the packet was rejected
 */
packet_result_t packet_decode(const uint8_t *bytes, size_t size, packet_t *packet);

#endif /* PACKET_H */
