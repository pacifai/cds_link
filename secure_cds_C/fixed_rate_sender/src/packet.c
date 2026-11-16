/*
 * packet.c -- the wire format: lays out one packet, and decodes one.
 *
 * Both ends of the format are here so that they change together.  The
 * sender (src/sender.c) calls packet_encode() for every tick; the receiver
 * (src/receiver.c) calls packet_decode() for every packet it receives.  The
 * interface is in include/packet.h; the layout is in constants.h, section 2.
 */

#include <stdint.h>
#include <string.h>

#include "constants.h"
#include "fifo.h"
#include "packet.h"
#include "util.h"

/* ------------------------------------------------------------------------ */
/* Encoding                                                                 */
/* ------------------------------------------------------------------------ */

/**
 * Lays out one packet (see constants.h, section 2).  Data and dummy items
 * take the same path and the same time.
 *
 * @param bytes    output buffer, PACKET_BYTES long
 * @param counter  the packet's tick number
 * @param item     the kind, length and payload to send
 */
void packet_encode(uint8_t bytes[PACKET_BYTES], uint64_t counter, const fifo_item_t *item)
{
    write_u64_big_endian(bytes + OFFSET_COUNTER, counter);
    bytes[OFFSET_KIND] = item->kind;
    write_u16_big_endian(bytes + OFFSET_LENGTH, item->length);
    memcpy(bytes + OFFSET_PAYLOAD, item->data, PAYLOAD_BYTES);

    /*
     * ENCRYPTION GOES HERE.  Encrypt and authenticate everything after the
     * counter (kind, length, payload), with the counter as the nonce.  That
     * makes an all-zero dummy indistinguishable from data.  Until then, a
     * dummy is visibly all zeros on the wire.
     *
     * Never encrypt two packets under the same key and nonce.  A zero dummy
     * encrypts to the raw keystream, so one repeat would expose the other
     * packet's contents in full.  The counter never repeats within a run;
     * a fresh key for every run keeps it from repeating across restarts.
     *
     * This runs during the interval before the packet's tick (see
     * sender_thread in src/sender.c), so its cost does not move the time
     * the packet leaves.
     */

    // Make sure to zero data after encryption.
}

/* ------------------------------------------------------------------------ */
/* Decoding                                                                 */
/* ------------------------------------------------------------------------ */

/**
 * Decodes and checks one received packet (layout: constants.h, section 2).
 *
 * @param bytes   the received bytes
 * @param size    number of bytes received
 * @param packet  receives the fields; valid only on PACKET_DECODED
 * @return PACKET_DECODED, or why the packet was rejected
 */
packet_result_t packet_decode(const uint8_t *bytes, size_t size, packet_t *packet)
{
    if (size != PACKET_BYTES) {
        return PACKET_WRONG_SIZE;
    }

    packet->counter = read_u64_big_endian(bytes + OFFSET_COUNTER);
    packet->kind    = bytes[OFFSET_KIND];
    packet->length  = read_u16_big_endian(bytes + OFFSET_LENGTH);
    packet->payload = bytes + OFFSET_PAYLOAD;

    /*
     * DECRYPTION GOES HERE, before the checks below: once the sender
     * encrypts, kind and length are unreadable until the packet has been
     * authenticated and decrypted.
     */

    if (packet->kind != KIND_DATA && packet->kind != KIND_DUMMY) {
        return PACKET_UNKNOWN_KIND;
    }
    if (packet->length > PAYLOAD_BYTES) {
        return PACKET_LENGTH_OUT_OF_RANGE;
    }
    return PACKET_DECODED;
}
