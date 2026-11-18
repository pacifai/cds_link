/*
 * test_wire.c -- unit tests for src/wire.c: the packet header, the generation
 * mask, the sealing and opening of one packet, and the symbol inside it.
 *
 * The mask and a complete sealed packet are checked against values the Python
 * reference (../../compare_py) produced, so this file proves the C and Python
 * wire formats agree byte for byte.  It reuses the primitives' test harness
 * (test_main.h) and the generated vectors there.
 */

#include "test_main.h"

#include "constants.h"
#include "kdf.h"      /* GEN_NONE */
#include "wire.h"

#include "vectors/kdf_vectors.h"
#include "vectors/aead_vectors.h"

/* ------------------------------------------------------------------------ */
/* Header                                                                   */
/* ------------------------------------------------------------------------ */

/** The header packs at the right offsets and unpacks back. */
static void test_header_round_trip(void)
{
    uint8_t       sid[SESSION_ID_BYTES], header[HEADER_BYTES];
    wire_header_t h;
    fill_pattern(sid, sizeof sid, 1);

    wire_pack_header(header, sid, UINT64_C(0x0102030405060708), 0xAABBCCDDu);
    CHECK_EQ(header[0], WIRE_VERSION);
    CHECK_EQ(header[1] | header[2] | header[3], 0);              /* reserved */
    CHECK_BYTES(header + OFFSET_SESSION_ID, sid, SESSION_ID_BYTES);

    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES, HEADER_BYTES, &h), WIRE_OK);
    CHECK_BYTES(h.session_id, sid, SESSION_ID_BYTES);
    CHECK_EQ((long long)h.counter, (long long)UINT64_C(0x0102030405060708));
    CHECK(h.wire_gen == 0xAABBCCDDu);
}

/** Wrong size, wrong version and non-zero reserved bytes are each rejected. */
static void test_header_rejections(void)
{
    uint8_t       header[HEADER_BYTES];
    wire_header_t h;
    uint8_t       sid[SESSION_ID_BYTES] = {0};
    wire_pack_header(header, sid, 0, 0);

    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES - 1, HEADER_BYTES, &h), WIRE_WRONG_SIZE);
    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES, HEADER_BYTES, &h), WIRE_OK);

    header[OFFSET_VERSION] = WIRE_VERSION + 1;
    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES, HEADER_BYTES, &h), WIRE_BAD_VERSION);
    header[OFFSET_VERSION] = WIRE_VERSION;

    header[OFFSET_RESERVED + 1] = 1;
    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES, HEADER_BYTES, &h), WIRE_BAD_RESERVED);
}

/* ------------------------------------------------------------------------ */
/* Mask                                                                     */
/* ------------------------------------------------------------------------ */

/** wire_mask_gen is its own inverse and matches the Python's _mask_gen vectors. */
static void test_mask(void)
{
    for (int i = 0; i < PYV_KDF_MASK_COUNT; i++) {
        uint32_t wire = wire_mask_gen(PYV_KDF_MASK_KEY, PYV_KDF_COUNTERS[i], PYV_KDF_USED_GEN);
        CHECK(wire == PYV_KDF_WIRE_GENS[i]);
        CHECK(wire_mask_gen(PYV_KDF_MASK_KEY, PYV_KDF_COUNTERS[i], wire) == PYV_KDF_USED_GEN);   /* unmask */
    }
}

/* ------------------------------------------------------------------------ */
/* Symbols                                                                  */
/* ------------------------------------------------------------------------ */

/** symbol_make and symbol_parse round-trip for each type, and reject a bad length. */
static void test_symbol(void)
{
    const size_t payload = CHANNEL_FORWARD.payload_bytes;
    uint8_t      symbol[PAYLOAD_BYTES_MAX], body[200];
    fill_pattern(body, sizeof body, 9);

    const uint8_t types[] = { T_APP, T_KEY, T_DUMMY };
    for (size_t t = 0; t < sizeof types / sizeof types[0]; t++) {
        size_t n = (types[t] == T_DUMMY) ? 0 : sizeof body;
        symbol_make(symbol, payload, types[t], body, n);

        uint8_t        got_type;
        const uint8_t *got_body;
        size_t         got_n;
        CHECK(symbol_parse(symbol, payload, &got_type, &got_body, &got_n));
        CHECK_EQ(got_type, types[t]);
        CHECK_EQ(got_n, n);
        if (n > 0) {
            CHECK_BYTES(got_body, body, n);
        }
        /* The bytes after the body are zero padding. */
        for (size_t i = SYMBOL_HEADER_BYTES + n; i < payload; i++) {
            CHECK_EQ(symbol[i], 0);
        }
    }

    /* A length field larger than the symbol can hold is refused. */
    uint8_t        type;
    const uint8_t *b;
    size_t         m;
    symbol[0] = 0xFF;
    symbol[1] = 0xFF;
    CHECK(!symbol_parse(symbol, payload, &type, &b, &m));
}

/* ------------------------------------------------------------------------ */
/* Sealing and opening                                                      */
/* ------------------------------------------------------------------------ */

/** Seal then open recovers the symbol, for both channel sizes. */
static void test_seal_open_round_trip(void)
{
    const channel_t *channels[] = { &CHANNEL_FORWARD, &CHANNEL_BACKWARD };
    uint8_t key[32], mask_key[32], sid[SESSION_ID_BYTES];
    fill_pattern(key, sizeof key, 2);
    fill_pattern(mask_key, sizeof mask_key, 3);
    fill_pattern(sid, sizeof sid, 4);

    for (size_t c = 0; c < sizeof channels / sizeof channels[0]; c++) {
        const channel_t *ch = channels[c];
        uint8_t symbol[PAYLOAD_BYTES_MAX], opened[PAYLOAD_BYTES_MAX], packet[PACKET_BYTES_MAX_CHANNEL], body[64];
        fill_pattern(body, sizeof body, 5);
        symbol_make(symbol, ch->payload_bytes, T_APP, body, sizeof body);

        wire_seal(key, mask_key, sid, 777, GEN_NONE, symbol, ch->payload_bytes, packet);

        wire_header_t h;
        CHECK_EQ(wire_unpack_header(packet, ch->packet_bytes, ch->packet_bytes, &h), WIRE_OK);
        uint32_t gen = wire_mask_gen(mask_key, h.counter, h.wire_gen);
        CHECK(gen == GEN_NONE);
        CHECK(wire_open(key, gen, packet, ch->packet_bytes, opened));
        CHECK_BYTES(opened, symbol, ch->payload_bytes);

        /* A different true generation changes the AAD, so opening fails and zeroes the output. */
        CHECK(!wire_open(key, GEN_NONE - 1, packet, ch->packet_bytes, opened));
        for (size_t i = 0; i < ch->payload_bytes; i++) {
            CHECK_EQ(opened[i], 0);
        }

        /* A flipped header byte is caught by authentication. */
        wire_seal(key, mask_key, sid, 777, GEN_NONE, symbol, ch->payload_bytes, packet);
        packet[OFFSET_COUNTER] ^= 1;
        CHECK(!wire_open(key, GEN_NONE, packet, ch->packet_bytes, opened));
    }
}

/**
 * A packet the Python reference sealed opens here to the Python's plaintext,
 * and re-sealing it reproduces the Python's bytes exactly.
 */
static void test_python_sealed_packet(void)
{
    enum { PAYLOAD = sizeof PYV_AEAD_PLAINTEXT, PACKET = HEADER_BYTES + PAYLOAD + TAG_BYTES };
    _Static_assert(sizeof PYV_AEAD_HEADER == HEADER_BYTES, "the Python header must be the v8 32 bytes");

    uint8_t packet[PACKET], opened[PAYLOAD];
    memcpy(packet, PYV_AEAD_HEADER, HEADER_BYTES);
    memcpy(packet + HEADER_BYTES, PYV_AEAD_CIPHERTEXT, PAYLOAD);
    memcpy(packet + HEADER_BYTES + PAYLOAD, PYV_AEAD_TAG, TAG_BYTES);

    CHECK(wire_open(PYV_AEAD_KEY, PYV_AEAD_USED_GEN, packet, PACKET, opened));
    CHECK_BYTES(opened, PYV_AEAD_PLAINTEXT, PAYLOAD);

    uint8_t resealed[PACKET];
    wire_seal(PYV_AEAD_KEY, PYV_KDF_MASK_KEY, PYV_KDF_SESSION_ID, PYV_AEAD_COUNTER, PYV_AEAD_USED_GEN,
              PYV_AEAD_PLAINTEXT, PAYLOAD, resealed);
    CHECK_BYTES(resealed, packet, PACKET);
}

static const test_case_t tests[] = {
    TEST(test_header_round_trip),
    TEST(test_header_rejections),
    TEST(test_mask),
    TEST(test_symbol),
    TEST(test_seal_open_round_trip),
    TEST(test_python_sealed_packet),
};

TEST_MAIN(tests)
