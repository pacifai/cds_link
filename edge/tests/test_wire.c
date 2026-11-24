/*
 * test_wire.c -- unit tests for src/wire.c: the packet header, the
 * sealing and opening of one packet, and the symbol inside it.
 *
 * A complete sealed packet is checked against the Python reference's bytes
 * (aead_vectors.h), so this file proves the C and Python wire formats agree
 * byte for byte.  It reuses the primitives' test harness (test_main.h).
 */

#include "test_main.h"

#include "bytes.h"
#include "constants.h"
#include "wire.h"

#include "vectors/kdf_vectors.h"
#include "vectors/aead_vectors.h"

/* ------------------------------------------------------------------------ */
/* Header                                                                   */
/* ------------------------------------------------------------------------ */

/** The header packs at the right offsets and unpacks back. */
static void test_header_round_trip(void)
{
    uint8_t       run_id[RUN_ID_BYTES], header[HEADER_BYTES];
    wire_header_t h;
    fill_pattern(run_id, sizeof run_id, 1);

    wire_pack_header(header, run_id, UINT64_C(0x0102030405060708));
    CHECK_EQ(header[0], WIRE_VERSION);
    CHECK_EQ(header[1] | header[2] | header[3], 0);                              /* reserved */
    CHECK_BYTES(header + OFFSET_RUN_ID, run_id, RUN_ID_BYTES);
    CHECK_EQ(header[OFFSET_COUNTER], 0x01);
    CHECK_EQ(header[OFFSET_COUNTER + 7], 0x08);                                   /* big-endian */
    CHECK_EQ(header[28] | header[29] | header[30] | header[31], 0);               /* reserved */

    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES, HEADER_BYTES, &h), WIRE_OK);
    CHECK_BYTES(h.run_id, run_id, RUN_ID_BYTES);
    CHECK((long long)h.counter == (long long)UINT64_C(0x0102030405060708));
}

/** Wrong size, wrong version and non-zero reserved bytes (either range) are each rejected. */
static void test_header_rejections(void)
{
    uint8_t       header[HEADER_BYTES];
    wire_header_t h;
    uint8_t       run_id[RUN_ID_BYTES] = {0};
    wire_pack_header(header, run_id, 0);

    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES - 1, HEADER_BYTES, &h), WIRE_WRONG_SIZE);
    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES + 1, HEADER_BYTES, &h), WIRE_WRONG_SIZE);
    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES, HEADER_BYTES, &h), WIRE_OK);

    header[OFFSET_VERSION] = WIRE_VERSION + 1;
    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES, HEADER_BYTES, &h), WIRE_BAD_VERSION);
    header[OFFSET_VERSION] = 8;                                                   /* the previous version */
    CHECK_EQ(wire_unpack_header(header, HEADER_BYTES, HEADER_BYTES, &h), WIRE_BAD_VERSION);
    header[OFFSET_VERSION] = WIRE_VERSION;

    for (size_t i = 1; i < HEADER_BYTES; i++) {
        if (i >= OFFSET_RUN_ID && i < OFFSET_COUNTER + 8) {
            continue;                                                             /* not reserved */
        }
        header[i] = 1;
        CHECK_EQ(wire_unpack_header(header, HEADER_BYTES, HEADER_BYTES, &h), WIRE_BAD_RESERVED);
        header[i] = 0;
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
        for (size_t i = SYMBOL_HEADER_BYTES + n; i < payload; i++) {              /* zero padding */
            CHECK_EQ(symbol[i], 0);
        }
    }

    uint8_t        type;
    const uint8_t *b;
    size_t         m;
    symbol[0] = 0xFF;
    symbol[1] = 0xFF;
    CHECK(!symbol_parse(symbol, payload, &type, &b, &m));
}

/** A symbol filled to capacity parses; one byte over does not; a dummy is zeros after its type. */
static void test_symbol_capacity(void)
{
    const channel_t *ch = &CHANNEL_BACKWARD;
    uint8_t symbol[PAYLOAD_BYTES_MAX], body[APP_PER_SYMBOL_MAX];
    fill_pattern(body, sizeof body, 40);
    symbol_make(symbol, ch->payload_bytes, T_APP, body, ch->app_per_symbol);
    uint8_t type; const uint8_t *b; size_t n;
    CHECK(symbol_parse(symbol, ch->payload_bytes, &type, &b, &n));
    CHECK_EQ(n, ch->app_per_symbol);
    CHECK_BYTES(b, body, n);
    store_u16_be(symbol, (uint16_t)(ch->app_per_symbol + 1));
    CHECK(!symbol_parse(symbol, ch->payload_bytes, &type, &b, &n));

    symbol_make(symbol, ch->payload_bytes, T_DUMMY, NULL, 0);
    CHECK_EQ(symbol[0] | symbol[1], 0);
    CHECK_EQ(symbol[2], T_DUMMY);
    for (size_t i = SYMBOL_HEADER_BYTES; i < ch->payload_bytes; i++) {
        if (symbol[i] != 0) { CHECK_MSG(false, "dummy symbol byte %zu is 0x%02x (want 0: padding)", i, symbol[i]); break; }
    }
}

/* ------------------------------------------------------------------------ */
/* Sealing and opening                                                      */
/* ------------------------------------------------------------------------ */

/** Seal then open recovers the symbol, for both channel sizes; a flipped header byte fails. */
static void test_seal_open_round_trip(void)
{
    const channel_t *channels[] = { &CHANNEL_FORWARD, &CHANNEL_BACKWARD };
    uint8_t key[32], run_id[RUN_ID_BYTES];
    fill_pattern(key, sizeof key, 2);
    fill_pattern(run_id, sizeof run_id, 4);

    for (size_t c = 0; c < sizeof channels / sizeof channels[0]; c++) {
        const channel_t *ch = channels[c];
        uint8_t symbol[PAYLOAD_BYTES_MAX], opened[PAYLOAD_BYTES_MAX], packet[PACKET_BYTES_MAX_CHANNEL], body[64];
        fill_pattern(body, sizeof body, 5);
        symbol_make(symbol, ch->payload_bytes, T_APP, body, sizeof body);

        wire_seal(key, run_id, 777, symbol, ch->payload_bytes, packet);

        wire_header_t h;
        CHECK_EQ(wire_unpack_header(packet, ch->packet_bytes, ch->packet_bytes, &h), WIRE_OK);
        CHECK_BYTES(h.run_id, run_id, RUN_ID_BYTES);
        CHECK_EQ(h.counter, 777);
        CHECK(wire_open(key, packet, ch->packet_bytes, opened));
        CHECK_BYTES(opened, symbol, ch->payload_bytes);

        /* The header is the associated data: a changed counter or run id fails to open, and the output is zeroed. */
        packet[OFFSET_COUNTER + 7] ^= 1;
        CHECK(!wire_open(key, packet, ch->packet_bytes, opened));
        for (size_t i = 0; i < ch->payload_bytes; i++) {
            CHECK_EQ(opened[i], 0);
        }
        packet[OFFSET_COUNTER + 7] ^= 1;
        packet[OFFSET_RUN_ID] ^= 1;
        CHECK(!wire_open(key, packet, ch->packet_bytes, opened));
        packet[OFFSET_RUN_ID] ^= 1;
        CHECK(wire_open(key, packet, ch->packet_bytes, opened));
    }
}

/**
 * A packet the Python reference sealed opens here to the Python's plaintext,
 * and re-sealing it reproduces the Python's bytes exactly.
 */
static void test_python_sealed_packet(void)
{
    enum { PAYLOAD = sizeof PYV_AEAD_PLAINTEXT, PACKET = HEADER_BYTES + PAYLOAD + TAG_BYTES };
    _Static_assert(sizeof PYV_AEAD_HEADER == HEADER_BYTES, "the Python header must be the 32-byte header of PROTOCOL-edge.md");

    uint8_t packet[PACKET], opened[PAYLOAD];
    memcpy(packet, PYV_AEAD_HEADER, HEADER_BYTES);
    memcpy(packet + HEADER_BYTES, PYV_AEAD_CIPHERTEXT, PAYLOAD);
    memcpy(packet + HEADER_BYTES + PAYLOAD, PYV_AEAD_TAG, TAG_BYTES);

    wire_header_t h;
    CHECK_EQ(wire_unpack_header(packet, PACKET, PACKET, &h), WIRE_OK);
    CHECK_BYTES(h.run_id, PYV_KDF_RUN_ID, RUN_ID_BYTES);
    CHECK_EQ(h.counter, PYV_AEAD_COUNTER);
    CHECK_BYTES(PYV_AEAD_KEY, PYV_KDF_PACKET_KEY, 32);          /* the vector's key is packet_key(root, S) */

    CHECK(wire_open(PYV_AEAD_KEY, packet, PACKET, opened));
    CHECK_BYTES(opened, PYV_AEAD_PLAINTEXT, PAYLOAD);

    uint8_t resealed[PACKET];
    wire_seal(PYV_AEAD_KEY, PYV_KDF_RUN_ID, PYV_AEAD_COUNTER, PYV_AEAD_PLAINTEXT, PAYLOAD, resealed);
    CHECK_BYTES(resealed, packet, PACKET);
}

/* ------------------------------------------------------------------------ */
/* Binding and tampering                                                    */
/* ------------------------------------------------------------------------ */

/** Every byte of the packet is bound by the tag: a change anywhere, or another key, fails to open. */
static void test_every_field_is_authenticated(void)
{
    const channel_t *ch = &CHANNEL_BACKWARD;
    uint8_t key[32], run_id[RUN_ID_BYTES];
    fill_pattern(key, sizeof key, 12);
    fill_pattern(run_id, sizeof run_id, 14);
    uint8_t symbol[PAYLOAD_BYTES_MAX], packet[PACKET_BYTES_MAX_CHANNEL], opened[PAYLOAD_BYTES_MAX], body[50];
    fill_pattern(body, sizeof body, 15);
    symbol_make(symbol, ch->payload_bytes, T_APP, body, sizeof body);
    wire_seal(key, run_id, 4242, symbol, ch->payload_bytes, packet);
    CHECK(wire_open(key, packet, ch->packet_bytes, opened));

    for (size_t i = 0; i < ch->packet_bytes; i++) {
        uint8_t copy[PACKET_BYTES_MAX_CHANNEL];
        memcpy(copy, packet, ch->packet_bytes);
        copy[i] ^= (uint8_t)(1u << (i % 8));
        if (wire_open(key, copy, ch->packet_bytes, opened)) {
            CHECK_MSG(false, "packet with bit %zu of byte %zu flipped still opened (want: rejected)", i % 8, i);
            break;
        }
    }
    uint8_t other[32];
    memcpy(other, key, 32);
    other[31] ^= 1;
    CHECK(!wire_open(other, packet, ch->packet_bytes, opened));
    CHECK(wire_open(key, packet, ch->packet_bytes, opened));
    CHECK_BYTES(opened, symbol, ch->payload_bytes);
}

/** Two runs are separate keyspaces: a packet of one never opens under the other's key. */
static void test_runs_are_separate_keyspaces(void)
{
    const channel_t *ch = &CHANNEL_FORWARD;
    uint8_t key_a[32], key_b[32], run_id[RUN_ID_BYTES];
    fill_pattern(key_a, 32, 20);
    fill_pattern(key_b, 32, 21);
    fill_pattern(run_id, sizeof run_id, 24);
    uint8_t symbol[PAYLOAD_BYTES_MAX], packet[PACKET_BYTES_MAX_CHANNEL], opened[PAYLOAD_BYTES_MAX];
    symbol_make(symbol, ch->payload_bytes, T_DUMMY, NULL, 0);
    wire_seal(key_a, run_id, 1, symbol, ch->payload_bytes, packet);
    CHECK(!wire_open(key_b, packet, ch->packet_bytes, opened));
    CHECK(wire_open(key_a, packet, ch->packet_bytes, opened));
}

/** The same symbol at two counters gives two different ciphertexts: the counter is the nonce. */
static void test_counter_is_the_nonce(void)
{
    const channel_t *ch = &CHANNEL_BACKWARD;
    uint8_t key[32], run_id[RUN_ID_BYTES] = {0};
    fill_pattern(key, 32, 33);
    uint8_t symbol[PAYLOAD_BYTES_MAX], p1[PACKET_BYTES_MAX_CHANNEL], p2[PACKET_BYTES_MAX_CHANNEL];
    symbol_make(symbol, ch->payload_bytes, T_DUMMY, NULL, 0);
    wire_seal(key, run_id, 5, symbol, ch->payload_bytes, p1);
    wire_seal(key, run_id, 6, symbol, ch->payload_bytes, p2);
    CHECK(memcmp(p1 + HEADER_BYTES, p2 + HEADER_BYTES, ch->payload_bytes) != 0);
    wire_seal(key, run_id, 5, symbol, ch->payload_bytes, p2);
    CHECK_BYTES(p1, p2, ch->packet_bytes);                                        /* deterministic */
}

/** The offsets and sizes the receiver relies on before any key work. */
static void test_wire_layout_constants(void)
{
    CHECK_EQ(WIRE_VERSION, 9);
    CHECK_EQ(HEADER_BYTES, 32);
    CHECK_EQ(OFFSET_RUN_ID, 4);
    CHECK_EQ(OFFSET_COUNTER, 20);
    CHECK_EQ(OVERHEAD_BYTES, 48);
    CHECK_EQ(AAD_BYTES, HEADER_BYTES);
    CHECK_EQ(CHANNEL_FORWARD.packet_bytes - OVERHEAD_BYTES, 976);
    CHECK_EQ(CHANNEL_BACKWARD.packet_bytes - OVERHEAD_BYTES, 208);
    CHECK_EQ(sizeof PYV_AEAD_HEADER, HEADER_BYTES);
    CHECK_EQ(PYV_AEAD_HEADER[0], WIRE_VERSION);
}

static const test_case_t tests[] = {
    TEST(test_header_round_trip),
    TEST(test_header_rejections),
    TEST(test_symbol),
    TEST(test_symbol_capacity),
    TEST(test_seal_open_round_trip),
    TEST(test_python_sealed_packet),
    TEST(test_every_field_is_authenticated),
    TEST(test_runs_are_separate_keyspaces),
    TEST(test_counter_is_the_nonce),
    TEST(test_wire_layout_constants),
};

TEST_MAIN(tests)
