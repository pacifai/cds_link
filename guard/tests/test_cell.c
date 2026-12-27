/*
 * test_cell.c -- unit tests for model/cell.c: the cell's layout, sealing and
 * opening, the HELLO and control messages.
 *
 * Sealed cells are checked against the Python reference's bytes
 * (cell_vectors.h, written by ref_python/guard_ref.py with OpenSSL's AES-GCM), so
 * this file shows the C and the Python agree on the wire format byte for
 * byte.
 */

#include "guard_test.h"

#include "vectors/cell_vectors.h"

static uint8_t      wire[CELL_WIRE_BYTES];
static cell_plain_t plain, back;

static void vector_slot(key_slot_t *slot, unsigned flags)
{
    uint8_t key[32], salt[4];
    fill_pattern(key, 32, CV_SEED_KEY);
    fill_pattern(salt, 4, CV_SEED_SALT);
    make_slot(slot, key, salt, flags, true);
}

static void data_cell(cell_plain_t *c, unsigned first, unsigned used, unsigned credit, uint32_t seed)
{
    memset(c, 0, sizeof *c);
    c->type       = CELL_DATA;
    c->first_tlp  = (uint16_t)first;
    c->used_words = (uint16_t)used;
    c->credit     = (uint8_t)credit;
    fill_pattern(c->body, 4 * (size_t)used, seed);
}

static void fill_cell(cell_plain_t *c, unsigned credit)
{
    memset(c, 0, sizeof *c);
    c->type      = CELL_FILL;
    c->first_tlp = CELL_NO_TLP;
    c->credit    = (uint8_t)credit;
}

/** The sizes of PROTOCOL-guard.md section 1, and the TLP header in front of every cell. */
static void test_layout(void)
{
    key_slot_t slot;
    CHECK_EQ(CELL_WIRE_BYTES, 4108);
    CHECK_EQ(CELL_BODY_BYTES, 4076);
    CHECK_EQ(sizeof plain.body, 4076);

    for (unsigned flags = 0; flags < 4; flags++) {
        static const uint8_t fixed[11] = { 0x40, 0, 0, 0, 0, 0, 0, 0xFF, 0xCD, 0x51, 10 };
        unsigned got = 99;
        vector_slot(&slot, flags);
        data_cell(&plain, 0, 3, 0, 1);
        cell_seal(&slot, 0, &plain, wire);
        CHECK_BYTES(wire, fixed, 11);                     /* a 3-word memory write of 1024 words */
        CHECK_EQ(wire[11], flags << 2);                   /* the address's low two bits stay zero */
        CHECK(cell_flags(wire, &got));
        CHECK_EQ(got, flags);
    }
}

/** Each type survives sealing and opening with every field and the whole body intact. */
static void test_round_trip(void)
{
    key_slot_t slot;
    vector_slot(&slot, CELL_FLAG_DIRECTION);

    data_cell(&plain, 7, CELL_BODY_WORDS, 255, 2);
    cell_seal(&slot, 12345, &plain, wire);
    CHECK_EQ(cell_open(&slot, 12345, wire, &back), CELL_OK);
    CHECK_EQ(back.type, CELL_DATA);
    CHECK_EQ(back.first_tlp, 7);
    CHECK_EQ(back.used_words, CELL_BODY_WORDS);
    CHECK_EQ(back.credit, 255);
    CHECK_BYTES(back.body, plain.body, CELL_BODY_BYTES);

    data_cell(&plain, CELL_NO_TLP, 1, 0, 3);              /* the middle of a long TLP */
    cell_seal(&slot, 0, &plain, wire);
    CHECK_EQ(cell_open(&slot, 0, wire, &back), CELL_OK);
    CHECK_EQ(back.first_tlp, CELL_NO_TLP);

    fill_cell(&plain, 9);
    cell_seal(&slot, UINT64_MAX, &plain, wire);
    CHECK_EQ(cell_open(&slot, UINT64_MAX, wire, &back), CELL_OK);
    CHECK_EQ(back.type, CELL_FILL);
    CHECK_EQ(back.used_words, 0);
    CHECK_EQ(back.credit, 9);
}

/** A DATA, a CTRL and a FILL cell are the bytes the Python reference makes. */
static void test_python_cells(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these inputs */
    key_slot_t slot;
    ctrl_msg_t msg;

    vector_slot(&slot, CELL_FLAG_EPOCH | CELL_FLAG_DIRECTION);
    data_cell(&plain, CV_DATA_FIRST_TLP, CV_DATA_USED_WORDS, CV_DATA_CREDIT, CV_SEED_BODY);
    cell_seal(&slot, CV_DATA_COUNTER, &plain, wire);
    CHECK_BYTES(wire, CV_DATA_HEAD, sizeof CV_DATA_HEAD);
    CHECK_BYTES(wire + CELL_WIRE_BYTES - CELL_TAG_BYTES, CV_DATA_TAG, CELL_TAG_BYTES);
    CHECK_SHA256(wire, CELL_WIRE_BYTES, CV_DATA_SHA256);

    vector_slot(&slot, 0);
    memset(&msg, 0, sizeof msg);
    msg.type   = CTRL_EK;
    msg.length = 8 + 3168;
    fill_pattern(msg.payload, msg.length, CV_SEED_CTRL);
    ctrl_to_cell(&msg, 255, &plain);
    cell_seal(&slot, CV_CTRL_COUNTER, &plain, wire);
    CHECK_BYTES(wire + CELL_WIRE_BYTES - CELL_TAG_BYTES, CV_CTRL_TAG, CELL_TAG_BYTES);
    CHECK_SHA256(wire, CELL_WIRE_BYTES, CV_CTRL_SHA256);

    vector_slot(&slot, CELL_FLAG_EPOCH);
    fill_cell(&plain, 0);
    cell_seal(&slot, 0, &plain, wire);
    CHECK_BYTES(wire + CELL_WIRE_BYTES - CELL_TAG_BYTES, CV_FILL_TAG, CELL_TAG_BYTES);
    CHECK_SHA256(wire, CELL_WIRE_BYTES, CV_FILL_SHA256);
}

/** A cell opens only under its key, its counter and its flags, and only unaltered. */
static void test_rejections(void)
{
    key_slot_t slot, other;
    uint8_t    key[32], salt[4];
    vector_slot(&slot, CELL_FLAG_DIRECTION);
    data_cell(&plain, 0, 100, 1, 4);
    cell_seal(&slot, 50, &plain, wire);
    CHECK_EQ(cell_open(&slot, 50, wire, &back), CELL_OK);

    CHECK_EQ(cell_open(&slot, 49, wire, &back), CELL_BAD_TAG);          /* a repeat of the cell before  */
    CHECK_EQ(cell_open(&slot, 51, wire, &back), CELL_BAD_TAG);          /* the cell before was lost     */

    vector_slot(&other, CELL_FLAG_DIRECTION | CELL_FLAG_EPOCH);         /* the same key as the other epoch */
    CHECK_EQ(cell_open(&other, 50, wire, &back), CELL_BAD_TAG);
    vector_slot(&other, 0);                                             /* ... as the other direction   */
    CHECK_EQ(cell_open(&other, 50, wire, &back), CELL_BAD_TAG);

    fill_pattern(key, 32, CV_SEED_KEY + 1);                             /* another key                  */
    fill_pattern(salt, 4, CV_SEED_SALT);
    make_slot(&other, key, salt, CELL_FLAG_DIRECTION, true);
    CHECK_EQ(cell_open(&other, 50, wire, &back), CELL_BAD_TAG);
    fill_pattern(key, 32, CV_SEED_KEY);                                 /* the key with another salt    */
    fill_pattern(salt, 4, CV_SEED_SALT + 1);
    make_slot(&other, key, salt, CELL_FLAG_DIRECTION, true);
    CHECK_EQ(cell_open(&other, 50, wire, &back), CELL_BAD_TAG);

    /* One bit changed anywhere: every header byte, then a spread over the ciphertext and the tag. */
    memset(&back, 0xEE, sizeof back);
    unsigned accepted = 0, touched = 0;
    for (size_t at = 0; at < CELL_WIRE_BYTES; at += (at < 16 ? 1 : 97)) {
        for (unsigned bit = 0; bit < 8; bit += 3) {
            wire[at] ^= (uint8_t)(1u << bit);
            accepted += cell_open(&slot, 50, wire, &back) == CELL_OK;
            wire[at] ^= (uint8_t)(1u << bit);
        }
    }
    for (size_t i = 0; i < sizeof back.body; i++) {
        touched += back.body[i] != 0xEE;
    }
    CHECK_EQ(accepted, 0);
    CHECK_EQ(touched, 0);                                               /* nothing is released before its tag verifies */
    CHECK_EQ(cell_open(&slot, 50, wire, &back), CELL_OK);               /* and the cell itself was not harmed */

    /* A TLP that is not a cell at all. */
    wire[0] = 0x60;
    CHECK_EQ(cell_open(&slot, 50, wire, &back), CELL_NOT_A_CELL);
    wire[0]  = 0x40;
    wire[11] |= 1;                                                      /* a reserved address bit */
    CHECK_EQ(cell_open(&slot, 50, wire, &back), CELL_NOT_A_CELL);
}

/** An authentic cell whose header breaks the format's rules is refused as malformed. */
static void test_malformed(void)
{
    key_slot_t slot;
    vector_slot(&slot, 0);
    struct { uint8_t type; uint16_t first, used; } bad[] = {
        { 3, CELL_NO_TLP, 0 },                              /* no such type                                */
        { 15, 0, 1 },
        { CELL_DATA, CELL_NO_TLP, 0 },                      /* a DATA cell with nothing in it              */
        { CELL_DATA, 0, CELL_BODY_WORDS + 1 },              /* longer than the body                        */
        { CELL_DATA, 5, 5 },                                /* a TLP beginning where the data ends         */
        { CELL_DATA, 1022, 10 },
        { CELL_CTRL, 0, 4 },                                /* a control cell claiming to hold a TLP       */
        { CELL_CTRL, CELL_NO_TLP, 0 },
        { CELL_FILL, CELL_NO_TLP, 1 },                      /* filler with content                         */
        { CELL_FILL, 0, 0 },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        memset(&plain, 0, sizeof plain);
        plain.type       = bad[i].type;
        plain.first_tlp  = bad[i].first;
        plain.used_words = bad[i].used;
        cell_seal(&slot, i, &plain, wire);
        CHECK_MSG(cell_open(&slot, i, wire, &back) == CELL_MALFORMED, "case %zu was not refused", i);
    }
}

/** The HELLO: its bytes are the Python's; it parses back; and near misses are refused. */
static void test_hello(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these inputs */
    hello_t hello, got;
    memset(&hello, 0, sizeof hello);
    hello.role      = HELLO_ROLE_ACCELERATOR;
    hello.have_peer = true;
    fill_pattern(hello.nonce, HELLO_NONCE_BYTES, CV_SEED_NONCE);
    fill_pattern(hello.echo, HELLO_NONCE_BYTES, CV_SEED_PEER_NONCE);
    cell_hello(&hello, wire);
    CHECK_BYTES(wire, CV_HELLO_HEAD, sizeof CV_HELLO_HEAD);
    CHECK_SHA256(wire, CELL_WIRE_BYTES, CV_HELLO_SHA256);

    unsigned flags = 0;
    CHECK(cell_flags(wire, &flags));
    CHECK_EQ(flags, CELL_FLAG_HELLO | CELL_FLAG_DIRECTION);
    CHECK(cell_hello_parse(wire, &got));
    CHECK_EQ(got.role, HELLO_ROLE_ACCELERATOR);
    CHECK(got.have_peer);
    CHECK_BYTES(got.nonce, hello.nonce, HELLO_NONCE_BYTES);
    CHECK_BYTES(got.echo, hello.echo, HELLO_NONCE_BYTES);

    hello.role      = HELLO_ROLE_HOST;                      /* the first HELLO of a run: no peer nonce yet */
    hello.have_peer = false;
    cell_hello(&hello, wire);
    CHECK(cell_hello_parse(wire, &got));
    CHECK(!got.have_peer);
    for (unsigned i = 0; i < HELLO_NONCE_BYTES; i++) {
        CHECK_EQ(got.echo[i], 0);
    }

    /* Near misses. */
    static const struct { size_t at; uint8_t value; } changes[] = {
        { 12, 'X' },                                        /* the magic                                  */
        { 12 + 8, 9 },                                      /* the protocol version                       */
        { 12 + 9, 3 },                                      /* no such role                               */
        { 12 + 9, HELLO_ROLE_ACCELERATOR },                 /* a role that does not fit the direction flag */
        { 12 + 10, 2 },
        { 12 + 11, 1 },                                     /* a reserved byte                            */
        { 12 + HELLO_BODY_BYTES, 1 },                       /* something riding along after the body      */
        { CELL_WIRE_BYTES - 1, 1 },
        { 11, (CELL_FLAG_HELLO | CELL_FLAG_EPOCH) << 2 },   /* a HELLO has no epoch                       */
    };
    for (size_t i = 0; i < sizeof changes / sizeof changes[0]; i++) {
        uint8_t saved = wire[changes[i].at];
        wire[changes[i].at] = changes[i].value;
        CHECK_MSG(!cell_hello_parse(wire, &got), "change %zu was accepted", i);
        wire[changes[i].at] = saved;
    }
    CHECK(cell_hello_parse(wire, &got));

    key_slot_t slot;                                        /* and a HELLO is never taken for a sealed cell */
    vector_slot(&slot, 0);
    CHECK_EQ(cell_open(&slot, 0, wire, &back), CELL_NOT_A_CELL);
}

/** A control message of any length goes into a cell and comes back; a cell that lies about it is refused. */
static void test_control_messages(void)
{
    static ctrl_msg_t msg, got;
    static const uint16_t lengths[] = { 0, 1, 3, 4, 8, 32, 3176, 3184, CTRL_PAYLOAD_MAX };
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        memset(&msg, 0, sizeof msg);
        msg.type   = (uint8_t)(1 + i % 4);
        msg.length = lengths[i];
        fill_pattern(msg.payload, msg.length, (uint32_t)(20 + i));
        ctrl_to_cell(&msg, 7, &plain);
        CHECK_EQ(plain.type, CELL_CTRL);
        CHECK_EQ(plain.first_tlp, CELL_NO_TLP);
        CHECK_EQ(plain.used_words, (4 + lengths[i] + 3) / 4);
        CHECK_EQ(plain.credit, 7);
        CHECK(ctrl_from_cell(&plain, &got));
        CHECK_EQ(got.type, msg.type);
        CHECK_EQ(got.length, msg.length);
        CHECK_BYTES(got.payload, msg.payload, msg.length);
    }
    msg.length = 100;
    ctrl_to_cell(&msg, 0, &plain);
    plain.used_words++;                                     /* the cell says more is in use than the message */
    CHECK(!ctrl_from_cell(&plain, &got));
    plain.used_words--;
    store_u16_be(plain.body + 2, CTRL_PAYLOAD_MAX + 1);     /* the message says it is longer than a cell     */
    CHECK(!ctrl_from_cell(&plain, &got));
    store_u16_be(plain.body + 2, 100);
    plain.body[1] = 1;                                      /* a reserved byte                               */
    CHECK(!ctrl_from_cell(&plain, &got));
    plain.body[1] = 0;
    CHECK(ctrl_from_cell(&plain, &got));
}

static const test_case_t tests[] = {
    TEST(test_layout),
    TEST(test_round_trip),
    TEST(test_python_cells),
    TEST(test_rejections),
    TEST(test_malformed),
    TEST(test_hello),
    TEST(test_control_messages),
};

TEST_MAIN(tests)
