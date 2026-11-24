/*
 * test_datapath.c -- unit tests for model/datapath.c and model/csr.c: two
 * datapaths joined cell for cell, with keys written by the test in the
 * firmware's place.  What is checked: the link never idles; TLPs cross
 * intact however they fall across cells; flow control; the hand-over from
 * one key to the next; and every way a run ends.
 *
 * The packing of TLPs into cells is checked against the Python reference
 * (cell_vectors.h).
 */

#include "bare_pair.h"

static uint8_t tlp[TLP_BYTES_MAX], got[TLP_BYTES_MAX];

static void start(void)
{
    power_on(1u << 30, 64);
    key_both(true);
}

/* Moves every TLP waiting at `to` out and counts them; checks each against test_mwr(seed + index). */
static unsigned drain(datapath_t *to, unsigned first_index, uint32_t seed, const unsigned *words)
{
    unsigned n = 0;
    size_t   len;
    while ((len = dp_pop_tlp(to, got)) != 0) {
        unsigned want = test_mwr(tlp, 0x1000 + 4096ull * (first_index + n), words[first_index + n],
                                 seed + first_index + n);
        CHECK_EQ(len, want);
        CHECK(memcmp(got, tlp, want) == 0);
        n++;
    }
    return n;
}

/* ------------------------------------------------------------------------ */

/** With nothing to carry, one cell still goes out every cell time, and no two are alike. */
static void test_link_never_idles(void)
{
    static uint8_t previous[CELL_WIRE_BYTES];
    csr_status_t   st;
    csr_counters_t n;
    start();
    for (unsigned i = 0; i < 200; i++) {
        CHECK(dp_tx_cell(H, cell));
        CHECK(memcmp(cell + CELL_TLP_HEADER_BYTES, previous + CELL_TLP_HEADER_BYTES, CELL_SEALED_BYTES) != 0);
        memcpy(previous, cell, sizeof previous);
        dp_rx_cell(A, cell);
    }
    csr_counters(H, &n);
    CHECK_EQ(n.tx_cells, 201);
    CHECK_EQ(n.tx_fill, 201);
    CHECK_EQ(n.tx_data, 0);
    csr_counters(A, &n);
    CHECK_EQ(n.rx_fill, 201);
    CHECK_EQ(n.rx_rejected, 0);
    CHECK_EQ(dp_pop_tlp(A, got), 0);
    csr_status(A, &st);
    CHECK(st.link_up && st.rx_era_key && st.tx_era_key);
    CHECK_EQ(st.rx_opened, 201);
}

/** TLPs of every size cross in order and intact, both ways at once; small ones share a cell, large ones straddle. */
static void test_tlps_cross_intact(void)
{
    enum { COUNT = 300 };
    static unsigned words[COUNT];
    test_rng_t      rng;
    csr_counters_t  n;
    start();
    test_rng_seed(&rng, "tlps", 1);
    for (unsigned i = 0; i < COUNT; i++) {
        unsigned r = test_rng_u32(&rng);
        words[i] = (r % 5 == 0) ? 1024 : (r % 5 == 1) ? 1 + (r >> 8) % 4 : 1 + (r >> 8) % 1024;
    }
    unsigned sent_h = 0, sent_a = 0, got_a = 0, got_h = 0;
    for (unsigned t = 0; t < 4000 && (got_a < COUNT || got_h < COUNT); t++) {
        while (sent_h < COUNT && dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000 + 4096ull * sent_h, words[sent_h], 100 + sent_h))) {
            sent_h++;
        }
        while (sent_a < COUNT && dp_push_tlp(A, tlp, test_mwr(tlp, 0x1000 + 4096ull * sent_a, words[sent_a], 700 + sent_a))) {
            sent_a++;
        }
        tick();
        got_a += drain(A, got_a, 100, words);
        got_h += drain(H, got_h, 700, words);
    }
    CHECK_EQ(got_a, COUNT);
    CHECK_EQ(got_h, COUNT);
    csr_counters(H, &n);
    CHECK_EQ(n.tlps_in, COUNT);
    CHECK_EQ(n.tlps_out, COUNT);
    CHECK(n.tx_data * (uint64_t)CELL_BODY_BYTES >= n.tx_data_bytes);
    CHECK(n.tx_data < COUNT);                               /* fewer cells than TLPs: small ones shared cells */
    CHECK_EQ(n.rx_rejected, 0);
    CHECK_EQ(csr_alarms(H) | csr_alarms(A), 0);
}

/** Three TLPs queued together become the cells the Python reference makes of them, byte for byte. */
static void test_packing_matches_python(void)
{
    static uint8_t payload[TLP_PAYLOAD_BYTES_MAX], cells[CV_PACK_CELLS][CELL_WIRE_BYTES];
    key_slot_t     slot;
    cell_plain_t   plain;
    sha256_t       h;
    uint8_t        digest[32];
    start();                                                /* the host's first cell, counter 0, has gone */

    CHECK(dp_push_tlp(H, tlp, tlp_build_mrd(tlp, 0x0100, 1, 0x1000, 16)));
    fill_pattern(payload, 4096, CV_SEED_TLP);
    CHECK(dp_push_tlp(H, tlp, tlp_build_mwr(tlp, 0x0100, 2, 0x2000, payload, 4096)));
    fill_pattern(payload, 64, CV_SEED_RECORD);
    CHECK(dp_push_tlp(H, tlp, tlp_build_mwr(tlp, 0x0100, 3, UINT64_C(0x100000000), payload, 64)));

    make_slot(&slot, key_h2a, salt_h2a, 0, true);
    sha256_init(&h);
    for (unsigned i = 0; i < CV_PACK_CELLS; i++) {
        CHECK(dp_tx_cell(H, cells[i]));
        CHECK_EQ(cell_open(&slot, 1 + i, cells[i], &plain), CELL_OK);
        CHECK_EQ(plain.type, CELL_DATA);
        CHECK_EQ(plain.first_tlp, CV_PACK_FIRST[i]);
        CHECK_EQ(plain.used_words, CV_PACK_USED[i]);
        sha256_update(&h, cells[i], CELL_WIRE_BYTES);
        dp_rx_cell(A, cells[i]);
    }
    sha256_final(&h, digest);
    CHECK_BYTES(digest, CV_PACK_SHA256, 32);

    CHECK_EQ(dp_pop_tlp(A, got), 12);                       /* and the receiver takes the three back out */
    CHECK_EQ(dp_pop_tlp(A, got), 12 + 4096);
    CHECK_EQ(dp_pop_tlp(A, got), 16 + 64);
    CHECK_BYTES(got + 16, payload, 64);
    CHECK_EQ(dp_pop_tlp(A, got), 0);
}

/** A receiver whose local side stops taking TLPs holds the sender at one window; taking them again resumes it. */
static void test_flow_control(void)
{
    enum { COUNT = 200 };
    static unsigned words[COUNT];
    csr_counters_t  n;
    start();
    for (unsigned i = 0; i < COUNT; i++) {
        words[i] = 1024;
    }
    unsigned sent = 0, received = 0;
    for (unsigned t = 0; t < 400; t++) {                    /* the accelerator side takes nothing */
        while (sent < COUNT && dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000 + 4096ull * sent, 1024, 300 + sent))) {
            sent++;
        }
        tick();
    }
    csr_counters(H, &n);
    CHECK(n.tx_data_bytes <= RX_WINDOW_BYTES);              /* never more than the window outstanding */
    CHECK(n.tx_data_bytes > RX_WINDOW_BYTES - 8);           /* and the window was used to the last word */
    CHECK(A->from_tunnel.used + A->assembly_have <= RX_WINDOW_BYTES);
    uint64_t stalled_at = n.tx_data_bytes;
    for (unsigned t = 0; t < 50; t++) {
        tick();
    }
    csr_counters(H, &n);
    CHECK(n.tx_data_bytes == stalled_at);                   /* held, with filler going out meanwhile */
    CHECK(n.tx_fill > 50);

    for (unsigned t = 0; t < 4000 && received < COUNT; t++) {       /* now it takes them */
        while (sent < COUNT && dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000 + 4096ull * sent, 1024, 300 + sent))) {
            sent++;
        }
        tick();
        received += drain(A, received, 300, words);
    }
    CHECK_EQ(received, COUNT);
    CHECK_EQ(csr_alarms(H) | csr_alarms(A), 0);
}

/** Under K0 no TLP is taken from the local side, and a DATA cell that arrives under K0 ends the run. */
static void test_no_data_under_k0(void)
{
    key_slot_t   slot;
    cell_plain_t plain;
    csr_status_t st;
    power_on(1u << 30, 64);
    key_both(false);
    for (unsigned i = 0; i < 5; i++) {
        tick();
    }
    csr_status(H, &st);
    CHECK(st.tx_keyed && st.rx_keyed && !st.tx_era_key && !st.rx_era_key && !st.link_up);
    CHECK(!dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000, 4, 1)));
    CHECK_EQ(csr_alarms(A), 0);

    /* A far guard that breaks the rule: a well-formed DATA cell sealed under K0. */
    make_slot(&slot, key_h2a, salt_h2a, 0, false);
    memset(&plain, 0, sizeof plain);
    plain.type       = CELL_DATA;
    plain.used_words = (uint16_t)(test_mwr(plain.body, 0x1000, 4, 1) / 4);
    cell_seal(&slot, H->tx.position, &plain, cell);
    dp_rx_cell(A, cell);
    CHECK_EQ(csr_alarms(A), ALARM_PROTOCOL);
    CHECK_EQ(dp_pop_tlp(A, got), 0);
    csr_status(A, &st);
    CHECK(!st.rx_keyed);
}

/* Whether `needle` occurs anywhere in the datapath's memory. */
static bool holds(const datapath_t *dp, const void *needle, size_t n)
{
    const uint8_t *mem = (const uint8_t *)dp;
    for (size_t i = 0; i + n <= sizeof *dp; i++) {
        if (mem[i] == *(const uint8_t *)needle && memcmp(mem + i, needle, n) == 0) {
            return true;
        }
    }
    return false;
}

/** The hand-over: the receiver follows the epoch bit, traffic is not interrupted, and the old key is gone. */
static void test_key_handover(void)
{
    enum { COUNT = 60 };
    static unsigned words[COUNT];
    uint8_t         next_key[32], next_salt[4];
    aes256gcm_key_t old;
    csr_counters_t  n;
    unsigned        flags = 9;
    start();
    for (unsigned i = 0; i < COUNT; i++) {
        words[i] = 700;
    }
    aes256gcm_init(&old, key_h2a);
    CHECK(holds(H, old.round_keys, 32) && holds(A, old.round_keys, 32));

    unsigned sent = 0, received = 0;
    for (unsigned era = 1; era <= 3; era++) {
        for (unsigned t = 0; t < 20; t++) {
            while (sent < COUNT && dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000 + 4096ull * sent, 700, 500 + sent))) {
                sent++;
            }
            tick();
            received += drain(A, received, 500, words);
        }
        fill_pattern(next_key, 32, 110 + era);
        fill_pattern(next_salt, 4, 120 + era);
        csr_slot_write(A, DIR_RX, next_key, next_salt, true);       /* the receiver first, as READY guarantees */
        csr_slot_write(H, DIR_TX, next_key, next_salt, true);
        tick();                                                     /* written but not armed: still the old key */
        csr_counters(H, &n);
        CHECK_EQ(n.tx_key_switches, era);                           /* (the first key counted as one) */
        csr_slot_arm(H);
        CHECK(dp_tx_cell(H, cell));
        CHECK(cell_flags(cell, &flags));
        CHECK_EQ(flags & CELL_FLAG_EPOCH, era & 1);                 /* the epoch bit flips at each hand-over */
        dp_rx_cell(A, cell);
        csr_counters(A, &n);
        CHECK_EQ(n.rx_key_switches, era + 1);
        CHECK_EQ(H->tx.counter, 1);                                 /* the key's cell count restarts ... */
        CHECK_EQ(A->rx.counter, 1);
        CHECK(H->tx.position == A->rx.position && H->tx.position > 20 * era);   /* ... the run's position does not */
    }
    for (unsigned t = 0; t < 400 && received < COUNT; t++) {
        tick();
        received += drain(A, received, 500, words);
    }
    CHECK_EQ(received, COUNT);
    CHECK(!holds(H, old.round_keys, 32));                           /* wiped at the flip, on both sides */
    CHECK(!holds(A, old.round_keys, 32));
    CHECK_EQ(csr_alarms(H) | csr_alarms(A), 0);

    /* A flip the receiver was not given a key for is a failure like any other. */
    fill_pattern(next_key, 32, 130);
    csr_slot_write(H, DIR_TX, next_key, next_salt, true);
    csr_slot_arm(H);
    CHECK(dp_tx_cell(H, cell));
    dp_rx_cell(A, cell);
    CHECK_EQ(csr_alarms(A), ALARM_TAG);
}

/** A key reaches its cell limit: the sender wipes it whatever firmware does, and a receiver refuses cells beyond it. */
static void test_key_limit(void)
{
    key_slot_t     slot;
    cell_plain_t   plain;
    csr_status_t   st;
    csr_counters_t n;
    hello_t        hello;
    power_on(20, 64);
    key_both(true);
    memset(&hello, 0, sizeof hello);
    hello.role = HELLO_ROLE_HOST;
    csr_hello_set(H, &hello);

    for (unsigned i = 0; i < 19; i++) {                     /* with the one already sent, the 20 the key may seal */
        CHECK(dp_tx_cell(H, cell));
        dp_rx_cell(A, cell);
    }
    CHECK_EQ(csr_alarms(H), 0);
    CHECK(dp_tx_cell(H, cell));                             /* the 21st cell time: the key is gone, the HELLO goes out */
    csr_status(H, &st);
    csr_counters(H, &n);
    CHECK(!st.tx_keyed && !st.link_up);
    CHECK_EQ(n.tx_hello, 1);
    CHECK_EQ(csr_alarms(H), ALARM_KEY_EXHAUSTED);
    CHECK(!dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000, 4, 1)));

    /* A far guard that goes on past the limit: its 21st cell is refused though it is authentic. */
    make_slot(&slot, key_h2a, salt_h2a, 0, true);
    memset(&plain, 0, sizeof plain);
    plain.type      = CELL_FILL;
    plain.first_tlp = CELL_NO_TLP;
    cell_seal(&slot, 20, &plain, cell);
    CHECK_EQ(A->rx.counter, 20);
    dp_rx_cell(A, cell);
    CHECK_EQ(csr_alarms(A), ALARM_KEY_EXHAUSTED);
    csr_status(A, &st);
    CHECK(!st.rx_keyed);
}

/* What the wire does to one cell between the host and the accelerator. */
typedef enum { W_DROP, W_REPEAT, W_SWAP, W_FLIP_BODY, W_FLIP_HEADER, W_FLIP_TAG, W_JUNK, W_DROP_BEFORE_SWITCH, W_FAULTS } wire_fault_t;

/**
 * Once a run is established, one cell lost, repeated, moved or altered ends it: nothing after it is delivered.
 * That includes the last cell under a key, dropped just before the next key takes over.
 */
static void test_what_ends_a_run(void)
{
    static uint8_t  held[CELL_WIRE_BYTES];
    static unsigned words[8];
    for (wire_fault_t fault = W_DROP; fault < W_FAULTS; fault++) {
        start();
        for (unsigned i = 0; i < 8; i++) {
            words[i] = 300;
            CHECK(dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000 + 4096ull * i, 300, 40 + i)));
        }
        CHECK(dp_tx_cell(H, cell));                         /* the first three TLPs and part of the fourth */
        dp_rx_cell(A, cell);
        CHECK_EQ(drain(A, 0, 40, words), 3);

        CHECK(dp_tx_cell(H, cell));                         /* the cell the wire interferes with */
        switch (fault) {
        case W_DROP:
            break;
        case W_REPEAT:
            dp_rx_cell(A, cell);
            dp_rx_cell(A, cell);
            break;
        case W_SWAP:
            memcpy(held, cell, sizeof held);
            CHECK(dp_tx_cell(H, cell));
            dp_rx_cell(A, cell);
            dp_rx_cell(A, held);
            break;
        case W_FLIP_BODY:
            cell[2000] ^= 0x10;
            dp_rx_cell(A, cell);
            break;
        case W_FLIP_HEADER:
            cell[5] ^= 0x01;
            dp_rx_cell(A, cell);
            break;
        case W_FLIP_TAG:
            cell[CELL_WIRE_BYTES - 1] ^= 0x80;
            dp_rx_cell(A, cell);
            break;
        case W_JUNK:
            dp_rx_cell(A, cell);
            fill_pattern(held, sizeof held, 77);            /* a TLP that is not a cell, slipped in between */
            dp_rx_cell(A, held);
            break;
        case W_DROP_BEFORE_SWITCH: {
            /* The last cell under the old key is dropped; the next is the first under a new key. */
            uint8_t key[32], salt[4];
            fill_pattern(key, 32, 140);
            fill_pattern(salt, 4, 141);
            csr_slot_write(A, DIR_RX, key, salt, true);
            csr_slot_write(H, DIR_TX, key, salt, true);
            csr_slot_arm(H);
            break;
        }
        default:
            break;
        }
        for (unsigned t = 0; t < 10; t++) {                 /* the host carries on, unaware */
            CHECK(dp_tx_cell(H, cell));
            dp_rx_cell(A, cell);
        }
        uint32_t alarms = csr_alarms(A);
        CHECK_MSG(alarms == ALARM_TAG, "fault %d: alarms 0x%x", (int)fault, (unsigned)alarms);
        unsigned more = 0;                                  /* the run has ended: nothing more is delivered */
        while (dp_pop_tlp(A, got) != 0) {
            more++;
        }
        CHECK_MSG(more == 0, "fault %d: %u TLPs after the fault", (int)fault, more);
        CHECK(!A->rx.cur.valid && !A->rx.next.valid && A->rx.dead);
        CHECK(!dp_link_up(A));
    }
}

/**
 * The case the framing cannot catch: writes of exactly one cell each, and the last cells under a key
 * dropped just before the next key takes over.  The run's position does not restart with the key, so
 * the first cell under the new key fails its tag (formal/CdsLink/Guard/Tunnel.lean, finding 8).
 */
static void test_drop_before_key_change(void)
{
    enum { WORDS = (CELL_BODY_BYTES - 12) / 4 };            /* 12-byte header + 4064 bytes = one whole cell body */
    uint8_t key[32], salt[4];
    start();
    for (unsigned i = 0; i < 6; i++) {
        CHECK(dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000 + 4096ull * i, WORDS, 60 + i)));
    }
    for (unsigned i = 0; i < 2; i++) {                      /* writes 0 and 1 arrive */
        CHECK(dp_tx_cell(H, cell));
        dp_rx_cell(A, cell);
    }
    for (unsigned i = 0; i < 2; i++) {                      /* writes 2 and 3 are dropped on the hop */
        CHECK(dp_tx_cell(H, cell));
    }
    fill_pattern(key, 32, 150);
    fill_pattern(salt, 4, 151);
    csr_slot_write(A, DIR_RX, key, salt, true);
    csr_slot_write(H, DIR_TX, key, salt, true);
    csr_slot_arm(H);
    for (unsigned i = 0; i < 4; i++) {                      /* writes 4 and 5, under the new key */
        CHECK(dp_tx_cell(H, cell));
        dp_rx_cell(A, cell);
    }
    CHECK_EQ(csr_alarms(A), ALARM_TAG);
    CHECK(A->rx.dead);
    CHECK_EQ(A->n.rx_key_switches, 1);                      /* the new key was never taken into use */
    CHECK_EQ(dp_pop_tlp(A, got), 0);
}

/** Before a run is established a cell that does not open costs nothing: the first good one still starts the run. */
static void test_failures_before_a_run_cost_nothing(void)
{
    key_slot_t   stale;
    cell_plain_t plain;
    uint8_t      old_key[32];
    power_on(1u << 30, 64);
    csr_slot_write(A, DIR_RX, key_h2a, salt_h2a, false);
    csr_slot_write(H, DIR_TX, key_h2a, salt_h2a, false);
    csr_slot_arm(H);

    fill_pattern(old_key, 32, 55);                          /* cells of the far guard's previous run */
    make_slot(&stale, old_key, salt_h2a, 0, true);
    memset(&plain, 0, sizeof plain);
    plain.type      = CELL_FILL;
    plain.first_tlp = CELL_NO_TLP;
    for (unsigned i = 0; i < 20; i++) {
        cell_seal(&stale, i, &plain, cell);
        dp_rx_cell(A, cell);
    }
    fill_pattern(cell, sizeof cell, 3);                     /* and plain junk */
    dp_rx_cell(A, cell);
    CHECK_EQ(csr_alarms(A), 0);
    CHECK_EQ(A->n.rx_rejected, 21);
    CHECK(!A->rx.dead);

    CHECK(dp_tx_cell(H, cell));                             /* the new run's first cell */
    dp_rx_cell(A, cell);
    CHECK(A->rx.cur.valid && A->rx.established);
    CHECK_EQ(A->rx_opened, 1);
    CHECK_EQ(csr_alarms(A), 0);
}

/** An authentic cell that breaks the framing or flow-control rules ends the run with the protocol alarm. */
static void test_rule_breaking_peer(void)
{
    for (unsigned c = 0; c < 5; c++) {
        key_slot_t   slot;
        cell_plain_t plain;
        start();
        make_slot(&slot, key_h2a, salt_h2a, 0, true);
        memset(&plain, 0, sizeof plain);
        plain.type       = CELL_DATA;
        plain.used_words = (uint16_t)(test_mwr(plain.body, 0x1000, 4, 1) / 4);
        switch (c) {
        case 0:
            plain.first_tlp = 2;                            /* says the first TLP begins later than it does   */
            break;
        case 1:
            plain.first_tlp = CELL_NO_TLP;                  /* says no TLP begins here, with none in progress */
            break;
        case 2:
            plain.body[0] = 0x80;                           /* an inner TLP of a format that is not carried   */
            break;
        case 3:
            plain.credit = 1;                               /* returns credit that was never used             */
            break;
        default:                                            /* sends past the window it was given             */
            plain.used_words = CELL_BODY_WORDS;
            plain.first_tlp  = 0;
            memset(plain.body, 0, sizeof plain.body);
            for (size_t at = 0; at + 12 <= CELL_BODY_BYTES; at += 12) {
                tlp_build_mrd(plain.body + at, 1, 1, 0x1000, 1);
            }
            plain.used_words = (uint16_t)((CELL_BODY_BYTES / 12) * 3);
            for (uint64_t i = 1; i <= RX_WINDOW_BYTES / (4u * plain.used_words); i++) {
                cell_seal(&slot, i, &plain, cell);
                dp_rx_cell(A, cell);
            }
            CHECK_EQ(csr_alarms(A), 0);                     /* a full window is within the rules */
            cell_seal(&slot, 1 + RX_WINDOW_BYTES / (4u * plain.used_words), &plain, cell);
            dp_rx_cell(A, cell);
            CHECK_EQ(csr_alarms(A), ALARM_PROTOCOL);
            CHECK(A->rx.dead);
            continue;
        }
        cell_seal(&slot, 1, &plain, cell);
        dp_rx_cell(A, cell);
        uint32_t alarms = csr_alarms(A);
        CHECK_MSG(alarms == ALARM_PROTOCOL, "case %u: alarms 0x%x", c, (unsigned)alarms);
        CHECK(A->rx.dead);
        CHECK_EQ(dp_pop_tlp(A, got), 0);
    }
}

/** Control messages cross in order and ahead of data; a firmware that does not read them ends the run. */
static void test_control_messages(void)
{
    static ctrl_msg_t msg, back;
    csr_counters_t    n;
    start();
    CHECK(dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000, 4, 1)));
    for (unsigned i = 0; i < CTRL_QUEUE_SLOTS; i++) {
        memset(&msg, 0, sizeof msg);
        msg.type   = CTRL_READY;
        msg.length = 8;
        store_u64_be(msg.payload, 1000 + i);
        CHECK(csr_ctrl_send(H, &msg));
    }
    CHECK(!csr_ctrl_send(H, &msg));                         /* the queue is full */
    msg.length = CTRL_PAYLOAD_MAX + 1;
    CHECK(!csr_ctrl_send(A, &msg));                         /* too long for a cell */

    for (unsigned i = 0; i < CTRL_QUEUE_SLOTS; i++) {
        CHECK_EQ(dp_pop_tlp(A, got), 0);                    /* the TLP waits behind the control messages */
        tick();
        CHECK(csr_ctrl_recv(A, &back));
        CHECK_EQ(back.type, CTRL_READY);
        CHECK(load_u64_be(back.payload) == 1000 + i);
    }
    CHECK(!csr_ctrl_recv(A, &back));
    tick();
    CHECK(dp_pop_tlp(A, got) != 0);
    csr_counters(H, &n);
    CHECK_EQ(n.tx_ctrl, CTRL_QUEUE_SLOTS);

    msg.length = 8;
    for (unsigned i = 0; i < CTRL_QUEUE_SLOTS + 1; i++) {   /* nobody reads at the accelerator */
        CHECK(csr_ctrl_send(H, &msg));
        tick();
    }
    CHECK_EQ(csr_alarms(A), ALARM_CTRL_OVERFLOW);
    CHECK(A->rx.dead);
}

/** A datapath without keys sends the HELLO it was given; the far side hands the newest to its firmware. */
static void test_hello_and_restart(void)
{
    hello_t        hello, back;
    csr_status_t   st;
    csr_counters_t n;
    power_on(1u << 30, 64);
    CHECK(!dp_tx_cell(H, cell));                            /* nothing to send before firmware has spoken */

    memset(&hello, 0, sizeof hello);
    hello.role = HELLO_ROLE_HOST;
    fill_pattern(hello.nonce, HELLO_NONCE_BYTES, 1);
    csr_hello_set(H, &hello);
    CHECK(dp_tx_cell(H, cell));
    dp_rx_cell(A, cell);
    dp_rx_cell(H, cell);                                    /* its own HELLO played back to it: ignored */
    CHECK(!csr_hello_recv(H, &back));
    fill_pattern(hello.nonce, HELLO_NONCE_BYTES, 2);
    csr_hello_set(H, &hello);
    CHECK(dp_tx_cell(H, cell));
    dp_rx_cell(A, cell);
    CHECK(csr_hello_recv(A, &back));
    CHECK_BYTES(back.nonce, hello.nonce, HELLO_NONCE_BYTES);        /* the newest */
    CHECK(!csr_hello_recv(A, &back));                               /* and only once */

    /* RESTART: a keyed, busy datapath forgets the run. */
    key_both(true);
    CHECK(dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000, 1024, 1)));
    CHECK(dp_push_tlp(A, tlp, test_mwr(tlp, 0x1000, 1024, 2)));
    tick();
    aes256gcm_key_t k;
    aes256gcm_init(&k, key_h2a);
    CHECK(holds(H, k.round_keys, 32));
    csr_restart(H);
    csr_status(H, &st);
    CHECK(!st.tx_keyed && !st.rx_keyed && !st.link_up);
    CHECK_EQ(st.rx_opened, 0);
    CHECK(!holds(H, k.round_keys, 32));
    aes256gcm_init(&k, key_a2h);
    CHECK(!holds(H, k.round_keys, 32));
    CHECK_EQ(dp_pop_tlp(H, got), 0);
    csr_counters(H, &n);
    CHECK(n.flushed_bytes > 0);
    CHECK(dp_tx_cell(H, cell));                             /* back to the HELLO */
    unsigned flags = 0;
    CHECK(cell_flags(cell, &flags) && (flags & CELL_FLAG_HELLO));
}

static const test_case_t tests[] = {
    TEST(test_link_never_idles),
    TEST(test_tlps_cross_intact),
    TEST(test_packing_matches_python),
    TEST(test_flow_control),
    TEST(test_no_data_under_k0),
    TEST(test_key_handover),
    TEST(test_key_limit),
    TEST(test_what_ends_a_run),
    TEST(test_drop_before_key_change),
    TEST(test_failures_before_a_run_cost_nothing),
    TEST(test_rule_breaking_peer),
    TEST(test_control_messages),
    TEST(test_hello_and_restart),
};

TEST_MAIN(tests)
