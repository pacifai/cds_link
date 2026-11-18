/*
 * test_block.c -- unit tests for src/block.c: building erasure-coded blocks
 * from the stream, and reassembling them in the receiver's reorder window.
 *
 * These work on plaintext symbols directly (no packets): the wire layer is
 * tested in test_wire.c.  Reuses the primitives' test harness (test_main.h).
 */

#include "test_main.h"

#include "block.h"
#include "constants.h"
#include "rs.h"
#include "stream.h"
#include "wire.h"

#define CH (&CHANNEL_FORWARD)   /* k = 16, r = 6, m = 22 */

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

/** Fills a stream with `length` bytes of a pattern. */
static void fill_stream(stream_t *stream, size_t length, uint32_t seed)
{
    static uint8_t buf[STREAM_BYTES];
    fill_pattern(buf, length, seed);
    stream_init(stream);
    CHECK_EQ(stream_write(stream, buf, length), length);
}

/** Builds a complete block (sources plus repairs) from a stream. */
static void build_block(tx_block_t *block, stream_t *stream, uint64_t block_id, const rs_t *rs)
{
    uint64_t app_bytes = 0;
    block->block_id = UINT64_MAX;
    tx_block_build(block, CH, stream, block_id, &app_bytes);
    for (unsigned j = 0; j < CH->k; j++) {
        tx_block_add_source(block, CH, rs);
    }
}

/* ------------------------------------------------------------------------ */
/* Sending                                                                  */
/* ------------------------------------------------------------------------ */

/** A full stream gives k application source symbols; the repairs equal rs_encode. */
static void test_build_and_repairs(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    stream_t stream;
    fill_stream(&stream, (size_t)CH->k * CH->app_per_symbol, 1);   /* exactly k full symbols */
    tx_block_t block;
    build_block(&block, &stream, 5, &rs);

    CHECK_EQ((long long)block.block_id, 5);
    for (unsigned j = 0; j < CH->k; j++) {
        uint8_t type; const uint8_t *body; size_t n;
        CHECK(symbol_parse(block.symbols[j], CH->payload_bytes, &type, &body, &n));
        CHECK_EQ(type, T_APP);
        CHECK_EQ(n, CH->app_per_symbol);
    }

    /* The repairs match an independent one-shot encode of the sources. */
    const uint8_t *src[RS_K_MAX];
    uint8_t        expected[RS_R_MAX][PAYLOAD_BYTES_MAX];
    uint8_t       *rep[RS_R_MAX];
    for (unsigned j = 0; j < CH->k; j++) {
        src[j] = block.symbols[j];
    }
    for (unsigned i = 0; i < CH->r; i++) {
        rep[i] = expected[i];
    }
    rs_encode(&rs, src, rep, CH->payload_bytes);
    for (unsigned i = 0; i < CH->r; i++) {
        CHECK_BYTES(block.symbols[CH->k + i], expected[i], CH->payload_bytes);
    }
}

/** An empty stream gives k dummy symbols. */
static void test_build_empty_is_dummies(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    stream_t stream;
    stream_init(&stream);
    tx_block_t block;
    build_block(&block, &stream, 0, &rs);
    for (unsigned j = 0; j < CH->k; j++) {
        uint8_t type; const uint8_t *body; size_t n;
        CHECK(symbol_parse(block.symbols[j], CH->payload_bytes, &type, &body, &n));
        CHECK_EQ(type, T_DUMMY);
        CHECK_EQ(n, 0);
    }
}

/* ------------------------------------------------------------------------ */
/* Receiving                                                                */
/* ------------------------------------------------------------------------ */

/* Inserts the given indices of a block into a window and drains, collecting delivered source bytes. */
static rx_drain_t feed_block(rx_window_t *window, const rs_t *rs, const tx_block_t *block, uint64_t block_id,
                             const unsigned *indices, unsigned count, uint8_t *collected, size_t *collected_len)
{
    uint64_t   lost = 0;
    rx_drain_t last = RX_NOTHING;
    for (unsigned i = 0; i < count; i++) {
        unsigned idx = indices[i];
        rx_insert_t placed = rx_window_insert(window, CH, block_id, idx, block->symbols[idx], &lost);
        (void)placed;
        const uint8_t *out[K_MAX];
        rx_drain_t d;
        while ((d = rx_window_next(window, CH, rs, out)) != RX_NOTHING) {
            last = d;
            if (d == RX_DELIVERED || d == RX_RECOVERED) {
                for (unsigned j = 0; j < CH->k; j++) {
                    uint8_t type; const uint8_t *body; size_t n;
                    if (symbol_parse(out[j], CH->payload_bytes, &type, &body, &n) && type == T_APP && n > 0) {
                        memcpy(collected + *collected_len, body, n);
                        *collected_len += n;
                    }
                }
            }
        }
    }
    return last;
}

/** With every source present, a block is delivered and its data is exact. */
static void test_deliver_all_sources(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    stream_t stream;
    size_t bytes = (size_t)CH->k * CH->app_per_symbol;
    fill_stream(&stream, bytes, 7);
    static uint8_t in[STREAM_BYTES];
    fill_pattern(in, bytes, 7);

    tx_block_t block;
    build_block(&block, &stream, 0, &rs);

    rx_window_t window;
    rx_window_reset(&window, 0);
    unsigned idx[M_MAX];
    for (unsigned i = 0; i < CH->k; i++) {
        idx[i] = i;
    }
    uint8_t  collected[STREAM_BYTES];
    size_t   len = 0;
    CHECK_EQ(feed_block(&window, &rs, &block, 0, idx, CH->k, collected, &len), RX_DELIVERED);
    CHECK_EQ(len, bytes);
    CHECK(memcmp(collected, in, bytes) == 0);
}

/** Dropping r sources, the block is rebuilt from repairs and the data is exact. */
static void test_recover_from_losses(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    stream_t stream;
    size_t bytes = (size_t)CH->k * CH->app_per_symbol;
    fill_stream(&stream, bytes, 11);
    static uint8_t in[STREAM_BYTES];
    fill_pattern(in, bytes, 11);

    tx_block_t block;
    build_block(&block, &stream, 0, &rs);

    rx_window_t window;
    rx_window_reset(&window, 0);
    /* Present: sources r..k-1 (drop the first r) plus all r repairs = k symbols. */
    unsigned idx[M_MAX];
    unsigned n = 0;
    for (unsigned i = CH->r; i < CH->m; i++) {
        idx[n++] = i;
    }
    uint8_t  collected[STREAM_BYTES];
    size_t   len = 0;
    CHECK_EQ(feed_block(&window, &rs, &block, 0, idx, n, collected, &len), RX_RECOVERED);
    CHECK_EQ(len, bytes);
    CHECK(memcmp(collected, in, bytes) == 0);
}

/**
 * With fewer than k symbols and the stream moving on by LOSS_TIMEOUT_BLOCKS
 * blocks, the block is given up as lost while the later blocks deliver.
 */
static void test_loss_after_timeout(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    tx_block_t blk[1 + LOSS_TIMEOUT_BLOCKS];
    for (unsigned b = 0; b < 1 + LOSS_TIMEOUT_BLOCKS; b++) {
        stream_t s;
        fill_stream(&s, (size_t)CH->k * CH->app_per_symbol, 20 + b);
        build_block(&blk[b], &s, b, &rs);
    }

    rx_window_t window;
    rx_window_reset(&window, 0);           /* join at block 0: next_block == 0, no prejoin */
    uint64_t lost = 0;

    /* Block 0: only k-1 symbols, one short of recoverable. */
    for (unsigned i = 0; i < CH->k - 1; i++) {
        rx_window_insert(&window, CH, 0, i, blk[0].symbols[i], &lost);
    }
    const uint8_t *out[K_MAX];
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_NOTHING);   /* not enough, not yet timed out */

    /* Blocks 1 .. LOSS_TIMEOUT_BLOCKS arrive in full: enough later packets to time block 0 out. */
    rx_drain_t seen_block0 = RX_NOTHING;
    unsigned   delivered = 0;
    for (unsigned b = 1; b < 1 + LOSS_TIMEOUT_BLOCKS; b++) {
        for (unsigned i = 0; i < CH->m; i++) {
            rx_window_insert(&window, CH, b, i, blk[b].symbols[i], &lost);
            rx_drain_t d;
            while ((d = rx_window_next(&window, CH, &rs, out)) != RX_NOTHING) {
                if (d == RX_LOST) {
                    seen_block0 = RX_LOST;
                } else if (d == RX_DELIVERED) {
                    delivered++;
                }
            }
        }
    }
    CHECK_EQ(seen_block0, RX_LOST);        /* block 0 was given up */
    CHECK_EQ(delivered, LOSS_TIMEOUT_BLOCKS);   /* the later blocks all delivered */
}

/** A repeated symbol, and a packet for an already-delivered block, are reported. */
static void test_late_and_repeated(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    stream_t stream;
    fill_stream(&stream, (size_t)CH->k * CH->app_per_symbol, 30);
    tx_block_t block;
    build_block(&block, &stream, 0, &rs);

    rx_window_t window;
    rx_window_reset(&window, 0);           /* join at block 0 so it delivers directly */
    uint64_t lost = 0;

    /* A repeated index. */
    CHECK_EQ(rx_window_insert(&window, CH, 0, 0, block.symbols[0], &lost), RX_INSERTED);
    CHECK_EQ(rx_window_insert(&window, CH, 0, 0, block.symbols[0], &lost), RX_REPEATED);

    /* Complete and deliver block 0, then a packet for block 0 is late. */
    for (unsigned i = 1; i < CH->k; i++) {
        rx_window_insert(&window, CH, 0, i, block.symbols[i], &lost);
    }
    const uint8_t *out[K_MAX];
    while (rx_window_next(&window, CH, &rs, out) != RX_NOTHING) {
    }
    CHECK_EQ(rx_window_insert(&window, CH, 0, 5, block.symbols[5], &lost), RX_LATE);
}

/** rx_window_reset starts next_block a window back, but not below zero. */
static void test_reset_prejoin(void)
{
    rx_window_t window;
    rx_window_reset(&window, 3);
    CHECK_EQ((long long)window.next_block, 0);        /* 3 - 8 clamped to 0 */
    CHECK_EQ((long long)window.first_block, 3);
    rx_window_reset(&window, 50);
    CHECK_EQ((long long)window.next_block, 50 - REORDER_WINDOW);
}

static const test_case_t tests[] = {
    TEST(test_build_and_repairs),
    TEST(test_build_empty_is_dummies),
    TEST(test_deliver_all_sources),
    TEST(test_recover_from_losses),
    TEST(test_loss_after_timeout),
    TEST(test_late_and_repeated),
    TEST(test_reset_prejoin),
};

TEST_MAIN(tests)
