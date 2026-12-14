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
/*
 * After a window reset to an earlier point (as run adoption does: it restarts the window
 * REORDER_WINDOW blocks before the adopting block), a block that lies behind the new first_block
 * but is still complete is delivered again once the stream has moved on.  This is the reorder-window
 * mechanism behind review note P6: a complete block in the reset-back region is delivered, not
 * skipped as prejoin, which is why a key-holder replaying recorded packets can have blocks delivered
 * a second time (the end-to-end scenario is "Replaying the window-reset blocks" in test_threats.c).
 */
static void test_reset_redelivers_complete_block(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    stream_t stream;
    size_t   bytes = (size_t)CH->k * CH->app_per_symbol;
    fill_stream(&stream, bytes, 23);
    static uint8_t in[STREAM_BYTES];
    fill_pattern(in, bytes, 23);

    tx_block_t block, far;
    build_block(&block, &stream, 10, &rs);                 /* the block that will sit behind first_block */
    fill_stream(&stream, bytes, 24);
    build_block(&far, &stream, 20, &rs);                   /* a later block, to move the stream on */

    rx_window_t window;
    rx_window_reset(&window, 12);                          /* adoption at block 12: next_block = 12 - REORDER_WINDOW */
    CHECK_EQ((long long)window.first_block, 12);
    CHECK((long long)window.next_block == 12 - REORDER_WINDOW);

    uint8_t  collected[STREAM_BYTES];
    size_t   len = 0;
    unsigned idx[M_MAX];
    for (unsigned i = 0; i < CH->k; i++) {
        idx[i] = i;
    }
    /* Block 10 is behind first_block (12) but complete; nothing drains yet (the gap 4..9 is neither
     * too far nor timed out), so it waits. */
    CHECK_EQ(feed_block(&window, &rs, &block, 10, idx, CH->k, collected, &len), RX_NOTHING);
    CHECK_EQ(len, 0);

    /* The stream moves on: one symbol of block 20 pushes high_block past REORDER_WINDOW ahead of
     * next_block, so the empty blocks 4..9 are given up (prejoin) and block 10 is reached. */
    uint64_t       lost = 0;
    const uint8_t *out[K_MAX];
    rx_window_insert(&window, CH, 20, 0, far.symbols[0], &lost);
    rx_drain_t d, delivered = RX_NOTHING;
    while ((d = rx_window_next(&window, CH, &rs, out)) != RX_NOTHING) {
        if (d == RX_DELIVERED || d == RX_RECOVERED) {
            delivered = d;
            for (unsigned j = 0; j < CH->k; j++) {
                uint8_t type; const uint8_t *body; size_t n;
                if (symbol_parse(out[j], CH->payload_bytes, &type, &body, &n) && type == T_APP && n > 0) {
                    memcpy(collected + len, body, n);
                    len += n;
                }
            }
        }
    }
    CHECK_EQ(delivered, RX_DELIVERED);                     /* block 10 delivered though it is before first_block */
    CHECK_EQ(len, bytes);
    CHECK(memcmp(collected, in, bytes) == 0);              /* and its data is exactly block 10's */
}

static void test_reset_prejoin(void)
{
    rx_window_t window;
    rx_window_reset(&window, 3);
    CHECK_EQ((long long)window.next_block, 0);        /* 3 - 8 clamped to 0 */
    CHECK_EQ((long long)window.first_block, 3);
    rx_window_reset(&window, 50);
    CHECK_EQ((long long)window.next_block, 50 - REORDER_WINDOW);
}


/* ------------------------------------------------------------------------ */
/* More sending: the backward channel and key rows                          */
/* ------------------------------------------------------------------------ */

/** The backward channel (k = 8, r = 4, 208-byte symbols) builds and recovers like the forward one. */
static void test_backward_channel_round_trip(void)
{
    const channel_t *ch = &CHANNEL_BACKWARD;
    rs_t rs;
    CHECK(rs_init(&rs, ch->k, ch->m));
    stream_t stream;
    size_t   bytes = (size_t)ch->k * ch->app_per_symbol - 17;   /* the last symbol is partial */
    static uint8_t in[STREAM_BYTES];
    fill_pattern(in, bytes, 41);
    stream_init(&stream);
    CHECK_EQ(stream_write(&stream, in, bytes), bytes);

    tx_block_t block;
    uint64_t   app = 0;
    block.block_id = UINT64_MAX;
    tx_block_build(&block, ch, &stream, 0, &app);
    CHECK_EQ(app, bytes);
    for (unsigned j = 0; j < ch->k; j++) {
        tx_block_add_source(&block, ch, &rs);
    }
    CHECK_EQ(block.sources_added, ch->k);
    tx_block_add_source(&block, ch, &rs);                 /* a k+1-th call changes nothing */
    CHECK_EQ(block.sources_added, ch->k);

    /* Lose the first r sources; recover from the rest plus the repairs. */
    rx_window_t window;
    rx_window_reset(&window, 0);
    uint64_t lost = 0;
    for (unsigned i = ch->r; i < ch->m; i++) {
        CHECK_EQ(rx_window_insert(&window, ch, 0, i, block.symbols[i], &lost), RX_INSERTED);
    }
    const uint8_t *out[K_MAX];
    CHECK_EQ(rx_window_next(&window, ch, &rs, out), RX_RECOVERED);
    uint8_t collected[STREAM_BYTES];
    size_t  len = 0;
    for (unsigned j = 0; j < ch->k; j++) {
        uint8_t type; const uint8_t *body; size_t n;
        CHECK(symbol_parse(out[j], ch->payload_bytes, &type, &body, &n));
        CHECK_EQ(type, T_APP);
        memcpy(collected + len, body, n);
        len += n;
    }
    CHECK_EQ(len, bytes);
    CHECK(memcmp(collected, in, bytes) == 0);
    CHECK_EQ(lost, 0);
}

/** tx_block_set_source marks T_KEY rows in key_rows, rejects rows past k, and begin clears the mask. */
static void test_key_rows(void)
{
    tx_block_t block;
    uint8_t    body[16] = {0};
    tx_block_begin(&block, CH, 3);
    CHECK_EQ(block.key_rows, 0);
    tx_block_set_source(&block, CH, 0, T_APP, body, sizeof body);
    tx_block_set_source(&block, CH, 2, T_KEY, body, sizeof body);
    tx_block_set_source(&block, CH, CH->k - 1, T_KEY, body, sizeof body);
    tx_block_set_source(&block, CH, CH->k, T_KEY, body, sizeof body);    /* not a source row: ignored */
    CHECK(block.key_rows == ((UINT32_C(1) << 2) | (UINT32_C(1) << (CH->k - 1))));
    uint8_t type; const uint8_t *b; size_t n;
    CHECK(symbol_parse(block.symbols[2], CH->payload_bytes, &type, &b, &n));
    CHECK_EQ(type, T_KEY);
    CHECK_EQ(n, sizeof body);
    /* The repair rows were zeroed by begin. */
    for (unsigned i = 0; i < CH->r; i++) {
        for (size_t x = 0; x < CH->payload_bytes; x++) {
            if (block.symbols[CH->k + i][x] != 0) {
                CHECK_MSG(false, "repair row %u byte %zu is 0x%02x after begin (want 0)", i, x, block.symbols[CH->k + i][x]);
                break;
            }
        }
    }
    tx_block_begin(&block, CH, 4);
    CHECK_EQ(block.key_rows, 0);
    CHECK_EQ(block.sources_added, 0);
}

/** The stream is cut wherever the ticks fall: a block takes exactly what is there, in order. */
static void test_partial_stream_build(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    stream_t stream;
    size_t   bytes = 3 * CH->app_per_symbol + 100;        /* three full symbols and a short one */
    fill_stream(&stream, bytes, 50);
    tx_block_t block;
    build_block(&block, &stream, 0, &rs);
    CHECK_EQ(stream_count(&stream), 0);
    static uint8_t in[STREAM_BYTES];
    fill_pattern(in, bytes, 50);
    size_t off = 0;
    for (unsigned j = 0; j < CH->k; j++) {
        uint8_t type; const uint8_t *body; size_t n;
        CHECK(symbol_parse(block.symbols[j], CH->payload_bytes, &type, &body, &n));
        if (j < 3) {
            CHECK_EQ(type, T_APP);
            CHECK_EQ(n, CH->app_per_symbol);
        } else if (j == 3) {
            CHECK_EQ(type, T_APP);
            CHECK_EQ(n, 100);
        } else {
            CHECK_EQ(type, T_DUMMY);
            CHECK_EQ(n, 0);
        }
        CHECK(memcmp(body, in + off, n) == 0);
        off += n;
    }
}

/* ------------------------------------------------------------------------ */
/* More receiving: reordering, the window bound, prejoin, repeats           */
/* ------------------------------------------------------------------------ */

/** Builds `count` consecutive blocks from distinct streams. */
static void build_blocks(tx_block_t *blk, unsigned count, uint64_t first_id, const rs_t *rs, uint32_t seed)
{
    for (unsigned b = 0; b < count; b++) {
        stream_t s;
        fill_stream(&s, (size_t)CH->k * CH->app_per_symbol, seed + b);
        build_block(&blk[b], &s, first_id + b, rs);
    }
}

/** Packets of three blocks arriving fully interleaved and reversed still deliver in block order. */
static void test_interleaved_blocks_deliver_in_order(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    static tx_block_t blk[3];
    build_blocks(blk, 3, 0, &rs, 60);

    rx_window_t window;
    rx_window_reset(&window, 0);
    uint64_t lost = 0;
    const uint8_t *out[K_MAX];
    unsigned delivered = 0;
    uint64_t expect_id = 0;
    /* index-major, block-reversed: 2.21, 1.21, 0.21, 2.20, ... so no block completes before the end */
    for (int i = (int)CH->m - 1; i >= 0; i--) {
        for (int b = 2; b >= 0; b--) {
            rx_window_insert(&window, CH, (uint64_t)b, (unsigned)i, blk[b].symbols[i], &lost);
            rx_drain_t d;
            while ((d = rx_window_next(&window, CH, &rs, out)) != RX_NOTHING) {
                CHECK(d == RX_DELIVERED || d == RX_RECOVERED);
                CHECK(memcmp(out[0], blk[expect_id].symbols[0], CH->payload_bytes) == 0);   /* in order */
                expect_id++;
                delivered++;
            }
        }
    }
    CHECK_EQ(delivered, 3);
    CHECK_EQ(lost, 0);
}

/** A block more than REORDER_WINDOW ahead pushes the awaited block out as lost and the window advances. */
static void test_window_bound_evicts_oldest(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    static tx_block_t blk[2];
    build_blocks(blk, 2, 1, &rs, 70);                     /* blocks 1 and 2 */

    rx_window_t window;
    rx_window_reset(&window, 0);                          /* joined at block 0, so nothing is prejoin */
    uint64_t lost = 0;
    /* Block 1: k-1 symbols, not recoverable. */
    for (unsigned i = 0; i < CH->k - 1; i++) {
        rx_window_insert(&window, CH, 1, i, blk[0].symbols[i], &lost);
    }
    /* A packet of block 10 is beyond the window from block 0: blocks 0 and 1 are pushed out.
     * Block 0 is the join block, so it is not counted; block 1 is a loss. */
    CHECK_EQ(rx_window_insert(&window, CH, 1 + REORDER_WINDOW + 1, 0, blk[1].symbols[0], &lost), RX_INSERTED);
    CHECK_EQ(lost, 1);
    CHECK_EQ((long long)window.next_block, 2);
    /* Block 1's last packet is now late, and its slot was wiped. */
    CHECK_EQ(rx_window_insert(&window, CH, 1, CH->k - 1, blk[0].symbols[CH->k - 1], &lost), RX_LATE);
    CHECK(!(window.slots[1 % WINDOW_BLOCKS].used && window.slots[1 % WINDOW_BLOCKS].block_id == 1));
    /* A packet of block 18 pushes out 2 .. 9, each a loss even though no packet of theirs arrived. */
    CHECK_EQ(rx_window_insert(&window, CH, 2 * REORDER_WINDOW + 2, 0, blk[1].symbols[0], &lost), RX_INSERTED);
    CHECK_EQ(lost, 1 + REORDER_WINDOW);
    CHECK_EQ((long long)window.next_block, REORDER_WINDOW + 2);
}

/**
 * A block far ahead never pushes out a block that is already complete
 * (assessment R1): block 1 is short of k, block 2 is complete behind it, and a
 * packet of block 1 + REORDER_WINDOW + 5 arrives.  Block 1 is a loss, but the
 * insert hands block 2 back for delivery (RX_DRAIN_FIRST) instead of
 * discarding it; the drain delivers it, gives up on 3 .. 5, and the insert
 * then succeeds.  The Python reference (_drain) behaves the same.
 */
static void test_window_bound_keeps_complete_block(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    static tx_block_t blk[2];
    build_blocks(blk, 2, 1, &rs, 75);                     /* blocks 1 and 2 */

    rx_window_t window;
    rx_window_reset(&window, 0);
    uint64_t lost = 0;
    const uint8_t *out[K_MAX];
    for (unsigned i = 0; i < CH->k - 1; i++) {            /* block 1: k-1 symbols, not recoverable */
        CHECK_EQ(rx_window_insert(&window, CH, 1, i, blk[0].symbols[i], &lost), RX_INSERTED);
    }
    for (unsigned i = 0; i < CH->m; i++) {                /* block 2: complete, waiting behind block 1 */
        CHECK_EQ(rx_window_insert(&window, CH, 2, i, blk[1].symbols[i], &lost), RX_INSERTED);
    }
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_NOTHING);   /* still waiting for block 1 */

    uint64_t far = 1 + REORDER_WINDOW + 5;
    CHECK_EQ(rx_window_insert(&window, CH, far, 0, blk[1].symbols[0], &lost), RX_DRAIN_FIRST);
    CHECK_EQ(lost, 1);                                    /* block 1 */
    CHECK_EQ((long long)window.next_block, 2);

    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_DELIVERED);  /* block 2, not discarded */
    CHECK(memcmp(out[0], blk[1].symbols[0], CH->payload_bytes) == 0);
    unsigned given_up = 0;
    rx_drain_t d;
    while ((d = rx_window_next(&window, CH, &rs, out)) != RX_NOTHING) {
        CHECK_EQ(d, RX_LOST);
        given_up++;
    }
    CHECK_EQ(given_up, far - REORDER_WINDOW - 3);         /* blocks 3 .. far - REORDER_WINDOW - 1 */
    CHECK_EQ(rx_window_insert(&window, CH, far, 0, blk[1].symbols[0], &lost), RX_INSERTED);
    CHECK_EQ(lost, 1);                                    /* nothing more pushed out by the insert */
}

/* Feeds every symbol of `block` as block `id` and drains after each, tallying the results. */
typedef struct { unsigned delivered, recovered, lost, prejoin; uint64_t first_delivered; } tally_t;

static void feed_full_block(rx_window_t *window, const rs_t *rs, const tx_block_t *block, uint64_t id,
                            uint64_t *lost, tally_t *tally)
{
    const uint8_t *out[K_MAX];
    for (unsigned i = 0; i < CH->m; i++) {
        rx_window_insert(window, CH, id, i, block->symbols[i], lost);
        rx_drain_t d;
        while ((d = rx_window_next(window, CH, rs, out)) != RX_NOTHING) {
            if (d == RX_DELIVERED || d == RX_RECOVERED) {
                if (tally->delivered + tally->recovered == 0) {
                    tally->first_delivered = window->next_block - 1;
                }
                if (d == RX_DELIVERED) tally->delivered++; else tally->recovered++;
            } else if (d == RX_LOST) {
                tally->lost++;
            } else if (d == RX_PREJOIN) {
                tally->prejoin++;
            }
        }
    }
}

/**
 * Joining a running stream: the window opens REORDER_WINDOW blocks before the
 * first block seen (as the Python's _RxSession does), so a few reordered
 * packets of earlier blocks can still be placed.  Those earlier blocks are
 * prejoin when they fail to complete, never losses; a complete one is delivered.
 */
static void test_prejoin_blocks_are_not_losses(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    static tx_block_t blk[12];
    build_blocks(blk, 12, 99, &rs, 80);                   /* blocks 99 .. 110 */

    rx_window_t window;
    rx_window_reset(&window, 100);                        /* joined at block 100 */
    CHECK_EQ((long long)window.next_block, 100 - REORDER_WINDOW);
    uint64_t lost = 0;
    tally_t  tally = {0};

    /* One straggler of block 99 arrives, then blocks 100 .. 110 in full. */
    CHECK_EQ(rx_window_insert(&window, CH, 99, 3, blk[0].symbols[3], &lost), RX_INSERTED);
    for (uint64_t id = 100; id <= 110; id++) {
        feed_full_block(&window, &rs, &blk[id - 99], id, &lost, &tally);
    }
    /* 92 .. 99 were skipped: pushed out by the window bound as later blocks arrived, or given up by
     * rx_window_next as prejoin.  Either way none is counted as a loss, and delivery starts at 100. */
    CHECK_EQ(tally.lost, 0);
    CHECK_EQ(lost, 0);
    CHECK_EQ((long long)tally.first_delivered, 100);
    CHECK_EQ(tally.delivered + tally.recovered, 11);

    /* A complete prejoin block is delivered, not skipped: join again at 100, feed 99 whole first. */
    rx_window_reset(&window, 100);
    memset(&tally, 0, sizeof tally);
    feed_full_block(&window, &rs, &blk[0], 99, &lost, &tally);
    for (uint64_t id = 100; id <= 110; id++) {
        feed_full_block(&window, &rs, &blk[id - 99], id, &lost, &tally);
    }
    CHECK_EQ((long long)tally.first_delivered, 99);
    CHECK_EQ(tally.delivered + tally.recovered, 12);
    CHECK_EQ(tally.lost, 0);
    CHECK_EQ(lost, 0);
}

/** A repeated symbol does not count toward k, so a replayed packet cannot complete a block early. */
static void test_repeats_do_not_count(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    static tx_block_t blk[1];
    build_blocks(blk, 1, 0, &rs, 90);
    rx_window_t window;
    rx_window_reset(&window, 0);
    uint64_t lost = 0;
    const uint8_t *out[K_MAX];
    for (unsigned i = 0; i < CH->k - 1; i++) {
        rx_window_insert(&window, CH, 0, i, blk[0].symbols[i], &lost);
    }
    for (unsigned rep = 0; rep < 5; rep++) {
        CHECK_EQ(rx_window_insert(&window, CH, 0, 0, blk[0].symbols[0], &lost), RX_REPEATED);
    }
    CHECK_EQ(window.slots[0].count, CH->k - 1);
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_NOTHING);
    CHECK_EQ(rx_window_insert(&window, CH, 0, CH->m - 1, blk[0].symbols[CH->m - 1], &lost), RX_INSERTED);
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_RECOVERED);
}

/**
 * Copies of one later packet do not time out the block being waited for: only new later packets
 * count toward LOSS_TIMEOUT_BLOCKS.  Block 0 is one symbol short; a symbol of block 1 arrives, and
 * then far more copies of it than the timeout.  Block 0 is still awaited, and completes when its
 * own late symbol comes.  New later packets, as many as the timeout, still give a short block up.
 */
static void test_repeats_do_not_time_out(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    static tx_block_t blk[1 + LOSS_TIMEOUT_BLOCKS];
    build_blocks(blk, 1 + LOSS_TIMEOUT_BLOCKS, 0, &rs, 95);
    const unsigned wait = (unsigned)LOSS_TIMEOUT_BLOCKS * CH->m;
    const uint8_t *out[K_MAX];
    uint64_t       lost = 0;

    rx_window_t window;
    rx_window_reset(&window, 0);
    for (unsigned i = 0; i < CH->k - 1; i++) {
        CHECK_EQ(rx_window_insert(&window, CH, 0, i, blk[0].symbols[i], &lost), RX_INSERTED);
    }
    CHECK_EQ(rx_window_insert(&window, CH, 1, 0, blk[1].symbols[0], &lost), RX_INSERTED);
    for (unsigned rep = 0; rep < 3 * wait; rep++) {
        CHECK_EQ(rx_window_insert(&window, CH, 1, 0, blk[1].symbols[0], &lost), RX_REPEATED);
        CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_NOTHING);       /* block 0 is still awaited */
    }
    CHECK_EQ(window.later_packets, 1);
    CHECK_EQ(rx_window_insert(&window, CH, 0, CH->k - 1, blk[0].symbols[CH->k - 1], &lost), RX_INSERTED);
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_DELIVERED);         /* its late symbol completes it */
    CHECK_EQ(lost, 0);

    /* The same start, then `wait` new packets of later blocks: block 0 is given up at the last of them. */
    rx_window_reset(&window, 0);
    for (unsigned i = 0; i < CH->k - 1; i++) {
        rx_window_insert(&window, CH, 0, i, blk[0].symbols[i], &lost);
    }
    for (unsigned n = 0; n < wait; n++) {
        CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_NOTHING);
        CHECK_EQ(rx_window_insert(&window, CH, 1 + n / CH->m, n % CH->m, blk[1 + n / CH->m].symbols[n % CH->m], &lost),
                 RX_INSERTED);
    }
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_LOST);
}

/** Delivering a block wipes its slot: no plaintext lingers in the window. */
static void test_delivered_slot_is_wiped(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    static tx_block_t blk[1];
    build_blocks(blk, 1, 0, &rs, 95);
    rx_window_t window;
    rx_window_reset(&window, 0);
    uint64_t lost = 0;
    const uint8_t *out[K_MAX];
    for (unsigned i = 0; i < CH->k; i++) {
        rx_window_insert(&window, CH, 0, i, blk[0].symbols[i], &lost);
    }
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_DELIVERED);
    rx_slot_t *slot = &window.slots[0];
    CHECK(!slot->used);
    CHECK_EQ(slot->count, 0);
    const uint8_t *p = (const uint8_t *)slot->symbols;
    bool clean = true;
    for (size_t i = 0; i < sizeof slot->symbols; i++) {
        clean = clean && p[i] == 0;
    }
    CHECK(clean);
}

/**
 * Closing the window before a restart (a rejoin or a new run): a complete
 * block waiting behind an incomplete one is delivered, the incomplete one is
 * given up as prejoin (not a loss), and the drain stops past the highest
 * block held.  A reset afterward starts cleanly.  Before rx_window_close the
 * reset alone threw the complete block away (PROTOCOL-edge.md 4.2 step 5).
 */
static void test_close_delivers_complete_blocks(void)
{
    rs_t rs;
    CHECK(rs_init(&rs, CH->k, CH->m));
    static tx_block_t blk[2];
    build_blocks(blk, 2, 1, &rs, 97);                     /* blocks 1 and 2 */

    rx_window_t window;
    rx_window_reset(&window, 0);
    uint64_t lost = 0;
    const uint8_t *out[K_MAX];
    /* Block 0 never arrives.  Fewer than LOSS_TIMEOUT_BLOCKS blocks' worth of packets follow it, so
     * nothing times out: only the close moves the window on. */
    for (unsigned i = 0; i < CH->k - 1; i++) {            /* block 1: k-1 symbols, not recoverable */
        CHECK_EQ(rx_window_insert(&window, CH, 1, i, blk[0].symbols[i], &lost), RX_INSERTED);
    }
    for (unsigned i = 1; i <= CH->k; i++) {               /* block 2: k symbols, source 0 missing: complete */
        CHECK_EQ(rx_window_insert(&window, CH, 2, i, blk[1].symbols[i], &lost), RX_INSERTED);
    }
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_NOTHING);   /* waiting for block 0 */

    rx_window_close(&window);
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_PREJOIN);    /* block 0: given up, not lost */
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_PREJOIN);    /* block 1 */
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_RECOVERED);  /* block 2, not thrown away */
    CHECK(memcmp(out[0], blk[1].symbols[0], CH->payload_bytes) == 0);
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_NOTHING);    /* nothing beyond block 2 */
    CHECK_EQ((long long)window.next_block, 3);
    CHECK_EQ(lost, 0);

    rx_window_reset(&window, 5000);                       /* the restart */
    CHECK_EQ((long long)window.next_block, 5000 - REORDER_WINDOW);
    CHECK_EQ((long long)window.high_block, 5000);
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_NOTHING);

    /* A window with everything delivered: closing it changes nothing to drain. */
    rx_window_reset(&window, 0);
    for (unsigned i = 0; i < CH->k; i++) {
        rx_window_insert(&window, CH, 0, i, blk[0].symbols[i], &lost);
    }
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_DELIVERED);
    rx_window_close(&window);
    CHECK_EQ(rx_window_next(&window, CH, &rs, out), RX_NOTHING);
    CHECK_EQ((long long)window.next_block, 1);
}

static const test_case_t tests[] = {
    TEST(test_build_and_repairs),
    TEST(test_build_empty_is_dummies),
    TEST(test_deliver_all_sources),
    TEST(test_recover_from_losses),
    TEST(test_loss_after_timeout),
    TEST(test_late_and_repeated),
    TEST(test_reset_redelivers_complete_block),
    TEST(test_reset_prejoin),
    TEST(test_backward_channel_round_trip),
    TEST(test_key_rows),
    TEST(test_partial_stream_build),
    TEST(test_interleaved_blocks_deliver_in_order),
    TEST(test_window_bound_evicts_oldest),
    TEST(test_window_bound_keeps_complete_block),
    TEST(test_prejoin_blocks_are_not_losses),
    TEST(test_repeats_do_not_count),
    TEST(test_repeats_do_not_time_out),
    TEST(test_delivered_slot_is_wiped),
    TEST(test_close_delivers_complete_blocks),
};

TEST_MAIN(tests)
