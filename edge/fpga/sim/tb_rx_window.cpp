// tb_rx_window.cpp -- rtl/rx/rx_window.sv against the rx_window functions of edge/src/block.c:
// streams with losses, reordering, repeats, late rows, jumps ahead and restarts, and the
// operations in random order.
//
// Every operation is run by the C and by the module.  After each one the testbench compares the
// result, the lost blocks counted, the window's fields, each slot's fields (read from inside the
// module), every row of every slot with the C's slots[].symbols, and the delivered memory with the
// C's delivered[].  The memories are modeled here with the timing of rtl/prim/ram.sv; the row to
// insert is given only in the cycle after its read, as wire_open.sv's opened_rd port gives it.
//
// The model fails a test if the module uses a slot, row or word that does not exist, writes a byte
// past a row's end, or reads and writes the slot memory in one cycle.
//
// The Makefile gives K, R and PAYLOAD_BYTES, the sizes the module was built with; the C functions
// get the channel of constants.h that has those sizes.

#include <cstring>
#include <vector>

#include "Vrx_window.h"
#include "Vrx_window___024root.h"
#include "tb_common.h"

extern "C" {
#include "block.h"
#include "bytes.h"
#include "constants.h"
#include "rs.h"
}

#if !defined(K) || !defined(R) || !defined(PAYLOAD_BYTES)
#error "the Makefile defines K, R and PAYLOAD_BYTES, the module's parameters"
#endif

enum {
    OP_RESET     = 0,   // the values of the module's `op`
    OP_CLOSE     = 1,
    OP_INSERT    = 2,
    OP_MARK_K0   = 3,
    OP_NEXT      = 4,
    OP_WIPE      = 5,
    M            = K + R,
    SYMBOL_WORDS = (PAYLOAD_BYTES + 3) / 4,
    SLACK        = 8,   // bytes past each row, filled with garbage and checked
    ROW_BYTES    = (PAYLOAD_BYTES + SLACK + 3) / 4 * 4,
    OP_LIMIT     = 20000000,   // cycles allowed for one operation
};

static Vrx_window            *top;
static tb::Clock<Vrx_window> *clock_;
static tb::Rng                noise(0x51D0);

static const channel_t *channel;   // the C's channel with this build's sizes
static rs_t             rs;
static rx_window_t      c_window;   // the C's window

// The memories: the rows of every slot, the delivered sources, and the row to insert.
static std::vector<uint8_t> slot_mem[WINDOW_BLOCKS][M], delivered_mem[K];
static std::vector<uint8_t> slot_slack[WINDOW_BLOCKS][M], delivered_slack[K];
static std::vector<uint8_t> symbol_mem(ROW_BYTES);
static uint32_t             slot_rd_data;
static uint64_t             lost_pulses;   // lost_block pulses in one operation

// One clock cycle of the module and the memories.
static void step()
{
    top->eval();
    bool     symbol_rd = top->symbol_rd_en;
    uint32_t symbol_word = top->symbol_rd_word;
    bool     rd = top->slot_rd_en, wr = top->slot_wr_en;
    uint32_t slot = top->slot_slot, row = top->slot_row, word = top->slot_word, strb = top->slot_wr_strb,
             data = top->slot_wr_data;
    bool     d_wr = top->delivered_wr_en;
    uint32_t d_row = top->delivered_wr_row, d_word = top->delivered_wr_word, d_strb = top->delivered_wr_strb,
             d_data = top->delivered_wr_data;

    lost_pulses += top->lost_block;
    uint32_t symbol_data = noise.u32();   // garbage unless this cycle reads the row
    if (symbol_rd) {
        TB_CHECK_MSG(symbol_word < SYMBOL_WORDS, "word %u of the row to insert read", symbol_word);
        if (symbol_word < SYMBOL_WORDS) {
            symbol_data = tb::load_word(&symbol_mem[4 * symbol_word]);
        }
    }
    TB_CHECK_MSG(!(rd && wr), "slot memory read and written in one cycle");
    if (rd || wr) {
        TB_CHECK_MSG(slot < WINDOW_BLOCKS && row < M && word < SYMBOL_WORDS, "slot %u row %u word %u used", slot,
                     row, word);
    }
    if (slot < WINDOW_BLOCKS && row < M && word < SYMBOL_WORDS) {
        if (rd) {
            slot_rd_data = tb::load_word(&slot_mem[slot][row][4 * word]);
        }
        for (unsigned n = 0; wr && n < 4; n++) {
            if (strb >> n & 1) {
                TB_CHECK_MSG(4 * word + n < PAYLOAD_BYTES, "byte %u of a row written", 4 * word + n);
                slot_mem[slot][row][4 * word + n] = (uint8_t)(data >> (8 * n));
            }
        }
    }
    if (d_wr) {
        TB_CHECK_MSG(d_row < K && d_word < SYMBOL_WORDS, "delivered row %u word %u written", d_row, d_word);
        for (unsigned n = 0; d_row < K && d_word < SYMBOL_WORDS && n < 4; n++) {
            if (d_strb >> n & 1) {
                TB_CHECK_MSG(4 * d_word + n < PAYLOAD_BYTES, "byte %u of a delivered row written", 4 * d_word + n);
                delivered_mem[d_row][4 * d_word + n] = (uint8_t)(d_data >> (8 * n));
            }
        }
    }
    clock_->tick();
    top->symbol_rd_data = symbol_data;
    top->slot_rd_data   = slot_rd_data;
    top->eval();
}

// Runs one operation of the module; returns its result.  While it is busy the inputs are given
// noise and start is pulsed at times: the module must ignore both.
static uint64_t op_cycles;   // the cycles the last operation was busy

static unsigned rtl_op(unsigned op, uint64_t block_id, unsigned index)
{
    lost_pulses = 0;
    TB_CHECK(!top->busy);
    top->op       = op;
    top->block_id = block_id;
    top->index    = index;
    top->start    = 1;
    step();
    TB_CHECK(top->busy);
    uint64_t cycles = 1;
    while (!top->done && cycles < OP_LIMIT) {
        top->op       = noise.below(8);
        top->block_id = noise.u64();
        top->index    = noise.below(M);
        top->start    = noise.below(4) == 0;
        TB_CHECK(top->busy);
        step();
        cycles++;
    }
    TB_CHECK_MSG(top->done, "no done after %llu cycles", (unsigned long long)cycles);
    TB_CHECK(top->busy);   // done is the last cycle of busy
    top->start      = 0;
    unsigned result = top->result;
    step();
    TB_CHECK(!top->busy && !top->done);
    TB_CHECK_EQ(top->result, result);   // held until the next start
    op_cycles = cycles;
    return result;
}

// A field of the module's packed array of per-slot registers: `width` bits from bit `lsb`.
template <std::size_t W>
static uint64_t field(const VlWide<W> &wide, unsigned lsb, unsigned width)
{
    uint64_t value = 0;
    for (unsigned n = 0; n < width; n++) {
        value |= (uint64_t)(wide[(lsb + n) / 32] >> ((lsb + n) % 32) & 1) << n;
    }
    return value;
}

static uint64_t field(uint64_t packed, unsigned lsb, unsigned width)
{
    return packed >> lsb & (width == 64 ? ~0ull : (1ull << width) - 1);
}

// The module against the C's window: the fields, each slot's fields, every row, and the bytes past
// each row, which no operation may change.
static void compare()
{
    const Vrx_window___024root *r = top->rootp;
    TB_CHECK_EQ(top->first_block, c_window.first_block);
    TB_CHECK_EQ(top->next_block, c_window.next_block);
    TB_CHECK_EQ(top->high_block, c_window.high_block);
    TB_CHECK_EQ(top->later_packets, c_window.later_packets);
    TB_CHECK_EQ(top->delivered_k0_rows, c_window.delivered_k0_rows);
    const unsigned count_bits = 6;   // $clog2(RS_M_MAX + 1)
    for (unsigned s = 0; s < WINDOW_BLOCKS; s++) {
        const rx_slot_t &slot = c_window.slots[s];
        TB_CHECK_EQ(field(r->rx_window__DOT__slot_used, s, 1), slot.used);
        TB_CHECK_EQ(field(r->rx_window__DOT__slot_block_id, 64 * s, 64), slot.block_id);
        TB_CHECK_EQ(field(r->rx_window__DOT__slot_present, 32 * s, 32), slot.present);
        TB_CHECK_EQ(field(r->rx_window__DOT__slot_k0_rows, 32 * s, 32), slot.k0_rows);
        TB_CHECK_EQ(field(r->rx_window__DOT__slot_count, count_bits * s, count_bits), slot.count);
        for (unsigned i = 0; i < M; i++) {
            TB_CHECK_BYTES(slot_mem[s][i].data(), slot.symbols[i], PAYLOAD_BYTES);
            TB_CHECK_BYTES(&slot_mem[s][i][PAYLOAD_BYTES], slot_slack[s][i].data(), SLACK);
        }
    }
    for (unsigned j = 0; j < K; j++) {
        TB_CHECK_BYTES(delivered_mem[j].data(), c_window.delivered[j], PAYLOAD_BYTES);
        TB_CHECK_BYTES(&delivered_mem[j][PAYLOAD_BYTES], delivered_slack[j].data(), SLACK);
    }
}

// The operations, each run by the C and by the module, then compared.
static void reset(uint64_t first_block)
{
    rx_window_reset(&c_window, first_block);
    rtl_op(OP_RESET, first_block, 0);
    compare();
}

static void close_window()
{
    rx_window_close(&c_window);
    rtl_op(OP_CLOSE, 0, 0);
    compare();
}

static unsigned insert(uint64_t block_id, unsigned index, const uint8_t *symbol, uint64_t *lost_blocks)
{
    noise.fill(symbol_mem.data(), ROW_BYTES);
    std::memcpy(symbol_mem.data(), symbol, PAYLOAD_BYTES);
    uint64_t lost   = 0;
    unsigned want   = rx_window_insert(&c_window, channel, block_id, index, symbol, &lost);
    unsigned result = rtl_op(OP_INSERT, block_id, index);
    TB_CHECK_EQ(result, want);
    TB_CHECK_EQ(lost_pulses, lost);
    compare();
    *lost_blocks += lost;
    return want;
}

static void mark_k0(uint64_t block_id, unsigned index)
{
    rx_window_mark_k0(&c_window, block_id, index);
    rtl_op(OP_MARK_K0, block_id, index);
    compare();
}

static unsigned next()
{
    const uint8_t *out[K_MAX];
    unsigned       want   = rx_window_next(&c_window, channel, &rs, out);
    unsigned       result = rtl_op(OP_NEXT, 0, 0);
    TB_CHECK_EQ(result, want);
    TB_CHECK_EQ(lost_pulses, 0);
    compare();
    return want;
}

static void wipe_delivered()
{
    secure_zero(c_window.delivered, sizeof c_window.delivered);   // as receiver.c does
    rtl_op(OP_WIPE, 0, 0);
    compare();
}

// ---------------------------------------------------------------------------------------------
// A sender: block `block_id` has K sources of random bytes, fixed by the block's number, and the
// R repairs of rs_encode.

typedef uint8_t block_rows_t[M][PAYLOAD_BYTES];

static void make_block(uint64_t block_id, block_rows_t rows)
{
    tb::Rng        rng(0xB10C0000 + block_id);
    const uint8_t *src[RS_K_MAX];
    uint8_t       *rep[RS_R_MAX];
    for (unsigned j = 0; j < K; j++) {
        rng.fill(rows[j], PAYLOAD_BYTES);
        src[j] = rows[j];
    }
    for (unsigned i = 0; i < R; i++) {
        rep[i] = rows[K + i];
    }
    rs_encode(&rs, src, rep, PAYLOAD_BYTES);
}

// What a stream of packets came to.
struct Tally {
    uint64_t delivered, recovered, lost, prejoin, late, repeated, drain_first, lost_blocks;
};

// Takes blocks out until there is nothing ready, as the receiver does.  A block that comes out
// must hold the sender's sources.
static void drain(Tally &tally)
{
    static block_rows_t rows;
    for (;;) {
        uint64_t block  = c_window.next_block;
        unsigned result = next();
        if (result == RX_NOTHING) {
            return;
        }
        if (result == RX_DELIVERED || result == RX_RECOVERED) {
            make_block(block, rows);
            for (unsigned j = 0; j < K; j++) {
                TB_CHECK_BYTES(delivered_mem[j].data(), rows[j], PAYLOAD_BYTES);
            }
            (result == RX_DELIVERED ? tally.delivered : tally.recovered)++;
            if (noise.below(2)) {
                wipe_delivered();
            }
        } else {
            (result == RX_LOST ? tally.lost : tally.prejoin)++;
        }
    }
}

// One packet arrives: insert its row, draining first if the window asks, then drain.
static void receive(uint64_t block_id, unsigned index, Tally &tally)
{
    static block_rows_t rows;
    make_block(block_id, rows);
    unsigned result = insert(block_id, index, rows[index], &tally.lost_blocks);
    if (result == RX_DRAIN_FIRST) {
        tally.drain_first++;
        drain(tally);
        result = insert(block_id, index, rows[index], &tally.lost_blocks);
        TB_CHECK(result != RX_DRAIN_FIRST);
    }
    tally.late += result == RX_LATE;
    tally.repeated += result == RX_REPEATED;
    drain(tally);
}

// ---------------------------------------------------------------------------------------------

// Every packet of a run, in order: each block is delivered whole as its K-th row arrives.
static void test_in_order()
{
    Tally tally = {};
    reset(0);
    for (uint64_t block = 0; block < 4; block++) {
        for (unsigned index = 0; index < M; index++) {
            receive(block, index, tally);
        }
    }
    TB_CHECK_EQ(tally.delivered, 4);
    TB_CHECK_EQ(tally.late, 4 * R);   // the repairs arrive after their block went out
    TB_CHECK_EQ(tally.recovered + tally.lost + tally.prejoin + tally.repeated + tally.lost_blocks, 0);
}

// Each block loses some rows: up to R of them and it is rebuilt, more and it is lost.
static void test_losses()
{
    tb::Rng rng(1);
    Tally   tally = {};
    reset(0);
    for (uint64_t block = 0; block < 14; block++) {
        unsigned drop  = block % 7 == 6 ? R + 1 + rng.below(K) : rng.below(R + 1);
        uint32_t absent = 0;
        while (drop > 0) {
            unsigned index = rng.below(M);
            if (!(absent >> index & 1)) {
                absent |= 1u << index;
                drop--;
            }
        }
        for (unsigned index = 0; index < M; index++) {
            if (!(absent >> index & 1)) {
                receive(block, index, tally);
            }
        }
    }
    TB_CHECK(tally.recovered > 0 && tally.lost > 0);
    TB_CHECK_EQ(tally.delivered + tally.recovered + tally.lost + tally.prejoin, c_window.next_block);
}

// Packets out of order across a few blocks, with repeats and some losses.
static void test_reordering()
{
    tb::Rng rng(2);
    Tally   tally = {};
    reset(0);
    struct Packet {
        uint64_t block;
        unsigned index;
    };
    std::vector<Packet> packets;
    for (uint64_t block = 0; block < 16; block++) {
        for (unsigned index = 0; index < M; index++) {
            if (rng.below(8) != 0) {   // one in eight is lost
                packets.push_back({block, index});
            }
            if (rng.below(10) == 0) {   // one in ten is sent twice
                packets.push_back({block, index});
            }
        }
    }
    // Each packet moves up to three blocks' worth of places from where it was sent.
    for (size_t n = 0; n + 1 < packets.size(); n++) {
        size_t span  = 3 * M < packets.size() - n ? 3 * M : packets.size() - n;
        size_t other = n + rng.below((uint32_t)span);
        std::swap(packets[n], packets[other]);
    }
    for (const Packet &packet : packets) {
        receive(packet.block, packet.index, tally);
        if (rng.below(6) == 0) {
            mark_k0(packet.block, packet.index);
        }
    }
    // Some blocks came through; how many depends on how far the packets were moved.
    TB_CHECK(tally.delivered + tally.recovered > 0);
    TB_CHECK(tally.repeated > 0 && tally.late > 0);
}

// The stream jumps ahead, past the window: the blocks waited for are pushed out as lost, except a
// complete one, which must be delivered first.
static void test_jumps_ahead()
{
    tb::Rng rng(3);
    Tally   tally = {};
    reset(0);
    uint64_t block = 0;
    for (unsigned n = 0; n < 12; n++) {
        // A block short of K rows, then a complete block behind it, which cannot go out yet.
        for (unsigned index = 0; index + 1 < K; index++) {
            receive(block, index, tally);
        }
        const uint64_t complete = block + 1 + rng.below(3);
        for (unsigned index = 0; index < K; index++) {
            receive(complete, index, tally);
        }
        block += REORDER_WINDOW + 2 + rng.below(REORDER_WINDOW);
        receive(block, rng.below(M), tally);
    }
    TB_CHECK(tally.drain_first > 0);
    TB_CHECK(tally.lost_blocks > 0);
    TB_CHECK(tally.delivered > 0);
}

// A run joined in mid-stream: blocks before the join block, and the join block itself, are given
// up as prejoin, not lost.  Then a restart: close delivers what is complete, and reset starts anew.
static void test_join_and_restart()
{
    tb::Rng rng(4);
    Tally   tally = {};
    reset(1000);
    for (unsigned index = K / 2; index < M; index++) {   // the join block's last rows
        receive(1000, index, tally);
    }
    for (uint64_t block = 1001; block < 1006; block++) {
        for (unsigned index = 0; index < M; index++) {
            receive(block, index, tally);
        }
    }
    // The blocks before the join block are still waited for: nothing is a loss.
    TB_CHECK_EQ(tally.lost, 0);

    // Three blocks in flight: one complete behind an incomplete one, one incomplete.
    static block_rows_t rows;
    make_block(1006, rows);
    for (unsigned index = 0; index + 2 < K; index++) {
        insert(1006, index, rows[index], &tally.lost_blocks);
    }
    make_block(1007, rows);
    for (unsigned index = R; index < M; index++) {
        insert(1007, index, rows[index], &tally.lost_blocks);
    }
    make_block(1008, rows);
    insert(1008, 0, rows[0], &tally.lost_blocks);
    Tally before = tally;
    close_window();
    drain(tally);
    // Block 1007 comes out, with any complete block still waiting before it; 1006 and 1008 are
    // given up, and not as losses.
    TB_CHECK(tally.delivered + tally.recovered > before.delivered + before.recovered);
    TB_CHECK(tally.prejoin >= before.prejoin + 2);
    TB_CHECK_EQ(tally.lost, 0);
    TB_CHECK_EQ(next(), RX_NOTHING);

    reset(5 + rng.below(3));
    for (unsigned index = 0; index < M; index++) {
        receive(c_window.first_block, index, tally);
    }
}

// The operations in any order, on blocks around the window: the module does what the C does.
static void test_random_operations()
{
    tb::Rng             rng(5);
    static block_rows_t rows;
    uint64_t            lost = 0;
    reset(rng.below(40));
    for (unsigned n = 0; n < 1500; n++) {
        // A block from a little behind the window to well ahead of it.
        uint64_t low   = c_window.next_block > 3 ? c_window.next_block - 3 : 0;
        uint64_t block = low + rng.below(rng.below(8) == 0 ? 60 : REORDER_WINDOW + 5);
        switch (rng.below(16)) {
        case 0:
            if (rng.below(4) == 0) {
                reset(rng.below(8) == 0 ? rng.u64() >> rng.below(64) : block);
            }
            break;
        case 1:
            if (rng.below(4) == 0) {
                close_window();
            }
            break;
        case 2:
        case 3:
            mark_k0(block, rng.below(1u << 6));   // any index the port carries
            break;
        case 4:
        case 5:
        case 6:
        case 7:
            next();
            break;
        case 8:
            wipe_delivered();
            break;
        default:
            make_block(block, rows);
            unsigned index = rng.below(M);
            insert(block, index, rows[index], &lost);
            break;
        }
    }
}

// Block numbers near the top of the range: the slot number and the comparisons use all 64 bits.
static void test_large_block_numbers()
{
    Tally          tally = {};
    const uint64_t base  = 0xFFFFFFFFFFFFFF00ull;
    reset(base);
    for (uint64_t block = base; block < base + 12; block++) {
        for (unsigned index = 0; index < M; index++) {
            if (index != 1) {
                receive(block, index, tally);
            }
        }
    }
    close_window();   // what still waits behind the blocks before the join block comes out
    drain(tally);
    TB_CHECK_EQ(tally.recovered, 12);
    TB_CHECK_EQ(tally.delivered + tally.lost + tally.lost_blocks, 0);
}

// An operation that does not exist does nothing; a hardware reset leaves an empty window at 0.
static void test_no_such_operation_and_reset()
{
    rtl_op(7, 5, 1);
    compare();
    rtl_op(6, 5, 1);
    compare();

    top->op    = OP_NEXT;
    top->start = 1;
    step();
    top->start = 0;
    step();
    top->rst = 1;
    step();
    top->rst = 0;
    step();
    TB_CHECK(!top->busy && !top->done);
    TB_CHECK_EQ(top->next_block, 0);
    TB_CHECK_EQ(top->first_block, 0);
    TB_CHECK_EQ(top->high_block, 0);
    TB_CHECK_EQ(top->rootp->rx_window__DOT__slot_used, 0);
    Tally tally = {};
    reset(0);   // as the caller must
    for (unsigned index = 0; index < M; index++) {
        receive(0, index, tally);
    }
    TB_CHECK_EQ(tally.delivered, 1);
}

// The time of each kind of operation, for the plan's estimates.
static void test_cycles()
{
    Tally               tally = {};
    static block_rows_t rows;
    reset(0);
    tb::report_cycles("rx_window, reset", op_cycles);
    make_block(0, rows);
    uint64_t lost = 0;
    insert(0, 0, rows[0], &lost);
    tb::report_cycles("rx_window, insert a row", op_cycles);
    insert(0, 0, rows[0], &lost);
    tb::report_cycles("rx_window, insert a repeated row", op_cycles);
    next();
    tb::report_cycles("rx_window, next with nothing ready", op_cycles);
    for (unsigned index = 1; index < K; index++) {
        insert(0, index, rows[index], &lost);
    }
    TB_CHECK_EQ(next(), RX_DELIVERED);
    tb::report_cycles("rx_window, next delivers a whole block", op_cycles);
    make_block(1, rows);
    for (unsigned index = R; index < M; index++) {
        insert(1, index, rows[index], &lost);
    }
    TB_CHECK_EQ(next(), RX_RECOVERED);
    tb::report_cycles("rx_window, next rebuilds R sources", op_cycles);
    wipe_delivered();
    tb::report_cycles("rx_window, wipe the delivered sources", op_cycles);
    (void)tally;
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vrx_window{tb::context.get()};
    clock_ = new tb::Clock<Vrx_window>(*top);
    std::printf("    rx_window built with K = %d, R = %d, PAYLOAD_BYTES = %d\n", K, R, PAYLOAD_BYTES);

    channel = CHANNEL_FORWARD.payload_bytes == PAYLOAD_BYTES ? &CHANNEL_FORWARD : &CHANNEL_BACKWARD;
    if (channel->payload_bytes != PAYLOAD_BYTES || channel->k != K || channel->r != R || !rs_init(&rs, K, K + R)) {
        std::printf("no channel of constants.h has K = %d, R = %d, PAYLOAD_BYTES = %d\n", K, R, PAYLOAD_BYTES);
        return EXIT_FAILURE;
    }
    // The memories start as garbage; the bytes past each row must stay as they are.
    for (unsigned s = 0; s < WINDOW_BLOCKS; s++) {
        for (unsigned i = 0; i < M; i++) {
            slot_mem[s][i].resize(ROW_BYTES);
            noise.fill(slot_mem[s][i].data(), ROW_BYTES);
            slot_slack[s][i].assign(slot_mem[s][i].begin() + PAYLOAD_BYTES, slot_mem[s][i].begin() + PAYLOAD_BYTES + SLACK);
        }
    }
    for (unsigned j = 0; j < K; j++) {
        delivered_mem[j].resize(ROW_BYTES);
        noise.fill(delivered_mem[j].data(), ROW_BYTES);
        delivered_slack[j].assign(delivered_mem[j].begin() + PAYLOAD_BYTES,
                                  delivered_mem[j].begin() + PAYLOAD_BYTES + SLACK);
    }
    top->start = 0;
    clock_->reset();

    tb::run("test_in_order", test_in_order);
    tb::run("test_losses", test_losses);
    tb::run("test_reordering", test_reordering);
    tb::run("test_jumps_ahead", test_jumps_ahead);
    tb::run("test_join_and_restart", test_join_and_restart);
    tb::run("test_random_operations", test_random_operations);
    tb::run("test_large_block_numbers", test_large_block_numbers);
    tb::run("test_no_such_operation_and_reset", test_no_such_operation_and_reset);
    tb::run("test_cycles", test_cycles);

    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
