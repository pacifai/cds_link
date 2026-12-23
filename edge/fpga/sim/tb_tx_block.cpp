// tb_tx_block.cpp -- rtl/tx/tx_block.sv against tx_block_begin, tx_block_set_source and
// tx_block_add_source in edge/src/block.c: the test_block cases that concern the sender, and
// random sequences of the three operations.
//
// The C keeps a block's rows in one array, symbols[].  The module keeps the K sources in one
// memory and the R repairs in another, both modeled here with the timing of rtl/prim/ram.sv; the
// body of a source is in a third.  After every operation the testbench compares the two memories
// with the C's array, row for row, and the module's three fields with the C's.  The C's array and
// the memories start with the same random bytes, so that an operation may come in any order.
//
// The model fails a test if the module uses a row at or past K or a repair at or past R, touches
// a word or writes a byte past the symbol, or reads and writes one memory in one cycle.
//
// The Makefile gives K, R and PAYLOAD_BYTES, the sizes the module was built with; the C functions
// get the channel of constants.h that has those sizes, or else a copy of the forward channel with
// the sizes changed (the build whose symbol is not a whole number of words).

#include <cstring>
#include <vector>

#include "Vtx_block.h"
#include "tb_common.h"

extern "C" {
#include "block.h"
#include "constants.h"
#include "rs.h"
#include "wire.h"
}

#if !defined(K) || !defined(R) || !defined(PAYLOAD_BYTES)
#error "the Makefile defines K, R and PAYLOAD_BYTES, the module's parameters"
#endif

enum {
    OP_BEGIN      = 0,   // the values of the module's `op`
    OP_SET_SOURCE = 1,
    OP_ADD_SOURCE = 2,
    CAPACITY      = PAYLOAD_BYTES - SYMBOL_HEADER_BYTES,   // the most data a symbol holds
    SYMBOL_WORDS  = (PAYLOAD_BYTES + 3) / 4,
    SLACK         = 16,   // bytes past each row, filled with garbage and checked
    ROW_BYTES     = (PAYLOAD_BYTES + SLACK + 3) / 4 * 4,
    OP_LIMIT      = 1000000,   // cycles allowed for one operation
};

static Vtx_block            *top;
static tb::Clock<Vtx_block> *clock_;
static tb::Rng               noise(0xB10C);

static const channel_t *channel;   // the C's channel with this build's sizes
static rs_t             rs;
static tx_block_t       c_block;   // the C's block

// The memories: the body, the K source rows and the R repair rows, and their copies before an
// operation.
static std::vector<uint8_t> body_mem(ROW_BYTES);
static std::vector<uint8_t> src_mem[K], rep_mem[R];
static uint32_t             body_rd_data, src_rd_data, rep_rd_data;
static uint64_t             accesses;   // reads and writes of the three memories in one operation

// One clock cycle of the module and the three memories.
static void step()
{
    top->eval();
    bool     body_rd = top->body_rd_en;
    uint32_t body_word = top->body_rd_word;
    bool     src_rd = top->src_rd_en, src_wr = top->src_wr_en;
    uint32_t src_row = top->src_row, src_word = top->src_word, src_strb = top->src_wr_strb, src_data = top->src_wr_data;
    bool     rep_rd = top->rep_rd_en, rep_wr = top->rep_wr_en;
    uint32_t rep_index = top->rep_index, rep_word = top->rep_word, rep_strb = top->rep_wr_strb,
             rep_data = top->rep_wr_data;

    accesses += body_rd + src_rd + src_wr + rep_rd + rep_wr;
    if (body_rd) {
        TB_CHECK_MSG(body_word < SYMBOL_WORDS, "body word %u read", body_word);
        if (body_word < SYMBOL_WORDS) {
            body_rd_data = tb::load_word(&body_mem[4 * body_word]);
        }
    }
    TB_CHECK_MSG(!(src_rd && src_wr), "sources read and written in one cycle");
    if (src_rd || src_wr) {
        TB_CHECK_MSG(src_row < K, "source row %u used, K = %d", src_row, K);
        TB_CHECK_MSG(src_word < SYMBOL_WORDS, "source word %u used", src_word);
    }
    if (src_row < K && src_word < SYMBOL_WORDS) {
        if (src_rd) {
            src_rd_data = tb::load_word(&src_mem[src_row][4 * src_word]);
        }
        for (unsigned n = 0; src_wr && n < 4; n++) {
            if (src_strb >> n & 1) {
                TB_CHECK_MSG(4 * src_word + n < PAYLOAD_BYTES, "source byte %u written", 4 * src_word + n);
                src_mem[src_row][4 * src_word + n] = (uint8_t)(src_data >> (8 * n));
            }
        }
    }
    TB_CHECK_MSG(!(rep_rd && rep_wr), "repairs read and written in one cycle");
    if (rep_rd || rep_wr) {
        TB_CHECK_MSG(rep_index < R, "repair %u used, R = %d", rep_index, R);
        TB_CHECK_MSG(rep_word < SYMBOL_WORDS, "repair word %u used", rep_word);
    }
    if (rep_index < R && rep_word < SYMBOL_WORDS) {
        if (rep_rd) {
            rep_rd_data = tb::load_word(&rep_mem[rep_index][4 * rep_word]);
        }
        for (unsigned n = 0; rep_wr && n < 4; n++) {
            if (rep_strb >> n & 1) {
                TB_CHECK_MSG(4 * rep_word + n < PAYLOAD_BYTES, "repair byte %u written", 4 * rep_word + n);
                rep_mem[rep_index][4 * rep_word + n] = (uint8_t)(rep_data >> (8 * n));
            }
        }
    }
    clock_->tick();
    top->body_rd_data = body_rd_data;
    top->src_rd_data  = src_rd_data;
    top->rep_rd_data  = rep_rd_data;
    top->eval();
}

// Runs one operation of the module; returns the cycles it was busy.  While it is busy the inputs
// are given noise and start is pulsed at times: the module must ignore both.
static uint64_t rtl_op(unsigned op, uint64_t block_id, unsigned row, uint8_t type, unsigned length)
{
    accesses = 0;
    TB_CHECK(!top->busy);
    top->op          = op;
    top->block_id_in = block_id;
    top->row         = row;
    top->symbol_type = type;
    top->length      = length;
    top->start       = 1;
    step();
    TB_CHECK(top->busy);
    uint64_t cycles = 1;
    while (!top->done && cycles < OP_LIMIT) {
        top->op          = noise.below(4);
        top->block_id_in = noise.u64();
        top->row         = noise.below(K);
        top->symbol_type = noise.byte();
        top->length      = noise.below(CAPACITY + 1);
        top->start       = noise.below(4) == 0;
        TB_CHECK(top->busy);
        step();
        cycles++;
    }
    TB_CHECK_MSG(top->done, "no done after %llu cycles", (unsigned long long)cycles);
    TB_CHECK(top->busy);   // done is the last cycle of busy
    top->start = 0;
    step();
    TB_CHECK(!top->busy && !top->done);
    return cycles;
}

// The module's fields and memories against the C's block: every row, and the bytes past each row,
// which no operation may change.
static std::vector<uint8_t> src_slack[K], rep_slack[R];

static void compare()
{
    TB_CHECK_EQ(top->block_id, c_block.block_id);
    TB_CHECK_EQ(top->sources_added, c_block.sources_added);
    TB_CHECK_EQ(top->key_rows, c_block.key_rows);
    for (unsigned j = 0; j < K; j++) {
        TB_CHECK_BYTES(src_mem[j].data(), c_block.symbols[j], PAYLOAD_BYTES);
        TB_CHECK_BYTES(&src_mem[j][PAYLOAD_BYTES], src_slack[j].data(), SLACK);
    }
    for (unsigned i = 0; i < R; i++) {
        TB_CHECK_BYTES(rep_mem[i].data(), c_block.symbols[K + i], PAYLOAD_BYTES);
        TB_CHECK_BYTES(&rep_mem[i][PAYLOAD_BYTES], rep_slack[i].data(), SLACK);
    }
}

// Gives the C's array and the module's memories the same random bytes.
static void randomize_rows(tb::Rng &rng)
{
    for (unsigned j = 0; j < K; j++) {
        rng.fill(src_mem[j].data(), ROW_BYTES);
        std::memcpy(c_block.symbols[j], src_mem[j].data(), PAYLOAD_BYTES);
        src_slack[j].assign(src_mem[j].begin() + PAYLOAD_BYTES, src_mem[j].begin() + PAYLOAD_BYTES + SLACK);
    }
    for (unsigned i = 0; i < R; i++) {
        rng.fill(rep_mem[i].data(), ROW_BYTES);
        std::memcpy(c_block.symbols[K + i], rep_mem[i].data(), PAYLOAD_BYTES);
        rep_slack[i].assign(rep_mem[i].begin() + PAYLOAD_BYTES, rep_mem[i].begin() + PAYLOAD_BYTES + SLACK);
    }
}

// The three operations, each run by the C and by the module, then compared.
static uint64_t begin(uint64_t block_id)
{
    tx_block_begin(&c_block, channel, block_id);
    uint64_t cycles = rtl_op(OP_BEGIN, block_id, 0, 0, 0);
    compare();
    return cycles;
}

static uint64_t set_source(unsigned row, uint8_t type, const uint8_t *body, unsigned length)
{
    noise.fill(body_mem.data(), ROW_BYTES);
    if (length > 0) {
        std::memcpy(body_mem.data(), body, length);
    }
    tx_block_set_source(&c_block, channel, row, type, body, length);
    uint64_t cycles = rtl_op(OP_SET_SOURCE, 0, row, type, length);
    compare();
    return cycles;
}

static uint64_t add_source()
{
    tx_block_add_source(&c_block, channel, &rs);
    uint64_t cycles = rtl_op(OP_ADD_SOURCE, 0, 0, 0, 0);
    compare();
    return cycles;
}

// ---------------------------------------------------------------------------------------------

// The case of test_block.c's test_key_rows: set_source marks key rows, ignores a row past the
// sources, and begin clears the marks and the repairs.
static void test_key_rows()
{
    tb::Rng rng(1);
    uint8_t body[16] = {0};
    randomize_rows(rng);
    begin(3);
    TB_CHECK_EQ(top->key_rows, 0);
    set_source(0, T_APP, body, sizeof body);
    set_source(2, T_KEY, body, sizeof body);
    set_source(K - 1, T_KEY, body, sizeof body);
    set_source(K, T_KEY, body, sizeof body);   // not a source row: ignored
    TB_CHECK_EQ(accesses, 0);
    TB_CHECK_EQ(top->key_rows, (1u << 2) | (1u << (K - 1)));
    for (unsigned i = 0; i < R; i++) {   // the repairs were zeroed by begin
        for (unsigned x = 0; x < PAYLOAD_BYTES; x++) {
            if (rep_mem[i][x] != 0) {
                TB_CHECK_MSG(false, "repair row %u byte %u is 0x%02x after begin", i, x, rep_mem[i][x]);
                break;
            }
        }
    }
    begin(4);
    TB_CHECK_EQ(top->block_id, 4);
    TB_CHECK_EQ(top->key_rows, 0);
    TB_CHECK_EQ(top->sources_added, 0);
}

// The case of test_block.c's test_build_and_repairs: K full sources, then K adds; the repairs
// equal rs_encode of the sources.  A further add does nothing.
static void test_build_and_repairs()
{
    tb::Rng        rng(2);
    static uint8_t body[CAPACITY];
    randomize_rows(rng);
    begin(5);
    for (unsigned j = 0; j < K; j++) {
        rng.fill(body, sizeof body);
        set_source(j, T_APP, body, channel->app_per_symbol);
    }
    for (unsigned j = 0; j < K; j++) {
        add_source();
        TB_CHECK_EQ(top->sources_added, j + 1);
    }

    const uint8_t *src[RS_K_MAX];
    static uint8_t expected[RS_R_MAX][PAYLOAD_BYTES_MAX];
    uint8_t       *rep[RS_R_MAX];
    for (unsigned j = 0; j < K; j++) {
        src[j] = src_mem[j].data();
    }
    for (unsigned i = 0; i < R; i++) {
        rep[i] = expected[i];
    }
    rs_encode(&rs, src, rep, PAYLOAD_BYTES);
    for (unsigned i = 0; i < R; i++) {
        TB_CHECK_BYTES(rep_mem[i].data(), expected[i], PAYLOAD_BYTES);
    }

    add_source();   // every source is already in the repairs
    TB_CHECK_EQ(accesses, 0);
    TB_CHECK_EQ(top->sources_added, K);
}

// Blocks as the sender builds them: begin, the K sources (key rows, data and decoys, of any
// length), then an add at each of K ticks.
static void test_sender_blocks()
{
    tb::Rng        rng(3);
    static uint8_t body[CAPACITY];
    randomize_rows(rng);
    for (unsigned n = 0; n < 6; n++) {
        begin(rng.u64());
        for (unsigned j = 0; j < K; j++) {
            const uint8_t types[] = {T_APP, T_KEY, T_DUMMY};
            uint8_t       type    = types[rng.below(3)];
            unsigned      length  = type == T_DUMMY ? 0 : rng.below(CAPACITY + 1);
            rng.fill(body, length);
            set_source(j, type, body, length);
        }
        for (unsigned j = 0; j < K; j++) {
            add_source();
        }
    }
}

// The three operations in any order, with any row and type: the module does what the C does.
static void test_random_operations()
{
    tb::Rng        rng(4);
    static uint8_t body[CAPACITY];
    randomize_rows(rng);
    begin(0);
    for (unsigned n = 0; n < 300; n++) {
        switch (rng.below(8)) {
        case 0:
            begin(rng.u64());
            break;
        case 1:
        case 2:
        case 3: {
            unsigned length = rng.below(4) == 0 ? 0 : rng.below(CAPACITY + 1);
            rng.fill(body, length);
            // Rows up to the widest the port carries, so that some are past the sources.
            unsigned row = rng.below(4) == 0 ? K + rng.below(RS_K_MAX + 1 - K) : rng.below(K);
            set_source(row, rng.below(3) == 0 ? (uint8_t)T_KEY : rng.byte(), body, length);
            break;
        }
        default:
            add_source();
            break;
        }
    }
}

// An operation that does not exist does nothing.
static void test_no_such_operation()
{
    rtl_op(3, 99, 0, T_KEY, 5);
    TB_CHECK_EQ(accesses, 0);
    compare();
}

// A reset in the middle of an operation leaves the module idle, with no key rows and no sources
// added; the next block is whole.
static void test_reset()
{
    tb::Rng        rng(5);
    static uint8_t body[CAPACITY];
    randomize_rows(rng);
    begin(1);
    rng.fill(body, sizeof body);
    set_source(0, T_KEY, body, 10);
    top->op    = OP_ADD_SOURCE;
    top->start = 1;
    step();
    top->start = 0;
    for (unsigned n = 0; n < 9; n++) {
        step();
    }
    TB_CHECK(top->busy);
    top->rst = 1;
    step();
    top->rst = 0;
    step();
    TB_CHECK(!top->busy && !top->done);
    TB_CHECK_EQ(top->key_rows, 0);
    TB_CHECK_EQ(top->sources_added, 0);

    // The interrupted add left a repair part written, so start again from the same rows.
    randomize_rows(rng);
    begin(2);
    for (unsigned j = 0; j < K; j++) {
        rng.fill(body, sizeof body);
        set_source(j, T_APP, body, CAPACITY);
    }
    for (unsigned j = 0; j < K; j++) {
        add_source();
    }
}

// Each operation's time is fixed: the same for a decoy as for a full symbol, and for any data.
static void test_cycles()
{
    tb::Rng        rng(6);
    static uint8_t body[CAPACITY];
    randomize_rows(rng);
    uint64_t begin_cycles = begin(7);
    TB_CHECK_EQ(begin(8), begin_cycles);

    std::memset(body, 0xFF, sizeof body);
    uint64_t set_cycles = set_source(0, T_DUMMY, nullptr, 0);
    TB_CHECK_EQ(set_source(1, T_APP, body, CAPACITY), set_cycles);
    TB_CHECK_EQ(set_source(K - 1, T_KEY, body, 1), set_cycles);
    for (unsigned j = 2; j + 1 < K; j++) {
        rng.fill(body, sizeof body);
        TB_CHECK_EQ(set_source(j, T_APP, body, rng.below(CAPACITY + 1)), set_cycles);
    }

    uint64_t add_cycles = add_source();
    for (unsigned j = 1; j < K; j++) {
        TB_CHECK_EQ(add_source(), add_cycles);
    }
    uint64_t ignored = add_source();
    TB_CHECK_EQ(set_source(K, T_APP, body, 1), ignored);

    tb::report_cycles("tx_block, begin", begin_cycles);
    tb::report_cycles("tx_block, set a source", set_cycles);
    tb::report_cycles("tx_block, add a source", add_cycles);
    tb::report_cycles("tx_block, an ignored operation", ignored);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vtx_block{tb::context.get()};
    clock_ = new tb::Clock<Vtx_block>(*top);
    std::printf("    tx_block built with K = %d, R = %d, PAYLOAD_BYTES = %d\n", K, R, PAYLOAD_BYTES);

    static channel_t own = CHANNEL_FORWARD;
    channel              = CHANNEL_FORWARD.payload_bytes == PAYLOAD_BYTES ? &CHANNEL_FORWARD : &CHANNEL_BACKWARD;
    if (channel->payload_bytes != PAYLOAD_BYTES || channel->k != K || channel->r != R) {
        own.packet_bytes   = PAYLOAD_BYTES + OVERHEAD_BYTES;
        own.payload_bytes  = PAYLOAD_BYTES;
        own.app_per_symbol = CAPACITY;
        own.k              = K;
        own.r              = R;
        own.m              = K + R;
        channel            = &own;
    }
    if (PAYLOAD_BYTES > PAYLOAD_BYTES_MAX || !rs_init(&rs, K, K + R)) {
        std::printf("the C cannot have K = %d, R = %d, PAYLOAD_BYTES = %d\n", K, R, PAYLOAD_BYTES);
        return EXIT_FAILURE;
    }
    for (unsigned j = 0; j < K; j++) {
        src_mem[j].resize(ROW_BYTES);
    }
    for (unsigned i = 0; i < R; i++) {
        rep_mem[i].resize(ROW_BYTES);
    }
    top->start = 0;
    clock_->reset();

    tb::run("test_key_rows", test_key_rows);
    tb::run("test_build_and_repairs", test_build_and_repairs);
    tb::run("test_sender_blocks", test_sender_blocks);
    tb::run("test_random_operations", test_random_operations);
    tb::run("test_no_such_operation", test_no_such_operation);
    tb::run("test_reset", test_reset);
    tb::run("test_cycles", test_cycles);

    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
