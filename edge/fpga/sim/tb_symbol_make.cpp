// tb_symbol_make.cpp -- rtl/wire/symbol_make.sv against symbol_make in edge/src/wire.c.
//
// The body and the symbol are memories modeled here.  The body's read data is valid only in the
// cycle after rd_en: in every other cycle the model presents garbage, so the module cannot depend
// on a word being held.  A write to the symbol replaces only the bytes that its strobes select.
// The model fails a test if the module reads a word of the body that holds no data, or writes a
// byte at or past the symbol's end.
//
// The Makefile gives PAYLOAD_BYTES, the symbol size the module was built with; the C function gets
// the same number as its payload_bytes.

#include <cstring>
#include <vector>

#include "Vsymbol_make.h"
#include "tb_common.h"

extern "C" {
#include "constants.h"
#include "wire.h"
}

#ifndef PAYLOAD_BYTES
#error "the Makefile defines PAYLOAD_BYTES, the module's parameter"
#endif

enum {
    CAPACITY     = PAYLOAD_BYTES - SYMBOL_HEADER_BYTES,   // the most data a symbol holds
    SLACK        = 64,                                    // bytes past the end, filled with garbage and checked
    MEMORY_BYTES = PAYLOAD_BYTES + SLACK,
    // The cycles the module is busy, the last of them the cycle of done: S_READ, a cycle per word, S_DONE.
    EXPECTED_CYCLES = 1 + (PAYLOAD_BYTES + 3) / 4 + 1,
};

static Vsymbol_make            *top;
static tb::Clock<Vsymbol_make> *clock_;
static tb::Rng                  garbage(0x5EED);

static std::vector<uint8_t> body_mem(MEMORY_BYTES), symbol_mem(MEMORY_BYTES);
static unsigned             op_length;   // the length of the running operation
static uint64_t             reads, writes;

// One clock cycle: the memories act on the module's outputs as they are before the edge, then the
// body's read data of this edge, or garbage if there was no read, is presented for the next cycle.
static void step()
{
    bool     rd = top->body_rd_en, wr = top->symbol_wr_en;
    uint32_t rd_word = top->body_rd_word, wr_word = top->symbol_wr_word;
    uint32_t wr_data = top->symbol_wr_data, strb = top->symbol_wr_strb;
    uint32_t rd_data = garbage.u32();

    if (rd) {
        reads++;
        TB_CHECK_MSG(4 * rd_word < op_length, "body word %u read, length %u", rd_word, op_length);
        if (4 * rd_word + 4 <= MEMORY_BYTES) {
            rd_data = tb::load_word(&body_mem[4 * rd_word]);
        }
    }
    if (wr) {
        writes++;
        for (unsigned n = 0; n < 4; n++) {
            if (strb >> n & 1) {
                TB_CHECK_MSG(4 * wr_word + n < PAYLOAD_BYTES, "symbol byte %u written, symbol of %d bytes",
                             4 * wr_word + n, PAYLOAD_BYTES);
                if (4 * wr_word + n < MEMORY_BYTES) {
                    symbol_mem[4 * wr_word + n] = (uint8_t)(wr_data >> (8 * n));
                }
            }
        }
    }
    clock_->tick();
    top->body_rd_data = rd_data;
    top->eval();
}

// Runs one symbol_make(type, length) on the memories; returns the cycles from the one after the
// start pulse to the one of done, both included.  After the start pulse the two inputs are given garbage, which the module
// must not see.  If `restart` is set, a second start pulse is given while the module is busy, which
// it must ignore.
static uint64_t run_make(uint8_t type, unsigned length, bool restart = false)
{
    op_length        = length;
    reads            = 0;
    writes           = 0;
    top->symbol_type = type;
    top->length      = length;
    top->start       = 1;
    step();
    top->start = 0;
    TB_CHECK(top->busy);
    uint64_t cycles = 1;
    while (!top->done) {
        top->symbol_type = garbage.byte();
        top->length      = garbage.below(CAPACITY + 1);
        top->start       = restart && cycles == 3;
        step();
        top->start = 0;
        cycles++;
        if (cycles > 100000) {
            TB_CHECK_MSG(false, "symbol_make did not finish");
            return 0;
        }
        TB_CHECK(top->busy || top->done);
    }
    TB_CHECK(top->busy);   // done is the last cycle of busy
    step();
    TB_CHECK(!top->busy && !top->done);
    TB_CHECK_EQ(cycles, EXPECTED_CYCLES);
    return cycles;
}

// Fills both memories with garbage, puts `length` bytes of `body` in the body memory, runs the
// module and compares the symbol with the C's.  The bytes past the symbol's end must be unchanged.
static void make_and_compare(uint8_t type, const uint8_t *body, unsigned length, bool restart = false)
{
    static uint8_t want[PAYLOAD_BYTES], before[SLACK];
    garbage.fill(body_mem.data(), MEMORY_BYTES);
    garbage.fill(symbol_mem.data(), MEMORY_BYTES);
    if (length > 0) {
        std::memcpy(body_mem.data(), body, length);
    }
    std::memcpy(before, &symbol_mem[PAYLOAD_BYTES], SLACK);
    std::memset(want, 0xA5, sizeof want);
    symbol_make(want, PAYLOAD_BYTES, type, body, length);

    run_make(type, length, restart);
    TB_CHECK_BYTES(symbol_mem.data(), want, PAYLOAD_BYTES);
    TB_CHECK_BYTES(&symbol_mem[PAYLOAD_BYTES], before, SLACK);
    TB_CHECK_EQ(writes, (PAYLOAD_BYTES + 3) / 4);
    TB_CHECK_EQ(reads, (length + 3) / 4);   // only the words that hold data
}

// ---------------------------------------------------------------------------------------------

// The cases of test_wire.c's test_symbol: each type, with 200 bytes of data, or none for a decoy.
static void test_symbol()
{
    uint8_t body[200];
    for (unsigned i = 0; i < sizeof body; i++) {
        body[i] = (uint8_t)(9 + i);
    }
    const uint8_t types[] = {T_APP, T_KEY, T_DUMMY};
    for (uint8_t type : types) {
        unsigned n = type == T_DUMMY ? 0 : sizeof body;
        make_and_compare(type, body, n);
        TB_CHECK_EQ(symbol_mem[0], n >> 8);
        TB_CHECK_EQ(symbol_mem[1], n & 0xFF);
        TB_CHECK_EQ(symbol_mem[2], type);
        TB_CHECK_BYTES(&symbol_mem[SYMBOL_HEADER_BYTES], body, n);
        for (unsigned i = SYMBOL_HEADER_BYTES + n; i < PAYLOAD_BYTES; i++) {   // zero padding
            if (symbol_mem[i] != 0) {
                TB_CHECK_MSG(false, "padding byte %u is 0x%02x", i, symbol_mem[i]);
                break;
            }
        }
    }
}

// The cases of test_wire.c's test_symbol_capacity: a symbol filled to capacity, and a decoy, which
// is zeros after its type.
static void test_symbol_capacity()
{
    static uint8_t body[CAPACITY];
    for (unsigned i = 0; i < sizeof body; i++) {
        body[i] = (uint8_t)(40 + i);
    }
    make_and_compare(T_APP, body, CAPACITY);
    TB_CHECK_BYTES(&symbol_mem[SYMBOL_HEADER_BYTES], body, CAPACITY);

    make_and_compare(T_DUMMY, nullptr, 0);
    TB_CHECK_EQ(symbol_mem[0] | symbol_mem[1], 0);
    TB_CHECK_EQ(symbol_mem[2], T_DUMMY);
    TB_CHECK_EQ(reads, 0);   // the C does not read the body of a decoy
}

// Every length a symbol can hold, each with random data and a random type.
static void test_every_length()
{
    tb::Rng        rng;
    static uint8_t body[CAPACITY];
    for (unsigned length = 0; length <= CAPACITY; length++) {
        rng.fill(body, length);
        make_and_compare(rng.byte(), body, length);
    }
}

// Data of all ones: every data byte is copied and nothing else is set.
static void test_all_ones()
{
    tb::Rng        rng(3);
    static uint8_t body[CAPACITY];
    std::memset(body, 0xFF, sizeof body);
    for (unsigned n = 0; n < 200; n++) {
        make_and_compare(0xFF, body, rng.below(CAPACITY + 1));
    }
}

// A start pulse while the module is busy is ignored (convention 2).
static void test_start_while_busy()
{
    tb::Rng        rng(5);
    static uint8_t body[CAPACITY];
    for (unsigned n = 0; n < 50; n++) {
        unsigned length = rng.below(CAPACITY + 1);
        rng.fill(body, length);
        make_and_compare(rng.byte(), body, length, true);
    }
}

// A reset in the middle of an operation leaves the module idle, and the next operation is whole.
static void test_reset()
{
    tb::Rng        rng(7);
    static uint8_t body[CAPACITY];
    rng.fill(body, sizeof body);
    op_length        = CAPACITY;
    top->symbol_type = T_APP;
    top->length      = CAPACITY;
    top->start       = 1;
    step();
    top->start = 0;
    for (unsigned n = 0; n < 5; n++) {
        step();
    }
    TB_CHECK(top->busy);
    top->rst = 1;
    step();
    top->rst = 0;
    step();
    TB_CHECK(!top->busy && !top->done);
    TB_CHECK(!top->body_rd_en && !top->symbol_wr_en);
    make_and_compare(T_KEY, body, CAPACITY / 2);
}

// The time is the same for a decoy, a short symbol and a full one.
static void test_cycles()
{
    uint64_t decoy = run_make(T_DUMMY, 0), one = run_make(T_APP, 1), full = run_make(T_APP, CAPACITY);
    TB_CHECK_EQ(decoy, full);
    TB_CHECK_EQ(one, full);
    tb::report_cycles("symbol_make, any length", full);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vsymbol_make{tb::context.get()};
    clock_ = new tb::Clock<Vsymbol_make>(*top);
    std::printf("    symbol_make built with PAYLOAD_BYTES = %d\n", PAYLOAD_BYTES);
    top->start = 0;
    clock_->reset();

    tb::run("test_symbol", test_symbol);
    tb::run("test_symbol_capacity", test_symbol_capacity);
    tb::run("test_every_length", test_every_length);
    tb::run("test_all_ones", test_all_ones);
    tb::run("test_start_while_busy", test_start_while_busy);
    tb::run("test_reset", test_reset);
    tb::run("test_cycles", test_cycles);

    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
