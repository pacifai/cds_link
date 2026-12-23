// tb_wire_seal.cpp -- rtl/wire/wire_seal.sv against wire_seal in edge/src/wire.c: the test_wire
// cases, the packet the Python sealed (aead_vectors.h), random inputs, and a reset during a seal.
//
// The C writes a packet into one buffer.  The module gives it in three pieces, which the testbench
// puts together: `header`, then the symbol memory, which the module encrypts in place, then `tag`.
// The symbol memory is modeled here with the timing of rtl/prim/ram.sv.  The model fails a test if
// the module touches a word past the symbol, or reads and writes in one cycle.
//
// The Makefile gives PAYLOAD_BYTES, the symbol size the module was built with; the C function gets
// the same number as its payload_bytes.  The Python's packet is tested in the build of its size.

#include <cstring>
#include <vector>

#include "Vwire_seal.h"
#include "tb_common.h"

extern "C" {
#include "constants.h"
#include "wire.h"
#include "vectors/aead_vectors.h"
#include "vectors/kdf_vectors.h"
}

#ifndef PAYLOAD_BYTES
#error "the Makefile defines PAYLOAD_BYTES, the module's parameter"
#endif

enum {
    PACKET_BYTES = PAYLOAD_BYTES + OVERHEAD_BYTES,
    SLACK        = 64,   // bytes past the symbol, filled with garbage and checked
    MEMORY_BYTES = (PAYLOAD_BYTES + SLACK + 3) / 4 * 4,
    OP_LIMIT     = 200000,   // cycles allowed for one seal
};

static Vwire_seal            *top;
static tb::Clock<Vwire_seal> *clock_;
static tb::Rng                noise(0xC0FFEE);

static std::vector<uint8_t> symbol_mem(MEMORY_BYTES);
static uint32_t             symbol_rd_data;

// One clock cycle of the module and the symbol memory.
static void step()
{
    bool     rd = top->symbol_rd_en, wr = top->symbol_wr_en;
    uint32_t word = top->symbol_word, strb = top->symbol_wr_strb, data = top->symbol_wr_data;

    TB_CHECK_MSG(!(rd && wr), "symbol read and written in one cycle");
    if (rd || wr) {
        TB_CHECK_MSG(4 * word < PAYLOAD_BYTES, "symbol word %u used, symbol of %d bytes", word, PAYLOAD_BYTES);
    }
    if (rd && 4 * word < MEMORY_BYTES) {
        symbol_rd_data = tb::load_word(&symbol_mem[4 * word]);
    }
    if (wr && 4 * word < MEMORY_BYTES) {
        for (unsigned n = 0; n < 4; n++) {
            if (strb >> n & 1) {
                symbol_mem[4 * word + n] = (uint8_t)(data >> (8 * n));
            }
        }
    }
    clock_->tick();
    top->symbol_rd_data = symbol_rd_data;
    top->eval();
}

// Seals `symbol` with the module and returns the packet in `packet`; returns the cycles the module
// was busy.  While it is busy the inputs are given noise, and start is pulsed at times: the module
// must ignore both.  The bytes of the memory past the symbol must not change, and `header` and
// `tag` must keep their values after done.
static uint64_t rtl_seal(const uint8_t key[32], const uint8_t run_id[RUN_ID_BYTES], uint64_t counter,
                         const uint8_t *symbol, uint8_t packet[PACKET_BYTES])
{
    uint8_t before[SLACK];
    noise.fill(symbol_mem.data(), MEMORY_BYTES);
    std::memcpy(symbol_mem.data(), symbol, PAYLOAD_BYTES);
    std::memcpy(before, &symbol_mem[PAYLOAD_BYTES], SLACK);

    TB_CHECK(!top->busy);
    tb::set_bytes(top->key, key, 32);
    tb::set_bytes(top->run_id, run_id, RUN_ID_BYTES);
    top->counter = counter;
    top->start   = 1;
    step();
    TB_CHECK(top->busy);
    uint64_t cycles = 1;
    while (!top->done && cycles < OP_LIMIT) {
        uint8_t garbage[32];
        noise.fill(garbage, sizeof garbage);
        tb::set_bytes(top->key, garbage, 32);
        tb::set_bytes(top->run_id, garbage + 8, RUN_ID_BYTES);
        top->counter = noise.u64();
        top->start   = noise.below(4) == 0;
        TB_CHECK(top->busy);
        step();
        cycles++;
    }
    TB_CHECK_MSG(top->done, "no done after %llu cycles", (unsigned long long)cycles);
    TB_CHECK(top->busy);   // done is the last cycle of busy
    top->start = 0;
    tb::get_bytes(packet, top->header, HEADER_BYTES);
    std::memcpy(packet + OFFSET_CIPHERTEXT, symbol_mem.data(), PAYLOAD_BYTES);
    tb::get_bytes(packet + OFFSET_CIPHERTEXT + PAYLOAD_BYTES, top->tag, TAG_BYTES);

    step();
    TB_CHECK(!top->busy && !top->done);
    step();
    step();
    uint8_t held[HEADER_BYTES];
    tb::get_bytes(held, top->header, HEADER_BYTES);
    TB_CHECK_BYTES(held, packet, HEADER_BYTES);
    tb::get_bytes(held, top->tag, TAG_BYTES);
    TB_CHECK_BYTES(held, packet + OFFSET_CIPHERTEXT + PAYLOAD_BYTES, TAG_BYTES);
    TB_CHECK_BYTES(&symbol_mem[PAYLOAD_BYTES], before, SLACK);
    return cycles;
}

// Seals with the module and with the C, and compares the two packets.
static uint64_t seal_and_compare(const uint8_t key[32], const uint8_t run_id[RUN_ID_BYTES], uint64_t counter,
                                 const uint8_t *symbol, uint8_t packet[PACKET_BYTES])
{
    static uint8_t want[PACKET_BYTES];
    wire_seal(key, run_id, counter, symbol, PAYLOAD_BYTES, want);
    uint64_t cycles = rtl_seal(key, run_id, counter, symbol, packet);
    TB_CHECK_BYTES(packet, want, PACKET_BYTES);
    return cycles;
}

static void fill_pattern(uint8_t *bytes, size_t length, uint8_t first)
{
    for (size_t i = 0; i < length; i++) {
        bytes[i] = (uint8_t)(first + i);
    }
}

// ---------------------------------------------------------------------------------------------

// The case of test_wire.c's test_seal_open_round_trip: the module's packet has a header that
// unpacks, and the C opens it to the symbol.
static void test_seal_open_round_trip()
{
    uint8_t        key[32], run_id[RUN_ID_BYTES], body[PAYLOAD_BYTES - SYMBOL_HEADER_BYTES];
    static uint8_t symbol[PAYLOAD_BYTES], opened[PAYLOAD_BYTES], packet[PACKET_BYTES];
    fill_pattern(key, sizeof key, 2);
    fill_pattern(run_id, sizeof run_id, 4);
    fill_pattern(body, sizeof body, 5);
    symbol_make(symbol, PAYLOAD_BYTES, T_APP, body, sizeof body < 64 ? sizeof body : 64);

    seal_and_compare(key, run_id, 777, symbol, packet);

    wire_header_t h;
    TB_CHECK_EQ(wire_unpack_header(packet, PACKET_BYTES, PACKET_BYTES, &h), WIRE_OK);
    TB_CHECK_BYTES(h.run_id, run_id, RUN_ID_BYTES);
    TB_CHECK_EQ(h.counter, 777);
    TB_CHECK(wire_open(key, packet, PACKET_BYTES, opened));
    TB_CHECK_BYTES(opened, symbol, PAYLOAD_BYTES);
}

// The case of test_wire.c's test_python_sealed_packet: sealing the Python's plaintext reproduces
// the Python's packet exactly.  It runs in the build whose symbol has the Python's size.
static void test_python_sealed_packet()
{
    if (PAYLOAD_BYTES != sizeof PYV_AEAD_PLAINTEXT) {
        tb::skip("this build's symbol does not have the size of the Python's");
        return;
    }
    static uint8_t packet[PACKET_BYTES], symbol[PAYLOAD_BYTES];
    std::memcpy(symbol, PYV_AEAD_PLAINTEXT, sizeof PYV_AEAD_PLAINTEXT < PAYLOAD_BYTES ? sizeof PYV_AEAD_PLAINTEXT
                                                                                    : PAYLOAD_BYTES);
    seal_and_compare(PYV_AEAD_KEY, PYV_KDF_RUN_ID, PYV_AEAD_COUNTER, symbol, packet);
    TB_CHECK_BYTES(packet, PYV_AEAD_HEADER, HEADER_BYTES);
    TB_CHECK_BYTES(packet + OFFSET_CIPHERTEXT, PYV_AEAD_CIPHERTEXT, PAYLOAD_BYTES);
    TB_CHECK_BYTES(packet + OFFSET_CIPHERTEXT + PAYLOAD_BYTES, PYV_AEAD_TAG, TAG_BYTES);
}

// The case of test_wire.c's test_counter_is_the_nonce: one symbol at two counters gives two
// different ciphertexts, and at one counter the same packet.  Then the counters at the ends of the
// range and with one bit set, so that every byte of the counter reaches the header and the nonce.
static void test_counter_is_the_nonce()
{
    uint8_t        key[32], run_id[RUN_ID_BYTES] = {0};
    static uint8_t symbol[PAYLOAD_BYTES], p1[PACKET_BYTES], p2[PACKET_BYTES];
    fill_pattern(key, sizeof key, 33);
    symbol_make(symbol, PAYLOAD_BYTES, T_DUMMY, nullptr, 0);
    seal_and_compare(key, run_id, 5, symbol, p1);
    seal_and_compare(key, run_id, 6, symbol, p2);
    TB_CHECK(std::memcmp(p1 + HEADER_BYTES, p2 + HEADER_BYTES, PAYLOAD_BYTES) != 0);
    seal_and_compare(key, run_id, 5, symbol, p2);
    TB_CHECK_BYTES(p1, p2, PACKET_BYTES);   // deterministic

    seal_and_compare(key, run_id, 0, symbol, p1);
    seal_and_compare(key, run_id, UINT64_MAX, symbol, p1);
    for (unsigned bit = 0; bit < 64; bit += 7) {
        seal_and_compare(key, run_id, 1ull << bit, symbol, p1);
    }
}

// Random keys, run ids, counters and symbols.  Every seal takes the same time.
static void test_random_vs_c()
{
    tb::Rng        rng;
    uint8_t        key[32], run_id[RUN_ID_BYTES];
    static uint8_t symbol[PAYLOAD_BYTES], packet[PACKET_BYTES];
    uint64_t       first = 0;
    for (unsigned n = 0; n < 40; n++) {
        rng.fill(key, sizeof key);
        rng.fill(run_id, sizeof run_id);
        rng.fill(symbol, sizeof symbol);
        uint64_t cycles = seal_and_compare(key, run_id, rng.u64(), symbol, packet);
        first           = n == 0 ? cycles : first;
        TB_CHECK_EQ(cycles, first);
    }
}

// The time of a seal is the same for a symbol of zeros and one of ones, under any key.
static void test_cycles()
{
    uint8_t        key[32] = {0}, run_id[RUN_ID_BYTES] = {0};
    static uint8_t symbol[PAYLOAD_BYTES], packet[PACKET_BYTES];
    std::memset(symbol, 0, sizeof symbol);
    uint64_t zeros = seal_and_compare(key, run_id, 0, symbol, packet);
    std::memset(key, 0xFF, sizeof key);
    std::memset(run_id, 0xFF, sizeof run_id);
    std::memset(symbol, 0xFF, sizeof symbol);
    uint64_t ones = seal_and_compare(key, run_id, UINT64_MAX, symbol, packet);
    TB_CHECK_EQ(zeros, ones);
    tb::report_cycles("wire_seal", zeros);
}

// A reset at several points of a seal returns the module to idle with the tag cleared, and the
// seal that follows is right.
static void test_reset()
{
    tb::Rng        rng(7);
    uint8_t        key[32], run_id[RUN_ID_BYTES], tag[TAG_BYTES], zeros[TAG_BYTES] = {0};
    static uint8_t symbol[PAYLOAD_BYTES], packet[PACKET_BYTES];
    rng.fill(key, sizeof key);
    rng.fill(run_id, sizeof run_id);
    rng.fill(symbol, sizeof symbol);
    const uint64_t whole = seal_and_compare(key, run_id, 1, symbol, packet);
    for (uint64_t cycles_before_reset : {uint64_t{1}, uint64_t{2}, uint64_t{90}, whole / 2, whole - 1}) {
        std::memcpy(symbol_mem.data(), symbol, PAYLOAD_BYTES);
        tb::set_bytes(top->key, key, 32);
        tb::set_bytes(top->run_id, run_id, RUN_ID_BYTES);
        top->counter = 2;
        top->start   = 1;
        step();
        top->start = 0;
        for (uint64_t n = 1; n < cycles_before_reset; n++) {
            step();
        }
        TB_CHECK(top->busy && !top->done);
        top->rst = 1;
        step();
        step();
        top->rst = 0;
        top->eval();
        TB_CHECK(!top->busy && !top->done);
        tb::get_bytes(tag, top->tag, TAG_BYTES);
        TB_CHECK_BYTES(tag, zeros, TAG_BYTES);
        seal_and_compare(key, run_id, 3, symbol, packet);
    }
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vwire_seal{tb::context.get()};
    clock_ = new tb::Clock<Vwire_seal>(*top);
    std::printf("    wire_seal built with PAYLOAD_BYTES = %d\n", PAYLOAD_BYTES);
    top->start = 0;
    clock_->reset();

    tb::run("test_seal_open_round_trip", test_seal_open_round_trip);
    tb::run("test_python_sealed_packet", test_python_sealed_packet);
    tb::run("test_counter_is_the_nonce", test_counter_is_the_nonce);
    tb::run("test_random_vs_c", test_random_vs_c);
    tb::run("test_reset", test_reset);
    tb::run("test_cycles", test_cycles);

    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
