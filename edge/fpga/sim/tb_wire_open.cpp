// tb_wire_open.cpp -- rtl/wire/wire_open.sv against wire_open in edge/src/wire.c: the test_wire
// cases, the packet the Python sealed (aead_vectors.h), and random and damaged packets.
//
// The C reads a packet from one buffer.  The module takes it in three pieces, which the testbench
// cuts from the packet: `packet_header`, then the encrypted symbol, written through the packet_wr
// port, then `packet_tag`.  The testbench reads the result through the opened_rd port, the one way
// out of the symbol memory, and compares it with the C's output: the symbol when the packet
// opens, zeros when it does not.
//
// The symbol memory is modeled here with the timing of rtl/prim/ram.sv, and only the module
// reaches it.  The model fails a test if the module touches a word past the symbol, reads and
// writes in one cycle, writes anything while it works on a packet that does not open, or reads
// the memory for the caller when the packet in it did not open.
//
// The Makefile gives PACKET_BYTES, the packet size the module was built with; the C function gets
// the same number as its packet_bytes.  The Python's packet is tested in the build of its size.

#include <cstring>
#include <vector>

#include "Vwire_open.h"
#include "tb_common.h"

extern "C" {
#include "constants.h"
#include "wire.h"
#include "vectors/aead_vectors.h"
#include "vectors/kdf_vectors.h"
}

#ifndef PACKET_BYTES
#error "the Makefile defines PACKET_BYTES, the module's parameter"
#endif

enum {
    PAYLOAD_BYTES = PACKET_BYTES - OVERHEAD_BYTES,
    SYMBOL_WORDS  = (PAYLOAD_BYTES + 3) / 4,
    SLACK         = 64,   // bytes past the symbol, filled with garbage and checked
    MEMORY_BYTES  = (PAYLOAD_BYTES + SLACK + 3) / 4 * 4,
    OP_LIMIT      = 200000,   // cycles allowed for one open
};

static Vwire_open            *top;
static tb::Clock<Vwire_open> *clock_;
static tb::Rng                noise(0xC0FFEE);

static std::vector<uint8_t> symbol_mem(MEMORY_BYTES);
static uint32_t             symbol_rd_data;
static uint64_t             busy_writes;   // writes to the memory while the module was busy
static uint64_t             idle_reads;    // reads of the memory while the module was idle

// One clock cycle of the module and the symbol memory.
static void step()
{
    top->eval();   // the memory's port follows this cycle's inputs, with no register between
    bool     rd = top->symbol_rd_en, wr = top->symbol_wr_en, busy = top->busy;
    uint32_t word = top->symbol_word, strb = top->symbol_wr_strb, data = top->symbol_wr_data;

    TB_CHECK_MSG(!(rd && wr), "symbol read and written in one cycle");
    if (rd || wr) {
        TB_CHECK_MSG(4 * word < PAYLOAD_BYTES, "symbol word %u used, symbol of %d bytes", word, PAYLOAD_BYTES);
    }
    if (rd && 4 * word < MEMORY_BYTES) {
        idle_reads += !busy;
        symbol_rd_data = tb::load_word(&symbol_mem[4 * word]);
    }
    if (wr && 4 * word < MEMORY_BYTES) {
        busy_writes += busy;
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

static void idle_inputs()
{
    top->start        = 0;
    top->packet_wr_en = 0;
    top->opened_rd_en = 0;
}

// Writes the packet's encrypted symbol through the packet_wr port, a word in each cycle.
static void write_packet_symbol(const uint8_t packet[PACKET_BYTES])
{
    for (unsigned word = 0; word < SYMBOL_WORDS; word++) {
        uint8_t bytes[4] = {0};
        for (unsigned n = 0; n < 4 && 4 * word + n < PAYLOAD_BYTES; n++) {
            bytes[n] = packet[OFFSET_CIPHERTEXT + 4 * word + n];
        }
        top->packet_wr_en   = 1;
        top->packet_wr_word = word;
        top->packet_wr_strb = 4 * word + 4 <= PAYLOAD_BYTES ? 0xF : (1u << (PAYLOAD_BYTES - 4 * word)) - 1;
        top->packet_wr_data = tb::load_word(bytes);
        step();
    }
    top->packet_wr_en = 0;
}

// Reads one word through the opened_rd port.  The data is valid in the cycle after the read, and
// must be zero in the cycle after that.
static uint32_t read_opened_word(unsigned word)
{
    top->opened_rd_en   = 1;
    top->opened_rd_word = word;
    step();
    top->opened_rd_en = 0;
    uint32_t data     = top->opened_rd_data;
    step();
    TB_CHECK_MSG(top->opened_rd_data == 0, "read data still present a cycle late");
    return data;
}

// Reads the whole symbol through the opened_rd port, and checks that the words past it read as
// zeros.
static void read_opened(uint8_t symbol[PAYLOAD_BYTES])
{
    for (unsigned word = 0; word < SYMBOL_WORDS; word++) {
        uint8_t bytes[4];
        tb::store_word(bytes, read_opened_word(word));
        for (unsigned n = 0; n < 4; n++) {
            if (4 * word + n < PAYLOAD_BYTES) {
                symbol[4 * word + n] = bytes[n];
            } else {
                TB_CHECK_MSG(bytes[n] == 0, "byte %u, past the symbol, read as 0x%02x", 4 * word + n, bytes[n]);
            }
        }
    }
    for (unsigned word = SYMBOL_WORDS; word < MEMORY_BYTES / 4; word++) {
        TB_CHECK_MSG(read_opened_word(word) == 0, "word %u, past the symbol, did not read as zeros", word);
    }
    TB_CHECK_MSG(read_opened_word(0x3FFF) == 0, "the last word address did not read as zeros");
}

// Every word reads as zeros through the opened_rd port, and the memory itself is not read.
static void check_reads_as_zeros()
{
    static uint8_t got[PAYLOAD_BYTES], zeros[PAYLOAD_BYTES];
    uint64_t       before = idle_reads;
    read_opened(got);
    TB_CHECK_BYTES(got, zeros, PAYLOAD_BYTES);
    TB_CHECK_EQ(idle_reads, before);
}

struct Result {
    bool     ok;
    uint64_t cycles;   // the cycles the module was busy
};

// Opens `packet` with the module and with the C, and compares: the result, and what the caller
// reads afterwards, which is the symbol when the packet opens and zeros when it does not.  In the
// second case the memory must still hold the encrypted bytes, never written and never read out.
// While the module is busy the inputs are given noise, start is pulsed at times, and writes and
// reads are attempted: the module must ignore them all, and its read data must stay zero.  The
// bytes of the memory past the symbol must not change, and `ok` must keep its value after done.
static Result open_and_compare(const uint8_t key[32], const uint8_t packet[PACKET_BYTES])
{
    static uint8_t want[PAYLOAD_BYTES], got[PAYLOAD_BYTES];
    uint8_t        before[SLACK];
    std::memset(want, 0xA5, sizeof want);
    bool want_ok = wire_open(key, packet, PACKET_BYTES, want);

    noise.fill(symbol_mem.data(), MEMORY_BYTES);
    std::memcpy(before, &symbol_mem[PAYLOAD_BYTES], SLACK);
    TB_CHECK(!top->busy);
    write_packet_symbol(packet);
    TB_CHECK_BYTES(symbol_mem.data(), packet + OFFSET_CIPHERTEXT, PAYLOAD_BYTES);
    busy_writes = 0;

    tb::set_bytes(top->key, key, 32);
    tb::set_bytes(top->packet_header, packet, HEADER_BYTES);
    tb::set_bytes(top->packet_tag, packet + OFFSET_CIPHERTEXT + PAYLOAD_BYTES, TAG_BYTES);
    top->start = 1;
    step();
    TB_CHECK(top->busy);
    Result result = {false, 1};
    while (!top->done && result.cycles < OP_LIMIT) {
        uint8_t garbage[HEADER_BYTES + 32];
        noise.fill(garbage, sizeof garbage);
        tb::set_bytes(top->key, garbage, 32);
        tb::set_bytes(top->packet_header, garbage + 32, HEADER_BYTES);
        tb::set_bytes(top->packet_tag, garbage + 16, TAG_BYTES);
        top->start          = noise.below(4) == 0;
        top->packet_wr_en   = noise.below(4) == 0;
        top->packet_wr_word = noise.below(SYMBOL_WORDS);
        top->packet_wr_strb = 0xF;
        top->packet_wr_data = noise.u32();
        top->opened_rd_en   = noise.below(2);
        top->opened_rd_word = noise.below(SYMBOL_WORDS);
        TB_CHECK(top->busy);
        step();
        TB_CHECK_MSG(top->opened_rd_data == 0, "read data while busy");
        result.cycles++;
    }
    TB_CHECK_MSG(top->done, "no done after %llu cycles", (unsigned long long)result.cycles);
    TB_CHECK(top->busy);   // done is the last cycle of busy
    idle_inputs();
    result.ok = top->ok;
    TB_CHECK_EQ(result.ok, want_ok);

    step();
    TB_CHECK(!top->busy && !top->done);
    TB_CHECK_MSG(top->opened_rd_data == 0, "read data with no read");
    step();
    TB_CHECK_EQ(top->ok, result.ok);

    // What the caller reads is what the C's caller is given.
    uint64_t reads_before = idle_reads;
    read_opened(got);
    TB_CHECK_BYTES(got, want, PAYLOAD_BYTES);
    if (result.ok) {
        TB_CHECK_BYTES(symbol_mem.data(), want, PAYLOAD_BYTES);
    } else {
        TB_CHECK_EQ(busy_writes, 0);
        TB_CHECK_EQ(idle_reads, reads_before);
        TB_CHECK_BYTES(symbol_mem.data(), packet + OFFSET_CIPHERTEXT, PAYLOAD_BYTES);
        for (unsigned i = 0; i < PAYLOAD_BYTES; i++) {   // the C zeroes its output
            if (want[i] != 0) {
                TB_CHECK_MSG(false, "the C left byte %u of a failed symbol at 0x%02x", i, want[i]);
                break;
            }
        }
    }
    TB_CHECK_BYTES(&symbol_mem[PAYLOAD_BYTES], before, SLACK);
    TB_CHECK_EQ(top->ok, result.ok);
    return result;
}

static void fill_pattern(uint8_t *bytes, size_t length, uint8_t first)
{
    for (size_t i = 0; i < length; i++) {
        bytes[i] = (uint8_t)(first + i);
    }
}

// A packet the C sealed, with a symbol that holds some data.
static void make_packet(uint8_t key[32], uint8_t symbol[PAYLOAD_BYTES], uint8_t packet[PACKET_BYTES],
                        uint8_t first, uint64_t counter)
{
    uint8_t run_id[RUN_ID_BYTES], body[PAYLOAD_BYTES - SYMBOL_HEADER_BYTES];
    fill_pattern(key, 32, first);
    fill_pattern(run_id, sizeof run_id, (uint8_t)(first + 2));
    fill_pattern(body, sizeof body, (uint8_t)(first + 3));
    symbol_make(symbol, PAYLOAD_BYTES, T_APP, body, sizeof body < 50 ? sizeof body : 50);
    wire_seal(key, run_id, counter, symbol, PAYLOAD_BYTES, packet);
}

// ---------------------------------------------------------------------------------------------

// Before the first packet, whatever the memory holds reads as zeros.
static void test_nothing_before_the_first_packet()
{
    noise.fill(symbol_mem.data(), MEMORY_BYTES);
    check_reads_as_zeros();
}

// The case of test_wire.c's test_seal_open_round_trip: a sealed packet opens to its symbol; with a
// changed counter or run id it does not.
static void test_seal_open_round_trip()
{
    uint8_t        key[32];
    static uint8_t symbol[PAYLOAD_BYTES], packet[PACKET_BYTES];
    make_packet(key, symbol, packet, 2, 777);

    TB_CHECK(open_and_compare(key, packet).ok);
    TB_CHECK_BYTES(symbol_mem.data(), symbol, PAYLOAD_BYTES);

    packet[OFFSET_COUNTER + 7] ^= 1;
    TB_CHECK(!open_and_compare(key, packet).ok);
    packet[OFFSET_COUNTER + 7] ^= 1;
    packet[OFFSET_RUN_ID] ^= 1;
    TB_CHECK(!open_and_compare(key, packet).ok);
    packet[OFFSET_RUN_ID] ^= 1;
    TB_CHECK(open_and_compare(key, packet).ok);
}

// The case of test_wire.c's test_python_sealed_packet: the packet the Python sealed opens to the
// Python's plaintext.  It runs in the build whose packet has the Python's size.
static void test_python_sealed_packet()
{
    if (PAYLOAD_BYTES != sizeof PYV_AEAD_PLAINTEXT) {
        tb::skip("this build's symbol does not have the size of the Python's");
        return;
    }
    static uint8_t packet[PACKET_BYTES + sizeof PYV_AEAD_PLAINTEXT];   // room for either size
    std::memcpy(packet, PYV_AEAD_HEADER, HEADER_BYTES);
    std::memcpy(packet + HEADER_BYTES, PYV_AEAD_CIPHERTEXT, sizeof PYV_AEAD_CIPHERTEXT);
    std::memcpy(packet + HEADER_BYTES + sizeof PYV_AEAD_CIPHERTEXT, PYV_AEAD_TAG, TAG_BYTES);
    TB_CHECK(open_and_compare(PYV_AEAD_KEY, packet).ok);
    TB_CHECK_BYTES(symbol_mem.data(), PYV_AEAD_PLAINTEXT, PAYLOAD_BYTES);
}

// The case of test_wire.c's test_every_field_is_authenticated: with one bit flipped in any byte
// of the packet, or under another key, the packet does not open.  Every failure takes the same
// time, wherever the change is.
static void test_every_field_is_authenticated()
{
    uint8_t        key[32], other[32];
    static uint8_t symbol[PAYLOAD_BYTES], packet[PACKET_BYTES];
    make_packet(key, symbol, packet, 12, 4242);
    uint64_t good = open_and_compare(key, packet).cycles, failed = 0;

    for (unsigned i = 0; i < PACKET_BYTES; i++) {
        packet[i] ^= (uint8_t)(1u << (i % 8));
        Result result = open_and_compare(key, packet);
        packet[i] ^= (uint8_t)(1u << (i % 8));
        if (result.ok) {
            TB_CHECK_MSG(false, "packet with bit %u of byte %u flipped still opened", i % 8, i);
            break;
        }
        failed = i == 0 ? result.cycles : failed;
        TB_CHECK_EQ(result.cycles, failed);
    }
    std::memcpy(other, key, 32);
    other[31] ^= 1;
    Result result = open_and_compare(other, packet);
    TB_CHECK(!result.ok);
    TB_CHECK_EQ(result.cycles, failed);
    result = open_and_compare(key, packet);
    TB_CHECK(result.ok);
    TB_CHECK_EQ(result.cycles, good);
    TB_CHECK_BYTES(symbol_mem.data(), symbol, PAYLOAD_BYTES);
    tb::report_cycles("wire_open, a packet that opens", good);
    tb::report_cycles("wire_open, a packet that fails", failed);
}

// Random packets: sealed by the C, then left whole, damaged in a byte, opened under another key,
// or replaced by random bytes.
static void test_random_vs_c()
{
    tb::Rng        rng;
    uint8_t        key[32], run_id[RUN_ID_BYTES];
    static uint8_t symbol[PAYLOAD_BYTES], packet[PACKET_BYTES];
    unsigned       opened = 0;
    for (unsigned n = 0; n < 60; n++) {
        rng.fill(key, sizeof key);
        rng.fill(run_id, sizeof run_id);
        rng.fill(symbol, sizeof symbol);
        wire_seal(key, run_id, rng.u64(), symbol, PAYLOAD_BYTES, packet);
        switch (rng.below(5)) {
        case 0:
        case 1:   // whole
            break;
        case 2:   // one byte changed
            packet[rng.below(PACKET_BYTES)] ^= (uint8_t)(1 + rng.below(255));
            break;
        case 3:   // another key
            key[rng.below(32)] ^= (uint8_t)(1u << rng.below(8));
            break;
        default:   // random bytes
            rng.fill(packet, sizeof packet);
            break;
        }
        Result result = open_and_compare(key, packet);
        if (result.ok) {
            opened++;
            TB_CHECK_BYTES(symbol_mem.data(), symbol, PAYLOAD_BYTES);
        }
    }
    TB_CHECK(opened > 10 && opened < 50);   // both outcomes were exercised
}

// The symbol of a packet that opened can be read only until something else is in the memory, or
// may be: one word of the next packet, a start, or a reset each close it.
static void test_reads_close()
{
    uint8_t        key[32];
    static uint8_t symbol[PAYLOAD_BYTES], packet[PACKET_BYTES], got[PAYLOAD_BYTES];
    make_packet(key, symbol, packet, 40, 9);

    // One word of the next packet: every word then reads as zeros, not only the one written.
    TB_CHECK(open_and_compare(key, packet).ok);
    top->packet_wr_en   = 1;
    top->packet_wr_word = SYMBOL_WORDS - 1;
    top->packet_wr_strb = 0xF;
    top->packet_wr_data = 0x12345678;
    step();
    top->packet_wr_en = 0;
    check_reads_as_zeros();

    // A read in the cycle of a write is not made: the write is, and the read gives zeros.
    TB_CHECK(open_and_compare(key, packet).ok);
    top->packet_wr_en   = 1;
    top->packet_wr_word = 0;
    top->packet_wr_strb = 0x1;
    top->packet_wr_data = symbol[0];   // the same byte, so the memory is unchanged
    top->opened_rd_en   = 1;
    top->opened_rd_word = 1;
    step();
    idle_inputs();
    TB_CHECK_EQ(top->opened_rd_data, 0);
    check_reads_as_zeros();

    // A reset.
    TB_CHECK(open_and_compare(key, packet).ok);
    read_opened(got);
    TB_CHECK_BYTES(got, symbol, PAYLOAD_BYTES);   // readable more than once
    top->rst = 1;
    step();
    top->rst = 0;
    step();
    check_reads_as_zeros();

    // A reset in the middle of an open: the module is idle and nothing can be read.
    write_packet_symbol(packet);
    tb::set_bytes(top->key, key, 32);
    tb::set_bytes(top->packet_header, packet, HEADER_BYTES);
    tb::set_bytes(top->packet_tag, packet + OFFSET_CIPHERTEXT + PAYLOAD_BYTES, TAG_BYTES);
    top->start = 1;
    step();
    top->start = 0;
    for (unsigned n = 0; n < 100; n++) {
        step();
    }
    TB_CHECK(top->busy);
    top->rst = 1;
    step();
    top->rst = 0;
    step();
    TB_CHECK(!top->busy && !top->done);
    check_reads_as_zeros();

    // A reset while the open decrypts, which is after the tag was found right: the memory then
    // holds part of the symbol in the clear, ok is low, and nothing can be read.
    write_packet_symbol(packet);
    tb::set_bytes(top->key, key, 32);
    tb::set_bytes(top->packet_header, packet, HEADER_BYTES);
    tb::set_bytes(top->packet_tag, packet + OFFSET_CIPHERTEXT + PAYLOAD_BYTES, TAG_BYTES);
    busy_writes = 0;
    top->start  = 1;
    step();
    top->start = 0;
    for (unsigned n = 0; busy_writes < 3 && n < OP_LIMIT; n++) {
        step();
    }
    TB_CHECK_EQ(busy_writes, 3);
    TB_CHECK(top->busy && !top->done);
    TB_CHECK(std::memcmp(symbol_mem.data(), symbol, 8) == 0);   // decrypted bytes are in the memory
    top->rst = 1;
    step();
    top->rst = 0;
    step();
    TB_CHECK(!top->busy && !top->done && !top->ok);
    check_reads_as_zeros();

    // The module still works after all that.
    TB_CHECK(open_and_compare(key, packet).ok);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vwire_open{tb::context.get()};
    clock_ = new tb::Clock<Vwire_open>(*top);
    std::printf("    wire_open built with PACKET_BYTES = %d\n", PACKET_BYTES);
    idle_inputs();
    clock_->reset();

    tb::run("test_nothing_before_the_first_packet", test_nothing_before_the_first_packet);
    tb::run("test_seal_open_round_trip", test_seal_open_round_trip);
    tb::run("test_python_sealed_packet", test_python_sealed_packet);
    tb::run("test_every_field_is_authenticated", test_every_field_is_authenticated);
    tb::run("test_random_vs_c", test_random_vs_c);
    tb::run("test_reads_close", test_reads_close);

    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
