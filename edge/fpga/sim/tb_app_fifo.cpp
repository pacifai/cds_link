// tb_app_fifo.cpp -- rtl/mbox/app_fifo.sv against edge/src/stream.c: the cases of
// edge/tests/test_stream.c, and random writing and taking on both sides at once.
//
// In every cycle the testbench makes the same calls on the C's stream that the module's signals
// make: a stream_write of one byte where the module is offered a byte, and a stream_take of one
// byte where the module's byte is taken.  It checks that the C stores the byte exactly when
// `write_ready` is high, that the byte taken is the C's, that `count` is stream_count, and that
// `take_valid` is high exactly when a byte was in the memory a cycle earlier.  The memory is
// modeled here with the timing of rtl/prim/ram.sv.
//
// The Makefile may give BYTES, the module's parameter.  The C's stream has one length,
// STREAM_BYTES; a build of another length is compared with a copy of the C functions at that
// length, below.

#include <cstring>
#include <vector>

#include "Vapp_fifo.h"
#include "Vapp_fifo___024root.h"
#include "tb_common.h"

extern "C" {
#include "constants.h"
#include "stream.h"
}

#ifndef BYTES
#define BYTES STREAM_BYTES
#endif

static Vapp_fifo            *top;
static tb::Clock<Vapp_fifo> *clock_;
static tb::Rng               noise(0xF1F0);

// ---------------------------------------------------------------------------------------------
// The reference: the C's stream at STREAM_BYTES, or the same three functions at BYTES.

#if BYTES == STREAM_BYTES
static stream_t *c_stream = new stream_t;

static void     ref_init() { stream_init(c_stream); }
static size_t   ref_write(const uint8_t *data, size_t length) { return stream_write(c_stream, data, length); }
static size_t   ref_take(uint8_t *out, size_t max) { return stream_take(c_stream, out, max); }
static uint32_t ref_count() { return stream_count(c_stream); }
static uint32_t ref_write_count() { return atomic_load(&c_stream->write_count); }
static uint32_t ref_read_count() { return atomic_load(&c_stream->read_count); }
static void     ref_set_counters(uint32_t start)
{
    atomic_store(&c_stream->write_count, start);
    atomic_store(&c_stream->read_count, start);
}
#else
// stream.c with BYTES for STREAM_BYTES.
static uint8_t  ref_bytes[BYTES];
static uint32_t ref_wr, ref_rd;

static void ref_init()
{
    std::memset(ref_bytes, 0, sizeof ref_bytes);
    ref_wr = ref_rd = 0;
}
static size_t ref_write(const uint8_t *data, size_t length)
{
    uint32_t free_bytes = BYTES - (ref_wr - ref_rd);
    if (length > free_bytes) {
        length = free_bytes;
    }
    for (size_t n = 0; n < length; n++) {
        ref_bytes[(ref_wr + n) % BYTES] = data[n];
    }
    ref_wr += (uint32_t)length;
    return length;
}
static size_t ref_take(uint8_t *out, size_t max)
{
    uint32_t available = ref_wr - ref_rd;
    if (max > available) {
        max = available;
    }
    for (size_t n = 0; n < max; n++) {
        out[n] = ref_bytes[(ref_rd + n) % BYTES];
    }
    ref_rd += (uint32_t)max;
    return max;
}
static uint32_t ref_count() { return ref_wr - ref_rd; }
static uint32_t ref_write_count() { return ref_wr; }
static uint32_t ref_read_count() { return ref_rd; }
static void     ref_set_counters(uint32_t start) { ref_wr = ref_rd = start; }
#endif

// ---------------------------------------------------------------------------------------------

// The memory, BYTES / 4 words, and whether take_valid must be high in the coming cycle.
static std::vector<uint8_t> mem(BYTES);
static uint32_t             mem_rd_data;
static bool                 expect_valid;

// One clock cycle: the writer offers `byte` if `write_valid`, and the taker is ready if
// `take_ready`.  Returns whether a byte was stored and whether one was taken (in *taken).
static bool cycle(bool write_valid, uint8_t byte, bool take_ready, bool *took = nullptr, uint8_t *taken = nullptr)
{
    top->write_valid = write_valid;
    top->write_byte  = write_valid ? byte : noise.byte();   // ignored unless valid
    top->take_ready  = take_ready;
    top->eval();

    TB_CHECK_EQ(top->take_valid, expect_valid);
    TB_CHECK_EQ(top->count, ref_count());
    uint32_t write_count_before = ref_write_count();

    // The C's writer, with the counts of this cycle's start.
    bool stored = false;
    if (write_valid) {
        stored = ref_write(&byte, 1) == 1;
        TB_CHECK_EQ(top->write_ready, stored);
    } else {
        TB_CHECK_EQ(top->write_ready, ref_count() != BYTES);
    }
    // The C's taker.
    bool take = top->take_valid && take_ready;
    if (take) {
        uint8_t want = 0;
        TB_CHECK_EQ(ref_take(&want, 1), 1);
        TB_CHECK_EQ(top->take_byte, want);
        if (taken != nullptr) {
            *taken = top->take_byte;
        }
    }
    if (took != nullptr) {
        *took = take;
    }
    // A byte can be taken in the next cycle if one was in the memory before this cycle's write.
    expect_valid = write_count_before != ref_read_count();

    // The memory.
    TB_CHECK_EQ(top->bytes_wr_en, stored);
    if (top->bytes_wr_en) {
        uint32_t word = top->bytes_wr_word, strb = top->bytes_wr_strb, data = top->bytes_wr_data;
        TB_CHECK_MSG(word < BYTES / 4, "word %u written", word);
        TB_CHECK_MSG(strb == 1 || strb == 2 || strb == 4 || strb == 8, "strobes %x: one byte is written", strb);
        for (unsigned n = 0; word < BYTES / 4 && n < 4; n++) {
            if (strb >> n & 1) {
                mem[4 * word + n] = (uint8_t)(data >> (8 * n));
            }
        }
    }
    bool     rd      = top->bytes_rd_en;
    uint32_t rd_word = top->bytes_rd_word;
    if (rd) {
        TB_CHECK_MSG(rd_word < BYTES / 4, "word %u read", rd_word);
    }
    // ram.sv: a read and a write of one word in one cycle return the old word.  The model above
    // wrote first, so a read of the word just written is given garbage in the byte written: the
    // module must not use it.
    uint32_t value = rd && rd_word < BYTES / 4 ? tb::load_word(&mem[4 * rd_word]) : 0;
    if (rd && top->bytes_wr_en && rd_word == top->bytes_wr_word) {
        unsigned n = top->bytes_wr_strb == 1 ? 0 : top->bytes_wr_strb == 2 ? 1 : top->bytes_wr_strb == 4 ? 2 : 3;
        value      = (value & ~(0xFFu << (8 * n))) | ((uint32_t)noise.byte() << (8 * n));
    }
    clock_->tick();
    if (rd) {
        mem_rd_data = value;
    }
    top->bytes_rd_data = mem_rd_data;
    top->eval();
    return stored;
}

// Empties the FIFO as stream_init does: a reset.
static void init()
{
    top->write_valid = 0;
    top->take_ready  = 0;
    clock_->reset();
    mem_rd_data        = 0;   // ram.sv's reset clears rd_data
    top->bytes_rd_data = 0;
    top->eval();
    ref_init();
    expect_valid = false;
    TB_CHECK_EQ(top->count, 0);
    TB_CHECK(!top->take_valid);
}

// The C test's set_counters: both counters as if `start` bytes had already passed through.
static void set_counters(uint32_t start)
{
    TB_CHECK_EQ(top->count, 0);
    top->rootp->app_fifo__DOT__write_count = start;
    top->rootp->app_fifo__DOT__read_count  = start;
    // Verilator works the signals out again only when an input changes, so change one and back.
    top->take_ready = 1;
    top->eval();
    top->take_ready = 0;
    top->eval();
    ref_set_counters(start);
    cycle(false, 0, false);   // the read address follows the new position
    TB_CHECK_EQ(top->rootp->app_fifo__DOT__write_count, start);
    TB_CHECK_EQ(top->rootp->app_fifo__DOT__read_count, start);
}

// stream_write(data, length): offers the bytes one a cycle; stops at the first that does not fit.
static size_t write(const uint8_t *data, size_t length)
{
    size_t stored = 0;
    while (stored < length && cycle(true, data[stored], false)) {
        stored++;
    }
    return stored;
}

// stream_take(out, max): the bytes waiting now, at most `max`, as the header comment describes.
static size_t take(uint8_t *out, size_t max)
{
    size_t want = top->count < max ? top->count : max, taken = 0;
    for (unsigned cycles = 0; taken < want && cycles < 2 * want + 4; cycles++) {
        bool took = false;
        cycle(false, 0, true, &took, &out[taken]);
        taken += took;
    }
    TB_CHECK_EQ(taken, want);
    return taken;
}

// The byte a pattern has at position i (test_stream.c).
static uint8_t pattern_byte(size_t i) { return (uint8_t)(i * 7u + 3u); }

// ---------------------------------------------------------------------------------------------
// The cases of edge/tests/test_stream.c, with the sizes that depend on STREAM_BYTES scaled to BYTES.

static void test_init_empty()
{
    init();
    uint8_t out[16];
    TB_CHECK_EQ(take(out, sizeof out), 0);
    for (unsigned n = 0; n < 8; n++) {
        cycle(false, 0, true);   // ready with nothing to take: nothing happens
    }
    TB_CHECK_EQ(top->count, 0);
}

static void test_write_then_take()
{
    init();
    const size_t         length = BYTES < 1000 ? BYTES : 1000;
    std::vector<uint8_t> in(length), out(length);
    for (size_t i = 0; i < length; i++) {
        in[i] = pattern_byte(i);
    }
    TB_CHECK_EQ(write(in.data(), length), length);
    TB_CHECK_EQ(top->count, length);
    TB_CHECK_EQ(take(out.data(), length), length);
    TB_CHECK_BYTES(out.data(), in.data(), length);
    TB_CHECK_EQ(top->count, 0);
}

static void test_partial_take()
{
    init();
    const size_t length = BYTES < 100 ? BYTES : 100, part = length * 3 / 10;
    uint8_t      in[100], out[100];
    for (size_t i = 0; i < length; i++) {
        in[i] = pattern_byte(i);
    }
    write(in, length);
    TB_CHECK_EQ(take(out, part), part);
    TB_CHECK_BYTES(out, in, part);
    TB_CHECK_EQ(top->count, length - part);
    TB_CHECK_EQ(take(out, 1000), length - part);   // max larger than available
    TB_CHECK_BYTES(out, in + part, length - part);
}

static void test_write_when_full()
{
    init();
    std::vector<uint8_t> in(BYTES + 100), out(BYTES);
    for (size_t i = 0; i < in.size(); i++) {
        in[i] = pattern_byte(i);
    }
    TB_CHECK_EQ(write(in.data(), in.size()), (size_t)BYTES);   // exactly the capacity
    TB_CHECK_EQ(top->count, (uint32_t)BYTES);
    TB_CHECK_EQ(write(in.data(), 1), 0);   // full: nothing more fits
    for (unsigned n = 0; n < 100; n++) {
        TB_CHECK(!cycle(true, noise.byte(), false));   // and offering changes nothing
    }
    TB_CHECK_EQ(take(out.data(), BYTES), (size_t)BYTES);
    TB_CHECK_BYTES(out.data(), in.data(), BYTES);   // the first BYTES, in order
}

static void test_wrap()
{
    init();
    const size_t length = BYTES < 200 ? BYTES : 200;
    set_counters(BYTES - length / 4);   // the next write starts a little before the end
    uint8_t in[200], out[200];
    for (size_t i = 0; i < length; i++) {
        in[i] = pattern_byte(i + 999);
    }
    TB_CHECK_EQ(write(in, length), length);   // to the end, then on from the start
    TB_CHECK_EQ(take(out, length), length);
    TB_CHECK_BYTES(out, in, length);
}

static void test_counter_wrap()
{
    init();
    const size_t length = BYTES < 100 ? BYTES : 100;
    set_counters(UINT32_MAX - 10);
    uint8_t in[100], out[100];
    for (size_t i = 0; i < length; i++) {
        in[i] = pattern_byte(i + 7);
    }
    TB_CHECK_EQ(write(in, length), length);   // write_count wraps past UINT32_MAX partway
    TB_CHECK_EQ(top->count, length);
    TB_CHECK_EQ(take(out, length), length);
    TB_CHECK_BYTES(out, in, length);
    TB_CHECK(top->rootp->app_fifo__DOT__read_count < 1000);   // it wrapped
}

static void test_zero_length()
{
    init();
    uint8_t in[4] = {1, 2, 3, 4}, out[4] = {0};
    TB_CHECK_EQ(write(in, 0), 0);
    TB_CHECK_EQ(top->count, 0);
    TB_CHECK_EQ(take(out, 0), 0);
    TB_CHECK_EQ(write(in, sizeof in), sizeof in);
    TB_CHECK_EQ(take(out, 0), 0);   // nothing taken, nothing lost
    for (unsigned n = 0; n < 8; n++) {
        cycle(false, 0, false);   // valid with no ready: the byte stays
    }
    TB_CHECK_EQ(top->count, sizeof in);
    TB_CHECK_EQ(take(out, sizeof out), sizeof out);
    TB_CHECK_BYTES(out, in, sizeof in);
}

static void test_mismatched_chunks_across_wraps()
{
    init();
    set_counters(BYTES - 7 % BYTES);   // wrap almost at once
    size_t       written = 0, taken = 0, errors = 0;
    const size_t total = 3 * (size_t)BYTES + 1000;   // several wraps
    uint8_t      chunk[1000], out[777];
    while (taken < total) {
        size_t want = 1 + (written * 7919u) % sizeof chunk;
        if (want > total - written) {
            want = total - written;
        }
        for (size_t i = 0; i < want; i++) {
            chunk[i] = pattern_byte(written + i);
        }
        written += write(chunk, want);   // may store fewer when nearly full
        size_t n = take(out, sizeof out);
        for (size_t i = 0; i < n; i++) {
            errors += out[i] != pattern_byte(taken + i);
        }
        taken += n;
    }
    TB_CHECK_EQ(errors, 0);
    TB_CHECK_EQ(top->count, 0);
}

// ---------------------------------------------------------------------------------------------

// Both sides at once, as two threads use the C's stream (test_concurrent): the writer and the
// taker each work in bursts of their own, so the FIFO runs empty, runs full, and passes its end.
static void test_both_sides_at_once()
{
    tb::Rng rng(7);
    init();
    set_counters(UINT32_MAX - BYTES / 2);
    size_t         written = 0, taken = 0, errors = 0, full_cycles = 0, empty_cycles = 0, both = 0;
    // Phases, each long enough to fill the FIFO: the writer ahead until it is full, the taker
    // ahead until it is empty, and the two level.  The rates are eighths of the cycles each side
    // is active.
    static const unsigned rates[][2] = {{8, 1}, {8, 0}, {1, 8}, {8, 8}, {8, 6}, {7, 8}, {0, 8}, {5, 5}, {8, 7}, {3, 8}};
    const uint64_t        phase      = (uint64_t)BYTES + 997;
    const uint64_t        cycles     = phase * (sizeof rates / sizeof rates[0]);
    unsigned              write_rate = 8, take_rate = 8;
    for (uint64_t n = 0; n < cycles; n++) {
        if (n % phase == 0) {
            write_rate = rates[n / phase][0];
            take_rate  = rates[n / phase][1];
        }
        bool    write_valid = rng.below(8) < write_rate, take_ready = rng.below(8) < take_rate, took = false;
        uint8_t byte = pattern_byte(written), out = 0;
        full_cycles += top->count == BYTES;
        empty_cycles += top->count == 0;
        bool stored = cycle(write_valid, byte, take_ready, &took, &out);
        written += stored;
        if (took) {
            errors += out != pattern_byte(taken);
            taken++;
        }
        both += stored && took;
    }
    TB_CHECK_EQ(errors, 0);
    TB_CHECK_EQ(written - taken, top->count);
    TB_CHECK(full_cycles > 100 && empty_cycles > 100 && both > 1000);
    TB_CHECK(written > 2 * (size_t)BYTES);
    std::printf("    %zu bytes through; full in %zu cycles, empty in %zu, a write and a take together in %zu\n", taken,
                full_cycles, empty_cycles, both);
}

// A byte written can be taken in the second cycle after, and not before.
static void test_latency()
{
    init();
    TB_CHECK(cycle(true, 0x5A, true));   // written; nothing to take yet
    bool    took = true;
    uint8_t out  = 0;
    cycle(false, 0, true, &took, &out);   // the memory's read of it
    TB_CHECK(!took);
    cycle(false, 0, true, &took, &out);
    TB_CHECK(took);
    TB_CHECK_EQ(out, 0x5A);
    // A full FIFO: the cycle after a take, a byte fits again.
    init();
    std::vector<uint8_t> in(BYTES, 0x33);
    TB_CHECK_EQ(write(in.data(), BYTES), (size_t)BYTES);
    cycle(false, 0, false);
    TB_CHECK(!cycle(true, 1, true, &took, &out));   // the take makes room, seen a cycle later
    TB_CHECK(took);
    TB_CHECK(cycle(true, 2, false));
}

// A reset in the middle empties the FIFO.
static void test_reset()
{
    init();
    uint8_t in[3] = {9, 8, 7}, out[3];
    write(in, 3);
    init();
    TB_CHECK_EQ(take(out, 3), 0);
    in[0] = 6;
    write(in, 1);
    TB_CHECK_EQ(take(out, 3), 1);
    TB_CHECK_EQ(out[0], 6);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vapp_fifo{tb::context.get()};
    clock_ = new tb::Clock<Vapp_fifo>(*top);
    std::printf("    app_fifo built with BYTES = %d\n", (int)BYTES);
    noise.fill(mem.data(), mem.size());   // the memory starts as garbage

    tb::run("test_init_empty", test_init_empty);
    tb::run("test_write_then_take", test_write_then_take);
    tb::run("test_partial_take", test_partial_take);
    tb::run("test_write_when_full", test_write_when_full);
    tb::run("test_wrap", test_wrap);
    tb::run("test_counter_wrap", test_counter_wrap);
    tb::run("test_zero_length", test_zero_length);
    tb::run("test_mismatched_chunks_across_wraps", test_mismatched_chunks_across_wraps);
    tb::run("test_both_sides_at_once", test_both_sides_at_once);
    tb::run("test_latency", test_latency);
    tb::run("test_reset", test_reset);

    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
