// tb_ram.cpp -- rtl/prim/ram.sv: write strobes, read timing, a read and a write of the same address
// in one cycle, and random traffic compared with a C++ array.
//
// The Makefile builds the memory with RAM_WORDS words (not a power of two, so that the address
// is wider than the memory needs) and passes the same number here.

#include "Vram.h"
#include "tb_common.h"

#ifndef RAM_WORDS
#error "RAM_WORDS must be defined by the Makefile"
#endif

static Vram                   *top;
static tb::Clock<Vram>        *clock_;
static uint32_t                model[RAM_WORDS];   // what the memory should hold

static void idle()
{
    top->wr_en = 0;
    top->rd_en = 0;
}

// Writes one word through the write port, in one cycle, and into the model.
static void write(uint32_t addr, uint32_t data, uint8_t strb)
{
    top->wr_en   = 1;
    top->wr_addr = addr;
    top->wr_data = data;
    top->wr_strb = strb;
    clock_->tick();
    top->wr_en = 0;
    for (int n = 0; n < 4; n++) {
        if (strb >> n & 1) {
            model[addr] = (model[addr] & ~(0xFFu << 8 * n)) | (data & 0xFFu << 8 * n);
        }
    }
}

// Reads one word: rd_en for one cycle, then rd_data.
static uint32_t read(uint32_t addr)
{
    top->rd_en   = 1;
    top->rd_addr = addr;
    clock_->tick();
    top->rd_en = 0;
    return top->rd_data;
}

// Fills every word with a known value, so later reads have something to compare with.
static void fill_all(tb::Rng &rng)
{
    for (uint32_t addr = 0; addr < RAM_WORDS; addr++) {
        write(addr, rng.u32(), 0xF);
    }
}

static void test_reset_clears_rd_data_only()
{
    tb::Rng rng(1);
    fill_all(rng);
    TB_CHECK_EQ(read(1), model[1]);
    clock_->reset();
    TB_CHECK_EQ(top->rd_data, 0);

    // The reset clears the read register alone: every word still holds what was written.  (So the
    // owner of a memory of secrets must clear it, or keep it from being read, after a reset.)
    for (uint32_t addr = 0; addr < RAM_WORDS; addr++) {
        TB_CHECK_EQ(read(addr), model[addr]);
    }
}

// Each of the 16 strobe patterns replaces exactly the bytes it selects.
static void test_every_strobe()
{
    for (uint8_t strb = 0; strb < 16; strb++) {
        uint32_t addr = strb % RAM_WORDS;
        write(addr, 0x01234567u, 0xF);
        write(addr, 0xA5B6C7D8u, strb);
        uint32_t want = 0;
        for (int n = 0; n < 4; n++) {
            want |= (strb >> n & 1 ? 0xA5B6C7D8u : 0x01234567u) & 0xFFu << 8 * n;
        }
        TB_CHECK_EQ(model[addr], want);
        uint32_t got = read(addr);
        TB_CHECK_MSG(got == want, "strobe 0x%x: got 0x%08x, want 0x%08x", strb, got, want);
    }
}

// rd_data changes only at the edge after rd_en, and holds while rd_en is low.
static void test_read_timing()
{
    write(3, 0x33333333u, 0xF);
    write(5, 0x55555555u, 0xF);
    TB_CHECK_EQ(read(5), 0x55555555u);

    top->rd_en   = 1;
    top->rd_addr = 3;
    top->eval();
    TB_CHECK_EQ(top->rd_data, 0x55555555u);   // not before the edge
    uint64_t start = clock_->cycles;
    clock_->tick();
    TB_CHECK_EQ(top->rd_data, 0x33333333u);   // the cycle after rd_en
    tb::report_cycles("read latency", clock_->cycles - start);

    top->rd_en   = 0;
    top->rd_addr = 5;
    clock_->ticks(3);
    TB_CHECK_EQ(top->rd_data, 0x33333333u);   // held while rd_en is low
    write(3, 0x99999999u, 0xF);
    clock_->ticks(2);
    TB_CHECK_EQ(top->rd_data, 0x33333333u);   // a write to the word does not change the held copy
    TB_CHECK_EQ(read(3), 0x99999999u);
}

// A read and a write of one address in one cycle: the read returns the old word.
static void test_read_during_write()
{
    write(7, 0x11223344u, 0xF);
    top->wr_en   = 1;
    top->wr_addr = 7;
    top->wr_data = 0xAABBCCDDu;
    top->wr_strb = 0x5;
    top->rd_en   = 1;
    top->rd_addr = 7;
    clock_->tick();
    idle();
    TB_CHECK_EQ(top->rd_data, 0x11223344u);
    TB_CHECK_EQ(read(7), 0x11BB33DDu);
    model[7] = 0x11BB33DDu;
}

// Random writes and reads, every cycle compared with the model.
static void test_random_traffic()
{
    tb::Rng rng(2);
    fill_all(rng);
    uint32_t want_rd = read(0);
    for (int cycle = 0; cycle < 200000; cycle++) {
        bool     wr = rng.below(2) != 0, rd = rng.below(2) != 0;
        uint32_t wr_addr = rng.below(RAM_WORDS), rd_addr = rng.below(RAM_WORDS);
        uint32_t data = rng.u32();
        uint8_t  strb = (uint8_t)rng.below(16);
        top->wr_en   = wr;
        top->wr_addr = wr_addr;
        top->wr_data = data;
        top->wr_strb = strb;
        top->rd_en   = rd;
        top->rd_addr = rd_addr;
        if (rd) {
            want_rd = model[rd_addr];   // the word before this cycle's write
        }
        if (wr) {
            for (int n = 0; n < 4; n++) {
                if (strb >> n & 1) {
                    model[wr_addr] = (model[wr_addr] & ~(0xFFu << 8 * n)) | (data & 0xFFu << 8 * n);
                }
            }
        }
        clock_->tick();
        TB_CHECK_MSG(top->rd_data == want_rd, "cycle %d: rd_data 0x%08x, want 0x%08x", cycle, top->rd_data,
                     want_rd);
        if (tb::checks_failed > 10) {
            return;
        }
    }
    idle();
    for (uint32_t addr = 0; addr < RAM_WORDS; addr++) {
        TB_CHECK_EQ(read(addr), model[addr]);
    }
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vram{tb::context.get()};
    clock_ = new tb::Clock<Vram>(*top);
    idle();
    clock_->reset();
    tb::run("test_reset_clears_rd_data_only", test_reset_clears_rd_data_only);
    tb::run("test_every_strobe", test_every_strobe);
    tb::run("test_read_timing", test_read_timing);
    tb::run("test_read_during_write", test_read_during_write);
    tb::run("test_random_traffic", test_random_traffic);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
