// tb_chacha20_block_ref.cpp -- rtl/prim/chacha20_block.sv against an independent ChaCha core,
// secworks/chacha (ref/secworks_chacha, through the wrapper ref/chacha20_block_ref.sv), and the C
// in core/primitives/src/chacha20.c. Every input goes to all three, and the three blocks must be
// the same.
//
// The reference implements the original ChaCha, with a 64-bit counter and a 64-bit IV. The wrapper
// maps the 32-bit counter and the 96-bit nonce of RFC 8439 onto them. A mistake in that mapping
// would look like a mistake in the RTL, so one test changes a single bit of the key, the counter
// or the nonce at a time, and another checks the reference alone against the RFC's example.
//
// tb_chacha20_block.cpp tests the handshake and the wiping of chacha20_block.sv. This testbench
// tests the blocks it computes.

#include <cstring>

#include "Vchacha20_block_ref.h"
#include "tb_common.h"

extern "C" {
#include "chacha20.h"
}

static Vchacha20_block_ref            *top;
static tb::Clock<Vchacha20_block_ref> *clock_;

// Cycles to wait for a block before reporting a time-out. A block takes under 100.
static const uint64_t WAIT_LIMIT = 1000;

static void idle()
{
    top->start    = 0;
    top->wipe     = 0;
    top->ref_init = 0;
}

// Converts a hex string to bytes; returns the number of bytes.
static size_t from_hex(const char *hex, uint8_t *bytes)
{
    size_t n = 0;
    for (; hex[0] != 0 && hex[1] != 0; hex += 2) {
        unsigned v;
        std::sscanf(hex, "%2x", &v);
        bytes[n++] = (uint8_t)v;
    }
    return n;
}

// ---------------------------------------------------------------------------------------------
// One block from each of the three.

// chacha20_block.sv. Returns the cycles from the edge that takes start to the edge after which
// done is high, as tb_chacha20_block.cpp counts them.
static uint64_t rtl_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t block[64])
{
    tb::set_bytes(top->key, key, CHACHA20_KEY_BYTES);
    top->counter = counter;
    tb::set_bytes(top->nonce, nonce, CHACHA20_NONCE_BYTES);
    top->start = 1;
    clock_->tick();
    top->start      = 0;
    uint64_t cycles = 1 + TB_UNTIL(*clock_, top->done, WAIT_LIMIT);
    tb::get_bytes(block, top->block, CHACHA20_BLOCK_BYTES);
    clock_->tick();
    return cycles;
}

// The reference core. Its inputs stay as set here until the block is valid, because the core reads
// them while it works. Returns the cycles from the edge that takes ref_init to the edge after
// which ref_block_valid is high.
static uint64_t ref_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t block[64])
{
    if (!top->ref_ready && TB_UNTIL(*clock_, top->ref_ready, WAIT_LIMIT) == 0) {
        return 0;
    }
    tb::set_bytes(top->ref_key, key, CHACHA20_KEY_BYTES);
    top->ref_counter = counter;
    tb::set_bytes(top->ref_nonce, nonce, CHACHA20_NONCE_BYTES);
    top->ref_init = 1;
    clock_->tick();
    top->ref_init   = 0;
    uint64_t cycles = 1 + TB_UNTIL(*clock_, top->ref_block_valid, WAIT_LIMIT);
    tb::get_bytes(block, top->ref_block, CHACHA20_BLOCK_BYTES);
    return cycles;
}

// Runs all three on one input and compares the three blocks.
static void check_three(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12])
{
    uint8_t rtl[64], ref[64], c[64];
    rtl_block(key, counter, nonce, rtl);
    ref_block(key, counter, nonce, ref);
    chacha20_block(key, counter, nonce, c);
    TB_CHECK_BYTES(rtl, ref, CHACHA20_BLOCK_BYTES);   // chacha20_block.sv against the reference
    TB_CHECK_BYTES(ref, c, CHACHA20_BLOCK_BYTES);     // the reference against the C
}

// ---------------------------------------------------------------------------------------------
// Tests.

// The reference core and its wrapper, without the other two, give the example of RFC 8439 section
// 2.3.2. This shows that the reference is right on a published answer before the other tests rely
// on it.
static void test_ref_rfc8439_2_3_2()
{
    uint8_t key[32], nonce[12], want[64], got[64];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    from_hex("000000090000004a00000000", nonce);
    from_hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
             "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
             want);
    ref_block(key, 1, nonce, got);
    TB_CHECK_BYTES(got, want, CHACHA20_BLOCK_BYTES);
    check_three(key, 1, nonce);
}

// 20,000 random keys, counters and nonces.
static void test_random_vs_ref()
{
    tb::Rng rng(51);
    uint8_t key[32], nonce[12];
    for (int n = 0; n < 20000; n++) {
        rng.fill(key, sizeof key);
        rng.fill(nonce, sizeof nonce);
        check_three(key, rng.u32(), nonce);
        if (tb::checks_failed > 5) {
            return;
        }
    }
}

// From one random input, each single bit of the key, the counter and the nonce changed in turn:
// 384 inputs. A byte or a word placed wrongly, in the RTL or in the wrapper, makes this test fail.
static void test_one_bit_at_a_time()
{
    tb::Rng rng(52);
    uint8_t key[32], nonce[12];
    rng.fill(key, sizeof key);
    rng.fill(nonce, sizeof nonce);
    uint32_t counter = rng.u32();
    for (int bit = 0; bit < 8 * 32; bit++) {
        key[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        check_three(key, counter, nonce);
        key[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    }
    for (int bit = 0; bit < 32; bit++) {
        check_three(key, counter ^ (1u << bit), nonce);
    }
    for (int bit = 0; bit < 8 * 12; bit++) {
        nonce[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        check_three(key, counter, nonce);
        nonce[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    }
}

// The smallest and largest counters, with a key and a nonce of all zeros, of all ones and at
// random. The counter of RFC 8439 is the low half of the reference's 64-bit counter, so the
// largest value also shows that nothing carries into the nonce.
static void test_counter_and_fill_extremes()
{
    static const uint32_t counters[] = {0, 1, 2, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff};
    tb::Rng               rng(53);
    uint8_t               key[32], nonce[12];
    for (int fill = 0; fill < 3; fill++) {
        if (fill == 2) {
            rng.fill(key, sizeof key);
            rng.fill(nonce, sizeof nonce);
        } else {
            std::memset(key, fill == 0 ? 0x00 : 0xff, sizeof key);
            std::memset(nonce, fill == 0 ? 0x00 : 0xff, sizeof nonce);
        }
        for (uint32_t counter : counters) {
            check_three(key, counter, nonce);
        }
    }
}

// Prints the number of cycles each core takes for one block.
static void test_cycles()
{
    tb::Rng rng(54);
    uint8_t key[32], nonce[12], block[64];
    rng.fill(key, sizeof key);
    rng.fill(nonce, sizeof nonce);
    uint64_t rtl = rtl_block(key, 1, nonce, block);
    uint64_t ref = ref_block(key, 1, nonce, block);
    TB_CHECK(rtl != 0 && ref != 0);
    tb::report_cycles("chacha20 block", rtl);
    tb::report_cycles("reference core block", ref);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vchacha20_block_ref{tb::context.get()};
    clock_ = new tb::Clock<Vchacha20_block_ref>(*top);
    idle();
    clock_->reset();
    tb::run("test_ref_rfc8439_2_3_2", test_ref_rfc8439_2_3_2);
    tb::run("test_random_vs_ref", test_random_vs_ref);
    tb::run("test_one_bit_at_a_time", test_one_bit_at_a_time);
    tb::run("test_counter_and_fill_extremes", test_counter_and_fill_extremes);
    tb::run("test_cycles", test_cycles);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
