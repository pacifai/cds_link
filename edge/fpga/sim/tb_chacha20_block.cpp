// tb_chacha20_block.cpp -- rtl/prim/chacha20_block.sv against chacha20_block in
// core/primitives/src/chacha20.c: the RFC 8439 vectors, random inputs, the counter's extremes,
// the handshake, and the wipes.

#include <cstring>

#include "Vchacha20_block.h"
#include "Vchacha20_block___024root.h"
#include "tb_common.h"

extern "C" {
#include "chacha20.h"
}

static Vchacha20_block                  *top;
static tb::Clock<Vchacha20_block>       *clock_;

static const uint64_t BLOCK_LIMIT = 1000;   // cycles allowed for one block

static void idle()
{
    top->start = 0;
    top->wipe  = 0;
}

static void set_inputs(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12])
{
    tb::set_bytes(top->key, key, CHACHA20_KEY_BYTES);
    top->counter = counter;
    tb::set_bytes(top->nonce, nonce, CHACHA20_NONCE_BYTES);
}

// Computes one block with the RTL.  Returns the number of cycles from the clock edge that takes
// `start` to the edge after which `done` is high.
static uint64_t rtl_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t block[64])
{
    set_inputs(key, counter, nonce);
    top->start = 1;
    clock_->tick();
    top->start = 0;
    TB_CHECK(top->busy);
    uint64_t cycles = 1 + TB_UNTIL(*clock_, top->done, BLOCK_LIMIT);
    TB_CHECK(top->busy);
    tb::get_bytes(block, top->block, CHACHA20_BLOCK_BYTES);

    // The cycle of done is the last busy cycle: a start in it is ignored.
    top->start = 1;
    clock_->tick();
    top->start = 0;
    TB_CHECK(!top->busy);
    TB_CHECK(!top->done);
    return cycles;
}

// The state words the C clears with secure_zero are zero once the block is done.  These are
// Verilator's internal names: it keeps x as an array and splits initial_state into 16 words.
#define INITIAL_STATE(n) top->rootp->chacha20_block__DOT__initial_state__BRA__##n##__KET__
static void check_state_cleared()
{
    for (int w = 0; w < 16; w++) {
        TB_CHECK_EQ(top->rootp->chacha20_block__DOT__x[w], 0);
    }
    const uint32_t initial_state[16] = {
        INITIAL_STATE(0),  INITIAL_STATE(1),  INITIAL_STATE(2),  INITIAL_STATE(3),
        INITIAL_STATE(4),  INITIAL_STATE(5),  INITIAL_STATE(6),  INITIAL_STATE(7),
        INITIAL_STATE(8),  INITIAL_STATE(9),  INITIAL_STATE(10), INITIAL_STATE(11),
        INITIAL_STATE(12), INITIAL_STATE(13), INITIAL_STATE(14), INITIAL_STATE(15),
    };
    for (int w = 0; w < 16; w++) {
        TB_CHECK_EQ(initial_state[w], 0);
    }
}

// Lower-case hex to bytes; returns the number of bytes.
static size_t hex(const char *text, uint8_t *out)
{
    size_t n = 0;
    for (; text[0] != '\0' && text[1] != '\0'; text += 2) {
        unsigned value;
        std::sscanf(text, "%2x", &value);
        out[n++] = (uint8_t)value;
    }
    return n;
}

// RFC 8439 section 2.3.2.
static void test_rfc8439_2_3_2()
{
    uint8_t key[32], nonce[12], expected[64], block[64];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    hex("000000090000004a00000000", nonce);
    hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
        expected);
    uint64_t cycles = rtl_block(key, 1, nonce, block);
    TB_CHECK_BYTES(block, expected, 64);
    check_state_cleared();
    tb::report_cycles("chacha20 block", cycles);
}

// RFC 8439 Appendix A.4: block 0 under three keys (the Poly1305 one-time keys).
static void test_rfc8439_a4()
{
    static const struct { const char *key, *nonce, *otk; } cases[] = {
        { "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000",
          "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7" },
        { "0000000000000000000000000000000000000000000000000000000000000001", "000000000000000000000002",
          "ecfa254f845f647473d3cb140da9e87606cb33066c447b87bc2666dde3fbb739" },
        { "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", "000000000000000000000002",
          "965e3bc6f9ec7ed9560808f4d229f94b137ff275ca9b3fcbdd59deaad23310ae" },
    };
    for (const auto &c : cases) {
        uint8_t key[32], nonce[12], expected[32], block[64];
        hex(c.key, key);
        hex(c.nonce, nonce);
        hex(c.otk, expected);
        rtl_block(key, 0, nonce, block);
        TB_CHECK_BYTES(block, expected, 32);
    }
}

// Compares the RTL with the C for random keys, counters and nonces.
static void test_random_vs_c()
{
    tb::Rng rng(11);
    for (int n = 0; n < 500; n++) {
        uint8_t key[32], nonce[12], got[64], want[64];
        rng.fill(key, sizeof key);
        rng.fill(nonce, sizeof nonce);
        uint32_t counter = rng.u32();
        chacha20_block(key, counter, nonce, want);
        rtl_block(key, counter, nonce, got);
        TB_CHECK_BYTES(got, want, 64);
        check_state_cleared();
        if (tb::checks_failed > 10) {
            return;
        }
    }
}

// The counter's extremes: 0 (the AEAD's MAC key), 1 (its first message block) and 0xffffffff.
static void test_counter_extremes()
{
    tb::Rng        rng(12);
    const uint32_t counters[] = {0, 1, 0xffffffffu};
    for (uint32_t counter : counters) {
        uint8_t key[32], nonce[12], got[64], want[64];
        rng.fill(key, sizeof key);
        rng.fill(nonce, sizeof nonce);
        chacha20_block(key, counter, nonce, want);
        rtl_block(key, counter, nonce, got);
        TB_CHECK_MSG(std::memcmp(got, want, 64) == 0, "counter 0x%08x differs from the C", counter);
    }
}

// The handshake: when busy and done are high, that a start while busy is ignored, that the block is
// held until the next start, and what wipe and reset clear.
static void test_handshake()
{
    tb::Rng rng(13);
    uint8_t key[32], nonce[12], other_key[32], got[64], want[64], zeros[64] = {0};
    rng.fill(key, sizeof key);
    rng.fill(nonce, sizeof nonce);
    rng.fill(other_key, sizeof other_key);
    chacha20_block(key, 7, nonce, want);

    // While the module is idle, nothing changes without a start.
    clock_->ticks(3);
    TB_CHECK(!top->busy);
    TB_CHECK(!top->done);

    // busy is high from the cycle after start.  A second start while busy, with other inputs, is
    // ignored.
    set_inputs(key, 7, nonce);
    top->start = 1;
    top->eval();
    TB_CHECK(!top->busy);
    clock_->tick();
    TB_CHECK(top->busy);
    set_inputs(other_key, 8, nonce);
    clock_->ticks(5);
    clock_->tick();   // start still high: ignored
    top->start = 0;
    uint64_t done_cycles = 0;
    int      done_pulses = 0;
    for (int n = 0; n < 200; n++) {
        if (top->done) {
            done_pulses++;
            TB_CHECK(top->busy);   // done is the last busy cycle
            tb::get_bytes(got, top->block, 64);
            TB_CHECK_BYTES(got, want, 64);
            done_cycles = (uint64_t)n;
        }
        clock_->tick();
    }
    TB_CHECK_EQ(done_pulses, 1);
    TB_CHECK(done_cycles != 0);
    TB_CHECK(!top->busy);

    // The block is held while the module is idle, whatever the inputs do.
    rng.fill(key, sizeof key);
    set_inputs(key, 99, nonce);
    clock_->ticks(10);
    tb::get_bytes(got, top->block, 64);
    TB_CHECK_BYTES(got, want, 64);

    // wipe clears the block in one cycle.
    top->wipe = 1;
    clock_->tick();
    top->wipe = 0;
    tb::get_bytes(got, top->block, 64);
    TB_CHECK_BYTES(got, zeros, 64);

    // A wipe while a block is computed clears the block held from before, and the new block is
    // still right.
    rtl_block(key, 7, nonce, got);
    set_inputs(key, 8, nonce);
    top->start = 1;
    clock_->tick();
    top->start = 0;
    clock_->ticks(20);
    top->wipe = 1;
    clock_->tick();
    top->wipe = 0;
    TB_CHECK(top->busy);
    tb::get_bytes(got, top->block, 64);
    TB_CHECK_BYTES(got, zeros, 64);
    TB_UNTIL(*clock_, top->done, BLOCK_LIMIT);
    tb::get_bytes(got, top->block, 64);
    chacha20_block(key, 8, nonce, want);
    TB_CHECK_BYTES(got, want, 64);
    clock_->tick();

    // Reset clears the block and stops a block in progress.
    rtl_block(key, 1, nonce, got);
    top->start = 1;
    clock_->tick();
    top->start = 0;
    clock_->ticks(10);
    clock_->reset();
    TB_CHECK(!top->busy);
    tb::get_bytes(got, top->block, 64);
    TB_CHECK_BYTES(got, zeros, 64);
    check_state_cleared();

    // The block after the reset is right.
    rtl_block(key, 1, nonce, got);
    chacha20_block(key, 1, nonce, want);
    TB_CHECK_BYTES(got, want, 64);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vchacha20_block{tb::context.get()};
    clock_ = new tb::Clock<Vchacha20_block>(*top);
    idle();
    clock_->reset();
    tb::run("test_rfc8439_2_3_2", test_rfc8439_2_3_2);
    tb::run("test_rfc8439_a4", test_rfc8439_a4);
    tb::run("test_random_vs_c", test_random_vs_c);
    tb::run("test_counter_extremes", test_counter_extremes);
    tb::run("test_handshake", test_handshake);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
