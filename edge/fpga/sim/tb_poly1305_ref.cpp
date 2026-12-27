// tb_poly1305_ref.cpp -- rtl/prim/poly1305.sv against an independent Poly1305 core,
// secworks/poly1305 (ref/secworks_poly1305, through the wrapper ref/poly1305_ref.sv), and the C in
// core/primitives/src/poly1305.c. Every key and message goes to all three, and the three tags must
// be the same.
//
// The three do the arithmetic differently: poly1305.sv and the C use five 26-bit limbs, and the
// reference uses 32-bit words. If the C had a mistake in a carry or in the last reduction, the RTL
// would copy it, and the two would still agree with each other; the reference would not agree with
// them. The tests that fill the key and the message with ones aim at those carries.
//
// tb_poly1305.cpp tests the handshake and the wiping of poly1305.sv. This testbench tests the tags
// it computes.

#include <cstring>
#include <vector>

#include "Vpoly1305_ref.h"
#include "tb_common.h"

extern "C" {
#include "poly1305.h"
}

static Vpoly1305_ref            *top;
static tb::Clock<Vpoly1305_ref> *clock_;

// Cycles to wait for one step of either core before reporting a time-out. A step takes under 100.
static const uint64_t WAIT_LIMIT = 1000;

static void idle()
{
    top->init        = 0;
    top->block_valid = 0;
    top->finish      = 0;
    top->wipe        = 0;
    top->ref_init    = 0;
    top->ref_next    = 0;
    top->ref_finish  = 0;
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
// The tag of one message from each of the three.

// poly1305.sv, as tb_poly1305.cpp drives it: init, the message in 16-byte blocks with a shorter
// last block, then finish. The bytes of the block signal past a short block are random, because
// the module must ignore them. Returns the cycles the blocks took, from the first to the last.
static uint64_t rtl_poly1305(const uint8_t key[32], const uint8_t *msg, size_t length, uint8_t tag[16],
                             tb::Rng &rng)
{
    TB_UNTIL(*clock_, top->block_ready, WAIT_LIMIT);
    tb::set_bytes(top->key, key, POLY1305_KEY_BYTES);
    top->init = 1;
    clock_->tick();
    top->init      = 0;
    uint64_t begin = clock_->cycles;
    for (size_t offset = 0; offset < length; offset += POLY1305_BLOCK_BYTES) {
        size_t  take = length - offset < POLY1305_BLOCK_BYTES ? length - offset : POLY1305_BLOCK_BYTES;
        uint8_t bytes[POLY1305_BLOCK_BYTES];
        rng.fill(bytes, sizeof bytes);
        std::memcpy(bytes, msg + offset, take);
        tb::set_bytes(top->block, bytes, POLY1305_BLOCK_BYTES);
        top->block_bytes = (uint8_t)take;
        top->block_valid = 1;
        clock_->tick();
        top->block_valid = 0;
        TB_UNTIL(*clock_, top->block_ready, WAIT_LIMIT);
    }
    uint64_t cycles = clock_->cycles - begin;
    top->finish     = 1;
    clock_->tick();
    top->finish = 0;
    TB_UNTIL(*clock_, top->done, WAIT_LIMIT);
    tb::get_bytes(tag, top->tag, POLY1305_TAG_BYTES);
    clock_->tick();
    return cycles;
}

// One pulse to the reference, then the wait until it is ready again.
static void ref_step(CData &pulse)
{
    pulse = 1;
    clock_->tick();
    pulse = 0;
    if (!top->ref_ready) {
        TB_UNTIL(*clock_, top->ref_ready, WAIT_LIMIT);
    }
}

// The reference core: ref_init with the key, ref_next with each block, then ref_finish. The unused
// bytes of a short block are zero, as the wrapper requires. Returns the cycles the blocks took.
static uint64_t ref_poly1305(const uint8_t key[32], const uint8_t *msg, size_t length, uint8_t tag[16])
{
    if (!top->ref_ready && TB_UNTIL(*clock_, top->ref_ready, WAIT_LIMIT) == 0) {
        return 0;
    }
    tb::set_bytes(top->ref_key, key, POLY1305_KEY_BYTES);
    ref_step(top->ref_init);
    uint64_t begin = clock_->cycles;
    for (size_t offset = 0; offset < length; offset += POLY1305_BLOCK_BYTES) {
        size_t  take = length - offset < POLY1305_BLOCK_BYTES ? length - offset : POLY1305_BLOCK_BYTES;
        uint8_t bytes[POLY1305_BLOCK_BYTES] = {0};
        std::memcpy(bytes, msg + offset, take);
        tb::set_bytes(top->ref_block, bytes, POLY1305_BLOCK_BYTES);
        top->ref_block_bytes = (uint8_t)take;
        ref_step(top->ref_next);
    }
    uint64_t cycles = clock_->cycles - begin;
    ref_step(top->ref_finish);
    tb::get_bytes(tag, top->ref_tag, POLY1305_TAG_BYTES);
    return cycles;
}

// Runs all three on one key and message and compares the three tags.
static void check_three(const uint8_t key[32], const uint8_t *msg, size_t length, tb::Rng &rng)
{
    uint8_t rtl[16], ref[16], c[16];
    rtl_poly1305(key, msg, length, rtl, rng);
    ref_poly1305(key, msg, length, ref);
    poly1305(key, msg, length, c);
    TB_CHECK_BYTES(rtl, ref, POLY1305_TAG_BYTES);   // poly1305.sv against the reference
    TB_CHECK_BYTES(ref, c, POLY1305_TAG_BYTES);     // the reference against the C
    if (tb::checks_failed != 0) {
        std::printf("    for a %zu-byte message\n", length);
    }
}

// ---------------------------------------------------------------------------------------------
// Tests.

// The reference core and its wrapper, without the other two, give the example of RFC 8439 section
// 2.5.2. This shows that the reference is right on a published answer before the other tests rely
// on it.
static void test_ref_rfc8439_2_5_2()
{
    static const char message[] = "Cryptographic Forum Research Group";
    tb::Rng           rng(60);
    uint8_t           key[32], want[16], got[16];
    from_hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key);
    from_hex("a8061dc1305136c6c22b8baf0c0127a9", want);
    ref_poly1305(key, (const uint8_t *)message, sizeof message - 1, got);
    TB_CHECK_BYTES(got, want, POLY1305_TAG_BYTES);
    check_three(key, (const uint8_t *)message, sizeof message - 1, rng);
}

// Every length from 0 to 200 bytes, with four random keys and messages for each: no block, one short
// block, whole blocks, and whole blocks with a short one after them.
static void test_every_length_vs_ref()
{
    tb::Rng rng(61);
    uint8_t key[32], msg[200];
    for (size_t length = 0; length <= sizeof msg; length++) {
        for (int sample = 0; sample < 4; sample++) {
            rng.fill(key, sizeof key);
            rng.fill(msg, sizeof msg);
            check_three(key, msg, length, rng);
            if (tb::checks_failed > 5) {
                return;
            }
        }
    }
}

// 3,000 random keys and messages of up to 2,000 bytes.
static void test_random_vs_ref()
{
    tb::Rng              rng(62);
    uint8_t              key[32];
    std::vector<uint8_t> msg(2000);
    for (int n = 0; n < 3000; n++) {
        size_t length = rng.below((uint32_t)msg.size() + 1);
        rng.fill(key, sizeof key);
        rng.fill(msg.data(), length);
        check_three(key, msg.data(), length, rng);
        if (tb::checks_failed > 5) {
            return;
        }
    }
}

// Keys and messages of all zeros and of all ones, in every combination, at lengths around one, two
// and four blocks. A message of ones makes every block as large as it can be, and a key of ones
// makes r and s as large as the clamp allows, so the sums and the carries reach their largest
// values, and the running value ends at or above 2^130 - 5 more often than at random.
static void test_extreme_values_vs_ref()
{
    static const size_t  lengths[] = {1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 256};
    tb::Rng              rng(63);
    uint8_t              key[32];
    std::vector<uint8_t> msg(256);
    for (int key_fill = 0; key_fill < 3; key_fill++) {
        for (int msg_fill = 0; msg_fill < 3; msg_fill++) {
            for (size_t length : lengths) {
                if (key_fill == 2) {
                    rng.fill(key, sizeof key);
                } else {
                    std::memset(key, key_fill == 0 ? 0x00 : 0xff, sizeof key);
                }
                if (msg_fill == 2) {
                    rng.fill(msg.data(), msg.size());
                } else {
                    std::memset(msg.data(), msg_fill == 0 ? 0x00 : 0xff, msg.size());
                }
                check_three(key, msg.data(), length, rng);
            }
        }
    }
}

// From one random key and a 40-byte message, each single bit of the key changed in turn: 256 keys.
// A byte of the key placed wrongly, or a wrong bit in the clamp of r, makes this test fail.
static void test_one_key_bit_at_a_time()
{
    tb::Rng rng(64);
    uint8_t key[32], msg[40];
    rng.fill(key, sizeof key);
    rng.fill(msg, sizeof msg);
    for (int bit = 0; bit < 8 * 32; bit++) {
        key[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        check_three(key, msg, sizeof msg, rng);
        key[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    }
}

// Prints the number of cycles each core takes for a block, measured over a message of 100 blocks.
static void test_cycles()
{
    tb::Rng              rng(65);
    uint8_t              key[32], tag[16];
    std::vector<uint8_t> msg(100 * POLY1305_BLOCK_BYTES);
    rng.fill(key, sizeof key);
    rng.fill(msg.data(), msg.size());
    uint64_t rtl = rtl_poly1305(key, msg.data(), msg.size(), tag, rng);
    uint64_t ref = ref_poly1305(key, msg.data(), msg.size(), tag);
    TB_CHECK(rtl != 0 && ref != 0);
    tb::report_cycles("poly1305 per block, 100-block message", rtl / 100);
    tb::report_cycles("reference core per block, 100-block message", ref / 100);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vpoly1305_ref{tb::context.get()};
    clock_ = new tb::Clock<Vpoly1305_ref>(*top);
    idle();
    clock_->reset();
    tb::run("test_ref_rfc8439_2_5_2", test_ref_rfc8439_2_5_2);
    tb::run("test_every_length_vs_ref", test_every_length_vs_ref);
    tb::run("test_random_vs_ref", test_random_vs_ref);
    tb::run("test_extreme_values_vs_ref", test_extreme_values_vs_ref);
    tb::run("test_one_key_bit_at_a_time", test_one_key_bit_at_a_time);
    tb::run("test_cycles", test_cycles);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
