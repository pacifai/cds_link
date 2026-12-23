// tb_poly1305.cpp -- rtl/prim/poly1305.sv against poly1305() in core/primitives/src/poly1305.c:
// the RFC 8439 vectors and edge cases, random keys and messages, the handshake, and the wipes.
//
// The testbench does the 16-byte framing that poly1305_update does with ctx->block: it hands the
// module 16-byte blocks and a last one of 1 to 15 bytes.

#include <cstring>

#include "Vpoly1305.h"
#include "Vpoly1305___024root.h"
#include "tb_common.h"

extern "C" {
#include "poly1305.h"
}

static Vpoly1305                 *top;
static tb::Clock<Vpoly1305>      *clock_;

static const uint64_t STEP_LIMIT = 1000;   // cycles allowed for one block or the finish

static void idle()
{
    top->init        = 0;
    top->block_valid = 0;
    top->finish      = 0;
    top->wipe        = 0;
}

static void rtl_init(const uint8_t key[32])
{
    TB_CHECK(top->block_ready);
    tb::set_bytes(top->key, key, POLY1305_KEY_BYTES);
    top->init = 1;
    clock_->tick();
    top->init = 0;
}

// Hands one block of 1 to 16 bytes to the module; bytes past `length` in the signal are garbage,
// which the module must ignore.  Returns the cycles from the edge that takes the block to the
// edge after which block_ready is high again.
static uint64_t rtl_block(const uint8_t *data, size_t length, tb::Rng &rng)
{
    uint8_t bytes[16];
    rng.fill(bytes, sizeof bytes);
    std::memcpy(bytes, data, length);
    TB_UNTIL(*clock_, top->block_ready, STEP_LIMIT);
    tb::set_bytes(top->block, bytes, POLY1305_BLOCK_BYTES);
    top->block_bytes = (uint8_t)length;
    top->block_valid = 1;
    clock_->tick();
    top->block_valid = 0;
    TB_CHECK(!top->block_ready);
    uint64_t cycles = 1 + TB_UNTIL(*clock_, top->block_ready, STEP_LIMIT);
    return cycles;
}

// Gives the finish pulse.  Returns the number of cycles from the clock edge that takes it to the
// edge after which done is high.
static uint64_t rtl_finish(uint8_t tag[16])
{
    TB_CHECK(top->block_ready);
    top->finish = 1;
    clock_->tick();
    top->finish = 0;
    TB_CHECK(!top->block_ready);
    uint64_t cycles = 1 + TB_UNTIL(*clock_, top->done, STEP_LIMIT);
    tb::get_bytes(tag, top->tag, POLY1305_TAG_BYTES);

    // The module is not ready in the cycle of done: an init given in it is ignored.  (If it were
    // taken, the callers' check_context_cleared would find the key in r and s.)
    uint8_t ignored_key[32];
    std::memset(ignored_key, 0xa5, sizeof ignored_key);
    tb::set_bytes(top->key, ignored_key, POLY1305_KEY_BYTES);
    top->init = 1;
    clock_->tick();
    top->init = 0;
    TB_CHECK(!top->done);
    TB_CHECK(top->block_ready);
    return cycles;
}

// The context, which the C clears with secure_zero, is zero after finish, and so are the working
// registers, which are computed from it.  These are Verilator's internal names: it keeps r, s, h, d
// and w as arrays and splits g into five words.
#define G(n) top->rootp->poly1305__DOT__g__BRA__##n##__KET__
static void check_context_cleared()
{
    const auto    *root = top->rootp;
    const uint32_t g[5] = {G(0), G(1), G(2), G(3), G(4)};
    for (int n = 0; n < 5; n++) {
        TB_CHECK_EQ(root->poly1305__DOT__r[n], 0);
        TB_CHECK_EQ(root->poly1305__DOT__h[n], 0);
        TB_CHECK_EQ(root->poly1305__DOT__d[n], 0);
        TB_CHECK_EQ(g[n], 0);
    }
    for (int n = 0; n < 4; n++) {
        TB_CHECK_EQ(root->poly1305__DOT__s[n], 0);
        TB_CHECK_EQ(root->poly1305__DOT__w[n], 0);
        TB_CHECK_EQ(root->poly1305__DOT__absorb_block[n], 0);
    }
    TB_CHECK_EQ(root->poly1305__DOT__c, 0);
    TB_CHECK_EQ(root->poly1305__DOT__f, 0);
}

// Computes the tag of a whole message with the RTL: 16-byte blocks, then a shorter last block if
// the length is not a multiple of 16.
static void rtl_poly1305(const uint8_t key[32], const uint8_t *msg, size_t length, uint8_t tag[16], tb::Rng &rng)
{
    rtl_init(key);
    for (size_t offset = 0; offset < length; offset += 16) {
        rtl_block(msg + offset, length - offset < 16 ? length - offset : 16, rng);
    }
    rtl_finish(tag);
    check_context_cleared();
}

// Compares the RTL's tag of one message with the C's; returns false if they differ.
static bool check_vs_c(const uint8_t key[32], const uint8_t *msg, size_t length, tb::Rng &rng)
{
    uint8_t got[16], want[16];
    poly1305(key, msg, length, want);
    rtl_poly1305(key, msg, length, got, rng);
    TB_CHECK_MSG(std::memcmp(got, want, 16) == 0, "tag differs from the C for a %zu-byte message", length);
    return std::memcmp(got, want, 16) == 0;
}

// Hex to bytes, ignoring anything that is not a hex digit; returns the number of bytes.
static size_t hex(const char *text, uint8_t *out)
{
    size_t n = 0;
    int    high = -1;
    for (; *text != '\0'; text++) {
        int v;
        if (*text >= '0' && *text <= '9') {
            v = *text - '0';
        } else if (*text >= 'a' && *text <= 'f') {
            v = *text - 'a' + 10;
        } else {
            continue;
        }
        if (high < 0) {
            high = v;
        } else {
            out[n++] = (uint8_t)(high << 4 | v);
            high     = -1;
        }
    }
    return n;
}

// RFC 8439 section 2.5.2, with the cycle counts of one block and of the finish.
static void test_rfc8439_2_5_2()
{
    tb::Rng     rng(21);
    uint8_t     key[32], expected[16], tag[16];
    const char *msg = "Cryptographic Forum Research Group";
    hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key);
    hex("a8061dc1305136c6c22b8baf0c0127a9", expected);

    rtl_init(key);
    uint64_t block = rtl_block((const uint8_t *)msg, 16, rng);
    rtl_block((const uint8_t *)msg + 16, 16, rng);
    uint64_t short_block = rtl_block((const uint8_t *)msg + 32, std::strlen(msg) - 32, rng);
    uint64_t finish = rtl_finish(tag);
    TB_CHECK_BYTES(tag, expected, 16);
    check_context_cleared();
    TB_CHECK_EQ(short_block, block);
    tb::report_cycles("poly1305 block", block);
    tb::report_cycles("poly1305 finish", finish);
}

// RFC 8439 Appendix A.3, vectors 1 to 11 (the C's test_poly1305_appendix_a3): 5 to 11 are the
// arithmetic edge cases, among them results of 2^130 - 5 and 2^130 - 6 and h >= p before the
// final reduction.  Then the C's test_poly1305_wraparound: r = 2, s = 0, one block of 0xff.
static void test_rfc8439_a3_and_wraparound()
{
    static const char *const ietf_text =
        "416e79207375626d697373696f6e20746f20746865204945544620696e74656e"
        "6465642062792074686520436f6e7472696275746f7220666f72207075626c69"
        "636174696f6e20617320616c6c206f722070617274206f6620616e2049455446"
        "20496e7465726e65742d4472616674206f722052464320616e6420616e792073"
        "746174656d656e74206d6164652077697468696e2074686520636f6e74657874"
        "206f6620616e204945544620616374697669747920697320636f6e7369646572"
        "656420616e20224945544620436f6e747269627574696f6e222e205375636820"
        "73746174656d656e747320696e636c756465206f72616c2073746174656d656e"
        "747320696e20494554462073657373696f6e732c2061732077656c6c20617320"
        "7772697474656e20616e6420656c656374726f6e696320636f6d6d756e696361"
        "74696f6e73206d61646520617420616e792074696d65206f7220706c6163652c"
        "207768696368206172652061646472657373656420746f";
    static const char *const jabberwock =
        "2754776173206272696c6c69672c20616e642074686520736c6974687920746f"
        "7665730a446964206779726520616e642067696d626c6520696e207468652077"
        "6162653a0a416c6c206d696d737920776572652074686520626f726f676f7665"
        "732c0a416e6420746865206d6f6d65207261746873206f757467726162652e";
    static const struct { const char *key, *text, *tag; } cases[] = {
        { "0000000000000000000000000000000000000000000000000000000000000000",
          "0000000000000000000000000000000000000000000000000000000000000000"
          "0000000000000000000000000000000000000000000000000000000000000000",
          "00000000000000000000000000000000" },
        { "0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e", nullptr,
          "36e5f6b5c5e06070f0efca96227a863e" },
        { "36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000", nullptr,
          "f3477e7cd95417af89a6b8794c310cf0" },
        { "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", jabberwock,
          "4541669a7eaaee61e708dc7cbcc5eb62" },
        { "0200000000000000000000000000000000000000000000000000000000000000",
          "ffffffffffffffffffffffffffffffff",
          "03000000000000000000000000000000" },
        { "02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
          "02000000000000000000000000000000",
          "03000000000000000000000000000000" },
        { "0100000000000000000000000000000000000000000000000000000000000000",
          "ffffffffffffffffffffffffffffffff" "f0ffffffffffffffffffffffffffffff"
          "11000000000000000000000000000000",
          "05000000000000000000000000000000" },
        { "0100000000000000000000000000000000000000000000000000000000000000",
          "ffffffffffffffffffffffffffffffff" "fbfefefefefefefefefefefefefefefe"
          "01010101010101010101010101010101",
          "00000000000000000000000000000000" },
        { "0200000000000000000000000000000000000000000000000000000000000000",
          "fdffffffffffffffffffffffffffffff",
          "faffffffffffffffffffffffffffffff" },
        { "0100000000000000040000000000000000000000000000000000000000000000",
          "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000"
          "0000000000000000000000000000000001000000000000000000000000000000",
          "14000000000000005500000000000000" },
        { "0100000000000000040000000000000000000000000000000000000000000000",
          "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000"
          "00000000000000000000000000000000",
          "13000000000000000000000000000000" },
        { "0200000000000000000000000000000000000000000000000000000000000000",
          "ffffffffffffffffffffffffffffffff",
          "03000000000000000000000000000000" },
    };
    tb::Rng rng(22);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t key[32], text[375], expected[16], tag[16];
        hex(cases[i].key, key);
        size_t n = hex(cases[i].text != nullptr ? cases[i].text : ietf_text, text);
        hex(cases[i].tag, expected);
        rtl_poly1305(key, text, n, tag, rng);
        TB_CHECK_MSG(std::memcmp(tag, expected, 16) == 0, "case %zu differs from the RFC", i + 1);
        check_vs_c(key, text, n, rng);
    }
}

// Compares the RTL with the C for random keys and messages: every length from 0 to 80 bytes, and
// some lengths up to 1100.
static void test_random_vs_c()
{
    tb::Rng rng(23);
    uint8_t key[32], msg[1100];
    for (size_t length = 0; length <= 80; length++) {
        for (int n = 0; n < 4; n++) {
            rng.fill(key, sizeof key);
            rng.fill(msg, length);
            if (!check_vs_c(key, msg, length, rng) && tb::checks_failed > 10) {
                return;
            }
        }
    }
    for (int n = 0; n < 40; n++) {
        size_t length = rng.below(1101);
        rng.fill(key, sizeof key);
        rng.fill(msg, length);
        if (!check_vs_c(key, msg, length, rng) && tb::checks_failed > 10) {
            return;
        }
    }
}

// Messages that drive h to the top of its range, so that the final reduction (h >= p) is taken:
// all-ones blocks under random and extreme keys (r with every bit the clamp allows, s all ones).
static void test_final_reduction()
{
    tb::Rng rng(24);
    uint8_t key[32], msg[160];
    std::memset(msg, 0xff, sizeof msg);
    for (int n = 0; n < 200; n++) {
        if (n % 2 == 0) {
            rng.fill(key, sizeof key);
        } else {
            std::memset(key, 0xff, sizeof key);
            key[rng.below(16)] = rng.byte();
        }
        size_t length = 1 + rng.below(sizeof msg);
        if (!check_vs_c(key, msg, length, rng) && tb::checks_failed > 10) {
            return;
        }
    }
    // r = 1 and s = 0: the tag is h mod p, with h the sum of the padded blocks.  Two full blocks
    // m1 = 2^128 - 1 and m2 = 2^128 - 4 + delta give h = m1 + m2 + 2 * 2^128 = p + delta, so the
    // final reduction must be taken exactly when delta >= 0: the tag is delta, or else
    // 2^128 - 5 + delta.
    std::memset(key, 0, sizeof key);
    key[0] = 1;
    for (int delta = -3; delta <= 3; delta++) {
        uint8_t blocks[32], expected[16], tag[16];
        std::memset(blocks, 0xff, sizeof blocks);
        blocks[16] = (uint8_t)(0xfc + delta);
        if (delta >= 0) {
            std::memset(expected, 0, sizeof expected);
            expected[0] = (uint8_t)delta;
        } else {
            std::memset(expected, 0xff, sizeof expected);
            expected[0] = (uint8_t)(0xfb + delta);
        }
        rtl_poly1305(key, blocks, sizeof blocks, tag, rng);
        TB_CHECK_MSG(std::memcmp(tag, expected, 16) == 0, "h = p %+d: tag 0x%02x..., want 0x%02x...", delta, tag[0],
                     expected[0]);
        check_vs_c(key, blocks, sizeof blocks, rng);
    }
}

// The handshake: when block_ready and done are high and how long the tag is held; a finish with no
// blocks before it, for which the tag is s; and what wipe and reset clear.
static void test_handshake()
{
    tb::Rng rng(25);
    uint8_t key[32], msg[16], got[16], want[16], zeros[16] = {0};
    rng.fill(key, sizeof key);
    rng.fill(msg, sizeof msg);

    // No message: the tag is s.
    rtl_poly1305(key, msg, 0, got, rng);
    TB_CHECK_BYTES(got, key + 16, 16);

    // done is high for one cycle.  The tag is held while the module is idle and through an init,
    // until the next finish.
    poly1305(key, msg, sizeof msg, want);
    rtl_init(key);
    rtl_block(msg, sizeof msg, rng);
    top->finish = 1;
    clock_->tick();
    top->finish = 0;
    int pulses = 0;
    for (int n = 0; n < 100; n++) {
        if (top->done) {
            pulses++;
            tb::get_bytes(got, top->tag, 16);
            TB_CHECK_BYTES(got, want, 16);
        }
        clock_->tick();
    }
    TB_CHECK_EQ(pulses, 1);
    rtl_init(key);
    clock_->ticks(5);
    tb::get_bytes(got, top->tag, 16);
    TB_CHECK_BYTES(got, want, 16);

    // While the module absorbs a block, it takes no init, no block and no finish.
    top->block_valid = 1;
    tb::set_bytes(top->block, msg, 16);
    top->block_bytes = 16;
    clock_->tick();
    top->block_valid = 0;
    uint8_t other_key[32], other_block[16];
    rng.fill(other_key, sizeof other_key);
    rng.fill(other_block, sizeof other_block);
    tb::set_bytes(top->key, other_key, 32);
    tb::set_bytes(top->block, other_block, 16);
    for (int n = 0; n < 5; n++) {
        TB_CHECK(!top->block_ready);
        top->init        = n % 3 == 0;   // each is ignored: not ready
        top->block_valid = n % 3 == 1;
        top->finish      = n % 3 == 2;
        clock_->tick();
    }
    idle();
    TB_UNTIL(*clock_, top->block_ready, STEP_LIMIT);
    clock_->ticks(3);
    TB_CHECK(!top->done);
    rtl_finish(got);
    TB_CHECK_BYTES(got, want, 16);

    // wipe clears the tag.
    top->wipe = 1;
    clock_->tick();
    top->wipe = 0;
    tb::get_bytes(got, top->tag, 16);
    TB_CHECK_BYTES(got, zeros, 16);

    // Reset in the middle of a block clears the tag and returns to idle.
    rtl_poly1305(key, msg, sizeof msg, got, rng);
    rtl_init(key);
    tb::set_bytes(top->block, msg, 16);
    top->block_bytes = 16;
    top->block_valid = 1;
    clock_->tick();
    top->block_valid = 0;
    clock_->ticks(7);
    clock_->reset();
    TB_CHECK(top->block_ready);
    tb::get_bytes(got, top->tag, 16);
    TB_CHECK_BYTES(got, zeros, 16);
    check_context_cleared();

    // The tag after the reset is right.
    check_vs_c(key, msg, sizeof msg, rng);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vpoly1305{tb::context.get()};
    clock_ = new tb::Clock<Vpoly1305>(*top);
    idle();
    clock_->reset();
    tb::run("test_rfc8439_2_5_2", test_rfc8439_2_5_2);
    tb::run("test_rfc8439_a3_and_wraparound", test_rfc8439_a3_and_wraparound);
    tb::run("test_random_vs_c", test_random_vs_c);
    tb::run("test_final_reduction", test_final_reduction);
    tb::run("test_handshake", test_handshake);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
