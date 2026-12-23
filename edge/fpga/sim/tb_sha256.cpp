// tb_sha256.cpp -- rtl/prim/sha256.sv against the C in core/primitives/src/sha256.c: the FIPS 180-4
// and NIST examples of test_sha256.c, random messages of many lengths, the lengths around the
// padding boundaries, the handshake (init, in_ready, finish, done, wipe), and what is cleared.

#include <cstring>
#include <vector>

#include "Vsha256.h"
#include "Vsha256___024root.h"
#include "tb_common.h"

extern "C" {
#include "sha256.h"
}

static Vsha256                *top;
static tb::Clock<Vsha256>     *clock_;

static void idle()
{
    top->init     = 0;
    top->in_valid = 0;
    top->in_data  = 0;
    top->in_bytes = 0;
    top->finish   = 0;
    top->wipe     = 0;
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

static void get_digest(uint8_t digest[SHA256_DIGEST_BYTES])
{
    tb::get_bytes(digest, top->digest, SHA256_DIGEST_BYTES);
}

// After a hash, every register derived from the message is zero: the state, block, schedule and
// counts, which the C clears, and a to h and t, which are locals on the stack in the C.  The names
// are Verilator's for the internal signals.
static void check_cleared()
{
    auto *r = top->rootp;
    // Verilator splits the unpacked state[8] into eight variables.
    const uint32_t words[] = {
        r->sha256__DOT__state__BRA__0__KET__, r->sha256__DOT__state__BRA__1__KET__,
        r->sha256__DOT__state__BRA__2__KET__, r->sha256__DOT__state__BRA__3__KET__,
        r->sha256__DOT__state__BRA__4__KET__, r->sha256__DOT__state__BRA__5__KET__,
        r->sha256__DOT__state__BRA__6__KET__, r->sha256__DOT__state__BRA__7__KET__,
        r->sha256__DOT__a, r->sha256__DOT__b, r->sha256__DOT__c, r->sha256__DOT__d,
        r->sha256__DOT__e, r->sha256__DOT__f, r->sha256__DOT__g, r->sha256__DOT__h,
    };
    bool zero = true;
    for (uint32_t word : words) {
        zero = zero && word == 0;
    }
    for (int w = 0; w < 16; w++) {
        zero = zero && r->sha256__DOT__block[w] == 0 && r->sha256__DOT__W[w] == 0;
    }
    zero = zero && r->sha256__DOT__t == 0 && r->sha256__DOT__block_used == 0 &&
           r->sha256__DOT__total_bytes == 0;
    TB_CHECK_MSG(zero, "a register derived from the message is not cleared after done");
}

// Gives one init pulse, one cycle long.
static void start_hash()
{
    top->init = 1;
    clock_->tick();
    top->init = 0;
}

// Feeds `length` bytes as words of 4 (the last may be shorter).  With `rng`, in_valid is sometimes
// held low for a few cycles before a word, to vary the timing.
static void feed(const uint8_t *data, size_t length, tb::Rng *rng = nullptr)
{
    for (size_t at = 0; at < length; at += 4) {
        if (rng != nullptr && rng->below(4) == 0) {
            clock_->ticks(rng->below(4));
        }
        size_t n = length - at < 4 ? length - at : 4;
        uint8_t word[4] = {0, 0, 0, 0};
        std::memcpy(word, data + at, n);
        if (rng != nullptr) {
            for (size_t i = n; i < 4; i++) {
                word[i] = rng->byte();   // bytes past in_bytes must be ignored
            }
        }
        top->in_valid = 1;
        top->in_data  = tb::load_word(word);
        top->in_bytes = (uint8_t)n;
        top->eval();
        uint64_t waited = 0;
        while (!top->in_ready) {
            clock_->tick();
            if (++waited > 1000) {
                TB_CHECK_MSG(false, "in_ready stayed low");
                top->in_valid = 0;
                return;
            }
        }
        clock_->tick();
        top->in_valid = 0;
    }
}

// Gives the finish pulse and waits for done.  Returns the number of cycles from the clock edge that
// takes finish to done.
static uint64_t finish_hash()
{
    top->finish = 1;
    top->eval();
    uint64_t waited = 0;
    while (!top->in_ready && waited++ < 1000) {
        clock_->tick();
    }
    clock_->tick();
    top->finish = 0;
    if (top->done) {
        return 1;
    }
    return TB_UNTIL(*clock_, top->done, 1000);
}

// Computes the digest of one message with the RTL.
static void rtl_sha256(const uint8_t *data, size_t length, uint8_t digest[SHA256_DIGEST_BYTES],
                       tb::Rng *rng = nullptr)
{
    start_hash();
    feed(data, length, rng);
    finish_hash();
    get_digest(digest);
    check_cleared();
}

static void check_against_c(const uint8_t *data, size_t length, tb::Rng *rng = nullptr)
{
    uint8_t got[SHA256_DIGEST_BYTES], want[SHA256_DIGEST_BYTES];
    rtl_sha256(data, length, got, rng);
    sha256(data, length, want);
    if (std::memcmp(got, want, SHA256_DIGEST_BYTES) != 0) {
        std::printf("    length %zu:\n", length);
    }
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
}

static void check_against_hex(const uint8_t *data, size_t length, const char *hex)
{
    uint8_t got[SHA256_DIGEST_BYTES], want[SHA256_DIGEST_BYTES];
    TB_CHECK_EQ(from_hex(hex, want), SHA256_DIGEST_BYTES);
    rtl_sha256(data, length, got);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
}

// ---------------------------------------------------------------------------------------------
// The FIPS 180-4 and NIST examples of test_sha256.c.

static void test_fips_examples()
{
    check_against_hex((const uint8_t *)"", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check_against_hex((const uint8_t *)"abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    check_against_hex((const uint8_t *)two, std::strlen(two),
                      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    const char *three = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    check_against_hex((const uint8_t *)three, std::strlen(three),
                      "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");
}

static void test_nist_additional_examples()
{
    static const struct {
        uint8_t     fill;
        size_t      length;
        const char *digest;
    } cases[] = {
        {0x00, 55, "02779466cdec163811d078815c633f21901413081449002f24aa3e80f0b88ef7"},
        {0x00, 56, "d4817aa5497628e7c77e6b606107042bbba3130888c5f47a375e6179be789fbb"},
        {0x00, 57, "65a16cb7861335d5ace3c60718b5052e44660726da4cd13bb745381b235a1785"},
        {0x00, 64, "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"},
        {0x00, 1000, "541b3e9daa09b20bf85fa273e5cbd3e80185aa4ec298e765db87742b70138a53"},
        {0x41, 1000, "c2e686823489ced2017f6059b8b239318b6364f6dcd835d0a519105a1eadd6e4"},
        {0x55, 1005, "f4d62ddec0f3dd90ea1380fa16a5ff8dc4c54b21740650f24afc4120903552b0"},
    };
    static uint8_t message[1005];
    const uint8_t  one[1] = {0xbd}, four[4] = {0xc9, 0x8c, 0x8e, 0x55};
    check_against_hex(one, 1, "68325720aabd7c82f30f554b313d0570c95accbb7dc4b5aae11204c08ffe732b");
    check_against_hex(four, 4, "7abc22c0ae5af26ce93dbb94433a0e0b2e119d014f8e7f65bd56c61ccccd9504");
    for (const auto &c : cases) {
        std::memset(message, c.fill, c.length);
        check_against_hex(message, c.length, c.digest);
    }
}

// One million 'a' and one million zero bytes: long messages, fed in pieces of 1 to 997 bytes
// (rounded up to whole words) with idle cycles between some words.
static void test_long_messages_in_pieces()
{
    static const struct {
        uint8_t     fill;
        const char *digest;
    } cases[] = {
        {'a', "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"},
        {0x00, "d29751f2649b32ff572b5e0a9f541ea660a50f94ff0beedfb0b692b924cc8025"},
    };
    tb::Rng rng(3);
    std::vector<uint8_t> chunk(1000);
    for (const auto &c : cases) {
        std::memset(chunk.data(), c.fill, chunk.size());
        uint8_t got[SHA256_DIGEST_BYTES], want[SHA256_DIGEST_BYTES];
        from_hex(c.digest, want);
        start_hash();
        size_t remaining = 1000000, piece = 1;
        while (remaining > 0) {
            size_t n = (piece + 3) / 4 * 4;   // only the last word of a message may be short
            if (n > remaining) {
                n = remaining;
            }
            feed(chunk.data(), n, &rng);
            if (rng.below(2) == 0) {
                clock_->ticks(rng.below(5));
            }
            remaining -= n;
            piece = piece % 997 + 1;
        }
        finish_hash();
        get_digest(got);
        TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
    }
}

// ---------------------------------------------------------------------------------------------
// Comparisons with the C function.

// Every length from 0 to 200, then 40 random lengths up to 2000, with random timing.
static void test_random_vs_c()
{
    tb::Rng              rng(4);
    std::vector<uint8_t> message(2000);
    for (size_t length = 0; length <= 200; length++) {
        rng.fill(message.data(), length);
        check_against_c(message.data(), length, &rng);
        if (tb::checks_failed > 5) {
            return;
        }
    }
    for (int i = 0; i < 40; i++) {
        size_t length = 1 + rng.below(2000);
        rng.fill(message.data(), length);
        check_against_c(message.data(), length, &rng);
    }
}

// The lengths around the padding boundaries, each once with the words at full rate and once with
// random timing.
static void test_padding_boundaries()
{
    static const size_t lengths[] = {55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129};
    tb::Rng             rng(5);
    uint8_t             message[129];
    for (size_t length : lengths) {
        rng.fill(message, length);
        check_against_c(message, length);
        check_against_c(message, length, &rng);
    }
}

// ---------------------------------------------------------------------------------------------
// The handshake.

// Two hashes one after the other, with no reset between them.  The init of the second comes in the
// same cycle as the done of the first.
static void test_back_to_back()
{
    uint8_t a[100], b[77], got[SHA256_DIGEST_BYTES], want[SHA256_DIGEST_BYTES];
    tb::Rng rng(6);
    rng.fill(a, sizeof a);
    rng.fill(b, sizeof b);
    clock_->reset();
    start_hash();
    feed(a, sizeof a);
    finish_hash();
    TB_CHECK(top->done);
    get_digest(got);
    sha256(a, sizeof a, want);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
    // init now, in the cycle of done.
    start_hash();
    TB_CHECK(!top->done);   // a one-cycle pulse
    feed(b, sizeof b);
    get_digest(got);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);   // the first digest, held until the next done
    finish_hash();
    get_digest(got);
    sha256(b, sizeof b, want);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
}

// done is high for one cycle, and in_ready stays low after a hash until the next init.  The digest
// is held through idle cycles.  wipe clears it, and a wipe in the middle of a hash clears nothing
// else.
static void test_done_hold_and_wipe()
{
    uint8_t message[70], got[SHA256_DIGEST_BYTES], want[SHA256_DIGEST_BYTES], zero[SHA256_DIGEST_BYTES] = {0};
    tb::Rng rng(7);
    rng.fill(message, sizeof message);
    sha256(message, sizeof message, want);
    rtl_sha256(message, sizeof message, got);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
    TB_CHECK(top->done);
    TB_CHECK(!top->in_ready);   // IDLE after a hash, until init
    clock_->tick();
    TB_CHECK(!top->done);
    for (int i = 0; i < 20; i++) {
        clock_->tick();
        TB_CHECK(!top->done);
        TB_CHECK(!top->in_ready);
    }
    get_digest(got);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
    top->wipe = 1;
    clock_->tick();
    top->wipe = 0;
    get_digest(got);
    TB_CHECK_BYTES(got, zero, SHA256_DIGEST_BYTES);
    // A wipe in the middle of a hash clears only the digest output: the hash is still right.
    start_hash();
    feed(message, 40);
    top->wipe = 1;
    clock_->tick();
    top->wipe = 0;
    feed(message + 40, sizeof message - 40);
    finish_hash();
    get_digest(got);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
}

// A reset at any point of a hash returns the module to idle, with the digest and every register
// derived from the message cleared, and the hash that follows is right.  The three points are:
// while words are being taken, during a compression, and during the padding after finish.
static void test_reset_mid_hash()
{
    uint8_t message[150], got[SHA256_DIGEST_BYTES], want[SHA256_DIGEST_BYTES], zero[SHA256_DIGEST_BYTES] = {0};
    tb::Rng rng(10);
    rng.fill(message, sizeof message);
    sha256(message, sizeof message, want);

    for (int point = 0; point < 3; point++) {
        start_hash();
        if (point == 0) {
            feed(message, 20);
        } else if (point == 1) {
            feed(message, 64);   // the 64th byte fills the block and starts a compression
            clock_->ticks(10);
            TB_CHECK(!top->in_ready);
        } else {
            feed(message, sizeof message);
            top->finish = 1;
            top->eval();
            for (int cycles = 0; !top->in_ready && cycles < 1000; cycles++) {
                clock_->tick();
            }
            TB_CHECK(top->in_ready);
            clock_->tick();
            top->finish = 0;
            clock_->ticks(5);
            TB_CHECK(!top->done);
        }
        clock_->reset();
        TB_CHECK(!top->done);
        TB_CHECK(!top->in_ready);   // IDLE until init
        get_digest(got);
        TB_CHECK_BYTES(got, zero, SHA256_DIGEST_BYTES);
        check_cleared();

        rtl_sha256(message, sizeof message, got);
        TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
    }
}

// An init pulse during a compression is ignored.  An init pulse while words are being taken starts
// the hash again.
static void test_init_behavior()
{
    uint8_t message[150], got[SHA256_DIGEST_BYTES], want[SHA256_DIGEST_BYTES];
    tb::Rng rng(8);
    rng.fill(message, sizeof message);
    sha256(message, sizeof message, want);

    // An init pulse in every cycle that in_ready is low.
    start_hash();
    for (size_t at = 0; at < sizeof message; at += 4) {
        size_t n = sizeof message - at < 4 ? sizeof message - at : 4;
        top->in_valid = 1;
        top->in_data  = tb::load_word(message + at);
        top->in_bytes = (uint8_t)n;
        top->eval();
        for (int cycles = 0; !top->in_ready; cycles++) {
            if (cycles > 1000) {
                TB_CHECK_MSG(false, "in_ready never came");
                return;
            }
            top->init = 1;
            clock_->tick();
            top->init = 0;
            top->eval();
        }
        clock_->tick();
    }
    top->in_valid = 0;
    finish_hash();
    get_digest(got);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);

    // 100 bytes of another message, then init and the message itself: the digest must not depend
    // on the first 100 bytes.
    uint8_t other[100];
    rng.fill(other, sizeof other);
    start_hash();
    feed(other, sizeof other);
    clock_->ticks(70);   // let the block compress
    rtl_sha256(message, sizeof message, got);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
}

// in_ready is low only during the compression that follows each 64th byte.  The test also reports
// the number of cycles per block of a long message at full rate: 16 cycles for the words, and the
// cycles of the compression.
static void test_block_cycles()
{
    uint8_t message[64 * 10];
    tb::Rng rng(9);
    rng.fill(message, sizeof message);
    start_hash();
    uint64_t begin = clock_->cycles;
    for (size_t at = 0; at < sizeof message; at += 4) {
        top->in_valid = 1;
        top->in_data  = tb::load_word(message + at);
        top->in_bytes = 4;
        top->eval();
        TB_CHECK(top->in_ready);
        clock_->tick();
        top->in_valid = 0;
        top->eval();
        if ((at + 4) % SHA256_BLOCK_BYTES == 0) {
            uint64_t low = TB_UNTIL(*clock_, top->in_ready, 1000);
            TB_CHECK_EQ(low, 66);   // 1 + 64 + 1, see sha256.sv
        }
    }
    uint64_t per_block = (clock_->cycles - begin) / 10;
    uint64_t final_cycles = finish_hash();
    uint8_t  got[SHA256_DIGEST_BYTES], want[SHA256_DIGEST_BYTES];
    get_digest(got);
    sha256(message, sizeof message, want);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
    tb::report_cycles("sha256 block", per_block);
    tb::report_cycles("sha256 finish of a whole-block message", final_cycles);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vsha256{tb::context.get()};
    clock_ = new tb::Clock<Vsha256>(*top);
    idle();
    clock_->reset();
    tb::run("test_fips_examples", test_fips_examples);
    tb::run("test_nist_additional_examples", test_nist_additional_examples);
    tb::run("test_long_messages_in_pieces", test_long_messages_in_pieces);
    tb::run("test_random_vs_c", test_random_vs_c);
    tb::run("test_padding_boundaries", test_padding_boundaries);
    tb::run("test_back_to_back", test_back_to_back);
    tb::run("test_done_hold_and_wipe", test_done_hold_and_wipe);
    tb::run("test_init_behavior", test_init_behavior);
    tb::run("test_reset_mid_hash", test_reset_mid_hash);
    tb::run("test_block_cycles", test_block_cycles);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
