// tb_sha256_ref.cpp -- rtl/prim/sha256.sv against an independent SHA-256 core, secworks/sha256
// (ref/secworks_sha256, through the wrapper ref/sha256_ref.sv), and the C in
// core/primitives/src/sha256.c: every message goes to all three, and the three digests must agree.
//
// The reference takes padded 512-bit blocks, so this testbench pads each message itself (FIPS
// 180-4 5.1.1). The padding is then done three times, by sha256.sv, by the C and here, and a
// mistake in one of them appears as a difference at the lengths around the padding boundaries.
//
// It also measures sha256.sv's cycle counts at full rate: each must equal the timing that
// sha256.sv documents, the cycles per block must stay near the reference core's, and the hashing
// in two HKDF computations must stay near the estimate of docs/FPGA-PLAN-edge.md.
//
// tb_sha256.cpp tests the handshake of sha256.sv and what it clears. This testbench tests its
// digests and its speed.

#include <cstring>
#include <vector>

#include "Vsha256_ref.h"
#include "tb_common.h"

extern "C" {
#include "sha256.h"
}

static Vsha256_ref                *top;
static tb::Clock<Vsha256_ref>     *clock_;

// Cycles to wait for a handshake before reporting a time-out; a block takes under 100.
static const uint64_t WAIT_LIMIT = 1000;

static void idle()
{
    top->init     = 0;
    top->in_valid = 0;
    top->in_data  = 0;
    top->in_bytes = 0;
    top->finish   = 0;
    top->wipe     = 0;
    top->ref_init = 0;
    top->ref_next = 0;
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
// sha256.sv, as tb_sha256.cpp drives it: init, the message as words of 4 bytes (the last may be
// shorter), finish, then done.  With `rng`, in_valid is sometimes held low for a few cycles before
// a word, and the bytes past in_bytes are random.  Returns the cycles from the init cycle to the
// first cycle of done, inclusive; without `rng` the words come at full rate.

static uint64_t rtl_sha256(const uint8_t *data, size_t length, uint8_t digest[SHA256_DIGEST_BYTES],
                           tb::Rng *rng = nullptr)
{
    uint64_t begin = clock_->cycles;
    top->init = 1;
    clock_->tick();
    top->init = 0;
    for (size_t at = 0; at < length; at += 4) {
        if (rng != nullptr && rng->below(4) == 0) {
            clock_->ticks(rng->below(4));
        }
        size_t  n       = length - at < 4 ? length - at : 4;
        uint8_t word[4] = {0, 0, 0, 0};
        std::memcpy(word, data + at, n);
        if (rng != nullptr) {
            for (size_t i = n; i < 4; i++) {
                word[i] = rng->byte();
            }
        }
        top->in_valid = 1;
        top->in_data  = tb::load_word(word);
        top->in_bytes = (uint8_t)n;
        top->eval();
        if (!top->in_ready && TB_UNTIL(*clock_, top->in_ready, WAIT_LIMIT) == 0) {
            top->in_valid = 0;
            return 0;
        }
        clock_->tick();
        top->in_valid = 0;
    }
    top->finish = 1;
    top->eval();
    if (!top->in_ready) {
        TB_UNTIL(*clock_, top->in_ready, WAIT_LIMIT);
    }
    clock_->tick();
    top->finish = 0;
    if (!top->done) {
        TB_UNTIL(*clock_, top->done, WAIT_LIMIT);
    }
    tb::get_bytes(digest, top->digest, SHA256_DIGEST_BYTES);
    return clock_->cycles - begin;
}

// The cycles sha256.sv's timing gives one message of `length` bytes at full rate, from the init
// cycle to the first cycle of done (see the Timing note of sha256.sv):
//   1                 init
//   ceil(length / 4)  one per word
//   66                per compression: 1 to load a to h, 64 rounds, 1 to add into the state
//   5                 finish, FINAL_PAD, FINAL_OVERFLOW, FINAL_LENGTH, FINAL_DIGEST
// with one compression per whole block of the message, one for the block holding the length, and
// one more when the length does not fit after the 0x80 byte (length % 64 >= 56).
static const uint64_t COMPRESS_CYCLES       = 66;
static const uint64_t WORD_CYCLES_PER_BLOCK = SHA256_BLOCK_BYTES / 4;
static const uint64_t FIXED_CYCLES    = 6;

static uint64_t model_cycles(size_t length)
{
    uint64_t words        = (length + 3) / 4;
    uint64_t compressions = length / SHA256_BLOCK_BYTES + 1;
    if (length % SHA256_BLOCK_BYTES >= SHA256_BLOCK_BYTES - 8) {
        compressions++;
    }
    return FIXED_CYCLES + words + COMPRESS_CYCLES * compressions;
}

// ---------------------------------------------------------------------------------------------
// The reference core.

// The message padded as FIPS 180-4 5.1.1 says: a 1 bit, zero bits up to 8 bytes short of a whole
// block, then the message's length in bits as a 64-bit big-endian number.
static std::vector<uint8_t> pad(const uint8_t *data, size_t length)
{
    std::vector<uint8_t> padded(data, data + length);
    padded.push_back(0x80);
    while (padded.size() % SHA256_BLOCK_BYTES != SHA256_BLOCK_BYTES - 8) {
        padded.push_back(0x00);
    }
    uint64_t bits = (uint64_t)length * 8;
    for (int i = 7; i >= 0; i--) {
        padded.push_back((uint8_t)(bits >> (8 * i)));
    }
    return padded;
}

// The reference's digest of one message: each padded block in turn, the first with ref_init and
// the rest with ref_next, waiting for ref_digest_valid after each.  Returns the cycles from the
// first pulse to the last ref_digest_valid, inclusive.
static uint64_t ref_sha256(const uint8_t *data, size_t length, uint8_t digest[SHA256_DIGEST_BYTES])
{
    std::vector<uint8_t> padded = pad(data, length);
    uint64_t             begin  = clock_->cycles;
    for (size_t at = 0; at < padded.size(); at += SHA256_BLOCK_BYTES) {
        top->eval();
        if (!top->ref_ready && TB_UNTIL(*clock_, top->ref_ready, WAIT_LIMIT) == 0) {
            return 0;
        }
        tb::set_bytes(top->ref_block, padded.data() + at, SHA256_BLOCK_BYTES);
        if (at == 0) {
            top->ref_init = 1;
        } else {
            top->ref_next = 1;
        }
        clock_->tick();
        top->ref_init = 0;
        top->ref_next = 0;
        if (TB_UNTIL(*clock_, top->ref_digest_valid, WAIT_LIMIT) == 0) {
            return 0;
        }
    }
    tb::get_bytes(digest, top->ref_digest, SHA256_DIGEST_BYTES);
    return clock_->cycles - begin;
}

// ---------------------------------------------------------------------------------------------
// Runs all three on one message and compares the three digests.

static void check_three(const uint8_t *data, size_t length, tb::Rng *rng = nullptr)
{
    uint8_t rtl[SHA256_DIGEST_BYTES] = {0}, ref[SHA256_DIGEST_BYTES] = {0}, c[SHA256_DIGEST_BYTES];
    rtl_sha256(data, length, rtl, rng);
    ref_sha256(data, length, ref);
    sha256(data, length, c);
    if (std::memcmp(rtl, ref, SHA256_DIGEST_BYTES) != 0 || std::memcmp(ref, c, SHA256_DIGEST_BYTES) != 0) {
        std::printf("    length %zu:\n", length);
    }
    TB_CHECK_BYTES(rtl, ref, SHA256_DIGEST_BYTES);   // sha256.sv against the reference
    TB_CHECK_BYTES(ref, c, SHA256_DIGEST_BYTES);     // the reference against the C
}

// ---------------------------------------------------------------------------------------------
// Tests.

// The reference core with this testbench's padding, without the other two, gives the FIPS 180-4
// examples.  This shows that the reference is right on published answers before the other tests
// rely on it.
static void test_ref_fips_examples()
{
    static const struct {
        const char *message;
        const char *digest;
    } cases[] = {
        {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
        {"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
         "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
         "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"},
    };
    for (const auto &c : cases) {
        uint8_t got[SHA256_DIGEST_BYTES] = {0}, want[SHA256_DIGEST_BYTES];
        TB_CHECK_EQ(from_hex(c.digest, want), SHA256_DIGEST_BYTES);
        ref_sha256((const uint8_t *)c.message, std::strlen(c.message), got);
        TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
    }
}

// Every length from 0 to 256, four random messages each, then 500 random lengths up to 4,000, with
// random timing at sha256.sv.
static void test_random_vs_ref()
{
    tb::Rng              rng(41);
    std::vector<uint8_t> message(4000);
    for (size_t length = 0; length <= 256; length++) {
        for (int sample = 0; sample < 4; sample++) {
            rng.fill(message.data(), length);
            check_three(message.data(), length, &rng);
            if (tb::checks_failed > 5) {
                return;
            }
        }
    }
    for (int i = 0; i < 500; i++) {
        size_t length = 1 + rng.below((uint32_t)message.size());
        rng.fill(message.data(), length);
        check_three(message.data(), length, &rng);
    }
}

// The lengths around the padding boundaries of the first four blocks, filled with zeros, with ones
// and at random.  At these lengths the 1 bit and the length field either fit in one block or run
// over into the next.
static void test_padding_boundaries_vs_ref()
{
    tb::Rng rng(42);
    uint8_t message[4 * SHA256_BLOCK_BYTES + 1];
    for (size_t block = 0; block < 4; block++) {
        for (size_t offset = SHA256_BLOCK_BYTES - 10; offset <= SHA256_BLOCK_BYTES; offset++) {
            size_t length = block * SHA256_BLOCK_BYTES + offset;
            std::memset(message, 0x00, length);
            check_three(message, length);
            std::memset(message, 0xff, length);
            check_three(message, length);
            rng.fill(message, length);
            check_three(message, length, &rng);
        }
    }
}

// A few long messages, of several thousand blocks.
static void test_long_vs_ref()
{
    static const size_t lengths[] = {65535, 65536, 65537, 200003};
    tb::Rng              rng(43);
    std::vector<uint8_t> message(200003);
    for (size_t length : lengths) {
        rng.fill(message.data(), length);
        check_three(message.data(), length, &rng);
    }
}

// One million 'a' characters, the long example of FIPS 180-4.  All three must agree, and the digest
// must be the published one.
static void test_million_a_vs_ref()
{
    std::vector<uint8_t> message(1000000, 'a');
    uint8_t              want[SHA256_DIGEST_BYTES], got[SHA256_DIGEST_BYTES] = {0};
    from_hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", want);
    check_three(message.data(), message.size());
    ref_sha256(message.data(), message.size(), got);
    TB_CHECK_BYTES(got, want, SHA256_DIGEST_BYTES);
}

// The length of the message in bits is written in the last 8 bytes of the padding.  This test uses
// the lengths at which that number first needs a third byte and a fourth byte (8 * length reaches
// 2^16 and 2^24).  A fifth byte would need a message of 512 MB, which is too long to simulate; the
// module's counter, total_bytes, is 64 bits wide.
static void test_length_field_vs_ref()
{
    static const size_t lengths[] = {8191, 8192, 8193, 2097151, 2097152, 2097153};
    tb::Rng              rng(44);
    std::vector<uint8_t> message(2097153);
    for (size_t length : lengths) {
        rng.fill(message.data(), length);
        check_three(message.data(), length, &rng);
    }
}

// 60 random lengths from 4,000 to 100,000 bytes, with random timing at sha256.sv.
static void test_random_long_vs_ref()
{
    tb::Rng              rng(45);
    std::vector<uint8_t> message(100000);
    for (int i = 0; i < 60; i++) {
        size_t length = 4000 + rng.below(100000 - 4000 + 1);
        rng.fill(message.data(), length);
        check_three(message.data(), length, &rng);
    }
}

// ---------------------------------------------------------------------------------------------
// Cycle counts, at full rate.

// Each length must take exactly the number of cycles that the Timing note of sha256.sv gives
// (model_cycles).
static void test_cycles_match_timing()
{
    static const size_t lengths[] = {0, 1, 4, 55, 56, 63, 64, 65, 96, 119, 120, 128, 1000, 1024, 65536};
    tb::Rng              rng(46);
    std::vector<uint8_t> message(65536);
    for (size_t length : lengths) {
        rng.fill(message.data(), length);
        uint8_t  digest[SHA256_DIGEST_BYTES], want[SHA256_DIGEST_BYTES];
        uint64_t cycles = rtl_sha256(message.data(), length, digest);
        sha256(message.data(), length, want);
        TB_CHECK_BYTES(digest, want, SHA256_DIGEST_BYTES);
        TB_CHECK_MSG(cycles == model_cycles(length), "length %zu: %llu cycles, the timing gives %llu", length,
                     (unsigned long long)cycles, (unsigned long long)model_cycles(length));
    }
}

// Cycles per block of a long message: sha256.sv's 16 words and one compression, against the
// reference core's compression alone (it takes a whole block at once).  sha256.sv must stay within
// 1.5 times the reference: a larger ratio means its timing has drifted from a plain one-round-per-
// cycle design.
static void test_cycles_per_block()
{
    const size_t         blocks = 1000;
    std::vector<uint8_t> message(blocks * SHA256_BLOCK_BYTES);
    tb::Rng              rng(47);
    rng.fill(message.data(), message.size());
    uint8_t  rtl[SHA256_DIGEST_BYTES], ref[SHA256_DIGEST_BYTES];
    uint64_t rtl_cycles = rtl_sha256(message.data(), message.size(), rtl);
    uint64_t ref_cycles = ref_sha256(message.data(), message.size(), ref);
    TB_CHECK_BYTES(rtl, ref, SHA256_DIGEST_BYTES);
    // Both cores hash `blocks` + 1 blocks; the last one holds only padding.
    double rtl_per_block = (double)rtl_cycles / (double)(blocks + 1);
    double ref_per_block = (double)ref_cycles / (double)(blocks + 1);
    tb::report_cycles("sha256 per block, 1000-block message", (uint64_t)(rtl_per_block + 0.5));
    tb::report_cycles("reference core per block, 1000-block message", (uint64_t)(ref_per_block + 0.5));
    TB_CHECK_MSG(rtl_per_block <= 1.5 * ref_per_block, "sha256.sv takes %.1f cycles per block, the reference %.1f",
                 rtl_per_block, ref_per_block);
    TB_CHECK_EQ((uint64_t)(rtl_per_block + 0.5), WORD_CYCLES_PER_BLOCK + COMPRESS_CYCLES);
}

// The hashing in two HKDF-SHA-256 computations with inputs of up to 55 bytes, which
// docs/FPGA-PLAN-edge.md (Time per packet) estimates at about 1,200 cycles for a packet from an
// unknown run.  Each HKDF is two HMACs (extract and one block of expand), and each HMAC hashes two
// messages of 64 + n bytes: the padded key and the message, then the padded key and the inner
// digest.  The test uses n = 32 for every message and does not count the cycles that
// hkdf_sha256.sv adds, so it shows whether the hashing alone fits the estimate.  The measured count
// must be within a quarter of the estimate, above or below.
static const uint64_t PLAN_TWO_HKDF_CYCLES = 1200;

static void test_cycles_two_hkdf()
{
    const size_t length = SHA256_BLOCK_BYTES + SHA256_DIGEST_BYTES;
    uint8_t      message[SHA256_BLOCK_BYTES + SHA256_DIGEST_BYTES], digest[SHA256_DIGEST_BYTES];
    tb::Rng      rng(48);
    uint64_t     total = 0;
    for (int hash = 0; hash < 2 * 2 * 2; hash++) {   // 2 HKDFs x 2 HMACs x 2 hashes
        rng.fill(message, length);
        total += rtl_sha256(message, length, digest);
    }
    tb::report_cycles("sha256 share of two HKDF computations (plan: ~1,200 in all)", total);
    TB_CHECK_MSG(4 * total >= 3 * PLAN_TWO_HKDF_CYCLES && 4 * total <= 5 * PLAN_TWO_HKDF_CYCLES,
                 "%llu cycles, more than a quarter from the plan's %llu", (unsigned long long)total,
                 (unsigned long long)PLAN_TWO_HKDF_CYCLES);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vsha256_ref{tb::context.get()};
    clock_ = new tb::Clock<Vsha256_ref>(*top);
    idle();
    clock_->reset();
    tb::run("test_ref_fips_examples", test_ref_fips_examples);
    tb::run("test_random_vs_ref", test_random_vs_ref);
    tb::run("test_padding_boundaries_vs_ref", test_padding_boundaries_vs_ref);
    tb::run("test_long_vs_ref", test_long_vs_ref);
    tb::run("test_million_a_vs_ref", test_million_a_vs_ref);
    tb::run("test_length_field_vs_ref", test_length_field_vs_ref);
    tb::run("test_random_long_vs_ref", test_random_long_vs_ref);
    tb::run("test_cycles_match_timing", test_cycles_match_timing);
    tb::run("test_cycles_per_block", test_cycles_per_block);
    tb::run("test_cycles_two_hkdf", test_cycles_two_hkdf);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
