// tb_pcs_tx.cpp -- pcs_tx.sv against the rules of IEEE 802.3 clause 36 for what a sender puts on
// the fiber, as sim/net_model.h writes them: the idle pair, /S/ in place of a frame's first
// byte, the bytes, /T/ and /R/, each coded at the running disparity.
//
// The module is given frames and gaps, and every pair of code groups it puts out is compared
// with the model's line for the same frames and gaps.

#include <vector>

#include "Vpcs_tx.h"
#include "net_model.h"
#include "tb_common.h"

static Vpcs_tx            *top;
static tb::Clock<Vpcs_tx> *clock_;
static tb::Rng             noise(41);

static net::Line line;       // what the fiber must carry
static size_t    compared;   // code groups of it seen so far

static void start_over()
{
    top->tx_en   = 0;
    top->tx_data = 0;
    clock_->reset(3);
    line     = net::Line();
    compared = 0;
}

// One cycle.  The code groups of this cycle's bytes are on `code` after the clock edge.
static void cycle(unsigned en, unsigned data)
{
    top->tx_en   = en;
    top->tx_data = data;
    clock_->tick();
    TB_CHECK_MSG(compared + 2 <= line.groups.size(), "the model's line ended");
    if (compared + 2 <= line.groups.size()) {
        TB_CHECK_MSG((top->code & 0x3FFu) == line.groups[compared], "code group %zu: got 0x%03x, want 0x%03x", compared,
                     top->code & 0x3FFu, line.groups[compared]);
        TB_CHECK_MSG((top->code >> 10) == line.groups[compared + 1], "code group %zu: got 0x%03x, want 0x%03x", compared + 1,
                     top->code >> 10, line.groups[compared + 1]);
    }
    compared += 2;
}

// A frame, preamble first, then `gap` cycles without one (at least 2).
static void send(const std::vector<uint8_t> &bytes, unsigned gap)
{
    line.frame(bytes);
    line.idle(gap - 1);   // the frame's end takes the first cycle of the gap
    for (size_t n = 0; n < bytes.size(); n += 2) {
        bool two = n + 1 < bytes.size();
        cycle(two ? 3 : 1, bytes[n] | (two ? bytes[n + 1] : noise.byte()) << 8);
    }
    for (unsigned n = 0; n < gap; n++) {
        cycle(0, noise.u32() & 0xFFFF);
    }
}

static std::vector<uint8_t> random_frame(tb::Rng &rng, size_t length)
{
    std::vector<uint8_t> bytes(length);
    rng.fill(bytes.data(), length);
    for (size_t n = 0; n < 7 && n < length; n++) {
        bytes[n] = 0x55;
    }
    if (length > 7) {
        bytes[7] = 0xD5;
    }
    return bytes;
}

// After a reset the line is idle, at a negative disparity: the same pair over and over.
static void test_idle()
{
    start_over();
    line.idle(50);
    for (unsigned n = 0; n < 50; n++) {
        cycle(0, noise.u32() & 0xFFFF);
    }
    unsigned comma = net::encode(net::K28_5, true, false), keep = net::encode(net::D16_2, false, true);
    TB_CHECK_EQ(top->code, comma | keep << 10);
}

// One frame of an even number of bytes and one of an odd number: /T/ /R/ after the first,
// /T/ /R/ /R/ after the second, and the idle pair that corrects the disparity where needed.
static void test_frame_ends()
{
    start_over();
    tb::Rng rng(42);
    for (size_t length = 8; length < 40; length++) {
        send(random_frame(rng, length), 2 + (unsigned)(length % 3));
    }
    // Both ends were seen.
    unsigned ends[2] = {0, 0};
    for (size_t n = 0; n + 2 < line.groups.size(); n++) {
        if (line.groups[n] == net::encode(net::K29_7, true, false) || line.groups[n] == net::encode(net::K29_7, true, true)) {
            ends[n % 2]++;
            // /R/ follows, and the idle pair starts in an even position.
            TB_CHECK(net::decode(line.groups[n + 1], false).value == net::K23_7);
        }
    }
    TB_CHECK(ends[0] == 16 && ends[1] == 16);
}

// Frames of random bytes and lengths with random gaps.  Every byte is coded at both
// disparities, and both idle pairs are sent.
static void test_random()
{
    start_over();
    tb::Rng rng(43);
    for (unsigned run = 0; run < 300; run++) {
        send(random_frame(rng, 8 + rng.below(run % 10 == 0 ? 1600 : 200)), 2 + rng.below(12));
    }
    // What the line carried, by walking it with the model's decoder.
    static bool coded[256][2];
    unsigned    idle_correcting = 0, idle_keeping = 0;
    bool        disparity = false;
    for (size_t n = 0; n < line.groups.size(); n++) {
        net::Decoded d = net::decode(line.groups[n], disparity);
        TB_CHECK(d.valid);
        if (!d.special) {
            coded[d.value][disparity] = true;
        }
        if (n % 2 == 1 && net::decode(line.groups[n - 1], false).value == net::K28_5 && net::decode(line.groups[n - 1], false).special) {
            idle_correcting += d.value == net::D5_6;
            idle_keeping    += d.value == net::D16_2;
        }
        disparity = net::disparity_after(line.groups[n], disparity);
    }
    unsigned covered = 0;
    for (unsigned value = 0; value < 256; value++) {
        covered += coded[value][0] + coded[value][1];
    }
    TB_CHECK_EQ(covered, 512);
    TB_CHECK(idle_correcting > 50 && idle_keeping > 500);
    std::printf("    %zu code groups compared; %u idle pairs corrected the disparity and %u kept it\n", compared, idle_correcting,
                idle_keeping);
}

// A reset in the middle of a frame: the line is idle again at a negative disparity.
static void test_reset()
{
    start_over();
    tb::Rng              rng(44);
    std::vector<uint8_t> bytes = random_frame(rng, 100);
    line.frame(bytes);
    for (size_t n = 0; n < 60; n += 2) {
        cycle(3, bytes[n] | bytes[n + 1] << 8);
    }
    start_over();
    send(random_frame(rng, 64), 4);
    send(random_frame(rng, 65), 4);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vpcs_tx(tb::context.get());
    clock_ = new tb::Clock<Vpcs_tx>(*top);
    tb::run("test_idle", test_idle);
    tb::run("test_frame_ends", test_frame_ends);
    tb::run("test_random", test_random);
    tb::run("test_reset", test_reset);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
