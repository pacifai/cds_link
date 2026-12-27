// tb_mac_rx.cpp -- mac_rx.sv against Ethernet frames as sim/net_model.h builds them.
//
// The testbench gives the module the steps that pcs_rx.sv makes of a frame on the fibre (its
// start, its bytes two at a time from the second preamble byte on, its end) and checks the bytes
// that come out and the verdict at the end.

#include <vector>

#include "Vmac_rx.h"
#include "net_model.h"
#include "tb_common.h"

static Vmac_rx            *top;
static tb::Clock<Vmac_rx> *clock_;
static tb::Rng             noise(81);

enum { PAIR_NONE, PAIR_START, PAIR_DATA2, PAIR_DATA1_END, PAIR_END, PAIR_ERROR };

struct Step {
    unsigned kind, data;
};

// What came out since the last look.
static std::vector<uint8_t> out;
static unsigned             ends, oks;
static bool                 half_before_end;   // a cycle of one byte that was not the frame's last
static bool                 open_half;

static void cycle(bool valid, unsigned kind, unsigned data)
{
    top->rx_valid = valid;
    top->rx_kind  = kind;
    top->rx_data  = data;
    clock_->tick();
    if (top->frame_valid) {
        if (open_half) {
            half_before_end = true;
        }
        out.push_back((uint8_t)top->frame_data);
        if (top->frame_keep) {
            out.push_back((uint8_t)(top->frame_data >> 8));
        } else {
            open_half = true;
        }
    }
    if (top->frame_end) {
        ends++;
        oks += top->frame_ok;
        open_half = false;
    } else {
        TB_CHECK(!top->frame_ok);
    }
}

static void start_over()
{
    top->rx_valid = 0;
    top->rx_kind  = 0;
    top->rx_data  = 0;
    clock_->reset(3);
    out.clear();
    ends = oks = 0;
    half_before_end = open_half = false;
}

// The steps of a frame on the fibre: `bytes` is the frame with its check sequence, `preamble`
// the number of 0x55 bytes before the start delimiter (seven, or six from a sender that dropped
// one), and `last` the step that ends it when no byte is left over (PAIR_END or PAIR_ERROR).
static std::vector<Step> steps_of(const std::vector<uint8_t> &bytes, unsigned preamble = 7, unsigned last = PAIR_END)
{
    std::vector<uint8_t> line = net::with_preamble(bytes, preamble);
    std::vector<Step>    steps;
    steps.push_back({PAIR_START, 0});   // /S/ and the byte after it
    size_t n = 2;
    for (; n + 1 < line.size(); n += 2) {
        steps.push_back({PAIR_DATA2, (unsigned)(line[n] | line[n + 1] << 8)});
    }
    if (last == PAIR_ERROR) {
        steps.push_back({PAIR_ERROR, 0});
    } else if (n < line.size()) {
        steps.push_back({PAIR_DATA1_END, line[n]});
    } else {
        steps.push_back({PAIR_END, 0});
    }
    return steps;
}

// Gives the steps, with idle cycles between them now and then, and two cycles after.
static void give(const std::vector<Step> &steps, bool with_gaps = false)
{
    for (const Step &s : steps) {
        while (with_gaps && noise.below(4) == 0) {
            cycle(false, noise.below(8), noise.u32() & 0xFFFF);   // ignored without rx_valid
        }
        cycle(true, s.kind, s.data);
    }
    cycle(false, 0, 0);
    cycle(false, 0, 0);
}

static std::vector<uint8_t> random_frame(tb::Rng &rng, size_t length)
{
    std::vector<uint8_t> frame(length);
    rng.fill(frame.data(), length);
    return net::with_fcs(frame);
}

// Gives one frame and checks what comes out: the bytes, one end, and the verdict.
static void check_frame(const std::vector<uint8_t> &bytes, unsigned preamble, bool want_ok, bool with_gaps = false)
{
    out.clear();
    ends = oks = 0;
    half_before_end = false;
    give(steps_of(bytes, preamble), with_gaps);
    TB_CHECK_EQ(ends, 1);
    TB_CHECK_EQ(oks, want_ok);
    TB_CHECK(!half_before_end);
    if (want_ok) {
        TB_CHECK_EQ(out.size(), bytes.size());
        if (out.size() == bytes.size()) {
            TB_CHECK_BYTES(out.data(), bytes.data(), bytes.size());
        }
    }
}

// Whole frames of every length from the shortest up, and some up to the longest, with the start
// delimiter in either byte of its pair.
static void test_whole()
{
    start_over();
    tb::Rng rng(82);
    for (size_t length = 60; length <= 140; length++) {
        check_frame(random_frame(rng, length), 7, true);
        check_frame(random_frame(rng, length), 6, true);
    }
    for (unsigned run = 0; run < 60; run++) {
        check_frame(random_frame(rng, 60 + rng.below(1455)), 6 + rng.below(2), true, true);
    }
    check_frame(random_frame(rng, 1514), 7, true);
    check_frame(random_frame(rng, 1514), 6, true);
    // A longer or shorter preamble is still a preamble.
    check_frame(random_frame(rng, 100), 9, true);
    check_frame(random_frame(rng, 100), 2, true);
}

// A frame with any one bit changed is not whole.
static void test_damaged()
{
    start_over();
    tb::Rng rng(83);
    for (unsigned run = 0; run < 300; run++) {
        std::vector<uint8_t> bytes = random_frame(rng, 60 + rng.below(300));
        bytes[rng.below((uint32_t)bytes.size())] ^= (uint8_t)(1u << rng.below(8));
        check_frame(bytes, 6 + run % 2, false);
    }
}

// Too short and too long, each with a check sequence that fits.
static void test_lengths()
{
    start_over();
    tb::Rng rng(84);
    for (size_t length : {1, 2, 17, 58, 59}) {
        check_frame(random_frame(rng, length), 7, false);
        check_frame(random_frame(rng, length), 6, false);
    }
    check_frame(random_frame(rng, 60), 7, true);
    check_frame(random_frame(rng, 1514), 6, true);
    for (size_t length : {1515, 1516, 1517, 1600, 3000}) {
        check_frame(random_frame(rng, length), 7, false);
        check_frame(random_frame(rng, length), 6, false);
    }
    // A whole frame straight after is still taken.
    check_frame(random_frame(rng, 64), 7, true);
}

// Frames cut off: by an error, by the start of another frame, and before the start delimiter.
static void test_cut_off()
{
    start_over();
    tb::Rng rng(85);
    for (unsigned run = 0; run < 50; run++) {
        std::vector<uint8_t> bytes = random_frame(rng, 60 + rng.below(200));
        // An error where the end would be.
        out.clear();
        ends = oks = 0;
        give(steps_of(bytes, 7, PAIR_ERROR));
        TB_CHECK(ends == 1 && oks == 0);

        // Another frame starts in the middle of this one: this one ends, not whole, and the
        // other is taken.
        std::vector<Step>    steps  = steps_of(bytes, 6 + run % 2);
        std::vector<uint8_t> second = random_frame(rng, 64 + rng.below(100));
        steps.resize(2 + rng.below((uint32_t)steps.size() - 2));
        std::vector<Step> more = steps_of(second, 7);
        steps.insert(steps.end(), more.begin(), more.end());
        out.clear();
        ends = oks = 0;
        give(steps);
        TB_CHECK(ends == 2 && oks == 1);
        TB_CHECK(out.size() >= second.size());
        if (out.size() >= second.size()) {
            TB_CHECK_BYTES(out.data() + out.size() - second.size(), second.data(), second.size());
        }
    }

    // A byte that is neither preamble nor start delimiter: no byte of the frame is passed on.
    for (unsigned where = 0; where < 5; where++) {
        std::vector<Step> steps = steps_of(random_frame(rng, 80), 7);
        steps[1 + where / 2].data ^= 0x01u << (8 * (where % 2));
        out.clear();
        ends = oks = 0;
        give(steps);
        TB_CHECK(ends == 1 && oks == 0);
        TB_CHECK(out.empty());
    }

    // Bytes and ends with no start before them are ignored.
    out.clear();
    ends = oks = 0;
    std::vector<Step> steps = steps_of(random_frame(rng, 80), 7);
    steps.erase(steps.begin());
    give(steps);
    give({{PAIR_ERROR, 0}, {PAIR_END, 0}, {PAIR_DATA1_END, 0x12}});
    TB_CHECK(ends == 0 && out.empty());
    check_frame(random_frame(rng, 64), 7, true);
}

// A frame's bytes go out in the cycle after they come in.
static void test_timing()
{
    start_over();
    tb::Rng              rng(86);
    std::vector<uint8_t> bytes = random_frame(rng, 64);
    std::vector<Step>    steps = steps_of(bytes, 7);
    out.clear();
    for (size_t n = 0; n < steps.size(); n++) {
        cycle(true, steps[n].kind, steps[n].data);
        // After the start and three preamble pairs, each step's two bytes are out.
        TB_CHECK_EQ(out.size(), n < 4 ? 0 : n == steps.size() - 1 ? bytes.size() : 2 * (n - 3));
    }
    TB_CHECK(top->frame_end && top->frame_ok);
    cycle(false, 0, 0);
    TB_CHECK(!top->frame_end && !top->frame_valid);
}

// A reset in the middle of a frame: the rest of it is ignored.
static void test_reset()
{
    start_over();
    tb::Rng           rng(87);
    std::vector<Step> steps = steps_of(random_frame(rng, 200), 7);
    for (size_t n = 0; n < 50; n++) {
        cycle(true, steps[n].kind, steps[n].data);
    }
    start_over();
    for (size_t n = 50; n < steps.size(); n++) {
        cycle(true, steps[n].kind, steps[n].data);
    }
    TB_CHECK(ends == 0 && out.empty());
    check_frame(random_frame(rng, 64), 6, true);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vmac_rx(tb::context.get());
    clock_ = new tb::Clock<Vmac_rx>(*top);
    tb::run("test_whole", test_whole);
    tb::run("test_damaged", test_damaged);
    tb::run("test_lengths", test_lengths);
    tb::run("test_cut_off", test_cut_off);
    tb::run("test_timing", test_timing);
    tb::run("test_reset", test_reset);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
