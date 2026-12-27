// tb_pcs_rx.cpp -- pcs_rx.sv against lines made by the rules of IEEE 802.3 clause 36 as
// sim/net_model.h writes them.
//
// The testbench makes the bits a sender would put on the fiber, gives them to the module twenty
// at a time on the recovered clock, starting at any bit, and checks the frames that come out on
// the diode's clock.  The two clocks are separate here: each has its own period, so the
// recovered clock can run faster or slower than the diode's, as the peer's oscillator may.

#include <vector>

#include "Vpcs_rx.h"
#include "net_model.h"
#include "tb_common.h"

static Vpcs_rx *top;
static tb::Rng  noise(71);

enum { PAIR_NONE, PAIR_START, PAIR_DATA2, PAIR_DATA1_END, PAIR_END, PAIR_ERROR };

// The fiber: the model's line as bits, and how far the module has read them.
static net::Line            line;
static size_t               groups_done;   // code groups of the line already turned into bits
static std::vector<uint8_t> bits;
static size_t               bit_cursor;

static void flush_line()
{
    for (; groups_done < line.groups.size(); groups_done++) {
        for (unsigned n = 0; n < 10; n++) {
            bits.push_back((line.groups[groups_done] >> n) & 1);
        }
    }
}

// The next twenty bits; the line is idle once everything asked for has been sent.
static uint32_t next_word()
{
    flush_line();
    while (bits.size() - bit_cursor < 20) {
        line.idle(1);
        flush_line();
    }
    uint32_t word = 0;
    for (unsigned n = 0; n < 20; n++) {
        word |= (uint32_t)bits[bit_cursor + n] << n;
    }
    bit_cursor += 20;
    return word;
}

// What came out: each step, and when the line was synchronized.
struct Step {
    unsigned kind, data;
};
static std::vector<Step> steps;
static bool              in_sync_now;
static unsigned          sync_rises, sync_falls;

// The two clocks.  Times are in thousandths of the diode's clock period.
static uint64_t period_clk = 1000, period_rec = 1000;
static uint64_t next_clk, next_rec;
static uint64_t clk_cycles;

// Runs to the next rising edge of either clock.
static void edge()
{
    if (next_rec <= next_clk) {
        top->rec_code = next_word();
        top->rec_clk  = 1;
        top->eval();
        top->rec_clk = 0;
        top->eval();
        next_rec += period_rec;
    } else {
        top->clk = 1;
        top->eval();
        top->clk = 0;
        top->eval();
        next_clk += period_clk;
        clk_cycles++;
        if (top->rx_valid) {
            TB_CHECK(top->rx_kind >= PAIR_START && top->rx_kind <= PAIR_ERROR);
            // Only a step with bytes carries them.
            if (top->rx_kind == PAIR_DATA1_END) {
                TB_CHECK(top->rx_data >> 8 == 0);
            } else if (top->rx_kind != PAIR_DATA2) {
                TB_CHECK(top->rx_data == 0);
            }
            steps.push_back({top->rx_kind, top->rx_data});
        } else {
            TB_CHECK(top->rx_kind == PAIR_NONE && top->rx_data == 0);
        }
        sync_rises += top->in_sync && !in_sync_now;
        sync_falls += !top->in_sync && in_sync_now;
        in_sync_now = top->in_sync;
    }
}

// Runs until the module has read every bit asked for, and `more` cycles of the diode's clock.
static void run(unsigned more = 40)
{
    flush_line();
    for (size_t target = bits.size(); bit_cursor < target;) {
        edge();
    }
    for (uint64_t until = clk_cycles + more; clk_cycles < until;) {
        edge();
    }
}

// A new line, starting `offset` bits before a code group, and the module reset.  `rec_per_mille`
// is the recovered clock's period in thousandths of the diode's.
static void start_over(unsigned offset, uint64_t rec_per_mille = 1000)
{
    line        = net::Line();
    groups_done = 0;
    bits.clear();
    bit_cursor = 0;
    for (unsigned n = 0; n < offset; n++) {
        bits.push_back(noise.below(2));
    }
    period_rec = rec_per_mille;
    next_clk   = 0;
    next_rec   = 1 + noise.below(999);
    top->rst   = 1;
    for (unsigned n = 0; n < 24; n++) {
        edge();
    }
    top->rst = 0;
    // The reset's own cycles read some idle; start counting from here.
    steps.clear();
    in_sync_now = false;
    sync_rises = sync_falls = 0;
}

// A frame as the receive MAC gets it.
struct Frame {
    std::vector<uint8_t> bytes;
    bool                 ended, error;
};

// The frames in the steps so far.  Steps outside a frame (after an error cut one off) are
// counted in `orphans`.
static std::vector<Frame> frames_of(const std::vector<Step> &list, unsigned *orphans = nullptr)
{
    std::vector<Frame> frames;
    bool               open = false;
    unsigned           lost = 0;
    for (const Step &s : list) {
        if (s.kind == PAIR_START) {
            TB_CHECK_MSG(!open, "a start inside a frame");
            frames.push_back({{}, false, false});
            open = true;
        } else if (!open) {
            lost++;
        } else if (s.kind == PAIR_DATA2) {
            frames.back().bytes.push_back((uint8_t)s.data);
            frames.back().bytes.push_back((uint8_t)(s.data >> 8));
        } else {
            if (s.kind == PAIR_DATA1_END) {
                frames.back().bytes.push_back((uint8_t)s.data);
            }
            frames.back().ended = true;
            frames.back().error = s.kind == PAIR_ERROR;
            open                = false;
        }
    }
    if (orphans != nullptr) {
        *orphans = lost;
    } else {
        TB_CHECK_MSG(lost == 0, "%u steps outside a frame", lost);
    }
    return frames;
}

static std::vector<uint8_t> random_frame(tb::Rng &rng, size_t length)
{
    std::vector<uint8_t> bytes(length);
    rng.fill(bytes.data(), length);
    return bytes;
}

// What the module passes on of a frame sent whole: all but its first two bytes, which /S/ and
// the dropped preamble byte stand for.
static void check_whole(const Frame &got, const std::vector<uint8_t> &sent)
{
    TB_CHECK(got.ended && !got.error);
    TB_CHECK_EQ(got.bytes.size(), sent.size() - 2);
    if (got.bytes.size() == sent.size() - 2) {
        TB_CHECK_BYTES(got.bytes.data(), sent.data() + 2, got.bytes.size());
    }
}

// The running disparity before code group `index` of the line.
static bool disparity_before(size_t index)
{
    bool disparity = false;
    for (size_t n = 0; n < index; n++) {
        disparity = net::disparity_after(line.groups[n], disparity);
    }
    return disparity;
}

// Ten bits that are no code group, and leave the running disparity as code group `index` does:
// what the line carries there is replaced by them.
static void damage(size_t index, unsigned offset)
{
    bool before = disparity_before(index), after = net::disparity_after(line.groups[index], before);
    for (unsigned code = noise.below(1024);; code = (code + 1) % 1024) {
        if (!net::decode(code, false).known && net::disparity_after(code, before) == after) {
            for (unsigned n = 0; n < 10; n++) {
                bits[offset + 10 * index + n] = (code >> n) & 1;
            }
            return;
        }
    }
}

// Every bit alignment: the module finds the code groups, synchronizes, and passes on frames of
// even and odd lengths.
static void test_alignments()
{
    tb::Rng rng(72);
    for (unsigned offset = 0; offset < 20; offset++) {
        start_over(offset);
        line.idle(12);
        run();
        TB_CHECK_MSG(top->in_sync, "not synchronized at offset %u", offset);
        TB_CHECK(steps.empty());
        std::vector<std::vector<uint8_t>> sent;
        for (size_t length : {72, 73, 9, 10, 300}) {
            sent.push_back(random_frame(rng, length));
            line.frame(sent.back());
            line.idle(6);
        }
        run();
        std::vector<Frame> got = frames_of(steps);
        TB_CHECK_EQ(got.size(), sent.size());
        for (size_t n = 0; n < got.size() && n < sent.size(); n++) {
            check_whole(got[n], sent[n]);
        }
        TB_CHECK(sync_rises == 1 && sync_falls == 0);
    }
}

// The recovered clock faster and slower than the diode's, and the longest frames with the
// shortest gaps: nothing is lost, and nothing is passed on twice.
static void test_clock_rates()
{
    tb::Rng rng(73);
    for (uint64_t rec_per_mille : {1000, 997, 1003, 999, 1001}) {
        start_over(noise.below(20), rec_per_mille);
        line.idle(12);
        std::vector<std::vector<uint8_t>> sent;
        for (unsigned n = 0; n < 60; n++) {
            sent.push_back(random_frame(rng, n % 3 == 0 ? 1530 : 60 + rng.below(1400)));
            line.frame(sent.back());
            line.idle(6);
        }
        run();
        std::vector<Frame> got = frames_of(steps);
        TB_CHECK_EQ(got.size(), sent.size());
        for (size_t n = 0; n < got.size() && n < sent.size(); n++) {
            check_whole(got[n], sent[n]);
        }
        TB_CHECK(sync_falls == 0);
    }
}

// A code group that is none, inside a frame: the frame is cut off with an error, the line stays
// synchronized, and the next frame is whole.
static void test_damaged_frame()
{
    tb::Rng rng(74);
    for (unsigned run_index = 0; run_index < 40; run_index++) {
        unsigned offset = noise.below(20);
        start_over(offset);
        line.idle(12);
        std::vector<uint8_t> first = random_frame(rng, 100 + rng.below(100)), second = random_frame(rng, 80);
        size_t               start = line.groups.size();
        line.frame(first);
        line.idle(8);
        line.frame(second);
        line.idle(8);
        flush_line();
        size_t where = 2 + rng.below((uint32_t)first.size() - 2);   // a byte after the first pair
        damage(start + where, offset);
        run();
        unsigned           orphans = 0;
        std::vector<Frame> got     = frames_of(steps, &orphans);
        TB_CHECK_EQ(got.size(), 2);
        if (got.size() == 2) {
            // The bytes before the damage arrived, in whole pairs.
            TB_CHECK(got[0].ended && got[0].error);
            TB_CHECK_EQ(got[0].bytes.size(), (where - 2) / 2 * 2);
            TB_CHECK_BYTES(got[0].bytes.data(), first.data() + 2, got[0].bytes.size());
            check_whole(got[1], second);
        }
        TB_CHECK(top->in_sync && sync_falls == 0);
    }
}

// Synchronization is lost by the fourth invalid code group and not by the third, and four
// valid ones take a count back.
static void test_losing_sync()
{
    // Three in a row: still synchronized.  Then four valid and one invalid, four times: still
    // synchronized.  Then four in a row: lost, and found again from the idle that follows.
    unsigned offset = 7;
    start_over(offset);
    line.idle(60);
    flush_line();
    run(0);
    size_t base = line.groups.size();
    line.idle(200);
    flush_line();
    for (size_t n = 0; n < 3; n++) {
        damage(base + 20 + n, offset);
    }
    for (size_t n = 0; n < 4; n++) {
        damage(base + 60 + 5 * n, offset);
    }
    run(0);
    TB_CHECK(top->in_sync && sync_falls == 0);
    base = line.groups.size();
    line.idle(40);
    flush_line();
    for (size_t n = 0; n < 4; n++) {
        damage(base + 10 + n, offset);
    }
    run();
    TB_CHECK(top->in_sync);
    TB_CHECK(sync_falls == 1 && sync_rises == 2);
    TB_CHECK(steps.empty());

    // A frame after all that is whole.
    tb::Rng              rng(75);
    std::vector<uint8_t> sent = random_frame(rng, 64);
    line.frame(sent);
    run();
    std::vector<Frame> got = frames_of(steps);
    TB_CHECK_EQ(got.size(), 1);
    if (got.size() == 1) {
        check_whole(got[0], sent);
    }
}

// A whole code group too many on the fiber between two idle pairs: every code group after it
// is one the code allows, but the commas are now in odd positions.  That counts against the
// line, so the module loses synchronization, finds the code groups again, and passes on the
// frame that follows.
static void test_shifted_by_a_code_group()
{
    tb::Rng rng(80);
    start_over(noise.below(20));
    line.idle(12);
    // D21.5 is the same ten bits at either disparity and leaves it as it was.  The bits go
    // straight on the fiber, so that the model's line still counts its own positions.
    flush_line();
    for (unsigned n = 0; n < 10; n++) {
        bits.push_back((net::encode(net::D21_5, false, false) >> n) & 1);
    }
    line.idle(40);
    std::vector<uint8_t> sent = random_frame(rng, 120);
    line.frame(sent);
    line.idle(8);
    run();
    std::vector<Frame> got = frames_of(steps);
    TB_CHECK_EQ(got.size(), 1);
    if (got.size() == 1) {
        check_whole(got[0], sent);
    }
    TB_CHECK(top->in_sync && sync_falls == 1);
}

// Whether the receive MAC would find the bytes a whole frame: a start delimiter after the
// preamble, and after it bytes that end with their own check sequence.
static bool fcs_fits(const std::vector<uint8_t> &bytes)
{
    size_t start = 0;
    while (start < bytes.size() && bytes[start] == 0x55) {
        start++;
    }
    if (start == bytes.size() || bytes[start] != 0xD5 || bytes.size() - (start + 1) < 4) {
        return false;
    }
    const uint8_t *frame  = bytes.data() + start + 1;
    size_t         length = bytes.size() - (start + 1) - 4;
    uint32_t       check  = 0;
    for (int n = 0; n < 4; n++) {
        check |= (uint32_t)frame[length + n] << (8 * n);
    }
    return net::fcs(frame, length) == check;
}

// Whether a damaged frame is rejected: the module cut it off with an error, or the check
// sequence does not fit what it passed on.  The module does not check what follows /T/, so
// shifted bits or noise that happen to make a /T/ end a frame without an error; mac_rx.sv then
// rejects it by its check sequence.
static bool rejected(const Frame &frame) { return frame.ended && (frame.error || !fcs_fits(frame.bytes)); }

// A bit is lost from the fiber in the middle of a frame: the frame is rejected, the module
// finds the code groups again at their new place, and later frames are whole.  Then the fiber
// carries noise for a while, and the same holds.
static void test_slip_and_noise()
{
    tb::Rng rng(76);
    for (unsigned run_index = 0; run_index < 20; run_index++) {
        start_over(noise.below(20));
        line.idle(12);
        // The first frame is 400 bytes with a preamble and a check sequence that fits.
        std::vector<uint8_t> first = net::with_preamble(net::with_fcs(random_frame(rng, 388)));
        std::vector<uint8_t> second = random_frame(rng, 90), third = random_frame(rng, 91);
        TB_CHECK(fcs_fits(std::vector<uint8_t>(first.begin() + 2, first.end())));
        line.frame(first);
        line.idle(30);
        flush_line();
        bits.erase(bits.begin() + (long)(bit_cursor + 500 + rng.below(3000)));
        line.frame(second);
        line.idle(8);
        run();
        unsigned           orphans = 0;
        std::vector<Frame> got     = frames_of(steps, &orphans);
        TB_CHECK(got.size() >= 2);
        for (size_t n = 0; n + 1 < got.size(); n++) {
            TB_CHECK(rejected(got[n]));   // the first frame, and anything its shifted bits started
        }
        if (got.size() >= 2) {
            check_whole(got.back(), second);
        }
        TB_CHECK(top->in_sync && sync_falls == 1);

        // Noise: 3,000 random bits, then idle.
        steps.clear();
        for (unsigned n = 0; n < 3000; n++) {
            bits.push_back(noise.below(2));
        }
        line.idle(40);
        line.frame(third);
        line.idle(8);
        run();
        got = frames_of(steps, &orphans);
        TB_CHECK(!got.empty());
        for (size_t n = 0; n + 1 < got.size(); n++) {
            TB_CHECK(rejected(got[n]));   // anything the noise started
        }
        if (!got.empty()) {
            check_whole(got.back(), third);
        }
        TB_CHECK(top->in_sync);
    }
}

// A frame that does not end, with the diode's clock the slower: the crossing fills, the frame
// is cut off with an error, and a frame after it is whole.
static void test_endless_frame()
{
    tb::Rng rng(77);
    start_over(noise.below(20), 995);
    line.idle(12);
    line.frame(random_frame(rng, 40000));
    line.idle(60);
    std::vector<uint8_t> sent = random_frame(rng, 200);
    line.frame(sent);
    line.idle(8);
    run();
    unsigned           orphans = 0;
    std::vector<Frame> got     = frames_of(steps, &orphans);
    TB_CHECK(got.size() >= 2);
    if (got.size() >= 2) {
        TB_CHECK(got[0].ended && got[0].error);
        TB_CHECK(got[0].bytes.size() > 2000 && got[0].bytes.size() < 20000);
        check_whole(got.back(), sent);
    }
    TB_CHECK(orphans > 1000);
    TB_CHECK(top->in_sync && sync_falls == 0);
    std::printf("    the endless frame was cut off after %zu bytes\n", got.empty() ? 0 : got[0].bytes.size());
}

// A reset in the middle of a frame leaves nothing of it behind.
static void test_reset()
{
    tb::Rng rng(78);
    start_over(3);
    line.idle(12);
    line.frame(random_frame(rng, 600));
    flush_line();
    while (bit_cursor + 2000 < bits.size()) {
        edge();
    }
    TB_CHECK(!steps.empty());
    unsigned offset = 11;
    start_over(offset);
    // The line the new run reads is idle from here.
    line.idle(12);
    std::vector<uint8_t> sent = random_frame(rng, 77);
    line.frame(sent);
    run();
    std::vector<Frame> got = frames_of(steps);
    TB_CHECK_EQ(got.size(), 1);
    if (got.size() == 1) {
        check_whole(got[0], sent);
    }
}

// How long a frame's first step takes to cross.
static void test_cycles()
{
    start_over(0);
    line.idle(12);
    run();
    tb::Rng rng(79);
    line.frame(random_frame(rng, 64));
    flush_line();
    uint64_t began = clk_cycles;
    while (steps.empty() && clk_cycles < began + 100) {
        edge();
    }
    tb::report_cycles("pcs_rx, from /S/ at the receiver to the start at the MAC", clk_cycles - began);
    run();
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top           = new Vpcs_rx(tb::context.get());
    top->clk      = 0;
    top->rec_clk  = 0;
    top->rst      = 0;
    top->rec_code = 0;
    top->eval();
    tb::run("test_alignments", test_alignments);
    tb::run("test_clock_rates", test_clock_rates);
    tb::run("test_damaged_frame", test_damaged_frame);
    tb::run("test_losing_sync", test_losing_sync);
    tb::run("test_shifted_by_a_code_group", test_shifted_by_a_code_group);
    tb::run("test_slip_and_noise", test_slip_and_noise);
    tb::run("test_endless_frame", test_endless_frame);
    tb::run("test_reset", test_reset);
    tb::run("test_cycles", test_cycles);
    top->final();
    delete top;
    return tb::finish();
}
