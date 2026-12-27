// tb_mac_tx.cpp -- mac_tx.sv against the Ethernet frame as sim/net_model.h builds it: seven
// preamble bytes, the start delimiter, the frame's bytes and the check sequence, two bytes a
// cycle without a break, and then the gap before the next frame.

#include <vector>

#include "Vmac_tx.h"
#include "net_model.h"
#include "tb_common.h"

static Vmac_tx            *top;
static tb::Clock<Vmac_tx> *clock_;
static tb::Rng             noise(51);

// What has come out on tx_en and tx_data since the last look.
static std::vector<uint8_t> sent;
static uint64_t             first_out, last_out;   // the cycles of the first and last bytes
static bool                 broken;                // a cycle without bytes between two with
static uint64_t             now;

static void start_over()
{
    top->frame_valid = 0;
    top->frame_data  = 0;
    top->frame_keep  = 0;
    top->frame_last  = 0;
    clock_->reset(3);
    sent.clear();
    broken = false;
}

static void cycle(bool valid, unsigned data, bool keep, bool last)
{
    top->frame_valid = valid;
    top->frame_data  = data;
    top->frame_keep  = keep;
    top->frame_last  = last;
    clock_->tick();
    now++;
    if (top->tx_en != 0) {
        TB_CHECK(top->tx_en == 3 || top->tx_en == 1);
        if (sent.empty()) {
            first_out = now;
        } else if (last_out + 1 != now) {
            broken = true;
        }
        last_out = now;
        sent.push_back((uint8_t)top->tx_data);
        if (top->tx_en == 3) {
            sent.push_back((uint8_t)(top->tx_data >> 8));
        }
    }
}

// Gives one frame and runs until the module is free again.  Returns the cycles from the frame's
// first to the first cycle in which another could start.
static uint64_t send(const std::vector<uint8_t> &frame)
{
    sent.clear();
    broken             = false;
    uint64_t began     = now;
    for (size_t n = 0; n < frame.size(); n += 2) {
        bool two = n + 1 < frame.size();
        cycle(true, frame[n] | (two ? frame[n + 1] : noise.byte()) << 8, two, n + 2 >= frame.size());
        TB_CHECK(top->busy);
    }
    unsigned waited = 0;
    while (top->busy && waited++ < 100) {
        cycle(false, noise.u32() & 0xFFFF, noise.below(2), noise.below(2));
    }
    TB_CHECK(!top->busy);

    std::vector<uint8_t> want = net::with_preamble(net::with_fcs(frame));
    TB_CHECK_EQ(sent.size(), want.size());
    if (sent.size() == want.size()) {
        TB_CHECK_BYTES(sent.data(), want.data(), want.size());
    }
    TB_CHECK(!broken);
    // The preamble starts in the cycle after the frame's first, and the next frame cannot
    // start until twelve bytes of gap and the three code groups that end a frame have gone.
    TB_CHECK_EQ(first_out, began + 1);
    TB_CHECK(now - last_out >= 8);
    return now - began;
}

static std::vector<uint8_t> random_frame(tb::Rng &rng, size_t length)
{
    std::vector<uint8_t> frame(length);
    rng.fill(frame.data(), length);
    return frame;
}

// The shortest frame, and one byte more: the check sequence beside the last byte.
static void test_shortest()
{
    start_over();
    tb::Rng rng(52);
    TB_CHECK(!top->busy && top->tx_en == 0);
    send(random_frame(rng, 60));
    send(random_frame(rng, 61));
}

// A frame whose check sequence is known: 60 bytes of zeros.
static void test_known()
{
    start_over();
    std::vector<uint8_t> zeros(60, 0);
    send(zeros);
    // CRC-32 of 60 zero bytes, by the Python standard library: zlib.crc32(bytes(60)).
    TB_CHECK_EQ(net::fcs(zeros.data(), zeros.size()), 0x04128908u);
    TB_CHECK_EQ(tb::load_word(&sent[68]), 0x04128908u);
}

// Every length from 60 to 130, and random lengths up to the longest frame, one straight after
// another.
static void test_lengths()
{
    start_over();
    tb::Rng rng(53);
    for (size_t length = 60; length <= 130; length++) {
        // The time depends on the length alone: the preamble, the frame and its check sequence
        // two bytes a cycle, and the gap.
        TB_CHECK_EQ(send(random_frame(rng, length)), (8 + length + 4 + 1) / 2 + 8);
    }
    for (unsigned run = 0; run < 100; run++) {
        send(random_frame(rng, 60 + rng.below(1455)));
    }
    send(random_frame(rng, 1514));
}

// The same frame twice takes the same cycles and gives the same bytes; another frame of the
// same length takes the same cycles.
static void test_timing()
{
    start_over();
    tb::Rng              rng(54);
    std::vector<uint8_t> a = random_frame(rng, 298), b = random_frame(rng, 298);
    uint64_t             first = send(a);
    TB_CHECK_EQ(send(a), first);
    TB_CHECK_EQ(send(b), first);
    tb::report_cycles("mac_tx, a 298-byte frame and its gap", first);
    tb::report_cycles("mac_tx, a 1,066-byte frame and its gap", send(random_frame(rng, 1066)));
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vmac_tx(tb::context.get());
    clock_ = new tb::Clock<Vmac_tx>(*top);
    tb::run("test_shortest", test_shortest);
    tb::run("test_known", test_known);
    tb::run("test_lengths", test_lengths);
    tb::run("test_timing", test_timing);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
