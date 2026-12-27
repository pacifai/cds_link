// tb_udp_tx.cpp -- udp_tx.sv against the frame of a UDP datagram as sim/net_model.h builds it,
// and against frames made by the Python standard library.
//
// Built with -DPACKET_BYTES=n, the module's parameter.

#include <vector>

#include "Vudp_tx.h"
#include "net_model.h"
#include "tb_common.h"

static Vudp_tx            *top;
static tb::Clock<Vudp_tx> *clock_;
static tb::Rng             noise(61);

static const unsigned PACKET_WORDS = (PACKET_BYTES + 3) / 4;

// The module's default addresses and ports.
static const net::Addresses ADDRESSES = {0x020000000002ull, 0x020000000001ull, 0xC0000201u, 0xC0000202u, 5000, 5000, 64};

static std::vector<uint8_t> packet_mem(4 * PACKET_WORDS);
static std::vector<uint8_t> frame;        // what came out
static uint64_t             now, first_out, last_out, done_at;
static bool                 broken, flags_wrong;
static unsigned             reads;

static void cycle(bool start)
{
    top->start = start;
    top->eval();
    // The packet's memory: a word in the cycle after it is asked for, and garbage otherwise.
    bool     reading = top->packet_rd_en;
    uint32_t word    = noise.u32();
    if (reading) {
        TB_CHECK(top->packet_rd_word < PACKET_WORDS);
        word = tb::load_word(&packet_mem[4 * (top->packet_rd_word % PACKET_WORDS)]);
        reads++;
    }
    clock_->tick();
    now++;
    top->packet_rd_data = word;
    top->eval();
    if (top->frame_valid) {
        if (frame.empty()) {
            first_out = now;
        } else if (last_out + 1 != now) {
            broken = true;
        }
        last_out = now;
        frame.push_back((uint8_t)top->frame_data);
        if (top->frame_keep) {
            frame.push_back((uint8_t)(top->frame_data >> 8));
        } else if (!top->frame_last || (top->frame_data >> 8) != 0) {
            flags_wrong = true;   // one byte only in the last cycle, beside zeros
        }
        if (top->frame_last != (frame.size() == 42 + PACKET_BYTES)) {
            flags_wrong = true;
        }
    }
    if (top->done) {
        done_at = now;
    }
}

static void start_over()
{
    top->start          = 0;
    top->packet_rd_data = 0;
    clock_->reset(3);
}

// Sends the packet in the memory and compares the frame with `want`.  Returns the cycles from
// the start to the frame's last.
static uint64_t send(const std::vector<uint8_t> &want)
{
    frame.clear();
    broken = flags_wrong = false;
    reads = 0;
    done_at            = 0;
    TB_CHECK(!top->busy);
    uint64_t began = now;
    cycle(true);
    unsigned waited = 0;
    while (top->busy && waited++ < 2000) {
        cycle(false);
    }
    TB_CHECK(!top->busy);
    cycle(false);
    TB_CHECK_EQ(frame.size(), want.size());
    if (frame.size() == want.size()) {
        TB_CHECK_BYTES(frame.data(), want.data(), want.size());
    }
    TB_CHECK(!broken && !flags_wrong);
    // The frame's first bytes are out in the cycle after the start; `done` comes with its last;
    // each word of the packet is read once.
    TB_CHECK_EQ(first_out, began + 1);
    TB_CHECK_EQ(done_at, last_out);
    TB_CHECK_EQ(reads, PACKET_WORDS);
    return last_out - began;
}

// The frames that the Python standard library makes (struct, socket.inet_aton and a ones'
// complement sum; zlib.crc32 of the whole frame) for the payload byte n = 7n + 3 and the
// module's default addresses.
static void test_known()
{
    struct Known {
        unsigned    packet_bytes;
        const char *headers;
        uint32_t    crc;
    };
    static const Known known[] = {
        {256, "02000000000202000000000108004500011c000040004011b5cdc0000201c00002021388138801080000", 0x2680AF39u},
        {1024, "02000000000202000000000108004500041c000040004011b2cdc0000201c00002021388138804080000", 0x3E547D6Au},
        {255, "02000000000202000000000108004500011b000040004011b5cec0000201c00002021388138801070000", 0xBF46A46Du},
    };
    start_over();
    for (unsigned n = 0; n < PACKET_BYTES; n++) {
        packet_mem[n] = (uint8_t)(7 * n + 3);
    }
    std::vector<uint8_t> want = net::udp_frame(ADDRESSES, packet_mem.data(), PACKET_BYTES, false);
    send(want);
    bool found = false;
    for (const Known &k : known) {
        if (k.packet_bytes != PACKET_BYTES) {
            continue;
        }
        found = true;
        for (unsigned n = 0; n < 42 && frame.size() >= 42; n++) {
            unsigned byte_value = 0;
            std::sscanf(k.headers + 2 * n, "%2x", &byte_value);
            TB_CHECK_MSG(frame[n] == byte_value, "header byte %u: got 0x%02x, want 0x%02x", n, frame[n], byte_value);
        }
        // zlib.crc32 is the frame check sequence.
        TB_CHECK_EQ(net::fcs(frame.data(), frame.size()), k.crc);
    }
    if (!found) {
        std::printf("    no Python frame for this packet length\n");
    }
    // The IPv4 header's ten words sum to all ones with its checksum in place.
    TB_CHECK_EQ(net::ones_sum(&frame[14], 20), 0xFFFF);
}

// Random packets, one straight after another: the bytes around the packet in its memory's
// last word never show.
static void test_random()
{
    start_over();
    tb::Rng  rng(62);
    uint64_t took = 0;
    for (unsigned run = 0; run < 50; run++) {
        rng.fill(packet_mem.data(), packet_mem.size());
        uint64_t cycles = send(net::udp_frame(ADDRESSES, packet_mem.data(), PACKET_BYTES, false));
        // The time is the same for every packet.
        TB_CHECK(run == 0 || cycles == took);
        took = cycles;
    }
    TB_CHECK_EQ(took, (42 + PACKET_BYTES + 1) / 2);
    tb::report_cycles("udp_tx, a frame", took);
}

// A reset during a frame: the next frame is whole.
static void test_reset()
{
    start_over();
    tb::Rng rng(63);
    rng.fill(packet_mem.data(), packet_mem.size());
    cycle(true);
    for (unsigned n = 0; n < 30; n++) {
        cycle(false);
    }
    start_over();
    send(net::udp_frame(ADDRESSES, packet_mem.data(), PACKET_BYTES, false));
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vudp_tx(tb::context.get());
    clock_ = new tb::Clock<Vudp_tx>(*top);
    std::printf("    udp_tx built with PACKET_BYTES = %d\n", PACKET_BYTES);
    tb::run("test_known", test_known);
    tb::run("test_random", test_random);
    tb::run("test_reset", test_reset);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
