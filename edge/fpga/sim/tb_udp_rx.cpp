// tb_udp_rx.cpp -- udp_rx.sv against frames of UDP datagrams as sim/net_model.h builds them:
// right ones, and ones wrong in each way the kernel would refuse for the C.
//
// Built with -DPACKET_BYTES=n, the module's parameter.

#include <vector>

#include "Vudp_rx.h"
#include "net_model.h"
#include "tb_common.h"

static Vudp_rx            *top;
static tb::Clock<Vudp_rx> *clock_;
static tb::Rng             noise(91);

// A datagram to the module's default address and port, from anyone.
static const net::Addresses ADDRESSES = {0x020000000001ull, 0x0200000000AAull, 0xC6336407u, 0xC0000201u, 40000, 5000, 61};

// What came out since the last look.
static std::vector<uint8_t> packet;
static unsigned             commits, aborts, wrong_sizes;
static uint64_t             now, verdict_at;

static void cycle(bool valid, unsigned data, bool keep, bool end, bool ok)
{
    top->frame_valid = valid;
    top->frame_data  = data;
    top->frame_keep  = keep;
    top->frame_end   = end;
    top->frame_ok    = ok;
    clock_->tick();
    now++;
    if (top->packet_valid) {
        packet.push_back((uint8_t)top->packet_data);
        packet.push_back((uint8_t)(top->packet_data >> 8));
    } else {
        TB_CHECK(top->packet_data == 0);
    }
    TB_CHECK(!(top->packet_commit && top->packet_abort));
    TB_CHECK(!top->wrong_size || top->packet_abort);
    commits     += top->packet_commit;
    aborts      += top->packet_abort;
    wrong_sizes += top->wrong_size;
    if (top->packet_commit || top->packet_abort) {
        verdict_at = now;
    }
}

static void start_over()
{
    top->frame_valid = 0;
    top->frame_data  = 0;
    top->frame_keep  = 0;
    top->frame_end   = 0;
    top->frame_ok    = 0;
    clock_->reset(3);
}

enum Verdict { COMMIT, ABORT, WRONG_SIZE };

// Gives a frame as mac_rx.sv does: its bytes two at a time with the check sequence last, the
// end with the last bytes or in a later cycle, and whether it was whole.
static void give(const std::vector<uint8_t> &frame, bool whole, Verdict want, const uint8_t *payload = nullptr)
{
    std::vector<uint8_t> bytes     = net::with_fcs(frame);
    bool                 end_later = noise.below(2) != 0;
    packet.clear();
    commits = aborts = wrong_sizes = 0;
    uint64_t ended = 0;
    for (size_t n = 0; n < bytes.size(); n += 2) {
        bool two = n + 1 < bytes.size(), last = n + 2 >= bytes.size();
        while (noise.below(8) == 0) {
            cycle(false, noise.u32() & 0xFFFF, noise.below(2), false, noise.below(2));   // ignored
        }
        cycle(true, bytes[n] | (two ? bytes[n + 1] : 0) << 8, two, last && !end_later, whole);
        if (last && !end_later) {
            ended = now;
        }
    }
    if (end_later) {
        cycle(false, 0, 0, true, whole);
        ended = now;
    }
    for (unsigned n = 0; n < 4; n++) {
        cycle(false, noise.u32() & 0xFFFF, noise.below(2), false, noise.below(2));
    }
    TB_CHECK_EQ(commits, want == COMMIT);
    TB_CHECK_EQ(aborts, want != COMMIT);
    TB_CHECK_EQ(wrong_sizes, want == WRONG_SIZE);
    // The verdict comes two cycles after the end: `ended` counts the clock edge that took the
    // end, and the verdict is out after the next one.
    TB_CHECK_EQ(verdict_at, ended + 1);
    if (want == COMMIT && payload != nullptr) {
        // The payload was passed on, in whole pairs: an odd packet's last byte beside a zero.
        TB_CHECK_EQ(packet.size(), (PACKET_BYTES + 1) / 2 * 2);
        if (packet.size() >= PACKET_BYTES) {
            TB_CHECK_BYTES(packet.data(), payload, PACKET_BYTES);
            TB_CHECK(PACKET_BYTES % 2 == 0 || packet[PACKET_BYTES] == 0);
        }
    }
}

// Sets the IPv4 header's checksum again after a change to the header.
static void fix_ip_checksum(std::vector<uint8_t> &frame)
{
    frame[24] = frame[25] = 0;
    uint16_t check = (uint16_t)~net::ones_sum(&frame[14], 20);
    frame[24]      = (uint8_t)(check >> 8);
    frame[25]      = (uint8_t)check;
}

static std::vector<uint8_t> random_payload(tb::Rng &rng, size_t length = PACKET_BYTES)
{
    std::vector<uint8_t> payload(length);
    rng.fill(payload.data(), length);
    return payload;
}

// Datagrams for this end, with and without a UDP checksum, from different senders.
static void test_accepts()
{
    start_over();
    tb::Rng rng(92);
    for (unsigned run = 0; run < 40; run++) {
        std::vector<uint8_t> payload = random_payload(rng);
        net::Addresses       a       = ADDRESSES;
        if (run % 4 == 3) {
            a.mac_source   = rng.u64() & 0xFFFFFFFFFFFFull;
            a.ip_source    = rng.u32();
            a.port_source  = (uint16_t)rng.u32();
            a.time_to_live = rng.byte();
        }
        give(net::udp_frame(a, payload.data(), payload.size(), run % 2 != 0), true, COMMIT, payload.data());
    }
    // The fields the kernel does not care about: the service byte, the identification, the
    // don't-fragment flag.
    std::vector<uint8_t> payload = random_payload(rng);
    std::vector<uint8_t> frame   = net::udp_frame(ADDRESSES, payload.data(), payload.size(), true);
    frame[15] = 0xB8;
    frame[18] = 0x12;
    frame[19] = 0x34;
    frame[20] = 0x00;
    fix_ip_checksum(frame);
    give(frame, true, COMMIT, payload.data());
}

// Each thing that makes a frame not a datagram for this end.
static void test_refuses()
{
    start_over();
    tb::Rng              rng(93);
    std::vector<uint8_t> payload = random_payload(rng);
    const std::vector<uint8_t> good = net::udp_frame(ADDRESSES, payload.data(), payload.size(), true);
    give(good, true, COMMIT, payload.data());

    // A frame that was not whole.
    give(good, false, ABORT);

    // Other addresses and ports.
    net::Addresses a = ADDRESSES;
    a.mac_destination = 0x020000000003ull;
    give(net::udp_frame(a, payload.data(), payload.size(), true), true, ABORT);
    a                 = ADDRESSES;
    a.mac_destination = 0xFFFFFFFFFFFFull;   // a broadcast
    give(net::udp_frame(a, payload.data(), payload.size(), true), true, ABORT);
    a                = ADDRESSES;
    a.ip_destination = 0xC0000203u;
    give(net::udp_frame(a, payload.data(), payload.size(), true), true, ABORT);
    a                  = ADDRESSES;
    a.port_destination = 5001;
    give(net::udp_frame(a, payload.data(), payload.size(), true), true, ABORT);

    // Each byte of the headers that must be as it is, changed; the IPv4 checksum set again
    // where the byte is in that header, so that the change itself is what is refused.
    struct Change {
        unsigned    index;
        uint8_t     value;
        const char *what;
    };
    static const Change changes[] = {
        {0, 0x03, "destination address, first byte"},
        {5, 0x00, "destination address, last byte"},
        {12, 0x86, "type, first byte"},
        {13, 0x06, "type: ARP"},
        {14, 0x46, "an IPv4 header with options"},
        {14, 0x65, "IP version 6"},
        {20, 0x60, "more fragments"},
        {20, 0x41, "a fragment offset, high bits"},
        {21, 0x08, "a fragment offset, low bits"},
        {23, 6, "TCP"},
        {30, 0xC1, "destination IP address, first byte"},
        {33, 0x02, "destination IP address, last byte"},
        {36, 0x14, "destination port, first byte"},
        {37, 0x89, "destination port, last byte"},
    };
    for (const Change &c : changes) {
        std::vector<uint8_t> frame = good;
        frame[c.index]             = c.value;
        if (c.index >= 14 && c.index < 34) {
            fix_ip_checksum(frame);
        }
        commits = 0;
        give(frame, true, ABORT);
        TB_CHECK_MSG(commits == 0, "accepted: %s", c.what);
    }

    // A wrong IPv4 checksum; a wrong UDP checksum; a payload byte changed under a UDP checksum.
    std::vector<uint8_t> frame = good;
    frame[25] ^= 0x01;
    give(frame, true, ABORT);
    frame = good;
    frame[41] ^= 0x80;
    give(frame, true, ABORT);
    frame = good;
    frame[42 + rng.below(PACKET_BYTES)] ^= 0x04;
    give(frame, true, ABORT);
    // The same payload change with no UDP checksum is not this module's to see.
    frame = net::udp_frame(ADDRESSES, payload.data(), payload.size(), false);
    frame[42 + rng.below(PACKET_BYTES)] ^= 0x04;
    give(frame, true, COMMIT);

    give(good, true, COMMIT, payload.data());
}

// Datagrams for this port of other lengths: refused, and reported.
static void test_wrong_size()
{
    start_over();
    tb::Rng rng(94);
    for (size_t length : {(size_t)18, (size_t)PACKET_BYTES - 1, (size_t)PACKET_BYTES + 1, (size_t)PACKET_BYTES + 2, (size_t)1472}) {
        std::vector<uint8_t> payload = random_payload(rng, length);
        give(net::udp_frame(ADDRESSES, payload.data(), payload.size(), true), true, WRONG_SIZE);
        give(net::udp_frame(ADDRESSES, payload.data(), payload.size(), false), true, WRONG_SIZE);
    }
    // The length fields of a packet, on a frame that is longer or shorter than they say.
    std::vector<uint8_t> payload = random_payload(rng);
    std::vector<uint8_t> frame   = net::udp_frame(ADDRESSES, payload.data(), payload.size(), false);
    frame.push_back(0);
    give(frame, true, WRONG_SIZE);
    frame.pop_back();
    frame.pop_back();
    give(frame, true, WRONG_SIZE);
    // A datagram of another length for another port is not reported.
    net::Addresses a   = ADDRESSES;
    a.port_destination = 6000;
    payload            = random_payload(rng, 100);
    give(net::udp_frame(a, payload.data(), payload.size(), true), true, ABORT);
    // And a packet after all that is taken.
    payload = random_payload(rng);
    give(net::udp_frame(ADDRESSES, payload.data(), payload.size(), true), true, COMMIT, payload.data());
}

// Frames that are not datagrams at all: short ones, and random bytes.
static void test_other_frames()
{
    start_over();
    tb::Rng rng(95);
    for (unsigned run = 0; run < 200; run++) {
        std::vector<uint8_t> frame(1 + rng.below(run % 2 == 0 ? 80 : 1514));
        rng.fill(frame.data(), frame.size());
        if (run % 4 == 1) {
            // To this end's address, so that the later checks are reached.
            for (int n = 0; n < 6; n++) {
                frame[n] = (uint8_t)(ADDRESSES.mac_destination >> (8 * (5 - n)));
            }
        }
        commits = 0;
        give(frame, run % 3 != 0, ABORT);
    }
    std::vector<uint8_t> payload = random_payload(rng);
    give(net::udp_frame(ADDRESSES, payload.data(), payload.size(), false), true, COMMIT, payload.data());
}

// A reset in the middle of a frame leaves nothing of it behind.
static void test_reset()
{
    start_over();
    tb::Rng              rng(96);
    std::vector<uint8_t> payload = random_payload(rng);
    std::vector<uint8_t> frame   = net::udp_frame(ADDRESSES, payload.data(), payload.size(), true);
    for (size_t n = 0; n < 60; n += 2) {
        cycle(true, (frame[n] ^ 0xFF) | frame[n + 1] << 8, true, false, false);
    }
    start_over();
    give(frame, true, COMMIT, payload.data());
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vudp_rx(tb::context.get());
    clock_ = new tb::Clock<Vudp_rx>(*top);
    std::printf("    udp_rx built with PACKET_BYTES = %d\n", PACKET_BYTES);
    tb::run("test_accepts", test_accepts);
    tb::run("test_refuses", test_refuses);
    tb::run("test_wrong_size", test_wrong_size);
    tb::run("test_other_frames", test_other_frames);
    tb::run("test_reset", test_reset);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
