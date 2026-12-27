// tb_net_loop.cpp -- the two Ethernet halves together (sim/net_loop.sv): a packet put in the
// sending half's memory is sent as a frame, crosses a fiber as bits, and is found whole in the
// receiving half's queue.
//
// The testbench is the fiber.  It takes the sending half's twenty bits a cycle and gives them to
// the receiving half some bits later, so that the receiving half must find where code groups
// begin; the recovered clock is the sending half's clock, and the receiving half's own clock has
// its own period.
//
// Built with -DPACKET_BYTES=n -DPACKETS=n, the module's parameters.

#include <deque>
#include <vector>

#include "Vnet_loop.h"
#include "tb_common.h"

static Vnet_loop *top;
static tb::Rng    noise(111);

static const unsigned PACKET_WORDS = (PACKET_BYTES + 3) / 4;

// The fiber: bits on their way, and a bit to turn over when it passes.
static std::deque<uint8_t> fiber;
static uint64_t            bits_sent;
static uint64_t            flip_at = UINT64_MAX;

// What the receiving half reported.
static uint64_t frame_ends, frame_oks, commits, aborts, wrong_sizes, drops, sync_falls;
static bool     in_sync_before;

// The taking side: reads the oldest packet word by word, compares it and releases it.
static bool                             taking_allowed = true;
static bool                             taking, pop_next;
static unsigned                         take_word;
static std::vector<uint8_t>             taken(4 * PACKET_WORDS);
static std::deque<std::vector<uint8_t>> expected;   // the packets that must arrive, oldest first
static uint64_t                         arrived;

// The clocks, in thousandths of the sending half's period.
static uint64_t period_rx = 1000, next_tx, next_rx, tx_cycles, rx_cycles;

// One rising edge of the sending half's clock, which is also the recovered clock.
static void tx_edge(bool send, bool load, unsigned load_word, uint32_t load_data)
{
    top->send      = send;
    top->load_en   = load;
    top->load_word = load_word;
    top->load_data = load_data;
    uint32_t word  = 0;
    for (unsigned n = 0; n < 20; n++) {
        word |= (uint32_t)fiber.front() << n;
        fiber.pop_front();
    }
    top->fibre_in = word;
    top->tx_clk   = 1;
    top->rec_clk  = 1;
    top->eval();
    top->tx_clk  = 0;
    top->rec_clk = 0;
    top->eval();
    for (unsigned n = 0; n < 20; n++) {
        uint8_t bit_value = (top->fibre_out >> n) & 1;
        fiber.push_back(bits_sent == flip_at ? !bit_value : bit_value);
        bits_sent++;
    }
    tx_cycles++;
}

// One rising edge of the receiving half's clock.
static void rx_edge()
{
    bool reading        = taking;
    bool popping        = pop_next;
    top->packet_rd_en   = reading;
    top->packet_rd_word = reading ? take_word : noise.below(PACKET_WORDS);
    top->packet_pop     = popping;
    top->rx_clk         = 1;
    top->eval();
    top->rx_clk = 0;
    top->eval();
    rx_cycles++;

    frame_ends  += top->frame_end;
    frame_oks   += top->frame_end && top->frame_ok;
    commits     += top->packet_commit;
    aborts      += top->packet_abort;
    wrong_sizes += top->wrong_size;
    drops       += top->dropped;
    sync_falls  += in_sync_before && !top->in_sync;
    in_sync_before = top->in_sync;

    pop_next = false;
    if (reading) {
        tb::store_word(&taken[4 * take_word], top->packet_rd_data);
        if (++take_word == PACKET_WORDS) {
            taking   = false;
            pop_next = true;
            TB_CHECK_MSG(!expected.empty(), "a packet arrived that was not sent");
            if (!expected.empty()) {
                TB_CHECK_BYTES(taken.data(), expected.front().data(), PACKET_BYTES);
                expected.pop_front();
            }
            arrived++;
        }
    } else if (!popping && taking_allowed && top->packet_ready) {
        taking    = true;
        take_word = 0;
    }
}

// Runs to the next edge of either clock; a sending half's edge carries these inputs.
static void edge(bool send = false, bool load = false, unsigned load_word = 0, uint32_t load_data = 0)
{
    // An edge with inputs is the sending half's: run the receiving half's edges before it.
    while (next_rx < next_tx) {
        rx_edge();
        next_rx += period_rx;
    }
    tx_edge(send, load, load_word, load_data);
    next_tx += 1000;
}

static void idle(unsigned cycles)
{
    for (unsigned n = 0; n < cycles; n++) {
        edge();
    }
}

// Both halves reset, the fiber `offset` bits out of step, the receiving half's clock at
// `rx_per_mille` thousandths of the sending half's period; then idle until synchronized.
static void start_over(unsigned offset, uint64_t rx_per_mille)
{
    fiber.clear();
    for (unsigned n = 0; n < 40 + offset; n++) {
        fiber.push_back(noise.below(2));
    }
    bits_sent = 0;
    flip_at   = UINT64_MAX;
    period_rx = rx_per_mille;
    next_tx   = 0;
    next_rx   = 1 + noise.below(999);
    expected.clear();
    taking = pop_next = false;
    taking_allowed    = true;
    top->tx_rst       = 1;
    top->rx_rst       = 1;
    idle(12);
    top->tx_rst = 0;
    top->rx_rst = 0;
    idle(40);
    TB_CHECK(top->in_sync);
    frame_ends = frame_oks = commits = aborts = wrong_sizes = drops = sync_falls = arrived = 0;
    in_sync_before = top->in_sync;
}

// Puts a packet in the sending half's memory and sends it; returns when the sending half can
// take another.  The packet is expected at the other end unless `lost`.
static void send_packet(tb::Rng &rng, bool lost = false)
{
    std::vector<uint8_t> packet(4 * PACKET_WORDS);
    rng.fill(packet.data(), packet.size());
    for (unsigned word = 0; word < PACKET_WORDS; word++) {
        edge(false, true, word, tb::load_word(&packet[4 * word]));
    }
    packet.resize(PACKET_BYTES);
    if (!lost) {
        expected.push_back(packet);
    }
    TB_CHECK(!top->send_busy);
    edge(true);
    unsigned waited = 0;
    while (top->send_busy && waited++ < 5000) {
        edge();
    }
    TB_CHECK(!top->send_busy);
}

// Packets cross, at every kind of bit offset and with the receiving half's clock equal, faster
// and slower: each arrives whole, once, in order.
static void test_packets_cross()
{
    tb::Rng rng(112);
    for (uint64_t rx_per_mille : {1000, 997, 1003}) {
        for (unsigned offset : {0u, 1u, 9u, 10u, 19u}) {
            start_over(offset, rx_per_mille);
            for (unsigned n = 0; n < 12; n++) {
                send_packet(rng);
                idle(noise.below(3) == 0 ? noise.below(300) : 0);
            }
            idle(PACKET_WORDS + 200);   // the last packet is read a word a cycle
            TB_CHECK(expected.empty());
            TB_CHECK_EQ(arrived, 12);
            TB_CHECK(frame_ends == 12 && frame_oks == 12 && commits == 12);
            TB_CHECK(aborts == 0 && wrong_sizes == 0 && drops == 0 && sync_falls == 0);
        }
    }
}

// A bit turned over on the fiber in the middle of a frame: that packet does not arrive, and
// those around it do.
static void test_damage()
{
    tb::Rng rng(113);
    for (unsigned run = 0; run < 30; run++) {
        start_over(noise.below(20), 999 + noise.below(3));
        send_packet(rng);
        // The next frame starts PACKET_WORDS + 2 cycles from here; the bit is somewhere in it.
        flip_at = bits_sent + 20 * (PACKET_WORDS + 8) + noise.below(10 * (40 + PACKET_BYTES));
        send_packet(rng, true);
        TB_CHECK(bits_sent > flip_at);
        send_packet(rng);
        idle(PACKET_WORDS + 200);
        TB_CHECK(expected.empty());
        TB_CHECK_EQ(arrived, 2);
        TB_CHECK(frame_ends >= 3 && frame_oks == 2 && commits == 2);
        TB_CHECK(drops == 0 && wrong_sizes == 0);
    }
}

// Nobody takes: the queue fills, and the packets beyond it are dropped and counted.  Those in
// the queue are whole when they are taken at last.
static void test_queue_fills()
{
    tb::Rng rng(114);
    start_over(5, 1001);
    taking_allowed = false;
    for (unsigned n = 0; n < PACKETS; n++) {
        send_packet(rng);
    }
    for (unsigned n = 0; n < 3; n++) {
        send_packet(rng, true);
    }
    idle(100);
    TB_CHECK_EQ(top->count, PACKETS);
    TB_CHECK_EQ(drops, 3);
    TB_CHECK_EQ(commits, PACKETS + 3);
    taking_allowed = true;
    idle(PACKETS * (PACKET_WORDS + 4) + 100);
    TB_CHECK(expected.empty());
    TB_CHECK_EQ(arrived, PACKETS);
    TB_CHECK_EQ(top->count, 0);
}

// How long a packet takes from `send` to being ready at the other end.
static void test_cycles()
{
    tb::Rng rng(115);
    start_over(0, 1000);
    taking_allowed = false;
    std::vector<uint8_t> packet(4 * PACKET_WORDS);
    rng.fill(packet.data(), packet.size());
    for (unsigned word = 0; word < PACKET_WORDS; word++) {
        edge(false, true, word, tb::load_word(&packet[4 * word]));
    }
    packet.resize(PACKET_BYTES);
    expected.push_back(packet);
    uint64_t began = tx_cycles;
    edge(true);
    unsigned waited = 0;
    while (!top->packet_ready && waited++ < 5000) {
        edge();
    }
    TB_CHECK(top->packet_ready);
    tb::report_cycles("net_loop, from sending a packet to its being ready in the queue", tx_cycles - began);
    taking_allowed = true;
    idle(PACKET_WORDS + 200);
    TB_CHECK(expected.empty());
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top = new Vnet_loop(tb::context.get());
    std::printf("    net_loop built with PACKET_BYTES = %d, PACKETS = %d\n", PACKET_BYTES, PACKETS);
    tb::run("test_packets_cross", test_packets_cross);
    tb::run("test_damage", test_damage);
    tb::run("test_queue_fills", test_queue_fills);
    tb::run("test_cycles", test_cycles);
    top->final();
    delete top;
    return tb::finish();
}
