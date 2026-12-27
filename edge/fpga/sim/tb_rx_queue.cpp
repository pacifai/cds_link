// tb_rx_queue.cpp -- rx_queue.sv against a queue of packets in the testbench: packets arrive,
// are kept or discarded, are read and released, and those that find the queue full are dropped.
//
// Built with -DPACKET_BYTES=n -DPACKETS=n, the module's parameters.

#include <deque>
#include <vector>

#include "Vrx_queue.h"
#include "tb_common.h"

static Vrx_queue            *top;
static tb::Clock<Vrx_queue> *clock_;
static tb::Rng               noise(101);

static const unsigned PACKET_PAIRS = (PACKET_BYTES + 1) / 2;
static const unsigned PACKET_WORDS = (PACKET_BYTES + 3) / 4;

static unsigned bits_for(unsigned values)
{
    unsigned bits = 0;
    while ((1u << bits) < values) {
        bits++;
    }
    return bits;
}
static const unsigned WORD_BITS = bits_for(PACKET_WORDS);
static const unsigned MEM_WORDS = (1u << bits_for(PACKETS)) << WORD_BITS;

// The memory outside the module, with ram.sv's timing.
static std::vector<uint8_t> memory(4 * MEM_WORDS);

// The model: the packets waiting, oldest first, each as its pairs of bytes.
static std::deque<std::vector<uint8_t>> waiting;
static uint64_t                         drops, drops_wanted;

static unsigned pop_one_in = 40;   // the taking side releases a packet in one cycle of this many
static unsigned reads_checked;

// One cycle.  `read_word` < 0 reads nothing.
static void cycle(bool in_valid, unsigned in_data, bool commit, bool abort, int read_word, bool pop)
{
    top->in_valid       = in_valid;
    top->in_data        = in_data;
    top->in_commit      = commit;
    top->in_abort       = abort;
    top->packet_rd_en   = read_word >= 0;
    top->packet_rd_word = read_word >= 0 ? read_word : noise.below(PACKET_WORDS);
    top->packet_pop     = pop;
    top->eval();

    // The memory: the read sees the words as they were before this cycle's write.
    bool     reading = top->mem_rd_en;
    uint32_t word    = noise.u32();
    if (reading) {
        TB_CHECK(top->mem_rd_addr < MEM_WORDS);
        TB_CHECK((top->mem_rd_addr >> WORD_BITS) < PACKETS);   // one of the queue's places
        word = tb::load_word(&memory[4 * (top->mem_rd_addr % MEM_WORDS)]);
    }
    if (top->mem_wr_en) {
        TB_CHECK(top->mem_wr_addr < MEM_WORDS);
        TB_CHECK((top->mem_wr_addr >> WORD_BITS) < PACKETS);
        TB_CHECK(top->mem_wr_strb == 0x3 || top->mem_wr_strb == 0xC);
        // Arriving never touches the packet being read.  (A read with no packet waiting reads
        // nothing in particular.)
        TB_CHECK(!reading || waiting.empty() || (top->mem_wr_addr >> WORD_BITS) != (top->mem_rd_addr >> WORD_BITS));
        uint8_t *bytes = &memory[4 * (top->mem_wr_addr % MEM_WORDS)];
        for (unsigned n = 0; n < 4; n++) {
            if ((top->mem_wr_strb >> n) & 1) {
                bytes[n] = (uint8_t)(top->mem_wr_data >> (8 * n));
            }
        }
    }
    // What the taking side must get from a read of the oldest packet.
    // Only the packet's own pairs are compared: its last word may hold others beyond them.
    bool     read_now = read_word >= 0 && !waiting.empty();
    uint32_t expected = 0, mask = 0xFFFFFFFFu;
    if (read_now) {
        std::vector<uint8_t> padded = waiting.front();
        padded.resize(4 * PACKET_WORDS, 0);
        expected = tb::load_word(&padded[4 * read_word]);
        if (2 * PACKET_PAIRS < 4 * ((unsigned)read_word + 1)) {
            mask = 0x0000FFFFu;
        }
    }

    clock_->tick();
    top->mem_rd_data = word;
    top->eval();
    // The word read in this cycle is there in the next.
    if (read_now) {
        TB_CHECK_EQ(top->packet_rd_data & mask, expected & mask);
        reads_checked++;
    }
    drops += top->dropped;
}

static void check_state()
{
    TB_CHECK_EQ(top->count, waiting.size());
    TB_CHECK_EQ(top->packet_ready, !waiting.empty());
    TB_CHECK_EQ(drops, drops_wanted);
}

static void start_over()
{
    cycle(false, 0, false, false, -1, false);
    clock_->reset(3);
    waiting.clear();
    drops = drops_wanted = 0;
    // The memory's old contents stay: a reset clears none of it.
}

// A packet arrives: its pairs, with idle cycles between them now and then, and the verdict.
// `pairs` may be more than a packet's, as it never is from udp_rx.sv; the extra are ignored.
// The taking side reads and pops at random meanwhile if `taking`.
static void arrive(const std::vector<uint8_t> &bytes, bool keep, bool taking)
{
    bool     room = waiting.size() < PACKETS;   // decided when the first pair arrives
    unsigned n    = 0;
    auto     take = [&](bool in_valid, unsigned data, bool commit, bool abort) {
        bool pop = taking && noise.below(pop_one_in) == 0;
        int  read_word = taking && noise.below(3) == 0 ? (int)noise.below(PACKET_WORDS) : -1;
        cycle(in_valid, data, commit, abort, read_word, pop);
        if (pop && !waiting.empty()) {
            waiting.pop_front();
        }
    };
    for (; n < bytes.size(); n += 2) {
        while (noise.below(6) == 0) {
            take(false, noise.u32() & 0xFFFF, false, false);
        }
        if (n == 0) {
            room = waiting.size() < PACKETS;
        }
        take(true, bytes[n] | (n + 1 < bytes.size() ? bytes[n + 1] : 0) << 8, false, false);
    }
    while (noise.below(3) == 0) {
        take(false, noise.u32() & 0xFFFF, false, false);
    }
    take(false, noise.u32() & 0xFFFF, keep, !keep);
    if (keep) {
        if (room) {
            waiting.push_back(bytes);
        } else {
            drops_wanted++;
        }
    }
    take(false, 0, false, false);
}

// Reads the oldest packet whole and compares it, then releases it.
static void take_oldest()
{
    TB_CHECK(top->packet_ready);
    for (unsigned word = 0; word < PACKET_WORDS; word++) {
        cycle(false, 0, false, false, (int)word, false);
    }
    cycle(false, 0, false, false, -1, true);
    waiting.pop_front();
    cycle(false, 0, false, false, -1, false);
}

static std::vector<uint8_t> random_packet(tb::Rng &rng)
{
    std::vector<uint8_t> bytes(2 * PACKET_PAIRS);
    rng.fill(bytes.data(), bytes.size());
    if (PACKET_BYTES % 2 != 0) {
        bytes.back() = 0;   // as udp_rx.sv gives an odd packet's last pair
    }
    return bytes;
}

// Packets in and out in order.
static void test_in_order()
{
    start_over();
    tb::Rng rng(102);
    check_state();
    for (unsigned n = 0; n < 3; n++) {
        arrive(random_packet(rng), true, false);
        check_state();
    }
    for (unsigned n = 0; n < 3; n++) {
        take_oldest();
        check_state();
    }
    TB_CHECK(!top->packet_ready);
    // A pop with nothing waiting does nothing.
    cycle(false, 0, false, false, -1, true);
    cycle(false, 0, false, false, -1, false);
    check_state();
}

// A discarded packet leaves nothing, and the next one takes its place.
static void test_discard()
{
    start_over();
    tb::Rng rng(103);
    arrive(random_packet(rng), true, false);
    arrive(random_packet(rng), false, false);
    arrive(random_packet(rng), false, false);
    arrive(random_packet(rng), true, false);
    check_state();
    TB_CHECK_EQ(top->count, 2);
    take_oldest();
    take_oldest();
    check_state();
}

// The queue fills: packets beyond PACKETS are dropped and counted, a discarded one is not
// counted, and the packets that were kept come out whole and in order.
static void test_full()
{
    start_over();
    tb::Rng rng(104);
    for (unsigned n = 0; n < PACKETS + 3; n++) {
        arrive(random_packet(rng), true, false);
    }
    arrive(random_packet(rng), false, false);
    check_state();
    TB_CHECK_EQ(top->count, PACKETS);
    TB_CHECK_EQ(drops, 3);
    // One out, one in, one more dropped.
    take_oldest();
    arrive(random_packet(rng), true, false);
    arrive(random_packet(rng), true, false);
    check_state();
    TB_CHECK_EQ(drops, 4);
    while (!waiting.empty()) {
        take_oldest();
    }
    check_state();
}

// Arriving and taking at once, at random, for long enough that the places go round many times.
static void test_random()
{
    start_over();
    tb::Rng rng(105);
    reads_checked = 0;
    for (unsigned n = 0; n < 40 * PACKETS + 200; n++) {
        // The taker is faster than the arrivals, then slower, then about as fast, in turn, so
        // that the queue is empty, full and in between.
        static const unsigned rates[3] = {40, 8 * PACKET_PAIRS, PACKET_PAIRS};
        pop_one_in                     = rates[(n / (2 * PACKETS)) % 3];
        arrive(random_packet(rng), rng.below(5) != 0, true);
        check_state();
    }
    pop_one_in = 40;
    check_state();
    TB_CHECK(drops > 5 && reads_checked > 1000);
    while (!waiting.empty()) {
        take_oldest();
    }
    check_state();
    std::printf("    %llu packets were dropped at the full queue; %u words read were compared\n", (unsigned long long)drops,
                reads_checked);
}

// More pairs than a packet has: the extra are not stored, and the packets on either side are
// whole.
static void test_too_long()
{
    start_over();
    tb::Rng              rng(106);
    std::vector<uint8_t> first = random_packet(rng), long_one = random_packet(rng), last = random_packet(rng);
    arrive(first, true, false);
    std::vector<uint8_t> extra = long_one;
    for (unsigned n = 0; n < 40; n++) {
        extra.push_back(rng.byte());
    }
    // The model keeps a packet's worth.
    for (size_t n = 0; n < extra.size(); n += 2) {
        cycle(true, extra[n] | extra[n + 1] << 8, false, false, -1, false);
    }
    cycle(false, 0, true, false, -1, false);
    cycle(false, 0, false, false, -1, false);
    waiting.push_back(long_one);
    arrive(last, true, false);
    check_state();
    while (!waiting.empty()) {
        take_oldest();
    }
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vrx_queue(tb::context.get());
    clock_ = new tb::Clock<Vrx_queue>(*top);
    std::printf("    rx_queue built with PACKET_BYTES = %d, PACKETS = %d\n", PACKET_BYTES, PACKETS);
    tb::run("test_in_order", test_in_order);
    tb::run("test_discard", test_discard);
    tb::run("test_full", test_full);
    tb::run("test_random", test_random);
    tb::run("test_too_long", test_too_long);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
