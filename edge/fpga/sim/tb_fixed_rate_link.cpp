// tb_fixed_rate_link.cpp -- rtl/mbox/fixed_rate_link.sv against the C model of the fixed-rate
// links (edge/tests/engine_io_links.c, set up by sim/link_model.c): puts, takes and slots in any
// order, overlapping in every way.
//
// The C model's events each happen at one instant; the module's take cycles.  The testbench gives
// the model each event in the cycle the module is asked for it (a slot first, then a put, then a
// take, when they come in one cycle), and holds the model's answer until the module finishes: a
// put must be stored or refused as the model's was, a take must return the model's message, and
// the messages lost must be the model's count.  It also checks what crosses in each slot (the
// oldest message of the sending queue, or a decoy of zeros, WORDS words either way), and that the
// sending side's signals are the same whatever the receiving side does.  The memories are modeled
// here with the timing of rtl/prim/ram.sv.
//
// The Makefile gives MESSAGE_BYTES, SEND_QUEUE and RECV_QUEUE, the module's parameters, and
// OBJECT_LINK for the key-object link; without it the build is the era-key link.

#include <cstring>
#include <deque>
#include <vector>

#include "Vfixed_rate_link.h"
#include "link_model.h"
#include "tb_common.h"

#if !defined(MESSAGE_BYTES) || !defined(SEND_QUEUE) || !defined(RECV_QUEUE)
#error "the Makefile defines MESSAGE_BYTES, SEND_QUEUE and RECV_QUEUE, the module's parameters"
#endif

enum {
    WORDS      = (MESSAGE_BYTES + 3) / 4,
    ROOM       = WORDS * 4,   // a message in whole words
    RECV_SLOTS = RECV_QUEUE + 1,
    SLOT_GAP   = 8 * WORDS + 40,   // the fewest cycles between slots: a put, a crossing and a wipe fit
    LIMIT      = 20 * WORDS + 200,   // cycles allowed for anything to finish
};

static Vfixed_rate_link            *top;
static tb::Clock<Vfixed_rate_link> *clock_;
static tb::Rng                      noise(0x11CC);

typedef std::vector<uint8_t> Message;   // ROOM bytes: the message, and the rest of its last word

// The C model's link of this build.
static bool model_put(const uint8_t *message)
{
#ifdef OBJECT_LINK
    return link_model_put_object(message);
#else
    return link_model_put_key(message);
#endif
}

static bool model_take(uint8_t *message)
{
#ifdef OBJECT_LINK
    return link_model_take_object(message);
#else
    return link_model_take_key(message);
#endif
}

static uint64_t model_lost()
{
#ifdef OBJECT_LINK
    return link_model_objects_lost();
#else
    return link_model_keys_lost();
#endif
}

// The memories: the message to put, the message taken, and the two queues.
static uint8_t              put_mem[ROOM], taken_mem[ROOM];
static std::vector<uint8_t> send_mem(SEND_QUEUE * ROOM), recv_mem(RECV_SLOTS * ROOM);
static uint32_t             send_rd_data, recv_rd_data;

// What the model said, held until the module finishes.
static struct {
    bool pending, ok;
} expect_put;
static struct {
    bool     pending, ok;
    uint8_t  message[ROOM];
    uint64_t lost;
} expect_take;

// The sending queue as the model has it, and what each slot not yet seen on the wire must carry.
struct Crossing {
    bool    real;
    Message message;
};
static std::deque<Message>  sending;
static std::deque<Crossing> crossings;
static unsigned             wire_index;   // the next word expected on the wire
static uint64_t             lost_pulses, slots_real, slots_decoy, cycles_run;
static uint64_t             sequence;     // numbers the messages
static uint64_t             puts_stored, takes_done;   // messages the model stored, and gave back

// The sending side's signals in each cycle, when a test records them.
static bool                  tracing;
static std::vector<uint64_t> trace;

// One clock cycle, with the requests of this cycle.
static void cycle(bool slot, bool put, bool take)
{
    // The model, in the order the module handles requests that come together.
    if (slot) {
        link_model_slot();
        Crossing crossing;
        crossing.real = !sending.empty();
        if (crossing.real) {
            crossing.message = sending.front();
            sending.pop_front();
        }
        crossings.push_back(crossing);
    }
    if (put) {
        TB_CHECK(!expect_put.pending);
        expect_put.pending = true;
        expect_put.ok      = model_put(put_mem);
        if (expect_put.ok) {
            sending.push_back(Message(put_mem, put_mem + ROOM));
            puts_stored++;
        }
    }
    if (take) {
        TB_CHECK(!expect_take.pending);
        expect_take.pending = true;
        expect_take.ok      = model_take(expect_take.message);
        takes_done += expect_take.ok;
        expect_take.lost    = model_lost();
    }

    top->slot = slot;
    top->put  = put;
    top->take = take;
    top->eval();

    // The wire: the words of the slot's message in order, or zeros.
    if (top->wire_valid) {
        TB_CHECK_MSG(!crossings.empty(), "the wire carries a word outside a slot");
        if (!crossings.empty()) {
            const Crossing &crossing = crossings.front();
            TB_CHECK_EQ(top->wire_real, crossing.real);
            TB_CHECK_EQ(top->wire_word, wire_index);
            uint32_t want = crossing.real && wire_index < WORDS ? tb::load_word(&crossing.message[4 * wire_index]) : 0;
            TB_CHECK_EQ(top->wire_data, want);
            if (++wire_index == WORDS) {
                (crossing.real ? slots_real : slots_decoy)++;
                crossings.pop_front();
                wire_index = 0;
            }
        }
    } else {
        TB_CHECK(!top->wire_real);
    }
    lost_pulses += top->lost;

    // The results.
    if (top->put_done) {
        TB_CHECK(expect_put.pending && top->put_busy);
        TB_CHECK_EQ(top->put_ok, expect_put.ok);
        expect_put.pending = false;
    } else if (expect_put.pending && !put) {
        TB_CHECK(top->put_busy);
    }
    if (top->take_done) {
        TB_CHECK(expect_take.pending && top->take_busy);
        TB_CHECK_EQ(top->take_ok, expect_take.ok);
        if (expect_take.ok && top->take_ok) {
            TB_CHECK_BYTES(taken_mem, expect_take.message, MESSAGE_BYTES);
        }
        TB_CHECK_EQ(lost_pulses, expect_take.lost);
        expect_take.pending = false;
    } else if (expect_take.pending && !take) {
        TB_CHECK(top->take_busy);
    }

    // The memories.
    uint32_t put_data = noise.u32();   // garbage unless this cycle reads the message to put
    if (top->put_rd_en) {
        TB_CHECK(top->put_rd_word < WORDS);
        put_data = tb::load_word(&put_mem[4 * (top->put_rd_word % WORDS)]);
    }
    if (top->taken_wr_en) {
        TB_CHECK(top->taken_wr_word < WORDS);
        tb::store_word(&taken_mem[4 * (top->taken_wr_word % WORDS)], top->taken_wr_data);
    }
    bool send_rd = top->send_rd_en;
    TB_CHECK_MSG(!(send_rd && top->send_wr_en), "sending queue read and written in one cycle");
    if (send_rd || top->send_wr_en) {
        TB_CHECK_MSG(top->send_slot < SEND_QUEUE && top->send_word < WORDS, "sending queue: message %u word %u",
                     top->send_slot, top->send_word);
        uint8_t *word = &send_mem[(top->send_slot % SEND_QUEUE) * ROOM + 4 * (top->send_word % WORDS)];
        if (send_rd) {
            send_rd_data = tb::load_word(word);
        } else {
            tb::store_word(word, top->send_wr_data);
        }
    }
    bool recv_rd = top->recv_rd_en;
    if (recv_rd) {
        TB_CHECK_MSG(top->recv_rd_slot < RECV_SLOTS && top->recv_rd_word < WORDS, "receiving queue: message %u read",
                     top->recv_rd_slot);
        // Before this cycle's write: ram.sv returns the old word.
        recv_rd_data = tb::load_word(&recv_mem[(top->recv_rd_slot % RECV_SLOTS) * ROOM + 4 * (top->recv_rd_word % WORDS)]);
    }
    if (top->recv_wr_en) {
        TB_CHECK_MSG(top->recv_wr_slot < RECV_SLOTS && top->recv_wr_word < WORDS, "receiving queue: message %u written",
                     top->recv_wr_slot);
        tb::store_word(&recv_mem[(top->recv_wr_slot % RECV_SLOTS) * ROOM + 4 * (top->recv_wr_word % WORDS)],
                       top->recv_wr_data);
    }
    if (tracing) {
        // Every output of the sending side.
        uint64_t sample = top->put_busy | top->put_done << 1 | top->put_ok << 2 | top->put_rd_en << 3
                          | top->wire_valid << 4 | top->wire_real << 5 | top->send_rd_en << 6 | top->send_wr_en << 7;
        sample = sample * 1000003 + top->put_rd_word;
        sample = sample * 1000003 + top->wire_word;
        sample = sample * 1000003 + top->wire_data;
        sample = sample * 1000003 + top->send_slot;
        sample = sample * 1000003 + top->send_word;
        sample = sample * 1000003 + top->send_wr_data;
        trace.push_back(sample);
    }

    clock_->tick();
    top->put_rd_data  = put_data;
    top->send_rd_data = send_rd ? send_rd_data : noise.u32();   // valid only the cycle after a read
    top->recv_rd_data = recv_rd ? recv_rd_data : noise.u32();
    top->eval();
    cycles_run++;
}

static void idle(unsigned cycles)
{
    for (unsigned n = 0; n < cycles; n++) {
        cycle(false, false, false);
    }
}

// Runs until every request is finished and every slot's words have crossed and arrived.
static void settle()
{
    unsigned n = 0;
    while ((expect_put.pending || expect_take.pending || !crossings.empty()) && n++ < LIMIT) {
        cycle(false, false, false);
    }
    TB_CHECK_MSG(n < LIMIT, "something did not finish");
    idle(WORDS + 4);   // the last arrival is counted, and a dropped message wiped
}

// How many of a queue's places hold anything but zeros.
static unsigned places_in_use(const std::vector<uint8_t> &memory, unsigned places)
{
    unsigned in_use = 0;
    for (unsigned place = 0; place < places; place++) {
        bool zero = true;
        for (unsigned n = 0; n < ROOM; n++) {
            zero = zero && memory[place * ROOM + n] == 0;
        }
        in_use += !zero;
    }
    return in_use;
}

// With nothing in progress: a place holds a message only while the message is in its queue.  A
// message that crossed, was taken or was dropped has been wiped.  (A message is random bytes, so
// it is not all zeros.)
static void check_wiped()
{
    settle();
    TB_CHECK_EQ(places_in_use(send_mem, SEND_QUEUE), sending.size());
    TB_CHECK_EQ(places_in_use(recv_mem, RECV_SLOTS), puts_stored - sending.size() - takes_done - lost_pulses);
}

// A new link: the module reset, the model started again, the memories zero.
static void start_over()
{
    top->slot = top->put = top->take = 0;
    clock_->reset();
    link_model_init();
    std::fill(send_mem.begin(), send_mem.end(), 0);
    std::fill(recv_mem.begin(), recv_mem.end(), 0);
    std::memset(taken_mem, 0, sizeof taken_mem);
    send_rd_data = recv_rd_data = 0;
    expect_put.pending = expect_take.pending = false;
    sending.clear();
    crossings.clear();
    wire_index  = 0;
    lost_pulses = puts_stored = takes_done = 0;
    TB_CHECK(!top->put_busy && !top->take_busy && !top->wire_valid);
}

// A new message in the put memory: random bytes, numbered.
static void new_message(tb::Rng &rng)
{
    rng.fill(put_mem, ROOM);
    sequence++;
    for (unsigned n = 0; n < 4 && n < MESSAGE_BYTES; n++) {
        put_mem[n] = (uint8_t)(sequence >> (8 * n));
    }
#ifdef OBJECT_LINK
    // The model dates an object as it is taken unless its stamp is this value.
    std::memset(put_mem + link_model_heard_offset(), 0xFF, 8);
#endif
}

static tb::Rng message_rng(0x4D5347);

// One put, one take or one slot, to its end.
static bool do_put()
{
    new_message(message_rng);
    cycle(false, true, false);
    settle();
    return top->put_ok;
}

static bool do_take()
{
    cycle(false, false, true);
    settle();
    return top->take_ok;
}

static void do_slot()
{
    cycle(true, false, false);
    settle();
    idle(SLOT_GAP);
}

// Takes until nothing is waiting.  Bounded, so that a faulty module cannot hold the test up.
static void take_all()
{
    unsigned taken = 0;
    while (do_take() && taken++ < RECV_SLOTS + SEND_QUEUE) {
    }
    TB_CHECK(taken <= RECV_QUEUE);
}

// The number the last message taken was given.
static uint32_t taken_number()
{
    uint32_t number = 0;
    for (unsigned n = 0; n < 4 && n < MESSAGE_BYTES; n++) {
        number |= (uint32_t)taken_mem[n] << (8 * n);
    }
    return number;
}

// ---------------------------------------------------------------------------------------------

// Messages cross one a slot, in order; a take with nothing waiting returns nothing.
static void test_in_order()
{
    start_over();
    TB_CHECK(!do_take());
    uint64_t first = sequence + 1;
    for (unsigned n = 0; n < 3; n++) {
        TB_CHECK(do_put());
    }
    TB_CHECK(!do_take());   // nothing has crossed yet
    do_slot();
    TB_CHECK(do_take());
    TB_CHECK_EQ(taken_number(), (uint32_t)first);
    TB_CHECK(!do_take());   // one message a slot
    do_slot();
    do_slot();
    do_slot();   // a decoy
    TB_CHECK(do_take());
    TB_CHECK(do_take());
    TB_CHECK_EQ(taken_number(), (uint32_t)(first + 2));
    TB_CHECK(!do_take());
    TB_CHECK_EQ(lost_pulses, 0);
    check_wiped();
}

// The sending queue holds SEND_QUEUE messages: the sender sees that it is full.
static void test_sending_queue_full()
{
    start_over();
    for (unsigned n = 0; n < SEND_QUEUE; n++) {
        TB_CHECK(do_put());
    }
    TB_CHECK(!do_put());
    TB_CHECK(!do_put());
    do_slot();
    TB_CHECK(do_put());   // one crossed: room for one
    TB_CHECK(!do_put());
    for (unsigned n = 0; n < SEND_QUEUE + 1; n++) {   // every message put, one a slot
        do_slot();
        TB_CHECK(do_take());
    }
    do_slot();
    TB_CHECK(!do_take());
}

// The receiving queue holds RECV_QUEUE messages: one more arriving drops the oldest.
static void test_receiving_queue_drops_oldest()
{
    start_over();
    uint64_t first = sequence + 1;
    for (unsigned n = 0; n < RECV_QUEUE + 3; n++) {
        TB_CHECK(do_put());
        do_slot();
    }
    TB_CHECK_EQ(lost_pulses, 3);
    check_wiped();
    for (unsigned n = 0; n < RECV_QUEUE; n++) {
        TB_CHECK(do_take());
        TB_CHECK_EQ(taken_number(), (uint32_t)(first + 3 + n));   // the newest, in order
    }
    TB_CHECK(!do_take());
}

// With nothing to send, every slot still carries WORDS words: zeros.
static void test_decoys()
{
    start_over();
    uint64_t decoys = slots_decoy;
    for (unsigned n = 0; n < 5; n++) {
        do_slot();
    }
    TB_CHECK_EQ(slots_decoy, decoys + 5);
    TB_CHECK(!do_take());
    for (uint8_t byte : recv_mem) {
        TB_CHECK(byte == 0);   // a decoy is stored nowhere
    }
}

// Requests that overlap, at every offset: a slot during a put, a put during a crossing, a take
// just after a slot, a slot during a take, and all three in one cycle.  The model is given the
// same events in the order they came, and every answer must be the model's.
static void test_overlaps()
{
    for (unsigned offset = 0; offset < 2 * WORDS + 8 && offset < 300; offset++) {
        start_over();
        TB_CHECK(do_put());
        do_slot();   // one message waiting on the receiving side
        TB_CHECK(do_put());

        // A put, and a slot `offset` cycles into it.
        new_message(message_rng);
        cycle(offset == 0, true, false);
        for (unsigned n = 1; n < offset; n++) {
            cycle(false, false, false);
        }
        if (offset != 0) {
            cycle(true, false, false);
        }
        cycle(false, false, true);   // a take just after the slot: it must see what the slot carried
        settle();
        idle(SLOT_GAP);

        // A take, and a slot `offset` cycles into it, then a put during the crossing.
        cycle(offset == 0, false, true);
        for (unsigned n = 1; n < offset; n++) {
            cycle(false, false, false);
        }
        if (offset != 0) {
            cycle(true, false, false);
        }
        idle(offset % 7);
        new_message(message_rng);
        cycle(false, true, false);
        settle();
        idle(SLOT_GAP);

        // All three in one cycle.
        new_message(message_rng);
        cycle(true, true, true);
        settle();
        idle(SLOT_GAP);
        check_wiped();
        take_all();
        TB_CHECK_EQ(lost_pulses, model_lost());
        check_wiped();
    }
}

// Runs puts, takes and slots at random for `slots` slots.  The puts and the slots come from
// `schedule`, the takes from `takers`; `take_period` is the mean number of cycles between takes,
// or 0 for none.
static void run_random(tb::Rng &schedule, tb::Rng &takers, unsigned slots, bool phases, unsigned take_period)
{
    uint64_t next_slot  = SLOT_GAP;
    unsigned put_period = SLOT_GAP;
    unsigned done       = 0;
    uint64_t decoys     = slots_decoy;
    for (uint64_t n = 0; done < slots; n++) {
        bool slot = n == next_slot;
        if (slot) {
            done++;
            // Slots at the closest spacing, or further apart.
            next_slot = n + SLOT_GAP + (schedule.below(3) == 0 ? 0 : schedule.below(2 * SLOT_GAP));
            if (done % 24 == 0) {
                // A new phase: the sender ahead of the slots, level with them, or behind.
                static const unsigned periods[] = {SLOT_GAP / 8 + 1, SLOT_GAP / 2, SLOT_GAP, 2 * SLOT_GAP, 5 * SLOT_GAP};
                put_period = periods[schedule.below(5)];
                if (phases) {
                    take_period = schedule.below(4) == 0 ? 0 : periods[schedule.below(5)];
                }
            }
        }
        // If no slot of the first half found the sending queue empty, the puts stop until one does:
        // every run has a decoy among its messages.
        bool pause = done >= slots / 2 && slots_decoy == decoys;
        bool put   = !pause && !expect_put.pending && schedule.below(put_period) == 0;
        if (put) {
            new_message(schedule);
        }
        bool take = take_period != 0 && !expect_take.pending && takers.below(take_period) == 0;
        cycle(slot, put, take);
    }
    settle();
}

// Everything at random: the sender and the taker each faster or slower than the slots, so that
// each queue runs empty and runs full.
static void test_random()
{
    tb::Rng schedule(21), takers(22);
    start_over();
    uint64_t real = slots_real, decoy = slots_decoy;
    run_random(schedule, takers, 600, true, SLOT_GAP);
    TB_CHECK_EQ(lost_pulses, model_lost());
    TB_CHECK(lost_pulses > 10);
    check_wiped();
    TB_CHECK(slots_real - real > 100 && slots_decoy - decoy > 0);   // both kinds of slot occurred
    std::printf("    %llu slots carried a message and %llu a decoy; %llu messages were dropped\n",
                (unsigned long long)(slots_real - real), (unsigned long long)(slots_decoy - decoy),
                (unsigned long long)lost_pulses);
    take_all();
}

// One way: the same puts and slots, with a taker that never takes, one that takes often and one
// that takes rarely.  Every signal of the sending side is the same in every cycle of the three
// runs (Links.lean, takes_invisible).
static void test_takes_invisible()
{
    std::vector<uint64_t> traces[3];
    const unsigned        take_periods[3] = {0, SLOT_GAP / 4 + 1, 3 * SLOT_GAP};
    uint64_t              numbered        = sequence;
    for (unsigned run = 0; run < 3; run++) {
        tb::Rng schedule(31), takers(40 + run);
        start_over();
        sequence = numbered;   // the same messages in each run
        trace.clear();
        tracing = true;
        run_random(schedule, takers, 120, false, take_periods[run]);
        tracing = false;
        traces[run].swap(trace);
    }
    TB_CHECK(traces[0].size() > 120 * (size_t)SLOT_GAP);
    for (unsigned run = 1; run < 3; run++) {
        size_t length = traces[0].size() < traces[run].size() ? traces[0].size() : traces[run].size();
        size_t differ = 0;
        for (size_t n = 0; n < length; n++) {
            if (traces[0][n] != traces[run][n] && differ++ < 3) {
                std::printf("    cycle %zu of %zu and %zu\n", n, traces[0].size(), traces[run].size());
            }
        }
        TB_CHECK_MSG(differ == 0, "the sending side differs in %zu cycles of run %u", differ, run);
    }
}

// A reset empties both queues.
static void test_reset()
{
    start_over();
    TB_CHECK(do_put());
    TB_CHECK(do_put());
    do_slot();
    start_over();
    TB_CHECK(!do_take());
    do_slot();
    TB_CHECK(!do_take());
    TB_CHECK(do_put());
    do_slot();
    TB_CHECK(do_take());
}

// The time of each operation, for the plan's estimates.
static void test_cycles()
{
    start_over();
    new_message(message_rng);
    uint64_t before = cycles_run;
    cycle(false, true, false);
    for (unsigned n = 0; expect_put.pending && n < LIMIT; n++) {
        cycle(false, false, false);
    }
    tb::report_cycles("fixed_rate_link, put", cycles_run - before);
    before = cycles_run;
    cycle(true, false, false);
    for (unsigned n = 0; !crossings.empty() && n < LIMIT; n++) {
        cycle(false, false, false);
    }
    tb::report_cycles("fixed_rate_link, a message crosses", cycles_run - before);
    idle(SLOT_GAP);
    before = cycles_run;
    cycle(false, false, true);
    for (unsigned n = 0; expect_take.pending && n < LIMIT; n++) {
        cycle(false, false, false);
    }
    tb::report_cycles("fixed_rate_link, take", cycles_run - before);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vfixed_rate_link{tb::context.get()};
    clock_ = new tb::Clock<Vfixed_rate_link>(*top);
    std::printf("    fixed_rate_link built with MESSAGE_BYTES = %d, SEND_QUEUE = %d, RECV_QUEUE = %d\n", MESSAGE_BYTES,
                SEND_QUEUE, RECV_QUEUE);

    // The build's sizes are the C model's.
    link_model_init();
#ifdef OBJECT_LINK
    bool same = link_model_object_bytes() == MESSAGE_BYTES && link_model_object_send_queue() == SEND_QUEUE
                && link_model_object_recv_queue() == RECV_QUEUE;
#else
    bool same = link_model_key_bytes() == MESSAGE_BYTES && link_model_key_send_queue() == SEND_QUEUE
                && link_model_key_recv_queue() == RECV_QUEUE;
#endif
    if (!same) {
        std::printf("the C model's link does not have these sizes\n");
        return EXIT_FAILURE;
    }

    tb::run("test_in_order", test_in_order);
    tb::run("test_sending_queue_full", test_sending_queue_full);
    tb::run("test_receiving_queue_drops_oldest", test_receiving_queue_drops_oldest);
    tb::run("test_decoys", test_decoys);
    tb::run("test_overlaps", test_overlaps);
    tb::run("test_random", test_random);
    tb::run("test_takes_invisible", test_takes_invisible);
    tb::run("test_reset", test_reset);
    tb::run("test_cycles", test_cycles);

    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
