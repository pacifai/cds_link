// tb_snapshot_link.cpp -- rtl/mbox/snapshot_link.sv against the C model of the fixed-rate links
// (edge/tests/engine_io_links.c, set up by sim/link_model.c): publishes, takes and slots in any
// order, overlapping in every way.
//
// The C model's events each happen at one instant; the module's take cycles.  The testbench gives
// the model each event in the cycle the module is asked for it (a slot first, then a publish, then
// a take, when they come in one cycle), and holds the model's answer until the module finishes: a
// take must return the model's snapshot, or nothing where the model has none.  It also checks what
// crosses in each slot (a piece of the snapshot on the link, or a decoy of zeros, PIECE_BYTES
// either way), the counts of snapshots replaced and delivered, that a snapshot's place is wiped
// when it has crossed or been replaced, and that the engine's side's signals are the same
// whatever the diode's side does.  The memories are modeled here with the timing of
// rtl/prim/ram.sv.
//
// The Makefile gives BYTES_MAX and PIECE_BYTES, the module's parameters.

#include <cstring>
#include <deque>
#include <vector>

#include "Vsnapshot_link.h"
#include "link_model.h"
#include "tb_common.h"

#if !defined(BYTES_MAX) || !defined(PIECE_BYTES)
#error "the Makefile defines BYTES_MAX and PIECE_BYTES, the module's parameters"
#endif

enum {
    WORDS_MAX   = (BYTES_MAX + 3) / 4,
    ROOM        = WORDS_MAX * 4,   // the largest snapshot in whole words
    PIECE_WORDS = PIECE_BYTES / 4,
    HEADER      = 8 + 32 + 32,   // the era and the two keys
    FRAG_MAX    = 973,           // FRAG_BODY_BYTES_MAX
    FRAGS_MAX   = 36,            // CAROUSEL_FRAGS_MAX
};

static Vsnapshot_link            *top;
static tb::Clock<Vsnapshot_link> *clock_;
static tb::Rng                    noise(0x534E);

static unsigned words_of(unsigned bytes) { return (bytes + 3) / 4; }

// The memories: the snapshot to publish, the snapshot taken, and each side's two places.
static std::vector<uint8_t> publish_mem(ROOM), taken_mem(ROOM), engine_mem(2 * ROOM), diode_mem(2 * ROOM);
static unsigned             publish_length;   // of the snapshot in publish_mem
static uint32_t             engine_rd_data, diode_rd_data;

// What the model said, held until the module finishes.
static bool expect_publish;
static struct {
    bool                 pending, ok;
    unsigned             length;
    std::vector<uint8_t> bytes;
} expect_take;

// The engine's side as the model has it: the snapshot waiting, and the one crossing.
struct Snapshot {
    unsigned             length = 0;
    std::vector<uint8_t> words;   // whole words: the snapshot, and the rest of its last word
};
static bool     have_waiting;
static Snapshot waiting, crossing;
static unsigned pieces_left, piece_start;
static unsigned latest_words;   // of the snapshot the diode's side holds; 0 if none
static unsigned before_words;   // of the one it held before that
static unsigned replaced_words; // of the snapshot waiting that the publish in progress writes over

// What each slot not yet seen on the wire must carry.
struct Piece {
    bool                  real, last;
    unsigned              length, start;
    std::vector<uint32_t> words;
};
static std::deque<Piece> pieces;
static unsigned          wire_index;
static uint64_t          replaced_pulses, delivered_pulses, deliveries, slots_real, slots_decoy, cycles_run;

// The engine's side's signals in each cycle, when a test records them.
static bool                  tracing;
static std::vector<uint64_t> trace;

// One clock cycle, with the requests of this cycle.
static void cycle(bool slot, bool publish, bool take)
{
    // The model, in the order the module handles requests that come together.
    if (slot) {
        link_model_tx_slot();
        // The model's tx_slot, to know what the wire must carry.
        if (pieces_left == 0 && have_waiting) {
            crossing     = waiting;
            pieces_left  = (crossing.length + PIECE_BYTES - 1) / PIECE_BYTES;
            piece_start  = 0;
            have_waiting = false;
        }
        Piece piece;
        piece.real   = pieces_left > 0;
        piece.last   = pieces_left == 1;
        piece.length = piece.real ? crossing.length : 0;
        piece.start  = piece.real ? piece_start : 0;
        piece.words.assign(PIECE_WORDS, 0);
        for (unsigned n = 0; piece.real && n < PIECE_WORDS && piece_start + n < words_of(crossing.length); n++) {
            piece.words[n] = tb::load_word(&crossing.words[4 * (piece_start + n)]);
        }
        pieces.push_back(piece);
        if (piece.real) {
            piece_start += PIECE_WORDS;
            if (--pieces_left == 0) {
                deliveries++;
                before_words = latest_words;
                latest_words = words_of(crossing.length);
            }
        }
    }
    if (publish) {
        TB_CHECK(!expect_publish);
        expect_publish = true;
        link_model_publish(publish_mem.data(), publish_length);
        replaced_words = have_waiting ? words_of(waiting.length) : 0;
        waiting.length = publish_length;
        waiting.words.assign(publish_mem.begin(), publish_mem.begin() + 4 * words_of(publish_length));
        have_waiting = true;
    }
    if (take) {
        TB_CHECK(!expect_take.pending);
        expect_take.pending = true;
        expect_take.bytes.resize(ROOM);
        expect_take.length = 0;
        expect_take.ok     = link_model_take_snapshot(expect_take.bytes.data(), &expect_take.length);
    }

    top->slot          = slot;
    top->publish       = publish;
    top->publish_bytes = publish ? publish_length : noise.below(BYTES_MAX) + 1;   // ignored without publish
    top->take          = take;
    top->eval();

    // The wire: the words of the slot's piece in order, or zeros.
    if (top->wire_valid) {
        TB_CHECK_MSG(!pieces.empty(), "the wire carries a word outside a slot");
        if (!pieces.empty()) {
            const Piece &piece = pieces.front();
            TB_CHECK_EQ(top->wire_real, piece.real);
            TB_CHECK_EQ(top->wire_last, piece.last);
            TB_CHECK_EQ(top->wire_bytes, piece.length);
            TB_CHECK_EQ(top->wire_word, piece.start + wire_index);
            TB_CHECK_EQ(top->wire_data, piece.words[wire_index % PIECE_WORDS]);
            if (++wire_index == PIECE_WORDS) {
                (piece.real ? slots_real : slots_decoy)++;
                pieces.pop_front();
                wire_index = 0;
            }
        }
    } else {
        TB_CHECK(!top->wire_real && !top->wire_last);
    }
    replaced_pulses += top->replaced;
    delivered_pulses += top->delivered;

    // The results.
    if (top->publish_done) {
        TB_CHECK(expect_publish && top->publish_busy);
        expect_publish = false;
        replaced_words = 0;
    } else if (expect_publish && !publish) {
        TB_CHECK(top->publish_busy);
    }
    if (top->take_done) {
        TB_CHECK(expect_take.pending && top->take_busy);
        TB_CHECK_EQ(top->take_ok, expect_take.ok);
        if (expect_take.ok && top->take_ok) {
            TB_CHECK_EQ(top->take_bytes, expect_take.length);
            TB_CHECK_BYTES(taken_mem.data(), expect_take.bytes.data(), expect_take.length);
        }
        expect_take.pending = false;
    } else if (expect_take.pending && !take) {
        TB_CHECK(top->take_busy);
    }

    // The memories.
    uint32_t publish_data = noise.u32();   // garbage unless this cycle reads the snapshot to publish
    if (top->publish_rd_en) {
        TB_CHECK(top->publish_rd_word < words_of(publish_length));
        publish_data = tb::load_word(&publish_mem[4 * (top->publish_rd_word % WORDS_MAX)]);
    }
    if (top->taken_wr_en) {
        TB_CHECK(top->taken_wr_word < WORDS_MAX);
        tb::store_word(&taken_mem[4 * (top->taken_wr_word % WORDS_MAX)], top->taken_wr_data);
    }
    bool engine_rd = top->engine_rd_en;
    TB_CHECK_MSG(!(engine_rd && top->engine_wr_en), "the engine's side's memory read and written in one cycle");
    if (engine_rd || top->engine_wr_en) {
        TB_CHECK_MSG(top->engine_word < WORDS_MAX, "the engine's side: word %u", top->engine_word);
        uint8_t *word = &engine_mem[top->engine_place * ROOM + 4 * (top->engine_word % WORDS_MAX)];
        if (engine_rd) {
            engine_rd_data = tb::load_word(word);
        } else {
            tb::store_word(word, top->engine_wr_data);
        }
    }
    bool diode_rd = top->diode_rd_en;
    if (diode_rd) {
        TB_CHECK_MSG(top->diode_rd_word < WORDS_MAX, "the diode's side: word %u read", top->diode_rd_word);
        // Before this cycle's write: ram.sv returns the old word.
        diode_rd_data = tb::load_word(&diode_mem[top->diode_rd_place * ROOM + 4 * (top->diode_rd_word % WORDS_MAX)]);
    }
    if (top->diode_wr_en) {
        TB_CHECK_MSG(top->diode_wr_word < WORDS_MAX, "the diode's side: word %u written", top->diode_wr_word);
        TB_CHECK_MSG(!(diode_rd && top->diode_wr_place == top->diode_rd_place), "the latest snapshot written during a take");
        tb::store_word(&diode_mem[top->diode_wr_place * ROOM + 4 * (top->diode_wr_word % WORDS_MAX)], top->diode_wr_data);
    }
    if (tracing) {
        // Every output of the engine's side.
        uint64_t sample = top->publish_busy | top->publish_done << 1 | top->replaced << 2 | top->publish_rd_en << 3
                          | top->wire_valid << 4 | top->wire_real << 5 | top->wire_last << 6 | top->engine_rd_en << 7
                          | top->engine_wr_en << 8 | top->engine_place << 9;
        sample = sample * 1000003 + top->publish_rd_word;
        sample = sample * 1000003 + top->wire_bytes;
        sample = sample * 1000003 + top->wire_word;
        sample = sample * 1000003 + top->wire_data;
        sample = sample * 1000003 + top->engine_word;
        sample = sample * 1000003 + top->engine_wr_data;
        trace.push_back(sample);
    }

    clock_->tick();
    top->publish_rd_data = publish_data;
    top->engine_rd_data  = engine_rd ? engine_rd_data : noise.u32();   // valid only the cycle after a read
    top->diode_rd_data   = diode_rd ? diode_rd_data : noise.u32();
    top->eval();
    cycles_run++;
}

static void idle(unsigned cycles)
{
    for (unsigned n = 0; n < cycles; n++) {
        cycle(false, false, false);
    }
}

// The cycles the snapshots now in the module can take to publish, cross, land and be taken: the
// fewest between two slots.
static unsigned slot_gap()
{
    unsigned words = words_of(publish_length);
    words          = words > words_of(waiting.length) ? words : words_of(waiting.length);
    words          = words > words_of(crossing.length) ? words : words_of(crossing.length);
    words          = words > latest_words ? words : latest_words;
    words          = words > before_words ? words : before_words;
    words          = words > replaced_words ? words : replaced_words;   // a publish zeros what is left of it
    return 2 * PIECE_WORDS + 8 * words + 200;
}

// Runs until every request is finished and every slot's piece has crossed and landed.
static void settle()
{
    unsigned limit = 12 * WORDS_MAX, n = 0;
    while ((expect_publish || expect_take.pending || !pieces.empty()) && n++ < limit) {
        cycle(false, false, false);
    }
    TB_CHECK_MSG(n < limit, "something did not finish");
    // A snapshot that landed is the latest and the one before it wiped (the diode's side); the
    // one that crossed is wiped (the engine's side).
    idle((before_words > latest_words ? before_words : latest_words) + 8);
}

// Whether one of a side's two places holds anything but zeros.
static bool in_use(const std::vector<uint8_t> &memory, unsigned place)
{
    for (unsigned n = 0; n < ROOM; n++) {
        if (memory[place * ROOM + n] != 0) {
            return true;
        }
    }
    return false;
}

// With nothing in progress: the engine's side holds the snapshot waiting and the one crossing and
// nothing else, the diode's side the latest and what has arrived of the one crossing; the counts
// are the model's.
static void check_state()
{
    settle();
    TB_CHECK_EQ(in_use(engine_mem, 0) + in_use(engine_mem, 1), have_waiting + (pieces_left > 0));
    TB_CHECK_EQ(in_use(diode_mem, 0) + in_use(diode_mem, 1), (deliveries > 0) + (pieces_left > 0 && piece_start > 0));
    TB_CHECK_EQ(replaced_pulses, link_model_replaced());
    TB_CHECK_EQ(delivered_pulses, deliveries);
}

// A new link: the module reset, the model started again, the memories zero.
static void start_over()
{
    top->slot = top->publish = top->take = 0;
    clock_->reset();
    link_model_tx_init();
    std::fill(engine_mem.begin(), engine_mem.end(), 0);
    std::fill(diode_mem.begin(), diode_mem.end(), 0);
    std::fill(taken_mem.begin(), taken_mem.end(), 0);
    engine_rd_data = diode_rd_data = 0;
    expect_publish = expect_take.pending = false;
    have_waiting                         = false;
    waiting = crossing = Snapshot();
    pieces_left = piece_start = latest_words = before_words = 0;
    publish_length                           = 0;
    pieces.clear();
    wire_index      = 0;
    replaced_pulses = delivered_pulses = deliveries = 0;
    TB_CHECK(!top->publish_busy && !top->take_busy && !top->wire_valid);
}

// A new snapshot in the publish memory: `frags` key frames of random bytes, each `frag_bytes`
// long or, if that is 0, of a random length.  Every byte is non-zero somewhere, w.h.p.
static void new_snapshot(tb::Rng &rng, unsigned frags, unsigned frag_bytes)
{
    rng.fill(publish_mem.data(), ROOM);
    uint8_t *p = publish_mem.data() + HEADER;
    for (unsigned i = 0; i < frags; i++) {
        unsigned length = frag_bytes != 0 ? frag_bytes : rng.below(FRAG_MAX + 1);
        p[0]            = (uint8_t)length;
        p[1]            = (uint8_t)(length >> 8);
        p += 2 + length;
    }
    publish_length = (unsigned)(p - publish_mem.data());
}

// A snapshot of a likely size: small most often, an era's usual 7 KB, or the largest.
static void random_snapshot(tb::Rng &rng)
{
    switch (rng.below(10)) {
    case 0:
        new_snapshot(rng, FRAGS_MAX, FRAG_MAX);   // the largest: BYTES_MAX
        break;
    case 1:
    case 2:
        new_snapshot(rng, 1 + rng.below(FRAGS_MAX), 0);
        break;
    case 3:
        new_snapshot(rng, 36, 205);   // an era's usual snapshot on the backward channel
        break;
    default:
        new_snapshot(rng, 1 + rng.below(4), rng.below(2) ? 0 : 1 + rng.below(300));
        break;
    }
}

static tb::Rng snapshot_rng(0x534E4150);

// One publish, one take or one slot, to its end.
static void do_publish(unsigned frags, unsigned frag_bytes)
{
    new_snapshot(snapshot_rng, frags, frag_bytes);
    cycle(false, true, false);
    settle();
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
    idle(slot_gap());
}

// ---------------------------------------------------------------------------------------------

// A snapshot crosses in ceil(bytes / PIECE_BYTES) slots and is delivered with its last piece.
static void test_crosses_in_pieces()
{
    start_over();
    TB_CHECK(!do_take());   // nothing has crossed
    const unsigned sizes[][2] = {{1, 1}, {1, 100}, {4, 973}, {4, 1004}, {5, 800}, {36, 205}, {FRAGS_MAX, FRAG_MAX}};
    for (const unsigned *size : sizes) {
        uint64_t before = deliveries;
        do_publish(size[0], size[1] > FRAG_MAX ? FRAG_MAX : size[1]);
        unsigned length = publish_length, slots = (length + PIECE_BYTES - 1) / PIECE_BYTES;
        for (unsigned n = 0; n < slots; n++) {
            TB_CHECK_EQ(deliveries, before);
            do_slot();
        }
        TB_CHECK_EQ(deliveries, before + 1);
        TB_CHECK(do_take());
        TB_CHECK_EQ(top->take_bytes, length);
        TB_CHECK_BYTES(taken_mem.data(), publish_mem.data(), length);
        TB_CHECK(do_take());   // it stays the latest
        check_state();
    }
    TB_CHECK_EQ(publish_length, BYTES_MAX);   // the last was the largest
    TB_CHECK_EQ(replaced_pulses, 0);
}

// A snapshot published before the one waiting has started to cross replaces it; one published
// while another is crossing waits its turn.
static void test_newest_replaces_waiting()
{
    start_over();
    do_publish(3, 500);
    do_publish(1, 40);   // shorter: the rest of the first is wiped
    do_publish(2, 900);
    TB_CHECK_EQ(replaced_pulses, 2);
    check_state();
    do_slot();
    TB_CHECK(do_take());
    TB_CHECK_EQ(top->take_bytes, publish_length);
    TB_CHECK_BYTES(taken_mem.data(), publish_mem.data(), publish_length);

    do_publish(12, 900);   // three pieces
    do_slot();
    do_publish(1, 10);   // waits: the link is busy
    do_publish(1, 20);   // replaces the one waiting
    unsigned length = publish_length;
    do_slot();
    do_slot();   // the long one is delivered
    TB_CHECK(do_take());
    TB_CHECK(top->take_bytes > 2 * PIECE_BYTES);
    do_slot();   // the short one crosses and is delivered
    TB_CHECK(do_take());
    TB_CHECK_EQ(top->take_bytes, length);
    TB_CHECK_EQ(replaced_pulses, 3);
    check_state();
}

// With no snapshot on the link, every slot still carries a piece: zeros.
static void test_decoys()
{
    start_over();
    uint64_t decoys = slots_decoy;
    for (unsigned n = 0; n < 4; n++) {
        do_slot();
    }
    TB_CHECK_EQ(slots_decoy, decoys + 4);
    TB_CHECK(!do_take());
    check_state();
}

// Requests that overlap: a slot during a publish, a publish during a piece, a take just after a
// slot, a slot during a take, and all three in one cycle, at a spread of offsets.
static void test_overlaps()
{
    for (unsigned offset = 0; offset < 2400; offset = offset < 12 ? offset + 1 : offset + 97 + offset / 8) {
        start_over();
        do_publish(2, 300);
        do_slot();   // one snapshot is the latest

        // A publish, and a slot `offset` cycles into it; then a take just after the slot.
        new_snapshot(snapshot_rng, 2, 600);
        cycle(offset == 0, true, false);
        for (unsigned n = 1; n < offset; n++) {
            cycle(false, false, false);
        }
        if (offset != 0) {
            cycle(true, false, false);
        }
        cycle(false, false, true);
        settle();
        idle(slot_gap());

        // A take, and a slot `offset` cycles into it, then a publish during the piece.
        new_snapshot(snapshot_rng, 1, 700);
        cycle(false, true, false);
        settle();
        cycle(offset == 0, false, true);
        for (unsigned n = 1; n < offset; n++) {
            cycle(false, false, false);
        }
        if (offset != 0) {
            cycle(true, false, false);
        }
        idle(offset % 11);
        new_snapshot(snapshot_rng, 1, 50);
        cycle(false, true, false);
        settle();
        idle(slot_gap());

        // All three in one cycle.
        new_snapshot(snapshot_rng, 1, 33);
        cycle(true, true, true);
        settle();
        idle(slot_gap());
        do_slot();
        TB_CHECK(do_take());
        check_state();
    }
}

// Runs publishes, takes and slots at random for `slots` slots.  The publishes and the slots come
// from `schedule`, the takes from `takers`; `take_period` is the mean number of cycles between
// takes, or 0 for none.
static void run_random(tb::Rng &schedule, tb::Rng &takers, unsigned slots, unsigned take_period)
{
    uint64_t next_slot      = 3000;
    unsigned publish_period = 20000;
    unsigned done           = 0;
    for (uint64_t n = 0; done < slots; n++) {
        bool slot = n == next_slot, publish = false;   // a slot at its due time, during a publish or not
        if (slot) {
            done++;
            if (done % 16 == 0) {
                // A new phase: the engine ahead of the link, level with it, or behind.
                static const unsigned periods[] = {3000, 9000, 30000, 90000};
                publish_period                  = periods[schedule.below(4)];
            }
        }
        if (!slot || schedule.below(4) == 0) {
            publish = !expect_publish && schedule.below(publish_period) == 0;
        }
        if (publish) {
            random_snapshot(schedule);
        }
        bool take = take_period != 0 && !expect_take.pending && takers.below(take_period) == 0;
        cycle(slot, publish, take);
        if (slot) {
            // The next slot: as soon as the snapshots now in play allow, or later.
            next_slot = n + slot_gap() + (schedule.below(3) == 0 ? 0 : schedule.below(4000));
        }
    }
    settle();
}

// Everything at random: snapshots of every size, the engine and the taker each faster or slower
// than the slots.
static void test_random()
{
    tb::Rng schedule(21), takers(22);
    start_over();
    uint64_t real = slots_real, decoy = slots_decoy;
    run_random(schedule, takers, 500, 6000);
    check_state();
    TB_CHECK(replaced_pulses > 10 && deliveries > 30);
    TB_CHECK(slots_real - real > 100 && slots_decoy - decoy > 20);
    std::printf("    %llu slots carried a piece and %llu a decoy; %llu snapshots crossed and %llu were replaced\n",
                (unsigned long long)(slots_real - real), (unsigned long long)(slots_decoy - decoy),
                (unsigned long long)deliveries, (unsigned long long)replaced_pulses);
}

// One way: the same publishes and slots, with a taker that never takes, one that takes often and
// one that takes rarely.  Every signal of the engine's side is the same in every cycle of the
// three runs (Links.lean, takes_invisible).
static void test_takes_invisible()
{
    std::vector<uint64_t> traces[3];
    const unsigned        take_periods[3] = {0, 700, 40000};
    for (unsigned run = 0; run < 3; run++) {
        tb::Rng schedule(31), takers(40 + run);
        start_over();
        trace.clear();
        tracing = true;
        run_random(schedule, takers, 80, take_periods[run]);
        tracing = false;
        traces[run].swap(trace);
    }
    TB_CHECK(traces[0].size() > 80 * 2000);
    for (unsigned run = 1; run < 3; run++) {
        size_t length = traces[0].size() < traces[run].size() ? traces[0].size() : traces[run].size();
        size_t differ = 0;
        for (size_t n = 0; n < length; n++) {
            if (traces[0][n] != traces[run][n] && differ++ < 3) {
                std::printf("    cycle %zu of %zu and %zu\n", n, traces[0].size(), traces[run].size());
            }
        }
        TB_CHECK_MSG(differ == 0, "the engine's side differs in %zu cycles of run %u", differ, run);
    }
}

// A reset forgets the snapshot waiting, the one crossing and the latest.
static void test_reset()
{
    start_over();
    do_publish(12, 900);
    do_slot();
    do_publish(1, 5);
    start_over();
    TB_CHECK(!do_take());
    do_slot();
    TB_CHECK(!do_take());
    do_publish(1, 5);
    do_slot();
    TB_CHECK(do_take());
}

// The time of each operation, for the plan's estimates.
static void test_cycles()
{
    start_over();
    new_snapshot(snapshot_rng, FRAGS_MAX, FRAG_MAX);
    uint64_t before = cycles_run;
    cycle(false, true, false);
    for (unsigned n = 0; expect_publish && n < 12 * WORDS_MAX; n++) {
        cycle(false, false, false);
    }
    tb::report_cycles("snapshot_link, publish the largest snapshot", cycles_run - before);
    before = cycles_run;
    cycle(true, false, false);
    for (unsigned n = 0; !pieces.empty() && n < 12 * WORDS_MAX; n++) {
        cycle(false, false, false);
    }
    tb::report_cycles("snapshot_link, one piece crosses", cycles_run - before);
    idle(slot_gap());
    for (unsigned n = 0; n < 8; n++) {
        do_slot();
    }
    before = cycles_run;
    cycle(false, false, true);
    for (unsigned n = 0; expect_take.pending && n < 12 * WORDS_MAX; n++) {
        cycle(false, false, false);
    }
    tb::report_cycles("snapshot_link, take the largest snapshot", cycles_run - before);
    TB_CHECK(top->take_ok);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vsnapshot_link{tb::context.get()};
    clock_ = new tb::Clock<Vsnapshot_link>(*top);
    std::printf("    snapshot_link built with BYTES_MAX = %d, PIECE_BYTES = %d\n", BYTES_MAX, PIECE_BYTES);

    // The build's sizes are the C model's.
    if (link_model_snapshot_bytes_max() != BYTES_MAX || link_model_piece_bytes() != PIECE_BYTES
        || BYTES_MAX != HEADER + FRAGS_MAX * (2 + FRAG_MAX)) {
        std::printf("the C model's snapshot link does not have these sizes\n");
        return EXIT_FAILURE;
    }

    tb::run("test_crosses_in_pieces", test_crosses_in_pieces);
    tb::run("test_newest_replaces_waiting", test_newest_replaces_waiting);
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
