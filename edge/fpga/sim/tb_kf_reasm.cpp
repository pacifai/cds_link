// tb_kf_reasm.cpp -- rtl/rx/kf_reasm.sv against the reassembly functions of edge/src/keyframe.c:
// objects fed in order, shuffled and repeated, malformed key frames, a full table, and the
// operations in random order.
//
// Every operation is run by the C and by the module.  After each one the testbench compares the
// result, the outputs, each slot's fields (read from inside the module), every byte of every slot
// with the C's slots[].bytes, and the object memory with the C's object buffer.  The memories are
// modeled here with the timing of rtl/prim/ram.sv; the symbol that holds the key frame is given
// only in the cycle after its read.
//
// The model fails a test if the module uses a slot or word that does not exist, or reads and
// writes the slots' memory in one cycle.
//
// The Makefile gives PAYLOAD_BYTES and FPS, the sizes the module was built with; the C functions
// are given the same fps.

#include <algorithm>
#include <cstring>
#include <vector>

#include "Vkf_reasm.h"
#include "Vkf_reasm___024root.h"
#include "tb_common.h"

extern "C" {
#include "bytes.h"
#include "constants.h"
#include "keyframe.h"
}

#if !defined(PAYLOAD_BYTES) || !defined(FPS)
#error "the Makefile defines PAYLOAD_BYTES and FPS, the module's parameters"
#endif

enum {
    OP_CLEAR       = 0,   // the values of the module's `op`
    OP_FEED        = 1,
    OP_DROP        = 2,
    OP_FORGET_DONE = 3,
    OP_PRUNE       = 4,
    OP_WIPE        = 5,
    SYMBOL_WORDS   = (PAYLOAD_BYTES + 3) / 4,
    SYMBOL_ROOM    = SYMBOL_WORDS * 4,
    BODY_MAX       = PAYLOAD_BYTES - SYMBOL_HEADER_BYTES,   // the longest body a symbol holds
    REASM_WORDS    = REASM_BYTES / 4,
    OP_LIMIT       = 200000,   // cycles allowed for one operation
};

static Vkf_reasm            *top;
static tb::Clock<Vkf_reasm> *clock_;
static tb::Rng               noise(0x4B46);

static kf_reasm_t c_reasm;                // the C's reassembler
static uint8_t    c_object[REASM_BYTES];   // the C's object buffer (receiver->object)
static uint8_t    c_kind;                 // the C's *kind and *num, kept between calls
static uint64_t   c_num;
static size_t     c_olen;

// The memories: the bytes of every slot, the object, and the symbol that holds the key frame.
static uint8_t  bytes_mem[REASM_SLOTS][REASM_BYTES], object_mem[REASM_BYTES], symbol_mem[SYMBOL_ROOM];
static uint32_t bytes_rd_data;

// One clock cycle of the module and the memories.
static void step()
{
    top->eval();
    bool     symbol_rd = top->symbol_rd_en;
    uint32_t symbol_word = top->symbol_rd_word;
    bool     rd = top->bytes_rd_en, wr = top->bytes_wr_en;
    uint32_t slot = top->bytes_slot, word = top->bytes_word, strb = top->bytes_wr_strb, data = top->bytes_wr_data;
    bool     o_wr = top->object_wr_en;
    uint32_t o_word = top->object_wr_word, o_strb = top->object_wr_strb, o_data = top->object_wr_data;

    uint32_t symbol_data = noise.u32();   // garbage unless this cycle reads the symbol
    if (symbol_rd) {
        TB_CHECK_MSG(symbol_word < SYMBOL_WORDS, "word %u of the symbol read", symbol_word);
        if (symbol_word < SYMBOL_WORDS) {
            symbol_data = tb::load_word(&symbol_mem[4 * symbol_word]);
        }
    }
    TB_CHECK_MSG(!(rd && wr), "slots' memory read and written in one cycle");
    if (rd || wr) {
        TB_CHECK_MSG(slot < REASM_SLOTS && word < REASM_WORDS, "slot %u word %u used", slot, word);
    }
    if (slot < REASM_SLOTS && word < REASM_WORDS) {
        if (rd) {
            bytes_rd_data = tb::load_word(&bytes_mem[slot][4 * word]);
        }
        for (unsigned n = 0; wr && n < 4; n++) {
            if (strb >> n & 1) {
                bytes_mem[slot][4 * word + n] = (uint8_t)(data >> (8 * n));
            }
        }
    }
    if (o_wr) {
        TB_CHECK_MSG(o_word < REASM_WORDS, "word %u of the object written", o_word);
        for (unsigned n = 0; o_word < REASM_WORDS && n < 4; n++) {
            if (o_strb >> n & 1) {
                object_mem[4 * o_word + n] = (uint8_t)(o_data >> (8 * n));
            }
        }
    }
    clock_->tick();
    top->symbol_rd_data = symbol_data;
    top->bytes_rd_data  = rd ? bytes_rd_data : noise.u32();   // valid only the cycle after a read
    top->eval();
}

// Runs one operation of the module; returns its result.  While it is busy the inputs are given
// noise and start is pulsed at times: the module must ignore both.
static uint64_t op_cycles;   // the cycles the last operation was busy

static unsigned rtl_op(unsigned op, unsigned length, unsigned kind, uint64_t num)
{
    TB_CHECK(!top->busy);
    top->op      = op;
    top->length  = length;
    top->kind_in = kind;
    top->num_in  = num;
    top->start   = 1;
    step();
    TB_CHECK(top->busy);
    uint64_t cycles = 1;
    while (!top->done && cycles < OP_LIMIT) {
        top->op      = noise.below(8);
        top->length  = noise.below(1u << 16);
        top->kind_in = noise.below(256);
        top->num_in  = noise.u64();
        top->start   = noise.below(4) == 0;
        TB_CHECK(top->busy);
        step();
        cycles++;
    }
    TB_CHECK_MSG(top->done, "no done after %llu cycles", (unsigned long long)cycles);
    TB_CHECK(top->busy);   // done is the last cycle of busy
    top->start      = 0;
    unsigned result = top->result;
    step();
    TB_CHECK(!top->busy && !top->done);
    TB_CHECK_EQ(top->result, result);   // held until the next start
    op_cycles = cycles;
    return result;
}

// A field of the module's packed array of per-slot registers: `width` bits from bit `lsb`.
template <std::size_t W>
static uint64_t field(const VlWide<W> &wide, unsigned lsb, unsigned width)
{
    uint64_t value = 0;
    for (unsigned n = 0; n < width; n++) {
        value |= (uint64_t)(wide[(lsb + n) / 32] >> ((lsb + n) % 32) & 1) << n;
    }
    return value;
}

static uint64_t field(uint64_t packed, unsigned lsb, unsigned width)
{
    return packed >> lsb & (width == 64 ? ~0ull : (1ull << width) - 1);
}

// The module against the C's reassembler: the outputs, each slot's fields, every byte of every
// slot, and the object.
static void compare()
{
    const Vkf_reasm___024root *r = top->rootp;
    TB_CHECK_EQ(top->kind, c_kind);
    TB_CHECK_EQ(top->num, c_num);
    TB_CHECK_EQ(top->olen, c_olen);
    TB_CHECK_EQ(top->evictions, c_reasm.evictions);
    const unsigned count_bits = 5;   // $clog2(REASM_PARTS_MAX + 1)
    for (unsigned s = 0; s < REASM_SLOTS; s++) {
        const kf_slot_t &slot = c_reasm.slots[s];
        TB_CHECK_EQ(field(r->kf_reasm__DOT__slot_used, s, 1), slot.used);
        TB_CHECK_EQ(field(r->kf_reasm__DOT__slot_done, s, 1), slot.done);
        TB_CHECK_EQ(field(r->kf_reasm__DOT__slot_kind, 8 * s, 8), slot.kind);
        TB_CHECK_EQ(field(r->kf_reasm__DOT__slot_num, 64 * s, 64), slot.num);
        TB_CHECK_EQ(field(r->kf_reasm__DOT__slot_total, 8 * s, 8), slot.total);
        TB_CHECK_EQ(field(r->kf_reasm__DOT__slot_have, REASM_PARTS_MAX * s, REASM_PARTS_MAX), slot.have);
        TB_CHECK_EQ(field(r->kf_reasm__DOT__slot_count, count_bits * s, count_bits), slot.count);
        for (unsigned p = 0; p < REASM_PARTS_MAX; p++) {
            TB_CHECK_EQ(field(r->kf_reasm__DOT__slot_part_len, 16 * (REASM_PARTS_MAX * s + p), 16), slot.part_len[p]);
        }
        TB_CHECK_BYTES(bytes_mem[s], slot.bytes, REASM_BYTES);
    }
    TB_CHECK_BYTES(object_mem, c_object, REASM_BYTES);
}

// The operations, each run by the C and by the module, then compared.
static void clear()
{
    kf_reasm_clear(&c_reasm);
    rtl_op(OP_CLEAR, 0, 0, 0);
    compare();
}

// Feeds one key frame: `length` bytes of `body`, which has room for BODY_MAX.  The symbol's
// header and the bytes past the key frame are garbage.
static unsigned feed(const uint8_t *body, unsigned length)
{
    noise.fill(symbol_mem, sizeof symbol_mem);
    std::memcpy(symbol_mem + SYMBOL_HEADER_BYTES, body, length < BODY_MAX ? length : BODY_MAX);
    unsigned want   = kf_reasm_feed(&c_reasm, symbol_mem + SYMBOL_HEADER_BYTES, length, FPS, &c_kind, &c_num, c_object,
                                    &c_olen);
    unsigned result = rtl_op(OP_FEED, length, 0, 0);
    TB_CHECK_EQ(result, want);
    compare();
    return want;
}

static void drop(uint8_t kind, uint64_t num)
{
    kf_reasm_drop(&c_reasm, kind, num);
    rtl_op(OP_DROP, 0, kind, num);
    compare();
}

static void forget_done(uint8_t kind, uint64_t through)
{
    kf_reasm_forget_done(&c_reasm, kind, through);
    rtl_op(OP_FORGET_DONE, 0, kind, through);
    compare();
}

static void prune(uint64_t below)
{
    kf_reasm_prune(&c_reasm, below);
    rtl_op(OP_PRUNE, 0, 0, below);
    compare();
}

static void wipe_object()
{
    secure_zero(c_object, sizeof c_object);   // as receiver.c does
    rtl_op(OP_WIPE, 0, 0, 0);
    compare();
}

// ---------------------------------------------------------------------------------------------
// A sender: the object (kind, num) of `length` bytes is random bytes fixed by its kind and number,
// cut by the C's kf_fragment.

struct Object {
    uint8_t              kind;
    uint64_t             num;
    std::vector<uint8_t> data;
    unsigned             total;
    uint8_t              bodies[REASM_PARTS_MAX][FRAG_BODY_BYTES_MAX];
    uint16_t             lens[REASM_PARTS_MAX];
};

static void make_object(Object &object, uint8_t kind, uint64_t num, size_t length)
{
    tb::Rng rng(0x0B1EC7 + 131 * kind + num + 7919 * length);
    object.kind = kind;
    object.num  = num;
    object.data.resize(length);
    rng.fill(object.data.data(), length);
    object.total = kf_fragment(kind, num, object.data.data(), length, FPS, object.bodies, object.lens, REASM_PARTS_MAX);
    TB_CHECK(object.total > 0);
}

// The last key frame fed completed `object`: the object memory holds it.
static void check_complete(const Object &object)
{
    TB_CHECK_EQ(top->kind, object.kind);
    TB_CHECK_EQ(top->num, object.num);
    TB_CHECK_EQ(top->olen, object.data.size());
    TB_CHECK_BYTES(object_mem, object.data.data(), object.data.size());
}

// The largest object the table holds at this fps, and the link's largest key object if smaller.
static size_t largest_object()
{
    size_t parts = REASM_BYTES / FPS < REASM_PARTS_MAX ? REASM_BYTES / FPS : REASM_PARTS_MAX;
    size_t bytes = parts * FPS;
    return bytes < KEY_OBJ_MAX_BYTES ? bytes : KEY_OBJ_MAX_BYTES;
}

// ---------------------------------------------------------------------------------------------

// Objects of several lengths, each fed in order: the last fragment completes it.
static void test_in_order()
{
    static Object object;
    clear();
    const size_t lengths[] = {0, 1, 2, 3, 5, FPS - 1, FPS, FPS + 1, 2 * FPS, 2 * FPS + 3, largest_object()};
    uint64_t     num       = 1;
    for (size_t length : lengths) {
        make_object(object, num % 2 ? K_EK : K_CT, num, length);
        for (unsigned i = 0; i < object.total; i++) {
            unsigned result = feed(object.bodies[i], object.lens[i]);
            TB_CHECK_EQ(result, i + 1 == object.total ? KF_COMPLETE : KF_STORED);
        }
        check_complete(object);
        wipe_object();
        if (num % 3 == 0) {
            prune(num);   // as the receiver does, to keep the table from filling
        }
        num++;
    }
}

// Fragments shuffled and repeated; a repeat of a different slice overwrites; fragments of a
// completed object are ignored.
static void test_shuffled_and_repeated()
{
    tb::Rng       rng(1);
    static Object object, other;
    clear();
    for (unsigned round = 0; round < 6; round++) {
        size_t length = round == 0 ? largest_object() : 1 + rng.below((uint32_t)largest_object());
        make_object(object, K_CT, 100 + round, length);
        make_object(other, K_CT, 100 + round, length + 1 <= largest_object() ? length + 1 : length - 1);
        std::vector<unsigned> order;
        for (unsigned i = 0; i < object.total; i++) {
            order.push_back(i);
            if (rng.below(3) == 0) {
                order.push_back(i);   // sent twice
            }
        }
        for (size_t n = order.size(); n > 1; n--) {
            std::swap(order[n - 1], order[rng.below((uint32_t)n)]);
        }
        unsigned result = KF_STORED;
        for (unsigned i : order) {
            if (result == KF_COMPLETE) {
                TB_CHECK_EQ(feed(object.bodies[i], object.lens[i]), KF_IGNORED);   // already done
                continue;
            }
            // At times another object's fragment of the same name comes first, and is overwritten.
            if (rng.below(4) == 0 && i < other.total && other.total == object.total) {
                TB_CHECK(feed(other.bodies[i], other.lens[i]) != KF_IGNORED);
                if (c_reasm.slots[0].done || top->result == KF_COMPLETE) {
                    drop(K_CT, 100 + round);   // the other's fragment completed a mixture: start again
                    result = KF_STORED;
                    continue;
                }
            }
            result = feed(object.bodies[i], object.lens[i]);
        }
        if (result == KF_COMPLETE) {
            check_complete(object);
        }
        prune(100 + round);
    }
}

// Key frames the C ignores: too short for a header, an unknown kind, a slice longer than fps, a
// total of 0, above KF_TOTAL_MAX, or beyond the table, and an index at or past the total.
static void test_malformed()
{
    static Object  object;
    static uint8_t body[BODY_MAX + 8];
    clear();
    make_object(object, K_EK, 9, 2 * FPS);
    uint64_t num_before = top->num;
    for (unsigned length = 0; length < KF_HEADER_BYTES; length++) {
        TB_CHECK_EQ(feed(object.bodies[0], length), KF_IGNORED);
    }
    TB_CHECK(num_before != 9);
    TB_CHECK_EQ(top->num, num_before);   // no header was read: the outputs are as they were
    for (unsigned kind : {0u, 3u, 255u}) {
        kf_pack_header(body, (uint8_t)kind, 9, 0, 2);
        TB_CHECK_EQ(feed(body, KF_HEADER_BYTES + 5), KF_IGNORED);
        TB_CHECK_EQ(top->kind, kind);
    }
    kf_pack_header(body, K_EK, 9, 0, 2);
    for (unsigned length : {KF_HEADER_BYTES + FPS + 1u, 4000u, 65535u}) {
        TB_CHECK_EQ(feed(body, length), KF_IGNORED);   // a slice longer than fps
    }
    const unsigned beyond = REASM_BYTES / FPS + 1;   // total * fps > REASM_BYTES
    for (unsigned total : {0u, 65u, 200u, 255u, REASM_PARTS_MAX + 1u, 64u, beyond}) {
        if (total <= REASM_PARTS_MAX && total * FPS <= REASM_BYTES && total != 0) {
            continue;   // at this fps the table holds it
        }
        kf_pack_header(body, K_EK, 9, 0, (uint8_t)total);
        TB_CHECK_EQ(feed(body, KF_HEADER_BYTES + 5), KF_IGNORED);
    }
    for (unsigned s = 0; s < REASM_SLOTS; s++) {
        TB_CHECK(!c_reasm.slots[s].used);   // nothing above took a slot
    }
    // The first fragment fixes the total: an index at or past it is ignored, whatever its total.
    TB_CHECK_EQ(feed(object.bodies[0], object.lens[0]), KF_STORED);
    for (unsigned idx : {2u, 3u, 15u, 16u, 255u}) {
        kf_pack_header(body, K_EK, 9, (uint8_t)idx, 16);
        TB_CHECK_EQ(feed(body, KF_HEADER_BYTES + 5), KF_IGNORED);
    }
    TB_CHECK_EQ(feed(object.bodies[1], object.lens[1]), KF_COMPLETE);
    check_complete(object);
}

// More objects than slots: a new object takes the slot of the lowest-numbered one.  The two kinds
// are separate objects.
static void test_full_table()
{
    static Object objects[REASM_SLOTS + 4];
    clear();
    for (unsigned n = 0; n < REASM_SLOTS + 4; n++) {
        // Numbers out of order, so the lowest is not the oldest.
        make_object(objects[n], n % 2 ? K_EK : K_CT, 50 + (n * 7) % 11, 2 * FPS);
        TB_CHECK_EQ(feed(objects[n].bodies[0], objects[n].lens[0]), KF_STORED);
    }
    TB_CHECK_EQ(c_reasm.evictions, 4);
    unsigned completed = 0;
    for (unsigned n = 0; n < REASM_SLOTS + 4; n++) {
        completed += feed(objects[n].bodies[1], objects[n].lens[1]) == KF_COMPLETE;
    }
    TB_CHECK(completed > 0 && completed < REASM_SLOTS + 4);
    TB_CHECK(c_reasm.evictions > 4);
    static Object ek, ct;
    clear();
    TB_CHECK_EQ(top->evictions, 0);
    make_object(ek, K_EK, 5, FPS + 1);
    make_object(ct, K_CT, 5, FPS + 2);
    TB_CHECK_EQ(feed(ek.bodies[0], ek.lens[0]), KF_STORED);
    TB_CHECK_EQ(feed(ct.bodies[1], ct.lens[1]), KF_STORED);
    TB_CHECK_EQ(feed(ct.bodies[0], ct.lens[0]), KF_COMPLETE);
    check_complete(ct);
    TB_CHECK_EQ(feed(ek.bodies[1], ek.lens[1]), KF_COMPLETE);
    check_complete(ek);
}

// drop lets an object complete again; forget_done forgets the completed objects of one kind up to
// a number and keeps those still arriving; prune forgets every slot below a number.
static void test_drop_forget_prune()
{
    static Object objects[REASM_SLOTS];
    clear();
    for (unsigned n = 0; n < REASM_SLOTS; n++) {
        make_object(objects[n], n < 4 ? K_CT : K_EK, 20 + n, FPS + 7);
        TB_CHECK_EQ(feed(objects[n].bodies[0], objects[n].lens[0]), KF_STORED);
        if (n != 1) {
            TB_CHECK_EQ(feed(objects[n].bodies[1], objects[n].lens[1]), KF_COMPLETE);   // 21 is still arriving
        }
    }
    drop(K_CT, 20);
    drop(K_CT, 99);   // not held: nothing changes
    drop(K_EK, 21);   // the other kind: nothing changes
    TB_CHECK_EQ(feed(objects[0].bodies[0], objects[0].lens[0]), KF_STORED);
    TB_CHECK_EQ(feed(objects[0].bodies[1], objects[0].lens[1]), KF_COMPLETE);
    forget_done(K_CT, 22);   // forgets 20 and 22, keeps 21 (not done), 23 (above) and the EKs
    TB_CHECK_EQ(feed(objects[1].bodies[1], objects[1].lens[1]), KF_COMPLETE);
    TB_CHECK_EQ(feed(objects[3].bodies[0], objects[3].lens[0]), KF_IGNORED);
    TB_CHECK_EQ(feed(objects[4].bodies[0], objects[4].lens[0]), KF_IGNORED);
    TB_CHECK_EQ(feed(objects[2].bodies[1], objects[2].lens[1]), KF_STORED);
    forget_done(K_EK, UINT64_MAX);
    forget_done(K_EK, 0);
    prune(23);
    prune(0);
    unsigned used = 0;
    for (unsigned s = 0; s < REASM_SLOTS; s++) {
        used += c_reasm.slots[s].used;
    }
    TB_CHECK_EQ(used, 1);   // CT 23
    prune(UINT64_MAX);
}

// The operations in any order, on a few objects whose numbers are close: the module does what the
// C does.
static void test_random_operations()
{
    tb::Rng        rng(5);
    static Object  objects[10];
    static uint8_t body[BODY_MAX + 8];
    clear();
    for (unsigned n = 0; n < 10; n++) {
        size_t length = rng.below(4) == 0 ? largest_object() : rng.below((uint32_t)largest_object() + 1);
        make_object(objects[n], rng.below(2) ? K_EK : K_CT, 30 + rng.below(8), length);
    }
    for (unsigned n = 0; n < 2500; n++) {
        const Object &object = objects[rng.below(10)];
        switch (rng.below(24)) {
        case 0:
            if (rng.below(8) == 0) {
                clear();
            }
            break;
        case 1:
            drop(object.kind, object.num);
            break;
        case 2:
            forget_done(rng.below(8) ? object.kind : (uint8_t)rng.below(256), 28 + rng.below(12));
            break;
        case 3:
            prune(rng.below(8) ? 28 + rng.below(8) : rng.u64() >> rng.below(64));
            break;
        case 4:
            wipe_object();
            break;
        case 5:
        case 6: {
            // A key frame of random bytes, with a likely header.
            unsigned length = rng.below(4) ? rng.below(BODY_MAX + 1) : rng.below(1u << 16);
            rng.fill(body, sizeof body);
            if (rng.below(4)) {
                kf_pack_header(body, rng.below(8) ? object.kind : (uint8_t)rng.below(256), object.num,
                               (uint8_t)rng.below(rng.below(4) ? 4 : 256), (uint8_t)rng.below(rng.below(4) ? 18 : 256));
            }
            feed(body, length);
            break;
        }
        default: {
            unsigned i = rng.below(object.total);
            if (feed(object.bodies[i], object.lens[i]) == KF_COMPLETE && top->olen == object.data.size()
                && rng.below(2)) {
                wipe_object();
            }
            break;
        }
        }
    }
}

// An operation that does not exist does nothing; a hardware reset leaves an empty table.
static void test_no_such_operation_and_reset()
{
    static Object object;
    rtl_op(6, 100, 1, 5);
    compare();
    rtl_op(7, 100, 1, 5);
    compare();

    make_object(object, K_EK, 77, FPS + 1);
    feed(object.bodies[0], object.lens[0]);
    top->op    = OP_FEED;
    top->start = 1;
    step();
    top->start = 0;
    step();
    top->rst = 1;
    step();
    top->rst = 0;
    step();
    TB_CHECK(!top->busy && !top->done);
    TB_CHECK_EQ(top->rootp->kf_reasm__DOT__slot_used, 0);
    TB_CHECK_EQ(top->evictions, 0);
    c_kind = 0;   // the reset clears the outputs
    c_num  = 0;
    c_olen = 0;
    clear();   // as the caller must
    wipe_object();
    TB_CHECK_EQ(feed(object.bodies[1], object.lens[1]), KF_STORED);
    TB_CHECK_EQ(feed(object.bodies[0], object.lens[0]), KF_COMPLETE);
    check_complete(object);
}

// The time of each kind of operation, for the plan's estimates.
static void test_cycles()
{
    static Object object;
    clear();
    tb::report_cycles("kf_reasm, clear", op_cycles);
    make_object(object, K_EK, 1, largest_object());
    feed(object.bodies[0], object.lens[0]);
    tb::report_cycles("kf_reasm, feed a fragment at an even index", op_cycles);
    feed(object.bodies[1], object.lens[1]);
    tb::report_cycles("kf_reasm, feed a fragment at an odd index", op_cycles);
    feed(object.bodies[1], 5);
    tb::report_cycles("kf_reasm, feed a frame too short for a header", op_cycles);
    unsigned result = KF_STORED;
    for (unsigned i = 2; i < object.total; i++) {
        result = feed(object.bodies[i], object.lens[i]);
    }
    TB_CHECK_EQ(result, KF_COMPLETE);
    std::printf("    the object has %u fragments and %zu bytes\n", object.total, object.data.size());
    tb::report_cycles("kf_reasm, feed the fragment that completes the object", op_cycles);
    prune(2);
    tb::report_cycles("kf_reasm, prune one slot", op_cycles);
    wipe_object();
    tb::report_cycles("kf_reasm, wipe the object", op_cycles);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vkf_reasm{tb::context.get()};
    clock_ = new tb::Clock<Vkf_reasm>(*top);
    std::printf("    kf_reasm built with PAYLOAD_BYTES = %d, FPS = %d\n", PAYLOAD_BYTES, FPS);

    // The memories start as garbage: the first clear and wipe must zero them.
    noise.fill(&bytes_mem[0][0], sizeof bytes_mem);
    noise.fill(object_mem, sizeof object_mem);
    top->start = 0;
    clock_->reset();
    rtl_op(OP_WIPE, 0, 0, 0);

    tb::run("test_in_order", test_in_order);
    tb::run("test_shuffled_and_repeated", test_shuffled_and_repeated);
    tb::run("test_malformed", test_malformed);
    tb::run("test_full_table", test_full_table);
    tb::run("test_drop_forget_prune", test_drop_forget_prune);
    tb::run("test_random_operations", test_random_operations);
    tb::run("test_no_such_operation_and_reset", test_no_such_operation_and_reset);
    tb::run("test_cycles", test_cycles);

    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
