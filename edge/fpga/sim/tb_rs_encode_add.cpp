// tb_rs_encode_add.cpp -- rtl/prim/rs_encode_add.sv against rs_encode_add and rs_encode in
// core/primitives/src/rs.c, and the Python's repairs in rs_vectors.h.
//
// The source symbol and the repairs are memories modeled here with the timing of ram.sv: read
// data is valid the cycle after rd_en and held until the next rd_en, and a write replaces only the
// bytes that its strobes select.  The model fails a test if the module reads and writes the repairs
// in one cycle, uses a repair index at or past R, or touches a word or writes a byte at or past
// `length`.
//
// The Makefile builds the module twice: with its default K and R, the transmit channel's
// (sim-rs_encode_add), and with the receive channel's (sim-rs_encode_add_rx).  The testbench learns
// K and R from the module's behavior (test_parameters), so the same file tests any build.

#include <cstring>
#include <vector>

#include "Vrs_encode_add.h"
#include "tb_common.h"

extern "C" {
#include "gf256.h"
#include "rs.h"
#include "vectors/rs_vectors.h"
}

enum {
    SLACK        = 64,              // bytes past `length` filled with garbage and checked
    SYMBOL_BYTES = 65536 + SLACK,   // room for the longest symbol, 65,535 bytes (a 16-bit length)
};

static Vrs_encode_add                *top;
static tb::Clock<Vrs_encode_add>     *clock_;
static unsigned                       K, R;   // learnt by test_parameters
static rs_t                           rs;

// The memories, and what the module did with them during one operation.
static std::vector<uint8_t> source_mem(SYMBOL_BYTES);
static std::vector<uint8_t> repair_mem[RS_R_MAX];
static uint32_t             src_rd_data, rep_rd_data;   // what each read port holds
static unsigned             op_length;                  // the length of the running operation
static unsigned             index_limit;                // repair indices must be below this
static uint64_t             reads, writes;
static int                  highest_index;              // the highest repair index used, or -1

// One clock cycle: the memories act on the module's outputs as they are before the edge, as ram.sv
// does, then the read data of this edge is presented for the next cycle.
static void step()
{
    bool     src_rd = top->src_rd_en, rep_rd = top->rep_rd_en, rep_wr = top->rep_wr_en;
    uint32_t src_word = top->src_rd_word, rep_word = top->rep_word, index = top->rep_index;
    uint32_t wr_data = top->rep_wr_data, strb = top->rep_wr_strb;

    TB_CHECK_MSG(!(rep_rd && rep_wr), "repairs read and written in one cycle");
    if (src_rd) {
        reads++;
        TB_CHECK_MSG(4 * src_word < op_length, "source word %u read, length %u", src_word, op_length);
        src_rd_data = tb::load_word(&source_mem[4 * src_word]);
    }
    if (rep_rd || rep_wr) {
        TB_CHECK_MSG(index < index_limit, "repair index %u, R = %u", index, index_limit);
        TB_CHECK_MSG(4 * rep_word < op_length, "repair word %u used, length %u", rep_word, op_length);
        highest_index = (int)index > highest_index ? (int)index : highest_index;
    }
    if (rep_rd && index < RS_R_MAX) {
        rep_rd_data = tb::load_word(&repair_mem[index][4 * rep_word]);
    }
    if (rep_wr && index < RS_R_MAX) {
        writes++;
        for (unsigned n = 0; n < 4; n++) {
            if (strb >> n & 1) {
                TB_CHECK_MSG(4 * rep_word + n < op_length, "repair byte %u written, length %u", 4 * rep_word + n,
                             op_length);
                repair_mem[index][4 * rep_word + n] = (uint8_t)(wr_data >> (8 * n));
            }
        }
    }
    clock_->tick();
    top->src_rd_data = src_rd_data;
    top->rep_rd_data = rep_rd_data;
    top->eval();
}

// Runs one rs_encode_add(j, length) on the memories; returns the cycles from the start pulse to
// done, both included.  `restart_j`, if not negative, is pulsed on `start` while the module is
// busy, which it must ignore.
static uint64_t run_add(unsigned j, unsigned length, int restart_j = -1)
{
    op_length     = length;
    reads         = 0;
    writes        = 0;
    highest_index = -1;
    top->j        = j;
    top->length   = length;
    top->start    = 1;
    step();
    top->start = 0;
    TB_CHECK(top->busy);
    uint64_t cycles = 1;
    while (!top->done) {
        if (restart_j >= 0 && cycles == 3) {
            top->j      = (unsigned)restart_j;
            top->length = 1;
            top->start  = 1;
        }
        step();
        top->start = 0;
        cycles++;
        if (cycles > 50000000) {
            TB_CHECK_MSG(false, "rs_encode_add did not finish");
            return 0;
        }
        TB_CHECK(top->busy || top->done);
    }
    TB_CHECK(top->busy);   // done is the last cycle of busy
    top->start = 1;        // so a start in it is ignored
    step();
    top->start = 0;
    TB_CHECK(!top->busy && !top->done);
    return cycles;
}

// The cycles an add of j < K takes, from the start pulse to done: the cycle of start, S_CHECK_J,
// then for each repair S_REPAIR, S_MULTIPLES and two cycles a word, then S_REPAIR once more to leave.
static uint64_t expected_cycles(unsigned length) { return 1 + 1 + R * (2 + 2 * ((length + 3) / 4)) + 1; }

static void fill_garbage(tb::Rng &rng, uint8_t *bytes, size_t length) { rng.fill(bytes, length); }

// ---------------------------------------------------------------------------------------------

// K is the first j that changes nothing; R is one more than the highest repair index used by j = 0.
static void test_parameters()
{
    index_limit = RS_R_MAX;
    K           = 0;
    for (unsigned j = 0; j < 64 && K == 0; j++) {
        run_add(j, 4);
        if (reads == 0 && writes == 0) {
            K = j;
        }
    }
    run_add(0, 4);
    R = (unsigned)(highest_index + 1);
    std::printf("    rs_encode_add built with K = %u, R = %u\n", K, R);
    TB_CHECK_MSG(rs_init(&rs, K, K + R), "K = %u, R = %u is not a code rs_init accepts", K, R);
    index_limit = R;
}

// Zeroes the first `length` bytes of every repair and fills SLACK bytes after them with garbage.
static void clear_repairs(tb::Rng &rng, unsigned length, std::vector<uint8_t> c_repair[])
{
    for (unsigned i = 0; i < RS_R_MAX; i++) {
        std::memset(repair_mem[i].data(), 0, length);
        fill_garbage(rng, &repair_mem[i][length], SLACK);
        std::memcpy(c_repair[i].data(), repair_mem[i].data(), length + SLACK);
    }
}

// Adds K sources of random data one by one.  After each add the repairs are compared with the C's
// rs_encode_add, and at the end with rs_encode.  The bytes past `length` hold garbage, which must
// not affect the result and must not change.
static void check_length(tb::Rng &rng, unsigned length)
{
    std::vector<uint8_t> c_source[RS_K_MAX], c_repair[RS_R_MAX], c_encoded[RS_R_MAX];
    for (unsigned j = 0; j < K; j++) {
        c_source[j].resize(length + SLACK);
        rng.fill(c_source[j].data(), length + SLACK);
    }
    for (unsigned i = 0; i < RS_R_MAX; i++) {
        c_repair[i].resize(length + SLACK);
        c_encoded[i].resize(length + SLACK);
    }
    clear_repairs(rng, length, c_repair);

    uint8_t *c_repair_ptr[RS_R_MAX];
    for (unsigned i = 0; i < R; i++) {
        c_repair_ptr[i] = c_repair[i].data();
    }
    uint64_t first_cycles = 0;
    for (unsigned j = 0; j < K; j++) {
        std::memcpy(source_mem.data(), c_source[j].data(), length + SLACK);
        uint64_t cycles = run_add(j, length);
        if (j == 0) {
            first_cycles = cycles;
        }
        TB_CHECK_MSG(cycles == first_cycles, "length %u: j = %u took %llu cycles, j = 0 took %llu", length, j,
                     (unsigned long long)cycles, (unsigned long long)first_cycles);
        TB_CHECK_EQ(cycles, expected_cycles(length));
        rs_encode_add(&rs, j, c_source[j].data(), c_repair_ptr, length);
        for (unsigned i = 0; i < R; i++) {
            TB_CHECK_BYTES(repair_mem[i].data(), c_repair[i].data(), length + SLACK);
        }
        if (tb::checks_failed > 0) {
            std::printf("    length %u, j = %u\n", length, j);
            return;
        }
    }

    const uint8_t *src_ptr[RS_K_MAX];
    uint8_t       *enc_ptr[RS_R_MAX];
    for (unsigned j = 0; j < K; j++) {
        src_ptr[j] = c_source[j].data();
    }
    for (unsigned i = 0; i < R; i++) {
        enc_ptr[i] = c_encoded[i].data();
    }
    rs_encode(&rs, src_ptr, enc_ptr, length);
    for (unsigned i = 0; i < R; i++) {
        TB_CHECK_BYTES(repair_mem[i].data(), c_encoded[i].data(), length);
    }
}

static void test_random_lengths()
{
    tb::Rng        rng(1);
    const unsigned lengths[] = {0, 1, 2, 3, 4, 5, 40, 207, 208, 975, 976};
    for (unsigned length : lengths) {
        check_length(rng, length);
    }
}

// The longest symbol a 16-bit length allows: 65,535 bytes, the last word of the 14-bit address.
static void test_longest_symbol()
{
    tb::Rng rng(2);
    check_length(rng, 65535);
}

// j >= k: the C returns at once, so nothing is read or written.
static void test_j_past_k()
{
    tb::Rng              rng(3);
    std::vector<uint8_t> before[RS_R_MAX];
    for (unsigned i = 0; i < R; i++) {
        rng.fill(repair_mem[i].data(), 1024);
        before[i].assign(repair_mem[i].begin(), repair_mem[i].begin() + 1024);
    }
    rng.fill(source_mem.data(), 1024);
    const unsigned js[] = {K, K + 1, RS_K_MAX, 63};
    for (unsigned j : js) {
        uint64_t cycles = run_add(j, 976);
        TB_CHECK_MSG(reads == 0 && writes == 0, "j = %u: %llu reads, %llu writes", j, (unsigned long long)reads,
                     (unsigned long long)writes);
        TB_CHECK_EQ(cycles, 2);
    }
    for (unsigned i = 0; i < R; i++) {
        TB_CHECK_BYTES(repair_mem[i].data(), before[i].data(), 1024);
    }
}

// Compares with the repairs that the Python computed.  They are used when the build's K and R are
// those of one of the codes in the vectors.
static void check_vector(unsigned k, unsigned r, unsigned length, const uint8_t *source, const uint8_t *repair)
{
    tb::Rng              rng(4);
    std::vector<uint8_t> unused[RS_R_MAX];
    for (unsigned i = 0; i < RS_R_MAX; i++) {
        unused[i].resize(length + SLACK);
    }
    clear_repairs(rng, length, unused);
    for (unsigned j = 0; j < k; j++) {
        std::memcpy(source_mem.data(), source + j * length, length);
        rng.fill(&source_mem[length], SLACK);
        run_add(j, length);
    }
    for (unsigned i = 0; i < r; i++) {
        TB_CHECK_BYTES(repair_mem[i].data(), repair + i * length, length);
        TB_CHECK_BYTES(&repair_mem[i][length], &unused[i][length], SLACK);
    }
}

static void test_python_vectors()
{
    if (K == PYV_RS_12_8_K && R == PYV_RS_12_8_R) {
        check_vector(K, R, PYV_RS_12_8_LENGTH, &PYV_RS_12_8_SOURCE[0][0], &PYV_RS_12_8_REPAIR[0][0]);
    } else if (K == PYV_RS_22_16_K && R == PYV_RS_22_16_R) {
        check_vector(K, R, PYV_RS_22_16_LENGTH, &PYV_RS_22_16_SOURCE[0][0], &PYV_RS_22_16_REPAIR[0][0]);
    } else {
        tb::skip("the Python has no vectors for this build's K and R");
    }
}

// A start pulse while busy is ignored: the add in progress finishes as if it were not there.
static void test_start_while_busy()
{
    tb::Rng              rng(5);
    const unsigned       length = 41;
    std::vector<uint8_t> c_repair[RS_R_MAX];
    for (unsigned i = 0; i < RS_R_MAX; i++) {
        c_repair[i].resize(length + SLACK);
    }
    clear_repairs(rng, length, c_repair);
    rng.fill(source_mem.data(), length + SLACK);
    run_add(K - 1, length, 0);
    uint8_t *ptr[RS_R_MAX];
    for (unsigned i = 0; i < R; i++) {
        ptr[i] = c_repair[i].data();
    }
    rs_encode_add(&rs, K - 1, source_mem.data(), ptr, length);
    for (unsigned i = 0; i < R; i++) {
        TB_CHECK_BYTES(repair_mem[i].data(), c_repair[i].data(), length + SLACK);
    }
}

// While the module is idle and `start` is low it does nothing, whatever its other inputs do: no
// memory is read or written, and busy and done stay low.  A reset in the middle of an add returns
// it to that state, and the adds that follow give the right repairs.
static void test_idle_and_reset()
{
    tb::Rng        rng(6);
    const unsigned length = 100;

    // No operation is running, so step() fails the test on any access to a memory.
    auto idle_cycles = [&](unsigned n) {
        op_length = 0;
        reads     = 0;
        writes    = 0;
        for (unsigned i = 0; i < n; i++) {
            top->j      = rng.below(64);
            top->length = rng.below(65536);
            src_rd_data = rng.u32();
            rep_rd_data = rng.u32();
            step();
            TB_CHECK(!top->busy && !top->done);
            TB_CHECK(!top->src_rd_en && !top->rep_rd_en && !top->rep_wr_en);
        }
        TB_CHECK_EQ(reads + writes, 0);
    };
    idle_cycles(20);

    // Start an add and reset the module at several points of it.
    rng.fill(source_mem.data(), length + SLACK);
    for (unsigned cycles_before_reset : {1u, 2u, 3u, 4u, 9u, 30u}) {
        op_length   = length;
        top->j      = 0;
        top->length = length;
        top->start  = 1;
        step();
        top->start = 0;
        for (unsigned i = 1; i < cycles_before_reset; i++) {
            step();
        }
        TB_CHECK(top->busy);
        top->rst = 1;   // through step(), so that the memories take what the module does meanwhile
        step();
        step();
        top->rst = 0;
        top->eval();
        TB_CHECK(!top->busy && !top->done);
        idle_cycles(5);
    }
    check_length(rng, length);
}

static void test_cycles()
{
    char what[96];
    for (unsigned length : {976u, 208u}) {
        uint64_t cycles = run_add(0, length);
        std::snprintf(what, sizeof what, "add one %u-byte source into R = %u repairs", length, R);
        tb::report_cycles(what, cycles);
        TB_CHECK_EQ(cycles, expected_cycles(length));
    }
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vrs_encode_add{tb::context.get()};
    clock_ = new tb::Clock<Vrs_encode_add>(*top);
    for (unsigned i = 0; i < RS_R_MAX; i++) {
        repair_mem[i].assign(SYMBOL_BYTES, 0);
    }
    top->start = 0;
    clock_->reset();
    top->eval();
    tb::run("test_parameters", test_parameters);
    if (tb::tests_failed == 0) {
        tb::run("test_python_vectors", test_python_vectors);
        tb::run("test_random_lengths", test_random_lengths);
        tb::run("test_longest_symbol", test_longest_symbol);
        tb::run("test_j_past_k", test_j_past_k);
        tb::run("test_start_while_busy", test_start_while_busy);
        tb::run("test_idle_and_reset", test_idle_and_reset);
        tb::run("test_cycles", test_cycles);
    }
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
