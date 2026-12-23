// tb_rs_decode.cpp -- rtl/prim/rs_decode.sv against rs_decode in core/primitives/src/rs.c, called in
// place (symbol[i] is NULL for a missing symbol, out[j] is the slot of symbol j), and the Python's
// blocks in rs_vectors.h.
//
// The symbol memory is modeled here with the timing of ram.sv: read data is valid the cycle after
// rd_en and held until the next rd_en, and a write replaces only the bytes that its strobes select.
// The model fails a test if the module does any of these: reads and writes in one cycle; uses a
// symbol index at or past M; touches a word, or writes a byte, at or past `length`; reads a missing
// repair, or a byte of a missing source that it has not written in this decode (what the slot held
// before must not reach the result); or writes any symbol other than a missing source.  After each
// decode every slot,
// including the garbage past `length`, is compared with the C's slots.
//
// The Makefile builds the module twice: with its default K and R, the receive channel's
// (sim-rs_decode), and with the transmit channel's (sim-rs_decode_tx).  The testbench learns K and R
// from the module's behavior (test_parameters), so the same file tests any build.

#include <cstring>
#include <vector>

#include "Vrs_decode.h"
#include "tb_common.h"

extern "C" {
#include "gf256.h"
#include "rs.h"
#include "vectors/rs_vectors.h"
}

enum {
    SLACK        = 64,              // bytes past `length` filled with garbage and compared
    SYMBOL_BYTES = 65536 + SLACK,   // room for the longest symbol, 65,535 bytes (a 16-bit length)
};

static Vrs_decode            *top;
static tb::Clock<Vrs_decode> *clock_;
static unsigned               K, R, M;   // learnt by test_parameters
static rs_t                   rs;

// The memory, and what the module did with it during one operation.
static std::vector<uint8_t> slot[RS_M_MAX];
static uint32_t             rd_data;       // what the read port holds
static unsigned             op_length;     // the length of the running operation
static uint64_t             op_present;    // the present bits of the running operation
static unsigned             index_limit;   // symbol indices must be below this
static uint64_t             reads, writes;
static std::vector<uint8_t> written[RS_K_MAX];   // per byte of a source: written in this operation

static bool is_present(uint64_t present, unsigned i) { return (present >> i & 1) != 0; }

// One clock cycle: the memory acts on the module's outputs as they are before the edge, as ram.sv
// does, then the read data of this edge is presented for the next cycle.
static void step()
{
    bool     rd = top->sym_rd_en, wr = top->sym_wr_en;
    uint32_t index = top->sym_index, word = top->sym_word;
    uint32_t wr_data = top->sym_wr_data, strb = top->sym_wr_strb;

    TB_CHECK_MSG(!(rd && wr), "symbols read and written in one cycle");
    if (rd || wr) {
        TB_CHECK_MSG(index < index_limit, "symbol index %u, M = %u", index, index_limit);
        TB_CHECK_MSG(4 * word < op_length, "word %u of symbol %u used, length %u", word, index, op_length);
    }
    if (rd && index < RS_M_MAX) {
        reads++;
        // A present symbol, or a missing source that the module is rebuilding: it cleared the
        // source first, so it reads back only bytes that it wrote.
        TB_CHECK_MSG(is_present(op_present, index) || index < K, "missing repair %u read", index);
        if (!is_present(op_present, index) && index < K) {
            for (unsigned n = 0; n < 4 && 4 * word + n < op_length; n++) {
                TB_CHECK_MSG(written[index][4 * word + n], "byte %u of missing source %u read before it was written",
                             4 * word + n, index);
            }
        }
        rd_data = tb::load_word(&slot[index][4 * word]);
    }
    if (wr && index < RS_M_MAX) {
        writes++;
        TB_CHECK_MSG(index < K && !is_present(op_present, index), "symbol %u written, present = 0x%llx", index,
                     (unsigned long long)op_present);
        for (unsigned n = 0; n < 4; n++) {
            if (strb >> n & 1) {
                TB_CHECK_MSG(4 * word + n < op_length, "byte %u of symbol %u written, length %u", 4 * word + n,
                             index, op_length);
                slot[index][4 * word + n] = (uint8_t)(wr_data >> (8 * n));
                if (index < RS_K_MAX) {
                    written[index][4 * word + n] = 1;
                }
            }
        }
    }
    clock_->tick();
    top->sym_rd_data = rd_data;
    top->eval();
}

struct Outcome {
    bool     ok;
    uint64_t cycles;   // from the start pulse to done, both included
};

// Runs one decode of the memory.  `restart_present`, if not 0, is pulsed on `start` while the
// module is busy, which it must ignore.
static Outcome run_decode(uint64_t present, unsigned length, uint64_t restart_present = 0)
{
    op_length    = length;
    op_present   = present;
    for (auto &bytes : written) {
        bytes.assign(length, 0);
    }
    reads        = 0;
    writes       = 0;
    top->present = present;
    top->length  = length;
    top->start   = 1;
    step();
    top->start = 0;
    TB_CHECK(top->busy);
    uint64_t cycles = 1;
    while (!top->done) {
        if (restart_present != 0 && cycles == 3) {
            top->present = restart_present;
            top->length  = 1;
            top->start   = 1;
        }
        step();
        top->start = 0;
        cycles++;
        if (cycles > 100000000) {
            TB_CHECK_MSG(false, "rs_decode did not finish");
            return {false, 0};
        }
        TB_CHECK(top->busy || top->done);
    }
    TB_CHECK(top->busy);   // done is the last cycle of busy
    bool ok    = top->ok;
    top->start = 1;   // ignored: the cycle of done is still busy
    step();
    top->start = 0;
    TB_CHECK(!top->busy && !top->done);
    TB_CHECK_EQ(top->ok, ok);   // ok holds after done
    return {ok, cycles};
}

// ---------------------------------------------------------------------------------------------
// Blocks.

// A block in the memory: K random sources of `length` bytes, their R repairs from rs_encode, and
// garbage after each symbol and in the missing slots.  `original` keeps the sources.
static void make_block(tb::Rng &rng, unsigned length, std::vector<uint8_t> original[])
{
    const uint8_t *src[RS_K_MAX];
    uint8_t       *rep[RS_R_MAX];
    for (unsigned i = 0; i < M; i++) {
        rng.fill(slot[i].data(), length + SLACK);
    }
    for (unsigned j = 0; j < K; j++) {
        src[j] = slot[j].data();
    }
    for (unsigned i = 0; i < R; i++) {
        rep[i] = slot[K + i].data();
    }
    rs_encode(&rs, src, rep, length);
    for (unsigned j = 0; j < K; j++) {
        original[j].assign(slot[j].begin(), slot[j].begin() + length);
    }
}

// The cycles the module should take, from the start pulse to done: the C's steps, walked as the C
// takes them (rs_decode, then invert on the same matrix, with its pivots and the rows it skips
// because f is 0), at one cycle per state of the module.  This pins down that the module takes
// exactly the C's steps, which the bytes alone would not show: clearing a row whose f is 0, for
// example, changes nothing in the result.
static uint64_t expected_cycles(uint64_t present, unsigned length)
{
    uint64_t       cycles = 1;   // the start pulse: S_IDLE
    const uint64_t words  = (length + 3) / 4;
    unsigned       use[RS_K_MAX], found = 0, i = 0;
    for (; i < M && found < K; i++) {   // S_CHOOSE, once per pass and once to leave
        cycles++;
        if (is_present(present, i)) {
            use[found++] = i;
        }
    }
    cycles++;
    cycles++;   // S_FOUND
    if (found < K) {
        return cycles;
    }
    cycles++;   // S_FAST
    if (use[K - 1] == K - 1) {
        return cycles;
    }
    uint8_t A[RS_K_MAX][2 * RS_K_MAX];
    for (unsigned t = 0; t < K; t++) {   // S_BUILD, once per entry
        for (unsigned j = 0; j < K; j++) {
            A[t][j]     = use[t] < K ? (use[t] == j ? 1 : 0) : rs.C[use[t] - K][j];
            A[t][K + j] = (t == j) ? 1 : 0;
            cycles++;
        }
    }
    for (unsigned col = 0; col < K; col++) {
        cycles++;   // S_COL
        unsigned pivot = col;
        while (pivot < K && A[pivot][col] == 0) {   // S_PIVOT, once per pass and once to leave
            pivot++;
            cycles++;
        }
        cycles++;
        cycles++;   // S_PIVOT_CHECK
        if (pivot == K) {
            return cycles;
        }
        if (pivot != col) {
            for (unsigned c = 0; c < 2 * K; c++) {   // S_SWAP
                uint8_t t   = A[col][c];
                A[col][c]   = A[pivot][c];
                A[pivot][c] = t;
                cycles++;
            }
        }
        cycles++;   // S_INV
        uint8_t inv = gf_inv(A[col][col]);
        for (unsigned c = 0; c < 2 * K; c++) {   // S_SCALE
            A[col][c] = gf_mul(inv, A[col][c]);
            cycles++;
        }
        for (unsigned row = 0; row < K; row++) {
            cycles += 2;   // S_ROW, S_ROW_CHECK
            uint8_t f = A[row][col];
            if (row != col && f != 0) {
                for (unsigned c = 0; c < 2 * K; c++) {   // S_CLEAR
                    A[row][c] ^= gf_mul(f, A[col][c]);
                    cycles++;
                }
            }
        }
        cycles++;   // S_ROW, leaving
    }
    cycles++;   // S_COL, leaving
    for (unsigned row = 0; row < K; row++) {
        cycles++;   // S_OUT_ROW
        if (is_present(present, row)) {
            continue;
        }
        cycles += words;                // S_MEMSET
        cycles += K * (2 + 3 * words);  // S_TERM, S_MULTIPLES, then three cycles a word, for each t
        cycles++;                       // S_TERM, leaving
    }
    cycles++;   // S_OUT_ROW, leaving
    return cycles;
}

// Decodes the memory with the RTL and a copy with the C, in place, and compares every slot (the
// garbage past length too), the return values, and, if ok, the sources with `original`.  Missing
// slots are first filled with fresh garbage in both.  Returns the RTL's outcome.
static Outcome check_decode(tb::Rng &rng, uint64_t present, unsigned length, const std::vector<uint8_t> original[],
                            uint64_t restart_present = 0)
{
    std::vector<uint8_t> c_slot[RS_M_MAX];
    const uint8_t       *symbol[RS_M_MAX];
    uint8_t             *out[RS_K_MAX];
    for (unsigned i = 0; i < M; i++) {
        if (!is_present(present, i)) {
            rng.fill(slot[i].data(), length + SLACK);
        }
        c_slot[i].assign(slot[i].begin(), slot[i].begin() + length + SLACK);
        symbol[i] = is_present(present, i) ? c_slot[i].data() : nullptr;
    }
    for (unsigned j = 0; j < K; j++) {
        out[j] = c_slot[j].data();
    }
    bool    c_ok    = rs_decode(&rs, symbol, length, out);
    Outcome outcome = run_decode(present, length, restart_present);
    TB_CHECK_MSG(outcome.ok == c_ok, "present 0x%llx, length %u: ok %d, C returned %d", (unsigned long long)present,
                 length, outcome.ok, c_ok);
    uint64_t want_cycles = expected_cycles(present, length);
    TB_CHECK_MSG(outcome.cycles == want_cycles, "present 0x%llx, length %u: %llu cycles, the C's steps take %llu",
                 (unsigned long long)present, length, (unsigned long long)outcome.cycles,
                 (unsigned long long)want_cycles);
    for (unsigned i = 0; i < M; i++) {
        TB_CHECK_BYTES(slot[i].data(), c_slot[i].data(), length + SLACK);
    }
    if (c_ok && original != nullptr) {
        for (unsigned j = 0; j < K; j++) {
            TB_CHECK_BYTES(slot[j].data(), original[j].data(), length);
        }
    }
    if (tb::checks_failed > 0) {
        std::printf("    present 0x%llx, length %u\n", (unsigned long long)present, length);
    }
    return outcome;
}

static uint64_t all_present() { return M == 64 ? ~0ull : (1ull << M) - 1; }

static unsigned count_lost(uint64_t present)
{
    unsigned lost = 0;
    for (unsigned i = 0; i < M; i++) {
        lost += !is_present(present, i);
    }
    return lost;
}

// A pattern that loses `lost` symbols chosen at random.
static uint64_t random_loss(tb::Rng &rng, unsigned lost)
{
    uint64_t present = all_present();
    while (count_lost(present) < lost) {
        present &= ~(1ull << rng.below(M));
    }
    return present;
}

// The lengths the random tests cycle through: odd ones, word edges, and the two channels' payloads.
static const unsigned LENGTHS[] = {1, 2, 3, 5, 40, 207, 208, 975, 976};
enum { N_LENGTHS = sizeof LENGTHS / sizeof LENGTHS[0] };

// ---------------------------------------------------------------------------------------------

// Finds K and M from what the module does.  K is the smallest n for which the sources 0 to n-1
// alone decode (the fast path).  M is found with the sources 0 to K-2 present and one more symbol
// s: the decode succeeds while s is a symbol of the block, and fails at s = M, because the module
// never looks at bit M of `present`.
static void test_parameters()
{
    index_limit = RS_M_MAX;
    op_length   = 4;
    K           = 0;
    for (unsigned n = 1; n <= RS_K_MAX && K == 0; n++) {
        if (run_decode((1ull << n) - 1, 4).ok) {
            K = n;
        }
        TB_CHECK_EQ(writes, 0);
    }
    unsigned s = K;
    while (s < RS_M_MAX && run_decode(((1ull << (K - 1)) - 1) | 1ull << s, 4).ok) {
        s++;
    }
    M = s;
    R = M - K;
    std::printf("    rs_decode built with K = %u, R = %u, M = %u\n", K, R, M);
    TB_CHECK_MSG(K >= 1 && rs_init(&rs, K, M), "K = %u, M = %u is not a code rs_init accepts", K, M);
    index_limit = M;
}

// The blocks that the Python encoded.  They are used when the build's K and R are those of one of
// the codes in the vectors.  Each block is decoded with a few patterns that lose R symbols, and
// with every pattern that loses one.
static void check_vector(unsigned length, const uint8_t *source, const uint8_t *repair)
{
    tb::Rng              rng(1);
    std::vector<uint8_t> original[RS_K_MAX];
    for (unsigned j = 0; j < K; j++) {
        original[j].assign(source + j * length, source + (j + 1) * length);
    }
    std::vector<uint64_t> patterns;
    patterns.push_back(all_present() & ~((1ull << R) - 1));              // the first R sources
    patterns.push_back(all_present() & ~(((1ull << R) - 1) << (K - R)));   // the last R sources
    for (unsigned i = 0; i < M; i++) {
        patterns.push_back(all_present() & ~(1ull << i));
    }
    for (int n = 0; n < 20; n++) {
        patterns.push_back(random_loss(rng, R));
    }
    for (uint64_t present : patterns) {
        for (unsigned j = 0; j < K; j++) {
            std::memcpy(slot[j].data(), source + j * length, length);
            rng.fill(&slot[j][length], SLACK);
        }
        for (unsigned i = 0; i < R; i++) {
            std::memcpy(slot[K + i].data(), repair + i * length, length);
            rng.fill(&slot[K + i][length], SLACK);
        }
        Outcome outcome = check_decode(rng, present, length, original);
        TB_CHECK(outcome.ok);
    }
}

static void test_python_vectors()
{
    if (K == PYV_RS_12_8_K && R == PYV_RS_12_8_R) {
        check_vector(PYV_RS_12_8_LENGTH, &PYV_RS_12_8_SOURCE[0][0], &PYV_RS_12_8_REPAIR[0][0]);
    } else if (K == PYV_RS_22_16_K && R == PYV_RS_22_16_R) {
        check_vector(PYV_RS_22_16_LENGTH, &PYV_RS_22_16_SOURCE[0][0], &PYV_RS_22_16_REPAIR[0][0]);
    } else {
        tb::skip("the Python has no vectors for this build's K and R");
    }
}

static void test_every_single_loss()
{
    tb::Rng              rng(2);
    std::vector<uint8_t> original[RS_K_MAX];
    for (unsigned i = 0; i < M; i++) {
        unsigned length = LENGTHS[i % N_LENGTHS];
        make_block(rng, length, original);
        check_decode(rng, all_present() & ~(1ull << i), length, original);
    }
}

static void test_every_double_loss()
{
    tb::Rng              rng(3);
    std::vector<uint8_t> original[RS_K_MAX];
    unsigned             n = 0;
    for (unsigned a = 0; a < M; a++) {
        for (unsigned b = a + 1; b < M; b++, n++) {
            unsigned length = LENGTHS[n % N_LENGTHS];
            make_block(rng, length, original);
            check_decode(rng, all_present() & ~(1ull << a) & ~(1ull << b), length, original);
        }
    }
}

// 300 random patterns of 1 to R losses.  Each pattern is decoded twice with different data, which
// must take the same number of cycles: the time depends on the pattern and length, not the bytes.
static void test_random_losses()
{
    tb::Rng              rng(4);
    std::vector<uint8_t> original[RS_K_MAX];
    for (int n = 0; n < 300; n++) {
        unsigned lost    = 1 + rng.below(R);
        uint64_t present = random_loss(rng, lost);
        unsigned length  = rng.below(4) == 0 ? LENGTHS[rng.below(N_LENGTHS)] : 1 + rng.below(1024);
        make_block(rng, length, original);
        Outcome first = check_decode(rng, present, length, original);
        make_block(rng, length, original);
        Outcome second = check_decode(rng, present, length, original);
        TB_CHECK_EQ(first.cycles, second.cycles);
        if (tb::checks_failed > 0) {
            return;
        }
    }
}

// With more than R losses, ok is 0 and nothing is written (the C leaves `out` unchanged).
static void test_too_many_losses()
{
    tb::Rng              rng(5);
    std::vector<uint8_t> original[RS_K_MAX];
    for (int n = 0; n < 100; n++) {
        unsigned lost    = R + 1 + rng.below(M - R);
        uint64_t present = random_loss(rng, lost);
        make_block(rng, 208, original);
        Outcome outcome = check_decode(rng, present, 208, original);
        TB_CHECK(!outcome.ok);
        TB_CHECK_EQ(writes, 0);
    }
    make_block(rng, 208, original);
    TB_CHECK(!check_decode(rng, 0, 208, original).ok);
}

// With every source present, with or without the repairs, ok is 1 and nothing is read or written.
static void test_fast_path()
{
    tb::Rng              rng(6);
    std::vector<uint8_t> original[RS_K_MAX];
    const uint64_t       patterns[] = {all_present(), (1ull << K) - 1, all_present() & ~(1ull << (M - 1))};
    for (uint64_t present : patterns) {
        make_block(rng, 976, original);
        Outcome outcome = check_decode(rng, present, 976, original);
        TB_CHECK(outcome.ok);
        TB_CHECK_EQ(reads, 0);
        TB_CHECK_EQ(writes, 0);
    }
}

// R sources lost at lengths 0 (nothing to write), the shortest, word edges, and the longest a
// 16-bit length allows.
static void test_lengths()
{
    tb::Rng              rng(7);
    std::vector<uint8_t> original[RS_K_MAX];
    const unsigned       lengths[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 207, 208, 975, 976, 65535};
    for (unsigned length : lengths) {
        make_block(rng, length, original);
        Outcome outcome = check_decode(rng, all_present() & ~((1ull << R) - 1), length, original);
        TB_CHECK(outcome.ok);
        if (length == 0) {
            TB_CHECK_EQ(reads + writes, 0);
        }
    }
}

// A start pulse while busy is ignored: the decode in progress finishes as if it were not there.
static void test_start_while_busy()
{
    tb::Rng              rng(8);
    std::vector<uint8_t> original[RS_K_MAX];
    make_block(rng, 41, original);
    Outcome outcome = check_decode(rng, all_present() & ~1ull, 41, original, all_present());
    TB_CHECK(outcome.ok);
}

// While the module is idle and `start` is low it does nothing, whatever its other inputs do: no
// symbol is read or written, busy and done stay low, and ok keeps its value.  A reset in the middle
// of a decode returns it to that state with ok cleared, and the decode that follows is right.
static void test_idle_and_reset()
{
    tb::Rng              rng(10);
    std::vector<uint8_t> original[RS_K_MAX];
    const unsigned       length = 41;
    const uint64_t       lost_r = all_present() & ~((1ull << R) - 1);   // the first R sources lost

    // No operation is running, so step() fails the test on any access to the memory.
    auto idle_cycles = [&](unsigned n, bool want_ok) {
        op_length = 0;
        reads     = 0;
        writes    = 0;
        for (unsigned i = 0; i < n; i++) {
            top->present = ((uint64_t)rng.u32() << 32 | rng.u32()) & all_present();
            top->length  = rng.below(65536);
            rd_data      = rng.u32();
            step();
            TB_CHECK(!top->busy && !top->done);
            TB_CHECK(!top->sym_rd_en && !top->sym_wr_en);
            TB_CHECK_EQ(top->ok, want_ok);
        }
        TB_CHECK_EQ(reads + writes, 0);
    };

    make_block(rng, length, original);
    Outcome outcome = check_decode(rng, lost_r, length, original);
    TB_CHECK(outcome.ok);
    idle_cycles(20, true);

    // A reset while idle clears ok.
    clock_->reset();
    top->eval();
    idle_cycles(5, false);

    // Start a decode and reset the module at several points of it: while it chooses symbols, while
    // it inverts the matrix, and while it rebuilds the sources.
    const uint64_t reset_points[] = {1, 2, 5, 40, outcome.cycles / 2, outcome.cycles - 2};
    for (uint64_t cycles_before_reset : reset_points) {
        make_block(rng, length, original);
        op_length    = length;
        op_present   = lost_r;
        top->present = lost_r;
        top->length  = length;
        top->start   = 1;
        step();
        top->start = 0;
        for (uint64_t i = 1; i < cycles_before_reset; i++) {
            step();
        }
        TB_CHECK(top->busy);
        top->rst = 1;   // through step(), so that the memory takes what the module does meanwhile
        step();
        step();
        top->rst = 0;
        top->eval();
        TB_CHECK(!top->busy && !top->done && !top->ok);
        idle_cycles(5, false);

        make_block(rng, length, original);
        outcome = check_decode(rng, lost_r, length, original);
        TB_CHECK(outcome.ok);
    }
}

// Every pattern of 3 to R losses, each decoded and compared with the C.  (Every pattern of one loss
// and of two has its own test above.)  Together these are all the patterns the code can repair, so
// every matrix the module can be asked to invert is inverted here.  A build whose code has more
// than MAX_PATTERNS such patterns gets that many, chosen at random.
static void test_every_loss_pattern()
{
    enum { MAX_PATTERNS = 1000, MAX_M_TO_LIST = 16 };
    tb::Rng               rng(11);
    std::vector<uint8_t>  original[RS_K_MAX];
    std::vector<uint64_t> patterns;
    if (R < 3) {
        tb::skip("R < 3: the tests of one loss and of two cover every pattern");
        return;
    }
    if (M <= MAX_M_TO_LIST) {
        for (uint64_t present = 0; present <= all_present(); present++) {
            if (count_lost(present) >= 3 && count_lost(present) <= R) {
                patterns.push_back(present);
            }
        }
    }
    const bool every = M <= MAX_M_TO_LIST && patterns.size() <= MAX_PATTERNS;
    if (!every) {
        patterns.clear();
        for (unsigned n = 0; n < MAX_PATTERNS; n++) {
            patterns.push_back(random_loss(rng, 3 + rng.below(R - 2)));
        }
    }
    std::printf("    %zu patterns of 3 to %u losses (%s)\n", patterns.size(), R,
                every ? "all of them" : "a sample");
    unsigned at = 0;
    for (uint64_t present : patterns) {
        unsigned length = LENGTHS[at++ % 4];   // 1, 2, 3 or 5 bytes: the work is in the matrix
        make_block(rng, length, original);
        Outcome outcome = check_decode(rng, present, length, original);
        TB_CHECK(outcome.ok);
        if (tb::checks_failed > 0) {
            return;
        }
    }
}

static void test_cycles()
{
    tb::Rng              rng(9);
    std::vector<uint8_t> original[RS_K_MAX];
    char                 what[96];

    make_block(rng, 976, original);
    Outcome outcome = check_decode(rng, all_present() & ~((1ull << R) - 1), 976, original);
    std::snprintf(what, sizeof what, "rebuild a block that lost R = %u sources (976-byte symbols)", R);
    tb::report_cycles(what, outcome.cycles);

    make_block(rng, 976, original);
    outcome = check_decode(rng, all_present() & ~1ull, 976, original);
    tb::report_cycles("lost 1 source (976-byte symbols)", outcome.cycles);

    make_block(rng, 976, original);
    outcome = check_decode(rng, all_present(), 976, original);
    tb::report_cycles("fast path", outcome.cycles);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vrs_decode{tb::context.get()};
    clock_ = new tb::Clock<Vrs_decode>(*top);
    for (unsigned i = 0; i < RS_M_MAX; i++) {
        slot[i].assign(SYMBOL_BYTES, 0);
    }
    top->start = 0;
    clock_->reset();
    top->eval();
    tb::run("test_parameters", test_parameters);
    if (tb::tests_failed == 0) {
        tb::run("test_python_vectors", test_python_vectors);
        tb::run("test_every_single_loss", test_every_single_loss);
        tb::run("test_every_double_loss", test_every_double_loss);
        tb::run("test_random_losses", test_random_losses);
        tb::run("test_too_many_losses", test_too_many_losses);
        tb::run("test_fast_path", test_fast_path);
        tb::run("test_lengths", test_lengths);
        tb::run("test_start_while_busy", test_start_while_busy);
        tb::run("test_idle_and_reset", test_idle_and_reset);
        tb::run("test_every_loss_pattern", test_every_loss_pattern);
        tb::run("test_cycles", test_cycles);
    }
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
