// tb_common.h -- what the Verilator testbenches share: a clock and reset, a seeded random
// generator, moving bytes to and from the RTL's signals, checks, and the test runner.
//
// The output has the form of the C test programs (core/primitives/tests/test_main.h): a failed
// check prints its file and line, each test ends with "[PASS] name", "[FAIL] name" or, for a test
// that does not apply to the build, "[SKIP] name", and the program ends with "N/M tests passed"
// and exits non-zero if any test failed or none ran, so that tools/test_summary.py counts the tests.
//
// Random inputs come from one seed per run: TEST_SEED from the environment (decimal, or hex with 0x),
// or else a fresh one.  The seed is printed after each failed test and after the summary line;
// running the testbench again with that TEST_SEED repeats every input.
//
// Usage:
//     #include "Vgf256_mul.h"
//     #include "tb_common.h"
//     static void test_x() { TB_CHECK(...); }
//     int main(int argc, char **argv) {
//         tb::init(argc, argv);
//         tb::run("test_x", test_x);
//         return tb::finish();
//     }
//
// Byte order (edge/fpga/README.md, convention 3): byte i of a C array is bits 8*i+7..8*i of the
// signal, so the C array's first byte is the signal's lowest byte.

#ifndef TB_COMMON_H
#define TB_COMMON_H

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <random>

#include "verilated.h"

namespace tb {

// Each testbench is one program built from one source file, so these counters are defined in this
// header.
static int                               checks_failed;   // failed checks in the current test
static bool                              test_skipped;    // the current test called skip()
static int                               tests_run;       // tests that passed or failed
static int                               tests_failed;
static int                               tests_skipped;
static std::unique_ptr<VerilatedContext> context;

// The seed of this run's random inputs: TEST_SEED if set, else drawn from the system's random source.
// Fixed at the first call, so a generator constructed before main() sees the same seed.
inline uint64_t run_seed()
{
    static const uint64_t seed = [] {
        const char *text = std::getenv("TEST_SEED");
        if (text != nullptr && *text != 0) {
            return (uint64_t)std::strtoull(text, nullptr, 0);
        }
        std::random_device source;
        return ((uint64_t)source() << 32) ^ (uint64_t)source();
    }();
    return seed;
}

// Creates the Verilator context, gives it the command line and turns assertions on.  Call it first
// in main().
inline void init(int argc, char **argv)
{
    context = std::make_unique<VerilatedContext>();
    context->commandArgs(argc, argv);
    context->assertOn(true);
}

// A test calls this, giving the reason, and returns at once when it does not apply to the build.
// It then counts as neither passed nor failed.
inline void skip(const char *reason)
{
    std::printf("    not run: %s\n", reason);
    test_skipped = true;
}

// Runs one test and prints [PASS], [FAIL] or [SKIP] with its name.  A failed check outweighs a skip.
inline void run(const char *name, void (*fn)())
{
    checks_failed = 0;
    test_skipped  = false;
    fn();
    const bool skipped = test_skipped && checks_failed == 0;
    std::printf("[%s] %s\n", checks_failed != 0 ? "FAIL" : skipped ? "SKIP" : "PASS", name);
    if (checks_failed != 0) {
        std::printf("    seed: TEST_SEED=%llu repeats this test's inputs\n", (unsigned long long)run_seed());
    }
    std::fflush(stdout);
    if (skipped) {
        tests_skipped++;
        return;
    }
    tests_run++;
    if (checks_failed != 0) {
        tests_failed++;
    }
}

// Prints the summary line; returns main()'s exit status.  A program that ran no test fails.
inline int finish()
{
    std::printf("\n%d/%d tests passed", tests_run - tests_failed, tests_run);
    if (tests_skipped != 0) {
        std::printf(", %d skipped", tests_skipped);
    }
    std::printf("\nseed: TEST_SEED=%llu\n", (unsigned long long)run_seed());
    return tests_failed == 0 && tests_run != 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

// Prints a measured cycle count, as "cycles: <what> = <n>".
inline void report_cycles(const char *what, uint64_t cycles)
{
    std::printf("cycles: %s = %llu\n", what, (unsigned long long)cycles);
}

// ---------------------------------------------------------------------------------------------
// Checks.  A failed check records the failure and the test carries on, so that one run reports
// every problem.

inline void fail_at(const char *file, int line)
{
    std::printf("    %s:%d: ", file, line);
    checks_failed++;
}

// Prints `length` bytes as hex, 16 to a line, marking with '*' each byte that differs from `other`.
inline void hex_dump(const char *label, const uint8_t *bytes, const uint8_t *other, size_t length)
{
    std::printf("      %s:\n", label);
    for (size_t i = 0; i < length; i += 16) {
        std::printf("        %04zx ", i);
        for (size_t j = i; j < i + 16 && j < length; j++) {
            std::printf(" %02x%c", bytes[j], bytes[j] != other[j] ? '*' : ' ');
        }
        std::printf("\n");
    }
}

// Compares two byte arrays; on a mismatch prints the first differing byte and both arrays.
inline void check_bytes(const char *file, int line, const char *what, const uint8_t *got, const uint8_t *want,
                        size_t length)
{
    size_t i = 0;
    while (i < length && got[i] == want[i]) {
        i++;
    }
    if (i == length) {
        return;
    }
    fail_at(file, line);
    std::printf("CHECK_BYTES failed: %s differs at byte %zu (got 0x%02x, want 0x%02x)\n", what, i, got[i], want[i]);
    hex_dump("got", got, want, length);
    hex_dump("want", want, got, length);
    std::fflush(stdout);
}

}  // namespace tb

// Records a failure if `cond` is false.
#define TB_CHECK(cond)                                                                                  \
    do {                                                                                                \
        if (!(cond)) {                                                                                  \
            tb::fail_at(__FILE__, __LINE__);                                                            \
            std::printf("CHECK failed: %s\n", #cond);                                                   \
            std::fflush(stdout);                                                                        \
        }                                                                                               \
    } while (0)

// Like TB_CHECK, with a printf-style message.  Use it when the text of the condition would not
// explain the failure.
#define TB_CHECK_MSG(cond, ...)                                                                         \
    do {                                                                                                \
        if (!(cond)) {                                                                                  \
            tb::fail_at(__FILE__, __LINE__);                                                            \
            std::printf("CHECK failed: ");                                                              \
            std::printf(__VA_ARGS__);                                                                   \
            std::printf("\n");                                                                          \
            std::fflush(stdout);                                                                        \
        }                                                                                               \
    } while (0)

// Records a failure unless a == b, both compared as unsigned 64-bit numbers; prints both in hex.
#define TB_CHECK_EQ(a, b)                                                                               \
    do {                                                                                                \
        unsigned long long a_ = (unsigned long long)(a), b_ = (unsigned long long)(b);                  \
        if (a_ != b_) {                                                                                 \
            tb::fail_at(__FILE__, __LINE__);                                                            \
            std::printf("CHECK_EQ failed: %s == %s (got 0x%llx, want 0x%llx)\n", #a, #b, a_, b_);       \
            std::fflush(stdout);                                                                        \
        }                                                                                               \
    } while (0)

// Records a failure unless `length` bytes at got and want are equal; prints both as hex.
#define TB_CHECK_BYTES(got, want, length) \
    tb::check_bytes(__FILE__, __LINE__, #got " vs " #want, (const uint8_t *)(got), (const uint8_t *)(want), (length))

namespace tb {

// ---------------------------------------------------------------------------------------------
// The clock and reset of a module with inputs `clk` and `rst` (convention 1).

template <class Top>
struct Clock {
    Top     &top;
    uint64_t cycles = 0;   // rising edges since construction

    explicit Clock(Top &t) : top(t)
    {
        top.clk = 0;
        top.rst = 0;
        top.eval();
    }

    // One cycle: a rising edge, which takes the inputs as set now, then the falling edge.
    // Outputs read after tick() are those of the new cycle.
    void tick()
    {
        top.clk = 1;
        top.eval();
        context->timeInc(1);
        top.clk = 0;
        top.eval();
        context->timeInc(1);
        cycles++;
    }

    void ticks(uint64_t n)
    {
        for (uint64_t i = 0; i < n; i++) {
            tick();
        }
    }

    // Holds rst high for `n` cycles, then lowers it.
    void reset(uint64_t n = 2)
    {
        top.rst = 1;
        ticks(n);
        top.rst = 0;
        top.eval();
    }

    // Ticks until `done` is true after a tick, at most `limit` cycles; returns the cycles taken, or 0
    // on time-out (which also records a failure).  It ticks at least once, even if `done` is already
    // true.
    template <class Done>
    uint64_t until(Done done, uint64_t limit, const char *file, int line)
    {
        for (uint64_t n = 1; n <= limit; n++) {
            tick();
            if (done()) {
                return n;
            }
        }
        fail_at(file, line);
        std::printf("timed out after %llu cycles\n", (unsigned long long)limit);
        std::fflush(stdout);
        return 0;
    }
};

// ---------------------------------------------------------------------------------------------
// A random generator (xorshift64*).  `stream` tells a testbench's generators apart; each is seeded
// from it and the run's seed (run_seed), so that the same TEST_SEED gives every generator the same
// sequence again.

struct Rng {
    uint64_t state;

    explicit Rng(uint64_t stream = 0x9E3779B97F4A7C15ull) : state(mix(stream ^ run_seed())) {}

    // splitmix64's finalizer: nearby inputs give unrelated states, and the result is never 0.
    static uint64_t mix(uint64_t x)
    {
        x += 0x9E3779B97F4A7C15ull;
        x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
        x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
        x ^= x >> 31;
        return x != 0 ? x : 1;
    }

    uint64_t u64()
    {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        return state * 0x2545F4914F6CDD1Dull;
    }
    uint32_t u32() { return (uint32_t)(u64() >> 32); }
    uint8_t  byte() { return (uint8_t)(u64() >> 56); }
    // A number from 0 to n - 1 (n > 0).
    uint32_t below(uint32_t n) { return (uint32_t)(u64() % n); }
    void     fill(uint8_t *bytes, size_t length)
    {
        for (size_t i = 0; i < length; i++) {
            bytes[i] = byte();
        }
    }
};

// ---------------------------------------------------------------------------------------------
// Bytes to and from signals, byte i at bits 8*i+7..8*i.  Verilator holds a signal of up to 64 bits
// as an integer (CData, SData, IData, QData) and a wider one as VlWide, an array of 32-bit words
// with the lowest word first.

// Copies bytes[0..length-1] into a signal of up to 64 bits.
template <class T>
inline void set_bytes(T &signal, const uint8_t *bytes, size_t length)
{
    uint64_t value = 0;
    for (size_t i = 0; i < length; i++) {
        value |= (uint64_t)bytes[i] << (8 * i);
    }
    signal = (T)value;
}

// Copies bytes[0..length-1] into a wide signal, and clears the signal's bits above 8 * length.
template <std::size_t W>
inline void set_bytes(VlWide<W> &signal, const uint8_t *bytes, size_t length)
{
    for (size_t w = 0; w < W; w++) {
        signal[w] = 0;
    }
    for (size_t i = 0; i < length; i++) {
        signal[i / 4] |= (uint32_t)bytes[i] << (8 * (i % 4));
    }
}

// Copies a signal of up to 64 bits into bytes[0..length-1].
template <class T>
inline void get_bytes(uint8_t *bytes, const T &signal, size_t length)
{
    uint64_t value = (uint64_t)signal;
    for (size_t i = 0; i < length; i++) {
        bytes[i] = (uint8_t)(value >> (8 * i));
    }
}

// Copies a wide signal into bytes[0..length-1].
template <std::size_t W>
inline void get_bytes(uint8_t *bytes, const VlWide<W> &signal, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        bytes[i] = (uint8_t)(signal[i / 4] >> (8 * (i % 4)));
    }
}

// A 32-bit memory word and the four bytes it holds: bytes[0] is the word's lowest byte.  Byte n of a
// buffer is therefore byte n % 4 of memory word n / 4.
inline uint32_t load_word(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}

inline void store_word(uint8_t *bytes, uint32_t word)
{
    for (int i = 0; i < 4; i++) {
        bytes[i] = (uint8_t)(word >> (8 * i));
    }
}

}  // namespace tb

// Ticks until `cond` is true after a tick, for at most `limit` cycles: at least once, even if `cond`
// is already true.  The value is the number of cycles taken; on a time-out it is 0 and a failure is
// recorded.
#define TB_UNTIL(clock, cond, limit) (clock).until([&] { return (bool)(cond); }, (limit), __FILE__, __LINE__)

#endif  // TB_COMMON_H
