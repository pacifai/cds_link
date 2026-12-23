// tb_wire_pack_header.cpp -- rtl/wire/wire_pack_header.sv against wire_pack_header in
// edge/src/wire.c.
//
// The module is combinational: the testbench sets the inputs, evaluates, and reads `out`.

#include <cstring>

#include "Vwire_pack_header.h"
#include "tb_common.h"

extern "C" {
#include "constants.h"
#include "wire.h"
}

static Vwire_pack_header *top;

// Gives the module one run id and counter, and compares its header with the C's.  Returns the
// module's header in `header`.
static void pack(const uint8_t run_id[RUN_ID_BYTES], uint64_t counter, uint8_t header[HEADER_BYTES])
{
    uint8_t want[HEADER_BYTES];
    wire_pack_header(want, run_id, counter);

    tb::set_bytes(top->run_id, run_id, RUN_ID_BYTES);
    top->counter = counter;
    top->eval();
    tb::get_bytes(header, top->out, HEADER_BYTES);
    TB_CHECK_BYTES(header, want, HEADER_BYTES);
}

// ---------------------------------------------------------------------------------------------

// The case of test_wire.c's test_header_round_trip: each field is at its offset.
static void test_header_layout()
{
    uint8_t run_id[RUN_ID_BYTES], header[HEADER_BYTES];
    for (unsigned i = 0; i < RUN_ID_BYTES; i++) {
        run_id[i] = (uint8_t)(1 + i);
    }
    pack(run_id, 0x0102030405060708ull, header);
    TB_CHECK_EQ(header[0], WIRE_VERSION);
    TB_CHECK_EQ(header[1] | header[2] | header[3], 0);                 // reserved
    TB_CHECK_BYTES(header + OFFSET_RUN_ID, run_id, RUN_ID_BYTES);
    TB_CHECK_EQ(header[OFFSET_COUNTER], 0x01);                         // big-endian
    TB_CHECK_EQ(header[OFFSET_COUNTER + 7], 0x08);
    TB_CHECK_EQ(header[28] | header[29] | header[30] | header[31], 0);   // reserved
}

// The smallest and largest counters, and each counter with one bit set.
static void test_counters()
{
    uint8_t run_id[RUN_ID_BYTES] = {0}, header[HEADER_BYTES];
    pack(run_id, 0, header);
    pack(run_id, UINT64_MAX, header);
    for (unsigned bit = 0; bit < 64; bit++) {
        pack(run_id, 1ull << bit, header);
        TB_CHECK_EQ(header[OFFSET_COUNTER + 7 - bit / 8], 1u << (bit % 8));
    }
}

// Random run ids and counters.
static void test_random()
{
    tb::Rng rng;
    uint8_t run_id[RUN_ID_BYTES], header[HEADER_BYTES];
    for (unsigned n = 0; n < 20000; n++) {
        rng.fill(run_id, sizeof run_id);
        pack(run_id, rng.u64(), header);
    }
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top = new Vwire_pack_header{tb::context.get()};

    tb::run("test_header_layout", test_header_layout);
    tb::run("test_counters", test_counters);
    tb::run("test_random", test_random);

    top->final();
    delete top;
    return tb::finish();
}
