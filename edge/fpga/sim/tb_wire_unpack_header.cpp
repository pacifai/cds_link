// tb_wire_unpack_header.cpp -- rtl/wire/wire_unpack_header.sv against wire_unpack_header in
// edge/src/wire.c.
//
// The module is combinational: the testbench sets the inputs, evaluates, and reads the outputs.
// The Makefile gives PACKET_BYTES, the packet size the module was built with; the C function gets
// the same number as its packet_bytes.

#include <cstring>

#include "Vwire_unpack_header.h"
#include "tb_common.h"

extern "C" {
#include "constants.h"
#include "wire.h"
}

#ifndef PACKET_BYTES
#error "the Makefile defines PACKET_BYTES, the module's parameter"
#endif

static Vwire_unpack_header *top;

// Gives the module one header and size, and compares its result with the C's, and its fields too
// when the result is WIRE_OK.  Returns the result.
static unsigned unpack(const uint8_t packet[HEADER_BYTES], unsigned size)
{
    wire_header_t want;
    unsigned      want_result = wire_unpack_header(packet, size, PACKET_BYTES, &want);

    tb::set_bytes(top->packet, packet, HEADER_BYTES);
    top->size = size;
    top->eval();
    unsigned result = top->result;
    TB_CHECK_EQ(result, want_result);
    uint8_t run_id[RUN_ID_BYTES];
    tb::get_bytes(run_id, top->header_run_id, RUN_ID_BYTES);
    if (result == WIRE_OK && want_result == WIRE_OK) {
        TB_CHECK_BYTES(run_id, want.run_id, RUN_ID_BYTES);
        TB_CHECK_EQ(top->header_counter, want.counter);
    }
    // Accepted or rejected, the two outputs hold the packet's bytes (the C leaves its header
    // untouched on a rejection): they depend on nothing else.
    uint64_t counter = 0;
    for (unsigned i = 0; i < 8; i++) {
        counter = counter << 8 | packet[OFFSET_COUNTER + i];
    }
    TB_CHECK_BYTES(run_id, packet + OFFSET_RUN_ID, RUN_ID_BYTES);
    TB_CHECK_EQ(top->header_counter, counter);
    return result;
}

// ---------------------------------------------------------------------------------------------

// The case of test_wire.c's test_header_round_trip: a packed header unpacks to the same fields.
static void test_header_round_trip()
{
    uint8_t run_id[RUN_ID_BYTES], header[HEADER_BYTES];
    for (unsigned i = 0; i < RUN_ID_BYTES; i++) {
        run_id[i] = (uint8_t)(1 + i);
    }
    wire_pack_header(header, run_id, 0x0102030405060708ull);
    TB_CHECK_EQ(unpack(header, PACKET_BYTES), WIRE_OK);
    uint8_t got[RUN_ID_BYTES];
    tb::get_bytes(got, top->header_run_id, RUN_ID_BYTES);
    TB_CHECK_BYTES(got, run_id, RUN_ID_BYTES);
    TB_CHECK_EQ(top->header_counter, 0x0102030405060708ull);
}

// The cases of test_wire.c's test_header_rejections: a wrong size, a wrong version and a non-zero
// reserved byte (in either range) are each rejected.
static void test_header_rejections()
{
    uint8_t header[HEADER_BYTES], run_id[RUN_ID_BYTES] = {0};
    wire_pack_header(header, run_id, 0);

    TB_CHECK_EQ(unpack(header, PACKET_BYTES - 1), WIRE_WRONG_SIZE);
    TB_CHECK_EQ(unpack(header, PACKET_BYTES + 1), WIRE_WRONG_SIZE);
    TB_CHECK_EQ(unpack(header, PACKET_BYTES), WIRE_OK);

    header[OFFSET_VERSION] = WIRE_VERSION + 1;
    TB_CHECK_EQ(unpack(header, PACKET_BYTES), WIRE_BAD_VERSION);
    header[OFFSET_VERSION] = 8;   // the previous version
    TB_CHECK_EQ(unpack(header, PACKET_BYTES), WIRE_BAD_VERSION);
    header[OFFSET_VERSION] = WIRE_VERSION;

    for (unsigned i = 1; i < HEADER_BYTES; i++) {
        if (i >= OFFSET_RUN_ID && i < OFFSET_COUNTER + 8) {
            continue;   // not reserved
        }
        header[i] = 1;
        TB_CHECK_EQ(unpack(header, PACKET_BYTES), WIRE_BAD_RESERVED);
        header[i] = 0;
    }
}

// Every size a 16-bit count can hold: only PACKET_BYTES is accepted.
static void test_every_size()
{
    uint8_t header[HEADER_BYTES], run_id[RUN_ID_BYTES] = {0};
    wire_pack_header(header, run_id, 7);
    for (unsigned size = 0; size <= 0xFFFF; size++) {
        TB_CHECK_EQ(unpack(header, size), size == PACKET_BYTES ? WIRE_OK : WIRE_WRONG_SIZE);
    }
}

// A packet with more than one fault gets the result of the first check that fails, in the C's order.
static void test_order_of_checks()
{
    uint8_t header[HEADER_BYTES], run_id[RUN_ID_BYTES] = {0};
    wire_pack_header(header, run_id, 0);
    header[OFFSET_VERSION]  = 0;
    header[OFFSET_RESERVED] = 1;
    TB_CHECK_EQ(unpack(header, PACKET_BYTES - 1), WIRE_WRONG_SIZE);
    TB_CHECK_EQ(unpack(header, PACKET_BYTES), WIRE_BAD_VERSION);
    header[OFFSET_VERSION] = WIRE_VERSION;
    TB_CHECK_EQ(unpack(header, PACKET_BYTES), WIRE_BAD_RESERVED);
}

// Each single bit of a good header flipped: a bit of the version or of a reserved byte is refused,
// a bit of the run id or the counter changes that field.
static void test_every_bit()
{
    tb::Rng rng(11);
    uint8_t header[HEADER_BYTES], run_id[RUN_ID_BYTES];
    rng.fill(run_id, sizeof run_id);
    wire_pack_header(header, run_id, rng.u64());
    for (unsigned bit = 0; bit < 8 * HEADER_BYTES; bit++) {
        header[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        unsigned result   = unpack(header, PACKET_BYTES);
        bool     is_field = bit / 8 >= OFFSET_RUN_ID && bit / 8 < OFFSET_COUNTER + COUNTER_BYTES;
        TB_CHECK_EQ(result == WIRE_OK, is_field);
        header[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    }
}

// Random headers: good ones, damaged ones and wholly random bytes, at the right size and others.
static void test_random()
{
    tb::Rng  rng;
    uint8_t  header[HEADER_BYTES], run_id[RUN_ID_BYTES];
    unsigned accepted = 0;
    for (unsigned n = 0; n < 50000; n++) {
        rng.fill(run_id, sizeof run_id);
        wire_pack_header(header, run_id, rng.u64());
        switch (rng.below(4)) {
        case 0:   // a good header
            break;
        case 1:   // one byte changed
            header[rng.below(HEADER_BYTES)] = rng.byte();
            break;
        case 2:   // a few bits changed
            for (unsigned k = rng.below(4); k > 0; k--) {
                header[rng.below(HEADER_BYTES)] ^= (uint8_t)(1u << rng.below(8));
            }
            break;
        default:   // random bytes
            rng.fill(header, sizeof header);
            break;
        }
        unsigned size = rng.below(8) == 0 ? rng.below(0x10000) : PACKET_BYTES;
        accepted += unpack(header, size) == WIRE_OK;
    }
    TB_CHECK(accepted > 10000 && accepted < 40000);   // both outcomes were exercised
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top = new Vwire_unpack_header{tb::context.get()};
    std::printf("    wire_unpack_header built with PACKET_BYTES = %d\n", PACKET_BYTES);

    tb::run("test_header_round_trip", test_header_round_trip);
    tb::run("test_header_rejections", test_header_rejections);
    tb::run("test_every_size", test_every_size);
    tb::run("test_order_of_checks", test_order_of_checks);
    tb::run("test_every_bit", test_every_bit);
    tb::run("test_random", test_random);

    top->final();
    delete top;
    return tb::finish();
}
