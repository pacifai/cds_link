// tb_symbol_parse.cpp -- rtl/wire/symbol_parse.sv against symbol_parse in edge/src/wire.c.
//
// The module is combinational: the testbench sets `symbol`, the symbol's first three bytes,
// evaluates, and reads the outputs.  The Makefile gives PAYLOAD_BYTES, the symbol size the module
// was built with; the C function gets the same number as its payload_bytes.

#include <cstring>

#include "Vsymbol_parse.h"
#include "tb_common.h"

extern "C" {
#include "constants.h"
#include "wire.h"
}

#ifndef PAYLOAD_BYTES
#error "the Makefile defines PAYLOAD_BYTES, the module's parameter"
#endif

static Vsymbol_parse *top;

// Gives the module the first bytes of one symbol and compares its outputs with the C's: the return
// value, and the type and the length when the C accepts the symbol.  Returns the module's `ok`.
static bool parse(const uint8_t *symbol)
{
    uint8_t        want_type   = 0;
    const uint8_t *want_body   = nullptr;
    size_t         want_length = 0;
    bool           want_ok     = symbol_parse(symbol, PAYLOAD_BYTES, &want_type, &want_body, &want_length);

    tb::set_bytes(top->symbol, symbol, SYMBOL_HEADER_BYTES);
    top->eval();
    bool ok = top->ok;
    TB_CHECK_EQ(ok, want_ok);
    if (ok && want_ok) {
        TB_CHECK_EQ(top->symbol_type, want_type);
        TB_CHECK_EQ(top->length, want_length);
        // The module has no body output: its caller reads the data from byte SYMBOL_HEADER_BYTES.
        TB_CHECK(want_body == symbol + SYMBOL_HEADER_BYTES);
    }
    // Accepted or rejected, the two outputs hold the symbol's bytes (the C leaves its outputs
    // untouched on a rejection): they depend on nothing else.
    TB_CHECK_EQ(top->length, (unsigned)symbol[0] << 8 | symbol[1]);
    TB_CHECK_EQ(top->symbol_type, symbol[2]);
    return ok;
}

// ---------------------------------------------------------------------------------------------

// The cases of test_wire.c's test_symbol: a symbol the C made parses, for each type; a length of
// 0xFFFF does not.
static void test_symbol()
{
    static uint8_t symbol[PAYLOAD_BYTES], body[PAYLOAD_BYTES];
    for (unsigned i = 0; i < sizeof body; i++) {
        body[i] = (uint8_t)(9 + i);
    }
    const uint8_t types[] = {T_APP, T_KEY, T_DUMMY};
    for (uint8_t type : types) {
        size_t n = type == T_DUMMY ? 0 : 200;
        symbol_make(symbol, PAYLOAD_BYTES, type, body, n);
        TB_CHECK(parse(symbol));
        TB_CHECK_EQ(top->symbol_type, type);
        TB_CHECK_EQ(top->length, n);
    }
    symbol[0] = 0xFF;
    symbol[1] = 0xFF;
    TB_CHECK(!parse(symbol));
}

// The cases of test_wire.c's test_symbol_capacity: a full symbol parses, one byte more does not.
static void test_symbol_capacity()
{
    static uint8_t symbol[PAYLOAD_BYTES], body[PAYLOAD_BYTES];
    const unsigned capacity = PAYLOAD_BYTES - SYMBOL_HEADER_BYTES;
    symbol_make(symbol, PAYLOAD_BYTES, T_APP, body, capacity);
    TB_CHECK(parse(symbol));
    TB_CHECK_EQ(top->length, capacity);
    symbol[0] = (uint8_t)((capacity + 1) >> 8);
    symbol[1] = (uint8_t)(capacity + 1);
    TB_CHECK(!parse(symbol));
}

// Every value of the three bytes: every length with every type.
static void test_every_header()
{
    uint8_t  symbol[SYMBOL_HEADER_BYTES];
    unsigned accepted = 0;
    for (unsigned value = 0; value < 1u << 24; value++) {
        symbol[0] = (uint8_t)value;
        symbol[1] = (uint8_t)(value >> 8);
        symbol[2] = (uint8_t)(value >> 16);
        accepted += parse(symbol);
    }
    TB_CHECK_EQ(accepted, 256u * (PAYLOAD_BYTES - SYMBOL_HEADER_BYTES + 1));
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top = new Vsymbol_parse{tb::context.get()};
    std::printf("    symbol_parse built with PAYLOAD_BYTES = %d\n", PAYLOAD_BYTES);

    tb::run("test_symbol", test_symbol);
    tb::run("test_symbol_capacity", test_symbol_capacity);
    tb::run("test_every_header", test_every_header);

    top->final();
    delete top;
    return tb::finish();
}
