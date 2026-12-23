// symbol_parse.sv: reads the fields of a symbol.
//
// Purpose:   A symbol is the plaintext of one packet: a 2-byte length, a 1-byte type, that many
//            bytes of data, then zeros up to the channel's symbol size. This module reads the
//            length and the type, and refuses a length that the symbol could not hold.
// Use:       Give `symbol`, the symbol's first SYMBOL_HEADER_BYTES bytes. `ok`, `symbol_type`
//            and `length` follow in the same cycle. Use the type and the length only when `ok`
//            is 1. The data is the `length` bytes of the symbol from byte SYMBOL_HEADER_BYTES.
// Copies:    edge/src/wire.c: symbol_parse; core/primitives/include/bytes.h: load_u16_be.
// Spec:      PROTOCOL-edge.md 1.
// Tested by: tb_symbol_parse.cpp: the test_wire cases; every length and type compared with the C
//            function on the same inputs.
// Timing:    Combinational: one comparison of the length.
// Differs:   Combinational, so it has no clock or reset: the outputs follow `symbol` in the same
//            cycle.
//            `symbol` is a signal of the symbol's first three bytes, not a buffer in a memory.
//            The C returns a pointer to the data, `body`. Here the caller reads the data from
//            the symbol's memory, where it starts at byte SYMBOL_HEADER_BYTES.
//            payload_bytes is the parameter PAYLOAD_BYTES, fixed when the design is built.
//            The C leaves its outputs untouched when it returns false. Here symbol_type and
//            length always hold the bytes of `symbol`.
//            `type` is `symbol_type`, because `type` is a keyword.
//
// Written: Phase 2 of docs/FPGA-PLAN-edge.md.

module symbol_parse #(
    // The channel's symbol size (the C's payload_bytes): by default that of the channel this end
    // receives.
    parameter int unsigned PAYLOAD_BYTES = cds_edge_pkg::RX_PAYLOAD_BYTES
) (
    input  logic [8*cds_edge_pkg::SYMBOL_HEADER_BYTES-1:0] symbol,       // the symbol's first bytes
    output logic                                           ok,           // the C's return value
    output logic [                                    7:0] symbol_type,  // T_APP, T_KEY or T_DUMMY
    output logic [                                   15:0] length        // bytes of data
);

    // The symbol has room for its own header, and its size fits the 16-bit length.
    if (PAYLOAD_BYTES < cds_edge_pkg::SYMBOL_HEADER_BYTES || PAYLOAD_BYTES > 65535) begin : g_size_check
        $error("symbol_parse: PAYLOAD_BYTES must be SYMBOL_HEADER_BYTES to 65535");
    end

    // How the module works. The length is the symbol's first two bytes, highest byte first, and
    // the type is the byte after them. The length is accepted if that many bytes fit between the
    // symbol's header and its end.

    // C: size_t n = load_u16_be(symbol);
    logic [15:0] n;
    always_comb begin
        for (int unsigned i = 0; i < cds_edge_pkg::SYMBOL_LENGTH_BYTES; i++) begin
            n[8*(cds_edge_pkg::SYMBOL_LENGTH_BYTES-1-i)+:8] = symbol[8*i+:8];
        end
    end

    // C: if (n > payload_bytes - SYMBOL_HEADER_BYTES) return false;
    assign ok = 32'(n) <= PAYLOAD_BYTES - cds_edge_pkg::SYMBOL_HEADER_BYTES;
    // C: *type = symbol[SYMBOL_LENGTH_BYTES];
    assign symbol_type = symbol[8*cds_edge_pkg::SYMBOL_LENGTH_BYTES+:8];
    // C: *length = n;
    assign length = n;

endmodule
