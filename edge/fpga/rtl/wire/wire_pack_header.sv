// wire_pack_header.sv: lays out a packet's header.
//
// Purpose:   Every packet starts with a 32-byte header in the clear: the version, the sender's run
//            id and the packet counter, with reserved bytes that are always zero. This module
//            forms that header from the run id and the counter. The header is also the
//            associated data of the packet's seal, so the receiver detects any change to it.
// Use:       Give `run_id` and `counter`; `out` is the header in the same cycle.
// Copies:    edge/src/wire.c: wire_pack_header; core/primitives/include/bytes.h: store_u64_be.
// Spec:      PROTOCOL-edge.md 1.
// Tested by: tb_wire_pack_header.cpp: the test_wire cases; random inputs compared with the C
//            function on the same inputs.
// Timing:    Combinational: only wires, with no logic that depends on the inputs' values.
// Differs:   Combinational, so it has no clock or reset: `out` follows the inputs in the same
//            cycle. `out` is a signal of HEADER_BYTES bytes, not a buffer in a memory.
//
// Written: Phase 2 of docs/FPGA-PLAN-edge.md.

module wire_pack_header (
    input  logic [8*cds_edge_pkg::RUN_ID_BYTES-1:0] run_id,   // the sender's run id
    input  logic [                            63:0] counter,  // the packet counter
    output logic [8*cds_edge_pkg::HEADER_BYTES-1:0] out       // the header; byte i in out[8*i+:8]
);

    // How the module works. Each field of the header is a range of bytes of `out` (convention 3),
    // at the offset the C takes from constants.h. The lines below are the C's lines in the C's
    // order.
    always_comb begin
        // C: out[OFFSET_VERSION] = WIRE_VERSION;
        out[8*cds_edge_pkg::OFFSET_VERSION+:8] = 8'(cds_edge_pkg::WIRE_VERSION);
        // C: memset(out + OFFSET_RESERVED, 0, RESERVED_BYTES);
        out[8*cds_edge_pkg::OFFSET_RESERVED+:8*cds_edge_pkg::RESERVED_BYTES] = '0;
        // C: memcpy(out + OFFSET_RUN_ID, run_id, RUN_ID_BYTES);
        out[8*cds_edge_pkg::OFFSET_RUN_ID+:8*cds_edge_pkg::RUN_ID_BYTES] = run_id;
        // The counter's highest byte comes first (big-endian).
        // C: store_u64_be(out + OFFSET_COUNTER, counter);
        for (int unsigned i = 0; i < cds_edge_pkg::COUNTER_BYTES; i++) begin
            out[8*(cds_edge_pkg::OFFSET_COUNTER+i)+:8] = counter[8*(cds_edge_pkg::COUNTER_BYTES-1-i)+:8];
        end
        // C: memset(out + OFFSET_RESERVED2, 0, RESERVED2_BYTES);
        out[8*cds_edge_pkg::OFFSET_RESERVED2+:8*cds_edge_pkg::RESERVED2_BYTES] = '0;
    end

endmodule
