// wire_unpack_header.sv: checks a received packet's size and header, and reads the header's fields.
//
// Purpose:   The receiver's first checks on a packet, made before any key is used: that the
//            packet has exactly the channel's size, that its first byte is the version, and that
//            its reserved bytes are zero. A packet that fails is dropped without any key work.
//            The module also reads the run id and the counter from the header.
// Use:       Give `packet`, the first HEADER_BYTES bytes received, and `size`, the number of
//            bytes received. `result` is WIRE_OK or the reason for the rejection, in the same
//            cycle. Use `header_run_id` and `header_counter` only when `result` is WIRE_OK.
// Copies:    edge/src/wire.c: wire_unpack_header; core/primitives/include/bytes.h: load_u64_be.
// Spec:      PROTOCOL-edge.md 1.
// Tested by: tb_wire_unpack_header.cpp: the test_wire cases; random and damaged headers compared
//            with the C function on the same inputs.
// Timing:    Combinational. The header is public, so nothing here needs to hide its values.
// Differs:   Combinational, so it has no clock or reset: the outputs follow the inputs in the
//            same cycle.
//            `packet` is a signal of the header's bytes, not a buffer in a memory. When `size`
//            is below HEADER_BYTES the caller gives any value for the bytes not received:
//            `result` is then WIRE_WRONG_SIZE whatever they are.
//            packet_bytes is the parameter PACKET_BYTES, fixed when the design is built.
//            The C leaves `header` untouched when it rejects a packet. Here header_run_id and
//            header_counter always hold the bytes of `packet`.
//
// Written: Phase 2 of docs/FPGA-PLAN-edge.md.

module wire_unpack_header #(
    // The channel's packet size (the C's packet_bytes): by default that of the channel this end
    // receives.
    parameter int unsigned PACKET_BYTES = cds_edge_pkg::RX_PACKET_BYTES
) (
    input  logic [8*cds_edge_pkg::HEADER_BYTES-1:0] packet,         // the packet's first bytes
    input  logic [                            15:0] size,           // bytes received
    output logic [                             1:0] result,         // WIRE_OK, or why not
    output logic [8*cds_edge_pkg::RUN_ID_BYTES-1:0] header_run_id,  // header->run_id
    output logic [                            63:0] header_counter  // header->counter
);

    // A packet has at least a header and a tag, and its size fits `size`.
    if (PACKET_BYTES < cds_edge_pkg::OVERHEAD_BYTES || PACKET_BYTES > 65535) begin : g_size_check
        $error("wire_unpack_header: PACKET_BYTES must be OVERHEAD_BYTES to 65535");
    end

    // How the module works. The three checks are made in the C's order, so that a packet with
    // more than one fault gets the result the C gives it: first the size, then the version, then
    // the reserved bytes. The fields are ranges of bytes of `packet` (convention 3).

    // The OR of all the reserved bytes: 0 only if each of them is 0.
    logic [7:0] reserved;
    always_comb begin
        reserved = 0;  // C: uint8_t reserved = 0;
        for (int unsigned i = 0; i < cds_edge_pkg::RESERVED_BYTES; i++) begin
            // C: reserved |= packet[OFFSET_RESERVED + i];
            reserved |= packet[8*(cds_edge_pkg::OFFSET_RESERVED+i)+:8];
        end
        for (int unsigned i = 0; i < cds_edge_pkg::RESERVED2_BYTES; i++) begin
            // C: reserved |= packet[OFFSET_RESERVED2 + i];
            reserved |= packet[8*(cds_edge_pkg::OFFSET_RESERVED2+i)+:8];
        end
    end

    always_comb begin
        if (32'(size) != PACKET_BYTES) begin  // C: if (size != packet_bytes)
            result = 2'(cds_edge_pkg::WIRE_WRONG_SIZE);
        end else if (packet[8*cds_edge_pkg::OFFSET_VERSION+:8] != 8'(cds_edge_pkg::WIRE_VERSION)) begin
            // C: if (packet[OFFSET_VERSION] != WIRE_VERSION)
            result = 2'(cds_edge_pkg::WIRE_BAD_VERSION);
        end else if (reserved != 0) begin
            result = 2'(cds_edge_pkg::WIRE_BAD_RESERVED);
        end else begin
            result = 2'(cds_edge_pkg::WIRE_OK);
        end
    end

    // C: memcpy(header->run_id, packet + OFFSET_RUN_ID, RUN_ID_BYTES);
    assign header_run_id = packet[8*cds_edge_pkg::OFFSET_RUN_ID+:8*cds_edge_pkg::RUN_ID_BYTES];

    // The counter's highest byte comes first (big-endian).
    // C: header->counter = load_u64_be(packet + OFFSET_COUNTER);
    always_comb begin
        for (int unsigned i = 0; i < cds_edge_pkg::COUNTER_BYTES; i++) begin
            header_counter[8*(cds_edge_pkg::COUNTER_BYTES-1-i)+:8] =
                packet[8*(cds_edge_pkg::OFFSET_COUNTER+i)+:8];
        end
    end

endmodule
