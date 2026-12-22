// poly1305_ref.sv: rtl/prim/poly1305.sv beside an independent Poly1305 core, for tb_poly1305_ref.cpp.
//
// Simulation only: nothing under ref/ is part of a diode.
//
// The reference is poly1305_core of secworks/poly1305 (ref/secworks_poly1305, BSD-2-Clause; see
// ref/README.md). Like poly1305.sv, it takes the key, then the message in 16-byte blocks, of which
// only the last may be shorter, and then gives the tag.
//
// The ports of poly1305.sv pass straight through. The reference's ports are prefixed ref_ and use
// this project's byte order (convention 3: byte i in bits 8*i +: 8). The core takes its key and
// its blocks, and gives its tag, with the first byte in the highest bits, so each is
// byte-reversed here. Both cores share clk; the reference's reset is active low.

module poly1305_ref (
    input logic clk,
    input logic rst,

    // poly1305.sv
    input  logic                                                init,
    input  logic [      8*cds_edge_pkg::POLY1305_KEY_BYTES-1:0] key,
    input  logic                                                block_valid,
    input  logic [    8*cds_edge_pkg::POLY1305_BLOCK_BYTES-1:0] block,
    input  logic [$clog2(cds_edge_pkg::POLY1305_BLOCK_BYTES):0] block_bytes,
    output logic                                                block_ready,
    input  logic                                                finish,
    input  logic                                                wipe,
    output logic                                                done,
    output logic [      8*cds_edge_pkg::POLY1305_TAG_BYTES-1:0] tag,

    // The reference core: ref_init, ref_next and ref_finish are one-cycle pulses, each given while
    // ref_ready; ref_ready falls while the core works and rises when it is done. ref_init takes
    // ref_key. ref_next takes one block: ref_block_bytes is 16, or 1 to 15 for a last, shorter
    // block, whose unused bytes in ref_block must be 0. After ref_finish, ref_tag is the tag.
    input  logic                                                ref_init,
    input  logic [      8*cds_edge_pkg::POLY1305_KEY_BYTES-1:0] ref_key,
    input  logic                                                ref_next,
    input  logic [    8*cds_edge_pkg::POLY1305_BLOCK_BYTES-1:0] ref_block,
    input  logic [$clog2(cds_edge_pkg::POLY1305_BLOCK_BYTES):0] ref_block_bytes,
    input  logic                                                ref_finish,
    output logic                                                ref_ready,
    output logic [      8*cds_edge_pkg::POLY1305_TAG_BYTES-1:0] ref_tag
);

    import cds_edge_pkg::POLY1305_KEY_BYTES;
    import cds_edge_pkg::POLY1305_BLOCK_BYTES;
    import cds_edge_pkg::POLY1305_TAG_BYTES;

    poly1305 dut (
        .clk,
        .rst,
        .init,
        .key,
        .block_valid,
        .block,
        .block_bytes,
        .block_ready,
        .finish,
        .wipe,
        .done,
        .tag
    );

    // The core's byte order is the reverse of the project's.
    logic [8*POLY1305_KEY_BYTES-1:0] core_key;
    assign core_key = {<<8{ref_key}};

    // The core expects the bytes of a short block at the high end, with zeros below them. Reversing
    // a block whose unused bytes are 0 gives exactly that.
    logic [8*POLY1305_BLOCK_BYTES-1:0] core_block;
    assign core_block = {<<8{ref_block}};

    logic [8*POLY1305_TAG_BYTES-1:0] core_mac;
    assign ref_tag = {<<8{core_mac}};

    poly1305_core reference (
        .clk     (clk),
        .reset_n (!rst),
        .init    (ref_init),
        .next    (ref_next),
        .finish  (ref_finish),
        .ready   (ref_ready),
        .key     (core_key),
        .block   (core_block),
        .blocklen(ref_block_bytes),
        .mac     (core_mac)
    );

endmodule
