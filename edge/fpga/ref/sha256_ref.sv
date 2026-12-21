// sha256_ref.sv: rtl/prim/sha256.sv beside an independent SHA-256 core, for tb_sha256_ref.cpp.
//
// Simulation only: nothing under ref/ is part of a diode.
//
// The reference is sha256_core of secworks/sha256 (ref/secworks_sha256, BSD-2-Clause; see
// ref/README.md). It takes whole 512-bit blocks, already padded, and sha256.sv takes the message as
// 32-bit words and pads it itself. The testbench pads each message for the reference on its own
// (FIPS 180-4 5.1.1), so the two cores share no code, and neither shares any with the C.
//
// The ports of sha256.sv pass straight through. The reference's ports are prefixed ref_ and use
// this project's byte order (convention 3: byte i in bits 8*i +: 8). The core's own order is
// big-endian (the first message byte in block[511:504], the first digest byte in digest[255:248]),
// so each is byte-reversed here. Both cores share clk; the reference's reset is active low.

module sha256_ref (
    input logic clk,
    input logic rst,

    // sha256.sv
    input  logic                                           init,
    input  logic                                           in_valid,
    input  logic [                                   31:0] in_data,
    input  logic [                                    2:0] in_bytes,
    output logic                                           in_ready,
    input  logic                                           finish,
    output logic                                           done,
    output logic [8*cds_edge_pkg::SHA256_DIGEST_BYTES-1:0] digest,
    input  logic                                           wipe,

    // The reference core: ref_init for a message's first block, ref_next for each later one, each a
    // one-cycle pulse while ref_ready. ref_block must hold the block from the pulse until
    // ref_digest_valid. ref_digest is the hash of the blocks so far, valid while ref_digest_valid.
    input  logic                                           ref_init,
    input  logic                                           ref_next,
    input  logic [ 8*cds_edge_pkg::SHA256_BLOCK_BYTES-1:0] ref_block,         // byte i in bits 8*i +: 8
    output logic                                           ref_ready,
    output logic                                           ref_digest_valid,
    output logic [8*cds_edge_pkg::SHA256_DIGEST_BYTES-1:0] ref_digest         // byte i in bits 8*i +: 8
);

    import cds_edge_pkg::SHA256_BLOCK_BYTES;
    import cds_edge_pkg::SHA256_DIGEST_BYTES;

    // sha256_core's mode input: 1 for SHA-256, 0 for SHA-224.
    localparam logic MODE_SHA256 = 1'b1;

    sha256 dut (
        .clk,
        .rst,
        .init,
        .in_valid,
        .in_data,
        .in_bytes,
        .in_ready,
        .finish,
        .done,
        .digest,
        .wipe
    );

    // The core's byte order is the reverse of the project's.
    logic [ 8*SHA256_BLOCK_BYTES-1:0] core_block;
    logic [8*SHA256_DIGEST_BYTES-1:0] core_digest;
    assign core_block = {<<8{ref_block}};
    assign ref_digest = {<<8{core_digest}};

    sha256_core reference (
        .clk         (clk),
        .reset_n     (!rst),
        .init        (ref_init),
        .next        (ref_next),
        .mode        (MODE_SHA256),
        .block       (core_block),
        .ready       (ref_ready),
        .digest      (core_digest),
        .digest_valid(ref_digest_valid)
    );

endmodule
