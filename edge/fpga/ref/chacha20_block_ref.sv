// chacha20_block_ref.sv: rtl/prim/chacha20_block.sv beside an independent ChaCha core, for
// tb_chacha20_block_ref.cpp.
//
// Simulation only: nothing under ref/ is part of a diode.
//
// The reference is chacha_core of secworks/chacha (ref/secworks_chacha, BSD-2-Clause; see
// ref/README.md). It implements the original ChaCha, in which the last four words of the state are
// a 64-bit block counter and a 64-bit IV. RFC 8439 uses the same four words as a 32-bit counter and
// a 96-bit nonce. This wrapper therefore gives the core the counter and the first four bytes of
// the nonce as its 64-bit counter, and the other eight bytes of the nonce as its IV. With a 256-bit
// key, 20 rounds and a block of zeros to encrypt, the core's output is then the block of RFC 8439.
//
// The ports of chacha20_block.sv pass straight through. The reference's ports are prefixed ref_
// and use this project's byte order (convention 3: byte i in bits 8*i +: 8). The core takes its
// key and IV, and gives its block, with the first byte in the highest bits, so each is
// byte-reversed here. Both cores share clk; the reference's reset is active low.

module chacha20_block_ref (
    input logic clk,
    input logic rst,

    // chacha20_block.sv
    input  logic                                            start,
    input  logic                                            wipe,
    input  logic [  8*cds_edge_pkg::CHACHA20_KEY_BYTES-1:0] key,
    input  logic [                                    31:0] counter,
    input  logic [8*cds_edge_pkg::CHACHA20_NONCE_BYTES-1:0] nonce,
    output logic                                            busy,
    output logic                                            done,
    output logic [8*cds_edge_pkg::CHACHA20_BLOCK_BYTES-1:0] block,

    // The reference core: ref_init is a one-cycle pulse while ref_ready. The core reads ref_key,
    // ref_counter and ref_nonce while it works, so they must hold from the pulse until
    // ref_block_valid. ref_block is valid while ref_block_valid.
    input  logic                                            ref_init,
    input  logic [  8*cds_edge_pkg::CHACHA20_KEY_BYTES-1:0] ref_key,
    input  logic [                                    31:0] ref_counter,
    input  logic [8*cds_edge_pkg::CHACHA20_NONCE_BYTES-1:0] ref_nonce,
    output logic                                            ref_ready,
    output logic                                            ref_block_valid,
    output logic [8*cds_edge_pkg::CHACHA20_BLOCK_BYTES-1:0] ref_block
);

    import cds_edge_pkg::CHACHA20_KEY_BYTES;
    import cds_edge_pkg::CHACHA20_NONCE_BYTES;
    import cds_edge_pkg::CHACHA20_BLOCK_BYTES;

    // chacha_core's settings for the ChaCha20 of RFC 8439: a 256-bit key and 20 rounds. Its `next`
    // input, which asks for the block after the last one, is not used.
    localparam logic KEY_256_BITS = 1'b1;
    localparam logic [4:0] ROUNDS = 5'd20;
    localparam logic NO_NEXT = 1'b0;

    // The widths of the core's counter and IV, and of one word of the state.
    localparam int unsigned CORE_COUNTER_BITS = 64;
    localparam int unsigned CORE_IV_BITS = 64;
    localparam int unsigned WORD_BITS = 32;

    chacha20_block dut (
        .clk,
        .rst,
        .start,
        .wipe,
        .key,
        .counter,
        .nonce,
        .busy,
        .done,
        .block
    );

    // The core's byte order is the reverse of the project's.
    logic [8*CHACHA20_KEY_BYTES-1:0] core_key;
    assign core_key = {<<8{ref_key}};

    // The core's counter. Its low word is the state word that RFC 8439 uses for the counter. Its
    // high word is the next state word, which RFC 8439 fills with the first four bytes of the
    // nonce, read as a little-endian number.
    logic [CORE_COUNTER_BITS-1:0] core_counter;
    assign core_counter = {ref_nonce[WORD_BITS-1:0], ref_counter};

    // The core's IV: the other eight bytes of the nonce, byte-reversed like the key.
    logic [CORE_IV_BITS-1:0] core_iv;
    assign core_iv = {<<8{ref_nonce[8*CHACHA20_NONCE_BYTES-1:WORD_BITS]}};

    // The core XORs the block it computes into its data input. That input is zero here, so the
    // output is the block itself.
    logic [8*CHACHA20_BLOCK_BYTES-1:0] core_block;
    assign ref_block = {<<8{core_block}};

    chacha_core reference (
        .clk           (clk),
        .reset_n       (!rst),
        .init          (ref_init),
        .next          (NO_NEXT),
        .key           (core_key),
        .keylen        (KEY_256_BITS),
        .iv            (core_iv),
        .ctr           (core_counter),
        .rounds        (ROUNDS),
        .data_in       ('0),
        .ready         (ref_ready),
        .data_out      (core_block),
        .data_out_valid(ref_block_valid)
    );

endmodule
