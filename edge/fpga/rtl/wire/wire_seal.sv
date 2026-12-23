// wire_seal.sv: seals one packet.
//
// Purpose:   A packet is its header, then the symbol encrypted, then a 16-byte tag. This module
//            builds one: it forms the header, encrypts the symbol under the key, and computes
//            the tag over the header and the encrypted symbol. The receiver can then tell if any
//            byte of the packet was changed. The nonce of the encryption is the packet counter,
//            which a sender never uses twice with one key.
// Use:       Put the symbol in the symbol memory, from its byte 0. Pulse `start` with `key`,
//            `run_id` and `counter`, and wait for `done`. The packet is then in three places, in
//            this order: `header`, its first HEADER_BYTES bytes; the symbol memory, which now
//            holds the encrypted symbol; and `tag`, its last TAG_BYTES bytes. `header` and `tag`
//            keep their values until the next `start`.
// Copies:    edge/src/wire.c: wire_seal; core/primitives/src/kdf.c: nonce_from_counter.
// Spec:      PROTOCOL-edge.md 1.
// Tested by: tb_wire_seal.cpp: the test_wire cases; the packet of aead_vectors.h, from the
//            Python; random inputs compared with the C function on the same inputs.
// Timing:    That of aead_chacha20poly1305.sv for a seal of PAYLOAD_BYTES bytes with
//            HEADER_BYTES bytes of associated data; this module adds no cycle. The time depends
//            only on PAYLOAD_BYTES, never on the key, the header or the symbol.
// Note:      Transmit diode only. The module holds the diode's one aead_chacha20poly1305.
// Differs:   The C writes the packet into one buffer. Here the packet is in three pieces: the
//            header and the tag are output registers, and the symbol is encrypted in place, in
//            its memory, as when chacha20poly1305_seal is called with plaintext == ciphertext.
//            So the plaintext symbol is gone after a seal.
//            payload_bytes is the parameter PAYLOAD_BYTES, fixed when the design is built.
//            The associated data, which the AEAD reads from a memory, is read from `header`.
//            key, run_id and counter are taken at start. The key is passed straight to the
//            AEAD, which keeps its own copy and clears it at the end.
//
// Written: Phase 2 of docs/FPGA-PLAN-edge.md.

module wire_seal #(
    // The channel's symbol size (the C's payload_bytes): by default that of the channel this end
    // sends.
    parameter int unsigned PAYLOAD_BYTES = cds_edge_pkg::TX_PAYLOAD_BYTES
) (
    input  logic                                      clk,
    input  logic                                      rst,
    input  logic                                      start,
    input  logic [8*cds_edge_pkg::AEAD_KEY_BYTES-1:0] key,             // K0 or the era key
    input  logic [  8*cds_edge_pkg::RUN_ID_BYTES-1:0] run_id,          // the sender's run id
    input  logic [                              63:0] counter,         // the packet counter
    output logic                                      busy,
    output logic                                      done,
    output logic [  8*cds_edge_pkg::HEADER_BYTES-1:0] header,          // the packet's first bytes
    output logic [     8*cds_edge_pkg::TAG_BYTES-1:0] tag,             // the packet's last bytes
    // The symbol, encrypted in place: read and written through one address.
    output logic                                      symbol_rd_en,
    output logic                                      symbol_wr_en,
    output logic [                              13:0] symbol_word,
    input  logic [                              31:0] symbol_rd_data,
    output logic [                               3:0] symbol_wr_strb,
    output logic [                              31:0] symbol_wr_data
);

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath and memories
    localparam int unsigned AAD_WORDS = cds_edge_pkg::AAD_BYTES / WORD_BYTES;

    // The symbol's size fits the AEAD's 16-bit length, and the associated data is whole words.
    if (PAYLOAD_BYTES > 65535) begin : g_size_check
        $error("wire_seal: PAYLOAD_BYTES must be at most 65535");
    end
    if (cds_edge_pkg::AAD_BYTES % WORD_BYTES != 0) begin : g_aad_check
        $error("wire_seal: AAD_BYTES must be a multiple of 4, the bytes of a word");
    end

    // How the module works. The three lines of the C are three pieces of logic here. The header
    // is formed from run_id and counter by wire_pack_header and kept in the register `header`
    // from start. The nonce is formed from counter. The AEAD is started in the same cycle, with
    // the key and the nonce: it encrypts the symbol in its memory and leaves the tag in `tag`.
    // While it runs it reads the associated data, a word at a time, from `header`. `busy` and
    // `done` are the AEAD's.

    // C: memset(nonce, 0, 4); store_u64_be(nonce + 4, counter);
    function automatic logic [8*cds_edge_pkg::KDF_NONCE_BYTES-1:0] nonce_from_counter(input logic [63:0] c);
        nonce_from_counter = '0;
        for (int unsigned i = 0; i < cds_edge_pkg::COUNTER_BYTES; i++) begin
            nonce_from_counter[8*(4+i)+:8] = c[8*(cds_edge_pkg::COUNTER_BYTES-1-i)+:8];
        end
    endfunction

    // C: wire_pack_header(packet, run_id, counter);
    logic [8*cds_edge_pkg::HEADER_BYTES-1:0] packed_header;
    wire_pack_header u_wire_pack_header (
        .run_id (run_id),
        .counter(counter),
        .out    (packed_header)
    );

    // C: nonce_from_counter(counter, nonce);
    logic [8*cds_edge_pkg::KDF_NONCE_BYTES-1:0] nonce;
    assign nonce = nonce_from_counter(counter);

    // The AEAD's read port for the associated data, answered from `header` with a memory's timing:
    // the word is valid in the cycle after the read (convention 4).
    logic        aad_rd_en;
    logic [13:0] aad_rd_word;
    logic [31:0] aad_rd_data;
    logic        aead_ok;

    always_ff @(posedge clk) begin
        // Keep the header for the whole operation and after it. A start while busy is ignored, as
        // the AEAD ignores it.
        if (start && !busy) begin
            header <= packed_header;
        end
        if (aad_rd_en) begin
            assert (32'(aad_rd_word) < AAD_WORDS);  // the AEAD reads no word past aad_len
            aad_rd_data <= header[32*aad_rd_word[$clog2(AAD_WORDS)-1:0]+:32];
        end
        if (done) begin
            assert (aead_ok);  // a seal cannot fail
        end
    end

    // C: chacha20poly1305_seal(key, nonce, packet, AAD_BYTES, symbol, payload_bytes,
    //                          packet + OFFSET_CIPHERTEXT, packet + OFFSET_CIPHERTEXT + payload_bytes);
    aead_chacha20poly1305 u_aead (
        .clk        (clk),
        .rst        (rst),
        .start      (start),
        .open       (1'b0),
        .key        (key),
        .nonce      (nonce),
        .aad_len    (16'(cds_edge_pkg::AAD_BYTES)),
        .length     (16'(PAYLOAD_BYTES)),
        .tag_in     ('0),
        .busy       (busy),
        .done       (done),
        .ok         (aead_ok),
        .tag        (tag),
        .aad_rd_en  (aad_rd_en),
        .aad_rd_word(aad_rd_word),
        .aad_rd_data(aad_rd_data),
        .msg_rd_en  (symbol_rd_en),
        .msg_wr_en  (symbol_wr_en),
        .msg_word   (symbol_word),
        .msg_rd_data(symbol_rd_data),
        .msg_wr_strb(symbol_wr_strb),
        .msg_wr_data(symbol_wr_data)
    );

endmodule
