// wire_open.sv: opens one packet.
//
// Purpose:   The reverse of wire_seal. From a received packet whose header has passed
//            wire_unpack_header, this module computes the tag again, over the header and the
//            encrypted symbol, under the key the caller chose. Only if that tag equals the
//            packet's tag does it decrypt the symbol. A packet that was forged, or changed in
//            any byte, or sealed under another key, fails, and nothing of it is decrypted.
// Use:       Write the packet's encrypted symbol (its bytes from OFFSET_CIPHERTEXT, up to the
//            tag) through the `packet_wr` port, from word 0. Pulse `start` with `key`,
//            `packet_header` (the packet's first HEADER_BYTES bytes) and `packet_tag` (its last
//            TAG_BYTES bytes), and wait for `done`. Then read the symbol through the `opened_rd`
//            port. If `ok` is 1 that port gives the symbol. If `ok` is 0 it gives zeros, as it
//            does before the first packet, while the module is busy, and once the next packet
//            has begun to arrive. `ok` is valid from `done` until the next `start`; before
//            `done` it may change. Write no packet while the module is busy: such a write is
//            not made.
//            The symbol memory is connected to this module alone (the `symbol` port), so that
//            no byte of a packet leaves it unless the packet authenticated.
// Copies:    edge/src/wire.c: wire_open; core/primitives/src/kdf.c: nonce_from_counter;
//            core/primitives/include/bytes.h: load_u64_be.
// Spec:      PROTOCOL-edge.md 1.
// Tested by: tb_wire_open.cpp: the test_wire cases; the packet of aead_vectors.h, from the
//            Python; random and damaged packets compared with the C function on the same inputs.
// Timing:    That of aead_chacha20poly1305.sv for an open; this module adds no cycle. A packet
//            that fails takes the time of the tag alone, the same wherever it was changed. A
//            packet that opens takes the time of the tag and of the decryption.
// Note:      Receive diode only. The module holds the diode's one aead_chacha20poly1305.
// Differs:   The C reads the packet from one buffer. Here the packet arrives in three pieces:
//            the header and the tag are inputs, and the encrypted symbol is written to a memory.
//            The symbol is decrypted in place, as when chacha20poly1305_open is called with
//            ciphertext == plaintext. The C writes zeros to `symbol` when the packet fails.
//            Here a failed packet leaves the memory as it was, and the memory cannot be read:
//            the one way out of it is the `opened_rd` port, which gives zeros unless the packet
//            in the memory authenticated. A caller therefore sees what the C's caller sees.
//            The read data is valid in the cycle after opened_rd_en, and zero in every other
//            cycle. A word past the symbol reads as zeros.
//            packet_bytes is the parameter PACKET_BYTES, fixed when the design is built.
//            The associated data, which the AEAD reads from a memory, is read from a copy of
//            packet_header taken at start.
//            key, packet_header and packet_tag are taken at start. The key and the tag are
//            passed straight to the AEAD, which keeps its own copies and clears them at the end.

module wire_open #(
    // The channel's packet size (the C's packet_bytes): by default that of the channel this end
    // receives.
    parameter int unsigned PACKET_BYTES = cds_edge_pkg::RX_PACKET_BYTES
) (
    input  logic                                      clk,
    input  logic                                      rst,
    input  logic                                      start,
    input  logic [8*cds_edge_pkg::AEAD_KEY_BYTES-1:0] key,             // the key chosen for this row
    input  logic [  8*cds_edge_pkg::HEADER_BYTES-1:0] packet_header,   // the packet's first bytes
    input  logic [     8*cds_edge_pkg::TAG_BYTES-1:0] packet_tag,      // the packet's last bytes
    output logic                                      busy,
    output logic                                      done,
    output logic                                      ok,              // the packet authenticated
    // The packet's encrypted symbol, written by the caller before start.
    input  logic                                      packet_wr_en,
    input  logic [                              13:0] packet_wr_word,
    input  logic [                               3:0] packet_wr_strb,
    input  logic [                              31:0] packet_wr_data,
    // The opened symbol, read by the caller after done: zeros unless the packet authenticated.
    input  logic                                      opened_rd_en,
    input  logic [                              13:0] opened_rd_word,
    output logic [                              31:0] opened_rd_data,
    // The symbol memory, which only this module reaches: read and written through one address.
    output logic                                      symbol_rd_en,
    output logic                                      symbol_wr_en,
    output logic [                              13:0] symbol_word,
    input  logic [                              31:0] symbol_rd_data,
    output logic [                               3:0] symbol_wr_strb,
    output logic [                              31:0] symbol_wr_data
);

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath and memories
    localparam int unsigned AAD_WORDS = cds_edge_pkg::AAD_BYTES / WORD_BYTES;

    // A packet has at least a header and a tag, its symbol's size fits the AEAD's 16-bit length,
    // and the associated data is whole words.
    if (PACKET_BYTES < cds_edge_pkg::OVERHEAD_BYTES || PACKET_BYTES > 65535) begin : g_size_check
        $error("wire_open: PACKET_BYTES must be OVERHEAD_BYTES to 65535");
    end
    if (cds_edge_pkg::AAD_BYTES % WORD_BYTES != 0) begin : g_aad_check
        $error("wire_open: AAD_BYTES must be a multiple of 4, the bytes of a word");
    end

    // C: size_t payload_bytes = packet_bytes - OVERHEAD_BYTES;
    localparam int unsigned PAYLOAD_BYTES = PACKET_BYTES - cds_edge_pkg::OVERHEAD_BYTES;

    // How the module works. The nonce is formed from the counter in the packet's header. The
    // AEAD is started in the same cycle as this module, with the key, the nonce and the packet's
    // tag: it computes the tag over the header and the encrypted symbol, compares, and decrypts
    // the symbol in its memory if the two tags are equal. While it runs it reads the associated
    // data, a word at a time, from the copy of the header kept at start. `busy`, `done` and `ok`
    // are the AEAD's.
    //
    // The module also stands between the symbol memory and everything else. While the AEAD runs,
    // the memory is the AEAD's. Otherwise the caller's writes of the next packet go through to
    // it, and the caller's reads go through only while `opened` is set. `opened` is set when a
    // packet authenticates, and cleared by a reset, by a start and by any write of a packet: so
    // it is set only while the memory holds the symbol of an authenticated packet.

    // C: memset(nonce, 0, 4); store_u64_be(nonce + 4, counter);
    function automatic logic [8*cds_edge_pkg::KDF_NONCE_BYTES-1:0] nonce_from_counter(input logic [63:0] c);
        nonce_from_counter = '0;
        for (int unsigned i = 0; i < cds_edge_pkg::COUNTER_BYTES; i++) begin
            nonce_from_counter[8*(4+i)+:8] = c[8*(cds_edge_pkg::COUNTER_BYTES-1-i)+:8];
        end
    endfunction

    // The counter's highest byte comes first in the header (big-endian).
    // C: load_u64_be(packet + OFFSET_COUNTER)
    logic [63:0] counter;
    always_comb begin
        for (int unsigned i = 0; i < cds_edge_pkg::COUNTER_BYTES; i++) begin
            counter[8*(cds_edge_pkg::COUNTER_BYTES-1-i)+:8] =
                packet_header[8*(cds_edge_pkg::OFFSET_COUNTER+i)+:8];
        end
    end

    // C: nonce_from_counter(load_u64_be(packet + OFFSET_COUNTER), nonce);
    logic [8*cds_edge_pkg::KDF_NONCE_BYTES-1:0] nonce;
    assign nonce = nonce_from_counter(counter);

    // The AEAD's read port for the associated data, answered from the copy of the header with a
    // memory's timing: the word is valid in the cycle after the read (convention 4).
    logic [8*cds_edge_pkg::HEADER_BYTES-1:0] header;  // packet_header, held from start
    logic aad_rd_en;
    logic [13:0] aad_rd_word;
    logic [31:0] aad_rd_data;
    logic [8*cds_edge_pkg::TAG_BYTES-1:0] aead_tag;

    // The AEAD's port to the symbol memory.
    logic aead_rd_en;
    logic aead_wr_en;
    logic [13:0] aead_word;
    logic [3:0] aead_wr_strb;
    logic [31:0] aead_wr_data;

    // `opened`: the memory holds the symbol of a packet that authenticated.
    logic opened;
    // A read of the opened symbol that is passed to the memory: only when the module is idle, no
    // packet is being written, the packet in the memory authenticated, and the word is one of
    // the symbol's.
    logic opened_rd_pass;
    assign opened_rd_pass = opened_rd_en && opened && !busy && !packet_wr_en &&
        32'(opened_rd_word) * WORD_BYTES < PAYLOAD_BYTES;
    // A read was passed in the last cycle, so the memory gives its word in this one; and which
    // word it was.
    logic opened_rd_valid;
    logic [13:0] opened_rd_word_q;

    always_ff @(posedge clk) begin
        // Keep the header for the whole operation. A start while busy is ignored, as the AEAD
        // ignores it.
        if (start && !busy) begin
            header <= packet_header;
        end
        if (aad_rd_en) begin
            assert (32'(aad_rd_word) < AAD_WORDS);  // the AEAD reads no word past aad_len
            aad_rd_data <= header[32*aad_rd_word[$clog2(AAD_WORDS)-1:0]+:32];
        end
        if (done) begin
            assert (aead_tag == 0);  // an open gives no tag: the AEAD wipes the one it computed
        end

        // The symbol is the caller's only if the packet authenticated.
        // C: return chacha20poly1305_open(...); which zeroes `symbol` when it returns false.
        if (rst || (start && !busy) || (packet_wr_en && !busy)) begin
            opened <= 0;
        end else if (done) begin
            opened <= ok;
        end
        opened_rd_valid <= !rst && opened_rd_pass;
        if (opened_rd_pass) begin
            opened_rd_word_q <= opened_rd_word;
        end
    end

    // The memory's one port: the AEAD's while it runs, otherwise a write of the next packet or a
    // read of the opened symbol. A write of a packet while the AEAD runs is not made.
    always_comb begin
        if (busy) begin
            symbol_rd_en = aead_rd_en;
            symbol_wr_en = aead_wr_en;
            symbol_word = aead_word;
            symbol_wr_strb = aead_wr_strb;
            symbol_wr_data = aead_wr_data;
        end else begin
            symbol_rd_en = opened_rd_pass;
            symbol_wr_en = packet_wr_en;
            symbol_word = packet_wr_en ? packet_wr_word : opened_rd_word;
            symbol_wr_strb = packet_wr_strb;
            symbol_wr_data = packet_wr_data;
        end
    end

    // The opened symbol's read data: the memory's word in the cycle after a read that was passed,
    // and zeros in every other cycle. A byte of the last word past the symbol's end is zero.
    always_comb begin
        for (int unsigned n = 0; n < WORD_BYTES; n++) begin
            if (opened_rd_valid && 32'(opened_rd_word_q) * WORD_BYTES + n < PAYLOAD_BYTES) begin
                opened_rd_data[8*n+:8] = symbol_rd_data[8*n+:8];
            end else begin
                opened_rd_data[8*n+:8] = 0;
            end
        end
    end

    // C: return chacha20poly1305_open(key, nonce, packet, AAD_BYTES, packet + OFFSET_CIPHERTEXT,
    //                                 payload_bytes, packet + OFFSET_CIPHERTEXT + payload_bytes, symbol);
    aead_chacha20poly1305 u_aead (
        .clk        (clk),
        .rst        (rst),
        .start      (start),
        .open       (1'b1),
        .key        (key),
        .nonce      (nonce),
        .aad_len    (16'(cds_edge_pkg::AAD_BYTES)),
        .length     (16'(PAYLOAD_BYTES)),
        .tag_in     (packet_tag),
        .busy       (busy),
        .done       (done),
        .ok         (ok),
        .tag        (aead_tag),
        .aad_rd_en  (aad_rd_en),
        .aad_rd_word(aad_rd_word),
        .aad_rd_data(aad_rd_data),
        .msg_rd_en  (aead_rd_en),
        .msg_wr_en  (aead_wr_en),
        .msg_word   (aead_word),
        .msg_rd_data(symbol_rd_data),
        .msg_wr_strb(aead_wr_strb),
        .msg_wr_data(aead_wr_data)
    );

endmodule
