// symbol_make.sv: lays out one symbol.
//
// Purpose:   A symbol is the plaintext of one packet: a 2-byte length, a 1-byte type, that many
//            bytes of data, then zeros up to the channel's symbol size. Every symbol of a
//            channel has the same size, whatever it carries, so a packet's length says nothing
//            about its contents. This module writes a symbol from its type and its data. A decoy
//            (T_DUMMY) has no data: its length is 0 and the rest is zeros.
// Use:       Pulse `start` with `symbol_type` and `length`, the bytes of data, at most
//            PAYLOAD_BYTES - SYMBOL_HEADER_BYTES. Wait for `done`. The data is read from the
//            body memory, from its byte 0, and the symbol is written to the symbol memory, from
//            its byte 0. Both memories are outside the module (convention 4).
// Copies:    edge/src/wire.c: symbol_make; core/primitives/include/bytes.h: store_u16_be.
// Spec:      PROTOCOL-edge.md 1.
// Tested by: tb_symbol_make.cpp: the test_wire cases; every length, with random data, compared
//            with the C function on the same inputs.
// Timing:    One cycle for each 32-bit word of the symbol, and two more: `done` comes
//            PAYLOAD_BYTES / 4 + 2 cycles after `start` (rounding the division up). The time
//            depends only on PAYLOAD_BYTES: a decoy, a short symbol and a full one take the same
//            time.
// Differs:   payload_bytes is the parameter PAYLOAD_BYTES, fixed when the design is built.
//            The C writes the header, then the data, then the padding. Here one pass over the
//            symbol writes a 32-bit word in each cycle, and each byte of the word is a header
//            byte, a data byte or zero according to its place in the symbol.
//            The body is read a word at a time. A word of the body that holds no data is not
//            read; bytes of the last word read that are past `length` are read and not used.
//            Bytes of the last word of the symbol past PAYLOAD_BYTES are not written.
//            symbol_type and length are taken at start and held, as the C's arguments are.
//            Four bytes of the body are kept in a register, which is cleared at the end. The
//            body itself is the caller's to wipe, as in the C.
//            `type` is `symbol_type`, because `type` is a keyword.

module symbol_make #(
    // The channel's symbol size (the C's payload_bytes): by default that of the channel this end
    // sends.
    parameter int unsigned PAYLOAD_BYTES = cds_edge_pkg::TX_PAYLOAD_BYTES
) (
    input  logic        clk,
    input  logic        rst,
    input  logic        start,
    input  logic [ 7:0] symbol_type,     // T_APP, T_KEY or T_DUMMY
    input  logic [15:0] length,          // bytes of data
    output logic        busy,
    output logic        done,
    // The data, read only.
    output logic        body_rd_en,
    output logic [13:0] body_rd_word,
    input  logic [31:0] body_rd_data,
    // The symbol, written only.
    output logic        symbol_wr_en,
    output logic [13:0] symbol_wr_word,
    output logic [ 3:0] symbol_wr_strb,  // one bit per byte of symbol_wr_data
    output logic [31:0] symbol_wr_data
);

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath

    // The symbol has room for its own header, and its size fits the 16-bit length. The symbol's
    // header is shorter than a word, so that each word of the symbol takes its data from at most
    // two words of the body: the one at the same address and the one before it.
    if (PAYLOAD_BYTES < cds_edge_pkg::SYMBOL_HEADER_BYTES || PAYLOAD_BYTES > 65535) begin : g_size_check
        $error("symbol_make: PAYLOAD_BYTES must be SYMBOL_HEADER_BYTES to 65535");
    end
    if (cds_edge_pkg::SYMBOL_HEADER_BYTES >= WORD_BYTES) begin : g_header_check
        $error("symbol_make: SYMBOL_HEADER_BYTES must be less than 4, the bytes of a word");
    end

    // How the module works. It goes through the symbol a 32-bit word (four bytes) at a time, one
    // word per cycle. The symbol's header takes the first three bytes, so data byte m is symbol
    // byte m + 3: the symbol's word w holds the last three bytes of the body's word w - 1 and the
    // first byte of the body's word w. In each cycle the module therefore writes one word of the
    // symbol from the body word that has just arrived and the one before it, which it has kept,
    // and asks for the next body word. A byte of the symbol before the data is a header byte, and
    // a byte after the data is zero.
    typedef enum logic [1:0] {
        S_IDLE,  // waiting for start
        S_READ,  // the read of the body's first word
        S_COPY,  // one word of the symbol: store_u16_be, the type, the memcpy and the memset
        S_DONE   // the last cycle
    } state_t;

    state_t        state;
    logic   [ 7:0] type_r;  // symbol_type, held from start
    logic   [15:0] length_r;  // length, held from start
    logic   [16:0] b;  // the first byte of the symbol's word, a multiple of 4; up to 65,536
    logic   [31:0] previous;  // the body's word before the one in body_rd_data

    // The first byte of the next word of the symbol.
    logic   [16:0] b_next;
    assign b_next = b + 17'(WORD_BYTES);

    always_ff @(posedge clk) begin
        if (rst) begin
            state <= S_IDLE;
            previous <= 0;
        end else begin
            case (state)
                S_IDLE: begin
                    if (start) begin
                        // The C's caller never passes more data than a symbol holds.
                        assert (32'(length) <= PAYLOAD_BYTES - cds_edge_pkg::SYMBOL_HEADER_BYTES);
                        // Keep the type and the length for the whole operation, as the C's
                        // arguments are kept.
                        type_r <= symbol_type;
                        length_r <= length;
                        b <= 0;
                        state <= S_READ;
                    end
                end
                S_READ: begin
                    // The outputs below ask for the body's word 0, which arrives in the next cycle.
                    state <= S_COPY;
                end
                S_COPY: begin
                    // The outputs below write the symbol's word at byte b and ask for the body's
                    // next word. Keep this body word: its last bytes go into the next word of the
                    // symbol.
                    previous <= body_rd_data;
                    b <= b_next;
                    if (32'(b_next) < PAYLOAD_BYTES) begin
                        state <= S_COPY;
                    end else begin
                        state <= S_DONE;
                    end
                end
                S_DONE: begin
                    // The symbol is written: keep no byte of the body. (The C's caller wipes the
                    // body; this register is the module's own copy of four bytes of it.)
                    previous <= 0;
                    state <= S_IDLE;
                end
                default: begin
                    state <= S_IDLE;
                end
            endcase
        end
    end

    assign busy = state != S_IDLE;
    assign done = state == S_DONE;

    // The body is read a word ahead of the symbol: word 0 in S_READ, and in S_COPY the word at
    // the address of the symbol's next word. A word is read only if it holds data, that is, if
    // its first byte is below length.
    // C: if (length > 0) { memcpy(symbol + SYMBOL_HEADER_BYTES, body, length); }
    always_comb begin
        body_rd_en   = 0;
        body_rd_word = 0;
        if (state == S_READ) begin
            body_rd_en = 0 < length_r;
        end else if (state == S_COPY) begin
            body_rd_en   = b_next < 17'(length_r) && 32'(b_next) < PAYLOAD_BYTES;
            body_rd_word = 14'(b_next / WORD_BYTES);
        end
    end

    assign symbol_wr_en   = state == S_COPY;
    assign symbol_wr_word = 14'(b / WORD_BYTES);

    // The word of the symbol at byte b. Byte n of the word is the symbol's byte b + n, which is
    // one of four things, in the order of the C's lines.
    logic [31:0] at;  // b + n: where the byte is in the symbol
    logic [31:0] m;  // where the byte is in the data: at - SYMBOL_HEADER_BYTES
    always_comb begin
        at = 0;
        m  = 0;
        for (int unsigned n = 0; n < WORD_BYTES; n++) begin
            at = 32'(b) + n;
            m  = at - cds_edge_pkg::SYMBOL_HEADER_BYTES;
            if (at < cds_edge_pkg::SYMBOL_LENGTH_BYTES) begin
                // A byte of the length, highest byte first.
                // C: store_u16_be(symbol, (uint16_t)length);
                symbol_wr_data[8*n+:8] = length_r[8*(cds_edge_pkg::SYMBOL_LENGTH_BYTES-1-at)+:8];
            end else if (at == cds_edge_pkg::SYMBOL_LENGTH_BYTES) begin
                // C: symbol[SYMBOL_LENGTH_BYTES] = type;
                symbol_wr_data[8*n+:8] = type_r;
            end else if (at >= cds_edge_pkg::SYMBOL_HEADER_BYTES && m < 32'(length_r)) begin
                // A byte of data. Data byte m is in this body word if this byte of the symbol's
                // word is past the header's width, and in the word before it otherwise.
                // C: memcpy(symbol + SYMBOL_HEADER_BYTES, body, length);
                if (n >= cds_edge_pkg::SYMBOL_HEADER_BYTES) begin
                    symbol_wr_data[8*n+:8] = body_rd_data[8*(n-cds_edge_pkg::SYMBOL_HEADER_BYTES)+:8];
                end else begin
                    symbol_wr_data[8*n+:8] = previous[8*(n+WORD_BYTES-cds_edge_pkg::SYMBOL_HEADER_BYTES)+:8];
                end
            end else begin
                // C: memset(symbol + SYMBOL_HEADER_BYTES + length, 0, ...);
                symbol_wr_data[8*n+:8] = 0;
            end
            // A byte at or past the symbol's end is not written.
            symbol_wr_strb[n] = at < PAYLOAD_BYTES;
        end
    end

endmodule
