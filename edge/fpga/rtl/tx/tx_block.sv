// tx_block.sv: the block being sent, with its repairs.
//
// Purpose:   The link sends its packets in blocks. A block is K source symbols (key frames, data
//            or decoys), followed by R repair symbols from which the receiver rebuilds sources
//            that were lost. This module keeps the block being sent. It does three things: it
//            starts a block, it fills a source row with a symbol, and it adds a source's share
//            to the repairs. The sender adds one source at each tick, as it sends that source,
//            so every tick does the same work and the repairs are complete when the first of
//            them is due.
// Use:       Pulse `start` with `op` and that operation's inputs, and wait for `done`:
//              OP_BEGIN       with `block_id_in`: starts a block. Clears the repairs.
//              OP_SET_SOURCE  with `row`, `symbol_type` and `length`: writes source row `row`
//                             as a symbol, with `length` bytes of data read from the body
//                             memory. A row at or past K is ignored.
//              OP_ADD_SOURCE  adds the next source, in row order, to the repairs. After K of
//                             them the repairs are complete, and further ones do nothing.
//            The sources and the repairs are in two memories outside the module, each
//            addressed by a row and a word. `block_id`, `sources_added` and `key_rows` are
//            the block's fields.
// Copies:    edge/src/block.c: tx_block_begin, tx_block_set_source, tx_block_add_source.
// Spec:      PROTOCOL-edge.md 3.1, 5.5.
// Tested by: tb_tx_block.cpp: the test_block cases; random blocks compared with the C functions
//            on the same inputs, and the repairs with rs_encode.
// Timing:    OP_BEGIN: one cycle for each word of each repair, and two more. OP_SET_SOURCE:
//            that of symbol_make.sv, and four more cycles. OP_ADD_SOURCE: that of
//            rs_encode_add.sv, and four more. Each time depends only on K, R and
//            PAYLOAD_BYTES, never on the data, its length or its type. An operation that is
//            ignored (a row at or past K, a source after the K-th) takes two cycles.
// Note:      Transmit diode only. tx_block_build is not copied: only the tests call it.
// Differs:   The three C functions are one module, chosen by `op`.
//            The C keeps the block's M rows in one array, symbols[]. Here the K sources are in
//            one memory and the R repairs in another: row K + i of the C is row i of the
//            repair memory. rs_encode_add reads a source and a repair in the same cycle, which
//            one memory with one address could not give.
//            The channel's k, r and payload_bytes are the parameters K, R and PAYLOAD_BYTES,
//            fixed when the design is built. The Reed-Solomon code (the C's rs) is
//            rs_encode_add.sv's, for the same K and R.
//            The C leaves a new tx_block_t's fields undefined until tx_block_begin. Here a
//            reset clears sources_added and key_rows.
//            `type` is `symbol_type`, because `type` is a keyword.

module tx_block #(
    // The sizes of the channel this end sends (the C's channel->k, r and payload_bytes).
    parameter int unsigned K = cds_edge_pkg::TX_K,
    parameter int unsigned R = cds_edge_pkg::TX_R,
    parameter int unsigned PAYLOAD_BYTES = cds_edge_pkg::TX_PAYLOAD_BYTES,
    // Widths: of a row number that may be K_MAX itself, which is past every source; of a source
    // row; and of a repair row.
    localparam int unsigned J_BITS = $clog2(cds_edge_pkg::RS_K_MAX + 1),
    localparam int unsigned SOURCE_BITS = $clog2(cds_edge_pkg::RS_K_MAX),
    localparam int unsigned REPAIR_BITS = $clog2(cds_edge_pkg::RS_R_MAX)
) (
    input  logic                              clk,
    input  logic                              rst,
    input  logic                              start,
    input  logic [                       1:0] op,             // OP_BEGIN, OP_SET_SOURCE or OP_ADD_SOURCE
    input  logic [                      63:0] block_id_in,    // OP_BEGIN: this block's number
    input  logic [                J_BITS-1:0] row,            // OP_SET_SOURCE: the source row
    input  logic [                       7:0] symbol_type,    // OP_SET_SOURCE: T_APP, T_KEY or T_DUMMY
    input  logic [                      15:0] length,         // OP_SET_SOURCE: bytes of data
    output logic                              busy,
    output logic                              done,
    // The block's fields.
    output logic [                      63:0] block_id,
    output logic [                J_BITS-1:0] sources_added,  // sources added to the repairs so far
    output logic [cds_edge_pkg::RS_K_MAX-1:0] key_rows,       // bit j: source row j is a key row
    // The data of a source, read only (OP_SET_SOURCE).
    output logic                              body_rd_en,
    output logic [                      13:0] body_rd_word,
    input  logic [                      31:0] body_rd_data,
    // The source rows: read and written through one address, never both in one cycle.
    output logic                              src_rd_en,
    output logic                              src_wr_en,
    output logic [           SOURCE_BITS-1:0] src_row,
    output logic [                      13:0] src_word,
    input  logic [                      31:0] src_rd_data,
    output logic [                       3:0] src_wr_strb,
    output logic [                      31:0] src_wr_data,
    // The repair rows: read and written through one address, never both in one cycle.
    output logic                              rep_rd_en,
    output logic                              rep_wr_en,
    output logic [           REPAIR_BITS-1:0] rep_index,
    output logic [                      13:0] rep_word,
    input  logic [                      31:0] rep_rd_data,
    output logic [                       3:0] rep_wr_strb,
    output logic [                      31:0] rep_wr_data
);

    // The operations, the values of `op`.
    localparam logic [1:0] OP_BEGIN = 2'd0;  // tx_block_begin
    localparam logic [1:0] OP_SET_SOURCE = 2'd1;  // tx_block_set_source
    localparam logic [1:0] OP_ADD_SOURCE = 2'd2;  // tx_block_add_source

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath
    localparam int unsigned I_BITS = $clog2(cds_edge_pkg::RS_R_MAX + 1);  // i runs up to R

    // The sizes the C's channel must have (constants.h), checked when the design is built. The
    // Reed-Solomon module makes rs_init's check of K and R.
    if (K > $bits(key_rows)) begin : g_key_rows_check
        $error("tx_block: K must be at most the bits of key_rows");
    end
    if (PAYLOAD_BYTES < cds_edge_pkg::SYMBOL_HEADER_BYTES || PAYLOAD_BYTES > 65535) begin : g_size_check
        $error("tx_block: PAYLOAD_BYTES must be SYMBOL_HEADER_BYTES to 65535");
    end

    // The C's channel->k and channel->r, as wide as the counters they are compared with.
    localparam logic [J_BITS-1:0] k = J_BITS'(K);
    localparam logic [I_BITS-1:0] r = I_BITS'(R);

    // How the module works. Each operation is a few states, in the order of its C function.
    // OP_BEGIN writes zeros over the repairs, a word in each cycle. OP_SET_SOURCE runs
    // symbol_make on the chosen source row, then marks the row if it is a key row.
    // OP_ADD_SOURCE runs rs_encode_add on the next source, then counts it. The two memories'
    // ports are given to whichever of these is running.
    typedef enum logic [3:0] {
        S_IDLE,         // waiting for start
        // tx_block_begin
        S_BEGIN,        // block->block_id = block_id; block->sources_added = 0; block->key_rows = 0;
        S_BEGIN_CLEAR,  // for (i < channel->r) memset(block->symbols[channel->k + i], 0, payload_bytes);
        // tx_block_set_source
        S_SET_CHECK,    // if (row >= channel->k) return;
        S_SET_MAKE,     // symbol_make(block->symbols[row], channel->payload_bytes, type, body, length);
        S_SET_WAIT,     // ... until done
        S_SET_MARK,     // if (type == T_KEY) block->key_rows |= UINT32_C(1) << row;
        // tx_block_add_source
        S_ADD_CHECK,    // unsigned j = block->sources_added; if (j >= channel->k) return;
        S_ADD_ENCODE,   // rs_encode_add(rs, j, block->symbols[j], repair, channel->payload_bytes);
        S_ADD_WAIT,     // ... until done
        S_ADD_COUNT,    // block->sources_added = j + 1;
        S_DONE          // the last cycle
    } state_t;

    state_t state;
    logic [63:0] block_id_r;  // block_id_in, held from start
    logic [J_BITS-1:0] row_r;  // row, held from start
    logic [7:0] type_r;  // symbol_type, held from start
    logic [15:0] length_r;  // length, held from start
    logic [I_BITS-1:0] i;  // which repair is being cleared: the C's loop variable
    logic [16:0] b;  // the first byte of the word being cleared, a multiple of 4

    // symbol_make, for OP_SET_SOURCE.
    logic make_busy;
    logic make_done;
    logic make_wr_en;
    logic [13:0] make_wr_word;
    logic [3:0] make_wr_strb;
    logic [31:0] make_wr_data;

    // rs_encode_add, for OP_ADD_SOURCE.
    logic encode_busy;
    logic encode_done;
    logic encode_src_rd_en;
    logic [13:0] encode_src_rd_word;
    logic encode_rep_rd_en;
    logic encode_rep_wr_en;
    logic [REPAIR_BITS-1:0] encode_rep_index;
    logic [13:0] encode_rep_word;
    logic [3:0] encode_rep_wr_strb;
    logic [31:0] encode_rep_wr_data;

    always_ff @(posedge clk) begin
        if (rst) begin
            state <= S_IDLE;
            sources_added <= 0;
            key_rows <= 0;
        end else begin
            case (state)
                S_IDLE: begin
                    if (start) begin
                        // Keep the inputs for the whole operation, as the C's arguments are kept.
                        block_id_r <= block_id_in;
                        row_r <= row;
                        type_r <= symbol_type;
                        length_r <= length;
                        case (op)
                            OP_BEGIN: state <= S_BEGIN;
                            OP_SET_SOURCE: state <= S_SET_CHECK;
                            OP_ADD_SOURCE: state <= S_ADD_CHECK;
                            default: state <= S_DONE;  // no such operation: nothing is done
                        endcase
                    end
                end

                // tx_block_begin
                S_BEGIN: begin
                    block_id <= block_id_r;  // C: block->block_id = block_id;
                    sources_added <= 0;  // C: block->sources_added = 0;
                    key_rows <= 0;  // C: block->key_rows = 0;
                    i <= 0;  // C: for (unsigned i = 0; ...
                    b <= 0;
                    if (0 < r) begin  // C: i < channel->r;
                        state <= S_BEGIN_CLEAR;
                    end else begin
                        state <= S_DONE;
                    end
                end
                S_BEGIN_CLEAR: begin
                    // The outputs below write zeros to the word at byte b of repair i. Then move on
                    // four bytes: to the next word, or to the next repair after the last word.
                    // C: memset(block->symbols[channel->k + i], 0, channel->payload_bytes);
                    if (32'(b) + WORD_BYTES < PAYLOAD_BYTES) begin
                        b <= b + 17'(WORD_BYTES);
                    end else begin
                        b <= 0;
                        i <= i + 1;  // C: i++
                        if (i + 1 < r) begin  // C: i < channel->r;
                            state <= S_BEGIN_CLEAR;
                        end else begin
                            state <= S_DONE;
                        end
                    end
                end

                // tx_block_set_source
                S_SET_CHECK: begin
                    if (row_r >= k) begin  // C: if (row >= channel->k) return;
                        state <= S_DONE;
                    end else begin
                        state <= S_SET_MAKE;
                    end
                end
                S_SET_MAKE: begin
                    // The outputs below start symbol_make, on source row row_r.
                    assert (!make_busy);
                    state <= S_SET_WAIT;
                end
                S_SET_WAIT: begin
                    if (make_done) begin
                        state <= S_SET_MARK;
                    end
                end
                S_SET_MARK: begin
                    if (type_r == 8'(cds_edge_pkg::T_KEY)) begin  // C: if (type == T_KEY)
                        // C: block->key_rows |= UINT32_C(1) << row;
                        key_rows[row_r[SOURCE_BITS-1:0]] <= 1;
                    end
                    state <= S_DONE;
                end

                // tx_block_add_source
                S_ADD_CHECK: begin
                    // C: unsigned j = block->sources_added; if (j >= channel->k) return;
                    if (sources_added >= k) begin
                        state <= S_DONE;
                    end else begin
                        state <= S_ADD_ENCODE;
                    end
                end
                S_ADD_ENCODE: begin
                    // The outputs below start rs_encode_add, on source row sources_added.
                    assert (!encode_busy);
                    state <= S_ADD_WAIT;
                end
                S_ADD_WAIT: begin
                    if (encode_done) begin
                        state <= S_ADD_COUNT;
                    end
                end
                S_ADD_COUNT: begin
                    sources_added <= sources_added + 1;  // C: block->sources_added = j + 1;
                    state <= S_DONE;
                end

                S_DONE: begin
                    state <= S_IDLE;
                end
                default: begin  // the unused values of the state register
                    state <= S_IDLE;
                end
            endcase
        end
    end

    assign busy = state != S_IDLE;
    assign done = state == S_DONE;

    // C: symbol_make(block->symbols[row], channel->payload_bytes, type, body, length);
    symbol_make #(
        .PAYLOAD_BYTES(PAYLOAD_BYTES)
    ) u_symbol_make (
        .clk           (clk),
        .rst           (rst),
        .start         (state == S_SET_MAKE),
        .symbol_type   (type_r),
        .length        (length_r),
        .busy          (make_busy),
        .done          (make_done),
        .body_rd_en    (body_rd_en),
        .body_rd_word  (body_rd_word),
        .body_rd_data  (body_rd_data),
        .symbol_wr_en  (make_wr_en),
        .symbol_wr_word(make_wr_word),
        .symbol_wr_strb(make_wr_strb),
        .symbol_wr_data(make_wr_data)
    );

    // The C's array repair[] has no counterpart: rs_encode_add gives the repair's number, i, and
    // the repair memory holds row K + i of the C at its row i.
    // C: rs_encode_add(rs, j, block->symbols[j], repair, channel->payload_bytes);
    rs_encode_add #(
        .K(K),
        .R(R)
    ) u_rs_encode_add (
        .clk        (clk),
        .rst        (rst),
        .start      (state == S_ADD_ENCODE),
        .j          (sources_added),
        .length     (16'(PAYLOAD_BYTES)),
        .busy       (encode_busy),
        .done       (encode_done),
        .src_rd_en  (encode_src_rd_en),
        .src_rd_word(encode_src_rd_word),
        .src_rd_data(src_rd_data),
        .rep_rd_en  (encode_rep_rd_en),
        .rep_wr_en  (encode_rep_wr_en),
        .rep_index  (encode_rep_index),
        .rep_word   (encode_rep_word),
        .rep_rd_data(rep_rd_data),
        .rep_wr_strb(encode_rep_wr_strb),
        .rep_wr_data(encode_rep_wr_data)
    );

    // The source memory: symbol_make writes row row_r, rs_encode_add reads row sources_added.
    always_comb begin
        src_rd_en   = encode_src_rd_en;
        src_wr_en   = make_wr_en;
        src_wr_strb = make_wr_strb;
        src_wr_data = make_wr_data;
        if (make_wr_en) begin
            src_row  = row_r[SOURCE_BITS-1:0];
            src_word = make_wr_word;
        end else begin
            src_row  = sources_added[SOURCE_BITS-1:0];
            src_word = encode_src_rd_word;
        end
    end

    // The repair memory: tx_block_begin writes zeros, rs_encode_add reads and writes. A byte of a
    // repair's last word past the symbol's end is not written.
    always_comb begin
        if (state == S_BEGIN_CLEAR) begin
            rep_rd_en = 0;
            rep_wr_en = 1;
            rep_index = REPAIR_BITS'(i);
            rep_word = 14'(b / WORD_BYTES);
            rep_wr_data = 0;
            for (int unsigned n = 0; n < WORD_BYTES; n++) begin
                rep_wr_strb[n] = 32'(b) + n < PAYLOAD_BYTES;
            end
        end else begin
            rep_rd_en = encode_rep_rd_en;
            rep_wr_en = encode_rep_wr_en;
            rep_index = encode_rep_index;
            rep_word = encode_rep_word;
            rep_wr_data = encode_rep_wr_data;
            rep_wr_strb = encode_rep_wr_strb;
        end
    end

endmodule
