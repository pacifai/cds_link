// rs_encode_add.sv: adds one source symbol into the Reed-Solomon repairs.
//
// Purpose:   The Reed-Solomon code protects a block of K source symbols with R repair symbols, so
//            that the receiver can rebuild the block from any K of the K + R. A repair symbol is
//            a sum, in GF(2^8), of the K sources, each multiplied by its own coefficient of the
//            code's matrix C. This module adds one source's share to every repair:
//            repair[i] ^= C[i][j] * source, for i = 0 to R - 1. Once it has run for each of the
//            K sources of a block, the repairs are complete.
// Use:       The caller clears the repairs before the first source of a block. For each source
//            it pulses `start` with `j` (which source) and `length` (the bytes in a symbol), and
//            waits for `done`. The source and the repairs are in memories outside the module.
// Copies:    core/primitives/src/rs.c: rs_init, rs_encode_add; core/primitives/src/gf256.c:
//            gf_mul_add_row.
// Spec:      PROTOCOL-edge.md 1, 5.2.
// Tested by: tb_rs_encode_add.cpp: rs_vectors.h, from the Python; random inputs compared with the
//            C function on the same inputs, source by source and against rs_encode.
// Timing:    Each 32-bit word of a repair takes two cycles: one to read the source word and the
//            repair word, one to write the repair word back. The time depends only on j, K, R and
//            length, never on the bytes.
// Differs:   rs_init's check of k and r is a check at elaboration. Its matrix C is not stored:
//            the entry C[i][j] is computed when it is needed, by gf256_pkg::rs_cauchy, from the
//            same formula.
//            rs_encode's memset of the repairs is not here: the caller clears the repairs
//            before it adds the first source of a block.
//            gf_mul_add_row works on a 32-bit word at a time, four bytes in one step. Bytes of
//            the last word past `length` are read but not written (their strobes are off), so
//            their values do not matter and do not change.
//            j and length are taken at start and held, as the C's arguments are.
//
// Written: Phase 1 of docs/FPGA-PLAN-edge.md.

module rs_encode_add #(
    parameter int unsigned K = cds_edge_pkg::TX_K,  // rs->k: source symbols per block
    parameter int unsigned R = cds_edge_pkg::TX_R,  // rs->r: repair symbols per block
    // Widths of j (it may hold RS_K_MAX itself, which is past every source) and of rep_index.
    localparam int unsigned J_BITS = $clog2(cds_edge_pkg::RS_K_MAX + 1),
    localparam int unsigned REPAIR_BITS = $clog2(cds_edge_pkg::RS_R_MAX)
) (
    input  logic                   clk,
    input  logic                   rst,
    input  logic                   start,
    input  logic [     J_BITS-1:0] j,            // which source, 0 to K - 1
    input  logic [           15:0] length,       // bytes per symbol
    output logic                   busy,
    output logic                   done,
    // The source symbol, read only.
    output logic                   src_rd_en,
    output logic [           13:0] src_rd_word,
    input  logic [           31:0] src_rd_data,
    // The repair symbols, read and written through one address, never both in one cycle.
    output logic                   rep_rd_en,
    output logic                   rep_wr_en,
    output logic [REPAIR_BITS-1:0] rep_index,    // which repair, 0 to R - 1
    output logic [           13:0] rep_word,
    input  logic [           31:0] rep_rd_data,
    output logic [            3:0] rep_wr_strb,  // one bit per byte of rep_wr_data
    output logic [           31:0] rep_wr_data
);

    // The check of k and r that rs_init makes when the C starts, made here when the design is built:
    // a K or R outside the limits stops the build.
    // C: if (k < 1 || k > RS_K_MAX || m < k || m - k > RS_R_MAX) return false;
    if (K < 1 || K > cds_edge_pkg::RS_K_MAX || R > cds_edge_pkg::RS_R_MAX) begin : g_rs_init_check
        $error("rs_encode_add: K must be 1 to RS_K_MAX and R at most RS_R_MAX, as rs_init requires");
    end

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath
    localparam int unsigned I_BITS = $clog2(cds_edge_pkg::RS_R_MAX + 1);  // i runs up to R

    // The C's k and r, as wide as the counters they are compared with.
    localparam logic [J_BITS-1:0] k = J_BITS'(K);
    localparam logic [I_BITS-1:0] r = I_BITS'(R);

    // How the module works. It takes the repairs one at a time (the C's loop over i). For each one
    // it first computes the eight multiples of the coefficient C[i][j], in one cycle. It then goes
    // through the symbol a 32-bit word (four bytes) at a time, two cycles per word: one cycle to
    // read the source word and the repair word, and one to write the repair word back with the
    // source's share added. Each state below is one of these steps, with the C that it copies.
    // Elsewhere, a comment that starts with "C:" gives the C line that an RTL line copies.
    typedef enum logic [2:0] {
        S_IDLE,       // waiting for start
        S_CHECK_J,    // if (j >= rs->k) return;
        S_REPAIR,     // for (unsigned i = 0; i < rs->r; i++)
        S_MULTIPLES,  // gf_mul_add_row: multiple[bit] = gf_mul_bitwise(c, (uint8_t)(1u << bit));
        S_READ,       // gf_mul_add_row: uint8_t x = src[b], and dest[b], for the four bytes of a word
        S_WRITE,      // gf_mul_add_row: dest[b] ^= product; for the four bytes of the word
        S_DONE        // the last cycle
    } state_t;

    state_t                   state;
    logic   [J_BITS-1:0]      j_r;  // j, held from start
    logic   [      15:0]      length_r;  // length, held from start
    logic   [I_BITS-1:0]      i;  // which repair: the C's loop variable
    logic   [      16:0]      b;  // the first byte of the word, a multiple of 4; up to 65,536
    logic   [       7:0][7:0] multiple;  // multiple[bit] = C[i][j] * 2^bit

    always_ff @(posedge clk) begin
        if (rst) begin
            state <= S_IDLE;
        end else begin
            case (state)
                S_IDLE: begin
                    if (start) begin
                        // Keep j and length for the whole operation, as the C's arguments are kept.
                        j_r <= j;
                        length_r <= length;
                        state <= S_CHECK_J;
                    end
                end
                S_CHECK_J: begin
                    if (j_r >= k) begin  // C: if (j >= rs->k) return;
                        state <= S_DONE;
                    end else begin
                        i <= 0;  // C: for (unsigned i = 0; ...
                        state <= S_REPAIR;
                    end
                end
                S_REPAIR: begin
                    if (i < r) begin  // C: i < rs->r;
                        state <= S_MULTIPLES;
                    end else begin
                        state <= S_DONE;
                    end
                end
                S_MULTIPLES: begin
                    // The eight multiples of this repair's coefficient, C[i][j]. S_WRITE uses them for
                    // every byte of the symbol.
                    // C: gf_mul_add_row(repair[i], source, rs->C[i][j], length): its first loop.
                    multiple <= gf256_pkg::gf_multiples(gf256_pkg::rs_cauchy(K, 32'(i), 32'(j_r)));
                    b <= 0;  // C: for (size_t b = 0; b < length; b++)
                    if (0 < length_r) begin
                        state <= S_READ;
                    end else begin
                        i <= i + 1;  // a symbol of no bytes: on to the next repair
                        state <= S_REPAIR;
                    end
                end
                S_READ: begin
                    // The read. In this state the outputs below address both memories, and the
                    // source word and the repair word arrive in the next cycle.
                    // C: uint8_t x = src[b]
                    state <= S_WRITE;
                end
                S_WRITE: begin
                    // The write. In this state the outputs below hold the new repair word and write
                    // it. Then move on four bytes: to the next word, or to the next repair after the
                    // last word.
                    // C: dest[b] ^= product; and b++, for four bytes.
                    b <= b + 17'(WORD_BYTES);
                    if (b + 17'(WORD_BYTES) < 17'(length_r)) begin
                        state <= S_READ;
                    end else begin
                        i <= i + 1;  // the next repair
                        state <= S_REPAIR;
                    end
                end
                S_DONE: begin
                    state <= S_IDLE;
                end
                default: begin  // the one unused value of the state register
                    state <= S_IDLE;
                end
            endcase
        end
    end

    assign busy = state != S_IDLE;
    assign done = state == S_DONE;

    // Both memories are read at word b / 4 in S_READ; the repair is written there in S_WRITE.
    assign src_rd_en = state == S_READ;
    assign src_rd_word = 14'(b / WORD_BYTES);
    assign rep_rd_en = state == S_READ;
    assign rep_wr_en = state == S_WRITE;
    assign rep_index = REPAIR_BITS'(i);
    assign rep_word = 14'(b / WORD_BYTES);

    // The new repair word: each of its four bytes is the old repair byte XOR C[i][j] * the source
    // byte. This is gf_mul_add_row's second loop, for the four bytes b ... b+3 of the word. A byte at
    // or past length is not written (its strobe is 0): the C's loop stops at b < length.
    always_comb begin
        for (int n = 0; n < WORD_BYTES; n++) begin
            rep_wr_data[8*n+:8] =
                gf256_pkg::gf_mul_add_byte(rep_rd_data[8*n+:8], multiple, src_rd_data[8*n+:8]);
            rep_wr_strb[n] = 32'(b) + n < 32'(length_r);
        end
    end

endmodule
