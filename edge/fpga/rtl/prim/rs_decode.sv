// rs_decode.sv: rebuilds a block's source symbols, by Gauss-Jordan elimination in the C's steps.
//
// Purpose:   The receiving side of the Reed-Solomon code. A block is K source symbols and R
//            repair symbols, and any K of the K + R are enough to rebuild the K sources. This
//            module rebuilds the sources that did not arrive, from the symbols that did.
// Use:       Put the symbols that arrived in the symbol memory, each in its own slot. Pulse
//            `start` with `present` (one bit per symbol: 1 if it arrived) and `length` (the
//            bytes in a symbol). When `done` pulses, `ok` is 1 if the block was rebuilt, and
//            each missing source is then in its slot. `ok` is 0 if fewer than K symbols arrived.
// Copies:    core/primitives/src/rs.c: rs_init, rs_decode, invert, copy_source;
//            core/primitives/src/gf256.c: gf_mul_add_row, gf_inv.
// Spec:      PROTOCOL-edge.md 1, 5.2.
// Tested by: tb_rs_decode.cpp: rs_vectors.h, from the Python; random inputs compared with the C
//            function on the same inputs: every loss of one or two symbols, random losses of up
//            to R, and more than R.
// Timing:    The matrix steps take one cycle per entry. Each 32-bit word of a rebuilt source
//            takes three cycles per term: read the word of the received symbol, read the word of
//            the source being rebuilt, write that word back. The time depends on which symbols
//            are present and on length, never on the bytes.
// Differs:   The decode is in place, as when the C is called with out[j] the slot of symbol j:
//            copy_source then copies nothing, so received sources are not touched.
//            The C's array `use` is `use_symbol`, because `use` is a keyword in SystemVerilog.
//            The C's matrix `M` is `matrix`, because M is the parameter, the C's rs->m.
//            The matrix is in registers, not in a memory: it holds the code's coefficients,
//            which are public, and no symbol byte. It is K rows of 2K bytes, and use_symbol K
//            entries, where the C sizes both for RS_K_MAX.
//            rs_init's check of k and r is a check at elaboration. Its matrix C is not stored:
//            an entry is computed when it is needed, by gf256_pkg::rs_cauchy.
//            invert multiplies with gf_mul_bitwise where the C uses gf_mul (by tables); the
//            products are the same. Its row swap is one step per column, with no variable t.
//            gf_mul_add_row works on a 32-bit word at a time, four bytes in one step, and the
//            memset on a word at a time. Bytes of the last word past `length` are not written
//            (their strobes are off), so their values do not matter and do not change.
//            The symbol memory has one address for reading and writing, so a word of
//            gf_mul_add_row takes three cycles: the source word and the destination word are
//            read one after the other.
//            present (the C's symbol[i] != NULL) and length are taken at start and held, as
//            the C's arguments are. ok is the C's return value.
//
// Written: Phase 1 of docs/FPGA-PLAN-edge.md.

module rs_decode #(
    parameter  int unsigned K          = cds_edge_pkg::RX_K,             // rs->k: source symbols per block
    parameter  int unsigned R          = cds_edge_pkg::RX_R,             // rs->r: repair symbols per block
    parameter  int unsigned M          = K + R,                          // rs->m: symbols per block
    localparam int unsigned INDEX_BITS = $clog2(cds_edge_pkg::RS_M_MAX)  // width of sym_index
) (
    input  logic                  clk,
    input  logic                  rst,
    input  logic                  start,
    input  logic [         M-1:0] present,      // bit i: symbol i was received (symbol[i] != NULL)
    input  logic [          15:0] length,       // bytes per symbol
    output logic                  busy,
    output logic                  done,
    output logic                  ok,           // the C's return value
    // The symbols of the block, read and written through one address, never both in one cycle.
    output logic                  sym_rd_en,
    output logic                  sym_wr_en,
    output logic [INDEX_BITS-1:0] sym_index,    // which symbol, 0 to M - 1
    output logic [          13:0] sym_word,
    input  logic [          31:0] sym_rd_data,
    output logic [           3:0] sym_wr_strb,  // one bit per byte of sym_wr_data
    output logic [          31:0] sym_wr_data
);

    // The check of k and r that rs_init makes when the C starts, made here when the design is built:
    // a K, R or M outside the limits stops the build.
    // C: if (k < 1 || k > RS_K_MAX || m < k || m - k > RS_R_MAX) return false;
    if (K < 1 || K > cds_edge_pkg::RS_K_MAX || R > cds_edge_pkg::RS_R_MAX || M != K + R)
    begin : g_rs_init_check
        $error("rs_decode: K must be 1 to RS_K_MAX, R at most RS_R_MAX and M = K + R, as rs_init requires");
    end

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath
    // Counters of symbols (i, found, t, j, col, pivot, row) run up to m; c runs up to 2 * k.
    localparam int unsigned COUNT_BITS = $clog2(cds_edge_pkg::RS_M_MAX + 1);
    localparam int unsigned COLUMN_BITS = $clog2(2 * cds_edge_pkg::RS_K_MAX + 1);

    // The C's k, m and 2 * k, as wide as the counters they are compared with.
    localparam logic [COUNT_BITS-1:0] k = COUNT_BITS'(K);
    localparam logic [COUNT_BITS-1:0] m = COUNT_BITS'(M);
    localparam logic [COLUMN_BITS-1:0] two_k = COLUMN_BITS'(2 * K);

    // How the module works, in the C's four steps.
    //
    //   1. Choose. Take the first K symbols that are present (S_CHOOSE, S_FOUND). If all K sources
    //      are among them, there is nothing to rebuild (S_FAST).
    //   2. Build. Each symbol that arrived is a known combination of the K sources: a source is
    //      itself, and a repair is one row of the code's matrix C. The K chosen combinations are
    //      the rows of a K x K matrix A. S_BUILD writes A into the left half of `matrix` and the
    //      identity matrix into the right half.
    //   3. Invert. Gauss-Jordan elimination turns the left half into the identity, one column at
    //      a time, and the same row operations turn the right half into the inverse of A (S_COL
    //      to S_CLEAR). The inverse says how to combine the chosen symbols into each source.
    //   4. Rebuild. For each source that did not arrive, clear its slot and add each chosen symbol
    //      into it, multiplied by its entry of the inverse (S_OUT_ROW to S_WRITE). This goes
    //      through a symbol a 32-bit word at a time, as rs_encode_add.sv does.
    //
    // The trailing comments in the list of states are the C's lines. Elsewhere, a comment that
    // starts with "C:" gives the C line that an RTL line copies.
    typedef enum logic [4:0] {
        S_IDLE,         // waiting for start
        // rs_decode: choose the k lowest-indexed symbols that are present.
        S_CHOOSE,       // for (i = 0; i < rs->m && found < k; i++) if (symbol[i] != NULL) use[found++] = i;
        S_FOUND,        // if (found < k) return false;
        S_FAST,         // if (use[k - 1] == k - 1) { copy_source(...) for each j; return true; }
        S_BUILD,        // M[t][j] = use[t] < k ? (use[t] == j ? 1 : 0) : rs->C[use[t] - k][j];
                        // M[t][k + j] = (t == j) ? 1 : 0;
        // invert(M, k):
        S_COL,          // for (unsigned col = 0; col < k; col++)
        S_PIVOT,        // while (pivot < k && M[pivot][col] == 0) pivot++;
        S_PIVOT_CHECK,  // if (pivot == k) return false; if (pivot != col)
        S_SWAP,         // t = M[col][c]; M[col][c] = M[pivot][c]; M[pivot][c] = t;
        S_INV,          // uint8_t inv = gf_inv(M[col][col]);
        S_SCALE,        // M[col][c] = gf_mul(inv, M[col][c]);
        S_ROW,          // for (unsigned row = 0; row < k; row++) uint8_t f = M[row][col];
        S_ROW_CHECK,    // if (row != col && f != 0)
        S_CLEAR,        // M[row][c] ^= gf_mul(f, M[col][c]);
        // rs_decode: out[row] = sum over t of A^-1[row][t] * received[t].
        S_OUT_ROW,      // for (unsigned row = 0; row < k; row++) if (symbol[row] != NULL) continue;
        S_MEMSET,       // memset(dest, 0, length);
        S_TERM,         // for (unsigned t = 0; t < k; t++)
        S_MULTIPLES,    // gf_mul_add_row: multiple[bit] = gf_mul_bitwise(c, (uint8_t)(1u << bit));
        S_READ_SRC,     // gf_mul_add_row: uint8_t x = src[b], for the four bytes of a word
        S_READ_DEST,    // gf_mul_add_row: dest[b], for the four bytes of the word
        S_WRITE,        // gf_mul_add_row: dest[b] ^= product; for the four bytes of the word
        S_DONE          // the last cycle
    } state_t;

    state_t state;
    // present, held from start, with a bit for each value of a counter: bits m and up are 0.
    logic [cds_edge_pkg::RS_M_MAX:0] present_r;
    logic [15:0] length_r;  // length, held from start
    logic [K-1:0][COUNT_BITS-1:0] use_symbol;  // C: unsigned use[RS_K_MAX];
    logic [K-1:0][2*K-1:0][7:0] matrix;  // C: uint8_t M[RS_K_MAX][2 * RS_K_MAX];
    // The C's loop variables and locals, under the C's names.
    logic [COUNT_BITS-1:0] found;
    logic [COUNT_BITS-1:0] i;
    logic [COUNT_BITS-1:0] t;
    logic [COUNT_BITS-1:0] j;
    logic [COUNT_BITS-1:0] col;
    logic [COUNT_BITS-1:0] pivot;
    logic [COUNT_BITS-1:0] row;
    logic [COLUMN_BITS-1:0] c;
    logic [7:0] inv;
    logic [7:0] f;
    logic [7:0][7:0] multiple;  // multiple[bit] = M[row][k + t] * 2^bit
    logic [16:0] b;  // the first byte of the word, a multiple of 4; up to 65,536
    logic [31:0] src_word;  // the word of symbol use[t] at b

    always_ff @(posedge clk) begin
        if (rst) begin
            state <= S_IDLE;
            ok <= 0;
        end else begin
            case (state)
                S_IDLE: begin
                    if (start) begin
                        // Keep present and length for the whole operation, as the C's arguments are
                        // kept.
                        present_r <= (cds_edge_pkg::RS_M_MAX + 1)'(present);
                        length_r <= length;
                        ok <= 0;
                        found <= 0;
                        i <= 0;  // C: for (unsigned i = 0; ...
                        state <= S_CHOOSE;
                    end
                end

                // --- rs_decode: choose use[] ------------------------------------------------------
                S_CHOOSE: begin
                    // Go through the symbols in order, one per cycle, and note the first K that are
                    // present.
                    if (i < m && found < k) begin
                        if (present_r[i]) begin  // C: if (symbol[i] != NULL)
                            use_symbol[found] <= i;  // C: use[found++] = i;
                            found <= found + 1;
                        end
                        i <= i + 1;
                    end else begin
                        state <= S_FOUND;
                    end
                end
                S_FOUND: begin
                    if (found < k) begin  // C: if (found < k) return false;
                        ok <= 0;
                        state <= S_DONE;
                    end else begin
                        state <= S_FAST;
                    end
                end
                S_FAST: begin
                    // Fast path: every source is present (use[] is then exactly 0 ... k-1).
                    // C: if (use[k - 1] == k - 1) ... return true;
                    if (use_symbol[K-1] == k - 1) begin
                        // C: copy_source(out[j], symbol[j], length), which copies nothing in place.
                        ok <= 1;
                        state <= S_DONE;
                    end else begin
                        t <= 0;  // C: for (unsigned t = 0; ...
                        j <= 0;  // C: for (unsigned j = 0; ...
                        state <= S_BUILD;
                    end
                end

                // --- rs_decode: build M = [ A | I ] -----------------------------------------------
                S_BUILD: begin
                    // One entry of each half per cycle. Row t of A describes chosen symbol use[t]: for
                    // a source, a 1 in that source's column and 0 elsewhere; for a repair, its row
                    // of the code's matrix C. The right half starts as the identity.
                    // C: M[t][j] = use[t] < k ? (use[t] == j ? 1 : 0) : rs->C[use[t] - k][j];
                    if (use_symbol[t] < k) begin
                        matrix[t][j] <= (use_symbol[t] == j) ? 1 : 0;
                    end else begin
                        matrix[t][j] <= gf256_pkg::rs_cauchy(K, 32'(use_symbol[t] - k), 32'(j));
                    end
                    matrix[t][K+32'(j)] <= (t == j) ? 1 : 0;  // C: M[t][k + j] = (t == j) ? 1 : 0;
                    if (j + 1 < k) begin  // C: j++; j < k;
                        j <= j + 1;
                    end else if (t + 1 < k) begin  // C: t++; t < k;
                        j <= 0;
                        t <= t + 1;
                    end else begin
                        col   <= 0;  // C: invert(M, k): for (unsigned col = 0; ...
                        state <= S_COL;
                    end
                end

                // --- invert(M, k) -----------------------------------------------------------------
                S_COL: begin
                    if (col < k) begin
                        pivot <= col;
                        state <= S_PIVOT;
                    end else begin
                        // Every column is done: the right half of the matrix is now the inverse.
                        // C: return true; then rs_decode goes on: for (unsigned row = 0; ...
                        row   <= 0;
                        state <= S_OUT_ROW;
                    end
                end
                S_PIVOT: begin
                    // Find a row at or below `col` with a non-zero entry in this column.
                    // C: while (pivot < k && M[pivot][col] == 0)
                    if (pivot < k && matrix[pivot][col] == 0) begin
                        pivot <= pivot + 1;
                    end else begin
                        state <= S_PIVOT_CHECK;
                    end
                end
                S_PIVOT_CHECK: begin
                    // If there is no such row, the matrix has no inverse. That cannot happen with
                    // this code, but it is checked, as in the C. Otherwise the row found is swapped
                    // into place, unless it is in place already.
                    if (pivot == k) begin  // C: if (pivot == k) return false;
                        ok <= 0;
                        state <= S_DONE;
                    end else if (pivot != col) begin
                        c <= 0;  // C: for (unsigned c = 0; ...
                        state <= S_SWAP;
                    end else begin
                        state <= S_INV;
                    end
                end
                S_SWAP: begin
                    // Swap the two rows, one entry per cycle. Both assignments read the old values,
                    // so the C's temporary t is not needed.
                    // C: uint8_t t = M[col][c]; M[col][c] = M[pivot][c]; M[pivot][c] = t;
                    matrix[col][c]   <= matrix[pivot][c];
                    matrix[pivot][c] <= matrix[col][c];
                    if (c + 1 < two_k) begin  // C: c++; c < 2 * k;
                        c <= c + 1;
                    end else begin
                        state <= S_INV;
                    end
                end
                S_INV: begin
                    // Scale the pivot row so the pivot becomes 1.
                    inv <= gf256_pkg::gf_inv(matrix[col][col]);  // C: uint8_t inv = gf_inv(M[col][col]);
                    c <= 0;  // C: for (unsigned c = 0; ...
                    state <= S_SCALE;
                end
                S_SCALE: begin
                    // One entry of the pivot row per cycle.
                    // C: M[col][c] = gf_mul(inv, M[col][c]);
                    matrix[col][c] <= gf256_pkg::gf_mul_bitwise(inv, matrix[col][c]);
                    if (c + 1 < two_k) begin  // C: c++; c < 2 * k;
                        c <= c + 1;
                    end else begin
                        row   <= 0;  // C: for (unsigned row = 0; ...
                        state <= S_ROW;
                    end
                end
                S_ROW: begin
                    // Clear this column in every other row.
                    if (row < k) begin
                        f <= matrix[row][col];  // C: uint8_t f = M[row][col];
                        state <= S_ROW_CHECK;
                    end else begin
                        col   <= col + 1;
                        state <= S_COL;
                    end
                end
                S_ROW_CHECK: begin
                    // The pivot row itself is skipped, and so is a row that already has 0 here.
                    if (row != col && f != 0) begin
                        c <= 0;  // C: for (unsigned c = 0; ...
                        state <= S_CLEAR;
                    end else begin
                        row   <= row + 1;
                        state <= S_ROW;
                    end
                end
                S_CLEAR: begin
                    // Subtract f times the pivot row from this row, one entry per cycle. In this
                    // field, subtracting is XOR.
                    // C: M[row][c] ^= gf_mul(f, M[col][c]);
                    matrix[row][c] <= matrix[row][c] ^ gf256_pkg::gf_mul_bitwise(f, matrix[col][c]);
                    if (c + 1 < two_k) begin  // C: c++; c < 2 * k;
                        c <= c + 1;
                    end else begin
                        row   <= row + 1;
                        state <= S_ROW;
                    end
                end

                // --- rs_decode: rebuild each missing source ---------------------------------------
                S_OUT_ROW: begin
                    // A source that arrived is left as it is. A source that did not is rebuilt: its
                    // slot is cleared (S_MEMSET), and each chosen symbol is then added into it.
                    if (row < k) begin
                        if (present_r[row]) begin
                            // C: if (symbol[row] != NULL) {
                            // C:     copy_source(dest, symbol[row], length); continue; }
                            // In place, copy_source copies nothing.
                            row <= row + 1;
                        end else begin
                            b <= 0;  // C: memset(dest, 0, length), a word at a time from byte 0
                            t <= 0;  // C: for (unsigned t = 0; ...
                            if (0 < length_r) begin
                                state <= S_MEMSET;
                            end else begin
                                state <= S_TERM;
                            end
                        end
                    end else begin
                        ok <= 1;  // C: return true;
                        state <= S_DONE;
                    end
                end
                S_MEMSET: begin
                    // Clear the slot, one word per cycle: the outputs below write zeros to word b / 4
                    // of symbol `row`.
                    // C: memset(dest, 0, length);
                    if (b + 17'(WORD_BYTES) < 17'(length_r)) begin
                        b <= b + 17'(WORD_BYTES);
                    end else begin
                        state <= S_TERM;
                    end
                end
                S_TERM: begin
                    // The next chosen symbol to add in, or after the last the next source.
                    if (t < k) begin
                        state <= S_MULTIPLES;
                    end else begin
                        row   <= row + 1;
                        state <= S_OUT_ROW;
                    end
                end
                S_MULTIPLES: begin
                    // The eight multiples of this term's coefficient, which is entry [row][t] of the
                    // inverse.
                    // C: gf_mul_add_row(dest, symbol[use[t]], M[row][k + t], length): its first loop.
                    multiple <= gf256_pkg::gf_multiples(matrix[row][K+32'(t)]);
                    b <= 0;  // C: for (size_t b = 0; b < length; b++)
                    if (0 < length_r) begin
                        state <= S_READ_SRC;
                    end else begin
                        t <= t + 1;
                        state <= S_TERM;
                    end
                end
                S_READ_SRC: begin
                    // Read a word of chosen symbol use[t]. It arrives in the next cycle.
                    // C: uint8_t x = src[b]
                    state <= S_READ_DEST;
                end
                S_READ_DEST: begin
                    // Keep the word that has just arrived, and read the same word of the source
                    // being rebuilt. The memory has one address, so the two reads take two cycles.
                    // C: dest[b]
                    src_word <= sym_rd_data;
                    state <= S_WRITE;
                end
                S_WRITE: begin
                    // The write. In this state the outputs below hold the new word and write it. Then
                    // move on four bytes: to the next word, or to the next term after the last word.
                    // C: dest[b] ^= product; and b++, for four bytes.
                    b <= b + 17'(WORD_BYTES);
                    if (b + 17'(WORD_BYTES) < 17'(length_r)) begin
                        state <= S_READ_SRC;
                    end else begin
                        t <= t + 1;
                        state <= S_TERM;
                    end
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

    // The symbol memory: symbol use[t] is read in S_READ_SRC; symbol row is read in S_READ_DEST and
    // written in S_MEMSET and S_WRITE, always at word b / 4.
    assign sym_rd_en = state == S_READ_SRC || state == S_READ_DEST;
    assign sym_wr_en = state == S_MEMSET || state == S_WRITE;
    assign sym_index = (state == S_READ_SRC) ? INDEX_BITS'(use_symbol[t]) : INDEX_BITS'(row);
    assign sym_word = 14'(b / WORD_BYTES);

    // The word that is written, bytes b ... b+3 of the symbol. For the memset it is zeros. Otherwise
    // each byte is the old byte XOR the coefficient times the byte of the chosen symbol, which is
    // gf_mul_add_row's second loop. A byte at or past length is not written (its strobe is 0): the
    // C's loops stop at b < length.
    always_comb begin
        for (int n = 0; n < WORD_BYTES; n++) begin
            if (state == S_MEMSET) begin
                sym_wr_data[8*n+:8] = 0;
            end else begin
                sym_wr_data[8*n+:8] =
                    gf256_pkg::gf_mul_add_byte(sym_rd_data[8*n+:8], multiple, src_word[8*n+:8]);
            end
            sym_wr_strb[n] = 32'(b) + n < 32'(length_r);
        end
    end

endmodule
