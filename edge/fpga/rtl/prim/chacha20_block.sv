// chacha20_block.sv: one ChaCha20 block, one quarter round per cycle.
//
// Purpose:   ChaCha20 turns a 32-byte key, a 32-bit block counter and a 12-byte nonce into a
//            64-byte block that looks random to anyone without the key. The AEAD XORs such
//            blocks with the message to encrypt it, and takes the Poly1305 key from one.
// Use:       Pulse `start` with the key, the counter and the nonce. `done` pulses 82 cycles
//            later, and `block` then holds the 64 bytes until the next start or a `wipe`.
// Copies:    core/primitives/src/chacha20.c: chacha20_block.
// Spec:      PROTOCOL-edge.md 1 (RFC 8439).
// Tested by: tb_chacha20_block.cpp: the RFC 8439 vectors, random inputs compared with the C
//            function on the same inputs, and the handshake. tb_chacha20_block_ref.cpp: the same
//            comparison with an independent core added (ref/README.md). aead_vectors.h, from the
//            Python, through aead_chacha20poly1305.sv.
// Differs:   - Names. The C's array `initial` is `initial_state` here, because `initial` is a
//              keyword in SystemVerilog.
//            - Rounds. The C's ten double rounds are done at one quarter round per cycle. Two
//              counters keep the place: `i`, the C's loop index, and `quarter`, which says which of
//              the loop's eight QUARTER_ROUND lines comes next.
//            - The last loop. The C adds the initial state back and stores the 16 words in one
//              loop. Here that loop is one cycle.
//            - The output. The C writes the block to its caller's array. Here `block` is an output
//              register that keeps its value until the next start. A `wipe` pulse clears it; this
//              is for the callers whose C wipes its copy of the block (block0 in compute_tag, and
//              the keystream in chacha20_xor).
//
// Written: Phase 1 of docs/FPGA-PLAN-edge.md.

module chacha20_block (
    input  logic                                            clk,
    input  logic                                            rst,
    input  logic                                            start,    // one-cycle pulse, ignored while busy
    input  logic                                            wipe,     // one-cycle pulse: clears block
    input  logic [  8*cds_edge_pkg::CHACHA20_KEY_BYTES-1:0] key,      // sampled at start
    input  logic [                                    31:0] counter,  // sampled at start
    input  logic [8*cds_edge_pkg::CHACHA20_NONCE_BYTES-1:0] nonce,    // sampled at start
    output logic                                            busy,
    output logic                                            done,
    output logic [8*cds_edge_pkg::CHACHA20_BLOCK_BYTES-1:0] block
);

    // The C's loops: 16 state words, 10 double rounds of 8 quarter rounds each.
    localparam int unsigned STATE_WORDS = 16;  // C: uint32_t initial[16], x[16];
    localparam int unsigned DOUBLE_ROUNDS = 10;  // C: for (int i = 0; i < 10; i++)
    localparam int unsigned QUARTER_ROUNDS = 8;  // the eight QUARTER_ROUND lines in the loop

    // RFC 8439 2.3: the first four state words, "expand 32-byte k" in ASCII, little-endian.
    localparam logic [31:0] CONSTANT0 = 32'h61707865;
    localparam logic [31:0] CONSTANT1 = 32'h3320646e;
    localparam logic [31:0] CONSTANT2 = 32'h79622d32;
    localparam logic [31:0] CONSTANT3 = 32'h6b206574;

    // How the module works. The cipher's state is 16 words of 32 bits. The module fills them from
    // the constant, the key, the counter and the nonce, mixes them in 20 rounds, and adds the
    // starting values back. A round is four quarter rounds, and a quarter round mixes four of the
    // 16 words. The C does all of this in one call; the module takes one clock cycle for each
    // quarter round:
    //
    //     IDLE         waits for start, and then loads the 16 words
    //     ROUNDS       80 cycles: one quarter round in each
    //     ADD_INITIAL  1 cycle: block = the mixed words + the starting words; both are then cleared
    //     DONE         1 cycle: done is high and block holds the result
    //
    // A comment that starts with "C:" gives the C lines that a step copies.
    typedef enum logic [1:0] {
        IDLE,
        ROUNDS,       // the twenty rounds, one quarter round per cycle
        ADD_INITIAL,  // block = x + initial, then the secure_zero of x and initial
        DONE
    } state_t;

    state_t state;
    logic [31:0] initial_state[STATE_WORDS];  // the C's `initial`: the 16 starting words
    logic [31:0] x[STATE_WORDS];
    logic [$clog2(DOUBLE_ROUNDS)-1:0] i;  // the C's loop index: the double round
    logic [$clog2(QUARTER_ROUNDS)-1:0] quarter;  // which QUARTER_ROUND line of the loop

    // rotl32 of bytes.h: `value` rotated left by `shift` bits.
    function automatic logic [31:0] rotl32(input logic [31:0] value, input int unsigned shift);
        return (value << shift) | (value >> (32 - shift));
    endfunction

    // Which four of the 16 words this cycle's quarter round mixes. Seen as a square of four rows of
    // four words, numbered 0 to 15 row by row, the first four quarter rounds each mix one column
    // and the last four each mix one diagonal. The order is that of the eight QUARTER_ROUND lines
    // in the C's loop, and each trailing comment gives that line's arguments.
    logic [3:0] index_a, index_b, index_c, index_d;
    always_comb begin
        case (quarter)
            // Columns.
            0: {index_a, index_b, index_c, index_d} = {4'd0, 4'd4, 4'd8, 4'd12};  // x[0], x[4], x[8],  x[12]
            1: {index_a, index_b, index_c, index_d} = {4'd1, 4'd5, 4'd9, 4'd13};  // x[1], x[5], x[9],  x[13]
            2: {index_a, index_b, index_c, index_d} = {4'd2, 4'd6, 4'd10, 4'd14};  // x[2], x[6], x[10], x[14]
            3: {index_a, index_b, index_c, index_d} = {4'd3, 4'd7, 4'd11, 4'd15};  // x[3], x[7], x[11], x[15]
            // Diagonals.
            4: {index_a, index_b, index_c, index_d} = {4'd0, 4'd5, 4'd10, 4'd15};  // x[0], x[5], x[10], x[15]
            5: {index_a, index_b, index_c, index_d} = {4'd1, 4'd6, 4'd11, 4'd12};  // x[1], x[6], x[11], x[12]
            6: {index_a, index_b, index_c, index_d} = {4'd2, 4'd7, 4'd8, 4'd13};  // x[2], x[7], x[8],  x[13]
            7: {index_a, index_b, index_c, index_d} = {4'd3, 4'd4, 4'd9, 4'd14};  // x[3], x[4], x[9],  x[14]
        endcase
    end

    // The quarter round itself, the C's macro QUARTER_ROUND(a, b, c, d). It takes the four chosen
    // words and gives their new values in a, b, c and d. It has four steps, each of them an add, an
    // XOR and a rotation, which are the four lines of the macro, written here one statement per
    // line. All of it is combinational: the new values are ready within the cycle.
    logic [31:0] a, b, c, d;
    always_comb begin
        a = x[index_a];
        b = x[index_b];
        c = x[index_c];
        d = x[index_d];
        a += b;
        d ^= a;
        d = rotl32(d, 16);
        c += d;
        b ^= c;
        b = rotl32(b, 12);
        a += b;
        d ^= a;
        d = rotl32(d, 8);
        c += d;
        b ^= c;
        b = rotl32(b, 7);
    end

    assign busy = state != IDLE;
    assign done = state == DONE;

    always_ff @(posedge clk) begin
        if (rst) begin
            state   <= IDLE;
            i       <= 0;
            quarter <= 0;
            block   <= 0;
            for (int w = 0; w < STATE_WORDS; w++) begin
                initial_state[w] <= 0;
                x[w]             <= 0;
            end
        end else begin
            // A wipe pulse clears the output. It stands for the secure_zero with which the C's
            // caller clears its copy of the block.
            if (wipe) begin
                block <= 0;
            end
            case (state)
                IDLE: begin
                    if (start) begin
                        // Load the 16 starting words into both arrays: four words of the constant,
                        // eight of the key, the counter, and three of the nonce. Taking 32 bits of
                        // `key` or `nonce` at a time is the C's load_u32_le, by the byte order of
                        // convention 3.
                        // C: initial[0..3] = the constant; initial[4 + i] = load_u32_le(key + 4 * i);
                        // C: initial[12] = counter; initial[13 + i] = load_u32_le(nonce + 4 * i);
                        // C: memcpy(x, initial, sizeof x);
                        initial_state[0] <= CONSTANT0;
                        initial_state[1] <= CONSTANT1;
                        initial_state[2] <= CONSTANT2;
                        initial_state[3] <= CONSTANT3;
                        x[0]             <= CONSTANT0;
                        x[1]             <= CONSTANT1;
                        x[2]             <= CONSTANT2;
                        x[3]             <= CONSTANT3;
                        for (int w = 0; w < 8; w++) begin
                            initial_state[4+w] <= key[8*4*w+:32];
                            x[4+w]             <= key[8*4*w+:32];
                        end
                        initial_state[12] <= counter;
                        x[12]             <= counter;
                        for (int w = 0; w < 3; w++) begin
                            initial_state[13+w] <= nonce[8*4*w+:32];
                            x[13+w]             <= nonce[8*4*w+:32];
                        end
                        i       <= 0;
                        quarter <= 0;
                        state   <= ROUNDS;
                    end
                end
                ROUNDS: begin
                    // One quarter round: store the four mixed words, and move on to the next
                    // quarter round. After the eighth, one pass of the C's loop is complete, and
                    // after the tenth pass the rounds are over.
                    // C: for (int i = 0; i < 10; i++) { QUARTER_ROUND(...) x 8 }
                    x[index_a] <= a;
                    x[index_b] <= b;
                    x[index_c] <= c;
                    x[index_d] <= d;
                    quarter    <= quarter + 1;
                    if (32'(quarter) == QUARTER_ROUNDS - 1) begin
                        i <= i + 1;
                        if (32'(i) == DOUBLE_ROUNDS - 1) begin
                            state <= ADD_INITIAL;
                        end
                    end
                end
                ADD_INITIAL: begin
                    // Add each starting word to its mixed word, and store the 16 sums as the 64
                    // bytes of the block. Without this addition the rounds could be run backward
                    // from the block. Then clear both arrays, as the C does.
                    // C: store_u32_le(block + 4 * i, x[i] + initial[i]);
                    // C: secure_zero(x, sizeof x); secure_zero(initial, sizeof initial);
                    for (int w = 0; w < STATE_WORDS; w++) begin
                        block[8*4*w+:32] <= x[w] + initial_state[w];
                        x[w]             <= 0;
                        initial_state[w] <= 0;
                    end
                    state <= DONE;
                end
                default: begin  // DONE: one cycle, then wait for the next start
                    state <= IDLE;
                end
            endcase
        end
    end

endmodule
