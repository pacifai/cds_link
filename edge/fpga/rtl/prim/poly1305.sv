// poly1305.sv: the Poly1305 authenticator, one 32-bit multiply per cycle.
//
// Purpose:   Poly1305 computes a 16-byte tag from a message and a 32-byte key that is used for
//            that one message only. Without the key, a valid tag for a changed message can be
//            guessed only with negligible probability, so a tag that matches shows that a packet
//            is as its sender made it. The AEAD uses it for that.
// Use:       Pulse `init` with the key. Hand over the message in 16-byte blocks, one at a time:
//            `block` with `block_valid`, while `block_ready` is high. Only the last block may
//            hold fewer than 16 bytes (`block_bytes`). Then pulse `finish`. `done` pulses when
//            `tag` holds the tag. A block takes 34 cycles and the finish 19.
// Copies:    core/primitives/src/poly1305.c: poly1305_init, absorb, poly1305_update,
//            poly1305_final.
// Spec:      PROTOCOL-edge.md 1 (RFC 8439).
// Tested by: tb_poly1305.cpp: the RFC 8439 vectors, random inputs compared with the C function on
//            the same inputs, and the handshake. tb_poly1305_ref.cpp: the same comparison with an
//            independent core added (ref/README.md). aead_vectors.h, from the Python, through
//            aead_chacha20poly1305.sv.
// Differs:   - Framing. In the C, poly1305_update cuts the message into 16-byte blocks, with
//              ctx->block and ctx->block_used. Here the caller does that: it hands over one block
//              at a time. Only the last block before `finish` may be shorter than 16 bytes. A short
//              block is padded and absorbed when it arrives, which is what poly1305_final does
//              before its carries, and an assertion checks that no block follows it. Each block is
//              copied into `absorb_block`, the C's ctx->block.
//            - Multiplying. The 25 products of the C's absorb are computed one per cycle, in the
//              C's order, and summed into d0..d4. The C's s1..s4 (r1 * 5 ... r4 * 5) are computed
//              when a product needs them.
//            - Carries. Each line of carries in absorb and in poly1305_final takes one cycle.
//            - The tag. The C writes the tag to its caller's array. Here `tag` is an output
//              register, kept until the next `finish` and cleared by a `wipe` pulse.
//            - Wiping. Where the C's secure_zero clears ctx, the RTL also clears its working
//              registers (d, c, g, w, f), which in the C are local variables on the stack.
//
// Written: Phase 1 of docs/FPGA-PLAN-edge.md.

module poly1305 (
    input  logic                                                clk,
    input  logic                                                rst,
    input  logic                                                init,         // one-cycle pulse
    input  logic [      8*cds_edge_pkg::POLY1305_KEY_BYTES-1:0] key,          // sampled at init
    input  logic                                                block_valid,
    input  logic [    8*cds_edge_pkg::POLY1305_BLOCK_BYTES-1:0] block,
    input  logic [$clog2(cds_edge_pkg::POLY1305_BLOCK_BYTES):0] block_bytes,  // 1 to 16
    output logic                                                block_ready,  // takes init, a block or finish
    input  logic                                                finish,       // one-cycle pulse
    input  logic                                                wipe,         // one-cycle pulse: clears tag
    output logic                                                done,
    output logic [      8*cds_edge_pkg::POLY1305_TAG_BYTES-1:0] tag
);

    localparam int unsigned POLY1305_BLOCK_BYTES = cds_edge_pkg::POLY1305_BLOCK_BYTES;

    // The sizes of the C's context, poly1305_t. The numbers r and h have 130 bits, and are kept as
    // five limbs of 26 bits each: a limb is one piece of a long number, and limb n holds bits 26n to
    // 26n + 25. s is four 32-bit words.
    typedef logic [2:0] limb_t;
    localparam limb_t LIMBS = 5;
    localparam int unsigned S_WORDS = 4;

    // RFC 8439 2.5 (poly1305-donna-32): the limb size, and the masks that clamp r while splitting
    // it into limbs. Clamping clears 22 fixed bits of r, as the RFC requires.
    localparam int unsigned LIMB_BITS = 26;
    localparam logic [31:0] LIMB_MASK = 32'h3ffffff;
    localparam logic [31:0] CLAMP_R0 = 32'h3ffffff;
    localparam logic [31:0] CLAMP_R1 = 32'h3ffff03;
    localparam logic [31:0] CLAMP_R2 = 32'h3ffc0ff;
    localparam logic [31:0] CLAMP_R3 = 32'h3f03fff;
    localparam logic [31:0] CLAMP_R4 = 32'h00fffff;

    // How the module works. All arithmetic is modulo the prime p = 2^130 - 5.
    //
    //   - The key is two 16-byte numbers: r (bytes 0 to 15, clamped) and s (bytes 16 to 31).
    //   - A running value h starts at 0.
    //   - For each 16-byte block of the message, the block is read as a number m, with one extra 1
    //     bit just above its last byte, and h becomes (h + m) * r mod p. This is the C's absorb, and
    //     the five ABSORB states below: an addition, 25 products of limbs at one per cycle, and the
    //     carries.
    //   - The tag is (h + s) mod 2^128. This is poly1305_final, and the FINAL states below: h is
    //     reduced below p, added to s, and stored; then everything is cleared.
    //
    // Because 2^130 = 5 (mod p), whatever passes above bit 129 comes back in at the bottom,
    // multiplied by 5. That is where every "* 5" below comes from.
    //
    // A comment that starts with "C:" gives the C lines that a step copies.
    typedef enum logic [4:0] {
        IDLE,
        ABSORB_ADD,         // h += m
        ABSORB_MULTIPLY,    // d0..d4, one product per cycle
        ABSORB_CARRY_D,     // the five partial-carry lines from d0..d4
        ABSORB_WRAP,        // C: h0 += c * 5;
        ABSORB_CARRY_H0,    // C: c = h0 >> LIMB_BITS; h0 &= LIMB_MASK; h1 += c;
        FINAL_CARRY_H1,     // the full carry, one line per cycle
        FINAL_CARRY_H2,
        FINAL_CARRY_H3,
        FINAL_CARRY_H4,
        FINAL_CARRY_H0,
        FINAL_G0,           // g = h + 5 - 2^130, one line per cycle
        FINAL_G1,
        FINAL_G2,
        FINAL_G3,
        FINAL_G4,
        FINAL_SELECT,       // h = g if h >= p, else h
        FINAL_REPACK,       // w0..w3
        FINAL_ADD_S,        // tag = (h + s) mod 2^128, one word per cycle
        FINAL_STORE,        // C: store_u32_le(tag + ...)
        FINAL_SECURE_ZERO,  // C: secure_zero(ctx, sizeof *ctx);
        DONE
    } state_t;

    state_t state;

    // The context, poly1305_t: r and s from the key, and the running value h.
    logic [31:0] r[LIMBS];
    logic [31:0] s[S_WORDS];
    logic [31:0] h[LIMBS];
    logic [8*POLY1305_BLOCK_BYTES-1:0] absorb_block;  // ctx->block, padded if short
    logic full_block;  // absorb's argument
    logic short_block_absorbed;  // a short last block was absorbed

    // The local variables of absorb and poly1305_final: d, the five sums of products; c, a carry;
    // g, the value h - p; w, the four words of the tag; f, a 64-bit sum.
    logic [63:0] d[LIMBS];
    logic [31:0] c;
    logic [31:0] g[LIMBS];
    logic [31:0] w[S_WORDS];
    logic [63:0] f;
    limb_t row;  // ABSORB_MULTIPLY: d_row; ABSORB_CARRY_D: the line from d_row
    limb_t term;  // ABSORB_MULTIPLY: the product of h_term
    logic [1:0] word;  // FINAL_ADD_S: w_word

    // The block as absorb reads it. A block of fewer than 16 bytes is padded as poly1305_final
    // pads ctx->block: a byte of value 1 just after the last message byte, then zeros. That byte is
    // the extra 1 bit of a short block.
    // C: ctx->block[ctx->block_used++] = 1; then the memset of the rest to 0.
    logic [8*POLY1305_BLOCK_BYTES-1:0] padded_block;
    always_comb begin
        for (int n = 0; n < POLY1305_BLOCK_BYTES; n++) begin
            if (n < 32'(block_bytes)) begin
                padded_block[8*n+:8] = block[8*n+:8];
            end else if (n == 32'(block_bytes)) begin
                padded_block[8*n+:8] = 1;
            end else begin
                padded_block[8*n+:8] = 0;
            end
        end
    end

    // One product of h * r. The C multiplies the five limbs of h by the five limbs of r in five
    // lines, where s1 to s4 are r1 * 5 to r4 * 5 (the terms that would pass 2^130, brought back):
    // C: d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
    // C: d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
    // C: d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
    // C: d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
    // C: d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
    // The module computes one of these 25 products per cycle: `row` is the line and `term` the
    // product within the line. In line d_row, h_term multiplies r_(row - term) if term <= row, and
    // otherwise s_(row - term + 5) = r_(row - term + 5) * 5. The 3-bit index wraps to the right
    // limb.
    logic [31:0] multiplier;
    logic [63:0] product;
    always_comb begin
        if (term <= row) begin
            multiplier = r[row-term];
        end else begin
            multiplier = r[row-term+LIMBS] * 5;
        end
        product = 64'(h[term]) * 64'(multiplier);
    end

    // What d_row holds above its low 26 bits, to be carried into the next limb.
    // C: c = (uint32_t)(d_row >> LIMB_BITS);
    logic [31:0] carry_d;
    assign carry_d = 32'(d[row] >> LIMB_BITS);

    // One word of the addition h + s that gives the tag, with the carry from the word below, which
    // is the top half of f.
    // C: f = (uint64_t)w_word + ctx->s[word] + (f >> 32);
    logic [63:0] sum_s;
    assign sum_s = 64'(w[word]) + 64'(s[word]) + (word == 0 ? 64'(0) : f >> 32);

    // poly1305_final's choice between h and g = h - p, as two masks. select_g is all ones if g4 did
    // not borrow, which means h >= p and g is the reduced value. Otherwise select_h is all ones.
    // Masks are used, not a branch, so that the time does not depend on h.
    logic [31:0] select_g, select_h;
    assign select_g = (g[4] >> 31) - 1;
    assign select_h = ~select_g;

    assign block_ready = state == IDLE;
    assign done = state == DONE;

    always_ff @(posedge clk) begin
        if (block_ready) begin
            // Only one of init, a block and finish at a time.
            assert (32'(init) + 32'(block_valid) + 32'(finish) <= 1);
            if (block_valid) begin
                // A short block is only the last before finish.
                assert (!short_block_absorbed);
                assert (block_bytes >= 1 && 32'(block_bytes) <= POLY1305_BLOCK_BYTES);
            end
        end
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            state                <= IDLE;
            tag                  <= 0;
            absorb_block         <= 0;
            full_block           <= 0;
            short_block_absorbed <= 0;
            c                    <= 0;
            f                    <= 0;
            row                  <= 0;
            term                 <= 0;
            word                 <= 0;
            for (int n = 0; n < 32'(LIMBS); n++) begin
                r[n] <= 0;
                h[n] <= 0;
                d[n] <= 0;
                g[n] <= 0;
            end
            for (int n = 0; n < S_WORDS; n++) begin
                s[n] <= 0;
                w[n] <= 0;
            end
        end else begin
            if (wipe) begin
                tag <= 0;
            end
            case (state)
                IDLE: begin
                    if (init) begin
                        // poly1305_init. r is the first 16 bytes of the key, clamped, and read
                        // directly into its five 26-bit limbs: each line takes 32 bits of the key
                        // from a byte position, shifts the limb's first bit down to bit 0, and
                        // masks. The masks are the clamp and the limb split combined.
                        // C: ctx->r[0] = (load_u32_le(key + 0))       & 0x3ffffff;
                        // C: ctx->r[1] = (load_u32_le(key + 3) >> 2)  & 0x3ffff03;
                        // C: ctx->r[2] = (load_u32_le(key + 6) >> 4)  & 0x3ffc0ff;
                        // C: ctx->r[3] = (load_u32_le(key + 9) >> 6)  & 0x3f03fff;
                        // C: ctx->r[4] = (load_u32_le(key + 12) >> 8) & 0x00fffff;
                        r[0] <= (key[8*0+:32]) & CLAMP_R0;
                        r[1] <= (key[8*3+:32] >> 2) & CLAMP_R1;
                        r[2] <= (key[8*6+:32] >> 4) & CLAMP_R2;
                        r[3] <= (key[8*9+:32] >> 6) & CLAMP_R3;
                        r[4] <= (key[8*12+:32] >> 8) & CLAMP_R4;
                        // s is the last 16 bytes of the key, as four words.
                        // C: ctx->s[i] = load_u32_le(key + 16 + 4 * i);
                        for (int n = 0; n < 4; n++) begin
                            s[n] <= key[8*(16+4*n)+:32];
                        end
                        // The running value starts at 0.
                        // C: memset(ctx->h, 0, sizeof ctx->h); ctx->block_used = 0;
                        for (int n = 0; n < 32'(LIMBS); n++) begin
                            h[n] <= 0;
                        end
                        short_block_absorbed <= 0;
                    end else if (block_valid) begin
                        // Take a block and start to absorb it. For a 16-byte block this is the
                        // absorb(ctx, data, true) of poly1305_update. For a shorter last block it is
                        // the absorb(ctx, ctx->block, false) of poly1305_final, on the padded block.
                        absorb_block         <= padded_block;
                        full_block           <= 32'(block_bytes) == POLY1305_BLOCK_BYTES;
                        short_block_absorbed <= 32'(block_bytes) != POLY1305_BLOCK_BYTES;
                        state                <= ABSORB_ADD;
                    end else if (finish) begin
                        // Start poly1305_final.
                        state <= FINAL_CARRY_H1;
                    end
                end

                // absorb ----------------------------------------------------------------------
                ABSORB_ADD: begin
                    // h += m: the block is split into five 26-bit limbs and added to h limb by
                    // limb. The top limb holds bits 104 and up, so the block's last three bytes fill
                    // its bits 0 to 23, and the extra 1 bit of a full block (2^128) is its bit 24.
                    // C: h0 += (load_u32_le(block + 0))       & LIMB_MASK;
                    // C: h1 += (load_u32_le(block + 3) >> 2)  & LIMB_MASK;
                    // C: h2 += (load_u32_le(block + 6) >> 4)  & LIMB_MASK;
                    // C: h3 += (load_u32_le(block + 9) >> 6)  & LIMB_MASK;
                    h[0]  <= h[0] + ((absorb_block[8*0+:32]) & LIMB_MASK);
                    h[1]  <= h[1] + ((absorb_block[8*3+:32] >> 2) & LIMB_MASK);
                    h[2]  <= h[2] + ((absorb_block[8*6+:32] >> 4) & LIMB_MASK);
                    h[3]  <= h[3] + ((absorb_block[8*9+:32] >> 6) & LIMB_MASK);
                    // C: h4 += (load_u32_le(block + 12) >> 8) | ((uint32_t)full_block << 24);
                    h[4]  <= h[4] + ((absorb_block[8*12+:32] >> 8) | (32'(full_block) << 24));
                    row   <= 0;
                    term  <= 0;
                    state <= ABSORB_MULTIPLY;
                end
                ABSORB_MULTIPLY: begin
                    // h * r: the 25 products, one per cycle (see `product` above). Product `term`
                    // of line `row` is added into d[row]; the first product of a line replaces what
                    // d[row] held before.
                    // C: d_row = (uint64_t)h0 * ... + ... + (uint64_t)h4 * ...;
                    d[row] <= (term == 0) ? product : d[row] + product;
                    if (term == LIMBS - 1) begin
                        term <= 0;
                        if (row == LIMBS - 1) begin
                            row   <= 0;
                            state <= ABSORB_CARRY_D;
                        end else begin
                            row <= row + 1;
                        end
                    end else begin
                        term <= term + 1;
                    end
                end
                ABSORB_CARRY_D: begin
                    // The partial carry, one sum per cycle from d0 to d4: the low 26 bits of the sum
                    // become the limb of h, and the rest is carried into the next sum. The carry out
                    // of d4 stays in c for the next state.
                    // C: c = (uint32_t)(d0 >> LIMB_BITS); h0 = (uint32_t)d0 & LIMB_MASK; d1 += c;
                    // C: ... the same for d1, d2 and d3 ...
                    // C: c = (uint32_t)(d4 >> LIMB_BITS); h4 = (uint32_t)d4 & LIMB_MASK;
                    c      <= carry_d;
                    h[row] <= 32'(d[row]) & LIMB_MASK;
                    if (row == LIMBS - 1) begin
                        state <= ABSORB_WRAP;
                    end else begin
                        d[row+1] <= d[row+1] + 64'(carry_d);
                        row      <= row + 1;
                    end
                end
                ABSORB_WRAP: begin
                    // The carry out of the top limb passes 2^130, so it comes back into the bottom
                    // limb multiplied by 5.
                    h[0]  <= h[0] + c * 5;
                    state <= ABSORB_CARRY_H0;
                end
                ABSORB_CARRY_H0: begin
                    // That addition can take h0 past 26 bits: carry the excess into h1. The block is
                    // now absorbed. h1 may keep a small excess, which the next block absorbs.
                    // C: c = h0 >> LIMB_BITS; h0 &= LIMB_MASK; h1 += c;
                    c     <= h[0] >> LIMB_BITS;
                    h[0]  <= h[0] & LIMB_MASK;
                    h[1]  <= h[1] + (h[0] >> LIMB_BITS);
                    state <= IDLE;
                end

                // poly1305_final -------------------------------------------------------------
                // Full carry, so that each limb is below 2^26 and h < 2 * p. Five states, one carry
                // each: from h1 up to h4, from h4 around to h0 (times 5), and from h0 to h1.
                FINAL_CARRY_H1: begin
                    // C: c = h1 >> LIMB_BITS; h1 &= LIMB_MASK; h2 += c;
                    c     <= h[1] >> LIMB_BITS;
                    h[1]  <= h[1] & LIMB_MASK;
                    h[2]  <= h[2] + (h[1] >> LIMB_BITS);
                    state <= FINAL_CARRY_H2;
                end
                FINAL_CARRY_H2: begin
                    // C: c = h2 >> LIMB_BITS; h2 &= LIMB_MASK; h3 += c;
                    c     <= h[2] >> LIMB_BITS;
                    h[2]  <= h[2] & LIMB_MASK;
                    h[3]  <= h[3] + (h[2] >> LIMB_BITS);
                    state <= FINAL_CARRY_H3;
                end
                FINAL_CARRY_H3: begin
                    // C: c = h3 >> LIMB_BITS; h3 &= LIMB_MASK; h4 += c;
                    c     <= h[3] >> LIMB_BITS;
                    h[3]  <= h[3] & LIMB_MASK;
                    h[4]  <= h[4] + (h[3] >> LIMB_BITS);
                    state <= FINAL_CARRY_H4;
                end
                FINAL_CARRY_H4: begin
                    // C: c = h4 >> LIMB_BITS; h4 &= LIMB_MASK; h0 += c * 5;
                    c     <= h[4] >> LIMB_BITS;
                    h[4]  <= h[4] & LIMB_MASK;
                    h[0]  <= h[0] + (h[4] >> LIMB_BITS) * 5;
                    state <= FINAL_CARRY_H0;
                end
                FINAL_CARRY_H0: begin
                    // C: c = h0 >> LIMB_BITS; h0 &= LIMB_MASK; h1 += c;
                    c     <= h[0] >> LIMB_BITS;
                    h[0]  <= h[0] & LIMB_MASK;
                    h[1]  <= h[1] + (h[0] >> LIMB_BITS);
                    state <= FINAL_G0;
                end
                // Reduce to h mod p. h is below 2 * p, so the answer is either h or h - p. These five
                // states compute g = h - p = h + 5 - 2^130, one limb each; FINAL_SELECT then keeps g
                // if it did not go negative (h >= p), and h otherwise.
                FINAL_G0: begin
                    // C: g0 = h0 + 5; c = g0 >> LIMB_BITS; g0 &= LIMB_MASK;
                    c     <= (h[0] + 5) >> LIMB_BITS;
                    g[0]  <= (h[0] + 5) & LIMB_MASK;
                    state <= FINAL_G1;
                end
                FINAL_G1: begin
                    // C: g1 = h1 + c; c = g1 >> LIMB_BITS; g1 &= LIMB_MASK;
                    c     <= (h[1] + c) >> LIMB_BITS;
                    g[1]  <= (h[1] + c) & LIMB_MASK;
                    state <= FINAL_G2;
                end
                FINAL_G2: begin
                    // C: g2 = h2 + c; c = g2 >> LIMB_BITS; g2 &= LIMB_MASK;
                    c     <= (h[2] + c) >> LIMB_BITS;
                    g[2]  <= (h[2] + c) & LIMB_MASK;
                    state <= FINAL_G3;
                end
                FINAL_G3: begin
                    // C: g3 = h3 + c; c = g3 >> LIMB_BITS; g3 &= LIMB_MASK;
                    c     <= (h[3] + c) >> LIMB_BITS;
                    g[3]  <= (h[3] + c) & LIMB_MASK;
                    state <= FINAL_G4;
                end
                FINAL_G4: begin
                    // Subtracting 2^130 is subtracting bit 26 of the top limb (4 * 26 + 26 = 130).
                    // C: g4 = h4 + c - (1u << LIMB_BITS);
                    g[4]  <= h[4] + c - (1 << LIMB_BITS);
                    state <= FINAL_SELECT;
                end
                FINAL_SELECT: begin
                    // Keep g if h >= p, and h otherwise, by the two masks defined above.
                    // C: h_n = (h_n & select_h) | (g_n & select_g);
                    for (int n = 0; n < 32'(LIMBS); n++) begin
                        h[n] <= (h[n] & select_h) | (g[n] & select_g);
                    end
                    state <= FINAL_REPACK;
                end
                FINAL_REPACK: begin
                    // Repack the low 128 bits of h, held as 26-bit limbs, as four 32-bit words (the
                    // C's w0 to w3, by the same four expressions).
                    w[0]  <= h[0] | (h[1] << 26);
                    w[1]  <= (h[1] >> 6) | (h[2] << 20);
                    w[2]  <= (h[2] >> 12) | (h[3] << 14);
                    w[3]  <= (h[3] >> 18) | (h[4] << 8);
                    word  <= 0;
                    state <= FINAL_ADD_S;
                end
                FINAL_ADD_S: begin
                    // tag = (h + s) mod 2^128: s is added one word per cycle, and each word's carry
                    // goes into the next word. The carry out of the top word is dropped, which is
                    // the "mod 2^128".
                    // C: f = (uint64_t)w0 + ctx->s[0];             w0 = (uint32_t)f;
                    // C: f = (uint64_t)w1 + ctx->s[1] + (f >> 32); w1 = (uint32_t)f;   and so on to w3
                    f       <= sum_s;
                    w[word] <= 32'(sum_s);
                    word    <= word + 1;
                    if (32'(word) == S_WORDS - 1) begin
                        state <= FINAL_STORE;
                    end
                end
                FINAL_STORE: begin
                    // The four words become the 16 bytes of the tag.
                    // C: store_u32_le(tag + 0, w0); ... store_u32_le(tag + 12, w3);
                    for (int n = 0; n < S_WORDS; n++) begin
                        tag[8*4*n+:32] <= w[n];
                    end
                    state <= FINAL_SECURE_ZERO;
                end
                FINAL_SECURE_ZERO: begin
                    // Clear the key and everything computed from it. The C clears its context here.
                    // The RTL clears its working registers as well, which in the C are locals left on
                    // the stack.
                    // C: secure_zero(ctx, sizeof *ctx);
                    for (int n = 0; n < 32'(LIMBS); n++) begin
                        r[n] <= 0;
                        h[n] <= 0;
                        d[n] <= 0;
                        g[n] <= 0;
                    end
                    for (int n = 0; n < S_WORDS; n++) begin
                        s[n] <= 0;
                        w[n] <= 0;
                    end
                    absorb_block         <= 0;
                    full_block           <= 0;
                    short_block_absorbed <= 0;
                    c                    <= 0;
                    f                    <= 0;
                    state                <= DONE;
                end
                default: begin  // DONE: one cycle, then ready for the next init
                    state <= IDLE;
                end
            endcase
        end
    end

endmodule
