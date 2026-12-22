// sha256.sv: SHA-256.
//
// Purpose:   SHA-256 turns a message of any length into a 32-byte digest. The key derivation
//            (hkdf_sha256.sv) is built on it.
// Use:       Pulse `init`. Hand over the message as 32-bit words: a word is taken in each cycle
//            in which `in_valid` and `in_ready` are both high, and only the last word may hold
//            fewer than four bytes (`in_bytes`). Then give `finish` while `in_ready` is high.
//            `done` pulses when `digest` holds the digest. Timing, below, has the details.
// Copies:    core/primitives/src/sha256.c: compress, sha256_init, sha256_update, sha256_final.
// Spec:      PROTOCOL-edge.md 2.2.
// Tested by: tb_sha256.cpp: the FIPS 180-4 and NIST examples of test_sha256.c, random messages of
//            many lengths compared with the C function on the same inputs, and the handshake.
//            tb_sha256_ref.cpp: the same comparison with an independent core added (ref/README.md),
//            and the cycle counts. kdf_vectors.h, from the Python, through hkdf_sha256.sv.
// Differs:   - Input. The C takes the message through calls of sha256_update, each of any length.
//              Here the message arrives as 32-bit words that hold 1 to 4 bytes each. Only the last
//              word of a message may hold fewer than 4 bytes; an assertion checks this.
//            - The block buffer. Every block passes through the block buffer. The C compresses
//              whole blocks straight from the caller's data.
//            - The schedule. The C computes all 64 schedule words before the rounds. Here W[t] is
//              computed in round t, and only the last 16 words are kept, the word of round t at
//              index t % 16.
//            - The length. The C computes bit_length first and stores it later. Here bit_length is
//              not a register: total_bytes * 8 is computed at the point where it is stored. The
//              result is the same, because total_bytes does not change between those two points of
//              the C.
//            - Names. The C's Sigma0, Sigma1, sigma0 and sigma1 are big_sigma0, big_sigma1,
//              small_sigma0 and small_sigma1 here, because Verilator's lint rejects names that
//              differ only in case.
//            - Wiping. a to h and t are local variables on the stack in the C. Here they are
//              registers, and they are cleared together with W after each block.
// Timing:    - init. It starts a hash. It is taken in IDLE and in UPDATE. It is ignored while a
//              block is being compressed and while the hash is being finished.
//            - in_ready. It is high while the module can take words. A word is taken in a cycle in
//              which in_valid and in_ready are both high, and finish is taken in a cycle in which
//              finish and in_ready are both high. The caller must not give both in one cycle; an
//              assertion checks this.
//            - A block. It takes 66 cycles to compress: 1 to load a to h, 64 for the rounds, and 1
//              to add the result into the state.
//            - done. It is high for one cycle, the first cycle in which digest holds the digest.
//              digest keeps that value until the next done or a wipe.
//
// Written: Phase 1 of docs/FPGA-PLAN-edge.md.

module sha256 (
    input  logic                                           clk,
    input  logic                                           rst,
    input  logic                                           init,      // pulse: sha256_init
    input  logic                                           in_valid,  // a word for sha256_update
    input  logic [                                   31:0] in_data,   // message byte n in bits 8*n +: 8
    input  logic [                                    2:0] in_bytes,  // 1 to 4; fewer only in the last word
    output logic                                           in_ready,
    input  logic                                           finish,    // pulse, taken when in_ready
    output logic                                           done,      // pulse: digest is ready
    output logic [8*cds_edge_pkg::SHA256_DIGEST_BYTES-1:0] digest,    // byte i in bits 8*i +: 8
    input  logic                                           wipe       // pulse: clears digest
);

    import cds_edge_pkg::SHA256_BLOCK_BYTES;
    import cds_edge_pkg::SHA256_DIGEST_BYTES;

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath
    localparam int unsigned STATE_WORDS = SHA256_DIGEST_BYTES / WORD_BYTES;  // C: uint32_t state[8]
    localparam int unsigned ROUNDS = 64;  // FIPS 180-4 6.2.2: for (int t = 0; t < 64; t++)
    localparam int unsigned SCHEDULE_WORDS = 16;  // FIPS 180-4 6.2.2: W[t] for t < 16 is read from the block
    localparam int unsigned LENGTH_BYTES = 8;  // FIPS 180-4 5.1.1: the bit length ends the last block
    localparam int unsigned BLOCK_USED_BITS = $clog2(SHA256_BLOCK_BYTES + 1);  // 0 to 64

    // The padding's first byte: a single 1 bit (FIPS 180-4 5.1.1).
    localparam logic [7:0] PAD_FIRST_BYTE = 8'h80;

    // The two tables keep four words to a line, as FIPS 180-4 and the C list them; Verible would put
    // one word on each line.
    // verilog_format: off

    // H(0), FIPS 180-4 5.3.3: the first 32 bits of the fractional parts of the square roots of the
    // first 8 primes. Listed in the C's order, so H0[0] is the leftmost word; read it with H0_at.
    localparam logic [32*STATE_WORDS-1:0] H0 = {
        32'h6a09e667, 32'hbb67ae85, 32'h3c6ef372, 32'ha54ff53a,
        32'h510e527f, 32'h9b05688c, 32'h1f83d9ab, 32'h5be0cd19
    };

    // K[t], FIPS 180-4 4.2.2: the first 32 bits of the fractional parts of the cube roots of the
    // first 64 primes. Listed in the C's order, so K[0] is the leftmost word; read it with K_at.
    localparam logic [32*ROUNDS-1:0] K = {
        32'h428a2f98, 32'h71374491, 32'hb5c0fbcf, 32'he9b5dba5,
        32'h3956c25b, 32'h59f111f1, 32'h923f82a4, 32'hab1c5ed5,
        32'hd807aa98, 32'h12835b01, 32'h243185be, 32'h550c7dc3,
        32'h72be5d74, 32'h80deb1fe, 32'h9bdc06a7, 32'hc19bf174,
        32'he49b69c1, 32'hefbe4786, 32'h0fc19dc6, 32'h240ca1cc,
        32'h2de92c6f, 32'h4a7484aa, 32'h5cb0a9dc, 32'h76f988da,
        32'h983e5152, 32'ha831c66d, 32'hb00327c8, 32'hbf597fc7,
        32'hc6e00bf3, 32'hd5a79147, 32'h06ca6351, 32'h14292967,
        32'h27b70a85, 32'h2e1b2138, 32'h4d2c6dfc, 32'h53380d13,
        32'h650a7354, 32'h766a0abb, 32'h81c2c92e, 32'h92722c85,
        32'ha2bfe8a1, 32'ha81a664b, 32'hc24b8b70, 32'hc76c51a3,
        32'hd192e819, 32'hd6990624, 32'hf40e3585, 32'h106aa070,
        32'h19a4c116, 32'h1e376c08, 32'h2748774c, 32'h34b0bcb5,
        32'h391c0cb3, 32'h4ed8aa4a, 32'h5b9cca4f, 32'h682e6ff3,
        32'h748f82ee, 32'h78a5636f, 32'h84c87814, 32'h8cc70208,
        32'h90befffa, 32'ha4506ceb, 32'hbef9a3f7, 32'hc67178f2
    };

    // verilog_format: on

    // H0[i], as the C indexes it.
    function automatic logic [31:0] H0_at(input int unsigned i);
        return H0[32*(STATE_WORDS-1-i)+:32];
    endfunction

    // K[t], as the C indexes it.
    function automatic logic [31:0] K_at(input logic [5:0] t);
        return K[32*(ROUNDS-1-32'(t))+:32];
    endfunction

    // rotl32 (bytes.h): the 32-bit value rotated left by `bits`, 1 to 31.
    function automatic logic [31:0] rotl32(input logic [31:0] value, input int unsigned bits);
        return (value << bits) | (value >> (32 - bits));
    endfunction

    // The six functions of FIPS 180-4 4.1.2, as the C writes them. The C's Sigma0 and sigma0 are
    // big_sigma0 and small_sigma0 here (and so for 1), as the lint rejects names that differ only
    // in case. FIPS 180-4 defines the four sigma functions with rotations to the right (ROTR) and
    // shifts to the right (SHR). The C and the RTL rotate left by 32 minus the amount, which is the
    // same rotation. Each trailing comment gives the FIPS form.
    function automatic logic [31:0] Ch(input logic [31:0] x, input logic [31:0] y, input logic [31:0] z);
        return (x & y) ^ (~x & z);  // x chooses y or z
    endfunction
    function automatic logic [31:0] Maj(input logic [31:0] x, input logic [31:0] y, input logic [31:0] z);
        return (x & y) ^ (x & z) ^ (y & z);  // majority bit
    endfunction
    function automatic logic [31:0] big_sigma0(input logic [31:0] x);
        return rotl32(x, 30) ^ rotl32(x, 19) ^ rotl32(x, 10);  // ROTR 2, 13, 22
    endfunction
    function automatic logic [31:0] big_sigma1(input logic [31:0] x);
        return rotl32(x, 26) ^ rotl32(x, 21) ^ rotl32(x, 7);  // ROTR 6, 11, 25
    endfunction
    function automatic logic [31:0] small_sigma0(input logic [31:0] x);
        return rotl32(x, 25) ^ rotl32(x, 14) ^ (x >> 3);  // ROTR 7, 18, SHR 3
    endfunction
    function automatic logic [31:0] small_sigma1(input logic [31:0] x);
        return rotl32(x, 15) ^ rotl32(x, 13) ^ (x >> 10);  // ROTR 17, 19, SHR 10
    endfunction

    // load_u32_be and store_u32_be (bytes.h): four bytes, byte 0 in bits 7..0 (convention 3), as a
    // big-endian number and back. Both reverse the order of the bytes.
    function automatic logic [31:0] load_u32_be(input logic [31:0] source);
        return {source[7:0], source[15:8], source[23:16], source[31:24]};
    endfunction
    function automatic logic [31:0] store_u32_be(input logic [31:0] value);
        return {value[7:0], value[15:8], value[23:16], value[31:24]};
    endfunction

    // store_u64_be (bytes.h): a 64-bit number as eight big-endian bytes, byte 0 in bits 7..0.
    function automatic logic [63:0] store_u64_be(input logic [63:0] value);
        logic [63:0] bytes;
        for (int unsigned n = 0; n < LENGTH_BYTES; n++) begin
            bytes[8*n+:8] = value[8*(LENGTH_BYTES-1-n)+:8];
        end
        return bytes;
    endfunction

    // How the module works. SHA-256 takes the message in blocks of 64 bytes. It keeps a state of
    // eight 32-bit words, which starts at the constants H0, and mixes each block into that state:
    // this is "compressing" the block. At the end the message is padded (the byte 0x80, zeros, and
    // the message's length in bits in the last eight bytes of a block), the padding is compressed
    // too, and the state is then the digest.
    //
    //   - UPDATE collects the words of the message in `block`, and has each full block compressed.
    //   - The three COMPRESS phases are the C's compress(): 66 cycles for a block, of which 64 are
    //     the rounds, one per cycle.
    //   - The four FINAL phases are sha256_final: the padding, one or two more compressions, the
    //     digest, and the clearing of the context.
    //
    // The C calls compress() from three places. `after_compress` records which, so that the module
    // goes on where the C would return. Each phase is one step of the C, and a comment that starts
    // with "C:" gives the C lines that a step copies.
    typedef enum logic [3:0] {
        IDLE,            // no hash started, or the last one finished
        UPDATE,          // sha256_update: taking words
        COMPRESS_LOAD,   // compress, step 2: the eight working variables
        COMPRESS_ROUND,  // compress, steps 1 and 3: one round per cycle
        COMPRESS_ADD,    // compress, step 4: add into the state
        FINAL_PAD,       // sha256_final: the byte 0x80
        FINAL_OVERFLOW,  // sha256_final: a second block if the length does not fit
        FINAL_LENGTH,    // sha256_final: zeros, then the bit length
        FINAL_DIGEST     // sha256_final: the digest, then clear the context
    } phase_t;

    phase_t phase;
    phase_t after_compress;  // where compress returns: the C's caller

    // The context, sha256_t.
    logic [31:0] state[STATE_WORDS];  // the eight working words H0 ... H7
    logic [8*SHA256_BLOCK_BYTES-1:0] block;  // bytes received but not yet compressed
    logic [BLOCK_USED_BITS-1:0] block_used;  // how many of block[] are filled
    logic [63:0] total_bytes;  // message length so far, for the padding

    // The local variables of compress: the schedule W, the working variables a to h and the round
    // number t. W_t, T1 and T2 are the values of the present round, computed just below.
    logic [31:0] W[SCHEDULE_WORDS];  // W[t] is in W[t % 16]
    logic [31:0] a, b, c, d, e, f, g, h;
    logic [5:0] t;
    logic [31:0] W_t, T1, T2;

    assign in_ready = phase == UPDATE;

    // The values of round t of compress. W_t is the round's schedule word: in the first 16 rounds it
    // is a word of the block, and after that it is computed from four earlier schedule words. Only
    // the last 16 schedule words are kept, W[t] in W[t % 16], so W[4'(t-2)] is the C's W[t - 2].
    // T1 and T2 are the two sums from which the round makes the new e and the new a.
    always_comb begin
        if (32'(t) < SCHEDULE_WORDS) begin
            W_t = load_u32_be(block[32*t+:32]);  // C: W[t] = load_u32_be(block + 4 * t);
        end else begin
            // C: W[t] = sigma1(W[t - 2]) + W[t - 7] + sigma0(W[t - 15]) + W[t - 16];
            W_t = small_sigma1(W[4'(t-2)]) + W[4'(t-7)] + small_sigma0(W[4'(t-15)]) + W[4'(t-16)];
        end
        // C: uint32_t T1 = h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t];
        T1 = h + big_sigma1(e) + Ch(e, f, g) + K_at(t) + W_t;
        // C: uint32_t T2 = Sigma0(a) + Maj(a, b, c);
        T2 = big_sigma0(a) + Maj(a, b, c);
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            phase          <= IDLE;
            after_compress <= IDLE;
            for (int unsigned i = 0; i < STATE_WORDS; i++) begin
                state[i] <= 0;
            end
            block       <= 0;
            block_used  <= 0;
            total_bytes <= 0;
            for (int unsigned i = 0; i < SCHEDULE_WORDS; i++) begin
                W[i] <= 0;
            end
            {a, b, c, d, e, f, g, h} <= 0;
            t                        <= 0;
            digest                   <= 0;
            done                     <= 0;
        end else begin
            // done is high for one cycle: FINAL_DIGEST sets it, and this line clears it again.
            done <= 0;
            if (init && (phase == IDLE || phase == UPDATE)) begin
                // sha256_init: the state starts at H0, the block is empty and no bytes are counted.
                // An init while words are being taken starts the hash over.
                assert (!(in_ready && (in_valid || finish)));
                for (int unsigned i = 0; i < STATE_WORDS; i++) begin
                    state[i] <= H0_at(i);  // C: memcpy(ctx->state, H0, sizeof H0);
                end
                block_used  <= 0;
                total_bytes <= 0;
                phase       <= UPDATE;
            end else begin
                case (phase)
                    UPDATE: begin
                        assert (!(in_valid && finish));
                        if (finish) begin
                            // The message is complete: go to sha256_final.
                            phase <= FINAL_PAD;
                        end else if (in_valid) begin
                            // Only the last word of a message may be short, so a word never
                            // crosses the end of the block.
                            assert (in_bytes >= 1 && 32'(in_bytes) <= WORD_BYTES);
                            assert (32'(block_used) % WORD_BYTES == 0);
                            // Count the word's bytes, and append them to the block.
                            // C: ctx->total_bytes += length;
                            // C: memcpy(ctx->block + ctx->block_used, data, take);
                            total_bytes <= total_bytes + 64'(in_bytes);
                            for (int unsigned n = 0; n < WORD_BYTES; n++) begin
                                if (n < 32'(in_bytes)) begin
                                    block[8*(32'(block_used)+n)+:8] <= in_data[8*n+:8];
                                end
                            end
                            // C: ctx->block_used += take;
                            block_used <= block_used + BLOCK_USED_BITS'(in_bytes);
                            // When this word fills the block, compress the block and come back here.
                            // C: if (ctx->block_used < SHA256_BLOCK_BYTES) { return; }
                            // C: compress(ctx->state, ctx->block);
                            if (32'(block_used) + 32'(in_bytes) == SHA256_BLOCK_BYTES) begin
                                phase          <= COMPRESS_LOAD;
                                after_compress <= UPDATE;
                            end
                        end
                    end

                    COMPRESS_LOAD: begin
                        // compress, step 2: the working variables a to h start as the state.
                        // C: uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
                        // C: uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
                        a     <= state[0];
                        b     <= state[1];
                        c     <= state[2];
                        d     <= state[3];
                        e     <= state[4];
                        f     <= state[5];
                        g     <= state[6];
                        h     <= state[7];
                        t     <= 0;
                        phase <= COMPRESS_ROUND;
                    end

                    COMPRESS_ROUND: begin
                        // One round: keep this round's schedule word, and move the working variables
                        // one place along, with new values for e and a. These are the C's eight
                        // assignments, from h = g to a = T1 + T2. The C makes them one after another,
                        // in an order that never reads a variable it has already changed; here all
                        // eight take effect together at the clock edge, with the same result.
                        W[4'(t)] <= W_t;
                        h        <= g;
                        g        <= f;
                        f        <= e;
                        e        <= d + T1;
                        d        <= c;
                        c        <= b;
                        b        <= a;
                        a        <= T1 + T2;
                        if (32'(t) == ROUNDS - 1) begin
                            phase <= COMPRESS_ADD;
                        end else begin
                            t <= t + 1;
                        end
                    end

                    COMPRESS_ADD: begin
                        // compress, step 4: add the working variables into the state. Then clear what
                        // compress used, and return to the caller.
                        // C: state[0] += a; state[1] += b; state[2] += c; state[3] += d;
                        // C: state[4] += e; state[5] += f; state[6] += g; state[7] += h;
                        state[0] <= state[0] + a;
                        state[1] <= state[1] + b;
                        state[2] <= state[2] + c;
                        state[3] <= state[3] + d;
                        state[4] <= state[4] + e;
                        state[5] <= state[5] + f;
                        state[6] <= state[6] + g;
                        state[7] <= state[7] + h;
                        // C: secure_zero(W, sizeof W);   (the schedule reveals the block)
                        for (int unsigned i = 0; i < SCHEDULE_WORDS; i++) begin
                            W[i] <= 0;
                        end
                        // The C's a to h and t are locals on the stack; here they are cleared with W.
                        {a, b, c, d, e, f, g, h} <= 0;
                        t                        <= 0;
                        block_used               <= 0;  // C: ctx->block_used = 0; in the caller
                        phase                    <= after_compress;
                    end

                    FINAL_PAD: begin
                        // sha256_final. The padding starts with the byte 0x80, right after the last
                        // byte of the message. (bit_length is not kept: FINAL_LENGTH forms it.)
                        // C: uint64_t bit_length = ctx->total_bytes * 8;
                        // C: ctx->block[ctx->block_used++] = 0x80;
                        block[8*block_used+:8] <= PAD_FIRST_BYTE;
                        block_used             <= block_used + 1;
                        phase                  <= FINAL_OVERFLOW;
                    end

                    FINAL_OVERFLOW: begin
                        // The length needs the last eight bytes of a block. If fewer than eight are
                        // left after the 0x80, fill this block with zeros and compress it; the length
                        // then goes into one more block.
                        // C: if (ctx->block_used > SHA256_BLOCK_BYTES - 8) {
                        if (32'(block_used) > SHA256_BLOCK_BYTES - LENGTH_BYTES) begin
                            // C: memset(ctx->block + ctx->block_used, 0,
                            // C:        SHA256_BLOCK_BYTES - ctx->block_used);
                            for (int unsigned i = 0; i < SHA256_BLOCK_BYTES; i++) begin
                                if (i >= 32'(block_used)) begin
                                    block[8*i+:8] <= 0;
                                end
                            end
                            // C: compress(ctx->state, ctx->block); ctx->block_used = 0;
                            phase          <= COMPRESS_LOAD;
                            after_compress <= FINAL_LENGTH;
                        end else begin
                            phase <= FINAL_LENGTH;
                        end
                    end

                    FINAL_LENGTH: begin
                        // Zeros up to the last eight bytes of the block, then the length of the
                        // message in bits as a 64-bit big-endian number, and the last compression.
                        // C: memset(ctx->block + ctx->block_used, 0,
                        // C:        SHA256_BLOCK_BYTES - 8 - ctx->block_used);
                        for (int unsigned i = 0; i < SHA256_BLOCK_BYTES - LENGTH_BYTES; i++) begin
                            if (i >= 32'(block_used)) begin
                                block[8*i+:8] <= 0;
                            end
                        end
                        // C: store_u64_be(ctx->block + SHA256_BLOCK_BYTES - 8, bit_length);
                        block[8*(SHA256_BLOCK_BYTES-LENGTH_BYTES)+:8*LENGTH_BYTES] <= store_u64_be(
                            total_bytes * 8
                        );
                        // C: compress(ctx->state, ctx->block);
                        phase <= COMPRESS_LOAD;
                        after_compress <= FINAL_DIGEST;
                    end

                    FINAL_DIGEST: begin
                        // The digest is the state, as 32 bytes: each word with its highest byte first.
                        // C: for (int i = 0; i < 8; i++) { store_u32_be(digest + 4 * i, ctx->state[i]); }
                        for (int unsigned i = 0; i < STATE_WORDS; i++) begin
                            digest[32*i+:32] <= store_u32_be(state[i]);
                        end
                        // Clear the context, as the C does, and raise done for one cycle.
                        // C: secure_zero(ctx, sizeof *ctx);
                        for (int unsigned i = 0; i < STATE_WORDS; i++) begin
                            state[i] <= 0;
                        end
                        block       <= 0;
                        block_used  <= 0;
                        total_bytes <= 0;
                        done        <= 1;
                        phase       <= IDLE;
                    end

                    default: ;  // IDLE: wait for init
                endcase
            end
            // A wipe pulse clears the digest, for a caller whose C wipes its copy (convention 8).
            if (wipe) begin
                digest <= 0;
            end
        end
    end

endmodule
