// aead_chacha20poly1305.sv: ChaCha20-Poly1305 seal and open.
//
// Purpose:   Authenticated encryption of a packet. Sealing encrypts the message and computes a
//            16-byte tag over the ciphertext and over the "associated data": bytes that travel
//            in the clear, such as the packet's header, but are still protected against change.
//            Opening computes the tag again, and decrypts only if it equals the tag received.
// Use:       Put the message in the message memory and the associated data in the other memory.
//            Pulse `start` with `open` (0 to seal, 1 to open), the key, the nonce, the two
//            lengths and, to open, the tag received. When `done` pulses, a seal has left the
//            ciphertext in the message memory and the tag in `tag`. An open gives ok = 1 and
//            the plaintext in the memory if the tags were equal, or ok = 0 and the memory
//            untouched if they were not.
// Copies:    core/primitives/src/chacha20poly1305.c: compute_tag, chacha20poly1305_seal,
//            chacha20poly1305_open; core/primitives/src/chacha20.c: chacha20_xor.
// Spec:      PROTOCOL-edge.md 1 (RFC 8439).
// Tested by: the RFC 8439 vectors; aead_vectors.h, from the Python; random inputs compared with
//            the C function on the same inputs.
// Note:      Each diode has its own instance.
// Differs:   - Where the data is. The message is in a memory outside the module, and it is
//              encrypted or decrypted in place, as when the C is called with plaintext ==
//              ciphertext. The associated data is read from a second memory.
//            - Bytes past the ends. In the last word of the associated data and of the message, the
//              bytes past aad_len and past length are taken as zeros (the padding), whatever the
//              memory holds there, and they are never written. Words that lie wholly past the ends
//              are not read.
//            - Lengths. They are 16 bits wide, so the C's check `length > AEAD_MESSAGE_BYTES_MAX`
//              cannot fail and has no counterpart here.
//            - Copies of the inputs. The inputs are sampled at start. The copies of the key and of
//              tag_in are cleared at the end.
//            - Blocks for Poly1305. In compute_tag, the C passes the data to poly1305_update, which
//              cuts it into 16-byte blocks with ctx->block. Here this module builds those blocks
//              from the memories: the associated data and the ciphertext, each with its zero
//              padding, and then the two lengths.
//            - The tag comparison. The C compares the two tags with a constant-time loop
//              (ct_equal). Here the 128 bits of the two tags are compared at once, so the loop has
//              no counterpart.
//            - The tag output. The tag is the output register `tag`. It is zero after an open,
//              because the C wipes `expected`. The copy inside poly1305 is wiped as soon as it has
//              been taken.
//            - The keystream. chacha20_xor's keystream and compute_tag's block0 are one register
//              here, the output of the single chacha20_block. It is wiped at each point where the C
//              wipes either of them.
//
// Written: Phase 1 of docs/FPGA-PLAN-edge.md.

module aead_chacha20poly1305 (
    input  logic                                        clk,
    input  logic                                        rst,
    input  logic                                        start,        // one-cycle pulse, ignored while busy
    input  logic                                        open,         // 0: seal, 1: open
    input  logic [  8*cds_edge_pkg::AEAD_KEY_BYTES-1:0] key,
    input  logic [8*cds_edge_pkg::AEAD_NONCE_BYTES-1:0] nonce,
    input  logic [                                15:0] aad_len,      // bytes of associated data
    input  logic [                                15:0] length,       // bytes of message
    input  logic [  8*cds_edge_pkg::AEAD_TAG_BYTES-1:0] tag_in,       // open: the received tag
    output logic                                        busy,
    output logic                                        done,
    output logic                                        ok,           // seal: 1; open: the tag matched
    output logic [  8*cds_edge_pkg::AEAD_TAG_BYTES-1:0] tag,          // seal: the tag; open: 0
    // The associated data, read only.
    output logic                                        aad_rd_en,
    output logic [                                13:0] aad_rd_word,
    input  logic [                                31:0] aad_rd_data,
    // The message, read and written in place, through one address.
    output logic                                        msg_rd_en,
    output logic                                        msg_wr_en,
    output logic [                                13:0] msg_word,
    input  logic [                                31:0] msg_rd_data,
    output logic [                                 3:0] msg_wr_strb,
    output logic [                                31:0] msg_wr_data
);

    localparam int unsigned CHACHA20_BLOCK_BYTES = cds_edge_pkg::CHACHA20_BLOCK_BYTES;
    localparam int unsigned POLY1305_KEY_BYTES = cds_edge_pkg::POLY1305_KEY_BYTES;
    localparam int unsigned POLY1305_BLOCK_BYTES = cds_edge_pkg::POLY1305_BLOCK_BYTES;
    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath and memories
    localparam int unsigned WORD_ADDR_BITS = $bits(msg_word);
    localparam int unsigned MAC_BLOCK_WORDS = POLY1305_BLOCK_BYTES / WORD_BYTES;

    // How the module works. It runs three functions of the C as one sequence of states.
    //
    //   - chacha20_xor (the XOR states) encrypts or decrypts the message in place. For every 64
    //     bytes it has the ChaCha20 block make a block of keystream (counters 1, 2, ...), and XORs
    //     the keystream into the message a word at a time: one cycle to read a word and one to
    //     write it back.
    //   - compute_tag (the TAG states) computes the tag. The Poly1305 key is the first 32 bytes of
    //     ChaCha20 block 0. Poly1305 is then given the associated data, the ciphertext and the two
    //     lengths, in 16-byte blocks; the first two are each padded with zeros to a whole number
    //     of blocks.
    //   - Sealing is chacha20_xor and then compute_tag. Opening is compute_tag, the comparison of
    //     the two tags, and chacha20_xor only if they are equal.
    //
    // The trailing comments in the list of states are the C's lines, in the C's order. Elsewhere, a
    // comment that starts with "C:" gives the C lines that a step copies.
    typedef enum logic [4:0] {
        IDLE,
        // chacha20_xor(key, 1, nonce, in, out, length)
        XOR_LOOP,            // while (offset < length) {
        XOR_BLOCK,           //     chacha20_block(key, counter, nonce, keystream);
        XOR_BLOCK_WAIT,      //     ... until done; counter++;
        XOR_READ,            //     out[offset + i] = in[offset + i] ^ keystream[i];   the read
        XOR_WRITE,           //     ... the write; offset += take; }
        XOR_SECURE_ZERO,     // secure_zero(keystream, sizeof keystream);
        // compute_tag(key, nonce, aad, aad_len, ciphertext, length, tag)
        TAG_BLOCK0,          // chacha20_block(key, 0, nonce, block0);
        TAG_BLOCK0_WAIT,     // ... until done
        TAG_INIT,            // poly1305_init(&mac, block0);
        TAG_SECURE_ZERO,     // secure_zero(block0, sizeof block0);
        TAG_AAD_LOOP,        // poly1305_update(&mac, aad, aad_len); and the zeros to 16 bytes
        TAG_AAD_READ,
        TAG_AAD_TAKE,
        TAG_AAD_UPDATE,
        TAG_CT_LOOP,         // poly1305_update(&mac, ciphertext, length); and the zeros
        TAG_CT_READ,
        TAG_CT_TAKE,
        TAG_CT_UPDATE,
        TAG_LENGTHS,         // store_u64_le(lengths, aad_len); store_u64_le(lengths + 8, length);
        TAG_LENGTHS_UPDATE,  // poly1305_update(&mac, lengths, sizeof lengths);
        TAG_FINAL,           // poly1305_final(&mac, tag);   when Poly1305 is ready
        TAG_FINAL_WAIT,      // ... until done
        // chacha20poly1305_seal and chacha20poly1305_open
        SEAL_TAG,            // seal: the tag is the output
        OPEN_COMPARE,        // bool ok = ct_equal(expected, tag, AEAD_TAG_BYTES);
        OPEN_SECURE_ZERO,    // secure_zero(expected, sizeof expected); if (!ok) return false;
        DONE
    } state_t;

    state_t state;

    // The inputs, sampled at start.
    logic open_q;
    logic [8*cds_edge_pkg::AEAD_KEY_BYTES-1:0] key_q;
    logic [8*cds_edge_pkg::AEAD_NONCE_BYTES-1:0] nonce_q;
    logic [$bits(aad_len)-1:0] aad_len_q;
    logic [$bits(length)-1:0] length_q;
    logic [8*cds_edge_pkg::AEAD_TAG_BYTES-1:0] tag_in_q;

    // chacha20_xor's counter and offset. compute_tag uses `offset` too, as its position in the
    // associated data or in the ciphertext.
    logic [31:0] counter;
    logic [31:0] offset;
    logic [$clog2(CHACHA20_BLOCK_BYTES/WORD_BYTES)-1:0] word;  // the word of the block at offset
    logic [8*POLY1305_BLOCK_BYTES-1:0] mac_block;  // the 16 bytes for the next poly1305_update

    // The one ChaCha20 block: chacha20_xor's keystream and compute_tag's block0.
    logic chacha_start, chacha_wipe, chacha_busy, chacha_done;
    logic [8*CHACHA20_BLOCK_BYTES-1:0] chacha_block;
    chacha20_block cipher (
        .clk    (clk),
        .rst    (rst),
        .start  (chacha_start),
        .wipe   (chacha_wipe),
        .key    (key_q),
        .counter(counter),
        .nonce  (nonce_q),
        .busy   (chacha_busy),
        .done   (chacha_done),
        .block  (chacha_block)
    );

    // compute_tag's poly1305_t mac. Every block this module hands over is a full one.
    localparam int unsigned BLOCK_BYTES_BITS = $clog2(POLY1305_BLOCK_BYTES) + 1;  // 1 to 16 bytes
    logic [BLOCK_BYTES_BITS-1:0] mac_block_bytes;
    assign mac_block_bytes = BLOCK_BYTES_BITS'(POLY1305_BLOCK_BYTES);
    logic mac_init, mac_block_valid, mac_block_ready, mac_finish, mac_wipe, mac_done;
    logic [8*cds_edge_pkg::POLY1305_TAG_BYTES-1:0] mac_tag;
    poly1305 mac (
        .clk        (clk),
        .rst        (rst),
        .init       (mac_init),
        .key        (chacha_block[0+:8*POLY1305_KEY_BYTES]),
        .block_valid(mac_block_valid),
        .block      (mac_block),
        .block_bytes(mac_block_bytes),
        .block_ready(mac_block_ready),
        .finish     (mac_finish),
        .wipe       (mac_wipe),
        .done       (mac_done),
        .tag        (mac_tag)
    );

    // The byte position of this word in its field, and which of its bytes lie before `limit`.
    logic [31:0] position;
    assign position = offset + WORD_BYTES * 32'(word);

    function automatic logic [WORD_BYTES-1:0] bytes_before(input logic [31:0] first,
                                                           input logic [31:0] limit);
        for (int n = 0; n < WORD_BYTES; n++) begin
            bytes_before[n] = first + n < limit;
        end
    endfunction

    // The same, as a mask over the word's bits.
    function automatic logic [31:0] byte_mask(input logic [WORD_BYTES-1:0] bytes);
        for (int n = 0; n < WORD_BYTES; n++) begin
            byte_mask[8*n+:8] = {8{bytes[n]}};
        end
    endfunction

    // How many bytes of the message the present block of keystream covers: 64, or what is left.
    // C: size_t take = length - offset;
    // C: if (take > CHACHA20_BLOCK_BYTES) take = CHACHA20_BLOCK_BYTES;
    logic [31:0] take;
    always_comb begin
        take = 32'(length_q) - offset;
        if (take > CHACHA20_BLOCK_BYTES) begin
            take = CHACHA20_BLOCK_BYTES;
        end
    end

    // The memory ports. Words wholly past the end of the associated data or the message are
    // not read.
    assign aad_rd_word = WORD_ADDR_BITS'(offset / WORD_BYTES + 32'(word));
    assign msg_word = WORD_ADDR_BITS'(offset / WORD_BYTES + 32'(word));
    assign aad_rd_en = state == TAG_AAD_READ && position < 32'(aad_len_q);
    assign msg_rd_en = state == XOR_READ || (state == TAG_CT_READ && position < 32'(length_q));
    assign msg_wr_en = state == XOR_WRITE;
    // What XOR_WRITE writes: the word read, XORed with its word of the keystream. The strobes are
    // off for the bytes past the end of the message, which are therefore not written.
    assign msg_wr_strb = bytes_before(position, 32'(length_q));
    assign msg_wr_data = msg_rd_data ^ chacha_block[8*WORD_BYTES*word+:32];

    // The pulses to the ChaCha20 block and to Poly1305.
    assign chacha_start = state == XOR_BLOCK || state == TAG_BLOCK0;
    assign chacha_wipe = state == XOR_SECURE_ZERO || state == TAG_SECURE_ZERO;
    assign mac_init = state == TAG_INIT;
    assign mac_block_valid = state == TAG_AAD_UPDATE || state == TAG_CT_UPDATE || state == TAG_LENGTHS_UPDATE;
    assign mac_finish = state == TAG_FINAL && mac_block_ready;
    assign mac_wipe = state == SEAL_TAG || state == OPEN_SECURE_ZERO;

    assign busy = state != IDLE;
    assign done = state == DONE;

    always_ff @(posedge clk) begin
        // The message memory is never read and written in one cycle.
        assert (!(msg_rd_en && msg_wr_en));
        // The ChaCha20 block and Poly1305 are idle when they are started.
        assert (!(chacha_start && chacha_busy));
        assert (!(mac_init && !mac_block_ready));
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            state     <= IDLE;
            ok        <= 0;
            tag       <= 0;
            open_q    <= 0;
            key_q     <= 0;
            nonce_q   <= 0;
            aad_len_q <= 0;
            length_q  <= 0;
            tag_in_q  <= 0;
            counter   <= 0;
            offset    <= 0;
            word      <= 0;
            mac_block <= 0;
        end else begin
            case (state)
                IDLE: begin
                    if (start) begin
                        // Take the inputs, and clear the outputs of the operation before.
                        open_q    <= open;
                        key_q     <= key;
                        nonce_q   <= nonce;
                        aad_len_q <= aad_len;
                        length_q  <= length;
                        tag_in_q  <= tag_in;
                        ok        <= 0;
                        tag       <= 0;
                        offset    <= 0;
                        if (open) begin
                            // C, open: compute_tag(key, nonce, aad, aad_len, ciphertext, length, expected);
                            counter <= 0;
                            state   <= TAG_BLOCK0;
                        end else begin
                            // C, seal: chacha20_xor(key, 1, nonce, plaintext, ciphertext, length);
                            counter <= 1;
                            state   <= XOR_LOOP;
                        end
                    end
                end

                // chacha20_xor ---------------------------------------------------------------
                XOR_LOOP: begin
                    // Another block of keystream, as long as some of the message is left.
                    // C: while (offset < length)
                    if (offset < 32'(length_q)) begin
                        state <= XOR_BLOCK;
                    end else begin
                        state <= XOR_SECURE_ZERO;
                    end
                end
                XOR_BLOCK: begin
                    // Start the ChaCha20 block: chacha_start is high in this state.
                    // C: chacha20_block(key, counter, nonce, keystream);
                    state <= XOR_BLOCK_WAIT;
                end
                XOR_BLOCK_WAIT: begin
                    // Wait for the keystream. The counter then moves on, for the next block.
                    if (chacha_done) begin
                        counter <= counter + 1;
                        word    <= 0;
                        state   <= XOR_READ;
                    end
                end
                XOR_READ: begin
                    // Read one word of the message (msg_rd_en). It arrives in the next cycle.
                    // C: for (size_t i = 0; i < take; i++): the word of in[offset + i]
                    state <= XOR_WRITE;
                end
                XOR_WRITE: begin
                    // Write the word back, XORed with the keystream (msg_wr_en, and msg_wr_data
                    // above). Then go to the next word of this block of keystream, or after its last
                    // word to the next block.
                    // C: out[offset + i] = in[offset + i] ^ keystream[i];   and offset += take;
                    if (WORD_BYTES * (32'(word) + 1) < take) begin
                        word  <= word + 1;
                        state <= XOR_READ;
                    end else begin
                        offset <= offset + take;
                        state  <= XOR_LOOP;
                    end
                end
                XOR_SECURE_ZERO: begin
                    // Wipe the keystream (chacha_wipe). An open ends here, with success. A seal goes
                    // on to compute the tag.
                    // C: secure_zero(keystream, sizeof keystream);
                    if (open_q) begin
                        ok    <= 1;  // C: return true;
                        state <= DONE;
                    end else begin
                        // C, seal: compute_tag(key, nonce, aad, aad_len, ciphertext, length, tag);
                        counter <= 0;
                        state   <= TAG_BLOCK0;
                    end
                end

                // compute_tag ----------------------------------------------------------------
                TAG_BLOCK0: begin
                    // Start ChaCha20 block 0. Its first 32 bytes are the key for Poly1305.
                    // C: chacha20_block(key, 0, nonce, block0);
                    state <= TAG_BLOCK0_WAIT;
                end
                TAG_BLOCK0_WAIT: begin
                    // Wait for block 0.
                    if (chacha_done) begin
                        state <= TAG_INIT;
                    end
                end
                TAG_INIT: begin
                    // Give Poly1305 its key (mac_init), straight from the ChaCha20 block's output.
                    // C: poly1305_init(&mac, block0);
                    state <= TAG_SECURE_ZERO;
                end
                TAG_SECURE_ZERO: begin
                    // Wipe block 0 (chacha_wipe).
                    // C: secure_zero(block0, sizeof block0);
                    offset <= 0;
                    state  <= TAG_AAD_LOOP;
                end
                TAG_AAD_LOOP: begin
                    // The associated data, 16 bytes at a time. Four words are read into mac_block
                    // (TAG_AAD_READ and TAG_AAD_TAKE, once for each word), and the block is handed to
                    // Poly1305 (TAG_AAD_UPDATE). Bytes past aad_len count as zeros, which is the C's
                    // second update, of the zero padding.
                    // C: poly1305_update(&mac, aad, aad_len);
                    // C: poly1305_update(&mac, zeros, (16 - aad_len % 16) % 16);
                    word <= 0;
                    if (offset < 32'(aad_len_q)) begin
                        state <= TAG_AAD_READ;
                    end else begin
                        offset <= 0;
                        state  <= TAG_CT_LOOP;
                    end
                end
                TAG_AAD_READ: begin
                    // Read a word of the associated data (aad_rd_en). It arrives in the next cycle.
                    state <= TAG_AAD_TAKE;
                end
                TAG_AAD_TAKE: begin
                    // The word, with the bytes past aad_len read as the zero padding.
                    mac_block[8*WORD_BYTES*word+:32] <= aad_rd_data & byte_mask(
                        bytes_before(position, 32'(aad_len_q))
                    );
                    if (32'(word) == MAC_BLOCK_WORDS - 1) begin
                        state <= TAG_AAD_UPDATE;
                    end else begin
                        word  <= word + 1;
                        state <= TAG_AAD_READ;
                    end
                end
                TAG_AAD_UPDATE: begin
                    // Hand the 16 bytes to Poly1305 (mac_block_valid), which takes them when ready.
                    if (mac_block_ready) begin
                        offset <= offset + POLY1305_BLOCK_BYTES;
                        state  <= TAG_AAD_LOOP;
                    end
                end
                TAG_CT_LOOP: begin
                    // The ciphertext, in the same way, from the message memory.
                    // C: poly1305_update(&mac, ciphertext, length);
                    // C: poly1305_update(&mac, zeros, (16 - length % 16) % 16);
                    word <= 0;
                    if (offset < 32'(length_q)) begin
                        state <= TAG_CT_READ;
                    end else begin
                        state <= TAG_LENGTHS;
                    end
                end
                TAG_CT_READ: begin
                    // Read a word of the ciphertext (msg_rd_en). It arrives in the next cycle.
                    state <= TAG_CT_TAKE;
                end
                TAG_CT_TAKE: begin
                    // The word, with the bytes past length read as the zero padding.
                    mac_block[8*WORD_BYTES*word+:32] <= msg_rd_data & byte_mask(
                        bytes_before(position, 32'(length_q))
                    );
                    if (32'(word) == MAC_BLOCK_WORDS - 1) begin
                        state <= TAG_CT_UPDATE;
                    end else begin
                        word  <= word + 1;
                        state <= TAG_CT_READ;
                    end
                end
                TAG_CT_UPDATE: begin
                    // Hand the 16 bytes to Poly1305 (mac_block_valid), which takes them when ready.
                    if (mac_block_ready) begin
                        offset <= offset + POLY1305_BLOCK_BYTES;
                        state  <= TAG_CT_LOOP;
                    end
                end
                TAG_LENGTHS: begin
                    // The last block for Poly1305: the two lengths, each as 8 bytes, lowest byte
                    // first.
                    // C: store_u64_le(lengths, (uint64_t)aad_len);
                    // C: store_u64_le(lengths + 8, (uint64_t)length);
                    mac_block <= {64'(length_q), 64'(aad_len_q)};
                    state     <= TAG_LENGTHS_UPDATE;
                end
                TAG_LENGTHS_UPDATE: begin
                    // C: poly1305_update(&mac, lengths, sizeof lengths);
                    if (mac_block_ready) begin
                        state <= TAG_FINAL;
                    end
                end
                TAG_FINAL: begin
                    // Ask Poly1305 for the tag (mac_finish), once it has absorbed the last block.
                    // C: poly1305_final(&mac, tag);
                    if (mac_block_ready) begin
                        state <= TAG_FINAL_WAIT;
                    end
                end
                TAG_FINAL_WAIT: begin
                    // Wait for the tag. A seal then gives it out; an open compares it.
                    if (mac_done) begin
                        state <= open_q ? OPEN_COMPARE : SEAL_TAG;
                    end
                end

                // chacha20poly1305_seal and chacha20poly1305_open ----------------------------
                SEAL_TAG: begin
                    // Seal: the tag is the output. The C's poly1305_final writes it into the caller's
                    // array. Here it is copied from Poly1305's register, which is then wiped
                    // (mac_wipe).
                    tag   <= mac_tag;
                    ok    <= 1;
                    state <= DONE;
                end
                OPEN_COMPARE: begin
                    // Open: compare the tag computed with the tag received. All 128 bits are compared
                    // at once, so the C's loop, which compares in constant time, has no counterpart.
                    // C: bool ok = ct_equal(expected, tag, AEAD_TAG_BYTES);
                    ok    <= mac_tag == tag_in_q;
                    state <= OPEN_SECURE_ZERO;
                end
                OPEN_SECURE_ZERO: begin
                    // Wipe the tag computed (mac_wipe). If the tags were equal, decrypt. If not, stop,
                    // and leave the message as it is.
                    // C: secure_zero(expected, sizeof expected);
                    if (ok) begin
                        // C: chacha20_xor(key, 1, nonce, ciphertext, plaintext, length); return true;
                        counter <= 1;
                        offset  <= 0;
                        state   <= XOR_LOOP;
                    end else begin
                        // C: if (!ok) return false;   the message is not decrypted
                        state <= DONE;
                    end
                end
                default: begin  // DONE
                    // Clear the module's copies of the key and of the tag received.
                    key_q    <= 0;
                    tag_in_q <= 0;
                    state    <= IDLE;
                end
            endcase
        end
    end

endmodule
