// hkdf_sha256.sv: HMAC-SHA-256 and HKDF-SHA-256.
//
// Purpose:   HKDF turns secret input material into a 32-byte key. It takes the secret material
//            (ikm), a salt, which may be empty, and an info string: a label that names what the
//            key is for. Different labels give independent keys from the same secret. The link
//            derives its root key and its packet keys this way (kdf_root, kdf_packet_key).
// Use:       Pulse `start` with the salt, the ikm, the info and their lengths. `done` pulses
//            when `okm` holds the key.
// Copies:    core/primitives/src/hmac_sha256.c: hmac_sha256_init, hmac_sha256_update,
//            hmac_sha256_final; core/primitives/src/hkdf_sha256.c: hkdf_sha256.
// Spec:      PROTOCOL-edge.md 2.2.
// Tested by: tb_hkdf_sha256.cpp: RFC 5869 test cases 1 and 3 and the Wycheproof cases of
//            test_hkdf.c; kdf_vectors.h, from the Python, for kdf_root and kdf_packet_key; random
//            inputs compared with the C functions on the same inputs.
// Differs:   - Output length. One call of the module is hkdf_sha256(salt, salt_len, ikm, ikm_len,
//              info, info_len, okm, 32). The output is always 32 bytes, which is one block of
//              Expand. So okm_len is not an input, and the C's check that refuses other lengths is
//              left out.
//            - Input lengths. They are bounded: salt and info are at most KDF_KEY_BYTES bytes each,
//              and ikm is at most 2 * KDF_KEY_BYTES bytes. An HMAC key longer than one block, which
//              the C hashes first, therefore cannot occur, and that branch of hmac_sha256_init is
//              left out.
//            - Copies of the inputs. The inputs are copied into the module at start, and the copies
//              are cleared at the end.
//            - inner_key. It is not a register. Each word of padded_key XOR IPAD is computed when
//              it goes to the hash.
//            - Expand's input. The C gives the hash `info` and then the byte 0x01, in two updates.
//              Here the two reach the hash as one stream of words, because the hash accepts a short
//              word only at the end of a message.
//            - inner_digest and t1. Both are the digest register of the sha256 instance. The outer
//              hash's digest replaces inner_digest, and the instance's wipe clears t1.
// Timing:    - start. It is taken while busy is low. busy is high from the next cycle up to and
//              including the cycle of done.
//            - okm. It is valid from done until the next done or a wipe.
//            - The hash. Each HMAC drives the one sha256 instance through the same sequence of
//              calls that the C makes.
//
// Written: Phase 1 of docs/FPGA-PLAN-edge.md.

module hkdf_sha256 (
    input  logic                                                 clk,
    input  logic                                                 rst,
    input  logic                                                 start,     // pulse, ignored while busy
    input  logic                                                 wipe,      // pulse: clears okm
    input  logic [            8*cds_edge_pkg::KDF_KEY_BYTES-1:0] salt,      // byte i in bits 8*i +: 8
    input  logic [  $clog2(cds_edge_pkg::KDF_KEY_BYTES + 1)-1:0] salt_len,  // 0 to SALT_BYTES_MAX
    input  logic [          8*2*cds_edge_pkg::KDF_KEY_BYTES-1:0] ikm,       // byte i in bits 8*i +: 8
    input  logic [$clog2(2*cds_edge_pkg::KDF_KEY_BYTES + 1)-1:0] ikm_len,   // 0 to IKM_BYTES_MAX
    input  logic [            8*cds_edge_pkg::KDF_KEY_BYTES-1:0] info,      // byte i in bits 8*i +: 8
    input  logic [  $clog2(cds_edge_pkg::KDF_KEY_BYTES + 1)-1:0] info_len,  // 0 to INFO_BYTES_MAX
    output logic                                                 busy,
    output logic                                                 done,      // pulse: okm is ready
    output logic [    8*cds_edge_pkg::HKDF_OUTPUT_BYTES_MAX-1:0] okm        // byte i in bits 8*i +: 8
);

    import cds_edge_pkg::KDF_KEY_BYTES;
    import cds_edge_pkg::SHA256_BLOCK_BYTES;
    import cds_edge_pkg::SHA256_DIGEST_BYTES;

    // The longest inputs, the sizes of the ports above. They cover every HKDF call a diode makes:
    // kdf_root (salt = the 16-byte run id; ikm = the psk and the static secret, 64 bytes) and
    // kdf_packet_key (salt = 32 bytes; ikm = the root, 32 bytes). The labels (info) are at most 22
    // bytes.
    localparam int unsigned SALT_BYTES_MAX = KDF_KEY_BYTES;
    localparam int unsigned IKM_BYTES_MAX = 2 * KDF_KEY_BYTES;
    localparam int unsigned INFO_BYTES_MAX = KDF_KEY_BYTES;

    localparam int unsigned SALT_LEN_BITS = $clog2(SALT_BYTES_MAX + 1);
    localparam int unsigned IKM_LEN_BITS = $clog2(IKM_BYTES_MAX + 1);
    localparam int unsigned INFO_LEN_BITS = $clog2(INFO_BYTES_MAX + 1);
    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath
    localparam int unsigned FED_BITS = $clog2(SHA256_BLOCK_BYTES + 1);  // 0 to a block

    // RFC 2104 2: the bytes the padded key is XORed with for the inner and the outer hash.
    localparam logic [7:0] IPAD = 8'h36;
    localparam logic [7:0] OPAD = 8'h5c;

    // RFC 5869 2.3: T(1) = HMAC-Hash(PRK, T(0) || info || 0x01).
    localparam logic [7:0] BLOCK_NUMBER_ONE = 8'h01;

    // How the module works. HKDF is two HMAC computations, and an HMAC is two SHA-256 hashes:
    //
    //     Extract:  PRK = HMAC(salt, ikm)                      an empty salt is 32 zero bytes
    //     Expand:   okm = HMAC(PRK, info followed by the byte 0x01)
    //
    //     HMAC(key, message), with the key padded with zeros to 64 bytes:
    //         inner digest = SHA-256((padded key XOR 0x36 in every byte) followed by the message)
    //         result       = SHA-256((padded key XOR 0x5c in every byte) followed by the inner digest)
    //
    // So one call runs four hashes, one after another, on the one sha256 instance below. `stage`
    // says which HMAC is running. The phases from INIT_PAD to FINAL_ZERO are the steps of one HMAC
    // (hmac_sha256_init, hmac_sha256_update and hmac_sha256_final), and are gone through twice.
    //
    // Each phase is one step of the C, and a comment that starts with "C:" gives the C lines that
    // the step copies.
    typedef enum logic [3:0] {
        IDLE,
        SALT,                // hkdf_sha256: an empty salt is 32 zero bytes
        INIT_PAD,            // hmac_sha256_init: the key, zero-padded to a block
        INIT_OUTER_KEY,      // hmac_sha256_init: the outer key
        INIT_INNER,          // hmac_sha256_init: start the inner hash
        INIT_INNER_KEY,      // hmac_sha256_init: hash the inner key
        INIT_ZERO,           // hmac_sha256_init: clear the padded key
        UPDATE,              // hmac_sha256_update: the message
        FINAL_INNER,         // hmac_sha256_final: finish the inner hash
        FINAL_OUTER_INIT,    // hmac_sha256_final: start the outer hash
        FINAL_OUTER_KEY,     // hmac_sha256_final: hash the outer key
        FINAL_OUTER_DIGEST,  // hmac_sha256_final: hash the inner digest
        FINAL_OUTER,         // hmac_sha256_final: finish the outer hash
        FINAL_ZERO,          // hmac_sha256_final: clear the context
        COPY_OKM,            // hkdf_sha256: the output
        ZERO                 // hkdf_sha256: clear the PRK and T(1)
    } phase_t;

    // hkdf_sha256's two HMACs.
    typedef enum logic {
        EXTRACT,  // RFC 5869 2.2: PRK = HMAC-Hash(salt, IKM)
        EXPAND    // RFC 5869 2.3: T(1) = HMAC-Hash(PRK, info || 0x01)
    } stage_t;

    phase_t                             phase;
    stage_t                             stage;

    // hkdf_sha256's arguments, copied at start. saved_salt and saved_salt_len change for an empty
    // salt, as the C's salt and salt_len do.
    logic   [     8*SALT_BYTES_MAX-1:0] saved_salt;
    logic   [        SALT_LEN_BITS-1:0] saved_salt_len;
    logic   [      8*IKM_BYTES_MAX-1:0] saved_ikm;
    logic   [         IKM_LEN_BITS-1:0] saved_ikm_len;
    logic   [     8*INFO_BYTES_MAX-1:0] saved_info;
    logic   [        INFO_LEN_BITS-1:0] saved_info_len;

    logic   [8*SHA256_DIGEST_BYTES-1:0] prk;  // hkdf_sha256's prk
    logic   [ 8*SHA256_BLOCK_BYTES-1:0] padded_key;  // hmac_sha256_init's padded_key
    logic   [ 8*SHA256_BLOCK_BYTES-1:0] outer_key;  // hmac_sha256_t's outer_key

    // hmac_sha256_init's key and key_len: the salt for Extract, the PRK for Expand.
    logic   [ 8*SHA256_BLOCK_BYTES-1:0] key;
    logic   [             FED_BITS-1:0] key_len;

    // The words of one sha256_update: piece_bytes bytes, of which fed have gone to the hash.
    logic   [             FED_BITS-1:0] piece_bytes;
    logic   [             FED_BITS-1:0] fed;

    // The sha256 instance: the C's ctx->inner and outer, one after the other.
    logic                               sha_init;
    logic                               sha_in_valid;
    logic   [                     31:0] sha_in_data;
    logic   [                      2:0] sha_in_bytes;
    logic                               sha_in_ready;
    logic                               sha_finish;
    logic                               sha_done;
    logic   [8*SHA256_DIGEST_BYTES-1:0] sha_digest;
    logic                               sha_wipe;

    sha256 hash (
        .clk     (clk),
        .rst     (rst),
        .init    (sha_init),
        .in_valid(sha_in_valid),
        .in_data (sha_in_data),
        .in_bytes(sha_in_bytes),
        .in_ready(sha_in_ready),
        .finish  (sha_finish),
        .done    (sha_done),
        .digest  (sha_digest),
        .wipe    (sha_wipe)
    );

    assign busy = phase != IDLE;
    assign done = phase == ZERO;

    // What the hash is told: init for one cycle before each hash, finish once it has taken every
    // word of the hash's input, and wipe at the very end, which clears its digest register.
    assign sha_init = phase == INIT_INNER || phase == FINAL_OUTER_INIT;
    assign sha_finish = (phase == FINAL_INNER || phase == FINAL_OUTER) && sha_in_ready;
    assign sha_wipe = phase == ZERO;

    // The key of the HMAC that is running: the salt for Extract, the PRK for Expand.
    always_comb begin
        key = 0;
        if (stage == EXTRACT) begin
            key[8*SALT_BYTES_MAX-1:0] = saved_salt;
            key_len                   = FED_BITS'(saved_salt_len);
        end else begin
            // C: hmac_sha256_init(&mac, prk, sizeof prk);
            key[8*SHA256_DIGEST_BYTES-1:0] = prk;
            key_len                        = FED_BITS'(SHA256_DIGEST_BYTES);
        end
    end

    // The next word for the hash. Each phase that feeds the hash is one sha256_update of the C.
    // `piece_bytes` is how many bytes that update has, and `fed` how many of them the hash has
    // taken. The word offered is bytes `fed` to `fed` + 3 of the update (fewer in its last word).
    // Which bytes those are depends on the phase.
    always_comb begin : next_word
        int unsigned k;  // a byte's place in the update
        case (phase)
            INIT_INNER_KEY, FINAL_OUTER_KEY: piece_bytes = FED_BITS'(SHA256_BLOCK_BYTES);
            UPDATE: begin
                if (stage == EXTRACT) begin
                    piece_bytes = FED_BITS'(saved_ikm_len);  // ikm, ikm_len
                end else begin
                    piece_bytes = FED_BITS'(saved_info_len) + 1;  // info, info_len; then 0x01
                end
            end
            FINAL_OUTER_DIGEST: piece_bytes = FED_BITS'(SHA256_DIGEST_BYTES);
            default: piece_bytes = 0;
        endcase
        sha_in_valid = fed < piece_bytes;
        if (32'(piece_bytes - fed) >= WORD_BYTES) begin
            sha_in_bytes = 3'(WORD_BYTES);
        end else begin
            sha_in_bytes = 3'(piece_bytes - fed);
        end
        sha_in_data = 0;
        for (int unsigned n = 0; n < WORD_BYTES; n++) begin
            k = 32'(fed) + n;
            case (phase)
                INIT_INNER_KEY: begin
                    // C: inner_key[i] = padded_key[i] ^ IPAD;
                    if (k < SHA256_BLOCK_BYTES) begin
                        sha_in_data[8*n+:8] = padded_key[8*k+:8] ^ IPAD;
                    end
                end
                UPDATE: begin
                    if (stage == EXTRACT) begin
                        if (k < 32'(saved_ikm_len)) begin
                            sha_in_data[8*n+:8] = saved_ikm[8*k+:8];
                        end
                    end else begin
                        if (k < 32'(saved_info_len)) begin
                            sha_in_data[8*n+:8] = saved_info[8*k+:8];
                        end else if (k == 32'(saved_info_len)) begin
                            sha_in_data[8*n+:8] = BLOCK_NUMBER_ONE;
                        end
                    end
                end
                FINAL_OUTER_KEY: begin
                    if (k < SHA256_BLOCK_BYTES) begin
                        sha_in_data[8*n+:8] = outer_key[8*k+:8];
                    end
                end
                FINAL_OUTER_DIGEST: begin
                    if (k < SHA256_DIGEST_BYTES) begin
                        sha_in_data[8*n+:8] = sha_digest[8*k+:8];  // the C's inner_digest
                    end
                end
                default: ;
            endcase
        end
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            phase          <= IDLE;
            stage          <= EXTRACT;
            saved_salt     <= 0;
            saved_salt_len <= 0;
            saved_ikm      <= 0;
            saved_ikm_len  <= 0;
            saved_info     <= 0;
            saved_info_len <= 0;
            prk            <= 0;
            padded_key     <= 0;
            outer_key      <= 0;
            fed            <= 0;
            okm            <= 0;
        end else begin
            // The hash took the word that next_word offers: count its bytes.
            if (sha_in_valid && sha_in_ready) begin
                fed <= fed + FED_BITS'(sha_in_bytes);
            end
            case (phase)
                IDLE: begin
                    if (start) begin
                        assert (32'(salt_len) <= SALT_BYTES_MAX);
                        assert (32'(ikm_len) <= IKM_BYTES_MAX);
                        assert (32'(info_len) <= INFO_BYTES_MAX);
                        // Keep a copy of the arguments for the whole operation, and begin with
                        // Extract.
                        saved_salt     <= salt;
                        saved_salt_len <= salt_len;
                        saved_ikm      <= ikm;
                        saved_ikm_len  <= ikm_len;
                        saved_info     <= info;
                        saved_info_len <= info_len;
                        stage          <= EXTRACT;
                        phase          <= SALT;
                    end
                end

                SALT: begin
                    // An empty salt is replaced by 32 zero bytes.
                    // C: if (salt == NULL || salt_len == 0) {
                    // C:     salt = zero_salt; salt_len = sizeof zero_salt;
                    // C: }
                    if (saved_salt_len == 0) begin
                        saved_salt     <= 0;
                        saved_salt_len <= SALT_LEN_BITS'(SHA256_DIGEST_BYTES);
                    end
                    // C: hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
                    phase <= INIT_PAD;
                end

                INIT_PAD: begin
                    // The HMAC's key, followed by zeros up to 64 bytes. A key longer than 64 bytes
                    // cannot occur here, so the C's branch that hashes such a key is left out.
                    // C: memset(padded_key, 0, sizeof padded_key);
                    // C: if (key_len > SHA256_BLOCK_BYTES) { ... }
                    // C: else { memcpy(padded_key, key, key_len); }
                    for (int unsigned i = 0; i < SHA256_BLOCK_BYTES; i++) begin
                        padded_key[8*i+:8] <= i < 32'(key_len) ? key[8*i+:8] : 8'h00;
                    end
                    phase <= INIT_OUTER_KEY;
                end

                INIT_OUTER_KEY: begin
                    // The key of the outer hash, kept until the end of the HMAC.
                    // C: ctx->outer_key[i] = padded_key[i] ^ OPAD;
                    for (int unsigned i = 0; i < SHA256_BLOCK_BYTES; i++) begin
                        outer_key[8*i+:8] <= padded_key[8*i+:8] ^ OPAD;
                    end
                    phase <= INIT_INNER;
                end

                INIT_INNER: begin
                    // Start the inner hash: sha_init is high in this phase.
                    // C: sha256_init(&ctx->inner);
                    phase <= INIT_INNER_KEY;
                end

                INIT_INNER_KEY: begin
                    // Feed the hash the inner key, 64 bytes: the padded key XOR 0x36, which
                    // next_word forms a word at a time.
                    // C: sha256_update(&ctx->inner, inner_key, sizeof inner_key);
                    if (fed == piece_bytes) begin
                        fed   <= 0;
                        phase <= INIT_ZERO;
                    end
                end

                INIT_ZERO: begin
                    // The padded key is no longer needed. The inner key was never stored.
                    // C: secure_zero(padded_key, sizeof padded_key);
                    // C: secure_zero(inner_key, sizeof inner_key);
                    padded_key <= 0;
                    phase      <= UPDATE;
                end

                UPDATE: begin
                    // Feed the hash the HMAC's message: for Extract the ikm, and for Expand the
                    // info followed by the byte 0x01.
                    // C, Extract: hmac_sha256_update(&ctx, data, length), with data = ikm.
                    // C, Expand:  hmac_sha256_update(&mac, info, info_len);
                    //             hmac_sha256_update(&mac, &block_number_one, 1);
                    if (fed == piece_bytes) begin
                        fed   <= 0;
                        phase <= FINAL_INNER;
                    end
                end

                FINAL_INNER: begin
                    // Finish the inner hash (sha_finish) and wait for its digest.
                    // C: sha256_final(&ctx->inner, inner_digest);
                    if (sha_done) begin
                        phase <= FINAL_OUTER_INIT;
                    end
                end

                FINAL_OUTER_INIT: begin
                    // Start the outer hash (sha_init). The inner digest stays in the hash's digest
                    // register, which an init does not clear.
                    // C: sha256_init(&outer);
                    phase <= FINAL_OUTER_KEY;
                end

                FINAL_OUTER_KEY: begin
                    // Feed the hash the outer key, 64 bytes.
                    // C: sha256_update(&outer, ctx->outer_key, sizeof ctx->outer_key);
                    if (fed == piece_bytes) begin
                        fed   <= 0;
                        phase <= FINAL_OUTER_DIGEST;
                    end
                end

                FINAL_OUTER_DIGEST: begin
                    // Feed the hash the inner digest, 32 bytes, from its own digest register.
                    // C: sha256_update(&outer, inner_digest, sizeof inner_digest);
                    if (fed == piece_bytes) begin
                        fed   <= 0;
                        phase <= FINAL_OUTER;
                    end
                end

                FINAL_OUTER: begin
                    // Finish the outer hash (sha_finish). Its digest is the HMAC's result, the C's
                    // mac. Extract's mac is prk. Expand's is t1, kept in the instance's digest.
                    // C: sha256_final(&outer, mac);
                    if (sha_done) begin
                        if (stage == EXTRACT) begin
                            prk <= sha_digest;
                        end
                        phase <= FINAL_ZERO;
                    end
                end

                FINAL_ZERO: begin
                    // Clear the HMAC's context. After Extract, go through the phases again for
                    // Expand, with the PRK as the key. After Expand, deliver the output.
                    // C: secure_zero(inner_digest, sizeof inner_digest);  (replaced by the mac)
                    // C: secure_zero(ctx, sizeof *ctx);  (the inner hash was cleared by its final)
                    outer_key <= 0;
                    if (stage == EXTRACT) begin
                        // C: hmac_sha256_init(&mac, prk, sizeof prk);
                        stage <= EXPAND;
                        phase <= INIT_PAD;
                    end else begin
                        phase <= COPY_OKM;
                    end
                end

                COPY_OKM: begin
                    // The output is T(1), all 32 bytes of it.
                    // C: memcpy(okm, t1, okm_len);
                    okm   <= sha_digest;
                    phase <= ZERO;
                end

                ZERO: begin
                    // Clear the PRK, T(1) and the copies of the arguments. done is high in this
                    // phase.
                    // C: secure_zero(prk, sizeof prk);
                    // C: secure_zero(t1, sizeof t1);  (sha_wipe clears the hash's digest register)
                    prk            <= 0;
                    // The copies of the arguments.
                    saved_salt     <= 0;
                    saved_salt_len <= 0;
                    saved_ikm      <= 0;
                    saved_ikm_len  <= 0;
                    saved_info     <= 0;
                    saved_info_len <= 0;
                    phase          <= IDLE;
                end

                default: phase <= IDLE;
            endcase
            // A wipe pulse clears the output, for a caller whose C wipes its copy (convention 8).
            if (wipe) begin
                okm <= 0;
            end
        end
    end

endmodule
