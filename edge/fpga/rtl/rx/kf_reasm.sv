// kf_reasm.sv: puts key objects together from key frames.
//
// Purpose:   A key object (an EK or a CT) is too large for one symbol, so the sender cuts it
//            into fragments, each in a key frame: kind, number, index, total, then a slice of
//            the object. This module keeps one slot for each object that is arriving,
//            REASM_SLOTS at most, stores each slice at its place, and hands the object over
//            when every fragment has arrived.
// Use:       Pulse `start` with `op` and that operation's inputs, and wait for `done`:
//              OP_CLEAR        empties every slot, and zeroes `evictions`.
//              OP_FEED         with `length`, the length of the key frame (the symbol's body):
//                              places one key frame, read through the `symbol` port. `result`
//                              is KF_IGNORED, KF_STORED or KF_COMPLETE. `kind` and `num` are
//                              the frame's, if it was long enough to hold them. After
//                              KF_COMPLETE the object is bytes 0 to `olen` - 1 of the object
//                              memory.
//              OP_DROP         with `kind_in` and `num_in`: forgets that object's slot.
//              OP_FORGET_DONE  with `kind_in` and `num_in`: forgets the completed objects of
//                              that kind numbered up to `num_in`.
//              OP_PRUNE        with `num_in`: forgets every slot numbered below `num_in`.
//              OP_WIPE         writes zeros over the object memory, once the caller has used it.
//            `result`, `kind`, `num` and `olen` keep their values until an operation sets them.
//            The slots' bytes are in a memory outside the module, addressed by slot and word;
//            the completed object is in another. Run OP_CLEAR before the first key frame.
// Copies:    edge/src/keyframe.c: kf_parse, kf_reasm_clear, find_slot, take_slot,
//            kf_reasm_feed, kf_reasm_drop, kf_reasm_forget_done, kf_reasm_prune;
//            edge/src/receiver.c: the secure_zero of receiver->object (OP_WIPE).
// Spec:      PROTOCOL-edge.md 3.2, 4.2.
// Tested by: tb_kf_reasm.cpp: objects fed in order, shuffled and repeated, malformed frames, a
//            full table, and random operations, each compared with the C functions on the same
//            inputs.
// Timing:    A key frame's header takes eight cycles, and a search of the slots one cycle for
//            each slot. A copy takes two cycles for each step of up to four bytes; a step ends
//            at a word's end in the source or in the destination, so a copy between places
//            aligned differently moves two bytes a step. A wipe of a slot takes one cycle for
//            each of its words. The time depends on the frame's header and length and on the
//            slots' state, never on the bytes of a slice.
// Note:      Receive diode only. kf_pack_header and kf_fragment stay in the firmware.
// Differs:   - One module. The C's functions are operations of one module, chosen by `op`.
//            - Where the bytes are. The C's reassembler is one structure. Here the fields are
//              registers, and slots[].bytes is a memory outside the module, as is `object`.
//            - The key frame is read through a port, as bytes SYMBOL_HEADER_BYTES onward of the
//              symbol that holds it: the C is given a pointer to that byte, `body`.
//            - `fps` is the parameter FPS, fixed when the design is built.
//            - find_slot and take_slot look at one slot each cycle.
//            - Wiping. secure_zero of a slot clears its registers and writes zeros over its
//              bytes. A hardware reset clears the registers and no memory, so OP_CLEAR must
//              follow it.
//            - kf_parse's slice and slen are not outputs: the slice is copied from the symbol.
//              `kind` and `num` are registers, written where the C writes *kind and *num.

module kf_reasm #(
    // The sizes of the channel this end receives (the C's channel->payload_bytes and
    // frag_per_symbol).
    parameter int unsigned PAYLOAD_BYTES = cds_edge_pkg::RX_PAYLOAD_BYTES,
    parameter int unsigned FPS = cds_edge_pkg::RX_FRAG_PER_SYMBOL,
    // Widths: of a slot number, of a byte's place in a slot or the object, and of a word's.
    localparam int unsigned SLOT_BITS = $clog2(cds_edge_pkg::REASM_SLOTS),
    localparam int unsigned ADDR_BITS = $clog2(cds_edge_pkg::REASM_BYTES + 1),
    localparam int unsigned WORD_BITS = $clog2(cds_edge_pkg::REASM_BYTES / 4)
) (
    input  logic                 clk,
    input  logic                 rst,
    input  logic                 start,           // one-cycle pulse, ignored while busy
    input  logic [          2:0] op,              // OP_CLEAR to OP_WIPE
    input  logic [         15:0] length,          // OP_FEED: the key frame's length
    input  logic [          7:0] kind_in,         // OP_DROP, OP_FORGET_DONE: the kind
    input  logic [         63:0] num_in,          // OP_DROP: num; OP_FORGET_DONE: through; OP_PRUNE: below
    output logic                 busy,
    output logic                 done,
    output logic [          1:0] result,          // OP_FEED: kf_feed_t
    output logic [          7:0] kind,            // OP_FEED: the key frame's kind
    output logic [         63:0] num,             // OP_FEED: the key frame's number
    output logic [ADDR_BITS-1:0] olen,            // OP_FEED, KF_COMPLETE: the object's length
    output logic [         63:0] evictions,       // slots taken from a live object when full
    // The symbol that holds the key frame, read only.
    output logic                 symbol_rd_en,
    output logic [         13:0] symbol_rd_word,
    input  logic [         31:0] symbol_rd_data,
    // The bytes of the objects arriving (slots[].bytes): read and written through one address,
    // never both in one cycle.
    output logic                 bytes_rd_en,
    output logic                 bytes_wr_en,
    output logic [SLOT_BITS-1:0] bytes_slot,      // which slot, 0 to REASM_SLOTS - 1
    output logic [WORD_BITS-1:0] bytes_word,
    input  logic [         31:0] bytes_rd_data,
    output logic [          3:0] bytes_wr_strb,
    output logic [         31:0] bytes_wr_data,
    // The completed object, written only: the caller reads it.
    output logic                 object_wr_en,
    output logic [WORD_BITS-1:0] object_wr_word,
    output logic [          3:0] object_wr_strb,
    output logic [         31:0] object_wr_data
);

    // The operations, the values of `op`.
    localparam logic [2:0] OP_CLEAR = 3'd0;  // kf_reasm_clear
    localparam logic [2:0] OP_FEED = 3'd1;  // kf_reasm_feed
    localparam logic [2:0] OP_DROP = 3'd2;  // kf_reasm_drop
    localparam logic [2:0] OP_FORGET_DONE = 3'd3;  // kf_reasm_forget_done
    localparam logic [2:0] OP_PRUNE = 3'd4;  // kf_reasm_prune
    localparam logic [2:0] OP_WIPE = 3'd5;  // the receiver's secure_zero of receiver->object

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath
    localparam int unsigned SLOTS = cds_edge_pkg::REASM_SLOTS;
    localparam int unsigned PARTS = cds_edge_pkg::REASM_PARTS_MAX;
    localparam int unsigned PART_BITS = $clog2(PARTS);
    localparam int unsigned COUNT_BITS = $clog2(PARTS + 1);  // counts of fragments, up to PARTS
    localparam int unsigned REASM_BYTES = cds_edge_pkg::REASM_BYTES;
    localparam int unsigned REASM_WORDS = REASM_BYTES / WORD_BYTES;
    localparam int unsigned KF_HEADER_BYTES = cds_edge_pkg::KF_HEADER_BYTES;
    // Where the slice starts in the symbol: after the symbol's header and the key frame's.
    localparam int unsigned SLICE_OFFSET = cds_edge_pkg::SYMBOL_HEADER_BYTES + KF_HEADER_BYTES;
    localparam int unsigned HEADER_WORDS = (SLICE_OFFSET + WORD_BYTES - 1) / WORD_BYTES;

    // The sizes the C's channel and tables must have, checked when the design is built.
    if (SLICE_OFFSET + FPS > PAYLOAD_BYTES || PAYLOAD_BYTES > 65535) begin : g_size_check
        $error("kf_reasm: a slice of FPS bytes must fit in a symbol of PAYLOAD_BYTES");
    end
    if (REASM_BYTES % WORD_BYTES != 0 || PARTS > 16 || HEADER_WORDS != 4) begin : g_table_check
        $error("kf_reasm: REASM_BYTES must be whole words, REASM_PARTS_MAX at most 16");
    end

    // How the module works. Each operation is a few states, in the order of its C function. Two
    // steps are shared, and each returns to the state its user names: S_WIPE writes zeros over one
    // slot's bytes and clears its registers, and S_COPY copies bytes from one memory to another.
    //
    // The trailing comments in the list of states are the C's lines. Elsewhere, a comment that
    // starts with "C:" gives the C line that an RTL line copies.
    typedef enum logic [4:0] {
        S_IDLE,
        S_WIPE,            // secure_zero(slot, sizeof *slot)
        S_ZERO,            // secure_zero(receiver->object, ...)
        S_COPY,            // memcpy: read up to four bytes
        S_COPY_WRITE,      // ... and write them
        S_CLEAR,           // secure_zero(r, sizeof *r)
        S_CLEAR_NEXT,      // ... the next slot, until all are wiped
        S_SCAN,            // for (i = 0; i < REASM_SLOTS; i++): wipe the slots the operation names
        S_SCAN_NEXT,
        S_FEED,            // kf_parse: if (length < KF_HEADER_BYTES) return false;
        S_FEED_READ,       // ... *kind = body[0]; *num = ...; *idx = body[9]; *total = body[10];
        S_FEED_TAKE,
        S_FEED_CHECK,      // if ((*kind != K_EK && *kind != K_CT) || slen > fps) return KF_IGNORED;
        S_FEED_FIND,       // find_slot(r, *kind, *num)
        S_FEED_NEW,        // if (slot == NULL): the checks of total
        S_FEED_TAKE_SLOT,  // take_slot: a free slot, or the lowest-numbered
        S_FEED_EVICT,      // r->evictions++; secure_zero(lowest, sizeof *lowest);
        S_FEED_CLAIM,      // slot->used = true; slot->kind, num, total
        S_FEED_PLACE,      // if (slot->done || idx >= slot->total); memcpy of the slice
        S_FEED_HAVE,       // slot->part_len[idx] = slen; slot->have, slot->count
        S_FEED_COUNT,      // if (slot->count < slot->total) return KF_STORED; slot->done = true;
        S_FEED_PART,       // for (i = 0; i < slot->total; i++) memcpy(object + n, ...)
        S_DONE
    } state_t;
    state_t state, after_wipe, after_copy;

    // The fields of each slot (kf_slot_t), but for bytes[], which is in the memory.
    logic [SLOTS-1:0] slot_used;
    logic [SLOTS-1:0] slot_done;
    logic [SLOTS-1:0][7:0] slot_kind;
    logic [SLOTS-1:0][63:0] slot_num;
    logic [SLOTS-1:0][7:0] slot_total;
    logic [SLOTS-1:0][PARTS-1:0] slot_have;
    logic [SLOTS-1:0][COUNT_BITS-1:0] slot_count;
    logic [SLOTS-1:0][PARTS-1:0][15:0] slot_part_len;

    // The inputs, kept for the whole operation, and the key frame's idx and total.
    logic [2:0] op_r;
    logic [15:0] length_r;
    logic [7:0] kind_r;
    logic [63:0] num_r;
    logic [7:0] idx;
    logic [7:0] total;

    logic [SLOT_BITS-1:0] i;  // the slot a loop looks at
    logic [SLOT_BITS-1:0] slot;  // the key frame's slot
    logic [SLOT_BITS-1:0] lowest;  // take_slot: the lowest-numbered slot so far
    logic [SLOT_BITS-1:0] wipe_slot;  // the slot S_WIPE clears
    logic [WORD_BITS-1:0] w;  // the word S_WIPE or S_ZERO writes
    logic [1:0] header_word;  // the word of the header being read
    logic [COUNT_BITS-1:0] part;  // the part being copied to the object
    logic [ADDR_BITS-1:0] n;  // the C's n: bytes of the object so far

    // The copy: `remaining` bytes from byte src_addr of one memory to byte dst_addr of another.
    logic to_object;  // from the slot to the object; otherwise from the symbol to the slot
    logic [ADDR_BITS-1:0] src_addr;
    logic [ADDR_BITS-1:0] dst_addr;
    logic [15:0] remaining;

    // One step takes the bytes up to the end of the source word or of the destination word,
    // whichever comes first, or the bytes that remain.
    logic [2:0] src_room;
    logic [2:0] dst_room;
    logic [2:0] room;
    logic [2:0] take;
    logic [3:0] take_strb;
    logic [31:0] copy_rd_data;
    logic [31:0] copy_wr_data;
    logic [3:0] copy_wr_strb;
    assign src_room = 3'd4 - 3'(src_addr[1:0]);
    assign dst_room = 3'd4 - 3'(dst_addr[1:0]);
    assign room = src_room < dst_room ? src_room : dst_room;
    assign take = remaining < 16'(room) ? remaining[2:0] : room;
    assign take_strb = 4'((5'd1 << take) - 5'd1);
    assign copy_rd_data = to_object ? bytes_rd_data : symbol_rd_data;
    assign copy_wr_data = (copy_rd_data >> {src_addr[1:0], 3'b000}) << {dst_addr[1:0], 3'b000};
    assign copy_wr_strb = take_strb << dst_addr[1:0];

    // C: *slen = length - KF_HEADER_BYTES;
    logic [15:0] slen;
    assign slen = length_r - 16'(KF_HEADER_BYTES);

    // Whether slot i holds the object named: by the key frame, or by OP_DROP's inputs.
    logic holds;
    assign holds = slot_used[i] && slot_kind[i] == kind_r && slot_num[i] == num_r;

    // Whether the operation wipes slot i.
    logic wipes;
    always_comb begin
        case (op_r)
            // C: find_slot(r, kind, num)
            OP_DROP: wipes = holds;
            // C: if (slot->used && slot->done && slot->kind == kind && slot->num <= through)
            OP_FORGET_DONE:
            wipes = slot_used[i] && slot_done[i] && slot_kind[i] == kind_r && slot_num[i] <= num_r;
            // C: if (r->slots[i].used && r->slots[i].num < below)
            default: wipes = slot_used[i] && slot_num[i] < num_r;
        endcase
    end

    logic last_slot;
    assign last_slot = 32'(i) + 1 == SLOTS;

    always_ff @(posedge clk) begin
        if (rst) begin
            state <= S_IDLE;
            result <= 0;
            kind <= 0;
            num <= 0;
            olen <= 0;
            evictions <= 0;
            slot_used <= '0;
            slot_done <= '0;
            slot_kind <= '0;
            slot_num <= '0;
            slot_total <= '0;
            slot_have <= '0;
            slot_count <= '0;
            slot_part_len <= '0;
        end else begin
            case (state)
                S_IDLE: begin
                    if (start) begin
                        // Keep the inputs for the whole operation, as the C's arguments are kept.
                        op_r <= op;
                        length_r <= length;
                        kind_r <= kind_in;
                        num_r <= num_in;
                        i <= 0;
                        w <= 0;
                        case (op)
                            OP_CLEAR: state <= S_CLEAR;
                            OP_FEED: state <= S_FEED;
                            OP_DROP, OP_FORGET_DONE, OP_PRUNE: state <= S_SCAN;
                            OP_WIPE: state <= S_ZERO;
                            default: state <= S_DONE;  // no such operation: nothing changes
                        endcase
                    end
                end

                // The shared steps.
                S_WIPE: begin
                    // The outputs below write zeros to word w of the slot.
                    w <= w + 1;
                    if (32'(w) + 1 == REASM_WORDS) begin
                        w <= 0;
                        slot_used[wipe_slot] <= 0;
                        slot_done[wipe_slot] <= 0;
                        slot_kind[wipe_slot] <= 0;
                        slot_num[wipe_slot] <= 0;
                        slot_total[wipe_slot] <= 0;
                        slot_have[wipe_slot] <= 0;
                        slot_count[wipe_slot] <= 0;
                        slot_part_len[wipe_slot] <= 0;
                        state <= after_wipe;
                    end
                end
                S_ZERO: begin
                    // The outputs below write zeros to word w of the object.
                    w <= w + 1;
                    if (32'(w) + 1 == REASM_WORDS) begin
                        w <= 0;
                        state <= S_DONE;
                    end
                end
                S_COPY: begin
                    // The outputs below read the word that holds byte src_addr.
                    if (remaining == 0) begin
                        state <= after_copy;
                    end else begin
                        state <= S_COPY_WRITE;
                    end
                end
                S_COPY_WRITE: begin
                    // The outputs below write `take` bytes of that word at byte dst_addr.
                    src_addr <= src_addr + ADDR_BITS'(take);
                    dst_addr <= dst_addr + ADDR_BITS'(take);
                    remaining <= remaining - 16'(take);
                    state <= S_COPY;
                end

                // kf_reasm_clear
                S_CLEAR: begin
                    // C: secure_zero(r, sizeof *r); the counter here, the slots next.
                    evictions <= 0;
                    wipe_slot <= 0;
                    after_wipe <= S_CLEAR_NEXT;
                    state <= S_WIPE;
                end
                S_CLEAR_NEXT: begin
                    if (32'(wipe_slot) + 1 < SLOTS) begin
                        wipe_slot <= wipe_slot + 1;
                        state <= S_WIPE;
                    end else begin
                        state <= S_DONE;
                    end
                end

                // kf_reasm_drop, kf_reasm_forget_done, kf_reasm_prune
                S_SCAN: begin
                    if (wipes) begin
                        // C: secure_zero(slot, sizeof *slot);
                        wipe_slot <= i;
                        // find_slot stops at the first slot that holds the object.
                        after_wipe <= op_r == OP_DROP ? S_DONE : S_SCAN_NEXT;
                        state <= S_WIPE;
                    end else begin
                        state <= S_SCAN_NEXT;
                    end
                end
                S_SCAN_NEXT: begin
                    if (last_slot) begin
                        state <= S_DONE;
                    end else begin
                        i <= i + 1;
                        state <= S_SCAN;
                    end
                end

                // kf_reasm_feed, with kf_parse, find_slot and take_slot
                S_FEED: begin
                    // C: if (length < KF_HEADER_BYTES) return false;
                    if (32'(length_r) < KF_HEADER_BYTES) begin
                        result <= 2'(cds_edge_pkg::KF_IGNORED);  // C: return KF_IGNORED;
                        state  <= S_DONE;
                    end else begin
                        header_word <= 0;
                        state <= S_FEED_READ;
                    end
                end
                S_FEED_READ: begin
                    // The outputs below read a word of the symbol's first sixteen bytes.
                    state <= S_FEED_TAKE;
                end
                S_FEED_TAKE: begin
                    // The key frame is bytes 3 onward of the symbol: body[j] is byte 3 + j.
                    case (header_word)
                        2'd0: begin
                            kind   <= symbol_rd_data[31:24];  // C: *kind = body[0];
                            kind_r <= symbol_rd_data[31:24];
                        end
                        2'd1: begin
                            // C: *num = load_u64_be(body + 1); its first four bytes
                            num[63:32] <= {
                                symbol_rd_data[7:0],
                                symbol_rd_data[15:8],
                                symbol_rd_data[23:16],
                                symbol_rd_data[31:24]
                            };
                        end
                        2'd2: begin
                            num[31:0] <= {
                                symbol_rd_data[7:0],
                                symbol_rd_data[15:8],
                                symbol_rd_data[23:16],
                                symbol_rd_data[31:24]
                            };
                        end
                        default: begin
                            idx   <= symbol_rd_data[7:0];  // C: *idx = body[9];
                            total <= symbol_rd_data[15:8];  // C: *total = body[10];
                        end
                    endcase
                    header_word <= header_word + 1;
                    state <= header_word == 2'd3 ? S_FEED_CHECK : S_FEED_READ;
                end
                S_FEED_CHECK: begin
                    num_r <= num;
                    if ((32'(kind) != cds_edge_pkg::K_EK && 32'(kind) != cds_edge_pkg::K_CT) || 32'(slen) > FPS) begin
                        result <= 2'(cds_edge_pkg::KF_IGNORED);  // C: return KF_IGNORED;
                        state  <= S_DONE;
                    end else begin
                        state <= S_FEED_FIND;
                    end
                end
                S_FEED_FIND: begin
                    // C: if (r->slots[i].used && r->slots[i].kind == kind && r->slots[i].num == num)
                    if (holds) begin
                        slot  <= i;
                        state <= S_FEED_PLACE;
                    end else if (last_slot) begin
                        state <= S_FEED_NEW;
                    end else begin
                        i <= i + 1;
                    end
                end
                S_FEED_NEW: begin
                    // C: if (total == 0 || total > KF_TOTAL_MAX) return KF_IGNORED;
                    // C: if (total > REASM_PARTS_MAX || (size_t)total * fps > REASM_BYTES)
                    // C:     return KF_IGNORED;
                    if (total == 0 || 32'(total) > cds_edge_pkg::KF_TOTAL_MAX || 32'(total) > PARTS ||
                        32'(total) * FPS > REASM_BYTES) begin
                        result <= 2'(cds_edge_pkg::KF_IGNORED);
                        state  <= S_DONE;
                    end else begin
                        i <= 0;
                        lowest <= 0;
                        state <= S_FEED_TAKE_SLOT;
                    end
                end
                S_FEED_TAKE_SLOT: begin
                    if (!slot_used[i]) begin
                        slot  <= i;  // C: return &r->slots[i];
                        state <= S_FEED_CLAIM;
                    end else begin
                        // C: if (lowest == NULL || r->slots[i].num < lowest->num) lowest = &r->slots[i];
                        if (i == 0 || slot_num[i] < slot_num[lowest]) begin
                            lowest <= i;
                        end
                        if (last_slot) begin
                            state <= S_FEED_EVICT;
                        end else begin
                            i <= i + 1;
                        end
                    end
                end
                S_FEED_EVICT: begin
                    evictions <= evictions + 1;  // C: r->evictions++;
                    // C: secure_zero(lowest, sizeof *lowest); return lowest;
                    wipe_slot <= lowest;
                    slot <= lowest;
                    after_wipe <= S_FEED_CLAIM;
                    state <= S_WIPE;
                end
                S_FEED_CLAIM: begin
                    slot_used[slot] <= 1;  // C: slot->used = true;
                    slot_kind[slot] <= kind;  // C: slot->kind = *kind;
                    slot_num[slot] <= num;  // C: slot->num = *num;
                    slot_total[slot] <= total;  // C: slot->total = total;
                    state <= S_FEED_PLACE;
                end
                S_FEED_PLACE: begin
                    if (slot_done[slot] || idx >= slot_total[slot]) begin
                        result <= 2'(cds_edge_pkg::KF_IGNORED);  // C: return KF_IGNORED;
                        state  <= S_DONE;
                    end else begin
                        // C: memcpy(slot->bytes + (size_t)idx * fps, slice, slen);
                        to_object <= 0;
                        src_addr <= ADDR_BITS'(SLICE_OFFSET);
                        dst_addr <= ADDR_BITS'(32'(idx[PART_BITS-1:0]) * FPS);
                        remaining <= slen;
                        after_copy <= S_FEED_HAVE;
                        state <= S_COPY;
                    end
                end
                S_FEED_HAVE: begin
                    // C: slot->part_len[idx] = (uint16_t)slen;
                    slot_part_len[slot][idx[PART_BITS-1:0]] <= slen;
                    // C: if (!(slot->have & (uint16_t)(1u << idx)))
                    if (!slot_have[slot][idx[PART_BITS-1:0]]) begin
                        slot_have[slot][idx[PART_BITS-1:0]] <= 1;  // C: slot->have |= ...
                        slot_count[slot] <= slot_count[slot] + 1;  // C: slot->count++;
                    end
                    state <= S_FEED_COUNT;
                end
                S_FEED_COUNT: begin
                    if (8'(slot_count[slot]) < slot_total[slot]) begin
                        result <= 2'(cds_edge_pkg::KF_STORED);  // C: return KF_STORED;
                        state  <= S_DONE;
                    end else begin
                        slot_done[slot] <= 1;  // C: slot->done = true;
                        part <= 0;
                        n <= 0;  // C: size_t n = 0;
                        state <= S_FEED_PART;
                    end
                end
                S_FEED_PART: begin
                    if (8'(part) < slot_total[slot]) begin
                        // C: memcpy(object + n, slot->bytes + (size_t)i * fps, slot->part_len[i]);
                        to_object <= 1;
                        src_addr <= ADDR_BITS'(32'(part) * FPS);
                        dst_addr <= n;
                        remaining <= slot_part_len[slot][part[PART_BITS-1:0]];
                        // C: n += slot->part_len[i];
                        n <= n + ADDR_BITS'(slot_part_len[slot][part[PART_BITS-1:0]]);
                        part <= part + 1;
                        after_copy <= S_FEED_PART;
                        state <= S_COPY;
                    end else begin
                        olen   <= n;  // C: *olen = n;
                        result <= 2'(cds_edge_pkg::KF_COMPLETE);  // C: return KF_COMPLETE;
                        state  <= S_DONE;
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

    // The symbol is read for the key frame's header, and for its slice.
    logic copy_read;
    assign copy_read = state == S_COPY && remaining != 0;
    assign symbol_rd_en = state == S_FEED_READ || (copy_read && !to_object);
    assign symbol_rd_word = state == S_FEED_READ ? 14'(header_word) : 14'(src_addr / WORD_BYTES);

    // The slots' bytes: a wipe, the slice of a key frame written, or a part of the object read.
    always_comb begin
        bytes_rd_en = 0;
        bytes_wr_en = 0;
        bytes_slot = slot;
        bytes_word = WORD_BITS'(w);
        bytes_wr_strb = '1;
        bytes_wr_data = 0;
        case (state)
            S_WIPE: begin
                bytes_wr_en = 1;
                bytes_slot  = wipe_slot;
            end
            S_COPY: begin
                bytes_rd_en = copy_read && to_object;
                bytes_word  = WORD_BITS'(src_addr / WORD_BYTES);
            end
            S_COPY_WRITE: begin
                bytes_wr_en = !to_object;
                bytes_word = WORD_BITS'(dst_addr / WORD_BYTES);
                bytes_wr_strb = copy_wr_strb;
                bytes_wr_data = copy_wr_data;
            end
            default: begin
            end
        endcase
    end

    // The object: zeros, or a part copied from the slot.
    assign object_wr_en   = state == S_ZERO || (state == S_COPY_WRITE && to_object);
    assign object_wr_word = state == S_ZERO ? w : WORD_BITS'(dst_addr / WORD_BYTES);
    assign object_wr_strb = state == S_ZERO ? '1 : copy_wr_strb;
    assign object_wr_data = state == S_ZERO ? 0 : copy_wr_data;

endmodule
