// rx_window.sv: the reorder window.
//
// Purpose:   Packets can arrive out of order, more than once, or not at all. This module holds
//            the rows of the blocks that are arriving, WINDOW_BLOCKS blocks at most, and hands
//            the blocks over strictly in order. A block is handed over as soon as K of its rows
//            have arrived, with its missing sources rebuilt by the Reed-Solomon code. A block
//            that is still short when the stream has clearly moved past it is given up on.
// Use:       Pulse `start` with `op` and that operation's inputs, and wait for `done`:
//              OP_RESET    with `block_id` (the block where a run was first seen): empties the
//                          window and starts it there.
//              OP_CLOSE    flushes the window before a restart: the OP_NEXT calls that follow
//                          deliver every complete block and give up the rest as RX_PREJOIN.
//              OP_INSERT   with `block_id` and `index`: places one opened row, read through the
//                          `symbol` port. `result` is RX_INSERTED, RX_LATE, RX_REPEATED or
//                          RX_DRAIN_FIRST. `lost_block` pulses once for each incomplete block
//                          pushed out to make room. After RX_DRAIN_FIRST, run OP_NEXT until
//                          RX_NOTHING and insert the row again.
//              OP_MARK_K0  with `block_id` and `index`: marks that row as opened under K0.
//              OP_NEXT     takes the next block out, in order. `result` is RX_NOTHING,
//                          RX_DELIVERED, RX_RECOVERED, RX_LOST or RX_PREJOIN. After
//                          RX_DELIVERED or RX_RECOVERED the K sources are rows 0 to K - 1 of
//                          the delivered memory, and `delivered_k0_rows` says which of the
//                          block's rows opened under K0.
//              OP_WIPE     writes zeros over the delivered memory, once the caller has used it.
//            `result` keeps its value until the next `start`. The rows are in a memory outside
//            the module, addressed by slot, row and word; the delivered sources are in another.
//            Run OP_RESET before the first row of a run.
// Copies:    edge/src/block.c: rx_window_reset, rx_window_close, slot_holds, advance,
//            claim_slot, rx_window_insert, rx_window_mark_k0, deliver, rx_window_next;
//            edge/src/receiver.c: the secure_zero of window.delivered (OP_WIPE).
// Spec:      PROTOCOL-edge.md 4.2 step 5.
// Tested by: tb_rx_window.cpp: streams with losses, reordering, repeats, late rows, jumps
//            ahead and restarts, and random operations, each compared with the C functions on
//            the same inputs; the theorems of Window.lean and Replay/Receiver.lean, proved on
//            the RTL (level 4).
// Timing:    A copy of a row takes two cycles for each 32-bit word, and a wipe of a slot one
//            cycle for each word of each of its M rows. A block's slot number takes eight
//            cycles. OP_INSERT's loop takes one cycle for each block pushed out, and a wipe
//            more for each of them that held rows. Rebuilding sources takes the time of
//            rs_decode.sv. The time depends on the block numbers, on which rows arrived and on
//            the window's state, never on the bytes of a row.
// Note:      Receive diode only.
// Differs:   - One module. The C's functions are operations of one module, chosen by `op`.
//            - Where the rows are. The C's window is one structure. Here the fields are
//              registers, and slots[].symbols and delivered[] are two memories outside the
//              module. The row to insert is read through a port (wire_open.sv's opened_rd).
//            - The channel's k, m and payload_bytes are the parameters K, R (m = K + R) and
//              PAYLOAD_BYTES, fixed when the design is built. The C's rs is rs_decode.sv's.
//            - Slot numbers. block % WINDOW_BLOCKS is worked out a byte at a time, eight cycles
//              for a 64-bit block number: a divider would be far slower than the clock. The
//              slot of next_block is kept in a register, next_slot, and stepped by advance.
//            - Wiping. secure_zero of a slot clears its registers and writes zeros over its
//              rows. claim_slot's secure_zero of a slot that is not in use clears nothing: such
//              a slot was wiped when it was last released. A hardware reset clears the
//              registers and no memory, so OP_RESET must follow it.
//            - deliver. Whether all sources arrived is one AND of the present bits. Missing
//              sources are rebuilt in place, in the slot, and then the K sources are copied
//              to the delivered memory, where the C's rs_decode writes them directly. The
//              arrays symbol[], source_out[] and out[] have no counterpart: out[j] is row j
//              of the delivered memory.
//            - lost_blocks. The C adds to a counter of the caller's. Here `lost_block` pulses
//              once for each block, and the caller counts.
//            - The theorems of formal/CdsLink/Window.lean are assertions here, under their
//              names: next_gives_up_only_incomplete, insert_never_evicts_complete and
//              drain_first_head_delivered. The last needs one register the C has no field
//              for, drain_first, set when an insert returns RX_DRAIN_FIRST.
//            - index. OP_INSERT's index must be below M, as in the C, where it indexes an
//              array; an assertion checks it.

module rx_window #(
    // The sizes of the channel this end receives (the C's channel->k, r and payload_bytes).
    parameter int unsigned K = cds_edge_pkg::RX_K,
    parameter int unsigned R = cds_edge_pkg::RX_R,
    parameter int unsigned PAYLOAD_BYTES = cds_edge_pkg::RX_PAYLOAD_BYTES,
    // Widths: of a slot number, of a row number, and of a source row number.
    localparam int unsigned SLOT_BITS = $clog2(cds_edge_pkg::WINDOW_BLOCKS),
    localparam int unsigned INDEX_BITS = $clog2(cds_edge_pkg::RS_M_MAX),
    localparam int unsigned SOURCE_BITS = $clog2(cds_edge_pkg::RS_K_MAX)
) (
    input  logic                   clk,
    input  logic                   rst,
    input  logic                   start,              // one-cycle pulse, ignored while busy
    input  logic [            2:0] op,                 // OP_RESET to OP_WIPE
    input  logic [           63:0] block_id,           // OP_RESET: first_block; OP_INSERT, OP_MARK_K0
    input  logic [ INDEX_BITS-1:0] index,              // OP_INSERT, OP_MARK_K0: the row in its block
    output logic                   busy,
    output logic                   done,
    output logic [            2:0] result,             // OP_INSERT: rx_insert_t; OP_NEXT: rx_drain_t
    output logic                   lost_block,         // OP_INSERT: one pulse for each (*lost_blocks)++
    // The window's fields.
    output logic [           63:0] first_block,        // the block this run was joined at
    output logic [           63:0] next_block,         // the block to deliver next
    output logic [           63:0] high_block,         // the highest block seen
    output logic [           31:0] later_packets,      // new packets of later blocks since next_block moved
    output logic [           31:0] delivered_k0_rows,  // the last delivered block's k0_rows
    // The row to insert, read only.
    output logic                   symbol_rd_en,
    output logic [           13:0] symbol_rd_word,
    input  logic [           31:0] symbol_rd_data,
    // The rows of the blocks held (slots[].symbols): read and written through one address, never
    // both in one cycle.
    output logic                   slot_rd_en,
    output logic                   slot_wr_en,
    output logic [  SLOT_BITS-1:0] slot_slot,          // which slot, 0 to WINDOW_BLOCKS - 1
    output logic [ INDEX_BITS-1:0] slot_row,           // which row, 0 to M - 1
    output logic [           13:0] slot_word,
    input  logic [           31:0] slot_rd_data,
    output logic [            3:0] slot_wr_strb,
    output logic [           31:0] slot_wr_data,
    // The sources of the last delivered block (delivered[]), written only: the caller reads them.
    output logic                   delivered_wr_en,
    output logic [SOURCE_BITS-1:0] delivered_wr_row,   // which source, 0 to K - 1
    output logic [           13:0] delivered_wr_word,
    output logic [            3:0] delivered_wr_strb,
    output logic [           31:0] delivered_wr_data
);

    // The operations, the values of `op`.
    localparam logic [2:0] OP_RESET = 3'd0;  // rx_window_reset
    localparam logic [2:0] OP_CLOSE = 3'd1;  // rx_window_close
    localparam logic [2:0] OP_INSERT = 3'd2;  // rx_window_insert
    localparam logic [2:0] OP_MARK_K0 = 3'd3;  // rx_window_mark_k0
    localparam logic [2:0] OP_NEXT = 3'd4;  // rx_window_next
    localparam logic [2:0] OP_WIPE = 3'd5;  // the receiver's secure_zero of window.delivered

    localparam int unsigned M = K + R;  // the C's channel->m
    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath
    localparam int unsigned WINDOW_BLOCKS = cds_edge_pkg::WINDOW_BLOCKS;
    localparam int unsigned COUNT_BITS = $clog2(cds_edge_pkg::RS_M_MAX + 1);  // counts of rows, up to M
    localparam int unsigned ROWS_BITS = 32;  // the bits of present and k0_rows, uint32_t in the C
    localparam int unsigned BIT_BITS = $clog2(ROWS_BITS);
    localparam int unsigned BLOCK_BYTES = 8;  // the bytes of a block number
    localparam logic [63:0] REORDER_WINDOW = 64'(cds_edge_pkg::REORDER_WINDOW);

    // The sizes the C's channel must have (constants.h), checked when the design is built.
    // rs_decode.sv makes rs_init's check of K and R.
    if (M > ROWS_BITS || M > cds_edge_pkg::M_MAX || K > cds_edge_pkg::K_MAX) begin : g_rows_check
        $error("rx_window: K must be at most K_MAX, and K + R at most M_MAX and the bits of present");
    end
    if (PAYLOAD_BYTES < 1 || PAYLOAD_BYTES > 65535) begin : g_size_check
        $error("rx_window: PAYLOAD_BYTES must be 1 to 65535");
    end

    // How the module works. Each operation is a few states, in the order of its C function. Three
    // steps are shared, and each returns to the state its user names: S_MOD works out a block's
    // slot number, S_WIPE writes zeros over one slot's rows and clears its registers, and S_ZERO
    // writes zeros over the delivered memory.
    //
    // The trailing comments in the list of states are the C's lines. Elsewhere, a comment that
    // starts with "C:" gives the C line that an RTL line copies.
    typedef enum logic [4:0] {
        S_IDLE,              // waiting for start
        // The shared steps.
        S_MOD,               // block_id % WINDOW_BLOCKS, a byte in each cycle
        S_WIPE,              // secure_zero(slot, sizeof *slot);
        S_ZERO,              // secure_zero(window->delivered, ...);
        // rx_window_reset
        S_RESET,             // secure_zero(window, ...); first_block, next_block, high_block
        S_RESET_SLOTS,       // ... the rows of the next slot, until all are wiped
        S_RESET_NEXT_SLOT,   // the slot of next_block
        S_RESET_DONE,
        // rx_window_close
        S_CLOSE,             // if (high_block >= next_block) { high_block += ...; first_block = ...; }
        // rx_window_insert
        S_INSERT_LATE,       // if (block_id < window->next_block) return RX_LATE;
        S_INSERT_LOOP,       // while (block_id - window->next_block > REORDER_WINDOW) { ... }
        S_INSERT_ADVANCE,    // advance(window); after the wipe of a slot that held rows
        S_INSERT_HIGH,       // if (block_id > window->high_block) window->high_block = block_id;
        S_INSERT_CLAIM,      // claim_slot: if (!slot_holds(slot, block_id)) secure_zero(slot, ...);
        S_INSERT_CLAIMED,    // claim_slot: slot->used = true; slot->block_id = block_id;
        S_INSERT_PRESENT,    // if (slot->present & (UINT32_C(1) << index)) return RX_REPEATED;
        S_INSERT_READ,       // memcpy(slot->symbols[index], symbol, payload_bytes): the read
        S_INSERT_WRITE,      // ... the write
        S_INSERT_COUNT,      // slot->present |= ...; slot->count++; later_packets++; return RX_INSERTED;
        // rx_window_mark_k0
        S_MARK,              // if (slot_holds(slot, block_id) && index < M_MAX) slot->k0_rows |= ...;
        // rx_window_next and deliver
        S_NEXT,              // if (here && slot->count >= channel->k) ... else give up or RX_NOTHING
        S_NEXT_DECODE,       // deliver: rs_decode(rs, symbol, channel->payload_bytes, source_out);
        S_NEXT_DECODE_WAIT,  // ... until done
        S_NEXT_READ,         // deliver: memcpy(window->delivered[j], slot->symbols[j], ...): the read
        S_NEXT_WRITE,        // ... the write
        S_NEXT_K0,           // window->delivered_k0_rows = slot->k0_rows; secure_zero(slot, ...);
        S_NEXT_ADVANCE,      // advance(window); return result;
        S_DONE               // the last cycle
    } state_t;

    state_t state;
    state_t after_mod;  // where S_MOD returns to
    state_t after_wipe;  // where S_WIPE returns to
    state_t after_zero;  // where S_ZERO returns to

    logic [63:0] block_id_r;  // block_id, held from start
    logic [INDEX_BITS-1:0] index_r;  // index, held from start

    // The slots' fields (rx_slot_t), one entry for each slot. The rows are in the slot memory.
    logic [WINDOW_BLOCKS-1:0] slot_used;
    logic [WINDOW_BLOCKS-1:0][63:0] slot_block_id;
    logic [WINDOW_BLOCKS-1:0][ROWS_BITS-1:0] slot_present;
    logic [WINDOW_BLOCKS-1:0][ROWS_BITS-1:0] slot_k0_rows;
    logic [WINDOW_BLOCKS-1:0][COUNT_BITS-1:0] slot_count;

    logic [SLOT_BITS-1:0] next_slot;  // next_block % WINDOW_BLOCKS
    logic drain_first;  // the last operation was an insert that returned RX_DRAIN_FIRST
    logic [SLOT_BITS-1:0] wipe_slot;  // the slot S_WIPE clears
    logic [COUNT_BITS-1:0] row;  // the row being wiped or copied
    logic [16:0] b;  // the first byte of the word being wiped or copied, a multiple of 4

    // S_MOD: the bytes of the block number still to take, highest first; the remainder so far;
    // and the bytes taken. After S_MOD, mod_r is the slot of the block: the C's
    // block_id % WINDOW_BLOCKS.
    logic [63:0] mod_value;
    logic [63:0] reset_next_block;  // the next_block that rx_window_reset sets
    assign reset_next_block = block_id_r > REORDER_WINDOW ? block_id_r - REORDER_WINDOW : 0;
    logic [SLOT_BITS-1:0] mod_r;
    logic [$clog2(BLOCK_BYTES)-1:0] mod_n;

    // One step of the remainder: (256 * r + next byte) % WINDOW_BLOCKS.
    function automatic logic [SLOT_BITS-1:0] mod_step(input logic [SLOT_BITS-1:0] r, input logic [7:0] next);
        logic [SLOT_BITS+7:0] value;
        value = {r, next};
        mod_step = SLOT_BITS'(value % (SLOT_BITS + 8)'(WINDOW_BLOCKS));
    endfunction

    // The slot of next_block: the C's `old` in rx_window_insert and `slot` in rx_window_next.
    // C: slot_holds(slot, window->next_block)
    logic here;
    assign here = slot_used[next_slot] && slot_block_id[next_slot] == next_block;
    // C: slot->count >= channel->k
    logic here_complete;
    assign here_complete = here && 32'(slot_count[next_slot]) >= K;

    // The slot of block_id (mod_r, after S_MOD).
    // C: slot_holds(slot, block_id)
    logic holds;
    assign holds = slot_used[mod_r] && slot_block_id[mod_r] == block_id_r;

    // rx_window_next's conditions.
    // C: bool prejoin = window->next_block < window->first_block
    //                || (window->first_block > 0 && window->next_block == window->first_block);
    logic prejoin;
    assign prejoin = next_block < first_block || (first_block > 0 && next_block == first_block);
    // C: bool too_far = window->high_block - window->next_block > REORDER_WINDOW;
    logic too_far;
    assign too_far = high_block - next_block > REORDER_WINDOW;
    // C: bool waited = window->later_packets >= (uint32_t)LOSS_TIMEOUT_BLOCKS * channel->m;
    logic waited;
    assign waited = later_packets >= 32'(cds_edge_pkg::LOSS_TIMEOUT_BLOCKS * M);
    // deliver: every source row has arrived.
    // C: for (j < channel->k) if (!(slot->present & (UINT32_C(1) << j))) all_sources = false;
    logic all_sources;
    assign all_sources = &slot_present[next_slot][K-1:0];

    // rx_window_insert's loop: the row is too far ahead of next_block.
    // C: while (block_id - window->next_block > REORDER_WINDOW)
    logic too_far_ahead;
    assign too_far_ahead = block_id_r - next_block > REORDER_WINDOW;

    // The last word of a row, and the last row of a wipe and of a copy.
    logic last_word;
    assign last_word = 32'(b) + WORD_BYTES >= PAYLOAD_BYTES;

    // rs_decode, for deliver.
    logic decode_busy;
    logic decode_done;
    logic decode_ok;
    logic decode_rd_en;
    logic decode_wr_en;
    logic [INDEX_BITS-1:0] decode_index;
    logic [13:0] decode_word;
    logic [3:0] decode_wr_strb;
    logic [31:0] decode_wr_data;

    always_ff @(posedge clk) begin
        if (rst) begin
            state <= S_IDLE;
            result <= 0;
            first_block <= 0;
            next_block <= 0;
            high_block <= 0;
            later_packets <= 0;
            delivered_k0_rows <= 0;
            next_slot <= 0;
            drain_first <= 0;
            slot_used <= '0;
            slot_block_id <= '0;
            slot_present <= '0;
            slot_k0_rows <= '0;
            slot_count <= '0;
        end else begin
            // next_slot is the slot of next_block, whatever the operation.
            assert (64'(next_slot) == next_block % 64'(WINDOW_BLOCKS));

            case (state)
                S_IDLE: begin
                    if (start) begin
                        // Keep the inputs for the whole operation, as the C's arguments are kept.
                        block_id_r <= block_id;
                        index_r <= index;
                        row <= 0;
                        b <= 0;
                        // The slot of block_id, for the operations that use it.
                        mod_value <= block_id;
                        mod_r <= 0;
                        mod_n <= 0;
                        if (op != OP_NEXT) begin
                            drain_first <= 0;  // S_NEXT reads it, then clears it
                        end
                        case (op)
                            OP_RESET: state <= S_RESET;
                            OP_CLOSE: state <= S_CLOSE;
                            OP_INSERT: begin
                                assert (32'(index) < M);  // the C indexes slot->symbols with it
                                state <= S_INSERT_LATE;
                            end
                            OP_MARK_K0: begin
                                after_mod <= S_MARK;
                                state <= S_MOD;
                            end
                            OP_NEXT:  state <= S_NEXT;
                            OP_WIPE: begin
                                after_zero <= S_DONE;
                                state <= S_ZERO;
                            end
                            default:  state <= S_DONE;  // no such operation: nothing is done
                        endcase
                    end
                end

                // The shared steps.
                S_MOD: begin
                    // Take the highest byte still to take.
                    mod_r <= mod_step(mod_r, mod_value[63:56]);
                    mod_value <= mod_value << 8;
                    mod_n <= mod_n + 1;
                    if (32'(mod_n) == BLOCK_BYTES - 1) begin
                        state <= after_mod;
                    end
                end
                S_WIPE: begin
                    // The outputs below write zeros to the word at byte b of this row of the slot.
                    // Then move on four bytes: to the next word, the next row, or the end.
                    if (!last_word) begin
                        b <= b + 17'(WORD_BYTES);
                    end else begin
                        b   <= 0;
                        row <= row + 1;
                        if (32'(row) + 1 >= M) begin
                            // The slot's fields.
                            slot_used[wipe_slot] <= 0;
                            slot_block_id[wipe_slot] <= 0;
                            slot_present[wipe_slot] <= 0;
                            slot_k0_rows[wipe_slot] <= 0;
                            slot_count[wipe_slot] <= 0;
                            row <= 0;
                            state <= after_wipe;
                        end
                    end
                end
                S_ZERO: begin
                    // The same, for the K rows of the delivered memory.
                    if (!last_word) begin
                        b <= b + 17'(WORD_BYTES);
                    end else begin
                        b   <= 0;
                        row <= row + 1;
                        if (32'(row) + 1 >= K) begin
                            row   <= 0;
                            state <= after_zero;
                        end
                    end
                end

                // rx_window_reset
                S_RESET: begin
                    // C: secure_zero(window, sizeof *window); the fields here, the memories next.
                    slot_used <= '0;
                    slot_block_id <= '0;
                    slot_present <= '0;
                    slot_k0_rows <= '0;
                    slot_count <= '0;
                    later_packets <= 0;
                    delivered_k0_rows <= 0;
                    first_block <= block_id_r;  // C: window->first_block = first_block;
                    // next_block and its slot are set together, in S_RESET_DONE.
                    high_block <= block_id_r;  // C: window->high_block = first_block;
                    wipe_slot <= 0;
                    after_wipe <= S_RESET_SLOTS;
                    state <= S_WIPE;
                end
                S_RESET_SLOTS: begin
                    if (32'(wipe_slot) + 1 < WINDOW_BLOCKS) begin
                        wipe_slot <= wipe_slot + 1;
                        state <= S_WIPE;
                    end else begin
                        after_zero <= S_RESET_NEXT_SLOT;
                        state <= S_ZERO;
                    end
                end
                S_RESET_NEXT_SLOT: begin
                    mod_value <= reset_next_block;
                    mod_r <= 0;
                    mod_n <= 0;
                    after_mod <= S_RESET_DONE;
                    state <= S_MOD;
                end
                S_RESET_DONE: begin
                    // C: window->next_block = first_block > REORDER_WINDOW
                    //                       ? first_block - REORDER_WINDOW : 0;
                    next_block <= reset_next_block;
                    next_slot <= mod_r;
                    state <= S_DONE;
                end

                // rx_window_close
                S_CLOSE: begin
                    if (high_block >= next_block) begin
                        // C: window->high_block += REORDER_WINDOW + 1;
                        //    window->first_block = window->high_block;
                        high_block  <= high_block + REORDER_WINDOW + 1;
                        first_block <= high_block + REORDER_WINDOW + 1;
                    end
                    state <= S_DONE;
                end

                // rx_window_insert
                S_INSERT_LATE: begin
                    if (block_id_r < next_block) begin
                        result <= 3'(cds_edge_pkg::RX_LATE);  // C: return RX_LATE;
                        state  <= S_DONE;
                    end else begin
                        state <= S_INSERT_LOOP;
                    end
                end
                S_INSERT_LOOP: begin
                    if (too_far_ahead) begin
                        if (here_complete) begin  // C: if (held && old->count >= channel->k)
                            if (block_id_r > high_block) begin
                                high_block <= block_id_r;  // C: window->high_block = block_id;
                            end
                            result <= 3'(cds_edge_pkg::RX_DRAIN_FIRST);  // C: return RX_DRAIN_FIRST;
                            drain_first <= 1;
                            state <= S_DONE;
                        end else if (here) begin
                            // The block pushed out has fewer than K rows.
                            insert_never_evicts_complete : assert (32'(slot_count[next_slot]) < K);
                            // lost_block, below, is the C's (*lost_blocks)++.
                            // C: if (held) secure_zero(old, sizeof *old);
                            wipe_slot <= next_slot;
                            after_wipe <= S_INSERT_ADVANCE;
                            state <= S_WIPE;
                        end else begin
                            insert_never_evicts_complete_absent : assert (!here);
                            // C: advance(window);
                            next_block <= next_block + 1;
                            later_packets <= 0;
                            next_slot <= 32'(next_slot) + 1 == WINDOW_BLOCKS ? 0 : next_slot + 1;
                        end
                    end else begin
                        state <= S_INSERT_HIGH;
                    end
                end
                S_INSERT_ADVANCE: begin
                    // C: advance(window);
                    next_block <= next_block + 1;
                    later_packets <= 0;
                    next_slot <= 32'(next_slot) + 1 == WINDOW_BLOCKS ? 0 : next_slot + 1;
                    state <= S_INSERT_LOOP;
                end
                S_INSERT_HIGH: begin
                    if (block_id_r > high_block) begin
                        high_block <= block_id_r;  // C: window->high_block = block_id;
                    end
                    // C: claim_slot: &window->slots[block_id % WINDOW_BLOCKS]
                    after_mod <= S_INSERT_CLAIM;
                    state <= S_MOD;
                end
                S_INSERT_CLAIM: begin
                    if (holds) begin
                        state <= S_INSERT_PRESENT;
                    end else if (slot_used[mod_r]) begin
                        // The slot holds another block.
                        // C: secure_zero(slot, sizeof *slot);
                        wipe_slot <= mod_r;
                        after_wipe <= S_INSERT_CLAIMED;
                        state <= S_WIPE;
                    end else begin
                        state <= S_INSERT_CLAIMED;  // not in use: wiped when it was released
                    end
                end
                S_INSERT_CLAIMED: begin
                    slot_used[mod_r] <= 1;  // C: slot->used = true;
                    slot_block_id[mod_r] <= block_id_r;  // C: slot->block_id = block_id;
                    state <= S_INSERT_PRESENT;
                end
                S_INSERT_PRESENT: begin
                    if (slot_present[mod_r][index_r[BIT_BITS-1:0]]) begin
                        result <= 3'(cds_edge_pkg::RX_REPEATED);  // C: return RX_REPEATED;
                        state  <= S_DONE;
                    end else begin
                        state <= S_INSERT_READ;
                    end
                end
                S_INSERT_READ: begin
                    // The outputs below read the word at byte b of the row to insert.
                    state <= S_INSERT_WRITE;
                end
                S_INSERT_WRITE: begin
                    // The outputs below write that word to row index of the slot.
                    // C: memcpy(slot->symbols[index], symbol, channel->payload_bytes);
                    b <= b + 17'(WORD_BYTES);
                    if (!last_word) begin
                        state <= S_INSERT_READ;
                    end else begin
                        state <= S_INSERT_COUNT;
                    end
                end
                S_INSERT_COUNT: begin
                    // C: slot->present |= UINT32_C(1) << index;
                    slot_present[mod_r][index_r[BIT_BITS-1:0]] <= 1;
                    slot_count[mod_r] <= slot_count[mod_r] + 1;  // C: slot->count++;
                    if (block_id_r > next_block) begin
                        later_packets <= later_packets + 1;  // C: window->later_packets++;
                    end
                    result <= 3'(cds_edge_pkg::RX_INSERTED);  // C: return RX_INSERTED;
                    state  <= S_DONE;
                end

                // rx_window_mark_k0
                S_MARK: begin
                    if (holds && 32'(index_r) < cds_edge_pkg::M_MAX) begin
                        // C: slot->k0_rows |= UINT32_C(1) << index;
                        slot_k0_rows[mod_r][index_r[BIT_BITS-1:0]] <= 1;
                    end
                    state <= S_DONE;
                end

                // rx_window_next and deliver
                S_NEXT: begin
                    // After RX_DRAIN_FIRST the next block is complete, so this delivers it.
                    drain_first_head_delivered : assert (!drain_first || here_complete);
                    drain_first <= 0;
                    if (here_complete) begin  // C: if (here && slot->count >= channel->k)
                        // C: rx_drain_t result = deliver(window, slot, channel, rs, out);
                        if (all_sources) begin
                            result <= 3'(cds_edge_pkg::RX_DELIVERED);  // C: return RX_DELIVERED;
                            state  <= S_NEXT_READ;
                        end else begin
                            result <= 3'(cds_edge_pkg::RX_RECOVERED);  // C: return RX_RECOVERED;
                            state  <= S_NEXT_DECODE;
                        end
                    end else if (high_block > next_block && (too_far || waited)) begin
                        next_gives_up_only_incomplete : assert (!here || 32'(slot_count[next_slot]) < K);
                        // C: return prejoin ? RX_PREJOIN : RX_LOST;
                        result <= prejoin ? 3'(cds_edge_pkg::RX_PREJOIN) : 3'(cds_edge_pkg::RX_LOST);
                        if (here) begin
                            // C: if (here) secure_zero(slot, sizeof *slot);
                            wipe_slot <= next_slot;
                            after_wipe <= S_NEXT_ADVANCE;
                            state <= S_WIPE;
                        end else begin
                            state <= S_NEXT_ADVANCE;
                        end
                    end else begin
                        result <= 3'(cds_edge_pkg::RX_NOTHING);  // C: return RX_NOTHING;
                        state  <= S_DONE;
                    end
                end
                S_NEXT_DECODE: begin
                    // The outputs below start rs_decode on the slot's rows.
                    assert (!decode_busy);
                    state <= S_NEXT_DECODE_WAIT;
                end
                S_NEXT_DECODE_WAIT: begin
                    if (decode_done) begin
                        assert (decode_ok);  // the slot holds at least K rows
                        state <= S_NEXT_READ;
                    end
                end
                S_NEXT_READ: begin
                    // The outputs below read the word at byte b of source `row` of the slot.
                    state <= S_NEXT_WRITE;
                end
                S_NEXT_WRITE: begin
                    // The outputs below write that word to the delivered memory. Then move on four
                    // bytes: to the next word, the next source, or the end.
                    // C: memcpy(window->delivered[j], slot->symbols[j], channel->payload_bytes);
                    state <= S_NEXT_READ;
                    if (!last_word) begin
                        b <= b + 17'(WORD_BYTES);
                    end else begin
                        b   <= 0;
                        row <= row + 1;
                        if (32'(row) + 1 >= K) begin
                            row   <= 0;
                            state <= S_NEXT_K0;
                        end
                    end
                end
                S_NEXT_K0: begin
                    // C: window->delivered_k0_rows = slot->k0_rows;
                    delivered_k0_rows <= slot_k0_rows[next_slot];
                    // C: secure_zero(slot, sizeof *slot);
                    wipe_slot <= next_slot;
                    after_wipe <= S_NEXT_ADVANCE;
                    state <= S_WIPE;
                end
                S_NEXT_ADVANCE: begin
                    // C: advance(window);
                    next_block <= next_block + 1;
                    later_packets <= 0;
                    next_slot <= 32'(next_slot) + 1 == WINDOW_BLOCKS ? 0 : next_slot + 1;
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

    // One pulse for each incomplete block pushed out that is past the join block.
    // C: if (window->next_block > window->first_block) (*lost_blocks)++;
    assign lost_block = state == S_INSERT_LOOP && too_far_ahead && !here_complete && next_block > first_block;

    // C: rs_decode(rs, symbol, channel->payload_bytes, source_out);
    rs_decode #(
        .K(K),
        .R(R)
    ) u_rs_decode (
        .clk        (clk),
        .rst        (rst),
        .start      (state == S_NEXT_DECODE),
        .present    (slot_present[next_slot][M-1:0]),
        .length     (16'(PAYLOAD_BYTES)),
        .busy       (decode_busy),
        .done       (decode_done),
        .ok         (decode_ok),
        .sym_rd_en  (decode_rd_en),
        .sym_wr_en  (decode_wr_en),
        .sym_index  (decode_index),
        .sym_word   (decode_word),
        .sym_rd_data(slot_rd_data),
        .sym_wr_strb(decode_wr_strb),
        .sym_wr_data(decode_wr_data)
    );

    // The strobes of a word written at byte b: a byte at or past the row's end is not written.
    logic [3:0] strb;
    always_comb begin
        for (int unsigned n = 0; n < WORD_BYTES; n++) begin
            strb[n] = 32'(b) + n < PAYLOAD_BYTES;
        end
    end

    // The row to insert is read a word at a time.
    assign symbol_rd_en   = state == S_INSERT_READ;
    assign symbol_rd_word = 14'(b / WORD_BYTES);

    // The slot memory: a wipe, the copy of an inserted row, rs_decode, or the read of a source.
    always_comb begin
        slot_rd_en = 0;
        slot_wr_en = 0;
        slot_slot = next_slot;
        slot_row = INDEX_BITS'(row);
        slot_word = 14'(b / WORD_BYTES);
        slot_wr_strb = strb;
        slot_wr_data = 0;
        case (state)
            S_WIPE: begin
                slot_wr_en = 1;
                slot_slot  = wipe_slot;
            end
            S_INSERT_WRITE: begin
                slot_wr_en = 1;
                slot_slot = mod_r;
                slot_row = index_r;
                slot_wr_data = symbol_rd_data;
            end
            S_NEXT_DECODE_WAIT: begin
                slot_rd_en = decode_rd_en;
                slot_wr_en = decode_wr_en;
                slot_row = decode_index;
                slot_word = decode_word;
                slot_wr_strb = decode_wr_strb;
                slot_wr_data = decode_wr_data;
            end
            S_NEXT_READ: begin
                slot_rd_en = 1;
            end
            default: begin
            end
        endcase
    end

    // The delivered memory: zeros, or the copy of a source.
    assign delivered_wr_en   = state == S_ZERO || state == S_NEXT_WRITE;
    assign delivered_wr_row  = SOURCE_BITS'(row);
    assign delivered_wr_word = 14'(b / WORD_BYTES);
    assign delivered_wr_strb = strb;
    assign delivered_wr_data = state == S_NEXT_WRITE ? slot_rd_data : 0;

endmodule
