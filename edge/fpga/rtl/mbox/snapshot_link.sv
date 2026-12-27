// snapshot_link.sv: sends each era's snapshot to the transmit diode, in 4 KB pieces.
//
// Purpose:   The engine prepares, for each era, a snapshot: the era's keys and the key frames
//            to send. A snapshot is too large to cross in one slot, so this link carries it
//            in pieces of PIECE_BYTES, one in each slot, and the transmit diode gets it when
//            the last piece has crossed. A slot with no snapshot to carry sends a decoy piece
//            of the same length. The engine's side holds the newest snapshot not yet sent; a
//            newer one replaces it. The diode's side holds the latest snapshot that has
//            crossed. Nothing goes back: the engine's side's signals do not depend on anything
//            the diode's side does.
// Use:       Pulse `slot` at each slot boundary.
//            The engine: pulse `publish` with `publish_bytes`, the snapshot's length, and wait
//            for `publish_done`. The snapshot is read through the `publish` port. `replaced`
//            pulses if it took the place of one that had not started to cross.
//            The transmit diode: pulse `take` and wait for `take_done`. `take_ok` is 1 if a
//            snapshot has crossed; the latest has then been written through the `taken` port,
//            `take_bytes` long. It stays the latest until another crosses. `delivered` pulses
//            when one does.
//            Each side has a memory outside the module of two snapshots.
// Copies:    the C model of the fixed-rate links, edge/tests/engine_io_links.c: tx_slot (the
//            snapshot link), snapshot_pieces, deliver_snapshot and engine_io_publish_snapshot,
//            with the snapshot_box_write and snapshot_box_read of edge/include/ring.h that
//            are the diode's side of the link there.
// Spec:      PROTOCOL-edge.md 6.2, 6.3.
// Tested by: tb_snapshot_link.cpp: publishes, takes and slots in any order and overlapping,
//            each compared with the C model given the same events in the order they arrived;
//            Links.lean (level 4).
// Timing:    A publish or a take copies a snapshot, two cycles a word. A piece takes two
//            cycles a word, snapshot or decoy alike. A publish that arrives during a piece
//            waits for it, and a slot that arrives during a publish waits for the publish. A
//            take that arrives after a slot boundary waits until that slot's piece has
//            arrived. The time depends on the snapshots' lengths, never on their bytes.
//            Slots must be far enough apart for a publish in progress, the slot's piece, a
//            take in progress and the wipe of the snapshot replaced to finish: fewer than
//            5 * WORDS_MAX + PIECE_BYTES / 2 + 16 cycles. The module asserts it.
// Note:      Transmit diode only. The counter limit and the status values, which the C
//            model's tx_slot also handles, are tx_regs.sv's.
// Differs:   - A snapshot is bytes. The C's is a structure, era_snapshot_t; here it is
//              `publish_bytes` bytes, laid out by the modules that publish and take it: the
//              era, the two keys, and each key frame with its length, which is the count of
//              the C's snapshot_pieces.
//            - The memories. Each side has two places for a snapshot and swaps them where
//              the C copies: on the engine's side the one waiting and the one crossing, on
//              the diode's side the one arriving and the latest. The C's snapshot box has
//              three buffers, so that its reader and writer never wait.
//            - Events take cycles. In the C model a publish, a take and a slot each happen
//              at one instant. Here they are handled in the order they arrive, a slot first
//              if two arrive in one cycle, so the result is the model's for that order.
//            - Wiping. The snapshot that crossed is written with zeros on the engine's side,
//              as the C's secure_zero does, and so is the one the latest replaces on the
//              diode's side, as snapshot_box_write does. A publish that replaces a longer
//              snapshot writes zeros over the rest of it. A reset clears no memory.
//            - The wire. What crosses in a slot is shown on the `wire` outputs: PIECE_BYTES
//              / 4 words, of the snapshot or of zeros. In the C model a snapshot arrives
//              whole in the slot of its last piece.
//            - engine_io_links_tx_start is not copied: the firmware waits for its first
//              snapshot to cross before it starts the transmit diode.

module snapshot_link #(
    parameter  int unsigned BYTES_MAX   = cds_edge_pkg::SNAPSHOT_BYTES_MAX,  // the largest snapshot
    parameter  int unsigned PIECE_BYTES = cds_edge_pkg::LINK_PIECE_BYTES,    // bytes that cross in a slot
    localparam int unsigned WORDS_MAX   = (BYTES_MAX + 3) / 4,
    localparam int unsigned WORD_BITS   = $clog2(WORDS_MAX),
    localparam int unsigned LENGTH_BITS = $clog2(BYTES_MAX + 1)
) (
    input  logic                   clk,
    input  logic                   rst,
    input  logic                   slot,             // one-cycle pulse: a slot boundary
    // The engine's side.
    input  logic                   publish,          // one-cycle pulse, ignored while publish_busy
    input  logic [LENGTH_BITS-1:0] publish_bytes,    // the snapshot's length, 1 to BYTES_MAX
    output logic                   publish_busy,
    output logic                   publish_done,
    output logic                   replaced,         // one pulse: it replaced one not yet sent
    output logic                   publish_rd_en,    // the snapshot to publish, read only
    output logic [  WORD_BITS-1:0] publish_rd_word,
    input  logic [           31:0] publish_rd_data,
    // The transmit diode's side.
    input  logic                   take,             // one-cycle pulse, ignored while take_busy
    output logic                   take_busy,
    output logic                   take_done,
    output logic                   take_ok,          // a snapshot has crossed; it is in `taken`
    output logic [LENGTH_BITS-1:0] take_bytes,       // its length
    output logic                   taken_wr_en,      // the snapshot taken, written only
    output logic [  WORD_BITS-1:0] taken_wr_word,
    output logic [           31:0] taken_wr_data,
    output logic                   delivered,        // one pulse: a snapshot has crossed whole
    // What crosses the link in each slot: a piece of a snapshot, or a decoy of as many zeros.
    output logic                   wire_valid,
    output logic                   wire_real,        // a piece of a snapshot
    output logic                   wire_last,        // ... and its last piece
    output logic [LENGTH_BITS-1:0] wire_bytes,       // ... of a snapshot this long
    output logic [  WORD_BITS-1:0] wire_word,        // which word of the snapshot, or of the decoy
    output logic [           31:0] wire_data,
    // The engine's side's two snapshots: read and written through one address, never both in
    // one cycle.
    output logic                   engine_rd_en,
    output logic                   engine_wr_en,
    output logic                   engine_place,     // which of the two
    output logic [  WORD_BITS-1:0] engine_word,
    input  logic [           31:0] engine_rd_data,
    output logic [           31:0] engine_wr_data,
    // The diode's side's two snapshots: one write port and one read port.
    output logic                   diode_wr_en,
    output logic                   diode_wr_place,
    output logic [  WORD_BITS-1:0] diode_wr_word,
    output logic [           31:0] diode_wr_data,
    output logic                   diode_rd_en,
    output logic                   diode_rd_place,
    output logic [  WORD_BITS-1:0] diode_rd_word,
    input  logic [           31:0] diode_rd_data
);

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath
    localparam int unsigned PIECE_WORDS = PIECE_BYTES / WORD_BYTES;
    localparam int unsigned PIECES_MAX = (BYTES_MAX + PIECE_BYTES - 1) / PIECE_BYTES;
    localparam int unsigned PIECE_BITS = $clog2(PIECES_MAX + 1);
    localparam int unsigned COUNT_BITS = WORD_BITS + 1;  // counts of words, up to WORDS_MAX

    if (BYTES_MAX < 1 || PIECE_BYTES < WORD_BYTES || PIECE_BYTES % WORD_BYTES != 0) begin : g_size_check
        $error("snapshot_link: a piece is whole words, and a snapshot at least a byte");
    end

    // The words a snapshot of `bytes` bytes fills.
    function automatic logic [COUNT_BITS-1:0] words_of(input logic [LENGTH_BITS-1:0] bytes);
        return COUNT_BITS'((32'(bytes) + WORD_BYTES - 1) / WORD_BYTES);
    endfunction

    // How the module works. It is two machines that share only the wire. The engine's side
    // handles publishes and slots, one at a time. The diode's side handles takes, and takes in
    // what the wire brings. No signal goes from the diode's side to the engine's.

    // -----------------------------------------------------------------------------------------
    // The engine's side.

    typedef enum logic [3:0] {
        TX_IDLE,
        TX_PUBLISH_READ,   // tx->waiting = *snapshot: read a word
        TX_PUBLISH_WRITE,  // ... and write it
        TX_PUBLISH_ZERO,   // ... and zeros over the rest of the snapshot it replaces
        TX_PUBLISH_DONE,   // tx->have_waiting = true;
        TX_LOAD,           // tx->crossing = tx->waiting; tx->pieces_left = snapshot_pieces(...)
        TX_PIECE_READ,     // one piece: read a word
        TX_PIECE_SEND,     // ... and send it, or a word of a decoy
        TX_PIECE_END,      // if (tx->pieces_left > 0 && --tx->pieces_left == 0)
        TX_WIPE            // secure_zero(&tx->crossing, sizeof tx->crossing);
    } tx_state_t;
    tx_state_t tx_state;

    logic waiting_place;  // where the snapshot waiting is; the one crossing is in the other
    logic have_waiting;  // the C's tx->have_waiting
    logic [LENGTH_BITS-1:0] waiting_bytes;
    logic [LENGTH_BITS-1:0] crossing_bytes;
    logic [PIECE_BITS-1:0] pieces_left;  // the C's tx->pieces_left; 0: none on the link
    logic [COUNT_BITS-1:0] piece_start;  // the first word of this slot's piece
    logic [COUNT_BITS-1:0] tx_word;  // the word being moved
    logic [LENGTH_BITS-1:0] publish_bytes_r;
    logic publish_waiting;  // a publish arrived during a piece
    logic slot_waiting;  // a slot arrived during a publish

    logic crossing;
    assign crossing = pieces_left != 0;

    // The word of the snapshot that the piece's word tx_word is, and whether the snapshot has it.
    logic [COUNT_BITS:0] piece_word;
    logic piece_word_real;
    assign piece_word = {1'b0, piece_start} + {1'b0, tx_word};
    assign piece_word_real = crossing && piece_word < {1'b0, words_of(crossing_bytes)};

    logic piece_last_word;
    assign piece_last_word = 32'(tx_word) + 1 == PIECE_WORDS;

    logic in_publish;
    assign in_publish = tx_state == TX_PUBLISH_READ || tx_state == TX_PUBLISH_WRITE ||
        tx_state == TX_PUBLISH_ZERO || tx_state == TX_PUBLISH_DONE;

    always_ff @(posedge clk) begin
        replaced <= 0;
        if (rst) begin
            tx_state <= TX_IDLE;
            waiting_place <= 0;
            have_waiting <= 0;
            waiting_bytes <= 0;
            crossing_bytes <= 0;
            pieces_left <= 0;
            piece_start <= 0;
            tx_word <= 0;
            publish_bytes_r <= 0;
            publish_waiting <= 0;
            slot_waiting <= 0;
        end else begin
            // A request that cannot start at once waits for the one in progress.
            if (publish && !publish_busy) begin
                assert (publish_bytes != 0 && 32'(publish_bytes) <= BYTES_MAX);
                publish_bytes_r <= publish_bytes;
                if (tx_state != TX_IDLE) begin
                    publish_waiting <= 1;
                end
            end
            if (slot && tx_state != TX_IDLE) begin
                // Slots are far apart: the piece of the last one is over.
                assert (!slot_waiting && in_publish);
                slot_waiting <= 1;
            end

            case (tx_state)
                TX_IDLE: begin
                    tx_word <= 0;
                    if (slot || slot_waiting) begin
                        slot_waiting <= 0;
                        if (publish && !publish_busy) begin
                            publish_waiting <= 1;  // the slot first, as in the model
                        end
                        // C: if (tx->pieces_left == 0 && tx->have_waiting)
                        tx_state <= !crossing && have_waiting ? TX_LOAD : TX_PIECE_READ;
                    end else if (publish || publish_waiting) begin
                        publish_waiting <= 0;
                        tx_state <= TX_PUBLISH_READ;
                    end
                end

                // engine_io_publish_snapshot
                TX_PUBLISH_READ: begin
                    tx_state <= TX_PUBLISH_WRITE;
                end
                TX_PUBLISH_WRITE: begin
                    tx_word <= tx_word + 1'b1;
                    if (tx_word + 1'b1 != words_of(publish_bytes_r)) begin
                        tx_state <= TX_PUBLISH_READ;
                    end else if (tx_word + 1'b1 < words_of(waiting_bytes)) begin
                        tx_state <= TX_PUBLISH_ZERO;
                    end else begin
                        tx_state <= TX_PUBLISH_DONE;
                    end
                end
                TX_PUBLISH_ZERO: begin
                    // The snapshot replaced was longer: zeros over what is left of it.
                    tx_word <= tx_word + 1'b1;
                    if (tx_word + 1'b1 == words_of(waiting_bytes)) begin
                        tx_state <= TX_PUBLISH_DONE;
                    end
                end
                TX_PUBLISH_DONE: begin
                    replaced <= have_waiting;  // C: if (tx->have_waiting) tx->replaced++;
                    have_waiting <= 1;  // C: tx->have_waiting = true;
                    waiting_bytes <= publish_bytes_r;
                    tx_state <= TX_IDLE;
                end

                // tx_slot, the snapshot link
                TX_LOAD: begin
                    // C: tx->crossing = tx->waiting; the two places change roles.
                    waiting_place <= !waiting_place;
                    crossing_bytes <= waiting_bytes;
                    // C: tx->pieces_left = snapshot_pieces(&tx->crossing);
                    pieces_left <= PIECE_BITS'((32'(waiting_bytes) + PIECE_BYTES - 1) / PIECE_BYTES);
                    piece_start <= 0;
                    // C: tx->have_waiting = false; secure_zero(&tx->waiting, ...): the place
                    // that now waits was wiped when its snapshot had crossed.
                    have_waiting <= 0;
                    waiting_bytes <= 0;
                    tx_state <= TX_PIECE_READ;
                end
                TX_PIECE_READ: begin
                    tx_state <= TX_PIECE_SEND;
                end
                TX_PIECE_SEND: begin
                    tx_word  <= tx_word + 1'b1;
                    tx_state <= piece_last_word ? TX_PIECE_END : TX_PIECE_READ;
                end
                TX_PIECE_END: begin
                    tx_word <= 0;
                    if (crossing) begin
                        // C: if (tx->pieces_left > 0 && --tx->pieces_left == 0) deliver_snapshot(tx);
                        pieces_left <= pieces_left - 1'b1;
                        piece_start <= piece_start + COUNT_BITS'(PIECE_WORDS);
                        tx_state <= pieces_left == 1 ? TX_WIPE : TX_IDLE;
                    end else begin
                        tx_state <= TX_IDLE;
                    end
                end
                TX_WIPE: begin
                    // C: secure_zero(&tx->crossing, sizeof tx->crossing);
                    tx_word <= tx_word + 1'b1;
                    if (tx_word + 1'b1 == words_of(crossing_bytes)) begin
                        crossing_bytes <= 0;
                        tx_state <= TX_IDLE;
                    end
                end
                default: begin  // the unused values of the state register
                    tx_state <= TX_IDLE;
                end
            endcase
        end
    end

    assign publish_busy = publish_waiting || in_publish;
    assign publish_done = tx_state == TX_PUBLISH_DONE;

    assign publish_rd_en = tx_state == TX_PUBLISH_READ;
    assign publish_rd_word = tx_word[WORD_BITS-1:0];

    // The engine's side's memory: a publish writes the snapshot waiting; a piece reads the one
    // crossing, which is wiped when its last piece has gone.
    always_comb begin
        engine_rd_en = 0;
        engine_wr_en = 0;
        engine_place = waiting_place;
        engine_word = tx_word[WORD_BITS-1:0];
        engine_wr_data = 0;
        case (tx_state)
            TX_PUBLISH_WRITE: begin
                engine_wr_en   = 1;
                engine_wr_data = publish_rd_data;
            end
            TX_PUBLISH_ZERO: begin
                engine_wr_en = 1;
            end
            TX_PIECE_READ: begin
                engine_rd_en = piece_word_real;
                engine_place = !waiting_place;
                engine_word  = piece_word[WORD_BITS-1:0];
            end
            TX_WIPE: begin
                engine_wr_en = 1;
                engine_place = !waiting_place;
            end
            default: begin
            end
        endcase
    end

    // The wire: one word in each second cycle of a piece. A decoy, and what a last piece has
    // past its snapshot's end, is zeros.
    assign wire_valid = tx_state == TX_PIECE_SEND;
    assign wire_real  = wire_valid && crossing;
    assign wire_last  = wire_real && pieces_left == 1;
    assign wire_bytes = wire_real ? crossing_bytes : 0;
    assign wire_word  = crossing ? piece_word[WORD_BITS-1:0] : tx_word[WORD_BITS-1:0];
    assign wire_data  = wire_valid && piece_word_real ? engine_rd_data : 0;

    // The last word of a slot's piece, and whether the word on the wire is one to store.
    logic wire_end;
    logic wire_writes;
    assign wire_end = wire_valid && piece_last_word;
    assign wire_writes = wire_valid && piece_word_real;

    // -----------------------------------------------------------------------------------------
    // The transmit diode's side.

    typedef enum logic [2:0] {
        RX_IDLE,
        RX_DELIVER,     // snapshot_box_write(tx->box, &tx->crossing): the two places change roles
        RX_WIPE,        // ... and the snapshot that was the latest is wiped
        RX_TAKE_READ,   // snapshot_box_read: read a word of the latest
        RX_TAKE_WRITE,  // ... and write it to the taker
        RX_TAKE_DONE
    } rx_state_t;
    rx_state_t rx_state;

    logic latest_place;  // where the latest snapshot is; the one arriving is in the other
    logic have_latest;  // a snapshot has crossed (the C's box->published >= 0)
    logic [LENGTH_BITS-1:0] latest_bytes;
    logic [LENGTH_BITS-1:0] old_bytes;  // the length of the snapshot being wiped
    logic [LENGTH_BITS-1:0] landed_bytes;  // the length of the snapshot that has landed
    logic [COUNT_BITS-1:0] rx_word;  // the word being moved
    logic take_waiting;  // a take arrived while a slot's piece was on its way
    logic on_its_way;  // a slot boundary has passed; its piece has not arrived
    logic landed;  // a snapshot's last piece has arrived; it is not yet the latest

    logic in_take;
    assign in_take = rx_state == RX_TAKE_READ || rx_state == RX_TAKE_WRITE || rx_state == RX_TAKE_DONE;

    always_ff @(posedge clk) begin
        delivered <= 0;
        if (rst) begin
            rx_state <= RX_IDLE;
            latest_place <= 0;
            have_latest <= 0;
            latest_bytes <= 0;
            old_bytes <= 0;
            landed_bytes <= 0;
            rx_word <= 0;
            take_waiting <= 0;
            on_its_way <= 0;
            landed <= 0;
            take_ok <= 0;
            take_bytes <= 0;
        end else begin
            // From a slot boundary until its piece has arrived, a take waits.
            if (slot) begin
                // The snapshot that landed in the slot before is the latest by now.
                assert (!landed && rx_state != RX_DELIVER && rx_state != RX_WIPE);
                on_its_way <= 1;
            end
            if (wire_end) begin
                if (wire_last) begin
                    landed <= 1;
                    landed_bytes <= wire_bytes;
                end else begin
                    on_its_way <= 0;  // a decoy, or a piece that is not the last
                end
            end
            if (take && !take_busy && (rx_state != RX_IDLE || slot || on_its_way)) begin
                take_waiting <= 1;
            end

            case (rx_state)
                RX_IDLE: begin
                    rx_word <= 0;
                    if (landed) begin
                        rx_state <= RX_DELIVER;
                    end else if ((take || take_waiting) && !slot && !on_its_way) begin
                        take_waiting <= 0;
                        // C: if (pub_ < 0) break;  nothing is published yet
                        take_ok <= have_latest;
                        take_bytes <= have_latest ? latest_bytes : 0;
                        rx_state <= have_latest ? RX_TAKE_READ : RX_TAKE_DONE;
                    end
                end

                // deliver_snapshot
                RX_DELIVER: begin
                    // C: snapshot_box_write: the snapshot that arrived is published.
                    latest_place <= !latest_place;
                    have_latest <= 1;
                    latest_bytes <= landed_bytes;
                    old_bytes <= latest_bytes;
                    rx_state <= RX_WIPE;
                end
                RX_WIPE: begin
                    // C: snapshot_box_write wipes every buffer but the published one.
                    rx_word <= rx_word + 1'b1;
                    if (rx_word + 1'b1 >= words_of(old_bytes)) begin
                        landed <= 0;
                        on_its_way <= slot;
                        delivered <= 1;
                        rx_state <= RX_IDLE;
                    end
                end

                // snapshot_box_read
                RX_TAKE_READ: begin
                    rx_state <= RX_TAKE_WRITE;
                end
                RX_TAKE_WRITE: begin
                    rx_word  <= rx_word + 1'b1;
                    rx_state <= rx_word + 1'b1 == words_of(latest_bytes) ? RX_TAKE_DONE : RX_TAKE_READ;
                end
                RX_TAKE_DONE: begin
                    rx_state <= RX_IDLE;
                end
                default: begin  // the unused values of the state register
                    rx_state <= RX_IDLE;
                end
            endcase
        end
    end

    assign take_busy = take_waiting || in_take;
    assign take_done = rx_state == RX_TAKE_DONE;

    assign taken_wr_en = rx_state == RX_TAKE_WRITE;
    assign taken_wr_word = rx_word[WORD_BITS-1:0];
    assign taken_wr_data = diode_rd_data;

    // The diode's side's memory: the wire writes the snapshot arriving; a take reads the latest;
    // a delivery wipes the one that was the latest, where the next will arrive.
    logic wiping;
    assign wiping = rx_state == RX_WIPE && rx_word < words_of(old_bytes);
    assign diode_wr_en = wire_writes || wiping;
    assign diode_wr_place = !latest_place;
    assign diode_wr_word = wire_writes ? wire_word : rx_word[WORD_BITS-1:0];
    assign diode_wr_data = wire_writes ? wire_data : 0;
    assign diode_rd_en = rx_state == RX_TAKE_READ;
    assign diode_rd_place = latest_place;
    assign diode_rd_word = rx_word[WORD_BITS-1:0];

endmodule
