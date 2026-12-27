// fixed_rate_link.sv: a one-way link that sends one message or one decoy in every slot.
//
// Purpose:   The engine is joined to a diode by one-way links (PROTOCOL-edge.md 6.3). A link
//            has a queue on its sending side and one on its receiving side. At every slot
//            boundary it carries the oldest message of the sending queue to the receiving
//            queue, or a decoy of the same length if there is none. A receiving queue that is
//            full drops its oldest message. Nothing goes back: the sending side's signals do
//            not depend on anything the receiving side does.
// Use:       Pulse `slot` at each slot boundary.
//            Sending: pulse `put` and wait for `put_done`. The message is read through the
//            `put` port. `put_ok` is 1 if it joined the sending queue and 0 if that queue was
//            full, in which case nothing was stored.
//            Receiving: pulse `take` and wait for `take_done`. `take_ok` is 1 if there was a
//            message; it has then been written through the `taken` port, and removed.
//            `lost` pulses for each message dropped at the full receiving queue.
//            `put_ok` and `take_ok` keep their values until the next `put` and `take`. The
//            two queues are in memories outside the module: the sending queue SEND_QUEUE
//            messages, the receiving queue RECV_QUEUE + 1, each message WORDS words.
// Copies:    the C model of the fixed-rate links, edge/tests/engine_io_links.c: rx_slot (the
//            era-key link and the key-object link), engine_io_put_era_key,
//            engine_io_take_key_object and engine_io_links_hand_object, with the ring_put and
//            ring_take of edge/include/ring.h that are the diode's side of each link there.
// Spec:      PROTOCOL-edge.md 6.2, 6.3.
// Tested by: tb_fixed_rate_link.cpp: puts, takes and slots in any order and overlapping, each
//            compared with the C model given the same events in the order they arrived;
//            Links.lean (level 4).
// Timing:    A put or a take copies a message, two cycles a word. A crossing takes two cycles
//            a word, message or decoy alike. A put that arrives during a crossing waits for
//            it, and a slot that arrives during a put waits for the put. A take that arrives
//            after a slot boundary waits until what that slot carried has arrived. The time
//            never depends on a message's bytes.
// Note:      It copies the model, not ring.h: a ring's writer can see when the ring is full,
//            and this link's sender cannot see the receiving queue.
// Differs:   - One module for both links. The C model has the era-key link and the
//              key-object link written out separately; here each is an instance, with the
//              message length and the two queue lengths as parameters.
//            - Messages are bytes. The C's messages are structures, era_key_t and
//              key_object_t; here a message is MESSAGE_BYTES bytes, laid out by the modules
//              that put and take it.
//            - The queues are rings in memories. The C model's queues in the engine are
//              arrays that it shifts down; here the oldest message's place moves on. The
//              receiving queue's memory has one message more than the queue holds, so the
//              message on the link always has a place to land.
//            - Events take cycles. In the C model a put, a take and a slot each happen at
//              one instant. Here they are handled in the order they arrive, a slot first if
//              two arrive in one cycle, so the result is the model's for that order.
//            - Wiping. The place a message leaves is written with zeros: after it crosses,
//              after it is taken, and when it is dropped at the full receiving queue. The
//              C's rings and queues do the same. A reset clears the counts and no memory.
//            - The date. engine_io_take_key_object also dates the object; that is the
//              firmware's work, with the RX_SLOT register (docs/FPGA-PLAN-edge.md).
//            - The wire. What crosses in a slot is shown on the `wire` outputs: WORDS words,
//              of the message or of zeros. In the C model the crossing is one assignment.

module fixed_rate_link #(
    // The era-key link: the engine's queue, and the receive diode's.
    parameter int unsigned MESSAGE_BYTES = cds_edge_pkg::LINK_KEY_BYTES,
    parameter int unsigned SEND_QUEUE = cds_edge_pkg::LINK_KEY_SEND_QUEUE,
    parameter int unsigned RECV_QUEUE = cds_edge_pkg::LINK_KEY_QUEUE,
    localparam int unsigned WORDS = (MESSAGE_BYTES + 3) / 4,
    localparam int unsigned WORD_BITS = WORDS > 1 ? $clog2(WORDS) : 1,
    localparam int unsigned RECV_SLOTS = RECV_QUEUE + 1,
    localparam int unsigned SEND_SLOT_BITS = SEND_QUEUE > 1 ? $clog2(SEND_QUEUE) : 1,
    localparam int unsigned RECV_SLOT_BITS = $clog2(RECV_SLOTS)
) (
    input  logic                      clk,
    input  logic                      rst,
    input  logic                      slot,           // one-cycle pulse: a slot boundary
    // The sending side.
    input  logic                      put,            // one-cycle pulse, ignored while put_busy
    output logic                      put_busy,
    output logic                      put_done,
    output logic                      put_ok,         // the message joined the sending queue
    output logic                      put_rd_en,      // the message to put, read only
    output logic [     WORD_BITS-1:0] put_rd_word,
    input  logic [              31:0] put_rd_data,
    // The receiving side.
    input  logic                      take,           // one-cycle pulse, ignored while take_busy
    output logic                      take_busy,
    output logic                      take_done,
    output logic                      take_ok,        // there was a message, now in `taken`
    output logic                      taken_wr_en,    // the message taken, written only
    output logic [     WORD_BITS-1:0] taken_wr_word,
    output logic [              31:0] taken_wr_data,
    output logic                      lost,           // one pulse for each message dropped
    // What crosses the link in each slot: WORDS words, of a message or of a decoy.
    output logic                      wire_valid,
    output logic                      wire_real,      // a message; otherwise a decoy of zeros
    output logic [     WORD_BITS-1:0] wire_word,
    output logic [              31:0] wire_data,
    // The sending queue: read and written through one address, never both in one cycle.
    output logic                      send_rd_en,
    output logic                      send_wr_en,
    output logic [SEND_SLOT_BITS-1:0] send_slot,      // which message, 0 to SEND_QUEUE - 1
    output logic [     WORD_BITS-1:0] send_word,
    input  logic [              31:0] send_rd_data,
    output logic [              31:0] send_wr_data,
    // The receiving queue: one write port and one read port.
    output logic                      recv_wr_en,
    output logic [RECV_SLOT_BITS-1:0] recv_wr_slot,   // which message, 0 to RECV_QUEUE
    output logic [     WORD_BITS-1:0] recv_wr_word,
    output logic [              31:0] recv_wr_data,
    output logic                      recv_rd_en,
    output logic [RECV_SLOT_BITS-1:0] recv_rd_slot,
    output logic [     WORD_BITS-1:0] recv_rd_word,
    input  logic [              31:0] recv_rd_data
);

    localparam int unsigned SEND_COUNT_BITS = $clog2(SEND_QUEUE + 1);
    localparam int unsigned RECV_COUNT_BITS = $clog2(RECV_QUEUE + 1);

    if (MESSAGE_BYTES < 1 || SEND_QUEUE < 1 || RECV_QUEUE < 1) begin : g_size_check
        $error("fixed_rate_link: a message has at least a byte, and each queue holds at least one");
    end

    // How the module works. It is two machines that share only the wire. The sending machine
    // handles puts and slots, one at a time. The receiving machine handles takes, and counts in
    // what the wire brings. No signal goes from the receiving machine to the sending one.

    // -----------------------------------------------------------------------------------------
    // The sending side.

    typedef enum logic [2:0] {
        TX_IDLE,
        TX_PUT_READ,    // read a word of the message to put
        TX_PUT_WRITE,   // ... and write it at the sending queue's end
        TX_PUT_DONE,
        TX_CROSS_READ,  // read a word of the oldest message
        TX_CROSS_SEND,  // ... and send it, or a word of a decoy
        TX_WIPE         // write zeros over the message that crossed
    } tx_state_t;
    tx_state_t                       tx_state;

    logic      [ SEND_SLOT_BITS-1:0] send_head;  // the oldest message's place
    logic      [ SEND_SLOT_BITS-1:0] send_tail;  // where the next message goes
    logic      [SEND_COUNT_BITS-1:0] send_count;  // messages in the sending queue
    logic      [      WORD_BITS-1:0] tx_word;  // the word being moved
    logic                            put_waiting;  // a put arrived during a crossing
    logic                            slot_waiting;  // a slot arrived during a put
    logic                            crossing_real;  // this slot carries a message

    logic                            tx_last_word;
    assign tx_last_word = 32'(tx_word) + 1 == WORDS;

    // The next place in the sending queue's ring.
    function automatic logic [SEND_SLOT_BITS-1:0] send_next(input logic [SEND_SLOT_BITS-1:0] place);
        return 32'(place) + 1 == SEND_QUEUE ? '0 : place + 1'b1;
    endfunction

    always_ff @(posedge clk) begin
        if (rst) begin
            tx_state <= TX_IDLE;
            send_head <= 0;
            send_tail <= 0;
            send_count <= 0;
            put_waiting <= 0;
            slot_waiting <= 0;
            put_ok <= 0;
            tx_word <= 0;
            crossing_real <= 0;
        end else begin
            // A request that cannot start at once waits for the one in progress.
            if (put && !put_busy && tx_state != TX_IDLE) begin
                put_waiting <= 1;
            end
            if (slot && tx_state != TX_IDLE) begin
                // Slots are far apart: the crossing of the last one is over.
                assert (!slot_waiting && (tx_state == TX_PUT_READ || tx_state == TX_PUT_WRITE || tx_state == TX_PUT_DONE));
                slot_waiting <= 1;
            end

            case (tx_state)
                TX_IDLE: begin
                    tx_word <= 0;
                    if (slot || slot_waiting) begin
                        // C: if (rx->key_count > 0); if (ring_take(rx->objects, &object))
                        slot_waiting <= 0;
                        crossing_real <= send_count != 0;
                        tx_state <= TX_CROSS_READ;
                        if (put && !put_busy) begin
                            put_waiting <= 1;  // the slot first, as in the model
                        end
                    end else if (put || put_waiting) begin
                        put_waiting <= 0;
                        // C: if (rx->key_count == LINKS_QUEUE_MAX) return false;
                        // C: if (put - take >= r->slots) return false;
                        if (32'(send_count) == SEND_QUEUE) begin
                            put_ok   <= 0;
                            tx_state <= TX_PUT_DONE;
                        end else begin
                            tx_state <= TX_PUT_READ;
                        end
                    end
                end

                // C: rx->key_queue[rx->key_count++] = *key;  or ring_put's memcpy
                TX_PUT_READ: begin
                    tx_state <= TX_PUT_WRITE;
                end
                TX_PUT_WRITE: begin
                    tx_word <= tx_word + 1'b1;
                    if (tx_last_word) begin
                        send_tail <= send_next(send_tail);
                        send_count <= send_count + 1'b1;
                        put_ok <= 1;
                        tx_state <= TX_PUT_DONE;
                    end else begin
                        tx_state <= TX_PUT_READ;
                    end
                end
                TX_PUT_DONE: begin
                    tx_state <= TX_IDLE;
                end

                // The crossing: the oldest message, or a decoy, a word at a time.
                TX_CROSS_READ: begin
                    tx_state <= TX_CROSS_SEND;
                end
                TX_CROSS_SEND: begin
                    tx_word <= tx_word + 1'b1;
                    if (!tx_last_word) begin
                        tx_state <= TX_CROSS_READ;
                    end else if (crossing_real) begin
                        tx_word  <= 0;
                        tx_state <= TX_WIPE;
                    end else begin
                        tx_state <= TX_IDLE;
                    end
                end
                TX_WIPE: begin
                    // C: secure_zero(&rx->key_queue[rx->key_count], ...); ring_take's wipe
                    tx_word <= tx_word + 1'b1;
                    if (tx_last_word) begin
                        // C: rx->key_count--; the queue moves down one.
                        send_head  <= send_next(send_head);
                        send_count <= send_count - 1'b1;
                        tx_state   <= TX_IDLE;
                    end
                end
                default: begin  // the unused value of the state register
                    tx_state <= TX_IDLE;
                end
            endcase
        end
    end

    assign put_busy = put_waiting || tx_state == TX_PUT_READ || tx_state == TX_PUT_WRITE || tx_state == TX_PUT_DONE;
    assign put_done = tx_state == TX_PUT_DONE;

    assign put_rd_en = tx_state == TX_PUT_READ;
    assign put_rd_word = tx_word;

    // The sending queue: a put writes at its end, a crossing reads its oldest and then wipes it.
    assign send_rd_en = tx_state == TX_CROSS_READ && crossing_real;
    assign send_wr_en = tx_state == TX_PUT_WRITE || tx_state == TX_WIPE;
    assign send_slot = tx_state == TX_PUT_WRITE ? send_tail : send_head;
    assign send_word = tx_word;
    assign send_wr_data = tx_state == TX_PUT_WRITE ? put_rd_data : 0;

    // The wire: one word in each second cycle of a crossing. A decoy is zeros.
    assign wire_valid = tx_state == TX_CROSS_SEND;
    assign wire_real = wire_valid && crossing_real;
    assign wire_word = tx_word;
    assign wire_data = wire_real ? send_rd_data : 0;

    logic wire_last;
    assign wire_last = wire_valid && tx_last_word;

    // -----------------------------------------------------------------------------------------
    // The receiving side.

    typedef enum logic [2:0] {
        RX_IDLE,
        RX_TAKE_READ,   // read a word of the oldest message
        RX_TAKE_WRITE,  // ... and write it to the taker
        RX_WIPE,        // write zeros over the message taken
        RX_DROP,        // write zeros over the oldest message, dropped to make room
        RX_TAKE_DONE
    } rx_state_t;
    rx_state_t rx_state;

    logic [RECV_SLOT_BITS-1:0] recv_head;  // the oldest message's place
    logic [RECV_SLOT_BITS-1:0] recv_tail;  // where the message on the wire lands
    logic [RECV_COUNT_BITS-1:0] recv_count;  // messages in the receiving queue
    logic [WORD_BITS-1:0] rx_word;  // the word being moved
    logic take_waiting;  // a take arrived while a slot's message was on its way
    logic on_its_way;  // a slot boundary has passed; what it carries has not arrived
    logic arrived;  // a message has landed and is not yet counted

    logic rx_last_word;
    assign rx_last_word = 32'(rx_word) + 1 == WORDS;

    // The next place in the receiving queue's ring.
    function automatic logic [RECV_SLOT_BITS-1:0] recv_next(input logic [RECV_SLOT_BITS-1:0] place);
        return 32'(place) + 1 == RECV_SLOTS ? '0 : place + 1'b1;
    endfunction

    // The wire writes with no delay; a wipe waits for it.
    logic wire_writes;
    assign wire_writes = wire_valid && wire_real;

    always_ff @(posedge clk) begin
        lost <= 0;
        if (rst) begin
            rx_state <= RX_IDLE;
            recv_head <= 0;
            recv_tail <= 0;
            recv_count <= 0;
            take_waiting <= 0;
            on_its_way <= 0;
            arrived <= 0;
            take_ok <= 0;
            rx_word <= 0;
        end else begin
            // The receiving queue never holds more than it is meant to.
            assert (32'(recv_count) <= RECV_QUEUE);

            // From a slot boundary until what it carries has arrived, a take waits.
            if (slot) begin
                on_its_way <= 1;
            end
            if (wire_last) begin
                if (wire_real) begin
                    arrived <= 1;
                end else begin
                    on_its_way <= 0;  // a decoy: nothing to count
                end
            end
            if (take && !take_busy && (rx_state != RX_IDLE || slot || on_its_way)) begin
                take_waiting <= 1;
            end

            case (rx_state)
                RX_IDLE: begin
                    rx_word <= 0;
                    if (arrived) begin
                        // The message that landed joins the queue.
                        // C: if (rx->object_count == rx->object_cap): the oldest goes, lost++
                        // C: if (put_count - take_count >= rx->key_cap) ring_take, keys_lost++
                        if (32'(recv_count) == RECV_QUEUE) begin
                            rx_state <= RX_DROP;
                        end else begin
                            recv_count <= recv_count + 1'b1;
                            recv_tail  <= recv_next(recv_tail);
                            arrived    <= 0;
                            on_its_way <= slot;  // the next slot's, if this is its boundary
                        end
                    end else if ((take || take_waiting) && !slot && !on_its_way) begin
                        take_waiting <= 0;
                        // C: if (rx->object_count == 0) return false;  or ring_take's empty
                        if (recv_count == 0) begin
                            take_ok  <= 0;
                            rx_state <= RX_TAKE_DONE;
                        end else begin
                            rx_state <= RX_TAKE_READ;
                        end
                    end
                end

                // C: *object = rx->object_queue[0];  or ring_take's memcpy
                RX_TAKE_READ: begin
                    rx_state <= RX_TAKE_WRITE;
                end
                RX_TAKE_WRITE: begin
                    rx_word <= rx_word + 1'b1;
                    if (rx_last_word) begin
                        rx_word  <= 0;
                        rx_state <= RX_WIPE;
                    end else begin
                        rx_state <= RX_TAKE_READ;
                    end
                end
                RX_WIPE: begin
                    // C: secure_zero(&rx->object_queue[rx->object_count], ...); ring_take's wipe
                    if (!wire_writes) begin
                        rx_word <= rx_word + 1'b1;
                        if (rx_last_word) begin
                            recv_head <= recv_next(recv_head);
                            recv_count <= recv_count - 1'b1;
                            take_ok <= 1;
                            rx_state <= RX_TAKE_DONE;
                        end
                    end
                end
                RX_DROP: begin
                    // C: ring_take(rx->keys, &key), which wipes the place; rx->keys_lost++;
                    // C: the engine's queue moves down over its oldest; rx->objects_lost++;
                    rx_word <= rx_word + 1'b1;
                    if (rx_last_word) begin
                        recv_head <= recv_next(recv_head);
                        recv_tail <= recv_next(recv_tail);
                        lost <= 1;
                        arrived <= 0;
                        on_its_way <= slot;
                        rx_state <= RX_IDLE;
                    end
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

    assign take_busy = take_waiting || rx_state == RX_TAKE_READ || rx_state == RX_TAKE_WRITE ||
        rx_state == RX_WIPE || rx_state == RX_TAKE_DONE;
    assign take_done = rx_state == RX_TAKE_DONE;

    assign taken_wr_en = rx_state == RX_TAKE_WRITE;
    assign taken_wr_word = rx_word;
    assign taken_wr_data = recv_rd_data;

    // The receiving queue: the wire writes where the next message lands; a take reads the oldest
    // and then wipes it, in the cycles the wire leaves free.
    assign recv_wr_en = wire_writes || rx_state == RX_WIPE || rx_state == RX_DROP;
    assign recv_wr_slot = wire_writes ? recv_tail : recv_head;
    assign recv_wr_word = wire_writes ? wire_word : rx_word;
    assign recv_wr_data = wire_writes ? wire_data : 0;
    assign recv_rd_en = rx_state == RX_TAKE_READ;
    assign recv_rd_slot = recv_head;
    assign recv_rd_word = rx_word;

endmodule
