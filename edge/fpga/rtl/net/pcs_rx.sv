// pcs_rx.sv: the receive half of the 1000BASE-X coding.
//
// Purpose:   Turns the bits from the fiber back into frames. It finds where code groups begin
//            (by the comma in each idle pair), decodes them with net_pkg's decode_8b10b,
//            decides whether the line can be trusted (synchronization), and passes on what
//            lies between a frame's start /S/ and its end /T/. It also moves the frames from
//            the clock recovered from the fiber to the receive diode's own clock.
// Use:       `rec_code` is the receiver's twenty bits a cycle of `rec_clk`, bit 0 the first to
//            arrive, at any bit alignment. On `clk`, each cycle with `rx_valid` carries one
//            step of a frame, named by `rx_kind` (net_pkg's PAIR_ values): its start, two
//            bytes, its last byte and end, its end, or an error that cuts it off. `in_sync`
//            says that the line is synchronized. Hold `rst` for at least eight cycles of
//            both clocks.
// Copies:    no C function. The network card does this for the C.
// Spec:      IEEE 802.3 clause 36: code-group alignment (36.3.2.4), the synchronization
//            process (36.2.5.2.6) and the PCS receive process (36.2.5.2.2), without
//            autonegotiation.
// Tested by: tb_pcs_rx.cpp: lines made by the rules in sim/net_model.h, at every bit
//            alignment, with the recovered clock faster and slower than the diode's, with
//            damaged bits and with frames that never end; tb_net_pkg_check.cpp, the code
//            itself; tb_net_loop.cpp, with pcs_tx.sv; a commercial network card (level 6).
// Timing:    A frame's steps come out as fast as they came in, a few cycles later. How many
//            depends on the two clocks, never on the bytes.
// Note:      Receive diode only. This module holds the only clock crossing of the design:
//            the queue `crossing`, written on `rec_clk` and read on `clk`. Its two counters
//            cross as Gray codes, which change one bit at a time, through two flip-flops
//            each. Idle pairs are not put in the queue, so the diode's clock may be a little
//            slower than the fiber's: the queue empties between frames.
// Differs:   - Two code groups a cycle. The standard's processes take one code group at a
//              time; here a cycle has an even and an odd one. /S/ is taken only in the even
//              position, where the standard puts it.
//            - Synchronization counts in pairs. It is acquired after three idle pairs (a
//              comma in the even position, then a data code group) with no invalid code group
//              between them, and lost as in the standard: each invalid code group counts
//              against the line, four valid ones in a row take one count back, and the
//              fourth count loses it. A comma in an odd position counts as invalid.
//            - The first preamble byte after /S/ is dropped. The receive MAC looks for the
//              start delimiter, so it does not need it.
//            - What follows /T/ is not checked. The standard reports an error if /R/ does not
//              follow; the frame check sequence already decides whether the frame is whole.
//            - A frame that overflows the queue is cut off with an error. That takes a frame
//              that does not end for a hundred thousand bytes.

module pcs_rx (
    input  logic        clk,       // the receive diode's clock
    input  logic        rst,
    // From the receiver, on the clock recovered from the fiber.
    input  logic        rec_clk,
    input  logic [19:0] rec_code,  // bit 0 arrived first
    // To the receive MAC, on clk.
    output logic        rx_valid,
    output logic [ 2:0] rx_kind,   // net_pkg's PAIR_START, PAIR_DATA2, PAIR_DATA1_END, PAIR_END, PAIR_ERROR
    output logic [15:0] rx_data,   // rx_data[7:0] is the earlier byte
    output logic        in_sync
);

    localparam int unsigned QUEUE_BITS = 4;  // the crossing holds 16 steps
    localparam int unsigned QUEUE_STEPS = 1 << QUEUE_BITS;
    localparam int unsigned STEP_BITS = 3 + 16;  // a kind and two bytes

    function automatic logic [QUEUE_BITS:0] gray_of(input logic [QUEUE_BITS:0] binary);
        return binary ^ (binary >> 1);
    endfunction

    function automatic logic [QUEUE_BITS:0] binary_of(input logic [QUEUE_BITS:0] gray);
        logic [QUEUE_BITS:0] binary;
        binary = gray;
        for (int unsigned n = 1; n <= QUEUE_BITS; n++) begin
            binary = binary ^ (gray >> n);
        end
        return binary;
    endfunction

    // ------------------------------------------------------------------------------------
    // On the recovered clock.

    // The reset, brought to this clock.
    (* ASYNC_REG = "TRUE" *)logic [1:0] rec_rst_sync;
    logic       rec_rst;
    assign rec_rst = rec_rst_sync[1];
    always_ff @(posedge rec_clk) begin
        rec_rst_sync <= {rec_rst_sync[0], rst};
    end

    // Alignment. The last two words from the receiver, the earlier in the low bits; a comma
    // that starts in the earlier word shows where code groups begin.
    logic [19:0] earlier;
    logic [39:0] window;
    assign window = {rec_code, earlier};

    logic       comma_found;
    logic [4:0] comma_start;
    always_comb begin
        comma_found = 0;
        comma_start = 0;
        for (int unsigned n = 0; n < 20; n++) begin
            if (!comma_found &&
                (window[n+:7] == net_pkg::COMMA_NEGATIVE || window[n+:7] == net_pkg::COMMA_POSITIVE)) begin
                comma_found = 1;
                comma_start = 5'(n);
            end
        end
    end

    logic        synchronized;
    logic [ 4:0] start_bit;  // where in the window the even code group begins
    logic [19:0] aligned;  // two code groups: the even one in bits 9..0

    // Decoding.
    logic        disparity;  // the running disparity before `aligned`
    logic [10:0] even;
    logic [10:0] odd;
    assign even = net_pkg::decode_8b10b(aligned[9:0], disparity);
    assign odd  = net_pkg::decode_8b10b(aligned[19:10], even[10]);

    logic [7:0] byte_0;  // the two code groups decoded, a cycle later
    logic [7:0] byte_1;
    logic       special_0;
    logic       special_1;
    logic       valid_0;
    logic       valid_1;

    logic       comma_0;
    logic       comma_1;
    assign comma_0 = special_0 && (byte_0 == net_pkg::K28_5 || byte_0 == 8'h3C || byte_0 == 8'hFC);
    assign comma_1 = special_1 && (byte_1 == net_pkg::K28_5 || byte_1 == 8'h3C || byte_1 == 8'hFC);

    // What counts against the line.
    logic bad_0;
    logic bad_1;
    assign bad_0 = !valid_0;
    assign bad_1 = !valid_1 || comma_1;

    // Synchronization.
    logic [1:0] commas;  // idle pairs seen while not synchronized
    logic [1:0] strikes;  // invalid code groups counted against the line
    logic [1:0] good;  // valid code groups in a row since the last invalid one

    // The standard's counts after one code group: {lost, strikes, good}.
    function automatic logic [4:0] count_one(input logic bad, input logic [1:0] strikes_before,
                                             input logic [1:0] good_before);
        if (bad) begin
            return {strikes_before == 3, strikes_before + 2'd1, 2'd0};
        end else if (strikes_before != 0) begin
            return good_before == 3 ? {1'b0, strikes_before - 2'd1, 2'd0} :
                {1'b0, strikes_before, good_before + 2'd1};
        end
        return {1'b0, strikes_before, good_before};
    endfunction

    logic [4:0] after_0;
    logic [4:0] after_1;
    logic       lost;
    assign after_0 = count_one(bad_0, strikes, good);
    assign after_1 = count_one(bad_1, after_0[3:2], after_0[1:0]);
    assign lost = after_0[4] || after_1[4];

    // Frames.
    logic        in_frame;
    logic [ 2:0] step_kind;
    logic [15:0] step_data;
    always_comb begin
        step_kind = net_pkg::PAIR_NONE;
        step_data = {byte_1, byte_0};
        if (!synchronized || lost) begin
            if (in_frame) begin
                step_kind = net_pkg::PAIR_ERROR;
            end
        end else if (!in_frame) begin
            // /S/, and after it the first byte of the preamble.
            if (valid_0 && special_0 && byte_0 == net_pkg::K27_7 && valid_1 && !special_1) begin
                step_kind = net_pkg::PAIR_START;
            end
        end else if (!valid_0 || (special_0 && byte_0 != net_pkg::K29_7)) begin
            step_kind = net_pkg::PAIR_ERROR;
        end else if (special_0) begin
            step_kind = net_pkg::PAIR_END;  // /T/
        end else if (valid_1 && !special_1) begin
            step_kind = net_pkg::PAIR_DATA2;
        end else if (valid_1 && byte_1 == net_pkg::K29_7) begin
            step_kind = net_pkg::PAIR_DATA1_END;  // a byte, then /T/
        end else begin
            step_kind = net_pkg::PAIR_ERROR;
        end
    end

    // The crossing's writing side.
    logic [STEP_BITS-1:0] crossing[QUEUE_STEPS];
    logic [QUEUE_BITS:0] write_count;  // steps ever written
    logic [QUEUE_BITS:0] write_gray;  // the same as a Gray code, for the other clock
    (* ASYNC_REG = "TRUE" *)
    logic [QUEUE_BITS:0] read_gray_sync[2];  // the reading side's count, brought here
    logic [QUEUE_BITS:0] read_gray;  // the reading side's count, on clk
    logic full;
    logic broken;  // a step did not fit: the frame is cut off when there is room again
    assign full = write_gray == (read_gray_sync[1] ^ {2'b11, {(QUEUE_BITS - 1) {1'b0}}});

    logic                 write;
    logic [STEP_BITS-1:0] write_step;
    always_comb begin
        write = 0;
        write_step = {step_kind, step_data};
        if (broken) begin
            write = !full;
            write_step = {net_pkg::PAIR_ERROR, 16'd0};
        end else if (step_kind != net_pkg::PAIR_NONE) begin
            write = !full;
            // Only a step with bytes carries them.
            if (step_kind == net_pkg::PAIR_DATA1_END) begin
                write_step = {step_kind, 8'd0, byte_0};
            end else if (step_kind != net_pkg::PAIR_DATA2) begin
                write_step = {step_kind, 16'd0};
            end
        end
    end

    always_ff @(posedge rec_clk) begin
        read_gray_sync[0] <= read_gray;
        read_gray_sync[1] <= read_gray_sync[0];
        earlier <= rec_code;
        aligned <= window[{1'b0, start_bit}+:20];

        if (rec_rst) begin
            synchronized <= 0;
            start_bit <= 0;
            disparity <= 0;
            byte_0 <= 0;
            byte_1 <= 0;
            special_0 <= 0;
            special_1 <= 0;
            valid_0 <= 0;
            valid_1 <= 0;
            commas <= 0;
            strikes <= 0;
            good <= 0;
            in_frame <= 0;
            write_count <= 0;
            write_gray <= 0;
            broken <= 0;
        end else begin
            // Alignment moves only while the line is not synchronized.
            if (!synchronized && comma_found) begin
                start_bit <= comma_start;
            end

            disparity <= odd[10];
            byte_0 <= even[7:0];
            special_0 <= even[8];
            valid_0 <= even[9];
            byte_1 <= odd[7:0];
            special_1 <= odd[8];
            valid_1 <= odd[9];

            if (!synchronized) begin
                strikes <= 0;
                good <= 0;
                if (bad_0 || bad_1 || (comma_0 && special_1)) begin
                    commas <= 0;
                end else if (comma_0) begin
                    commas <= commas + 1'b1;
                    if (commas == 2) begin
                        synchronized <= 1;
                        commas <= 0;
                    end
                end
            end else begin
                strikes <= after_1[3:2];
                good <= after_1[1:0];
                if (lost) begin
                    synchronized <= 0;
                    commas <= 0;
                end
            end

            if (step_kind == net_pkg::PAIR_START) begin
                in_frame <= 1;
            end else if (step_kind != net_pkg::PAIR_NONE && step_kind != net_pkg::PAIR_DATA2) begin
                in_frame <= 0;
            end

            if (write) begin
                crossing[write_count[QUEUE_BITS-1:0]] <= write_step;
                write_count <= write_count + 1'b1;
                write_gray <= gray_of(write_count + 1'b1);
                broken <= 0;
            end else if (step_kind != net_pkg::PAIR_NONE) begin
                broken <= 1;
            end
        end
    end

    // ------------------------------------------------------------------------------------
    // On the receive diode's clock.

    (* ASYNC_REG = "TRUE" *)logic [QUEUE_BITS:0] write_gray_sync                [2];  // the writing side's count, brought here
    (* ASYNC_REG = "TRUE" *)logic [         1:0] in_sync_sync;
    logic [QUEUE_BITS:0] read_count;  // steps ever read
    logic                empty;
    assign empty = read_gray == write_gray_sync[1];

    always_ff @(posedge clk) begin
        write_gray_sync[0] <= write_gray;
        write_gray_sync[1] <= write_gray_sync[0];
        in_sync_sync <= {in_sync_sync[0], synchronized};
        rx_valid <= 0;
        rx_kind <= net_pkg::PAIR_NONE;
        rx_data <= 0;
        if (rst) begin
            // Whatever is in the crossing is left behind.
            read_count <= binary_of(write_gray_sync[1]);
            read_gray <= write_gray_sync[1];
            in_sync <= 0;
        end else begin
            in_sync <= in_sync_sync[1];
            if (!empty) begin
                rx_valid <= 1;
                rx_kind <= crossing[read_count[QUEUE_BITS-1:0]][STEP_BITS-1:16];
                rx_data <= crossing[read_count[QUEUE_BITS-1:0]][15:0];
                read_count <= read_count + 1'b1;
                read_gray <= gray_of(read_count + 1'b1);
            end
        end
    end

endmodule
