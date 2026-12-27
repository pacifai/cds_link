// mac_tx.sv: the transmit half of an Ethernet MAC.
//
// Purpose:   Sends one frame: the preamble, the frame's bytes as they are given, and the check
//            sequence worked out from them. It does nothing else an Ethernet MAC can do: the
//            fiber is its own, so there is nothing to wait for, and it sends no pause frames.
// Use:       Give the frame, from the destination address to the last byte before the check
//            sequence, two bytes a cycle on `frame_data` with `frame_valid` high, without a
//            break; `frame_last` marks the last cycle, where `frame_keep` low says that only
//            `frame_data[7:0]` is a byte. The frame must be at least 60 bytes. Start the next
//            one only when `busy` is low.
// Copies:    no C function. The kernel and the network card do this for the C.
// Spec:      IEEE 802.3 clause 3 (the frame), 4.2.3.2.2 (the gap between frames).
// Tested by: tb_mac_tx.cpp: frames of every kind of length, each compared with the preamble,
//            the bytes and the check sequence that sim/net_model.h works out; a commercial
//            network card (level 6).
// Timing:    The preamble starts on `tx_data` in the cycle after the frame's first, and the
//            frame's bytes follow four cycles behind where they were given. `busy` stays high
//            for the gap between frames. None of this depends on the bytes.
// Note:      Transmit diode only. Two bytes a cycle, as pcs_tx.sv takes them.
// Differs:   - No padding. A frame shorter than 60 bytes would need padding to the least
//              Ethernet allows; udp_tx.sv never gives one, and an assertion checks it.

module mac_tx (
    input  logic        clk,
    input  logic        rst,
    // The frame.
    input  logic        frame_valid,
    input  logic [15:0] frame_data,   // frame_data[7:0] is the earlier byte
    input  logic        frame_keep,   // frame_data[15:8] is a byte too
    input  logic        frame_last,
    output logic        busy,
    // To the transmit coding, as GMII's TX_EN and TXD, two bytes a cycle.
    output logic [ 1:0] tx_en,
    output logic [15:0] tx_data
);

    localparam int unsigned PREAMBLE_PAIRS = 4;  // seven bytes of 0x55 and the start delimiter 0xD5
    localparam int unsigned GAP_CYCLES = 8;  // twelve bytes of gap, and the three code groups that end a frame
    localparam int unsigned FRAME_BYTES_MIN = 60;  // without the check sequence

    // The frame, four cycles late: the preamble goes first.
    logic [PREAMBLE_PAIRS-1:0] late_valid;
    logic [PREAMBLE_PAIRS-1:0] late_keep;
    logic [PREAMBLE_PAIRS-1:0] late_last;
    logic [15:0] late_data[PREAMBLE_PAIRS];

    always_ff @(posedge clk) begin
        if (rst) begin
            late_valid <= 0;
        end else begin
            late_valid <= {late_valid[PREAMBLE_PAIRS-2:0], frame_valid};
        end
        late_keep <= {late_keep[PREAMBLE_PAIRS-2:0], frame_keep};
        late_last <= {late_last[PREAMBLE_PAIRS-2:0], frame_last};
        late_data[0] <= frame_data;
        for (int unsigned n = 1; n < PREAMBLE_PAIRS; n++) begin
            late_data[n] <= late_data[n-1];
        end
    end

    logic        now_valid;
    logic        now_keep;
    logic        now_last;
    logic [15:0] now_data;
    assign now_valid = late_valid[PREAMBLE_PAIRS-1];
    assign now_keep  = late_keep[PREAMBLE_PAIRS-1];
    assign now_last  = late_last[PREAMBLE_PAIRS-1];
    assign now_data  = late_data[PREAMBLE_PAIRS-1];

    typedef enum logic [2:0] {
        IDLE,
        PREAMBLE,
        DATA,
        CHECK,  // the check sequence, after a last cycle of two bytes
        CHECK_ODD,  // the check sequence, after a last cycle of one byte
        GAP
    } state_t;
    state_t        state;
    logic   [ 3:0] count;  // cycles left of the preamble, the check sequence or the gap
    logic   [31:0] crc;  // the check of the bytes so far
    logic   [31:0] check;  // the check sequence: the complement of the whole frame's check
    logic   [10:0] bytes;  // of this frame so far; it stops counting past 1,024

    // The check after this cycle's bytes.
    logic   [31:0] crc_one;
    logic   [31:0] crc_two;
    assign crc_one = net_pkg::crc32_byte(crc, now_data[7:0]);
    assign crc_two = net_pkg::crc32_byte(crc_one, now_data[15:8]);

    always_ff @(posedge clk) begin
        if (rst) begin
            state <= IDLE;
            count <= 0;
            crc <= 0;
            check <= 0;
            bytes <= 0;
            tx_en <= 0;
            tx_data <= 0;
        end else begin
            tx_en   <= 0;
            tx_data <= 0;
            case (state)
                IDLE: begin
                    if (frame_valid) begin
                        tx_en <= 2'b11;
                        tx_data <= 16'h5555;
                        count <= 4'(PREAMBLE_PAIRS - 1);
                        crc <= '1;
                        bytes <= 0;
                        state <= PREAMBLE;
                    end
                end
                PREAMBLE: begin
                    tx_en   <= 2'b11;
                    tx_data <= count == 1 ? 16'hD555 : 16'h5555;
                    count   <= count - 1'b1;
                    if (count == 1) begin
                        state <= DATA;
                    end
                end
                DATA: begin
                    // The frame comes without a break, and its bytes two at a time until the last.
                    assert (now_valid);
                    assert (now_keep || now_last);
                    tx_en <= 2'b11;
                    bytes <= bytes[10] ? bytes : bytes + (now_keep ? 11'd2 : 11'd1);
                    if (now_keep) begin
                        tx_data <= now_data;
                        crc <= crc_two;
                        check <= ~crc_two;
                    end else begin
                        // The check sequence starts beside the last byte.
                        tx_data <= {~crc_one[7:0], now_data[7:0]};
                        check   <= ~crc_one;
                    end
                    if (now_last) begin
                        assert (32'(bytes) + (now_keep ? 2 : 1) >= FRAME_BYTES_MIN);
                        count <= 2;
                        state <= now_keep ? CHECK : CHECK_ODD;
                    end
                end
                CHECK: begin
                    tx_en   <= 2'b11;
                    tx_data <= count == 2 ? check[15:0] : check[31:16];
                    count   <= count - 1'b1;
                    if (count == 1) begin
                        count <= 4'(GAP_CYCLES);
                        state <= GAP;
                    end
                end
                CHECK_ODD: begin
                    tx_en   <= count == 2 ? 2'b11 : 2'b01;
                    tx_data <= count == 2 ? check[23:8] : {8'd0, check[31:24]};
                    count   <= count - 1'b1;
                    if (count == 1) begin
                        count <= 4'(GAP_CYCLES);
                        state <= GAP;
                    end
                end
                GAP: begin
                    count <= count - 1'b1;
                    if (count == 1) begin
                        state <= IDLE;
                    end
                end
                default: begin  // the unused values of the state register
                    state <= IDLE;
                end
            endcase

            // No frame starts while the last one, or the gap after it, is still going.
            if (state != IDLE && state != PREAMBLE && state != DATA) begin
                assert (!frame_valid);
            end
        end
    end

    assign busy = state != IDLE;

endmodule
