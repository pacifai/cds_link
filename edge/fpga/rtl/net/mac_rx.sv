// mac_rx.sv: the receive half of an Ethernet MAC.
//
// Purpose:   Takes the steps of a frame from pcs_rx.sv, finds the start delimiter after the
//            preamble, passes on the frame's bytes two at a time from its first, and says at
//            the end whether the frame arrived whole: its check sequence fits its bytes, it
//            was not cut off, and its length is one Ethernet allows.
// Use:       Connect `rx_valid`, `rx_kind` and `rx_data` to pcs_rx.sv. Each cycle with
//            `frame_valid` carries two bytes of the frame, or one (`frame_keep` low) in its
//            last cycle. `frame_end` pulses once for every frame that began, in or after the
//            cycle of its last bytes, with `frame_ok`. The bytes are passed on before the
//            frame is known to be whole, so whoever takes them must be able to discard them.
// Copies:    no C function. The kernel and the network card do this for the C.
// Spec:      IEEE 802.3 clause 3 (the frame) and 4.2.4 (receiving).
// Tested by: tb_mac_rx.cpp: frames from sim/net_model.h with the start delimiter in either
//            position, of every kind of length, damaged, cut off, too short and too long;
//            tb_net_loop.cpp; a commercial network card (level 6).
// Timing:    A frame's bytes go out in the cycle after they come in. The time depends on the
//            frame's length and never on its bytes.
// Note:      Receive diode only. `frame_end` counts every frame for the flood alarm
//            (rx_flood.sv), whole or not.
// Differs:   - The check sequence is passed on as the frame's last four bytes. udp_rx.sv
//              knows how long the frame it wants is and takes no more.
//            - No address is compared here: udp_rx.sv compares the destination address with
//              the rest of the headers.
//            - The start delimiter may be in either byte of a pair. A sender is allowed to
//              drop a preamble byte to put /S/ in an even position, so the frame's first
//              byte may be the second of a pair; the bytes are passed on in pairs that start
//              with the frame's first byte either way.

module mac_rx #(
    parameter int unsigned FRAME_BYTES_MAX = 1518  // with the check sequence
) (
    input  logic        clk,
    input  logic        rst,
    // From the receive coding.
    input  logic        rx_valid,
    input  logic [ 2:0] rx_kind,      // net_pkg's PAIR_ values
    input  logic [15:0] rx_data,
    // The frame, from its destination address to its check sequence.
    output logic        frame_valid,
    output logic [15:0] frame_data,   // frame_data[7:0] is the earlier byte
    output logic        frame_keep,   // frame_data[15:8] is a byte too
    output logic        frame_end,
    output logic        frame_ok      // with frame_end: the frame is whole
);

    localparam int unsigned FRAME_BYTES_MIN = 64;  // with the check sequence
    localparam int unsigned COUNT_BITS = $clog2(FRAME_BYTES_MAX + 4);

    typedef enum logic [1:0] {
        IDLE,
        PREAMBLE,  // after /S/: bytes of 0x55 until the start delimiter 0xD5
        DATA,
        SKIP  // a frame that is already known not to be whole, until it ends
    } state_t;
    state_t                  state;
    logic                    have_half;  // a byte of the frame waits for the one after it
    logic   [           7:0] half;
    logic   [          31:0] crc;  // the check of the frame's bytes so far
    logic   [COUNT_BITS-1:0] bytes;  // the frame's bytes so far

    // This step's bytes, and whether it ends the frame.
    logic                    step;
    logic                    has_first;
    logic                    has_second;
    logic                    ends;
    logic   [           7:0] first;
    logic   [           7:0] second;
    assign step = rx_valid && rx_kind != net_pkg::PAIR_NONE;
    assign has_first = rx_valid && (rx_kind == net_pkg::PAIR_DATA2 || rx_kind == net_pkg::PAIR_DATA1_END);
    assign has_second = rx_valid && rx_kind == net_pkg::PAIR_DATA2;
    assign ends = rx_valid && (rx_kind == net_pkg::PAIR_DATA1_END || rx_kind == net_pkg::PAIR_END ||
                               rx_kind == net_pkg::PAIR_ERROR || rx_kind == net_pkg::PAIR_START);
    assign first = rx_data[7:0];
    assign second = rx_data[15:8];

    // The check and the count after this step's bytes.
    logic [          31:0] crc_one;
    logic [          31:0] crc_two;
    logic [          31:0] crc_after;
    logic [COUNT_BITS-1:0] bytes_after;
    assign crc_one = net_pkg::crc32_byte(crc, first);
    assign crc_two = net_pkg::crc32_byte(crc_one, second);
    assign crc_after = has_second ? crc_two : has_first ? crc_one : crc;
    assign bytes_after = bytes + COUNT_BITS'(has_first) + COUNT_BITS'(has_second);

    always_ff @(posedge clk) begin
        frame_valid <= 0;
        frame_data <= 0;
        frame_keep <= 0;
        frame_end <= 0;
        frame_ok <= 0;
        if (rst) begin
            state <= IDLE;
            have_half <= 0;
            half <= 0;
            crc <= 0;
            bytes <= 0;
        end else if (step) begin
            case (state)
                IDLE: begin
                    // Bytes with no start before them belong to a frame that was cut off.
                end
                PREAMBLE: begin
                    if (has_first && first == 8'hD5) begin
                        // The frame's first byte is this pair's second.
                        have_half <= has_second;
                        half <= second;
                        crc <= net_pkg::crc32_byte('1, second);
                        bytes <= COUNT_BITS'(has_second);
                        state <= DATA;
                    end else if (has_second && first == 8'h55 && second == 8'hD5) begin
                        have_half <= 0;
                        crc <= '1;
                        bytes <= 0;
                        state <= DATA;
                    end else if (!(has_second && first == 8'h55 && second == 8'h55)) begin
                        state <= SKIP;
                    end
                end
                DATA: begin
                    crc   <= crc_after;
                    bytes <= bytes_after;
                    if (have_half) begin
                        // The byte that waited, then this step's first; its second waits.
                        frame_valid <= 1;
                        frame_data <= {first, half};
                        frame_keep <= has_first;
                        have_half <= has_second;
                        half <= second;
                    end else if (has_first) begin
                        frame_valid <= 1;
                        frame_data  <= {second, first};
                        frame_keep  <= has_second;
                    end
                    if (32'(bytes_after) > FRAME_BYTES_MAX) begin
                        state <= SKIP;
                    end
                end
                default: begin  // SKIP
                end
            endcase

            if (ends && state != IDLE) begin
                frame_end <= 1;
                frame_ok <= state == DATA && rx_kind != net_pkg::PAIR_ERROR && rx_kind != net_pkg::PAIR_START &&
                    crc_after == net_pkg::CRC32_RESIDUE && 32'(bytes_after) >= FRAME_BYTES_MIN &&
                    32'(bytes_after) <= FRAME_BYTES_MAX;
                have_half <= 0;
                state <= IDLE;
            end
            if (rx_kind == net_pkg::PAIR_START) begin
                state <= PREAMBLE;
            end
        end
    end

endmodule
