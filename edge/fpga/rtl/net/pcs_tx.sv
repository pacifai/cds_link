// pcs_tx.sv: the transmit half of the 1000BASE-X coding.
//
// Purpose:   Turns the transmit MAC's bytes into the code groups that go to the fiber. Between
//            frames it sends the idle pair, which a receiver uses to find where code groups
//            begin. A frame starts with the code group /S/ in place of its first preamble
//            byte and ends with /T/ and /R/. Every byte and marker is coded by net_pkg's
//            encode_8b10b, which keeps the line balanced.
// Use:       Give a frame, preamble first, two bytes a cycle on `tx_data` with `tx_en` 11,
//            without a break. The frame's last cycle may carry one byte, with `tx_en` 01.
//            Leave `tx_en` 00 for at least two cycles before the next frame; mac_tx.sv
//            leaves the gap the standard asks for. `code` goes to the transmitter, twenty
//            bits a cycle, bit 0 first on the fiber.
// Copies:    no C function. The network card does this for the C.
// Spec:      IEEE 802.3 clause 36: the PCS transmit process (36.2.5.2.1), without
//            autonegotiation, so it never sends a configuration ordered set.
// Tested by: tb_pcs_tx.cpp: frames of every kind of length, compared with the standard's
//            rules as sim/net_model.h writes them; tb_net_pkg_check.cpp, the code itself;
//            tb_net_loop.cpp, with pcs_rx.sv; a commercial network card (level 6).
// Timing:    The code groups of a cycle's two bytes are on `code` in the next cycle, whatever
//            the bytes are.
// Note:      Transmit diode only. The clock is the transmitter's, 62.5 MHz: two code groups a
//            cycle. A frame always starts in the first code group of a cycle, so /S/ is in an
//            even position as the standard requires, and after a frame the idle pairs are in
//            even positions again: /T/ /R/ after a frame of an even number of bytes, /T/ /R/
//            /R/ after an odd number.

module pcs_tx (
    input  logic        clk,
    input  logic        rst,
    // From the transmit MAC, as GMII's TX_EN and TXD, two bytes a cycle.
    input  logic [ 1:0] tx_en,    // bit 0: tx_data[7:0] is a frame's byte; bit 1: tx_data[15:8]
    input  logic [15:0] tx_data,  // tx_data[7:0] is sent first
    // To the transmitter.
    output logic [19:0] code      // code[9:0] is sent first, bit 0 first
);

    logic       disparity;  // the running disparity after the code groups sent so far
    logic       in_frame;  // the cycle before carried two bytes of a frame
    logic       extend;  // the cycle before ended a frame with a byte and /T/: /R/ /R/ follows

    // This cycle's two code groups, as bytes and whether each is special.
    logic [7:0] first;
    logic [7:0] second;
    logic       first_special;
    logic       second_special;

    always_comb begin
        if (tx_en == 2'b11) begin
            // The frame's first byte is a preamble byte, and /S/ takes its place.
            first = in_frame ? tx_data[7:0] : net_pkg::K27_7;
            first_special = !in_frame;
            second = tx_data[15:8];
            second_special = 0;
        end else if (tx_en == 2'b01) begin
            first = tx_data[7:0];
            first_special = 0;
            second = net_pkg::K29_7;
            second_special = 1;
        end else if (in_frame) begin
            first = net_pkg::K29_7;
            first_special = 1;
            second = net_pkg::K23_7;
            second_special = 1;
        end else if (extend) begin
            first = net_pkg::K23_7;
            first_special = 1;
            second = net_pkg::K23_7;
            second_special = 1;
        end else begin
            // The idle pair. Its second code group makes the disparity negative if it was
            // positive, and keeps it negative from then on.
            first = net_pkg::K28_5;
            first_special = 1;
            second = disparity ? net_pkg::D5_6 : net_pkg::D16_2;
            second_special = 0;
        end
    end

    logic [10:0] first_code;
    logic [10:0] second_code;
    assign first_code  = net_pkg::encode_8b10b(first, first_special, disparity);
    assign second_code = net_pkg::encode_8b10b(second, second_special, first_code[10]);

    always_ff @(posedge clk) begin
        if (rst) begin
            disparity <= 0;
            in_frame <= 0;
            extend <= 0;
            // The idle pair at a negative disparity.
            code <= {
                net_pkg::encode_8b10b(net_pkg::D16_2, 1'b0, 1'b1) [9:0],
                net_pkg::encode_8b10b(net_pkg::K28_5, 1'b1, 1'b0) [9:0]
            };
        end else begin
            // A byte alone ends a frame, and a frame starts only after the last one's end.
            assert (tx_en != 2'b10);
            assert (tx_en != 2'b01 || in_frame);
            assert (!(tx_en == 2'b11 && extend));

            code <= {second_code[9:0], first_code[9:0]};
            disparity <= second_code[10];
            in_frame <= tx_en == 2'b11;
            extend <= tx_en == 2'b01;
        end
    end

endmodule
