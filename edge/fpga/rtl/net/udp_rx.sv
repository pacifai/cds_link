// udp_rx.sv: checks the Ethernet, IPv4 and UDP headers of a frame and passes the packet on.
//
// Purpose:   The link's packet arrives as the payload of a UDP datagram. This module passes on
//            the payload of every frame while it arrives, and at the frame's end says whether
//            to keep it: the frame was whole, it is a UDP datagram for this end's address and
//            port, its checksums fit, and its payload has the channel's packet length.
// Use:       Connect the `frame` inputs to mac_rx.sv and the `packet` outputs to rx_queue.sv.
//            Each cycle with `packet_valid` carries two bytes of the payload. Then one of
//            `packet_commit` and `packet_abort` pulses: keep what was passed on, or discard
//            it. `wrong_size` pulses with an abort if the datagram was for this port and of
//            another length.
// Copies:    the recv() call in edge/src/receiver_thread.c. The kernel checks these headers
//            for the C.
// Spec:      RFC 791 (IPv4), RFC 768 (UDP), IEEE 802.3 clause 3 (the frame). No protocol of
//            ours.
// Tested by: tb_udp_rx.cpp: frames from sim/net_model.h, right and wrong in each field in
//            turn; tb_net_loop.cpp; cdslink (level 6).
// Timing:    A payload pair goes out in the cycle after it comes in, and the verdict two
//            cycles after the frame's end. Neither depends on the packet's bytes.
// Note:      Receive diode only.
// Differs:   - One length. The kernel delivers a datagram of any length and the receiver
//              refuses those that are not a packet's (WIRE_WRONG_SIZE). Here such a datagram
//              is discarded and `wrong_size` pulses, so that the receiver can count it.
//            - No reassembly. A fragment is discarded; the kernel would put the fragments
//              together. The link's packets are sent with the don't-fragment flag.
//            - No options. An IPv4 header with options is discarded.
//            - One address. Only frames to this end's Ethernet address and IPv4 address are
//              taken, not broadcasts. The sender's addresses and port are not checked, as
//              the C's socket does not check them.
//            - A UDP checksum of 0 means that the sender computed none, and is accepted, as
//              the kernel accepts it.

module udp_rx #(
    parameter int unsigned PACKET_BYTES = cds_edge_pkg::RX_PACKET_BYTES,
    // Addresses and the port as they are written: the first byte on the wire is the highest.
    parameter logic [47:0] MAC_LOCAL = 48'h02_00_00_00_00_01,
    parameter logic [31:0] IP_LOCAL = 32'hC0_00_02_01,  // 192.0.2.1
    parameter logic [15:0] PORT_LOCAL = 16'd5000
) (
    input  logic        clk,
    input  logic        rst,
    // The frame, from mac_rx.sv.
    input  logic        frame_valid,
    input  logic [15:0] frame_data,
    input  logic        frame_keep,
    input  logic        frame_end,
    input  logic        frame_ok,
    // The packet, to rx_queue.sv.
    output logic        packet_valid,
    output logic [15:0] packet_data,    // packet_data[7:0] is the earlier byte
    output logic        packet_commit,
    output logic        packet_abort,
    output logic        wrong_size      // with packet_abort: a datagram for this port, of another length
);

    localparam int unsigned HEADER_PAIRS = 21;  // Ethernet 14 bytes, IPv4 20, UDP 8
    localparam int unsigned PACKET_PAIRS = (PACKET_BYTES + 1) / 2;
    localparam int unsigned FRAME_BYTES = 2 * HEADER_PAIRS + PACKET_BYTES + 4;  // with the check sequence
    localparam int unsigned COUNT_BITS = 12;

    // A 16-bit field of a header, as the number it is: its first byte is the high one.
    logic [15:0] field;
    assign field = {frame_data[7:0], frame_data[15:8]};

    // The ones' complement sum that the two checksums use.
    function automatic logic [15:0] add(input logic [15:0] a, input logic [15:0] b);
        logic [16:0] sum;
        sum = {1'b0, a} + {1'b0, b};
        return sum[15:0] + 16'(sum[16]);
    endfunction

    logic [COUNT_BITS-1:0] pair;  // the pairs of this frame so far; it stops at its largest value
    logic [COUNT_BITS-1:0] bytes;  // and its bytes
    logic                  ours;  // the headers so far are those of a datagram for this end
    logic                  sized;  // the two length fields are those of a packet
    logic [          15:0] ip_sum;  // of the IPv4 header's ten fields
    logic [          15:0] udp_sum;  // of the addresses, the UDP header and the payload
    logic                  no_udp_sum;  // the sender computed no UDP checksum
    logic                  ended;
    logic                  whole;

    // The payload's last pair has one byte if the packet's length is odd.
    logic                  payload;
    logic [          15:0] payload_data;
    assign payload = 32'(pair) >= HEADER_PAIRS && 32'(pair) < HEADER_PAIRS + PACKET_PAIRS;
    assign payload_data = (PACKET_BYTES % 2 == 1 && 32'(pair) + 1 == HEADER_PAIRS + PACKET_PAIRS) ?
        {8'd0, frame_data[7:0]} : frame_data;

    always_ff @(posedge clk) begin
        packet_valid <= 0;
        packet_data <= 0;
        packet_commit <= 0;
        packet_abort <= 0;
        wrong_size <= 0;
        ended <= 0;
        if (rst) begin
            pair <= 0;
            bytes <= 0;
            ours <= 1;
            sized <= 1;
            ip_sum <= 0;
            udp_sum <= 0;
            no_udp_sum <= 0;
            whole <= 0;
        end else begin
            if (frame_valid) begin
                pair  <= &pair ? pair : pair + 1'b1;
                bytes <= &pair ? bytes : bytes + (frame_keep ? COUNT_BITS'(2) : COUNT_BITS'(1));

                // The Ethernet header: this end's address, any sender, IPv4.
                if (pair == 0 && frame_data != {MAC_LOCAL[39:32], MAC_LOCAL[47:40]}) ours <= 0;
                if (pair == 1 && frame_data != {MAC_LOCAL[23:16], MAC_LOCAL[31:24]}) ours <= 0;
                if (pair == 2 && frame_data != {MAC_LOCAL[7:0], MAC_LOCAL[15:8]}) ours <= 0;
                if (pair == 6 && field != 16'h0800) ours <= 0;
                // The IPv4 header: version 4 with no options, not a fragment, UDP, to this end.
                if (pair == 7 && field[15:8] != 8'h45) ours <= 0;
                if (pair == 8 && 32'(field) != 20 + 8 + PACKET_BYTES) sized <= 0;
                if (pair == 10 && field[13:0] != 0) ours <= 0;
                if (pair == 11 && field[7:0] != 8'd17) ours <= 0;
                if (pair == 15 && field != IP_LOCAL[31:16]) ours <= 0;
                if (pair == 16 && field != IP_LOCAL[15:0]) ours <= 0;
                if (pair >= 7 && pair <= 16) ip_sum <= add(ip_sum, field);
                // The UDP header: to this end's port.
                if (pair == 18 && field != PORT_LOCAL) ours <= 0;
                if (pair == 19 && 32'(field) != 8 + PACKET_BYTES) sized <= 0;
                if (pair == 20) no_udp_sum <= field == 0;
                // The UDP checksum covers the two addresses, the protocol and the length (added
                // at the end), the UDP header and the payload.
                if (pair >= 13 && 32'(pair) < HEADER_PAIRS) begin
                    udp_sum <= add(udp_sum, field);
                end else if (payload) begin
                    udp_sum <= add(udp_sum, {payload_data[7:0], payload_data[15:8]});
                end

                packet_valid <= payload;
                packet_data  <= payload ? payload_data : 0;
            end
            if (frame_end) begin
                ended <= 1;
                whole <= frame_ok;
            end

            // The verdict, in the cycle after the frame's last bytes were counted.
            if (ended) begin
                if (whole && ours && ip_sum == 16'hFFFF && sized && 32'(bytes) == FRAME_BYTES &&
                    (no_udp_sum || add(
                        udp_sum, add(16'd17, 16'(8 + PACKET_BYTES))
                    ) == 16'hFFFF)) begin
                    packet_commit <= 1;
                end else begin
                    packet_abort <= 1;
                    wrong_size <= whole && ours && ip_sum == 16'hFFFF && !(sized && 32'(bytes) == FRAME_BYTES);
                end
                pair <= 0;
                bytes <= 0;
                ours <= 1;
                sized <= 1;
                ip_sum <= 0;
                udp_sum <= 0;
                no_udp_sum <= 0;
            end
        end
    end

endmodule
