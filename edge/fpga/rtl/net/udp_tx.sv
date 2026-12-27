// udp_tx.sv: puts a sealed packet in a UDP datagram with fixed Ethernet, IPv4 and UDP headers.
//
// Purpose:   The link's packet travels as the payload of a UDP datagram. Every packet of a
//            channel has the same length and goes to the same place, so the 42 bytes in front
//            of it are the same for every packet: they are worked out when the design is
//            built. This module sends those bytes and then the packet.
// Use:       Pulse `start` when the packet is in its memory, which is read through the
//            `packet` port. The frame comes out on the `frame` port, which mac_tx.sv takes;
//            `done` pulses with its last cycle. Do not start another while `busy`, or while
//            mac_tx.sv is busy.
// Copies:    the send() call in edge/src/sender_thread.c. The kernel writes these headers for
//            the C.
// Spec:      RFC 791 (IPv4), RFC 768 (UDP), IEEE 802.3 clause 3 (the frame). No protocol of
//            ours.
// Tested by: tb_udp_tx.cpp: the frame compared with the headers that sim/net_model.h builds
//            and with a frame made by the Python standard library; tb_net_loop.cpp; a
//            commercial network card and cdslink (level 6).
// Timing:    The frame's first two bytes are on `frame_data` in the cycle after `start`, and
//            two more follow in every cycle to the frame's end. The time never depends on the
//            packet's bytes.
// Note:      Transmit diode only.
// Differs:   - The headers are constants. The kernel fills them in for each datagram; here
//              the addresses and ports are parameters, the identification is 0, the
//              don't-fragment flag is set (as sender_linux.c and sender_mac.c ask), and the
//              IPv4 header's checksum is worked out at elaboration.
//            - The UDP checksum is 0, which IPv4 allows and means "none". The kernel computes
//              one. The packet carries its own authentication tag.
//            - No ARP. The next hop's Ethernet address is a parameter.

module udp_tx #(
    parameter int unsigned PACKET_BYTES = cds_edge_pkg::TX_PACKET_BYTES,
    // Addresses and ports as they are written: the first byte on the wire is the highest.
    parameter logic [47:0] MAC_DESTINATION = 48'h02_00_00_00_00_02,  // the next hop
    parameter logic [47:0] MAC_SOURCE = 48'h02_00_00_00_00_01,  // this end
    parameter logic [31:0] IP_SOURCE = 32'hC0_00_02_01,  // 192.0.2.1
    parameter logic [31:0] IP_DESTINATION = 32'hC0_00_02_02,  // 192.0.2.2
    parameter logic [15:0] PORT_SOURCE = 16'd5000,
    parameter logic [15:0] PORT_DESTINATION = 16'd5000,
    parameter logic [7:0] TIME_TO_LIVE = 8'd64,
    localparam int unsigned PACKET_WORDS = (PACKET_BYTES + 3) / 4,
    localparam int unsigned WORD_BITS = $clog2(PACKET_WORDS)
) (
    input  logic                 clk,
    input  logic                 rst,
    input  logic                 start,
    output logic                 busy,
    output logic                 done,
    // The packet: PACKET_BYTES bytes in a memory of 32-bit words.
    output logic                 packet_rd_en,
    output logic [WORD_BITS-1:0] packet_rd_word,
    input  logic [         31:0] packet_rd_data,
    // The frame, without preamble or check sequence, two bytes a cycle.
    output logic                 frame_valid,
    output logic [         15:0] frame_data,      // frame_data[7:0] is the earlier byte
    output logic                 frame_keep,      // frame_data[15:8] is a byte too
    output logic                 frame_last
);

    localparam int unsigned HEADER_BYTES = 42;  // Ethernet 14, IPv4 20, UDP 8
    localparam int unsigned HEADER_PAIRS = HEADER_BYTES / 2;
    localparam int unsigned PACKET_PAIRS = (PACKET_BYTES + 1) / 2;
    localparam int unsigned PAIR_BITS = $clog2(
        (PACKET_PAIRS > HEADER_PAIRS ? PACKET_PAIRS : HEADER_PAIRS) + 1
    );

    // An Ethernet frame is at least 60 bytes before its check sequence, and carries at most
    // 1,500: the two headers and the packet.
    if (HEADER_BYTES + PACKET_BYTES < 60 || PACKET_BYTES > 1472) begin : g_size_check
        $error("udp_tx: PACKET_BYTES must be from 18 to 1,472");
    end

    // The 42 bytes in front of the packet; byte n of the frame is bits 8n+7..8n.
    function automatic logic [8*HEADER_BYTES-1:0] headers();
        logic [7:0] h[HEADER_BYTES];
        logic [15:0] ip_length;
        logic [15:0] udp_length;
        logic [31:0] sum;
        logic [8*HEADER_BYTES-1:0] all;
        ip_length  = 16'(20 + 8 + PACKET_BYTES);
        udp_length = 16'(8 + PACKET_BYTES);
        // Ethernet: destination, source, type (IPv4).
        for (int unsigned n = 0; n < 6; n++) begin
            h[n]   = MAC_DESTINATION[8*(5-n)+:8];
            h[6+n] = MAC_SOURCE[8*(5-n)+:8];
        end
        h[12] = 8'h08;
        h[13] = 8'h00;
        // IPv4: version 4 and five words of header; service 0; the length; identification 0;
        // don't fragment, offset 0; time to live; protocol 17 (UDP); the checksum; addresses.
        h[14] = 8'h45;
        h[15] = 8'h00;
        h[16] = ip_length[15:8];
        h[17] = ip_length[7:0];
        h[18] = 8'h00;
        h[19] = 8'h00;
        h[20] = 8'h40;
        h[21] = 8'h00;
        h[22] = TIME_TO_LIVE;
        h[23] = 8'd17;
        h[24] = 8'h00;
        h[25] = 8'h00;
        for (int unsigned n = 0; n < 4; n++) begin
            h[26+n] = IP_SOURCE[8*(3-n)+:8];
            h[30+n] = IP_DESTINATION[8*(3-n)+:8];
        end
        // The checksum: the complement of the ones' complement sum of the header's ten
        // 16-bit words.
        sum = 0;
        for (int unsigned n = 14; n < 34; n += 2) begin
            sum = sum + {16'd0, h[n], h[n+1]};
        end
        sum   = {16'd0, sum[15:0]} + {16'd0, sum[31:16]};
        sum   = {16'd0, sum[15:0]} + {16'd0, sum[31:16]};
        h[24] = ~sum[15:8];
        h[25] = ~sum[7:0];
        // UDP: the ports, the length, and no checksum.
        h[34] = PORT_SOURCE[15:8];
        h[35] = PORT_SOURCE[7:0];
        h[36] = PORT_DESTINATION[15:8];
        h[37] = PORT_DESTINATION[7:0];
        h[38] = udp_length[15:8];
        h[39] = udp_length[7:0];
        h[40] = 8'h00;
        h[41] = 8'h00;
        for (int unsigned n = 0; n < HEADER_BYTES; n++) begin
            all[8*n+:8] = h[n];
        end
        return all;
    endfunction

    localparam logic [8*HEADER_BYTES-1:0] HEADERS = headers();

    typedef enum logic [1:0] {
        IDLE,
        HEADER,
        PACKET
    } state_t;
    state_t                 state;
    logic   [PAIR_BITS-1:0] pair;  // the pair of bytes to send next, of the headers or of the packet
    logic   [         15:0] upper;  // the upper half of the packet's word read last

    // Whether the pair to send is the packet's last, and whether it has two bytes.
    logic                   last_pair;
    logic                   whole_pair;
    assign last_pair  = 32'(pair) + 1 == PACKET_PAIRS;
    assign whole_pair = !last_pair || PACKET_BYTES % 2 == 0;

    // A packet's word is read in the cycle before its lower half is sent: with the last pair
    // of the headers, and with each upper half.
    logic [PAIR_BITS-1:0] next_packet_pair;
    assign next_packet_pair = state == HEADER ? 0 : pair + 1'b1;
    assign packet_rd_en = (state == HEADER && 32'(pair) + 1 == HEADER_PAIRS) ||
        (state == PACKET && pair[0] && !last_pair);
    assign packet_rd_word = WORD_BITS'(next_packet_pair >> 1);

    always_ff @(posedge clk) begin
        done <= 0;
        frame_valid <= 0;
        frame_data <= 0;
        frame_keep <= 0;
        frame_last <= 0;
        if (rst) begin
            state <= IDLE;
            pair  <= 0;
            upper <= 0;
        end else begin
            case (state)
                IDLE: begin
                    pair <= 1;
                    if (start) begin
                        frame_valid <= 1;
                        frame_data <= HEADERS[15:0];
                        frame_keep <= 1;
                        state <= HEADER;
                    end
                end
                HEADER: begin
                    frame_valid <= 1;
                    frame_data <= HEADERS[16*32'(pair)+:16];
                    frame_keep <= 1;
                    pair <= pair + 1'b1;
                    if (32'(pair) + 1 == HEADER_PAIRS) begin
                        pair  <= 0;
                        state <= PACKET;
                    end
                end
                PACKET: begin
                    frame_valid <= 1;
                    frame_keep  <= whole_pair;
                    frame_last  <= last_pair;
                    if (!pair[0]) begin
                        frame_data <= whole_pair ? packet_rd_data[15:0] : {8'd0, packet_rd_data[7:0]};
                        upper <= packet_rd_data[31:16];
                    end else begin
                        frame_data <= whole_pair ? upper : {8'd0, upper[7:0]};
                    end
                    pair <= pair + 1'b1;
                    if (last_pair) begin
                        done  <= 1;
                        upper <= 0;
                        state <= IDLE;
                    end
                end
                default: begin  // the unused value of the state register
                    state <= IDLE;
                end
            endcase

            assert (!(start && busy));
        end
    end

    assign busy = state != IDLE;

endmodule
