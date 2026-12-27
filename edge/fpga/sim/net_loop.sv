// net_loop.sv: the two Ethernet halves, each as a diode will hold it, for tb_net_loop.cpp.
//
// Purpose:   The sending half is udp_tx.sv, mac_tx.sv and pcs_tx.sv with the memory of the
//            packet to send; the receiving half is pcs_rx.sv, mac_rx.sv, udp_rx.sv and
//            rx_queue.sv with the queue's memory. The two halves share no signal here: the
//            testbench carries the sending half's code groups to the receiving half as a
//            fiber would, starting at any bit, and gives each half its own clock.
// Note:      For simulation only; no diode holds it. The receiving half's address and port
//            are those the sending half sends to.

module net_loop #(
    parameter int unsigned PACKET_BYTES = cds_edge_pkg::TX_PACKET_BYTES,
    parameter int unsigned PACKETS = 8,
    localparam int unsigned PACKET_WORDS = (PACKET_BYTES + 3) / 4,
    localparam int unsigned WORD_BITS = $clog2(PACKET_WORDS),
    localparam int unsigned PLACE_BITS = $clog2(PACKETS),
    localparam int unsigned COUNT_BITS = $clog2(PACKETS + 1)
) (
    // The sending half.
    input  logic                  tx_clk,
    input  logic                  tx_rst,
    input  logic                  load_en,         // writes a word of the packet to send
    input  logic [ WORD_BITS-1:0] load_word,
    input  logic [          31:0] load_data,
    input  logic                  send,
    output logic                  send_busy,
    output logic [          19:0] fibre_out,
    // The receiving half.
    input  logic                  rx_clk,
    input  logic                  rx_rst,
    input  logic                  rec_clk,
    input  logic [          19:0] fibre_in,
    output logic                  in_sync,
    output logic                  frame_end,
    output logic                  frame_ok,
    output logic                  packet_commit,
    output logic                  packet_abort,
    output logic                  wrong_size,
    output logic                  dropped,
    output logic                  packet_ready,
    input  logic                  packet_rd_en,
    input  logic [ WORD_BITS-1:0] packet_rd_word,
    output logic [          31:0] packet_rd_data,
    input  logic                  packet_pop,
    output logic [COUNT_BITS-1:0] count
);

    // ------------------------------------------------------------------------------------
    // The sending half.

    logic                 tx_packet_rd_en;
    logic [WORD_BITS-1:0] tx_packet_rd_word;
    logic [         31:0] tx_packet_rd_data;
    ram #(
        .WORDS(PACKET_WORDS)
    ) u_tx_packet (
        .clk(tx_clk),
        .rst(tx_rst),
        .wr_en(load_en),
        .wr_addr(load_word),
        .wr_strb(4'b1111),
        .wr_data(load_data),
        .rd_en(tx_packet_rd_en),
        .rd_addr(tx_packet_rd_word),
        .rd_data(tx_packet_rd_data)
    );

    logic        udp_busy;
    logic        udp_done;
    logic        tx_frame_valid;
    logic [15:0] tx_frame_data;
    logic        tx_frame_keep;
    logic        tx_frame_last;
    udp_tx #(
        .PACKET_BYTES(PACKET_BYTES)
    ) u_udp_tx (
        .clk(tx_clk),
        .rst(tx_rst),
        .start(send),
        .busy(udp_busy),
        .done(udp_done),
        .packet_rd_en(tx_packet_rd_en),
        .packet_rd_word(tx_packet_rd_word),
        .packet_rd_data(tx_packet_rd_data),
        .frame_valid(tx_frame_valid),
        .frame_data(tx_frame_data),
        .frame_keep(tx_frame_keep),
        .frame_last(tx_frame_last)
    );

    logic        mac_busy;
    logic [ 1:0] tx_en;
    logic [15:0] tx_data;
    mac_tx u_mac_tx (
        .clk(tx_clk),
        .rst(tx_rst),
        .frame_valid(tx_frame_valid),
        .frame_data(tx_frame_data),
        .frame_keep(tx_frame_keep),
        .frame_last(tx_frame_last),
        .busy(mac_busy),
        .tx_en(tx_en),
        .tx_data(tx_data)
    );

    pcs_tx u_pcs_tx (
        .clk(tx_clk),
        .rst(tx_rst),
        .tx_en(tx_en),
        .tx_data(tx_data),
        .code(fibre_out)
    );

    assign send_busy = udp_busy || mac_busy;

    logic unused_tx;
    assign unused_tx = &{1'b0, udp_done};

    // ------------------------------------------------------------------------------------
    // The receiving half.

    logic        rx_valid;
    logic [ 2:0] rx_kind;
    logic [15:0] rx_data;
    pcs_rx u_pcs_rx (
        .clk(rx_clk),
        .rst(rx_rst),
        .rec_clk(rec_clk),
        .rec_code(fibre_in),
        .rx_valid(rx_valid),
        .rx_kind(rx_kind),
        .rx_data(rx_data),
        .in_sync(in_sync)
    );

    logic        rx_frame_valid;
    logic [15:0] rx_frame_data;
    logic        rx_frame_keep;
    mac_rx u_mac_rx (
        .clk(rx_clk),
        .rst(rx_rst),
        .rx_valid(rx_valid),
        .rx_kind(rx_kind),
        .rx_data(rx_data),
        .frame_valid(rx_frame_valid),
        .frame_data(rx_frame_data),
        .frame_keep(rx_frame_keep),
        .frame_end(frame_end),
        .frame_ok(frame_ok)
    );

    logic        in_valid;
    logic [15:0] in_data;
    udp_rx #(
        .PACKET_BYTES(PACKET_BYTES),
        .MAC_LOCAL(48'h02_00_00_00_00_02),
        .IP_LOCAL(32'hC0_00_02_02),
        .PORT_LOCAL(16'd5000)
    ) u_udp_rx (
        .clk(rx_clk),
        .rst(rx_rst),
        .frame_valid(rx_frame_valid),
        .frame_data(rx_frame_data),
        .frame_keep(rx_frame_keep),
        .frame_end(frame_end),
        .frame_ok(frame_ok),
        .packet_valid(in_valid),
        .packet_data(in_data),
        .packet_commit(packet_commit),
        .packet_abort(packet_abort),
        .wrong_size(wrong_size)
    );

    logic                            mem_wr_en;
    logic [PLACE_BITS+WORD_BITS-1:0] mem_wr_addr;
    logic [                     3:0] mem_wr_strb;
    logic [                    31:0] mem_wr_data;
    logic                            mem_rd_en;
    logic [PLACE_BITS+WORD_BITS-1:0] mem_rd_addr;
    logic [                    31:0] mem_rd_data;
    rx_queue #(
        .PACKET_BYTES(PACKET_BYTES),
        .PACKETS(PACKETS)
    ) u_rx_queue (
        .clk(rx_clk),
        .rst(rx_rst),
        .in_valid(in_valid),
        .in_data(in_data),
        .in_commit(packet_commit),
        .in_abort(packet_abort),
        .dropped(dropped),
        .packet_ready(packet_ready),
        .packet_rd_en(packet_rd_en),
        .packet_rd_word(packet_rd_word),
        .packet_rd_data(packet_rd_data),
        .packet_pop(packet_pop),
        .count(count),
        .mem_wr_en(mem_wr_en),
        .mem_wr_addr(mem_wr_addr),
        .mem_wr_strb(mem_wr_strb),
        .mem_wr_data(mem_wr_data),
        .mem_rd_en(mem_rd_en),
        .mem_rd_addr(mem_rd_addr),
        .mem_rd_data(mem_rd_data)
    );

    ram #(
        .WORDS(1 << (PLACE_BITS + WORD_BITS))
    ) u_rx_packets (
        .clk(rx_clk),
        .rst(rx_rst),
        .wr_en(mem_wr_en),
        .wr_addr(mem_wr_addr),
        .wr_strb(mem_wr_strb),
        .wr_data(mem_wr_data),
        .rd_en(mem_rd_en),
        .rd_addr(mem_rd_addr),
        .rd_data(mem_rd_data)
    );

endmodule
