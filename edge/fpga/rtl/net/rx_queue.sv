// rx_queue.sv: holds received packets until the receiver takes them.
//
// Purpose:   Packets arrive when the peer sends them, and the receiver handles one at a time,
//            which takes longer than a packet takes to arrive. This queue holds the packets
//            in between, in the order they arrived. A packet that arrives when the queue is
//            full is dropped whole.
// Use:       The arriving side is udp_rx.sv's: `in_valid` with two bytes of a packet, then
//            `in_commit` to keep the packet or `in_abort` to discard it. `dropped` pulses
//            when a packet to keep found the queue full.
//            The taking side: while `packet_ready` is high the oldest packet can be read
//            through the `packet` port, a word in the cycle after `packet_rd_en`, as often
//            as wanted. Pulse `packet_pop` to release it. `count` is the packets waiting.
//            The packets are in a memory outside the module, a ram.sv of PACKETS places.
// Copies:    no C function. The kernel's socket buffer does this for the C
//            (SOCKET_BUFFER_BYTES in edge/include/constants.h).
// Spec:      none.
// Tested by: tb_rx_queue.cpp: packets in and out in order, kept and discarded, with the queue
//            empty, full and in between, compared with a queue in the testbench; the flood
//            tests (levels 3 and 6).
// Timing:    Arriving and taking never wait for each other. Nothing depends on a packet's
//            bytes.
// Note:      Receive diode only. Each drop also raises the flood alarm (rx_flood.sv), and
//            rx_regs.sv counts them.
// Differs:   - It holds PACKETS packets, where the kernel's buffer holds a number of bytes:
//              every packet of a channel has the same length.
//            - It is much shorter than the kernel's buffer: 64 packets, which is 32 ms of the
//              forward channel at its default rate, where the C asks for 4 MiB. A drop is an
//              ordinary loss in both.
//            - The memory is not cleared: a packet is the bytes that were on the fiber.

module rx_queue #(
    parameter int unsigned PACKET_BYTES = cds_edge_pkg::RX_PACKET_BYTES,
    parameter int unsigned PACKETS = 64,
    localparam int unsigned PACKET_WORDS = (PACKET_BYTES + 3) / 4,
    localparam int unsigned WORD_BITS = $clog2(PACKET_WORDS),
    localparam int unsigned PLACE_BITS = $clog2(PACKETS),
    localparam int unsigned COUNT_BITS = $clog2(PACKETS + 1)
) (
    input  logic                            clk,
    input  logic                            rst,
    // The arriving side.
    input  logic                            in_valid,
    input  logic [                    15:0] in_data,         // in_data[7:0] is the earlier byte
    input  logic                            in_commit,
    input  logic                            in_abort,
    output logic                            dropped,
    // The taking side.
    output logic                            packet_ready,
    input  logic                            packet_rd_en,
    input  logic [           WORD_BITS-1:0] packet_rd_word,
    output logic [                    31:0] packet_rd_data,
    input  logic                            packet_pop,
    output logic [          COUNT_BITS-1:0] count,
    // The packets: PACKETS places of PACKET_WORDS words (rounded up to a power of two), with
    // one write port and one read port.
    output logic                            mem_wr_en,
    output logic [PLACE_BITS+WORD_BITS-1:0] mem_wr_addr,
    output logic [                     3:0] mem_wr_strb,
    output logic [                    31:0] mem_wr_data,
    output logic                            mem_rd_en,
    output logic [PLACE_BITS+WORD_BITS-1:0] mem_rd_addr,
    input  logic [                    31:0] mem_rd_data
);

    localparam int unsigned PACKET_PAIRS = (PACKET_BYTES + 1) / 2;
    localparam int unsigned PAIR_BITS = $clog2(PACKET_PAIRS + 1);

    if (PACKETS < 2) begin : g_size_check
        $error("rx_queue: PACKETS must be at least 2");
    end

    logic [PLACE_BITS-1:0] oldest;  // the place of the oldest packet
    logic [PLACE_BITS-1:0] arriving;  // the place where the next packet arrives
    logic [ PAIR_BITS-1:0] pairs;  // the pairs of the arriving packet so far
    logic                  storing;  // the arriving packet has a place

    // A packet's first pair finds a place if the queue is not full. The place is not the
    // oldest packet's, so reading and arriving never touch the same words.
    logic                  store;
    assign store = pairs == 0 ? count != COUNT_BITS'(PACKETS) : storing;

    assign mem_wr_en = in_valid && store && 32'(pairs) < PACKET_PAIRS;
    assign mem_wr_addr = {arriving, WORD_BITS'(pairs >> 1)};
    assign mem_wr_strb = pairs[0] ? 4'b1100 : 4'b0011;
    assign mem_wr_data = {in_data, in_data};

    assign packet_ready = count != 0;
    assign mem_rd_en = packet_rd_en;
    assign mem_rd_addr = {oldest, packet_rd_word};
    assign packet_rd_data = mem_rd_data;

    function automatic logic [PLACE_BITS-1:0] place_after(input logic [PLACE_BITS-1:0] place);
        return 32'(place) + 1 == PACKETS ? '0 : place + 1'b1;
    endfunction

    logic keep;
    logic pop;
    assign keep = in_commit && pairs != 0 && storing;
    assign pop  = packet_pop && packet_ready;

    always_ff @(posedge clk) begin
        dropped <= 0;
        if (rst) begin
            oldest <= 0;
            arriving <= 0;
            pairs <= 0;
            storing <= 0;
            count <= 0;
        end else begin
            // One packet at a time arrives, and its end comes after its bytes.
            assert (!(in_commit && in_abort));
            assert (!(in_valid && (in_commit || in_abort)));
            assert (count <= COUNT_BITS'(PACKETS));

            if (in_valid) begin
                storing <= store;
                pairs   <= 32'(pairs) >= PACKET_PAIRS ? pairs : pairs + 1'b1;
            end
            if (in_commit || in_abort) begin
                pairs   <= 0;
                storing <= 0;
            end
            if (keep) begin
                arriving <= place_after(arriving);
            end
            // A packet to keep that found the queue full is lost.
            dropped <= in_commit && pairs != 0 && !storing;
            if (pop) begin
                oldest <= place_after(oldest);
            end
            count <= count + COUNT_BITS'(keep) - COUNT_BITS'(pop);
        end
    end

endmodule
