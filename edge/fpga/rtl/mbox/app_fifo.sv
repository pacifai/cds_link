// app_fifo.sv: the byte FIFO between the application and a diode.
//
// Purpose:   The link carries a stream of bytes. On the transmit diode the application's bytes
//            wait here until the diode takes them into symbols; on the receive diode the
//            delivered bytes wait here until the application takes them. One side writes and
//            the other takes, a byte at a time, and neither ever waits for the other inside
//            this module.
// Use:       Writing: hold `write_valid` and `write_byte`. The byte is stored in each cycle
//            that `write_ready` is also high; `write_ready` is low while the FIFO is full.
//            Taking: `take_byte` is the oldest byte whenever `take_valid` is high, and it is
//            removed in each cycle that `take_ready` is also high. A byte can be taken from
//            the second cycle after it was written. `count` is the bytes written and not yet
//            taken. To take the C's stream_take(max), sample `count` and take that many bytes,
//            or `max` if fewer. The bytes are in a memory outside the module, a ram.sv of
//            BYTES / 4 words.
// Copies:    edge/src/stream.c: stream_init, stream_write, stream_take, stream_count.
// Spec:      PROTOCOL-edge.md 6.2.
// Tested by: tb_app_fifo.cpp: the cases of test_stream.c, and random writing and taking, each
//            compared with the C functions on the same inputs.
// Timing:    One byte a cycle on each side. A write and a take can happen in the same cycle.
//            `write_ready` and `take_valid` depend on the counts alone, never on the bytes.
// Note:      Each diode has its own instance.
// Differs:   - A byte at a time. stream_write and stream_take move many bytes in one call;
//              here each stored byte is a stream_write of one byte, and each taken byte a
//              stream_take of one. So the C's copies in two pieces, at the end of the array,
//              have no counterpart.
//            - stream_init is the reset. It clears the two counters and not the memory: no
//              byte is taken that was not written since.
//            - `write_ready` is worked out from the counts of the cycle before, so the FIFO
//              looks full for one more cycle after a take makes room. In the C the writer may
//              likewise read an old read_count.
//            - `take_valid` comes one cycle after the memory holds the byte, since the
//              memory's read takes a cycle. In the C the taker may likewise read an old
//              write_count.
//            - BYTES, the C's STREAM_BYTES, is a parameter: the two diodes' FIFOs need not be
//              the same length.

module app_fifo #(
    parameter int unsigned BYTES = cds_edge_pkg::STREAM_BYTES,  // a power of two, at least 4
    localparam int unsigned WORD_BITS = $clog2(BYTES / 4)
) (
    input  logic                 clk,
    input  logic                 rst,
    // The writing side: stream_write, a byte at a time.
    input  logic                 write_valid,
    input  logic [          7:0] write_byte,
    output logic                 write_ready,    // low while the FIFO is full
    // The taking side: stream_take, a byte at a time.
    output logic                 take_valid,     // take_byte is the oldest byte
    output logic [          7:0] take_byte,
    input  logic                 take_ready,
    output logic [         31:0] count,          // stream_count: bytes waiting, 0 to BYTES
    // The bytes (the C's stream->bytes): one write port and one read port.
    output logic                 bytes_wr_en,
    output logic [WORD_BITS-1:0] bytes_wr_word,
    output logic [          3:0] bytes_wr_strb,
    output logic [         31:0] bytes_wr_data,
    output logic                 bytes_rd_en,
    output logic [WORD_BITS-1:0] bytes_rd_word,
    input  logic [         31:0] bytes_rd_data
);

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath
    localparam int unsigned POSITION_BITS = $clog2(BYTES);

    // C: _Static_assert: "STREAM_BYTES must be a power of two"
    if (BYTES < WORD_BYTES || (BYTES & (BYTES - 1)) != 0) begin : g_size_check
        $error("app_fifo: BYTES must be a power of two, at least 4");
    end

    // The bytes ever written and ever taken. They count up and wrap, as in the C.
    logic [31:0] write_count;
    logic [31:0] read_count;

    // C: write_count % STREAM_BYTES and read_count % STREAM_BYTES. BYTES is a power of two.
    // The read position is taken from the count after this cycle's take, below.
    logic [POSITION_BITS-1:0] write_position;
    assign write_position = write_count[POSITION_BITS-1:0];

    // C: return write_count - read_count;
    assign count = write_count - read_count;

    // stream_write of one byte.
    // C: uint32_t free_bytes = STREAM_BYTES - (write_count - read_count);
    // C: if (length > free_bytes) length = free_bytes;
    logic write;
    assign write_ready = count != BYTES;
    assign write = write_valid && write_ready;

    // C: memcpy(stream->bytes + position, data, first);
    assign bytes_wr_en = write;
    assign bytes_wr_word = write_position[POSITION_BITS-1:2];
    assign bytes_wr_strb = 4'b0001 << write_position[1:0];
    assign bytes_wr_data = {WORD_BYTES{write_byte}};

    // stream_take of one byte.
    logic take;
    logic [31:0] read_count_next;
    assign take = take_valid && take_ready;
    assign read_count_next = read_count + 32'(take);

    // The memory is read every cycle, at the word of the next byte to take, so the oldest byte
    // is in bytes_rd_data in the cycle after.
    // C: memcpy(out, stream->bytes + position, first);
    assign bytes_rd_en = !rst;
    assign bytes_rd_word = read_count_next[POSITION_BITS-1:2];
    assign take_byte = bytes_rd_data[8*read_count[1:0]+:8];

    always_ff @(posedge clk) begin
        if (rst) begin
            // C: stream_init: atomic_init(&stream->write_count, 0); and read_count.
            write_count <= 0;
            read_count  <= 0;
            take_valid  <= 0;
        end else begin
            // The C's bound: bytes waiting never exceed the array.
            assert (count <= BYTES);

            // C: atomic_store(&stream->write_count, write_count + (uint32_t)length);
            write_count <= write_count + 32'(write);
            // C: atomic_store(&stream->read_count, read_count + (uint32_t)max);
            read_count  <= read_count_next;
            // The read above returns a byte if one was in the memory before this cycle.
            // C: uint32_t available = write_count - read_count;
            take_valid  <= write_count != read_count_next;
        end
    end

endmodule
