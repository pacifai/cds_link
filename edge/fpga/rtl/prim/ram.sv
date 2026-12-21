// ram.sv: the one plain memory that every data memory is an instance of.
//
// Copies:    no C function. It holds what the C keeps in arrays, laid out as the C lays them
//            out.
// Spec:      none.
// Tested by: tb_ram.cpp: every write strobe, the read timing, a read and a write of one
//            address in one cycle, and random traffic compared with an array.
// Note:      Proofs replace this module with unconstrained outputs.
// Timing:    One write port and one read port, both on clk. rd_data holds the word at rd_addr
//            from the cycle after rd_en, and keeps it until the next rd_en. A read and a write
//            of the same address in the same cycle return the old word. Reset clears rd_data,
//            not the words.
//
// Written: Phase 1 of docs/FPGA-PLAN-edge.md.

module ram #(
    parameter int unsigned WORDS     = 2,
    parameter int unsigned ADDR_BITS = $clog2(WORDS)
) (
    input  logic                 clk,
    input  logic                 rst,
    input  logic                 wr_en,
    input  logic [ADDR_BITS-1:0] wr_addr,
    input  logic [          3:0] wr_strb,  // one bit per byte of wr_data
    input  logic [         31:0] wr_data,
    input  logic                 rd_en,
    input  logic [ADDR_BITS-1:0] rd_addr,
    output logic [         31:0] rd_data
);

    localparam int unsigned WORD_BYTES = 4;  // the 32-bit datapath

    logic [31:0] words[WORDS];

    // Byte n of wr_data replaces byte n of the word where wr_strb[n] is set.
    always_ff @(posedge clk) begin
        if (wr_en) begin
            assert (32'(wr_addr) < WORDS);
            for (int unsigned n = 0; n < WORD_BYTES; n++) begin
                if (wr_strb[n]) begin
                    words[wr_addr][8*n+:8] <= wr_data[8*n+:8];
                end
            end
        end
    end

    // The read takes the word as it was before this cycle's write.
    always_ff @(posedge clk) begin
        if (rst) begin
            rd_data <= 0;
        end else if (rd_en) begin
            assert (32'(rd_addr) < WORDS);
            rd_data <= words[rd_addr];
        end
    end

endmodule
