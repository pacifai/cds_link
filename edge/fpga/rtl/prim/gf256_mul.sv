// gf256_mul.sv: multiplication in GF(2^8), bit by bit, as a module.
//
// Purpose:   A wrapper for testing. The design calls the function gf256_pkg::gf_mul_bitwise
//            directly (in the Reed-Solomon modules) and does not instantiate this module. The
//            module gives that function an input and an output port, because a testbench drives
//            a module's ports and a function inside a package has none.
// Copies:    core/primitives/src/gf256.c: gf_mul_bitwise.
// Spec:      PROTOCOL-edge.md 1, 5.2.
// Tested by: gf256_vectors.h, from the Python; all 65,536 input pairs compared with the C
//            function on the same inputs.
// Differs:   Combinational, so it has no clock or reset: the product follows a and b in the
//            same cycle. The steps are in gf256_pkg::gf_mul_bitwise.
//
// Written: Phase 1 of docs/FPGA-PLAN-edge.md.

module gf256_mul (
    input  logic [7:0] a,
    input  logic [7:0] b,
    output logic [7:0] product
);

    assign product = gf256_pkg::gf_mul_bitwise(a, b);

endmodule
