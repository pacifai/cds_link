// gf256_mul.sv: multiplication in GF(2^8), bit by bit, as a module.
//
// Purpose:   A wrapper for testing: it gives the function gf256_pkg::gf_mul_bitwise ports for a
//            testbench to drive. The design calls the function directly (in the Reed-Solomon
//            modules) and does not instantiate this module.
// Copies:    core/primitives/src/gf256.c: gf_mul_bitwise.
// Spec:      PROTOCOL-edge.md 1, 5.2.
// Tested by: gf256_vectors.h, from the Python; all 65,536 input pairs compared with the C
//            function on the same inputs.
// Differs:   Combinational: no clock or reset. The steps are in gf256_pkg::gf_mul_bitwise.

module gf256_mul (
    input  logic [7:0] a,
    input  logic [7:0] b,
    output logic [7:0] product
);

    assign product = gf256_pkg::gf_mul_bitwise(a, b);

endmodule
