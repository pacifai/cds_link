// gf256_mul.sv: multiplication in GF(2^8), bit by bit.
//
// Copies:    core/primitives/src/gf256.c: gf_mul_bitwise.
// Spec:      PROTOCOL-edge.md 1, 5.2.
// Tested by: gf256_vectors.h, from the Python; all 65,536 input pairs compared with the C
//            function on the same inputs.
//
// Not yet written: Phase 1 of docs/FPGA-PLAN-edge.md.
