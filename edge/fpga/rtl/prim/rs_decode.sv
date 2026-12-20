// rs_decode.sv: rebuilds a block's source symbols, by Gauss-Jordan elimination in the C's steps.
//
// Copies:    core/primitives/src/rs.c: rs_init, rs_decode, invert, copy_source;
//            core/primitives/src/gf256.c: gf_mul_add_row, gf_inv.
// Spec:      PROTOCOL-edge.md 1, 5.2.
// Tested by: rs_vectors.h, from the Python; random inputs compared with the C function on the
//            same inputs.
//
// Not yet written: Phase 1 of docs/FPGA-PLAN-edge.md.
