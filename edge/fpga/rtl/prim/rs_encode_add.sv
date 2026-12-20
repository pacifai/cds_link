// rs_encode_add.sv: adds one source symbol into the Reed-Solomon repairs.
//
// Copies:    core/primitives/src/rs.c: rs_init, rs_encode_add; core/primitives/src/gf256.c:
//            gf_mul_add_row.
// Spec:      PROTOCOL-edge.md 1, 5.2.
// Tested by: rs_vectors.h, from the Python; random inputs compared with the C function on the
//            same inputs.
//
// Not yet written: Phase 1 of docs/FPGA-PLAN-edge.md.
