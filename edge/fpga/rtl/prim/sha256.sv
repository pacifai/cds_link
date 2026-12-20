// sha256.sv: SHA-256.
//
// Copies:    core/primitives/src/sha256.c: compress, sha256_init, sha256_update, sha256_final.
// Spec:      PROTOCOL-edge.md 2.2.
// Tested by: kdf_vectors.h, from the Python; random inputs compared with the C function on the
//            same inputs.
//
// Not yet written: Phase 1 of docs/FPGA-PLAN-edge.md.
