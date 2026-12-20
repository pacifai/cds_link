// poly1305.sv: the Poly1305 authenticator, one 32-bit multiply per cycle.
//
// Copies:    core/primitives/src/poly1305.c: poly1305_init, absorb, poly1305_update,
//            poly1305_final.
// Spec:      PROTOCOL-edge.md 1 (RFC 8439).
// Tested by: the RFC 8439 vectors; aead_vectors.h, from the Python; random inputs compared with
//            the C function on the same inputs.
//
// Not yet written: Phase 1 of docs/FPGA-PLAN-edge.md.
