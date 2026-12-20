// chacha20_block.sv: one ChaCha20 block, one quarter round per cycle.
//
// Copies:    core/primitives/src/chacha20.c: chacha20_block.
// Spec:      PROTOCOL-edge.md 1 (RFC 8439).
// Tested by: the RFC 8439 vectors; aead_vectors.h, from the Python; random inputs compared with
//            the C function on the same inputs.
//
// Not yet written: Phase 1 of docs/FPGA-PLAN-edge.md.
