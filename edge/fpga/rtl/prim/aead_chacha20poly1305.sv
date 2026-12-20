// aead_chacha20poly1305.sv: ChaCha20-Poly1305 seal and open.
//
// Copies:    core/primitives/src/chacha20poly1305.c: compute_tag, chacha20poly1305_seal,
//            chacha20poly1305_open; core/primitives/src/chacha20.c: chacha20_xor.
// Spec:      PROTOCOL-edge.md 1 (RFC 8439).
// Tested by: the RFC 8439 vectors; aead_vectors.h, from the Python; random inputs compared with
//            the C function on the same inputs.
// Note:      Each diode has its own instance.
//
// Not yet written: Phase 1 of docs/FPGA-PLAN-edge.md.
