// wire_open.sv: opens one packet.
//
// Copies:    edge/src/wire.c: wire_open; core/primitives/src/kdf.c: nonce_from_counter.
// Spec:      PROTOCOL-edge.md 1.
// Tested by: the RFC 8439 vectors; aead_vectors.h, from the Python; compared with the C
//            function on the same inputs.
// Note:      Receive diode only.
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
