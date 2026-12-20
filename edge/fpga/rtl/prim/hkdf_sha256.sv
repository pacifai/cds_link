// hkdf_sha256.sv: HMAC-SHA-256 and HKDF-SHA-256.
//
// Copies:    core/primitives/src/hmac_sha256.c: hmac_sha256_init, hmac_sha256_update,
//            hmac_sha256_final; core/primitives/src/hkdf_sha256.c: hkdf_sha256.
// Spec:      PROTOCOL-edge.md 2.2.
// Tested by: kdf_vectors.h, from the Python; random inputs compared with the C function on the
//            same inputs.
//
// Not yet written: Phase 1 of docs/FPGA-PLAN-edge.md.
