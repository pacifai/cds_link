// rx_trial.sv: tries a packet from an unknown run, within the trial budget.
//
// Copies:    edge/src/receiver.c: trial_draw; core/src/session.c: run_keys_derive;
//            core/primitives/src/kdf.c: kdf_root, kdf_packet_key.
// Spec:      PROTOCOL-edge.md 2.2, 5.3.
// Tested by: kdf_vectors.h, from the Python; the test of the cost of an unknown run.
// Note:      Uses prim/sha256, prim/hkdf_sha256, and its own instance of prim/chacha20_block
//            for the random draws.
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
