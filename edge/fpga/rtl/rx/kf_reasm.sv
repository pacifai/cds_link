// kf_reasm.sv: puts key objects together from key frames.
//
// Copies:    edge/src/keyframe.c: kf_parse, kf_reasm_clear, kf_reasm_feed, kf_reasm_drop,
//            kf_reasm_forget_done, kf_reasm_prune.
// Spec:      PROTOCOL-edge.md 3.2, 4.2.
// Tested by: the test_keyframe cases; compared with the C function on the same inputs.
// Note:      kf_pack_header and kf_fragment stay in the firmware.
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
