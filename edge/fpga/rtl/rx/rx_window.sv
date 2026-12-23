// rx_window.sv: the reorder window.
//
// Copies:    edge/src/block.c: rx_window_reset, rx_window_insert, rx_window_mark_k0,
//            rx_window_next, deliver.
// Spec:      PROTOCOL-edge.md 4.2 step 5.
// Tested by: the test_block cases; compared with the C function on the same inputs; the
//            theorems of Window.lean and Replay/Receiver.lean, proved on the RTL (level 4).
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
