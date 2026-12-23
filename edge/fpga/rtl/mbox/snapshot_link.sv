// snapshot_link.sv: sends each era's snapshot to the transmit diode, in 4 KB pieces.
//
// Copies:    the C model of the fixed-rate links (edge/tests/engine_io_links.c). It takes the
//            place of the snapshot box in edge/include/ring.h: snapshot_box_write,
//            snapshot_box_read.
// Spec:      PROTOCOL-edge.md 6.2, 6.3.
// Tested by: the test cases of the link model; compared with the C function on the same inputs;
//            Links.lean (level 4).
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
