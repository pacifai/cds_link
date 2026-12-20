// tx_era.sv: takes each era's snapshot and holds its keys and carousel.
//
// Copies:    edge/src/sender.c: begin_era, take_snapshot, leave_out_ct.
// Spec:      PROTOCOL-edge.md 4.1, 6.3.
// Tested by: co-simulation: every packet is byte-identical to the C sender's.
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
