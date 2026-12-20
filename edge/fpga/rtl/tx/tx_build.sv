// tx_build.sv: fills the source rows of a new block: key rows from the carousel, data rows from the stream.
//
// Copies:    edge/src/sender.c: build_block.
// Spec:      PROTOCOL-edge.md 4.1, 6.3.
// Tested by: co-simulation: every packet is byte-identical to the C sender's.
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
