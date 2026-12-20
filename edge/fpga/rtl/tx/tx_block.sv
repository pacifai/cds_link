// tx_block.sv: the block being sent, with its repairs.
//
// Copies:    edge/src/block.c: tx_block_begin, tx_block_set_source, tx_block_add_source.
// Spec:      PROTOCOL-edge.md 3.1, 5.5.
// Tested by: the test_block cases; compared with the C function on the same inputs.
// Note:      tx_block_build is not copied: only the tests call it.
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
