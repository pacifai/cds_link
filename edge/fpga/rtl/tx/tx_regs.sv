// tx_regs.sv: the engine's registers in the transmit diode.
//
// Copies:    the transmit group of edge/include/engine_io.h (added in Phase 0); in the C today,
//            sender_config_t, snapshot_box_write, sender.tx_counter, tx_era and counter_limit.
// Spec:      PROTOCOL-edge.md 6.2; SPEC/REGISTERS-edge.md.
// Tested by: co-simulation, with the engine run on the host; the two-copy proofs of the
//            register map (level 4).
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
