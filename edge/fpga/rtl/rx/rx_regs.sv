// rx_regs.sv: the engine's registers in the receive diode.
//
// Copies:    the receive group of edge/include/engine_io.h (added in Phase 0); in the C today,
//            receiver_config_t, ring_put(keys_ring), ring_take(objects), receiver.high and
//            adoptions.
// Spec:      PROTOCOL-edge.md 6.2; SPEC/REGISTERS-edge.md.
// Tested by: co-simulation, with the engine run on the host; the two-copy proofs of the
//            register map (level 4).
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
