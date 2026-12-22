// rx_diode.sv: the receive diode: a complete design that can only receive from the network.
//
// Copies:    no C function. It places the receive modules, which together copy
//            edge/src/receiver.c.
// Spec:      PROTOCOL-edge.md 6.1.
// Tested by: level 3, simulated alone against the C link simulator; the isolation check.
// Note:      It has no output to a transceiver. It does not instantiate tx_diode, and it
//            shares no instance with it.
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
