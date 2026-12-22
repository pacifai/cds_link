// tx_diode.sv: the transmit diode: a complete design that can only send to the network.
//
// Copies:    no C function. It places the transmit modules, which together copy
//            edge/src/sender.c.
// Spec:      PROTOCOL-edge.md 6.1.
// Tested by: level 3, simulated alone against the C link simulator; the isolation check.
// Note:      It has no input from a transceiver. It does not instantiate rx_diode, and it
//            shares no instance with it.
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
