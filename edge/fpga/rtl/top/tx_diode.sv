// tx_diode.sv: the transmit diode: a complete design that can only send to the network.
//
// Copies:    no C function. It places the transmit modules, which together copy
//            edge/src/sender.c.
// Spec:      PROTOCOL-edge.md 6.1.
// Tested by: level 3, simulated alone against the C link simulator; the isolation check.
// Note:      No input from a transceiver. Does not instantiate rx_diode or share an instance
//            with it.
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
