// mac_tx.sv: the transmit half of an Ethernet MAC.
//
// Copies:    no C function. The kernel and the network card do this for the C.
// Spec:      IEEE 802.3.
// Tested by: frames with known check sequences (level 2); a commercial network card (level 6).
// Note:      Transmit diode only.
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
