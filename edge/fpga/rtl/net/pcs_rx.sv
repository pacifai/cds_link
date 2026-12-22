// pcs_rx.sv: the receive half of the 1000BASE-X coding.
//
// Copies:    no C function. The network card does this for the C.
// Spec:      IEEE 802.3 clause 36.
// Tested by: the code tables of clause 36 (level 2); a commercial network card (level 6).
// Note:      Receive diode only. This module holds the only clock crossing of the design: the
//            data arrives on the clock recovered from the fiber, and is moved here to the
//            design's own clock.
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
