// rx_flood.sv: the flood alarm.
//
// Copies:    no C function. The C has no flood alarm.
// Spec:      none.
// Tested by: the flood tests (levels 3 and 6); its assertions (level 4).
// Note:      Receive diode only. The alarm is a pin, and no register shows it. It rises when
//            more than twice the peer's frames arrive in one era's time, whatever they are,
//            and when rx_queue drops a packet. It falls after one era's time with neither.
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
