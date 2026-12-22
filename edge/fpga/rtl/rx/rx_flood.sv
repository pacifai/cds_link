// rx_flood.sv: the flood alarm.
//
// Copies:    no C function. The C has no flood alarm.
// Spec:      none.
// Tested by: the flood tests (levels 3 and 6); its assertions (level 4).
// Note:      Receive diode only. The alarm is a pin, and no register shows it. It rises in two
//            cases. The first is when the frames that arrive in the time of one era number
//            more than twice what the peer sends in that time, whatever the frames contain.
//            The second is when rx_queue drops a packet. The alarm falls when the time of one
//            era has passed with neither.
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
