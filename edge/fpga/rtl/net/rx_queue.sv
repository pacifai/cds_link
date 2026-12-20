// rx_queue.sv: holds received packets until the receiver takes them.
//
// Copies:    no C function. The kernel's socket buffer does this for the C
//            (SOCKET_BUFFER_BYTES in edge/include/constants.h).
// Spec:      none.
// Tested by: packets in and out in order, and the count of drops (level 2); the flood tests
//            (levels 3 and 6).
// Note:      Receive diode only. A packet that does not fit is dropped whole and counted, as
//            the kernel drops one when its buffer is full. Each drop also raises the flood
//            alarm (rx_flood).
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
