// udp_rx.sv: checks the fixed IPv4 and UDP headers and passes the packet on.
//
// Copies:    the recv() call in edge/src/receiver_thread.c. The kernel checks these headers for
//            the C.
// Spec:      none.
// Tested by: frames with known contents (level 2); interop (level 6).
// Note:      Receive diode only.
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
