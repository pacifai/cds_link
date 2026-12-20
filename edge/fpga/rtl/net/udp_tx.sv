// udp_tx.sv: puts a sealed packet in a UDP datagram with fixed IPv4 and UDP headers.
//
// Copies:    the send() call in edge/src/sender_thread.c. The kernel writes these headers for the
//            C.
// Spec:      none.
// Tested by: frames with known contents (level 2); interop (level 6).
// Note:      Transmit diode only.
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
