// receiver.sv: handles each received packet.
//
// Copies:    edge/src/receiver.c: receive_turn, process_packet, drain, deliver_block,
//            key_frame, adopt_run, raise_high.
// Spec:      PROTOCOL-edge.md 4.2, 5.3.
// Tested by: co-simulation: the offline threat scenarios; the receiver's counters equal the C's
//            after every packet.
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
