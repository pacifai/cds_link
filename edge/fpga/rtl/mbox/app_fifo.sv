// app_fifo.sv: the byte FIFO between the application and a diode.
//
// Copies:    edge/src/stream.c: stream_init, stream_write, stream_take, stream_count.
// Spec:      PROTOCOL-edge.md 6.2.
// Tested by: the test_stream cases; compared with the C function on the same inputs.
// Note:      Each diode has its own instance.
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
