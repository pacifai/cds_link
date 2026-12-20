// tick_timer.sv: releases one packet on every tick.
//
// Copies:    edge/src/sender.c: next_interval_ns; edge/src/sender_thread.c: wait_for_tick,
//            skip_tick.
// Spec:      PROTOCOL-edge.md 6.3.
// Tested by: the rate and timing tests of test_link.
// Note:      The same carry rule as the C, counted in clock cycles instead of nanoseconds.
//
// Not yet written: Phase 3 of docs/FPGA-PLAN-edge.md.
