// fixed_rate_link.sv: a one-way link that sends one message or one decoy in every slot.
//
// Copies:    the C model of the fixed-rate links (edge/tests/engine_io_links.c, beside
//            edge/tests/link_sim.h). It takes the place of edge/include/ring.h: ring_put,
//            ring_take.
// Spec:      PROTOCOL-edge.md 6.2, 6.3.
// Tested by: the test cases of the link model; compared with the C function on the same inputs;
//            Links.lean (level 4).
// Note:      It copies the model, not ring.h: a ring's writer can see when the ring is full,
//            and this link's sender cannot.
//
// Not yet written: Phase 2 of docs/FPGA-PLAN-edge.md.
