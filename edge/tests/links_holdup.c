/*
 * links_holdup.c -- what an end loses when its engine is held up, for each
 * length of the two queues at the receiving sides of the fixed-rate links
 * (docs/FPGA-PLAN-edge.md, "The fixed-rate links").  This is the threat
 * scenario "Holding up the sending engine" (test_threats.c, s_engine_held)
 * with data going both ways and the losses counted, run on the link model
 * (engine_io_links.c).  Built without ENGINE_IO_LINKS it gives the same
 * figures for cdslink's mailboxes, on one line.
 *
 * The external's engine is held up for a number of eras while both ends
 * send, then let go.  Printed for each run:
 *
 *   fwd       whether the 6 MB the external sent arrived intact (it waits
 *             under K0 while the engine is held, so it should)
 *   late      eras the external sent with no snapshot in time
 *   lost      key objects dropped at the external engine's full queue
 *             (with the mailboxes: dropped by the receive thread, which
 *             completes them again from the carousel)
 *   unopened  backward packets the external could not open, having no key:
 *             while its engine was held, and after it was let go
 *   bwd       backward bytes the external delivered, of those sent
 *
 * Usage: links_holdup [pq|classical]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#define TEST_INPUTS_FIXED 1   /* a measurement: the two builds are compared on the same inputs (test_seed.h) */
#include "link_sim.h"

/* One tick, with the external's engine stepped or held up (as tick_holding in test_threats.c). */
static void tick(sim_t *sim, bool external_engine)
{
    uint8_t p[PACKET_BYTES_MAX_CHANNEL];
    node_t *ext = sim->external, *enc = sim->enclave;
    for (unsigned i = 0; i < FWD_PER_TICK; i++) {
        node_send(ext, p);
        sim->clock_ns += (uint64_t)ext->peer.send_channel->interval_us * 1000;
        if (++sim->fwd_sent % ENGINE_EVERY == 0) {
            node_step(enc);
            if (external_engine) {
                node_step(ext);
            }
        }
        node_receive(enc, p, ext->peer.send_channel->packet_bytes);
    }
    node_send(enc, p);
    node_receive(ext, p, enc->peer.send_channel->packet_bytes);
    sim->ticks++;
}

/* One run: the external's engine held up for `eras` forward eras. */
static void run(link_mode_t mode, double eras, unsigned seed)
{
    rng_t   mr  = rng_stream(0x5eed70 + seed);
    sim_t  *sim = sim_new(mode, 70 + seed);
    node_t *enc = sim->enclave, *ext = sim->external;
    sim_run_until(sim, both_keyed, NULL, 10 * era_ticks(sim), 10, NONE, NONE);
    sim_run(sim, 200, NONE, NONE);
    for (uint64_t g = node_era(ext); node_era(ext) == g;) {     /* from the start of an era */
        sim_run(sim, 1, NONE, NONE);
    }
    size_t   n_fwd = 6000000, n_bwd = 400000, fwd0 = enc->got.len, bwd0 = ext->got.len;
    uint8_t *fwd   = random_message(&mr, n_fwd), *bwd = random_message(&mr, n_bwd);
    receiver_stats_t *rs    = rx_stats(ext);
    uint64_t          nr0   = rs->not_ready, late0 = ext->peer.sender.stats.snapshot_late;
    uint64_t          drop0 = rs->key_objects_dropped;
    node_feed(ext, fwd, n_fwd);
    node_feed(enc, bwd, n_bwd);
    for (unsigned t = 0; t < (unsigned)(eras * era_ticks(sim)); t++) {
        tick(sim, false);
    }
    uint64_t nr1 = rs->not_ready;
    sim_drain(sim, NONE, NONE);
    bool   intact = enc->got.len == fwd0 + n_fwd && memcmp(enc->got.b + fwd0, fwd, n_fwd) == 0;
    size_t got    = ext->got.len - bwd0;
#ifdef ENGINE_IO_LINKS
    uint64_t lost = ext->peer.rx_io.objects_lost;
#else
    uint64_t lost = rs->key_objects_dropped - drop0;
#endif
    (void)drop0;
    printf("  %4.1f  %-6s  %4llu  %4llu  %6llu + %-5llu  %7zu / %zu\n", eras, intact ? "intact" : "LOST",
           (unsigned long long)(ext->peer.sender.stats.snapshot_late - late0), (unsigned long long)lost,
           (unsigned long long)(nr1 - nr0), (unsigned long long)(rs->not_ready - nr1), got, n_bwd);
    free(fwd);
    free(bwd);
    sim_free(sim);
}

int main(int argc, char **argv)
{
    static const double eras[] = {1.8, 2.5, 4.0, 8.0};
    link_mode_t mode = argc > 1 && strcmp(argv[1], "classical") == 0 ? MODE_CLASSICAL : MODE_PQ;
    sim_stdout = fopen("/dev/null", "w");
    sim_stderr = sim_stdout;
    if (sim_stdout == NULL) {
        perror("/dev/null");
        return 2;
    }
    const char *head = "  eras  fwd     late  lost  unopened held + after  bwd delivered\n";
#ifdef ENGINE_IO_LINKS
    static const unsigned lengths[] = {1, 2, 3, 4, 8, 16};
    for (unsigned k = 0; k < 2; k++) {
        for (unsigned i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
            char text[8];
            unsigned objects = k == 0 ? lengths[i] : LINK_OBJECT_QUEUE, keys = k == 0 ? LINK_KEY_QUEUE : lengths[i];
            if (keys > KEY_RING_SLOTS) {
                continue;
            }
            snprintf(text, sizeof text, "%u", objects);
            setenv("LINKS_OBJECT_QUEUE", text, 1);
            snprintf(text, sizeof text, "%u", keys);
            setenv("LINKS_KEY_QUEUE", text, 1);
            printf("\nthe link model: the engine's queue holds %u key objects, the receive diode's %u era keys\n%s",
                   objects, keys, head);
            for (unsigned v = 0; v < sizeof eras / sizeof eras[0]; v++) {
                run(mode, eras[v], v);
            }
        }
    }
#else
    printf("\nthe mailboxes: %d key objects, %d era keys\n%s", (int)OBJECT_RING_SLOTS, (int)KEY_RING_SLOTS, head);
    for (unsigned v = 0; v < sizeof eras / sizeof eras[0]; v++) {
        run(mode, eras[v], v);
    }
#endif
    return 0;
}
