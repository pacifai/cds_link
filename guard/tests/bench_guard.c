/*
 * bench_guard.c -- how fast the guard is, and what that implies for hardware.
 *
 *     make bench                 both builds below, in turn
 *     tests/bench_guard [--quick]
 *     tests/bench_guard_logic [--quick]
 *
 * Built twice from this file:
 *
 *   bench_guard          the model as softguard runs it, with the reference AES-256-GCM:
 *       1. the cipher: microseconds to seal and open one cell, here and (if OpenSSL's headers
 *          were found at build time) with OpenSSL's hardware-AES code, and how many such engines one
 *          guard needs to keep up with a PCIe 5.0 or 6.0 x16 link;
 *       2. the control plane: one era's key exchange with ML-KEM-1024, against the edge link's
 *          ML-KEM-768, and its share of a one-second era;
 *       3. the whole model: a guard pair's cells per second, and bring-up from power-on;
 *       4. memory: the datapath's and the control plane's state.
 *
 *   bench_guard_logic    the same model with the cipher replaced by a copy (cell.c,
 *                        GUARD_BENCH_NULL_CIPHER), so that the datapath's own logic is timed:
 *       5. nanoseconds of datapath logic per cell (scheduling, packing, unpacking, flow
 *          control, the governor), against the cell time it must fit in;
 *       6. the throughput ratio R measured on the model, against tools/rcalc.py, and the same as
 *          Gbit/s of payload at PCIe 5.0 and 6.0 x16: plain hop, tunnel, and end to end;
 *       7. latency through a guard pair in cell times, by offered load, and what that is at
 *          PCIe 5.0 and 6.0.
 *
 * Software numbers are not hardware numbers.  What carries over: the measured R and the latency
 * in cell times are properties of the protocol, which the hardware shares cell for cell; the cipher
 * figures size the engines; the logic figure says how much per-cell work there is, not how long
 * hardware will take to do it.  The added latency of the SerDes, the guards' cipher pipelines and
 * the two plain hops is not here.
 */

#define _POSIX_C_SOURCE 200809L

#define TEST_INPUTS_FIXED 1   /* a benchmark measures the same work each run (test_seed.h) */
#include "bare_pair.h"

#include <time.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#endif

/* The link figures tools/rcalc.py prints (and formal/CdsLink/Guard/Params.lean checks). */
static const struct {
    const char *name;
    double      cells_per_second;     /* per direction */
    double      cell_ns;
    double      usable_gbps;          /* per direction, after line coding (and, in flit mode, the flit's own overhead) */
    bool        flit;                 /* framing is per flit, not per TLP */
} LINKS[] = {
    { "PCIe 5.0 x16", 15309861.0, 65.32, 504.1, false },
    { "PCIe 6.0 x16", 28724441.0, 34.81, 944.0, true  },
};

static bool quick;

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}

static void heading(const char *title)
{
    printf("\n== %s\n", title);
}

/* ------------------------------------------------------------------------ */
/* The reference build                                                      */
/* ------------------------------------------------------------------------ */

#ifndef GUARD_BENCH_NULL_CIPHER

/* One row of the cipher table. */
static void cipher_row(const char *name, double seal_us, double open_us)
{
    double per_cell = (seal_us + open_us) / 2 * 1e-6;
    printf("  %-34s %9.2f %9.2f %10.2f", name, seal_us, open_us, CELL_SEALED_BYTES * 8 / per_cell / 1e9);
    for (size_t i = 0; i < sizeof LINKS / sizeof LINKS[0]; i++) {
        /* A guard seals one direction and opens the other: two cells per cell time. */
        printf(" %14.0f", 2 * LINKS[i].cells_per_second * per_cell);
    }
    printf("\n");
}

static void bench_cipher(void)
{
    static uint8_t     wire[CELL_WIRE_BYTES];
    static cell_plain_t plain, back;
    key_slot_t         slot;
    uint8_t            key[32], salt[4];
    unsigned           n = quick ? 60 : 300;

    heading("1. The cipher: AES-256-GCM over one cell (4,096 bytes sealed, 12 bytes of associated data)");
    printf("  %-34s %9s %9s %10s %14s %14s\n", "", "seal", "open", "one core", "engines for", "engines for");
    printf("  %-34s %10s %10s %10s %14s %14s\n", "implementation", "µs", "µs", "Gbit/s", "PCIe 5.0 x16", "PCIe 6.0 x16");  /* µ: 2 bytes */

    fill_pattern(key, 32, 1);
    fill_pattern(salt, 4, 2);
    make_slot(&slot, key, salt, 0, true);
    memset(&plain, 0, sizeof plain);
    plain.type       = CELL_DATA;
    plain.used_words = CELL_BODY_WORDS;
    fill_pattern(plain.body, sizeof plain.body, 3);

    double t0 = now();
    for (unsigned i = 0; i < n; i++) {
        cell_seal(&slot, i, &plain, wire);
    }
    double seal_us = (now() - t0) / n * 1e6;
    cell_seal(&slot, 7, &plain, wire);
    t0 = now();
    for (unsigned i = 0; i < n; i++) {
        if (cell_open(&slot, 7, wire, &back) != CELL_OK) {
            printf("  (open failed)\n");
        }
    }
    double open_us = (now() - t0) / n * 1e6;
    cipher_row("the model (reference, table S-box)", seal_us, open_us);

#ifdef HAVE_OPENSSL
    {
        static uint8_t ct[CELL_SEALED_BYTES], pt[CELL_SEALED_BYTES];
        uint8_t        iv[12] = { 0 }, tag[16], aad[12] = { 0x40 };
        int            len;
        unsigned       m = quick ? 20000 : 100000;
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        fill_pattern(pt, sizeof pt, 4);
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, NULL);
        t0 = now();
        for (unsigned i = 0; i < m; i++) {
            iv[11] = (uint8_t)i;
            iv[10] = (uint8_t)(i >> 8);
            EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv);
            EVP_EncryptUpdate(ctx, NULL, &len, aad, sizeof aad);
            EVP_EncryptUpdate(ctx, ct, &len, pt, CELL_SEALED_BYTES - 16);
            EVP_EncryptFinal_ex(ctx, ct + len, &len);
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
        }
        double ossl_seal = (now() - t0) / m * 1e6;
        EVP_CIPHER_CTX_free(ctx);

        ctx = EVP_CIPHER_CTX_new();
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, NULL);
        t0 = now();
        int ok = 1;
        for (unsigned i = 0; i < m; i++) {
            EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, iv);
            EVP_DecryptUpdate(ctx, NULL, &len, aad, sizeof aad);
            EVP_DecryptUpdate(ctx, pt, &len, ct, CELL_SEALED_BYTES - 16);
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag);
            ok &= EVP_DecryptFinal_ex(ctx, pt + len, &len) == 1;
        }
        double ossl_open = (now() - t0) / m * 1e6;
        EVP_CIPHER_CTX_free(ctx);
        cipher_row(ok ? "OpenSSL (hardware AES, this machine)" : "OpenSSL (an open FAILED)", ossl_seal, ossl_open);
    }
#else
    printf("  (OpenSSL's headers were not found when this was built: no comparison with hardware AES)\n");
#endif
    printf("\n  Engines: how many cores, or cipher engines of that speed, one guard needs to seal one direction\n"
           "  and open the other at the link's full rate.  Hardware AES-GCM cores in FPGAs and ASICs run tens to\n"
           "  hundreds of Gbit/s each.\n");
}

static void bench_control_plane(void)
{
    static identity_t host, acc, enclave, external;
    static dk_t       dk;
    static uint8_t    ek[EX_EK_MAX_BYTES], ct[EX_CT_MAX_BYTES];
    uint8_t           seeds[EX_SEEDS_MAX][32], ss1[32], ss2[32];
    test_rng_t        rng;
    unsigned          n = quick ? 5 : 30;
    double            guard_ms = 0;

    heading("2. The control plane: one era's key exchange, per guard (a key pair made, a CT made, a CT opened)");
    test_rng_seed(&rng, "bench exchange", 1);
    session_identity((const uint8_t *)"bench", 5, ROLE_HOST, MODE_PQ1024, &host);
    session_identity((const uint8_t *)"bench", 5, ROLE_ACCELERATOR, MODE_PQ1024, &acc);
    session_identity((const uint8_t *)"bench", 5, ROLE_EXTERNAL, MODE_PQ, &external);
    session_identity((const uint8_t *)"bench", 5, ROLE_ENCLAVE, MODE_PQ, &enclave);

    printf("  %-44s %10s %10s %10s %10s %14s\n", "", "key pair", "encaps", "decaps", "total", "share of");
    printf("  %-44s %10s %10s %10s %10s %14s\n", "exchange", "ms", "ms", "ms", "ms", "a 1 s era");
    for (int which = 0; which < 2; which++) {
        link_mode_t  mode = which == 0 ? MODE_PQ1024 : MODE_PQ;
        identity_t  *snd  = which == 0 ? &host : &external;
        identity_t  *rcv  = which == 0 ? &acc : &enclave;
        double       tk = 0, te = 0, td = 0;
        for (unsigned i = 0; i < n; i++) {
            test_rng_bytes(&rng, (uint8_t *)seeds, sizeof seeds);
            double t0 = now();
            exchange_keygen(mode, (const uint8_t (*)[32])seeds, &rcv->ex, ek, &dk);
            double t1 = now();
            exchange_encaps(mode, ek, &snd->ex, (const uint8_t (*)[32])seeds, ct, ss1);
            double t2 = now();
            exchange_decaps(mode, &dk, ct, &rcv->ex, ss2);
            double t3 = now();
            tk += t1 - t0;
            te += t2 - t1;
            td += t3 - t2;
            if (memcmp(ss1, ss2, 32) != 0) {
                printf("  (the two ends disagreed)\n");
            }
        }
        tk = tk / n * 1e3;
        te = te / n * 1e3;
        td = td / n * 1e3;
        printf("  %-44s %10.2f %10.2f %10.2f %10.2f %13.2f %%\n",
               which == 0 ? "guard: X25519 + ML-KEM-1024 (this model's C)" : "edge link: X25519 + ML-KEM-768 (same code)",
               tk, te, td, tk + te + td, (tk + te + td) / 10.0);
        if (which == 0) {
            guard_ms = tk + te + td;
        }
    }
    /* What is slow depends on the build: say so only of the code these figures are for. */
    double short_era_ms = 1000.0 / BRINGUP_ERA_DIVISOR;
    if (strncmp(CRYPTO_BACKEND, "in-house", 8) == 0) {
        printf("\n  Most of the time is X25519: the in-house code is slow, and the default build takes X25519 from the\n"
               "  vendored library, which is several times faster.  An embedded core ten times slower than this one\n"
               "  would take %.1f ms for the guard's exchange, %.1f %% of a one-second era.  The protocol's limit is one\n"
               "  short era, %.1f ms at the defaults, and its target a quarter of that (SPEC/PROTOCOL-guard.md 4.3).\n",
               10.0 * guard_ms, guard_ms, short_era_ms);
    } else {
        printf("\n  X25519 is the vendored library's in this build; the in-house code (BACKEND=src) is several times\n"
               "  slower.  An embedded core ten times slower than this one would take %.1f ms for the guard's exchange,\n"
               "  %.1f %% of a one-second era.  The protocol's limit is one short era, %.1f ms at the defaults, and its\n"
               "  target a quarter of that (SPEC/PROTOCOL-guard.md 4.3).\n",
               10.0 * guard_ms, guard_ms, short_era_ms);
    }
}

static void bench_whole_model(void)
{
    static pair_t P;
    static uint8_t tlp[TLP_BYTES_MAX], got[TLP_BYTES_MAX];
    fw_config_t   h, a;

    heading("3. The whole model: a guard pair in one process (datapath model and firmware, reference cipher)");
    pair_default_config(&h, ROLE_HOST);
    pair_default_config(&a, ROLE_ACCELERATOR);
    h.era_cells = a.era_cells = 4096;
    h.bringup_era_cells = a.bringup_era_cells = 64;
    double t0 = now();
    pair_start(&P, &h, &a, "bench", 1);
    memset(P.fw_delay, 0, sizeof P.fw_delay);       /* the model's own speed: firmware in lockstep, at no cost */
    double t1 = now();
    uint64_t start_ticks = P.ticks;
    pair_run_until_up(&P, 100000);
    double t2 = now();
    printf("  power-on (identities from a passphrase)  %8.1f ms\n", (t1 - t0) * 1e3);
    printf("  bring-up, power-on to link up            %8.1f ms on this machine; %llu cell times (two short eras of 64 cell times)\n",
           (t2 - t1) * 1e3, (unsigned long long)(P.ticks - start_ticks));

    unsigned ticks = quick ? 200 : 1000, delivered = 0;
    t0 = now();
    for (unsigned t = 0; t < ticks; t++) {
        for (int i = 0; i < 4; i++) {
            dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, UINT64_C(0x100000000), 1024, 1));
            dp_push_tlp(&P.g[ACC]->dp, tlp, test_mwr(tlp, UINT64_C(0x100000000), 1024, 2));
        }
        pair_tick(&P);
        while (dp_pop_tlp(&P.g[HOST]->dp, got) != 0 || dp_pop_tlp(&P.g[ACC]->dp, got) != 0) {
            delivered++;
        }
    }
    double dt = now() - t0;
    printf("  saturated both ways                      %8.0f cells a second each way (%u cell times in %.2f s)\n",
           ticks / dt, ticks, dt);
    printf("                                           %8.1f Mbit/s of TLPs each way\n",
           delivered / 2.0 * (16 + 4096) * 8 / dt / 1e6);
    printf("\n  That is softguard's ceiling on this machine: the reference cipher, not the protocol, sets it.\n");
    pair_stop(&P);
}

static void bench_memory(void)
{
    heading("4. Memory: what one guard holds");
    printf("  datapath (model/)  %9zu bytes, of which three TLP queues of %d KiB\n", sizeof(datapath_t), TLP_QUEUE_BYTES / 1024);
    printf("  one key slot       %9zu bytes (an expanded AES-256 key, its hash key, nonce salt, flags)\n", sizeof(key_slot_t));
    printf("  control plane      %9zu bytes, of which %zu bytes the schedule (key pairs kept for %d eras)\n", sizeof(fw_t),
           sizeof(schedule_t), SCH_KEEP_DK);
    printf("\n  The queues are what a hardware guard needs as buffer: RX_WINDOW_BYTES = %d KiB of receive window\n"
           "  covers the round trip of credit across the tunnel.\n", RX_WINDOW_BYTES / 1024);
}

int main(int argc, char **argv)
{
    (void)checks_failed;
    quick = argc > 1 && strcmp(argv[1], "--quick") == 0;
    (void)power_on;                                         /* (bare_pair.h's helpers serve the logic build) */
    (void)key_both;
    printf("Guard benchmark, reference build%s.  Backend: %s\n", quick ? " (--quick: fewer repetitions)" : "",
           CRYPTO_BACKEND);
    bench_cipher();
    bench_control_plane();
    bench_whole_model();
    bench_memory();
    return 0;
}

#else /* GUARD_BENCH_NULL_CIPHER */

/* ------------------------------------------------------------------------ */
/* The logic build: the cipher replaced by a copy                           */
/* ------------------------------------------------------------------------ */

static uint8_t tlp[TLP_BYTES_MAX], got[TLP_BYTES_MAX];

/* Runs `ticks` cell times of a bare pair under `feed`, returning nanoseconds per cell sent. */
typedef void (*feed_fn)(unsigned tick);

static void feed_idle(unsigned tick)
{
    (void)tick;
}

static void feed_256_one_way(unsigned tick)
{
    (void)tick;
    while (dp_push_tlp(H, tlp, test_mwr(tlp, UINT64_C(0x100000000), 64, 1))) {
        if (H->to_tunnel.used > 64 * 1024) {
            break;
        }
    }
}

static void feed_4k_both_ways(unsigned tick)
{
    (void)tick;
    for (int i = 0; i < 2; i++) {
        dp_push_tlp(H, tlp, test_mwr(tlp, UINT64_C(0x100000000), 1024, 1));
        dp_push_tlp(A, tlp, test_mwr(tlp, UINT64_C(0x100000000), 1024, 2));
    }
}

static void feed_readable(unsigned tick)
{
    (void)tick;
    static uint8_t payload[256];
    for (int i = 0; i < 4; i++) {
        dp_push_tlp(A, tlp, tlp_build_cpld(tlp, 0x0300, 0x0100, (uint8_t)i, payload, sizeof payload));
    }
}

static double logic_ns_per_cell(feed_fn feed, bool guarded)
{
    unsigned ticks = quick ? 20000 : 200000;
    power_on(UINT64_C(1) << 40, 4096);
    if (guarded) {
        policy_t p;
        policy_guarded_default(&p);
        p.readable_bytes_per_era    = 1u << 30;            /* a cap that never binds: time the logic, not the wait */
        p.burst_bytes               = 1u << 24;
        p.release_intervals_per_era = 4096;
        p.era_cells                 = 4096;
        p.allow_count               = 1;
        p.allow[0].kinds            = TLP_CPL | TLP_MWR | TLP_MRD;
        csr_policy_load(A, &p);
    }
    key_both(true);
    uint64_t cells0 = H->n.tx_cells + A->n.tx_cells;
    double   t0     = now();
    for (unsigned t = 0; t < ticks; t++) {
        feed(t);
        tick();
        while (dp_pop_tlp(A, got) != 0 || dp_pop_tlp(H, got) != 0) {
        }
    }
    double dt = now() - t0;
    return dt * 1e9 / (double)(H->n.tx_cells + A->n.tx_cells - cells0);
}

static void bench_logic(void)
{
    heading("5. The datapath model's work per cell, the cipher replaced by a copy (includes making the TLPs fed in)");
    printf("  %-58s %10s\n", "workload", "ns a cell");
    static const struct { const char *name; feed_fn feed; bool guarded; } W[] = {
        { "idle: FILL both ways", feed_idle, false },
        { "256-byte writes, one way, saturating (16 writes a cell)", feed_256_one_way, false },
        { "4 KB writes, both ways, saturating", feed_4k_both_ways, false },
        { "guarded: 256-byte completions through the governor", feed_readable, true },
    };
    for (size_t i = 0; i < sizeof W / sizeof W[0]; i++) {
        double ns = logic_ns_per_cell(W[i].feed, W[i].guarded);
        printf("  %-58s %10.0f\n", W[i].name, ns);
    }
    printf("\n  For scale, a cell time is %.1f ns at PCIe 5.0 x16 and %.1f ns at 6.0.\n", LINKS[0].cell_ns, LINKS[1].cell_ns);
    printf("  Most of this is the model copying and wiping 4 KB buffers (the wipes byte by byte, so the compiler cannot\n"
           "  drop them), which a hardware datapath does not do: it streams a cell through in 64 clocks of a 512-bit bus.\n"
           "  What the figures do show: the per-cell work is small and fixed, and the governor adds little to it.\n");
}

/*
 * Saturates host to accelerator with writes of `payload` bytes (64-bit addresses: 16-byte headers).
 * Returns R, and the tunnel's efficiency: payload bytes delivered per byte on the wire, below PCIe 6
 * and in flit mode.
 */
static void measure_r(unsigned payload, double *r, double *r_flit, double *eff, double *eff_flit)
{
    unsigned warm = 200, cells = quick ? 4000 : 40000;
    uint64_t bytes = 0;
    power_on(UINT64_C(1) << 40, 4096);
    key_both(true);
    for (unsigned t = 0; t < warm + cells; t++) {
        while (H->to_tunnel.used < 64 * 1024 &&
               dp_push_tlp(H, tlp, test_mwr(tlp, UINT64_C(0x100000000) + 4096ull * (t % 64), payload / 4, t))) {
        }
        if (t == warm) {
            bytes = 0;
        }
        uint64_t before = H->n.tx_cells;
        tick();
        (void)before;
        size_t n;
        while ((n = dp_pop_tlp(A, got)) != 0) {
            bytes += n - 16;                                 /* the payload: what a plain link would carry */
        }
    }
    /* Tunnel: payload bytes per wire byte.  Plain: payload / (payload + 16 + 8) below PCIe 6, / (payload + 16) in flit mode. */
    double tunnel      = (double)bytes / ((double)cells * (CELL_WIRE_BYTES + 8));
    double tunnel_flit = (double)bytes / ((double)cells * CELL_WIRE_BYTES);
    *r        = tunnel / ((double)payload / (payload + 16 + 8));
    *r_flit   = tunnel_flit / ((double)payload / (payload + 16));
    *eff      = tunnel;
    *eff_flit = tunnel_flit;
}

static void bench_ratio(void)
{
    enum { N = 5 };
    static const unsigned P[N] = { 256, 512, 1024, 2048, 4096 };
    double r[N], rf[N], eff[N], eff_flit[N];

    heading("6. The throughput ratio R measured on the model (tunnel against plain link, same TLPs)");
    printf("  R: payload bytes per wire byte on the tunnel, over the same on a plain link (a ratio, no unit)\n");
    printf("  %-28s %9s %9s %12s\n", "", "R", "R", "R");
    printf("  %-28s %9s %9s %12s\n", "accelerator's payload, bytes", "measured", "rcalc", "flit mode");
    for (size_t i = 0; i < N; i++) {
        measure_r(P[i], &r[i], &rf[i], &eff[i], &eff_flit[i]);
        double predicted = (double)CELL_BODY_BYTES * (P[i] + 24) / ((CELL_WIRE_BYTES + 8.0) * (P[i] + 16));
        printf("  %-28u %9.4f %9.4f %12.4f\n", P[i], r[i], predicted, rf[i]);
    }
    printf("\n  Measured from the bytes delivered at the far side over the cells sent, so it includes how TLPs actually\n"
           "  pack: they straddle cells, and every cell is full when the sender has enough waiting.  rcalc assumes\n"
           "  the same; agreement to the third place is the check.  Firmware adds three control cells per era.\n");

    /*
     * The same measurement as payload throughput.  A plain hop carries each TLP as payload + header (16)
     * + framing (8, start token and link CRC) below PCIe 6, and payload + header in flit mode, where
     * framing is per flit and already out of the usable rate.  A guarded link is three hops in a row,
     * plain, tunnel, plain, so what crosses it end to end is the slower of the plain hop and the tunnel.
     */
    printf("\n  The same as payload throughput, one direction, Gbit/s of TLP payload (DLLPs not counted)\n");
    printf("  %-28s", "");
    for (size_t l = 0; l < sizeof LINKS / sizeof LINKS[0]; l++) {
        printf("   %-29s", LINKS[l].name);
    }
    printf("\n  %-28s", "accelerator's payload, bytes");
    for (size_t l = 0; l < sizeof LINKS / sizeof LINKS[0]; l++) {
        printf("   %8s %8s %11s", "plain", "tunnel", "end to end");
    }
    printf("\n");
    for (size_t i = 0; i < N; i++) {
        printf("  %-28u", P[i]);
        for (size_t l = 0; l < sizeof LINKS / sizeof LINKS[0]; l++) {
            double plain  = LINKS[l].usable_gbps * P[i] / (P[i] + 16.0 + (LINKS[l].flit ? 0 : 8));
            double tunnel = LINKS[l].usable_gbps * (LINKS[l].flit ? eff_flit[i] : eff[i]);
            printf("   %8.1f %8.1f %11.1f", plain, tunnel, tunnel < plain ? tunnel : plain);
        }
        printf("\n");
    }
    printf("\n  R above 1 is not a faster link.  Below PCIe 6 each TLP on a plain hop pays 8 bytes of framing; the\n"
           "  tunnel pays it once per cell and packs the inner TLPs back to back, so at small payloads it carries\n"
           "  more payload per wire byte than a plain hop does.  But the plain hops on either side still carry\n"
           "  every TLP with its own framing, so end to end the guarded link runs at the plain hop's rate whenever\n"
           "  R > 1, and at R times it otherwise.  In flit mode both pay framing per flit and R is the cell's own\n"
           "  efficiency, 4,076 / 4,108.\n");
}

/* Latency in cell times at a load of `load` (0..1) of the tunnel's capacity, 1 KB writes, one way. */
static void measure_latency(double load, unsigned *p50, unsigned *p99, unsigned *pmax, unsigned *pmin)
{
    enum { HIST = 4096, Q = 1 << 16 };
    static unsigned hist[HIST];
    static uint64_t pushed_at[Q];
    unsigned        head = 0, tail = 0, n = 0, target = quick ? 20000 : 200000;
    double          capacity = (double)CELL_BODY_BYTES / (12 + 1024);      /* writes per cell time */
    test_rng_t      rng;
    memset(hist, 0, sizeof hist);
    test_rng_seed(&rng, "latency", (uint32_t)(load * 1000));
    power_on(UINT64_C(1) << 40, 4096);
    key_both(true);
    for (uint64_t t = 0; n < target && t < 50ull * target; t++) {
        /* Arrivals: eight chances a cell time, each with probability load x capacity / 8. */
        for (int k = 0; k < 8; k++) {
            if (test_rng_u32(&rng) % 1000000 < (uint32_t)(load * capacity / 8 * 1000000)) {
                if (dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000, 256, 1))) {
                    pushed_at[head++ % Q] = t;
                }
            }
        }
        tick();
        while (dp_pop_tlp(A, got) != 0) {
            uint64_t l = t - pushed_at[tail++ % Q] + 1;     /* 1: delivered in the cell time it was offered */
            hist[l < HIST ? l : HIST - 1]++;
            n++;
        }
    }
    unsigned seen = 0;
    *p50 = *p99 = *pmax = 0;
    *pmin = HIST;
    for (unsigned l = 0; l < HIST; l++) {
        if (hist[l] == 0) {
            continue;
        }
        if (*pmin == HIST) {
            *pmin = l;
        }
        seen += hist[l];
        if (*p50 == 0 && seen * 2 >= n) {
            *p50 = l;
        }
        if (*p99 == 0 && seen * 100 >= n * 99u) {
            *p99 = l;
        }
        *pmax = l;
    }
}

static void bench_latency(void)
{
    heading("7. Latency through a guard pair, from offered to delivered, in cell times (1 KB writes, one way)");
    printf("  %-8s %6s %6s %6s %6s   %-21s %s\n", "load", "min", "p50", "p99", "max", "PCIe 5.0: p50 / max", "PCIe 6.0: p50 / max");
    printf("  %-8s %27s\n", "(of cap.)", "(cell times)");
    static const double LOADS[] = { 0.10, 0.50, 0.90, 0.99 };
    for (size_t i = 0; i < sizeof LOADS / sizeof LOADS[0]; i++) {
        unsigned p50, p99, pmax, pmin;
        measure_latency(LOADS[i], &p50, &p99, &pmax, &pmin);
        char g5[40], g6[40];
        snprintf(g5, sizeof g5, "%.0f / %.0f ns", p50 * LINKS[0].cell_ns, pmax * LINKS[0].cell_ns);
        snprintf(g6, sizeof g6, "%.0f / %.0f ns", p50 * LINKS[1].cell_ns, pmax * LINKS[1].cell_ns);
        printf("  %6.0f %% %6u %6u %6u %6u   %-21s %s\n", LOADS[i] * 100, pmin, p50, p99, pmax, g5, g6);
    }
    printf("\n  1 cell time = offered and carried in the same cell.  The spread at light load is the wait for the next\n"
           "  cell boundary and a write straddling two cells; under heavy load it is queueing, as on any link near\n"
           "  capacity.  Not included: SerDes, the guards' cipher pipelines, the two plain hops.\n");
}

int main(int argc, char **argv)
{
    (void)checks_failed;
    quick = argc > 1 && strcmp(argv[1], "--quick") == 0;
    printf("\nGuard benchmark, logic build%s: the cipher is replaced by a copy; use this build for nothing else\n",
           quick ? " (--quick)" : "");
    bench_logic();
    bench_ratio();
    bench_latency();
    return 0;
}

#endif /* GUARD_BENCH_NULL_CIPHER */
