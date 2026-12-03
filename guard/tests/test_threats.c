/*
 * test_threats.c -- the guard's threat suite: one scenario per adversary
 * capability, each with a stated outcome, on a whole guard pair (datapath
 * model and control plane, guard_test.h).  The counterpart of the edge
 * link's edge/tests/test_threats.c, retargeted:
 *
 *   on the hop     an interposer on the PCIe link between the two guards:
 *                  it sees, drops, alters, repeats, reorders, delays and
 *                  injects cells.  Twenty of the edge link's scenarios carry
 *                  over.  Where the edge link repaired damage (erasure
 *                  code, reorder window), the guard detects it and starts a
 *                  new run: the link under it is PCIe, which does not lose
 *                  or reorder, so damage means interference.
 *   with keys      stolen long-term secrets, a copied guard, a quantum
 *                  computer.
 *   at the ends    the host, and the accelerator itself: what the policy at
 *                  the accelerator guard holds them to.  These are new.
 *
 * Four of the edge link's scenarios have no counterpart: far-future
 * counters and unknown run ids (neither is on the wire), key rows at public
 * positions (there is no carousel) and loss detection (there is no loss).
 *
 * Each scenario reports PASS, GAP (a weakness the specification documents)
 * or FAIL.  `./test_threats NAME...` runs the scenarios whose names contain
 * one of the words.  Everything is seeded: a result repeats.
 */

#include "guard_test.h"

#include "x25519.h"

enum { ERA = 64, BRINGUP = 16, UP_WITHIN = 6 * BRINGUP, TAP_MAX = 4096 };

typedef enum { PASS, GAP, FAIL } verdict_t;

static pair_t  P;
static uint8_t tlp[TLP_BYTES_MAX], got[TLP_BYTES_MAX];
static char    detail[1024];
static bool    failed;
static char    why[256];

/* A scenario's conditions: the first that does not hold makes it FAIL and is reported. */
#define EXPECT(cond)                                                           \
    do {                                                                       \
        if (!(cond) && !failed) {                                              \
            failed = true;                                                     \
            snprintf(why, sizeof why, "line %d: expected %s", __LINE__, #cond); \
        }                                                                      \
    } while (0)

/* ------------------------------------------------------------------------ */
/* The pair, a tap on the wire, and traffic that checks itself              */
/* ------------------------------------------------------------------------ */

static const char *const PHRASE = "threat suite passphrase";

static void start_with(const fw_config_t *h, const fw_config_t *a, uint32_t seed)
{
    if (P.g[HOST] != NULL) {
        pair_stop(&P);
    }
    EXPECT(pair_start(&P, h, a, PHRASE, seed));
}

static void start(uint32_t seed)
{
    fw_config_t h, a;
    pair_default_config(&h, ROLE_HOST);
    pair_default_config(&a, ROLE_ACCELERATOR);
    start_with(&h, &a, seed);
    EXPECT(pair_run_until_up(&P, UP_WITHIN));
}

/* Runs that ended, at one guard, for any reason. */
static uint64_t ends(int who)
{
    const uint64_t *e = P.g[who]->fw.events;
    return e[FW_END_TAG] + e[FW_END_PROTOCOL] + e[FW_END_KEY_EXHAUSTED] + e[FW_END_PEER_RESTART]
         + e[FW_END_K0_TOO_LONG] + e[FW_END_KEY_LATE];
}

/* Cells recorded off the wire, with who sent each. */
static struct {
    uint8_t  cells[TAP_MAX][CELL_WIRE_BYTES];
    uint8_t  from[TAP_MAX];
    uint64_t position[TAP_MAX];         /* the cell's counter: public, since an observer can count cells from a run's first */
    unsigned count;
} tap;

static void tap_record(int from, const uint8_t cell[CELL_WIRE_BYTES])
{
    if (tap.count < TAP_MAX) {
        const lane_t *lane = &P.g[from]->dp.tx;
        memcpy(tap.cells[tap.count], cell, CELL_WIRE_BYTES);
        tap.position[tap.count] = lane->cur.valid && lane->position > 0 ? lane->position - 1 : 0;
        tap.from[tap.count++]   = (uint8_t)from;
    }
}

static unsigned hook_tap(pair_t *p, int from, const uint8_t cell[CELL_WIRE_BYTES], uint8_t out[WIRE_OUT_MAX][CELL_WIRE_BYTES])
{
    (void)p;
    tap_record(from, cell);
    memcpy(out[0], cell, CELL_WIRE_BYTES);
    return 1;
}

/* What the test harness, unlike an attacker, can do: open a cell just sent with its sender's own key. */
static bool peek(int from, const uint8_t cell[CELL_WIRE_BYTES], cell_plain_t *plain)
{
    const lane_t *lane = &P.g[from]->dp.tx;
    return lane->cur.valid && lane->position > 0 && cell_open(&lane->cur, lane->position - 1, cell, plain) == CELL_OK;
}

/*
 * Traffic that checks itself: write number i goes to address 0x10000 + 4096 i, with a length and
 * contents that follow from i.  The receiver accepts only writes that are exactly right and whose
 * numbers rise; a run that ends may take writes with it, so gaps are allowed and counted.
 */
typedef struct {
    uint32_t seed;
    unsigned fixed_words;               /* 0: lengths vary with the write's number */
    unsigned sent, delivered, wrong, gaps;
    int64_t  last;
} flow_t;

static unsigned flow_words(const flow_t *f, unsigned i)
{
    return f->fixed_words != 0 ? f->fixed_words : 1 + (i * 37u) % 300u;
}

static void flow_init(flow_t *f, uint32_t seed)
{
    memset(f, 0, sizeof *f);
    f->seed = seed;
    f->last = -1;
}

static void flow_send(flow_t *f, int from, unsigned at_most)
{
    for (unsigned n = 0; n < at_most; n++) {
        unsigned len = test_mwr(tlp, 0x10000 + 4096ull * f->sent, flow_words(f, f->sent), f->seed + f->sent);
        if (!dp_push_tlp(&P.g[from]->dp, tlp, len)) {
            return;
        }
        f->sent++;
    }
}

static void flow_receive(flow_t *f, int to)
{
    size_t     n;
    tlp_info_t info;
    while ((n = dp_pop_tlp(&P.g[to]->dp, got)) != 0) {
        bool ok = tlp_parse(got, n, &info) && info.kind == TLP_MWR && info.address >= 0x10000
               && (info.address - 0x10000) % 4096 == 0;
        int64_t i = ok ? (int64_t)((info.address - 0x10000) / 4096) : -1;
        if (ok) {
            unsigned want = test_mwr(tlp, info.address, flow_words(f, (unsigned)i), f->seed + (uint32_t)i);
            ok = n == want && memcmp(got, tlp, n) == 0 && i > f->last && i < (int64_t)f->sent;
        }
        if (!ok) {
            f->wrong++;
            continue;
        }
        f->gaps += (unsigned)(i - f->last - 1);
        f->last = i;
        f->delivered++;
    }
}

/* Runs `ticks` cell times with traffic both ways. */
static void run_with_traffic(flow_t *h2a, flow_t *a2h, unsigned ticks)
{
    for (unsigned t = 0; t < ticks; t++) {
        flow_send(h2a, HOST, 2);
        flow_send(a2h, ACC, 2);
        pair_tick(&P);
        flow_receive(h2a, ACC);
        flow_receive(a2h, HOST);
    }
}

/* After interference stops: the pair relinks and fresh traffic crosses intact both ways. */
static void expect_recovery(uint32_t seed)
{
    flow_t h2a, a2h;
    P.hook[HOST] = P.hook[ACC] = NULL;
    EXPECT(pair_run_until_up(&P, UP_WITHIN + 2 * ERA));
    flow_init(&h2a, seed);
    flow_init(&a2h, seed + 1000);
    run_with_traffic(&h2a, &a2h, 4 * ERA);
    EXPECT(h2a.delivered > 50 && a2h.delivered > 50);
    EXPECT(h2a.wrong + a2h.wrong == 0 && h2a.gaps + a2h.gaps == 0);
}

/* Whether a 16-byte window of `needle` occurs in `hay`. */
static bool contains(const uint8_t *hay, size_t hay_len, const uint8_t *needle, size_t needle_len)
{
    for (size_t at = 0; at + 16 <= needle_len; at += 16) {
        for (size_t i = 0; i + 16 <= hay_len; i++) {
            if (hay[i] == needle[at] && memcmp(hay + i, needle + at, 16) == 0) {
                return true;
            }
        }
    }
    return false;
}

/* ------------------------------------------------------------------------ */
/* On the hop: watching                                                     */
/* ------------------------------------------------------------------------ */

static verdict_t reading_the_traffic(void)
{
    static uint8_t payload[4096];
    unsigned       leaks = 0, repeats = 0;
    start(1);
    tap.count = 0;
    P.hook[HOST] = P.hook[ACC] = hook_tap;
    fill_pattern(payload, sizeof payload, 200);
    for (unsigned t = 0; t < 2 * ERA; t++) {
        dp_push_tlp(&P.g[HOST]->dp, tlp, tlp_build_mwr(tlp, 0x0100, 1, 0x4000, payload, 4096));
        dp_push_tlp(&P.g[ACC]->dp, tlp, tlp_build_mwr(tlp, 0x0300, 1, 0x8000, payload, 4096));
        pair_tick(&P);
        while (dp_pop_tlp(&P.g[HOST]->dp, got) != 0 || dp_pop_tlp(&P.g[ACC]->dp, got) != 0) {
        }
    }
    for (unsigned i = 0; i < tap.count; i++) {
        leaks += contains(tap.cells[i], CELL_WIRE_BYTES, payload, sizeof payload);
        if (i >= 2) {
            repeats += memcmp(tap.cells[i] + 12, tap.cells[i - 2] + 12, 64) == 0;
        }
    }
    EXPECT(tap.count == 4 * ERA && P.g[HOST]->dp.n.tx_data > ERA);
    EXPECT(leaks == 0 && repeats == 0);
    snprintf(detail, sizeof detail, "%u cells recorded while %llu kB of one repeated 4 kB write crossed each way: "
             "the write's bytes appear in none of them, and no two cells begin alike",
             tap.count, (unsigned long long)(P.g[HOST]->dp.n.tx_data_bytes / 1000));
    return PASS;
}

/* What an observer can tabulate about one direction over some eras. */
typedef struct {
    unsigned cells, sizes_other, header_variants, epoch_flips;
} shape_t;

static void observe(shape_t *s, int from)
{
    unsigned last_epoch = 99;
    memset(s, 0, sizeof *s);
    for (unsigned i = 0; i < tap.count; i++) {
        if (tap.from[i] != from) {
            continue;
        }
        unsigned flags = 0;
        s->cells++;
        s->header_variants += !cell_flags(tap.cells[i], &flags) || (flags & CELL_FLAG_HELLO) != 0;
        if (last_epoch != 99 && (flags & CELL_FLAG_EPOCH) != last_epoch) {
            s->epoch_flips++;
        }
        last_epoch = flags & CELL_FLAG_EPOCH;
    }
}

static verdict_t watching_size_and_volume(void)
{
    shape_t idle, busy;
    flow_t  h2a, a2h;
    start(2);
    tap.count = 0;
    P.hook[HOST] = hook_tap;
    pair_run(&P, 8 * ERA);                                  /* idle */
    observe(&idle, HOST);
    uint64_t idle_fill = P.g[HOST]->dp.n.tx_fill;

    start(2);                                               /* the same run again, busy */
    tap.count = 0;
    P.hook[HOST] = hook_tap;
    flow_init(&h2a, 10);
    flow_init(&a2h, 20);
    run_with_traffic(&h2a, &a2h, 8 * ERA);
    observe(&busy, HOST);

    EXPECT(idle.cells == 8 * ERA && busy.cells == idle.cells);
    EXPECT(idle.header_variants == 0 && busy.header_variants == 0);
    EXPECT(idle.epoch_flips == busy.epoch_flips && idle.epoch_flips >= 7);
    EXPECT(P.g[HOST]->dp.n.tx_data > 2 * ERA && idle_fill > 7 * ERA);
    snprintf(detail, sizeof detail, "idle %u cells, busy %u cells (%llu of them carrying data) in the same %d cell times: "
             "every cell is %d bytes with the same header, and the one bit that varies, the key epoch, flips %u times "
             "in both: an observer cannot tell a busy link from an idle one", idle.cells, busy.cells,
             (unsigned long long)P.g[HOST]->dp.n.tx_data, 8 * ERA, CELL_WIRE_BYTES, busy.epoch_flips);
    return PASS;
}

static verdict_t send_rate_independent_of_data(void)
{
    flow_t   h2a, a2h;
    uint64_t cells[2];
    for (int busy = 0; busy < 2; busy++) {
        start(3);
        uint64_t before = P.g[ACC]->dp.n.tx_cells;
        flow_init(&h2a, 1);
        flow_init(&a2h, 2);
        if (busy) {
            run_with_traffic(&h2a, &a2h, 20 * ERA);
        } else {
            pair_run(&P, 20 * ERA);
        }
        cells[busy] = P.g[ACC]->dp.n.tx_cells - before;
    }
    EXPECT(cells[0] == 20 * ERA && cells[1] == cells[0]);
    snprintf(detail, sizeof detail, "idle %llu cells, busy %llu, in %d cell times (ratio 1.000): one cell per cell time "
             "whatever the load; the link clock does the pacing", (unsigned long long)cells[0],
             (unsigned long long)cells[1], 20 * ERA);
    return PASS;
}

/* ------------------------------------------------------------------------ */
/* On the hop: interfering                                                  */
/* ------------------------------------------------------------------------ */

typedef enum { A_JUNK, A_FORGE, A_CORRUPT, A_DROP, A_REPEAT, A_REORDER, A_KINDS } attack_t;

static struct {
    attack_t   kind;
    unsigned   every;                   /* one cell in this many is interfered with */
    unsigned   countdown, done;
    test_rng_t rng;
    uint8_t    held[CELL_WIRE_BYTES];
    bool       holding;
} attack;

/* Interferes with the cells one guard sends. */
static unsigned hook_attack(pair_t *p, int from, const uint8_t cell[CELL_WIRE_BYTES], uint8_t out[WIRE_OUT_MAX][CELL_WIRE_BYTES])
{
    (void)p; (void)from;
    memcpy(out[0], cell, CELL_WIRE_BYTES);
    if (attack.holding) {                                   /* the second half of a reorder: the held cell goes after this one */
        memcpy(out[1], attack.held, CELL_WIRE_BYTES);
        attack.holding = false;
        return 2;
    }
    if (++attack.countdown < attack.every) {
        return 1;
    }
    attack.countdown = 0;
    attack.done++;
    switch (attack.kind) {
    case A_JUNK:                                            /* a made-up TLP slipped in after the cell */
        test_rng_bytes(&attack.rng, out[1], CELL_WIRE_BYTES);
        return 2;
    case A_FORGE:                                           /* a cell's own header on made-up contents */
        memcpy(out[1], cell, CELL_TLP_HEADER_BYTES);
        test_rng_bytes(&attack.rng, out[1] + CELL_TLP_HEADER_BYTES, CELL_SEALED_BYTES);
        return 2;
    case A_CORRUPT:
        out[0][CELL_TLP_HEADER_BYTES + test_rng_u32(&attack.rng) % CELL_SEALED_BYTES] ^= (uint8_t)(1u << (test_rng_u32(&attack.rng) % 8));
        return 1;
    case A_DROP:
        return 0;
    case A_REPEAT:
        memcpy(out[1], cell, CELL_WIRE_BYTES);
        return 2;
    case A_REORDER:
        memcpy(attack.held, cell, CELL_WIRE_BYTES);
        attack.holding = true;
        return 0;
    default:
        return 1;
    }
}

/*
 * The common shape of the six interference scenarios: with traffic flowing, one host-to-accelerator
 * cell in `every` is interfered with for a while.  Nothing wrong may be delivered; each interference
 * with an established run must end that run with the tag alarm; and afterwards the pair recovers.
 */
static verdict_t interference(attack_t kind, const char *what, uint32_t seed)
{
    flow_t h2a, a2h;
    start(seed);
    memset(&attack, 0, sizeof attack);
    attack.kind  = kind;
    attack.every = 3 * ERA + 7;
    test_rng_seed(&attack.rng, "attack", seed);
    flow_init(&h2a, seed);
    flow_init(&a2h, seed + 500);
    P.hook[HOST] = hook_attack;
    run_with_traffic(&h2a, &a2h, 24 * ERA);

    uint64_t tag_alarms = P.g[ACC]->fw.events[FW_END_TAG];
    uint64_t rejected   = P.g[ACC]->dp.n.rx_rejected;
    EXPECT(attack.done >= 6);
    EXPECT(h2a.wrong == 0 && a2h.wrong == 0);               /* nothing altered, repeated or out of order came out */
    EXPECT(tag_alarms >= attack.done - 1 && tag_alarms <= attack.done);
    EXPECT(P.g[ACC]->fw.events[FW_END_PROTOCOL] == 0);
    EXPECT(P.g[HOST]->fw.events[FW_END_PEER_RESTART] == tag_alarms);        /* the host followed each time */
    EXPECT(h2a.delivered > 300 && a2h.delivered > 300);     /* and between interferences the link worked */
    expect_recovery(seed + 50);
    snprintf(detail, sizeof detail, "%u cells %s over %d eras.  %llu cells refused; the tag alarm ended the run %llu "
             "times, and each time the pair started a new one (%llu runs).  Delivered meanwhile: %u + %u writes, every "
             "one intact and in order; %u lost with the runs that ended.  Link up and data intact once it stopped.",
             attack.done, what, 24, (unsigned long long)rejected, (unsigned long long)tag_alarms,
             (unsigned long long)P.g[ACC]->fw.runs, h2a.delivered, a2h.delivered, h2a.gaps + a2h.gaps);
    return PASS;
}

static verdict_t injecting_random_cells(void)   { return interference(A_JUNK, "injected", 11); }
static verdict_t forging_genuine_header(void)   { return interference(A_FORGE, "forged with a genuine cell header", 12); }
static verdict_t corrupting_cells(void)         { return interference(A_CORRUPT, "altered by one bit", 13); }
static verdict_t dropping_cells(void)           { return interference(A_DROP, "dropped", 14); }
static verdict_t replaying_cells(void)          { return interference(A_REPEAT, "repeated", 15); }
static verdict_t reordering_cells(void)         { return interference(A_REORDER, "swapped with the next", 16); }

/*
 * Drops the last cells a guard sends under one key, just before its next key takes over.  The hook
 * holds every cell back by HOLD cells (order is kept, so this alone changes nothing) and, when it sees
 * the first cell under a new era key, discards the HOLD cells it is holding instead of passing them on.
 */
enum { HOLD = 2 };
static struct {
    uint8_t  held[HOLD][CELL_WIRE_BYTES];
    unsigned count, attempts, changes;
    uint64_t switches_seen;
} tail;

static unsigned hook_drop_tail(pair_t *p, int from, const uint8_t cell[CELL_WIRE_BYTES], uint8_t out[WIRE_OUT_MAX][CELL_WIRE_BYTES])
{
    const datapath_t *dp = &p->g[from]->dp;
    bool new_key = dp->n.tx_key_switches != tail.switches_seen && dp->tx.counter == 1 && dp->tx.cur.era_key;
    tail.switches_seen = dp->n.tx_key_switches;
    if (new_key && ++tail.changes % 3 == 0 && tail.count == HOLD) {    /* every third key change */
        tail.attempts++;                                    /* the two cells before the change are gone */
        tail.count = 0;
    }
    unsigned n = 0;
    if (tail.count == HOLD) {
        memcpy(out[0], tail.held[0], CELL_WIRE_BYTES);
        memmove(tail.held[0], tail.held[1], CELL_WIRE_BYTES);
        tail.count--;
        n = 1;
    }
    memcpy(tail.held[tail.count++], cell, CELL_WIRE_BYTES);
    return n;
}

static verdict_t dropping_cells_before_a_key_change(void)
{
    flow_t h2a, a2h;
    start(65);
    memset(&tail, 0, sizeof tail);
    tail.switches_seen = P.g[HOST]->dp.n.tx_key_switches;
    flow_init(&h2a, 1);
    flow_init(&a2h, 2);
    h2a.fixed_words = (CELL_BODY_BYTES - 12) / 4;           /* one write fills one cell: the framing sees no gap */
    P.hook[HOST] = hook_drop_tail;
    run_with_traffic(&h2a, &a2h, 24 * ERA);
    pair_run(&P, HOLD + 2);                                 /* the cells the hook still holds go through */
    uint64_t tags = P.g[ACC]->fw.events[FW_END_TAG];
    EXPECT(tail.attempts >= 4);
    EXPECT(tags == tail.attempts);                          /* every one detected, by the next cell's tag */
    EXPECT(P.g[ACC]->fw.events[FW_END_PROTOCOL] == 0);      /* (not by the framing: there was nothing for it to see) */
    EXPECT(h2a.wrong + a2h.wrong == 0);
    expect_recovery(66);
    snprintf(detail, sizeof detail, "the last two cells before each of %u key changes dropped, with one write filling "
             "each cell so that the framing has no gap to see: every time, the first cell under the new key failed "
             "its tag (the counter is the cell's position in the run and does not restart with a key), the run "
             "ended and a new one began; %u writes delivered meanwhile, all intact and in order, none skipped "
             "silently.  Before this was fixed, these writes were deleted without an alarm", tail.attempts,
             h2a.delivered);
    return PASS;
}

/* Holds every cell of one guard back, then lets them all through in order. */
static struct {
    uint8_t  cells[4 * ERA][CELL_WIRE_BYTES];
    unsigned held;
    bool     holding;
} delay;

static verdict_t delaying_the_stream(void)
{
    flow_t      h2a, a2h;
    fw_config_t h, a;
    static uint8_t cell[CELL_WIRE_BYTES];
    pair_default_config(&h, ROLE_HOST);
    pair_default_config(&a, ROLE_ACCELERATOR);
    h.grace_eras = a.grace_eras = 3;
    start_with(&h, &a, 17);
    EXPECT(pair_run_until_up(&P, UP_WITHIN));
    flow_init(&h2a, 1);
    flow_init(&a2h, 2);
    run_with_traffic(&h2a, &a2h, 2 * ERA);

    /* The accelerator's cells are held for two eras (the host's keep arriving), then released in a burst. */
    delay.held = 0;
    for (unsigned t = 0; t < 2 * ERA; t++) {
        flow_send(&h2a, HOST, 2);
        if (dp_tx_cell(&P.g[HOST]->dp, cell)) {
            dp_rx_cell(&P.g[ACC]->dp, cell);
        }
        if (dp_tx_cell(&P.g[ACC]->dp, delay.cells[delay.held])) {
            delay.held++;
        }
        fw_step(&P.g[HOST]->fw);
        fw_step(&P.g[ACC]->fw);
        flow_receive(&h2a, ACC);
    }
    uint64_t stalls = P.g[HOST]->fw.events[FW_STALL];
    EXPECT(stalls >= 1);                                    /* the host's next key was late: it said so */
    EXPECT(ends(HOST) == 0);                                /* but within its grace: no run ended */
    for (unsigned i = 0; i < delay.held; i++) {
        dp_rx_cell(&P.g[HOST]->dp, delay.cells[i]);
        fw_step(&P.g[HOST]->fw);
    }
    run_with_traffic(&h2a, &a2h, 6 * ERA);
    EXPECT(ends(HOST) + ends(ACC) == 0);
    EXPECT(h2a.wrong + a2h.wrong + h2a.gaps + a2h.gaps == 0);
    EXPECT(h2a.delivered > 200 && a2h.delivered > 100);
    snprintf(detail, sizeof detail, "one direction held back for two eras and released in a burst of %u cells: every "
             "cell still opened (order is all the receiver needs), data intact, no run ended; the other direction's "
             "next key could not be confirmed meanwhile and its sender raised the stall alarm x%llu, within its grace "
             "of %u eras (a longer hold fails closed: see `Late key`)", delay.held, (unsigned long long)stalls,
             h.grace_eras);
    return PASS;
}

static verdict_t replaying_an_earlier_run(void)
{
    static uint8_t reply[CELL_WIRE_BYTES];
    flow_t   h2a, a2h;
    unsigned hellos = 0, sealed = 0;
    start(18);
    tap.count = 0;
    P.hook[HOST] = hook_tap;                                /* record the host's side of a run, from its first cell */
    fw_restart(&P.g[HOST]->fw, FW_END_PROTOCOL);
    EXPECT(pair_run_until_up(&P, UP_WITHIN));
    flow_init(&h2a, 1);
    flow_init(&a2h, 2);
    run_with_traffic(&h2a, &a2h, 3 * ERA);
    unsigned recorded = tap.count;
    uint8_t  old_run[KDF10_RUN_ID_BYTES];
    memcpy(old_run, P.g[ACC]->fw.run_id, sizeof old_run);
    P.hook[HOST] = NULL;

    fw_restart(&P.g[HOST]->fw, FW_END_PROTOCOL);            /* a later run */
    EXPECT(pair_run_until_up(&P, UP_WITHIN));
    uint64_t runs_before = P.g[ACC]->fw.runs, ends_before = ends(ACC), rejected_before = P.g[ACC]->dp.n.rx_rejected;
    unsigned delivered_before = h2a.delivered;

    /* The recording is played at the accelerator guard in place of the host's cells. */
    for (unsigned i = 0; i < recorded; i++) {
        unsigned flags = 0;
        cell_flags(tap.cells[i], &flags);
        hellos += (flags & CELL_FLAG_HELLO) != 0;
        sealed += (flags & CELL_FLAG_HELLO) == 0;
        dp_rx_cell(&P.g[ACC]->dp, tap.cells[i]);
        if (dp_tx_cell(&P.g[ACC]->dp, reply)) {
            dp_rx_cell(&P.g[HOST]->dp, reply);
        }
        fw_step(&P.g[ACC]->fw);
        fw_step(&P.g[HOST]->fw);
        flow_receive(&h2a, ACC);
    }
    uint64_t restarts = ends(ACC) - ends_before;
    EXPECT(hellos >= 1 && sealed > 2 * ERA);
    EXPECT(restarts == 1 && P.g[ACC]->fw.events[FW_END_PEER_RESTART] >= 1);     /* the old HELLO: one run ended */
    EXPECT(P.g[ACC]->fw.runs == runs_before);                                   /* and none was keyed from the recording */
    EXPECT(P.g[ACC]->dp.rx_opened == 0);                                        /* not one old cell opened */
    EXPECT(P.g[ACC]->dp.n.rx_rejected - rejected_before == sealed);
    EXPECT(h2a.wrong == 0 && h2a.delivered == delivered_before);                /* none of the old run's writes came out again */
    EXPECT(memcmp(P.g[ACC]->fw.nonce, old_run + 16, 16) != 0);                  /* its own nonce is new: the old keys cannot recur */
    expect_recovery(60);
    snprintf(detail, sizeof detail, "a whole earlier run of the host (%u HELLOs, %u sealed cells) played back at the "
             "accelerator guard in a later run: the old HELLO made it start over (%llu restart: a denial of service, as "
             "cutting the link is) under a fresh nonce of its own, so the old run's keys did not recur: 0 of the %u "
             "sealed cells opened, no run was keyed from the recording, 0 of its writes were delivered again; link up "
             "and data intact afterwards", hellos, sealed, (unsigned long long)restarts, sealed);
    return PASS;
}

static unsigned hook_reflect(pair_t *p, int from, const uint8_t cell[CELL_WIRE_BYTES], uint8_t out[WIRE_OUT_MAX][CELL_WIRE_BYTES])
{
    (void)from;
    memcpy(out[0], cell, CELL_WIRE_BYTES);
    dp_rx_cell(&p->g[HOST]->dp, cell);                      /* and the host's own cell comes back to it */
    attack.done++;
    return 1;
}

static verdict_t reflecting_cells(void)
{
    flow_t h2a, a2h;
    start(19);
    memset(&attack, 0, sizeof attack);
    flow_init(&h2a, 1);
    flow_init(&a2h, 2);
    run_with_traffic(&h2a, &a2h, ERA);
    uint64_t opened = P.g[HOST]->dp.rx_opened, rejected = P.g[HOST]->dp.n.rx_rejected;
    P.hook[HOST] = hook_reflect;
    pair_tick(&P);
    P.hook[HOST] = NULL;
    EXPECT(attack.done == 1);
    EXPECT(P.g[HOST]->dp.n.rx_rejected > rejected);         /* refused: the other direction has its own key and flag */
    pair_settle(&P);                                        /* the firmware reads the alarm at its next pass */
    EXPECT(P.g[HOST]->fw.events[FW_END_TAG] == 1);
    (void)opened;
    EXPECT(a2h.wrong == 0);
    expect_recovery(70);
    snprintf(detail, sizeof detail, "a host guard's own sealed cell sent back to it: refused (each direction has its "
             "own root, key and header flag), tag alarm, new run; nothing delivered from it");
    return PASS;
}

static verdict_t injecting_hellos(void)
{
    static uint8_t forged[CELL_WIRE_BYTES], seen_k0[40][32], nonces[3][HELLO_NONCE_BYTES];
    hello_t        hello;
    flow_t         h2a, a2h;
    unsigned       forced = 0, k0s = 0, reused = 0;
    test_rng_t     rng;
    start(20);
    test_rng_seed(&rng, "hello", 1);
    flow_init(&h2a, 1);
    flow_init(&a2h, 2);
    for (unsigned round = 0; round < 30; round++) {
        run_with_traffic(&h2a, &a2h, 2 * BRINGUP + 9);
        memset(&hello, 0, sizeof hello);                    /* an accelerator-guard HELLO under a made-up nonce: */
        hello.role = HELLO_ROLE_ACCELERATOR;                /* one of three, so the same forgery recurs          */
        if (round < 3) {
            test_rng_bytes(&rng, nonces[round], HELLO_NONCE_BYTES);
        }
        memcpy(hello.nonce, nonces[round % 3], HELLO_NONCE_BYTES);
        hello.have_peer = true;
        memcpy(hello.echo, P.g[HOST]->fw.nonce, HELLO_NONCE_BYTES);         /* which is public: it was sent in the clear */
        cell_hello(&hello, forged);
        uint64_t before = ends(HOST);
        dp_rx_cell(&P.g[HOST]->dp, forged);
        fw_step(&P.g[HOST]->fw);
        forced += ends(HOST) > before;
        /* Every K0 the host is led to send under must be new. */
        uint8_t key[32], salt[4];
        kdf10_cell_key(P.g[HOST]->fw.root_tx, ZERO32, key, salt);
        for (unsigned i = 0; i < k0s; i++) {
            reused += memcmp(seen_k0[i], key, 32) == 0;
        }
        if (k0s < 40) {
            memcpy(seen_k0[k0s++], key, 32);
        }
    }
    EXPECT(forced == 30);
    EXPECT(reused == 0);
    EXPECT(h2a.wrong + a2h.wrong == 0);
    EXPECT(P.g[HOST]->dp.n.tx_data > 0);
    expect_recovery(80);
    snprintf(detail, sizeof detail, "30 forged HELLOs (three made-up nonces, each used ten times), each just after "
             "the link came up: each ended the run (HELLOs are not authenticated: a denial of service open to anyone on "
             "the hop, who could as well alter one cell), and each time the host guard answered from a fresh nonce of "
             "its own: 0 of the %u bootstrap keys it derived repeated; %u + %u writes still "
             "delivered between them, all intact; link up within two short eras once it stopped", k0s, h2a.delivered,
             a2h.delivered);
    return PASS;
}

/* ------------------------------------------------------------------------ */
/* With keys                                                                */
/* ------------------------------------------------------------------------ */

/* The first 32 bytes of an expanded key are the key: enough to look for it in memory. */
static bool memory_holds(const void *memory, size_t size, const uint8_t key[32])
{
    aes256gcm_key_t k;
    const uint8_t  *m = memory;
    aes256gcm_init(&k, key);
    for (size_t i = 0; i + 32 <= size; i++) {
        if (memcmp(m + i, k.round_keys, 32) == 0 || memcmp(m + i, key, 32) == 0) {
            return true;
        }
    }
    return false;
}

/* The key a transmit lane is using now, as bytes. */
static void live_key(int who, uint8_t key[32], uint8_t salt[4])
{
    const key_slot_t *slot = &P.g[who]->dp.tx.cur;
    for (unsigned i = 0; i < 8; i++) {
        store_u32_be(key + 4 * i, slot->key.round_keys[i]);
    }
    memcpy(salt, slot->salt, 4);
}

/* Tries to open a recorded host cell with a key at its position (its counter), under the flags it carries. */
static bool opens(const uint8_t cell[CELL_WIRE_BYTES], const uint8_t key[32], const uint8_t salt[4], uint64_t position)
{
    key_slot_t   slot;
    cell_plain_t plain;
    unsigned     flags = 0;
    cell_flags(cell, &flags);
    make_slot(&slot, key, salt, flags & (CELL_FLAG_EPOCH | CELL_FLAG_DIRECTION), true);
    return cell_open(&slot, position, cell, &plain) == CELL_OK;
}

static verdict_t recording_now_decrypting_later(void)
{
    static identity_t host_id, acc_id;
    uint8_t  era_key[32], era_salt[4], k0[32], k0_salt[4], root[32], run[KDF10_RUN_ID_BYTES];
    unsigned k0_cells = 0, k0_opened = 0, data_cells = 0, data_opened = 0, first_data = 0;
    flow_t   h2a, a2h;
    start_with(&(fw_config_t){ .role = ROLE_HOST, .era_cells = ERA, .bringup_era_cells = BRINGUP, .grace_eras = 2 },
               &(fw_config_t){ .role = ROLE_ACCELERATOR, .era_cells = ERA, .bringup_era_cells = BRINGUP, .grace_eras = 2 }, 21);
    tap.count = 0;
    P.hook[HOST] = hook_tap;                                /* the whole run is recorded, from the first HELLO */
    EXPECT(pair_run_until_up(&P, UP_WITHIN));
    unsigned up_at = tap.count;
    flow_init(&h2a, 1);
    flow_init(&a2h, 2);
    run_with_traffic(&h2a, &a2h, ERA / 2);
    live_key(HOST, era_key, era_salt);                      /* (kept by the test for the control below) */
    memcpy(run, P.g[HOST]->fw.run_id, sizeof run);
    unsigned recorded = tap.count;
    P.hook[HOST] = NULL;
    run_with_traffic(&h2a, &a2h, 4 * ERA);                  /* four eras on */

    /* Later, every long-term secret of both guards is stolen. */
    EXPECT(session_identity((const uint8_t *)PHRASE, strlen(PHRASE), ROLE_HOST, MODE_PQ1024, &host_id));
    EXPECT(session_identity((const uint8_t *)PHRASE, strlen(PHRASE), ROLE_ACCELERATOR, MODE_PQ1024, &acc_id));
    kdf10_root(host_id.psk, run, host_id.static_ss, KDF10_HOST_TO_ACCELERATOR, root);
    kdf10_cell_key(root, ZERO32, k0, k0_salt);
    for (unsigned i = 0; i < recorded; i++) {
        unsigned flags = 0;
        cell_flags(tap.cells[i], &flags);
        if (flags & CELL_FLAG_HELLO) {
            continue;
        }
        if (i < up_at - 2) {                                /* before the link was up: the bootstrap key */
            k0_cells++;
            k0_opened += opens(tap.cells[i], k0, k0_salt, tap.position[i]);
        } else if (i > up_at) {
            if (first_data == 0) {
                first_data = i;
            }
            data_cells++;
            data_opened += opens(tap.cells[i], k0, k0_salt, tap.position[i]);
        }
    }
    EXPECT(k0_cells > 8 && k0_opened >= k0_cells - 2);      /* the thief does read the bootstrap: public keys and filler */
    EXPECT(data_cells > 16 && data_opened == 0);            /* and not one cell under an era key */
    EXPECT(opens(tap.cells[first_data + 4], era_key, era_salt, tap.position[first_data + 4]));       /* (which the right key opens) */
    /* Nor does either guard still hold that era's key, or anything it follows from. */
    bool held = false;
    for (int i = 0; i < 2; i++) {
        held = held || memory_holds(&P.g[i]->dp, sizeof P.g[i]->dp, era_key)
                    || memory_holds(&P.g[i]->fw, sizeof P.g[i]->fw, era_key);
    }
    EXPECT(!held);
    snprintf(detail, sizeof detail, "a run recorded from its first HELLO (%u cells of the host's); four eras later every "
             "long-term secret of both guards is stolen: the thief derives the bootstrap key and opens %u of %u "
             "bootstrap cells (public keys and filler), and 0 of the %u cells sealed under the first era key; that key "
             "is in neither guard's memory any more (the right key opens them, so the attempt was otherwise right)",
             recorded, k0_opened, k0_cells, data_cells);
    return PASS;
}

/*
 * A copy of the accelerator guard's whole state, and every cell key it holds or can derive: for the host's
 * cells, its two receive slots and the keys in the host's later CTs that answer key pairs it kept; for the
 * accelerator's, its two transmit slots.  The copy has no part of the guard's source of randomness.
 */
enum { COPY_KEYS_MAX = 16, COPY_ERAS = 8 };
static struct {
    guard_t  copy;
    uint8_t  keys[2][COPY_KEYS_MAX][32], salts[2][COPY_KEYS_MAX][4];
    unsigned count[2], derived, opened[2][COPY_ERAS];
    uint64_t at, last[2], switches_at[2], switches[2];
} breakin;

static void breakin_slot(int d, const key_slot_t *slot)
{
    if (slot->valid && breakin.count[d] < COPY_KEYS_MAX) {
        for (unsigned w = 0; w < 8; w++) {
            store_u32_be(breakin.keys[d][breakin.count[d]] + 4 * w, slot->key.round_keys[w]);
        }
        memcpy(breakin.salts[d][breakin.count[d]++], slot->salt, 4);
    }
}

/* Every cell sent after the copy is tried with every key the copy has by then. */
static unsigned hook_breakin(pair_t *p, int from, const uint8_t cell[CELL_WIRE_BYTES], uint8_t out[WIRE_OUT_MAX][CELL_WIRE_BYTES])
{
    const lane_t *lane = &p->g[from]->dp.tx;
    cell_plain_t  plain;
    ctrl_msg_t    msg;
    unsigned      flags = 0;
    memcpy(out[0], cell, CELL_WIRE_BYTES);
    if (!lane->cur.valid || lane->position == 0 || !cell_flags(cell, &flags) || (flags & CELL_FLAG_HELLO)) {
        return 1;
    }
    if (from == HOST && peek(HOST, cell, &plain) && plain.type == CELL_CTRL && ctrl_from_cell(&plain, &msg)
        && msg.type == CTRL_CT) {
        /* The CT names the key pair it answers (payload: its era, then j, then the CT). */
        for (unsigned i = 0; i < KEEP_DK + 1; i++) {
            uint8_t ss[32];
            if (breakin.copy.fw.schedule.dks[i].used && breakin.copy.fw.schedule.dks[i].j == load_u64_be(msg.payload + 8)
                && breakin.count[0] < COPY_KEYS_MAX
                && exchange_decaps(MODE_PQ1024, &breakin.copy.fw.schedule.dks[i].dk, msg.payload + 16,
                                   &breakin.copy.fw.id.ex, ss)) {
                kdf10_cell_key(breakin.copy.fw.root_rx, ss, breakin.keys[0][breakin.count[0]],
                               breakin.salts[0][breakin.count[0]]);
                breakin.count[0]++;
                breakin.derived++;
            }
        }
    }
    int      d   = from == HOST ? 0 : 1;
    uint64_t era = (p->ticks - breakin.at) / ERA;
    for (unsigned k = 0; k < breakin.count[d]; k++) {
        if (opens(cell, breakin.keys[d][k], breakin.salts[d][k], lane->position - 1)) {
            breakin.last[d]     = p->ticks;
            breakin.switches[d] = p->g[from]->dp.n.tx_key_switches - breakin.switches_at[d];
            breakin.opened[d][era < COPY_ERAS ? era : COPY_ERAS - 1]++;
            break;
        }
    }
    return 1;
}

static verdict_t breaking_into_a_guard(void)
{
    flow_t  h2a, a2h;
    uint8_t key[32], salt[4];
    char    eras[2][64];
    start(22);
    flow_init(&h2a, 1);
    flow_init(&a2h, 2);
    run_with_traffic(&h2a, &a2h, 2 * ERA + ERA / 3);
    memset(&breakin, 0, sizeof breakin);
    memcpy(&breakin.copy, P.g[ACC], sizeof breakin.copy);  /* the accelerator guard's whole state, copied */
    breakin_slot(0, &breakin.copy.dp.rx.cur);
    breakin_slot(0, &breakin.copy.dp.rx.next);
    breakin_slot(1, &breakin.copy.dp.tx.cur);
    breakin_slot(1, &breakin.copy.dp.tx.next);
    breakin.at             = P.ticks;
    breakin.switches_at[0] = P.g[HOST]->dp.n.tx_key_switches;
    breakin.switches_at[1] = P.g[ACC]->dp.n.tx_key_switches;

    /* Every cell of both directions for eight eras, era by era, until the copy stops opening them. */
    P.hook[HOST] = P.hook[ACC] = hook_breakin;
    run_with_traffic(&h2a, &a2h, COPY_ERAS * ERA);
    P.hook[HOST] = P.hook[ACC] = NULL;
    live_key(HOST, key, salt);

    double after[2];
    for (int d = 0; d < 2; d++) {
        after[d] = (double)(breakin.last[d] - breakin.at) / ERA;
        int at = 0;
        for (unsigned e = 0; e < COPY_ERAS; e++) {
            at += snprintf(eras[d] + at, sizeof eras[d] - (size_t)at, e == 0 ? "%u" : ", %u", breakin.opened[d][e]);
        }
    }
    EXPECT(breakin.opened[0][0] > 0 && breakin.opened[1][0] > 0);                /* the copy did hold live keys */
    EXPECT(breakin.last[0] - breakin.at < 3 * ERA && breakin.switches[0] <= 2);   /* fewer than three eras */
    EXPECT(breakin.last[1] - breakin.at < 2 * ERA && breakin.switches[1] <= 1);   /* fewer than two */
    EXPECT(breakin.derived >= 1);
    EXPECT(!memory_holds(&breakin.copy, sizeof breakin.copy, key));
    EXPECT(h2a.delivered > 100 && a2h.delivered > 100 && h2a.wrong + a2h.wrong == 0);
    snprintf(detail, sizeof detail, "the accelerator guard's whole state copied a third of the way into an era "
             "(long-term secrets, roots, key slots, the key pairs it keeps; not its source of randomness), and every "
             "cell of the next %d eras tried with every key the copy holds or derives.  The host's cells, era by era: "
             "%s opened, the last %.2f eras after the copy (%llu key changes).  The host encapsulates each next key "
             "to the newest key pair it has from the guard, so the copy derives keys from later CTs (%u) until the "
             "host answers a key pair made after the copy: under three eras.  The accelerator's cells: %s, the last "
             "%.2f eras after (%llu key change): its next key was made already, the one after from randomness the "
             "copy does not have: under two eras.  The host's last key is in none of the copy's memory",
             COPY_ERAS, eras[0], after[0], (unsigned long long)breakin.switches[0], breakin.derived, eras[1], after[1],
             (unsigned long long)breakin.switches[1]);
    return PASS;
}

/* A guard pair whose accelerator side is an impostor: `fix` edits its secrets after they are derived. */
static void start_impostor(void (*fix)(identity_t *impostor, const identity_t *real_host, const identity_t *real_acc),
                           uint32_t seed)
{
    static identity_t real_host, real_acc, fake;
    fw_config_t       h, a;
    pair_default_config(&h, ROLE_HOST);
    pair_default_config(&a, ROLE_ACCELERATOR);
    start_with(&h, &a, seed);
    EXPECT(session_identity((const uint8_t *)PHRASE, strlen(PHRASE), ROLE_HOST, MODE_PQ1024, &real_host));
    EXPECT(session_identity((const uint8_t *)PHRASE, strlen(PHRASE), ROLE_ACCELERATOR, MODE_PQ1024, &real_acc));
    EXPECT(session_identity((const uint8_t *)"somebody else", 13, ROLE_ACCELERATOR, MODE_PQ1024, &fake));
    fix(&fake, &real_host, &real_acc);
    EXPECT(guard_init(P.g[ACC], &a, &fake, test_rng_bytes, &P.rng[ACC]));
}

/* What an impostor achieved over many eras. */
typedef struct {
    uint64_t host_runs, host_opened_max, host_data_cells, tlps_through;
    bool     ever_up;
} impostor_result_t;

static void run_impostor(impostor_result_t *r, unsigned ticks)
{
    memset(r, 0, sizeof *r);
    for (unsigned t = 0; t < ticks; t++) {
        dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, 0x1000, 16, 1));
        dp_push_tlp(&P.g[ACC]->dp, tlp, test_mwr(tlp, 0x1000, 16, 2));
        pair_tick(&P);
        r->ever_up = r->ever_up || dp_link_up(&P.g[HOST]->dp);
        if (P.g[HOST]->dp.rx_opened > r->host_opened_max) {
            r->host_opened_max = P.g[HOST]->dp.rx_opened;
        }
        while (dp_pop_tlp(&P.g[HOST]->dp, got) != 0 || dp_pop_tlp(&P.g[ACC]->dp, got) != 0) {
            r->tlps_through++;
        }
    }
    r->host_runs       = P.g[HOST]->fw.runs;
    r->host_data_cells = P.g[HOST]->dp.n.tx_data;
}

static void fix_psk_only(identity_t *impostor, const identity_t *real_host, const identity_t *real_acc)
{
    (void)real_acc;
    memcpy(impostor->psk, real_host->psk, 32);              /* the pre-shared key, and nothing else that is real */
}

static verdict_t stealing_the_psk_decrypt(void)
{
    static identity_t host_id;
    uint8_t  root[32], key[32], salt[4], guess[32] = { 0 };
    unsigned cells = 0, opened = 0, opened_real = 0;
    flow_t   h2a, a2h;
    start_with(&(fw_config_t){ .role = ROLE_HOST, .era_cells = ERA, .bringup_era_cells = BRINGUP, .grace_eras = 2 },
               &(fw_config_t){ .role = ROLE_ACCELERATOR, .era_cells = ERA, .bringup_era_cells = BRINGUP, .grace_eras = 2 }, 23);
    tap.count = 0;
    P.hook[HOST] = hook_tap;
    EXPECT(pair_run_until_up(&P, UP_WITHIN));
    flow_init(&h2a, 1);
    flow_init(&a2h, 2);
    run_with_traffic(&h2a, &a2h, ERA / 2);
    EXPECT(session_identity((const uint8_t *)PHRASE, strlen(PHRASE), ROLE_HOST, MODE_PQ1024, &host_id));

    /* With the PSK and the run id (public), and guesses for the static secret: zeros, the PSK itself. */
    for (int attempt = 0; attempt < 3; attempt++) {
        const uint8_t *static_ss = attempt == 0 ? guess : attempt == 1 ? host_id.psk : host_id.static_ss;
        kdf10_root(host_id.psk, P.g[HOST]->fw.run_id, static_ss, KDF10_HOST_TO_ACCELERATOR, root);
        kdf10_cell_key(root, ZERO32, key, salt);
        for (unsigned i = 0; i < tap.count; i++) {
            unsigned flags = 0;
            cell_flags(tap.cells[i], &flags);
            if (flags & CELL_FLAG_HELLO) {
                continue;
            }
            if (attempt < 2) {
                cells += attempt == 0;
                opened += opens(tap.cells[i], key, salt, tap.position[i]);
            } else {
                opened_real += opens(tap.cells[i], key, salt, tap.position[i]);
            }
        }
    }
    EXPECT(cells > 20 && opened == 0);
    EXPECT(opened_real > 8);
    snprintf(detail, sizeof detail, "with the pre-shared key alone, %u attempts on %u recorded cells, bootstrap and "
             "era-keyed, all fail: every key also needs the static secret (the two identities and the pair secret); "
             "with it the bootstrap cells open (%u), so the attempts were otherwise right", 2 * cells, cells, opened_real);
    return PASS;
}

static verdict_t stealing_the_psk_impersonate(void)
{
    impostor_result_t r;
    start_impostor(fix_psk_only, 24);
    run_impostor(&r, 30 * ERA);
    EXPECT(!r.ever_up && r.tlps_through == 0 && r.host_data_cells == 0);
    EXPECT(r.host_opened_max == 0);                         /* not one of the impostor's cells opened */
    EXPECT(P.g[HOST]->fw.events[FW_END_K0_TOO_LONG] >= 2);
    snprintf(detail, sizeof detail, "an impostor accelerator guard holding the pre-shared key and no identity: its "
             "HELLO is answered (HELLOs are not authenticated), but none of its cells opens at the host guard (0 over "
             "%llu runs), no era is keyed, no TLP passes either way; the host guard raises the stall alarm and starts "
             "over every %d short eras", (unsigned long long)r.host_runs, 4);
    return PASS;
}

static void fix_stolen_host_key_file(identity_t *impostor, const identity_t *real_host, const identity_t *real_acc)
{
    /*
     * Everything in the host guard's key file: the PSK and the static secret (which that file's X25519
     * secret, the accelerator guard's public key and the pair secret give), and the host guard's public
     * keys.  Not in it: the accelerator guard's identity secrets, which the impostor would need.
     */
    (void)real_acc;
    memcpy(impostor->psk, real_host->psk, 32);
    memcpy(impostor->static_ss, real_host->static_ss, 32);
    x25519_base(impostor->ex.peer_pk, real_host->ex.own_sk);
    memcpy(impostor->ex.peer_kem_ek, real_host->ex.own_kem_dk + 1536, MLKEM1024_EK_BYTES);     /* dk holds its ek */
}

static verdict_t stolen_identity_and_psk(void)
{
    impostor_result_t r;
    start_impostor(fix_stolen_host_key_file, 25);
    run_impostor(&r, 30 * ERA);
    EXPECT(!r.ever_up && r.tlps_through == 0 && r.host_data_cells == 0);
    EXPECT(r.host_opened_max > 4);                          /* the bootstrap is shared: its cells do open */
    EXPECT(P.g[HOST]->fw.events[FW_END_TAG] + P.g[HOST]->fw.events[FW_END_PEER_RESTART]
           + P.g[HOST]->fw.events[FW_END_K0_TOO_LONG] >= 2);
    snprintf(detail, sizeof detail, "a thief holding the host guard's own key file poses as the accelerator guard to "
             "it: the bootstrap key follows from that file, so a run opens and control cells are exchanged (up to %llu "
             "opened in a run), but every era key also needs the accelerator guard's identity secrets: the thief's CT "
             "gives the host guard a different key than the thief has, the first cell under it fails, and the run "
             "ends (%llu runs, a denial of service); no era is keyed both ways, no TLP is read or injected",
             (unsigned long long)r.host_opened_max, (unsigned long long)r.host_runs);
    return PASS;
}

static void fix_quantum(identity_t *impostor, const identity_t *real_host, const identity_t *real_acc)
{
    /*
     * The PSK, and every X25519 secret: a quantum computer gets those from the public keys.  So the
     * impostor holds the accelerator guard's real X25519 identity.  It does not hold the pair secret
     * (nothing public determines it) or the ML-KEM identity.
     */
    uint8_t x_static[32], no_pair[32] = { 0 };
    memcpy(impostor->psk, real_host->psk, 32);
    memcpy(impostor->ex.own_sk, real_acc->ex.own_sk, 32);
    x25519_base(impostor->ex.peer_pk, real_host->ex.own_sk);
    x25519(x_static, impostor->ex.own_sk, impostor->ex.peer_pk);
    kdf10_static_secret(x_static, no_pair, impostor->static_ss);
    memcpy(impostor->ex.peer_kem_ek, real_host->ex.own_kem_dk + 1536, MLKEM1024_EK_BYTES);
}

static verdict_t quantum_adversary_active(void)
{
    impostor_result_t r;
    start_impostor(fix_quantum, 26);
    run_impostor(&r, 30 * ERA);
    EXPECT(!r.ever_up && r.tlps_through == 0 && r.host_data_cells == 0);
    EXPECT(r.host_opened_max == 0);
    snprintf(detail, sizeof detail, "the pre-shared key and every X25519 secret held (the accelerator guard's real "
             "X25519 identity included), but no key file: the bootstrap key needs the pair secret, so not one forged "
             "cell opens at the host guard (0 over %llu runs); no era is keyed, no TLP passes: reading, injecting or "
             "altering needs a guard's key file", (unsigned long long)r.host_runs);
    return PASS;
}

static verdict_t quantum_adversary_passive(void)
{
    static identity_t host_id, acc_id;
    static uint8_t    cell_under_era_key[CELL_WIRE_BYTES], ct_object[CT_OBJ_MAX_BYTES];
    static dk_t       dk;
    cell_plain_t      plain;
    ctrl_msg_t        msg;
    uint8_t           x_static[32], no_pair[32] = { 0 }, guess[32], root[32], key[32], salt[4];
    uint8_t           ee[32], es[32], se[32], kem[3][32], S[32], real_root[32];
    bool              have_ct = false, have_cell = false, have_dk = false;
    uint64_t          ct_key = 0, era_cell_position = 0;
    fw_config_t       h, a;
    pair_default_config(&h, ROLE_HOST);
    pair_default_config(&a, ROLE_ACCELERATOR);
    start_with(&h, &a, 27);
    tap.count = 0;

    /* Record the host's bootstrap cells, the CT of its first era key, and a cell under that key. */
    for (unsigned t = 0; t < UP_WITHIN + ERA && !have_cell; t++) {
        static uint8_t cell[CELL_WIRE_BYTES];
        if (dp_tx_cell(&P.g[HOST]->dp, cell)) {
            tap_record(HOST, cell);
            if (peek(HOST, cell, &plain)) {
                if (!have_ct && plain.type == CELL_CTRL && ctrl_from_cell(&plain, &msg) && msg.type == CTRL_CT) {
                    ct_key = load_u64_be(msg.payload);
                    memcpy(ct_object, msg.payload + 8, msg.length - 8);
                    have_ct = true;
                    /* (the X25519 half of the key pair it answers: what the quantum computer would compute) */
                    for (unsigned i = 0; i < KEEP_DK + 1; i++) {
                        if (P.g[ACC]->fw.schedule.dks[i].used && P.g[ACC]->fw.schedule.dks[i].j == load_u64_be(ct_object)) {
                            dk      = P.g[ACC]->fw.schedule.dks[i].dk;
                            have_dk = true;
                        }
                    }
                } else if (have_ct && P.g[HOST]->dp.tx.cur.era_key && P.g[HOST]->dp.tx.counter > 2) {
                    memcpy(cell_under_era_key, cell, sizeof cell);
                    era_cell_position = P.g[HOST]->dp.tx.position - 1;
                    have_cell = true;
                }
            }
            dp_rx_cell(&P.g[ACC]->dp, cell);
        }
        if (dp_tx_cell(&P.g[ACC]->dp, cell)) {
            dp_rx_cell(&P.g[HOST]->dp, cell);
        }
        fw_step(&P.g[HOST]->fw);
        fw_step(&P.g[ACC]->fw);
    }
    EXPECT(have_ct && have_cell && have_dk);
    EXPECT(session_identity((const uint8_t *)PHRASE, strlen(PHRASE), ROLE_HOST, MODE_PQ1024, &host_id));
    EXPECT(session_identity((const uint8_t *)PHRASE, strlen(PHRASE), ROLE_ACCELERATOR, MODE_PQ1024, &acc_id));

    /* 1. The bootstrap: the X25519 static secret is computable, the pair secret is not. */
    unsigned k0_opened = 0, k0_cells = 0;
    x25519(x_static, host_id.ex.own_sk, host_id.ex.peer_pk);
    for (int attempt = 0; attempt < 2; attempt++) {
        kdf10_static_secret(x_static, no_pair, guess);
        kdf10_root(host_id.psk, P.g[HOST]->fw.run_id, attempt == 0 ? guess : x_static, KDF10_HOST_TO_ACCELERATOR, root);
        kdf10_cell_key(root, ZERO32, key, salt);
        for (unsigned i = 0; i < tap.count; i++) {
            unsigned flags = 0;
            cell_flags(tap.cells[i], &flags);
            if ((flags & CELL_FLAG_HELLO) == 0) {
                k0_cells += attempt == 0;
                k0_opened += opens(tap.cells[i], key, salt, tap.position[i]);
            }
        }
    }
    EXPECT(k0_cells > 8 && k0_opened == 0);

    /* 2. Hand over the real root as well: the era key still needs the three ML-KEM secrets. */
    kdf10_root(host_id.psk, P.g[HOST]->fw.run_id, host_id.static_ss, KDF10_HOST_TO_ACCELERATOR, real_root);
    const uint8_t *fresh_public = ct_object + 8;            /* the CT begins with the sender's fresh X25519 key */
    x25519(ee, dk.xs, fresh_public);
    x25519(es, acc_id.ex.own_sk, fresh_public);
    x25519(se, dk.xs, acc_id.ex.peer_pk);
    memset(kem, 0, sizeof kem);
    kdf10_era_secret(ee, es, se, (const uint8_t (*)[32])kem, S);
    kdf10_cell_key(real_root, S, key, salt);
    bool without_kem = opens(cell_under_era_key, key, salt, era_cell_position);
    /* And with them (as only a holder of the ML-KEM keys can compute), the same steps open the cell. */
    bool decapsulated = exchange_decaps(MODE_PQ1024, &dk, ct_object + 8, &acc_id.ex, S);
    kdf10_cell_key(real_root, S, key, salt);
    bool with_kem = opens(cell_under_era_key, key, salt, era_cell_position);
    EXPECT(!without_kem);
    EXPECT(decapsulated && with_kem);
    snprintf(detail, sizeof detail, "the pre-shared key and every X25519 secret handed to the attacker: the bootstrap "
             "key still needs the pair secret (0 of %u bootstrap cells open); and with the run's root handed over as "
             "well, the key of era %llu still needs the three ML-KEM secrets: the cell does not open with the X25519 "
             "terms alone, and does with both (so the attempt was otherwise right)", k0_cells,
             (unsigned long long)ct_key);
    return PASS;
}

static verdict_t peer_restart(void)
{
    flow_t   h2a, a2h;
    uint8_t  old_run[KDF10_RUN_ID_BYTES];
    unsigned ticks = 0;
    start(28);
    flow_init(&h2a, 1);
    flow_init(&a2h, 2);
    run_with_traffic(&h2a, &a2h, 2 * ERA);
    memcpy(old_run, P.g[HOST]->fw.run_id, sizeof old_run);
    unsigned before = h2a.delivered + a2h.delivered;

    fw_restart(&P.g[ACC]->fw, FW_END_PROTOCOL);             /* the accelerator guard loses power and comes back */
    while (!pair_link_up(&P) && ticks < UP_WITHIN) {
        flow_send(&h2a, HOST, 2);
        pair_tick(&P);
        ticks++;
    }
    EXPECT(pair_link_up(&P) && ticks <= 2 * BRINGUP + 12);
    EXPECT(P.g[HOST]->fw.events[FW_END_PEER_RESTART] == 1 && ends(HOST) == 1);
    EXPECT(memcmp(P.g[HOST]->fw.run_id, old_run, 16) != 0 && memcmp(P.g[HOST]->fw.run_id + 16, old_run + 16, 16) != 0);
    run_with_traffic(&h2a, &a2h, 3 * ERA);
    EXPECT(h2a.wrong + a2h.wrong == 0);
    EXPECT(h2a.delivered + a2h.delivered > before + 100);
    snprintf(detail, sizeof detail, "the accelerator guard restarted: the host guard saw its new HELLO, ended its own "
             "run and joined the new one (both nonces fresh); both directions under era keys again after %u cell "
             "times (two short eras), %u writes in flight lost with the old run, then data intact both ways", ticks,
             h2a.gaps + a2h.gaps);
    return PASS;
}

/* ------------------------------------------------------------------------ */
/* At the ends: firmware, the host, the accelerator                         */
/* ------------------------------------------------------------------------ */

static verdict_t late_key(void)
{
    uint64_t most = 0;
    unsigned t;
    start(30);
    pair_run(&P, 2 * ERA + ERA / 2);
    P.fw_paused[ACC] = true;                                /* the peer's firmware stops answering */
    for (t = 0; t < 8 * ERA && ends(HOST) == 0; t++) {
        dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, 0x1000, 64, 1));
        pair_tick(&P);
        if (P.g[HOST]->dp.tx.counter > most) {
            most = P.g[HOST]->dp.tx.counter;
        }
    }
    uint64_t data_then = P.g[HOST]->dp.n.tx_data;
    pair_run(&P, ERA);
    EXPECT(P.g[HOST]->fw.events[FW_STALL] == 1 && P.g[HOST]->fw.events[FW_END_KEY_LATE] == 1);
    EXPECT(most <= 3 * (uint64_t)ERA);
    EXPECT(P.g[HOST]->dp.n.tx_data == data_then);           /* failed closed: HELLOs only, no data */
    EXPECT(!dp_link_up(&P.g[HOST]->dp));
    P.fw_paused[ACC] = false;
    expect_recovery(90);
    snprintf(detail, sizeof detail, "the peer stops confirming keys: stall alarm at the first era boundary missed, the "
             "current key kept for its grace of 2 eras and no longer (%llu cells under it, limit %d), then the sender "
             "fails closed: no data, HELLO only; the pair relinks when the peer answers again",
             (unsigned long long)most, 3 * ERA);
    return PASS;
}

static verdict_t firmware_never_replaces_a_key(void)
{
    uint64_t most = 0;
    start(31);
    pair_run(&P, ERA);
    P.fw_paused[HOST] = P.fw_paused[ACC] = true;            /* both control planes hang: nothing rotates, nothing restarts */
    for (unsigned t = 0; t < 6 * ERA; t++) {
        dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, 0x1000, 64, 1));
        pair_tick(&P);
        if (P.g[HOST]->dp.tx.cur.valid && P.g[HOST]->dp.tx.counter > most) {
            most = P.g[HOST]->dp.tx.counter;
        }
    }
    EXPECT(most == 3 * (uint64_t)ERA);                      /* (1 + grace) eras of cells, to the cell */
    EXPECT(!P.g[HOST]->dp.tx.cur.valid && !dp_link_up(&P.g[HOST]->dp));
    EXPECT(P.g[HOST]->dp.alarms & ALARM_KEY_EXHAUSTED);
    P.fw_paused[HOST] = P.fw_paused[ACC] = false;
    expect_recovery(91);
    snprintf(detail, sizeof detail, "both control planes hung with the link up: each datapath went on sealing under "
             "its key for exactly %llu cells ((1 + grace) eras), then wiped it itself and stopped carrying data: the "
             "key limit does not depend on firmware; alarm raised, new run once firmware returned",
             (unsigned long long)most);
    return PASS;
}

static verdict_t data_before_era_keys(void)
{
    fw_config_t  h, a;
    key_slot_t   k0;
    cell_plain_t plain;
    uint8_t      key[32], salt[4];
    static uint8_t cell[CELL_WIRE_BYTES];
    unsigned     refused = 0, offered = 0;
    pair_default_config(&h, ROLE_HOST);
    pair_default_config(&a, ROLE_ACCELERATOR);
    start_with(&h, &a, 32);
    while (!P.g[HOST]->dp.tx.cur.valid || !P.g[ACC]->dp.rx.cur.valid) {
        pair_tick(&P);
    }
    for (unsigned t = 0; t < BRINGUP / 2; t++) {            /* under K0: TLPs are offered and not taken */
        offered++;
        refused += !dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, 0x1000, 16, 1));
        pair_tick(&P);
    }
    EXPECT(!P.g[HOST]->dp.tx.cur.era_key && refused == offered && P.g[HOST]->dp.n.tx_data == 0);

    /* A host guard that broke the rule: a well-formed DATA cell under the real K0, with the right counter. */
    kdf10_cell_key(P.g[HOST]->fw.root_tx, ZERO32, key, salt);
    make_slot(&k0, key, salt, 0, false);
    memset(&plain, 0, sizeof plain);
    plain.type       = CELL_DATA;
    plain.used_words = (uint16_t)(test_mwr(plain.body, 0x1000, 16, 1) / 4);
    cell_seal(&k0, P.g[ACC]->dp.rx.position, &plain, cell);
    dp_rx_cell(&P.g[ACC]->dp, cell);
    fw_step(&P.g[ACC]->fw);
    EXPECT(P.g[ACC]->fw.events[FW_END_PROTOCOL] == 1);
    EXPECT(P.g[ACC]->dp.n.tlps_out == 0);
    expect_recovery(92);
    snprintf(detail, sizeof detail, "under the bootstrap key %u of %u TLPs offered were refused and no DATA cell was "
             "sent; a DATA cell sealed under the real bootstrap key, as a faulty guard might send, was refused by the "
             "receiving datapath (protocol alarm, run ended, nothing delivered): application data needs an era key at "
             "both ends", refused, offered);
    return PASS;
}

/* A guarded accelerator guard: sealed window, unseal window, a BAR the host may reach, a small cap. */
enum { SEALED = 0x80000000u, UNSEAL = 0x90000000u, RESTORE = 0xA0000000u, BAR = 0xF0000000u, CAP = 6400 };

static void start_guarded(uint32_t seed)
{
    fw_config_t h, a;
    pair_default_config(&h, ROLE_HOST);
    pair_default_config(&a, ROLE_ACCELERATOR);
    policy_guarded_default(&a.policy);
    a.policy.sealed_base               = SEALED;
    a.policy.sealed_bytes              = 256 * 4096;
    a.policy.sealed_requester          = 0x0300;
    a.policy.unseal_base               = UNSEAL;
    a.policy.unseal_bytes              = 4096;
    a.policy.restore_base              = RESTORE;
    a.policy.readable_bytes_per_era    = CAP;
    a.policy.release_intervals_per_era = 8;
    a.policy.allow_count               = 2;
    a.policy.allow[0].kinds            = TLP_MRD | TLP_MWR;
    a.policy.allow[0].base             = BAR;
    a.policy.allow[0].bytes            = 0x1000;
    a.policy.allow[1].kinds            = TLP_CPL;
    a.have_storage_key                 = true;
    kdf10_demo_storage_key((const uint8_t *)PHRASE, strlen(PHRASE), a.storage_key);
    start_with(&h, &a, seed);
    EXPECT(pair_run_until_up(&P, UP_WITHIN));
}

static verdict_t host_reads_protected_memory(void)
{
    tlp_info_t info;
    unsigned   reached = 0, refusals = 0, allowed = 0;
    start_guarded(40);
    static const uint64_t targets[] = { RESTORE, SEALED, 0x1000, BAR - 4, BAR + 0x1000, UINT64_C(0x400000000) };
    for (unsigned i = 0; i < 6; i++) {
        EXPECT(dp_push_tlp(&P.g[HOST]->dp, tlp, tlp_build_mrd(tlp, 0x0100, (uint8_t)i, targets[i], 64)));
        EXPECT(dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, targets[i], 16, i)));
    }
    EXPECT(dp_push_tlp(&P.g[HOST]->dp, tlp, tlp_build_mrd(tlp, 0x0100, 99, BAR + 0x40, 4)));       /* and one it may make */
    for (unsigned t = 0; t < 24; t++) {
        pair_tick(&P);
        size_t n;
        while ((n = dp_pop_tlp(&P.g[ACC]->dp, got)) != 0) {
            reached++;
            allowed += tlp_parse(got, n, &info) && info.kind == TLP_MRD && info.address == BAR + 0x40;
        }
        while ((n = dp_pop_tlp(&P.g[HOST]->dp, got)) != 0) {
            refusals += n == 12 && tlp_parse(got, n, &info) && info.kind == TLP_CPL && (got[6] >> 5) == 1;
        }
    }
    EXPECT(reached == 1 && allowed == 1);
    EXPECT(refusals == 6);
    EXPECT(P.g[ACC]->dp.n.filter_refused == 12 && P.g[ACC]->fw.events[FW_FILTER] >= 1);
    snprintf(detail, sizeof detail, "the host reads and writes six ranges outside the allow-list (restore target, "
             "sealed window, low memory, either side of the permitted range, above 4 GiB): none of the 12 requests "
             "reaches the accelerator; each read is answered Unsupported Request by the guard (6), each write dropped; "
             "filter alarm; the one read inside the permitted range passes");
    return PASS;
}

static verdict_t accelerator_floods_readable_output(void)
{
    uint64_t charged = 0, sent = 0, worst_excess = 0;
    unsigned violations = 0;
    start_guarded(41);
    const governor_t *g = &P.g[ACC]->dp.gov;
    const uint64_t    per_interval = CAP / 8 - RELEASE_PATTERN_CHARGE_BYTES;
    uint64_t          t0 = P.g[ACC]->dp.cell_times / g->interval_cells, tokens0 = g->tokens;
    static uint8_t    payload[1024];
    for (unsigned t = 0; t < 60 * ERA; t++) {
        for (unsigned k = 0; k < 4; k++) {                  /* completions, interrupts, writes outside the window: all it can */
            unsigned kind = (unsigned)(sent % 3), words = 1 + (unsigned)(sent * 7) % 250;
            fill_pattern(payload, 4 * words, (uint32_t)sent);
            unsigned n = kind == 0 ? tlp_build_cpld(tlp, 0x0300, 0x0100, (uint8_t)sent, payload, 4 * words)
                       : kind == 1 ? tlp_build_mwr(tlp, 0x0300, (uint8_t)sent, 0xFEE00000, payload, 4)
                                   : tlp_build_mwr(tlp, 0x0300, (uint8_t)sent, 0x20000000 + 4096 * (sent % 16), payload, 4 * words);
            if (g->held.used < 300000 && dp_push_tlp(&P.g[ACC]->dp, tlp, n)) {
                sent++;
            }
        }
        pair_tick(&P);
        size_t n;
        while ((n = dp_pop_tlp(&P.g[HOST]->dp, got)) != 0) {
            charged += n + READABLE_TLP_CHARGE_BYTES;
        }
        uint64_t allowed = tokens0 + (P.g[ACC]->dp.cell_times / g->interval_cells - t0) * per_interval;
        if (charged > allowed) {
            violations++;
            worst_excess = charged - allowed > worst_excess ? charged - allowed : worst_excess;
        }
    }
    uint64_t intervals = P.g[ACC]->dp.cell_times / g->interval_cells - t0;
    EXPECT(violations == 0);
    EXPECT(charged * 10 >= intervals * per_interval * 9);
    EXPECT(sent * 100 > P.g[ACC]->dp.n.readable_tlps * 150);
    EXPECT(P.g[ACC]->fw.events[FW_CAP] >= 1);
    snprintf(detail, sizeof detail, "an accelerator offering all the readable output it can for 60 eras (%llu TLPs: "
             "completions, interrupts, writes outside the window): %llu TLPs left, %llu bytes with their charges, against "
             "a bound of %llu bytes (cap %d bytes per era, less the release pattern's charge); the bound held at every cell "
             "time and was %llu %% used; cap alarm raised; the rest waits in order",
             (unsigned long long)sent, (unsigned long long)P.g[ACC]->dp.n.readable_tlps, (unsigned long long)charged,
             (unsigned long long)(tokens0 + intervals * per_interval), CAP,
             (unsigned long long)(charged * 100 / (tokens0 + intervals * per_interval)));
    return PASS;
}

/* What the host sees of one burst of sealed output: for each TLP, its length, address, requester and tag. */
typedef struct {
    unsigned count;
    uint64_t shape_hash;
    unsigned plaintext_found;
} view_t;

static void sealed_burst(view_t *view, uint32_t seed, const uint8_t *secret)
{
    static uint8_t payload[4096];
    tlp_info_t     info;
    sha256_t       h;
    uint8_t        digest[32];
    start_guarded(42);                                      /* the same run both times: same nonces, same clock */
    memset(view, 0, sizeof *view);
    sha256_init(&h);
    /* 24 writes whose sizes and addresses spell out the secret, 3 bits a write. */
    for (unsigned i = 0; i < 24; i++) {
        unsigned bits  = (secret[i / 8] >> (i % 8)) & 7;
        unsigned bytes = 64 * (1 + bits);
        fill_pattern(payload, bytes, seed + i);
        EXPECT(dp_push_tlp(&P.g[ACC]->dp, tlp, tlp_build_mwr(tlp, 0x0300 + bits, (uint8_t)bits,
                                                              SEALED + 0x10000ull * bits + 0x100 * i, payload, bytes)));
    }
    for (unsigned t = 0; t < 3 * ERA; t++) {
        pair_tick(&P);
        size_t n;
        while ((n = dp_pop_tlp(&P.g[HOST]->dp, got)) != 0) {
            uint8_t line[32] = { 0 };
            EXPECT(tlp_parse(got, n, &info));
            store_u64_be(line, n);
            store_u64_be(line + 8, info.address);
            store_u16_be(line + 16, info.requester_id);
            line[18] = info.tag;
            store_u32_be(line + 20, t);                     /* and when it arrived */
            memcpy(line + 24, got, 8);                      /* and the first header bytes */
            sha256_update(&h, line, sizeof line);
            sha256_update(&h, got + info.header_bytes + 32, 8);     /* and the record's sequence number */
            view->count++;
            fill_pattern(payload, 64, seed + view->count - 1);
            view->plaintext_found += contains(got, n, payload, 64);
        }
    }
    sha256_final(&h, digest);
    view->shape_hash = load_u64_be(digest);
}

static verdict_t signalling_through_sealed_traffic(void)
{
    static const uint8_t secret_a[3] = { 0x00, 0x00, 0x00 }, secret_b[3] = { 0xA7, 0x3C, 0xE1 };
    view_t a, b;
    sealed_burst(&a, 500, secret_a);
    sealed_burst(&b, 900, secret_b);
    EXPECT(a.count == 24 && b.count == 24);
    EXPECT(a.shape_hash == b.shape_hash);                   /* length, address, requester, tag, timing, sequence: all equal */
    EXPECT(a.plaintext_found == 0 && b.plaintext_found == 0);
    EXPECT(P.g[ACC]->dp.n.cap_waits == 0);
    snprintf(detail, sizeof detail, "an accelerator spelling out secret bits in the sizes, addresses, requester ids and "
             "tags of 24 writes into the sealed window, against 24 writes spelling zeros: the host "
             "sees the same thing both times, 24 records of %d bytes at the window's next addresses, one requester id, "
             "tag 0, arriving at the same cell times (the two views hash alike); the data appears in neither; what "
             "remains is how many records each release interval carries, which the cap is charged for",
             SEAL_RECORD_BYTES);
    return PASS;
}

static verdict_t tampering_with_sealed_records(void)
{
    static uint8_t records[3][SEAL_RECORD_BYTES], forged[SEAL_RECORD_BYTES], payload[256];
    tlp_info_t     info;
    unsigned       have = 0, restored = 0;
    start_guarded(43);
    for (unsigned i = 0; i < 3; i++) {
        fill_pattern(payload, sizeof payload, 60 + i);
        EXPECT(dp_push_tlp(&P.g[ACC]->dp, tlp, tlp_build_mwr(tlp, 0x0300, 0, SEALED + 0x1000 * i, payload, sizeof payload)));
    }
    for (unsigned t = 0; t < ERA && have < 3; t++) {
        pair_tick(&P);
        while (have < 3 && dp_pop_tlp(&P.g[HOST]->dp, got) != 0) {
            memcpy(records[have++], got + 12, SEAL_RECORD_BYTES);
        }
    }
    EXPECT(have == 3);

    unsigned offered = 0;
#define OFFER(bytes) do { EXPECT(dp_push_tlp(&P.g[HOST]->dp, tlp, tlp_build_mwr(tlp, 0x0100, 0, UNSEAL, (bytes), SEAL_RECORD_BYTES))); offered++; } while (0)
    memcpy(forged, records[0], sizeof forged); forged[2000] ^= 1;                       OFFER(forged);  /* one bit of the data   */
    memcpy(forged, records[0], sizeof forged); forged[39] ^= 1;                         OFFER(forged);  /* the sequence number   */
    memcpy(forged, records[0], sizeof forged); memcpy(forged + 40, records[1] + 40, 4056); OFFER(forged);  /* another record's body */
    memcpy(forged, records[1], sizeof forged); forged[SEAL_RECORD_BYTES - 1] ^= 0x80;    OFFER(forged);  /* the tag               */
    memcpy(forged, records[2], sizeof forged); forged[5] ^= 1;                          OFFER(forged);  /* the run it claims     */
    test_rng_bytes(&P.traffic, forged, sizeof forged);                                  OFFER(forged);  /* made up from nothing  */
    OFFER(records[2]);                                                                                  /* and a genuine one     */
#undef OFFER
    for (unsigned t = 0; t < 32; t++) {
        pair_tick(&P);
        size_t n;
        while ((n = dp_pop_tlp(&P.g[ACC]->dp, got)) != 0) {
            fill_pattern(payload, sizeof payload, 62);
            restored += n == 12 + sizeof payload && tlp_parse(got, n, &info) && info.address == RESTORE + 0x2000
                     && memcmp(got + 12, payload, sizeof payload) == 0;
            EXPECT(restored == 1);
        }
    }
    EXPECT(restored == 1);
    EXPECT(P.g[ACC]->dp.n.unseal_failures == offered - 1);
    EXPECT(P.g[ACC]->fw.events[FW_UNSEAL] >= 1);
    snprintf(detail, sizeof detail, "the host offers %u records for restore: six it altered (a data bit, the sequence "
             "number, a body spliced from another record, the tag, the run id, one made up) and one genuine; the six "
             "are refused and nothing of them reaches the accelerator; the genuine one is restored to the offset it "
             "was sealed from", offered);
    return PASS;
}

/*
 * An accelerator that signals by when it takes TLPs from its guard: it takes them only in the cell times
 * whose secret bit is 1.  What the host sees, one entry per cell time:
 *
 *   refusals   it sends one read per cell time that the allow-list refuses, and counts the refusals that
 *              arrive;
 *   credit     it keeps its guard's queue full of permitted 4 KiB writes, and notes whether its guard
 *              takes one more.
 *
 * Were refusals made, or credit returned, as the accelerator takes TLPs, the host would read the bits
 * off either.  They are made and returned as TLPs arrive (PROTOCOL-guard.md 5.3, 6.4).
 */
enum { SIGNAL_BITS = 1000, SIGNAL_FILL = 300, SIGNAL_LAGS = 8 };

static void taking_view(bool credit, const uint8_t *secret, uint8_t *view, uint64_t *lost)
{
    tlp_info_t info;
    start_guarded(credit ? 45 : 44);                        /* the same run for every secret: same nonces, same clock */
    if (credit) {
        for (unsigned t = 0; t < SIGNAL_FILL; t++) {        /* the accelerator takes nothing yet */
            while (dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, BAR, 1024, t))) {
            }
            pair_tick(&P);
        }
    }
    for (unsigned t = 0; t < SIGNAL_BITS + SIGNAL_LAGS; t++) {
        bool bit = t < SIGNAL_BITS && secret[t] != 0;
        if (!credit) {
            EXPECT(dp_push_tlp(&P.g[HOST]->dp, tlp, tlp_build_mrd(tlp, 0x0100, (uint8_t)t, 0x1000, 1)));
        }
        if (bit && credit) {
            (void)dp_pop_tlp(&P.g[ACC]->dp, got);          /* one write */
        }
        while (bit && !credit && dp_pop_tlp(&P.g[ACC]->dp, got) != 0) {
        }
        pair_tick(&P);
        if (credit) {
            view[t] = dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, BAR, 1024, t));
        } else {
            size_t n;
            view[t] = 0;
            while ((n = dp_pop_tlp(&P.g[HOST]->dp, got)) != 0) {
                view[t] += n == 12 && tlp_parse(got, n, &info) && info.kind == TLP_CPL && (got[6] >> 5) == 1;
            }
        }
    }
    EXPECT(P.g[ACC]->dp.n.readable_tlps == 0 && P.g[ACC]->dp.n.tlps_in == 0);         /* the accelerator sent nothing */
    EXPECT(ends(HOST) + ends(ACC) == 0);
    *lost = P.g[ACC]->dp.n.inbound_dropped;
}

/* The most bits of the secret the host's view matches, at the best of SIGNAL_LAGS lags. */
static unsigned recovered(const uint8_t *secret, const uint8_t *view)
{
    unsigned best = 0;
    for (unsigned lag = 0; lag < SIGNAL_LAGS; lag++) {
        unsigned agree = 0;
        for (unsigned t = 0; t < SIGNAL_BITS; t++) {
            agree += (secret[t] != 0) == (view[t + lag] != 0);
        }
        best = agree > best ? agree : best;
    }
    return best;
}

static verdict_t signalling_by_when_tlps_are_taken(void)
{
    static uint8_t secret[SIGNAL_BITS], inverse[SIGNAL_BITS], view[2][SIGNAL_BITS + SIGNAL_LAGS];
    unsigned       bits[2], inverse_bits[2], differ[2], seen[2] = { 0, 0 };
    uint64_t       lost[2];
    test_rng_t     rng;
    test_rng_seed(&rng, "secret", 46);
    test_rng_bytes(&rng, secret, sizeof secret);
    for (unsigned t = 0; t < SIGNAL_BITS; t++) {
        secret[t] &= 1;
        inverse[t] = secret[t] ^ 1;
    }
    for (int c = 0; c < 2; c++) {                           /* refusals, then credit */
        taking_view(c == 1, secret, view[0], &lost[c]);
        taking_view(c == 1, inverse, view[1], &lost[c]);
        bits[c]         = recovered(secret, view[0]);
        inverse_bits[c] = recovered(inverse, view[1]);
        differ[c]       = 0;
        for (unsigned t = 0; t < SIGNAL_BITS + SIGNAL_LAGS; t++) {
            differ[c] += view[0][t] != view[1][t];
            seen[c]   += view[0][t];
        }
    }
    EXPECT(differ[0] == 0 && differ[1] == 0);               /* the host sees the same whatever the bits */
    for (int c = 0; c < 2; c++) {                           /* chance, for the secret and for its inverse alike */
        EXPECT(bits[c] < SIGNAL_BITS * 6 / 10 && inverse_bits[c] < SIGNAL_BITS * 6 / 10);
    }
    EXPECT(seen[0] >= SIGNAL_BITS && seen[1] >= SIGNAL_BITS * 9 / 10);              /* answered; writes keep moving */
    EXPECT(lost[1] > 0);
    snprintf(detail, sizeof detail, "an accelerator takes TLPs from its guard only in the cell times whose secret bit "
             "is 1, %d bits, sending nothing; then again with every bit inverted.  Refusals: the host sends one "
             "refused read per cell time and gets %u refusals, at the same cell times both times (%u differences); "
             "read at the best of %d lags they match %u bits of the secret and %u of its inverse: chance.  Credit: the "
             "host keeps its guard's queue full of permitted 4 KiB writes; its guard takes %u, at the same cell times "
             "both times (%u differences): %u and %u bits.  Refusals are made, and credit returned, as TLPs arrive, "
             "never as the accelerator takes them.  The price: %llu writes the accelerator had no room for were lost "
             "at its guard",
             SIGNAL_BITS, seen[0], differ[0], SIGNAL_LAGS, bits[0], inverse_bits[0], seen[1], differ[1], bits[1],
             inverse_bits[1], (unsigned long long)lost[1]);
    return PASS;
}

/* ------------------------------------------------------------------------ */
/* Everything at once                                                       */
/* ------------------------------------------------------------------------ */

static struct {
    test_rng_t rng;
    unsigned   per_thousand;
    unsigned   counts[A_KINDS];
} live;

static unsigned hook_live(pair_t *p, int from, const uint8_t cell[CELL_WIRE_BYTES], uint8_t out[WIRE_OUT_MAX][CELL_WIRE_BYTES])
{
    (void)p; (void)from;
    memcpy(out[0], cell, CELL_WIRE_BYTES);
    if (test_rng_u32(&live.rng) % 1000 >= live.per_thousand) {
        return 1;
    }
    attack_t kind = (attack_t)(test_rng_u32(&live.rng) % A_REORDER);
    live.counts[kind]++;
    switch (kind) {
    case A_JUNK:
        test_rng_bytes(&live.rng, out[1], CELL_WIRE_BYTES);
        return 2;
    case A_FORGE:
        memcpy(out[1], cell, CELL_TLP_HEADER_BYTES);
        test_rng_bytes(&live.rng, out[1] + CELL_TLP_HEADER_BYTES, CELL_SEALED_BYTES);
        return 2;
    case A_CORRUPT:
        out[0][test_rng_u32(&live.rng) % CELL_WIRE_BYTES] ^= 0x04;
        return 1;
    case A_DROP:
        return 0;
    default:
        memcpy(out[1], cell, CELL_WIRE_BYTES);
        return 2;
    }
}

static verdict_t live_attack(void)
{
    flow_t h2a, a2h;
    start(50);
    memset(&live, 0, sizeof live);
    test_rng_seed(&live.rng, "live", 1);
    live.per_thousand = 4;                                  /* about one cell in 250, on both directions */
    flow_init(&h2a, 1);
    flow_init(&a2h, 2);
    P.hook[HOST] = P.hook[ACC] = hook_live;
    run_with_traffic(&h2a, &a2h, 200 * ERA);
    unsigned total = 0;
    for (unsigned k = 0; k < A_KINDS; k++) {
        total += live.counts[k];
    }
    uint64_t runs = P.g[HOST]->fw.runs;
    EXPECT(total > 60 && live.counts[A_JUNK] && live.counts[A_FORGE] && live.counts[A_CORRUPT] && live.counts[A_DROP]
           && live.counts[A_REPEAT]);
    EXPECT(h2a.wrong == 0 && a2h.wrong == 0);
    EXPECT(h2a.delivered > 1000 && a2h.delivered > 1000);
    EXPECT(runs > 10);
    expect_recovery(95);
    snprintf(detail, sizeof detail, "both directions under interference for 200 eras (injected %u, forged %u, altered "
             "%u, dropped %u, repeated %u): %llu runs; %u + %u writes delivered, every one intact and in order, 0 "
             "altered, repeated or misplaced; %u lost with the runs that ended; link up and data intact once it stopped",
             live.counts[A_JUNK], live.counts[A_FORGE], live.counts[A_CORRUPT], live.counts[A_DROP],
             live.counts[A_REPEAT], (unsigned long long)runs, h2a.delivered, a2h.delivered, h2a.gaps + a2h.gaps);
    return PASS;
}

/* ------------------------------------------------------------------------ */

/*
 * The scenarios in three groups, as in guard/README.md.  An entry with no `run` is a group's
 * heading.  `new` marks the scenarios that have no counterpart in the edge link's suite.  Every
 * scenario seeds its own pair, so the order does not change a result.
 */
static const struct {
    const char *name;
    verdict_t (*run)(void);
    bool        new;
} SCENARIOS[] = {
    { "On the tunnel hop: an interposer between the two guards", NULL, false },
    { "Reading the traffic",                        reading_the_traffic, false },
    { "Watching cell size and volume",              watching_size_and_volume, false },
    { "Send rate independent of data",              send_rate_independent_of_data, false },
    { "Injecting random cells",                     injecting_random_cells, false },
    { "Forging with a genuine header",              forging_genuine_header, false },
    { "Corrupting cells",                           corrupting_cells, false },
    { "Dropping cells",                             dropping_cells, false },
    { "Replaying cells",                            replaying_cells, false },
    { "Reordering cells",                           reordering_cells, false },
    { "Dropping the cells before a key change",     dropping_cells_before_a_key_change, true },
    { "Delaying the stream",                        delaying_the_stream, false },
    { "Replaying a recorded earlier run",           replaying_an_earlier_run, false },
    { "Injecting HELLOs",                           injecting_hellos, true },
    { "Reflecting cells at their sender",           reflecting_cells, true },
    { "Live attack, both directions",               live_attack, false },
    { "With keys: stolen secrets, a copied guard, a quantum computer", NULL, false },
    { "Recording now, decrypting later",            recording_now_decrypting_later, false },
    { "Breaking into a guard",                      breaking_into_a_guard, false },
    { "Stealing the pre-shared key (decrypt)",      stealing_the_psk_decrypt, false },
    { "Stealing the pre-shared key (impersonate)",  stealing_the_psk_impersonate, false },
    { "Stolen identity key + pre-shared key",       stolen_identity_and_psk, false },
    { "Quantum adversary + leaked pre-shared key",  quantum_adversary_passive, false },
    { "Quantum adversary + leaked pre-shared key (active)", quantum_adversary_active, false },
    { "Peer restart",                               peer_restart, false },
    { "At the ends: the guards' own firmware, the host, the accelerator", NULL, false },
    { "Late key",                                   late_key, true },
    { "Firmware that never replaces a key",         firmware_never_replaces_a_key, true },
    { "Data before era keys",                       data_before_era_keys, true },
    { "Host reads protected memory",                host_reads_protected_memory, true },
    { "Accelerator floods readable output",         accelerator_floods_readable_output, true },
    { "Signalling through sealed traffic",          signalling_through_sealed_traffic, true },
    { "Signalling by when TLPs are taken",          signalling_by_when_tlps_are_taken, true },
    { "Tampering with sealed records",              tampering_with_sealed_records, true },
};

/* Prints `text` in lines of at most `width` characters, each indented by `indent`, breaking at spaces. */
static void print_wrapped(const char *text, int indent, size_t width)
{
    const char *p = text;
    for (;;) {
        while (*p == ' ') {
            p++;
        }
        if (*p == '\0') {
            return;
        }
        size_t take = strlen(p);
        if (take > width) {
            take = width;
            while (take > 0 && p[take] != ' ') {
                take--;
            }
            if (take == 0) {
                take = width;                                   /* one word longer than a line */
            }
        }
        printf("%*s%.*s\n", indent, "", (int)take, p);
        p += take;
    }
}

int main(int argc, char **argv)
{
    unsigned    ran = 0, failures = 0, gaps = 0;
    const char *group = NULL;
    (void)checks_failed;
    printf("=== THREAT SUITE - the guard (protocol version 10, X25519 + ML-KEM-1024, AES-256-GCM) ===\n");
    printf("One scenario per adversary capability.  PASS: the stated outcome was measured.  GAP: a weakness\n"
           "the specification documents.  FAIL: an outcome other than the one stated.  [new]: no counterpart\n"
           "in the edge link's suite.\n");
    for (size_t i = 0; i < sizeof SCENARIOS / sizeof SCENARIOS[0]; i++) {
        if (SCENARIOS[i].run == NULL) {
            group = SCENARIOS[i].name;
            continue;
        }
        bool wanted = argc == 1;
        for (int a = 1; a < argc; a++) {
            wanted = wanted || strstr(SCENARIOS[i].name, argv[a]) != NULL;
        }
        if (!wanted) {
            continue;
        }
        if (group != NULL) {
            printf("\n--- %s\n", group);
            group = NULL;
        }
        failed    = false;
        detail[0] = '\0';
        verdict_t v = SCENARIOS[i].run();
        if (failed) {
            v = FAIL;
        }
        printf("\n  %s  %s%s\n", v == PASS ? "PASS" : v == GAP ? "GAP " : "FAIL", SCENARIOS[i].name,
               SCENARIOS[i].new ? "  [new]" : "");
        print_wrapped(v == FAIL ? why : detail, 8, 92);
        fflush(stdout);
        ran++;
        failures += v == FAIL;
        gaps     += v == GAP;
    }
    if (P.g[HOST] != NULL) {
        pair_stop(&P);
    }
    printf("\n  -> %u scenarios, %u unexpected failures, %u documented gaps\n", ran, failures, gaps);
    return failures == 0 ? 0 : 1;
}
