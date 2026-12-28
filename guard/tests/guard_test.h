/*
 * guard_test.h -- what the guard's test programs share, on top of the
 * primitives' harness (test_main.h): key slots made by hand, digests for
 * comparing against the Python reference, and a guard pair joined by a wire
 * the test controls.
 *
 * The pair runs both guards in this process, one cell time per tick, with
 * all randomness from a seeded generator: a failing test fails the same way
 * every time.  Each direction of the wire has a hook that sees every cell
 * and decides what arrives: that is where the threat scenarios drop,
 * alter, repeat, reorder and inject.
 *
 * Firmware takes time (fw_delay_t below).  In a guard the datapath sends a
 * cell every cell time while the firmware, on a slow core, spends
 * milliseconds on each era's ML-KEM work; what it does lands that much
 * later.  The pair models this by default, so no test passes only because
 * the firmware answered in zero cell times.
 */

#ifndef GUARD_TEST_H
#define GUARD_TEST_H

#include "test_main.h"

#include "bytes.h"
#include "datapath.h"
#include "fw.h"
#include "guard.h"
#include "kdf.h"
#include "sha256.h"

/**
 * Fills a key slot as csr_slot_write would, but with header flags of the test's choosing.
 *
 * @param slot     the slot
 * @param key      the 32-byte cell key
 * @param salt     its 4-byte nonce salt
 * @param flags    CELL_FLAG_EPOCH and CELL_FLAG_DIRECTION bits
 * @param era_key  true for an era key, false for K0
 */
static inline void make_slot(key_slot_t *slot, const uint8_t key[32], const uint8_t salt[4], unsigned flags,
                             bool era_key)
{
    memset(slot, 0, sizeof *slot);
    aes256gcm_init(&slot->key, key);
    memcpy(slot->salt, salt, 4);
    slot->flags   = (uint8_t)flags;
    slot->era_key = era_key;
    slot->valid   = true;
}

/**
 * Checks that SHA-256 of `length` bytes of `data` is the 32 bytes `want`: how sealed cells are
 * compared with the Python's.
 */
#define CHECK_SHA256(data, length, want)                                       \
    do {                                                                       \
        uint8_t digest_[32];                                                   \
        sha256((const uint8_t *)(data), (length), digest_);                    \
        CHECK_BYTES(digest_, (want), 32);                                      \
    } while (0)

/* ------------------------------------------------------------------------ */
/* A seeded generator: SHA-256 in counter mode                              */
/* ------------------------------------------------------------------------ */

typedef struct {
    uint8_t  seed[32];
    uint64_t counter;
} test_rng_t;

/**
 * Seeds a generator from a label and a number, and from the run's seed unless the inputs are
 * fixed (test_seed.h): a test's draws differ from run to run, and TEST_SEED repeats them.
 *
 * @param rng     the generator
 * @param label   names the stream, so streams with one number differ
 * @param number  the test's seed
 */
static inline void test_rng_seed(test_rng_t *rng, const char *label, uint32_t number)
{
    sha256_t h;
    uint8_t  n[4];
    store_u32_be(n, number);
    sha256_init(&h);
    sha256_update(&h, (const uint8_t *)label, strlen(label));
    sha256_update(&h, n, 4);
    uint64_t run = test_seed_or_zero();
    if (run != 0) {
        uint8_t r[8];
        store_u64_be(r, run);
        sha256_update(&h, r, 8);
    }
    sha256_final(&h, rng->seed);
    rng->counter = 0;
}

/**
 * Draws bytes from a generator; an fw_random_fn.
 *
 * @param context  the generator (test_rng_t *)
 * @param out      receives the bytes
 * @param length   how many
 */
static inline void test_rng_bytes(void *context, uint8_t *out, size_t length)
{
    test_rng_t *rng = context;
    while (length > 0) {
        uint8_t  block[32], input[40];
        size_t   take = length < 32 ? length : 32;
        memcpy(input, rng->seed, 32);
        store_u64_be(input + 32, rng->counter++);
        sha256(input, sizeof input, block);
        memcpy(out, block, take);
        out    += take;
        length -= take;
    }
}

/**
 * Draws a 32-bit number from a generator.
 *
 * @param rng  the generator
 * @return the number
 */
static inline uint32_t test_rng_u32(test_rng_t *rng)
{
    uint8_t b[4];
    test_rng_bytes(rng, b, 4);
    return load_u32_be(b);
}

/* ------------------------------------------------------------------------ */
/* A guard pair                                                             */
/* ------------------------------------------------------------------------ */

enum { HOST = 0, ACC = 1, WIRE_OUT_MAX = 4 };

/*
 * How long the firmware takes, in cell times.
 *
 * The firmware runs one pass of its loop (fw_step) after another.  A pass reads the alarms, the
 * clock and what has arrived when it starts, and does what is cheap at once: arming a key at an era
 * boundary, restarting a run.  Then it computes, and what it computed reaches the peer only when
 * the pass ends: the control messages it queued (EK, CT, READY, POLICY) are held back until then,
 * and the next pass starts no earlier.  Meanwhile both datapaths send a cell every cell time.
 *
 * A pass costs `poll`, plus, read off the messages it queued:
 *
 *   keypair    for each EK: a key pair made, X25519 + ML-KEM-1024 (each era, and era 0 of a run)
 *   encaps     for each CT: a CT made for the peer's EK
 *   ct_open    for each READY: the peer's CT decapsulated
 *
 * Everything that crosses to the peer goes through those messages, so they carry the delay.  Key
 * slots are written at the start of the pass, early, which changes nothing: a receive key is used
 * only once the peer arms it, after READY, and a transmit key only once READY has come back.  A CT
 * that fails to open costs `poll` only.  Messages held across a restart are dropped with the run.
 *
 * All zero is the lockstep of a firmware with no cost: one pass per cell time, nothing held.
 */
typedef struct {
    uint32_t poll, keypair, encaps, ct_open;
} fw_delay_t;

/*
 * FW_US_*: the default firmware's cost in microseconds.  It just meets SPEC/PROTOCOL-guard.md
 * section 4.3: one era's exchange (key pair + encapsulation + decapsulation) within a quarter of a
 * short era, 3.9 ms at the default BRINGUP_ERA_DIVISOR of 64.  test_firmware_delay checks the limit.
 *
 * The split follows bench_guard section 2 on an Apple M3 Pro with the in-house code (BACKEND=src):
 * key pair 1.1 ms, encapsulation 3.1 ms, decapsulation 2.4 ms.  The default is about 1.6 times faster
 * than that; the default build (vendored X25519) is several times faster again.  A slow target core
 * may need optimized code or an ML-KEM engine to meet it.
 */
enum {
    FW_US_POLL    = 50,
    FW_US_KEYPAIR = 700,
    FW_US_ENCAPS  = 1800,
    FW_US_CT_OPEN = 1400
};

/**
 * Converts microseconds to cell times, with the era taken as one second.  Rounded up, so no work is
 * free at the short eras the tests use, where the delay is overstated: the safe side.
 *
 * @param us         the time in microseconds
 * @param era_cells  cell times per era
 * @return the time in cell times
 */
static inline uint32_t fw_delay_cells(uint32_t us, uint32_t era_cells)
{
    return (uint32_t)(((uint64_t)us * era_cells + 999999) / 1000000);
}

/**
 * Sets the default firmware's cost (FW_US_*) at a given era length.
 *
 * @param d          receives the cost
 * @param era_cells  cell times per era
 */
static inline void fw_delay_default(fw_delay_t *d, uint32_t era_cells)
{
    d->poll    = fw_delay_cells(FW_US_POLL, era_cells);
    d->keypair = fw_delay_cells(FW_US_KEYPAIR, era_cells);
    d->encaps  = fw_delay_cells(FW_US_ENCAPS, era_cells);
    d->ct_open = fw_delay_cells(FW_US_CT_OPEN, era_cells);
}

struct pair;

/*
 * A wire hook: `cell` left guard `from` this cell time.  The hook writes the cells that arrive at
 * the other guard, in order, into `out` and returns how many (0 drops it; the default is the cell
 * itself).
 */
typedef unsigned (*wire_hook_t)(struct pair *p, int from, const uint8_t cell[CELL_WIRE_BYTES],
                                uint8_t out[WIRE_OUT_MAX][CELL_WIRE_BYTES]);

typedef struct pair {
    guard_t     *g[2];                  /* HOST, ACC                                                  */
    test_rng_t   rng[2], traffic;
    wire_hook_t  hook[2];               /* per sending guard                                          */
    void        *hook_context;
    bool         fw_paused[2];          /* a guard whose firmware has stopped running                 */
    fw_delay_t   fw_delay[2];           /* what its firmware's work costs; fw_delay_default at start  */
    uint64_t     fw_due[2];             /* the tick the pass under way ends                           */
    uint64_t     fw_passes[2];          /* passes run (fw_step calls)                                 */
    unsigned     fw_held[2];            /* control messages it queued, held until then                */
    ctrl_msg_t   fw_held_msg[2][CTRL_QUEUE_SLOTS];
    uint8_t      fw_held_run[2][KDF10_RUN_ID_BYTES];     /* the run they belong to                    */
    uint64_t     ticks;
    uint64_t     events[2][FW_EVENTS];  /* a copy of each firmware's counts, for convenience          */
    const char  *passphrase;
} pair_t;

/**
 * Sets the configuration most tests use: short eras, so a test of many eras takes milliseconds, and
 * the wire policy.
 *
 * @param cfg   receives the configuration
 * @param role  ROLE_HOST or ROLE_ACCELERATOR
 */
static inline void pair_default_config(fw_config_t *cfg, role_t role)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->role              = role;
    cfg->era_cells         = 64;
    cfg->bringup_era_cells = 16;
    cfg->grace_eras        = 2;
    policy_wire(&cfg->policy);
}

/**
 * Builds a pair from a passphrase and powers both guards on, with the default firmware delay.
 *
 * The guards are allocated (each is about 3 MiB); call pair_stop afterwards, even on failure.
 *
 * @param p           the pair
 * @param host_cfg    the host guard's configuration
 * @param acc_cfg     the accelerator guard's configuration
 * @param passphrase  what both guards' identities are derived from
 * @param seed        seeds every generator of the pair
 * @return false if an allocation, an identity or a configuration failed
 */
static inline bool pair_start(pair_t *p, const fw_config_t *host_cfg, const fw_config_t *acc_cfg,
                              const char *passphrase, uint32_t seed)
{
    identity_t id;
    bool       ok = true;
    memset(p, 0, sizeof *p);
    p->passphrase = passphrase;
    test_rng_seed(&p->traffic, "traffic", seed);
    for (int i = 0; i < 2; i++) {
        const fw_config_t *cfg = i == HOST ? host_cfg : acc_cfg;
        p->g[i] = calloc(1, sizeof *p->g[i]);
        test_rng_seed(&p->rng[i], i == HOST ? "host" : "accelerator", seed);
        ok = ok && p->g[i] != NULL
          && session_identity((const uint8_t *)passphrase, strlen(passphrase), cfg->role, MODE_PQ1024, &id)
          && guard_init(p->g[i], cfg, &id, test_rng_bytes, &p->rng[i]);
        fw_delay_default(&p->fw_delay[i], cfg->era_cells);
    }
    secure_zero(&id, sizeof id);
    return ok;
}

/**
 * Frees both guards.
 *
 * @param p  the pair
 */
static inline void pair_stop(pair_t *p)
{
    free(p->g[HOST]);
    free(p->g[ACC]);
    p->g[HOST] = p->g[ACC] = NULL;
}

/**
 * Runs guard i's firmware for this tick (fw_delay_t).  When the pass under way ends, the messages it
 * queued go to the datapath and the next pass runs; what that one queues is taken back out of the
 * datapath and held for the pass's cost.  Called by pair_tick.
 *
 * @param p  the pair
 * @param i  HOST or ACC
 */
static inline void pair_fw_run(pair_t *p, int i)
{
    datapath_t       *dp = &p->g[i]->dp;
    fw_t             *fw = &p->g[i]->fw;
    const fw_delay_t *d  = &p->fw_delay[i];

    if (p->ticks < p->fw_due[i]) {
        return;
    }
    if (p->fw_held[i] > 0) {
        unsigned sent = 0;
        if (memcmp(p->fw_held_run[i], fw->run_id, KDF10_RUN_ID_BYTES) == 0) {   /* else gone with its run */
            while (sent < p->fw_held[i] && csr_ctrl_send(dp, &p->fw_held_msg[i][sent])) {
                sent++;
            }
            if (sent < p->fw_held[i]) {                         /* the queue is full: the rest next tick */
                memmove(p->fw_held_msg[i], p->fw_held_msg[i] + sent, (p->fw_held[i] - sent) * sizeof(ctrl_msg_t));
                p->fw_held[i] -= sent;
                return;
            }
        }
        secure_zero(p->fw_held_msg[i], sizeof p->fw_held_msg[i]);
        p->fw_held[i] = 0;
    }

    uint8_t  run[KDF10_RUN_ID_BYTES];
    unsigned before = dp->ctrl_tx_count;
    memcpy(run, fw->run_id, sizeof run);
    fw_step(fw);
    p->fw_passes[i]++;

    /* What this pass queued: the newest messages, or all of them if the run changed (RESTART empties the queue). */
    unsigned queued = memcmp(run, fw->run_id, sizeof run) != 0 ? dp->ctrl_tx_count
                    : dp->ctrl_tx_count - before;
    unsigned first  = dp->ctrl_tx_head + dp->ctrl_tx_count - queued;     /* ring index of the oldest of them */
    uint64_t cost   = d->poll;
    for (unsigned k = 0; k < queued; k++) {
        uint8_t type = dp->ctrl_tx[(first + k) % CTRL_QUEUE_SLOTS].type;
        cost += type == CTRL_EK ? d->keypair : type == CTRL_CT ? d->encaps : type == CTRL_READY ? d->ct_open : 0;
    }
    if (cost > 0 && queued > 0) {                               /* hold them: they reach the wire when the pass ends */
        for (unsigned k = 0; k < queued; k++) {
            ctrl_msg_t *m = &dp->ctrl_tx[(first + k) % CTRL_QUEUE_SLOTS];
            p->fw_held_msg[i][k] = *m;
            secure_zero(m, sizeof *m);
        }
        dp->ctrl_tx_count -= queued;
        p->fw_held[i]      = queued;
        memcpy(p->fw_held_run[i], fw->run_id, KDF10_RUN_ID_BYTES);
    }
    p->fw_due[i] = p->ticks + cost;
}

/**
 * Runs one cell time: each guard sends a cell if it has one, the wire delivers what its hook says,
 * and each firmware not paused runs (pair_fw_run).
 *
 * @param p  the pair
 */
static inline void pair_tick(pair_t *p)
{
    static uint8_t cell[CELL_WIRE_BYTES], out[WIRE_OUT_MAX][CELL_WIRE_BYTES];
    for (int from = 0; from < 2; from++) {
        if (!dp_tx_cell(&p->g[from]->dp, cell)) {
            continue;
        }
        unsigned n = 1;
        if (p->hook[from] != NULL) {
            n = p->hook[from](p, from, cell, out);
        } else {
            memcpy(out[0], cell, CELL_WIRE_BYTES);
        }
        for (unsigned i = 0; i < n; i++) {
            dp_rx_cell(&p->g[1 - from]->dp, out[i]);
        }
    }
    for (int i = 0; i < 2; i++) {
        if (!p->fw_paused[i]) {
            pair_fw_run(p, i);
        }
        memcpy(p->events[i], p->g[i]->fw.events, sizeof p->events[i]);
    }
    p->ticks++;
}

/**
 * Runs a number of cell times.
 *
 * @param p      the pair
 * @param ticks  how many
 */
static inline void pair_run(pair_t *p, unsigned ticks)
{
    for (unsigned i = 0; i < ticks; i++) {
        pair_tick(p);
    }
}

/**
 * Runs until each firmware not paused has begun a new pass, so it has seen what happened up to now.
 * In lockstep that is one tick; with fw_delay, until the pass under way ends.
 *
 * @param p  the pair
 */
static inline void pair_settle(pair_t *p)
{
    uint64_t want[2] = { p->fw_passes[HOST] + 1, p->fw_passes[ACC] + 1 };
    while ((!p->fw_paused[HOST] && p->fw_passes[HOST] < want[HOST])
           || (!p->fw_paused[ACC] && p->fw_passes[ACC] < want[ACC])) {
        pair_tick(p);
    }
}

/**
 * Tells whether both guards have the link up (dp_link_up).
 *
 * @param p  the pair
 * @return true if both do
 */
static inline bool pair_link_up(const pair_t *p)
{
    return dp_link_up(&p->g[HOST]->dp) && dp_link_up(&p->g[ACC]->dp);
}

/**
 * Runs until both guards have the link up.
 *
 * @param p          the pair
 * @param max_ticks  the most cell times to run
 * @return false if the link is still not up after `max_ticks`
 */
static inline bool pair_run_until_up(pair_t *p, unsigned max_ticks)
{
    for (unsigned i = 0; i < max_ticks && !pair_link_up(p); i++) {
        pair_tick(p);
    }
    return pair_link_up(p);
}

/* ------------------------------------------------------------------------ */
/* Traffic                                                                  */
/* ------------------------------------------------------------------------ */

/**
 * Builds a memory write of a test pattern, requester 0x0100 and tag the low byte of `seed`.
 *
 * @param out      receives the TLP; TLP_BYTES_MAX bytes of room
 * @param address  where it writes; a multiple of 4
 * @param words    its payload in words, 1 to 1024
 * @param seed     the pattern (fill_pattern)
 * @return the TLP's length (tlp_build_mwr)
 */
static inline unsigned test_mwr(uint8_t *out, uint64_t address, unsigned words, uint32_t seed)
{
    static uint8_t payload[TLP_PAYLOAD_BYTES_MAX];
    fill_pattern(payload, 4 * (size_t)words, seed);
    return tlp_build_mwr(out, 0x0100, (uint8_t)seed, address, payload, 4 * words);
}

/**
 * Sends writes of varying size from one guard and checks that exactly those arrive at the other, in
 * order.  It stops at the first that differs.
 *
 * @param p          the pair
 * @param from       the sending guard: HOST or ACC
 * @param count      how many writes
 * @param seed       sets their sizes and contents
 * @param max_ticks  the most cell times to run
 * @return the number that arrived intact and in order: `count` on success
 */
static inline unsigned pair_transfer(pair_t *p, int from, unsigned count, uint32_t seed, unsigned max_ticks)
{
    static uint8_t tlp[TLP_BYTES_MAX], got[TLP_BYTES_MAX];
    unsigned       sent = 0, received = 0;
    test_rng_t     sizes;
    test_rng_seed(&sizes, "sizes", seed);
    unsigned next_words = 1 + test_rng_u32(&sizes) % 1024;

    for (unsigned tick = 0; tick < max_ticks && received < count; tick++) {
        while (sent < count) {
            unsigned n = test_mwr(tlp, 0x1000 + 4096ull * sent, next_words, seed + sent);
            if (!dp_push_tlp(&p->g[from]->dp, tlp, n)) {
                break;
            }
            sent++;
            next_words = 1 + test_rng_u32(&sizes) % 1024;
        }
        pair_tick(p);
        size_t n;
        while ((n = dp_pop_tlp(&p->g[1 - from]->dp, got)) != 0) {
            /* Rebuild what the received-th write was: the size sequence restarts from the seed. */
            test_rng_t replay;
            test_rng_seed(&replay, "sizes", seed);
            unsigned words = 0;
            for (unsigned i = 0; i <= received; i++) {
                words = 1 + test_rng_u32(&replay) % 1024;
            }
            unsigned want = test_mwr(tlp, 0x1000 + 4096ull * received, words, seed + received);
            if (n != want || memcmp(got, tlp, n) != 0) {
                return received;
            }
            received++;
        }
    }
    return received;
}

#endif /* GUARD_TEST_H */
