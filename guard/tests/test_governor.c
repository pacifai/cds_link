/*
 * test_governor.c -- unit tests for model/policy.c and model/governor.c: the
 * accelerator guard's policy.  Two datapaths joined cell for cell
 * (bare_pair.h); the accelerator's is given a policy and a seal key as
 * firmware would give them.
 *
 * What is checked: the two classes of outbound traffic and the bound on the
 * readable one, with intervals rounded up; that sealed records have one
 * shape whatever the accelerator wrote, are the bytes the Python reference
 * makes in every epoch, and take their places in the window as they leave;
 * that order is kept; that records restore; the inbound allow-list, judged
 * and credited as TLPs arrive; and that what the host sees does not depend
 * on when the accelerator takes its TLPs (test_noninterference).
 */

#include "bare_pair.h"

#include "vectors/kdf10_vectors.h"

enum {
    ERA_CELLS = 64,
    INTERVALS = 8,                              /* a release every 8 cell times */
    SEALED_BASE  = 0x80000000u,
    UNSEAL_BASE  = 0x90000000u,
    RESTORE_BASE = 0xA0000000u,
    BAR_BASE     = 0xF0000000u,
};

static uint8_t tlp[TLP_BYTES_MAX], got[TLP_BYTES_MAX], payload[TLP_PAYLOAD_BYTES_MAX];
static uint8_t run_id[32], storage[32];

/* The policy of the Python's vector (cell_vectors.h, CV_POLICY_*), with the cap given. */
static void vector_policy(policy_t *p, uint32_t cap)
{
    policy_guarded_default(p);
    p->sealed_base               = SEALED_BASE;
    p->sealed_bytes              = 16 * 4096;
    p->sealed_requester          = 0x0200;
    p->unseal_base               = UNSEAL_BASE;
    p->unseal_bytes              = 4 * 4096;
    p->restore_base              = RESTORE_BASE;
    p->readable_bytes_per_era    = cap;
    p->burst_bytes               = 8238;
    p->release_intervals_per_era = INTERVALS;
    p->era_cells                 = ERA_CELLS;
    p->allow_count               = 2;
    p->allow[0].kinds            = TLP_MRD | TLP_MWR;
    p->allow[0].base             = BAR_BASE;
    p->allow[0].bytes            = 0x10000;
    p->allow[1].kinds            = TLP_CPL;
}

/* A guarded accelerator guard under `p`, the link up, the seal key of the vectors' run written. */
static void start(const policy_t *p, bool seal_key)
{
    uint8_t key[32], salt[4];
    power_on(1u << 30, ERA_CELLS);
    CHECK(csr_policy_load(A, p));
    key_both(true);
    fill_pattern(run_id, 16, K10_SEED_HOST_NONCE);
    fill_pattern(run_id + 16, 16, K10_SEED_ACC_NONCE);
    fill_pattern(storage, 32, K10_SEED_STORAGE);
    if (seal_key) {
        kdf10_seal_key(storage, run_id, key, salt);
        csr_seal_key_write(A, run_id, key, salt);
    }
}

/* A completion with `words` words of data and tag `tag`: readable output. */
static unsigned readable(unsigned words, uint8_t tag)
{
    fill_pattern(payload, 4 * (size_t)words, tag);
    return tlp_build_cpld(tlp, 0x0300, 0x0100, tag, payload, 4 * words);
}

/* A write of `bytes` of pattern `seed` at `offset` of the sealed window: sealed output. */
static unsigned sealed_write(uint64_t offset, unsigned bytes, uint32_t seed)
{
    fill_pattern(payload, bytes, seed);
    return tlp_build_mwr(tlp, 0x0300, (uint8_t)seed, SEALED_BASE + offset, payload, bytes);
}

/* An AtomicOp (type 0x0C FetchAdd, 0x0D Swap, 0x0E CAS) or DMWr (0x1B) of `words` words at a 32-bit address. */
static unsigned atomic(uint8_t type, unsigned words, uint8_t tag, uint32_t address)
{
    memset(tlp, 0, 12);
    tlp[0] = (uint8_t)(0x40 | type);                        /* a 3-word header, with data */
    tlp[3] = (uint8_t)words;
    store_u16_be(tlp + 4, 0x0100);
    tlp[6] = tag;
    store_u32_be(tlp + 8, address);
    fill_pattern(tlp + 12, 4 * (size_t)words, tag);
    return 12 + 4 * words;
}

/* Runs both datapaths for `n` cell times. */
static void ticks(unsigned n)
{
    for (unsigned t = 0; t < n; t++) {
        tick();
    }
}

/* Both guards restart; the accelerator's next run loads `p`, keys up, and takes the seal root of `run`. */
static bool new_run(const policy_t *p, const uint8_t run[32])
{
    uint8_t key[32], salt[4];
    csr_restart(A);
    csr_restart(H);
    CHECK(csr_policy_load(A, p));
    key_both(true);
    kdf10_seal_key(storage, run, key, salt);
    return csr_seal_key_write(A, run, key, salt);
}

/* The host writes a sealed record back into the unseal window, for restore. */
static bool offer_record(uint8_t tag, const uint8_t record[SEAL_RECORD_BYTES])
{
    return dp_push_tlp(H, tlp, tlp_build_mwr(tlp, 0x0100, tag, UNSEAL_BASE, record, SEAL_RECORD_BYTES));
}

/* Host write number `w`: 1024 bytes of pattern w into the BAR, requester id w. */
static unsigned bar_write(unsigned w)
{
    fill_pattern(payload, 1024, w);
    return tlp_build_mwr(tlp, (uint16_t)w, 0, BAR_BASE + 0x400 * (w % 64), payload, 1024);
}

/* The accelerator takes host writes 0 to count - 1 (bar_write), each intact and in order, and nothing more. */
static void check_bar_writes(unsigned count)
{
    for (unsigned w = 0; w < count; w++) {
        size_t n = dp_pop_tlp(A, got);
        CHECK_EQ(n, 12 + 1024);
        CHECK_EQ(load_u16_be(got + 4), (uint16_t)w);
        fill_pattern(payload, 1024, w);
        CHECK_BYTES(got + 12, payload, 1024);
    }
    CHECK_EQ(dp_pop_tlp(A, got), 0);
}

/* ------------------------------------------------------------------------ */

/** A policy's canonical bytes and hash are the Python's; the checks refuse what the accounting cannot cover. */
static void test_policy_encoding_and_checks(void)
{
    policy_t p, q;
    uint8_t  encoded[POLICY_ENCODED_BYTES], hash[32], other[32];

    vector_policy(&p, 60000);
    p.release_intervals_per_era = 64;
    CHECK_EQ(sizeof CV_POLICY_ENCODED, POLICY_ENCODED_BYTES);
    policy_encode(&p, encoded);
    CHECK_BYTES(encoded, CV_POLICY_ENCODED, POLICY_ENCODED_BYTES);
    policy_hash(&p, hash);
    CHECK_BYTES(hash, CV_POLICY_SHA256, 32);
    CHECK(policy_check(&p, ERA_CELLS) == NULL);

    /* Any change changes the hash. */
    q = p; q.readable_bytes_per_era++;          policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);
    q = p; q.sealed_bytes += 4096;              policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);
    q = p; q.allow[1].kinds |= TLP_MSG;         policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);
    q = p; q.sealed_requester ^= 1;             policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);
    q = p; q.profile = POLICY_WIRE;             policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);
    q = p; q.era_cells /= 2;                    policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);

    /* What cannot be loaded. */
    q = p; q.profile = 7;                                   CHECK(policy_check(&q, ERA_CELLS) != NULL);
    q = p; q.release_intervals_per_era = 0;                 CHECK(policy_check(&q, ERA_CELLS) != NULL);
    q = p; q.release_intervals_per_era = 2048;              CHECK(policy_check(&q, ERA_CELLS) != NULL);   /* more intervals than cells */
    q = p; q.readable_bytes_per_era = 64 * 5 - 1;           CHECK(policy_check(&q, ERA_CELLS) != NULL);   /* the cap is below the pattern's charge */
    q = p; q.readable_bytes_per_era = 64 * 5;               CHECK(policy_check(&q, ERA_CELLS) == NULL);
    q = p; q.burst_bytes = TLP_BYTES_MAX + 2;               CHECK(policy_check(&q, ERA_CELLS) != NULL);   /* a full-size TLP could never leave */
    q = p; q.burst_bytes = 12 * 65536;                      CHECK(policy_check(&q, ERA_CELLS) != NULL);
    q = p; q.sealed_bytes = 4096 + 4;                       CHECK(policy_check(&q, ERA_CELLS) != NULL);   /* not whole records */
    q = p; q.sealed_base = SEALED_BASE + 2;                 CHECK(policy_check(&q, ERA_CELLS) != NULL);
    q = p; q.sealed_base = UINT64_MAX - 4095;               CHECK(policy_check(&q, ERA_CELLS) != NULL);   /* wraps */
    q = p; q.restore_base = 2;                              CHECK(policy_check(&q, ERA_CELLS) != NULL);
    q = p; q.restore_base = UINT64_MAX - 4095;              CHECK(policy_check(&q, ERA_CELLS) != NULL);   /* restored writes would wrap */
    q = p; q.restore_base = 0 - (uint64_t)q.sealed_bytes;   CHECK(policy_check(&q, ERA_CELLS) != NULL);   /* end at 2^64 */
    q = p; q.restore_base = 0 - 2 * (uint64_t)q.sealed_bytes; CHECK(policy_check(&q, ERA_CELLS) == NULL);
    /* The cap is per era, so a policy is for one era length: elsewhere the same hash would release more. */
    q = p;                                                  CHECK(policy_check(&q, ERA_CELLS / 2) != NULL);
    q = p; q.era_cells = 0;                                 CHECK(policy_check(&q, ERA_CELLS) != NULL);
    /* No TLP the guard writes may cross a 4 KiB boundary: every window and the restore base are on pages. */
    q = p; q.sealed_base = SEALED_BASE + 4;                 CHECK(policy_check(&q, ERA_CELLS) != NULL);   /* records would */
    q = p; q.sealed_base = SEALED_BASE + 0x800;             CHECK(policy_check(&q, ERA_CELLS) != NULL);
    q = p; q.unseal_base = UNSEAL_BASE + 4;                 CHECK(policy_check(&q, ERA_CELLS) != NULL);   /* records written back would */
    q = p; q.unseal_bytes = 4096 + 0x800;                   CHECK(policy_check(&q, ERA_CELLS) != NULL);
    q = p; q.restore_base = RESTORE_BASE + 0x100;           CHECK(policy_check(&q, ERA_CELLS) != NULL);   /* restored writes would */
    q = p; q.restore_base = RESTORE_BASE + 0x1000;          CHECK(policy_check(&q, ERA_CELLS) == NULL);
    q = p; q.unseal_base = UNSEAL_BASE + 0x3000;            CHECK(policy_check(&q, ERA_CELLS) == NULL);
    q = p; q.allow_count = POLICY_ALLOW_ENTRIES + 1;        CHECK(policy_check(&q, ERA_CELLS) != NULL);
    q = p; q.allow[0].base = UINT64_MAX;                    CHECK(policy_check(&q, ERA_CELLS) != NULL);

    policy_wire(&q);
    CHECK(policy_check(&q, 1) == NULL);

    power_on(1u << 30, ERA_CELLS);                          /* and the datapath loads only what passes */
    q = p; q.burst_bytes = 0;
    CHECK(!csr_policy_load(A, &q));
    CHECK(!A->gov.loaded);
    power_on(1u << 30, ERA_CELLS / 4);                      /* eras a quarter as long: the cap four times as fast */
    CHECK(!csr_policy_load(A, &p));
    CHECK(!A->gov.loaded);
    q = p; q.era_cells = ERA_CELLS / 4; q.release_intervals_per_era = INTERVALS;
    CHECK(csr_policy_load(A, &q));
}

/** Until a policy is loaded for the run no TLP is taken, even with era keys both ways and data enabled. */
static void test_no_policy_no_data(void)
{
    policy_t     p;
    csr_status_t st;
    power_on(1u << 30, ERA_CELLS);
    policy_wire(&p);
    csr_policy_load(H, &p);
    key_both(true);                                         /* loads the wire profile where none is loaded */
    A->gov.loaded = false;
    csr_status(A, &st);
    CHECK(st.tx_era_key && st.rx_era_key && !st.link_up);
    CHECK(!dp_push_tlp(A, tlp, readable(4, 1)));
    CHECK(csr_policy_load(A, &p));
    CHECK(dp_push_tlp(A, tlp, readable(4, 1)));
    policy_t guarded;
    vector_policy(&guarded, 60000);
    CHECK(!csr_policy_load(A, &guarded));                   /* one policy per run: no second ... */
    CHECK(A->gov.policy.profile == POLICY_WIRE);
    csr_restart(A);                                         /* ... until a restart unloads it */
    CHECK(!A->gov.loaded);
    CHECK(csr_policy_load(A, &guarded));
}

/**
 * How a guard judges and credits inbound TLPs depends on its policy, so a DATA cell that arrives before
 * the run's policy is loaded breaks the rules, and ends the run: firmware loads the policy first.
 */
static void test_data_before_policy(void)
{
    policy_t w;
    power_on(1u << 30, ERA_CELLS);
    policy_wire(&w);
    csr_slot_write(H, DIR_TX, key_h2a, salt_h2a, true);
    csr_slot_write(A, DIR_RX, key_h2a, salt_h2a, true);
    csr_slot_write(A, DIR_TX, key_a2h, salt_a2h, true);
    csr_slot_write(H, DIR_RX, key_a2h, salt_a2h, true);
    csr_slot_arm(H);
    csr_slot_arm(A);
    CHECK(csr_policy_load(H, &w));                          /* the host guard's link comes up; the other has no policy */
    csr_data_enable(H, true);
    csr_data_enable(A, true);
    tick();
    CHECK(dp_link_up(H) && !dp_link_up(A));
    CHECK(dp_push_tlp(H, tlp, test_mwr(tlp, 0x1000, 16, 1)));
    tick();
    CHECK(A->rx.dead);
    CHECK_EQ(csr_alarms(A), ALARM_PROTOCOL);
    CHECK_EQ(A->from_tunnel.used, 0);
}

/** Under the wire profile everything passes at once, both ways, whatever its kind or address. */
static void test_wire_profile(void)
{
    policy_t p;
    policy_wire(&p);
    start(&p, true);
    CHECK(dp_push_tlp(A, tlp, readable(1024, 1)));
    CHECK(dp_push_tlp(A, tlp, sealed_write(0, 4096, 2)));
    CHECK(dp_push_tlp(H, tlp, tlp_build_mrd(tlp, 0x0100, 3, 0x12345678, 1024)));
    ticks(4);
    CHECK_EQ(dp_pop_tlp(H, got), 12 + 4096);
    CHECK_EQ(dp_pop_tlp(H, got), 12 + 4096);
    CHECK_BYTES(got + 12, payload, 4096);                   /* the write arrives as written: nothing is sealed */
    CHECK_EQ(dp_pop_tlp(A, got), 12);
    CHECK_EQ(A->n.sealed_records + A->n.readable_tlps + A->n.filter_refused, 0);
    CHECK_EQ(csr_alarms(A), 0);
}

/**
 * Readable output never exceeds burst + intervals x (cap / intervals per era), at any moment, however
 * much is offered; it leaves only on the release clock; and a restart does not refill the bucket.
 */
static void test_readable_is_capped(void)
{
    enum { CAP = 8000, ERAS = 40, TLP_WORDS = 64 };
    policy_t p;
    vector_policy(&p, CAP);
    start(&p, true);
    const uint64_t refill = CAP / INTERVALS - RELEASE_PATTERN_CHARGE_BYTES;
    CHECK_EQ(A->gov.refill, refill);
    CHECK_EQ(A->gov.interval_cells, ERA_CELLS / INTERVALS);

    uint64_t charged = 0, off_clock = 0, last_released = 0;
    unsigned sent = 0, received = 0, next_tag = 0, violations = 0;
    for (unsigned t = 0; t < ERAS * ERA_CELLS; t++) {
        while (dp_push_tlp(A, tlp, readable(TLP_WORDS, (uint8_t)sent))) {       /* always more than can leave */
            sent++;
            if (A->gov.held.used > 200000) {
                break;
            }
        }
        tick();
        if (A->n.readable_tlps != last_released) {
            off_clock += (A->cell_times % A->gov.interval_cells) != 0;
            last_released = A->n.readable_tlps;
        }
        size_t n;
        while ((n = dp_pop_tlp(H, got)) != 0) {
            CHECK_EQ(n, 12 + 4 * TLP_WORDS);
            CHECK_EQ(got[10], (uint8_t)next_tag);                               /* in order */
            next_tag++;
            received++;
            charged += n + READABLE_TLP_CHARGE_BYTES;
        }
        uint64_t intervals = A->cell_times / A->gov.interval_cells;
        violations += charged > p.burst_bytes + intervals * refill;
        if (t == 20 * ERA_CELLS) {
            /* Half way: both guards restart and the run is keyed again.  The bucket is what it was. */
            uint32_t tokens = A->gov.tokens;
            uint8_t  key[32], salt[4];
            csr_restart(A);
            csr_restart(H);
            next_tag = sent;                                /* what was held or in flight went with the run */
            CHECK_EQ(A->gov.tokens, tokens);
            CHECK(csr_policy_load(A, &p));
            key_both(true);
            kdf10_seal_key(storage, run_id, key, salt);
            csr_seal_key_write(A, run_id, key, salt);
            CHECK(A->gov.tokens <= tokens + refill);
        }
    }
    uint64_t intervals = A->cell_times / A->gov.interval_cells;
    CHECK_EQ(violations, 0);
    CHECK_EQ(off_clock, 0);
    CHECK(charged <= intervals * refill);                           /* the bucket began empty: not even the burst */
    CHECK(charged >= intervals * refill * 9 / 10);                  /* and the cap was there to be used */
    CHECK(A->n.cap_waits > 0);
    CHECK(csr_alarms(A) & ALARM_CAP);
    CHECK(sent > received + 100);
    CHECK(received > 500);

    /* After a quiet spell the bucket holds one burst and no more. */
    csr_restart(A);
    for (unsigned t = 0; t < 100 * ERA_CELLS; t++) {
        dp_tx_cell(A, cell);
    }
    CHECK_EQ(A->gov.tokens, p.burst_bytes);
}

/**
 * Writes into the sealed window leave as records of one size at the window's next addresses, whatever
 * the accelerator's addresses and lengths, unreadable, uncapped, and equal to the Python reference's.
 */
static void test_sealed_records(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these inputs */
    static const struct { uint64_t offset; unsigned bytes; } writes[] = {
        { 0x0000, 4 }, { 0xF000, 4028 }, { 0x0100, 256 }, { 0x8000, 64 }, { 0x2000, 1024 },
        { CV_RECORD_OFFSET, CV_RECORD_BYTES },              /* the sixth: sequence 5, the Python's vector */
    };
    enum { WRITES = sizeof writes / sizeof writes[0] };
    policy_t   p;
    tlp_info_t info;
    vector_policy(&p, INTERVALS * RELEASE_PATTERN_CHARGE_BYTES);        /* a cap that lets no readable TLP out */
    start(&p, true);

    for (unsigned i = 0; i < WRITES; i++) {
        uint32_t seed = i == WRITES - 1 ? CV_SEED_RECORD : 30 + i;
        CHECK(dp_push_tlp(A, tlp, sealed_write(writes[i].offset, writes[i].bytes, seed)));
    }
    ticks(3 * ERA_CELLS / INTERVALS);
    for (unsigned i = 0; i < WRITES; i++) {
        size_t n = dp_pop_tlp(H, got);
        CHECK_EQ(n, 12 + SEAL_RECORD_BYTES);                                    /* one size                  */
        CHECK(tlp_parse(got, n, &info));
        CHECK_EQ(info.kind, TLP_MWR);
        CHECK(info.address == SEALED_BASE + (uint64_t)i * SEAL_RECORD_BYTES);   /* the next place, in turn   */
        CHECK_EQ(info.requester_id, 0x0200);                                    /* the policy's, not the accelerator's */
        CHECK_EQ(info.tag, 0);
        CHECK_BYTES(got + 12, run_id, 32);
        CHECK(load_u64_be(got + 12 + 32) == i);
        if (writes[i].bytes >= 64) {                                            /* the data is not in it     */
            fill_pattern(payload, writes[i].bytes, i == WRITES - 1 ? CV_SEED_RECORD : 30 + i);
            unsigned found = 0;
            for (size_t at = 0; at + 16 <= n; at++) {
                found += memcmp(got + at, payload + 8, 16) == 0;
            }
            CHECK_EQ(found, 0);
        }
        if (i == WRITES - 1) {
            CHECK_SHA256(got + 12, SEAL_RECORD_BYTES, CV_RECORD_SHA256);
        }
    }
    CHECK_EQ(dp_pop_tlp(H, got), 0);
    CHECK_EQ(A->n.sealed_records, WRITES);
    CHECK_EQ(A->n.cap_waits, 0);

    /* A full-size write needs two records; the window is used in turn and wraps. */
    CHECK(dp_push_tlp(A, tlp, sealed_write(0x4000, 4096, 50)));
    for (unsigned i = 0; i < 9; i++) {
        CHECK(dp_push_tlp(A, tlp, sealed_write(0, 8, 60 + i)));
    }
    ticks(4 * ERA_CELLS / INTERVALS);
    for (unsigned i = WRITES; i < WRITES + 11; i++) {
        size_t n = dp_pop_tlp(H, got);
        CHECK_EQ(n, 12 + SEAL_RECORD_BYTES);
        CHECK(tlp_parse(got, n, &info));
        CHECK(info.address == SEALED_BASE + (uint64_t)(i % 16) * SEAL_RECORD_BYTES);
        CHECK(load_u64_be(got + 12 + 32) == i);
    }
    CHECK_EQ(A->n.sealed_records, WRITES + 11);

    /* Sealed traffic is not metered: a hundred records leave in the few intervals the tunnel needs. */
    for (unsigned i = 0; i < 100; i++) {
        CHECK(dp_push_tlp(A, tlp, sealed_write(0, 4028, 80 + i)));
    }
    unsigned arrived = 0;
    for (unsigned t = 0; t < 130 && arrived < 100; t++) {
        tick();
        while (dp_pop_tlp(H, got) != 0) {
            arrived++;
        }
    }
    CHECK_EQ(arrived, 100);
    CHECK_EQ(A->n.cap_waits, 0);

    /* The default class is readable: a write that is not wholly inside the window is counted, not sealed. */
    uint64_t before = A->n.sealed_records;
    CHECK(dp_push_tlp(A, tlp, sealed_write(16 * 4096 - 8, 16, 1)));
    CHECK(dp_push_tlp(A, tlp, tlp_build_mwr(tlp, 0x0300, 1, SEALED_BASE - 4, payload, 8)));
    ticks(2 * ERA_CELLS);
    CHECK_EQ(A->n.sealed_records, before);
    CHECK(A->n.cap_waits > 0);                              /* held: this cap lets nothing readable out */
    CHECK_EQ(dp_pop_tlp(H, got), 0);

    /* And so is everything when the guard has no seal key. */
    vector_policy(&p, 60000);
    start(&p, false);
    CHECK(dp_push_tlp(A, tlp, sealed_write(0, 64, 1)));
    ticks(2 * ERA_CELLS);
    CHECK_EQ(A->n.sealed_records, 0);
    CHECK_EQ(A->n.readable_tlps, 1);
    CHECK_EQ(dp_pop_tlp(H, got), 12 + 64);
}

/** Sealed and readable output leave in the order they came: a readable TLP waiting for the cap holds what is behind it. */
static void test_order_is_kept(void)
{
    enum { CAP = 8000 };
    static const char order[] = "SSRSrSS";                  /* r: a large completion, several intervals' worth */
    policy_t   p;
    tlp_info_t info;
    unsigned   arrival[sizeof order] = { 0 }, arrived = 0;
    vector_policy(&p, CAP);
    start(&p, true);                                        /* the bucket starts empty */
    for (unsigned i = 0; order[i] != '\0'; i++) {
        unsigned n = order[i] == 'S' ? sealed_write(0x100 * i, 64, i)
                   : order[i] == 'R' ? readable(16, (uint8_t)i) : readable(1024, (uint8_t)i);
        CHECK(dp_push_tlp(A, tlp, n));
    }
    for (unsigned t = 0; t < 6 * ERA_CELLS && arrived < sizeof order - 1; t++) {
        tick();
        size_t n;
        while ((n = dp_pop_tlp(H, got)) != 0) {
            CHECK(tlp_parse(got, n, &info));
            char kind = info.kind == TLP_MWR ? 'S' : info.payload_bytes == 4096 ? 'r' : 'R';
            CHECK_MSG(kind == order[arrived], "arrival %u is %c, want %c", arrived, kind, order[arrived]);
            if (kind != 'S') {
                CHECK_EQ(info.tag, arrived);
            }
            arrival[arrived++] = t;
        }
    }
    CHECK_EQ(arrived, sizeof order - 1);
    CHECK(arrival[4] > arrival[3] + ERA_CELLS / INTERVALS);         /* the large one waited for the bucket ... */
    CHECK(arrival[5] >= arrival[4]);                                /* ... and the sealed records behind it with it */
}

/** Records written back into the unseal window come out as the data that was sealed, at the offsets it had. */
static void test_restore(void)
{
    static const struct { uint64_t offset; unsigned bytes; } writes[] = {
        { 0x0040, 64 }, { 0x1000, 4096 }, { 0xC000, 4 },
    };
    static uint8_t records[4][SEAL_RECORD_BYTES];
    policy_t       p;
    tlp_info_t     info;
    uint8_t        wanted[32], key[32], salt[4];
    vector_policy(&p, 60000);
    p.allow_count = 0;                                      /* restore needs no allow-list row */
    start(&p, true);

    for (unsigned i = 0; i < 3; i++) {
        CHECK(dp_push_tlp(A, tlp, sealed_write(writes[i].offset, writes[i].bytes, 40 + i)));
    }
    ticks(3 * ERA_CELLS / INTERVALS);
    for (unsigned i = 0; i < 4; i++) {                      /* four records: the full-size write made two */
        CHECK_EQ(dp_pop_tlp(H, got), 12 + SEAL_RECORD_BYTES);
        memcpy(records[i], got + 12, SEAL_RECORD_BYTES);
    }

    /* The host writes them back, in another order, anywhere in the unseal window. */
    static const unsigned back[] = { 3, 0, 2, 1 };
    for (unsigned i = 0; i < 4; i++) {
        CHECK(dp_push_tlp(H, tlp, tlp_build_mwr(tlp, 0x0100, (uint8_t)i, UNSEAL_BASE + 4096 * (i % 4),
                                                records[back[i]], SEAL_RECORD_BYTES)));
    }
    ticks(8);
    static const struct { uint64_t offset; unsigned bytes, seed, skip; } want[] = {
        { 0xC000, 4, 42, 0 }, { 0x0040, 64, 40, 0 }, { 0x1000 + SEAL_DATA_MAX, 4096 - SEAL_DATA_MAX, 41, SEAL_DATA_MAX },
        { 0x1000, SEAL_DATA_MAX, 41, 0 },
    };
    for (unsigned i = 0; i < 4; i++) {
        size_t n = dp_pop_tlp(A, got);
        CHECK_EQ(n, 12 + want[i].bytes);
        CHECK(tlp_parse(got, n, &info));
        CHECK_EQ(info.kind, TLP_MWR);
        CHECK(info.address == RESTORE_BASE + want[i].offset);
        fill_pattern(payload, 4096, want[i].seed);
        CHECK_BYTES(got + 12, payload + want[i].skip, want[i].bytes);
    }
    CHECK_EQ(A->n.unsealed_records, 4);
    CHECK_EQ(csr_alarms(A), 0);

    /* A later run: the datapath asks firmware for the old run's key and waits for it. */
    uint8_t later_run[32];
    fill_pattern(later_run, 32, 99);
    new_run(&p, later_run);
    CHECK(offer_record(1, records[0]));
    ticks(2);
    CHECK_EQ(dp_pop_tlp(A, got), 0);
    CHECK(csr_unseal_wanted(A, wanted));
    CHECK_BYTES(wanted, run_id, 32);
    kdf10_seal_key(storage, run_id, key, salt);
    csr_unseal_key_write(A, run_id, key, salt);
    CHECK(!csr_unseal_wanted(A, wanted));
    CHECK_EQ(dp_pop_tlp(A, got), 12 + 64);
    fill_pattern(payload, 64, 40);
    CHECK_BYTES(got + 12, payload, 64);

    /* What does not restore: an altered record, one of a run firmware has no key for, one of the wrong size. */
    records[2][100] ^= 1;
    CHECK(offer_record(2, records[2]));
    records[1][0] ^= 1;                                     /* another run id */
    CHECK(offer_record(3, records[1]));
    CHECK(dp_push_tlp(H, tlp, tlp_build_mwr(tlp, 0x0100, 4, UNSEAL_BASE, records[3], 64)));
    ticks(6);
    CHECK_EQ(dp_pop_tlp(A, got), 0);
    CHECK_EQ(A->n.unseal_failures, 1);                      /* the altered one; the next waits for its key */
    CHECK(csr_unseal_wanted(A, wanted));
    csr_unseal_key_write(A, wanted, NULL, NULL);            /* firmware cannot derive it */
    CHECK_EQ(dp_pop_tlp(A, got), 0);
    CHECK_EQ(A->n.unseal_failures, 3);
    CHECK_EQ(csr_alarms(A), ALARM_UNSEAL);
    CHECK_EQ(A->n.unsealed_records, 4 + 1);                 /* counters run from power-on */
}

/**
 * A record sealed under a larger window is not restored beyond the present policy's sealed window: restore
 * is not subject to the allow-list, so the guard holds it to the window itself.
 */
static void test_restore_stays_in_window(void)
{
    static uint8_t far[SEAL_RECORD_BYTES], near[SEAL_RECORD_BYTES];
    policy_t       p, smaller;
    tlp_info_t     info;
    uint8_t        wanted[32], key[32], salt[4], later_run[32];

    vector_policy(&p, 60000);                               /* a sealed window of 16 pages */
    p.allow_count = 0;
    start(&p, true);
    CHECK(dp_push_tlp(A, tlp, sealed_write(0xC000, 64, 50)));   /* in its 13th page */
    CHECK(dp_push_tlp(A, tlp, sealed_write(0x0040, 64, 51)));   /* in its first */
    ticks(3 * ERA_CELLS / INTERVALS);
    CHECK_EQ(dp_pop_tlp(H, got), 12 + SEAL_RECORD_BYTES);
    memcpy(far, got + 12, SEAL_RECORD_BYTES);
    CHECK_EQ(dp_pop_tlp(H, got), 12 + SEAL_RECORD_BYTES);
    memcpy(near, got + 12, SEAL_RECORD_BYTES);

    /* A later run, under a policy whose sealed window is 8 pages. */
    smaller              = p;
    smaller.sealed_bytes = 8 * 4096;
    fill_pattern(later_run, 32, 98);
    CHECK(new_run(&smaller, later_run));

    CHECK(offer_record(1, near));
    ticks(2);
    CHECK_EQ(dp_pop_tlp(A, got), 0);                        /* the datapath asks for the earlier run's key */
    CHECK(csr_unseal_wanted(A, wanted));
    kdf10_seal_key(storage, run_id, key, salt);
    csr_unseal_key_write(A, run_id, key, salt);
    size_t n = dp_pop_tlp(A, got);                          /* inside the present window: restored */
    CHECK_EQ(n, 12 + 64);
    CHECK(tlp_parse(got, n, &info));
    CHECK(info.address == RESTORE_BASE + 0x0040);

    CHECK(offer_record(2, far));
    ticks(6);
    CHECK_EQ(dp_pop_tlp(A, got), 0);                        /* beyond it: refused, counted, alarmed */
    CHECK_EQ(A->n.unseal_failures, 1);
    CHECK_EQ(csr_alarms(A), ALARM_UNSEAL);
    CHECK_EQ(A->n.unsealed_records, 1);
}

/**
 * Inbound, only what the allow-list names reaches the accelerator; a refused request gets its refusal at
 * once.  Atomics are requests with an address, of their own kind: a row for other kinds passes none.
 */
static void test_allow_list(void)
{
    policy_t   p;
    tlp_info_t info;
    vector_policy(&p, INTERVALS * RELEASE_PATTERN_CHARGE_BYTES);        /* no readable output can leave ... */
    p.allow_count    = 4;
    p.allow[2].kinds = TLP_ATOMIC;                          /* atomics in the BAR's first 256 bytes */
    p.allow[2].base  = BAR_BASE;
    p.allow[2].bytes = 0x100;
    p.allow[3].kinds = TLP_OTHER;                           /* and whatever has no kind of its own */
    start(&p, true);
    fill_pattern(payload, 64, 9);

    struct { unsigned n; bool pass, answered; } c[16];
    unsigned k = 0;
#define SEND(build, passes, is_answered) \
    do { c[k].n = (build); c[k].pass = (passes); c[k].answered = (is_answered); CHECK(dp_push_tlp(H, tlp, c[k].n)); k++; } while (0)
    SEND(tlp_build_mwr(tlp, 0x0100, 0, BAR_BASE + 0x100, payload, 64), true, false);
    SEND(tlp_build_mrd(tlp, 0x0100, 1, BAR_BASE + 0xFFFC, 1), true, false);                 /* the last word of the range   */
    SEND(tlp_build_mrd(tlp, 0x0100, 2, BAR_BASE + 0xFFFC, 2), false, true);                 /* one word past it             */
    SEND(tlp_build_mrd(tlp, 0x0100, 3, BAR_BASE - 4, 1), false, true);                      /* one word before it           */
    SEND(tlp_build_mwr(tlp, 0x0100, 4, 0xE0000000, payload, 64), false, false);             /* a write elsewhere: no answer due */
    SEND(tlp_build_mrd(tlp, 0x0100, 5, UINT64_C(0xFFFFFFFFFFFFF000), 1024), false, true);   /* the top of the address space */
    SEND(tlp_build_cpld(tlp, 0x0000, 0x0300, 6, payload, 64), true, false);                 /* completions: the second row  */
    memset(tlp, 0, 16); tlp[0] = 0x04; tlp[3] = 1; store_u16_be(tlp + 4, 0x0100); tlp[6] = 7;
    SEND(12, false, true);                                                                  /* a configuration read         */
    memset(tlp, 0, 16); tlp[0] = 0x30; tlp[3] = 1;
    SEND(16, false, false);                                                                 /* a message                    */
    SEND(tlp_build_mrd(tlp, 0x0100, 9, RESTORE_BASE, 16), false, true);                     /* the restore target itself    */
    SEND(atomic(0x0C, 1, 10, BAR_BASE + 0x10), true, false);                                /* a FetchAdd the atomics' row covers */
    SEND(atomic(0x0E, 4, 11, BAR_BASE + 0x200), false, true);                               /* a CAS the read/write row covers: not an atomics row */
    SEND(atomic(0x1B, 4, 12, 0xE0000000), false, true);                                     /* a DMWr elsewhere             */
    SEND(atomic(0x0D, 2, 13, BAR_BASE + 0xFC), false, true);                                /* a Swap running past the row  */
#undef SEND
    ticks(12);
    unsigned passed = 0, refusals = 0;
    size_t   n;
    while ((n = dp_pop_tlp(A, got)) != 0) {
        while (passed < k && !c[passed].pass) {
            passed++;
        }
        CHECK(passed < k);
        CHECK_EQ(n, c[passed].n);
        passed++;
    }
    ticks(6);
    static const uint8_t refused_tags[] = { 2, 3, 5, 7, 9, 11, 12, 13 };
    while ((n = dp_pop_tlp(H, got)) != 0) {                 /* ... yet the refusals arrive: they are the guard's own */
        CHECK_EQ(n, 12);
        CHECK(tlp_parse(got, n, &info));
        CHECK_EQ(info.kind, TLP_CPL);
        CHECK_EQ(got[6] >> 5, 1);                           /* Unsupported Request */
        CHECK_EQ(info.requester_id, 0x0100);
        CHECK(refusals < sizeof refused_tags && info.tag == refused_tags[refusals]);
        refusals++;
    }
    CHECK_EQ(refusals, sizeof refused_tags);
    CHECK_EQ(A->n.tlps_out, 4);
    CHECK_EQ(A->n.filter_refused, 10);
    CHECK_EQ(csr_alarms(A), ALARM_FILTER);
    CHECK_EQ(A->n.readable_tlps, 0);
}

/**
 * At the accelerator guard a refused request is answered as it arrives, though the accelerator never
 * takes a TLP; and credit for what arrives goes back as it arrives, so the host's writes never wait.
 */
static void test_refused_on_arrival(void)
{
    enum { TICKS = 100, WRITES_PER_TICK = 3, WRITE_BYTES = 12 + 1024 };      /* a read and 3 writes: one cell */
    policy_t   p;
    tlp_info_t info;
    vector_policy(&p, 60000);
    start(&p, true);

    unsigned writes = 0;
    for (unsigned t = 0; t < TICKS; t++) {                  /* the accelerator takes nothing */
        CHECK(dp_push_tlp(H, tlp, tlp_build_mrd(tlp, 0x0100, (uint8_t)t, 0xE0000000, 1)));
        for (unsigned i = 0; i < WRITES_PER_TICK; i++, writes++) {
            CHECK(dp_push_tlp(H, tlp, bar_write(writes)));
        }
        tick();
        CHECK_EQ(H->to_tunnel.used, 0);                     /* all of it crossed: nothing waits for credit */
        size_t n = dp_pop_tlp(H, got);                      /* and the refusal came back in the same cell time */
        CHECK_EQ(n, 12);
        CHECK(tlp_parse(got, n, &info) && info.kind == TLP_CPL && info.tag == (uint8_t)t);
        CHECK_EQ(dp_pop_tlp(H, got), 0);
    }
    CHECK(TICKS * WRITES_PER_TICK * WRITE_BYTES > RX_WINDOW_BYTES);    /* more than lossless credit lets through */
    CHECK_EQ(A->n.filter_refused, TICKS);
    CHECK_EQ(A->n.tlps_out, 0);
    CHECK_EQ(A->n.inbound_dropped, 0);

    check_bar_writes(writes);                               /* the accelerator takes them at last, in order */
    CHECK_EQ(csr_alarms(A), ALARM_FILTER);
}

/**
 * A refusal that finds no room on its way back is not sent, only counted: the requester's completion
 * timer answers for it.  Whether there is room depends on the host's own traffic and on what the
 * governor released, never on the accelerator.  The run goes on.
 */
static void test_refusal_without_room(void)
{
    enum { TICKS = 400, PER_TICK = CELL_BODY_BYTES / 12 };  /* as many refused reads as a cell carries */
    policy_t   p;
    tlp_info_t info;
    vector_policy(&p, 60000);
    start(&p, true);

    uint32_t sent = 0;
    for (unsigned t = 0; t < TICKS; t++) {                  /* the host floods, and takes nothing back */
        for (unsigned i = 0; i < PER_TICK; i++, sent++) {
            CHECK(dp_push_tlp(H, tlp, tlp_build_mrd(tlp, (uint16_t)(sent >> 8), (uint8_t)sent, 0xE0000000, 1)));
        }
        tick();
    }
    CHECK_EQ(A->n.filter_refused, sent);
    CHECK(A->n.refusals_dropped > 0);
    CHECK(byteq_room(&A->to_tunnel) < 12);
    CHECK(dp_link_up(A) && dp_link_up(H));
    CHECK_EQ(csr_alarms(A), ALARM_FILTER);

    /* The host takes them now: the refusals that were sent are the first ones, in order, with no gap. */
    uint32_t delivered = 0;
    for (unsigned t = 0; t < 1000; t++) {
        size_t n;
        while ((n = dp_pop_tlp(H, got)) != 0) {
            CHECK_EQ(n, 12);
            CHECK(tlp_parse(got, n, &info) && info.kind == TLP_CPL);
            CHECK_EQ((uint32_t)info.requester_id << 8 | info.tag, delivered);
            delivered++;
        }
        tick();
    }
    CHECK_EQ(delivered, A->n.filter_refused - A->n.refusals_dropped);
    CHECK_EQ(A->to_tunnel.used, 0);
    CHECK(dp_push_tlp(H, tlp, tlp_build_mrd(tlp, 0x0100, 1, 0xE0000000, 1)));
    tick();
    CHECK_EQ(dp_pop_tlp(H, got), 12);                       /* and the next is answered again */
}

/**
 * What the allow-list keeps but finds the queue to the accelerator full is lost, counted and unanswered,
 * and the run goes on: the host's writes never wait for the accelerator.
 */
static void test_dropped_when_full(void)
{
    enum { TICKS = 500, PER_TICK = 3, WRITE_BYTES = 12 + 1024 };
    policy_t p;
    vector_policy(&p, 60000);
    start(&p, true);

    unsigned sent = 0;
    for (unsigned t = 0; t < TICKS; t++) {                  /* the accelerator takes nothing */
        for (unsigned i = 0; i < PER_TICK; i++, sent++) {
            CHECK(dp_push_tlp(H, tlp, bar_write(sent)));
        }
        tick();
        CHECK_EQ(H->to_tunnel.used, 0);
    }
    unsigned kept = (unsigned)(A->from_tunnel.used / WRITE_BYTES);
    CHECK_EQ(kept, TLP_QUEUE_BYTES / WRITE_BYTES);
    CHECK(sent > kept);
    CHECK_EQ(A->n.inbound_dropped, sent - kept);
    CHECK_EQ(A->n.filter_refused, 0);
    CHECK_EQ(csr_alarms(A), 0);                             /* not an alarm: nothing the host may learn of */
    CHECK(dp_link_up(A) && dp_link_up(H));

    check_bar_writes(kept);                                 /* the first that arrived, in order ... */
    CHECK(dp_push_tlp(H, tlp, test_mwr(tlp, BAR_BASE, 4, 7)));   /* ... and then the queue takes new ones again */
    tick();
    CHECK_EQ(dp_pop_tlp(A, got), 12 + 16);
    CHECK_EQ(A->n.inbound_dropped, sent - kept);
}

/*
 * Noninterference (SPEC/PROTOCOL-guard.md 5.3, 6.4): what the host sees through its guard must not depend
 * on when the accelerator takes its TLPs.  ni_run plays one fixed host against an accelerator that takes
 * all it can in the cell times `takes` names, and notes everything the host sees: which of its TLPs its
 * guard accepted and when, and what its guard delivered to it and when.
 */
enum { NI_TICKS = 1600, NI_SILENT = 400, NI_TRACE_WORDS = 1 << 16 };
static uint32_t ni_trace[2][NI_TRACE_WORDS];
static size_t   ni_words[2];
static uint8_t  ni_secret[NI_TICKS / 16];

static void ni_note(int run, uint32_t word)
{
    if (ni_words[run] < NI_TRACE_WORDS) {
        ni_trace[run][ni_words[run]] = word;
    }
    ni_words[run]++;
}

static bool ni_takes_always(unsigned t)
{
    (void)t;
    return true;
}

/* Nothing for a while (the queue fills, and TLPs are lost), then one secret bit per 16 cell times. */
static bool ni_takes_secret(unsigned t)
{
    return t >= NI_SILENT && ni_secret[t / 16] != 0;
}

static void ni_run(int run, bool (*takes)(unsigned t))
{
    policy_t p;
    uint32_t requests = 0, writes = 0;
    vector_policy(&p, 60000);
    start(&p, true);
    fill_pattern(payload, 1024, 5);
    ni_words[run] = 0;

    for (unsigned t = 0; t < NI_TICKS; t++) {
        /* The host: a refused read every third cell time, a permitted one (never answered) every seventh,
           and writes the accelerator may take as fast as its guard accepts them. */
        if (t % 3 == 0) {
            bool ok = dp_push_tlp(H, tlp, tlp_build_mrd(tlp, (uint16_t)(requests >> 8), (uint8_t)requests,
                                                        0xE0000000, 1));
            ni_note(run, t << 8 | 1u << 4 | ok);
            requests += ok;
        }
        if (t % 7 == 0) {
            bool ok = dp_push_tlp(H, tlp, tlp_build_mrd(tlp, (uint16_t)(requests >> 8), (uint8_t)requests,
                                                        BAR_BASE, 1));
            ni_note(run, t << 8 | 2u << 4 | ok);
            requests += ok;
        }
        unsigned accepted = 0;
        while (accepted < 64 && dp_push_tlp(H, tlp, tlp_build_mwr(tlp, (uint16_t)writes, 0,
                                                                  BAR_BASE + 0x400 * (writes % 64), payload, 1024))) {
            accepted++;
            writes++;
        }
        ni_note(run, t << 8 | 3u << 4);
        ni_note(run, accepted);

        tick();
        size_t n;
        while ((n = dp_pop_tlp(H, got)) != 0) {
            ni_note(run, t << 8 | 4u << 4);
            ni_note(run, (uint32_t)n);
            for (size_t i = 0; i + 4 <= n && i < 16; i += 4) {
                ni_note(run, load_u32_be(got + i));
            }
        }
        if (takes(t)) {
            while (dp_pop_tlp(A, got) != 0) {
            }
        }
    }
}

/**
 * Two runs with the same host and two accelerators that take TLPs on different schedules, one of them
 * spelling out a secret: the host sees the same thing in both, cell time for cell time.
 */
static void test_noninterference(void)
{
    test_rng_t rng;
    test_rng_seed(&rng, "noninterference", 1);
    test_rng_bytes(&rng, ni_secret, sizeof ni_secret);
    for (size_t i = 0; i < sizeof ni_secret; i++) {
        ni_secret[i] &= 1;
    }

    ni_run(0, ni_takes_always);
    uint64_t dropped = A->n.inbound_dropped, taken = A->n.tlps_out, refused = A->n.filter_refused;
    ni_run(1, ni_takes_secret);

    CHECK(ni_words[0] <= NI_TRACE_WORDS);
    CHECK_EQ(ni_words[0], ni_words[1]);
    size_t same = 0;
    while (same < ni_words[0] && same < NI_TRACE_WORDS && ni_trace[0][same] == ni_trace[1][same]) {
        same++;
    }
    CHECK_MSG(same == ni_words[0], "the host's view differs from word %zu of %zu", same, ni_words[0]);

    /* Not vacuously: the accelerators differed, TLPs were lost in one, and the host saw refusals. */
    CHECK_EQ(dropped, 0);
    CHECK(A->n.inbound_dropped > 0);
    CHECK(taken > A->n.tlps_out + 100);
    CHECK(refused > 400 && A->n.filter_refused == refused);
}

/**
 * A record's place in the sealed window is fixed as it leaves.  Records held when their run ends leave
 * no gap in the places the host sees, which would say how many were held.
 */
static void test_places_after_restart(void)
{
    policy_t   p;
    tlp_info_t info;
    uint8_t    later_run[32];
    vector_policy(&p, 8000);                                /* the bucket starts empty */
    start(&p, true);

    CHECK(dp_push_tlp(A, tlp, sealed_write(0, 64, 1)));
    CHECK(dp_push_tlp(A, tlp, sealed_write(0, 64, 2)));
    ticks(2 * ERA_CELLS / INTERVALS);
    for (unsigned i = 0; i < 2; i++) {
        size_t n = dp_pop_tlp(H, got);
        CHECK(n == 12 + SEAL_RECORD_BYTES && tlp_parse(got, n, &info));
        CHECK(info.address == SEALED_BASE + (uint64_t)i * SEAL_RECORD_BYTES);
    }

    /* A large completion waits for the bucket and five records wait behind it; then the run ends. */
    CHECK(dp_push_tlp(A, tlp, readable(1024, 3)));
    for (unsigned i = 0; i < 5; i++) {
        CHECK(dp_push_tlp(A, tlp, sealed_write(0x100 * i, 64, 10 + i)));
    }
    ticks(2);
    CHECK_EQ(dp_pop_tlp(H, got), 0);
    CHECK(A->gov.held.used > 5 * SEAL_RECORD_BYTES);

    fill_pattern(later_run, 32, 98);
    CHECK(new_run(&p, later_run));
    CHECK(dp_push_tlp(A, tlp, sealed_write(0, 64, 20)));
    ticks(2 * ERA_CELLS / INTERVALS);
    size_t n = dp_pop_tlp(H, got);
    CHECK(n == 12 + SEAL_RECORD_BYTES && tlp_parse(got, n, &info));
    CHECK(info.address == SEALED_BASE + 2 * SEAL_RECORD_BYTES);        /* the next place: the five took none */
    CHECK_BYTES(got + 12, later_run, 32);
    CHECK(load_u64_be(got + 12 + 32) == 0);
}

/**
 * An interval is the era over the intervals per era, rounded up: when they do not divide the era it
 * holds fewer intervals than the policy names, never more, and readable output stays under the cap.
 */
static void test_intervals_round_up(void)
{
    enum { CAP = 8000, ERAS = 20 };
    static const struct { uint32_t intervals, cells; } sizes[] = {
        { 33, 2 }, { 20, 4 }, { 63, 2 }, { 64, 1 }, { 1, 64 }, { 8, 8 },
    };
    policy_t p;
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        vector_policy(&p, CAP);
        p.release_intervals_per_era = sizes[i].intervals;
        power_on(1u << 30, ERA_CELLS);
        CHECK(csr_policy_load(A, &p));
        CHECK_EQ(A->gov.interval_cells, sizes[i].cells);
    }

    vector_policy(&p, CAP);
    p.release_intervals_per_era = 33;                       /* rounded down, 1 cell: 64 intervals an era */
    start(&p, true);
    const uint64_t refill = CAP / 33 - RELEASE_PATTERN_CHARGE_BYTES;
    CHECK_EQ(A->gov.refill, refill);

    uint64_t charged = 0;
    unsigned sent = 0, over = 0;
    for (unsigned t = 0; t < ERAS * ERA_CELLS; t++) {
        while (A->gov.held.used < 50000 && dp_push_tlp(A, tlp, readable(16, (uint8_t)sent))) {
            sent++;                                         /* always more than can leave */
        }
        tick();
        size_t n;
        while ((n = dp_pop_tlp(H, got)) != 0) {
            charged += n + READABLE_TLP_CHARGE_BYTES;
        }
        uint64_t intervals = A->cell_times / A->gov.interval_cells;
        uint64_t eras      = (A->cell_times + ERA_CELLS - 1) / ERA_CELLS;
        over += charged + intervals * RELEASE_PATTERN_CHARGE_BYTES > eras * CAP;
    }
    CHECK_EQ(over, 0);
    CHECK(charged >= (uint64_t)ERAS * (ERA_CELLS / 2) * refill * 9 / 10);    /* the cap was there to be used */
}

/**
 * Records are sealed under the key of their epoch (SEAL_EPOCH_SHIFT): the guard changes key as the
 * sequence enters a new epoch, the record there is the Python reference's, and records of different
 * epochs restore in any order.
 */
static void test_seal_epochs(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these inputs */
    enum { RECORDS = 6 };                                   /* two at the end of epoch 0, four in epoch 1 */
    static uint8_t records[RECORDS][SEAL_RECORD_BYTES];
    const uint64_t first = CV_RECORD_LATER_SEQUENCE - 5;
    policy_t       p;
    tlp_info_t     info;
    vector_policy(&p, 60000);
    p.allow_count = 0;
    start(&p, true);
    CHECK_EQ(SEAL_EPOCH_SHIFT, CV_SEAL_EPOCH_SHIFT);
    CHECK((first >> SEAL_EPOCH_SHIFT) == 0 && (CV_RECORD_LATER_SEQUENCE >> SEAL_EPOCH_SHIFT) == 1);
    A->gov.seal_sequence = first;                           /* as if this run had sealed 2^24 - 2 records */

    for (unsigned i = 0; i < RECORDS; i++) {
        CHECK(dp_push_tlp(A, tlp, i == RECORDS - 1
                                      ? sealed_write(CV_RECORD_LATER_OFFSET, CV_RECORD_LATER_BYTES, CV_SEED_RECORD_LATER)
                                      : sealed_write(0x100 * i, 64, 50 + i)));
    }
    CHECK_EQ(A->gov.seal_epoch, 1);
    ticks(4 * ERA_CELLS / INTERVALS);
    for (unsigned i = 0; i < RECORDS; i++) {
        CHECK_EQ(dp_pop_tlp(H, got), 12 + SEAL_RECORD_BYTES);
        CHECK(load_u64_be(got + 12 + 32) == first + i);
        memcpy(records[i], got + 12, SEAL_RECORD_BYTES);
    }
    CHECK_SHA256(records[RECORDS - 1], SEAL_RECORD_BYTES, CV_RECORD_LATER_SHA256);

    /* Back in mixed order, so the guard needs epoch 1's key, then 0's, then 1's again. */
    static const unsigned back[RECORDS] = { 2, 0, 5, 1, 3, 4 };
    for (unsigned i = 0; i < RECORDS; i++) {
        CHECK(offer_record((uint8_t)i, records[back[i]]));
    }
    ticks(12);
    for (unsigned i = 0; i < RECORDS; i++) {
        bool   later = back[i] == RECORDS - 1;
        size_t n     = dp_pop_tlp(A, got);
        CHECK_EQ(n, 12 + 64);
        CHECK(tlp_parse(got, n, &info));
        CHECK(info.address == RESTORE_BASE + (later ? CV_RECORD_LATER_OFFSET : 0x100 * back[i]));
        fill_pattern(payload, 64, later ? CV_SEED_RECORD_LATER : 50 + back[i]);
        CHECK_BYTES(got + 12, payload, 64);
    }
    CHECK_EQ(A->n.unsealed_records, RECORDS);
    CHECK_EQ(csr_alarms(A), 0);

    /* A record's sequence names its epoch's key: moved into another epoch, it does not open. */
    store_u64_be(records[0] + 32, first + ((uint64_t)1 << SEAL_EPOCH_SHIFT));
    CHECK(offer_record(9, records[0]));
    ticks(4);
    CHECK_EQ(dp_pop_tlp(A, got), 0);
    CHECK_EQ(A->n.unseal_failures, 1);
}

/**
 * SEAL_KEY is taken once a run.  A second write, of the same root or another, is refused and changes
 * nothing, so the record sequence, and with it the nonces under the root, never starts again.
 */
static void test_seal_key_once(void)
{
    policy_t p;
    uint8_t  key[32], salt[4], other_run[32];

    vector_policy(&p, 60000);
    start(&p, true);                                        /* writes the run's seal root */
    CHECK(dp_push_tlp(A, tlp, sealed_write(0x0040, 64, 60)));
    ticks(3 * ERA_CELLS / INTERVALS);
    CHECK_EQ(dp_pop_tlp(H, got), 12 + SEAL_RECORD_BYTES);
    CHECK_BYTES(got + 12, run_id, 32);
    CHECK(load_u64_be(got + 12 + 32) == 0);

    kdf10_seal_key(storage, run_id, key, salt);
    CHECK(!csr_seal_key_write(A, run_id, key, salt));       /* the same root again */
    fill_pattern(other_run, 32, 97);
    kdf10_seal_key(storage, other_run, key, salt);
    CHECK(!csr_seal_key_write(A, other_run, key, salt));    /* another run's */

    CHECK(dp_push_tlp(A, tlp, sealed_write(0x0080, 64, 61)));
    ticks(3 * ERA_CELLS / INTERVALS);
    CHECK_EQ(dp_pop_tlp(H, got), 12 + SEAL_RECORD_BYTES);
    CHECK_BYTES(got + 12, run_id, 32);                      /* still the first root's run ... */
    CHECK(load_u64_be(got + 12 + 32) == 1);                 /* ... and its sequence ran on */

    CHECK(new_run(&p, other_run));                          /* a new run takes one again */
}

/** A cap near 2^32 bytes an interval still refills the bucket to the burst: the sum is taken in 64 bits. */
static void test_refill_does_not_wrap(void)
{
    policy_t p;
    vector_policy(&p, UINT32_MAX);
    p.release_intervals_per_era = 1;                        /* the whole cap in one interval */
    start(&p, true);
    CHECK_EQ(A->gov.refill, UINT32_MAX - RELEASE_PATTERN_CHARGE_BYTES);
    CHECK_EQ(A->gov.interval_cells, ERA_CELLS);
    for (unsigned interval = 1; interval <= 3; interval++) {
        ticks(ERA_CELLS);
        CHECK_EQ(A->gov.tokens, p.burst_bytes);             /* in 32 bits the second sum wrapped to less */
    }
}

static const test_case_t tests[] = {
    TEST(test_policy_encoding_and_checks),
    TEST(test_no_policy_no_data),
    TEST(test_data_before_policy),
    TEST(test_wire_profile),
    TEST(test_readable_is_capped),
    TEST(test_sealed_records),
    TEST(test_order_is_kept),
    TEST(test_restore),
    TEST(test_restore_stays_in_window),
    TEST(test_allow_list),
    TEST(test_refused_on_arrival),
    TEST(test_refusal_without_room),
    TEST(test_dropped_when_full),
    TEST(test_noninterference),
    TEST(test_places_after_restart),
    TEST(test_intervals_round_up),
    TEST(test_seal_epochs),
    TEST(test_seal_key_once),
    TEST(test_refill_does_not_wrap),
};

TEST_MAIN(tests)
