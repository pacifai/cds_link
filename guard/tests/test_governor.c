/*
 * test_governor.c -- unit tests for model/policy.c and model/governor.c: the
 * accelerator guard's policy.  Two datapaths joined cell for cell
 * (bare_pair.h); the accelerator's is given a policy and a seal key as
 * firmware would give them.
 *
 * What is checked: the two classes of outbound traffic and the bound on the
 * readable one; that sealed records have one shape whatever the accelerator
 * wrote, and are the bytes the Python reference makes; that order is kept;
 * that records restore; and the inbound allow-list.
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
    CHECK(policy_check(&p, 15310000) == NULL);

    /* Any change changes the hash. */
    q = p; q.readable_bytes_per_era++;          policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);
    q = p; q.sealed_bytes += 4096;              policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);
    q = p; q.allow[1].kinds |= TLP_MSG;         policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);
    q = p; q.sealed_requester ^= 1;             policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);
    q = p; q.profile = POLICY_WIRE;             policy_hash(&q, other); CHECK(memcmp(hash, other, 32) != 0);

    /* What cannot be loaded. */
    q = p; q.profile = 7;                                   CHECK(policy_check(&q, 1024) != NULL);
    q = p; q.release_intervals_per_era = 0;                 CHECK(policy_check(&q, 1024) != NULL);
    q = p; q.release_intervals_per_era = 2048;              CHECK(policy_check(&q, 1024) != NULL);   /* more intervals than cells */
    q = p; q.readable_bytes_per_era = 64 * 5 - 1;           CHECK(policy_check(&q, 1024) != NULL);   /* the cap is below the pattern's charge */
    q = p; q.readable_bytes_per_era = 64 * 5;               CHECK(policy_check(&q, 1024) == NULL);
    q = p; q.burst_bytes = TLP_BYTES_MAX + 2;               CHECK(policy_check(&q, 1024) != NULL);   /* a full-size TLP could never leave */
    q = p; q.burst_bytes = 12 * 65536;                      CHECK(policy_check(&q, 1024) != NULL);
    q = p; q.sealed_bytes = 4096 + 4;                       CHECK(policy_check(&q, 1024) != NULL);   /* not whole records */
    q = p; q.sealed_base = SEALED_BASE + 2;                 CHECK(policy_check(&q, 1024) != NULL);
    q = p; q.sealed_base = UINT64_MAX - 4095;               CHECK(policy_check(&q, 1024) != NULL);   /* wraps */
    q = p; q.restore_base = 2;                              CHECK(policy_check(&q, 1024) != NULL);
    q = p; q.allow_count = POLICY_ALLOW_ENTRIES + 1;        CHECK(policy_check(&q, 1024) != NULL);
    q = p; q.allow[0].base = UINT64_MAX;                    CHECK(policy_check(&q, 1024) != NULL);

    policy_wire(&q);
    CHECK(policy_check(&q, 1) == NULL);

    power_on(1u << 30, ERA_CELLS);                          /* and the datapath loads only what passes */
    q = p; q.burst_bytes = 0;
    CHECK(!csr_policy_load(A, &q));
    CHECK(!A->gov.loaded);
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
    csr_restart(A);                                         /* one policy per run: a restart unloads it */
    CHECK(!A->gov.loaded);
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
    for (unsigned t = 0; t < 4; t++) {
        tick();
    }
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
    for (unsigned t = 0; t < 3 * ERA_CELLS / INTERVALS; t++) {
        tick();
    }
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
    for (unsigned t = 0; t < 4 * ERA_CELLS / INTERVALS; t++) {
        tick();
    }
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
    for (unsigned t = 0; t < 2 * ERA_CELLS; t++) {
        tick();
    }
    CHECK_EQ(A->n.sealed_records, before);
    CHECK(A->n.cap_waits > 0);                              /* held: this cap lets nothing readable out */
    CHECK_EQ(dp_pop_tlp(H, got), 0);

    /* And so is everything when the guard has no seal key. */
    vector_policy(&p, 60000);
    start(&p, false);
    CHECK(dp_push_tlp(A, tlp, sealed_write(0, 64, 1)));
    for (unsigned t = 0; t < 2 * ERA_CELLS; t++) {
        tick();
    }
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
    for (unsigned t = 0; t < 3 * ERA_CELLS / INTERVALS; t++) {
        tick();
    }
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
    for (unsigned t = 0; t < 8; t++) {
        tick();
    }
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
    uint8_t new_run[32];
    fill_pattern(new_run, 32, 99);
    csr_restart(A);
    csr_restart(H);
    CHECK(csr_policy_load(A, &p));
    key_both(true);
    kdf10_seal_key(storage, new_run, key, salt);
    csr_seal_key_write(A, new_run, key, salt);
    CHECK(dp_push_tlp(H, tlp, tlp_build_mwr(tlp, 0x0100, 1, UNSEAL_BASE, records[0], SEAL_RECORD_BYTES)));
    tick();
    tick();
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
    CHECK(dp_push_tlp(H, tlp, tlp_build_mwr(tlp, 0x0100, 2, UNSEAL_BASE, records[2], SEAL_RECORD_BYTES)));
    records[1][0] ^= 1;                                     /* another run id */
    CHECK(dp_push_tlp(H, tlp, tlp_build_mwr(tlp, 0x0100, 3, UNSEAL_BASE, records[1], SEAL_RECORD_BYTES)));
    CHECK(dp_push_tlp(H, tlp, tlp_build_mwr(tlp, 0x0100, 4, UNSEAL_BASE, records[3], 64)));
    for (unsigned t = 0; t < 6; t++) {
        tick();
    }
    CHECK_EQ(dp_pop_tlp(A, got), 0);
    CHECK_EQ(A->n.unseal_failures, 1);                      /* the altered one; the next waits for its key */
    CHECK(csr_unseal_wanted(A, wanted));
    csr_unseal_key_write(A, wanted, NULL, NULL);            /* firmware cannot derive it */
    CHECK_EQ(dp_pop_tlp(A, got), 0);
    CHECK_EQ(A->n.unseal_failures, 3);
    CHECK_EQ(csr_alarms(A), ALARM_UNSEAL);
    CHECK_EQ(A->n.unsealed_records, 4 + 1);                 /* counters run from power-on */
}

/** Inbound, only what the allow-list names reaches the accelerator; a refused request gets its refusal at once. */
static void test_allow_list(void)
{
    policy_t   p;
    tlp_info_t info;
    vector_policy(&p, INTERVALS * RELEASE_PATTERN_CHARGE_BYTES);        /* no readable output can leave ... */
    start(&p, true);
    fill_pattern(payload, 64, 9);

    struct { unsigned n; bool pass, answered; } c[12];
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
#undef SEND
    for (unsigned t = 0; t < 6; t++) {
        tick();
        tick();
    }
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
    for (unsigned t = 0; t < 6; t++) {
        tick();
    }
    static const uint8_t refused_tags[] = { 2, 3, 5, 7, 9 };
    while ((n = dp_pop_tlp(H, got)) != 0) {                 /* ... yet the refusals arrive: they are the guard's own */
        CHECK_EQ(n, 12);
        CHECK(tlp_parse(got, n, &info));
        CHECK_EQ(info.kind, TLP_CPL);
        CHECK_EQ(got[6] >> 5, 1);                           /* Unsupported Request */
        CHECK_EQ(info.requester_id, 0x0100);
        CHECK(refusals < sizeof refused_tags && info.tag == refused_tags[refusals]);
        refusals++;
    }
    CHECK_EQ(refusals, 5);
    CHECK_EQ(A->n.tlps_out, 3);
    CHECK_EQ(A->n.filter_refused, 7);
    CHECK_EQ(csr_alarms(A), ALARM_FILTER);
    CHECK_EQ(A->n.readable_tlps, 0);
}

static const test_case_t tests[] = {
    TEST(test_policy_encoding_and_checks),
    TEST(test_no_policy_no_data),
    TEST(test_wire_profile),
    TEST(test_readable_is_capped),
    TEST(test_sealed_records),
    TEST(test_order_is_kept),
    TEST(test_restore),
    TEST(test_allow_list),
};

TEST_MAIN(tests)
