/*
 * test_pair.c -- two whole guards, datapath model and control plane, joined
 * cell for cell in this process (guard_test.h): the behavior of
 * SPEC/PROTOCOL-guard.md sections 4 and 5 end to end.  Bring-up from HELLO
 * to era keys; data both ways; a new key every era; restarts from either
 * side; what happens when a key is late or the firmware stops; the policy
 * report; and sealing and restore across runs.
 *
 * Eras here are 64 cell times and bring-up eras 16, so a test of dozens of
 * eras takes a second or two.  Everything is seeded: a failure repeats.
 * The firmware takes time, as a firmware meeting the specification's speed
 * requirement would (guard_test.h, fw_delay_t); test_firmware_delay checks
 * that requirement.
 */

#include "guard_test.h"

enum { ERA = 64, BRINGUP = 16, UP_WITHIN = 4 * BRINGUP };

static pair_t  P;
static uint8_t tlp[TLP_BYTES_MAX], got[TLP_BYTES_MAX];

/* The default configurations of a host guard and an accelerator guard. */
static void default_configs(fw_config_t *h, fw_config_t *a)
{
    pair_default_config(h, ROLE_HOST);
    pair_default_config(a, ROLE_ACCELERATOR);
}

static void start(uint32_t seed)
{
    fw_config_t h, a;
    default_configs(&h, &a);
    CHECK(pair_start(&P, &h, &a, "pair test passphrase", seed));
}

/* The count of every event that ends a run, at one guard. */
static uint64_t ends(int who)
{
    const uint64_t *e = P.events[who];
    return e[FW_END_TAG] + e[FW_END_PROTOCOL] + e[FW_END_KEY_EXHAUSTED] + e[FW_END_PEER_RESTART]
         + e[FW_END_K0_TOO_LONG] + e[FW_END_KEY_LATE];
}

/* ------------------------------------------------------------------------ */

/** From power-on to TLPs flowing: HELLO, K0, the first exchange, era keys, in two short eras. */
static void test_bring_up(void)
{
    start(1);
    CHECK(!dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, 0x1000, 4, 1)));       /* nothing before the link is up */

    unsigned ticks = 0;
    while (!pair_link_up(&P) && ticks < 10 * UP_WITHIN) {
        pair_tick(&P);
        ticks++;
        /* Until both lanes are on era keys, no DATA cell is sent by either guard. */
        if (!dp_link_up(&P.g[HOST]->dp)) {
            CHECK_EQ(P.g[HOST]->dp.n.tx_data, 0);
        }
    }
    CHECK(pair_link_up(&P));
    CHECK_MSG(ticks <= 2 * BRINGUP + 8, "link up after %u cell times", ticks);
    CHECK(ticks >= 2 * BRINGUP);                                                /* the first key waits for its era boundary */
    uint64_t before = P.ticks;
    pair_settle(&P);                                                            /* each firmware notices at its next pass */
    ticks += (unsigned)(P.ticks - before);

    for (int i = 0; i < 2; i++) {
        const fw_t *fw = &P.g[i]->fw;
        csr_counters_t n;
        csr_counters(&P.g[i]->dp, &n);
        CHECK_EQ(P.events[i][FW_RUN_START], 1);
        CHECK_EQ(P.events[i][FW_LINK_UP], 1);
        CHECK_EQ(P.events[i][FW_KEY_TX], 1);
        CHECK_EQ(P.events[i][FW_KEY_RX], 1);
        CHECK_EQ(ends(i) + P.events[i][FW_STALL] + P.events[i][FW_BAD_MESSAGE], 0);
        CHECK(n.tx_hello >= 1 && n.tx_hello <= 4);                              /* a handful of HELLOs, then sealed cells */
        CHECK_EQ(n.tx_hello + n.tx_ctrl + n.tx_fill, n.tx_cells);
        CHECK_EQ(n.tx_cells, ticks);                                            /* one cell every cell time, from the first */
        CHECK_EQ(n.rx_rejected, 0);
        CHECK(fw->keyed && fw->tx_era_key);
    }
    /* Both guards hold the same run id and mirrored roots. */
    CHECK_BYTES(P.g[HOST]->fw.run_id, P.g[ACC]->fw.run_id, KDF10_RUN_ID_BYTES);
    CHECK_BYTES(P.g[HOST]->fw.run_id, P.g[HOST]->fw.nonce, HELLO_NONCE_BYTES);  /* host nonce first */
    CHECK_BYTES(P.g[HOST]->fw.root_tx, P.g[ACC]->fw.root_rx, 32);
    CHECK_BYTES(P.g[HOST]->fw.root_rx, P.g[ACC]->fw.root_tx, 32);
    CHECK(memcmp(P.g[HOST]->fw.root_tx, P.g[HOST]->fw.root_rx, 32) != 0);
    pair_stop(&P);
}

/**
 * The firmware's speed requirement (SPEC/PROTOCOL-guard.md section 4.3): one era's exchange, key pair +
 * encapsulation + decapsulation, within a short era, and within a quarter of one to be comfortable.
 * Eras here are 4,096 cell times with short eras of 64, the production BRINGUP_ERA_DIVISOR, so a
 * cell time is 0.24 ms and a short era 15.6 ms.
 *
 *   the default firmware (guard_test.h, FW_US_*), 3.9 ms: up in two short eras; K0 seals less than
 *     the one full era K0_ERAS_MAX allows
 *   three times slower, 11.7 ms: inside the limit, still up
 *   five times slower, 19.5 ms: past it.  Each CT answers a key pair already wiped, the link never
 *     comes up, and the run fails closed when K0 has lasted too long.  A firmware this slow counts its
 *     eras late, so K0 seals more than one full era; the datapath's key limit, (1 + grace) eras, holds.
 */
static void test_firmware_delay(void)
{
    enum { LONG_ERA = 4096, SHORT_ERA = LONG_ERA / BRINGUP_ERA_DIVISOR };
    static const struct { uint32_t slower; uint32_t exchange_cells; bool up; } CASES[] = {
        { 1, 3 + 8 + 6,    true  },
        { 3, 9 + 23 + 18,  true  },
        { 5, 15 + 37 + 29, false },
    };
    for (unsigned c = 0; c < sizeof CASES / sizeof CASES[0]; c++) {
        fw_config_t h, a;
        default_configs(&h, &a);
        h.era_cells         = a.era_cells         = LONG_ERA;
        h.bringup_era_cells = a.bringup_era_cells = SHORT_ERA;
        CHECK(pair_start(&P, &h, &a, "firmware delay", 30 + c));
        for (int i = 0; i < 2; i++) {
            P.fw_delay[i].keypair = fw_delay_cells(CASES[c].slower * FW_US_KEYPAIR, LONG_ERA);
            P.fw_delay[i].encaps  = fw_delay_cells(CASES[c].slower * FW_US_ENCAPS, LONG_ERA);
            P.fw_delay[i].ct_open = fw_delay_cells(CASES[c].slower * FW_US_CT_OPEN, LONG_ERA);
        }
        const fw_delay_t *d = &P.fw_delay[HOST];
        CHECK_EQ(d->keypair + d->encaps + d->ct_open, CASES[c].exchange_cells);
        CHECK((d->keypair + d->encaps + d->ct_open < SHORT_ERA) == CASES[c].up);    /* the limit, as cells */

        uint64_t k0_most = 0;                                           /* cells sealed under one K0 */
        for (unsigned t = 0; t < 2 * LONG_ERA && !pair_link_up(&P); t++) {
            pair_tick(&P);
            const lane_t *tx = &P.g[HOST]->dp.tx;
            if (tx->cur.valid && !tx->cur.era_key && tx->counter > k0_most) {
                k0_most = tx->counter;
            }
        }
        bool up = pair_link_up(&P);
        CHECK_MSG(up == CASES[c].up, "%ux slower: link %s within two eras", CASES[c].slower, up ? "up" : "not up");
        CHECK(k0_most <= (uint64_t)(1 + h.grace_eras) * LONG_ERA);
        if (CASES[c].up) {
            CHECK_MSG(k0_most <= 4 * SHORT_ERA, "%ux slower: %llu cells under K0", CASES[c].slower,
                      (unsigned long long)k0_most);
            CHECK_EQ(pair_transfer(&P, HOST, 20, 40 + c, LONG_ERA), 20);
            CHECK_EQ(ends(HOST) + ends(ACC), 0);
        } else {
            for (int i = 0; i < 2; i++) {
                csr_counters_t n;
                csr_counters(&P.g[i]->dp, &n);
                CHECK(P.events[i][FW_END_K0_TOO_LONG] >= 1);           /* failed closed, and started over */
                CHECK_EQ(P.events[i][FW_KEY_TX], 0);
                CHECK_EQ(n.tx_data + n.rx_data, 0);
            }
        }
        pair_stop(&P);
    }
}

/** TLPs of every size cross both ways intact while keys change underneath them. */
static void test_data_both_ways(void)
{
    start(2);
    CHECK(pair_run_until_up(&P, UP_WITHIN));
    CHECK_EQ(pair_transfer(&P, HOST, 400, 1000, 20 * ERA), 400);
    CHECK_EQ(pair_transfer(&P, ACC, 400, 2000, 20 * ERA), 400);
    CHECK(P.events[HOST][FW_KEY_TX] >= 3);                  /* several eras went by */
    CHECK_EQ(ends(HOST) + ends(ACC), 0);
    pair_stop(&P);
}

/** Every era each direction moves to a fresh key: no stall, no key kept, over forty eras. */
static void test_new_key_every_era(void)
{
    enum { ERAS = 40 };
    uint8_t  previous[2][32] = { { 0 } };
    unsigned changes[2] = { 0 }, checks = 0;
    start(3);
    CHECK(pair_run_until_up(&P, UP_WITHIN));
    for (unsigned t = 0; t < ERAS * ERA; t++) {
        pair_tick(&P);
        if (t % ERA == ERA / 2) {                           /* mid-era: look at the key each transmit lane uses */
            for (int i = 0; i < 2; i++) {
                const uint8_t *key = (const uint8_t *)P.g[i]->dp.tx.cur.key.round_keys;
                changes[i] += memcmp(key, previous[i], 32) != 0;
                memcpy(previous[i], key, 32);
            }
            checks++;
        }
    }
    for (int i = 0; i < 2; i++) {
        csr_counters_t n;
        csr_counters(&P.g[i]->dp, &n);
        CHECK_EQ(changes[i], checks);                       /* a different key at every look */
        CHECK(P.events[i][FW_KEY_TX] >= ERAS && P.events[i][FW_KEY_TX] <= ERAS + 2);
        /* A receive key for every transmit key of the peer, and at most the one now in flight more. */
        CHECK(P.events[i][FW_KEY_RX] >= P.events[1 - i][FW_KEY_TX] && P.events[i][FW_KEY_RX] <= P.events[1 - i][FW_KEY_TX] + 1);
        CHECK_EQ(P.events[i][FW_STALL] + ends(i) + P.events[i][FW_BAD_MESSAGE], 0);
        CHECK_EQ(P.events[i][FW_RUN_START], 1);
        CHECK(n.tx_ctrl <= 4 * (uint64_t)(ERAS + 4));       /* three control cells an era, and the policy report */
        CHECK(P.g[i]->dp.tx.counter <= ERA + 2);            /* no key seals more than an era of cells */
    }
    pair_stop(&P);
}

/** Either guard starting over takes the other with it: a new run id, new keys, and the link is up again at once. */
static void test_restart_and_relink(void)
{
    uint8_t  old_run[KDF10_RUN_ID_BYTES], old_root[32];
    uint8_t  seen[8][KDF10_RUN_ID_BYTES];
    unsigned runs = 0;
    start(4);
    CHECK(pair_run_until_up(&P, UP_WITHIN));
    CHECK_EQ(pair_transfer(&P, HOST, 50, 1, 5 * ERA), 50);
    memcpy(seen[runs++], P.g[HOST]->fw.run_id, KDF10_RUN_ID_BYTES);

    for (int who = 0; who < 3; who++) {                     /* the host, the accelerator guard, then both at once */
        memcpy(old_run, P.g[HOST]->fw.run_id, sizeof old_run);
        memcpy(old_root, P.g[HOST]->fw.root_tx, 32);
        uint64_t host_ends = ends(HOST), acc_ends = ends(ACC);
        CHECK(dp_push_tlp(&P.g[ACC]->dp, tlp, test_mwr(tlp, 0x1000, 1024, 9)));  /* something in flight */

        if (who != 1) {
            fw_restart(&P.g[HOST]->fw, FW_END_PROTOCOL);
        }
        if (who != 0) {
            fw_restart(&P.g[ACC]->fw, FW_END_PROTOCOL);
        }
        CHECK(!pair_link_up(&P));
        CHECK(!dp_push_tlp(&P.g[who == 1 ? ACC : HOST]->dp, tlp, test_mwr(tlp, 0x1000, 4, 1)));
        unsigned ticks = 0;
        while (!pair_link_up(&P) && ticks < 10 * UP_WITHIN) {
            pair_tick(&P);
            ticks++;
        }
        CHECK_MSG(pair_link_up(&P) && ticks <= 2 * BRINGUP + 12, "case %d: relinked after %u cell times", who, ticks);
        CHECK(ends(HOST) == host_ends + 1 && ends(ACC) == acc_ends + 1);        /* one end of run each, no storm */
        CHECK(memcmp(P.g[HOST]->fw.run_id, old_run, sizeof old_run) != 0);
        CHECK(memcmp(P.g[HOST]->fw.root_tx, old_root, 32) != 0);
        CHECK_BYTES(P.g[HOST]->fw.run_id, P.g[ACC]->fw.run_id, KDF10_RUN_ID_BYTES);
        CHECK_EQ(dp_pop_tlp(&P.g[HOST]->dp, got), 0);                           /* what was in flight went with the run */
        CHECK_EQ(pair_transfer(&P, HOST, 50, 10 + (uint32_t)who, 5 * ERA), 50);
        CHECK_EQ(pair_transfer(&P, ACC, 50, 20 + (uint32_t)who, 5 * ERA), 50);
        memcpy(seen[runs++], P.g[HOST]->fw.run_id, KDF10_RUN_ID_BYTES);
    }
    for (unsigned i = 0; i < runs; i++) {                   /* every run had its own id, in both halves */
        for (unsigned j = i + 1; j < runs; j++) {
            CHECK(memcmp(seen[i], seen[j], 16) != 0 && memcmp(seen[i] + 16, seen[j] + 16, 16) != 0);
        }
    }
    CHECK_EQ(P.g[HOST]->fw.runs, 4);
    pair_stop(&P);
}

/**
 * The peer's firmware stops answering: the sender raises the stall alarm at the first era its next key is
 * late, keeps the current key for its grace and no longer, then fails closed.  When the peer answers again
 * the pair relinks.
 */
static void test_late_key(void)
{
    for (unsigned grace = 0; grace <= 2; grace += 2) {
        fw_config_t h, a;
        default_configs(&h, &a);
        h.grace_eras = a.grace_eras = grace;
        CHECK(pair_start(&P, &h, &a, "late key", 5 + grace));
        CHECK(pair_run_until_up(&P, UP_WITHIN));
        pair_run(&P, 3 * ERA + ERA / 2);
        CHECK_EQ(P.events[HOST][FW_STALL] + ends(HOST), 0);

        P.fw_paused[ACC] = true;                            /* the accelerator guard's firmware hangs; its datapath runs on */
        uint64_t max_under_one_key = 0;
        unsigned t, stall_at = 0;
        for (t = 0; t < (grace + 4) * ERA && ends(HOST) == 0; t++) {
            pair_tick(&P);
            if (P.g[HOST]->dp.tx.cur.valid && P.g[HOST]->dp.tx.counter > max_under_one_key) {
                max_under_one_key = P.g[HOST]->dp.tx.counter;
            }
            if (stall_at == 0 && P.events[HOST][FW_STALL] != 0) {
                stall_at = t;
            }
        }
        CHECK_EQ(P.events[HOST][FW_END_KEY_LATE], 1);       /* failed closed */
        CHECK_EQ(P.events[HOST][FW_STALL], 1);              /* the alarm came first, at the first miss */
        CHECK(stall_at <= 2 * ERA);
        CHECK_MSG(t >= grace * ERA && t <= (grace + 2) * ERA + 8, "grace %u eras: failed closed after %u cell times", grace, t);
        CHECK(max_under_one_key <= (uint64_t)(1 + grace) * ERA);                /* within the key's limit */
        CHECK_EQ(csr_alarms(&P.g[HOST]->dp) & ALARM_KEY_EXHAUSTED, 0);          /* firmware acted before the datapath had to */
        CHECK(!dp_link_up(&P.g[HOST]->dp));
        CHECK(!dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, 0x1000, 4, 1)));

        P.fw_paused[ACC] = false;                           /* it answers again */
        CHECK(pair_run_until_up(&P, UP_WITHIN + 16));
        CHECK_EQ(pair_transfer(&P, HOST, 50, 3, 5 * ERA), 50);
        pair_stop(&P);
    }
}

/** A guard's own firmware stops: its datapath wipes the transmit key at the limit by itself and data stops. */
static void test_datapath_enforces_key_limit(void)
{
    start(8);
    CHECK(pair_run_until_up(&P, UP_WITHIN));
    pair_run(&P, ERA + 10);
    P.fw_paused[HOST] = true;
    P.fw_paused[ACC]  = true;                               /* nobody is left to restart anything */
    uint64_t most = 0;
    for (unsigned t = 0; t < 6 * ERA; t++) {
        pair_tick(&P);
        if (P.g[HOST]->dp.tx.cur.valid && P.g[HOST]->dp.tx.counter > most) {
            most = P.g[HOST]->dp.tx.counter;
        }
    }
    CHECK(most <= 3 * ERA);                                 /* (1 + grace) eras, grace 2 */
    CHECK(most > 2 * ERA);
    CHECK(!P.g[HOST]->dp.tx.cur.valid && !P.g[ACC]->dp.tx.cur.valid);
    CHECK(!dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, 0x1000, 4, 1)));
    CHECK(P.g[HOST]->dp.alarms & ALARM_KEY_EXHAUSTED);

    P.fw_paused[HOST] = false;                              /* firmware returns, finds the alarm, starts a new run */
    P.fw_paused[ACC]  = false;
    CHECK(pair_run_until_up(&P, UP_WITHIN + 16));
    CHECK_EQ(P.events[HOST][FW_END_KEY_EXHAUSTED] + P.events[ACC][FW_END_KEY_EXHAUSTED]
             + P.events[HOST][FW_END_PEER_RESTART] + P.events[ACC][FW_END_PEER_RESTART], 2);
    pair_stop(&P);
}

static unsigned drop_all(pair_t *p, int from, const uint8_t c[CELL_WIRE_BYTES], uint8_t out[WIRE_OUT_MAX][CELL_WIRE_BYTES])
{
    (void)p; (void)from; (void)c; (void)out;
    return 0;
}

/** With nobody at the other end a guard goes on offering its HELLO, raises the stall alarm, and never has a key. */
static void test_no_peer(void)
{
    csr_counters_t n;
    start(9);
    P.hook[ACC] = drop_all;                                 /* the host hears nothing */
    pair_run(&P, 3 * STALL_ERAS * BRINGUP + 5);
    csr_counters(&P.g[HOST]->dp, &n);
    CHECK_EQ(n.tx_hello, n.tx_cells);
    CHECK_EQ(n.tx_cells, 3 * STALL_ERAS * BRINGUP + 5);
    CHECK_EQ(P.events[HOST][FW_STALL], 3);
    CHECK_EQ(P.events[HOST][FW_RUN_START] + ends(HOST), 0);
    CHECK(!P.g[HOST]->fw.keyed && !P.g[HOST]->dp.tx.cur.valid);

    /*
     * The accelerator guard heard the host's HELLO, but the host never heard the accelerator's, so no
     * HELLO echoed the accelerator's nonce and it is not keyed either.
     */
    CHECK(!P.g[ACC]->fw.keyed);
    P.hook[ACC] = NULL;                                     /* the wire is mended */
    CHECK(pair_run_until_up(&P, UP_WITHIN));
    pair_stop(&P);
}

/** The accelerator guard reports its policy's hash; a host guard told what to expect lets data flow only for that policy. */
static void test_policy_report(void)
{
    fw_config_t h, a;
    uint8_t     hash[POLICY_HASH_BYTES];
    default_configs(&h, &a);
    policy_guarded_default(&a.policy);
    a.policy.era_cells      = a.era_cells;
    a.policy.allow_count    = 1;
    a.policy.allow[0].kinds = TLP_MWR | TLP_MRD | TLP_CPL;
    policy_hash(&a.policy, hash);

    h.expect_policy = true;                                 /* the policy it expects is the one in force */
    memcpy(h.expected_policy, hash, sizeof hash);
    CHECK(pair_start(&P, &h, &a, "policy", 10));
    CHECK(pair_run_until_up(&P, UP_WITHIN));
    CHECK(P.g[HOST]->fw.have_peer_policy);
    CHECK_BYTES(P.g[HOST]->fw.peer_policy, hash, sizeof hash);
    CHECK_EQ(P.events[HOST][FW_POLICY_MISMATCH], 0);
    CHECK_EQ(pair_transfer(&P, HOST, 20, 1, 5 * ERA), 20);
    pair_stop(&P);

    a.policy.readable_bytes_per_era *= 2;                   /* the accelerator guard runs a looser policy than expected */
    CHECK(pair_start(&P, &h, &a, "policy", 11));
    pair_run(&P, 6 * ERA);
    CHECK_EQ(P.events[HOST][FW_POLICY_MISMATCH], 1);
    CHECK(P.g[HOST]->fw.tx_era_key);                        /* keyed, and yet */
    CHECK(!dp_link_up(&P.g[HOST]->dp));                     /* no TLP passes the host guard, in either direction */
    CHECK(!dp_push_tlp(&P.g[HOST]->dp, tlp, test_mwr(tlp, 0x1000, 4, 1)));
    fill_pattern(got, 64, 1);
    CHECK(dp_push_tlp(&P.g[ACC]->dp, tlp, tlp_build_cpld(tlp, 0x0300, 0x0100, 1, got, 64)));
    pair_run(&P, 2 * ERA);
    CHECK_EQ(dp_pop_tlp(&P.g[HOST]->dp, got), 0);
    CHECK_EQ(P.g[HOST]->dp.n.tx_data, 0);
    pair_stop(&P);

    h.expect_policy = false;                                /* a host guard told nothing still learns the hash */
    CHECK(pair_start(&P, &h, &a, "policy", 12));
    CHECK(pair_run_until_up(&P, UP_WITHIN));
    policy_hash(&a.policy, hash);
    CHECK_BYTES(P.g[HOST]->fw.peer_policy, hash, sizeof hash);
    pair_stop(&P);
}

/**
 * The guarded profile end to end, with the control plane deriving the seal keys: sealed writes reach the
 * host as records; after a restart, a new run under new keys restores the old run's records.
 */
static void test_seal_and_restore_across_runs(void)
{
    enum { SEALED = 0x80000000u, UNSEAL = 0x90000000u, RESTORE = 0xA0000000u, RECORDS = 6 };
    static uint8_t records[RECORDS][SEAL_RECORD_BYTES], data[256];
    fw_config_t    h, a;
    tlp_info_t     info;
    default_configs(&h, &a);
    policy_guarded_default(&a.policy);
    a.policy.era_cells    = a.era_cells;
    a.policy.sealed_base  = SEALED;
    a.policy.sealed_bytes = 64 * 4096;
    a.policy.unseal_base  = UNSEAL;
    a.policy.unseal_bytes = 4096;
    a.policy.restore_base = RESTORE;
    a.have_storage_key    = true;
    kdf10_demo_storage_key((const uint8_t *)"seal", 4, a.storage_key);
    CHECK(pair_start(&P, &h, &a, "seal", 13));
    CHECK(pair_run_until_up(&P, UP_WITHIN));

    for (unsigned i = 0; i < RECORDS; i++) {
        fill_pattern(data, sizeof data, 70 + i);
        CHECK(dp_push_tlp(&P.g[ACC]->dp, tlp, tlp_build_mwr(tlp, 0x0300, 0, SEALED + 0x1000 * i, data, sizeof data)));
    }
    unsigned have = 0;
    for (unsigned t = 0; t < ERA && have < RECORDS; t++) {
        pair_tick(&P);
        size_t n;
        while ((n = dp_pop_tlp(&P.g[HOST]->dp, got)) != 0) {
            CHECK_EQ(n, 12 + SEAL_RECORD_BYTES);
            CHECK(tlp_parse(got, n, &info) && info.address == SEALED + (uint64_t)have * SEAL_RECORD_BYTES);
            CHECK_BYTES(got + 12, P.g[ACC]->fw.run_id, 32);
            memcpy(records[have++], got + 12, SEAL_RECORD_BYTES);
        }
    }
    CHECK_EQ(have, RECORDS);

    fw_restart(&P.g[ACC]->fw, FW_END_PROTOCOL);             /* a new run: new nonces, new seal key */
    CHECK(pair_run_until_up(&P, UP_WITHIN + 16));
    CHECK(memcmp(records[0], P.g[ACC]->fw.run_id, 32) != 0);

    for (unsigned i = 0; i < RECORDS; i++) {                /* the host hands the old records back */
        CHECK(dp_push_tlp(&P.g[HOST]->dp, tlp, tlp_build_mwr(tlp, 0x0100, (uint8_t)i, UNSEAL, records[i], SEAL_RECORD_BYTES)));
    }
    unsigned restored = 0;
    for (unsigned t = 0; t < ERA && restored < RECORDS; t++) {
        pair_tick(&P);
        size_t n;
        while ((n = dp_pop_tlp(&P.g[ACC]->dp, got)) != 0) {
            CHECK_EQ(n, 12 + sizeof data);
            CHECK(tlp_parse(got, n, &info) && info.address == RESTORE + 0x1000ull * restored);
            fill_pattern(data, sizeof data, 70 + restored);
            CHECK_BYTES(got + 12, data, sizeof data);
            restored++;
        }
    }
    CHECK_EQ(restored, RECORDS);
    CHECK_EQ(P.events[ACC][FW_UNSEAL], 0);

    /* An accelerator guard without the storage key seals nothing and restores nothing. */
    pair_stop(&P);
    a.have_storage_key = false;
    CHECK(pair_start(&P, &h, &a, "seal", 14));
    CHECK(pair_run_until_up(&P, UP_WITHIN));
    CHECK(dp_push_tlp(&P.g[HOST]->dp, tlp, tlp_build_mwr(tlp, 0x0100, 0, UNSEAL, records[0], SEAL_RECORD_BYTES)));
    for (unsigned t = 0; t < 16; t++) {
        pair_tick(&P);
        CHECK_EQ(dp_pop_tlp(&P.g[ACC]->dp, got), 0);
    }
    CHECK_EQ(P.events[ACC][FW_UNSEAL], 1);
    CHECK_EQ(P.g[ACC]->dp.n.sealed_records, 0);
    pair_stop(&P);
}

/** Configurations that cannot work are refused at power-on. */
static void test_configuration_checks(void)
{
    static datapath_t dp;
    static fw_t       fw;
    static identity_t id;
    fw_config_t       cfg;
    test_rng_t        rng;
    dp_config_t       dc;
    test_rng_seed(&rng, "config", 1);
    CHECK(session_identity((const uint8_t *)"x", 1, ROLE_HOST, MODE_PQ1024, &id));

    pair_default_config(&cfg, ROLE_HOST);
    fw_datapath_config(&cfg, &dc);
    CHECK_EQ(dc.role, HELLO_ROLE_HOST);
    CHECK(dc.key_cells_max == 3 * (uint64_t)ERA);           /* (1 + grace) eras */
    dp_init(&dp, &dc);
    CHECK(fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));

    cfg.role = ROLE_ENCLAVE;                                /* an edge-link role */
    CHECK(!fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));
    pair_default_config(&cfg, ROLE_HOST);
    cfg.bringup_era_cells = 8;                              /* too short for an era's control cells */
    CHECK(!fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));
    pair_default_config(&cfg, ROLE_HOST);
    cfg.bringup_era_cells = cfg.era_cells / 2;              /* K0 could outlast one full era of cells */
    CHECK(!fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));
    pair_default_config(&cfg, ROLE_ACCELERATOR);
    policy_guarded_default(&cfg.policy);
    cfg.policy.era_cells = cfg.era_cells;
    CHECK(fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));
    cfg.policy.burst_bytes = 100;                           /* a policy the datapath would refuse */
    CHECK(!fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));
    policy_guarded_default(&cfg.policy);
    cfg.policy.era_cells = cfg.era_cells * 2;               /* a policy for longer eras: its cap would come twice as fast */
    CHECK(!fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));

    /* One era key seals cells for 1 + grace eras, and must stay within AES-GCM's limit (KEY_CELLS_MAX). */
    pair_default_config(&cfg, ROLE_HOST);
    cfg.era_cells         = ERA_CELLS_GEN5_X16;
    cfg.bringup_era_cells = ERA_CELLS_GEN5_X16 / BRINGUP_ERA_DIVISOR;
    cfg.grace_eras        = GRACE_ERAS_GEN5;
    CHECK(fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));
    cfg.grace_eras        = GRACE_ERAS_GEN5 + 1;
    CHECK(!fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));
    cfg.era_cells         = 2 * ERA_CELLS_GEN5_X16;          /* at least a Gen6 era */
    cfg.grace_eras        = GRACE_ERAS_GEN6;
    CHECK(fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));
    cfg.grace_eras        = UINT32_MAX;                     /* 1 + grace would wrap to 0 in 32 bits */
    CHECK(!fw_init(&fw, &cfg, &id, &dp, test_rng_bytes, &rng));
    fw_datapath_config(&cfg, &dc);
    CHECK(dc.key_cells_max == ((uint64_t)UINT32_MAX + 1) * cfg.era_cells);
}

static const test_case_t tests[] = {
    TEST(test_configuration_checks),
    TEST(test_bring_up),
    TEST(test_firmware_delay),
    TEST(test_data_both_ways),
    TEST(test_new_key_every_era),
    TEST(test_restart_and_relink),
    TEST(test_late_key),
    TEST(test_datapath_enforces_key_limit),
    TEST(test_no_peer),
    TEST(test_policy_report),
    TEST(test_seal_and_restore_across_runs),
};

TEST_MAIN(tests)
