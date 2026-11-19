/*
 * test_exchange.c -- unit tests for src/exchange.c: the classical (X25519)
 * and quantum-safe (X25519 + ML-KEM-768) era exchanges against the Python
 * reference's vectors (exchange_vectors.h), made from the same seeds, and the
 * binding of each era secret to both identities.
 */

#include "test_main.h"

#include "constants.h"
#include "exchange.h"
#include "kdf.h"
#include "bytes.h"
#include "x25519.h"

#include "vectors/exchange_vectors.h"
#include "vectors/kdf_vectors.h"

static void seed(uint8_t out[32], uint32_t which)
{
    fill_pattern(out, 32, which);
}

/* The two ends of one channel, as in the vectors: S sends (encapsulates), R receives (decapsulates). */
#define S_SK PYV_X_SENDER_SK
#define S_PK PYV_X_SENDER_PK
#define R_SK PYV_X_RECEIVER_SK
#define R_PK PYV_X_RECEIVER_PK

/** The sizes the carousel and the key-object table are built from. */
static void test_sizes(void)
{
    CHECK_EQ(exchange_ek_bytes(MODE_CLASSICAL), 32);
    CHECK_EQ(exchange_ct_bytes(MODE_CLASSICAL), 32);
    CHECK_EQ(exchange_ek_bytes(MODE_PQ), EK_PQ_BYTES);
    CHECK_EQ(exchange_ct_bytes(MODE_PQ), CT_PQ_BYTES);
    CHECK_EQ(EK_PQ_BYTES, 32 + MLKEM768_EK_BYTES);
    CHECK_EQ(CT_PQ_BYTES, 32 + MLKEM768_CT_BYTES);
    CHECK_EQ(sizeof PYV_X_PQ_EK, EK_PQ_BYTES);
    CHECK_EQ(sizeof PYV_X_PQ_CT, CT_PQ_BYTES);
    CHECK_EQ(CT_OBJ_PQ_BYTES, 8 + CT_PQ_BYTES);
    CHECK(KEY_OBJ_MAX_BYTES >= EK_PQ_BYTES && KEY_OBJ_MAX_BYTES >= CT_OBJ_PQ_BYTES);
}

/** Classical: keygen, encaps and decaps reproduce the Python's EK, dk, CT and era secret. */
static void test_classical_matches_python(void)
{
    uint8_t seeds[SEEDS_MAX][32], ek[EK_PQ_BYTES], ct[CT_PQ_BYTES], ss[32], ss2[32];
    dk_t    dk;
    seed(seeds[0], PYV_X_SEED_CL_KEYGEN_XS);
    CHECK(exchange_keygen(MODE_CLASSICAL, seeds, ek, &dk));
    CHECK_BYTES(ek, PYV_X_CL_EK, 32);
    CHECK_BYTES(dk.xs, PYV_X_CL_DK, 32);

    seed(seeds[0], PYV_X_SEED_CL_ENCAPS_XS);
    CHECK(exchange_encaps(MODE_CLASSICAL, ek, S_SK, R_PK, seeds, ct, ss));
    CHECK_BYTES(ct, PYV_X_CL_CT, 32);
    CHECK_BYTES(ss, PYV_X_CL_SS, 32);

    CHECK(exchange_decaps(MODE_CLASSICAL, &dk, ct, R_SK, S_PK, ss2));
    CHECK_BYTES(ss2, PYV_X_CL_SS, 32);
}

/** Quantum-safe: the same, with the ML-KEM half. */
static void test_pq_matches_python(void)
{
    uint8_t seeds[SEEDS_MAX][32], ek[EK_PQ_BYTES], ct[CT_PQ_BYTES], ss[32], ss2[32];
    dk_t    dk;
    seed(seeds[0], PYV_X_SEED_PQ_KEYGEN_XS);
    seed(seeds[1], PYV_X_SEED_PQ_KEYGEN_D);
    seed(seeds[2], PYV_X_SEED_PQ_KEYGEN_Z);
    CHECK(exchange_keygen(MODE_PQ, seeds, ek, &dk));
    CHECK_BYTES(ek, PYV_X_PQ_EK, EK_PQ_BYTES);
    CHECK_BYTES(dk.xs, PYV_X_PQ_DK_X, 32);
    CHECK_BYTES(dk.kem, PYV_X_PQ_DK_KEM, MLKEM768_DK_BYTES);

    seed(seeds[0], PYV_X_SEED_PQ_ENCAPS_XS);
    seed(seeds[1], PYV_X_SEED_PQ_ENCAPS_M);
    CHECK(exchange_encaps(MODE_PQ, ek, S_SK, R_PK, seeds, ct, ss));
    CHECK_BYTES(ct, PYV_X_PQ_CT, CT_PQ_BYTES);
    CHECK_BYTES(ss, PYV_X_PQ_SS, 32);

    CHECK(exchange_decaps(MODE_PQ, &dk, ct, R_SK, S_PK, ss2));
    CHECK_BYTES(ss2, PYV_X_PQ_SS, 32);
}

/** Every input of the era secret matters: changing any one of ee, es, se or the ML-KEM secret changes it. */
static void test_era_secret_depends_on_every_term(void)
{
    uint8_t t[4][32], base[32], other[32];
    for (int i = 0; i < 4; i++) {
        seed(t[i], 5 + (uint32_t)i);
    }
    kdf_era_secret(t[0], t[1], t[2], t[3], base);
    for (int i = 0; i < 4; i++) {
        uint8_t changed[4][32];
        memcpy(changed, t, sizeof changed);
        changed[i][0] ^= 1;
        kdf_era_secret(changed[0], changed[1], changed[2], changed[3], other);
        CHECK_MSG(memcmp(base, other, 32) != 0, "flipping term %d left the era secret unchanged", i);
    }
    kdf_era_secret(t[0], t[1], t[2], NULL, other);                 /* classical: no ML-KEM term */
    CHECK_MSG(memcmp(base, other, 32) != 0, "the ML-KEM secret does not change the era secret");
}

/**
 * The identity binding (PROTOCOL.md 2): an attacker who holds the
 * receiver's long-term keys (its identity secret and the PSK) but not the
 * sender's identity secret cannot make a CT whose era secret the receiver
 * derives, and an attacker who substitutes its own EK cannot learn the secret
 * the real sender then encapsulates (that needs the receiver's identity secret).
 */
static void test_identity_binding(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    for (size_t mi = 0; mi < 2; mi++) {
        uint8_t seeds[SEEDS_MAX][32], ek[EK_PQ_BYTES], ct[CT_PQ_BYTES], ss_forger[32], ss_rx[32];
        uint8_t mallory_sk[32], mallory_pk[32];
        dk_t    dk;
        seed(mallory_sk, 777);
        x25519_base(mallory_pk, mallory_sk);
        for (int i = 0; i < SEEDS_MAX; i++) seed(seeds[i], 700 + (uint32_t)i);
        CHECK(exchange_keygen(modes[mi], seeds, ek, &dk));

        /* A forged CT "from S", made with Mallory's identity: R derives a different secret. */
        CHECK(exchange_encaps(modes[mi], ek, mallory_sk, R_PK, seeds, ct, ss_forger));
        CHECK(exchange_decaps(modes[mi], &dk, ct, R_SK, S_PK, ss_rx));
        CHECK_MSG(memcmp(ss_forger, ss_rx, 32) != 0, "mode %zu: a CT made without S's identity gave R's secret", mi);

        /* A substituted EK: S encapsulates to Mallory's key; Mallory, with the EK secret but not R's
         * identity, derives a different secret from S's. */
        uint8_t ss_sender[32], ss_mallory[32];
        CHECK(exchange_encaps(modes[mi], ek, S_SK, R_PK, seeds, ct, ss_sender));
        CHECK(exchange_decaps(modes[mi], &dk, ct, mallory_sk, S_PK, ss_mallory));
        CHECK_MSG(memcmp(ss_sender, ss_mallory, 32) != 0, "mode %zu: the EK holder learned the secret without R's identity", mi);
    }
}

/** Every fresh seed gives a fresh key pair, and two encapsulations to one EK give two different secrets. */
static void test_freshness(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    for (size_t mi = 0; mi < 2; mi++) {
        uint8_t seeds[SEEDS_MAX][32], ek1[EK_PQ_BYTES], ek2[EK_PQ_BYTES], ct1[CT_PQ_BYTES], ct2[CT_PQ_BYTES];
        uint8_t ss1[32], ss2[32], ss3[32];
        dk_t    dk1, dk2;
        for (int i = 0; i < SEEDS_MAX; i++) seed(seeds[i], 100 + (uint32_t)i);
        CHECK(exchange_keygen(modes[mi], seeds, ek1, &dk1));
        for (int i = 0; i < SEEDS_MAX; i++) seed(seeds[i], 200 + (uint32_t)i);
        CHECK(exchange_keygen(modes[mi], seeds, ek2, &dk2));
        CHECK(memcmp(ek1, ek2, exchange_ek_bytes(modes[mi])) != 0);

        for (int i = 0; i < SEEDS_MAX; i++) seed(seeds[i], 300 + (uint32_t)i);
        CHECK(exchange_encaps(modes[mi], ek1, S_SK, R_PK, seeds, ct1, ss1));
        for (int i = 0; i < SEEDS_MAX; i++) seed(seeds[i], 400 + (uint32_t)i);
        CHECK(exchange_encaps(modes[mi], ek1, S_SK, R_PK, seeds, ct2, ss2));
        CHECK(memcmp(ct1, ct2, exchange_ct_bytes(modes[mi])) != 0);
        CHECK(memcmp(ss1, ss2, 32) != 0);

        CHECK(exchange_decaps(modes[mi], &dk1, ct1, R_SK, S_PK, ss3));
        CHECK_BYTES(ss3, ss1, 32);
        CHECK(exchange_decaps(modes[mi], &dk2, ct1, R_SK, S_PK, ss3));      /* the wrong key: a different secret */
        CHECK(memcmp(ss3, ss1, 32) != 0);
    }
}

/** A low-order X25519 point as EK, CT or peer identity is refused, and nothing is produced (the Python's _x25519_or_none). */
static void test_low_order_points_refused(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    for (size_t mi = 0; mi < 2; mi++) {
        uint8_t seeds[SEEDS_MAX][32], ek[EK_PQ_BYTES], ct[CT_PQ_BYTES], ss[32];
        dk_t    dk;
        for (int i = 0; i < SEEDS_MAX; i++) seed(seeds[i], 500 + (uint32_t)i);
        CHECK(exchange_keygen(modes[mi], seeds, ek, &dk));
        CHECK(exchange_encaps(modes[mi], ek, S_SK, R_PK, seeds, ct, ss));

        uint8_t bad_ek[EK_PQ_BYTES], bad_ct[CT_PQ_BYTES], low[32] = {0};
        memcpy(bad_ek, ek, sizeof bad_ek);
        memset(bad_ek, 0, 32);                                  /* the X25519 half: the zero point */
        CHECK(!exchange_encaps(modes[mi], bad_ek, S_SK, R_PK, seeds, ct, ss));
        CHECK_MSG(ct_equal(ss, ZERO32, 32), "a refused encapsulation left a secret behind");
        CHECK(!exchange_encaps(modes[mi], ek, S_SK, low, seeds, ct, ss));     /* a low-order receiver identity */
        CHECK(exchange_encaps(modes[mi], ek, S_SK, R_PK, seeds, ct, ss));
        memcpy(bad_ct, ct, sizeof bad_ct);
        memset(bad_ct, 0, 32);
        CHECK(!exchange_decaps(modes[mi], &dk, bad_ct, R_SK, S_PK, ss));
        CHECK_MSG(ct_equal(ss, ZERO32, 32), "a refused decapsulation left a secret behind");
        memcpy(bad_ct, ct, sizeof bad_ct);
        memset(bad_ct, 0, 32);
        bad_ct[0] = 1;                                          /* the point of order 1 */
        CHECK(!exchange_decaps(modes[mi], &dk, bad_ct, R_SK, S_PK, ss));
        CHECK(!exchange_decaps(modes[mi], &dk, ct, R_SK, low, ss));           /* a low-order sender identity */
    }
}

/** A corrupted CT does not yield the era secret (ML-KEM rejects implicitly: a different secret, never an error). */
static void test_corrupted_ct_gives_another_secret(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    for (size_t mi = 0; mi < 2; mi++) {
        uint8_t seeds[SEEDS_MAX][32], ek[EK_PQ_BYTES], ct[CT_PQ_BYTES], ss[32], ss2[32];
        dk_t    dk;
        for (int i = 0; i < SEEDS_MAX; i++) seed(seeds[i], 600 + (uint32_t)i);
        CHECK(exchange_keygen(modes[mi], seeds, ek, &dk));
        CHECK(exchange_encaps(modes[mi], ek, S_SK, R_PK, seeds, ct, ss));
        size_t n = exchange_ct_bytes(modes[mi]);
        for (size_t pos = 0; pos < n; pos += n / 7) {
            uint8_t bad[CT_PQ_BYTES];
            memcpy(bad, ct, n);
            bad[pos] ^= 0x10;
            bool ok = exchange_decaps(modes[mi], &dk, bad, R_SK, S_PK, ss2);
            CHECK(!ok || memcmp(ss2, ss, 32) != 0);
        }
    }
}

static const test_case_t tests[] = {
    TEST(test_sizes),
    TEST(test_classical_matches_python),
    TEST(test_pq_matches_python),
    TEST(test_era_secret_depends_on_every_term),
    TEST(test_identity_binding),
    TEST(test_freshness),
    TEST(test_low_order_points_refused),
    TEST(test_corrupted_ct_gives_another_secret),
};

TEST_MAIN(tests)
