/*
 * test_exchange.c -- unit tests for src/exchange.c: the classical (X25519)
 * and quantum-safe (X25519 + ML-KEM-768) era exchanges against the Python
 * reference's vectors (exchange_vectors.h), made from the same seeds, and the
 * binding of each era secret to both identities, classically and against a
 * quantum attacker.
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
static exchange_identity_t S, R;

static void make_ends(void)
{
    memcpy(S.own_sk, PYV_X_SENDER_SK, 32);
    memcpy(S.peer_pk, PYV_X_RECEIVER_PK, 32);
    memcpy(S.own_kem_dk, PYV_X_SENDER_KEM_DK, MLKEM768_DK_BYTES);
    memcpy(S.peer_kem_ek, PYV_X_RECEIVER_KEM_EK, MLKEM768_EK_BYTES);
    memcpy(R.own_sk, PYV_X_RECEIVER_SK, 32);
    memcpy(R.peer_pk, PYV_X_SENDER_PK, 32);
    memcpy(R.own_kem_dk, PYV_X_RECEIVER_KEM_DK, MLKEM768_DK_BYTES);
    memcpy(R.peer_kem_ek, PYV_X_SENDER_KEM_EK, MLKEM768_EK_BYTES);
}

/** Mallory: her own X25519 and ML-KEM keys. */
static void make_mallory(uint8_t sk[32], uint8_t pk[32], uint8_t kem_ek[MLKEM768_EK_BYTES],
                         uint8_t kem_dk[MLKEM768_DK_BYTES])
{
    uint8_t d[32], z[32];
    seed(sk, 777);
    x25519_base(pk, sk);
    seed(d, 778);
    seed(z, 779);
    CHECK(mlkem768_keygen(d, z, kem_ek, kem_dk));
}

/** The sizes the carousel and the key-object table are built from. */
static void test_sizes(void)
{
    CHECK_EQ(exchange_ek_bytes(MODE_CLASSICAL), 32);
    CHECK_EQ(exchange_ct_bytes(MODE_CLASSICAL), 32);
    CHECK_EQ(exchange_ek_bytes(MODE_PQ), EX_EK_PQ_BYTES);
    CHECK_EQ(exchange_ct_bytes(MODE_PQ), EX_CT_PQ_BYTES);
    CHECK_EQ(EX_EK_PQ_BYTES, 32 + MLKEM768_EK_BYTES + MLKEM768_CT_BYTES);
    CHECK_EQ(EX_CT_PQ_BYTES, 32 + 2 * MLKEM768_CT_BYTES);
    CHECK_EQ(sizeof PYV_X_PQ_EK, EX_EK_PQ_BYTES);
    CHECK_EQ(sizeof PYV_X_PQ_CT, EX_CT_PQ_BYTES);
    CHECK_EQ(EX_CT_OBJ_PQ_BYTES, 8 + EX_CT_PQ_BYTES);
    CHECK((int)KEY_OBJ_MAX_BYTES >= (int)EX_EK_PQ_BYTES && (int)KEY_OBJ_MAX_BYTES >= (int)EX_CT_OBJ_PQ_BYTES);
}

/** Classical: keygen, encaps and decaps reproduce the Python's EK, dk, CT and era secret. */
static void test_classical_matches_python(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these seeds */
    uint8_t seeds[EX_SEEDS_MAX][32], ek[EX_EK_PQ_BYTES], ct[EX_CT_PQ_BYTES], ss[32], ss2[32];
    dk_t    dk;
    make_ends();
    seed(seeds[0], PYV_X_SEED_CL_KEYGEN_XS);
    CHECK(exchange_keygen(MODE_CLASSICAL, seeds, &R, ek, &dk));
    CHECK_BYTES(ek, PYV_X_CL_EK, 32);
    CHECK_BYTES(dk.xs, PYV_X_CL_DK, 32);

    seed(seeds[0], PYV_X_SEED_CL_ENCAPS_XS);
    CHECK(exchange_encaps(MODE_CLASSICAL, ek, &S, seeds, ct, ss));
    CHECK_BYTES(ct, PYV_X_CL_CT, 32);
    CHECK_BYTES(ss, PYV_X_CL_SS, 32);

    CHECK(exchange_decaps(MODE_CLASSICAL, &dk, ct, &R, ss2));
    CHECK_BYTES(ss2, PYV_X_CL_SS, 32);
}

/** Quantum-safe: the same, with the three ML-KEM terms. */
static void test_pq_matches_python(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these seeds */
    uint8_t seeds[EX_SEEDS_MAX][32], ek[EX_EK_PQ_BYTES], ct[EX_CT_PQ_BYTES], ss[32], ss2[32];
    dk_t    dk;
    make_ends();
    seed(seeds[0], PYV_X_SEED_PQ_KEYGEN_XS);
    seed(seeds[1], PYV_X_SEED_PQ_KEYGEN_D);
    seed(seeds[2], PYV_X_SEED_PQ_KEYGEN_Z);
    seed(seeds[3], PYV_X_SEED_PQ_KEYGEN_M_SE);
    CHECK(exchange_keygen(MODE_PQ, seeds, &R, ek, &dk));
    CHECK_BYTES(ek, PYV_X_PQ_EK, EX_EK_PQ_BYTES);
    CHECK_BYTES(dk.xs, PYV_X_PQ_DK_X, 32);
    CHECK_BYTES(dk.kem, PYV_X_PQ_DK_KEM, MLKEM768_DK_BYTES);
    CHECK_BYTES(dk.kem_se, PYV_X_PQ_DK_KEM_SE, 32);

    seed(seeds[0], PYV_X_SEED_PQ_ENCAPS_XS);
    seed(seeds[1], PYV_X_SEED_PQ_ENCAPS_M_EE);
    seed(seeds[2], PYV_X_SEED_PQ_ENCAPS_M_ES);
    CHECK(exchange_encaps(MODE_PQ, ek, &S, seeds, ct, ss));
    CHECK_BYTES(ct, PYV_X_PQ_CT, EX_CT_PQ_BYTES);
    CHECK_BYTES(ss, PYV_X_PQ_SS, 32);

    CHECK(exchange_decaps(MODE_PQ, &dk, ct, &R, ss2));
    CHECK_BYTES(ss2, PYV_X_PQ_SS, 32);
}

/** Every input of the era secret matters: changing any one of ee, es, se or an ML-KEM secret changes it. */
static void test_era_secret_depends_on_every_term(void)
{
    uint8_t t[6][32], base[32], other[32];
    for (int i = 0; i < 6; i++) {
        seed(t[i], 5 + (uint32_t)i);
    }
    kdf_era_secret(t[0], t[1], t[2], (const uint8_t (*)[32])&t[3], KDF_ERA_KEM_TERMS, base);
    for (int i = 0; i < 6; i++) {
        uint8_t changed[6][32];
        memcpy(changed, t, sizeof changed);
        changed[i][0] ^= 1;
        kdf_era_secret(changed[0], changed[1], changed[2], (const uint8_t (*)[32])&changed[3], KDF_ERA_KEM_TERMS, other);
        CHECK_MSG(memcmp(base, other, 32) != 0, "flipping term %d left the era secret unchanged", i);
    }
    kdf_era_secret(t[0], t[1], t[2], NULL, 0, other);                 /* classical: no ML-KEM terms */
    CHECK_MSG(memcmp(base, other, 32) != 0, "the ML-KEM secrets do not change the era secret");
}

/**
 * The classical identity binding (PROTOCOL-edge.md 2): an attacker who holds the
 * receiver's long-term keys but not the sender's identity secret cannot make
 * a CT whose era secret the receiver derives, and an attacker who substitutes
 * its own EK cannot learn the secret the real sender then encapsulates.  In
 * pq mode Mallory's keys are entirely her own, X25519 and ML-KEM.
 */
static void test_identity_binding(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    static uint8_t m_kem_ek[MLKEM768_EK_BYTES], m_kem_dk[MLKEM768_DK_BYTES];
    uint8_t        m_sk[32], m_pk[32];
    make_ends();
    make_mallory(m_sk, m_pk, m_kem_ek, m_kem_dk);
    for (size_t mi = 0; mi < 2; mi++) {
        uint8_t seeds[EX_SEEDS_MAX][32], ek[EX_EK_PQ_BYTES], ct[EX_CT_PQ_BYTES], ss_forger[32], ss_rx[32];
        dk_t    dk;
        for (int i = 0; i < EX_SEEDS_MAX; i++) seed(seeds[i], 700 + (uint32_t)i);
        CHECK(exchange_keygen(modes[mi], seeds, &R, ek, &dk));

        /* A forged CT "from S", made with Mallory's identity: R derives a different secret. */
        exchange_identity_t forger = S;
        memcpy(forger.own_sk, m_sk, 32);
        memcpy(forger.own_kem_dk, m_kem_dk, MLKEM768_DK_BYTES);
        CHECK(exchange_encaps(modes[mi], ek, &forger, seeds, ct, ss_forger));
        CHECK(exchange_decaps(modes[mi], &dk, ct, &R, ss_rx));
        CHECK_MSG(memcmp(ss_forger, ss_rx, 32) != 0, "mode %zu: a CT made without S's identity gave R's secret", mi);

        /* A substituted EK: S encapsulates to Mallory's key; Mallory, with the EK secret but not R's
         * identity, derives a different secret from S's. */
        uint8_t ss_sender[32], ss_mallory[32];
        CHECK(exchange_encaps(modes[mi], ek, &S, seeds, ct, ss_sender));
        exchange_identity_t posing = R;
        memcpy(posing.own_sk, m_sk, 32);
        memcpy(posing.own_kem_dk, m_kem_dk, MLKEM768_DK_BYTES);
        CHECK(exchange_decaps(modes[mi], &dk, ct, &posing, ss_mallory));
        CHECK_MSG(memcmp(ss_sender, ss_mallory, 32) != 0, "mode %zu: the EK holder learned the secret without R's identity", mi);
    }
}

/**
 * The binding against a quantum attacker (PROTOCOL-edge.md 5.6): one who holds every
 * X25519 secret, both ends' identities included (a quantum computer recovers
 * them from the public keys), but neither end's static ML-KEM key.  In pq mode
 * it can neither forge a CT the receiver derives the same secret from, nor
 * learn the secret the sender encapsulates to an EK it substituted.  In
 * classical mode the same attacker succeeds at both: the test is meaningful.
 */
static void test_quantum_attacker_needs_an_identity_key(void)
{
    static uint8_t m_kem_ek[MLKEM768_EK_BYTES], m_kem_dk[MLKEM768_DK_BYTES];
    uint8_t        m_sk[32], m_pk[32];
    make_ends();
    make_mallory(m_sk, m_pk, m_kem_ek, m_kem_dk);
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    for (size_t mi = 0; mi < 2; mi++) {
        bool    pq = modes[mi] == MODE_PQ;
        uint8_t seeds[EX_SEEDS_MAX][32], ek[EX_EK_PQ_BYTES], ct[EX_CT_PQ_BYTES], ss_a[32], ss_b[32];
        dk_t    dk;
        for (int i = 0; i < EX_SEEDS_MAX; i++) seed(seeds[i], 900 + (uint32_t)i);

        /* Posing as S to R: S's X25519 secret, but Mallory's ML-KEM key in place of S's. */
        exchange_identity_t as_sender = S;
        memcpy(as_sender.own_kem_dk, m_kem_dk, MLKEM768_DK_BYTES);
        CHECK(exchange_keygen(modes[mi], seeds, &R, ek, &dk));
        CHECK(exchange_encaps(modes[mi], ek, &as_sender, seeds, ct, ss_a));
        CHECK(exchange_decaps(modes[mi], &dk, ct, &R, ss_b));
        CHECK_MSG((memcmp(ss_a, ss_b, 32) == 0) == !pq,
                  "%s: a forger with every X25519 secret %s R's era secret", pq ? "pq" : "classical",
                  pq ? "obtained" : "did not obtain");

        /* Posing as R to S: Mallory's EK (made as R would, but she cannot open what goes to R's static
         * key); S encapsulates to it; Mallory decapsulates with R's X25519 secret and her ML-KEM key. */
        exchange_identity_t as_receiver = R;
        memcpy(as_receiver.own_kem_dk, m_kem_dk, MLKEM768_DK_BYTES);
        dk_t m_dk;
        CHECK(exchange_keygen(modes[mi], seeds, &as_receiver, ek, &m_dk));
        CHECK(exchange_encaps(modes[mi], ek, &S, seeds, ct, ss_a));
        CHECK(exchange_decaps(modes[mi], &m_dk, ct, &as_receiver, ss_b));
        CHECK_MSG((memcmp(ss_a, ss_b, 32) == 0) == !pq,
                  "%s: an EK substituted by an attacker with every X25519 secret %s S's era secret",
                  pq ? "pq" : "classical", pq ? "gave it" : "did not give it");
        /* ... and with R's own ML-KEM key the same steps do give it, so the attempt was otherwise right. */
        CHECK(exchange_decaps(modes[mi], &m_dk, ct, &R, ss_b));
        CHECK(memcmp(ss_a, ss_b, 32) == 0);
    }
}

/** Every fresh seed gives a fresh key pair, and two encapsulations to one EK give two different secrets. */
static void test_freshness(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    make_ends();
    for (size_t mi = 0; mi < 2; mi++) {
        uint8_t seeds[EX_SEEDS_MAX][32], ek1[EX_EK_PQ_BYTES], ek2[EX_EK_PQ_BYTES], ct1[EX_CT_PQ_BYTES], ct2[EX_CT_PQ_BYTES];
        uint8_t ss1[32], ss2[32], ss3[32];
        dk_t    dk1, dk2;
        for (int i = 0; i < EX_SEEDS_MAX; i++) seed(seeds[i], 100 + (uint32_t)i);
        CHECK(exchange_keygen(modes[mi], seeds, &R, ek1, &dk1));
        for (int i = 0; i < EX_SEEDS_MAX; i++) seed(seeds[i], 200 + (uint32_t)i);
        CHECK(exchange_keygen(modes[mi], seeds, &R, ek2, &dk2));
        CHECK(memcmp(ek1, ek2, exchange_ek_bytes(modes[mi])) != 0);

        for (int i = 0; i < EX_SEEDS_MAX; i++) seed(seeds[i], 300 + (uint32_t)i);
        CHECK(exchange_encaps(modes[mi], ek1, &S, seeds, ct1, ss1));
        for (int i = 0; i < EX_SEEDS_MAX; i++) seed(seeds[i], 400 + (uint32_t)i);
        CHECK(exchange_encaps(modes[mi], ek1, &S, seeds, ct2, ss2));
        CHECK(memcmp(ct1, ct2, exchange_ct_bytes(modes[mi])) != 0);
        CHECK(memcmp(ss1, ss2, 32) != 0);

        CHECK(exchange_decaps(modes[mi], &dk1, ct1, &R, ss3));
        CHECK_BYTES(ss3, ss1, 32);
        CHECK(exchange_decaps(modes[mi], &dk2, ct1, &R, ss3));      /* the wrong key: a different secret */
        CHECK(memcmp(ss3, ss1, 32) != 0);
    }
}

/** A low-order X25519 point as EK, CT or peer identity is refused, and nothing is produced (the Python's _x25519_or_none). */
static void test_low_order_points_refused(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    make_ends();
    for (size_t mi = 0; mi < 2; mi++) {
        uint8_t seeds[EX_SEEDS_MAX][32], ek[EX_EK_PQ_BYTES], ct[EX_CT_PQ_BYTES], ss[32];
        dk_t    dk;
        for (int i = 0; i < EX_SEEDS_MAX; i++) seed(seeds[i], 500 + (uint32_t)i);
        CHECK(exchange_keygen(modes[mi], seeds, &R, ek, &dk));
        CHECK(exchange_encaps(modes[mi], ek, &S, seeds, ct, ss));

        uint8_t bad_ek[EX_EK_PQ_BYTES], bad_ct[EX_CT_PQ_BYTES];
        memcpy(bad_ek, ek, sizeof bad_ek);
        memset(bad_ek, 0, 32);                                  /* the X25519 half: the zero point */
        CHECK(!exchange_encaps(modes[mi], bad_ek, &S, seeds, ct, ss));
        CHECK_MSG(ct_equal(ss, ZERO32, 32), "a refused encapsulation left a secret behind");
        exchange_identity_t low_peer = S;
        memset(low_peer.peer_pk, 0, 32);                        /* a low-order receiver identity */
        CHECK(!exchange_encaps(modes[mi], ek, &low_peer, seeds, ct, ss));
        CHECK(exchange_encaps(modes[mi], ek, &S, seeds, ct, ss));
        memcpy(bad_ct, ct, sizeof bad_ct);
        memset(bad_ct, 0, 32);
        CHECK(!exchange_decaps(modes[mi], &dk, bad_ct, &R, ss));
        CHECK_MSG(ct_equal(ss, ZERO32, 32), "a refused decapsulation left a secret behind");
        memcpy(bad_ct, ct, sizeof bad_ct);
        memset(bad_ct, 0, 32);
        bad_ct[0] = 1;                                          /* the point of order 1 */
        CHECK(!exchange_decaps(modes[mi], &dk, bad_ct, &R, ss));
        low_peer = R;
        memset(low_peer.peer_pk, 0, 32);                        /* a low-order sender identity */
        CHECK(!exchange_decaps(modes[mi], &dk, ct, &low_peer, ss));
    }
}

/** A corrupted CT does not yield the era secret (ML-KEM rejects implicitly: a different secret, never an error). */
static void test_corrupted_ct_gives_another_secret(void)
{
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    make_ends();
    for (size_t mi = 0; mi < 2; mi++) {
        uint8_t seeds[EX_SEEDS_MAX][32], ek[EX_EK_PQ_BYTES], ct[EX_CT_PQ_BYTES], ss[32], ss2[32];
        dk_t    dk;
        for (int i = 0; i < EX_SEEDS_MAX; i++) seed(seeds[i], 600 + (uint32_t)i);
        CHECK(exchange_keygen(modes[mi], seeds, &R, ek, &dk));
        CHECK(exchange_encaps(modes[mi], ek, &S, seeds, ct, ss));
        size_t n = exchange_ct_bytes(modes[mi]);
        for (size_t pos = 0; pos < n; pos += n / 7) {
            uint8_t bad[EX_CT_PQ_BYTES];
            memcpy(bad, ct, n);
            bad[pos] ^= 0x10;
            bool ok = exchange_decaps(modes[mi], &dk, bad, &R, ss2);
            CHECK(!ok || memcmp(ss2, ss, 32) != 0);
        }
        if (modes[mi] == MODE_PQ) {
            /* A corrupted encapsulation inside the EK (to the sender's static key) gives the sender
             * another kem_se, so the two ends' secrets differ: a denial of service, nothing else. */
            uint8_t bad_ek[EX_EK_PQ_BYTES];
            memcpy(bad_ek, ek, sizeof bad_ek);
            bad_ek[EX_EK_PQ_BYTES - 5] ^= 0x10;
            CHECK(exchange_encaps(modes[mi], bad_ek, &S, seeds, ct, ss));
            CHECK(exchange_decaps(modes[mi], &dk, ct, &R, ss2));
            CHECK(memcmp(ss, ss2, 32) != 0);
        }
    }
}

static const test_case_t tests[] = {
    TEST(test_sizes),
    TEST(test_classical_matches_python),
    TEST(test_pq_matches_python),
    TEST(test_era_secret_depends_on_every_term),
    TEST(test_identity_binding),
    TEST(test_quantum_attacker_needs_an_identity_key),
    TEST(test_freshness),
    TEST(test_low_order_points_refused),
    TEST(test_corrupted_ct_gives_another_secret),
};

TEST_MAIN(tests)
