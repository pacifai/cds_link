/*
 * test_kx.c -- unit tests for src/kx.c: the classical and quantum-safe key
 * exchanges against the Python reference's ClassicalExchange and
 * PQHybridExchange, driven with the same seeds (kx_vectors.h, whose header
 * documents the seed order).
 */

#include "test_main.h"

#include "constants.h"
#include "kdf.h"
#include "kx.h"
#include "session.h"
#include "x25519.h"

#include "vectors/kdf_vectors.h"
#include "vectors/kx_vectors.h"

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

/** A key pair from the vector seeds pattern(32, n), pattern(32, n+1), pattern(32, n+2). */
static void own_from_seeds(kx_mode_t mode, uint32_t first_seed, kx_own_t *own)
{
    uint8_t seeds[KX_SEEDS_MAX][32];
    for (unsigned i = 0; i < KX_SEEDS_MAX; i++) {
        fill_pattern(seeds[i], 32, first_seed + i);
    }
    CHECK(kx_keygen(mode, seeds, own));
}

static void classical_pair(kx_t *E, kx_t *X)
{
    kx_init(E, KX_CLASSICAL, ROLE_ENCLAVE, PYV_KDF_ENCLAVE_SK, PYV_KDF_EXTERNAL_PK);
    kx_init(X, KX_CLASSICAL, ROLE_EXTERNAL, PYV_KDF_EXTERNAL_SK, PYV_KDF_ENCLAVE_PK);
}

static void pq_pair(kx_t *E, kx_t *X)
{
    kx_init(E, KX_PQ, ROLE_ENCLAVE, PYV_KDF_ENCLAVE_PQ_SK, PYV_KDF_EXTERNAL_PQ_PK);
    kx_init(X, KX_PQ, ROLE_EXTERNAL, PYV_KDF_EXTERNAL_PQ_SK, PYV_KDF_ENCLAVE_PQ_PK);
}

/** Installs own[gen] from the seeds and checks the advert against the vector. */
static void install_and_check(kx_t *kx, uint32_t gen, uint32_t first_seed, const uint8_t *expected, size_t len)
{
    kx_own_t own;
    own_from_seeds(kx->mode, first_seed, &own);
    CHECK(kx_install_own(kx, gen, &own));
    uint8_t advert[KX_ADVERT_PQ_BYTES];
    CHECK_EQ(kx_advert(kx, gen, advert), len);
    CHECK_BYTES(advert, expected, len);
    CHECK(!kx_install_own(kx, gen, &own));                  /* already have keys: no-op */
}

/* ------------------------------------------------------------------------ */
/* Classical                                                                */
/* ------------------------------------------------------------------------ */

/** Adverts from the seeds equal the Python's for both roles and generations. */
static void test_classical_adverts_match_python(void)
{
    kx_t E, X;
    classical_pair(&E, &X);
    install_and_check(&E, 0, PYV_KX_CL_SEED_E_G0, PYV_KX_CL_E_ADV_G0, 32);
    install_and_check(&E, 1, PYV_KX_CL_SEED_E_G1, PYV_KX_CL_E_ADV_G1, 32);
    install_and_check(&X, 0, PYV_KX_CL_SEED_X_G0, PYV_KX_CL_X_ADV_G0, 32);
    install_and_check(&X, 1, PYV_KX_CL_SEED_X_G1, PYV_KX_CL_X_ADV_G1, 32);
    CHECK(!kx_needs_resp(&E));
}

/** After exchanging adverts both sides are established with the Python's secret; no response, no beacon. */
static void test_classical_secret_matches_python(void)
{
    kx_t E, X;
    classical_pair(&E, &X);
    install_and_check(&E, 0, PYV_KX_CL_SEED_E_G0, PYV_KX_CL_E_ADV_G0, 32);
    install_and_check(&X, 0, PYV_KX_CL_SEED_X_G0, PYV_KX_CL_X_ADV_G0, 32);
    install_and_check(&E, 1, PYV_KX_CL_SEED_E_G1, PYV_KX_CL_E_ADV_G1, 32);
    install_and_check(&X, 1, PYV_KX_CL_SEED_X_G1, PYV_KX_CL_X_ADV_G1, 32);
    CHECK(!kx_established(&E, 0));

    uint8_t resp[KX_RESP_MAX_BYTES], S[32], S2[32];
    size_t  rlen = 0;
    CHECK(!kx_on_peer_advert(&E, 0, PYV_KX_CL_X_ADV_G0, 32, false, NULL, NULL, resp, &rlen));   /* no response */
    CHECK(!kx_on_peer_advert(&X, 0, PYV_KX_CL_E_ADV_G0, 32, false, NULL, NULL, resp, &rlen));
    CHECK(kx_established(&E, 0) && kx_established(&X, 0));
    CHECK(kx_secret(&E, 0, S) && kx_secret(&X, 0, S2));
    CHECK_BYTES(S, PYV_KX_CL_SECRET_G0, 32);
    CHECK_BYTES(S2, PYV_KX_CL_SECRET_G0, 32);

    kx_on_peer_advert(&E, 1, PYV_KX_CL_X_ADV_G1, 32, false, NULL, NULL, resp, &rlen);
    CHECK(kx_secret(&E, 1, S));
    CHECK_BYTES(S, PYV_KX_CL_SECRET_G1, 32);
    CHECK(!kx_beacon_secret(&E, S));
    CHECK_EQ(kx_on_peer_resp(&E, 0, resp, 100), KX_RESP_IGNORED);
}

/** The first peer advert for a generation wins; a 31-byte advert is ignored; reset keeps own; prune. */
static void test_classical_rules(void)
{
    kx_t E, X;
    classical_pair(&E, &X);
    install_and_check(&E, 0, PYV_KX_CL_SEED_E_G0, PYV_KX_CL_E_ADV_G0, 32);
    uint8_t resp[KX_RESP_MAX_BYTES], other[32], S[32];
    size_t  rlen;
    fill_pattern(other, 32, 77);
    kx_on_peer_advert(&E, 0, PYV_KX_CL_X_ADV_G0, 31, false, NULL, NULL, resp, &rlen);   /* wrong length */
    CHECK(!kx_established(&E, 0));
    kx_on_peer_advert(&E, 0, PYV_KX_CL_X_ADV_G0, 32, false, NULL, NULL, resp, &rlen);
    kx_on_peer_advert(&E, 0, other, 32, false, NULL, NULL, resp, &rlen);                /* ignored: first wins */
    CHECK(kx_secret(&E, 0, S));
    CHECK_BYTES(S, PYV_KX_CL_SECRET_G0, 32);

    kx_reset_peer(&E);
    CHECK(!kx_established(&E, 0));
    uint8_t advert[KX_ADVERT_PQ_BYTES];
    CHECK_EQ(kx_advert(&E, 0, advert), 32);                 /* own kept */
    CHECK_BYTES(advert, PYV_KX_CL_E_ADV_G0, 32);

    for (uint32_t g = 1; g < 5; g++) {
        kx_own_t own;
        own_from_seeds(KX_CLASSICAL, 300 + g, &own);
        kx_install_own(&E, g, &own);
    }
    kx_prune(&E, 3);
    CHECK(!kx_has_own(&E, 0) && !kx_has_own(&E, 2) && kx_has_own(&E, 3) && kx_has_own(&E, 4));
    (void)X;
}

/* ------------------------------------------------------------------------ */
/* Quantum-safe                                                             */
/* ------------------------------------------------------------------------ */

/** pq adverts from the seeds equal the Python's (1216 bytes). */
static void test_pq_adverts_match_python(void)
{
    kx_t E, X;
    pq_pair(&E, &X);
    install_and_check(&E, 0, PYV_KX_PQ_SEED_E_ADV0_XS, PYV_KX_PQ_E_ADV_G0, 1216);
    install_and_check(&X, 0, PYV_KX_PQ_SEED_X_ADV0_XS, PYV_KX_PQ_X_ADV_G0, 1216);
    install_and_check(&E, 1, PYV_KX_PQ_SEED_E_ADV1_XS, PYV_KX_PQ_E_ADV_G1, 1216);
    install_and_check(&X, 1, PYV_KX_PQ_SEED_X_ADV1_XS, PYV_KX_PQ_X_ADV_G1, 1216);
    CHECK(kx_needs_resp(&E));
}

/**
 * The full gen-0 and gen-1 flow in the Python's order: responses with and
 * without the static ciphertext, intermediates, secrets and beacon all equal
 * the Python's on both sides.
 */
static void test_pq_full_flow_matches_python(void)
{
    kx_t E, X;
    pq_pair(&E, &X);
    install_and_check(&E, 0, PYV_KX_PQ_SEED_E_ADV0_XS, PYV_KX_PQ_E_ADV_G0, 1216);
    install_and_check(&X, 0, PYV_KX_PQ_SEED_X_ADV0_XS, PYV_KX_PQ_X_ADV_G0, 1216);

    uint8_t m1[32], m2[32], resp[KX_RESP_MAX_BYTES], S[32], S2[32];
    size_t  rlen = 0;

    /* X answers E's advert, including the static ciphertext (peer_has_statics false). */
    fill_pattern(m1, 32, PYV_KX_PQ_SEED_X_RESP0_M_EPH);
    fill_pattern(m2, 32, PYV_KX_PQ_SEED_X_RESP0_M_STATIC);
    CHECK(kx_on_peer_advert(&X, 0, PYV_KX_PQ_E_ADV_G0, 1216, false, m1, m2, resp, &rlen));
    CHECK_EQ(rlen, 2185);
    CHECK_BYTES(resp, PYV_KX_PQ_X_RESP_G0, 2185);
    CHECK_BYTES(X.gens[0].kss_mine, PYV_KX_PQ_KSS_BY_X_G0, 32);
    CHECK_BYTES(X.sss_mine, PYV_KX_PQ_SSS_BY_X, 32);
    /* idempotent: the same response, no new randomness used */
    CHECK(kx_on_peer_advert(&X, 0, PYV_KX_PQ_E_ADV_G0, 1216, false, NULL, NULL, resp, &rlen));
    CHECK_BYTES(resp, PYV_KX_PQ_X_RESP_G0, 2185);

    CHECK_EQ(kx_on_peer_resp(&E, 0, PYV_KX_PQ_X_RESP_G0, 2185), KX_RESP_ACCEPTED);
    CHECK_BYTES(E.gens[0].kss_peer, PYV_KX_PQ_KSS_BY_X_G0, 32);
    CHECK_BYTES(E.sss_peer, PYV_KX_PQ_SSS_BY_X, 32);
    CHECK(!kx_established(&E, 0));                          /* E has not encapsulated yet */

    fill_pattern(m1, 32, PYV_KX_PQ_SEED_E_RESP0_M_EPH);
    fill_pattern(m2, 32, PYV_KX_PQ_SEED_E_RESP0_M_STATIC);
    CHECK(kx_on_peer_advert(&E, 0, PYV_KX_PQ_X_ADV_G0, 1216, false, m1, m2, resp, &rlen));
    CHECK_EQ(rlen, 2185);
    CHECK_BYTES(resp, PYV_KX_PQ_E_RESP_G0, 2185);
    CHECK_BYTES(E.gens[0].kss_mine, PYV_KX_PQ_KSS_BY_E_G0, 32);
    CHECK_BYTES(E.sss_mine, PYV_KX_PQ_SSS_BY_E, 32);
    CHECK_EQ(kx_on_peer_resp(&X, 0, PYV_KX_PQ_E_RESP_G0, 2185), KX_RESP_ACCEPTED);

    CHECK(kx_established(&E, 0) && kx_established(&X, 0));
    CHECK(kx_secret(&E, 0, S) && kx_secret(&X, 0, S2));
    CHECK_BYTES(S, PYV_KX_PQ_SECRET_G0, 32);
    CHECK_BYTES(S2, PYV_KX_PQ_SECRET_G0, 32);
    CHECK(kx_beacon_secret(&E, S) && kx_beacon_secret(&X, S2));
    CHECK_BYTES(S, PYV_KX_PQ_BEACON, 32);
    CHECK_BYTES(S2, PYV_KX_PQ_BEACON, 32);

    /* Generation 1: the peer has the statics, so responses omit the static ciphertext. */
    install_and_check(&E, 1, PYV_KX_PQ_SEED_E_ADV1_XS, PYV_KX_PQ_E_ADV_G1, 1216);
    install_and_check(&X, 1, PYV_KX_PQ_SEED_X_ADV1_XS, PYV_KX_PQ_X_ADV_G1, 1216);
    fill_pattern(m1, 32, PYV_KX_PQ_SEED_X_RESP1_M_EPH);
    CHECK(kx_on_peer_advert(&X, 1, PYV_KX_PQ_E_ADV_G1, 1216, true, m1, NULL, resp, &rlen));
    CHECK_EQ(rlen, 1097);
    CHECK_BYTES(resp, PYV_KX_PQ_X_RESP_G1, 1097);
    fill_pattern(m1, 32, PYV_KX_PQ_SEED_E_RESP1_M_EPH);
    CHECK(kx_on_peer_advert(&E, 1, PYV_KX_PQ_X_ADV_G1, 1216, true, m1, NULL, resp, &rlen));
    CHECK_EQ(rlen, 1097);
    CHECK_BYTES(resp, PYV_KX_PQ_E_RESP_G1, 1097);
    CHECK_EQ(kx_on_peer_resp(&E, 1, PYV_KX_PQ_X_RESP_G1, 1097), KX_RESP_ACCEPTED);
    CHECK_EQ(kx_on_peer_resp(&X, 1, PYV_KX_PQ_E_RESP_G1, 1097), KX_RESP_ACCEPTED);
    CHECK(kx_established(&E, 1) && kx_established(&X, 1));
    CHECK(kx_secret(&E, 1, S) && kx_secret(&X, 1, S2));
    CHECK_BYTES(S, PYV_KX_PQ_SECRET_G1, 32);
    CHECK_BYTES(S2, PYV_KX_PQ_SECRET_G1, 32);
    CHECK(kx_beacon_secret(&E, S));
    CHECK_BYTES(S, PYV_KX_PQ_BEACON, 32);                   /* unchanged by generation 1 */

    /* A response for another advert is stale, as in the Python. */
    CHECK_EQ(kx_on_peer_resp(&E, 1, PYV_KX_PQ_X_RESP_G0, 2185), KX_RESP_STALE);
    CHECK_EQ(E.stale_resps, 1);
}

/** The bind is SHA-256 of label, advert and core, truncated; a changed core changes it. */
static void test_pq_bind(void)
{
    uint8_t core[1 + 2 * 1088], bind[8];
    core[0] = PYV_KX_PQ_X_RESP_G0[0];
    memcpy(core + 1, PYV_KX_PQ_X_RESP_G0 + 9, 2185 - 9);
    kdf_response_bind(PYV_KX_PQ_E_ADV_G0, 1216, core, 2185 - 8, bind);
    CHECK_BYTES(bind, PYV_KX_PQ_X_RESP_G0 + 1, 8);
    core[100] ^= 1;
    kdf_response_bind(PYV_KX_PQ_E_ADV_G0, 1216, core, 2185 - 8, bind);
    CHECK(memcmp(bind, PYV_KX_PQ_X_RESP_G0 + 1, 8) != 0);
}

/** Rejections: a flipped ciphertext byte, a mixed response, a short one, one for an unknown generation. */
static void test_pq_response_rejections(void)
{
    kx_t E, X;
    pq_pair(&E, &X);
    install_and_check(&E, 0, PYV_KX_PQ_SEED_E_ADV0_XS, PYV_KX_PQ_E_ADV_G0, 1216);

    uint8_t bad[2185];
    memcpy(bad, PYV_KX_PQ_X_RESP_G0, 2185);
    bad[500] ^= 1;                                           /* a ciphertext byte: the bind no longer matches */
    CHECK_EQ(kx_on_peer_resp(&E, 0, bad, 2185), KX_RESP_STALE);
    CHECK(!E.gens[0].have_kss_peer && !E.have_sss_peer);

    memcpy(bad, PYV_KX_PQ_X_RESP_G0, 1097);                  /* mixed: head of one response, tail of another */
    memcpy(bad + 1097, PYV_KX_PQ_E_RESP_G0 + 1097, 2185 - 1097);
    CHECK_EQ(kx_on_peer_resp(&E, 0, bad, 2185), KX_RESP_STALE);

    CHECK_EQ(kx_on_peer_resp(&E, 0, PYV_KX_PQ_X_RESP_G0, 1000), KX_RESP_IGNORED);   /* too short */
    CHECK_EQ(kx_on_peer_resp(&E, 7, PYV_KX_PQ_X_RESP_G0, 2185), KX_RESP_IGNORED);   /* no own keys for 7 */
    CHECK_EQ(E.stale_resps, 2);

    CHECK_EQ(kx_on_peer_resp(&E, 0, PYV_KX_PQ_X_RESP_G0, 2185), KX_RESP_ACCEPTED);  /* the genuine one still works */
}

/** established needs both responses and both statics; reset_peer clears the peer's part and keeps own. */
static void test_pq_established_and_reset(void)
{
    kx_t E, X;
    pq_pair(&E, &X);
    install_and_check(&E, 0, PYV_KX_PQ_SEED_E_ADV0_XS, PYV_KX_PQ_E_ADV_G0, 1216);
    install_and_check(&X, 0, PYV_KX_PQ_SEED_X_ADV0_XS, PYV_KX_PQ_X_ADV_G0, 1216);
    uint8_t m1[32], m2[32], resp[KX_RESP_MAX_BYTES], S[32];
    size_t  rlen;

    /*
     * Both sides answer as if the peer already had the statics, so neither
     * response carries the static ciphertext: each side knows its own static
     * secret (the Python encapsulates to the peer's static key regardless)
     * but never learns the peer's, so the generation is never established.
     */
    fill_pattern(m1, 32, 401);
    fill_pattern(m2, 32, 405);
    CHECK(kx_on_peer_advert(&X, 0, PYV_KX_PQ_E_ADV_G0, 1216, true, m1, m2, resp, &rlen));
    CHECK_EQ(rlen, 1097);
    CHECK_EQ(kx_on_peer_resp(&E, 0, resp, rlen), KX_RESP_ACCEPTED);
    fill_pattern(m1, 32, 402);
    fill_pattern(m2, 32, 406);
    CHECK(kx_on_peer_advert(&E, 0, PYV_KX_PQ_X_ADV_G0, 1216, true, m1, m2, resp, &rlen));
    CHECK_EQ(rlen, 1097);
    CHECK_EQ(kx_on_peer_resp(&X, 0, resp, rlen), KX_RESP_ACCEPTED);
    CHECK(X.have_sss_mine && !X.have_sss_peer);
    CHECK(!kx_established(&E, 0) && !kx_established(&X, 0));
    CHECK(!kx_beacon_secret(&E, S));

    kx_reset_peer(&X);
    CHECK(kx_has_own(&X, 0) && !X.gens[0].have_peer && !X.have_sss_mine && !X.have_ct_static);
    uint8_t advert[KX_ADVERT_PQ_BYTES];
    CHECK_EQ(kx_advert(&X, 0, advert), 1216);
    CHECK_BYTES(advert, PYV_KX_PQ_X_ADV_G0, 1216);
    /* After the reset a new response includes a fresh static ciphertext. */
    fill_pattern(m1, 32, 403);
    fill_pattern(m2, 32, 404);
    CHECK(kx_on_peer_advert(&X, 0, PYV_KX_PQ_E_ADV_G0, 1216, false, m1, m2, resp, &rlen));
    CHECK_EQ(rlen, 2185);
    CHECK(X.have_ct_static);
}

/** A malformed advert is ignored and stores nothing. */
static void test_pq_malformed_advert(void)
{
    kx_t E, X;
    pq_pair(&E, &X);
    uint8_t m1[32], m2[32], resp[KX_RESP_MAX_BYTES];
    size_t  rlen;
    fill_pattern(m1, 32, 1);
    fill_pattern(m2, 32, 2);
    CHECK(!kx_on_peer_advert(&X, 0, PYV_KX_PQ_E_ADV_G0, 1215, false, m1, m2, resp, &rlen));
    CHECK(!kx_on_peer_advert(&X, 0, PYV_KX_PQ_E_ADV_G0, 1217, false, m1, m2, resp, &rlen));
    CHECK(!X.gens[0].used);
    (void)E;
}

static const test_case_t tests[] = {
    TEST(test_classical_adverts_match_python),
    TEST(test_classical_secret_matches_python),
    TEST(test_classical_rules),
    TEST(test_pq_adverts_match_python),
    TEST(test_pq_full_flow_matches_python),
    TEST(test_pq_bind),
    TEST(test_pq_response_rejections),
    TEST(test_pq_established_and_reset),
    TEST(test_pq_malformed_advert),
};

TEST_MAIN(tests)
