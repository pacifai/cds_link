/*
 * test_kdf.c -- unit tests for src/kdf.c: every derivation against the
 * value the Python reference computes for the same inputs.
 */

#include "test_main.h"
#include "kdf.h"
#include "x25519.h"
#include "vectors/kdf_vectors.h"

/** derive_root. */
static void test_session_root(void)
{
    uint8_t root[32];
    kdf_session_root(PYV_KDF_PSK, PYV_KDF_SESSION_ID, PYV_KDF_STATIC_SS, root);
    CHECK_BYTES(root, PYV_KDF_ROOT, 32);
}

/** packet_key, for a real generation secret and for the bootstrap (ZERO32). */
static void test_packet_key(void)
{
    uint8_t key[32];
    kdf_packet_key(PYV_KDF_ROOT, PYV_KDF_S, key);
    CHECK_BYTES(key, PYV_KDF_PACKET_KEY, 32);
    kdf_packet_key(PYV_KDF_ROOT, ZERO32, key);
    CHECK_BYTES(key, PYV_KDF_BOOTSTRAP_KEY, 32);
    for (int i = 0; i < 32; i++) {
        CHECK_EQ(ZERO32[i], 0);
    }
}

/** _gen_mask and _mask_gen: the mask for each counter, and the masked generation field. */
static void test_generation_mask(void)
{
    for (int i = 0; i < PYV_KDF_MASK_COUNT; i++) {
        uint32_t mask = kdf_gen_mask(PYV_KDF_ROOT, PYV_KDF_COUNTERS[i]);
        CHECK(mask == PYV_KDF_MASKS[i]);
        CHECK((PYV_KDF_USED_GEN ^ mask) == PYV_KDF_WIRE_GENS[i]);     /* _mask_gen   */
        CHECK((PYV_KDF_WIRE_GENS[i] ^ mask) == PYV_KDF_USED_GEN);     /* _unmask_gen */
    }
    /* Different counters give different masks (the whole point of masking). */
    CHECK(kdf_gen_mask(PYV_KDF_ROOT, 0) != kdf_gen_mask(PYV_KDF_ROOT, 1));
}

/** _nonce: four zero bytes then the counter big-endian. */
static void test_nonce(void)
{
    uint8_t nonce[12];
    nonce_from_counter(UINT64_C(0x0102030405060708), nonce);
    CHECK_BYTES(nonce, PYV_KDF_NONCE, 12);
    nonce_from_counter(0, nonce);
    for (int i = 0; i < 12; i++) {
        CHECK_EQ(nonce[i], 0);
    }
    nonce_from_counter(1, nonce);
    CHECK_EQ(nonce[11], 1);
}

/** The reserved generation values. */
static void test_reserved_generations(void)
{
    CHECK(GEN_NONE == 0xFFFFFFFFu);
    CHECK(GEN_BEACON == 0xFFFFFFFEu);
    CHECK(MAX_GEN == 0xFFFF0000u);
    CHECK(MAX_GEN < GEN_BEACON && GEN_BEACON < GEN_NONE);
}

/** PQHybridExchange.secret's hash and beacon_secret's hash. */
static void test_pq_secrets(void)
{
    uint8_t S[32], beacon[32];
    kdf_pq_gen_secret(PYV_KDF_DH, PYV_KDF_BY_E, PYV_KDF_BY_X, PYV_KDF_S_E, PYV_KDF_S_X, S);
    CHECK_BYTES(S, PYV_KDF_PQ_GEN_SECRET, 32);
    kdf_pq_beacon_secret(PYV_KDF_S_E, PYV_KDF_S_X, beacon);
    CHECK_BYTES(beacon, PYV_KDF_PQ_BEACON, 32);
    /* The order of the two sides matters: swapping them changes the secret. */
    kdf_pq_beacon_secret(PYV_KDF_S_X, PYV_KDF_S_E, beacon);
    CHECK(memcmp(beacon, PYV_KDF_PQ_BEACON, 32) != 0);
}

/** PQHybridExchange._bind. */
static void test_response_bind(void)
{
    uint8_t bind[8];
    kdf_response_bind(PYV_KDF_ADVERT, sizeof PYV_KDF_ADVERT, PYV_KDF_CORE, sizeof PYV_KDF_CORE, bind);
    CHECK_BYTES(bind, PYV_KDF_BIND, 8);
    CHECK_EQ(sizeof PYV_KDF_ADVERT, 32 + 1184);   /* X25519 public key + ML-KEM-768 public key */
    CHECK_EQ(sizeof PYV_KDF_CORE, 1 + 1088);      /* flag + ML-KEM-768 ciphertext */
}

/** derive_psk and derive_identity from the passphrase, and the static secret the two identities share. */
static void test_passphrase_derivations(void)
{
    uint8_t psk[32], sk[32], pk[32], ss1[32], ss2[32];
    kdf_demo_psk(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, psk);
    CHECK_BYTES(psk, PYV_KDF_DEMO_PSK, 32);

    kdf_demo_x25519_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, (const uint8_t *)"enclave", 7, sk, pk);
    CHECK_BYTES(sk, PYV_KDF_ENCLAVE_SK, 32);
    CHECK_BYTES(pk, PYV_KDF_ENCLAVE_PK, 32);
    kdf_demo_x25519_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, (const uint8_t *)"external", 8, sk, pk);
    CHECK_BYTES(sk, PYV_KDF_EXTERNAL_SK, 32);
    CHECK_BYTES(pk, PYV_KDF_EXTERNAL_PK, 32);

    x25519(ss1, PYV_KDF_ENCLAVE_SK, PYV_KDF_EXTERNAL_PK);
    x25519(ss2, PYV_KDF_EXTERNAL_SK, PYV_KDF_ENCLAVE_PK);
    CHECK_BYTES(ss1, PYV_KDF_STATIC_SS_DEMO, 32);
    CHECK_BYTES(ss2, PYV_KDF_STATIC_SS_DEMO, 32);
}

/** Different inputs give different keys (no accidental collapse to a constant). */
static void test_distinct_inputs_distinct_keys(void)
{
    uint8_t root2[32], key2[32], sid2[16];
    memcpy(sid2, PYV_KDF_SESSION_ID, 16);
    sid2[0] ^= 1;
    kdf_session_root(PYV_KDF_PSK, sid2, PYV_KDF_STATIC_SS, root2);
    CHECK(memcmp(root2, PYV_KDF_ROOT, 32) != 0);
    kdf_packet_key(root2, PYV_KDF_S, key2);
    CHECK(memcmp(key2, PYV_KDF_PACKET_KEY, 32) != 0);
}

static const test_case_t tests[] = {
    TEST(test_session_root),
    TEST(test_packet_key),
    TEST(test_generation_mask),
    TEST(test_nonce),
    TEST(test_reserved_generations),
    TEST(test_pq_secrets),
    TEST(test_response_bind),
    TEST(test_passphrase_derivations),
    TEST(test_distinct_inputs_distinct_keys),
};

TEST_MAIN(tests)
