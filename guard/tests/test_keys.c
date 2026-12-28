/*
 * test_keys.c -- the shared core (core/src: exchange, session, schedule) in
 * the guard's mode, MODE_PQ1024: X25519 with ML-KEM-1024 under the
 * version-10 labels.
 *
 * The exchange and the passphrase identities are checked against the Python
 * reference (exchange10_vectors.h and kdf10_vectors.h, from
 * ref_python/guard_ref.py, whose ML-KEM is kyber-py and whose X25519 is OpenSSL).
 * The edge link's two modes are tested in edge/tests.
 */

#define _DEFAULT_SOURCE                         /* mkdtemp */

#include "guard_test.h"

#include <unistd.h>

#include "keygen.h"
#include "mlkem1024.h"
#include "x25519.h"

#include "vectors/exchange10_vectors.h"
#include "vectors/kdf10_vectors.h"

static exchange_identity_t sender, receiver;    /* of one direction: the sender encapsulates */
static uint8_t             ek[EX_EK_MAX_BYTES], ct[EX_CT_MAX_BYTES];

/* The two identities of the Python's vector: X25519 secrets and ML-KEM-1024 keys from fixed seeds. */
static void vector_identities(void)
{
    static uint8_t s_ek[MLKEM1024_EK_BYTES], r_ek[MLKEM1024_EK_BYTES];
    uint8_t        d[32], z[32], s_pk[32], r_pk[32];
    memset(&sender, 0, sizeof sender);
    memset(&receiver, 0, sizeof receiver);
    fill_pattern(sender.own_sk, 32, X10_SENDER_X_SK);
    fill_pattern(receiver.own_sk, 32, X10_RECEIVER_X_SK);
    x25519_base(s_pk, sender.own_sk);
    x25519_base(r_pk, receiver.own_sk);
    memcpy(sender.peer_pk, r_pk, 32);
    memcpy(receiver.peer_pk, s_pk, 32);
    fill_pattern(d, 32, X10_SENDER_KEM_D);
    fill_pattern(z, 32, X10_SENDER_KEM_Z);
    CHECK(mlkem1024_keygen(d, z, s_ek, sender.own_kem_dk));
    fill_pattern(d, 32, X10_RECEIVER_KEM_D);
    fill_pattern(z, 32, X10_RECEIVER_KEM_Z);
    CHECK(mlkem1024_keygen(d, z, r_ek, receiver.own_kem_dk));
    memcpy(sender.peer_kem_ek, r_ek, sizeof r_ek);
    memcpy(receiver.peer_kem_ek, s_ek, sizeof s_ek);

    CHECK_BYTES(s_pk, X10_SENDER_X_PK, 32);
    CHECK_BYTES(r_pk, X10_RECEIVER_X_PK, 32);
    CHECK_SHA256(s_ek, sizeof s_ek, X10_SENDER_KEM_EK_SHA256);
    CHECK_SHA256(r_ek, sizeof r_ek, X10_RECEIVER_KEM_EK_SHA256);
}

static void seeds_from(uint8_t seeds[EX_SEEDS_MAX][32], const unsigned *numbers, unsigned count)
{
    memset(seeds, 0, EX_SEEDS_MAX * 32);
    for (unsigned i = 0; i < count; i++) {
        fill_pattern(seeds[i], 32, numbers[i]);
    }
}

/** EK, CT and the era secret are the Python reference's for the same seeds; both ends reach the same secret. */
static void test_exchange_matches_python(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these inputs */
    static const unsigned keygen_seeds[] = { X10_KEYGEN_XS, X10_KEYGEN_D, X10_KEYGEN_Z, X10_KEYGEN_M_SE };
    static const unsigned encaps_seeds[] = { X10_ENCAPS_XS, X10_ENCAPS_M_EE, X10_ENCAPS_M_ES };
    static dk_t dk;
    uint8_t     seeds[EX_SEEDS_MAX][32], ss_sender[32], ss_receiver[32];
    vector_identities();

    CHECK_EQ(exchange_ek_bytes(MODE_PQ1024), 3168);
    CHECK_EQ(exchange_ct_bytes(MODE_PQ1024), 3168);
    CHECK(8 + exchange_ek_bytes(MODE_PQ1024) <= CTRL_PAYLOAD_MAX);             /* each fits one control cell */
    CHECK(16 + exchange_ct_bytes(MODE_PQ1024) <= CTRL_PAYLOAD_MAX);

    seeds_from(seeds, keygen_seeds, 4);
    CHECK(exchange_keygen(MODE_PQ1024, (const uint8_t (*)[32])seeds, &receiver, ek, &dk));
    CHECK_BYTES(ek, X10_EK_HEAD, sizeof X10_EK_HEAD);
    CHECK_SHA256(ek, EX_EK_PQ1024_BYTES, X10_EK_SHA256);
    CHECK_BYTES(dk.kem_se, X10_DK_KEM_SE, 32);

    seeds_from(seeds, encaps_seeds, 3);
    CHECK(exchange_encaps(MODE_PQ1024, ek, &sender, (const uint8_t (*)[32])seeds, ct, ss_sender));
    CHECK_BYTES(ct, X10_CT_HEAD, sizeof X10_CT_HEAD);
    CHECK_SHA256(ct, EX_CT_PQ1024_BYTES, X10_CT_SHA256);
    CHECK_BYTES(ss_sender, X10_SS, 32);

    CHECK(exchange_decaps(MODE_PQ1024, &dk, ct, &receiver, ss_receiver));
    CHECK_BYTES(ss_receiver, X10_SS, 32);
}

/** The era secret needs each end's identity, both halves: with any one of them wrong, decapsulation gives another secret. */
static void test_exchange_binds_identities(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these inputs */
    static dk_t                dk;
    static exchange_identity_t wrong;
    static uint8_t             other_ek[MLKEM1024_EK_BYTES], other_dk[MLKEM1024_DK_BYTES];
    uint8_t seeds[EX_SEEDS_MAX][32], ss[32], got[32], d[32], z[32];
    vector_identities();
    fill_pattern((uint8_t *)seeds, sizeof seeds, 7);
    CHECK(exchange_keygen(MODE_PQ1024, (const uint8_t (*)[32])seeds, &receiver, ek, &dk));
    fill_pattern((uint8_t *)seeds, sizeof seeds, 8);
    CHECK(exchange_encaps(MODE_PQ1024, ek, &sender, (const uint8_t (*)[32])seeds, ct, ss));
    CHECK(exchange_decaps(MODE_PQ1024, &dk, ct, &receiver, got));
    CHECK_BYTES(got, ss, 32);

    fill_pattern(d, 32, 9);
    fill_pattern(z, 32, 10);
    CHECK(mlkem1024_keygen(d, z, other_ek, other_dk));

    wrong = receiver;                                       /* another X25519 identity at the receiver */
    wrong.own_sk[0] ^= 8;
    CHECK(exchange_decaps(MODE_PQ1024, &dk, ct, &wrong, got));
    CHECK(memcmp(got, ss, 32) != 0);
    wrong = receiver;                                       /* another static ML-KEM key at the receiver */
    memcpy(wrong.own_kem_dk, other_dk, sizeof other_dk);
    CHECK(exchange_decaps(MODE_PQ1024, &dk, ct, &wrong, got));
    CHECK(memcmp(got, ss, 32) != 0);
    wrong = receiver;                                       /* a sender with another X25519 identity */
    wrong.peer_pk[0] ^= 8;
    CHECK(exchange_decaps(MODE_PQ1024, &dk, ct, &wrong, got));
    CHECK(memcmp(got, ss, 32) != 0);

    /* A sender without the real sender's static ML-KEM key cannot recover kem_se: its secret differs. */
    wrong = sender;
    memcpy(wrong.own_kem_dk, other_dk, sizeof other_dk);
    fill_pattern((uint8_t *)seeds, sizeof seeds, 8);
    CHECK(exchange_encaps(MODE_PQ1024, ek, &wrong, (const uint8_t (*)[32])seeds, ct, got));
    CHECK(memcmp(got, ss, 32) != 0);
    CHECK(exchange_decaps(MODE_PQ1024, &dk, ct, &receiver, ss));
    CHECK(memcmp(got, ss, 32) != 0);                        /* and the receiver's differs from the impostor's */

    /* The 768 exchange of the edge link gives objects of other sizes: the two cannot be confused. */
    CHECK(exchange_ek_bytes(MODE_PQ) != exchange_ek_bytes(MODE_PQ1024));
}

/** Both guards' long-term secrets from a passphrase are the Python reference's, and fit each other. */
static void test_passphrase_identities(void)
{
    static identity_t host, acc;
    const char       *secret = K10_DEMO_SECRET;
    CHECK(session_identity((const uint8_t *)secret, strlen(secret), ROLE_HOST, MODE_PQ1024, &host));
    CHECK(session_identity((const uint8_t *)secret, strlen(secret), ROLE_ACCELERATOR, MODE_PQ1024, &acc));

    CHECK_BYTES(host.psk, K10_DEMO_PSK, 32);
    CHECK_BYTES(acc.psk, K10_DEMO_PSK, 32);
    CHECK_BYTES(host.static_ss, K10_DEMO_STATIC, 32);
    CHECK_BYTES(acc.static_ss, K10_DEMO_STATIC, 32);
    CHECK_BYTES(host.ex.own_sk, K10_DEMO_HOST_X_SK, 32);
    CHECK_BYTES(host.ex.peer_pk, K10_DEMO_ACCELERATOR_X_PK, 32);
    CHECK_BYTES(acc.ex.own_sk, K10_DEMO_ACCELERATOR_X_SK, 32);
    CHECK_BYTES(acc.ex.peer_pk, K10_DEMO_HOST_X_PK, 32);
    CHECK_SHA256(host.ex.own_kem_dk, MLKEM1024_DK_BYTES, K10_DEMO_HOST_KEM_DK_SHA256);
    CHECK_SHA256(host.ex.peer_kem_ek, MLKEM1024_EK_BYTES, K10_DEMO_ACCELERATOR_KEM_EK_SHA256);
    CHECK_SHA256(acc.ex.own_kem_dk, MLKEM1024_DK_BYTES, K10_DEMO_ACCELERATOR_KEM_DK_SHA256);
    CHECK_SHA256(acc.ex.peer_kem_ek, MLKEM1024_EK_BYTES, K10_DEMO_HOST_KEM_EK_SHA256);

    CHECK(strcmp(role_name(ROLE_HOST), "host") == 0 && strcmp(role_name(ROLE_ACCELERATOR), "accelerator") == 0);
    CHECK_EQ(role_peer(ROLE_HOST), ROLE_ACCELERATOR);
    CHECK_EQ(role_peer(ROLE_ACCELERATOR), ROLE_HOST);
    CHECK(strcmp(mode_name(MODE_PQ1024), "pq1024") == 0);

    /* The same phrase in the edge link's quantum-safe mode gives unrelated keys. */
    static identity_t edge;
    CHECK(session_identity((const uint8_t *)secret, strlen(secret), ROLE_ENCLAVE, MODE_PQ, &edge));
    CHECK(memcmp(edge.psk, host.psk, 32) != 0);
    CHECK(memcmp(edge.static_ss, host.static_ss, 32) != 0);
}

/** Key files made by guard_keygen load on both guards, give them one PSK and static secret, and are checked on loading. */
static void test_key_files(void)
{
    static identity_t host, acc, other;
    test_rng_t        rng;
    char              dir[] = "/tmp/cds_guard_keys_XXXXXX", host_key[64], acc_key[64], share[64], cmd[128];
    uint8_t           storage[32];
    CHECK(mkdtemp(dir) != NULL);
    snprintf(host_key, sizeof host_key, "%s/host.key", dir);
    snprintf(acc_key, sizeof acc_key, "%s/accelerator.key", dir);
    snprintf(share, sizeof share, "%s/psk-share-b.key", dir);
    test_rng_seed(&rng, "keygen", 1);
    CHECK(guard_keygen(dir, test_rng_bytes, &rng));

    CHECK(session_load_keys(host_key, share, ROLE_HOST, MODE_PQ1024, &host));
    CHECK(session_load_keys(acc_key, share, ROLE_ACCELERATOR, MODE_PQ1024, &acc));
    CHECK_BYTES(host.psk, acc.psk, 32);
    CHECK_BYTES(host.static_ss, acc.static_ss, 32);
    CHECK(!ct_equal(host.psk, ZERO32, 32) && !ct_equal(host.static_ss, ZERO32, 32));
    CHECK(session_read_key_field(acc_key, "storage-key", storage));
    CHECK(!session_read_key_field(host_key, "storage-key", storage));           /* only accelerator guards hold it */

    /* The two identities work together: an exchange between them succeeds both ways. */
    static dk_t dk;
    uint8_t     seeds[EX_SEEDS_MAX][32], a[32], b[32];
    test_rng_bytes(&rng, (uint8_t *)seeds, sizeof seeds);
    CHECK(exchange_keygen(MODE_PQ1024, (const uint8_t (*)[32])seeds, &acc.ex, ek, &dk));
    CHECK(exchange_encaps(MODE_PQ1024, ek, &host.ex, (const uint8_t (*)[32])seeds, ct, a));
    CHECK(exchange_decaps(MODE_PQ1024, &dk, ct, &acc.ex, b));
    CHECK_BYTES(a, b, 32);

    /* Refused: the wrong role's file, the edge link's modes (other key sizes), and a second run into the same directory. */
    fflush(stdout);                                         /* so that the note lands after the lines before it */
    fprintf(stderr, "  (test_key_files: the four refusals below are expected: the wrong role, the edge link's mode,\n"
                    "   the edge link's role, and key files written twice into one directory)\n");
    CHECK(!session_load_keys(host_key, share, ROLE_ACCELERATOR, MODE_PQ1024, &other));
    CHECK(!session_load_keys(host_key, share, ROLE_HOST, MODE_PQ, &other));
    CHECK(!session_load_keys(host_key, share, ROLE_ENCLAVE, MODE_PQ1024, &other));
    CHECK(!guard_keygen(dir, test_rng_bytes, &rng));
    CHECK(session_load_keys(host_key, share, ROLE_HOST, MODE_PQ1024, &other));       /* and left the first run's files */
    CHECK(session_load_keys(acc_key, share, ROLE_ACCELERATOR, MODE_PQ1024, &other));

    snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
    CHECK_EQ(system(cmd), 0);
}

/** The schedule in the guard's mode: each era both ends reach one fresh secret per direction; a late CT is refused. */
static void test_schedule(void)
{
    static identity_t      host, acc;
    static schedule_t      h, a;
    static schedule_step_t hs, as;
    static uint8_t         late_ct[EX_CT_OBJ_MAX_BYTES];
    const char            *secret = "schedule test";
    test_rng_t             rng;
    uint8_t                kg[EX_SEEDS_MAX][32], en[EX_SEEDS_MAX][32], tag[SCH_RUN_TAG_BYTES] = { 1 };
    uint8_t                ss[32], previous[2][32] = { { 0 } };
    unsigned               keyed = 0;

    CHECK(session_identity((const uint8_t *)secret, strlen(secret), ROLE_HOST, MODE_PQ1024, &host));
    CHECK(session_identity((const uint8_t *)secret, strlen(secret), ROLE_ACCELERATOR, MODE_PQ1024, &acc));
    schedule_init(&h, MODE_PQ1024, &host.ex);
    schedule_init(&a, MODE_PQ1024, &acc.ex);
    test_rng_seed(&rng, "schedule", 1);

    for (uint64_t era = 0; era < 6; era++) {
        test_rng_bytes(&rng, (uint8_t *)kg, sizeof kg);
        test_rng_bytes(&rng, (uint8_t *)en, sizeof en);
        schedule_retire(&h, era);
        CHECK(schedule_prepare(&h, era, (const uint8_t (*)[32])kg, (const uint8_t (*)[32])en, &hs));
        test_rng_bytes(&rng, (uint8_t *)kg, sizeof kg);
        test_rng_bytes(&rng, (uint8_t *)en, sizeof en);
        schedule_retire(&a, era);
        CHECK(schedule_prepare(&a, era, (const uint8_t (*)[32])kg, (const uint8_t (*)[32])en, &as));
        CHECK_EQ(hs.ek_len, EX_EK_PQ1024_BYTES);

        /* Each publishes its EK; from the second era on each answers the other's. */
        schedule_on_peer_ek(&a, tag, era, hs.ek, hs.ek_len);
        schedule_on_peer_ek(&h, tag, era, as.ek, as.ek_len);
        CHECK_EQ(hs.have_next, era >= 1);
        if (hs.have_next) {
            CHECK_EQ(hs.ct_next_len, EX_CT_OBJ_PQ1024_BYTES);
            CHECK(schedule_on_peer_ct(&a, hs.ct_next, hs.ct_next_len, ss));     /* the host-to-accelerator key */
            CHECK_BYTES(ss, hs.next_ss, 32);
            CHECK(memcmp(ss, previous[0], 32) != 0);                            /* fresh every era */
            memcpy(previous[0], ss, 32);
            CHECK(schedule_on_peer_ct(&h, as.ct_next, as.ct_next_len, ss));     /* and the other direction's */
            CHECK_BYTES(ss, as.next_ss, 32);
            CHECK(memcmp(ss, previous[1], 32) != 0 && memcmp(ss, previous[0], 32) != 0);
            memcpy(previous[1], ss, 32);
            keyed++;
        }
        if (era == 1) {
            memcpy(late_ct, hs.ct_next, hs.ct_next_len);    /* answers the accelerator's EK of era 0 */
        }
    }
    CHECK_EQ(keyed, 5);
    /* The key pair of era 0 was wiped SCH_KEEP_DK eras on: its CT no longer opens. */
    CHECK(!schedule_on_peer_ct(&a, late_ct, EX_CT_OBJ_PQ1024_BYTES, ss));
    CHECK_EQ(a.stats.cts_unknown_key, 1);
    schedule_wipe(&h);
    schedule_wipe(&a);
}

static const test_case_t tests[] = {
    TEST(test_exchange_matches_python),
    TEST(test_exchange_binds_identities),
    TEST(test_passphrase_identities),
    TEST(test_key_files),
    TEST(test_schedule),
};

TEST_MAIN(tests)
