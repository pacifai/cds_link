/*
 * test_session.c -- unit tests for src/session.c: the long-term secrets from
 * key files and (testing only) from a passphrase, and the keys of one run,
 * against the Python reference's values (kdf_vectors.h); the symmetry of the
 * two roles, and the role-to-channel mapping.  Reuses the primitives' test
 * harness (test_main.h).
 */

#include "test_main.h"

#include "constants.h"
#include "era.h"
#include "kdf.h"
#include "session.h"

#include "vectors/kdf_vectors.h"

#include <stdio.h>
#include <unistd.h>

#include "bytes.h"
#include "x25519.h"

/** Both roles derive the Python's PSK and the same static secret from one passphrase. */
static void test_identity_matches_python_and_is_symmetric(void)
{
    identity_t e, x;
    session_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, ROLE_ENCLAVE, &e);
    session_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, ROLE_EXTERNAL, &x);
    CHECK_BYTES(e.psk, PYV_KDF_DEMO_PSK, 32);
    CHECK_BYTES(x.psk, PYV_KDF_DEMO_PSK, 32);
    CHECK_BYTES(e.static_ss, PYV_KDF_STATIC_SS_DEMO, 32);  /* x25519(enclave sk, external pk) */
    CHECK_BYTES(x.static_ss, PYV_KDF_STATIC_SS_DEMO, 32);  /* == x25519(external sk, enclave pk) */
    CHECK_BYTES(e.own_sk, PYV_KDF_ENCLAVE_SK, 32);
    CHECK_BYTES(e.peer_pk, PYV_KDF_EXTERNAL_PK, 32);
    CHECK_BYTES(x.own_sk, PYV_KDF_EXTERNAL_SK, 32);
    CHECK_BYTES(x.peer_pk, PYV_KDF_ENCLAVE_PK, 32);
}

/** A different passphrase gives different secrets (nothing collapses to a constant). */
static void test_identity_depends_on_passphrase(void)
{
    identity_t id;
    session_identity((const uint8_t *)"other phrase", 12, ROLE_ENCLAVE, &id);
    CHECK(memcmp(id.psk, PYV_KDF_DEMO_PSK, 32) != 0);
    CHECK(memcmp(id.static_ss, PYV_KDF_STATIC_SS_DEMO, 32) != 0);
}

/* ---- key files ----------------------------------------------------------- */

static void put_hex(FILE *f, const char *name, const uint8_t *v)
{
    fprintf(f, "%s ", name);
    for (int i = 0; i < 32; i++) {
        fprintf(f, "%02x", v[i]);
    }
    fprintf(f, "\n");
}

/** Writes a key file and a share file in the Python's format (load_keys); `role` may be wrong on purpose. */
static void write_key_files(const char *key_path, const char *share_path, const char *role,
                            const uint8_t *peer_pk, int short_share)
{
    FILE *f = fopen(key_path, "w");
    fprintf(f, "# a test key file\nrole %s\n", role);
    put_hex(f, "secret-key", PYV_KDF_ENCLAVE_SK);
    put_hex(f, "peer-public-key", peer_pk);
    put_hex(f, "psk-share-a", PYV_KDF_PSK_SHARE_A);
    fclose(f);
    f = fopen(share_path, "w");
    if (short_share) {
        fprintf(f, "psk-share-b 0102\n");
    } else {
        put_hex(f, "psk-share-b", PYV_KDF_PSK_SHARE_B);
    }
    fclose(f);
}

/** Key files: the PSK is the Python's psk_from_shares of the two shares; the identities are as written. */
static void test_key_files_match_python(void)
{
    char key_path[64], share_path[64];
    snprintf(key_path, sizeof key_path, "/tmp/test_session_%ld.key", (long)getpid());
    snprintf(share_path, sizeof share_path, "/tmp/test_session_%ld.share", (long)getpid());
    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 0);
    identity_t id;
    CHECK(session_load_keys(key_path, share_path, ROLE_ENCLAVE, &id));
    CHECK_BYTES(id.psk, PYV_KDF_PSK_FROM_SHARES, 32);
    CHECK_BYTES(id.own_sk, PYV_KDF_ENCLAVE_SK, 32);
    CHECK_BYTES(id.peer_pk, PYV_KDF_EXTERNAL_PK, 32);
    CHECK_BYTES(id.static_ss, PYV_KDF_STATIC_SS_DEMO, 32);
    unlink(key_path);
    unlink(share_path);
}

/** Key files are refused, leaving nothing behind, for the wrong role, a short share, a low-order peer key, or a missing file. */
static void test_key_files_refused(void)
{
    char key_path[64], share_path[64];
    snprintf(key_path, sizeof key_path, "/tmp/test_session_%ld.key", (long)getpid());
    snprintf(share_path, sizeof share_path, "/tmp/test_session_%ld.share", (long)getpid());
    identity_t id;
    uint8_t    low[32] = {0};

    write_key_files(key_path, share_path, "external", PYV_KDF_EXTERNAL_PK, 0);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, &id), "an external's key file loaded as the enclave");
    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 1);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, &id), "a 2-byte PSK share was accepted");
    write_key_files(key_path, share_path, "enclave", low, 0);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, &id), "a low-order peer key was accepted");
    CHECK_MSG(ct_equal((const uint8_t *)&id, (const uint8_t *)&(identity_t){0}, sizeof id),
              "a refused load left secrets in the identity");
    unlink(share_path);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, &id), "a missing share file was accepted");
    unlink(key_path);
}

/** run_keys_derive reproduces the Python's root and K0 for a run id. */
static void test_run_keys_match_python(void)
{
    run_keys_t keys;
    run_keys_derive(PYV_KDF_PSK, PYV_KDF_STATIC_SS, PYV_KDF_RUN_ID, &keys);
    CHECK_BYTES(keys.run_id, PYV_KDF_RUN_ID, RUN_ID_BYTES);
    CHECK_BYTES(keys.root, PYV_KDF_ROOT, 32);
    CHECK_BYTES(keys.K0, PYV_KDF_K0, 32);
    CHECK(memcmp(keys.root, keys.K0, 32) != 0);
}

/** Two runs of the same pair differ in root and K0: a run id is a fresh keyspace; so is a different identity. */
static void test_run_keys_depend_on_run_id_and_identity(void)
{
    run_keys_t a, b, c;
    uint8_t id2[RUN_ID_BYTES], ss2[32];
    memcpy(id2, PYV_KDF_RUN_ID, sizeof id2);
    id2[15] ^= 1;
    memcpy(ss2, PYV_KDF_STATIC_SS, 32);
    ss2[0] ^= 1;
    run_keys_derive(PYV_KDF_PSK, PYV_KDF_STATIC_SS, PYV_KDF_RUN_ID, &a);
    run_keys_derive(PYV_KDF_PSK, PYV_KDF_STATIC_SS, id2, &b);
    run_keys_derive(PYV_KDF_PSK, ss2, PYV_KDF_RUN_ID, &c);
    CHECK(memcmp(a.root, b.root, 32) != 0);
    CHECK(memcmp(a.K0, b.K0, 32) != 0);
    CHECK(memcmp(a.root, c.root, 32) != 0);              /* the psk alone does not give the keys */
    CHECK(memcmp(a.K0, c.K0, 32) != 0);
}

/** The external sends the forward channel and receives the backward; the enclave the reverse. */
static void test_channel_mapping(void)
{
    CHECK_EQ(channel_for(ROLE_EXTERNAL, true)->packet_bytes,  FWD_PACKET_BYTES);
    CHECK_EQ(channel_for(ROLE_EXTERNAL, false)->packet_bytes, BWD_PACKET_BYTES);
    CHECK_EQ(channel_for(ROLE_ENCLAVE, true)->packet_bytes,   BWD_PACKET_BYTES);
    CHECK_EQ(channel_for(ROLE_ENCLAVE, false)->packet_bytes,  FWD_PACKET_BYTES);
    CHECK(channel_for(ROLE_EXTERNAL, true) == channel_for(ROLE_ENCLAVE, false));
    CHECK(channel_for(ROLE_ENCLAVE, true)  == channel_for(ROLE_EXTERNAL, false));
    CHECK(channel_for(ROLE_ENCLAVE, true)  != channel_for(ROLE_ENCLAVE, false));
}

/** The channel presets are internally consistent with the wire layout and the Python configs. */
static void test_channel_presets(void)
{
    const channel_t *chs[] = { &CHANNEL_FORWARD, &CHANNEL_BACKWARD };
    for (size_t i = 0; i < 2; i++) {
        const channel_t *c = chs[i];
        CHECK_EQ(c->payload_bytes, c->packet_bytes - OVERHEAD_BYTES);
        CHECK_EQ(c->app_per_symbol, c->payload_bytes - SYMBOL_HEADER_BYTES);
        CHECK_EQ(c->frag_per_symbol, c->app_per_symbol - KF_HEADER_BYTES);
        CHECK_EQ(c->m, c->k + c->r);
        CHECK(c->k <= K_MAX && c->m <= M_MAX && c->packet_bytes <= PACKET_BYTES_MAX_CHANNEL);
        CHECK(c->key_rows_classical >= 1 && c->key_rows_classical < c->k);
        CHECK(c->key_rows_pq >= 1 && c->key_rows_pq < c->k);
    }
    CHECK_EQ(CHANNEL_FORWARD.payload_bytes, 976);
    CHECK_EQ(CHANNEL_FORWARD.frag_per_symbol, 962);
    CHECK_EQ(CHANNEL_FORWARD.era_blocks, 90);
    CHECK_EQ(CHANNEL_BACKWARD.payload_bytes, 208);
    CHECK_EQ(CHANNEL_BACKWARD.frag_per_symbol, 194);
    CHECK_EQ(CHANNEL_BACKWARD.era_blocks, 40);
}

/** Key rows per block: 1 everywhere except the quantum-safe backward channel, which has 2. */
static void test_key_rows(void)
{
    CHECK_EQ(channel_key_rows(&CHANNEL_FORWARD, MODE_CLASSICAL), 1);
    CHECK_EQ(channel_key_rows(&CHANNEL_FORWARD, MODE_PQ), 1);
    CHECK_EQ(channel_key_rows(&CHANNEL_BACKWARD, MODE_CLASSICAL), 1);
    CHECK_EQ(channel_key_rows(&CHANNEL_BACKWARD, MODE_PQ), 2);
}

/** Every preset holds at least two carousel cycles per era in both modes (PROTOCOL.md 3.3). */
static void test_eras_hold_two_carousel_cycles(void)
{
    const channel_t *chs[] = { &CHANNEL_FORWARD, &CHANNEL_BACKWARD };
    const link_mode_t modes[] = { MODE_CLASSICAL, MODE_PQ };
    for (size_t i = 0; i < 2; i++) {
        for (size_t j = 0; j < 2; j++) {
            unsigned rows  = chs[i]->era_blocks * channel_key_rows(chs[i], modes[j]);
            unsigned cycle = era_carousel_fragments(chs[i], modes[j]);
            CHECK(rows >= 2 * cycle);
        }
    }
}

/** The role and mode names are the labels used on the command line and in the identity derivation. */
static void test_names(void)
{
    CHECK(strcmp(role_name(ROLE_ENCLAVE), "enclave") == 0);
    CHECK(strcmp(role_name(ROLE_EXTERNAL), "external") == 0);
    CHECK(strcmp(mode_name(MODE_CLASSICAL), "classical") == 0);
    CHECK(strcmp(mode_name(MODE_PQ), "pq") == 0);
}

static const test_case_t tests[] = {
    TEST(test_identity_matches_python_and_is_symmetric),
    TEST(test_identity_depends_on_passphrase),
    TEST(test_key_files_match_python),
    TEST(test_key_files_refused),
    TEST(test_run_keys_match_python),
    TEST(test_run_keys_depend_on_run_id_and_identity),
    TEST(test_channel_mapping),
    TEST(test_channel_presets),
    TEST(test_key_rows),
    TEST(test_eras_hold_two_carousel_cycles),
    TEST(test_names),
};

TEST_MAIN(tests)
