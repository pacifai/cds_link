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
#include <sys/stat.h>
#include <unistd.h>

#include "bytes.h"
#include "x25519.h"

/** Both roles derive the Python's PSK and the same static secret from one passphrase. */
static void test_identity_matches_python_and_is_symmetric(void)
{
    static identity_t e, x, eq, xq;
    CHECK(session_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, ROLE_ENCLAVE, MODE_CLASSICAL, &e));
    CHECK(session_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, ROLE_EXTERNAL, MODE_CLASSICAL, &x));
    /* Quantum-safe mode: the same identities, the static secret mixed with the pair secret. */
    CHECK(session_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, ROLE_ENCLAVE, MODE_PQ, &eq));
    CHECK(session_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, ROLE_EXTERNAL, MODE_PQ, &xq));
    CHECK_BYTES(eq.static_ss, PYV_KDF_STATIC_SS_DEMO_PQ, 32);
    CHECK_BYTES(xq.static_ss, PYV_KDF_STATIC_SS_DEMO_PQ, 32);
    CHECK_BYTES(eq.ex.own_sk, PYV_KDF_ENCLAVE_SK, 32);
    CHECK_BYTES(e.psk, PYV_KDF_DEMO_PSK, 32);
    CHECK_BYTES(x.psk, PYV_KDF_DEMO_PSK, 32);
    CHECK_BYTES(e.static_ss, PYV_KDF_STATIC_SS_DEMO, 32);  /* x25519(enclave sk, external pk) */
    CHECK_BYTES(x.static_ss, PYV_KDF_STATIC_SS_DEMO, 32);  /* == x25519(external sk, enclave pk) */
    CHECK_BYTES(e.ex.own_sk, PYV_KDF_ENCLAVE_SK, 32);
    CHECK_BYTES(e.ex.peer_pk, PYV_KDF_EXTERNAL_PK, 32);
    CHECK_BYTES(x.ex.own_sk, PYV_KDF_EXTERNAL_SK, 32);
    CHECK_BYTES(x.ex.peer_pk, PYV_KDF_ENCLAVE_PK, 32);
    /* The ML-KEM halves: each end's own decapsulation key and the other's encapsulation key. */
    CHECK_BYTES(e.ex.own_kem_dk, PYV_KDF_ENCLAVE_KEM_DK, MLKEM768_DK_BYTES);
    CHECK_BYTES(e.ex.peer_kem_ek, PYV_KDF_EXTERNAL_KEM_EK, MLKEM768_EK_BYTES);
    CHECK_BYTES(x.ex.peer_kem_ek, PYV_KDF_ENCLAVE_KEM_EK, MLKEM768_EK_BYTES);
}

/** A different passphrase gives different secrets (nothing collapses to a constant). */
static void test_identity_depends_on_passphrase(void)
{
    static identity_t id;
    session_identity((const uint8_t *)"other phrase", 12, ROLE_ENCLAVE, MODE_CLASSICAL, &id);
    CHECK(memcmp(id.psk, PYV_KDF_DEMO_PSK, 32) != 0);
    CHECK(memcmp(id.static_ss, PYV_KDF_STATIC_SS_DEMO, 32) != 0);
}

/* ---- key files ----------------------------------------------------------- */

static void put_hex_n(FILE *f, const char *name, const uint8_t *v, size_t n)
{
    fprintf(f, "%s ", name);
    for (size_t i = 0; i < n; i++) {
        fprintf(f, "%02x", v[i]);
    }
    fprintf(f, "\n");
}

static void put_hex(FILE *f, const char *name, const uint8_t *v)
{
    put_hex_n(f, name, v, 32);
}

/* What the quantum-safe lines of a key file hold; NULL kem_dk_line: none written, NULL pair_line: no pair secret. */
static const uint8_t *kem_dk_line, *kem_ek_line, *pair_line;

/** Writes a key file and a share file in the Python's format (load_keys); `role` may be wrong on purpose. */
static void write_key_files(const char *key_path, const char *share_path, const char *role,
                            const uint8_t *peer_pk, int short_share)
{
    FILE *f = fopen(key_path, "w");
    fprintf(f, "# a test key file\nrole %s\n", role);
    put_hex(f, "secret-key", PYV_KDF_ENCLAVE_SK);
    put_hex(f, "peer-public-key", peer_pk);
    if (kem_dk_line != NULL) {
        put_hex_n(f, "kem-secret-key", kem_dk_line, MLKEM768_DK_BYTES);
        put_hex_n(f, "peer-kem-public-key", kem_ek_line, MLKEM768_EK_BYTES);
        if (pair_line != NULL) {
            put_hex(f, "pair-secret", pair_line);
        }
    }
    put_hex(f, "psk-share-a", PYV_KDF_PSK_SHARE_A);
    fclose(f);
    f = fopen(share_path, "w");
    if (short_share) {
        fprintf(f, "psk-share-b 0102\n");
    } else {
        put_hex(f, "psk-share-b", PYV_KDF_PSK_SHARE_B);
    }
    fclose(f);
    chmod(key_path, 0600);                                     /* as the key generators make them */
    chmod(share_path, 0600);
}

/** Key files: the PSK is the Python's psk_from_shares of the two shares; the identities are as written. */
static void test_key_files_match_python(void)
{
    char key_path[64], share_path[64];
    snprintf(key_path, sizeof key_path, "/tmp/test_session_%ld.key", (long)getpid());
    snprintf(share_path, sizeof share_path, "/tmp/test_session_%ld.share", (long)getpid());
    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 0);
    static identity_t id;
    CHECK(session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id));
    CHECK_BYTES(id.psk, PYV_KDF_PSK_FROM_SHARES, 32);
    CHECK_BYTES(id.ex.own_sk, PYV_KDF_ENCLAVE_SK, 32);
    CHECK_BYTES(id.ex.peer_pk, PYV_KDF_EXTERNAL_PK, 32);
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
    static identity_t id;
    uint8_t    low[32] = {0};

    write_key_files(key_path, share_path, "external", PYV_KDF_EXTERNAL_PK, 0);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id), "an external's key file loaded as the enclave");
    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 1);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id), "a 2-byte PSK share was accepted");
    write_key_files(key_path, share_path, "enclave", low, 0);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id), "a low-order peer key was accepted");
    CHECK_MSG(ct_equal((const uint8_t *)&id, (const uint8_t *)&(identity_t){0}, sizeof id),
              "a refused load left secrets in the identity");
    unlink(share_path);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id), "a missing share file was accepted");
    unlink(key_path);
}

/** Reads a whole small file into buf as zero-terminated text.  @return whether it fitted */
static bool slurp(const char *path, char *buf, size_t size)
{
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return false;
    }
    size_t n = fread(buf, 1, size - 1, f);
    fclose(f);
    buf[n] = '\0';
    return n < size - 1;
}

/**
 * The parsers work on text alone (session_parse_keys, session_parse_key_field): with the key files
 * deleted, their text gives the identity the files gave, and a refusal still leaves nothing behind.
 * A program with no file system loads its keys this way (docs/FPGA-PLAN-edge.md).
 */
static void test_key_text_without_files(void)
{
    char key_path[64], share_path[64];
    snprintf(key_path, sizeof key_path, "/tmp/test_session_%ld.key", (long)getpid());
    snprintf(share_path, sizeof share_path, "/tmp/test_session_%ld.share", (long)getpid());
    static char       key_text[SESSION_KEY_TEXT_BYTES], other_text[SESSION_KEY_TEXT_BYTES];
    char              share_text[SESSION_SHARE_TEXT_BYTES];
    static identity_t from_files, from_text;
    uint8_t           field[32];

    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 0);
    CHECK(session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &from_files));
    CHECK(slurp(key_path, key_text, sizeof key_text) && slurp(share_path, share_text, sizeof share_text));
    write_key_files(key_path, share_path, "external", PYV_KDF_EXTERNAL_PK, 0);
    CHECK(slurp(key_path, other_text, sizeof other_text));
    unlink(key_path);
    unlink(share_path);

    CHECK(session_parse_keys(key_text, share_text, "key text", "share text", ROLE_ENCLAVE, MODE_CLASSICAL, &from_text));
    CHECK_BYTES(&from_text, &from_files, sizeof from_text);
    CHECK(session_parse_key_field(key_text, "secret-key", field));
    CHECK_BYTES(field, PYV_KDF_ENCLAVE_SK, 32);
    CHECK_MSG(!session_parse_key_field(key_text, "storage-key", field), "a field the text does not have was read");
    CHECK_MSG(ct_equal(field, (const uint8_t[32]){0}, 32), "a refused field left bytes behind");

    CHECK_MSG(!session_parse_keys(other_text, share_text, "key text", "share text", ROLE_ENCLAVE, MODE_CLASSICAL, &from_text),
              "an external's key text parsed as the enclave");
    CHECK_MSG(!session_parse_keys(key_text, "", "key text", "share text", ROLE_ENCLAVE, MODE_CLASSICAL, &from_text),
              "an empty share text was accepted");
    CHECK_MSG(ct_equal((const uint8_t *)&from_text, (const uint8_t *)&(identity_t){0}, sizeof from_text),
              "a refused parse left secrets in the identity");
}

/** Writes a one-line key file holding "name value" and reads the field back. */
static bool read_one_field(const char *value, uint8_t out[32])
{
    char path[64];
    snprintf(path, sizeof path, "/tmp/test_session_hex_%ld.key", (long)getpid());
    FILE *f = fopen(path, "w");
    fprintf(f, "storage-key %s\n", value);
    fclose(f);
    chmod(path, 0600);
    bool ok = session_read_key_field(path, "storage-key", out);
    unlink(path);
    return ok;
}

/**
 * The hex decoder (branch-free, since the fields are secret keys) takes either
 * case, and refuses every character just outside the digit and letter ranges
 * ('/' ':' '@' 'G' '`' 'g'), leaving nothing decoded behind.
 */
static void test_key_field_hex(void)
{
    static const char lower[] = "00112233445566778899aabbccddeeff0123456789abcdeffedcba9876543210";
    static const char upper[] = "00112233445566778899AABBCCDDEEFF0123456789ABCDEFfedcba9876543210";
    uint8_t want[32], got[32], zero[32] = {0};
    for (int i = 0; i < 32; i++) {
        unsigned hi = (unsigned)(lower[2 * i] <= '9' ? lower[2 * i] - '0' : lower[2 * i] - 'a' + 10);
        unsigned lo = (unsigned)(lower[2 * i + 1] <= '9' ? lower[2 * i + 1] - '0' : lower[2 * i + 1] - 'a' + 10);
        want[i] = (uint8_t)(hi * 16 + lo);
    }
    CHECK(read_one_field(lower, got));
    CHECK_BYTES(got, want, 32);
    CHECK(read_one_field(upper, got));
    CHECK_BYTES(got, want, 32);

    static const char outside[] = "/:@G`g";
    for (const char *c = outside; *c != '\0'; c++) {
        char bad[sizeof lower];
        memcpy(bad, lower, sizeof lower);
        bad[37] = *c;
        memset(got, 0xA5, sizeof got);
        CHECK_MSG(!read_one_field(bad, got), "a non-hex character was accepted");
        CHECK_BYTES(got, zero, 32);
    }
}

/** Pads a file with a comment line up to exactly `size` bytes. */
static void pad_to(const char *path, long size)
{
    FILE *f = fopen(path, "a");
    fseek(f, 0, SEEK_END);
    long have = ftell(f);
    fputc('#', f);
    for (long i = have + 2; i < size; i++) {
        fputc('x', f);
    }
    fputc('\n', f);
    fclose(f);
}

/**
 * A key or share file that other users can read or write is refused, as one
 * longer than the buffer it is read into; a key file that fills that buffer
 * exactly (16,383 bytes) is whole and loads.
 */
static void test_key_file_mode_and_size(void)
{
    char key_path[64], share_path[64];
    snprintf(key_path, sizeof key_path, "/tmp/test_session_mode_%ld.key", (long)getpid());
    snprintf(share_path, sizeof share_path, "/tmp/test_session_mode_%ld.share", (long)getpid());
    static identity_t id;

    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 0);
    CHECK(session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id));
    chmod(key_path, 0400);
    CHECK(session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id));   /* read-only, own: fine */
    fflush(stdout);
    fprintf(stderr, "  (test_key_file_mode_and_size: the five refusals below are expected)\n");
    chmod(key_path, 0640);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id),
              "a key file its group can read was accepted");
    CHECK_MSG(ct_equal((const uint8_t *)&id, (const uint8_t *)&(identity_t){0}, sizeof id),
              "a refused load left secrets in the identity");
    chmod(key_path, 0602);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id),
              "a key file anyone can write was accepted");
    chmod(key_path, 0600);
    chmod(share_path, 0644);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id),
              "a share file anyone can read was accepted");
    chmod(share_path, 0600);
    uint8_t field[32];
    chmod(key_path, 0604);
    CHECK_MSG(!session_read_key_field(key_path, "secret-key", field), "a field read from a key file anyone can read");
    chmod(key_path, 0600);
    CHECK(session_read_key_field(key_path, "secret-key", field));
    CHECK_BYTES(field, PYV_KDF_ENCLAVE_SK, 32);

    pad_to(key_path, 16383);                                   /* exactly the most a key file can be */
    CHECK(session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id));
    CHECK_BYTES(id.psk, PYV_KDF_PSK_FROM_SHARES, 32);
    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 0);
    pad_to(key_path, 16384);                                   /* one byte more */
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id),
              "a key file longer than the buffer was accepted");
    unlink(key_path);
    unlink(share_path);
}

/**
 * Quantum-safe key files: the ML-KEM lines are required in pq mode (and ignored in
 * classical mode), load as written, and are refused if this end's key does not
 * decapsulate or the peer's is not a valid encapsulation key.
 */
static void test_pq_key_files(void)
{
    char key_path[64], share_path[64];
    snprintf(key_path, sizeof key_path, "/tmp/test_session_pq_%ld.key", (long)getpid());
    snprintf(share_path, sizeof share_path, "/tmp/test_session_pq_%ld.share", (long)getpid());
    static identity_t id;

    kem_dk_line = NULL;                                        /* a classical key file */
    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 0);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_PQ, &id),
              "a key file without ML-KEM keys was accepted in pq mode");
    CHECK(session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id));

    kem_dk_line = PYV_KDF_ENCLAVE_KEM_DK;
    kem_ek_line = PYV_KDF_EXTERNAL_KEM_EK;
    pair_line   = NULL;                                        /* ML-KEM keys but no pair secret */
    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 0);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_PQ, &id),
              "a key file without the pair secret was accepted in pq mode");

    pair_line = PYV_KDF_DEMO_PAIR;
    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 0);
    CHECK(session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_PQ, &id));
    CHECK_BYTES(id.ex.own_kem_dk, PYV_KDF_ENCLAVE_KEM_DK, MLKEM768_DK_BYTES);
    CHECK_BYTES(id.ex.peer_kem_ek, PYV_KDF_EXTERNAL_KEM_EK, MLKEM768_EK_BYTES);
    CHECK_BYTES(id.static_ss, PYV_KDF_STATIC_SS_DEMO_PQ, 32);  /* the X25519 static secret mixed with the pair */
    CHECK(session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_CLASSICAL, &id));   /* extra lines are fine */
    CHECK_BYTES(id.static_ss, PYV_KDF_STATIC_SS_DEMO, 32);     /* classical: the X25519 static secret alone */

    static uint8_t bad_dk[MLKEM768_DK_BYTES], bad_ek[MLKEM768_EK_BYTES];
    memcpy(bad_dk, PYV_KDF_ENCLAVE_KEM_DK, sizeof bad_dk);
    bad_dk[MLKEM768_DK_BYTES - 40] ^= 1;                       /* inside H(ek): the hash check fails */
    kem_dk_line = bad_dk;
    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 0);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_PQ, &id), "a corrupt ML-KEM dk was accepted");

    memset(bad_ek, 0xFF, sizeof bad_ek);                       /* coefficients of 4095: not reduced mod q */
    kem_dk_line = PYV_KDF_ENCLAVE_KEM_DK;
    kem_ek_line = bad_ek;
    write_key_files(key_path, share_path, "enclave", PYV_KDF_EXTERNAL_PK, 0);
    CHECK_MSG(!session_load_keys(key_path, share_path, ROLE_ENCLAVE, MODE_PQ, &id), "an invalid peer ML-KEM ek was accepted");
    CHECK_MSG(ct_equal((const uint8_t *)&id, (const uint8_t *)&(identity_t){0}, sizeof id),
              "a refused load left secrets in the identity");
    kem_dk_line = NULL;
    unlink(key_path);
    unlink(share_path);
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

/** Every preset holds at least two carousel cycles per era in both modes (PROTOCOL-edge.md 3.3). */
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
    TEST(test_key_text_without_files),
    TEST(test_key_field_hex),
    TEST(test_key_file_mode_and_size),
    TEST(test_pq_key_files),
    TEST(test_run_keys_match_python),
    TEST(test_run_keys_depend_on_run_id_and_identity),
    TEST(test_channel_mapping),
    TEST(test_channel_presets),
    TEST(test_key_rows),
    TEST(test_eras_hold_two_carousel_cycles),
    TEST(test_names),
};

TEST_MAIN(tests)
