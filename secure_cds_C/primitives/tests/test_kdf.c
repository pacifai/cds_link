/*
 * test_kdf.c -- unit tests for src/kdf.c: every derivation against the
 * value the Python reference computes for the same inputs, and against
 * values computed by an unrelated implementation (the system OpenSSL).
 *
 * No RFC or NIST vector exists for these derivations: the labels are this
 * protocol's own (secure_link.py).  The independent oracle is therefore the
 * command-line OpenSSL on the development machine (LibreSSL 3.3.6,
 * /usr/bin/openssl): plain SHA-256 via `openssl dgst -sha256`, and HKDF-SHA256
 * with a one-block output as its two HMACs per RFC 5869,
 *
 *     PRK = HMAC(salt, ikm)              openssl dgst -sha256 -mac HMAC -macopt hexkey:<salt>
 *     OKM = HMAC(PRK, info || 0x01)      openssl dgst -sha256 -mac HMAC -macopt hexkey:<PRK>
 *
 * with the message piped in from `xxd -r -p`.  The sh helpers used are
 *
 *     hmac() { printf '%s' "$2" | xxd -r -p | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$1"; }
 *     hkdf() { prk=$(hmac "$1" "$2" | sed 's/.*= //'); hmac "$prk" "$3"01; }     # salt ikm info, all hex
 *     sha()  { printf '%s' "$1" | xxd -r -p | openssl dgst -sha256; }
 *
 * and the same helpers reproduce RFC 5869 test case 1, so they are wired
 * correctly.  Each value below lists the command that produced it.
 */

#include "test_main.h"
#include "kdf.h"
#include "mlkem768.h"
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

/** _mask_key, _gen_mask and _mask_gen: the mask key, the mask for each counter, and the masked generation field. */
static void test_generation_mask(void)
{
    uint8_t mask_key[32];
    kdf_mask_key(PYV_KDF_ROOT, mask_key);
    CHECK_BYTES(mask_key, PYV_KDF_MASK_KEY, 32);
    for (int i = 0; i < PYV_KDF_MASK_COUNT; i++) {
        uint32_t mask = kdf_gen_mask(mask_key, PYV_KDF_COUNTERS[i]);
        CHECK(mask == PYV_KDF_MASKS[i]);
        CHECK((PYV_KDF_USED_GEN ^ mask) == PYV_KDF_WIRE_GENS[i]);     /* _mask_gen   */
        CHECK((PYV_KDF_WIRE_GENS[i] ^ mask) == PYV_KDF_USED_GEN);     /* _unmask_gen */
    }
    /* Different counters give different masks (the whole point of masking). */
    CHECK(kdf_gen_mask(mask_key, 0) != kdf_gen_mask(mask_key, 1));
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

/**
 * derive_identity in pq mode: the X25519 identity followed by the ML-KEM
 * key pair, byte for byte as the Python lays them out, for both roles; and
 * the two halves of one identity work together.
 */
static void test_passphrase_pq_identity(void)
{
    uint8_t sk[KDF_PQ_SK_BYTES], pk[KDF_PQ_PK_BYTES], ct[MLKEM768_CT_BYTES], ss1[32], ss2[32], m[32];
    CHECK_EQ(sizeof PYV_KDF_ENCLAVE_PQ_SK, KDF_PQ_SK_BYTES);
    CHECK_EQ(sizeof PYV_KDF_ENCLAVE_PQ_PK, KDF_PQ_PK_BYTES);

    CHECK(kdf_demo_pq_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, (const uint8_t *)"enclave", 7, sk, pk));
    CHECK_BYTES(sk, PYV_KDF_ENCLAVE_PQ_SK, KDF_PQ_SK_BYTES);
    CHECK_BYTES(pk, PYV_KDF_ENCLAVE_PQ_PK, KDF_PQ_PK_BYTES);
    CHECK_BYTES(sk, PYV_KDF_ENCLAVE_SK, 32);             /* the classical identity is the first 32 bytes */
    CHECK_BYTES(pk, PYV_KDF_ENCLAVE_PK, 32);

    CHECK(kdf_demo_pq_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, (const uint8_t *)"external", 8, sk, pk));
    CHECK_BYTES(sk, PYV_KDF_EXTERNAL_PQ_SK, KDF_PQ_SK_BYTES);
    CHECK_BYTES(pk, PYV_KDF_EXTERNAL_PQ_PK, KDF_PQ_PK_BYTES);

    /* Encapsulating to the external's ML-KEM key, the external decapsulates the same secret. */
    fill_pattern(m, sizeof m, 9);
    CHECK(mlkem768_encaps(pk + 32, m, ct, ss1));
    CHECK(mlkem768_decaps(sk + 32, ct, ss2));
    CHECK_BYTES(ss2, ss1, 32);
}

/* ------------------------------------------------------------------------ */
/* Values from the system OpenSSL                                           */
/* ------------------------------------------------------------------------ */

/**
 * @param hex   expected bytes
 * @param got   computed bytes
 * @param n     how many
 */
static void check_hex(const char *hex, const uint8_t *got, size_t n)
{
    uint8_t expected[32];
    CHECK_EQ(hex_to_bytes(hex, expected), n);
    CHECK_BYTES(got, expected, n);
}

/**
 * _nonce by its definition (secure_link.py line 421): NONCE_PREFIX, four
 * zero bytes, then the counter as 8 big-endian bytes.
 */
static void test_nonce_from_counter_known_answers(void)
{
    uint8_t nonce[12];
    nonce_from_counter(0, nonce);
    check_hex("000000000000000000000000", nonce, 12);
    nonce_from_counter(UINT64_C(0x0102030405060708), nonce);
    check_hex("000000000102030405060708", nonce, 12);
    nonce_from_counter(UINT64_MAX, nonce);
    check_hex("00000000ffffffffffffffff", nonce, 12);
}

/**
 * The HKDF derivations on fixed inputs (psk = 0x01 x 32, static_ss = 0x02 x 32,
 * session_id = 0x03 x 16, S = 0x04 x 32, root = 0x05 x 32, passphrase "test"),
 * each from the OpenSSL command in its comment.  Hex of the labels:
 * "udp-link/v6 session root" = 7564702d6c696e6b2f76362073657373696f6e20726f6f74,
 * "udp-link/v6 packet key"   = 7564702d6c696e6b2f7636207061636b6574206b6579,
 * "udp-link/v8 mask key"     = 7564702d6c696e6b2f7638206d61736b206b6579,
 * "secure-link/derive"       = 7365637572652d6c696e6b2f646572697665,
 * "psk" = 70736b, "id/x25519/enclave" = 69642f7832353531392f656e636c617665.
 */
static void test_hkdf_derivations_openssl(void)
{
    uint8_t psk[32], ss[32], sid[16], S[32], root[32], out[32];
    memset(psk, 0x01, sizeof psk);
    memset(ss, 0x02, sizeof ss);
    memset(sid, 0x03, sizeof sid);
    memset(S, 0x04, sizeof S);
    memset(root, 0x05, sizeof root);

    /* hkdf 0303..03 (16) 0101..01 0202..02 (64) 7564702d6c696e6b2f76362073657373696f6e20726f6f74 */
    kdf_session_root(psk, sid, ss, out);
    check_hex("37d154315f035393548e5cd58e1d6669464f70dd7ba834a9f4942db649f18464", out, 32);

    /* hkdf 0404..04 (32) 0505..05 (32) 7564702d6c696e6b2f7636207061636b6574206b6579 */
    kdf_packet_key(root, S, out);
    check_hex("5c5425297289250568824ebdfe3a16a5c3ec8de7540793fcf605417597069437", out, 32);

    /* The mask key has an empty salt, i.e. 32 zero bytes as HMAC key, and here root = 00 01 .. 1f:
     *   hkdf 0000..00 (32) 000102...1f 7564702d6c696e6b2f7638206d61736b206b6579
     * The mask itself is ChaCha20 block 0 under that key with nonce 0^4 || counter (the block
     * function is covered by the RFC 8439 vectors in test_chacha20poly1305); the two values are
     * the fixed vector the compare_py unit test pins as well. */
    uint8_t root_seq[32], mask_key[32];
    for (int i = 0; i < 32; i++) {
        root_seq[i] = (uint8_t)i;
    }
    kdf_mask_key(root_seq, mask_key);
    check_hex("f97ff6b616d72d832a560737b2f3c2a7f0078ec8b13ab3f9770378a7f4efc79a", mask_key, 32);
    CHECK(kdf_gen_mask(mask_key, 0) == 0x471ac67bu);
    CHECK(kdf_gen_mask(mask_key, 1) == 0xd338a28fu);
    CHECK(kdf_gen_mask(mask_key, UINT64_C(0x0102030405060708)) == 0x627226f2u);

    /* hkdf 7365637572652d6c696e6b2f646572697665 74657374 70736b */
    kdf_demo_psk((const uint8_t *)"test", 4, out);
    check_hex("cb6153d0ac64688943cbebab757c69f39481048ada76fbd0747d7866545729ed", out, 32);

    /* hkdf 7365637572652d6c696e6b2f646572697665 74657374 69642f7832353531392f656e636c617665 */
    uint8_t pk[32], pk2[32];
    kdf_demo_x25519_identity((const uint8_t *)"test", 4, (const uint8_t *)"enclave", 7, out, pk);
    check_hex("32af4fa1858fef1e96c2ec4dfbfab48effadb672271bdc56091ba09001b04bbc", out, 32);
    x25519_base(pk2, out);                   /* the public key is x25519_base of it (RFC 7748 tests cover that) */
    CHECK_BYTES(pk, pk2, 32);
}

/**
 * The SHA-256 derivations on fixed inputs (dh = 0x06 x 32, by_e = 0x07 x 32,
 * by_x = 0x08 x 32, s_e = 0x09 x 32, s_x = 0x0a x 32, advert = "advert",
 * core = "core"), each from `sha <label hex><inputs hex>`.  Hex of the labels:
 * "udp-link/pq-gen" = 7564702d6c696e6b2f70712d67656e,
 * "udp-link/pq-beacon" = 7564702d6c696e6b2f70712d626561636f6e,
 * "udp-link/v7 response bind" = 7564702d6c696e6b2f767220726573706f6e73652062696e64.
 */
static void test_sha256_derivations_openssl(void)
{
    uint8_t dh[32], by_e[32], by_x[32], s_e[32], s_x[32], out[32], bind[8];
    memset(dh, 0x06, sizeof dh);
    memset(by_e, 0x07, sizeof by_e);
    memset(by_x, 0x08, sizeof by_x);
    memset(s_e, 0x09, sizeof s_e);
    memset(s_x, 0x0a, sizeof s_x);

    /* sha 7564702d6c696e6b2f70712d67656e 0606..06 0707..07 0808..08 0909..09 0a0a..0a (5 x 32) */
    kdf_pq_gen_secret(dh, by_e, by_x, s_e, s_x, out);
    check_hex("5fe7d0511ed377935a2e6b1207d2f682b38367957c93c1aba19d1edec34a4cb4", out, 32);

    /* sha 7564702d6c696e6b2f70712d626561636f6e 0909..09 0a0a..0a (2 x 32) */
    kdf_pq_beacon_secret(s_e, s_x, out);
    check_hex("b664011280daa96696fec99d32439a39712f08d40f28888180f87c5e3fa08944", out, 32);

    /* sha 7564702d6c696e6b2f767220726573706f6e73652062696e64 616476657274 636f7265 -> 8e306b9bf77f493b 1b9336f2... */
    kdf_response_bind((const uint8_t *)"advert", 6, (const uint8_t *)"core", 4, bind);
    check_hex("8e306b9bf77f493b", bind, 8);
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
    TEST(test_passphrase_pq_identity),
    TEST(test_nonce_from_counter_known_answers),
    TEST(test_hkdf_derivations_openssl),
    TEST(test_sha256_derivations_openssl),
    TEST(test_distinct_inputs_distinct_keys),
};

TEST_MAIN(tests)
