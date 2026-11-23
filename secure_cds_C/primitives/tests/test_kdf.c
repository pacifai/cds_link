/*
 * test_kdf.c -- unit tests for src/kdf.c: every derivation against the value
 * the Python reference computes for the same inputs (kdf_vectors.h), and
 * against values computed by an unrelated implementation (the system OpenSSL).
 *
 * No RFC or NIST vector exists for these derivations: the labels are this
 * protocol's own (secure_link.py, PROTOCOL.md section 2).  The independent oracle
 * is the command-line OpenSSL on the development machine (LibreSSL,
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
 * correctly.  Each value below lists the inputs that produced it.
 */

#include "test_main.h"
#include "kdf.h"
#include "mlkem768.h"
#include "x25519.h"
#include "vectors/kdf_vectors.h"

/** derive_root. */
static void test_root(void)
{
    uint8_t root[32];
    kdf_root(PYV_KDF_PSK, PYV_KDF_RUN_ID, PYV_KDF_STATIC_SS, root);
    CHECK_BYTES(root, PYV_KDF_ROOT, 32);
}

/** packet_key, for an era secret and for K0 (ZERO32). */
static void test_packet_key(void)
{
    uint8_t key[32];
    kdf_packet_key(PYV_KDF_ROOT, PYV_KDF_S, key);
    CHECK_BYTES(key, PYV_KDF_PACKET_KEY, 32);
    kdf_packet_key(PYV_KDF_ROOT, ZERO32, key);
    CHECK_BYTES(key, PYV_KDF_K0, 32);
    for (int i = 0; i < 32; i++) {
        CHECK_EQ(ZERO32[i], 0);
    }
    CHECK(memcmp(PYV_KDF_K0, PYV_KDF_PACKET_KEY, 32) != 0);
}

/** era_secret, in both modes, against the Python. */
static void test_era_secret(void)
{
    uint8_t S[32];
    kdf_era_secret(PYV_KDF_DH, PYV_KDF_ES, PYV_KDF_SE, NULL, 0, S);
    CHECK_BYTES(S, PYV_KDF_ERA_SECRET_CLASSICAL, 32);
    kdf_era_secret(PYV_KDF_DH, PYV_KDF_ES, PYV_KDF_SE, PYV_KDF_KEM_TERMS, KDF_ERA_KEM_TERMS, S);
    CHECK_BYTES(S, PYV_KDF_ERA_SECRET_PQ, 32);
    CHECK(memcmp(PYV_KDF_ERA_SECRET_CLASSICAL, PYV_KDF_ERA_SECRET_PQ, 32) != 0);   /* the KEM secrets change it */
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
    nonce_from_counter(UINT64_MAX, nonce);
    CHECK_EQ(nonce[3], 0);
    CHECK_EQ(nonce[4] & nonce[11], 0xFF);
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

    /* The ML-KEM halves of the identities (quantum-safe mode). */
    static uint8_t ek[MLKEM768_EK_BYTES], dk[MLKEM768_DK_BYTES];
    CHECK(kdf_demo_mlkem_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, (const uint8_t *)"enclave", 7, ek, dk));
    CHECK_BYTES(ek, PYV_KDF_ENCLAVE_KEM_EK, MLKEM768_EK_BYTES);
    CHECK_BYTES(dk, PYV_KDF_ENCLAVE_KEM_DK, MLKEM768_DK_BYTES);
    CHECK(kdf_demo_mlkem_identity(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, (const uint8_t *)"external", 8, ek, dk));
    CHECK_BYTES(ek, PYV_KDF_EXTERNAL_KEM_EK, MLKEM768_EK_BYTES);
}

/* ------------------------------------------------------------------------ */
/* Values from the system OpenSSL                                           */
/* ------------------------------------------------------------------------ */

static void check_hex(const char *hex, const uint8_t *got, size_t n)
{
    uint8_t expected[32];
    CHECK_EQ(hex_to_bytes(hex, expected), n);
    CHECK_BYTES(got, expected, n);
}

/**
 * The HKDF derivations on fixed inputs (psk = 0x01 x 32, static_ss = 0x02 x 32,
 * run_id = 0x03 x 16, S = 0x04 x 32, root = 0x05 x 32, passphrase "test"),
 * each from the OpenSSL commands in the file comment.  Hex of the labels:
 * "udp-link/v9 root"       = 7564702d6c696e6b2f763920726f6f74,
 * "udp-link/v9 packet key" = 7564702d6c696e6b2f7639207061636b6574206b6579,
 * "secure-link/derive"     = 7365637572652d6c696e6b2f646572697665,
 * "psk" = 70736b, "id/x25519/enclave" = 69642f7832353531392f656e636c617665.
 */
static void test_hkdf_derivations_openssl(void)
{
    uint8_t psk[32], ss[32], rid[16], S[32], root[32], out[32];
    memset(psk, 0x01, sizeof psk);
    memset(ss, 0x02, sizeof ss);
    memset(rid, 0x03, sizeof rid);
    memset(S, 0x04, sizeof S);
    memset(root, 0x05, sizeof root);

    /* hkdf 0303..03 (16) 0101..01 0202..02 (64) 7564702d6c696e6b2f763920726f6f74 */
    kdf_root(psk, rid, ss, out);
    check_hex("4d1346fe156e8ea318893b3d45a629f1da6e36c2628729a0ee57416090594126", out, 32);

    /* hkdf 0404..04 (32) 0505..05 (32) 7564702d6c696e6b2f7639207061636b6574206b6579 */
    kdf_packet_key(root, S, out);
    check_hex("e4d2c84448018d98fbbfbd69e008eb40ae0193af656085943f2002a5b2df766d", out, 32);

    /* hkdf 0000..00 (32) 0505..05 (32) 7564702d6c696e6b2f7639207061636b6574206b6579: K0 */
    kdf_packet_key(root, ZERO32, out);
    check_hex("ff6aa494589b77202b57c626e924c1d4f02a228afc374c5fbfa545148a1a860e", out, 32);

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
 * The era secret on fixed inputs (ee = 0x06 x 32, es = 0x08 x 32, se = 0x09 x 32;
 * in quantum-safe mode kem_ee = 0x07 x 32, kem_es = 0x0a x 32, kem_se = 0x0b x 32),
 * each from `openssl dgst -sha256` over the label then the inputs;
 * "udp-link/v9 era secret" = 7564702d6c696e6b2f76392065726120736563726574.
 */
static void test_era_secret_openssl(void)
{
    uint8_t ee[32], es[32], se[32], kem[KDF_ERA_KEM_TERMS][32], out[32];
    memset(ee, 0x06, sizeof ee);
    memset(es, 0x08, sizeof es);
    memset(se, 0x09, sizeof se);
    memset(kem[0], 0x07, 32);
    memset(kem[1], 0x0a, 32);
    memset(kem[2], 0x0b, 32);
    kdf_era_secret(ee, es, se, NULL, 0, out);   /* sha 7564..7274 0606..06 0808..08 0909..09 */
    check_hex("acacb243da8fe2be179537e20d90e8441726d94e5e4d06d5f27a13f96feae3fd", out, 32);
    kdf_era_secret(ee, es, se, (const uint8_t (*)[32])kem, KDF_ERA_KEM_TERMS, out);
    /* sha 7564..7274 0606..06 0808..08 0909..09 0707..07 0a0a..0a 0b0b..0b */
    check_hex("45950bc88894d003037943d6e1ef2eb0aed51cdc2516761c7a2831de17f92f82", out, 32);
}

/**
 * pq_static_secret against the Python and against OpenSSL (x25519_static = 0x02 x 32, pair = 0x0c x 32:
 * hkdf 0000..00 (32) 0202..02 0c0c..0c (64) "udp-link/v9 pq static"), and the passphrase pair secret.
 */
static void test_pq_static_secret(void)
{
    uint8_t out[32], x[32], pair[32];
    kdf_pq_static_secret(PYV_KDF_STATIC_SS, PYV_KDF_PAIR, out);
    CHECK_BYTES(out, PYV_KDF_PQ_STATIC, 32);
    CHECK(memcmp(out, PYV_KDF_STATIC_SS, 32) != 0);
    memset(x, 0x02, sizeof x);
    memset(pair, 0x0c, sizeof pair);
    kdf_pq_static_secret(x, pair, out);
    /* "udp-link/v9 pq static" = 7564702d6c696e6b2f7639207071207374617469 63 */
    check_hex("facfc55d9a3a512abea15a8b4ef01472e796a0e348daaeb08bc82b8e78301fdd", out, 32);

    kdf_demo_pair_secret(PYV_KDF_PASSPHRASE, sizeof PYV_KDF_PASSPHRASE, out);
    CHECK_BYTES(out, PYV_KDF_DEMO_PAIR, 32);
    kdf_pq_static_secret(PYV_KDF_STATIC_SS_DEMO, out, out);
    CHECK_BYTES(out, PYV_KDF_STATIC_SS_DEMO_PQ, 32);
}

/** psk_from_shares against the Python, and each share matters. */
static void test_psk_from_shares(void)
{
    uint8_t psk[32], other[32], b2[32];
    kdf_psk_from_shares(PYV_KDF_PSK_SHARE_A, PYV_KDF_PSK_SHARE_B, psk);
    CHECK_BYTES(psk, PYV_KDF_PSK_FROM_SHARES, 32);
    memcpy(b2, PYV_KDF_PSK_SHARE_B, 32);
    b2[31] ^= 1;
    kdf_psk_from_shares(PYV_KDF_PSK_SHARE_A, b2, other);
    CHECK_MSG(memcmp(psk, other, 32) != 0, "changing share b left the PSK unchanged");
    kdf_psk_from_shares(PYV_KDF_PSK_SHARE_B, PYV_KDF_PSK_SHARE_A, other);
    CHECK_MSG(memcmp(psk, other, 32) != 0, "swapping the shares left the PSK unchanged");
}

/** Different inputs give different keys (no accidental collapse to a constant). */
static void test_distinct_inputs_distinct_keys(void)
{
    uint8_t root2[32], key2[32], rid2[16];
    memcpy(rid2, PYV_KDF_RUN_ID, 16);
    rid2[0] ^= 1;
    kdf_root(PYV_KDF_PSK, rid2, PYV_KDF_STATIC_SS, root2);
    CHECK(memcmp(root2, PYV_KDF_ROOT, 32) != 0);
    kdf_packet_key(root2, PYV_KDF_S, key2);
    CHECK(memcmp(key2, PYV_KDF_PACKET_KEY, 32) != 0);
    uint8_t ss2[32];
    memcpy(ss2, PYV_KDF_STATIC_SS, 32);
    ss2[31] ^= 1;
    kdf_root(PYV_KDF_PSK, PYV_KDF_RUN_ID, ss2, root2);
    CHECK(memcmp(root2, PYV_KDF_ROOT, 32) != 0);
}

static const test_case_t tests[] = {
    TEST(test_psk_from_shares),
    TEST(test_pq_static_secret),
    TEST(test_root),
    TEST(test_packet_key),
    TEST(test_era_secret),
    TEST(test_nonce),
    TEST(test_passphrase_derivations),
    TEST(test_hkdf_derivations_openssl),
    TEST(test_era_secret_openssl),
    TEST(test_distinct_inputs_distinct_keys),
};

TEST_MAIN(tests)
