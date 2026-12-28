/*
 * test_kdf.c -- unit tests for src/kdf.c: every derivation against the value
 * the Python reference computes for the same inputs (kdf_vectors.h,
 * kdf10_vectors.h), and against values computed by an unrelated
 * implementation, OpenSSL: the edge link's (version 9) below, the guard's
 * (version 10) further down.
 *
 * No RFC or NIST vector exists for these derivations: the labels are this
 * protocol's own (secure_link.py, PROTOCOL-edge.md section 2).  The independent oracle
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
#include "mlkem1024.h"
#include "mlkem768.h"
#include "sha256.h"
#include "x25519.h"
#include "vectors/kdf_vectors.h"
#include "vectors/kdf10_vectors.h"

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

/**
 * Role labels, in both versions: one of KDF_ROLE_BYTES_MAX bytes is used whole, one byte more
 * is refused with every key zeroed (it is not cut short, which would give it the identity of
 * another label).  The 32-byte label "a-role-label-of-thirty-two-bytes" is
 * 612d726f6c652d6c6162656c2d6f662d7468697274792d74776f2d6279746573; the secret keys are
 *   hkdf 7365637572652d6c696e6b2f646572697665 74657374 69642f7832353531392f || label
 *   hkdf 7365637572652d6c696e6b2f646572697665 74657374 7631302f69642f7832353531392f || label
 * ("id/x25519/" and "v10/id/x25519/"), with the OpenSSL helpers in the file comment.
 */
static void test_identity_label_length(void)
{
    static const uint8_t zero[MLKEM1024_DK_BYTES];
    static uint8_t       ek[MLKEM1024_EK_BYTES], dk[MLKEM1024_DK_BYTES];
    const uint8_t       *secret = (const uint8_t *)"test";
    const uint8_t       *label  = (const uint8_t *)"a-role-label-of-thirty-two-bytes!";
    uint8_t              sk[32], pk[32], pk2[32];
    CHECK_EQ(KDF_ROLE_BYTES_MAX, 32);

    CHECK(kdf_demo_x25519_identity(secret, 4, label, KDF_ROLE_BYTES_MAX, sk, pk));
    check_hex("0c8d17b3b8560a7c1a7fc28eb22591effdf3c196b7034a785ad2b0e54991b345", sk, 32);
    x25519_base(pk2, sk);
    CHECK_BYTES(pk, pk2, 32);
    CHECK(kdf10_demo_x25519_identity(secret, 4, label, KDF_ROLE_BYTES_MAX, sk, pk));
    check_hex("9995f687747914f78180b7926cc5e1d2b06681c408db88db31323dd6cba3a2fc", sk, 32);
    x25519_base(pk2, sk);
    CHECK_BYTES(pk, pk2, 32);
    CHECK(kdf_demo_mlkem_identity(secret, 4, label, KDF_ROLE_BYTES_MAX, ek, dk));
    CHECK(kdf10_demo_mlkem_identity(secret, 4, label, KDF_ROLE_BYTES_MAX, ek, dk));

    memset(sk, 0xEE, sizeof sk);
    memset(pk, 0xEE, sizeof pk);
    CHECK(!kdf_demo_x25519_identity(secret, 4, label, KDF_ROLE_BYTES_MAX + 1, sk, pk));
    CHECK_BYTES(sk, zero, 32);
    CHECK_BYTES(pk, zero, 32);
    memset(sk, 0xEE, sizeof sk);
    memset(pk, 0xEE, sizeof pk);
    CHECK(!kdf10_demo_x25519_identity(secret, 4, label, KDF_ROLE_BYTES_MAX + 1, sk, pk));
    CHECK_BYTES(sk, zero, 32);
    CHECK_BYTES(pk, zero, 32);

    memset(ek, 0xEE, sizeof ek);
    memset(dk, 0xEE, sizeof dk);
    CHECK(!kdf_demo_mlkem_identity(secret, 4, label, KDF_ROLE_BYTES_MAX + 1, ek, dk));
    CHECK_BYTES(ek, zero, MLKEM768_EK_BYTES);
    CHECK_BYTES(dk, zero, MLKEM768_DK_BYTES);
    memset(ek, 0xEE, sizeof ek);
    memset(dk, 0xEE, sizeof dk);
    CHECK(!kdf10_demo_mlkem_identity(secret, 4, label, KDF_ROLE_BYTES_MAX + 1, ek, dk));
    CHECK_BYTES(ek, zero, MLKEM1024_EK_BYTES);
    CHECK_BYTES(dk, zero, MLKEM1024_DK_BYTES);
}

/* ------------------------------------------------------------------------ */
/* Protocol version 10 (the guard): against ref_python/guard_ref.py                */
/* ------------------------------------------------------------------------ */

/** The run's keys: PSK from its shares, the static secret, both roots, K0 and an era key with their salts. */
static void test_v10_run_keys(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these inputs */
    uint8_t a[32], b[32], x[32], pair[32], run_id[KDF10_RUN_ID_BYTES], S[32];
    uint8_t psk[32], st[32], h2a[32], a2h[32], key[32], salt[KDF10_CELL_SALT_BYTES];
    fill_pattern(a, 32, K10_SEED_SHARE_A);
    fill_pattern(b, 32, K10_SEED_SHARE_B);
    fill_pattern(x, 32, K10_SEED_X_STATIC);
    fill_pattern(pair, 32, K10_SEED_PAIR);
    fill_pattern(run_id, 16, K10_SEED_HOST_NONCE);
    fill_pattern(run_id + 16, 16, K10_SEED_ACC_NONCE);
    fill_pattern(S, 32, K10_SEED_ERA_SECRET);

    kdf10_psk_from_shares(a, b, psk);
    CHECK_BYTES(psk, K10_PSK, 32);
    kdf10_static_secret(x, pair, st);
    CHECK_BYTES(st, K10_STATIC, 32);
    CHECK_BYTES(run_id, K10_RUN_ID, KDF10_RUN_ID_BYTES);
    kdf10_root(psk, run_id, st, KDF10_HOST_TO_ACCELERATOR, h2a);
    kdf10_root(psk, run_id, st, KDF10_ACCELERATOR_TO_HOST, a2h);
    CHECK_BYTES(h2a, K10_ROOT_H2A, 32);
    CHECK_BYTES(a2h, K10_ROOT_A2H, 32);
    CHECK(memcmp(h2a, a2h, 32) != 0);                       /* each direction has its own root */

    kdf10_cell_key(h2a, ZERO32, key, salt);                 /* K0 */
    CHECK_BYTES(key, K10_K0_H2A, 32);
    CHECK_BYTES(salt, K10_K0_H2A_SALT, KDF10_CELL_SALT_BYTES);
    kdf10_cell_key(a2h, S, key, salt);                      /* an era key */
    CHECK_BYTES(key, K10_KEY_A2H, 32);
    CHECK_BYTES(salt, K10_KEY_A2H_SALT, KDF10_CELL_SALT_BYTES);

    /* The same shares under the version-9 derivation give a different PSK: the links share no key. */
    uint8_t v9[32];
    kdf_psk_from_shares(a, b, v9);
    CHECK(memcmp(v9, psk, 32) != 0);
}

/** The era secret, the seal key and the nonce. */
static void test_v10_era_secret_seal_key_nonce(void)
{
    FIXED_INPUTS();   /* the answers are the Python reference's, for these inputs */
    uint8_t ee[32], es[32], se[32], kem[KDF_ERA_KEM_TERMS][32], S[32];
    uint8_t storage[32], key[32], salt[KDF10_CELL_SALT_BYTES], nonce[KDF_NONCE_BYTES];
    fill_pattern(ee, 32, K10_SEED_EE);
    fill_pattern(es, 32, K10_SEED_ES);
    fill_pattern(se, 32, K10_SEED_SE);
    for (unsigned i = 0; i < KDF_ERA_KEM_TERMS; i++) {
        fill_pattern(kem[i], 32, K10_SEED_KEM + i);
    }
    kdf10_era_secret(ee, es, se, (const uint8_t (*)[32])kem, S);
    CHECK_BYTES(S, K10_ERA_SECRET, 32);

    uint8_t v9[32];                                         /* the version-9 label gives another secret */
    kdf_era_secret(ee, es, se, (const uint8_t (*)[32])kem, KDF_ERA_KEM_TERMS, v9);
    CHECK(memcmp(v9, S, 32) != 0);

    fill_pattern(storage, 32, K10_SEED_STORAGE);
    kdf10_seal_key(storage, K10_RUN_ID, key, salt);
    CHECK_BYTES(key, K10_SEAL_KEY, 32);
    CHECK_BYTES(salt, K10_SEAL_SALT, KDF10_CELL_SALT_BYTES);

    kdf10_nonce(K10_K0_H2A_SALT, UINT64_C(0x0102030405060708), nonce);
    CHECK_BYTES(nonce, K10_NONCE, KDF_NONCE_BYTES);
    CHECK_BYTES(nonce, K10_K0_H2A_SALT, KDF10_CELL_SALT_BYTES);      /* salt first */
    CHECK_EQ(nonce[4], 0x01);                                         /* then the counter, big-endian */
    CHECK_EQ(nonce[11], 0x08);
}

/** Every long-term secret of both guards from a passphrase, as guard_ref.demo_keys. */
static void test_v10_passphrase_derivations(void)
{
    const uint8_t *secret = (const uint8_t *)K10_DEMO_SECRET;
    size_t         n      = strlen(K10_DEMO_SECRET);
    uint8_t        out[32], sk[32], pk[32], digest[32];
    static uint8_t ek[MLKEM1024_EK_BYTES], dk[MLKEM1024_DK_BYTES];

    kdf10_demo_psk(secret, n, out);
    CHECK_BYTES(out, K10_DEMO_PSK, 32);
    kdf10_demo_pair_secret(secret, n, out);
    CHECK_BYTES(out, K10_DEMO_PAIR, 32);
    kdf10_demo_storage_key(secret, n, out);
    CHECK_BYTES(out, K10_DEMO_STORAGE, 32);

    kdf10_demo_x25519_identity(secret, n, (const uint8_t *)"host", 4, sk, pk);
    CHECK_BYTES(sk, K10_DEMO_HOST_X_SK, 32);
    CHECK_BYTES(pk, K10_DEMO_HOST_X_PK, 32);
    CHECK(kdf10_demo_mlkem_identity(secret, n, (const uint8_t *)"host", 4, ek, dk));
    sha256(ek, sizeof ek, digest);
    CHECK_BYTES(digest, K10_DEMO_HOST_KEM_EK_SHA256, 32);
    sha256(dk, sizeof dk, digest);
    CHECK_BYTES(digest, K10_DEMO_HOST_KEM_DK_SHA256, 32);

    kdf10_demo_x25519_identity(secret, n, (const uint8_t *)"accelerator", 11, sk, pk);
    CHECK_BYTES(sk, K10_DEMO_ACCELERATOR_X_SK, 32);
    CHECK_BYTES(pk, K10_DEMO_ACCELERATOR_X_PK, 32);
    CHECK(kdf10_demo_mlkem_identity(secret, n, (const uint8_t *)"accelerator", 11, ek, dk));
    sha256(ek, sizeof ek, digest);
    CHECK_BYTES(digest, K10_DEMO_ACCELERATOR_KEM_EK_SHA256, 32);
    sha256(dk, sizeof dk, digest);
    CHECK_BYTES(digest, K10_DEMO_ACCELERATOR_KEM_DK_SHA256, 32);

    /* The static secret both guards reach: X25519 between the two identities, mixed with the pair secret. */
    uint8_t shared[32], pair[32];
    x25519(shared, sk, K10_DEMO_HOST_X_PK);
    kdf10_demo_pair_secret(secret, n, pair);
    kdf10_static_secret(shared, pair, out);
    CHECK_BYTES(out, K10_DEMO_STATIC, 32);

    /* The same phrase gives the edge link different keys. */
    kdf_demo_psk(secret, n, out);
    CHECK(memcmp(out, K10_DEMO_PSK, 32) != 0);
}

/* ------------------------------------------------------------------------ */
/* Protocol version 10: against OpenSSL                                     */
/* ------------------------------------------------------------------------ */

/*
 * The values below come from OpenSSL 3.6.5 (MacPorts, /opt/local/bin/openssl), which shares
 * no code with src/ or with ref_python/guard_ref.py.  HKDF and SHA-256 use the helpers in this file's
 * opening comment.  "salt = none" is HMAC under 32 zero bytes, which RFC 5869 makes the same
 * thing.  X25519 and ML-KEM-1024 come from OpenSSL's own implementations:
 *
 *     x_pub() { printf '302e020100300506032b656e04220420%s' "$1" | xxd -r -p |
 *               openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p; }
 *     x_dh()  { (secret key to PEM as above; public key as DER 302a300506032b656e032100 || pk)
 *               openssl pkeyutl -derive -inkey a.pem -peerkey b.pem | xxd -p; }
 *     kem()   { openssl genpkey -algorithm ML-KEM-1024 -pkeyopt hexseed:<d || z> -out k.pem
 *               openssl pkey -in k.pem -pubout -outform DER | tail -c 1568 | openssl dgst -sha256; }
 *
 * Labels are hex of their ASCII, e.g. "cds-link/v10 root h2a".
 */

/** Every keyed derivation of the guard, on fixed inputs (the same bytes as the version-9 tests above). */
static void test_v10_derivations_openssl(void)
{
    uint8_t a[32], b[32], x[32], pair[32], psk[32], st[32], run_id[KDF10_RUN_ID_BYTES], root[32], S[32];
    uint8_t ee[32], es[32], se[32], kem[KDF_ERA_KEM_TERMS][32], storage[32], out[32], salt[KDF10_CELL_SALT_BYTES];
    memset(a, 0x11, sizeof a);
    memset(b, 0x12, sizeof b);
    memset(x, 0x02, sizeof x);
    memset(pair, 0x0c, sizeof pair);
    memset(psk, 0x01, sizeof psk);
    memset(st, 0x02, sizeof st);
    memset(run_id, 0x03, sizeof run_id);
    memset(S, 0x04, sizeof S);
    memset(root, 0x05, sizeof root);
    memset(storage, 0x0d, sizeof storage);

    /* hkdf 0000..00 (32) 1111..11 1212..12 (64) "cds-link/v10 psk" */
    kdf10_psk_from_shares(a, b, out);
    check_hex("8de76fc961731d4f2909668f2eceb4d90ed79fa566f9511c90b1f073fb0985d9", out, 32);
    /* hkdf 0000..00 (32) 0202..02 0c0c..0c (64) "cds-link/v10 static" */
    kdf10_static_secret(x, pair, out);
    check_hex("f1cd621250dcec5fb6fdb660f843eadbc25d96f98d7d8c95582b41609621b945", out, 32);

    /* hkdf 0303..03 (32) 0101..01 0202..02 (64) "cds-link/v10 root h2a", and "... root a2h" */
    kdf10_root(psk, run_id, st, KDF10_HOST_TO_ACCELERATOR, out);
    check_hex("5da5ab79a056640547d165094148be6820f07cc0123a97d3539d4e57fff57443", out, 32);
    kdf10_root(psk, run_id, st, KDF10_ACCELERATOR_TO_HOST, out);
    check_hex("1284ea9db625128ef2ea1037180cf69e8259062fea7bf62aa98f78b3a73cd971", out, 32);

    /* hkdf 0404..04 (32) 0505..05 (32) "cds-link/v10 cell key"; the salt: the first 4 bytes under "... cell salt" */
    kdf10_cell_key(root, S, out, salt);
    check_hex("3c12309ffd6a175498363be7a9e388af3487cd1f362bd068b6f6f18220898305", out, 32);
    check_hex("2bc4c5e1", salt, KDF10_CELL_SALT_BYTES);
    /* the same with S = 0000..00: K0 */
    kdf10_cell_key(root, ZERO32, out, salt);
    check_hex("cbf1ea7423783626d61ce6f3633c88ad2bdcb6eb75945a478d95d1417e7ed0ea", out, 32);
    check_hex("827be3af", salt, KDF10_CELL_SALT_BYTES);

    /* sha "cds-link/v10 era secret" 0606..06 0808..08 0909..09 0707..07 0a0a..0a 0b0b..0b */
    memset(ee, 0x06, sizeof ee);
    memset(es, 0x08, sizeof es);
    memset(se, 0x09, sizeof se);
    memset(kem[0], 0x07, 32);
    memset(kem[1], 0x0a, 32);
    memset(kem[2], 0x0b, 32);
    kdf10_era_secret(ee, es, se, (const uint8_t (*)[32])kem, out);
    check_hex("03092f7adfe14ef3eef88245a9c94f50d65e44725f6a1f765d73fa891861e5d2", out, 32);

    /* hkdf 0303..03 (32) 0d0d..0d (32) "cds-link/v10 seal key"; the salt under "... seal salt" */
    kdf10_seal_key(storage, run_id, out, salt);
    check_hex("7b1c0adcf3d873994a158f8fe3d34152b5384e96720e271d10d148466d442eed", out, 32);
    check_hex("cec88f5f", salt, KDF10_CELL_SALT_BYTES);
}

/**
 * Both guards' long-term secrets from the passphrase "test": every HKDF as above (salt
 * "secure-link/derive", info "v10/psk", "v10/id/x25519/host" and so on), the X25519 public keys
 * and the shared secret from OpenSSL's X25519, the static secret from that, and the ML-KEM-1024
 * keys from OpenSSL's ML-KEM key generation on the same seed d || z.
 */
static void test_v10_passphrase_openssl(void)
{
    const uint8_t *secret = (const uint8_t *)"test";
    uint8_t        out[32], pair[32], hsk[32], hpk[32], ask[32], apk[32], shared[32], digest[32];
    static uint8_t ek[MLKEM1024_EK_BYTES], dk[MLKEM1024_DK_BYTES];

    kdf10_demo_psk(secret, 4, out);
    check_hex("c65b94e6620482d69087a98bc6ba274b0faf3f8f66827593f1f47b7dca26f4a3", out, 32);
    kdf10_demo_pair_secret(secret, 4, pair);
    check_hex("673d191be8087c0f74ab7188956001c4803af8a8531255ebf10f1d999ec17dc8", pair, 32);
    kdf10_demo_storage_key(secret, 4, out);
    check_hex("0c4ce89258f9725be468f6e06953cb0774087d68353dd2cb935ad79a1ed4bdeb", out, 32);

    kdf10_demo_x25519_identity(secret, 4, (const uint8_t *)"host", 4, hsk, hpk);
    check_hex("77becb5bda06b1b3e1fc49d17a768a33ffa859c11a20fdd073031532eb9e33d6", hsk, 32);
    check_hex("f10c775f2f358e495b4ac8aa2dc17944fa1195435441ca9074cbe8b58b05f12a", hpk, 32);   /* x_pub */
    kdf10_demo_x25519_identity(secret, 4, (const uint8_t *)"accelerator", 11, ask, apk);
    check_hex("0c5d7e74960adcc4a34f2cb76554a190a7d97b42723956a1aaf67ed31d56d510", ask, 32);
    check_hex("d98f30444d5742c5c15e1162fc7894e37daee8d4fc334207c41a3e4bce6d1d2d", apk, 32);   /* x_pub */

    /* x_dh, the same from either end; then hkdf 0000..00 (32) shared || pair "cds-link/v10 static" */
    x25519(shared, hsk, apk);
    check_hex("3327d02d02fdbdaf895054585921884ffc349370140f3415a2ee337a811a506a", shared, 32);
    x25519(shared, ask, hpk);
    check_hex("3327d02d02fdbdaf895054585921884ffc349370140f3415a2ee337a811a506a", shared, 32);
    kdf10_static_secret(shared, pair, out);
    check_hex("9259189e63ebf468cdb21259fd6f7ea2a92650cc23a73bfb086cfc5b62f176aa", out, 32);

    /* ML-KEM-1024: z is the last 32 bytes of dk (FIPS 203); the ek is compared by its SHA-256. */
    CHECK(kdf10_demo_mlkem_identity(secret, 4, (const uint8_t *)"host", 4, ek, dk));
    check_hex("bd77d4f571d0e7939df2dfb2db02b20db1c6e11c110fe9fc4d6841c50c0c60f7", dk + sizeof dk - 32, 32);
    sha256(ek, sizeof ek, digest);
    check_hex("70b3ed3b1a70b4a542a51176993168c30b1ef2c9f2ff00a9f2f3c7115d8ef80d", digest, 32);
    CHECK(kdf10_demo_mlkem_identity(secret, 4, (const uint8_t *)"accelerator", 11, ek, dk));
    check_hex("628ba553cf2b14171cc40134c48dff4dd1aba584033d3066e30894e619dd953c", dk + sizeof dk - 32, 32);
    sha256(ek, sizeof ek, digest);
    check_hex("e0dd7ec1082c75f15c42a7593bc2edf27bbf274ad62b6e1198707b7e06745159", digest, 32);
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
    TEST(test_identity_label_length),
    TEST(test_v10_run_keys),
    TEST(test_v10_era_secret_seal_key_nonce),
    TEST(test_v10_passphrase_derivations),
    TEST(test_v10_derivations_openssl),
    TEST(test_v10_passphrase_openssl),
};

TEST_MAIN(tests)
