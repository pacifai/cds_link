/*
 * test_x25519.c -- unit tests for src/x25519.c against the RFC 7748 vectors
 * (§5.2 and §6.1; the §6.1 keys are the ones unit_tests.py uses too) and
 * Wycheproof's X25519 vectors.
 *
 * External sources of the hard-coded values:
 *  - RFC 7748 §5.2 and §6.1: https://www.rfc-editor.org/rfc/rfc7748#section-5.2
 *    (the 1,000,000-iteration case is omitted for run time)
 *  - Wycheproof (C2SP) x25519_test.json, tcId 1-3 and 32, 33, 63:
 *    https://github.com/C2SP/wycheproof/blob/master/testvectors_v1/x25519_test.json
 */

#include "test_main.h"
#include "x25519.h"

/**
 * Checks one §5.2 scalar-multiplication vector.
 *
 * @param scalar_hex  input scalar
 * @param u_hex       input u-coordinate
 * @param out_hex     expected output u-coordinate
 */
static void check_scalar_mult(const char *scalar_hex, const char *u_hex, const char *out_hex)
{
    uint8_t scalar[32], u[32], expected[32], out[32];
    CHECK_EQ(hex_to_bytes(scalar_hex, scalar), 32);
    CHECK_EQ(hex_to_bytes(u_hex, u), 32);
    CHECK_EQ(hex_to_bytes(out_hex, expected), 32);
    x25519(out, scalar, u);
    CHECK_BYTES(out, expected, 32);
}

/** RFC 7748 §5.2, first vector. */
static void test_rfc7748_vector_1(void)
{
    check_scalar_mult("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                      "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                      "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
}

/** RFC 7748 §5.2, second vector (the u-coordinate has its top bit set, which must be masked). */
static void test_rfc7748_vector_2(void)
{
    check_scalar_mult("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                      "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                      "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
}

/** RFC 7748 §5.2, iterated: k = u = 9, then k, u = f(k, u), u_old.  After 1 and after 1,000 iterations. */
static void test_rfc7748_iterated(void)
{
    uint8_t k[32] = { 9 }, u[32] = { 9 }, result[32], expected[32];
    for (int i = 0; i < 1000; i++) {
        x25519(result, k, u);
        memcpy(u, k, 32);
        memcpy(k, result, 32);
        if (i == 0) {
            hex_to_bytes("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079", expected);
            CHECK_BYTES(k, expected, 32);
        }
    }
    hex_to_bytes("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", expected);
    CHECK_BYTES(k, expected, 32);
}

/** RFC 7748 §6.1: Alice's and Bob's public keys and their shared secret. */
static void test_rfc7748_diffie_hellman(void)
{
    uint8_t alice_sk[32], alice_pk[32], bob_sk[32], bob_pk[32], shared[32], pk[32], ss[32];
    hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", alice_sk);
    hex_to_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", alice_pk);
    hex_to_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", bob_sk);
    hex_to_bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bob_pk);
    hex_to_bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", shared);

    x25519_base(pk, alice_sk);
    CHECK_BYTES(pk, alice_pk, 32);
    x25519_base(pk, bob_sk);
    CHECK_BYTES(pk, bob_pk, 32);
    x25519(ss, alice_sk, bob_pk);
    CHECK_BYTES(ss, shared, 32);
    x25519(ss, bob_sk, alice_pk);
    CHECK_BYTES(ss, shared, 32);
}

/** Wycheproof tcId 1 (normal case) and tcId 2, 3 (public key on the twist): x25519(private, public) = shared. */
static void test_wycheproof_normal_and_twist(void)
{
    /* tcId 1 */
    check_scalar_mult("c8a9d5a91091ad851c668b0736c1c9a02936c0d3ad62670858088047ba057475",
                      "504a36999f489cd2fdbc08baff3d88fa00569ba986cba22548ffde80f9806829",
                      "436a2c040cf45fea9b29a0cb81b1f41458f863d0d61b453d0a982720d6d61320");
    /* tcId 2 */
    check_scalar_mult("d85d8c061a50804ac488ad774ac716c3f5ba714b2712e048491379a500211958",
                      "63aa40c6e38346c5caf23a6df0a5e6c80889a08647e551b3563449befcfc9733",
                      "279df67a7c4611db4708a0e8282b195e5ac0ed6f4b2f292c6fbd0acac30d1332");
    /* tcId 3 */
    check_scalar_mult("c8b45bfd32e55325d9fd648cb302848039000b390e44d521e58aab3b29a6964b",
                      "0f83c36fded9d32fadf4efa3ae93a90bb5cfa66893bc412c43fa7287dbb99779",
                      "4bc7e01e7d83d6cf67632bf90033487a5fc29eba5328890ea7b1026d23b9a45f");
}

/**
 * Wycheproof tcId 32 (public key 0), 33 (public key 1) and 63 (a low-order
 * point): the shared secret is all zeros.  The function does not reject
 * these; RFC 7748 §6.1 leaves checking for a zero output to the caller.
 */
static void test_wycheproof_low_order_points(void)
{
    static const uint8_t zero[32] = {0};
    static const struct { const char *private_key, *public_key; } cases[] = {
        { "88227494038f2bb811d47805bcdf04a2ac585ada7f2f23389bfd4658f9ddd45e",
          "0000000000000000000000000000000000000000000000000000000000000000" },   /* tcId 32 */
        { "48232e8972b61c7e61930eb9450b5070eae1c670475685541f0476217e48184f",
          "0100000000000000000000000000000000000000000000000000000000000000" },   /* tcId 33 */
        { "e0f978dfcd3a8f1a5093418de54136a584c20b7b349afdf6c0520886f95b1272",
          "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800" },   /* tcId 63 */
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t scalar[32], u[32], out[32];
        CHECK_EQ(hex_to_bytes(cases[i].private_key, scalar), 32);
        CHECK_EQ(hex_to_bytes(cases[i].public_key, u), 32);
        memset(out, 0xEE, sizeof out);
        x25519(out, scalar, u);
        CHECK_BYTES(out, zero, 32);
    }
}

/** The clamp makes any 32 bytes a valid key: bits 0-2 and 255 of the scalar are ignored, bit 254 forced. */
static void test_clamping(void)
{
    uint8_t sk[32], sk2[32], pk1[32], pk2[32];
    fill_pattern(sk, 32, 17);
    memcpy(sk2, sk, 32);
    sk2[0]  ^= 0x07;   /* low three bits */
    sk2[31] ^= 0x80;   /* top bit */
    sk2[31] |= 0x40;   /* bit 254 is set anyway */
    x25519_base(pk1, sk);
    x25519_base(pk2, sk2);
    CHECK_BYTES(pk1, pk2, 32);
    sk2[31] ^= 0x40;   /* bit 254 is forced on, so clearing it changes nothing either */
    x25519_base(pk2, sk2);
    CHECK_BYTES(pk1, pk2, 32);
}

/** Two fresh key pairs agree on a secret. */
static void test_agreement(void)
{
    uint8_t a_sk[32], a_pk[32], b_sk[32], b_pk[32], s1[32], s2[32];
    for (uint32_t seed = 0; seed < 4; seed++) {
        fill_pattern(a_sk, 32, 100 + seed);
        fill_pattern(b_sk, 32, 200 + seed);
        x25519_base(a_pk, a_sk);
        x25519_base(b_pk, b_sk);
        x25519(s1, a_sk, b_pk);
        x25519(s2, b_sk, a_pk);
        CHECK_BYTES(s1, s2, 32);
        CHECK(memcmp(a_pk, b_pk, 32) != 0);
    }
}

static const test_case_t tests[] = {
    TEST(test_rfc7748_vector_1),
    TEST(test_rfc7748_vector_2),
    TEST(test_rfc7748_iterated),
    TEST(test_rfc7748_diffie_hellman),
    TEST(test_wycheproof_normal_and_twist),
    TEST(test_wycheproof_low_order_points),
    TEST(test_clamping),
    TEST(test_agreement),
};

TEST_MAIN(tests)
