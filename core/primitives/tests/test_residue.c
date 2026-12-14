/*
 * test_residue.c -- checks that no secret is left on the stack after the
 * calls that handle the era secrets: ML-KEM-768 decapsulation (the shared
 * secret and the decrypted message m') and the HKDF behind every key
 * derivation (HMAC's key XOR ipad).  The vendored code does not wipe its own
 * frames; third_party/libprims.c scrubs the stack after it, and src/ wipes as
 * it goes.  Each test calls through a non-inlined wrapper, then scans the
 * stack below its own frame, where the callees' frames were, for the secret.
 *
 * Reading stack memory that no variable owns is what an attacker who can
 * read memory later would do; it is not defined C, so the test is skipped
 * under the sanitizers, which move frames and would report the read.
 */

#include "test_main.h"
#include "hmac_sha256.h"
#include "kdf.h"
#include "mlkem768.h"

#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(undefined_behavior_sanitizer)
#define RESIDUE_SKIP 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__)
#define RESIDUE_SKIP 1
#endif
#ifndef RESIDUE_SKIP
#define RESIDUE_SKIP 0
#endif

/** Counts the copies of pattern[0..n) in the 32 kB of stack below the caller's frame. */
static __attribute__((noinline)) int copies_on_stack(const uint8_t *pattern, size_t n)
{
    volatile uint8_t below[32768];
    int              hits = 0;
    for (size_t i = 0; i + n <= sizeof below; i++) {
        size_t j = 0;
        while (j < n && below[i + j] == pattern[j]) {
            j++;
        }
        hits += j == n;
    }
    return hits;
}

static __attribute__((noinline)) void decaps(const uint8_t *dk, const uint8_t *ct, uint8_t *ss)
{
    mlkem768_decaps(dk, ct, ss);
}

static __attribute__((noinline)) void packet_key(const uint8_t *root, const uint8_t *S, uint8_t *key)
{
    kdf_packet_key(root, S, key);
}

/** ML-KEM-768 decapsulation leaves neither the shared secret nor m' behind. */
static void test_decaps_leaves_nothing(void)
{
    if (RESIDUE_SKIP) {
        return;
    }
    static uint8_t ek[MLKEM768_EK_BYTES], dk[MLKEM768_DK_BYTES], ct[MLKEM768_CT_BYTES];
    uint8_t        d[32], z[32], m[32], ss[32], ss2[32];
    fill_pattern(d, 32, 1);
    fill_pattern(z, 32, 2);
    fill_pattern(m, 32, 3);
    mlkem768_keygen(d, z, ek, dk);
    mlkem768_encaps(ek, m, ct, ss);
    decaps(dk, ct, ss2);
    CHECK_BYTES(ss, ss2, 32);
    CHECK(copies_on_stack(ss2, 32) == 0);
    CHECK(copies_on_stack(m, 32) == 0);
}

/** HKDF leaves no HMAC key XOR ipad behind (here the PRK's, in the expand step). */
static void test_hkdf_leaves_nothing(void)
{
    if (RESIDUE_SKIP) {
        return;
    }
    uint8_t root[32], S[32], prk[32], key[32], prk_ipad[32];
    fill_pattern(root, 32, 4);
    fill_pattern(S, 32, 5);
    hmac_sha256(S, 32, root, 32, prk);               /* HKDF-Extract(salt = S, ikm = root) */
    for (int i = 0; i < 32; i++) {
        prk_ipad[i] = prk[i] ^ 0x36;
    }
    packet_key(root, S, key);
    CHECK(copies_on_stack(prk_ipad, 32) == 0);
}

static const test_case_t tests[] = {
    TEST(test_decaps_leaves_nothing),
    TEST(test_hkdf_leaves_nothing),
};

TEST_MAIN(tests)
