// tb_hkdf_sha256.cpp -- rtl/prim/hkdf_sha256.sv against the C in core/primitives/src/hkdf_sha256.c
// (and hmac_sha256.c, sha256.c) and kdf.c: the RFC 5869 and Wycheproof cases of test_hkdf.c that fit
// the module's bounds, the Python's kdf_vectors.h, random inputs against hkdf_sha256(..., 32),
// kdf_root and kdf_packet_key, and the handshake (busy, done, start, wipe, and what is cleared).

#include <cstring>

#include "Vhkdf_sha256.h"
#include "Vhkdf_sha256___024root.h"
#include "tb_common.h"

extern "C" {
#include "hkdf_sha256.h"
#include "kdf.h"
#include "vectors/kdf_vectors.h"
}

// The module's bounds (hkdf_sha256.sv).
enum { SALT_MAX = KDF_KEY_BYTES, IKM_MAX = 2 * KDF_KEY_BYTES, INFO_MAX = KDF_KEY_BYTES, OKM_BYTES = 32 };

static Vhkdf_sha256              *top;
static tb::Clock<Vhkdf_sha256>   *clock_;
static tb::Rng                    garbage_rng(11);

// The arguments of one call of hkdf_sha256, within the module's bounds.
struct Call {
    uint8_t salt[SALT_MAX];
    size_t  salt_len;
    uint8_t ikm[IKM_MAX];
    size_t  ikm_len;
    uint8_t info[INFO_MAX];
    size_t  info_len;
};

static void idle()
{
    top->start = 0;
    top->wipe  = 0;
}

static size_t from_hex(const char *hex, uint8_t *bytes)
{
    size_t n = 0;
    for (; hex[0] != 0 && hex[1] != 0; hex += 2) {
        unsigned v;
        std::sscanf(hex, "%2x", &v);
        bytes[n++] = (uint8_t)v;
    }
    return n;
}

// Puts a call on the input ports.  The bytes past each length are random when `garbage`, else zero.
static void set_inputs(const Call &c, bool garbage)
{
    uint8_t salt[SALT_MAX], ikm[IKM_MAX], info[INFO_MAX];
    std::memset(salt, 0, sizeof salt);
    std::memset(ikm, 0, sizeof ikm);
    std::memset(info, 0, sizeof info);
    if (garbage) {
        garbage_rng.fill(salt, sizeof salt);
        garbage_rng.fill(ikm, sizeof ikm);
        garbage_rng.fill(info, sizeof info);
    }
    std::memcpy(salt, c.salt, c.salt_len);
    std::memcpy(ikm, c.ikm, c.ikm_len);
    std::memcpy(info, c.info, c.info_len);
    tb::set_bytes(top->salt, salt, SALT_MAX);
    tb::set_bytes(top->ikm, ikm, IKM_MAX);
    tb::set_bytes(top->info, info, INFO_MAX);
    top->salt_len = (uint8_t)c.salt_len;
    top->ikm_len  = (uint8_t)c.ikm_len;
    top->info_len = (uint8_t)c.info_len;
}

// Every register that holds a secret is zero between operations: the module's copies of the
// inputs, the PRK and the pads, and the sha256 instance's state, block, schedule, working variables
// a to h and digest.  The names are Verilator's for the internal signals.
static void check_cleared()
{
    auto *r = top->rootp;
    bool  zero = true;
    for (int w = 0; w < 8; w++) {
        zero = zero && r->hkdf_sha256__DOT__prk[w] == 0 && r->hkdf_sha256__DOT__saved_salt[w] == 0 &&
               r->hkdf_sha256__DOT__saved_info[w] == 0 && r->hkdf_sha256__DOT__hash__DOT__digest[w] == 0;
    }
    // Verilator splits the unpacked state[8] into eight variables; a to h follow them.
    const uint32_t words[] = {
        r->hkdf_sha256__DOT__hash__DOT__state__BRA__0__KET__, r->hkdf_sha256__DOT__hash__DOT__state__BRA__1__KET__,
        r->hkdf_sha256__DOT__hash__DOT__state__BRA__2__KET__, r->hkdf_sha256__DOT__hash__DOT__state__BRA__3__KET__,
        r->hkdf_sha256__DOT__hash__DOT__state__BRA__4__KET__, r->hkdf_sha256__DOT__hash__DOT__state__BRA__5__KET__,
        r->hkdf_sha256__DOT__hash__DOT__state__BRA__6__KET__, r->hkdf_sha256__DOT__hash__DOT__state__BRA__7__KET__,
        r->hkdf_sha256__DOT__hash__DOT__a, r->hkdf_sha256__DOT__hash__DOT__b, r->hkdf_sha256__DOT__hash__DOT__c,
        r->hkdf_sha256__DOT__hash__DOT__d, r->hkdf_sha256__DOT__hash__DOT__e, r->hkdf_sha256__DOT__hash__DOT__f,
        r->hkdf_sha256__DOT__hash__DOT__g, r->hkdf_sha256__DOT__hash__DOT__h,
    };
    for (uint32_t word : words) {
        zero = zero && word == 0;
    }
    for (int w = 0; w < 16; w++) {
        zero = zero && r->hkdf_sha256__DOT__saved_ikm[w] == 0 && r->hkdf_sha256__DOT__padded_key[w] == 0 &&
               r->hkdf_sha256__DOT__outer_key[w] == 0 && r->hkdf_sha256__DOT__hash__DOT__block[w] == 0 &&
               r->hkdf_sha256__DOT__hash__DOT__W[w] == 0;
    }
    zero = zero && r->hkdf_sha256__DOT__saved_salt_len == 0 && r->hkdf_sha256__DOT__saved_ikm_len == 0 &&
           r->hkdf_sha256__DOT__saved_info_len == 0 && r->hkdf_sha256__DOT__hash__DOT__total_bytes == 0 &&
           r->hkdf_sha256__DOT__hash__DOT__block_used == 0;
    TB_CHECK_MSG(zero, "a register holding a secret is not cleared after done");
}

// Runs one call through the module, checking the handshake; returns the cycles from start to done
// (the cycle of start's edge to the cycle of done, both counted).
static uint64_t rtl_hkdf(const Call &c, uint8_t okm[OKM_BYTES], bool garbage = true)
{
    set_inputs(c, garbage);
    TB_CHECK(!top->busy);
    top->start = 1;
    clock_->tick();
    top->start = 0;
    TB_CHECK(top->busy);   // from the cycle after start
    TB_CHECK(!top->done);
    // The inputs were copied at start: changing them now changes nothing.
    Call other;
    garbage_rng.fill((uint8_t *)&other, sizeof other);
    other.salt_len = garbage_rng.below(SALT_MAX + 1);
    other.ikm_len  = garbage_rng.below(IKM_MAX + 1);
    other.info_len = garbage_rng.below(INFO_MAX + 1);
    set_inputs(other, true);
    uint64_t cycles = 1;
    while (!top->done) {
        // start while busy is ignored.
        top->start = garbage_rng.below(64) == 0;
        clock_->tick();
        top->start = 0;
        TB_CHECK(top->busy || top->done);
        if (++cycles > 10000) {
            TB_CHECK_MSG(false, "done never came");
            return 0;
        }
    }
    TB_CHECK(top->busy);   // busy includes the cycle of done
    tb::get_bytes(okm, top->okm, OKM_BYTES);
    top->start = 1;   // ignored: the cycle of done is still busy
    clock_->tick();
    top->start = 0;
    TB_CHECK(!top->busy);
    TB_CHECK(!top->done);
    uint8_t held[OKM_BYTES];
    tb::get_bytes(held, top->okm, OKM_BYTES);
    TB_CHECK_BYTES(held, okm, OKM_BYTES);
    check_cleared();
    return cycles;
}

static void check_against_c(const Call &c)
{
    uint8_t got[OKM_BYTES], want[OKM_BYTES];
    rtl_hkdf(c, got);
    TB_CHECK(hkdf_sha256(c.salt, c.salt_len, c.ikm, c.ikm_len, c.info, c.info_len, want, OKM_BYTES));
    if (std::memcmp(got, want, OKM_BYTES) != 0) {
        std::printf("    salt_len %zu, ikm_len %zu, info_len %zu:\n", c.salt_len, c.ikm_len, c.info_len);
    }
    TB_CHECK_BYTES(got, want, OKM_BYTES);
}

static Call make_call(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, const uint8_t *info,
                      size_t info_len)
{
    Call c;
    std::memset(&c, 0, sizeof c);
    if (salt_len > 0) {
        std::memcpy(c.salt, salt, salt_len);
    }
    if (ikm_len > 0) {
        std::memcpy(c.ikm, ikm, ikm_len);
    }
    if (info_len > 0) {
        std::memcpy(c.info, info, info_len);
    }
    c.salt_len = salt_len;
    c.ikm_len  = ikm_len;
    c.info_len = info_len;
    return c;
}

// kdf_root's call: HKDF(salt = run id, ikm = psk || static secret, info = KDF_LABEL_ROOT).
static Call root_call(const uint8_t psk[32], const uint8_t run_id[16], const uint8_t static_ss[32])
{
    uint8_t ikm[64];
    std::memcpy(ikm, psk, 32);
    std::memcpy(ikm + 32, static_ss, 32);
    return make_call(run_id, KDF_RUN_ID_BYTES, ikm, sizeof ikm, (const uint8_t *)KDF_LABEL_ROOT,
                     sizeof KDF_LABEL_ROOT - 1);
}

// kdf_packet_key's call: HKDF(salt = S, ikm = root, info = KDF_LABEL_PACKET_KEY).
static Call packet_key_call(const uint8_t root[32], const uint8_t S[32])
{
    return make_call(S, KDF_KEY_BYTES, root, KDF_KEY_BYTES, (const uint8_t *)KDF_LABEL_PACKET_KEY,
                     sizeof KDF_LABEL_PACKET_KEY - 1);
}

// HKDF(salt = none, ikm = a || b, info = label): kdf_pq_static_secret and kdf_psk_from_shares.
static Call pair_call(const uint8_t a[32], const uint8_t b[32], const char *label)
{
    uint8_t ikm[64];
    std::memcpy(ikm, a, 32);
    std::memcpy(ikm + 32, b, 32);
    return make_call(nullptr, 0, ikm, sizeof ikm, (const uint8_t *)label, std::strlen(label));
}

// ---------------------------------------------------------------------------------------------
// The cases of RFC 5869 and of Wycheproof (from test_hkdf.c) that are within the module's bounds.

// RFC 5869 A.1 (salt 13, ikm 22, info 10) and A.3 (no salt, no info): the first 32 bytes.  A.2 has
// 80-byte inputs, past the bounds.
static void test_rfc5869()
{
    uint8_t ikm[22], salt[13], info[10], want[64], got[OKM_BYTES];
    std::memset(ikm, 0x0b, sizeof ikm);
    for (int i = 0; i < 13; i++) {
        salt[i] = (uint8_t)i;
    }
    for (int i = 0; i < 10; i++) {
        info[i] = (uint8_t)(0xf0 + i);
    }
    from_hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", want);
    rtl_hkdf(make_call(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info), got);
    TB_CHECK_BYTES(got, want, OKM_BYTES);

    from_hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8", want);
    rtl_hkdf(make_call(nullptr, 0, ikm, sizeof ikm, nullptr, 0), got);
    TB_CHECK_BYTES(got, want, OKM_BYTES);
}

// Wycheproof tcId 4, 7, 10 and 13.  Their outputs are 20 bytes long, and are compared with the first
// 20 of the module's 32 bytes.
static void test_wycheproof()
{
    static const struct {
        const char *ikm, *salt, *info, *okm;
    } cases[] = {
        {"24aeff2645e3e0f5494a9a102778c43a", "", "", "d4cca5e416c3d9eb58bd562e922691daff76aa4d"},
        {"06eb26f8ccf28580c8f28d5b4dc47a49", "", "d5f081e81e8cf9ded199f3ae43c80a2dfe3d9cf2",
         "ae538577a14df1ab170ec01a9ceceabcebdd584f"},
        {"c27718560fae2515acb17a874991d357", "4487f538b65c9058625057b4bbdd93e7", "",
         "19eb8ba1cc7e10498d8c3b3256f66d6ee6b2296f"},
        {"c360e16084cfd13cb44b0dc02d8665de", "685ac7df93701d6c78babd847861bb3c",
         "e0ddfaaaa7afb53f59a007a205c7149b5b5a72be", "506669208fcfd6d27336099b6551c683f4f2eba2"},
    };
    for (const auto &w : cases) {
        uint8_t ikm[16], salt[16], info[20], want[20], got[OKM_BYTES];
        size_t  ikm_len = from_hex(w.ikm, ikm), salt_len = from_hex(w.salt, salt), info_len = from_hex(w.info, info);
        TB_CHECK_EQ(from_hex(w.okm, want), 20);
        rtl_hkdf(make_call(salt, salt_len, ikm, ikm_len, info, info_len), got);
        TB_CHECK_BYTES(got, want, 20);
    }
}

// ---------------------------------------------------------------------------------------------
// The key derivations of the link, compared with the Python's values and, on random inputs, with
// the C's kdf_ functions.

static void test_kdf_vectors()
{
    uint8_t got[OKM_BYTES];
    rtl_hkdf(root_call(PYV_KDF_PSK, PYV_KDF_RUN_ID, PYV_KDF_STATIC_SS), got);
    TB_CHECK_BYTES(got, PYV_KDF_ROOT, 32);
    rtl_hkdf(packet_key_call(PYV_KDF_ROOT, PYV_KDF_S), got);
    TB_CHECK_BYTES(got, PYV_KDF_PACKET_KEY, 32);
    rtl_hkdf(packet_key_call(PYV_KDF_ROOT, ZERO32), got);
    TB_CHECK_BYTES(got, PYV_KDF_K0, 32);
    // The two derivations with no salt.
    rtl_hkdf(pair_call(PYV_KDF_STATIC_SS, PYV_KDF_PAIR, KDF_LABEL_PQ_STATIC), got);
    TB_CHECK_BYTES(got, PYV_KDF_PQ_STATIC, 32);
    rtl_hkdf(pair_call(PYV_KDF_PSK_SHARE_A, PYV_KDF_PSK_SHARE_B, KDF_LABEL_PSK), got);
    TB_CHECK_BYTES(got, PYV_KDF_PSK_FROM_SHARES, 32);
}

static void test_kdf_random_vs_c()
{
    tb::Rng rng(12);
    for (int i = 0; i < 50; i++) {
        uint8_t psk[32], run_id[16], static_ss[32], root[32], S[32], got[OKM_BYTES], want[32];
        rng.fill(psk, sizeof psk);
        rng.fill(run_id, sizeof run_id);
        rng.fill(static_ss, sizeof static_ss);
        rng.fill(S, sizeof S);
        kdf_root(psk, run_id, static_ss, root);
        rtl_hkdf(root_call(psk, run_id, static_ss), got);
        TB_CHECK_BYTES(got, root, 32);
        kdf_packet_key(root, S, want);
        rtl_hkdf(packet_key_call(root, S), got);
        TB_CHECK_BYTES(got, want, 32);
    }
}

// ---------------------------------------------------------------------------------------------
// Comparisons with the C's hkdf_sha256(..., 32).

// Every combination of the extreme lengths (0, 1, a few around a word, the maximum), then 300
// random calls over the whole range of each length.
static void test_random_vs_c()
{
    tb::Rng rng(13);
    static const size_t salt_lens[] = {0, 1, 3, 4, 5, 16, 31, 32};
    static const size_t ikm_lens[]  = {0, 1, 4, 32, 55, 56, 63, 64};
    static const size_t info_lens[] = {0, 1, 3, 4, 22, 31, 32};
    for (size_t s : salt_lens) {
        for (size_t k : ikm_lens) {
            for (size_t n : info_lens) {
                Call c;
                rng.fill((uint8_t *)&c, sizeof c);
                c.salt_len = s;
                c.ikm_len  = k;
                c.info_len = n;
                check_against_c(c);
                if (tb::checks_failed > 5) {
                    return;
                }
            }
        }
    }
    for (int i = 0; i < 300; i++) {
        Call c;
        rng.fill((uint8_t *)&c, sizeof c);
        c.salt_len = rng.below(SALT_MAX + 1);
        c.ikm_len  = rng.below(IKM_MAX + 1);
        c.info_len = rng.below(INFO_MAX + 1);
        check_against_c(c);
        if (tb::checks_failed > 5) {
            return;
        }
    }
}

// The bytes past each length must not matter: the output is the same with zeros there and with
// random bytes there.
static void test_bytes_past_lengths_ignored()
{
    tb::Rng rng(14);
    for (int i = 0; i < 50; i++) {
        Call c;
        rng.fill((uint8_t *)&c, sizeof c);
        c.salt_len = rng.below(SALT_MAX + 1);
        c.ikm_len  = rng.below(IKM_MAX + 1);
        c.info_len = rng.below(INFO_MAX + 1);
        uint8_t clean[OKM_BYTES], dirty[OKM_BYTES];
        rtl_hkdf(c, clean, false);
        rtl_hkdf(c, dirty, true);
        TB_CHECK_BYTES(dirty, clean, OKM_BYTES);
    }
}

// ---------------------------------------------------------------------------------------------
// The handshake.

// okm is held through idle cycles, and through the next call until that call is done.  wipe clears
// okm.  A wipe during a call also clears it, and does not change that call's result.
static void test_hold_and_wipe()
{
    uint8_t first[OKM_BYTES], second[OKM_BYTES], held[OKM_BYTES], zero[OKM_BYTES] = {0};
    Call    a = root_call(PYV_KDF_PSK, PYV_KDF_RUN_ID, PYV_KDF_STATIC_SS);
    Call    b = packet_key_call(PYV_KDF_ROOT, PYV_KDF_S);
    rtl_hkdf(a, first);
    TB_CHECK_BYTES(first, PYV_KDF_ROOT, 32);
    clock_->ticks(10);
    tb::get_bytes(held, top->okm, OKM_BYTES);
    TB_CHECK_BYTES(held, first, OKM_BYTES);

    // The next call: okm still holds the first output until done.
    set_inputs(b, true);
    top->start = 1;
    clock_->tick();
    top->start = 0;
    for (int cycles = 0; !top->done; cycles++) {
        tb::get_bytes(held, top->okm, OKM_BYTES);
        if (std::memcmp(held, first, OKM_BYTES) != 0 || cycles > 10000) {
            TB_CHECK_MSG(false, "okm changed before done, or done never came");
            break;
        }
        clock_->tick();
    }
    TB_UNTIL(*clock_, !top->busy, 10000);
    tb::get_bytes(second, top->okm, OKM_BYTES);
    TB_CHECK_BYTES(second, PYV_KDF_PACKET_KEY, 32);

    top->wipe = 1;
    clock_->tick();
    top->wipe = 0;
    tb::get_bytes(held, top->okm, OKM_BYTES);
    TB_CHECK_BYTES(held, zero, OKM_BYTES);

    // A wipe in the middle of a call, with okm holding the output of the call before.
    rtl_hkdf(b, second);
    set_inputs(a, true);
    top->start = 1;
    clock_->tick();
    top->start = 0;
    clock_->ticks(300);
    tb::get_bytes(held, top->okm, OKM_BYTES);
    TB_CHECK_BYTES(held, second, OKM_BYTES);
    top->wipe = 1;
    clock_->tick();
    top->wipe = 0;
    TB_CHECK(top->busy);
    tb::get_bytes(held, top->okm, OKM_BYTES);
    TB_CHECK_BYTES(held, zero, OKM_BYTES);
    TB_UNTIL(*clock_, top->done, 10000);
    tb::get_bytes(held, top->okm, OKM_BYTES);
    TB_CHECK_BYTES(held, PYV_KDF_ROOT, 32);
    clock_->tick();
    check_cleared();
}

// Two calls one after the other, with the start of the second in the cycle after the done of the
// first.  Then a reset in the middle of a call, after which the next call must be right.
static void test_back_to_back_and_reset()
{
    uint8_t got[OKM_BYTES], zero[OKM_BYTES] = {0};
    rtl_hkdf(root_call(PYV_KDF_PSK, PYV_KDF_RUN_ID, PYV_KDF_STATIC_SS), got);
    TB_CHECK_BYTES(got, PYV_KDF_ROOT, 32);
    rtl_hkdf(packet_key_call(PYV_KDF_ROOT, ZERO32), got);   // rtl_hkdf leaves it one cycle after done
    TB_CHECK_BYTES(got, PYV_KDF_K0, 32);

    set_inputs(root_call(PYV_KDF_PSK, PYV_KDF_RUN_ID, PYV_KDF_STATIC_SS), true);
    top->start = 1;
    clock_->tick();
    top->start = 0;
    clock_->ticks(200);
    clock_->reset();
    TB_CHECK(!top->busy);
    tb::get_bytes(got, top->okm, OKM_BYTES);
    TB_CHECK_BYTES(got, zero, OKM_BYTES);   // reset clears okm, which held the last call's output
    check_cleared();
    rtl_hkdf(packet_key_call(PYV_KDF_ROOT, PYV_KDF_S), got);
    TB_CHECK_BYTES(got, PYV_KDF_PACKET_KEY, 32);
}

// Reports the number of cycles of the two derivations that a packet of an unknown run needs.
static void test_cycles()
{
    uint8_t  got[OKM_BYTES];
    uint64_t root = rtl_hkdf(root_call(PYV_KDF_PSK, PYV_KDF_RUN_ID, PYV_KDF_STATIC_SS), got);
    TB_CHECK_BYTES(got, PYV_KDF_ROOT, 32);
    uint64_t packet_key = rtl_hkdf(packet_key_call(PYV_KDF_ROOT, PYV_KDF_S), got);
    TB_CHECK_BYTES(got, PYV_KDF_PACKET_KEY, 32);
    tb::report_cycles("hkdf (root: salt 16, ikm 64, info 16)", root);
    tb::report_cycles("hkdf (packet key: salt 32, ikm 32, info 22)", packet_key);
    tb::report_cycles("the two derivations for a packet of an unknown run", root + packet_key);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Vhkdf_sha256{tb::context.get()};
    clock_ = new tb::Clock<Vhkdf_sha256>(*top);
    idle();
    clock_->reset();
    tb::run("test_rfc5869", test_rfc5869);
    tb::run("test_wycheproof", test_wycheproof);
    tb::run("test_kdf_vectors", test_kdf_vectors);
    tb::run("test_kdf_random_vs_c", test_kdf_random_vs_c);
    tb::run("test_random_vs_c", test_random_vs_c);
    tb::run("test_bytes_past_lengths_ignored", test_bytes_past_lengths_ignored);
    tb::run("test_hold_and_wipe", test_hold_and_wipe);
    tb::run("test_back_to_back_and_reset", test_back_to_back_and_reset);
    tb::run("test_cycles", test_cycles);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
