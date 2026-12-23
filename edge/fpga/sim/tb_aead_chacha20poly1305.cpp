// tb_aead_chacha20poly1305.cpp -- rtl/prim/aead_chacha20poly1305.sv against chacha20poly1305_seal
// and chacha20poly1305_open in core/primitives/src/chacha20poly1305.c, called in place: the RFC
// 8439 vectors, the Python's packet (aead_vectors.h), random cases, forgeries, garbage past the
// ends, the handshake, the wipes, a reset during a seal and during an open's decryption, and the
// cycle counts, which must depend only on the two lengths and on whether an open is refused.
//
// The two memories are modeled here with the timing of rtl/prim/ram.sv.  After a cycle in which
// rd_en is high, rd_data is the word at that cycle's address, and it keeps that value until the
// next read.  A write replaces the bytes that its strobes select.

#include <cstring>
#include <vector>

#include "Vaead_chacha20poly1305.h"
#include "Vaead_chacha20poly1305___024root.h"
#include "tb_common.h"

extern "C" {
#include "chacha20poly1305.h"
#include "vectors/aead_vectors.h"
}

typedef Vaead_chacha20poly1305 Top;

static Top            *top;
static tb::Clock<Top> *clock_;

static const size_t   MEM_WORDS = 1024;      // each memory: 4096 bytes
static const size_t   MAX_BYTES = 1100;      // the longest message tried
static const uint64_t OP_LIMIT  = 200000;    // cycles allowed for one seal or open

static uint32_t aad_mem[MEM_WORDS], msg_mem[MEM_WORDS];

// The lengths of the operation in progress, to check the addresses the module uses.
static size_t cur_aad_len, cur_length;

static void idle()
{
    top->start       = 0;
    top->open        = 0;
    top->aad_rd_data = 0;
    top->msg_rd_data = 0;
}

// One cycle of the module and the two memories.
static void step()
{
    bool     aad_rd   = top->aad_rd_en;
    uint32_t aad_addr = top->aad_rd_word;
    bool     msg_rd = top->msg_rd_en, msg_wr = top->msg_wr_en;
    uint32_t msg_addr = top->msg_word, strb = top->msg_wr_strb, data = top->msg_wr_data;

    TB_CHECK(!(msg_rd && msg_wr));
    if (aad_rd) {
        TB_CHECK_MSG(aad_addr < (cur_aad_len + 3) / 4, "read of associated-data word %u, past %zu bytes", aad_addr,
                     cur_aad_len);
    }
    if (msg_rd || msg_wr) {
        TB_CHECK_MSG(msg_addr < (cur_length + 3) / 4, "access to message word %u, past %zu bytes", msg_addr, cur_length);
    }
    uint32_t aad_next = aad_rd ? aad_mem[aad_addr % MEM_WORDS] : top->aad_rd_data;
    uint32_t msg_next = msg_rd ? msg_mem[msg_addr % MEM_WORDS] : top->msg_rd_data;
    if (msg_wr) {
        uint32_t &word = msg_mem[msg_addr % MEM_WORDS];
        for (int n = 0; n < 4; n++) {
            if (strb >> n & 1) {
                word = (word & ~(0xFFu << 8 * n)) | (data & 0xFFu << 8 * n);
            }
        }
    }
    clock_->tick();
    top->aad_rd_data = aad_next;
    top->msg_rd_data = msg_next;
    top->eval();
}

// The bytes of a memory: byte n of a buffer is byte n % 4 of memory word n / 4.
static void mem_store(uint32_t *mem, const uint8_t *bytes, size_t length)
{
    for (size_t n = 0; n < length; n++) {
        uint32_t &word = mem[n / 4];
        word = (word & ~(0xFFu << 8 * (n % 4))) | (uint32_t)bytes[n] << 8 * (n % 4);
    }
}

static void mem_load(uint8_t *bytes, const uint32_t *mem, size_t length)
{
    for (size_t n = 0; n < length; n++) {
        bytes[n] = (uint8_t)(mem[n / 4] >> 8 * (n % 4));
    }
}

enum Garbage { GARBAGE_RANDOM, GARBAGE_ZEROS, GARBAGE_ONES };

static void mem_fill(uint32_t *mem, Garbage garbage, tb::Rng &rng)
{
    for (size_t w = 0; w < MEM_WORDS; w++) {
        mem[w] = garbage == GARBAGE_ZEROS ? 0 : garbage == GARBAGE_ONES ? 0xFFFFFFFFu : rng.u32();
    }
}

struct Result {
    bool     ok;
    uint8_t  tag[16];
    uint64_t cycles;   // from the edge that takes start to the edge after which done is high
};

// Runs one seal or open with the RTL.  The message is taken from `msg` and the result is written
// back to `msg`, because the C works in place.  Everywhere else the memories hold `garbage`.  While
// the module is busy, the inputs are changed and start is pulsed; the module must ignore both.  The
// function also checks that nothing outside the message changes.
static Result rtl_aead(bool open, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                       uint8_t *msg, size_t length, const uint8_t tag_in[16], Garbage garbage, tb::Rng &rng)
{
    Result result = {};
    mem_fill(aad_mem, garbage, rng);
    mem_fill(msg_mem, garbage, rng);
    mem_store(aad_mem, aad, aad_len);
    mem_store(msg_mem, msg, length);
    static uint32_t aad_before[MEM_WORDS], msg_before[MEM_WORDS];
    std::memcpy(aad_before, aad_mem, sizeof aad_mem);
    std::memcpy(msg_before, msg_mem, sizeof msg_mem);
    cur_aad_len = aad_len;
    cur_length  = length;

    TB_CHECK(!top->busy);
    top->open = open;
    tb::set_bytes(top->key, key, 32);
    tb::set_bytes(top->nonce, nonce, 12);
    top->aad_len = (uint16_t)aad_len;
    top->length  = (uint16_t)length;
    uint8_t zeros[16] = {0};
    tb::set_bytes(top->tag_in, tag_in != nullptr ? tag_in : zeros, 16);
    top->start = 1;
    step();
    TB_CHECK(top->busy);

    uint64_t cycles = 1;
    while (!top->done && cycles < OP_LIMIT) {
        // Inputs that change while busy, and starts that must be ignored.
        uint8_t noise[32];
        rng.fill(noise, sizeof noise);
        top->start = rng.below(4) == 0;
        top->open  = rng.below(2);
        tb::set_bytes(top->key, noise, 32);
        tb::set_bytes(top->nonce, noise, 12);
        tb::set_bytes(top->tag_in, noise + 16, 16);
        top->aad_len = (uint16_t)rng.u32();
        top->length  = (uint16_t)rng.u32();
        TB_CHECK(top->busy);
        step();
        cycles++;
    }
    TB_CHECK_MSG(top->done, "no done after %llu cycles", (unsigned long long)cycles);
    TB_CHECK(top->busy);
    result.ok     = top->ok;
    result.cycles = cycles;
    tb::get_bytes(result.tag, top->tag, 16);

    // done is high for one cycle; ok and tag are held while the module is idle.  The cycle of done is
    // the last busy cycle, so a start in it (given here half the time, with the changed inputs) is
    // ignored like any other start while busy.
    top->start = rng.below(2);
    step();
    top->start = 0;
    TB_CHECK(!top->done);
    TB_CHECK(!top->busy);
    step();
    step();
    TB_CHECK_EQ(top->ok, result.ok);
    uint8_t held[16];
    tb::get_bytes(held, top->tag, 16);
    TB_CHECK_BYTES(held, result.tag, 16);

    // Nothing outside the message changed; the associated data is never written.
    for (size_t n = length; n < 4 * MEM_WORDS; n++) {
        uint8_t got = (uint8_t)(msg_mem[n / 4] >> 8 * (n % 4)), was = (uint8_t)(msg_before[n / 4] >> 8 * (n % 4));
        if (got != was) {
            TB_CHECK_MSG(false, "message memory byte %zu (past %zu) changed", n, length);
            break;
        }
    }
    TB_CHECK(std::memcmp(aad_mem, aad_before, sizeof aad_mem) == 0);
    mem_load(msg, msg_mem, length);
    return result;
}

// Everything that the C wipes is zero at the end: the ChaCha20 block (block0 and the keystream) and
// the cipher's working state, Poly1305's context (r and s, the one-time key, and h) and its tag (the
// C's `expected`, and the module's copy of the seal tag), and the module's copies of the key and the
// received tag.  These are Verilator's internal names (cipher.block, mac.tag).
static void check_wiped()
{
    const auto *root = top->rootp;
    for (int w = 0; w < 16; w++) {
        TB_CHECK_EQ(root->aead_chacha20poly1305__DOT__cipher__DOT__block[w], 0);
        TB_CHECK_EQ(root->aead_chacha20poly1305__DOT__cipher__DOT__x[w], 0);
    }
    for (int n = 0; n < 5; n++) {
        TB_CHECK_EQ(root->aead_chacha20poly1305__DOT__mac__DOT__r[n], 0);
        TB_CHECK_EQ(root->aead_chacha20poly1305__DOT__mac__DOT__h[n], 0);
    }
    for (int w = 0; w < 4; w++) {
        TB_CHECK_EQ(root->aead_chacha20poly1305__DOT__mac__DOT__s[w], 0);
        TB_CHECK_EQ(root->aead_chacha20poly1305__DOT__mac__DOT__tag[w], 0);
        TB_CHECK_EQ(root->aead_chacha20poly1305__DOT__tag_in_q[w], 0);
    }
    for (int w = 0; w < 8; w++) {
        TB_CHECK_EQ(root->aead_chacha20poly1305__DOT__key_q[w], 0);
    }
}

// Holds rst high for two cycles.  The memories go on acting on the module's outputs meanwhile, as
// ram.sv does: its words are not reset.
static void reset_module()
{
    top->rst = 1;
    step();
    step();
    top->rst = 0;
    top->eval();
}

// Seals in place with the C.
static void c_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len, uint8_t *msg,
                   size_t length, uint8_t tag[16])
{
    chacha20poly1305_seal(key, nonce, aad, aad_len, msg, length, msg, tag);
}

// Hex to bytes, ignoring anything that is not a hex digit; returns the number of bytes.
static size_t hex(const char *text, uint8_t *out)
{
    size_t n = 0;
    int    high = -1;
    for (; *text != '\0'; text++) {
        int v;
        if (*text >= '0' && *text <= '9') {
            v = *text - '0';
        } else if (*text >= 'a' && *text <= 'f') {
            v = *text - 'a' + 10;
        } else {
            continue;
        }
        if (high < 0) {
            high = v;
        } else {
            out[n++] = (uint8_t)(high << 4 | v);
            high     = -1;
        }
    }
    return n;
}

// Seals a message with the RTL and checks it against `want_ct` and `want_tag`; then opens it
// again with the RTL and checks that the plaintext comes back and the tag output is zero.
static void seal_and_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                          const uint8_t *pt, size_t length, const uint8_t *want_ct, const uint8_t want_tag[16],
                          Garbage garbage, tb::Rng &rng)
{
    static uint8_t buf[MAX_BYTES];
    uint8_t        zeros[16] = {0};
    std::memcpy(buf, pt, length);
    Result seal = rtl_aead(false, key, nonce, aad, aad_len, buf, length, nullptr, garbage, rng);
    TB_CHECK(seal.ok);
    TB_CHECK_BYTES(buf, want_ct, length);
    TB_CHECK_BYTES(seal.tag, want_tag, 16);
    check_wiped();

    Result open = rtl_aead(true, key, nonce, aad, aad_len, buf, length, want_tag, garbage, rng);
    TB_CHECK(open.ok);
    TB_CHECK_BYTES(buf, pt, length);
    TB_CHECK_BYTES(open.tag, zeros, 16);
    check_wiped();
}

// RFC 8439 section 2.8.2: the sunscreen message, sealed, then opened.
static void test_rfc8439_2_8_2()
{
    tb::Rng     rng(31);
    const char *sunscreen = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
                            "for the future, sunscreen would be it.";
    uint8_t key[32], nonce[12], aad[12], ct[114], tag[16];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)(0x80 + i);
    }
    hex("070000004041424344454647", nonce);
    hex("50515253c0c1c2c3c4c5c6c7", aad);
    TB_CHECK_EQ(hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                    "3ff4def08e4b7a9de576d26586cec64b6116",
                    ct),
                114);
    hex("1ae10b594f09e26a7e902ecbd0600691", tag);
    seal_and_open(key, nonce, aad, sizeof aad, (const uint8_t *)sunscreen, 114, ct, tag, GARBAGE_RANDOM, rng);
}

// RFC 8439 Appendix A.5: opening a 265-byte message, and sealing it again.
static void test_rfc8439_a5()
{
    tb::Rng rng(32);
    uint8_t key[32], nonce[12], aad[12], ct[265], tag[16], pt[265];
    hex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", key);
    hex("000000000102030405060708", nonce);
    hex("f33388860000000000004e91", aad);
    hex("eead9d67890cbb22392336fea1851f38", tag);
    TB_CHECK_EQ(hex("64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2"
                    "4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf"
                    "332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
                    "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4"
                    "b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e"
                    "af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
                    "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10"
                    "49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29"
                    "a6ad5cb4022b02709b",
                    ct),
                265);
    TB_CHECK_EQ(hex("496e7465726e65742d4472616674732061726520647261667420646f63756d65"
                    "6e74732076616c696420666f722061206d6178696d756d206f6620736978206d"
                    "6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
                    "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65"
                    "6e747320617420616e792074696d652e20497420697320696e617070726f7072"
                    "6961746520746f2075736520496e7465726e65742d4472616674732061732072"
                    "65666572656e6365206d6174657269616c206f7220746f206369746520746865"
                    "6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67"
                    "726573732e2fe2809d",
                    pt),
                265);
    seal_and_open(key, nonce, aad, sizeof aad, pt, 265, ct, tag, GARBAGE_RANDOM, rng);
}

// aead_vectors.h: the packet the Python sealed.
static void test_python_packet()
{
    tb::Rng rng(33);
    seal_and_open(PYV_AEAD_KEY, PYV_AEAD_NONCE, PYV_AEAD_HEADER, sizeof PYV_AEAD_HEADER, PYV_AEAD_PLAINTEXT,
                  sizeof PYV_AEAD_PLAINTEXT, PYV_AEAD_CIPHERTEXT, PYV_AEAD_TAG, GARBAGE_RANDOM, rng);
}

// Opens a forgery with the RTL and with the C, in place: both must refuse it and leave the message
// unchanged.
static void check_forgery(const char *what, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                          size_t aad_len, const uint8_t *ct, size_t length, const uint8_t tag[16], tb::Rng &rng)
{
    static uint8_t buf[MAX_BYTES], c_buf[MAX_BYTES];
    uint8_t        zeros[16] = {0};
    std::memcpy(buf, ct, length);
    std::memcpy(c_buf, ct, length);
    Result r = rtl_aead(true, key, nonce, aad, aad_len, buf, length, tag, GARBAGE_RANDOM, rng);
    bool   c_ok = chacha20poly1305_open(key, nonce, aad, aad_len, c_buf, length, tag, c_buf);
    TB_CHECK_MSG(!r.ok, "%s: opened (aad %zu, length %zu)", what, aad_len, length);
    TB_CHECK(!c_ok);
    TB_CHECK_BYTES(buf, ct, length);
    TB_CHECK_BYTES(c_buf, ct, length);
    TB_CHECK_BYTES(r.tag, zeros, 16);
    check_wiped();
}

// One random case: the seal is compared with the C's, the result is opened, and three forgeries
// are tried.
static void random_case(size_t aad_len, size_t length, tb::Rng &rng)
{
    uint8_t        key[32], nonce[12], aad[64], c_tag[16];
    static uint8_t pt[MAX_BYTES], c_ct[MAX_BYTES];
    rng.fill(key, sizeof key);
    rng.fill(nonce, sizeof nonce);
    rng.fill(aad, aad_len);
    rng.fill(pt, length);
    std::memcpy(c_ct, pt, length);
    c_seal(key, nonce, aad, aad_len, c_ct, length, c_tag);
    seal_and_open(key, nonce, aad, aad_len, pt, length, c_ct, c_tag, GARBAGE_RANDOM, rng);

    // The C must open its own seal (in place).  This checks the C that the RTL is compared with.
    static uint8_t c_buf[MAX_BYTES];
    std::memcpy(c_buf, c_ct, length);
    TB_CHECK(chacha20poly1305_open(key, nonce, aad, aad_len, c_buf, length, c_tag, c_buf));

    uint8_t bad_tag[16];
    std::memcpy(bad_tag, c_tag, 16);
    bad_tag[rng.below(16)] ^= (uint8_t)(1u << rng.below(8));
    check_forgery("wrong tag", key, nonce, aad, aad_len, c_ct, length, bad_tag, rng);
    if (length > 0) {
        size_t n = rng.below((uint32_t)length);
        uint8_t bit = (uint8_t)(1u << rng.below(8));
        c_ct[n] ^= bit;
        check_forgery("flipped ciphertext bit", key, nonce, aad, aad_len, c_ct, length, c_tag, rng);
        c_ct[n] ^= bit;
    }
    if (aad_len > 0) {
        size_t n = rng.below((uint32_t)aad_len);
        uint8_t bit = (uint8_t)(1u << rng.below(8));
        aad[n] ^= bit;
        check_forgery("flipped associated-data bit", key, nonce, aad, aad_len, c_ct, length, c_tag, rng);
        aad[n] ^= bit;
    }
}

// The lengths at the edges of words, Poly1305 blocks and ChaCha20 blocks, then 300 random cases.
static void test_random_vs_c()
{
    tb::Rng      rng(34);
    const size_t aad_lens[] = {0, 1, 3, 4, 5, 15, 16, 17, 32, 64};
    const size_t lengths[]  = {0, 1, 2, 3, 4, 5, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1100};
    for (size_t aad_len : aad_lens) {
        for (size_t length : lengths) {
            random_case(aad_len, length, rng);
            if (tb::checks_failed > 10) {
                return;
            }
        }
    }
    for (int n = 0; n < 300; n++) {
        random_case(rng.below(65), rng.below(MAX_BYTES + 1), rng);
        if (tb::checks_failed > 10) {
            return;
        }
    }
}

// The bytes that lie past the end of the associated data and of the message, in their last words,
// must not matter.
static void test_garbage_past_the_ends()
{
    tb::Rng rng(35);
    for (int n = 0; n < 20; n++) {
        size_t  aad_len = 1 + rng.below(64), length = 1 + rng.below(200);
        uint8_t key[32], nonce[12], aad[64], c_tag[16];
        uint8_t pt[200], c_ct[200];
        rng.fill(key, sizeof key);
        rng.fill(nonce, sizeof nonce);
        rng.fill(aad, aad_len);
        rng.fill(pt, length);
        std::memcpy(c_ct, pt, length);
        c_seal(key, nonce, aad, aad_len, c_ct, length, c_tag);
        for (Garbage garbage : {GARBAGE_ZEROS, GARBAGE_ONES, GARBAGE_RANDOM}) {
            seal_and_open(key, nonce, aad, aad_len, pt, length, c_ct, c_tag, garbage, rng);
        }
    }
}

// The handshake: busy is high from the cycle after start; a start while busy is ignored (rtl_aead
// gives such pulses, in the cycle of done too); done is high for one cycle; ok and tag are held
// until the next start; the tag is zero after an open; and what reset clears.
static void test_handshake()
{
    tb::Rng rng(36);
    uint8_t key[32], nonce[12], aad[20], pt[100], buf[100], tag[16], zeros[16] = {0};
    rng.fill(key, sizeof key);
    rng.fill(nonce, sizeof nonce);
    rng.fill(aad, sizeof aad);
    rng.fill(pt, sizeof pt);

    clock_->ticks(3);
    TB_CHECK(!top->busy);
    TB_CHECK(!top->done);

    std::memcpy(buf, pt, sizeof pt);
    Result seal = rtl_aead(false, key, nonce, aad, sizeof aad, buf, sizeof buf, nullptr, GARBAGE_RANDOM, rng);
    std::memcpy(tag, seal.tag, 16);

    // ok and tag are held through idle cycles while the inputs change.
    top->open = 1;
    tb::set_bytes(top->tag_in, zeros, 16);
    for (int n = 0; n < 20; n++) {
        step();
    }
    uint8_t held[16];
    tb::get_bytes(held, top->tag, 16);
    TB_CHECK_BYTES(held, tag, 16);
    TB_CHECK(top->ok);

    // An open clears the tag output at its start and leaves it zero; ok is cleared at the start.
    Result open = rtl_aead(true, key, nonce, aad, sizeof aad, buf, sizeof buf, tag, GARBAGE_RANDOM, rng);
    TB_CHECK(open.ok);
    TB_CHECK_BYTES(open.tag, zeros, 16);
    TB_CHECK_BYTES(buf, pt, sizeof pt);

    // A refused open after a good one: ok goes to 0.
    tag[0] ^= 1;
    Result refused = rtl_aead(true, key, nonce, aad, sizeof aad, buf, sizeof buf, tag, GARBAGE_RANDOM, rng);
    TB_CHECK(!refused.ok);

    // A reset in the middle of a seal returns the module to idle and clears ok and tag.
    rtl_aead(false, key, nonce, aad, sizeof aad, buf, sizeof buf, nullptr, GARBAGE_RANDOM, rng);
    top->open = 0;
    tb::set_bytes(top->key, key, 32);
    tb::set_bytes(top->nonce, nonce, 12);
    top->aad_len = sizeof aad;
    top->length  = sizeof buf;
    top->start   = 1;
    step();
    top->start = 0;
    for (int n = 0; n < 300; n++) {
        step();
    }
    TB_CHECK(top->busy);
    reset_module();
    TB_CHECK(!top->busy);
    TB_CHECK(!top->ok);
    tb::get_bytes(held, top->tag, 16);
    TB_CHECK_BYTES(held, zeros, 16);
    check_wiped();

    // The operations after the reset are right.
    random_case(sizeof aad, sizeof pt, rng);
}

// A reset while an open is decrypting, which is after the tag was found right.  The module returns
// to idle with ok low and everything wiped, and the operations that follow are right.  (The message
// memory, which is the caller's, is then part plaintext and part ciphertext.)
static void test_reset_during_decrypt()
{
    tb::Rng        rng(38);
    uint8_t        key[32], nonce[12], aad[32], tag[16], held[16], zeros[16] = {0};
    static uint8_t ct[300];
    rng.fill(key, sizeof key);
    rng.fill(nonce, sizeof nonce);
    rng.fill(aad, sizeof aad);
    rng.fill(ct, sizeof ct);
    c_seal(key, nonce, aad, sizeof aad, ct, sizeof ct, tag);

    mem_fill(aad_mem, GARBAGE_RANDOM, rng);
    mem_fill(msg_mem, GARBAGE_RANDOM, rng);
    mem_store(aad_mem, aad, sizeof aad);
    mem_store(msg_mem, ct, sizeof ct);
    cur_aad_len = sizeof aad;
    cur_length  = sizeof ct;
    top->open   = 1;
    tb::set_bytes(top->key, key, 32);
    tb::set_bytes(top->nonce, nonce, 12);
    tb::set_bytes(top->tag_in, tag, 16);
    top->aad_len = sizeof aad;
    top->length  = sizeof ct;
    top->start   = 1;
    step();
    top->start = 0;

    // An open writes the message only while it decrypts: wait for its third write.
    int      writes = 0;
    uint64_t cycles = 0;
    while (writes < 3 && cycles++ < OP_LIMIT) {
        writes += top->msg_wr_en;
        step();
    }
    TB_CHECK_EQ(writes, 3);
    TB_CHECK(top->busy);
    reset_module();
    TB_CHECK(!top->busy);
    TB_CHECK(!top->done);
    TB_CHECK(!top->ok);
    tb::get_bytes(held, top->tag, 16);
    TB_CHECK_BYTES(held, zeros, 16);
    check_wiped();

    random_case(sizeof aad, sizeof ct, rng);
}

// Constant time: the cycles of an operation depend on the two lengths and on whether an open
// succeeds, and on nothing else: not on the key, the nonce, the associated data or the message, and
// for a refused open not on where the packet differs from a genuine one.
static void test_constant_time()
{
    tb::Rng        rng(39);
    const size_t   aad_len = 32, length = 208;
    uint64_t       seal_cycles = 0, open_cycles = 0, refuse_cycles = 0;
    static uint8_t pt[MAX_BYTES], ct[MAX_BYTES], buf[MAX_BYTES];
    for (int n = 0; n < 12; n++) {
        uint8_t key[32], nonce[12], aad[32], tag[16];
        if (n < 2) {   // all zeros, then all ones
            std::memset(key, n == 0 ? 0x00 : 0xff, sizeof key);
            std::memset(nonce, n == 0 ? 0x00 : 0xff, sizeof nonce);
            std::memset(aad, n == 0 ? 0x00 : 0xff, sizeof aad);
            std::memset(pt, n == 0 ? 0x00 : 0xff, length);
        } else {
            rng.fill(key, sizeof key);
            rng.fill(nonce, sizeof nonce);
            rng.fill(aad, sizeof aad);
            rng.fill(pt, length);
        }
        std::memcpy(ct, pt, length);
        Result seal = rtl_aead(false, key, nonce, aad, aad_len, ct, length, nullptr, GARBAGE_RANDOM, rng);
        std::memcpy(tag, seal.tag, 16);
        std::memcpy(buf, ct, length);
        Result open = rtl_aead(true, key, nonce, aad, aad_len, buf, length, tag, GARBAGE_RANDOM, rng);
        TB_CHECK(open.ok);
        TB_CHECK_BYTES(buf, pt, length);
        if (n == 0) {
            seal_cycles = seal.cycles;
            open_cycles = open.cycles;
        }
        TB_CHECK_EQ(seal.cycles, seal_cycles);
        TB_CHECK_EQ(open.cycles, open_cycles);

        // Forgeries: the tag wrong in its first byte, in its last byte and in every byte; the
        // ciphertext wrong in its first and in its last byte; the associated data wrong.
        for (int forgery = 0; forgery < 6; forgery++) {
            uint8_t bad_tag[16], bad_aad[32];
            std::memcpy(bad_tag, tag, 16);
            std::memcpy(bad_aad, aad, sizeof aad);
            std::memcpy(buf, ct, length);
            switch (forgery) {
                case 0: bad_tag[0] ^= 0x01; break;
                case 1: bad_tag[15] ^= 0x80; break;
                case 2:
                    for (int i = 0; i < 16; i++) {
                        bad_tag[i] = (uint8_t)~bad_tag[i];
                    }
                    break;
                case 3: buf[0] ^= 0x01; break;
                case 4: buf[length - 1] ^= 0x80; break;
                default: bad_aad[rng.below(sizeof bad_aad)] ^= 0x10; break;
            }
            Result refused = rtl_aead(true, key, nonce, bad_aad, aad_len, buf, length, bad_tag, GARBAGE_RANDOM, rng);
            TB_CHECK_MSG(!refused.ok, "forgery %d opened", forgery);
            if (n == 0 && forgery == 0) {
                refuse_cycles = refused.cycles;
            }
            TB_CHECK_EQ(refused.cycles, refuse_cycles);
        }
        if (tb::checks_failed > 10) {
            return;
        }
    }
    TB_CHECK(refuse_cycles < open_cycles);   // a refused open stops before the decryption
}

// Reports the cycle counts for one packet: to seal it, to open it, and to refuse a forgery of it.
static void measure_packet(size_t aad_len, size_t length)
{
    tb::Rng        rng(37);
    uint8_t        key[32], nonce[12], aad[64], tag[16];
    static uint8_t buf[MAX_BYTES];
    rng.fill(key, sizeof key);
    rng.fill(nonce, sizeof nonce);
    rng.fill(aad, aad_len);
    rng.fill(buf, length);
    Result seal = rtl_aead(false, key, nonce, aad, aad_len, buf, length, nullptr, GARBAGE_RANDOM, rng);
    std::memcpy(tag, seal.tag, 16);
    Result open = rtl_aead(true, key, nonce, aad, aad_len, buf, length, tag, GARBAGE_RANDOM, rng);
    TB_CHECK(open.ok);
    tag[5] ^= 0x20;
    Result forged = rtl_aead(true, key, nonce, aad, aad_len, buf, length, tag, GARBAGE_RANDOM, rng);
    TB_CHECK(!forged.ok);

    // The packet is the associated data (its header), the message and the tag.
    size_t packet = aad_len + length + AEAD_TAG_BYTES;
    char   what[100];
    std::snprintf(what, sizeof what, "seal %zu-byte packet (%zu + %zu bytes)", packet, aad_len, length);
    tb::report_cycles(what, seal.cycles);
    std::snprintf(what, sizeof what, "open %zu-byte packet (%zu + %zu bytes)", packet, aad_len, length);
    tb::report_cycles(what, open.cycles);
    std::snprintf(what, sizeof what, "refuse forged %zu-byte packet", packet);
    tb::report_cycles(what, forged.cycles);
}

static void test_cycles()
{
    measure_packet(32, 976);
    measure_packet(32, 208);
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top    = new Top{tb::context.get()};
    clock_ = new tb::Clock<Top>(*top);
    idle();
    clock_->reset();
    tb::run("test_rfc8439_2_8_2", test_rfc8439_2_8_2);
    tb::run("test_rfc8439_a5", test_rfc8439_a5);
    tb::run("test_python_packet", test_python_packet);
    tb::run("test_random_vs_c", test_random_vs_c);
    tb::run("test_garbage_past_the_ends", test_garbage_past_the_ends);
    tb::run("test_handshake", test_handshake);
    tb::run("test_reset_during_decrypt", test_reset_during_decrypt);
    tb::run("test_constant_time", test_constant_time);
    tb::run("test_cycles", test_cycles);
    top->final();
    delete clock_;
    delete top;
    return tb::finish();
}
