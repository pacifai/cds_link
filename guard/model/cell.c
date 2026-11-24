/*
 * cell.c -- see cell.h.
 */

#include <string.h>

#include "bytes.h"
#include "cell.h"
#include "kdf.h"

/* The TLP header of every cell: a 3-word memory write of 1024 words to a fixed address (guard_constants.h). */
static const uint8_t CELL_TLP_HEADER[CELL_TLP_HEADER_BYTES] = {
    0x40, 0x00, 0x00, 0x00,                     /* MWr, 3-word header, Length 0 = 1024 words            */
    0x00, 0x00, 0x00, 0xFF,                     /* requester 0, tag 0, every byte enabled               */
    0xCD, 0x51, GUARD_VERSION, 0x00             /* the address: a mark, the version, then the flags << 2 */
};

static const uint8_t HELLO_MAGIC[8] = { 'C', 'D', 'S', 'L', 'v', '1', '0', 0 };

static void write_header(uint8_t out[CELL_TLP_HEADER_BYTES], unsigned flags)
{
    memcpy(out, CELL_TLP_HEADER, CELL_TLP_HEADER_BYTES);
    out[11] = (uint8_t)(flags << 2);
}

bool cell_flags(const uint8_t in[CELL_WIRE_BYTES], unsigned *flags)
{
    if (memcmp(in, CELL_TLP_HEADER, CELL_TLP_HEADER_BYTES - 1) != 0 || (in[11] & 0xE3) != 0) {
        return false;
    }
    *flags = in[11] >> 2;
    return true;
}

/* The format's rules for a cell header: what cell_open accepts and cell_seal's callers must build. */
static bool well_formed(const cell_plain_t *c)
{
    switch (c->type) {
    case CELL_DATA:
        return c->used_words >= 1 && c->used_words <= CELL_BODY_WORDS
            && (c->first_tlp < c->used_words || c->first_tlp == CELL_NO_TLP);
    case CELL_CTRL:
        return c->used_words >= 1 && c->used_words <= CELL_BODY_WORDS && c->first_tlp == CELL_NO_TLP;
    case CELL_FILL:
        return c->used_words == 0 && c->first_tlp == CELL_NO_TLP;
    default:
        return false;
    }
}

#ifdef GUARD_BENCH_NULL_CIPHER
/*
 * Benchmark builds only (tests/bench_guard_logic, `make bench`): the cipher is replaced by a copy and a
 * "tag" made of the salt, the counter and four key bytes, so that the datapath's own logic can be timed
 * without the reference AES, which is hundreds of times slower, drowning it.  A cell still opens only
 * under its key and counter; it is not protected at all.  Neither softguard nor any test is built so.
 */
static void bench_tag(const key_slot_t *slot, const uint8_t nonce[KDF_NONCE_BYTES], uint8_t tag[CELL_TAG_BYTES])
{
    memcpy(tag, nonce, KDF_NONCE_BYTES);
    memcpy(tag + KDF_NONCE_BYTES, slot->key.round_keys, CELL_TAG_BYTES - KDF_NONCE_BYTES);
}

static void aes256gcm_seal_bench(const key_slot_t *slot, const uint8_t nonce[KDF_NONCE_BYTES], const uint8_t *plain,
                                 size_t length, uint8_t *ct, uint8_t tag[CELL_TAG_BYTES])
{
    memmove(ct, plain, length);
    bench_tag(slot, nonce, tag);
}

static bool aes256gcm_open_bench(const key_slot_t *slot, const uint8_t nonce[KDF_NONCE_BYTES], const uint8_t *ct,
                                 size_t length, const uint8_t tag[CELL_TAG_BYTES], uint8_t *plain)
{
    uint8_t want[CELL_TAG_BYTES];
    bench_tag(slot, nonce, want);
    if (memcmp(want, tag, CELL_TAG_BYTES) != 0) {
        return false;
    }
    memmove(plain, ct, length);
    return true;
}
#endif

void cell_seal(const key_slot_t *slot, uint64_t counter, const cell_plain_t *in, uint8_t out[CELL_WIRE_BYTES])
{
    uint8_t nonce[KDF_NONCE_BYTES];
    uint8_t plain[CELL_HEADER_BYTES + CELL_BODY_BYTES];

    write_header(out, slot->flags & (CELL_FLAG_EPOCH | CELL_FLAG_DIRECTION));
    store_u32_be(plain, (uint32_t)in->type << 28 | (uint32_t)in->first_tlp << 18 | (uint32_t)in->used_words << 8
                            | in->credit);
    memcpy(plain + CELL_HEADER_BYTES, in->body, CELL_BODY_BYTES);

    kdf10_nonce(slot->salt, counter, nonce);
#ifdef GUARD_BENCH_NULL_CIPHER
    aes256gcm_seal_bench(slot, nonce, plain, sizeof plain, out + CELL_TLP_HEADER_BYTES, out + CELL_WIRE_BYTES - CELL_TAG_BYTES);
#else
    aes256gcm_seal(&slot->key, nonce, out, CELL_TLP_HEADER_BYTES, plain, sizeof plain,
                   out + CELL_TLP_HEADER_BYTES, out + CELL_WIRE_BYTES - CELL_TAG_BYTES);
#endif
    secure_zero(plain, sizeof plain);
}

cell_status_t cell_open(const key_slot_t *slot, uint64_t counter, const uint8_t in[CELL_WIRE_BYTES], cell_plain_t *out)
{
    uint8_t  nonce[KDF_NONCE_BYTES];
    uint8_t  plain[CELL_HEADER_BYTES + CELL_BODY_BYTES];
    unsigned flags;

    if (!cell_flags(in, &flags) || (flags & CELL_FLAG_HELLO) != 0) {
        return CELL_NOT_A_CELL;
    }
    if (flags != (unsigned)(slot->flags & (CELL_FLAG_EPOCH | CELL_FLAG_DIRECTION))) {
        return CELL_BAD_TAG;                    /* another key's cell: it would fail the tag anyway */
    }
    kdf10_nonce(slot->salt, counter, nonce);
#ifdef GUARD_BENCH_NULL_CIPHER
    if (!aes256gcm_open_bench(slot, nonce, in + CELL_TLP_HEADER_BYTES, sizeof plain, in + CELL_WIRE_BYTES - CELL_TAG_BYTES,
                              plain)) {
#else
    if (!aes256gcm_open(&slot->key, nonce, in, CELL_TLP_HEADER_BYTES, in + CELL_TLP_HEADER_BYTES, sizeof plain,
                        in + CELL_WIRE_BYTES - CELL_TAG_BYTES, plain)) {
#endif
        return CELL_BAD_TAG;
    }
    cell_plain_t c;
    uint32_t     header = load_u32_be(plain);
    c.type       = (uint8_t)(header >> 28);
    c.first_tlp  = (uint16_t)((header >> 18) & 0x3FF);
    c.used_words = (uint16_t)((header >> 8) & 0x3FF);
    c.credit     = (uint8_t)header;
    if (!well_formed(&c)) {
        secure_zero(plain, sizeof plain);
        return CELL_MALFORMED;
    }
    memcpy(c.body, plain + CELL_HEADER_BYTES, CELL_BODY_BYTES);
    *out = c;
    secure_zero(plain, sizeof plain);
    secure_zero(&c, sizeof c);
    return CELL_OK;
}

/* ------------------------------------------------------------------------ */
/* HELLO                                                                    */
/* ------------------------------------------------------------------------ */

/* The direction flag a role sends with: the host guard sends host to accelerator. */
static unsigned role_direction_flag(uint8_t role)
{
    return role == HELLO_ROLE_ACCELERATOR ? CELL_FLAG_DIRECTION : 0;
}

void cell_hello(const hello_t *hello, uint8_t out[CELL_WIRE_BYTES])
{
    memset(out, 0, CELL_WIRE_BYTES);
    write_header(out, CELL_FLAG_HELLO | role_direction_flag(hello->role));
    uint8_t *body = out + CELL_TLP_HEADER_BYTES;
    memcpy(body, HELLO_MAGIC, 8);
    body[8]  = GUARD_VERSION;
    body[9]  = hello->role;
    body[10] = hello->have_peer ? 1 : 0;
    memcpy(body + 12, hello->nonce, HELLO_NONCE_BYTES);
    if (hello->have_peer) {
        memcpy(body + 12 + HELLO_NONCE_BYTES, hello->echo, HELLO_NONCE_BYTES);
    }
}

bool cell_hello_parse(const uint8_t in[CELL_WIRE_BYTES], hello_t *hello)
{
    unsigned       flags;
    const uint8_t *body = in + CELL_TLP_HEADER_BYTES;

    memset(hello, 0, sizeof *hello);
    if (!cell_flags(in, &flags) || (flags & CELL_FLAG_HELLO) == 0 || (flags & CELL_FLAG_EPOCH) != 0) {
        return false;
    }
    if (memcmp(body, HELLO_MAGIC, 8) != 0 || body[8] != GUARD_VERSION || body[10] > 1 || body[11] != 0) {
        return false;
    }
    if (body[9] != HELLO_ROLE_HOST && body[9] != HELLO_ROLE_ACCELERATOR) {
        return false;
    }
    if ((flags & CELL_FLAG_DIRECTION) != role_direction_flag(body[9])) {
        return false;
    }
    for (size_t i = HELLO_BODY_BYTES; i < CELL_SEALED_BYTES; i++) {
        if (body[i] != 0) {
            return false;                                       /* nothing rides along in a HELLO */
        }
    }
    hello->role      = body[9];
    hello->have_peer = body[10] == 1;
    memcpy(hello->nonce, body + 12, HELLO_NONCE_BYTES);
    memcpy(hello->echo, body + 12 + HELLO_NONCE_BYTES, HELLO_NONCE_BYTES);
    return true;
}

/* ------------------------------------------------------------------------ */
/* Control messages                                                         */
/* ------------------------------------------------------------------------ */

void ctrl_to_cell(const ctrl_msg_t *msg, uint8_t credit, cell_plain_t *out)
{
    memset(out, 0, sizeof *out);
    out->type       = CELL_CTRL;
    out->first_tlp  = CELL_NO_TLP;
    out->used_words = (uint16_t)((CTRL_HEADER_BYTES + msg->length + 3) / 4);
    out->credit     = credit;
    out->body[0]    = msg->type;
    store_u16_be(out->body + 2, msg->length);
    memcpy(out->body + CTRL_HEADER_BYTES, msg->payload, msg->length);
}

bool ctrl_from_cell(const cell_plain_t *in, ctrl_msg_t *msg)
{
    unsigned length = load_u16_be(in->body + 2);
    if (in->type != CELL_CTRL || in->body[1] != 0 || length > CTRL_PAYLOAD_MAX
        || in->used_words != (CTRL_HEADER_BYTES + length + 3) / 4) {
        return false;
    }
    memset(msg, 0, sizeof *msg);
    msg->type   = in->body[0];
    msg->length = (uint16_t)length;
    memcpy(msg->payload, in->body + CTRL_HEADER_BYTES, length);
    return true;
}
