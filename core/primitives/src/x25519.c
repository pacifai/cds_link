/*
 * x25519.c -- X25519 (Curve25519) Diffie-Hellman key agreement.
 *
 * See x25519.h.  RFC 7748 §5 (the ladder, the clamp, the field), in the
 * TweetNaCl representation.
 *
 * How it works.  Two sides agree on a shared secret over a public channel.
 * Points on the elliptic curve Curve25519 can be added to each other, and
 * "k * P" means point P added to itself k times.  A point is sent as its
 * 32-byte u-coordinate, which is all the computation needs.
 *
 *   - Secret key: 32 random bytes, read as a little-endian number k and
 *     "clamped": bits 0-2 cleared, so k is a multiple of 8, which cancels
 *     out any part of the other side's point that repeats after at most 8
 *     additions (a malicious key cannot leak bits of k that way); bit 255
 *     cleared and bit 254 set, so every key has the same length.
 *   - Public key: k * B, where B is the fixed base point with u = 9.
 *   - Shared secret: own k times the other side's public key.  Both sides
 *     get the same point, k_A * (k_B * B) = k_B * (k_A * B), while an
 *     eavesdropper who sees only the public keys cannot compute it.
 *   - If the other side's public key is a "low-order" point (one that
 *     returns to the identity after at most 8 additions), the shared
 *     secret is all zeros whatever k is; the caller must reject that.
 *
 * k * P is computed by a Montgomery ladder: two running points, k_t * P and
 * (k_t + 1) * P, where k_t is the top t bits of k.  For each bit of k, from
 * bit 254 down to 0, one point is doubled and the two are added, which
 * extends k_t by that bit.  Which point is doubled depends on the bit; it is
 * chosen by a masked swap (cswap) rather than a branch, so the timing does
 * not reveal k.
 *
 * Field: integers modulo p = 2^255 - 19.  An element is fe[16], limb i
 * holding bits 16i ... 16i+15; between operations limbs may hold more than
 * 16 bits (they are int64_t), and carry() brings them back.  Because
 * 2^256 = 38 (mod p), a value that overflows limb 15 is folded back into
 * limb 0 times 38, and in multiplication the products that land at limb
 * 16 + i are folded into limb i times 38.
 */

#include <string.h>

#include "x25519.h"
#include "bytes.h"

typedef int64_t fe[16];

/* ------------------------------------------------------------------------ */
/* Field arithmetic                                                         */
/* ------------------------------------------------------------------------ */

/* (486662 - 2) / 4 = 121665, the curve constant used in the ladder's doubling step. */
static const fe A24 = { 0xDB41, 1 };   /* 121665 = 0x1DB41 */

/**
 * Propagates carries so that every limb is back in 0 ... 2^16 - 1; the carry
 * out of limb 15 re-enters limb 0 times 38.  Each limb gets 2^16 added before
 * its shift, taken back as the 1 subtracted from its carry (TweetNaCl's form).
 * Limbs can be negative, so this relies on >> being an arithmetic shift, as
 * every compiler in use makes it (TweetNaCl relies on the same), and scales
 * the carry by multiplying, since shifting a negative value left is undefined.
 *
 * @param o  the element, normalized in place
 */
static void carry(fe o)
{
    for (int i = 0; i < 16; i++) {
        o[i] += (int64_t)1 << 16;
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);   /* next limb, or limb 0 times 38 */
        o[i] -= c * 65536;                                             /* c * 2^16 */
    }
}

/**
 * Swaps p and q if `b` is 1, leaves them if 0, in constant time: the mask
 * is all ones or all zeros, and the same XORs run either way.
 *
 * @param p  an element
 * @param q  an element
 * @param b  0 or 1
 */
static void cswap(fe p, fe q, int64_t b)
{
    int64_t mask = ~(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

/**
 * Serializes an element as 32 little-endian bytes, fully reduced modulo p.
 * The reduction subtracts p and keeps the result if it did not go negative,
 * twice, selecting by mask.
 *
 * @param out  receives 32 bytes
 * @param n    the element
 */
static void pack(uint8_t out[X25519_BYTES], const fe n)
{
    fe t, m;
    memcpy(t, n, sizeof t);
    carry(t);
    carry(t);
    carry(t);
    for (int pass = 0; pass < 2; pass++) {
        /* m = t - p, with borrows: p = 2^255 - 19 is 0xffed, then 0xffff x 14, then 0x7fff. */
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int64_t borrowed = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        cswap(t, m, 1 - borrowed);   /* take m (= t - p) if there was no borrow, i.e. t >= p */
    }
    for (int i = 0; i < 16; i++) {
        out[2 * i]     = (uint8_t)(t[i] & 0xff);
        out[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
    secure_zero(t, sizeof t);   /* the limbs of what was packed: a shared secret, for one */
    secure_zero(m, sizeof m);
}

/**
 * Reads 32 little-endian bytes as an element, ignoring the top bit as the
 * RFC requires (§5: "the most significant bit MUST be masked").
 *
 * @param o   receives the element
 * @param in  32 bytes
 */
static void unpack(fe o, const uint8_t in[X25519_BYTES])
{
    for (int i = 0; i < 16; i++) {
        o[i] = in[2 * i] + ((int64_t)in[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

/* o = a + b */
static void add(fe o, const fe a, const fe b)
{
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] + b[i];
    }
}

/* o = a - b */
static void sub(fe o, const fe a, const fe b)
{
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] - b[i];
    }
}

/**
 * o = a * b.  Schoolbook product into 31 limbs, the top 15 folded down by
 * 38, then two carries.
 */
static void mul(fe o, const fe a, const fe b)
{
    int64_t t[31] = {0};
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) {
        t[i] += 38 * t[i + 16];
    }
    memcpy(o, t, 16 * sizeof t[0]);
    carry(o);
    carry(o);
    secure_zero(t, sizeof t);   /* products of secret limbs */
}

/* o = a^2 */
static void sqr(fe o, const fe a)
{
    mul(o, a, a);
}

/**
 * o = 1 / i, as i^(p - 2) by Fermat: 254 squarings, multiplying by i at
 * every bit of p - 2 that is set (all but bits 2 and 4).  The loop index is
 * public, so the branch on it leaks nothing.
 */
static void invert(fe o, const fe i)
{
    fe c;
    memcpy(c, i, sizeof c);
    for (int a = 253; a >= 0; a--) {
        sqr(c, c);
        if (a != 2 && a != 4) {
            mul(c, c, i);
        }
    }
    memcpy(o, c, sizeof c);
    secure_zero(c, sizeof c);
}

/* ------------------------------------------------------------------------ */
/* Scalar multiplication, RFC 7748 §5                                       */
/* ------------------------------------------------------------------------ */

void x25519(uint8_t out[X25519_BYTES], const uint8_t scalar[X25519_BYTES], const uint8_t point[X25519_BYTES])
{
    /* Clamp (§5): clear the low 3 bits, clear the top bit, set bit 254. */
    uint8_t k[X25519_BYTES];
    memcpy(k, scalar, sizeof k);
    k[0]  &= 248;
    k[31] &= 127;
    k[31] |= 64;

    fe x;                       /* the input u-coordinate                        */
    fe a, b, c, d, e, f;        /* ladder registers: (a, c) = k_t * P, (b, d) = (k_t + 1) * P, in projective (X : Z) */
    unpack(x, point);
    memcpy(b, x, sizeof b);
    memset(a, 0, sizeof a);
    memset(c, 0, sizeof c);
    memset(d, 0, sizeof d);
    a[0] = 1;
    d[0] = 1;

    /*
     * Montgomery ladder, bit 254 down to 0: one differential addition and
     * one doubling per bit, with the two points swapped into place by mask
     * before and after, so the same instructions run whatever the bit.
     */
    for (int i = 254; i >= 0; i--) {
        int64_t bit = (k[i >> 3] >> (i & 7)) & 1;
        cswap(a, b, bit);
        cswap(c, d, bit);
        add(e, a, c);           /* e = A = X2 + Z2            */
        sub(a, a, c);           /* a = B = X2 - Z2            */
        add(c, b, d);           /* c = C = X3 + Z3            */
        sub(b, b, d);           /* b = D = X3 - Z3            */
        sqr(d, e);              /* d = AA = A^2               */
        sqr(f, a);              /* f = BB = B^2               */
        mul(a, c, a);           /* a = CB = C * B             */
        mul(c, b, e);           /* c = DA = D * A             */
        add(e, a, c);           /* e = DA + CB                */
        sub(a, a, c);           /* a = CB - DA                */
        sqr(b, a);              /* b = (CB - DA)^2            */
        sub(c, d, f);           /* c = E = AA - BB            */
        mul(a, c, A24);         /* a = a24 * E                */
        add(a, a, d);           /* a = AA + a24 * E           */
        mul(c, c, a);           /* c = Z2 = E * (AA + a24 E)  */
        mul(a, d, f);           /* a = X2 = AA * BB           */
        mul(d, b, x);           /* d = Z3 = x1 * (CB - DA)^2  */
        sqr(b, e);              /* b = X3 = (DA + CB)^2       */
        cswap(a, b, bit);
        cswap(c, d, bit);
    }

    /* Affine u = X2 / Z2. */
    invert(c, c);
    mul(a, a, c);
    pack(out, a);

    secure_zero(k, sizeof k);
    secure_zero(a, sizeof a); secure_zero(b, sizeof b); secure_zero(c, sizeof c);
    secure_zero(d, sizeof d); secure_zero(e, sizeof e); secure_zero(f, sizeof f);
}

void x25519_base(uint8_t public_key[X25519_BYTES], const uint8_t secret_key[X25519_BYTES])
{
    static const uint8_t base_point[X25519_BYTES] = { 9 };   /* u = 9, RFC 7748 §4.1 */
    x25519(public_key, secret_key, base_point);
}
