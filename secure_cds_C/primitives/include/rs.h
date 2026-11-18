/*
 * rs.h -- the Reed-Solomon erasure code (punctured, extended, repairs scaled
 * by a constant): k sources in, n = k + r symbols out; any k rebuild the
 * sources.  MDS, d = n - k + 1.
 *
 * This is an erasure code, not an error-correcting one: the receiver knows
 * which symbols are missing (a packet that did not arrive, or failed its
 * authentication tag), and the code fills them in.  It never guesses which
 * symbols are wrong.
 *
 * The code is systematic: coded symbols 0 ... k-1 are the sources unchanged,
 * and symbols k ... k+r-1 are the repair symbols,
 *
 *     repair[i] = sum over j of C[i][j] * source[j]      (in GF(2^8), byte by byte)
 *
 * with the Cauchy matrix C[i][j] = 1 / ((k + i) XOR j).  Every square
 * submatrix of [ I ; C ] is invertible, which is what makes any k symbols
 * enough (the code is MDS).  Identical to class RSCode in secure_link.py
 * (lines 116-161), so a block coded by one side decodes on the other.
 *
 * A symbol is `length` bytes; all symbols of one block have the same length
 * (the packet payload).  Symbols are passed as arrays of pointers, so the
 * caller keeps them wherever it likes (a packet ring, a receive window).
 *
 * See src/rs.c.
 */

#ifndef RS_H
#define RS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------------ */
/* Limits                                                                   */
/* ------------------------------------------------------------------------ */

enum {
    /*
     * RS_K_MAX, RS_R_MAX   Largest k (sources) and r (repairs) accepted.
     *   Range:   k + r at most 256, the number of field elements; the Cauchy
     *            matrix needs k + i and j to be distinct elements.
     *   Present: 32 and 16.  The protocol's two channels use (n, k) = (22, 16)
     *            and (12, 8), i.e. k = 16, 8 and r = 6, 4, so these leave room
     *            to double either.  They fix the size of rs_t and of the
     *            decoder's scratch matrix, which a hardware version would
     *            size the same way.
     */
    RS_K_MAX = 32,
    RS_R_MAX = 16,
    RS_M_MAX = RS_K_MAX + RS_R_MAX   /* largest k + r */
};

_Static_assert(RS_M_MAX <= 256, "k + r must not exceed the number of field elements");

/* ------------------------------------------------------------------------ */
/* Types                                                                    */
/* ------------------------------------------------------------------------ */

/* One code.  Set up with rs_init(); treat the fields as read-only. */
typedef struct {
    unsigned k;                       /* source symbols per block, 1 to RS_K_MAX    */
    unsigned r;                       /* repair symbols per block, 0 to RS_R_MAX    */
    unsigned m;                       /* k + r, coded symbols per block             */
    uint8_t  C[RS_R_MAX][RS_K_MAX];   /* C[i][j] = 1 / ((k + i) XOR j); rows past r and columns past k unused */
} rs_t;

/* ------------------------------------------------------------------------ */
/* Functions                                                                */
/* ------------------------------------------------------------------------ */

/**
 * Sets up a code with `k` sources and `m` coded symbols per block, building
 * the Cauchy matrix.  Calls gf256_init() itself.  Mirrors RSCode.__init__.
 *
 * @param rs  the code to set up
 * @param k   1 to RS_K_MAX
 * @param m   k to k + RS_R_MAX
 * @return true if the parameters are valid; false otherwise, and `rs` is
 *         unusable (the Python raises ValueError)
 */
bool rs_init(rs_t *rs, unsigned k, unsigned m);

/**
 * Computes the r repair symbols of a block.  The sources are not copied:
 * coded symbol j, for j < k, is simply source[j].  Mirrors RSCode.encode.
 *
 * @param rs      the code
 * @param source  k pointers, each to `length` bytes
 * @param repair  r pointers, each to `length` bytes to be written
 * @param length  bytes per symbol
 */
void rs_encode(const rs_t *rs, const uint8_t *const source[], uint8_t *const repair[], size_t length);

/**
 * Adds one source's contribution to every repair symbol: repair[i] ^=
 * C[i][j] * source for each i.  Starting from all-zero repairs, calling this
 * once for each j in any order gives exactly rs_encode(); a sender can thus
 * spread the encoding over the k ticks at which it sends the sources
 * instead of doing it all at the first, and the work per tick is the same
 * whichever source is being sent.
 *
 * @param rs      the code
 * @param j       which source, 0 to k - 1
 * @param source  its `length` bytes
 * @param repair  r pointers, each to `length` bytes, accumulated into
 * @param length  bytes per symbol
 */
void rs_encode_add(const rs_t *rs, unsigned j, const uint8_t *source, uint8_t *const repair[], size_t length);

/**
 * Rebuilds the k sources from any k of the m coded symbols.  Mirrors
 * RSCode.decode: if every source arrived they are copied through; otherwise
 * the k received symbols with the lowest indices are used, the matching rows
 * of [ I ; C ] are inverted by Gauss-Jordan elimination, and the inverse is
 * applied.  (Any k symbols give the same answer; choosing the lowest keeps
 * the two implementations step-for-step comparable.)
 *
 * @param rs      the code
 * @param symbol  m pointers: symbol[i] points to coded symbol i, or is NULL
 *                if symbol i is missing
 * @param length  bytes per symbol
 * @param out     k pointers, each to `length` bytes that receive source j.
 *                out[j] may equal symbol[j] (a source left in place).
 * @return true if the sources were rebuilt; false if fewer than k symbols
 *         are present, and `out` is then unchanged
 */
bool rs_decode(const rs_t *rs, const uint8_t *const symbol[], size_t length, uint8_t *const out[]);

#endif /* RS_H */
