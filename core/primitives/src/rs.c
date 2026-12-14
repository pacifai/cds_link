/*
 * rs.c -- Cauchy Reed-Solomon erasure code (any k of m rebuild).
 *
 * See rs.h for what the code does.  This file is how.
 *
 * Every loop here runs over symbols (at most RS_M_MAX), sources (RS_K_MAX),
 * repairs (RS_R_MAX) or the bytes of a symbol: fixed bounds, no recursion,
 * no allocation.  The decoder's scratch matrix lives on the stack and is
 * 2 KB at the present limits.
 */

#include <string.h>

#include "rs.h"
#include "gf256.h"

/* ------------------------------------------------------------------------ */
/* Setup                                                                    */
/* ------------------------------------------------------------------------ */

bool rs_init(rs_t *rs, unsigned k, unsigned m)
{
    if (k < 1 || k > RS_K_MAX || m < k || m - k > RS_R_MAX) {
        return false;
    }
    gf256_init();
    rs->k = k;
    rs->m = m;
    rs->r = m - k;
    /* C[i][j] = 1 / ((k + i) XOR j).  k + i is in k ... m-1 and j in 0 ... k-1,
     * so (k + i) XOR j is never 0 and the inverse always exists. */
    for (unsigned i = 0; i < rs->r; i++) {
        for (unsigned j = 0; j < k; j++) {
            rs->C[i][j] = gf_inv((uint8_t)((k + i) ^ j));
        }
    }
    return true;
}

/* ------------------------------------------------------------------------ */
/* Encoding                                                                 */
/* ------------------------------------------------------------------------ */

void rs_encode(const rs_t *rs, const uint8_t *const source[], uint8_t *const repair[], size_t length)
{
    for (unsigned i = 0; i < rs->r; i++) {
        memset(repair[i], 0, length);
    }
    for (unsigned j = 0; j < rs->k; j++) {
        rs_encode_add(rs, j, source[j], repair, length);
    }
}

void rs_encode_add(const rs_t *rs, unsigned j, const uint8_t *source, uint8_t *const repair[], size_t length)
{
    /* Column j of C scaled by the source, XORed into each repair: the j-th term of RSCode.encode's sum.
     * The source is plaintext, so it is multiplied in constant time (gf_mul_add_row). */
    if (j >= rs->k) {
        return;
    }
    for (unsigned i = 0; i < rs->r; i++) {
        gf_mul_add_row(repair[i], source, rs->C[i][j], length);
    }
}

/* ------------------------------------------------------------------------ */
/* Decoding                                                                 */
/* ------------------------------------------------------------------------ */

/** Copies a received source to its output, unless the caller decodes in place (the same buffer). */
static void copy_source(uint8_t *dest, const uint8_t *src, size_t length)
{
    if (dest != src) {
        memcpy(dest, src, length);
    }
}

/**
 * Inverts a k x k matrix over GF(2^8) in place by Gauss-Jordan elimination.
 * Mirrors `_gf_mat_inv` in secure_link.py.
 *
 * @param M  on entry, columns 0 ... k-1 hold the matrix and columns k ... 2k-1
 *           the identity; on exit, columns k ... 2k-1 hold the inverse
 * @param k  the dimension
 * @return true if inverted; false if a column has no pivot (singular), which
 *         cannot happen for the rows of an MDS code but is checked anyway
 */
static bool invert(uint8_t M[RS_K_MAX][2 * RS_K_MAX], unsigned k)
{
    for (unsigned col = 0; col < k; col++) {
        /* Find a row at or below `col` with a non-zero entry in this column. */
        unsigned pivot = col;
        while (pivot < k && M[pivot][col] == 0) {
            pivot++;
        }
        if (pivot == k) {
            return false;
        }
        if (pivot != col) {
            for (unsigned c = 0; c < 2 * k; c++) {
                uint8_t t = M[col][c];
                M[col][c] = M[pivot][c];
                M[pivot][c] = t;
            }
        }
        /* Scale the pivot row so the pivot becomes 1. */
        uint8_t inv = gf_inv(M[col][col]);
        for (unsigned c = 0; c < 2 * k; c++) {
            M[col][c] = gf_mul(inv, M[col][c]);
        }
        /* Clear this column in every other row. */
        for (unsigned row = 0; row < k; row++) {
            uint8_t f = M[row][col];
            if (row != col && f != 0) {
                for (unsigned c = 0; c < 2 * k; c++) {
                    M[row][c] ^= gf_mul(f, M[col][c]);
                }
            }
        }
    }
    return true;
}

bool rs_decode(const rs_t *rs, const uint8_t *const symbol[], size_t length, uint8_t *const out[])
{
    unsigned k = rs->k;

    /* Choose the k lowest-indexed symbols that are present (Python: sorted(received)[:k]). */
    unsigned use[RS_K_MAX];
    unsigned found = 0;
    for (unsigned i = 0; i < rs->m && found < k; i++) {
        if (symbol[i] != NULL) {
            use[found++] = i;
        }
    }
    if (found < k) {
        return false;
    }

    /* Fast path: every source is present (use[] is then exactly 0 ... k-1). */
    if (use[k - 1] == k - 1) {
        for (unsigned j = 0; j < k; j++) {
            copy_source(out[j], symbol[j], length);
        }
        return true;
    }

    /*
     * The k received symbols are A * sources, where row t of A is row use[t]
     * of [ I ; C ]: a unit vector for a source, a row of C for a repair.
     * Invert A, then sources = A^-1 * received.
     */
    uint8_t M[RS_K_MAX][2 * RS_K_MAX];
    for (unsigned t = 0; t < k; t++) {
        for (unsigned j = 0; j < k; j++) {
            M[t][j]     = use[t] < k ? (use[t] == j ? 1 : 0) : rs->C[use[t] - k][j];
            M[t][k + j] = (t == j) ? 1 : 0;
        }
    }
    if (!invert(M, k)) {
        return false;
    }

    /*
     * out[row] = sum over t of A^-1[row][t] * received[t].  For a source
     * that was received, that row of A^-1 is a unit vector and the sum is
     * the source itself, so it is copied rather than computed.  Every present
     * source is in use[]: sources have the lowest indices, so none is passed over.
     */
    for (unsigned row = 0; row < k; row++) {
        uint8_t *dest = out[row];
        if (symbol[row] != NULL) {
            copy_source(dest, symbol[row], length);
            continue;
        }
        memset(dest, 0, length);
        for (unsigned t = 0; t < k; t++) {
            gf_mul_add_row(dest, symbol[use[t]], M[row][k + t], length);   /* plaintext: constant time */
        }
    }
    return true;
}
