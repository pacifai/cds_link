/*
 * bench.c -- microseconds per operation for the parts of a packet's path,
 * in the units of the micro-benchmark tables of docs/Overview.pptx
 * (processor time per 1,024-byte packet).  The time is read from the
 * monotonic clock, so it is processor time only on an otherwise idle machine.
 *
 * Forward-channel sizes: 976-byte symbols (1024 - 32 header - 16 tag),
 * k = 16, r = 6.  Each figure is the median of several runs of a loop.
 * Build and run with `make bench`, which measures the default backend (the
 * third-party libraries), or `make bench BACKEND=src` for the in-house code.
 */

#define _DEFAULT_SOURCE   /* clock_gettime and CLOCK_MONOTONIC under -std=c11 on Linux */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "chacha20poly1305.h"
#include "kdf.h"
#include "mlkem768.h"
#include "rs.h"
#include "sha256.h"
#include "x25519.h"

/* The Makefile names the library linked in (the third-party libraries or, with BACKEND=src, src/). */
#ifndef CRYPTO_BACKEND
#define CRYPTO_BACKEND "unknown (not built by the Makefile)"
#endif

enum { SYMBOL = 976, K = 16, R = 6, M = 22, RUNS = 250 };

static uint8_t  symbols[M][SYMBOL];
static uint8_t  decoded[K][SYMBOL];
static rs_t     rs;
static uint8_t  key[32], nonce[12], aad[32], ct[SYMBOL], tag[16], pt[SYMBOL];
static uint8_t  kem_ek[MLKEM768_EK_BYTES], kem_dk[MLKEM768_DK_BYTES], kem_ct[MLKEM768_CT_BYTES], kem_ss[MLKEM768_SS_BYTES];

/** @return the monotonic clock in nanoseconds */
static int64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

/** @return a < b, for qsort */
static int compare_i64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

/**
 * Half-width, in sorted positions, of the 95% confidence interval for the
 * median of RUNS values: the smallest d with d >= 1.96 sqrt(RUNS) / 2,
 * found with integers (d^2 >= 0.9604 RUNS) so that no libm is needed.
 */
static int median_ci_offset(void)
{
    int d = 0;
    while ((int64_t)d * d * 10000 < (int64_t)9604 * RUNS) {
        d++;
    }
    return d;
}

/**
 * Times `iterations` calls of `fn`, RUNS times, and prints the median
 * per-call cost with its 95% confidence interval.
 *
 * The interval is the distribution-free one for a median: with the runs
 * sorted, positions RUNS/2 - 1 - d and RUNS/2 + d (d from
 * median_ci_offset) bracket the true median with probability about 95%
 * (the normal approximation to the binomial).  It assumes nothing about
 * the shape of the timing distribution, so an occasional slow run (an
 * interrupt, a context switch) does not widen it.  The interval need not
 * be symmetric; the larger side is printed as +/-, so median +/- that
 * value contains it.
 *
 * @param name        what is measured
 * @param fn          the operation
 * @param iterations  calls per run
 */
static void measure(const char *name, void (*fn)(void), int iterations)
{
    int64_t per_call[RUNS];
    for (int run = 0; run < RUNS; run++) {
        int64_t start = now_ns();
        for (int i = 0; i < iterations; i++) {
            fn();
        }
        per_call[run] = (now_ns() - start) / iterations;
    }
    qsort(per_call, RUNS, sizeof per_call[0], compare_i64);

    int     d      = median_ci_offset();
    int64_t median = per_call[RUNS / 2];
    int64_t below  = median - per_call[RUNS / 2 - 1 - d];
    int64_t above  = per_call[RUNS / 2 + d] - median;
    int64_t spread = below > above ? below : above;
    printf("  %-44s %8.2f us +/- %6.2f us\n", name, (double)median / 1000.0, (double)spread / 1000.0);
}

static void op_rs_encode(void)
{
    const uint8_t *src[K];
    uint8_t       *rep[R];
    for (int j = 0; j < K; j++) {
        src[j] = symbols[j];
    }
    for (int i = 0; i < R; i++) {
        rep[i] = symbols[K + i];
    }
    rs_encode(&rs, src, rep, SYMBOL);
}

static void op_rs_decode_6_erasures(void)
{
    const uint8_t *sym[M];
    uint8_t       *out[K];
    for (int i = 0; i < M; i++) {
        sym[i] = i < R ? NULL : symbols[i];   /* the first 6 sources lost: the worst case, 6 rows rebuilt */
    }
    for (int j = 0; j < K; j++) {
        out[j] = decoded[j];
    }
    rs_decode(&rs, sym, SYMBOL, out);
}

static void op_rs_decode_no_loss(void)
{
    const uint8_t *sym[M];
    uint8_t       *out[K];
    for (int i = 0; i < M; i++) {
        sym[i] = symbols[i];
    }
    for (int j = 0; j < K; j++) {
        out[j] = decoded[j];
    }
    rs_decode(&rs, sym, SYMBOL, out);
}

static void op_seal(void)
{
    chacha20poly1305_seal(key, nonce, aad, sizeof aad, symbols[0], SYMBOL, ct, tag);
}

static void op_open(void)
{
    chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, SYMBOL, tag, pt);
}

static void op_era_key(void)
{
    uint8_t S[32], k[32];
    const uint8_t kem[KDF_ERA_KEM_TERMS][32] = {{0}};
    kdf_era_secret(key, key, key, kem, KDF_ERA_KEM_TERMS, S);   /* once per era: the secret, then the packet key from it */
    kdf_packet_key(key, S, k);
}

static void op_sha256_1k(void)
{
    uint8_t digest[32];
    sha256(symbols[0], SYMBOL, digest);
}

static void op_x25519(void)
{
    uint8_t out[32];
    x25519(out, key, symbols[1]);
}

static void op_mlkem_keygen(void)
{
    mlkem768_keygen(key, symbols[2], kem_ek, kem_dk);
}

static void op_mlkem_encaps(void)
{
    mlkem768_encaps(kem_ek, symbols[3], kem_ct, kem_ss);
}

static void op_mlkem_decaps(void)
{
    mlkem768_decaps(kem_dk, kem_ct, kem_ss);
}

int main(void)
{
    for (int i = 0; i < M; i++) {
        for (int b = 0; b < SYMBOL; b++) {
            symbols[i][b] = (uint8_t)(i * 31 + b * 7);
        }
    }
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    nonce_from_counter(777, nonce);
    memset(aad, 7, sizeof aad);
    rs_init(&rs, K, M);
    op_rs_encode();
    op_seal();
    op_mlkem_keygen();
    op_mlkem_encaps();

    printf("Backend: %s\n", CRYPTO_BACKEND);
    printf("Forward channel: %d-byte symbols, k = %d, r = %d  (median of %d runs, +/- 95%% confidence interval)\n", SYMBOL, K, R, RUNS);
    measure("rs_encode, one block (6 repair symbols)", op_rs_encode, 200);
    measure("rs_decode, 6 sources lost (one block)", op_rs_decode_6_erasures, 200);
    measure("rs_decode, nothing lost (copies through)", op_rs_decode_no_loss, 200);
    measure("chacha20poly1305_seal, one packet", op_seal, 2000);
    measure("chacha20poly1305_open, one packet", op_open, 2000);
    measure("kdf_era_secret + kdf_packet_key (once per era)", op_era_key, 2000);
    measure("sha256 of one symbol", op_sha256_1k, 2000);
    measure("x25519 (once per era)", op_x25519, 50);
    measure("mlkem768_keygen (once per era)", op_mlkem_keygen, 50);
    measure("mlkem768_encaps (once per era)", op_mlkem_encaps, 50);
    measure("mlkem768_decaps (once per era)", op_mlkem_decaps, 50);
    return 0;
}
