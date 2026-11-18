/*
 * keypool.h -- ready ephemeral key pairs, handed from the main thread to the
 * sender thread.
 *
 * The Python draws the randomness for a new generation's keys in its
 * producer thread, which is not the paced sender.  Here the sender thread is
 * also the producer and must make no system call and run no key generation
 * in its tick budget, so the main thread generates key pairs ahead of time
 * (kx_keygen on fresh entropy) and leaves them in this ring; the sender takes
 * one when a new generation begins.  Same lock-free single-producer,
 * single-consumer scheme as stream.c: two counters, one writer each.
 *
 * See src/keypool.c.
 */

#ifndef KEYPOOL_H
#define KEYPOOL_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "constants.h"
#include "kx.h"

typedef struct {
    kx_own_t         slots[KEYPOOL_SLOTS];
    _Atomic uint32_t put_count;     /* key pairs ever put; written by the main thread only  */
    _Atomic uint32_t take_count;    /* key pairs ever taken; written by the sender only     */
} keypool_t;

/** Empties the pool.  Call once, before either thread uses it. */
void keypool_init(keypool_t *pool);

/**
 * Adds a ready key pair (main thread).  Never blocks.
 *
 * @return true if stored; false if the pool is full (the key pair is not consumed; wipe it or keep it)
 */
bool keypool_put(keypool_t *pool, const kx_own_t *own);

/**
 * Takes the oldest key pair (sender thread).  Never blocks.  The slot is
 * wiped once copied out.
 *
 * @return true and the key pair, or false if the pool is empty
 */
bool keypool_take(keypool_t *pool, kx_own_t *out);

/**
 * The oldest key pair, left in place (sender thread): for a consumer that
 * learns only after looking whether it needs one.  Follow with keypool_pop()
 * once it has been used.
 *
 * @return a pointer into the pool, or NULL if it is empty
 */
const kx_own_t *keypool_peek(keypool_t *pool);

/** Discards the oldest key pair, wiping it (sender thread).  No-op on an empty pool. */
void keypool_pop(keypool_t *pool);

/** @return key pairs waiting, safe from either thread */
uint32_t keypool_count(keypool_t *pool);

#endif /* KEYPOOL_H */
