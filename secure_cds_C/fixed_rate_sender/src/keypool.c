/*
 * keypool.c -- see keypool.h.  The two counters only count up; their
 * difference is the number of key pairs waiting, and each counter modulo
 * KEYPOOL_SLOTS (a power of two) is the slot to use next.  Each counter is
 * written by one thread only, so no lock is needed; a stale read of the
 * other's counter only makes the pool look fuller to the producer or
 * emptier to the consumer than it is.
 */

#include <string.h>

#include "bytes.h"
#include "keypool.h"

void keypool_init(keypool_t *pool)
{
    secure_zero(pool->slots, sizeof pool->slots);
    atomic_init(&pool->put_count, 0);
    atomic_init(&pool->take_count, 0);
}

bool keypool_put(keypool_t *pool, const kx_own_t *own)
{
    uint32_t put  = atomic_load(&pool->put_count);
    uint32_t take = atomic_load(&pool->take_count);
    if (put - take >= KEYPOOL_SLOTS) {
        return false;
    }
    pool->slots[put % KEYPOOL_SLOTS] = *own;
    atomic_store(&pool->put_count, put + 1);     /* publish last */
    return true;
}

const kx_own_t *keypool_peek(keypool_t *pool)
{
    uint32_t take = atomic_load(&pool->take_count);
    uint32_t put  = atomic_load(&pool->put_count);
    if (take == put) {
        return NULL;
    }
    return &pool->slots[take % KEYPOOL_SLOTS];
}

void keypool_pop(keypool_t *pool)
{
    uint32_t take = atomic_load(&pool->take_count);
    uint32_t put  = atomic_load(&pool->put_count);
    if (take == put) {
        return;
    }
    secure_zero(&pool->slots[take % KEYPOOL_SLOTS], sizeof pool->slots[0]);   /* a secret key left nowhere but with its owner */
    atomic_store(&pool->take_count, take + 1);   /* release last */
}

bool keypool_take(keypool_t *pool, kx_own_t *out)
{
    const kx_own_t *slot = keypool_peek(pool);
    if (slot == NULL) {
        return false;
    }
    *out = *slot;
    keypool_pop(pool);
    return true;
}

uint32_t keypool_count(keypool_t *pool)
{
    uint32_t take = atomic_load(&pool->take_count);
    uint32_t put  = atomic_load(&pool->put_count);
    return put - take;
}
