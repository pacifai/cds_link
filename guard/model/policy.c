/*
 * policy.c -- see policy.h.
 */

#include <string.h>

#include "bytes.h"
#include "policy.h"
#include "sha256.h"

static const uint8_t POLICY_MAGIC[8] = { 'C', 'D', 'S', 'L', 'p', 'o', 'l', GUARD_VERSION };

void policy_wire(policy_t *p)
{
    memset(p, 0, sizeof *p);
    p->profile = POLICY_WIRE;
}

void policy_guarded_default(policy_t *p)
{
    memset(p, 0, sizeof *p);
    p->profile                   = POLICY_GUARDED;
    p->readable_bytes_per_era    = READABLE_BYTES_PER_ERA_DEFAULT;
    p->burst_bytes               = 2 * (TLP_BYTES_MAX + READABLE_TLP_CHARGE_BYTES);
    p->release_intervals_per_era = RELEASE_INTERVALS_PER_ERA_DEFAULT;
}

/* Whether [base, base + bytes) is a range of whole words that does not wrap. */
static bool range_ok(uint64_t base, uint64_t bytes)
{
    return (base & 3) == 0 && (bytes & 3) == 0 && base + bytes >= base;
}

const char *policy_check(const policy_t *p, uint32_t era_cells)
{
    if (p->profile == POLICY_WIRE) {
        return NULL;
    }
    if (p->profile != POLICY_GUARDED) {
        return "unknown profile";
    }
    if (p->release_intervals_per_era == 0 || p->release_intervals_per_era > era_cells) {
        return "the release clock needs 1 to era-length intervals per era";
    }
    if (p->readable_bytes_per_era / p->release_intervals_per_era < RELEASE_PATTERN_CHARGE_BYTES) {
        return "the cap does not cover the release pattern's own charge";
    }
    if (p->burst_bytes < TLP_BYTES_MAX + READABLE_TLP_CHARGE_BYTES) {
        return "the burst is smaller than one TLP: a large completion could never leave";
    }
    if (p->burst_bytes > READABLE_PER_INTERVAL_MAX * 12u) {
        return "the burst could release more TLPs in one interval than the pattern charge covers";
    }
    if (!range_ok(p->sealed_base, p->sealed_bytes) || p->sealed_bytes % SEAL_RECORD_BYTES != 0) {
        return "the sealed window must be whole records at a word address";
    }
    if (!range_ok(p->unseal_base, p->unseal_bytes) || (p->restore_base & 3) != 0) {
        return "the unseal window and restore base must be word addresses";
    }
    if (p->allow_count > POLICY_ALLOW_ENTRIES) {
        return "too many allow-list rows";
    }
    for (uint32_t i = 0; i < p->allow_count; i++) {
        if (p->allow[i].base + p->allow[i].bytes < p->allow[i].base) {
            return "an allow-list range wraps";
        }
    }
    return NULL;
}

void policy_encode(const policy_t *p, uint8_t out[POLICY_ENCODED_BYTES])
{
    uint8_t *w = out;
    memset(out, 0, POLICY_ENCODED_BYTES);
    memcpy(w, POLICY_MAGIC, 8);                        w += 8;
    store_u64_be(w, p->sealed_base);                   w += 8;
    store_u64_be(w, p->sealed_bytes);                  w += 8;
    store_u64_be(w, p->unseal_base);                   w += 8;
    store_u64_be(w, p->unseal_bytes);                  w += 8;
    store_u64_be(w, p->restore_base);                  w += 8;
    store_u32_be(w, p->readable_bytes_per_era);        w += 4;
    store_u32_be(w, p->burst_bytes);                   w += 4;
    store_u32_be(w, p->release_intervals_per_era);     w += 4;
    w[0] = p->profile;
    store_u16_be(w + 1, p->sealed_requester);
    w[3] = (uint8_t)p->allow_count;                    w += 4;
    for (uint32_t i = 0; i < p->allow_count && i < POLICY_ALLOW_ENTRIES; i++) {
        store_u32_be(w, p->allow[i].kinds);
        store_u64_be(w + 4, p->allow[i].base);
        store_u64_be(w + 12, p->allow[i].bytes);
        w += 20;
    }
}

void policy_hash(const policy_t *p, uint8_t out[POLICY_HASH_BYTES])
{
    uint8_t encoded[POLICY_ENCODED_BYTES];
    policy_encode(p, encoded);
    sha256(encoded, sizeof encoded, out);
}
