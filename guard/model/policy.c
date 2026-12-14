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

/* The boundary no TLP may cross; a sealed record is one page. */
enum { PAGE_BYTES = 4096 };
_Static_assert((int)SEAL_RECORD_BYTES == (int)PAGE_BYTES, "a sealed record fills one page");

/* Whether [base, base + bytes) is a range of whole pages that does not wrap. */
static bool pages_ok(uint64_t base, uint64_t bytes)
{
    return base % PAGE_BYTES == 0 && bytes % PAGE_BYTES == 0 && base + bytes >= base;
}

const char *policy_check(const policy_t *p, uint32_t era_cells)
{
    if (p->profile == POLICY_WIRE) {
        return NULL;
    }
    if (p->profile != POLICY_GUARDED) {
        return "unknown profile";
    }
    /*
     * The cap is bytes per era and the release clock divides the era, so the era is part of what the
     * host's --expect-policy fixes: a policy loaded where eras are shorter would release its cap more
     * often under the same hash.
     */
    if (p->era_cells != era_cells) {
        return "the policy's era length is not this guard's";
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
    /*
     * No TLP may cross a 4 KiB boundary, and the guard writes three kinds of address.  A record is a
     * 4,096-byte write at a place of the sealed window, so the window must be whole pages.  The host
     * writes records back one to a write inside the unseal window, which can be done within the rules
     * only on page boundaries, so that window must be whole pages too.  A restored write goes to
     * restore_base plus the offset in the sealed window at which the accelerator wrote it, so it
     * crosses no boundary that the accelerator's own write did not if restore_base is aligned as the
     * sealed window is: on a page.  Restored writes land in [restore_base, restore_base + sealed_bytes),
     * which must not wrap either.
     */
    if (!pages_ok(p->sealed_base, p->sealed_bytes)) {
        return "the sealed window must be whole 4 KiB pages: its records are 4 KiB writes";
    }
    if (!pages_ok(p->unseal_base, p->unseal_bytes) || !pages_ok(p->restore_base, p->sealed_bytes)) {
        return "the unseal window must be whole 4 KiB pages, the restore base 4 KiB aligned and its range not wrap";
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
    store_u32_be(w, p->era_cells);                     w += 4;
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
