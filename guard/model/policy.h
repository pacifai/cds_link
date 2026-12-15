/*
 * policy.h -- what an accelerator guard lets through (SPEC/PROTOCOL-guard.md
 * section 6).  The enclave's authority sets a policy; the host can read it
 * and cannot change it.  One policy is loaded per run, and its hash is
 * reported to the host guard.
 *
 *   wire      encryption of the hop only: every TLP passes, nothing is metered
 *   guarded   outbound: every byte leaving the accelerator is either sealed
 *             (a write into the sealed window, re-encrypted under a key only
 *             accelerator guards hold) or readable (everything else: metered)
 *             inbound: only what the allow-list names reaches the accelerator
 *
 * This version does not check a signature on the policy: softguard takes it
 * from its command line.  See policy.c.
 */

#ifndef POLICY_H
#define POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "guard_constants.h"

enum { POLICY_WIRE = 0, POLICY_GUARDED = 1 };

enum { POLICY_HASH_BYTES = 32, POLICY_ENCODED_BYTES = 8 + 5 * 8 + 4 * 4 + 4 + POLICY_ALLOW_ENTRIES * 20 };

typedef struct {
    uint8_t  profile;                     /* POLICY_WIRE or POLICY_GUARDED                                   */

    /* Outbound.  Addresses are the host's; lengths are bytes. */
    uint64_t sealed_base, sealed_bytes;   /* the sealed window: where sealed records are written, in turn    */
    uint16_t sealed_requester;            /* the requester id every sealed record carries: the guard's choice,
                                             not the accelerator's, so it says nothing                        */
    uint32_t readable_bytes_per_era;      /* the cap                                                         */
    uint32_t burst_bytes;                 /* the most the cap may save up while nothing is sent              */
    uint32_t release_intervals_per_era;   /* how often the governor releases                                 */
    uint32_t era_cells;                   /* the era the cap is per, in cell times: must be the guard's own, so
                                             the hash the host checks fixes the readable rate.  Not checked
                                             under the wire profile, which meters nothing                     */

    /* Inbound.  Addresses are the accelerator's. */
    uint64_t unseal_base, unseal_bytes;   /* where the host writes sealed records back for restore           */
    uint64_t restore_base;                /* a restored record's data goes to restore_base + its offset,
                                             if it fits in sealed_bytes: nothing is restored beyond that     */
    uint32_t allow_count;
    struct {
        uint32_t kinds;                   /* TLP_* bits (tlp.h)                                              */
        uint64_t base, bytes;             /* memory and I/O requests: the range; bytes 0 = any address.
                                             Ignored for kinds that carry no address                         */
    } allow[POLICY_ALLOW_ENTRIES];
} policy_t;

/**
 * Sets the policy softguard starts with: the wire profile, every other field zero.
 *
 * @param p  receives the policy
 */
void policy_wire(policy_t *p);

/**
 * Sets a guarded policy with the default cap, burst and release clock, and every other field zero:
 * no era length, no sealed window, nothing allowed inbound.
 *
 * The caller fills in the rest, era_cells at least, before policy_check() will accept it.
 *
 * @param p  receives the policy
 */
void policy_guarded_default(policy_t *p);

/**
 * Checks a policy against the limits the governor's accounting and the TLP rules depend on.
 *
 * A wire policy always passes.
 *
 * @param p          the policy
 * @param era_cells  the guard's era length in cells; a guarded policy must name the same
 * @return NULL if the policy can be loaded, else what is wrong with it
 */
const char *policy_check(const policy_t *p, uint32_t era_cells);

/**
 * Writes the policy's canonical bytes: what is hashed, and what would be signed.
 *
 * @param p    the policy
 * @param out  receives POLICY_ENCODED_BYTES; unused allow-list rows are zero
 */
void policy_encode(const policy_t *p, uint8_t out[POLICY_ENCODED_BYTES]);

/**
 * Hashes the policy's canonical bytes (policy_encode) with SHA-256: the hash reported to the host guard.
 *
 * @param p    the policy
 * @param out  receives the hash
 */
void policy_hash(const policy_t *p, uint8_t out[POLICY_HASH_BYTES]);

#endif /* POLICY_H */
