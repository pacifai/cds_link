/*
 * governor.c -- the accelerator guard's policy (SPEC/PROTOCOL-guard.md
 * section 6; datapath.h): the two classes of outbound traffic, the release
 * clock and bucket, the inbound allow-list, and the sealing and restoring of
 * records.
 *
 * Outbound, every TLP from the accelerator is held and released only on the
 * governor's clock, in the order it came:
 *
 *   sealed     a write into the sealed window is turned into records of one
 *              fixed size, encrypted under a key the host does not hold, and
 *              written at the window's next places whatever address the
 *              accelerator chose.  Released as fast as the tunnel takes them.
 *   readable   anything else is charged to the bucket in full, header
 *              included, plus READABLE_TLP_CHARGE_BYTES for its place among
 *              the sealed records.  It waits until the bucket covers it, and
 *              everything behind it waits too, so order is never changed.
 *
 * The bucket gains readable_bytes_per_era / release_intervals_per_era bytes
 * per interval, less RELEASE_PATTERN_CHARGE_BYTES for what the interval's
 * counts can say, and holds at most burst_bytes.  An interval is the era
 * over the intervals, rounded up, so no era holds more intervals than the
 * policy names.  So over any T intervals, what the host can learn from the
 * accelerator through this guard is at most
 *     burst_bytes + T x readable_bytes_per_era / release_intervals_per_era
 * bytes (guard_constants.h, section 5, has the accounting).  The bucket and
 * the clock outlive runs: a restart does not refill them.
 *
 * Inbound, the allow-list judges each TLP as it arrives from the tunnel
 * (gov_arrival), and a record written back into the unseal window is
 * restored as the accelerator takes it (gov_inbound).
 */

#include <string.h>

#include "bytes.h"
#include "datapath.h"
#include "kdf.h"

enum { CLASS_READABLE = 0, CLASS_SEALED = 1, HELD_PREFIX_BYTES = 4 };

/* Whether [address, address + span) lies inside [base, base + bytes). */
static bool in_range(uint64_t address, uint64_t span, uint64_t base, uint64_t bytes)
{
    return address >= base && span <= bytes && address - base <= bytes - span;
}

void gov_restart(datapath_t *dp)
{
    governor_t *g = &dp->gov;
    byteq_clear(&g->held);                     /* records held and never released take no place in the window */
    secure_zero(&g->seal, sizeof g->seal);
    secure_zero(&g->seal_epoch_key, sizeof g->seal_epoch_key);
    secure_zero(&g->unseal, sizeof g->unseal);
    secure_zero(&g->restore_key, sizeof g->restore_key);
    g->seal_sequence    = 0;
    g->seal_epoch_valid = false;
    g->restore_root     = RESTORE_KEY_NONE;
    g->unseal_refused   = false;
    g->unseal_wanted    = false;
    g->loaded           = false;               /* one policy per run; the bucket and the clock stay as they are */
}

void gov_forget_restore_key(governor_t *g)
{
    secure_zero(&g->restore_key, sizeof g->restore_key);
    g->restore_root = RESTORE_KEY_NONE;
}

bool gov_active(const datapath_t *dp)
{
    return dp->cfg.role == HELLO_ROLE_ACCELERATOR && dp->gov.loaded && dp->gov.policy.profile == POLICY_GUARDED;
}

/* ------------------------------------------------------------------------ */
/* Outbound                                                                 */
/* ------------------------------------------------------------------------ */

static void hold(governor_t *g, uint8_t class, const uint8_t *bytes, size_t length)
{
    uint8_t prefix[HELD_PREFIX_BYTES] = { class, 0, (uint8_t)(length >> 8), (uint8_t)length };
    byteq_put(&g->held, prefix, sizeof prefix);
    byteq_put(&g->held, bytes, length);
}

/*
 * The key records of `epoch` are sealed under, from the seal root of their run (guard_constants.h,
 * SEAL_EPOCH_SHIFT): AES-256 in counter mode over two blocks that name the epoch.
 */
static void epoch_key(const aes256gcm_key_t *root, uint64_t epoch, aes256gcm_key_t *out)
{
    uint8_t block[AES256_BLOCK_BYTES], key[AES256GCM_KEY_BYTES];

    for (unsigned i = 0; i < 2; i++) {
        memcpy(block, SEAL_EPOCH_LABEL, 6);
        block[6] = 0;
        block[7] = (uint8_t)i;
        store_u64_be(block + 8, epoch);
        aes256_encrypt_block(root, block, key + AES256_BLOCK_BYTES * i);
    }
    aes256gcm_init(out, key);
    secure_zero(key, sizeof key);
}

/*
 * Seals `length` bytes the accelerator wrote at `offset` of the window into one record, under the key
 * of the record's epoch.  Its place in the window is not chosen here but when it is released (gov_tick).
 */
static void seal_record(governor_t *g, uint64_t offset, const uint8_t *data, unsigned length,
                        uint8_t record[SEAL_RECORD_BYTES])
{
    uint8_t  inner[SEAL_INNER_BYTES];
    uint8_t  nonce[KDF_NONCE_BYTES];
    uint64_t epoch = g->seal_sequence >> SEAL_EPOCH_SHIFT;

    if (!g->seal_epoch_valid || g->seal_epoch != epoch) {
        epoch_key(&g->seal.key, epoch, &g->seal_epoch_key);     /* the last epoch's key is overwritten */
        g->seal_epoch       = epoch;
        g->seal_epoch_valid = true;
    }
    memset(inner, 0, sizeof inner);
    store_u64_be(inner, offset);
    store_u32_be(inner + 8, length);
    memcpy(inner + SEAL_INNER_HEADER, data, length);

    memcpy(record, g->seal_run_id, 32);
    store_u64_be(record + 32, g->seal_sequence);
    kdf10_nonce(g->seal.salt, g->seal_sequence, nonce);
    aes256gcm_seal(&g->seal_epoch_key, nonce, record, SEAL_CLEAR_BYTES, inner, sizeof inner,
                   record + SEAL_CLEAR_BYTES, record + SEAL_RECORD_BYTES - CELL_TAG_BYTES);
    secure_zero(inner, sizeof inner);
    g->seal_sequence++;
}

bool gov_submit(datapath_t *dp, const uint8_t *tlp, const tlp_info_t *info)
{
    governor_t     *g = &dp->gov;
    const policy_t *p = &g->policy;

    bool sealed = info->kind == TLP_MWR && g->seal.valid && p->sealed_bytes >= SEAL_RECORD_BYTES
               && in_range(info->address, info->payload_bytes, p->sealed_base, p->sealed_bytes);
    if (!sealed) {
        /* The default class: a byte the guard did not encrypt itself is a byte it counts. */
        if (byteq_room(&g->held) < HELD_PREFIX_BYTES + info->total_bytes) {
            return false;
        }
        hold(g, CLASS_READABLE, tlp, info->total_bytes);
        return true;
    }

    unsigned records = (info->payload_bytes + SEAL_DATA_MAX - 1) / SEAL_DATA_MAX;
    if (byteq_room(&g->held) < records * (size_t)(HELD_PREFIX_BYTES + SEAL_RECORD_BYTES)) {
        return false;
    }
    const uint8_t *data = tlp + info->header_bytes;
    for (unsigned done = 0; done < info->payload_bytes; ) {
        uint8_t  record[SEAL_RECORD_BYTES];
        unsigned part = info->payload_bytes - done < SEAL_DATA_MAX ? info->payload_bytes - done : SEAL_DATA_MAX;
        seal_record(g, info->address - p->sealed_base + done, data + done, part, record);
        hold(g, CLASS_SEALED, record, sizeof record);
        done += part;
    }
    return true;
}

void gov_tick(datapath_t *dp)
{
    governor_t *g = &dp->gov;

    if (g->interval_cells == 0 || ++g->into_interval < g->interval_cells) {
        return;
    }
    g->into_interval = 0;

    /* A release interval begins.  The bucket is refilled whether or not anything waits. */
    uint32_t burst  = g->policy.burst_bytes;
    uint64_t filled = (uint64_t)g->tokens + g->refill;       /* in 64 bits: a cap near 2^32 bytes an interval wraps 32 */
    g->tokens = filled > burst ? burst : (uint32_t)filled;

    unsigned sealed = 0, readable = 0;
    while (g->held.used != 0 && gov_active(dp)) {
        uint8_t prefix[HELD_PREFIX_BYTES];
        uint8_t tlp[TLP_BYTES_MAX];
        byteq_peek(&g->held, 0, prefix, sizeof prefix);
        size_t held_len = (size_t)prefix[2] << 8 | prefix[3];   /* bytes after the prefix */
        size_t length;

        if (prefix[0] == CLASS_SEALED) {
            /*
             * The record's place in the window is fixed now, as it leaves, not when it was sealed: a
             * record that never leaves (its run ended first) takes no place, so the places the host
             * sees run on without a gap that would count what was held.
             */
            uint8_t  record[SEAL_RECORD_BYTES];
            uint64_t places  = g->policy.sealed_bytes / SEAL_RECORD_BYTES;
            uint64_t address = g->policy.sealed_base + (g->seal_position % places) * SEAL_RECORD_BYTES;
            byteq_peek(&g->held, HELD_PREFIX_BYTES, record, sizeof record);
            length = tlp_build_mwr(tlp, g->policy.sealed_requester, 0, address, record, sizeof record);
            if (byteq_room(&dp->to_tunnel) < length || sealed == SEALED_PER_INTERVAL_MAX) {
                break;                                       /* the tunnel is backed up: next interval */
            }
            g->seal_position++;
            sealed++;
            dp->n.sealed_records++;
            dp->n.sealed_bytes += length;
        } else {
            length = held_len;
            if (byteq_room(&dp->to_tunnel) < length) {
                break;
            }
            size_t cost = length + READABLE_TLP_CHARGE_BYTES;
            if (cost > g->tokens || readable == READABLE_PER_INTERVAL_MAX) {
                dp->n.cap_waits++;
                dp->alarms |= ALARM_CAP;
                break;                                       /* and everything behind it: order is kept */
            }
            g->tokens -= (uint32_t)cost;
            readable++;
            dp->n.readable_tlps++;
            dp->n.readable_bytes += length;
            byteq_peek(&g->held, HELD_PREFIX_BYTES, tlp, length);
        }
        byteq_drop(&g->held, HELD_PREFIX_BYTES + held_len);
        byteq_put(&dp->to_tunnel, tlp, length);
    }
}

/* ------------------------------------------------------------------------ */
/* Inbound                                                                  */
/* ------------------------------------------------------------------------ */

/* Whether one allow-list row lets this TLP through. */
static bool allowed(const policy_t *p, const tlp_info_t *t)
{
    for (uint32_t i = 0; i < p->allow_count; i++) {
        if ((p->allow[i].kinds & (uint32_t)t->kind) == 0) {
            continue;
        }
        bool addressed = t->kind == TLP_MRD || t->kind == TLP_MWR || t->kind == TLP_IO || t->kind == TLP_ATOMIC;
        if (addressed && p->allow[i].bytes != 0) {
            /*
             * The bytes the request touches: one word for I/O; for the others the Length field, which
             * for an atomic is its payload.  A compare-and-swap carries two operands and touches one
             * operand's bytes, so it is checked for twice what it touches: stricter, never looser.
             */
            uint64_t span = t->kind == TLP_IO ? 4 : 4 * (uint64_t)t->length_words;
            if (!in_range(t->address, span, p->allow[i].base, p->allow[i].bytes)) {
                continue;
            }
        }
        return true;
    }
    return false;
}

/*
 * Queues the guard's own Unsupported Request completion for a refused non-posted request.  It goes
 * straight into to_tunnel, past the governor.  False if to_tunnel has no room.
 */
static bool queue_refusal(datapath_t *dp, const tlp_info_t *request)
{
    uint8_t refusal[12];
    if (byteq_room(&dp->to_tunnel) < sizeof refusal) {
        return false;
    }
    tlp_build_refusal(refusal, 0, request);
    byteq_put(&dp->to_tunnel, refusal, sizeof refusal);
    return true;
}

/* Counts a TLP the allow-list refused. */
static void note_refused(datapath_t *dp)
{
    dp->n.filter_refused++;
    dp->alarms |= ALARM_FILTER;
}

/* Whether this is a write into the unseal window: a sealed record offered for restore. */
static bool for_restore(const policy_t *p, const tlp_info_t *t)
{
    return t->kind == TLP_MWR && p->unseal_bytes != 0
        && in_range(t->address, t->payload_bytes, p->unseal_base, p->unseal_bytes);
}

/* The key records of `epoch` under the root `which` were sealed with: the last one derived, or derived now. */
static const aes256gcm_key_t *restore_key(governor_t *g, uint8_t which, uint64_t epoch)
{
    if (g->restore_root != which || g->restore_epoch != epoch) {
        epoch_key(which == RESTORE_KEY_SEAL ? &g->seal.key : &g->unseal.key, epoch, &g->restore_key);
        g->restore_root  = which;
        g->restore_epoch = epoch;
    }
    return &g->restore_key;
}

/* A sealed record written back for restore. */
static gov_verdict_t restore(datapath_t *dp, const uint8_t *tlp, const tlp_info_t *info,
                             uint8_t out[TLP_BYTES_MAX], size_t *out_len)
{
    governor_t       *g      = &dp->gov;
    const uint8_t    *record = tlp + info->header_bytes;
    const key_slot_t *root   = NULL;
    uint8_t           which  = RESTORE_KEY_NONE;
    uint8_t           inner[SEAL_INNER_BYTES];
    uint8_t           nonce[KDF_NONCE_BYTES];
    bool              ok     = info->payload_bytes == SEAL_RECORD_BYTES;

    if (ok) {
        if (g->seal.valid && memcmp(record, g->seal_run_id, 32) == 0) {
            root  = &g->seal;                                /* a record of this run */
            which = RESTORE_KEY_SEAL;
        } else if (memcmp(record, g->unseal_run_id, 32) == 0 && (g->unseal.valid || g->unseal_refused)) {
            root  = g->unseal.valid ? &g->unseal : NULL;     /* of the run asked for last */
            which = RESTORE_KEY_UNSEAL;
            ok    = root != NULL;
        } else {
            memcpy(g->unseal_wanted_run_id, record, 32);     /* of another run: firmware must derive its root */
            g->unseal_wanted = true;
            return GOV_WAIT;
        }
    }
    if (ok) {
        uint64_t sequence = load_u64_be(record + 32);
        kdf10_nonce(root->salt, sequence, nonce);
        ok = aes256gcm_open(restore_key(g, which, sequence >> SEAL_EPOCH_SHIFT), nonce, record, SEAL_CLEAR_BYTES,
                            record + SEAL_CLEAR_BYTES, sizeof inner, record + SEAL_RECORD_BYTES - CELL_TAG_BYTES, inner);
    }
    if (ok) {
        uint64_t offset = load_u64_be(inner);
        uint32_t length = load_u32_be(inner + 8);
        uint64_t target = g->policy.restore_base + offset;
        /*
         * The offset lay inside the sealed window of the policy the record was sealed under, which may
         * have been larger than this run's: that of an earlier run, or of another guard with the same
         * storage key.  Restore is not subject to the allow-list, so a record that does not fit in the
         * present window is refused: nothing is written beyond restore_base + sealed_bytes.
         */
        ok = length >= 4 && length <= SEAL_DATA_MAX && length % 4 == 0 && (offset & 3) == 0 && target >= offset
          && offset <= g->policy.sealed_bytes && length <= g->policy.sealed_bytes - offset;
        if (ok) {
            *out_len = tlp_build_mwr(out, info->requester_id, (uint8_t)info->tag, target, inner + SEAL_INNER_HEADER,
                                     length);
            ok = *out_len != 0;
        }
    }
    secure_zero(inner, sizeof inner);
    if (!ok) {
        dp->n.unseal_failures++;
        dp->alarms |= ALARM_UNSEAL;
        return GOV_DROP;
    }
    dp->n.unsealed_records++;
    return GOV_REPLACED;
}

bool gov_arrival(datapath_t *dp, const uint8_t *tlp, size_t length)
{
    const policy_t *p = &dp->gov.policy;
    tlp_info_t      info;

    (void)tlp_parse(tlp, length, &info);                 /* cannot fail: unpack took the length from the header */
    if (for_restore(p, &info) || allowed(p, &info)) {
        return true;
    }
    /*
     * A non-posted request waits for an answer: refuse it in the accelerator's place, now.  The refusal
     * depends only on the request and the policy, so it tells the host nothing about the accelerator.
     * With no room in to_tunnel it is not sent and the host's completion timeout answers instead; room
     * depends on the host's own traffic and on what the governor released, never on the accelerator.
     */
    if (info.non_posted && !queue_refusal(dp, &info)) {
        dp->n.refusals_dropped++;
    }
    note_refused(dp);
    return false;
}

gov_verdict_t gov_inbound(datapath_t *dp, const uint8_t *tlp, const tlp_info_t *info,
                          uint8_t out[TLP_BYTES_MAX], size_t *out_len)
{
    const policy_t *p = &dp->gov.policy;

    if (!dp->gov.loaded || p->profile != POLICY_GUARDED) {
        return GOV_PASS;
    }
    if (dp->cfg.role == HELLO_ROLE_ACCELERATOR) {
        /* The allow-list judged it on arrival (gov_arrival): what is left to do is the restore. */
        return for_restore(p, info) ? restore(dp, tlp, info, out, out_len) : GOV_PASS;
    }
    if (allowed(p, info)) {
        return GOV_PASS;
    }
    /* A host guard's allow-list rows judge a TLP as the host takes it: when is the host's own business. */
    if (info->non_posted && !queue_refusal(dp, info)) {
        return GOV_WAIT;
    }
    note_refused(dp);
    return GOV_DROP;
}
