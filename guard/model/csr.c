/*
 * csr.c -- fw/csr.h for the C model: each call is what a read or write of
 * the register named in SPEC/REGISTERS.md does to the datapath.
 */

#include <string.h>

#include "bytes.h"
#include "csr.h"
#include "datapath.h"

void csr_status(const datapath_t *dp, csr_status_t *status)
{
    status->cell_times = dp->cell_times;
    status->rx_opened  = dp->rx_opened;
    status->tx_keyed   = dp->tx.cur.valid;
    status->tx_era_key = dp->tx.cur.valid && dp->tx.cur.era_key;
    status->rx_keyed   = dp->rx.cur.valid;
    status->rx_era_key = dp->rx.cur.valid && dp->rx.cur.era_key;
    status->link_up    = dp_link_up(dp);
}

void csr_counters(const datapath_t *dp, csr_counters_t *counters)
{
    *counters = dp->n;
}

uint32_t csr_alarms(datapath_t *dp)
{
    uint32_t alarms = dp->alarms;
    dp->alarms = 0;
    return alarms;
}

void csr_restart(datapath_t *dp)
{
    dp_restart(dp);
}

void csr_hello_set(datapath_t *dp, const hello_t *hello)
{
    dp->hello_tx       = *hello;
    dp->hello_tx_valid = true;
}

bool csr_hello_recv(datapath_t *dp, hello_t *hello)
{
    if (!dp->hello_rx_valid) {
        return false;
    }
    *hello             = dp->hello_rx;
    dp->hello_rx_valid = false;
    return true;
}

/* Fills a slot; `flags` are the header bits of the cells it will seal or open. */
static void slot_fill(key_slot_t *slot, const uint8_t key[32], const uint8_t salt[4], bool era_key, uint8_t flags)
{
    secure_zero(slot, sizeof *slot);
    aes256gcm_init(&slot->key, key);
    memcpy(slot->salt, salt, 4);
    slot->flags   = flags;
    slot->era_key = era_key;
    slot->valid   = true;
}

void csr_slot_write(datapath_t *dp, dir_t dir, const uint8_t key[32], const uint8_t salt[4], bool era_key)
{
    lane_t *lane = dir == DIR_TX ? &dp->tx : &dp->rx;
    /* The host guard sends host to accelerator, flag clear, and receives the other direction. */
    bool    h2a  = (dir == DIR_TX) == (dp->cfg.role == HELLO_ROLE_HOST);
    uint8_t flags = (uint8_t)((h2a ? 0 : CELL_FLAG_DIRECTION) | ((lane->epoch ^ 1) & CELL_FLAG_EPOCH));

    slot_fill(&lane->next, key, salt, era_key, flags);
}

void csr_slot_arm(datapath_t *dp)
{
    dp_tx_switch(dp);
}

bool csr_ctrl_send(datapath_t *dp, const ctrl_msg_t *msg)
{
    if (dp->ctrl_tx_count == CTRL_QUEUE_SLOTS || msg->length > CTRL_PAYLOAD_MAX) {
        return false;
    }
    dp->ctrl_tx[(dp->ctrl_tx_head + dp->ctrl_tx_count) % CTRL_QUEUE_SLOTS] = *msg;
    dp->ctrl_tx_count++;
    return true;
}

bool csr_ctrl_recv(datapath_t *dp, ctrl_msg_t *msg)
{
    if (dp->ctrl_rx_count == 0) {
        return false;
    }
    *msg = dp->ctrl_rx[dp->ctrl_rx_head];
    secure_zero(&dp->ctrl_rx[dp->ctrl_rx_head], sizeof dp->ctrl_rx[0]);
    dp->ctrl_rx_head = (dp->ctrl_rx_head + 1) % CTRL_QUEUE_SLOTS;
    dp->ctrl_rx_count--;
    return true;
}

bool csr_policy_load(datapath_t *dp, const policy_t *policy)
{
    governor_t *g = &dp->gov;
    if (g->loaded || policy_check(policy, dp->cfg.era_cells) != NULL) {
        return false;                                        /* one per run: RESTART unloads it */
    }
    g->policy = *policy;
    g->loaded = true;
    if (policy->profile == POLICY_GUARDED) {
        /*
         * Rounded up, so that an era holds at most the intervals the policy names, and with them at most
         * the cap: any era_cells consecutive cell times hold at most ceil(era_cells / interval_cells)
         * interval boundaries, and that is at most release_intervals_per_era once interval_cells is at
         * least era_cells / release_intervals_per_era.  Rounded down, an era could hold nearly twice as
         * many.
         */
        uint32_t k = policy->release_intervals_per_era;
        g->interval_cells = (uint32_t)(((uint64_t)dp->cfg.era_cells + k - 1) / k);
        g->refill = policy->readable_bytes_per_era / k - RELEASE_PATTERN_CHARGE_BYTES;
        if (g->tokens > policy->burst_bytes) {
            g->tokens = policy->burst_bytes;                 /* a smaller burst takes effect at once */
        }
        if (g->into_interval >= g->interval_cells) {
            g->into_interval = 0;
        }
    } else {
        g->interval_cells = 0;                               /* no clock, no bucket: the wire profile */
        g->refill         = 0;
    }
    return true;
}

void csr_data_enable(datapath_t *dp, bool on)
{
    dp->data_enabled = on;
}

bool csr_seal_key_write(datapath_t *dp, const uint8_t run_id[32], const uint8_t key[32], const uint8_t salt[4])
{
    governor_t *g = &dp->gov;
    if (g->seal.valid) {
        return false;                                        /* one per run: a second would start the sequence, and
                                                                with it the nonces, again under the same root */
    }
    slot_fill(&g->seal, key, salt, false, 0);                /* the root: epoch keys are derived from it */
    memcpy(g->seal_run_id, run_id, 32);
    g->seal_sequence    = 0;
    g->seal_epoch_valid = false;
    secure_zero(&g->seal_epoch_key, sizeof g->seal_epoch_key);
    gov_forget_restore_key(g);
    return true;
}

bool csr_unseal_wanted(datapath_t *dp, uint8_t run_id[32])
{
    if (!dp->gov.unseal_wanted) {
        return false;
    }
    memcpy(run_id, dp->gov.unseal_wanted_run_id, 32);
    return true;
}

void csr_unseal_key_write(datapath_t *dp, const uint8_t run_id[32], const uint8_t *key, const uint8_t *salt)
{
    governor_t *g = &dp->gov;
    secure_zero(&g->unseal, sizeof g->unseal);
    gov_forget_restore_key(g);
    if (key != NULL) {
        slot_fill(&g->unseal, key, salt, false, 0);
    }
    g->unseal_refused = key == NULL;
    memcpy(g->unseal_run_id, run_id, 32);
    g->unseal_wanted = false;
}
