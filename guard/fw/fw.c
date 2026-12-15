/*
 * fw.c -- see fw.h.
 */

#include <string.h>

#include "bytes.h"
#include "fw.h"

static const char *const EVENT_NAMES[FW_EVENTS] = {
    [FW_RUN_START]         = "run started (K0)",
    [FW_LINK_UP]           = "link up (era keys both ways)",
    [FW_KEY_TX]            = "new transmit key",
    [FW_KEY_RX]            = "new receive key",
    [FW_STALL]             = "STALL ALARM",
    [FW_END_TAG]           = "TAG ALARM: run ended",
    [FW_END_PROTOCOL]      = "PROTOCOL ALARM: run ended",
    [FW_END_KEY_EXHAUSTED] = "KEY LIMIT ALARM: run ended",
    [FW_END_PEER_RESTART]  = "peer restarted: run ended",
    [FW_END_K0_TOO_LONG]   = "no era key in time: run ended",
    [FW_END_KEY_LATE]      = "era key outlived its grace: failed closed, run ended",
    [FW_CAP]               = "cap reached: readable output waiting",
    [FW_FILTER]            = "FILTER ALARM: a TLP outside the allow-list was refused",
    [FW_UNSEAL]            = "a sealed record offered for restore did not open",
    [FW_POLICY_MISMATCH]   = "POLICY ALARM: the accelerator guard reported an unexpected policy",
    [FW_BAD_MESSAGE]       = "a control message was refused",
};

const char *fw_event_name(fw_event_t event)
{
    return event < FW_EVENTS ? EVENT_NAMES[event] : "?";
}

static void report(fw_t *fw, fw_event_t event)
{
    fw->events[event]++;
    if (fw->on_event != NULL) {
        fw->on_event(fw->event_context, event);
    }
}

static uint64_t now(const fw_t *fw)
{
    csr_status_t status;
    csr_status(fw->dp, &status);
    return status.cell_times;
}

/* Eras a run may spend under K0: K0_ERAS_MAX, and never more cells than one full era. */
static uint32_t k0_eras_max(const fw_t *fw)
{
    uint32_t fit = fw->cfg.era_cells / fw->cfg.bringup_era_cells;
    return fit < K0_ERAS_MAX ? fit : K0_ERAS_MAX;
}

/* The HELLO_ROLE_* value of a core role_t. */
static uint8_t hello_role(role_t role)
{
    return role == ROLE_HOST ? HELLO_ROLE_HOST : HELLO_ROLE_ACCELERATOR;
}

void fw_datapath_config(const fw_config_t *cfg, dp_config_t *out)
{
    out->role          = hello_role(cfg->role);
    out->era_cells     = cfg->era_cells;
    out->key_cells_max = (1 + (uint64_t)cfg->grace_eras) * cfg->era_cells;
}

/* ------------------------------------------------------------------------ */
/* HELLO: opening a run                                                     */
/* ------------------------------------------------------------------------ */

static void send_hello(fw_t *fw)
{
    hello_t hello;
    memset(&hello, 0, sizeof hello);
    hello.role = hello_role(fw->cfg.role);
    memcpy(hello.nonce, fw->nonce, HELLO_NONCE_BYTES);
    hello.have_peer = fw->have_peer_nonce;
    if (hello.have_peer) {
        memcpy(hello.echo, fw->peer_nonce, HELLO_NONCE_BYTES);
    }
    csr_hello_set(fw->dp, &hello);
}

/* Forgets the run, in the datapath and here, and offers a new one under a fresh nonce. */
static void begin_hello(fw_t *fw)
{
    csr_restart(fw->dp);
    schedule_wipe(&fw->schedule);
    secure_zero(fw->run_id, sizeof fw->run_id);
    secure_zero(fw->root_tx, sizeof fw->root_tx);
    secure_zero(fw->root_rx, sizeof fw->root_rx);
    secure_zero(&fw->step, sizeof fw->step);
    secure_zero(&fw->message, sizeof fw->message);
    memset(&fw->pending, 0, sizeof fw->pending);
    fw->keyed            = false;
    fw->have_peer_nonce  = false;
    fw->tx_era_key       = false;
    fw->key_age          = 0;
    fw->era              = 0;
    fw->link_up          = false;
    fw->have_peer_policy = false;

    fw->random(fw->random_context, fw->nonce, HELLO_NONCE_BYTES);
    send_hello(fw);
    fw->hello_since = now(fw);
}

/* The peer's nonce is known: the run id, the two roots, and K0 for the direction this guard receives. */
static void derive_run(fw_t *fw)
{
    bool    host = fw->cfg.role == ROLE_HOST;
    uint8_t key[32], salt[KDF10_CELL_SALT_BYTES];

    memcpy(fw->run_id, host ? fw->nonce : fw->peer_nonce, HELLO_NONCE_BYTES);
    memcpy(fw->run_id + HELLO_NONCE_BYTES, host ? fw->peer_nonce : fw->nonce, HELLO_NONCE_BYTES);
    kdf10_root(fw->id.psk, fw->run_id, fw->id.static_ss,
               host ? KDF10_HOST_TO_ACCELERATOR : KDF10_ACCELERATOR_TO_HOST, fw->root_tx);
    kdf10_root(fw->id.psk, fw->run_id, fw->id.static_ss,
               host ? KDF10_ACCELERATOR_TO_HOST : KDF10_HOST_TO_ACCELERATOR, fw->root_rx);

    kdf10_cell_key(fw->root_rx, ZERO32, key, salt);
    csr_slot_write(fw->dp, DIR_RX, key, salt, false);
    secure_zero(key, sizeof key);
}

/* Queues a control message whose payload is a big-endian era number followed by `length` bytes (an EK or CT). */
static bool send_numbered(fw_t *fw, uint8_t type, uint64_t number, const uint8_t *bytes, size_t length)
{
    ctrl_msg_t *m = &fw->message;
    memset(m, 0, sizeof *m);
    m->type   = type;
    m->length = (uint16_t)(8 + length);
    store_u64_be(m->payload, number);
    memcpy(m->payload + 8, bytes, length);
    return csr_ctrl_send(fw->dp, m);
}

/* One era's exchange: a fresh EK for the direction this guard receives, and a CT if the peer's EK is held. */
static void prepare_era(fw_t *fw)
{
    uint8_t keygen[EX_SEEDS_MAX][32], encaps[EX_SEEDS_MAX][32];
    uint8_t key[32], salt[KDF10_CELL_SALT_BYTES];

    fw->random(fw->random_context, (uint8_t *)keygen, sizeof keygen);
    fw->random(fw->random_context, (uint8_t *)encaps, sizeof encaps);
    schedule_retire(&fw->schedule, fw->era);
    if (schedule_prepare(&fw->schedule, fw->era, (const uint8_t (*)[32])keygen, (const uint8_t (*)[32])encaps,
                         &fw->step)) {
        (void)send_numbered(fw, CTRL_EK, fw->era, fw->step.ek, fw->step.ek_len);

        /*
         * One key in flight.  A next key the peer has confirmed (READY) waits for its boundary; one
         * still unconfirmed (its CT came too late, or is still on its way) gives way to this era's.
         */
        if (fw->step.have_next && !(fw->pending.valid && fw->pending.ready)) {
            if (send_numbered(fw, CTRL_CT, fw->era + 1, fw->step.ct_next, fw->step.ct_next_len)) {
                kdf10_cell_key(fw->root_tx, fw->step.next_ss, key, salt);
                csr_slot_write(fw->dp, DIR_TX, key, salt, true);
                fw->pending.valid = true;
                fw->pending.ready = false;
                fw->pending.id    = fw->era + 1;
            }
        }
    }
    secure_zero(keygen, sizeof keygen);
    secure_zero(encaps, sizeof encaps);
    secure_zero(key, sizeof key);
    secure_zero(&fw->step, sizeof fw->step);
    secure_zero(&fw->message, sizeof fw->message);
}

/* The peer holds this guard's nonce: K0 for the direction this guard sends, and the run is keyed. */
static void become_keyed(fw_t *fw)
{
    uint8_t     key[32], salt[KDF10_CELL_SALT_BYTES];
    ctrl_msg_t *m = &fw->message;

    kdf10_cell_key(fw->root_tx, ZERO32, key, salt);
    csr_slot_write(fw->dp, DIR_TX, key, salt, false);
    csr_slot_arm(fw->dp);

    schedule_init(&fw->schedule, MODE_PQ1024, &fw->id.ex);
    (void)csr_policy_load(fw->dp, &fw->cfg.policy);             /* checked in fw_init */
    if (fw->cfg.role == ROLE_ACCELERATOR) {
        if (fw->cfg.have_storage_key) {
            kdf10_seal_key(fw->cfg.storage_key, fw->run_id, key, salt);
            (void)csr_seal_key_write(fw->dp, fw->run_id, key, salt);    /* the run's first: a restart came before */
        }
        memset(m, 0, sizeof *m);
        m->type   = CTRL_POLICY;
        m->length = POLICY_HASH_BYTES;
        policy_hash(&fw->cfg.policy, m->payload);
        (void)csr_ctrl_send(fw->dp, m);
    }
    csr_data_enable(fw->dp, !fw->cfg.expect_policy);
    secure_zero(key, sizeof key);

    fw->keyed      = true;
    fw->runs++;
    fw->era        = 0;
    fw->key_age    = 0;
    fw->tx_era_key = false;
    fw->era_end    = now(fw) + fw->cfg.bringup_era_cells;
    report(fw, FW_RUN_START);
    prepare_era(fw);
}

static void on_hello(fw_t *fw, const hello_t *hello)
{
    bool same = fw->have_peer_nonce && memcmp(hello->nonce, fw->peer_nonce, HELLO_NONCE_BYTES) == 0;

    if (fw->keyed) {
        if (same) {
            return;                              /* of this run: sent before the peer was keyed */
        }
        fw_restart(fw, FW_END_PEER_RESTART);     /* the peer has started over; its nonce belongs to the next run */
    }
    if (!same) {
        memcpy(fw->peer_nonce, hello->nonce, HELLO_NONCE_BYTES);
        fw->have_peer_nonce = true;
        derive_run(fw);
        send_hello(fw);                          /* now echoing the peer's nonce */
    }
    if (hello->have_peer && memcmp(hello->echo, fw->nonce, HELLO_NONCE_BYTES) == 0) {
        become_keyed(fw);
    }
}

/* ------------------------------------------------------------------------ */
/* KEYED: control messages and the era clock                                */
/* ------------------------------------------------------------------------ */

static void on_ctrl(fw_t *fw, ctrl_msg_t *m)
{
    size_t  ek_len = exchange_ek_bytes(MODE_PQ1024), ct_len = exchange_ct_bytes(MODE_PQ1024);
    uint8_t ss[32], key[32], salt[KDF10_CELL_SALT_BYTES];
    bool    ok = false;

    switch (m->type) {
    case CTRL_EK:
        ok = m->length == 8 + ek_len;
        if (ok) {
            schedule_on_peer_ek(&fw->schedule, fw->run_id, load_u64_be(m->payload), m->payload + 8, ek_len);
        }
        break;
    case CTRL_CT:
        ok = m->length == 16 + ct_len && schedule_on_peer_ct(&fw->schedule, m->payload + 8, 8 + ct_len, ss);
        if (ok) {
            kdf10_cell_key(fw->root_rx, ss, key, salt);
            csr_slot_write(fw->dp, DIR_RX, key, salt, true);
            m->type   = CTRL_READY;                              /* the reply names the same key: payload[0..8) */
            m->length = 8;
            (void)csr_ctrl_send(fw->dp, m);
            report(fw, FW_KEY_RX);
        }
        break;
    case CTRL_READY:
        ok = m->length == 8;
        if (ok && fw->pending.valid && load_u64_be(m->payload) == fw->pending.id) {
            fw->pending.ready = true;
        }
        break;
    case CTRL_POLICY:
        ok = m->length == POLICY_HASH_BYTES && fw->cfg.role == ROLE_HOST;
        if (ok) {
            memcpy(fw->peer_policy, m->payload, POLICY_HASH_BYTES);
            fw->have_peer_policy = true;
            if (fw->cfg.expect_policy) {
                if (ct_equal(fw->peer_policy, fw->cfg.expected_policy, POLICY_HASH_BYTES)) {
                    csr_data_enable(fw->dp, true);
                } else {
                    report(fw, FW_POLICY_MISMATCH);
                }
            }
        }
        break;
    default:
        break;
    }
    if (!ok) {
        report(fw, FW_BAD_MESSAGE);
    }
    secure_zero(ss, sizeof ss);
    secure_zero(key, sizeof key);
}

/* The current era is over: move to the next key if it is ready, and start the next era's exchange. */
static void era_boundary(fw_t *fw, uint64_t cell_time)
{
    if (fw->pending.valid && fw->pending.ready) {
        csr_slot_arm(fw->dp);
        memset(&fw->pending, 0, sizeof fw->pending);
        fw->tx_era_key = true;
        fw->key_age    = 0;
        report(fw, FW_KEY_TX);
    } else {
        fw->key_age++;
        if (!fw->tx_era_key) {
            if (fw->key_age == 2) {
                report(fw, FW_STALL);                            /* two short eras is the normal bring-up */
            }
            if (fw->key_age >= k0_eras_max(fw)) {
                fw_restart(fw, FW_END_K0_TOO_LONG);
                return;
            }
        } else {
            if (fw->key_age == 1) {
                report(fw, FW_STALL);                            /* the first miss */
            }
            if (fw->key_age > fw->cfg.grace_eras) {
                fw_restart(fw, FW_END_KEY_LATE);
                return;
            }
        }
    }
    fw->era++;
    fw->era_end = cell_time + (fw->tx_era_key ? fw->cfg.era_cells : fw->cfg.bringup_era_cells);
    prepare_era(fw);
}

void fw_step(fw_t *fw)
{
    datapath_t  *dp = fw->dp;
    csr_status_t status;
    hello_t      hello;
    uint8_t      run_id[KDF10_RUN_ID_BYTES];

    uint32_t alarms = csr_alarms(dp);
    if (alarms & ALARM_CAP) {
        report(fw, FW_CAP);
    }
    if (alarms & ALARM_FILTER) {
        report(fw, FW_FILTER);
    }
    if (alarms & ALARM_UNSEAL) {
        report(fw, FW_UNSEAL);
    }
    if (alarms & ALARM_FATAL) {
        fw_restart(fw, (alarms & ALARM_TAG) ? FW_END_TAG
                     : (alarms & ALARM_KEY_EXHAUSTED) ? FW_END_KEY_EXHAUSTED : FW_END_PROTOCOL);
        return;
    }

    csr_status(dp, &status);
    if (!fw->keyed && fw->have_peer_nonce && status.rx_opened > 0) {
        become_keyed(fw);                        /* a cell of the peer's opened under K0: it holds our nonce */
    }
    if (csr_hello_recv(dp, &hello)) {
        on_hello(fw, &hello);
    }
    if (!fw->keyed) {
        if (status.cell_times - fw->hello_since >= (uint64_t)STALL_ERAS * fw->cfg.bringup_era_cells) {
            report(fw, FW_STALL);                /* nobody answers */
            fw->hello_since = status.cell_times;
        }
        return;
    }

    while (fw->keyed && csr_ctrl_recv(dp, &fw->message)) {
        on_ctrl(fw, &fw->message);
    }
    if (csr_unseal_wanted(dp, run_id)) {
        uint8_t key[32], salt[KDF10_CELL_SALT_BYTES];
        if (fw->cfg.have_storage_key) {
            kdf10_seal_key(fw->cfg.storage_key, run_id, key, salt);
            csr_unseal_key_write(dp, run_id, key, salt);
        } else {
            csr_unseal_key_write(dp, run_id, NULL, NULL);
        }
        secure_zero(key, sizeof key);
    }

    csr_status(dp, &status);
    if (status.cell_times >= fw->era_end) {
        era_boundary(fw, status.cell_times);
    }
    if (fw->keyed && status.link_up && !fw->link_up) {
        fw->link_up = true;
        report(fw, FW_LINK_UP);
    }
}

void fw_restart(fw_t *fw, fw_event_t why)
{
    report(fw, why);
    begin_hello(fw);
}

bool fw_init(fw_t *fw, const fw_config_t *cfg, const identity_t *id, datapath_t *dp,
             fw_random_fn random, void *random_context)
{
    memset(fw, 0, sizeof *fw);
    if ((cfg->role != ROLE_HOST && cfg->role != ROLE_ACCELERATOR)
        || cfg->bringup_era_cells < 2 * CTRL_QUEUE_SLOTS
        || cfg->era_cells / cfg->bringup_era_cells < 3
        || (1 + (uint64_t)cfg->grace_eras) * cfg->era_cells > KEY_CELLS_MAX
        || policy_check(&cfg->policy, cfg->era_cells) != NULL) {
        return false;
    }
    fw->cfg            = *cfg;
    fw->id             = *id;
    fw->dp             = dp;
    fw->random         = random;
    fw->random_context = random_context;
    begin_hello(fw);
    return true;
}

void fw_wipe(fw_t *fw)
{
    secure_zero(fw, sizeof *fw);
}
