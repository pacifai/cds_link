/*
 * fw.h -- the guard's control plane (SPEC/PROTOCOL-guard.md sections 2
 * to 5 and 7): the part that is firmware.
 *
 * It holds the long-term secrets and does everything slow: the HELLO
 * exchange that opens a run, the run's roots and K0, the once-per-era key
 * exchange (core/schedule.c, as the edge link), the hand-over from each key
 * to the next, and the alarms.  It reaches the datapath only through csr.h.
 *
 * Two states:
 *
 *   HELLO   the transmit lane has no key and sends this guard's HELLO.
 *           Once the peer's nonce is heard, the run id and K0 (the bring-up
 *           key) are derived and the receive lane gets its K0.  Once the peer
 *           shows it holds this guard's nonce (its HELLO echoes it, or one of
 *           its cells opens), the transmit lane gets its K0: the run is keyed.
 *   KEYED   eras are counted on the datapath's clock: short ones while this
 *           guard still sends under K0, full ones after.  Each era this guard
 *           publishes an EK (ML-KEM encapsulation key) for the direction it
 *           receives, answers the peer's newest EK with a CT (ciphertext)
 *           that carries the next key of the direction it sends, and arms
 *           that key at the next era boundary once the peer's READY confirms
 *           it.  A key not confirmed within its era gives way to the next.
 *
 * A run ends, and the next begins from a fresh nonce, when the datapath
 * raises a fatal alarm, when the peer's HELLO shows it has started over,
 * when K0 has been in use K0_ERAS_MAX eras, or when an era key has outlived
 * its grace.  Nothing of a run survives into the next.
 *
 * Single-threaded: fw_step() is called from one loop, as often as that loop
 * likes.  Randomness is the caller's.  See fw.c.
 */

#ifndef FW_H
#define FW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "csr.h"
#include "kdf.h"
#include "schedule.h"
#include "session.h"

typedef struct {
    role_t   role;                    /* ROLE_HOST or ROLE_ACCELERATOR                                        */
    uint32_t era_cells;               /* cell times per era                                                   */
    uint32_t bringup_era_cells;       /* cell times per era while this guard sends under K0                   */
    uint32_t grace_eras;              /* eras an era key may be kept when the next is late (GRACE_ERAS_*)     */
    policy_t policy;                  /* loaded into the datapath each run; an accelerator guard reports its hash */
    bool     have_storage_key;        /* accelerator guard: it can seal and restore                           */
    uint8_t  storage_key[32];
    bool     expect_policy;           /* host guard: data flows only once the accelerator guard has reported  */
    uint8_t  expected_policy[POLICY_HASH_BYTES];     /* exactly this policy                                   */
} fw_config_t;

/* What the control plane reports.  Each is counted; softguard logs them. */
typedef enum {
    FW_RUN_START,             /* K0 in place: a run has begun                                              */
    FW_LINK_UP,               /* both directions under era keys: TLPs flow                                 */
    FW_KEY_TX,                /* the transmit lane moved to a new era key                                  */
    FW_KEY_RX,                /* the receive lane was given a new era key                                  */
    FW_STALL,                 /* stall alarm: no peer, or a key is late                                    */
    FW_END_TAG,               /* the run ended: a cell failed its tag                                      */
    FW_END_PROTOCOL,          /*   an authentic cell broke a rule, or control messages overflowed          */
    FW_END_KEY_EXHAUSTED,     /*   the datapath wiped a key at its cell limit                              */
    FW_END_PEER_RESTART,      /*   the peer's HELLO shows a new run                                        */
    FW_END_K0_TOO_LONG,       /*   no era key within K0_ERAS_MAX eras                                      */
    FW_END_KEY_LATE,          /*   an era key outlived its grace: failed closed                            */
    FW_CAP,                   /* readable output is waiting for the cap                                    */
    FW_FILTER,                /* a TLP outside the allow-list was refused                                  */
    FW_UNSEAL,                /* a sealed record offered for restore did not open                          */
    FW_POLICY_MISMATCH,       /* the accelerator guard reported a policy other than the one expected       */
    FW_BAD_MESSAGE,           /* a control message of the wrong size or kind, or a CT that did not decapsulate */
    FW_EVENTS
} fw_event_t;

/** Fills `out` with `length` fresh random bytes; must not fail. */
typedef void (*fw_random_fn)(void *context, uint8_t *out, size_t length);

typedef struct {
    fw_config_t  cfg;
    identity_t   id;                          /* the long-term secrets (session.h)                         */
    datapath_t  *dp;
    fw_random_fn random;
    void        *random_context;
    void       (*on_event)(void *context, fw_event_t event);      /* optional */
    void        *event_context;

    bool         keyed;                       /* the state: HELLO (false) or KEYED                         */
    uint8_t      nonce[HELLO_NONCE_BYTES];
    uint8_t      peer_nonce[HELLO_NONCE_BYTES];
    bool         have_peer_nonce;
    uint8_t      run_id[KDF10_RUN_ID_BYTES];
    uint8_t      root_tx[32], root_rx[32];    /* the roots of the direction this guard sends and receives  */
    schedule_t   schedule;

    uint64_t     hello_since;                 /* cell time this guard began sending its HELLO              */
    uint64_t     era;                         /* own era, 0 when the run was keyed                         */
    uint64_t     era_end;                     /* cell time at which it ends                                */
    bool         tx_era_key;                  /* the transmit lane is past K0                              */
    uint32_t     key_age;                     /* era boundaries the transmit key has been kept through     */
    struct {
        bool     valid;                       /* a next transmit key is in its slot                        */
        bool     ready;                       /* and the peer has confirmed it holds it                    */
        uint64_t id;                          /* the era it was made for                                   */
    } pending;
    bool         link_up;
    bool         have_peer_policy;
    uint8_t      peer_policy[POLICY_HASH_BYTES];

    uint64_t     events[FW_EVENTS];
    uint64_t     runs;                        /* runs keyed since power-on                                 */

    schedule_step_t step;                     /* scratch, kept off the stack: one era's EK and CT          */
    ctrl_msg_t      message;                  /* scratch: the control message being built or read          */
} fw_t;

/**
 * Starts the control plane: ends any run in the datapath, draws a fresh nonce and sets the HELLO
 * going out.
 *
 * `fw` is zeroed first; set fw->on_event after this returns, if wanted.
 *
 * @param fw              the control plane
 * @param cfg             its configuration; copied
 * @param id              the long-term secrets, from session_identity or session_load_keys with
 *                        MODE_PQ1024; copied
 * @param dp              the datapath, already initialized with fw_datapath_config
 * @param random          the source of randomness
 * @param random_context  passed to it
 * @return false if the configuration cannot work (an unknown role, era lengths too short, a key that
 *         would seal more than KEY_CELLS_MAX cells in 1 + grace eras, or a policy policy_check refuses)
 */
bool fw_init(fw_t *fw, const fw_config_t *cfg, const identity_t *id, datapath_t *dp,
             fw_random_fn random, void *random_context);

/**
 * Runs one pass of the control loop: alarms, HELLOs, control messages, requests for an unseal key,
 * and the era clock.
 *
 * @param fw  the control plane
 */
void fw_step(fw_t *fw);

/**
 * Reports an event, ends the run and starts over from a fresh nonce, as a fatal alarm would.
 *
 * @param fw   the control plane
 * @param why  the event to report, normally one of FW_END_*
 */
void fw_restart(fw_t *fw, fw_event_t why);

/**
 * Wipes every secret the control plane holds, by zeroing the whole of `fw`.
 *
 * @param fw  the control plane
 */
void fw_wipe(fw_t *fw);

/**
 * Derives the datapath configuration that goes with a control-plane configuration: the same role
 * and era length, and a key limit of (1 + grace) eras.
 *
 * @param cfg  the control plane's configuration
 * @param out  receives the datapath's
 */
void fw_datapath_config(const fw_config_t *cfg, dp_config_t *out);

/**
 * Names an event, for logs.
 *
 * @param event  the event
 * @return a short name; "?" for a value that is not an event
 */
const char *fw_event_name(fw_event_t event);

#endif /* FW_H */
