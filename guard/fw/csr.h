/*
 * csr.h -- everything firmware may do to the datapath: the register map of
 * SPEC/REGISTERS.md as C calls.
 *
 * In softguard and the tests these calls act on the C model
 * (model/csr.c); in a hardware guard the same header is implemented by
 * register reads and writes.  Firmware (fw.c) sees nothing else of the
 * datapath; that keeps the separation rules of SPEC/PROTOCOL-guard.md
 * section 5:
 *
 *   - a key slot can be written and armed, never read;
 *   - firmware exchanges HELLOs and control messages with the peer's
 *     firmware and nothing else: it cannot send, see or count the content
 *     of a DATA cell;
 *   - the datapath holds cell keys and the per-run seal roots (with the
 *     record keys it derives from them) only: no long-term secret, no
 *     one-time key, no ML-KEM state.
 */

#ifndef CSR_H
#define CSR_H

#include <stdbool.h>
#include <stdint.h>

#include "cell.h"
#include "guard_constants.h"
#include "policy.h"

typedef struct datapath datapath_t;

typedef enum { DIR_TX = 0, DIR_RX = 1 } dir_t;

/* What is fixed when a guard is built or strapped. */
typedef struct {
    uint8_t  role;              /* HELLO_ROLE_HOST or HELLO_ROLE_ACCELERATOR                                  */
    uint32_t era_cells;         /* cell times per era: the governor's release clock divides it                */
    uint64_t key_cells_max;     /* cells one key may seal or open; the lane wipes a key that reaches it,
                                   whatever firmware does: (1 + grace eras) x era_cells                       */
} dp_config_t;

/* STATUS and the two clocks. */
typedef struct {
    uint64_t cell_times;       /* cell times since power-on: the datapath's clock, one per cell sent or sendable */
    uint64_t rx_opened;        /* cells opened since the last restart                                            */
    bool     tx_keyed;         /* the transmit lane has a key: sealed cells are going out, not HELLOs            */
    bool     tx_era_key;       /* and it is an era key                                                           */
    bool     rx_keyed;         /* the receive lane has opened a cell under its current key                       */
    bool     rx_era_key;
    bool     link_up;          /* a policy loaded, data enabled and both lanes on era keys: TLPs are flowing     */
} csr_status_t;

/*
 * Counters: numbers only, so firmware may read them all.  At an accelerator guard, inbound_dropped
 * says how far the accelerator fell behind in taking TLPs, which is the accelerator's to know: firmware
 * must never send it, or anything that follows from it, toward the host (SPEC/PROTOCOL-guard.md 5.3).
 */
typedef struct {
    uint64_t tx_cells, tx_hello, tx_data, tx_ctrl, tx_fill, tx_data_bytes, tx_key_switches;
    uint64_t rx_cells, rx_hello, rx_data, rx_ctrl, rx_fill, rx_data_bytes, rx_key_switches, rx_rejected;
    uint64_t tlps_in, tlps_out, tlps_refused_in, flushed_bytes;
    uint64_t sealed_records, sealed_bytes, readable_tlps, readable_bytes, cap_waits;
    uint64_t filter_refused, unsealed_records, unseal_failures;
    uint64_t inbound_dropped;       /* inbound TLPs lost: the queue toward the accelerator was full (gov_active) */
    uint64_t refusals_dropped;      /* refusals not sent: the queue toward the tunnel was full (gov_active)     */
} csr_counters_t;

/**
 * Reads STATUS, CELL_TIMES and RX_OPENED.
 *
 * @param dp      the datapath
 * @param status  receives them
 */
void csr_status(const datapath_t *dp, csr_status_t *status);

/**
 * Reads the counters.
 *
 * @param dp        the datapath
 * @param counters  receives them
 */
void csr_counters(const datapath_t *dp, csr_counters_t *counters);

/**
 * Reads ALARMS and clears the bits read.
 *
 * @param dp  the datapath
 * @return the ALARM_* bits raised since the last read
 */
uint32_t csr_alarms(datapath_t *dp);

/**
 * RESTART: ends the run.  Every key slot, the seal and unseal keys, the received HELLO, every queued
 * TLP and control message and the flow-control state are wiped; the policy is unloaded and data
 * disabled; the transmit lane goes back to sending the HELLO.  The governor's bucket and clock are
 * kept: the cap holds across runs.
 *
 * @param dp  the datapath
 */
void csr_restart(datapath_t *dp);

/**
 * HELLO_TX: sets what the transmit lane sends while it has no key.
 *
 * @param dp     the datapath
 * @param hello  the HELLO; copied
 */
void csr_hello_set(datapath_t *dp, const hello_t *hello);

/**
 * HELLO_RX: takes the newest HELLO received since the last read.
 *
 * @param dp     the datapath
 * @param hello  receives it
 * @return true if there was one
 */
bool csr_hello_recv(datapath_t *dp, hello_t *hello);

/**
 * SLOT_TX, SLOT_RX: fills a lane's next key slot, replacing what it held.  The receive lane starts
 * using it when the peer's cells flip their epoch bit; the transmit lane when armed.
 *
 * @param dp       the datapath
 * @param dir      the lane
 * @param key      the 32-byte cell key
 * @param salt     its 4-byte nonce salt
 * @param era_key  true for an era key; false for K0, under which no DATA cell is sent or accepted
 */
void csr_slot_write(datapath_t *dp, dir_t dir, const uint8_t key[32], const uint8_t salt[4], bool era_key);

/**
 * SLOT_ARM: from the next cell on, the transmit lane uses its next key.  The epoch bit flips, the
 * key's cell count restarts (the run's cell counter does not), the old key is wiped and the next
 * slot is free again.  Without a next key it does nothing.
 *
 * @param dp  the datapath
 */
void csr_slot_arm(datapath_t *dp);

/**
 * CTRL_TX: queues one control message for the peer's firmware.
 *
 * @param dp   the datapath
 * @param msg  the message; copied
 * @return false if the queue is full (CTRL_QUEUE_SLOTS) or the message is too long
 */
bool csr_ctrl_send(datapath_t *dp, const ctrl_msg_t *msg);

/**
 * CTRL_RX: takes the oldest control message received.
 *
 * @param dp   the datapath
 * @param msg  receives it
 * @return true if there was one
 */
bool csr_ctrl_recv(datapath_t *dp, ctrl_msg_t *msg);

/**
 * POLICY: loads the policy for this run.  One per run: how inbound TLPs are judged and credited
 * depends on it, so it cannot change while TLPs are on their way.  RESTART unloads it.
 *
 * @param dp      the datapath
 * @param policy  the policy; copied
 * @return false, loading nothing, if policy_check() refuses it or this run has one already
 */
bool csr_policy_load(datapath_t *dp, const policy_t *policy);

/**
 * DATA_ENABLE: lets TLPs flow, or stops them.  They flow only while a policy is loaded and both lanes
 * are on era keys as well; RESTART disables data.
 *
 * @param dp  the datapath
 * @param on  true to enable
 */
void csr_data_enable(datapath_t *dp, bool on);

/**
 * SEAL_KEY: sets this run's seal root (accelerator guard).  The datapath derives from it the key of
 * each epoch of 2^SEAL_EPOCH_SHIFT records and seals each record under its epoch's key.  One per run:
 * the record sequence number starts at 0 with the root, so a second write would repeat nonces under
 * it.  RESTART wipes it.
 *
 * @param dp      the datapath
 * @param run_id  the run, written into each record so a restore can find its root
 * @param key     the 32-byte seal root
 * @param salt    its 4-byte nonce salt
 * @return false, changing nothing, if this run has a seal root already
 */
bool csr_seal_key_write(datapath_t *dp, const uint8_t run_id[32], const uint8_t key[32], const uint8_t salt[4]);

/**
 * UNSEAL_WANTED: tells whether a sealed record of another run is waiting to be restored.  It stays
 * set until UNSEAL_KEY answers it.
 *
 * @param dp      the datapath
 * @param run_id  receives the run whose seal root is needed
 * @return true if one is waiting
 */
bool csr_unseal_wanted(datapath_t *dp, uint8_t run_id[32]);

/**
 * UNSEAL_KEY: answers UNSEAL_WANTED, replacing any earlier unseal root.
 *
 * @param dp      the datapath
 * @param run_id  the run the root belongs to
 * @param key     the run's 32-byte seal root, or NULL if this guard cannot derive it: that run's
 *                records are then refused
 * @param salt    its 4-byte nonce salt; ignored when `key` is NULL
 */
void csr_unseal_key_write(datapath_t *dp, const uint8_t run_id[32], const uint8_t *key, const uint8_t *salt);

#endif /* CSR_H */
