/*
 * datapath.c -- see datapath.h.  The cell scheduler, the two lanes of keys,
 * packing and unpacking of inner TLPs, and flow control across the tunnel.
 */

#include <string.h>

#include "bytes.h"
#include "datapath.h"

/* ------------------------------------------------------------------------ */
/* Lanes                                                                    */
/* ------------------------------------------------------------------------ */

static void lane_reset(lane_t *lane)
{
    secure_zero(lane, sizeof *lane);
    lane->epoch = 1;
}

/*
 * `next` becomes the key in use.  The old key is overwritten: with in-order delivery no cell under it is
 * still to come.  The key's cell count restarts; the run's position does not.
 */
static void lane_switch(lane_t *lane)
{
    lane->cur = lane->next;
    secure_zero(&lane->next, sizeof lane->next);
    lane->epoch  ^= 1;
    lane->counter = 0;
}

void dp_tx_switch(datapath_t *dp)
{
    if (dp->tx.next.valid) {
        lane_switch(&dp->tx);
        dp->n.tx_key_switches++;
    }
}

/* The receive lane's run is over: wipe its keys and accept nothing more until RESTART. */
static void rx_end_run(datapath_t *dp, uint32_t alarm)
{
    lane_reset(&dp->rx);
    dp->rx.dead = true;
    dp->alarms |= alarm;
}

bool dp_link_up(const datapath_t *dp)
{
    return dp->data_enabled && dp->gov.loaded && !dp->rx.dead
        && dp->tx.cur.valid && dp->tx.cur.era_key
        && dp->rx.cur.valid && dp->rx.cur.era_key;
}

void dp_restart(datapath_t *dp)
{
    dp->n.flushed_bytes += dp->to_tunnel.used + dp->from_tunnel.used + dp->assembly_have + dp->gov.held.used;
    lane_reset(&dp->tx);
    lane_reset(&dp->rx);
    dp->data_enabled = false;
    secure_zero(&dp->hello_rx, sizeof dp->hello_rx);
    dp->hello_rx_valid = false;
    secure_zero(dp->ctrl_tx, sizeof dp->ctrl_tx);
    secure_zero(dp->ctrl_rx, sizeof dp->ctrl_rx);
    dp->ctrl_tx_head = dp->ctrl_tx_count = dp->ctrl_rx_head = dp->ctrl_rx_count = 0;
    dp->tx_credit      = RX_WINDOW_BYTES;
    dp->rx_outstanding = 0;
    dp->credit_owed    = 0;
    byteq_clear(&dp->to_tunnel);
    byteq_clear(&dp->from_tunnel);
    dp->pack_remaining = 0;
    secure_zero(dp->assembly, sizeof dp->assembly);
    dp->assembly_have = dp->assembly_need = 0;
    dp->rx_opened = 0;
    gov_restart(dp);
}

void dp_init(datapath_t *dp, const dp_config_t *cfg)
{
    memset(dp, 0, sizeof *dp);
    dp->cfg = *cfg;
    dp_restart(dp);
    dp->n.flushed_bytes = 0;
}

/* ------------------------------------------------------------------------ */
/* Transmit                                                                 */
/* ------------------------------------------------------------------------ */

/*
 * The credit this cell returns, in whole units: what the local side has taken since the last cell or,
 * where gov_active(), what arrived (dp_pop_tlp says why).
 */
static uint8_t take_credit(datapath_t *dp)
{
    size_t units = dp->credit_owed / CREDIT_UNIT_BYTES;
    if (units > 255) {
        units = 255;
    }
    dp->credit_owed    -= units * CREDIT_UNIT_BYTES;
    dp->rx_outstanding -= units * CREDIT_UNIT_BYTES;
    return (uint8_t)units;
}

/* Fills a DATA cell from to_tunnel, as far as the far guard's credit allows.  False if nothing can go. */
static bool pack(datapath_t *dp, cell_plain_t *cell)
{
    size_t n = dp->to_tunnel.used;
    if (n > CELL_BODY_BYTES) {
        n = CELL_BODY_BYTES;
    }
    if (n > (dp->tx_credit & ~(size_t)3)) {
        n = dp->tx_credit & ~(size_t)3;
    }
    if (n == 0) {
        return false;
    }
    memset(cell, 0, sizeof *cell);
    cell->type       = CELL_DATA;
    cell->used_words = (uint16_t)(n / 4);
    cell->first_tlp  = dp->pack_remaining < n ? (uint16_t)(dp->pack_remaining / 4) : CELL_NO_TLP;

    /* Walk the TLPs that begin in these n bytes, to know how much of the last one is left for the next cell. */
    size_t at = dp->pack_remaining;
    while (at < n) {
        uint8_t first[4];
        byteq_peek(&dp->to_tunnel, at, first, 4);
        at += tlp_total_bytes(first);                    /* never 0: dp_push_tlp checked every TLP queued */
    }
    dp->pack_remaining = at - n;

    byteq_peek(&dp->to_tunnel, 0, cell->body, n);
    byteq_drop(&dp->to_tunnel, n);
    dp->tx_credit -= n;
    dp->n.tx_data_bytes += n;
    return true;
}

bool dp_tx_cell(datapath_t *dp, uint8_t out[CELL_WIRE_BYTES])
{
    lane_t *lane = &dp->tx;
    bool    sent = false;

    dp->cell_times++;
    gov_tick(dp);

    if (lane->cur.valid && lane->counter >= dp->cfg.key_cells_max) {
        lane_reset(lane);                                /* firmware did not replace the key in time */
        dp->alarms |= ALARM_KEY_EXHAUSTED;
    }

    if (!lane->cur.valid) {
        if (dp->hello_tx_valid) {
            cell_hello(&dp->hello_tx, out);
            dp->n.tx_hello++;
            sent = true;
        }
    } else {
        cell_plain_t cell;
        uint8_t      credit = take_credit(dp);
        if (dp->ctrl_tx_count > 0) {
            ctrl_to_cell(&dp->ctrl_tx[dp->ctrl_tx_head], credit, &cell);
            secure_zero(&dp->ctrl_tx[dp->ctrl_tx_head], sizeof dp->ctrl_tx[0]);
            dp->ctrl_tx_head = (dp->ctrl_tx_head + 1) % CTRL_QUEUE_SLOTS;
            dp->ctrl_tx_count--;
            dp->n.tx_ctrl++;
        } else if (dp_link_up(dp) && pack(dp, &cell)) {
            cell.credit = credit;
            dp->n.tx_data++;
        } else {
            memset(&cell, 0, sizeof cell);
            cell.type      = CELL_FILL;
            cell.first_tlp = CELL_NO_TLP;
            cell.credit    = credit;
            dp->n.tx_fill++;
        }
        cell_seal(&lane->cur, lane->position, &cell, out);
        lane->counter++;
        lane->position++;
        secure_zero(&cell, sizeof cell);
        sent = true;
    }
    if (sent) {
        dp->n.tx_cells++;
    }
    return sent;
}

/* ------------------------------------------------------------------------ */
/* Receive                                                                  */
/* ------------------------------------------------------------------------ */

/*
 * One inbound TLP is complete.  Where gov_active() it is judged now, on arrival, so a refusal depends on
 * the host's traffic alone, never on when the accelerator takes its TLPs.  Its credit has already gone
 * back, so room is not certain: a kept TLP that finds none is lost, unanswered.
 */
static void arrived(datapath_t *dp, const uint8_t *tlp, size_t length)
{
    if (gov_active(dp)) {
        if (!gov_arrival(dp, tlp, length)) {
            return;
        }
        if (byteq_room(&dp->from_tunnel) < length) {
            dp->n.inbound_dropped++;
            return;
        }
    }
    /* Elsewhere room is certain: what from_tunnel holds is part of rx_outstanding, which the window bounds. */
    byteq_put(&dp->from_tunnel, tlp, length);
}

/*
 * Takes the inner TLP bytes of one DATA cell.  False if the cell breaks the framing or flow-control
 * rules, which an honest far guard never does.
 */
static bool unpack(datapath_t *dp, const cell_plain_t *cell)
{
    size_t   n       = 4 * (size_t)cell->used_words;
    size_t   missing = dp->assembly_need - dp->assembly_have;       /* of a TLP begun in an earlier cell */
    uint16_t expect  = missing < n ? (uint16_t)(missing / 4) : CELL_NO_TLP;

    if (cell->first_tlp != expect || dp->rx_outstanding + n > RX_WINDOW_BYTES) {
        return false;
    }
    dp->rx_outstanding += n;
    dp->n.rx_data_bytes += n;
    if (gov_active(dp)) {
        dp->credit_owed += n;                            /* returned on arrival, every byte: see dp_pop_tlp */
    }

    size_t at = 0;
    while (at < n) {
        if (dp->assembly_have == 0) {
            unsigned total = tlp_total_bytes(cell->body + at);
            if (total == 0) {
                return false;
            }
            dp->assembly_need = total;
        }
        size_t take = dp->assembly_need - dp->assembly_have;
        if (take > n - at) {
            take = n - at;
        }
        memcpy(dp->assembly + dp->assembly_have, cell->body + at, take);
        dp->assembly_have += take;
        at += take;
        if (dp->assembly_have == dp->assembly_need) {
            arrived(dp, dp->assembly, dp->assembly_need);
            dp->assembly_have = dp->assembly_need = 0;
        }
    }
    return true;
}

void dp_rx_cell(datapath_t *dp, const uint8_t in[CELL_WIRE_BYTES])
{
    lane_t  *lane = &dp->rx;
    unsigned flags;

    dp->n.rx_cells++;
    if (cell_flags(in, &flags) && (flags & CELL_FLAG_HELLO) != 0) {
        hello_t hello;
        if (cell_hello_parse(in, &hello) && hello.role != dp->cfg.role) {
            dp->hello_rx       = hello;
            dp->hello_rx_valid = true;
            dp->n.rx_hello++;
        } else {
            dp->n.rx_rejected++;
        }
        return;
    }

    /* A sealed cell: under the key in use, or the first under the next key. */
    const key_slot_t *slot      = NULL;
    uint64_t          counter   = 0;
    bool              switching = false;
    cell_plain_t      cell;
    cell_status_t     status    = CELL_NOT_A_CELL;

    if (!lane->dead && cell_flags(in, &flags)) {
        unsigned epoch = flags & CELL_FLAG_EPOCH;
        if (lane->cur.valid && epoch == lane->epoch) {
            if (lane->counter >= dp->cfg.key_cells_max) {
                dp->n.rx_rejected++;
                rx_end_run(dp, ALARM_KEY_EXHAUSTED);     /* the far guard went past the key's limit */
                return;
            }
            slot    = &lane->cur;
            counter = lane->position;
        } else if (lane->next.valid && epoch == (lane->epoch ^ 1u)) {
            slot      = &lane->next;
            counter   = lane->position;     /* not 0: a cell dropped before the change makes this one fail */
            switching = true;
        }
    }
    if (slot != NULL) {
        status = cell_open(slot, counter, in, &cell);
    }
    if (status == CELL_NOT_A_CELL || status == CELL_BAD_TAG) {
        /*
         * Before a run is established this is expected (the far guard may still be in its last
         * run) and costs nothing.  After, it means a cell was lost, repeated, moved or altered.
         */
        dp->n.rx_rejected++;
        if (lane->established) {
            rx_end_run(dp, ALARM_TAG);
        }
        return;
    }
    if (status == CELL_MALFORMED) {
        rx_end_run(dp, ALARM_PROTOCOL);
        return;
    }

    if (switching) {
        lane_switch(lane);
        dp->n.rx_key_switches++;
    }
    lane->counter++;
    lane->position++;
    lane->established = true;
    dp->rx_opened++;

    dp->tx_credit += (size_t)cell.credit * CREDIT_UNIT_BYTES;
    bool ok = dp->tx_credit <= RX_WINDOW_BYTES;          /* more credit than was ever granted */

    if (ok && cell.type == CELL_DATA) {
        /*
         * No DATA under K0 (the bring-up key), nor before this run's policy is loaded, since the policy
         * decides how inbound TLPs are judged and credited.  Honest guards never break the second rule:
         * firmware loads the policy before it writes any era key.
         */
        dp->n.rx_data++;
        ok = lane->cur.era_key && dp->gov.loaded && unpack(dp, &cell);
    } else if (ok && cell.type == CELL_CTRL) {
        dp->n.rx_ctrl++;
        if (dp->ctrl_rx_count == CTRL_QUEUE_SLOTS) {
            secure_zero(&cell, sizeof cell);
            rx_end_run(dp, ALARM_CTRL_OVERFLOW);
            return;
        }
        ok = ctrl_from_cell(&cell, &dp->ctrl_rx[(dp->ctrl_rx_head + dp->ctrl_rx_count) % CTRL_QUEUE_SLOTS]);
        if (ok) {
            dp->ctrl_rx_count++;
        }
    } else if (ok) {
        dp->n.rx_fill++;
    }
    secure_zero(&cell, sizeof cell);
    if (!ok) {
        rx_end_run(dp, ALARM_PROTOCOL);
    }
}

/* ------------------------------------------------------------------------ */
/* The local side                                                           */
/* ------------------------------------------------------------------------ */

bool dp_push_tlp(datapath_t *dp, const uint8_t *tlp, size_t length)
{
    tlp_info_t info;
    if (!dp_link_up(dp) || !tlp_parse(tlp, length, &info)) {
        dp->n.tlps_refused_in++;
        return false;
    }
    if (gov_active(dp)) {
        if (!gov_submit(dp, tlp, &info)) {
            return false;
        }
    } else {
        if (byteq_room(&dp->to_tunnel) < length) {
            return false;
        }
        byteq_put(&dp->to_tunnel, tlp, length);
    }
    dp->n.tlps_in++;
    return true;
}

/*
 * Flow control toward the local side comes in two kinds (SPEC/PROTOCOL-guard.md 5.3):
 *
 *   lossless   credit goes back to the far guard when the local side takes a TLP, so a local side that
 *              stops taking stops the far guard, and through it the far side.  At a host guard, and at
 *              any guard without a guarded policy.
 *   on arrival where gov_active(): credit for every byte goes back as it arrives (unpack), and what the
 *              accelerator has not taken when the queue is full is lost (arrived).  Lossless flow
 *              control there would let the accelerator signal the host by when it takes TLPs: by
 *              holding back the host's writes, which the host sees as its own writes stalling.
 */
size_t dp_pop_tlp(datapath_t *dp, uint8_t out[TLP_BYTES_MAX])
{
    uint8_t tlp[TLP_BYTES_MAX];

    while (dp_link_up(dp) && dp->from_tunnel.used != 0) {      /* a run that has ended delivers nothing more */
        uint8_t    first[4];
        tlp_info_t info;
        size_t     out_len = 0;

        byteq_peek(&dp->from_tunnel, 0, first, 4);
        size_t length = tlp_total_bytes(first);          /* never 0: unpack checked it */
        byteq_peek(&dp->from_tunnel, 0, tlp, length);
        tlp_parse(tlp, length, &info);

        gov_verdict_t verdict = gov_inbound(dp, tlp, &info, out, &out_len);
        if (verdict == GOV_WAIT) {
            secure_zero(tlp, sizeof tlp);
            return 0;
        }
        byteq_drop(&dp->from_tunnel, length);
        if (!gov_active(dp)) {
            dp->credit_owed += length;
        }
        if (verdict == GOV_DROP) {
            continue;
        }
        if (verdict == GOV_PASS) {
            memcpy(out, tlp, length);
            out_len = length;
        }
        dp->n.tlps_out++;
        secure_zero(tlp, sizeof tlp);
        return out_len;
    }
    secure_zero(tlp, sizeof tlp);                          /* a TLP that was dropped, if the queue ended on one */
    return 0;
}
