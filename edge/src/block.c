/*
 * block.c -- erasure-coded blocks.  See block.h.
 *
 * Sending (tx_block_*): the block's k source rows are filled from the stream
 * at the block's start; each source's contribution to the r repair rows is
 * folded in (rs_encode_add) at the tick that source is sent, so the work is
 * spread evenly over the block and the repairs are ready before the first
 * repair tick.
 *
 * Receiving (rx_window_*): a ring of WINDOW_BLOCKS slots holds the symbols
 * that have arrived.  Block b lives in slots[b % WINDOW_BLOCKS].  Delivery is
 * strictly in order (the Python's _drain): the block at next_block is handed
 * over as soon as k of its symbols are present, rebuilt by the erasure code
 * if some sources are missing.  A block too far behind the highest seen, or
 * one that has waited while LOSS_TIMEOUT_BLOCKS blocks' worth of new later
 * packets arrived (repeats do not count), is given up on.  The block the run
 * joined in, and anything before it, is "prejoin": an incomplete block there
 * is expected, not a loss.
 */

#include <string.h>

#include "block.h"
#include "bytes.h"
#include "wire.h"

/* ------------------------------------------------------------------------ */
/* Sending                                                                  */
/* ------------------------------------------------------------------------ */

void tx_block_begin(tx_block_t *block, const channel_t *channel, uint64_t block_id)
{
    block->block_id      = block_id;
    block->sources_added = 0;
    block->key_rows      = 0;
    for (unsigned i = 0; i < channel->r; i++) {
        memset(block->symbols[channel->k + i], 0, channel->payload_bytes);
    }
}

void tx_block_set_source(tx_block_t *block, const channel_t *channel, unsigned row, uint8_t type,
                         const uint8_t *body, size_t length)
{
    if (row >= channel->k) {
        return;
    }
    symbol_make(block->symbols[row], channel->payload_bytes, type, body, length);
    if (type == T_KEY) {
        block->key_rows |= UINT32_C(1) << row;
    }
}

void tx_block_build(tx_block_t *block, const channel_t *channel, stream_t *stream, uint64_t block_id,
                    uint64_t *app_bytes)
{
    tx_block_begin(block, channel, block_id);

    uint8_t body[APP_PER_SYMBOL_MAX];
    for (unsigned j = 0; j < channel->k; j++) {
        size_t taken = stream_take(stream, body, channel->app_per_symbol);
        if (taken > 0) {
            tx_block_set_source(block, channel, j, T_APP, body, taken);
            *app_bytes += taken;
        } else {
            tx_block_set_source(block, channel, j, T_DUMMY, NULL, 0);   /* a decoy */
        }
    }
    secure_zero(body, sizeof body);   /* the plaintext is now in the block's symbols */
}

void tx_block_add_source(tx_block_t *block, const channel_t *channel, const rs_t *rs)
{
    unsigned j = block->sources_added;
    if (j >= channel->k) {
        return;   /* every source is already in the repairs */
    }
    uint8_t *repair[RS_R_MAX];
    for (unsigned i = 0; i < channel->r; i++) {
        repair[i] = block->symbols[channel->k + i];
    }
    rs_encode_add(rs, j, block->symbols[j], repair, channel->payload_bytes);
    block->sources_added = j + 1;
}

/* ------------------------------------------------------------------------ */
/* Receiving                                                                */
/* ------------------------------------------------------------------------ */

void rx_window_reset(rx_window_t *window, uint64_t first_block)
{
    secure_zero(window, sizeof *window);
    window->first_block = first_block;
    /* Begin a little before the first block seen, so its own reordered packets are not counted late. */
    window->next_block = first_block > REORDER_WINDOW ? first_block - REORDER_WINDOW : 0;
    window->high_block = first_block;
}

void rx_window_close(rx_window_t *window)
{
    /* Every block held lies in [next_block, high_block].  With high_block moved REORDER_WINDOW + 1
     * further, rx_window_next() finds each of them too far behind: it delivers it if complete and
     * gives it up if not, and stops at the old high_block + 1, which nothing holds.  With first_block
     * past them all, what is given up is prejoin, not a loss. */
    if (window->high_block >= window->next_block) {
        window->high_block += REORDER_WINDOW + 1;
        window->first_block = window->high_block;
    }
}

/** @return whether `slot` holds symbols of `block_id` */
static bool slot_holds(const rx_slot_t *slot, uint64_t block_id)
{
    return slot->used && slot->block_id == block_id;
}

/** Moves on past next_block, delivered or given up on. */
static void advance(rx_window_t *window)
{
    window->next_block++;
    window->later_packets = 0;
}

/* The slot a block belongs in, cleared and claimed for it if it held another block. */
static rx_slot_t *claim_slot(rx_window_t *window, uint64_t block_id)
{
    rx_slot_t *slot = &window->slots[block_id % WINDOW_BLOCKS];
    if (!slot_holds(slot, block_id)) {
        secure_zero(slot, sizeof *slot);
        slot->used     = true;
        slot->block_id = block_id;
    }
    return slot;
}

rx_insert_t rx_window_insert(rx_window_t *window, const channel_t *channel, uint64_t block_id, unsigned index,
                             const uint8_t *symbol, uint64_t *lost_blocks)
{
    if (block_id < window->next_block) {
        return RX_LATE;   /* already delivered or given up on */
    }

    /*
     * Keep the window to REORDER_WINDOW blocks ahead of next_block: a block
     * that far ahead means the awaited ones will not be reordered this late,
     * so drop them (as losses, unless still prejoin) and advance.  A block that
     * already has k symbols is not dropped but handed back for delivery: the
     * caller drains, which delivers it, and inserts again.
     */
    while (block_id - window->next_block > REORDER_WINDOW) {
        rx_slot_t *old  = &window->slots[window->next_block % WINDOW_BLOCKS];
        bool       held = slot_holds(old, window->next_block);
        if (held && old->count >= channel->k) {
            if (block_id > window->high_block) {
                window->high_block = block_id;   /* so the drain gives up on what lies between */
            }
            return RX_DRAIN_FIRST;
        }
        if (window->next_block > window->first_block) {
            (*lost_blocks)++;
        }
        if (held) {
            secure_zero(old, sizeof *old);
        }
        advance(window);
    }

    if (block_id > window->high_block) {
        window->high_block = block_id;
    }

    rx_slot_t *slot = claim_slot(window, block_id);
    if (slot->present & (UINT32_C(1) << index)) {
        return RX_REPEATED;
    }
    memcpy(slot->symbols[index], symbol, channel->payload_bytes);
    slot->present |= UINT32_C(1) << index;
    slot->count++;
    if (block_id > window->next_block) {
        /* Only a packet not held before shows that the stream has moved on.  A repeat does not:
         * copies of one later packet must not time out a block whose own packets are only late. */
        window->later_packets++;
    }
    return RX_INSERTED;
}

void rx_window_mark_k0(rx_window_t *window, uint64_t block_id, unsigned index)
{
    rx_slot_t *slot = &window->slots[block_id % WINDOW_BLOCKS];
    if (slot_holds(slot, block_id) && index < M_MAX) {
        slot->k0_rows |= UINT32_C(1) << index;
    }
}

/*
 * Decodes the block in `slot` into the window's `delivered` scratch, and
 * points out[] at it.  Copying out of the slot (rather than pointing into it)
 * lets the slot be reused at once, and keeps out[] valid after it is.
 */
static rx_drain_t deliver(rx_window_t *window, rx_slot_t *slot, const channel_t *channel, const rs_t *rs,
                          const uint8_t *out[K_MAX])
{
    bool all_sources = true;
    for (unsigned j = 0; j < channel->k; j++) {
        if (!(slot->present & (UINT32_C(1) << j))) {
            all_sources = false;
            break;
        }
    }

    const uint8_t *symbol[M_MAX];
    uint8_t       *source_out[K_MAX];
    for (unsigned i = 0; i < channel->m; i++) {
        symbol[i] = (slot->present & (UINT32_C(1) << i)) ? slot->symbols[i] : NULL;
    }
    for (unsigned j = 0; j < channel->k; j++) {
        source_out[j] = window->delivered[j];
        out[j]        = window->delivered[j];
    }
    if (all_sources) {
        for (unsigned j = 0; j < channel->k; j++) {
            memcpy(window->delivered[j], slot->symbols[j], channel->payload_bytes);
        }
        return RX_DELIVERED;
    }
    rs_decode(rs, symbol, channel->payload_bytes, source_out);   /* writes the k sources into `delivered` */
    return RX_RECOVERED;
}

rx_drain_t rx_window_next(rx_window_t *window, const channel_t *channel, const rs_t *rs, const uint8_t *out[K_MAX])
{
    rx_slot_t *slot = &window->slots[window->next_block % WINDOW_BLOCKS];
    bool       here = slot_holds(slot, window->next_block);
    /* Blocks before the join block, and the join block itself when the run was joined mid-stream
     * (first_block > 0), may have started before this receiver was listening: not losses.  A run
     * joined at block 0 was heard from its start, so its block 0 is a real loss if incomplete. */
    bool       prejoin = window->next_block < window->first_block
                      || (window->first_block > 0 && window->next_block == window->first_block);

    if (here && slot->count >= channel->k) {
        rx_drain_t result = deliver(window, slot, channel, rs, out);   /* copies into window->delivered */
        window->delivered_k0_rows = slot->k0_rows;
        secure_zero(slot, sizeof *slot);   /* the plaintext is now in delivered; wipe it from the slot */
        advance(window);
        return result;
    }

    /* Not enough yet: give up on it if the stream has clearly moved on. */
    bool too_far = window->high_block - window->next_block > REORDER_WINDOW;
    bool waited  = window->later_packets >= (uint32_t)LOSS_TIMEOUT_BLOCKS * channel->m;
    if (window->high_block > window->next_block && (too_far || waited)) {
        if (here) {
            secure_zero(slot, sizeof *slot);
        }
        advance(window);
        return prejoin ? RX_PREJOIN : RX_LOST;
    }
    return RX_NOTHING;
}
