/*
 * sender.c -- the transmit side's per-packet code: what goes into the packet
 * for each counter.
 *
 * The sender groups the peer's byte stream into erasure-coded blocks of m
 * packets (block.c), fills the first key_rows rows of every block from the
 * era's carousel (era.h), and seals one packet per counter (wire.c).  When
 * the stream is empty the data rows are decoys, so there is a packet for
 * every counter regardless.  The interface is in include/sender.h.
 *
 * The erasure code is applied incrementally: each source's contribution to
 * the repair symbols is added when that source is prepared, so every packet
 * costs about the same work (one seal, plus for a source the r scaled XORs
 * of one symbol) and none carries a whole block's encoding.
 *
 * Nothing here opens a socket, starts a thread, reads a clock or prints:
 * the transmit thread (sender_thread.c) does all of that, and calls
 * prepare() once for every tick.  The tests' simulator (tests/link_sim.h)
 * calls prepare() directly, with no thread.  Nothing here takes a lock or
 * waits for another thread (the era snapshot is read once per era from a
 * lock-free box), and nothing runs a key agreement or a key derivation.
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "block.h"
#include "bytes.h"
#include "constants.h"
#include "sender.h"
#include "session.h"
#include "wire.h"

/* ------------------------------------------------------------------------ */
/* The packet interval                                                      */
/* ------------------------------------------------------------------------ */

long whole_interval_ns(const sender_t *sender)
{
    return NANOSECONDS_PER_SECOND / sender->config.packets_per_second;
}

/**
 * Length of the next interval, in whole nanoseconds.
 *
 * With P = packets_per_second, one second splits into q = 1e9 / P whole
 * nanoseconds per interval, with r = 1e9 % P nanoseconds left over.  Using q
 * for every interval would make each second r ns short, and the rate would
 * drift.  Instead, the r spare nanoseconds are handed out 1 ns at a time: in
 * every run of P intervals, r are q + 1 ns long and the rest are q, so P
 * intervals always add up to exactly one second.
 *
 * `*carried` decides which intervals get the extra 1 ns.  Each call adds r to
 * it; when it reaches P, this interval gets the extra 1 ns and P is
 * subtracted.  (`*carried` counts in units of 1/P ns, so reaching P means a
 * whole nanosecond has built up.)
 *
 * Example: P = 3 gives q = 333333333 and r = 1, so the intervals repeat
 * q, q, q + 1, which total 1000000000 ns.
 *
 * @param sender   a started sender
 * @param carried  leftover fraction of a nanosecond, in units of 1/P ns;
 *                 start at 0 and pass the same variable to every call
 * @return the interval, in nanoseconds
 */
long next_interval_ns(const sender_t *sender, long *carried)
{
    long interval = whole_interval_ns(sender);
    *carried += NANOSECONDS_PER_SECOND % sender->config.packets_per_second;
    if (*carried >= sender->config.packets_per_second) {
        *carried -= sender->config.packets_per_second;
        interval += 1;
    }
    return interval;
}

/* ------------------------------------------------------------------------ */
/* The packet for one counter                                               */
/* ------------------------------------------------------------------------ */

/** Holds a snapshot the box gave: its carousel starts again from the top. */
static void take_snapshot(sender_t *sender, const era_snapshot_t *fresh)
{
    sender->snap          = *fresh;
    sender->have_snap     = true;
    sender->carousel_pos  = 0;
    sender->carousel_sent = 0;
}

/**
 * Leaves the fragments of CT(era) out of the carousel held: the era is
 * sealed under K0, and a receiver that turned CT(era) into the era's key
 * would try that key on the era's packets and fail on every one.  The EK is
 * never left out, so the carousel never empties.
 */
static void leave_out_ct(sender_t *sender, uint64_t era)
{
    era_snapshot_t *snap = &sender->snap;
    unsigned        kept = 0;
    for (unsigned i = 0; i < snap->frag_count; i++) {
        const uint8_t *frag = snap->frags[i];
        if (snap->frag_len[i] >= KF_HEADER_BYTES && frag[0] == K_CT && load_u64_be(frag + 1) == era) {
            continue;
        }
        if (kept != i) {
            memcpy(snap->frags[kept], frag, snap->frag_len[i]);
            snap->frag_len[kept] = snap->frag_len[i];
        }
        kept++;
    }
    if (kept != snap->frag_count) {
        snap->frag_count     = kept;
        sender->carousel_pos = 0;
    }
}

/**
 * Picks the key this era's data rows are sealed under, and the carousel the
 * key rows send.  The data key changes only here.  build_block() calls it at
 * an era's first block, and again at each block while that era's snapshot
 * is late.  Constant work: at most two snapshot copies, never a wait.
 *
 * The rule: seal under the era key only if the receiver can have it.  The
 * receiver gets the era key from CT(era), the last item of the previous
 * era's carousel, and then opens the era's data rows only under that key
 * (PROTOCOL-edge.md 4.2).  So:
 *
 *   - previous carousel sent in full: seal under the era key;
 *   - otherwise: seal under K0, send decoys, and drop CT(era) from the
 *     carousel, so the receiver never holds a key that fails on every packet.
 *
 * Every era has room for two carousel passes (3.1), so the second case
 * happens only after the engine was held up (6.3).  The snapshot can be:
 *
 *   - on time: taken; the era key is its data_key;
 *   - late at the era's start: the old carousel keeps repeating, and the era
 *     key is the old snapshot's next_key if it prepared this era (else K0);
 *   - late, arriving mid-era: its carousel (which carries the next era's CT)
 *     and next_key are taken, but the data key stays, since the receiver
 *     cannot yet have this era's CT.
 *
 * @param sender  the sender; transmit thread only
 * @param era     the era the block being built belongs to
 */
static void begin_era(sender_t *sender, uint64_t era)
{
    const uint8_t *K0 = sender->config.keys.K0;
    era_snapshot_t fresh;
    bool           ok;
    bool           new_era = !sender->have_snap || era != sender->era;
    snapshot_box_read(sender->config.box, &fresh, ok);
    ok = ok && fresh.frag_count > 0;
    if (new_era) {
        bool ct_out = sender->have_snap && sender->snap.era + 1 == era &&
                      sender->carousel_sent >= sender->snap.frag_count;
        if (ok && fresh.era == era) {
            take_snapshot(sender, &fresh);
            memcpy(sender->data_key, ct_out ? sender->snap.data_key : K0, 32);
            sender->snap_late = false;
        } else {
            /* Late: seal under the previous era's next_key if the held snapshot prepared it, and keep
             * repeating the old carousel.  A newer snapshot of the previous era than the one held is
             * taken, but its CT(era) has never been sent, so the era stays under K0. */
            if (ok && fresh.era + 1 == era && !(sender->have_snap && sender->snap.era == fresh.era)) {
                take_snapshot(sender, &fresh);
                ct_out = false;
            }
            bool prepared = sender->have_snap && sender->snap.era + 1 == era;
            memcpy(sender->data_key, prepared && ct_out ? sender->snap.next_key : K0, 32);
            sender->snap_late = true;
            sender->stats.snapshot_late++;
        }
        sender->era = era;
        sender->stats.eras++;
        atomic_store(&sender->tx_era, era);
    } else if (ok && fresh.era == era) {
        take_snapshot(sender, &fresh);            /* this era's snapshot, late: its carousel and next_key */
        sender->snap_late = false;
    } else {
        secure_zero(&fresh, sizeof fresh);
        return;                                   /* still late: nothing changes */
    }
    if (ct_equal(sender->data_key, K0, 32)) {
        leave_out_ct(sender, era);
    }
    secure_zero(sender->snap.data_key, sizeof sender->snap.data_key);   /* the key in use is sender->data_key */
    secure_zero(&fresh, sizeof fresh);
}

/**
 * Fills the k source rows of a new block: the first key_rows rows with the
 * next carousel fragments, the rest from the stream (T_DUMMY when it is
 * empty).  The repair rows are zeroed and folded in tick by tick.
 */
static void build_block(sender_t *sender, uint64_t block_id)
{
    const channel_t *channel = sender->channel;
    uint64_t         era     = block_id / channel->era_blocks;
    if (!sender->have_snap || era != sender->era || sender->snap_late) {
        begin_era(sender, era);
    }
    tx_block_begin(&sender->block, channel, block_id);
    /* Data goes only into rows sealed under an era key (PROTOCOL-edge.md 4.1): rows under K0 can be
     * read and forged by anyone holding the PSK and an identity key, so they carry decoys. */
    bool    keyed = sender->config.insecure_k0_data || !ct_equal(sender->data_key, sender->config.keys.K0, 32);
    uint8_t body[APP_PER_SYMBOL_MAX];
    for (unsigned row = 0; row < channel->k; row++) {
        if (row < sender->config.key_rows && sender->have_snap) {
            unsigned i = sender->carousel_pos;
            tx_block_set_source(&sender->block, channel, row, T_KEY, sender->snap.frags[i], sender->snap.frag_len[i]);
            sender->carousel_pos = (i + 1) % sender->snap.frag_count;
            if (sender->carousel_sent < sender->snap.frag_count) {
                sender->carousel_sent++;                /* counts up to one full pass (begin_era) */
            }
        } else if (row < sender->config.key_rows) {
            tx_block_set_source(&sender->block, channel, row, T_KEY, NULL, 0);   /* no snapshot yet: an empty key frame */
        } else {
            size_t taken = keyed ? stream_take(&sender->stream, body, channel->app_per_symbol) : 0;
            if (taken > 0) {
                tx_block_set_source(&sender->block, channel, row, T_APP, body, taken);
                sender->stats.app_bytes += taken;
            } else {
                tx_block_set_source(&sender->block, channel, row, T_DUMMY, NULL, 0);
            }
        }
    }
    secure_zero(body, sizeof body);
}

/**
 * Prepares the packet for one counter into sender->packet: builds the block
 * if this counter starts a new one, folds in every source up to this index
 * so the repairs are complete before any repair is sealed, and seals the
 * symbol at this index: a key row under K0, anything else under the era key.
 */
void prepare(sender_t *sender, uint64_t counter)
{
    const channel_t *channel  = sender->channel;
    uint64_t         block_id = counter / channel->m;
    unsigned         index    = (unsigned)(counter % channel->m);

    if (block_id != sender->block.block_id) {
        build_block(sender, block_id);
    }
    while (sender->block.sources_added <= index && sender->block.sources_added < channel->k) {
        tx_block_add_source(&sender->block, channel, &sender->rs);
    }
    const uint8_t *key = index < sender->config.key_rows ? sender->config.keys.K0 : sender->data_key;
    wire_seal(key, sender->config.keys.run_id, counter, sender->block.symbols[index], channel->payload_bytes,
              sender->packet);
}

/** Counts the packet about to be sent (the symbol at `counter`'s index, whose plaintext is still in the block). */
void count_sent_symbol(sender_t *sender, uint64_t counter)
{
    const channel_t *channel = sender->channel;
    unsigned         index   = (unsigned)(counter % channel->m);
    if (index >= channel->k) {
        sender->stats.repair_packets++;
    } else if (index < sender->config.key_rows) {
        sender->stats.key_symbols++;
    } else if (sender->block.symbols[index][SYMBOL_LENGTH_BYTES] == T_APP) {
        sender->stats.data_symbols++;
    } else {
        sender->stats.dummy_symbols++;
    }
}
