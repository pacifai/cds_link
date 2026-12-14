/*
 * block.h -- erasure-coded blocks: built from the stream on the sending
 * side, reassembled in a reorder window on the receiving side.
 *
 * Every m consecutive counters form a block (constants.h section 4): k
 * source symbols taken from the stream, then r repair symbols computed from
 * them.  The sender adds each source's contribution to the repair rows at
 * the tick it sends that source (rs_encode_add), so every source tick does
 * the same work and the repairs are complete before the first is sent.  The
 * receiver keeps WINDOW_BLOCKS blocks; a block is delivered, in order, once
 * any k of its symbols are present, and given up on if too few arrive for
 * too long.  No allocation, no callbacks: the caller loops on
 * rx_window_next() until it reports RX_NOTHING.
 *
 * See src/block.c.
 */

#ifndef BLOCK_H
#define BLOCK_H

#include <stdbool.h>
#include <stdint.h>

#include "constants.h"
#include "rs.h"
#include "stream.h"

/* ---- Sending ----------------------------------------------------------- */

typedef struct {
    uint8_t  symbols[M_MAX][PAYLOAD_BYTES_MAX];   /* rows 0..k-1 sources, k..m-1 repairs      */
    uint64_t block_id;
    unsigned sources_added;                       /* sources folded into the repairs so far   */
    uint32_t key_rows;                            /* bit j: source row j is a key frame (sealed under K0) */
} tx_block_t;

/**
 * Starts a block: records its number, clears the repair rows and the key-row
 * mask.  Followed by k calls of tx_block_set_source(), one per source row.
 *
 * @param block     the block
 * @param channel   the channel's sizes
 * @param block_id  this block's number
 */
void tx_block_begin(tx_block_t *block, const channel_t *channel, uint64_t block_id);

/**
 * Lays out one source row as a symbol (symbol_make) and, for T_KEY, marks it
 * in key_rows.
 *
 * @param block    the block
 * @param channel  the channel's sizes
 * @param row      0 .. k-1
 * @param type     T_APP, T_KEY or T_DUMMY
 * @param body     the data; not read if `length` is 0
 * @param length   its length, at most app_per_symbol
 */
void tx_block_set_source(tx_block_t *block, const channel_t *channel, unsigned row, uint8_t type,
                         const uint8_t *body, size_t length);

/**
 * Fills the k source rows from the stream (up to app_per_symbol bytes each,
 * as T_APP; T_DUMMY when the stream is empty) and zeroes the repair rows: the
 * bootstrap-only block, with no key frames.
 *
 * @param block      the block
 * @param channel    the channel's sizes
 * @param stream     where the data comes from
 * @param block_id   this block's number
 * @param app_bytes  incremented by the data bytes taken
 */
void tx_block_build(tx_block_t *block, const channel_t *channel, stream_t *stream, uint64_t block_id,
                    uint64_t *app_bytes);

/**
 * Adds the next source (row sources_added) to every repair row.  After k
 * calls the repairs equal rs_encode() of the sources.
 *
 * @param block    the block
 * @param channel  the channel's sizes
 * @param rs       the channel's code
 */
void tx_block_add_source(tx_block_t *block, const channel_t *channel, const rs_t *rs);

/* ---- Receiving --------------------------------------------------------- */

typedef struct {
    uint64_t block_id;
    bool     used;                                /* this slot holds a block                  */
    uint32_t present;                             /* bit i: symbol i has arrived              */
    uint32_t k0_rows;                             /* bit i: a data row or repair that opened under K0, not an era key */
    unsigned count;
    uint8_t  symbols[M_MAX][PAYLOAD_BYTES_MAX];
} rx_slot_t;

typedef struct {
    rx_slot_t slots[WINDOW_BLOCKS];               /* block b is in slots[b % WINDOW_BLOCKS]   */
    uint8_t   delivered[K_MAX][PAYLOAD_BYTES_MAX];/* the last delivered block's sources, for the caller to read */
    uint32_t  delivered_k0_rows;                  /* the last delivered block's k0_rows: 0 means every data row and
                                                     repair of it opened under an era key (PROTOCOL-edge.md 4.2) */
    uint64_t  first_block;                        /* where this run was joined                */
    uint64_t  next_block;                         /* the block to deliver next                */
    uint64_t  high_block;                         /* the highest block seen                   */
    uint32_t  later_packets;                      /* new packets of later blocks since next_block last advanced */
} rx_window_t;

typedef enum { RX_INSERTED, RX_LATE, RX_REPEATED, RX_DRAIN_FIRST } rx_insert_t;
typedef enum { RX_NOTHING, RX_DELIVERED, RX_RECOVERED, RX_LOST, RX_PREJOIN } rx_drain_t;

/**
 * Starts a window at the block a new run was first seen in.
 *
 * @param window       the window
 * @param first_block  that block
 */
void rx_window_reset(rx_window_t *window, uint64_t first_block);

/**
 * Closes a window before it is restarted (a rejoin, or a new run adopted):
 * the drain that follows, rx_window_next() until RX_NOTHING, delivers every
 * block held that has k symbols, in order, and gives up the rest as
 * RX_PREJOIN.  A complete block is never thrown away (PROTOCOL-edge.md 4.2
 * step 5); an incomplete one is not counted lost, since the restart is
 * counted instead.  Only rx_window_reset() may follow the drain.
 *
 * @param window  the window
 */
void rx_window_close(rx_window_t *window);

/**
 * Places one opened symbol.  A symbol of a block further ahead than the
 * window allows pushes the oldest blocks out as lost, but never a block that
 * already has k symbols: that one must be delivered first.  The call then
 * returns RX_DRAIN_FIRST without placing the symbol; the caller drains with
 * rx_window_next() and calls again.
 *
 * @param window       the window
 * @param channel      the channel's sizes
 * @param block_id     counter / m
 * @param index        counter % m
 * @param symbol       `payload_bytes` of plaintext, copied
 * @param lost_blocks  incremented for each block pushed out incomplete
 * @return RX_INSERTED, RX_LATE (block already passed), RX_REPEATED (index already present)
 *         or RX_DRAIN_FIRST (a complete block is in the way: drain, then insert again)
 */
rx_insert_t rx_window_insert(rx_window_t *window, const channel_t *channel, uint64_t block_id, unsigned index,
                             const uint8_t *symbol, uint64_t *lost_blocks);

/**
 * Records that the symbol just inserted at (block_id, index) was opened under
 * K0 rather than an era key.  The receiver calls this for a data row or
 * repair it could open only under K0; key rows are under K0 by design and
 * are not marked.  A block delivered with any such symbol carries no
 * application data (PROTOCOL-edge.md 4.2): the sender puts none under K0, so
 * whatever is there is a decoy or a forgery by a holder of K0.
 *
 * @param window    the window
 * @param block_id  the block
 * @param index     the symbol's index, counter % m
 */
void rx_window_mark_k0(rx_window_t *window, uint64_t block_id, unsigned index);

/**
 * One step of in-order delivery.  Call until RX_NOTHING.  After RX_DELIVERED
 * or RX_RECOVERED, window->delivered_k0_rows says which of the block's
 * symbols opened under K0 (0: none, the block is under an era key).
 *
 * @param window   the window
 * @param channel  the channel's sizes
 * @param rs       the channel's code
 * @param out      on RX_DELIVERED or RX_RECOVERED, receives k pointers to the sources
 *                 (valid until the next call)
 * @return RX_DELIVERED (all sources arrived), RX_RECOVERED (some were rebuilt),
 *         RX_LOST (given up on), RX_PREJOIN (the join block, or one before it, was
 *         incomplete: not a loss), or RX_NOTHING
 */
rx_drain_t rx_window_next(rx_window_t *window, const channel_t *channel, const rs_t *rs,
                          const uint8_t *out[K_MAX]);

#endif /* BLOCK_H */
