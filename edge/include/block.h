/*
 * block.h -- blocks: the unit the link sends, repairs and delivers.
 *
 * A block is m consecutive packets (constants.h section 4).  Each packet
 * carries one row, the encrypted plaintext of fixed size, also called a
 * symbol:
 *
 *   - rows 0 .. k-1 are sources: key rows first (EK and CT pieces, under K0),
 *     then data rows (application data or decoys, under the era key);
 *   - rows k .. m-1 are repairs (Reed-Solomon), from which any k rows that
 *     arrive rebuild the missing sources.
 *
 * Sending: the transmit thread fills the k sources, then folds each into the
 * repairs at the tick it sends it, so every tick does the same work and the
 * repairs are ready before the first one goes out.
 *
 * Receiving: the receive thread places each opened row in a window of
 * WINDOW_BLOCKS blocks, then takes blocks out in order.  A block comes out
 * once any k of its rows are present, or is given up on when the stream has
 * moved too far past it.  No allocation and no callbacks: the caller calls
 * rx_window_next() until it returns RX_NOTHING.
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

/* The block being sent: its m rows, built up as its packets go out. */
typedef struct {
    uint8_t  symbols[M_MAX][PAYLOAD_BYTES_MAX];   /* rows 0..k-1 sources, k..m-1 repairs      */
    uint64_t block_id;
    unsigned sources_added;                       /* sources folded into the repairs so far   */
    uint32_t key_rows;                            /* bit j: source row j is a key row (sealed under K0) */
} tx_block_t;

/**
 * Starts a new block: sets its number and clears the repairs and key-row
 * marks.  Then call tx_block_set_source() for each of the k sources, and
 * tx_block_add_source() once per source as it is sent.
 *
 * @param block     the block
 * @param channel   the channel's sizes
 * @param block_id  this block's number (counter / m)
 */
void tx_block_begin(tx_block_t *block, const channel_t *channel, uint64_t block_id);

/**
 * Fills one source row: data, a key-row piece or a decoy, laid out as a
 * symbol (symbol_make).  A key row is also marked in `key_rows`.  A row
 * outside 0 .. k-1 is ignored.
 *
 * @param block    the block
 * @param channel  the channel's sizes
 * @param row      the source row, 0 .. k-1
 * @param type     T_APP (data), T_KEY (key row) or T_DUMMY (decoy)
 * @param body     the content; not read if `length` is 0
 * @param length   its length, at most app_per_symbol
 */
void tx_block_set_source(tx_block_t *block, const channel_t *channel, unsigned row, uint8_t type,
                         const uint8_t *body, size_t length);

/**
 * Folds the next source into the repair rows, in row order.  After k calls
 * the repairs are complete (equal to rs_encode() of the sources); further
 * calls do nothing.
 *
 * @param block    the block
 * @param channel  the channel's sizes
 * @param rs       the channel's Reed-Solomon code
 */
void tx_block_add_source(tx_block_t *block, const channel_t *channel, const rs_t *rs);

/**
 * Builds a block with no key rows, for the tests: every source is the next
 * app_per_symbol bytes of the stream (T_APP), or a decoy once the stream is
 * empty.  The repairs are zeroed, as after tx_block_begin().
 *
 * @param block      the block
 * @param channel    the channel's sizes
 * @param stream     where the data comes from
 * @param block_id   this block's number
 * @param app_bytes  increased by the data bytes taken
 */
void tx_block_build(tx_block_t *block, const channel_t *channel, stream_t *stream, uint64_t block_id,
                    uint64_t *app_bytes);

/* ---- Receiving --------------------------------------------------------- */

/* One block being received: the rows that have arrived so far. */
typedef struct {
    uint64_t block_id;
    bool     used;                                /* this slot holds a block                  */
    uint32_t present;                             /* bit i: row i has arrived                 */
    uint32_t k0_rows;                             /* bit i: data row or repair i opened under K0, not an era key */
    unsigned count;                               /* rows arrived                             */
    uint8_t  symbols[M_MAX][PAYLOAD_BYTES_MAX];
} rx_slot_t;

/* The receive window: the blocks in flight, and where in-order delivery is. */
typedef struct {
    rx_slot_t slots[WINDOW_BLOCKS];               /* block b is in slots[b % WINDOW_BLOCKS]   */
    uint8_t   delivered[K_MAX][PAYLOAD_BYTES_MAX];/* the last delivered block's sources, for the caller to read */
    uint32_t  delivered_k0_rows;                  /* that block's k0_rows: 0 means all of it opened under an
                                                     era key (PROTOCOL-edge.md 4.2) */
    uint64_t  first_block;                        /* the block this run was joined at         */
    uint64_t  next_block;                         /* the block to deliver next                */
    uint64_t  high_block;                         /* the highest block seen                   */
    uint32_t  later_packets;                      /* new packets of later blocks since next_block last moved */
} rx_window_t;

/* What rx_window_insert() did with a row. */
typedef enum {
    RX_INSERTED,      /* placed */
    RX_LATE,          /* its block was already delivered or given up on */
    RX_REPEATED,      /* that row of that block had already arrived */
    RX_DRAIN_FIRST    /* not placed: a complete block must be delivered first */
} rx_insert_t;

/* What rx_window_next() took out of the window. */
typedef enum {
    RX_NOTHING,       /* the next block is not ready: stop for now */
    RX_DELIVERED,     /* a block, every source arrived */
    RX_RECOVERED,     /* a block, some sources rebuilt from repairs */
    RX_LOST,          /* a block given up on: too few rows arrived */
    RX_PREJOIN        /* a block given up on that began before this run was joined: not a loss */
} rx_drain_t;

/**
 * Empties the window and starts it at the block where a run was first seen.
 *
 * @param window       the window
 * @param first_block  that block
 */
void rx_window_reset(rx_window_t *window, uint64_t first_block);

/**
 * Places one opened row in its block.  A row more than REORDER_WINDOW blocks
 * ahead first pushes the oldest blocks out as lost.  If one of them is
 * complete, nothing is placed and RX_DRAIN_FIRST is returned: call
 * rx_window_next() until RX_NOTHING, then insert the row again.
 *
 * @param window       the window
 * @param channel      the channel's sizes
 * @param block_id     the row's block (counter / m)
 * @param index        the row within it (counter % m)
 * @param symbol       the row's plaintext, `payload_bytes` long; copied
 * @param lost_blocks  increased for each incomplete block pushed out (the
 *                     join block and earlier ones are not counted)
 * @return what happened to the row (rx_insert_t)
 */
rx_insert_t rx_window_insert(rx_window_t *window, const channel_t *channel, uint64_t block_id, unsigned index,
                             const uint8_t *symbol, uint64_t *lost_blocks);

/**
 * Marks the row just inserted as opened under K0 instead of the era key.
 * Use for data rows and repairs only (key rows are always under K0).  The
 * sender never puts data under K0, so such a block holds decoys or a forgery
 * by someone with K0; the receiver delivers no data from it (PROTOCOL-edge.md
 * 4.2).
 * Ignored if the window does not hold that block.
 *
 * @param window    the window
 * @param block_id  the row's block
 * @param index     the row within it (counter % m)
 */
void rx_window_mark_k0(rx_window_t *window, uint64_t block_id, unsigned index);

/**
 * Takes the next block out of the window, in order; call until RX_NOTHING.
 * A block comes out when k of its rows are present (rebuilt if needed), or
 * is given up on once the stream is more than REORDER_WINDOW blocks past it or
 * LOSS_TIMEOUT_BLOCKS blocks' worth of later packets have arrived.  After a
 * block comes out, window->delivered_k0_rows says which of its rows opened
 * under K0 (0: none).
 *
 * @param window   the window
 * @param channel  the channel's sizes
 * @param rs       the channel's Reed-Solomon code
 * @param out      on RX_DELIVERED or RX_RECOVERED, receives pointers to the
 *                 k sources; valid until the next call
 * @return what came out (rx_drain_t)
 */
rx_drain_t rx_window_next(rx_window_t *window, const channel_t *channel, const rs_t *rs,
                          const uint8_t *out[K_MAX]);

/**
 * Flushes the window before a restart (a rejoin, or a new peer run).  The
 * rx_window_next() calls that follow, until RX_NOTHING, deliver every held
 * block that is complete, in order, and give up the rest as RX_PREJOIN
 * rather than lost, since the restart is counted instead.  A complete block
 * is never thrown away (PROTOCOL-edge.md 4.2 step 5).  Then call
 * rx_window_reset().
 *
 * @param window  the window
 */
void rx_window_close(rx_window_t *window);

#endif /* BLOCK_H */
