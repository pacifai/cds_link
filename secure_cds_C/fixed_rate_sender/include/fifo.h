/**
 Header file for a FIFO data structure that interfaces  between sender thread and application thread. **/

/*
 * One thread enqueues and one thread dequeues.  No locks are needed and
 * neither call ever blocks:
 *
 *   fifo_enqueue   stores an item, or reports why it could not.
 *   fifo_dequeue   always produces an item: the oldest one queued, or, when
 *                  the FIFO is empty, a dummy (all zeros).
 */
#ifndef FIFO_H
#define FIFO_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#include "constants.h"   /* PAYLOAD_BYTES, KIND_DATA, KIND_DUMMY */

/* ------------------------------------------------------------------------ */
/* 4. FIFO between the application and the sender.                          */
/* ------------------------------------------------------------------------ */

enum {
    /*
     * FIFO_SLOTS   Items the FIFO can hold.
     *   Range:   a power of two, from 2 to 2^30.  The power of two keeps slot
     *            positions in sequence when the 32-bit item counters wrap
     *            (see fifo.c).  2^30 is the largest that fits an int; memory
     *            is the practical limit, at about 1 KB a slot.
     *   Present: 256.  Absorbs a burst of 256 items, which the sender clears
     *            in 0.26 s at the present rate, for 260 KB of memory.  Larger
     *            costs memory and allows data to wait longer before it is sent.
     */
    FIFO_SLOTS = 256
};

_Static_assert(FIFO_SLOTS >= 2 && (FIFO_SLOTS & (FIFO_SLOTS - 1)) == 0,
               "FIFO_SLOTS must be a power of two, and at least 2");

/* ------------------------------------------------------------------------ */
/* Types                                                                    */
/* ------------------------------------------------------------------------ */

/* One item: the contents of one packet, apart from its counter. */
typedef struct {
    uint8_t  kind;                 /* KIND_DATA or KIND_DUMMY                    */
    uint16_t length;               /* bytes of data[] that are real; 0 if dummy  */
    uint8_t  data[PAYLOAD_BYTES];  /* KIND_DATA:  the data, then zeros           */
                                   /* KIND_DUMMY: all zeros                      */
} fifo_item_t;

/* The FIFO.  Set up with fifo_init(); treat the fields as private.  Fields can wrap
 * around on integer overflow while still functioning correctly. */
typedef struct {
    fifo_item_t      slots[FIFO_SLOTS];
    _Atomic uint32_t enqueue_count; /* number of items ever enqueued; written by the enqueuing thread only */
    _Atomic uint32_t dequeue_count; /* number of items ever dequeued; written by the dequeuing thread only */
} fifo_t;

/*
 * Return value of fifo_enqueue().  Only FIFO_ENQUEUED changes the FIFO; on
 * either error the FIFO is left exactly as it was and nothing is copied.
 */
typedef enum {
    FIFO_ENQUEUED,   /* Success: the data was copied into a slot and will be
                        sent in a later packet. */
    FIFO_FULL,       /* All FIFO_SLOTS slots are in use.  The call can be
                        retried when the queue is smaller. */
    DATA_TOO_LONG    /* input `length` is greater than PAYLOAD_BYTES.  Retrying
                        will always fail.*/
} fifo_result_t;



/* ------------------------------------------------------------------------ */
/* Functions                                                                */
/* ------------------------------------------------------------------------ */

/**
 * Empties the FIFO.  Call once, before any other thread uses it.
 *
 * @param fifo  the FIFO to set up
 */
void fifo_init(fifo_t *fifo);

/**
 * Queues `length` bytes of `data` as one item.  Never blocks.  At most one
 * thread may enqueue at a time (unchecked).
 *
 * @param fifo    the FIFO
 * @param data    bytes to copy; not read if `length` is 0
 * @param length  0 to PAYLOAD_BYTES
 * @return FIFO_ENQUEUED, FIFO_FULL or DATA_TOO_LONG; on error the FIFO is unchanged
 */
fifo_result_t fifo_enqueue(fifo_t *fifo, const uint8_t *data, size_t length);

/**
 * Removes the oldest item, or produces a dummy (KIND_DUMMY, length 0, data
 * zeroed) if the FIFO is empty.  Never blocks or fails.  At most one thread
 * may dequeue at a time (unchecked).
 *
 * @param fifo  the FIFO
 * @param item  receives the item
 */
void fifo_dequeue(fifo_t *fifo, fifo_item_t *item);

/**
 * Safe from either thread.
 *
 * @param fifo  the FIFO
 * @return items queued and not yet dequeued, 0 to FIFO_SLOTS
 */
uint32_t fifo_count(fifo_t *fifo);

#endif /* FIFO_H */
