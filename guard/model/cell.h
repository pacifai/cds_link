/*
 * cell.h -- the wire format of the tunnel hop (SPEC/PROTOCOL-guard.md
 * section 1).  The RTL test benches link this same code.
 *
 *     cell TLP    = TLP header (12) || sealed cell (4096)
 *     sealed cell = AES-256-GCM [ cell header (4) || body (4076) ] || tag (16)
 *     cell header = type (4 bits) | first-TLP offset (10) | used length (10) | credit return (8)
 *     nonce       = salt (4, derived with the key) || cell counter (8, never sent: the cell's position in the run)
 *     associated data = the TLP header
 *
 * Offsets and lengths count 4-byte words.  The TLP header is fixed apart
 * from three flag bits: which of two keys sealed the cell (the epoch), the
 * direction, and whether the cell is a HELLO, the one cell that is not
 * sealed.  A receiver takes nothing else from an unauthenticated cell.
 *
 * Nothing here keeps state: the counter and the key are the caller's
 * (datapath.c).  See cell.c.
 */

#ifndef CELL_H
#define CELL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "aes256gcm.h"
#include "guard_constants.h"

/*
 * One key slot: a cell key, its nonce salt and the two header flags of every
 * cell sealed under it.  Firmware can fill a slot and cannot read one back
 * (fw/csr.h); a slot is overwritten with zeros when its key is retired.
 */
typedef struct {
    bool            valid;
    bool            era_key;      /* an era key: may seal DATA.  false for K0, which may not */
    uint8_t         flags;        /* CELL_FLAG_EPOCH and CELL_FLAG_DIRECTION, as they appear on the wire */
    uint8_t         salt[4];
    aes256gcm_key_t key;
} key_slot_t;

/* A cell before sealing or after opening. */
typedef struct {
    uint8_t  type;                        /* CELL_DATA, CELL_CTRL or CELL_FILL                            */
    uint16_t first_tlp;                   /* DATA: the word at which the first TLP beginning in this cell
                                             begins; CELL_NO_TLP if none does.  Otherwise CELL_NO_TLP     */
    uint16_t used_words;                  /* words of the body in use                                     */
    uint8_t  credit;                      /* receive buffer freed since the last cell, in CREDIT_UNIT_BYTES */
    uint8_t  body[CELL_BODY_BYTES];       /* zeros beyond used_words                                      */
} cell_plain_t;

typedef enum {
    CELL_OK,
    CELL_NOT_A_CELL,      /* the TLP header is not a cell's                              */
    CELL_BAD_TAG,         /* wrong key, wrong counter, or altered                        */
    CELL_MALFORMED        /* authentic, but the cell header breaks the format's rules    */
} cell_status_t;

/**
 * Seals one cell under a key slot.
 *
 * @param slot     the key; its flags go into the TLP header
 * @param counter  the cell's position in the run and direction: 0 for the first sealed cell; it does not
 *                 restart with a key, and is never repeated
 * @param in       the cell
 * @param out      receives CELL_WIRE_BYTES
 */
void cell_seal(const key_slot_t *slot, uint64_t counter, const cell_plain_t *in, uint8_t out[CELL_WIRE_BYTES]);

/**
 * Opens one sealed cell.  `out` is written only when the result is CELL_OK.
 *
 * @param slot     the key
 * @param counter  the number the cell must have under this key
 * @param in       the cell as received
 * @param out      receives the cell
 * @return CELL_OK, or why not
 */
cell_status_t cell_open(const key_slot_t *slot, uint64_t counter, const uint8_t in[CELL_WIRE_BYTES], cell_plain_t *out);

/**
 * Reads a cell's flags from its TLP header, the only thing taken from a cell before it is authenticated.
 *
 * @param in     the cell
 * @param flags  receives CELL_FLAG_* bits
 * @return true if the 12 bytes are a cell's TLP header
 */
bool cell_flags(const uint8_t in[CELL_WIRE_BYTES], unsigned *flags);

/* ------------------------------------------------------------------------ */
/* HELLO: the unsealed cell that opens a run (section 4.1)                  */
/* ------------------------------------------------------------------------ */

typedef struct {
    uint8_t role;                             /* HELLO_ROLE_HOST or HELLO_ROLE_ACCELERATOR                   */
    bool    have_peer;                        /* `echo` is the peer's nonce, as this end last heard it      */
    uint8_t nonce[HELLO_NONCE_BYTES];         /* this end's fresh nonce for the run it offers               */
    uint8_t echo[HELLO_NONCE_BYTES];          /* zeros unless have_peer                                     */
} hello_t;

/**
 * Builds a HELLO cell, its direction flag set by the role.
 *
 * @param hello  what to say
 * @param out    receives CELL_WIRE_BYTES
 */
void cell_hello(const hello_t *hello, uint8_t out[CELL_WIRE_BYTES]);

/**
 * Parses a HELLO cell (cell_flags gave CELL_FLAG_HELLO).
 *
 * @param in     the cell
 * @param hello  receives its contents; zeros if it is refused
 * @return true if it is a well-formed HELLO of this version (GUARD_VERSION) whose direction flag fits its role
 */
bool cell_hello_parse(const uint8_t in[CELL_WIRE_BYTES], hello_t *hello);

/* ------------------------------------------------------------------------ */
/* Control messages: one per CTRL cell (section 4.2)                        */
/* ------------------------------------------------------------------------ */

typedef struct {
    uint8_t  type;                            /* CTRL_EK, CTRL_CT, CTRL_READY or CTRL_POLICY */
    uint16_t length;                          /* of the payload                              */
    uint8_t  payload[CTRL_PAYLOAD_MAX];
} ctrl_msg_t;

/**
 * Puts a control message into a CTRL cell.
 *
 * @param msg     the message; msg->length at most CTRL_PAYLOAD_MAX
 * @param credit  the cell's credit return
 * @param out     receives the CTRL cell, ready to seal
 */
void ctrl_to_cell(const ctrl_msg_t *msg, uint8_t credit, cell_plain_t *out);

/**
 * Takes the control message out of an opened CTRL cell.
 *
 * @param in   the cell
 * @param msg  receives the message
 * @return true if it is a CTRL cell holding exactly one well-formed message
 */
bool ctrl_from_cell(const cell_plain_t *in, ctrl_msg_t *msg);

#endif /* CELL_H */
