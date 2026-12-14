/*
 * guard_constants.h -- every number the guard depends on, in one place
 * (SPEC/PROTOCOL-guard.md).  Each entry states its range and the reason for
 * its value; what the wire depends on is enforced by _Static_assert.
 */

#ifndef GUARD_CONSTANTS_H
#define GUARD_CONSTANTS_H

#include <stdint.h>

/* ------------------------------------------------------------------------ */
/* 1. The cell (PROTOCOL-guard.md section 1).                               */
/*                                                                          */
/*      cell TLP    = TLP header (12) || sealed cell (4096)                 */
/*      sealed cell = encrypted [ cell header (4) || body (4076) ] || tag (16) */
/*                                                                          */
/*      The TLP header is a three-word memory-write header, sent in the     */
/*      clear and authenticated with the cell.  Byte by byte:               */
/*         0     0x40   Fmt = 3 DW with data, Type = memory write           */
/*         1-3   0      traffic class, attributes; Length = 0, which is     */
/*                      how PCIe writes 1024 words                          */
/*         4-5   0      requester id                                        */
/*         6     0      tag                                                 */
/*         7     0xFF   byte enables                                        */
/*         8-10  0xCD 0x51 0x0A   the address's upper bytes: a fixed mark,  */
/*                      then the protocol version                           */
/*         11    flags << 2       bit 0 epoch, bit 1 direction, bit 2 hello */
/*                                (the address's two low bits stay zero)    */
/* ------------------------------------------------------------------------ */

enum {
    GUARD_VERSION = 10,

    CELL_TLP_HEADER_BYTES = 12,
    CELL_SEALED_BYTES     = 4096,     /* the largest payload PCIe allows: one cell per TLP */
    CELL_TAG_BYTES        = 16,
    CELL_HEADER_BYTES     = 4,        /* inside the ciphertext */
    CELL_BODY_BYTES       = CELL_SEALED_BYTES - CELL_TAG_BYTES - CELL_HEADER_BYTES,   /* 4076 */
    CELL_BODY_WORDS       = CELL_BODY_BYTES / 4,                                      /* 1019 */
    CELL_WIRE_BYTES       = CELL_TLP_HEADER_BYTES + CELL_SEALED_BYTES,                /* 4108 */

    /* Cell types: the edge link's symbol types under new names (T_APP, T_KEY, T_DUMMY). */
    CELL_DATA = 0,                    /* the body carries inner TLP bytes       */
    CELL_CTRL = 1,                    /* the body carries one control message   */
    CELL_FILL = 2,                    /* the body is padding                    */

    /* First-TLP offset when no TLP starts in the cell (the whole body continues one). */
    CELL_NO_TLP = 1023,

    /* Flag bits of header byte 11 (before the shift by 2). */
    CELL_FLAG_EPOCH     = 1,          /* which of two keys sealed the cell: flips at every key change */
    CELL_FLAG_DIRECTION = 2,          /* 0 host to accelerator, 1 accelerator to host                 */
    CELL_FLAG_HELLO     = 4,          /* a HELLO: not sealed (section 4.1)                            */

    /*
     * CREDIT_UNIT_BYTES   One unit of the cell header's 8-bit credit-return field.
     *   Range:   a multiple of 4.  255 units must cover what one cell can carry,
     *            so that credit never lags behind traffic: at least 16.
     *   Present: 64, so one cell can return up to 16,320 bytes.
     */
    CREDIT_UNIT_BYTES = 64,

    /*
     * RX_WINDOW_BYTES   Inner TLP bytes a guard will hold for its local side before the
     *                   far guard must wait: the credit both ends start a run with.
     *   Range:   at least two cells' worth.
     *   Present: 256 KiB.
     */
    RX_WINDOW_BYTES = 256 * 1024
};

_Static_assert(CELL_BODY_BYTES == 4076 && CELL_BODY_WORDS == 1019 && CELL_WIRE_BYTES == 4108, "the cell layout");
_Static_assert(CELL_BODY_BYTES % 4 == 0, "a cell body is whole 4-byte words, as inner TLPs are");
_Static_assert(CELL_BODY_WORDS < CELL_NO_TLP && CELL_NO_TLP < 1024, "offsets and lengths fit their 10-bit fields");
_Static_assert(255 * CREDIT_UNIT_BYTES >= CELL_BODY_BYTES, "one cell can return the credit one cell consumes");

/* ------------------------------------------------------------------------ */
/* 2. Inner TLPs.                                                           */
/* ------------------------------------------------------------------------ */

enum {
    TLP_HEADER_BYTES_MAX  = 16,       /* a four-word header                       */
    TLP_PAYLOAD_BYTES_MAX = 4096,     /* the largest Max_Payload_Size             */
    TLP_DIGEST_BYTES      = 4,        /* the optional end-to-end CRC              */
    TLP_BYTES_MAX         = TLP_HEADER_BYTES_MAX + TLP_PAYLOAD_BYTES_MAX + TLP_DIGEST_BYTES,

    /*
     * TLP_QUEUE_BYTES   Each queue of inner TLPs inside a guard (toward the tunnel, held by
     *                   the governor, toward the local side).  Where credit goes back as the
     *                   local side takes TLPs, the queue toward it never holds more than the
     *                   window.  At an accelerator guard under a guarded policy credit goes back
     *                   as TLPs arrive (PROTOCOL-guard.md 5.3), and this is how far the
     *                   accelerator may fall behind before inbound TLPs are lost.
     *   Range:   a power of two, at least RX_WINDOW_BYTES + TLP_BYTES_MAX.
     *   Present: 1 MiB.
     */
    TLP_QUEUE_BYTES = 1024 * 1024
};

/* ------------------------------------------------------------------------ */
/* 3. Control messages and HELLO (PROTOCOL-guard.md section 4).             */
/*                                                                          */
/*      control message = type (1) || 0 (1) || length (2) || payload        */
/*        EK      own era (8) || EK                                         */
/*        CT      key number: the era it is for (8) || number of the EK     */
/*                answered (8) || CT                                        */
/*        READY   key number (8)                                            */
/*        POLICY  SHA-256 of the policy in force (32)                       */
/*                                                                          */
/*      HELLO body = "CDSLv10\0" (8) || version (1) || role (1) || have-peer (1) */
/*                   || 0 (1) || own nonce (16) || echo of the peer's nonce (16), */
/*                   then zeros to the end of the cell                      */
/* ------------------------------------------------------------------------ */

enum {
    CTRL_EK     = 1,
    CTRL_CT     = 2,
    CTRL_READY  = 3,
    CTRL_POLICY = 4,

    CTRL_HEADER_BYTES  = 4,
    CTRL_PAYLOAD_MAX   = CELL_BODY_BYTES - CTRL_HEADER_BYTES,
    CTRL_QUEUE_SLOTS   = 8,           /* control messages waiting in either direction: three per era are sent */

    HELLO_NONCE_BYTES  = 16,
    HELLO_BODY_BYTES   = 8 + 4 + 2 * HELLO_NONCE_BYTES,     /* 44 */
    HELLO_ROLE_HOST        = 1,
    HELLO_ROLE_ACCELERATOR = 2
};

/* ------------------------------------------------------------------------ */
/* 4. Schedule (PROTOCOL-guard.md sections 4 and 5).                        */
/* ------------------------------------------------------------------------ */

enum {
    /*
     * ERA_CELLS_GEN5_X16   Cells in one second of a PCIe 5.0 x16 link, which is the era:
     *                      504.1 Gbit/s over 4,116 wire bytes per cell.  A guard takes its
     *                      era length in cells from its configuration; softguard, which is
     *                      far slower than hardware, is given a small number.
     */
    ERA_CELLS_GEN5_X16 = 15310000,

    /*
     * BRINGUP_ERA_DIVISOR   While a direction is still under K0 its sender's eras are this
     *                       many times shorter, so that a run reaches its first era key in
     *                       two short eras, not two seconds, and K0 seals few cells.
     *   Range:   the short era must be longer than the firmware's time for one era's
     *            exchange, or a key pair is wiped before its reply arrives (KEEP_DK,
     *            core/include/schedule.h), and should be four times longer: the firmware
     *            requirement of PROTOCOL-guard.md section 4.3 (tests/test_pair.c,
     *            test_firmware_delay).
     *   Present: 64, a short era of 15.6 ms: the firmware needs 3.9 ms or less.
     */
    BRINGUP_ERA_DIVISOR = 64,

    /*
     * K0_ERAS_MAX   Short eras a run may spend under K0 before it fails closed (Late key).
     *   Range:   3 or more (two are the normal bring-up), at most BRINGUP_ERA_DIVISOR, so
     *            that K0 never seals more than one full era of cells.
     *   Present: 32.
     */
    K0_ERAS_MAX = 32,

    /*
     * GRACE_ERAS_*   Eras a sender may go on using an era key when the next one is late,
     *                before it fails closed.  Not a free choice: one AES-GCM key must stay
     *                within 2^34.5 blocks (the figure TLS 1.3 uses, RFC 8446 5.5), and a
     *                one-second era is 2^31.9 blocks at Gen5 x16, 2^32.8 at Gen6, 2^33.8 at
     *                Gen7 (tools/rcalc.py prints the table).
     */
    GRACE_ERAS_GEN5 = 5,
    GRACE_ERAS_GEN6 = 2,
    GRACE_ERAS_GEN7 = 0,

    /* STALL_ERAS   Bring-up eras a guard may send HELLO unanswered before each stall alarm. */
    STALL_ERAS = 64
};

_Static_assert(K0_ERAS_MAX >= 3 && K0_ERAS_MAX <= BRINGUP_ERA_DIVISOR, "K0 seals at most one full era of cells");

/* ------------------------------------------------------------------------ */
/* 5. Policy at the accelerator guard (PROTOCOL-guard.md section 6).        */
/* ------------------------------------------------------------------------ */

enum {
    POLICY_ALLOW_ENTRIES = 8,         /* rows of the inbound allow-list */

    /*
     * READABLE_BYTES_PER_ERA_DEFAULT   The ceiling on readable output, per era (one second):
     *   60,000 bytes = 0.48 Mbit/s, the application data the edge link's backward channel
     *   carried in its classical mode, kept as the starting figure decided on 24 November
     *   2026; in quantum-safe mode that channel carries 0.41 Mbit/s.  Set per link by
     *   signed policy.
     */
    READABLE_BYTES_PER_ERA_DEFAULT = 60000,

    /*
     * RELEASE_INTERVALS_PER_ERA_DEFAULT   How often the governor releases what it holds.
     *   Range:   1 to era length in cells.  More intervals delay readable output less and
     *            cost more of the cap (RELEASE_PATTERN_CHARGE_BYTES each).
     *   Present: 64, so readable output waits at most 15.6 ms and the pattern costs 320 of
     *            the 60,000 bytes.
     */
    RELEASE_INTERVALS_PER_ERA_DEFAULT = 64,

    /*
     * What the shape of the output can say, and is therefore charged to the cap.  The host
     * sees, per release interval, a run of sealed records (all one size, at sequential
     * addresses, contents it cannot read) with readable TLPs somewhere among them.  That
     * view is fixed by: how many sealed records (at most SEALED_PER_INTERVAL_MAX: 3 bytes
     * name the count) and how many readable TLPs (at most READABLE_PER_INTERVAL_MAX: 2 bytes)
     * the interval released, and for each readable TLP its bytes and its place among the
     * sealed records (3 bytes).  So the governor charges
     *     RELEASE_PATTERN_CHARGE_BYTES  per interval, used or not, and
     *     READABLE_TLP_CHARGE_BYTES     per readable TLP, on top of its length.
     */
    SEALED_PER_INTERVAL_MAX      = (1 << 24) - 1,
    READABLE_PER_INTERVAL_MAX    = (1 << 16) - 1,
    RELEASE_PATTERN_CHARGE_BYTES = 3 + 2,
    READABLE_TLP_CHARGE_BYTES    = 3,

    /*
     * Sealed records, provisional format SEAL-1 (PROTOCOL-guard.md 6.2).  Every record is
     * one memory write of SEAL_RECORD_BYTES, at a 4 KiB-aligned place in the sealed window:
     *     run id (32) || sequence number (8) || encrypted [ offset (8) || length (4) || data || zeros ] || tag (16)
     * encrypted under the key of the record's epoch (SEAL_EPOCH_SHIFT below).
     */
    SEAL_RECORD_BYTES  = TLP_PAYLOAD_BYTES_MAX,                                   /* 4096 */
    SEAL_CLEAR_BYTES   = 32 + 8,                                                  /* also the AEAD's associated data */
    SEAL_INNER_BYTES   = SEAL_RECORD_BYTES - SEAL_CLEAR_BYTES - CELL_TAG_BYTES,   /* 4040 */
    SEAL_INNER_HEADER  = 8 + 4,
    SEAL_DATA_MAX      = SEAL_INNER_BYTES - SEAL_INNER_HEADER,                    /* 4028 */
    SEAL_RECORD_AES_BLOCKS = (SEAL_INNER_BYTES + 15) / 16 + 1,    /* 254: GCM's counter blocks, and one for the tag */

    /*
     * SEAL_EPOCH_SHIFT   A run's records are not all sealed under one key: a run never has to
     *                    end, and one AES-GCM key must stay within 2^34.5 blocks (the figure of
     *                    GRACE_ERAS_* above), which one key would pass after about 390 GB of
     *                    records, some six seconds of sealed output at Gen5 x16.  Firmware writes
     *                    the run's seal root (kdf10_seal_key, SEAL_KEY in SPEC/REGISTERS.md); the
     *                    datapath derives the key of epoch e = sequence >> SEAL_EPOCH_SHIFT as
     *                        key_e  = AES-256(root, B(e, 0)) || AES-256(root, B(e, 1))
     *                        B(e, i) = "SEAL-1" (6) || 0 (1) || i (1) || e (8, big-endian)
     *                    AES-256 in counter mode, because the datapath has AES (every cell goes
     *                    through it) and no SHA-256.  The root keys nothing else, so no block it
     *                    encrypts is a GCM counter block.  The nonce is the salt and the sequence
     *                    number, as before: unique within the run, so within each epoch's key.
     *   Range:   2^SEAL_EPOCH_SHIFT x SEAL_RECORD_AES_BLOCKS at most 2^34.5.
     *   Present: 24: 16.8 million records an epoch (69 GB, about a second at Gen5 x16), 2^32.0
     *            blocks under each key.
     */
    SEAL_EPOCH_SHIFT = 24
};

/* 2^34.5, rounded down: the most blocks one AES-GCM key may encrypt (RFC 8446 5.5). */
#define AES_GCM_KEY_BLOCKS_MAX UINT64_C(24296003999)

/*
 * KEY_CELLS_MAX   The most cells one era key may seal: AES_GCM_KEY_BLOCKS_MAX over a cell's blocks,
 *                 counted as SEAL_RECORD_AES_BLOCKS is: the counter blocks of the encrypted header and
 *                 body (255), and one for the tag (256).  A key seals cells for at most 1 + grace eras
 *                 (fw_datapath_config), so fw_init refuses a configuration past this.
 */
enum { CELL_AES_BLOCKS = (CELL_HEADER_BYTES + CELL_BODY_BYTES + 15) / 16 + 1 };

/* Gen6 and Gen7 eras are taken as at most twice and four times Gen5's (tools/rcalc.py). */
#define KEY_CELLS_MAX (AES_GCM_KEY_BLOCKS_MAX / CELL_AES_BLOCKS)

_Static_assert(CELL_AES_BLOCKS == 256, "a cell is 255 counter blocks and one for the tag");
_Static_assert((1 + GRACE_ERAS_GEN5) * (uint64_t)ERA_CELLS_GEN5_X16 <= KEY_CELLS_MAX
               && (1 + GRACE_ERAS_GEN6) * 2 * (uint64_t)ERA_CELLS_GEN5_X16 <= KEY_CELLS_MAX
               && (1 + GRACE_ERAS_GEN7) * 4 * (uint64_t)ERA_CELLS_GEN5_X16 <= KEY_CELLS_MAX,
               "each generation's grace keeps a one-second era key within its AES-GCM limit");
_Static_assert(SEAL_DATA_MAX == 4028 && SEAL_DATA_MAX % 4 == 0, "a sealed record carries whole words");
_Static_assert((UINT64_C(1) << SEAL_EPOCH_SHIFT) * SEAL_RECORD_AES_BLOCKS <= AES_GCM_KEY_BLOCKS_MAX,
               "one epoch's records stay within one AES-GCM key's limit");

/* The label that begins each block an epoch key is derived from: B(e, i) above. */
#define SEAL_EPOCH_LABEL "SEAL-1"

/* ------------------------------------------------------------------------ */
/* 6. Alarms (PROTOCOL-guard.md section 7; SPEC/REGISTERS.md, ALARMS).      */
/*    Bits of the datapath's alarm register, read and cleared by firmware.  */
/* ------------------------------------------------------------------------ */

enum {
    ALARM_TAG           = 1 << 0,     /* a cell failed to open once the run was established: the run is over  */
    ALARM_PROTOCOL      = 1 << 1,     /* an authentic cell broke a rule: data under K0, bad framing, credit   */
    ALARM_KEY_EXHAUSTED = 1 << 2,     /* a key reached its cell limit and was wiped: firmware did not replace it */
    ALARM_CTRL_OVERFLOW = 1 << 3,     /* control messages arrived faster than firmware took them              */
    ALARM_CAP           = 1 << 4,     /* readable output is waiting for the cap                                */
    ALARM_FILTER        = 1 << 5,     /* a TLP outside the allow-list was refused                              */
    ALARM_UNSEAL        = 1 << 6,     /* a sealed record offered for restore did not open                      */

    ALARM_FATAL = ALARM_TAG | ALARM_PROTOCOL | ALARM_KEY_EXHAUSTED | ALARM_CTRL_OVERFLOW   /* these end the run */
};

#endif /* GUARD_CONSTANTS_H */
