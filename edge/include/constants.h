/*
 * constants.h -- every number the link depends on, in one place.
 * written by Ari Trachtenberg with assistance from Claude
 * verified by Ari Trachtenberg.
 *
 * Grouped by what they control.  Each entry states its valid range and why it
 * has its present value.  Ranges the code relies on are enforced by
 * _Static_assert, so an invalid edit fails to compile.
 *
 * The wire format is that of PROTOCOL-edge.md (wire version 9), shared byte for
 * byte with the Python reference in ../ref_python (secure_link.py, "Wire format").
 *
 * How each constant is declared:
 *   enum           an integer needed at compile time (array sizes, assertions).
 *                  Must fit in an int.
 *   static const   a typed value used only at run time (the channel presets).
 */

#ifndef CONSTANTS_H
#define CONSTANTS_H

#include <stdint.h>

#include "rs.h"        /* Reed-Solomon erasure code: RS_K_MAX, RS_M_MAX */
#include "exchange.h"  /* era key exchange (X25519 + ML-KEM), shared with the guard: EK/CT sizes */
#include "schedule.h"  /* per-era key schedule, shared with the guard: SCH_KEEP_DK */
#include "kdf.h"       /* key derivations (root, K0 and era keys, nonces): KDF_RUN_ID_BYTES */

/* ------------------------------------------------------------------------ */
/* 1. Network facts.  Properties of Ethernet, IPv4 and UDP: not tunable.    */
/* ------------------------------------------------------------------------ */

enum {
    ETHERNET_MTU_BYTES = 1500,  /* largest IP packet in a standard Ethernet frame
                                   (9000 on networks with jumbo frames)                       */
    IPV4_HEADER_BYTES  = 20,    /* minimum IPv4 header size (without options)                 */
    UDP_HEADER_BYTES   = 8,

    /* Largest packet that crosses standard Ethernet in one piece, with no fragmenting (1472). */
    PACKET_BYTES_MAX = ETHERNET_MTU_BYTES - IPV4_HEADER_BYTES - UDP_HEADER_BYTES
};

/* ------------------------------------------------------------------------ */
/* 2. Packet layout (PROTOCOL-edge.md section 1).                           */
/*      Multi-byte fields are network byte order (i.e., big-endian).        */
/*                                                                          */
/*      offset  size  field                                                 */
/*           0     1  version     always 9                                  */
/*           1     3  reserved    always 0; receivers reject anything else  */
/*           4    16  run_id      random per run of the sender              */
/*          20     8  counter     never reused by this sender, across runs  */
/*          28     4  reserved    always 0                                  */
/*          32     *  ciphertext  one symbol (section 3), sealed with AEAD  */
/*        last    16  tag         the AEAD's authentication tag             */
/*                                                                          */
/*      The header is 32 bytes so that the ciphertext starts, and every     */
/*      field lies, on a 16-byte boundary.  The header is the AEAD's        */
/*      associated data; the nonce is 4 zero bytes then the counter.        */
/*      Everything about a packet's place follows from the counter:         */
/*      block = counter / m  index = counter % m  era = block / era_blocks  */
/*      index < key_rows is a key row, index < k a data row, else a repair. */
/* ------------------------------------------------------------------------ */

enum {
    WIRE_VERSION = 9,

    VERSION_BYTES   = 1,
    RESERVED_BYTES  = 3,
    RUN_ID_BYTES    = 16,
    COUNTER_BYTES   = 8,
    RESERVED2_BYTES = 4,
    TAG_BYTES       = 16,

    OFFSET_VERSION   = 0,
    OFFSET_RESERVED  = OFFSET_VERSION   + VERSION_BYTES,
    OFFSET_RUN_ID    = OFFSET_RESERVED  + RESERVED_BYTES,
    OFFSET_COUNTER   = OFFSET_RUN_ID    + RUN_ID_BYTES,
    OFFSET_RESERVED2 = OFFSET_COUNTER   + COUNTER_BYTES,
    HEADER_BYTES     = OFFSET_RESERVED2 + RESERVED2_BYTES,  /* 32 */
    OFFSET_CIPHERTEXT = HEADER_BYTES,

    OVERHEAD_BYTES = HEADER_BYTES + TAG_BYTES,              /* 48: packet bytes not carrying the symbol */
    AAD_BYTES      = HEADER_BYTES                           /* the associated data is the header       */
};

_Static_assert(HEADER_BYTES == 32, "the header is 32 bytes so the ciphertext is 16-byte aligned");
_Static_assert(HEADER_BYTES % 16 == 0 && TAG_BYTES % 16 == 0, "header and tag keep 16-byte alignment");

/* ------------------------------------------------------------------------ */
/* 3. Symbol layout: the plaintext of one packet.                           */
/*                                                                          */
/*      offset  size  field                                                 */
/*           0     2  length   bytes of body that are data                  */
/*           2     1  type     T_APP, T_KEY or T_DUMMY                      */
/*           3     *  body     data, then zeros to the end of the symbol    */
/*                                                                          */
/*      The link is a byte stream: an application symbol carries the next   */
/*      `length` bytes of it.  A decoy has length 0 and fills a tick with   */
/*      nothing to send; because the symbol is encrypted, it is             */
/*      indistinguishable from data on the wire.  Key frames (T_KEY) carry  */
/*      the era exchange (section 7) in the first key_rows rows of every    */
/*      block.                                                              */
/* ------------------------------------------------------------------------ */

enum {
    SYMBOL_LENGTH_BYTES = 2,
    SYMBOL_TYPE_BYTES   = 1,
    SYMBOL_HEADER_BYTES = SYMBOL_LENGTH_BYTES + SYMBOL_TYPE_BYTES,   /* 3 */

    T_APP   = 0,   /* application data                                      */
    T_KEY   = 1,   /* a key frame: a fragment of EK or CT (keyframe.h)      */
    T_DUMMY = 2    /* a decoy: nothing to send this tick                    */
};

/* ------------------------------------------------------------------------ */
/* 4. Channels and erasure coding.                                          */
/*                                                                          */
/*      Every m consecutive counters form a block: block = counter / m,     */
/*      index = counter % m.  Indices 0 .. k-1 carry symbols from the       */
/*      stream; indices k .. m-1 carry Reed-Solomon repair symbols, so any  */
/*      k of the m packets rebuild the block.  The two presets are the      */
/*      Python reference's forward_config and backward_config.  The maxima  */
/*      size every buffer; the preset in use is chosen at run time by role. */
/* ------------------------------------------------------------------------ */

enum {
    /* Forward channel (external -> enclave): 1024-byte packets, (22, 16). */
    FWD_PACKET_BYTES = 1024,
    FWD_K            = 16,
    FWD_R            = 6,
    FWD_M            = FWD_K + FWD_R,

    /* Backward channel (enclave -> external): 256-byte packets, (12, 8). */
    BWD_PACKET_BYTES = 256,
    BWD_K            = 8,
    BWD_R            = 4,
    BWD_M            = BWD_K + BWD_R,

    /* The maxima, which size every buffer here. */
    PACKET_BYTES_MAX_CHANNEL = FWD_PACKET_BYTES,
    PAYLOAD_BYTES_MAX        = PACKET_BYTES_MAX_CHANNEL - OVERHEAD_BYTES,   /* 976 */
    APP_PER_SYMBOL_MAX       = PAYLOAD_BYTES_MAX - SYMBOL_HEADER_BYTES,     /* 973 */
    K_MAX                    = FWD_K,
    M_MAX                    = FWD_M,

    /*
     * REORDER_WINDOW   Blocks the receiver holds beyond the one it is waiting
     *                  for, so packets that arrive out of order can still be
     *                  placed.  The Python's reorder_window.
     *   Range:   1 upward; each block costs M_MAX * PAYLOAD_BYTES_MAX bytes.
     *   Present: 8 (about 190 KB for the window).
     */
    REORDER_WINDOW = 8,
    WINDOW_BLOCKS  = REORDER_WINDOW + 1,

    /*
     * LOSS_TIMEOUT_BLOCKS   A block still short of k symbols is given up on
     *                       once this many blocks' worth of later packets
     *                       have arrived.  The Python waits
     *                       loss_timeout_blocks (2) block times on a clock;
     *                       counting packets is the same evidence and keeps
     *                       the clock out of the data path.  Repeats are not
     *                       counted: anyone can replay one.
     *   Range:   1 upward, at most REORDER_WINDOW.
     *   Present: 2.
     */
    LOSS_TIMEOUT_BLOCKS = 2,

    /*
     * STREAM_BYTES   Bytes the sender's input stream can hold ahead of
     *                transmission.
     *   Range:   a power of two, from 2 to 2^30 (the 32-bit positions wrap
     *            cleanly only if the size divides 2^32).
     *   Present: 256 KiB: about 17 forward blocks, 0.18 s at 2,000 packets
     *            a second.
     */
    STREAM_BYTES = 256 * 1024,

    /* The smallest packet that can carry one data byte: header, tag, symbol header, one byte. */
    PACKET_BYTES_MIN_CHANNEL = OVERHEAD_BYTES + SYMBOL_HEADER_BYTES + 1
};

/*
 * One channel's parameters.  Chosen at run time from the two presets below;
 * the era schedule (section 7) is part of the channel because both ends must
 * agree on it.
 */
typedef struct {
    uint16_t packet_bytes;       /* bytes in every packet                                   */
    uint16_t payload_bytes;      /* bytes in the symbol: packet - 48                        */
    uint16_t app_per_symbol;     /* data bytes a symbol can carry: payload - 3              */
    uint16_t frag_per_symbol;    /* key-frame slice a symbol can carry: payload - 3 - 11    */
    uint8_t  k;                  /* source symbols per block                                */
    uint8_t  r;                  /* repair symbols per block                                */
    uint8_t  m;                  /* k + r                                                   */
    uint8_t  key_rows_classical; /* rows of every block that carry key frames, classical    */
    uint8_t  key_rows_pq;        /* the same, quantum-safe                                  */
    uint16_t era_blocks;         /* blocks per era: keys change this often                  */
    uint16_t interval_us;        /* the preset's packet interval (the Python's `interval`):
                                    era_blocks is sized for it, and it gives the peer's rate
                                    when --peer-pps is not set                              */
} channel_t;

static const channel_t CHANNEL_FORWARD = {
    FWD_PACKET_BYTES, FWD_PACKET_BYTES - OVERHEAD_BYTES, FWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES,
    FWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES - 11,
    FWD_K, FWD_R, FWD_M, 1, 1, 90, 500
};
static const channel_t CHANNEL_BACKWARD = {
    BWD_PACKET_BYTES, BWD_PACKET_BYTES - OVERHEAD_BYTES, BWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES,
    BWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES - 11,
    BWD_K, BWD_R, BWD_M, 1, 2, 40, 2000
};

_Static_assert((int)PACKET_BYTES_MAX_CHANNEL <= PACKET_BYTES_MAX, "the largest packet must fit one Ethernet frame");
_Static_assert(BWD_PACKET_BYTES >= PACKET_BYTES_MIN_CHANNEL, "a packet must have room for at least one data byte");
_Static_assert(BWD_PACKET_BYTES <= PACKET_BYTES_MAX_CHANNEL && BWD_M <= M_MAX && BWD_K <= K_MAX,
               "the maxima must cover both presets");
_Static_assert((int)K_MAX <= RS_K_MAX && (int)M_MAX <= RS_M_MAX, "the channels must fit the erasure code's limits");
_Static_assert(PAYLOAD_BYTES_MAX == 976 && (BWD_PACKET_BYTES - OVERHEAD_BYTES) == 208,
               "payload sizes must match the Python reference (976 forward, 208 backward)");
_Static_assert(PAYLOAD_BYTES_MAX % 16 == 0 && (BWD_PACKET_BYTES - OVERHEAD_BYTES) % 16 == 0,
               "symbols are whole 16-byte words");
_Static_assert(APP_PER_SYMBOL_MAX <= UINT16_MAX, "the symbol's 16-bit length field must hold any data length");
_Static_assert(LOSS_TIMEOUT_BLOCKS >= 1 && LOSS_TIMEOUT_BLOCKS <= REORDER_WINDOW,
               "LOSS_TIMEOUT_BLOCKS must lie between 1 and REORDER_WINDOW");
_Static_assert(STREAM_BYTES >= 2 && (STREAM_BYTES & (STREAM_BYTES - 1)) == 0,
               "STREAM_BYTES must be a power of two");
/* K0 is the same in both directions, so the size is what keeps an end's own earlier run, sent back to it,
 * from being taken for the peer's (PROTOCOL-edge.md 4.2 step 2); peer_start() checks the channels in use. */
_Static_assert(FWD_PACKET_BYTES != BWD_PACKET_BYTES,
               "the two channels' packets must differ in size, unless a direction label is added to K0 or the AD");

/* ------------------------------------------------------------------------ */
/* 5. Timing.  The packet rate itself is chosen at run time (main.c).       */
/* ------------------------------------------------------------------------ */

enum {
    NANOSECONDS_PER_SECOND = 1000000000,

    /*
     * PACKETS_PER_SECOND_MIN, _MAX   Limits on the rate the sender accepts.
     *   Range:   MIN at least 1.  MAX at most NANOSECONDS_PER_SECOND, though
     *            intervals under a microsecond may be too fine for system
     *            timers.
     *   Present: the widest sensible span.  An ordinary Linux thread holds
     *            its timing up to a few thousand packets a second; above that
     *            it needs the dedicated core and real-time priority below.
     */
    PACKETS_PER_SECOND_MIN = 1,
    PACKETS_PER_SECOND_MAX = NANOSECONDS_PER_SECOND,

    /*
     * SPIN_BEFORE_DEADLINE_NS   The sender sleeps until this long before each
     *                           tick, then watches the clock until the tick.
     *   Why:     waking from sleep takes the operating system tens of
     *            microseconds, and the delay varies.  Watching the clock for
     *            the last stretch removes that variation from the send time.
     *   Range:   0 (never watch: lowest CPU use, least precise) up to one
     *            interval (never sleep: the most precise, and the core runs
     *            at 100 %).
     *   Present: 50 us.  Covers typical wake-up delays.  Costs 5 % of the
     *            core at 1,000 packets a second; at 20,000 or more, the
     *            sender watches the clock all the time.
     */
    SPIN_BEFORE_DEADLINE_NS = 50000,

    /*
     * SENDER_REALTIME_PRIORITY   Linux SCHED_FIFO priority of the sender
     *                            thread, if the system allows real-time
     *                            scheduling.
     *   Range:   1 to 99; higher runs first.
     *   Present: 40.  Above every ordinary process, so none can delay a
     *            tick; below the kernel's interrupt threads (50 on real-time
     *            kernels), so the network card's own work is never held up.
     */
    SENDER_REALTIME_PRIORITY = 40,

    /*
     * SENDER_STACK_BYTES   Stack size of the sender thread.
     *   Why set: the default (often 8 MiB) all counts against the limit on
     *            locked memory, and would exhaust it for unprivileged users.
     *   Range:   at least 16 KiB (the C library's minimum on Linux).  The
     *            thread itself needs a few KB: one symbol's worth of stack
     *            buffers plus the AEAD's.
     *   Present: 256 KiB.  Ample room for the C library's own calls.
     */
    SENDER_STACK_BYTES = 256 * 1024
};

_Static_assert(PACKETS_PER_SECOND_MIN >= 1 && PACKETS_PER_SECOND_MAX <= NANOSECONDS_PER_SECOND
               && PACKETS_PER_SECOND_MIN <= PACKETS_PER_SECOND_MAX,
               "packet-rate limits must lie between PACKETS_PER_SECOND_MIN and PACKETS_PER_SECOND_MAX");
_Static_assert(SPIN_BEFORE_DEADLINE_NS >= 0, "SPIN_BEFORE_DEADLINE_NS cannot be negative");
_Static_assert(SENDER_REALTIME_PRIORITY >= 1 && SENDER_REALTIME_PRIORITY <= 99,
               "SENDER_REALTIME_PRIORITY must be between 1 and 99");
_Static_assert(SENDER_STACK_BYTES >= 16 * 1024, "SENDER_STACK_BYTES must be at least 16 KiB");

/* ------------------------------------------------------------------------ */
/* 6. Receiver.                                                             */
/* ------------------------------------------------------------------------ */

enum {
    /*
     * RECEIVE_BYTES_MAX   Size of the buffer one packet is received into.
     *   Range:   exactly PACKET_BYTES_MAX_CHANNEL + 1.  The extra byte reveals
     *            a packet that is too long: without it, the operating system
     *            would cut the packet to fit and it would look the right size.
     */
    RECEIVE_BYTES_MAX = PACKET_BYTES_MAX_CHANNEL + 1,

    /*
     * SOCKET_BUFFER_BYTES   Requested size of the operating system's queue of
     *                       received packets not yet read by the program.
     *   Range:   PACKET_BYTES_MAX_CHANNEL upward.  The system may grant less
     *            (on Linux the ceiling is net.core.rmem_max).
     *   Present: 4 MiB.  Linux charges about 2.3 KB for each 1 KB packet, so
     *            this holds about 1,800 packets: 0.9 s at 2,000 packets a
     *            second, enough to ride out a pause in the receiving program.
     */
    SOCKET_BUFFER_BYTES = 4 * 1024 * 1024,

    /*
     * RECEIVE_POLL_US   How long one recv() waits before the receive loop
     *   checks for a stop request and takes era keys from the engine.  The
     *   loop also checks the silence alarm (PROTOCOL-edge.md 5.6) then and
     *   after every datagram, so with nothing arriving the alarm is at most
     *   this late.
     *   Range:   1000 upward, and well below one era of either channel.
     *   Sets only the latency of a stop request, of an era key that arrives
     *   while the link is quiet, and of the silence alarm.
     */
    RECEIVE_POLL_US = 50 * 1000,

    /*
     * ENGINE_STEP_NS   How often the engine looks for a new era to prepare,
     *   key objects to turn into era keys, and counters to persist.
     *   Range:   well below one block time of the faster channel.
     */
    ENGINE_STEP_NS = 1000 * 1000,

    /*
     * PREPARE_AHEAD_BLOCKS   How many blocks before an era boundary the
     *   engine prepares the next era's snapshot.  Late enough that the
     *   encapsulation in it is made to a fresh peer key (the peer keeps only
     *   SCH_KEEP_DK of its own eras' decapsulation keys), early enough that the
     *   snapshot is published before the transmit thread needs it.
     *   Range:   1 upward; the work takes well under one block time.
     */
    PREPARE_AHEAD_BLOCKS = 2
};

/* ------------------------------------------------------------------------ */
/* 7. The era exchange (PROTOCOL-edge.md sections 2 to 5).                  */
/*                                                                          */
/*      Each direction has its own exchange, driven by its receiver: every  */
/*      era the receiver publishes an ephemeral public key EK(j) on the     */
/*      channel it sends, and the sender encapsulates to the newest one it  */
/*      holds and announces CT(g+1) during era g.  Key frames ride in the   */
/*      first key_rows rows of every block, always under K0, cycling        */
/*      through EK(g), CT(g), CT(g+1) (the carousel).                       */
/*                                                                          */
/*     key frame body = kind(1) || num(8 BE) || idx(1) || total(1) || slice */
/*        kind 1 = EK, num = the publisher's own era j                      */
/*        kind 2 = CT, num = the era its key is for; object = j(8) || CT    */
/* ------------------------------------------------------------------------ */

enum {
    K_EK = 1,
    K_CT = 2,

    KF_HEADER_BYTES = 11,              /* kind, num, idx, total                              */
    KF_TOTAL_MAX    = 64,              /* fragments per object the format allows             */

    /*
     * Object sizes: EX_EK_CLASSICAL_BYTES (32), EX_EK_PQ_BYTES (2304), EX_CT_CLASSICAL_BYTES (32),
     * EX_CT_PQ_BYTES (2208) and EX_CT_OBJ_PQ_BYTES (2216: the key number, then the ciphertext) are
     * defined with the exchange itself, in ../../core/include/exchange.h, which this link shares
     * with the guard.
     */
    KEY_OBJ_MAX_BYTES  = EX_EK_PQ_BYTES,     /* the largest key object this link carries   */

    /*
     * Carousel and reassembly bounds, from the largest objects on the smallest
     * channel (frag_per_symbol 194): EK 12 fragments, CT 12, so one cycle is
     * 12 + 12 + 12 = 36 fragments; on the forward channel (962) it is 3 + 3 + 3.
     */
    CAROUSEL_FRAGS_MAX = 36,
    FRAG_BODY_BYTES_MAX = KF_HEADER_BYTES + (FWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES - KF_HEADER_BYTES),   /* 973 */
    REASM_SLOTS     = 6,               /* (kind, num) objects being reassembled: 3 live, room for a change of era */
    REASM_PARTS_MAX = 16,              /* fragments per object: the largest genuine is 12 (at most 16: a bitmask) */
    REASM_BYTES     = 3072,            /* bytes per reassembly slot: >= 12 * 194 and 3 * 962   */

    /*
     * Schedule constants (PROTOCOL-edge.md 4.1, 4.3, 5.1, 5.3).
     */
    /* SCH_KEEP_DK = 3, own receive keys kept in own eras: ../../core/include/schedule.h      */
    KEEP_ERAS        = 4,              /* peer era keys kept                                   */
    STALL_ERAS       = 3,              /* eras without a new era key before a stall alarm      */
    REJOIN_BLOCKS    = 1000,           /* a counter jump beyond this restarts the window       */
    COUNTER_RESERVE_LOG2 = 22          /* counters claimed per write of the counter file: 2^22 */
};

_Static_assert(FWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES - KF_HEADER_BYTES == 962
               && BWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES - KF_HEADER_BYTES == 194,
               "frag_per_symbol must match the Python (962 forward, 194 backward)");
_Static_assert(12 * 194 <= REASM_BYTES && 3 * 962 <= REASM_BYTES && 12 <= REASM_PARTS_MAX && REASM_PARTS_MAX <= 16,
               "a reassembly slot must hold the largest genuine object on either channel");
_Static_assert((EX_EK_PQ_BYTES + 193) / 194 == 12 && (EX_CT_OBJ_PQ_BYTES + 193) / 194 == 12 && CAROUSEL_FRAGS_MAX == 36,
               "the backward quantum-safe carousel is 12 + 12 + 12 fragments");
_Static_assert((int)FRAG_BODY_BYTES_MAX == APP_PER_SYMBOL_MAX, "a key-frame body fills a symbol exactly like data");
_Static_assert((long)RECEIVE_POLL_US * 10 <= (long)BWD_M * 40 * 2000 && (long)RECEIVE_POLL_US * 10 <= (long)FWD_M * 90 * 500,
               "the receive poll must be a small fraction of an era, so the silence alarm keeps to its eras");
_Static_assert((int)RUN_ID_BYTES == (int)KDF_RUN_ID_BYTES, "the run id of the wire header is the one the root is derived with");
_Static_assert(SCH_KEEP_DK == 3, "the schedule constants of PROTOCOL-edge.md 4.1");

/* ------------------------------------------------------------------------ */
/* 8. Classical mode: DEPRECATED, and switched off.                         */
/* ------------------------------------------------------------------------ */

/*
 * CLASSICAL_MODE   Whether the program accepts --mode classical, the exchange
 *                  with X25519 alone.  Quantum-safe mode (pq) is the default
 *                  and the only mode to deploy.
 *   Why off: the long-term strength of classical cryptography is
 *            uncertain (a quantum computer, or new attacks such as
 *            AI-driven ones), and classical mode does not protect a
 *            recording from someone who later breaks X25519 and holds the
 *            PSK (PROTOCOL-edge.md 5.6 and section 8).
 *   Range:   0 (off): --mode classical is refused.
 *            1 (on):  it is accepted, with a warning at start-up.  For the
 *                     classical runs of the end-to-end tests only.  Those
 *                     remain until the classical code is taken out, and run
 *                     only when asked: `make CLASSICAL=1 link` in tests/
 *                     builds a program of its own with the switch on.
 *   Present: 0.
 */
#ifndef CLASSICAL_MODE
#define CLASSICAL_MODE 0
#endif

_Static_assert(CLASSICAL_MODE == 0 || CLASSICAL_MODE == 1, "CLASSICAL_MODE is a switch: 0 (off) or 1 (on)");

/* ------------------------------------------------------------------------ */
/* 9. The FPGA's fixed-rate links (PROTOCOL-edge.md section 6.3).           */
/*                                                                          */
/*      On an FPGA the engine is joined to the transmit side and to the     */
/*      receive side by one-way links in place of cdslink's mailboxes.      */
/*      Time on a link is cut into slots.  In every slot the link carries   */
/*      one message, or a decoy if there is none, from a queue at its       */
/*      sending side to a queue at its receiving side.                      */
/*                                                                          */
/*      cdslink does not use these constants.  They are here so that the    */
/*      model of the links in the tests (tests/engine_io_links.c) and the   */
/*      FPGA's generated constants (fpga/gen/gen_pkg.c) share one copy.     */
/* ------------------------------------------------------------------------ */

enum {
    /*
     * LINK_SLOT_NS   The length of one slot.  Each message waits a slot or
     *   more to cross, and a key object's date can be two slots off.
     *   Range:   small next to an era (about a second).  Links.lean proves
     *            the key schedule still has room for 400 slots of delay at
     *            1 ms (keep_dk_margin_with_links).
     *   Present: 1 ms, the engine's step (ENGINE_STEP_NS).
     */
    LINK_SLOT_NS = ENGINE_STEP_NS,

    /*
     * LINK_PIECE_BYTES   An era's snapshot is too large for one slot, so it
     *   crosses in pieces of this many bytes, one piece per slot.
     *   Range:   large enough that the largest snapshot (35 KB) crosses
     *            within the time the engine prepares an era ahead
     *            (PREPARE_AHEAD_BLOCKS); gen_pkg.c refuses a packet rate
     *            at which it would not.
     *   Present: 4096: the largest snapshot takes 9 slots, a typical one
     *            (7 KB) takes 2.
     */
    LINK_PIECE_BYTES = 4096,

    /*
     * LINK_OBJECT_QUEUE   How many key objects (an EK or a CT received from
     *   the peer) wait at the engine for it to take them.  When one more
     *   arrives at a full queue, the oldest is dropped.
     *   Range:   3 upward.  One era brings 3 (an EK and two CTs).  With
     *            fewer, an engine held up for a few eras loses more than
     *            cdslink's does (measured by tests/links_holdup.c).
     *   Present: 4: one era's set and one spare.
     */
    LINK_OBJECT_QUEUE = 4,

    /*
     * LINK_KEY_QUEUE   How many era keys from the engine wait at the receive
     *   side for it to take them.  When one more arrives at a full queue,
     *   the oldest is dropped.
     *   Range:   1 upward.  Lengths 1 to 8 gave the same results in
     *            tests/links_holdup.c.
     *   Present: 4, as LINK_OBJECT_QUEUE.
     */
    LINK_KEY_QUEUE = 4,

    /*
     * FLOOD_FACTOR   The FPGA's flood alarm, which cdslink does not have.
     *   The peer sends at a fixed rate, so the receive side knows how many
     *   frames to expect in one era's time.  The alarm rises when more than
     *   FLOOD_FACTOR times that many arrive.
     *   Range:   2 upward, to leave room for jitter in the peer's rate.
     *   Present: 2 (docs/FPGA-PLAN-edge.md, decision 20).
     */
    FLOOD_FACTOR = 2
};

_Static_assert(LINK_OBJECT_QUEUE >= 3, "the engine's queue must hold one era's key objects: an EK and two CTs");
_Static_assert(LINK_KEY_QUEUE >= 1, "the era-key queue must hold a key");
_Static_assert(FLOOD_FACTOR >= 2, "the flood alarm needs room for jitter in the peer's rate");
#endif /* CONSTANTS_H */
