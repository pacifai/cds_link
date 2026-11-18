/*
 * constants.h -- every number the link depends on, in one place.
 * written by Ari Trachtenberg with assistance from Claude
 * verified by Ari Trachtenberg.
 *
 * Grouped by what they control.  Each entry states its valid range and why it
 * has its present value.  Ranges the code relies on are enforced by
 * _Static_assert, so an invalid edit fails to compile.
 *
 * The wire format is version 8 of the protocol, shared byte for byte with
 * the Python reference in ../compare_py (secure_link.py, "Wire format").
 *
 * How each constant is declared:
 *   enum           an integer needed at compile time (array sizes, assertions).
 *                  Must fit in an int.
 *   static const   a typed value used only at run time (the channel presets).
 */

#ifndef CONSTANTS_H
#define CONSTANTS_H

#include <stdint.h>

#include "rs.h"   /* RS_K_MAX, RS_M_MAX: the erasure code's own limits */

/* ------------------------------------------------------------------------ */
/* 1. Network facts.  Properties of Ethernet, IPv4 and UDP: not tunable.    */
/* ------------------------------------------------------------------------ */

enum {
    ETHERNET_MTU_BYTES = 1500,  /* largest IP packet in a standard Ethernet frame.
                                   can be increased to 9000 for networks supporting jumbo frames */
    IPV4_HEADER_BYTES  = 20,    /* minimum IPv4 header size (without options)                 */
    UDP_HEADER_BYTES   = 8,

    /* Largest packet that crosses standard Ethernet in one piece, with no fragmenting (1472). */
    PACKET_BYTES_MAX = ETHERNET_MTU_BYTES - IPV4_HEADER_BYTES - UDP_HEADER_BYTES
};

/* ------------------------------------------------------------------------ */
/* 2. Packet layout (protocol version 8).                                   */
/*      Multi-byte fields are network byte order (i.e., big-endian).        */
/*                                                                          */
/*      offset  size  field                                                 */
/*           0     1  version     always 8                                  */
/*           1     3  reserved    always 0; a receiver rejects anything else */
/*           4    16  session_id  random per run of the sender              */
/*          20     8  counter     0, 1, 2, ... one per tick, never repeated  */
/*          28     4  generation  the key generation in use, XOR a mask     */
/*          32     *  ciphertext  one symbol (section 3), sealed with AEAD  */
/*        last    16  tag         the AEAD's authentication tag             */
/*                                                                          */
/*      The header is 32 bytes so that the ciphertext starts, and every     */
/*      field lies, on a 16-byte boundary.  The header (with the masked     */
/*      generation) and the true generation are the AEAD's associated data. */
/* ------------------------------------------------------------------------ */

enum {
    WIRE_VERSION = 8,

    VERSION_BYTES    = 1,
    RESERVED_BYTES   = 3,
    SESSION_ID_BYTES = 16,
    COUNTER_BYTES    = 8,
    GEN_BYTES        = 4,
    TAG_BYTES        = 16,

    OFFSET_VERSION    = 0,
    OFFSET_RESERVED   = OFFSET_VERSION    + VERSION_BYTES,
    OFFSET_SESSION_ID = OFFSET_RESERVED   + RESERVED_BYTES,
    OFFSET_COUNTER    = OFFSET_SESSION_ID + SESSION_ID_BYTES,
    OFFSET_GEN        = OFFSET_COUNTER    + COUNTER_BYTES,
    HEADER_BYTES      = OFFSET_GEN        + GEN_BYTES,      /* 32 */
    OFFSET_CIPHERTEXT = HEADER_BYTES,

    OVERHEAD_BYTES = HEADER_BYTES + TAG_BYTES,              /* 48: packet bytes not carrying the symbol */
    AAD_BYTES      = HEADER_BYTES + GEN_BYTES               /* 36: header || true generation            */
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
/*      `length` bytes of it.  A dummy has length 0 and fills a tick with   */
/*      nothing to send; because the symbol is encrypted, it is             */
/*      indistinguishable from data on the wire.  Key frames (T_KEY) belong */
/*      to the key exchange and are ignored by this stage.                  */
/* ------------------------------------------------------------------------ */

enum {
    SYMBOL_LENGTH_BYTES = 2,
    SYMBOL_TYPE_BYTES   = 1,
    SYMBOL_HEADER_BYTES = SYMBOL_LENGTH_BYTES + SYMBOL_TYPE_BYTES,   /* 3 */

    T_APP   = 0,   /* application data                                      */
    T_KEY   = 1,   /* a key-exchange frame (not produced or used here yet)  */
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
     *   Range:   1 upwards; each block costs M_MAX * PAYLOAD_BYTES_MAX bytes.
     *   Present: 8 (about 190 KB for the window).
     */
    REORDER_WINDOW = 8,
    WINDOW_BLOCKS  = REORDER_WINDOW + 1,

    /*
     * LOSS_TIMEOUT_BLOCKS   A block that is still short of k symbols is given
     *                       up on once this many blocks' worth of later
     *                       packets have arrived.  The Python waits
     *                       loss_timeout_blocks (2) block times on a clock;
     *                       this receiver counts packets instead, since the
     *                       arrival of later blocks is the same evidence and
     *                       needs no clock in the data path.
     *   Range:   1 upwards, at most REORDER_WINDOW.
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

    /* A tick's symbol index in a block is at most M_MAX - 1. */
    PACKET_BYTES_MIN_CHANNEL = OVERHEAD_BYTES + SYMBOL_HEADER_BYTES + 1
};

/* One channel's parameters.  Chosen at run time from the two presets below. */
typedef struct {
    uint16_t packet_bytes;     /* bytes in every packet                      */
    uint16_t payload_bytes;    /* bytes in the symbol: packet - 48           */
    uint16_t app_per_symbol;   /* data bytes a symbol can carry: payload - 3 */
    uint8_t  k;                /* source symbols per block                   */
    uint8_t  r;                /* repair symbols per block                   */
    uint8_t  m;                /* k + r                                      */
} channel_t;

static const channel_t CHANNEL_FORWARD = {
    FWD_PACKET_BYTES, FWD_PACKET_BYTES - OVERHEAD_BYTES, FWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES,
    FWD_K, FWD_R, FWD_M
};
static const channel_t CHANNEL_BACKWARD = {
    BWD_PACKET_BYTES, BWD_PACKET_BYTES - OVERHEAD_BYTES, BWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES,
    BWD_K, BWD_R, BWD_M
};

_Static_assert(PACKET_BYTES_MAX_CHANNEL <= PACKET_BYTES_MAX, "the largest packet must fit one Ethernet frame");
_Static_assert(BWD_PACKET_BYTES >= PACKET_BYTES_MIN_CHANNEL, "a packet must have room for at least one data byte");
_Static_assert(BWD_PACKET_BYTES <= PACKET_BYTES_MAX_CHANNEL && BWD_M <= M_MAX && BWD_K <= K_MAX,
               "the maxima must cover both presets");
_Static_assert(K_MAX <= RS_K_MAX && M_MAX <= RS_M_MAX, "the channels must fit the erasure code's limits");
_Static_assert(PAYLOAD_BYTES_MAX == 976 && (BWD_PACKET_BYTES - OVERHEAD_BYTES) == 208,
               "payload sizes must match the Python reference (976 forward, 208 backward)");
_Static_assert(PAYLOAD_BYTES_MAX % 16 == 0 && (BWD_PACKET_BYTES - OVERHEAD_BYTES) % 16 == 0,
               "symbols are whole 16-byte words");
_Static_assert(APP_PER_SYMBOL_MAX <= UINT16_MAX, "the symbol's 16-bit length field must hold any data length");
_Static_assert(LOSS_TIMEOUT_BLOCKS >= 1 && LOSS_TIMEOUT_BLOCKS <= REORDER_WINDOW,
               "LOSS_TIMEOUT_BLOCKS must lie between 1 and REORDER_WINDOW");
_Static_assert(STREAM_BYTES >= 2 && (STREAM_BYTES & (STREAM_BYTES - 1)) == 0,
               "STREAM_BYTES must be a power of two");

/* ------------------------------------------------------------------------ */
/* 5. Timing.  The packet rate itself is chosen at run time (main.c).       */
/* ------------------------------------------------------------------------ */

enum {
    NANOSECONDS_PER_SECOND = 1000000000,

    /*
     * PACKETS_PER_SECOND_MIN, _MAX   Limits on the rate the sender accepts.
     *   Range:   MIN at least 1.  MAX at most NANOSECONDS_PER_SECOND, although
     *             anything beyond one microsecond could be too fine for system
     *             timers.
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
     *   Range:   PACKET_BYTES_MAX_CHANNEL upwards.  The system may grant less
     *            (on Linux the ceiling is net.core.rmem_max).
     *   Present: 4 MiB.  Linux charges about 2.3 KB for each 1 KB packet, so
     *            this holds about 1,800 packets: 0.9 s at 2,000 packets a
     *            second, enough to ride out a pause in the receiving program.
     */
    SOCKET_BUFFER_BYTES = 4 * 1024 * 1024
};

/* ------------------------------------------------------------------------ */
/* 7. Key exchange and generations (the Python's key frames, KF, and         */
/*    ProtocolConfig's key-schedule fields).                                 */
/*                                                                          */
/*      key frame body = kind(1) || gen(4 BE) || idx(1) || total(1) || slice */
/*      carried in a T_KEY symbol; an object (advert or response) is cut    */
/*      into frag_per_symbol = payload - 10 byte slices.                     */
/* ------------------------------------------------------------------------ */

enum {
    K_ADVERT = 1,                      /* this side's per-generation public keys           */
    K_RESP   = 2,                      /* the quantum-safe answer to a peer advert         */

    KF_HEADER_BYTES = 7,               /* kind, gen, idx, total                            */
    KF_TOTAL_MAX    = 64,              /* _key_frame: 0 < total <= 64                      */

    KX_ADVERT_CLASSICAL_BYTES = 32,    /* an X25519 public key                             */
    KX_ADVERT_PQ_BYTES  = 32 + 1184,   /* X25519 public key || ML-KEM-768 ek: 1216         */
    KX_RESP_MIN_BYTES   = 1 + 8 + 1088,         /* flag || bind || ct: 1097                 */
    KX_RESP_MAX_BYTES   = 1 + 8 + 2 * 1088,     /* ... || ct_static: 2185                   */
    KX_OBJ_MAX_BYTES    = KX_RESP_MAX_BYTES,
    KX_BIND_BYTES       = 8,

    /*
     * Table sizes.  The Python keeps dicts; these are the bounds a hardware
     * version would have.  Each is a few more than the protocol can have live
     * at once (keep_generations = 4 plus the one being introduced), and a
     * table that fills evicts its lowest generation, which is counted.
     */
    KX_GENS        = 8,                /* generations held per exchange                     */
    OBJ_GENS       = 8,                /* key objects held per kind                         */
    KEYQ_SLOTS     = 8,                /* objects queued for sending (deduplicated)          */
    REASM_SLOTS    = 8,                /* (kind, gen) objects being reassembled              */
    REASM_PARTS_MAX = 16,              /* fragments per object: the largest genuine is 12    */
    REASM_BYTES    = 4096,             /* bytes per reassembly slot: >= 3 * 966 and 12 * 198 */
    PARK_SLOTS     = 4 * M_MAX,        /* packets parked for a generation not yet established (pending maxlen 4*m) */
    IKEY_SLOTS     = 8,                /* receive-side packet keys cached by generation      */
    KEYPOOL_SLOTS  = 4                 /* ready ephemeral key pairs, main thread -> sender   */
};

/* One channel's key-schedule parameters (ProtocolConfig; the sender's channel governs). */
typedef struct {
    uint16_t era_blocks;         /* blocks per generation                                   */
    uint16_t key_repeat_blocks;  /* re-send the current key objects every this many blocks  */
    uint16_t key_switch_blocks;  /* blocks after an object first went out before its generation may be used */
    uint16_t keep_generations;   /* generations kept below the one in use                   */
    uint16_t stall_generations;  /* eras without a new peer generation before a stall alarm */
    uint8_t  key_cap;            /* key symbols per block while data waits: max(1, k * key_share) */
    uint16_t frag_per_symbol;    /* payload - 3 - 7                                         */
} kx_params_t;

static const kx_params_t KX_FORWARD  = { 90, 6, 12, 4, 3, FWD_K / 2, FWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES - KF_HEADER_BYTES };
static const kx_params_t KX_BACKWARD = { 40, 6, 12, 4, 3, BWD_K / 2, BWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES - KF_HEADER_BYTES };

_Static_assert(FWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES - KF_HEADER_BYTES == 966
               && BWD_PACKET_BYTES - OVERHEAD_BYTES - SYMBOL_HEADER_BYTES - KF_HEADER_BYTES == 198,
               "frag_per_symbol must match the Python (966 forward, 198 backward)");
_Static_assert(12 <= REASM_PARTS_MAX && KX_RESP_MAX_BYTES <= REASM_BYTES
               && 3 * 966 <= REASM_BYTES && 12 * 198 <= REASM_BYTES,
               "a reassembly slot must hold the largest genuine object on either channel");
_Static_assert(KX_GENS >= 4 + 2 && OBJ_GENS >= 4 + 2, "tables must hold keep_generations plus the generations in flight");
_Static_assert((KEYPOOL_SLOTS & (KEYPOOL_SLOTS - 1)) == 0, "KEYPOOL_SLOTS must be a power of two");
_Static_assert(KEYPOOL_SLOTS >= 2, "the key pool must hold at least two key pairs");

#endif /* CONSTANTS_H */
