/*
 * constants.h -- every number the fixed-rate link depends on, in one place.
 * written by Ari Trachtenberg with assistance from Claude
 * verified by Ari Trachtenberg.
 *
 * Grouped by what they control.  Each entry states its valid range and why it
 * has its present value.  Ranges the code relies on are enforced by
 * _Static_assert, so an invalid edit fails to compile.
 *
 * How each constant is declared:
 *   enum           an integer needed at compile time (array sizes, assertions).
 *                  Must fit in an int.
 *   static const   a typed value used only at run time (here, one 64-bit seed).
 */

#ifndef CONSTANTS_H
#define CONSTANTS_H

#include <stdint.h>

/* ------------------------------------------------------------------------ */
/* 1. Network facts.  Properties of Ethernet, IPv4 and UDP: not tunable.    */
/* ------------------------------------------------------------------------ */

enum {
    ETHERNET_MTU_BYTES = 1500,  /* largest IP packet in a standard Ethernet frame.
                                   can be increased to 9000 for networks supporting jumbo frames */
    IPV4_HEADER_BYTES  = 20,    /* minimum IPv4 header size (without options)                 */
    UDP_HEADER_BYTES   = 8
};

/* ------------------------------------------------------------------------ */
/* 2. Packet layout.                                                        */
/*      Multi-byte fields are network byte order (i.e., big-endian).        */
/*                                                                          */
/*      offset  size  field                                                 */
/*           0     8  counter  0, 1, 2, ... one per packet, never repeated  */
/*           8     1  kind     KIND_DUMMY or KIND_DATA                      */
/*           9     2  length   number of payload bytes that are data        */
/*          11  1013  payload  data then zeros; or random bytes if a dummy  */
/* ------------------------------------------------------------------------ */

enum {
    /*
     * Field widths.  The offsets below follow from them.
     *
     * COUNTER_BYTES  Fixed at 8: the code writes it as a uint64_t.
     *                64 bits shouldn't wrap: at a million packets a second they
     *                last 584,000 years.
     * KIND_BYTES     Fixed at 1: one byte holds every kind (see section 3).
     *                This can later be absorbed into the length for efficiency.
     * LENGTH_BYTES   Fixed at 2: the code writes it as a uint16_t, which
     *                holds any payload length up to 65,535.
     */
    COUNTER_BYTES = 8,
    KIND_BYTES    = 1,
    LENGTH_BYTES  = 2,

    OFFSET_COUNTER = 0,
    OFFSET_KIND    = OFFSET_COUNTER + COUNTER_BYTES,
    OFFSET_LENGTH  = OFFSET_KIND    + KIND_BYTES,
    OFFSET_PAYLOAD = OFFSET_LENGTH  + LENGTH_BYTES,
    HEADER_BYTES   = OFFSET_PAYLOAD,                 /* 11 */

    /*
     * PACKET_BYTES_MAX   Largest packet that crosses standard Ethernet in one
     *                    piece, with no fragmenting.  (typically 1472)
     */
    PACKET_BYTES_MAX = ETHERNET_MTU_BYTES - IPV4_HEADER_BYTES - UDP_HEADER_BYTES,

    /*
     * PACKET_BYTES   Size of every packet: the UDP payload.
     *   Range:   HEADER_BYTES + 1 to PACKET_BYTES_MAX (12 to 1472).
     *   Present: 1024.  Leaves 448 bytes of an Ethernet frame free for the
     *            headers a tunnel or VPN adds, fits the smallest link IPv6
     *            allows (1280), and is a power of two.
     */
    PACKET_BYTES  = 1024,

    /* PAYLOAD_BYTES  Data carried by one packet.  Derived: 1013. */
    PAYLOAD_BYTES = PACKET_BYTES - HEADER_BYTES
};

_Static_assert(PACKET_BYTES > HEADER_BYTES,
               "PACKET_BYTES must leave room for at least one payload byte");
_Static_assert(PACKET_BYTES <= PACKET_BYTES_MAX,
               "PACKET_BYTES must fit one Ethernet frame without fragmenting");
_Static_assert(PAYLOAD_BYTES <= UINT16_MAX,
               "PAYLOAD_BYTES must fit the 16-bit length field");

/* ------------------------------------------------------------------------ */
/* 3. Packet kinds.  The value of the "kind" field.                         */
/* ------------------------------------------------------------------------ */

enum {
    /*
     * Range:   0 to 255 each, all different (the field is one byte).
     * Present: the dummy is 0, and a dummy's length and payload are zero too,
     *          so a dummy is all zeros after the counter.
     *          Subsequent encryption is meant to make dummy and data packets
     *          indistinguishable on the wire.
     */
    KIND_DUMMY = 0,
    KIND_DATA  = 1
};

/* ------------------------------------------------------------------------ */
/* 4. Timing.  The packet rate itself is chosen at run time (main.c).       */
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
     *            thread itself needs about 3 KB.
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
/* 5. Receiver.                                                             */
/* ------------------------------------------------------------------------ */

enum {
    /*
     * RECEIVE_BYTES_MAX   Size of the buffer one packet is received into.
     *   Range:   exactly PACKET_BYTES + 1.  The extra byte reveals a packet
     *            that is too long: without it, the operating system would cut
     *            the packet to fit and it would look the right size.
     */
    RECEIVE_BYTES_MAX = PACKET_BYTES + 1,

    /*
     * SOCKET_BUFFER_BYTES   Requested size of the operating system's queue of
     *                       received packets not yet read by the program.
     *   Range:   PACKET_BYTES upwards.  The system may grant less (on Linux
     *            the ceiling is net.core.rmem_max).
     *   Present: 4 MiB.  Linux charges about 2.3 KB for each 1 KB packet, so
     *            this holds about 1,800 packets: 1.8 s at 1,000 packets a
     *            second, enough to ride out a pause in the receiving program.
     */
    SOCKET_BUFFER_BYTES = 4 * 1024 * 1024
};

#endif /* CONSTANTS_H */

