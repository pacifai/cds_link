/*
 * sender.c -- sends one fixed-size UDP packet at every tick, never fragmented.
 *
 * The caller (see main.c) enqueues items on the sender's FIFO.  The sender
 * thread dequeues one item per tick, lays it out as a packet (src/packet.c)
 * and sends it.  When nothing is queued, the FIFO supplies a dummy (all
 * zeros), so a packet goes out at every tick regardless.  The interface is
 * in include/sender.h.
 *
 * Holding the rate.  The sender thread
 *   - runs at real-time priority, so ordinary processes cannot delay it
 *   - works in memory locked in place, so it never waits for a page fault
 *   - sleeps until just before each tick, then watches the clock to the tick
 *   - prepares each packet during the interval before its tick, so that at
 *     the tick itself the only work is send()
 *   - (Linux only) runs only on its own CPU core, separate from the main thread.
 * The first two items above are required: the program refuses to start without them,
 * because a sender that can be delayed by other work shows those delays on
 * the wire.  The core is requested, and a warning is printed if it cannot be
 * had (e.g. macOS cannot pin a thread to a core).
 *
 * Limitations:
 * - The operating system can run other work on the sender's core, causing interference.
 *   * Mitigate in hardware or by reserving the core when the machine
 *   * boots, e.g. kernel parameters  isolcpus=3 nohz_full=3 rcu_nocbs=3  for
 *   * core 3, and steer network-card interrupts to other cores.
 *
 * Runs on Linux and macOS.  The parts that differ are declared in
 * include/platform.h and implemented in src/platform/sender_linux.c and
 * src/platform/sender_mac.c; everything here is common.
 */

#if defined(__linux__)
#define _GNU_SOURCE /* for the POSIX socket, thread and unistd declarations under -std=c11 */
#endif

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "constants.h"
#include "fifo.h"
#include "packet.h"
#include "platform.h"
#include "sender.h"
#include "util.h"

/* ------------------------------------------------------------------------ */
/* Socket                                                                   */
/* ------------------------------------------------------------------------ */

/**
 * Opens a UDP socket, connected to ip:port, that never fragments.
 *
 * @param ip    destination IPv4 address, dotted decimal
 * @param port  destination port
 * @return the socket, or -1 after printing the reason
 */
static int open_dont_fragment_socket(const char *ip, uint16_t port)
{
    struct sockaddr_in destination = {0};
    destination.sin_family = AF_INET;
    destination.sin_port   = htons(port);
    if (inet_pton(AF_INET, ip, &destination.sin_addr) != 1) {
        fprintf(stderr, "not an IPv4 address: %s\n", ip);
        return -1;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    if (set_dont_fragment(fd) != 0) {
        close(fd);
        return -1;
    }

    /* connect() on a UDP socket only records the destination, so send() can be used. */
    if (connect(fd, (struct sockaddr *)&destination, sizeof destination) != 0) {
        perror("connect");
        close(fd);
        return -1;
    }
    return fd;
}

/* ------------------------------------------------------------------------ */
/* Timer                                                                    */
/* ------------------------------------------------------------------------ */

/**
 * Sleeps until SPIN_BEFORE_DEADLINE_NS before the deadline, then spins on the
 * clock.  The sleep saves CPU; the spin removes the variable wake-up delay.
 *
 * @param deadline_ns  when to return, on the now_ns() clock
 */
static void wait_until(int64_t deadline_ns)
{
    sleep_until(deadline_ns - SPIN_BEFORE_DEADLINE_NS);
    while (now_ns() < deadline_ns) {
        /* Watch the clock. */
    }
}

/**
 * @param sender  a started sender
 * @return whole nanoseconds per packet interval, rounded down
 */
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
static long next_interval_ns(const sender_t *sender, long *carried)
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
/* Sender thread                                                            */
/* ------------------------------------------------------------------------ */

/**
 * The sender thread: sends one packet per tick until stop_requested is set.
 * One pass of the loop is one tick:
 *
 *   1. wait for the tick
 *   2. send the packet prepared during the interval before it
 *   3. prepare the next packet: dequeue (a dummy, if nothing is queued)
 *      and build
 *
 * Preparing ahead means the only work at the tick is send(), so the time a
 * packet leaves does not depend on whether it is data or a dummy, nor on
 * what building (later: encrypting) it costs.  The cost is one tick of
 * latency: an item enqueued during an interval goes out two ticks later,
 * not one.
 *
 * Each deadline is computed from the previous deadline, not from when the
 * thread woke, so delays do not accumulate.
 *
 * Missed ticks are dropped, not made up.  If the thread wakes more than half
 * an interval after its tick (it was preempted, stopped, or waited for a page
 * fault), that tick and every other tick that has already passed are skipped,
 * and sending resumes at the next tick still to come.  Catching up instead
 * would send a burst of packets back to back, exceeding the fixed rate.  A
 * stall is visible on the wire either way, as a gap, so dropping does not
 * hide it; what prevents stalls is the real-time priority, locked memory
 * and separate core that sender_start() arranges.  Consecutive packets are
 * always at least half an interval apart: a tick is also skipped if it comes
 * within half an interval of the previous send, which covers the case of a
 * thread held up inside send() itself, after its tick was checked.
 *
 * The counter advances for each skipped tick, so it always equals the tick
 * number: no counter is reused, and the receiver sees a skipped tick as a
 * gap in the counter.  A prepared packet whose tick was skipped is rebuilt
 * with the new counter and sent at the next tick: no item is lost.
 *
 * @param sender_arg  a pointer to the sender - must be passed as void *
 *      to match the expected signature of `pthread_create`
 */
static void *sender_thread(void *sender_arg)
{
    // Variable declarations
    sender_t   *sender        = sender_arg;  /* the sender this thread runs */
    uint8_t     packet[PACKET_BYTES];        /* packet built for the next tick */
    fifo_item_t item;                        /* item carried by that packet */
    uint64_t    counter       = 0;           /* tick number, put in each packet */
    long        carried       = 0;           /* fractional ns owed, in 1/packets_per_second units */
    int64_t     deadline_ns;                 /* time of the current tick */
    int64_t     late_after_ns;               /* lateness beyond which a tick is missed: half an interval */
    int64_t     last_send_ns;                /* time the previous packet was sent */
    int64_t     now;                         /* time read just after waking for a tick */
    int64_t     lateness_ns;                 /* how long after its tick a packet was sent */
    bool        skipped;                     /* whether any tick was skipped this pass */

    sender->realtime_status = realtime_setup(sender->config.cpu, whole_interval_ns(sender));
    atomic_store(&sender->started, true);

    /* Timing starts only once real-time setup is done. */
    deadline_ns   = now_ns();
    late_after_ns = whole_interval_ns(sender) / 2;

    /* The packet for the first tick. */
    fifo_dequeue(&sender->fifo, &item);
    packet_encode(packet, counter, &item);

    last_send_ns = deadline_ns;

    while (!atomic_load(&sender->stop_requested)) {
        /* 1. Wait for the tick.  If it was missed, skip every tick that has
         *    passed and wait for the next one instead.  Also skip any tick
         *    within half an interval of the previous send: if that packet
         *    left late (the thread was held up inside send() itself, after
         *    the check below), the next must still keep its distance. */
        deadline_ns += next_interval_ns(sender, &carried);
        skipped = false;
        for (;;) {
            while (deadline_ns < last_send_ns + late_after_ns) {
                counter++;
                sender->stats.missed_ticks++;
                deadline_ns += next_interval_ns(sender, &carried);
                skipped = true;
            }
            wait_until(deadline_ns);
            now = now_ns();
            if (now - deadline_ns <= late_after_ns) {
                break;
            }
            do {
                counter++;
                sender->stats.missed_ticks++;
                deadline_ns += next_interval_ns(sender, &carried);
            } while (deadline_ns <= now);
            skipped = true;
        }
        if (skipped) {
            packet_encode(packet, counter, &item);   /* the counter moved */
        }

        /* 2. Send.  A one-way sender carries on whatever the network reports. */
        if (send(sender->socket_fd, packet, PACKET_BYTES, 0) != PACKET_BYTES) {
            sender->stats.send_errors++;
        }
        last_send_ns = now_ns();
        lateness_ns = last_send_ns - deadline_ns;

        /* Statistics for the packet just sent. */
        sender->stats.packets++;
        if (item.kind == KIND_DATA) {
            sender->stats.data_packets++;
        } else {
            sender->stats.dummy_packets++;
        }
        if (lateness_ns > late_after_ns) {
            sender->stats.late_packets++;
        }
        if (lateness_ns > sender->stats.worst_lateness_ns) {
            sender->stats.worst_lateness_ns = lateness_ns;
        }

        /* 3. Prepare the packet for the next tick, now, while there is time. */
        counter++;
        fifo_dequeue(&sender->fifo, &item);
        packet_encode(packet, counter, &item);
    }
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* Starting and stopping                                                    */
/* ------------------------------------------------------------------------ */

/**
 * Stops the sender thread and closes the socket.  Statistics are final afterwards.
 *
 * @param sender  a sender for which sender_start() returned 0
 */
void sender_stop(sender_t *sender)
{
    atomic_store(&sender->stop_requested, true);
    pthread_join(sender->thread, NULL);
    close(sender->socket_fd);
}

/**
 * Opens the socket and starts the sender thread.  Call from the thread that
 * will enqueue; it is kept off config->cpu.  Prints to stderr what it got.
 *
 * @param sender  caller-owned storage, overwritten; must not move until
 *                sender_stop() returns
 * @param config  copied; packets_per_second in PACKETS_PER_SECOND_MIN ... _MAX,
 *                destination_ip an IPv4 address
 * @return 0 if running with real-time priority and locked memory; call
 *         sender_stop() later.
 *         -1, with nothing left open, if the rate is out
 *         of range, the socket or thread cannot be created, or real-time
 *         priority or locked memory is denied; the reason is printed.
 */
int sender_start(sender_t *sender, const sender_config_t *config)
{
    if (config->packets_per_second < PACKETS_PER_SECOND_MIN ||
        config->packets_per_second > PACKETS_PER_SECOND_MAX) {
        fprintf(stderr, "packets per second must be between %d and %d\n",
                PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX);
        return -1;
    }

    memset(sender, 0, sizeof *sender);
    sender->config = *config;
    fifo_init(&sender->fifo);

    sender->socket_fd = open_dont_fragment_socket(config->destination_ip, config->destination_port);
    if (sender->socket_fd < 0) {
        return -1;
    }

    /* Keep this thread off the sender's core, if possible. */
    int main_moved_error = (config->cpu >= 0) ? keep_off_cpu(config->cpu) : 0;

    /* Start the sender thread, with a small stack (see SENDER_STACK_BYTES). */
    pthread_attr_t attributes;
    pthread_attr_init(&attributes);
    pthread_attr_setstacksize(&attributes, SENDER_STACK_BYTES);
    int create_error = pthread_create(&sender->thread, &attributes, sender_thread, sender);
    pthread_attr_destroy(&attributes);
    if (create_error != 0) {
        fprintf(stderr, "cannot start the sender thread: %s\n", strerror(create_error));
        close(sender->socket_fd);
        return -1;
    }
    while (!atomic_load(&sender->started)) {
        sched_yield();
    }

    /* Lock the memory the sender thread uses, so sending never waits for a page fault. */
    int memory_error = lock_memory(sender, sizeof *sender, sender->thread);

    /* Report what was obtained. */
    const realtime_status_t *rt = &sender->realtime_status;
    fprintf(stderr, "sending %ld packets a second", config->packets_per_second);
    if (config->cpu < 0) {
        fprintf(stderr, "; WARNING: no separate core (%s)", no_separate_core_reason);
    } else if (rt->on_own_cpu) {
        fprintf(stderr, "; sender on CPU %d", config->cpu);
    } else {
        fprintf(stderr, "; WARNING: could not pin the sender to CPU %d: %s", config->cpu, strerror(rt->pin_error));
    }
    fprintf(stderr, "\n");
    if (config->cpu >= 0 && main_moved_error != 0) {
        fprintf(stderr, "  WARNING: could not keep the main thread off CPU %d: %s\n", config->cpu, strerror(main_moved_error));
    }
    if (rt->realtime) {
        fprintf(stderr, "  real-time priority\n");
    } else {
        fprintf(stderr, "  ERROR: no real-time priority: %s\n", strerror(rt->realtime_error));
    }
    if (memory_error == 0) {
        fprintf(stderr, "  memory locked\n");
    } else {
        fprintf(stderr, "  ERROR: memory not locked: %s\n", strerror(memory_error));
    }

    /* Refuse to run without the two that keep other work from delaying packets. */
    if (!rt->realtime || memory_error != 0) {
        fprintf(stderr,
                "refusing to run: a sender that other work can delay shows those delays on the wire.\n"
                "  On Linux, run as root, or grant CAP_SYS_NICE and CAP_IPC_LOCK, or raise\n"
                "  the limits \"ulimit -r\" (real-time priority) and \"ulimit -l\" (locked memory).\n");
        sender_stop(sender);
        return -1;
    }
    return 0;
}
