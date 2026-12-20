/*
 * sender_thread.c -- the transmit thread: sends the packet sender.c prepares
 * at every tick, never fragmented.
 *
 * The peer (see peer.c) starts the thread with sender_start() and writes a
 * byte stream to the sender.  The thread waits for each tick, sends the
 * packet prepared for it, and has sender.c prepare the next one.  This file
 * holds what needs the operating system: the socket, the clock and the
 * thread, and the report of what the thread was granted.
 *
 * Holding the rate.  The sender thread
 *   - runs at real-time priority, so ordinary processes cannot delay it
 *   - works in memory locked in place, so it never waits for a page fault
 *   - sleeps until just before each tick, then watches the clock to the tick
 *   - prepares each packet during the interval before its tick, so that at
 *     the tick itself the only work is send()
 *   - never takes a lock, never waits for another thread (the era snapshot
 *     is read once per era from a lock-free box) and never runs any key
 *     agreement or key derivation
 *   - (Linux only) runs only on its own CPU core, separate from the engine
 *     and receive threads.
 * Priority, locked memory and the core are requested, with a warning if one
 * cannot be had (macOS, for one, cannot pin a thread to a core).  The program
 * still runs, so it can be tried without root, but delays to the sender
 * then show on the wire.
 *
 * Limitation: the operating system may still run other work on the sender's
 * core.  Mitigate by reserving the core at boot (Linux kernel parameters
 * isolcpus=3 nohz_full=3 rcu_nocbs=3 for core 3) and steering network-card
 * interrupts to other cores, or in hardware.
 *
 * Runs on Linux and macOS.  The parts that differ are declared in
 * include/platform.h and implemented in src/platform/sender_linux.c and
 * src/platform/sender_mac.c; everything here is common.
 */

#if defined(__linux__)
#define _GNU_SOURCE /* for the POSIX socket, thread and unistd declarations under -std=c11 */
#endif

#include <arpa/inet.h>
#include <errno.h>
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

#include "block.h"
#include "bytes.h"
#include "constants.h"
#include "gf256.h"
#include "platform.h"
#include "sender.h"
#include "session.h"
#include "wire.h"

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

/* ------------------------------------------------------------------------ */
/* Sender thread                                                            */
/* ------------------------------------------------------------------------ */

/* The sender thread's clock: the tick being waited for and the one just sent. */
typedef struct {
    uint64_t counter;         /* tick number of the prepared packet                      */
    int64_t  deadline_ns;     /* time of that tick                                        */
    int64_t  last_send_ns;    /* time the previous packet was sent                        */
    int64_t  half_interval;   /* lateness beyond which a tick is missed                   */
    long     carried;         /* fractional ns owed, in 1/packets_per_second units        */
    bool     skipped;         /* whether any tick was skipped since the last send         */
} tick_clock_t;

/**
 * Gives up on the current tick: the counter moves to the next tick, which is
 * never reused, so the receiver sees the skipped tick as a gap in the counter
 * and the erasure code absorbs the missing symbol (up to r per block).
 */
static void skip_tick(sender_t *sender, tick_clock_t *clock)
{
    clock->counter++;
    clock->deadline_ns += next_interval_ns(sender, &clock->carried);
    clock->skipped = true;
    sender->stats.missed_ticks++;
}

/**
 * Waits for the next tick, skipping missed ones rather than making them up.
 *
 * A tick is skipped if it falls within half an interval of the previous
 * send (that packet left late, held up inside send() itself) or if the
 * thread wakes more than half an interval after it (preempted, stopped, or
 * waiting for a page fault).  Skipped ticks are then dropped up to the
 * present and the wait resumes at the next tick still to come.  Catching up
 * would instead send a burst, exceeding the fixed rate; a stall is visible on
 * the wire either way, as a gap in the counter.  Each deadline is computed
 * from the previous deadline, not from the wake-up time, so delays do not
 * accumulate.
 */
static void wait_for_tick(sender_t *sender, tick_clock_t *clock)
{
    clock->deadline_ns += next_interval_ns(sender, &clock->carried);
    clock->skipped = false;
    for (;;) {
        while (clock->deadline_ns < clock->last_send_ns + clock->half_interval) {
            skip_tick(sender, clock);
        }
        wait_until(clock->deadline_ns);
        int64_t now = now_ns();
        if (now - clock->deadline_ns <= clock->half_interval) {
            return;
        }
        do {
            skip_tick(sender, clock);
        } while (clock->deadline_ns <= now);
    }
}

/**
 * The sender thread: sends one packet per tick until stop_requested is set.
 * One pass of the loop is one tick:
 *
 *   1. wait for the tick (wait_for_tick)
 *   2. send the packet prepared during the interval before it
 *   3. prepare the next packet (build its block if new, seal its symbol)
 *
 * Preparing ahead means the only work at the tick is send(), so the time a
 * packet leaves does not depend on whether it carries data, a decoy, a key
 * frame or a repair, nor on what sealing it costs.  The cost is one tick of
 * latency.
 *
 * @param sender_arg  the sender_t, as the void * pthread_create passes
 */
static void *sender_thread(void *sender_arg)
{
    sender_t    *sender = sender_arg;
    tick_clock_t clock  = {0};

    sender->realtime_status = realtime_setup(sender->config.cpu, whole_interval_ns(sender));
    atomic_store(&sender->started, true);

    /* Timing starts only once real-time setup is done. */
    clock.counter       = sender->config.first_counter;
    clock.deadline_ns   = now_ns();
    clock.last_send_ns  = clock.deadline_ns;
    clock.half_interval = whole_interval_ns(sender) / 2;
    prepare(sender, clock.counter);

    while (!atomic_load(&sender->stop_requested)) {
        wait_for_tick(sender, &clock);
        if (clock.skipped) {
            prepare(sender, clock.counter);   /* the counter moved: seal the packet for the new one */
        }

        if (clock.counter >= atomic_load(&sender->counter_limit)) {
            /* A counter the counter file has not reserved is never sent: after a crash it could be
             * sent again (PROTOCOL-edge.md 5.1).  Only a counter file that cannot be written gets here. */
            sender->stats.unreserved_ticks++;
            clock.last_send_ns = now_ns();
        } else {
            /* Errors are counted, not acted on: a one-way sender carries on.  MSG_DONTWAIT: a full
             * socket buffer costs this tick's packet, never a wait on the paced thread. */
            if (send(sender->socket_fd, sender->packet, sender->channel->packet_bytes, MSG_DONTWAIT)
                != (ssize_t)sender->channel->packet_bytes) {
                sender->stats.send_errors++;
            }
            clock.last_send_ns = now_ns();

            int64_t lateness_ns = clock.last_send_ns - clock.deadline_ns;
            sender->stats.packets++;
            count_sent_symbol(sender, clock.counter);
            if (lateness_ns > clock.half_interval) {
                sender->stats.late_packets++;
            }
            if (lateness_ns > sender->stats.worst_lateness_ns) {
                sender->stats.worst_lateness_ns = lateness_ns;
            }
        }

        /* Prepare the packet for the next tick now, while there is time. */
        clock.counter++;
        atomic_store(&sender->tx_counter, clock.counter);
        prepare(sender, clock.counter);
    }
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* Starting and stopping                                                    */
/* ------------------------------------------------------------------------ */

void sender_stop(sender_t *sender)
{
    atomic_store(&sender->stop_requested, true);
    if (sender->thread_running) {
        pthread_join(sender->thread, NULL);
        sender->thread_running = false;
    }
    if (sender->socket_fd >= 0) {
        close(sender->socket_fd);
        sender->socket_fd = -1;
    }
    secure_zero(&sender->config.keys, sizeof sender->config.keys);
    secure_zero(&sender->snap, sizeof sender->snap);
    secure_zero(sender->data_key, sizeof sender->data_key);
    secure_zero(&sender->block, sizeof sender->block);     /* held plaintext source symbols */
    secure_zero(&sender->stream, sizeof sender->stream);   /* held the plaintext byte stream */
}

int sender_start(sender_t *sender, const sender_config_t *config)
{
    if (config->packets_per_second < PACKETS_PER_SECOND_MIN ||
        config->packets_per_second > PACKETS_PER_SECOND_MAX) {
        fprintf(stderr, "packets per second must be between %d and %d\n",
                PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX);
        return -1;
    }

    memset(sender, 0, sizeof *sender);
    sender->socket_fd = -1;
    sender->config  = *config;
    sender->channel = config->channel;
    sender->block.block_id = UINT64_MAX;                  /* no block built yet: the first counter forces a build */
    atomic_init(&sender->tx_counter, config->first_counter);
    atomic_init(&sender->tx_era, config->first_counter / era_packets(sender->channel));
    atomic_init(&sender->counter_limit, config->counter_limit);
    stream_init(&sender->stream);
    if (!rs_init(&sender->rs, sender->channel->k, sender->channel->m)) {
        fprintf(stderr, "internal error: bad erasure-code parameters\n");
        secure_zero(&sender->config.keys, sizeof sender->config.keys);
        return -1;
    }

    sender->socket_fd = open_dont_fragment_socket(config->destination_ip, config->destination_port);
    if (sender->socket_fd < 0) {
        secure_zero(&sender->config.keys, sizeof sender->config.keys);
        return -1;
    }

    /* Keep this thread off the sender's core, if possible, and with it the threads it starts later (the
     * receive thread): they inherit its placement, with or without real-time priority. */
    int main_moved_error = (config->cpu >= 0) ? keep_off_cpu(config->cpu) : 0;

    /* Start the sender thread, with a small stack (see SENDER_STACK_BYTES). */
    pthread_attr_t attributes;
    pthread_attr_init(&attributes);
    pthread_attr_setstacksize(&attributes, SENDER_STACK_BYTES);
    int create_error = pthread_create(&sender->thread, &attributes, sender_thread, sender);
    pthread_attr_destroy(&attributes);
    if (create_error != 0) {
        fprintf(stderr, "cannot start the sender thread: %s\n", strerror(create_error));
        sender_stop(sender);                     /* no thread to join: closes the socket and wipes the keys */
        return -1;
    }
    sender->thread_running = true;
    while (!atomic_load(&sender->started)) {
        sched_yield();
    }

    /* Lock the memory the sender thread uses, so sending never waits for a page fault: the sender
     * itself, the era snapshot box it reads at every era start, and the GF(2^8) tables the erasure
     * code reads at every source tick. */
    int memory_error = lock_memory(sender, sizeof *sender, sender->thread);
    if (memory_error == 0) {
        memory_error = lock_region(config->box, sizeof *config->box);
    }
    if (memory_error == 0) {
        memory_error = lock_region(GF_EXP, sizeof GF_EXP);
    }
    if (memory_error == 0) {
        memory_error = lock_region(GF_LOG, sizeof GF_LOG);
    }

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
        fprintf(stderr, "  WARNING: could not keep the engine and receive threads off CPU %d: %s\n", config->cpu,
                strerror(main_moved_error));
    }
    if (rt->realtime) {
        fprintf(stderr, "  real-time priority\n");
    } else {
        if (rt->realtime_detail != NULL) {
            fprintf(stderr, "  WARNING: no real-time priority: %s (%s)\n", rt->realtime_detail,
                    rt->realtime_error == EAGAIN ? "the scheduler declined the reservation; usually transient, retry"
                                                 : "the scheduling parameters were rejected");
        } else {
            fprintf(stderr, "  WARNING: no real-time priority: %s\n", strerror(rt->realtime_error));
        }
    }
    if (memory_error == 0) {
        fprintf(stderr, "  memory locked\n");
    } else {
        fprintf(stderr, "  WARNING: memory not locked: %s\n", strerror(memory_error));
    }

    /* Run without the two that keep other work from delaying packets, but say plainly what that costs. */
    if (!rt->realtime || memory_error != 0) {
        fprintf(stderr,
                "WARNING: running anyway, but the packet timing is not protected: other work on this\n"
                "  machine can delay packets, and those delays show on the wire.  Do not rely on the\n"
                "  link's timing until this is fixed.\n%s", unprotected_timing_advice);
    }
    return 0;
}
