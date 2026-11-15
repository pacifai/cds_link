/*
 * sender.c -- sends one fixed-size UDP packet at every tick, never fragmented.
 *
 * The application (main) reads lines from standard input and enqueues each
 * as one item.  The sender thread dequeues one item per tick and sends it.
 * When nothing is queued, the FIFO supplies a dummy (all zeros), so a packet
 * goes out at every tick regardless.  The program ends at end of input, once
 * every queued line has been sent.
 *
 *     standard input --> main --> FIFO --> sender thread --> UDP
 *                                           (one packet per tick,
 *                                            on its own CPU core)
 *
 * Holding the rate.  The sender thread
 *   - runs at real-time priority, so ordinary processes cannot delay it;
 *   - works in memory locked in place, so it never waits for a page fault;
 *   - sleeps until just before each tick, then watches the clock to the tick;
 *   - prepares each packet during the interval before its tick, so that at
 *     the tick itself the only work is send();
 *   - on Linux, runs only on its own CPU core, and the main thread is kept
 *     off it.
 * The first two are required: the program refuses to start without them,
 * because a sender that can be delayed by other work shows those delays on
 * the wire.  The core is requested, and a warning is printed if it cannot be
 * had (macOS cannot pin a thread to a core at all).
 *
 * What a program cannot do: stop the operating system from running other
 * work on the sender's core.  For that, reserve the core when the machine
 * boots, e.g. kernel parameters  isolcpus=3 nohz_full=3 rcu_nocbs=3  for
 * core 3, and steer network-card interrupts to other cores.
 *
 * Build:  cc -std=c11 -O2 -Wall -Wextra -pthread -Iinclude sender.c fifo.c -o sender
 * Run:    ./sender DEST_IP DEST_PORT PACKETS_PER_SECOND [CPU] < input.txt
 *         ./sender 127.0.0.1 5000 1000 < input.txt      (CPU chosen automatically)
 *         ./sender 127.0.0.1 5000 1000 3 < input.txt    (sender on CPU 3; Linux only)
 * On Linux, real-time priority and locked memory usually need root, or
 * CAP_SYS_NICE and CAP_IPC_LOCK, or matching "ulimit -r" and "ulimit -l"
 * limits.  On macOS an ordinary user can have both.
 *
 * Runs on Linux and macOS.  The parts that differ are gathered in the
 * "Platform" section below; everything else is common.
 */

#if defined(__linux__)
#define _GNU_SOURCE /* for CPU affinity (pthread_setaffinity_np) and getline() */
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
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/thread_policy.h>
#elif !defined(__linux__)
#error "sender.c supports Linux and macOS"
#endif

#include "constants.h"
#include "fifo.h"

/* ------------------------------------------------------------------------ */
/* The sender                                                               */
/* ------------------------------------------------------------------------ */

/* Chosen by the caller of sender_start(). */
typedef struct {
    const char *destination_ip;
    uint16_t    destination_port;
    long        packets_per_second;   /* PACKETS_PER_SECOND_MIN to _MAX       */
    int         cpu;                  /* core for the sender thread; -1: none */
} sender_config_t;

typedef struct {
    uint64_t packets;            /* every packet sent                         */
    uint64_t data_packets;
    uint64_t dummy_packets;
    uint64_t late_packets;       /* sent over half an interval after its tick */
    uint64_t missed_ticks;       /* ticks skipped, no packet sent (see sender_thread) */
    int64_t  worst_lateness_ns;
    uint64_t send_errors;
} sender_stats_t;

/* What the sender thread obtained when it started (see realtime_setup). */
typedef struct {
    bool on_own_cpu;             /* pinned to config.cpu                      */
    bool realtime;               /* running at real-time priority             */
    int  pin_error;              /* errno values, if not                      */
    int  realtime_error;
} realtime_status_t;

typedef struct {
    sender_config_t   config;
    long              interval_ns;        /* whole nanoseconds per tick        */
    long              interval_remainder; /* see next_interval_ns()            */
    fifo_t            fifo;               /* main enqueues; sender dequeues    */
    int               socket_fd;
    pthread_t         thread;
    atomic_bool       started;            /* realtime_status is filled in      */
    atomic_bool       stop_requested;
    realtime_status_t realtime_status;
    sender_stats_t    stats;              /* final once the thread has ended   */
} sender_t;

/* ------------------------------------------------------------------------ */
/* Platform.  Everything that differs between Linux and macOS.              */
/* ------------------------------------------------------------------------ */

/* Nanoseconds on a monotonic clock, in one int64_t. */
static int64_t now_ns(void);

/* Sleeps until `deadline_ns` on that clock; returns at once if it has passed. */
static void sleep_until(int64_t deadline_ns);

/* Sets "don't fragment" on a UDP socket.  Returns 0, or -1 after printing the reason. */
static int set_dont_fragment(int fd);

/*
 * Pins the calling thread to `cpu` (if cpu >= 0) and raises it to real-time
 * priority, for a thread that runs once per `interval_ns`.  Each step is
 * tried on its own; the result says which succeeded and why the others did
 * not.  Called by the sender thread on itself.
 */
static realtime_status_t realtime_setup(int cpu, long interval_ns);

/* Keeps the calling thread (main) off `cpu`.  Returns 0, or an errno value. */
static int keep_off_cpu(int cpu);

/* A core to give the sender when none is named, or -1 if none can be kept separate. */
static int choose_cpu(void);

/* Whether this process may run on `cpu`. */
static bool cpu_is_usable(long cpu);

/* Why choose_cpu() may return -1, for the warning. */
static const char *no_separate_core_reason;

/*
 * Locks in memory everything the sender thread touches while it runs.
 * Called from main after the thread has started.  Returns 0, or an errno value.
 */
static int lock_memory(sender_t *sender);

#if defined(__linux__)

static int64_t now_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * NANOSECONDS_PER_SECOND + now.tv_nsec;
}

static void sleep_until(int64_t deadline_ns)
{
    struct timespec deadline = {
        .tv_sec  = (time_t)(deadline_ns / NANOSECONDS_PER_SECOND),
        .tv_nsec = (long)(deadline_ns % NANOSECONDS_PER_SECOND)
    };
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL) == EINTR) {
        /* A signal woke us early.  Sleep again until the same deadline. */
    }
}

static int set_dont_fragment(int fd)
{
    /*
     * IP_PMTUDISC_PROBE sets the DF flag on every packet and never splits
     * one on this host.  It also ignores "packet too big" messages from the
     * network, which are not authenticated: with IP_PMTUDISC_DO instead, a
     * forged one could make every send() fail.
     */
    int dont_fragment = IP_PMTUDISC_PROBE;
    if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &dont_fragment, sizeof dont_fragment) != 0) {
        perror("setsockopt(IP_MTU_DISCOVER)");
        return -1;
    }
    return 0;
}

static realtime_status_t realtime_setup(int cpu, long interval_ns)
{
    (void)interval_ns;   /* SCHED_FIFO has no notion of a period */
    realtime_status_t status = {0};

    if (cpu >= 0) {
        cpu_set_t only_this_cpu;
        CPU_ZERO(&only_this_cpu);
        CPU_SET((size_t)cpu, &only_this_cpu);        /* cpu >= 0 here */
        status.pin_error  = pthread_setaffinity_np(pthread_self(), sizeof only_this_cpu, &only_this_cpu);
        status.on_own_cpu = (status.pin_error == 0);
    }

    /* SCHED_FIFO: runs as soon as it is ready, ahead of every ordinary thread. */
    struct sched_param priority = { .sched_priority = SENDER_REALTIME_PRIORITY };
    status.realtime_error = pthread_setschedparam(pthread_self(), SCHED_FIFO, &priority);
    status.realtime       = (status.realtime_error == 0);
    return status;
}

static int keep_off_cpu(int cpu)
{
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof allowed, &allowed) != 0) {
        return errno;
    }
    CPU_CLR((size_t)cpu, &allowed);                  /* callers pass cpu >= 0 */
    return pthread_setaffinity_np(pthread_self(), sizeof allowed, &allowed);
}

/*
 * The highest-numbered core this process may use, so that core 0, where the
 * system tends to put its own work, is avoided.  -1 if the process may use
 * only one core, since then no core can be kept separate.
 */
static int choose_cpu(void)
{
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof allowed, &allowed) != 0 || CPU_COUNT(&allowed) < 2) {
        return -1;
    }
    for (int cpu = CPU_SETSIZE - 1; cpu >= 0; cpu--) {
        if (CPU_ISSET((size_t)cpu, &allowed)) {
            return cpu;
        }
    }
    return -1;
}

static bool cpu_is_usable(long cpu)
{
    cpu_set_t allowed;
    return cpu >= 0 && cpu < CPU_SETSIZE
        && sched_getaffinity(0, sizeof allowed, &allowed) == 0
        && CPU_ISSET((size_t)cpu, &allowed);
}

static const char *no_separate_core_reason = "this process may use only one core (see: taskset -p $$)";

static int lock_memory(sender_t *sender)
{
    /*
     * Lock everything now mapped: the sender's stack and the FIFO included.
     * Only MCL_CURRENT: with MCL_FUTURE, every later allocation would count
     * against the lock limit and fail once it was reached.  The sender
     * thread allocates nothing.
     */
    (void)sender;
    return mlockall(MCL_CURRENT) == 0 ? 0 : errno;
}

#elif defined(__APPLE__)

/* mach_absolute_time() ticks per nanosecond, as a fraction numer/denom. */
static mach_timebase_info_data_t timebase;

static uint64_t ns_to_mach(int64_t ns)
{
    if (timebase.denom == 0) {
        mach_timebase_info(&timebase);
    }
    return (uint64_t)ns * timebase.denom / timebase.numer;
}

static int64_t now_ns(void)
{
    /* CLOCK_UPTIME_RAW is mach_absolute_time() in nanoseconds: the clock mach_wait_until() uses. */
    return (int64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static void sleep_until(int64_t deadline_ns)
{
    if (deadline_ns > now_ns()) {
        mach_wait_until(ns_to_mach(deadline_ns));
    }
}

static int set_dont_fragment(int fd)
{
    /* macOS has no path-MTU mode to choose; this sets the DF flag on every packet. */
    int dont_fragment = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &dont_fragment, sizeof dont_fragment) != 0) {
        perror("setsockopt(IP_DONTFRAG)");
        return -1;
    }
    return 0;
}

static realtime_status_t realtime_setup(int cpu, long interval_ns)
{
    realtime_status_t status = {0};

    /* macOS cannot pin a thread to a core; the affinity API is only a hint, and ignored on Apple silicon. */
    if (cpu >= 0) {
        status.pin_error = ENOTSUP;
    }

    /*
     * The time-constraint policy is how macOS schedules audio and other
     * periodic real-time threads: a thread that, every `period`, needs up to
     * `computation` of CPU time, finished within `constraint` of the tick.
     * Ask for a tenth of the interval, done within half of it.
     */
    thread_time_constraint_policy_data_t policy = {
        .period      = (uint32_t)ns_to_mach(interval_ns),
        .computation = (uint32_t)ns_to_mach(interval_ns / 10 > 0 ? interval_ns / 10 : 1),
        .constraint  = (uint32_t)ns_to_mach(interval_ns / 2 > 0 ? interval_ns / 2 : 1),
        .preemptible = 0
    };
    kern_return_t result = thread_policy_set(pthread_mach_thread_np(pthread_self()),
                                             THREAD_TIME_CONSTRAINT_POLICY,
                                             (thread_policy_t)&policy,
                                             THREAD_TIME_CONSTRAINT_POLICY_COUNT);
    status.realtime       = (result == KERN_SUCCESS);
    status.realtime_error = status.realtime ? 0 : EPERM;
    return status;
}

static int keep_off_cpu(int cpu)
{
    (void)cpu;
    return ENOTSUP;
}

static int choose_cpu(void)
{
    return -1;
}

static bool cpu_is_usable(long cpu)
{
    (void)cpu;
    return false;
}

static const char *no_separate_core_reason = "macOS cannot pin a thread to a core";

static int lock_memory(sender_t *sender)
{
    /*
     * macOS has no mlockall(), so lock the two regions the sender thread
     * touches: the sender (FIFO included) and the thread's own stack.
     * pthread_get_stackaddr_np() returns the top of the stack.
     */
    if (mlock(sender, sizeof *sender) != 0) {
        return errno;
    }
    char  *stack_top  = pthread_get_stackaddr_np(sender->thread);
    size_t stack_size = pthread_get_stacksize_np(sender->thread);
    if (mlock(stack_top - stack_size, stack_size) != 0) {
        return errno;
    }
    return 0;
}

#endif

/* ------------------------------------------------------------------------ */
/* Packet builder                                                           */
/* ------------------------------------------------------------------------ */

static void write_u16_big_endian(uint8_t *dest, uint16_t value)
{
    dest[0] = (uint8_t)(value >> 8);
    dest[1] = (uint8_t)(value);
}

static void write_u64_big_endian(uint8_t *dest, uint64_t value)
{
    for (int i = 0; i < 8; i++) {
        dest[i] = (uint8_t)(value >> (56 - 8 * i));
    }
}

/*
 * Lays out one packet from a counter and an item (see constants.h, section 2).
 * A data item and a dummy take the same path and the same time.
 */
static void build_packet(uint8_t packet[PACKET_BYTES], uint64_t counter, const fifo_item_t *item)
{
    write_u64_big_endian(packet + OFFSET_COUNTER, counter);
    packet[OFFSET_KIND] = item->kind;
    write_u16_big_endian(packet + OFFSET_LENGTH, item->length);
    memcpy(packet + OFFSET_PAYLOAD, item->data, PAYLOAD_BYTES);

    /*
     * ENCRYPTION GOES HERE.  Encrypt and authenticate everything after the
     * counter (kind, length, payload), with the counter as the nonce.  That
     * makes an all-zero dummy indistinguishable from data.  Until then, a
     * dummy is visibly all zeros on the wire.
     *
     * Never encrypt two packets under the same key and nonce.  A zero dummy
     * encrypts to the raw keystream, so one repeat would expose the other
     * packet's contents in full.  The counter never repeats within a run;
     * a fresh key for every run keeps it from repeating across restarts.
     *
     * This runs during the interval before the packet's tick (see
     * sender_thread), so its cost does not move the time the packet leaves.
     */
}

/* ------------------------------------------------------------------------ */
/* Socket                                                                   */
/* ------------------------------------------------------------------------ */

/*
 * Opens a UDP socket that sends to ip:port and never fragments.
 * Returns the socket, or -1 after printing the reason.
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

/*
 * Waits until `deadline_ns`: sleeps until SPIN_BEFORE_DEADLINE_NS before it,
 * then reads the clock in a loop until it arrives.  The sleep saves CPU; the
 * loop takes out the variable delay of waking from sleep.
 */
static void wait_until(int64_t deadline_ns)
{
    sleep_until(deadline_ns - SPIN_BEFORE_DEADLINE_NS);
    while (now_ns() < deadline_ns) {
        /* Watch the clock. */
    }
}

/*
 * The length of the next interval, in nanoseconds.
 *
 * A second rarely divides into packets_per_second whole-nanosecond
 * intervals.  The leftover is carried in `*carried` from tick to tick, and
 * each time it adds up to a whole nanosecond that tick is made one nanosecond
 * longer.  Every packets_per_second intervals then total exactly one second.
 * (In hardware: a phase accumulator.)
 */
static long next_interval_ns(const sender_t *sender, long *carried)
{
    long interval = sender->interval_ns;
    *carried += sender->interval_remainder;
    if (*carried >= sender->config.packets_per_second) {
        *carried -= sender->config.packets_per_second;
        interval += 1;
    }
    return interval;
}

/* ------------------------------------------------------------------------ */
/* Sender thread                                                            */
/* ------------------------------------------------------------------------ */

/*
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
 */
static void *sender_thread(void *argument)
{
    sender_t *sender = argument;

    sender->realtime_status = realtime_setup(sender->config.cpu, sender->interval_ns);
    atomic_store(&sender->started, true);

    uint8_t     packet[PACKET_BYTES];
    fifo_item_t item;
    uint64_t    counter       = 0;
    long        carried       = 0;
    int64_t     deadline_ns   = now_ns();
    int64_t     late_after_ns = sender->interval_ns / 2;

    /* The packet for the first tick. */
    fifo_dequeue(&sender->fifo, &item);
    build_packet(packet, counter, &item);

    int64_t last_send_ns = deadline_ns;

    while (!atomic_load(&sender->stop_requested)) {
        /* 1. Wait for the tick.  If it was missed, skip every tick that has
         *    passed and wait for the next one instead.  Also skip any tick
         *    within half an interval of the previous send: if that packet
         *    left late (the thread was held up inside send() itself, after
         *    the check below), the next must still keep its distance. */
        deadline_ns += next_interval_ns(sender, &carried);
        bool skipped = false;
        for (;;) {
            while (deadline_ns < last_send_ns + late_after_ns) {
                counter++;
                sender->stats.missed_ticks++;
                deadline_ns += next_interval_ns(sender, &carried);
                skipped = true;
            }
            wait_until(deadline_ns);
            int64_t now = now_ns();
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
            build_packet(packet, counter, &item);   /* the counter moved */
        }

        /* 2. Send.  A one-way sender carries on whatever the network reports. */
        if (send(sender->socket_fd, packet, PACKET_BYTES, 0) != PACKET_BYTES) {
            sender->stats.send_errors++;
        }
        last_send_ns = now_ns();
        int64_t lateness_ns = last_send_ns - deadline_ns;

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
        build_packet(packet, counter, &item);
    }
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* Starting and stopping                                                    */
/* ------------------------------------------------------------------------ */

/* Stops the sender thread and closes the socket.  Statistics are final afterwards. */
static void sender_stop(sender_t *sender)
{
    atomic_store(&sender->stop_requested, true);
    pthread_join(sender->thread, NULL);
    close(sender->socket_fd);
}

/*
 * Starts a sender with the given configuration.  Returns 0, or -1 after
 * printing the reason.  Prints what it obtained for holding the rate.
 *
 * Refuses to run without real-time priority and locked memory: without
 * them, other work on the machine can delay packets, and those delays show
 * on the wire.  A separate core is requested, and its absence is a warning.
 *
 * Call from the thread that will enqueue; that thread is kept off the
 * sender's core.
 */
static int sender_start(sender_t *sender, const sender_config_t *config)
{
    if (config->packets_per_second < PACKETS_PER_SECOND_MIN ||
        config->packets_per_second > PACKETS_PER_SECOND_MAX) {
        fprintf(stderr, "packets per second must be between %d and %d\n",
                PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX);
        return -1;
    }

    memset(sender, 0, sizeof *sender);
    sender->config             = *config;
    sender->interval_ns        = NANOSECONDS_PER_SECOND / config->packets_per_second;
    sender->interval_remainder = NANOSECONDS_PER_SECOND % config->packets_per_second;
    fifo_init(&sender->fifo);

    sender->socket_fd = open_dont_fragment_socket(config->destination_ip, config->destination_port);
    if (sender->socket_fd < 0) {
        return -1;
    }

    /* Keep this thread off the sender's core. */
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
    int memory_error = lock_memory(sender);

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

/* ------------------------------------------------------------------------ */
/* Application: standard input to the FIFO                                  */
/* ------------------------------------------------------------------------ */

/* The sender holds the whole FIFO (about 260 KB), so it is not put on the stack. */
static sender_t sender;

/* Sleeps for one packet interval. */
static void sleep_one_interval(void)
{
    sleep_until(now_ns() + sender.interval_ns);
}

/*
 * Enqueues one line, waiting while the FIFO is full: the sender frees one
 * slot per interval.  Returns false if the line can never be sent because it
 * is longer than one packet's payload.
 */
static bool enqueue_line(const char *line, size_t length)
{
    for (;;) {
        switch (fifo_enqueue(&sender.fifo, (const uint8_t *)line, length)) {
        case FIFO_ENQUEUED: return true;
        case DATA_TOO_LONG: return false;
        case FIFO_FULL:     sleep_one_interval(); break;
        }
    }
}

/* Parses a whole decimal number in [min, max] into *value.  False if it is not one. */
static bool parse_number(const char *text, long min, long max, long *value)
{
    char *end;
    errno  = 0;
    *value = strtol(text, &end, 10);
    return errno == 0 && end != text && *end == '\0' && *value >= min && *value <= max;
}

int main(int argc, char **argv)
{
    if (argc != 4 && argc != 5) {
        fprintf(stderr, "usage: %s DEST_IP DEST_PORT PACKETS_PER_SECOND [CPU] < input\n", argv[0]);
        return 2;
    }

    sender_config_t config = { .destination_ip = argv[1] };
    long port, rate, cpu;
    if (!parse_number(argv[2], 1, 65535, &port)) {
        fprintf(stderr, "DEST_PORT must be a number from 1 to 65535\n");
        return 2;
    }
    if (!parse_number(argv[3], PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX, &rate)) {
        fprintf(stderr, "PACKETS_PER_SECOND must be a number from %d to %d\n",
                PACKETS_PER_SECOND_MIN, PACKETS_PER_SECOND_MAX);
        return 2;
    }
    if (argc == 5) {
        if (!parse_number(argv[4], 0, INT32_MAX, &cpu) || !cpu_is_usable(cpu)) {
            fprintf(stderr, "CPU must be one this process may use (%s)\n", no_separate_core_reason);
            return 2;
        }
    } else {
        cpu = choose_cpu();
    }
    config.destination_port   = (uint16_t)port;
    config.packets_per_second = rate;
    config.cpu                = (int)cpu;

    if (sender_start(&sender, &config) != 0) {
        return 1;
    }

    /* Each input line, without its newline, becomes one item. */
    char         *line = NULL;
    size_t        line_capacity = 0;
    ssize_t       line_length;
    unsigned long line_number = 0, lines_too_long = 0;

    while ((line_length = getline(&line, &line_capacity, stdin)) != -1) {
        line_number++;
        if (line_length > 0 && line[line_length - 1] == '\n') {
            line_length--;
        }
        if (!enqueue_line(line, (size_t)line_length)) {
            fprintf(stderr, "line %lu skipped: longer than %d bytes\n", line_number, PAYLOAD_BYTES);
            lines_too_long++;
        }
    }
    free(line);

    /*
     * End of input.  Let the sender empty the FIFO and send the last item:
     * once the FIFO is empty the last item is prepared for the next tick,
     * so two more intervals see it sent.
     */
    while (fifo_count(&sender.fifo) > 0) {
        sleep_one_interval();
    }
    sleep_one_interval();
    sleep_one_interval();
    sender_stop(&sender);

    const sender_stats_t *stats = &sender.stats;
    fprintf(stderr, "sent %llu packets of %d bytes: %llu data, %llu dummy\n",
            (unsigned long long)stats->packets, PACKET_BYTES,
            (unsigned long long)stats->data_packets, (unsigned long long)stats->dummy_packets);
    fprintf(stderr, "missed ticks %llu, late %llu, worst lateness %.3f ms, send errors %llu, lines too long %lu\n",
            (unsigned long long)stats->missed_ticks,
            (unsigned long long)stats->late_packets, (double)stats->worst_lateness_ns / 1e6,
            (unsigned long long)stats->send_errors, lines_too_long);
    return 0;
}
