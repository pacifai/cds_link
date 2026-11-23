/*
 * sender_linux.c -- the Linux implementation of platform.h (platform_random
 * is in common.c).  Compiles to an empty file on any other platform.
 */

#if defined(__linux__)

#define _GNU_SOURCE /* for CPU affinity: sched_getaffinity, pthread_setaffinity_np */

#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>

#include "constants.h"
#include "platform.h"

int64_t now_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * NANOSECONDS_PER_SECOND + now.tv_nsec;
}

void sleep_until(int64_t deadline_ns)
{
    struct timespec deadline = {
        .tv_sec  = (time_t)(deadline_ns / NANOSECONDS_PER_SECOND),
        .tv_nsec = (long)(deadline_ns % NANOSECONDS_PER_SECOND)
    };
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL) == EINTR) {
        /* A signal woke us early.  Sleep again until the same deadline. */
    }
}

int set_dont_fragment(int fd)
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

realtime_status_t realtime_setup(int cpu, long interval_ns)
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

int keep_off_cpu(int cpu)
{
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof allowed, &allowed) != 0) {
        return errno;
    }
    CPU_CLR((size_t)cpu, &allowed);                  /* callers pass cpu >= 0 */
    return pthread_setaffinity_np(pthread_self(), sizeof allowed, &allowed);
}

/**
 * Picks the highest-numbered allowed core, avoiding core 0, where the system
 * tends to put its own work.
 *
 * @return that core, or -1 if the process may use only one core
 */
int choose_cpu(void)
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

bool cpu_is_usable(long cpu)
{
    cpu_set_t allowed;
    return cpu >= 0 && cpu < CPU_SETSIZE
        && sched_getaffinity(0, sizeof allowed, &allowed) == 0
        && CPU_ISSET((size_t)cpu, &allowed);
}

const char *const no_separate_core_reason = "this process may use only one core (see: taskset -p $$)";

const char *const unprotected_timing_advice =
    "  Run as root, or grant CAP_SYS_NICE and CAP_IPC_LOCK, or raise the limits\n"
    "  \"ulimit -r\" (real-time priority) and \"ulimit -l\" (locked memory).\n";

int lock_memory(const void *region, size_t size, pthread_t thread)
{
    /*
     * Lock everything now mapped, which covers the region and the stack.
     * Only MCL_CURRENT: with MCL_FUTURE, every later allocation would count
     * against the lock limit and fail once it was reached.  The sender
     * thread allocates nothing.
     */
    (void)region;
    (void)size;
    (void)thread;
    return mlockall(MCL_CURRENT) == 0 ? 0 : errno;
}

int lock_region(const void *region, size_t size)
{
    (void)region;                      /* mlockall(MCL_CURRENT) in lock_memory() covered it */
    (void)size;
    return 0;
}

#endif /* __linux__ */
