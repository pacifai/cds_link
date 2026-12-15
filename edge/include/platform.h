/*
 * platform.h -- what the sender needs from the operating system.
 *
 * The parts of the sender that differ between Linux and macOS, one
 * implementation of each per platform, plus what they share:
 *
 *     src/platform/sender_linux.c   Linux
 *     src/platform/sender_mac.c     macOS
 *     src/platform/common.c         both (platform_random)
 *
 * Each platform file is guarded by its platform macro (__linux__ or
 * __APPLE__), so every build compiles all three: the file for the other
 * platform is an empty translation unit.
 */

#ifndef PLATFORM_H
#define PLATFORM_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if !defined(__linux__) && !defined(__APPLE__)
#error "the sender only currently supports Linux and macOS"
#endif

/* What the transmit thread got when it started (see `realtime_setup`). */
typedef struct {
    bool on_own_cpu;      /* true if pinned to the requested CPU                   */
    bool realtime;        /* true if running at real-time priority                 */
    int  pin_error;       /* why pinning failed (errno); 0 if pinned or not tried  */
    int  realtime_error;  /* why real-time priority failed (errno); 0 if it worked */
    const char *realtime_detail;   /* the platform's own explanation of a failure, or NULL:
                                      on macOS the Mach error, which errno cannot express */
} realtime_status_t;

/**
 * Reads a monotonic clock.
 *
 * @return nanoseconds on a monotonic clock
 */
int64_t now_ns(void);

/**
 * Sleeps until the deadline; returns at once if it has passed.
 *
 * @param deadline_ns  when to wake, on the now_ns() clock
 */
void sleep_until(int64_t deadline_ns);

/**
 * Pins the calling thread to a core and raises it to real-time priority,
 * trying each step independently.  Called by the transmit thread on itself;
 * macOS cannot pin (pin_error is ENOTSUP).
 *
 * @param cpu          core to pin to; -1 to skip pinning
 * @param interval_ns  how often the thread runs (used by macOS scheduling)
 * @return which steps succeeded, and the errno of any that failed
 */
realtime_status_t realtime_setup(int cpu, long interval_ns);

/**
 * Locks in memory everything the transmit thread touches (on Linux, every
 * page now mapped).  Called from main after the thread has started.
 *
 * @param region  start of the sender memory region (stream and block included)
 * @param size    bytes at `region`
 * @param thread  the transmit thread, whose stack is also locked
 * @return 0, or an errno value
 */
int lock_memory(const void *region, size_t size, pthread_t thread);

/**
 * Locks one more region the transmit thread reads (the era snapshot box,
 * which lives outside the sender).  On Linux lock_memory() already locked
 * it, so this does nothing.
 *
 * @param region  start of the region
 * @param size    bytes at `region`
 * @return 0, or an errno value
 */
int lock_region(const void *region, size_t size);

/**
 * Picks a core for the transmit thread to have to itself, for when the user
 * does not name one.  The main thread is then kept off that core
 * (keep_off_cpu).
 *
 * @return the core to pin the transmit thread to, or -1 if it cannot have a
 *         core to itself (the process may use only one core, or the
 *         platform cannot pin threads); `no_separate_core_reason` says why
 */
int choose_cpu(void);

/**
 * Says whether this process may run on a core (always false on macOS).
 *
 * @param cpu  a core number
 * @return whether this process may run on `cpu`
 */
bool cpu_is_usable(long cpu);

/**
 * Keeps the calling thread off a core.  ENOTSUP on macOS.
 *
 * @param cpu  the core to avoid, >= 0
 * @return 0, or an errno value
 */
int keep_off_cpu(int cpu);

/* Why choose_cpu() returned -1. */
extern const char *const no_separate_core_reason;

/* How to get real-time priority and locked memory on this platform, printed when either is denied. */
extern const char *const unprotected_timing_advice;

/**
 * Sets "don't fragment" on a UDP socket.
 *
 * @param fd  the socket
 * @return 0, or -1 after printing the reason
 */
int set_dont_fragment(int fd);

/**
 * Fills a buffer with random bytes from the operating system (getentropy).
 * Called by the engine (peer.c) for the run id and every era's key seeds,
 * never from the transmit thread.
 *
 * @param out     receives `length` bytes
 * @param length  how many
 * @return 0, or an errno value on failure
 */
int platform_random(uint8_t *out, size_t length);

#endif /* PLATFORM_H */
