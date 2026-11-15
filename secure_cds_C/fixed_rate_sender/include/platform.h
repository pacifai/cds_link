/*
 * platform.h -- what the sender needs from the operating system.
 *
 * These functions cover the parts of the sender that differ between Linux
  * and macOS.  There is one implementation of each per platform:
  *
  *     ../platform/sender_linux.c   (Linux)
  *     ../platform/sender_mac.c     (macOS)
  *
  * Each of those files is guarded by an #if on its own platform macro
  * (__linux__ or __APPLE__), so the build can compile both files on every
  * platform: the file for the other platform expands to an empty translation
  * unit and contributes no symbols.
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

/* What the sender thread got when it started (see `realtime_setup`). */
typedef struct {
    bool on_own_cpu;      /* true if pinned to the requested CPU                   */
    bool realtime;        /* true if running at real-time priority                 */
    int  pin_error;       /* why pinning failed (errno); 0 if pinned or not tried  */
    int  realtime_error;  /* why real-time priority failed (errno); 0 if it worked */
} realtime_status_t;

/* Nanoseconds on a monotonic clock, in one int64_t. */
int64_t now_ns(void);

/* Sleeps until `deadline_ns` on that clock; returns at once if it has passed. */
void sleep_until(int64_t deadline_ns);

/* Sets "don't fragment" on a UDP socket `fd`.  Returns 0, or -1 after printing the reason. */
int set_dont_fragment(int fd);

/*
 * Pins the calling thread to `cpu` (if cpu >= 0) and raises it to real-time
 * priority, for a thread that runs once per `interval_ns`.  Each step is
 * tried on its own; the result says which succeeded and why the others did
 * not.  Called by the sender thread on itself.
 */
realtime_status_t realtime_setup(int cpu, long interval_ns);

/* Keeps the calling thread (main) off `cpu`.  Returns 0, or an errno value. */
int keep_off_cpu(int cpu);

/* A core to give the sender when none is named, or -1 if none can be kept separate. */
int choose_cpu(void);

/* Whether this process may run on `cpu`. */
bool cpu_is_usable(long cpu);

/* The reason provided when choose_cpu() returns -1. */
extern const char *const no_separate_core_reason;

/*
 * Locks in memory everything the sender thread touches while it runs: the
 * `size` bytes at `region` (the sender and its FIFO) and the stack of
 * `thread`.  Called from `main` after the thread has started.
 * Returns 0 or an errno value.
 */
int lock_memory(const void *region, size_t size, pthread_t thread);

#endif /* PLATFORM_H */
