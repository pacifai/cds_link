/*
 * sender_mac.c -- the macOS implementation of platform.h.
 *
 * Compiles to nothing on any other platform.
 */

#if defined(__APPLE__)

#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_error.h>
#include <mach/mach_time.h>
#include <mach/thread_policy.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>

#include "constants.h"
#include "platform.h"

/* mach_absolute_time() ticks per nanosecond, as a fraction numer/denom. */
static mach_timebase_info_data_t timebase;

/**
 * Converts nanoseconds to mach_absolute_time() ticks.
 *
 * @param ns  nanoseconds, >= 0
 * @return the equivalent number of ticks
 */
static uint64_t ns_to_mach(int64_t ns)
{
    if (timebase.denom == 0) {
        mach_timebase_info(&timebase);
    }
    return (uint64_t)ns * timebase.denom / timebase.numer;
}

int64_t now_ns(void)
{
    /* CLOCK_UPTIME_RAW is mach_absolute_time() in nanoseconds: the clock mach_wait_until() uses. */
    return (int64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

void sleep_until(int64_t deadline_ns)
{
    if (deadline_ns > now_ns()) {
        mach_wait_until(ns_to_mach(deadline_ns));
    }
}

int set_dont_fragment(int fd)
{
    /* macOS has no path-MTU mode to choose; this sets the DF flag on every packet. */
    int dont_fragment = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &dont_fragment, sizeof dont_fragment) != 0) {
        perror("setsockopt(IP_DONTFRAG)");
        return -1;
    }
    return 0;
}

realtime_status_t realtime_setup(int cpu, long interval_ns)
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
    status.realtime = (result == KERN_SUCCESS);
    if (!status.realtime) {
        /*
         * Not a permission check: ordinary users may set this policy.  A
         * failure is the scheduler declining to admit another real-time
         * reservation (a system-wide budget, transiently full under load or
         * while a previous sender's reservation is being released), or a
         * rejected parameter.  Report the Mach error itself; errno has no
         * equivalent, so realtime_error is only a generic stand-in.
         */
        status.realtime_error  = (result == KERN_INVALID_ARGUMENT) ? EINVAL : EAGAIN;
        status.realtime_detail = mach_error_string(result);
    }
    return status;
}

/**
 * Not supported on macOS.
 *
 * @param cpu  ignored
 * @return ENOTSUP
 */
int keep_off_cpu(int cpu)
{
    (void)cpu; // mention the parameter to avoid a compilation warning
    return ENOTSUP;
}

/**
 * Not supported on macOS.
 *
 * @return -1
 */
int choose_cpu(void)
{
    return -1;
}

/**
 * Not supported on macOS.
 *
 * @param cpu  ignored
 * @return false
 */
bool cpu_is_usable(long cpu)
{
    (void)cpu; // mention the parameter to avoid a compilation warning
    return false;
}

const char *const no_separate_core_reason = "macOS cannot pin a thread to a core";

int lock_memory(const void *region, size_t size, pthread_t thread)
{
    /*
     * macOS has no mlockall(), so lock the two regions the sender thread
     * touches: the region (the sender, FIFO included) and the thread's own
     * stack.  pthread_get_stackaddr_np() returns the top of the stack.
     */
    if (mlock(region, size) != 0) {
        return errno;
    }
    char  *stack_top  = pthread_get_stackaddr_np(thread);
    size_t stack_size = pthread_get_stacksize_np(thread);
    if (mlock(stack_top - stack_size, stack_size) != 0) {
        return errno;
    }
    return 0;
}

int platform_random(uint8_t *out, size_t length)
{
    /* getentropy() fills at most 256 bytes per call. */
    while (length > 0) {
        size_t piece = length > 256 ? 256 : length;
        if (getentropy(out, piece) != 0) {
            return errno;
        }
        out += piece;
        length -= piece;
    }
    return 0;
}

#endif /* __APPLE__ */
