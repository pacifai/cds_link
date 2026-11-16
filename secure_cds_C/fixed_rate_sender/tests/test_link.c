/*
 * test_link.c -- end-to-end tests of the real sender over UDP on loopback.
 *
 * Each test runs the program (fixed_rate_sender/main.c) as a child process
 * in --sender mode, feeds it lines on standard input, and receives its
 * packets on 127.0.0.1 in place of --receiver.  Every packet is timestamped by the
 * kernel as it arrives (SO_TIMESTAMP), and the test checks:
 *
 *   size      every packet is exactly PACKET_BYTES, data or dummy;
 *   content   every line arrives, once, in order, byte for byte;
 *   rate      the packet counter advances at the requested rate;
 *   spacing   packets arrive on schedule, and never in a burst;
 *   stalls    when the sender is held up, the ticks it missed are dropped,
 *             not sent late in a burst;
 *   timing    data packets and dummies leave at the same offset from their
 *             tick: the sender's work does not show in the departure time.
 *
 * Usage:  test_link PATH_TO_CDSLINK     (`make link` in this directory)
 * The sender needs real-time priority and locked memory, and refuses to run
 * without them; on Linux that usually means root (see main.c).
 */
#define _DEFAULT_SOURCE   /* POSIX and socket declarations under -std=c11 on Linux */

#include "check.h"
#include "constants.h"
#include "packet.h"

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------------ */
/* Parameters                                                               */
/* ------------------------------------------------------------------------ */

enum {
    RATE_PPS     = 1000,                    /* packets a second asked of the sender */
    INTERVAL_US  = 1000000 / RATE_PPS,      /* one tick, in microseconds            */

    LINES        = 1500,                    /* lines sent in each test              */
    PAUSE_MS     = 1000,                    /* pause halfway through the lines, so  */
                                            /* the sender sends dummies for a while */

    STALL_AFTER_MS = 300,                   /* stall test: when, after the first    */
    STALL_MS       = 200,                   /* half of the lines, and for how long  */

    ALTERNATE_GAP_US = 2 * INTERVAL_US,     /* timing test: one line every two      */
                                            /* ticks, so data and dummies alternate */

    MAX_PACKETS  = 20000,                   /* far more than a test can produce     */
    RECV_TIMEOUT_MS = 300,                  /* how often the receive loop looks up  */
    TIMEOUT_SECONDS = 60                    /* SIGALRM ends a test that hangs       */
};

/*
 * Tolerances.  The sender is not guaranteed real-time priority or its own
 * core when tests run, so occasional scheduling delays must be allowed for.
 */
#define RATE_TOLERANCE         0.01    /* measured tick rate within 1 % of RATE_PPS        */
#define MISSED_FRACTION_MAX    0.01    /* at most 1 % of ticks skipped by the sender       */
#define OFF_SCHEDULE_FRACTION_MAX 0.01 /* at most 1 % of gaps more than half a tick off    */
#define SHORT_GAP_FRACTION_MAX 0.001   /* at most 0.1 % of gaps under half a tick (bursts) */

/*
 * Timing test: the departure offsets of data packets and of dummies are
 * compared with Welch's t-test.  A difference counts only if it is both statistically
 * clear (|t| above T_STATISTIC_MAX: about one false alarm in 10^5 runs) and
 * large enough to matter at the timestamps' microsecond resolution.
 */
#define T_STATISTIC_MAX        4.5
#define MEAN_SHIFT_MAX_US      2.0
#define TIMING_SAMPLES_MIN     100     /* packets of each kind needed for the comparison */

/* ------------------------------------------------------------------------ */
/* Expected data                                                            */
/* ------------------------------------------------------------------------ */

/**
 * @param n  line number
 * @return the length of line n, 0 to PAYLOAD_BYTES
 */
static size_t line_length(uint32_t n)
{
    return (n * 37u) % (PAYLOAD_BYTES + 1);
}

/**
 * Writes the text of line n: printable, different for every n, no newline.
 *
 * @param buf  receives line_length(n) bytes
 * @param n    line number
 */
static void fill_line(char *buf, uint32_t n)
{
    size_t length = line_length(n);
    for (size_t i = 0; i < length; i++) {
        buf[i] = (char)('a' + (n + i) % 26);
    }
}

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

/**
 * Sleeps, resuming after signals.
 *
 * @param us  microseconds
 */
static void sleep_us(long us)
{
    struct timespec t = { .tv_sec = us / 1000000, .tv_nsec = (us % 1000000) * 1000L };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {
    }
}

/**
 * Sleeps, resuming after signals.
 *
 * @param ms  milliseconds
 */
static void sleep_ms(long ms)
{
    sleep_us(ms * 1000);
}

/**
 * @param buf     bytes to test
 * @param length  number of bytes
 * @return 1 if every byte is zero, else 0
 */
static int all_zero(const uint8_t *buf, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        if (buf[i] != 0) {
            return 0;
        }
    }
    return 1;
}

/**
 * qsort() comparator for int64_t.
 *
 * @param a  first int64_t
 * @param b  second int64_t
 * @return negative, zero or positive as a is less than, equal to or greater than b
 */
static int compare_int64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

/* ------------------------------------------------------------------------ */
/* Report                                                                   */
/* ------------------------------------------------------------------------ */

/*
 * Each test prints its findings as plain sentences under short headings, on
 * standard output so they stay in order when piped.  A row that is checked
 * starts with "ok" or "FAIL"; a note, which is context only, starts blank.
 */

/**
 * Prints one line of the report: a verdict column, then the sentence.  A
 * '\n' in the sentence continues it on the next line, under the text.
 *
 * @param verdict  "ok", "FAIL" or ""
 * @param fmt      printf format of the sentence
 * @param args     its arguments
 */
static void print_row(const char *verdict, const char *fmt, va_list args)
{
    char text[1024];
    vsnprintf(text, sizeof text, fmt, args);
    printf("    %-6s", verdict);
    for (const char *p = text; *p != '\0'; p++) {
        if (*p == '\n') {
            fputs("\n          ", stdout);
        } else {
            putchar(*p);
        }
    }
    putchar('\n');
}

/**
 * Prints a checked row; a failure counts against the current test.
 *
 * @param ok   nonzero if the check passed
 * @param fmt  printf format of the sentence, then its arguments
 */
__attribute__((format(printf, 2, 3)))
static void row(int ok, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    print_row(ok ? "ok" : "FAIL", fmt, args);
    va_end(args);
    if (!ok) {
        checks_failed++;
    }
}

/**
 * Prints a row of context, which is not checked.
 *
 * @param fmt  printf format of the sentence, then its arguments
 */
__attribute__((format(printf, 1, 2)))
static void note(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    print_row("", fmt, args);
    va_end(args);
}

/**
 * Starts a group of rows.
 *
 * @param fmt  printf format of the heading, then its arguments
 */
__attribute__((format(printf, 1, 2)))
static void section(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    fputs("\n  ", stdout);
    vprintf(fmt, args);
    putchar('\n');
    va_end(args);
}

/* ------------------------------------------------------------------------ */
/* Feeding the sender                                                       */
/* ------------------------------------------------------------------------ */

typedef struct {
    int   fd;            /* write end of the sender's standard input */
    pid_t sender_pid;
    int   stall;         /* stop the sender for STALL_MS partway through */
    int   alternate;     /* one line every two ticks, instead of two bursts */
} feeder_t;

/**
 * Writes every byte, retrying short and interrupted writes.
 *
 * @param fd      where to write
 * @param buf     the bytes
 * @param length  number of bytes
 * @return 0, or -1 on error
 */
static int write_all(int fd, const char *buf, size_t length)
{
    while (length > 0) {
        ssize_t n = write(fd, buf, length);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        buf += n;
        length -= (size_t)n;
    }
    return 0;
}

/**
 * Writes line n and its newline.
 *
 * @param fd  where to write
 * @param n   line number
 * @return 0, or -1 on error
 */
static int write_line(int fd, uint32_t n)
{
    char buf[PAYLOAD_BYTES + 1];
    fill_line(buf, n);
    buf[line_length(n)] = '\n';
    return write_all(fd, buf, line_length(n) + 1);
}

/**
 * Writes the lines, then closes the sender's input.  Normally in two bursts
 * with a pause between, so the sender sends dummies for a while; in the
 * stall test, the pause also holds the sender up with SIGSTOP.  In
 * alternating mode, one line every two ticks: data and dummies then
 * interleave finely, so any slow wander between the sender's clock and the
 * receiver's affects both alike.
 *
 * @param arg  the feeder_t
 * @return NULL
 */
static void *feeder_thread(void *arg)
{
    feeder_t *f = arg;
    uint32_t n = 0;
    if (f->alternate) {
        for (; n < LINES; n++) {
            if (write_line(f->fd, n) != 0) {
                break;
            }
            sleep_us(ALTERNATE_GAP_US);
        }
        goto done;
    }
    for (; n < LINES / 2; n++) {
        if (write_line(f->fd, n) != 0) {
            goto done;
        }
    }
    if (f->stall) {
        sleep_ms(STALL_AFTER_MS);
        kill(f->sender_pid, SIGSTOP);
        sleep_ms(STALL_MS);
        kill(f->sender_pid, SIGCONT);
        sleep_ms(PAUSE_MS - STALL_AFTER_MS - STALL_MS);
    } else {
        sleep_ms(PAUSE_MS);
    }
    for (; n < LINES; n++) {
        if (write_line(f->fd, n) != 0) {
            break;
        }
    }
done:
    close(f->fd);   /* end of input: the sender drains its FIFO and exits */
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* Receiving                                                                */
/* ------------------------------------------------------------------------ */

typedef struct {
    uint64_t counter;
    int64_t  arrival_us;   /* kernel receive timestamp */
    uint8_t  kind;         /* KIND_DATA or KIND_DUMMY */
} arrival_t;

typedef struct {
    arrival_t *arrivals;      /* one per packet of the right size */
    size_t     packets;
    uint32_t   data_packets;  /* also the index of the next expected line */
    uint32_t   dummy_packets;
    uint32_t   wrong_size;
    uint32_t   bad_content;
    uint32_t   no_timestamp;
} received_t;

/**
 * Opens a timestamping UDP socket on 127.0.0.1 at a port the system picks.
 *
 * @param port  receives the port
 * @return the socket, or -1 after printing the reason
 */
static int open_socket(uint16_t *port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    int buffer_bytes = SOCKET_BUFFER_BYTES;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer_bytes, sizeof buffer_bytes);
    int on = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &on, sizeof on) != 0) {
        perror("setsockopt(SO_TIMESTAMP)");
    }
    struct timeval timeout = { .tv_sec = 0, .tv_usec = RECV_TIMEOUT_MS * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);

    struct sockaddr_in local = {0};
    local.sin_family      = AF_INET;
    local.sin_port        = 0;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof local;
    if (bind(fd, (struct sockaddr *)&local, sizeof local) != 0 ||
        getsockname(fd, (struct sockaddr *)&local, &length) != 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    *port = ntohs(local.sin_port);
    return fd;
}

/**
 * Checks one packet of the right size and records its arrival.  Decoded with
 * the link's own packet_decode(), so the test sees exactly what the receiver
 * sees; the content is then checked against the lines the test fed in.
 *
 * @param r           the totals and arrivals so far; updated
 * @param bytes       PACKET_BYTES bytes
 * @param arrival_us  kernel receive time, in microseconds
 */
static void record_packet(received_t *r, const uint8_t *bytes, int64_t arrival_us)
{
    packet_t packet;
    if (packet_decode(bytes, PACKET_BYTES, &packet) != PACKET_DECODED) {
        r->packets++;
        r->bad_content++;
        return;
    }

    if (r->packets < MAX_PACKETS) {
        r->arrivals[r->packets].counter    = packet.counter;
        r->arrivals[r->packets].arrival_us = arrival_us;
        r->arrivals[r->packets].kind       = packet.kind;
    }
    r->packets++;

    if (packet.kind == KIND_DUMMY) {
        r->dummy_packets++;
        if (packet.length != 0 || !all_zero(packet.payload, PAYLOAD_BYTES)) {
            r->bad_content++;
        }
        return;
    }
    uint32_t n = r->data_packets++;
    char expected[PAYLOAD_BYTES];
    fill_line(expected, n);
    if (packet.kind != KIND_DATA
        || n >= LINES
        || packet.length != line_length(n)
        || memcmp(packet.payload, expected, packet.length) != 0
        || !all_zero(packet.payload + packet.length, PAYLOAD_BYTES - packet.length)) {
        if (r->bad_content++ < 5) {
            note("Packet %llu (line %u) is wrong: kind %u, length %u.",
                 (unsigned long long)packet.counter, n, packet.kind, packet.length);
        }
    }
}

/**
 * Receives until the sender has exited and no packet has come for
 * RECV_TIMEOUT_MS.
 *
 * @param fd             the receiving socket
 * @param sender_pid     the sender process
 * @param r              receives the packets
 * @param sender_status  receives the sender's wait status once it exits
 */
static void receive_all(int fd, pid_t sender_pid, received_t *r, int *sender_status)
{
    uint8_t bytes[RECEIVE_BYTES_MAX];   /* one spare byte reveals a packet too long */
    union {
        struct cmsghdr header;
        uint8_t        space[CMSG_SPACE(sizeof(struct timeval))];
    } control;
    int sender_exited = 0;

    for (;;) {
        struct iovec  iov = { .iov_base = bytes, .iov_len = sizeof bytes };
        struct msghdr msg = {0};
        msg.msg_iov        = &iov;
        msg.msg_iovlen     = 1;
        msg.msg_control    = control.space;
        msg.msg_controllen = sizeof control.space;

        ssize_t size = recvmsg(fd, &msg, 0);
        if (size < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                /* Nothing for RECV_TIMEOUT_MS.  Done once the sender is gone. */
                if (!sender_exited && waitpid(sender_pid, sender_status, WNOHANG) == sender_pid) {
                    sender_exited = 1;
                }
                if (sender_exited) {
                    return;
                }
                continue;
            }
            perror("recvmsg");
            return;
        }
        if (size != PACKET_BYTES || (msg.msg_flags & MSG_TRUNC)) {
            r->wrong_size++;
            continue;
        }

        int64_t arrival_us = -1;
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMP) {
                struct timeval tv;
                memcpy(&tv, CMSG_DATA(c), sizeof tv);
                arrival_us = (int64_t)tv.tv_sec * 1000000 + tv.tv_usec;
            }
        }
        if (arrival_us < 0) {
            /* No kernel timestamp: fall back to the time it was read. */
            struct timespec now;
            clock_gettime(CLOCK_REALTIME, &now);
            arrival_us = (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
            r->no_timestamp++;
        }
        record_packet(r, bytes, arrival_us);
    }
}

/* ------------------------------------------------------------------------ */
/* Running the sender                                                       */
/* ------------------------------------------------------------------------ */

static const char *sender_path;

/**
 * Runs the sender with LINES lines of input and receives everything it sends.
 *
 * @param stall      nonzero to stop the sender for STALL_MS partway through
 * @param alternate  nonzero to feed one line every two ticks
 * @param r          receives the packets
 * @param status     receives the sender's wait status
 * @return 0, or -1 if the run could not be set up
 */
static int run_sender(int stall, int alternate, received_t *r, int *status)
{
    uint16_t port;
    int fd = open_socket(&port);
    if (fd < 0) {
        return -1;
    }
    int input[2];
    if (pipe(input) != 0) {
        perror("pipe");
        close(fd);
        return -1;
    }

    char port_text[8], rate_text[16];
    snprintf(port_text, sizeof port_text, "%u", port);
    snprintf(rate_text, sizeof rate_text, "%d", RATE_PPS);

    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        close(fd);
        close(input[0]);
        close(input[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(input[0], STDIN_FILENO);
        close(input[0]);
        close(input[1]);
        close(fd);
        execl(sender_path, sender_path, "--sender", "127.0.0.1", port_text, rate_text, (char *)NULL);
        perror(sender_path);
        _exit(127);
    }
    close(input[0]);

    feeder_t feeder = { .fd = input[1], .sender_pid = pid, .stall = stall, .alternate = alternate };
    pthread_t feeder_tid;
    int feeding = (pthread_create(&feeder_tid, NULL, feeder_thread, &feeder) == 0);
    if (!feeding) {
        close(input[1]);   /* no input: the sender sends nothing but dummies, and exits */
    }

    alarm(TIMEOUT_SECONDS);
    *status = -1;
    receive_all(fd, pid, r, status);
    if (*status == -1) {
        /* The receive loop failed before the sender exited. */
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
    alarm(0);
    if (feeding) {
        pthread_join(feeder_tid, NULL);
    }
    close(fd);
    return feeding ? 0 : -1;
}

/* ------------------------------------------------------------------------ */
/* Analysis                                                                 */
/* ------------------------------------------------------------------------ */

typedef struct {
    double   tick_rate;          /* ticks a second, from counter and arrival times */
    uint64_t ticks;              /* first counter to last, inclusive */
    uint64_t missed_ticks;       /* ticks with no packet */
    size_t   gaps;
    size_t   short_gaps;         /* under half a tick: a burst */
    size_t   off_schedule;       /* more than half a tick from where the counter puts it */
    int      counter_not_increasing;
    int64_t  largest_gap_us;
    uint64_t largest_gap_ticks;
    int64_t  gap_min_us, gap_median_us, gap_p99_us, gap_max_us;

    /* Departure offset from the tick schedule, split by kind of packet. */
    size_t   data_samples, dummy_samples;
    double   data_offset_us, dummy_offset_us;   /* mean offsets */
    double   shift_noise_us;                    /* standard error of their difference */
    double   t_statistic;                       /* Welch's t for the two means */
} timing_t;

/* Running mean and variance (Welford). */
typedef struct {
    size_t n;
    double mean;
    double m2;
} stat_t;

/**
 * Adds a sample.
 *
 * @param s  the running statistics; updated
 * @param x  the sample
 */
static void stat_add(stat_t *s, double x)
{
    s->n++;
    double delta = x - s->mean;
    s->mean += delta / (double)s->n;
    s->m2   += delta * (x - s->mean);
}

/**
 * @param s  the running statistics
 * @return the sample variance, or 0 with fewer than two samples
 */
static double stat_variance(const stat_t *s)
{
    return s->n > 1 ? s->m2 / (double)(s->n - 1) : 0.0;
}

/**
 * @param a  first sample set
 * @param b  second sample set
 * @return the standard error of mean(a) - mean(b): how far it would wander
 *         from random jitter alone; 0 if either has fewer than two samples
 */
static double welch_se(const stat_t *a, const stat_t *b)
{
    if (a->n < 2 || b->n < 2) {
        return 0.0;
    }
    return sqrt(stat_variance(a) / (double)a->n + stat_variance(b) / (double)b->n);
}

/**
 * @param a  first sample set
 * @param b  second sample set
 * @return Welch's t for mean(a) - mean(b): the difference in units of its
 *         standard error; 0 if either has fewer than two samples
 */
static double welch_t(const stat_t *a, const stat_t *b)
{
    double se = welch_se(a, b);
    return se > 0 ? (a->mean - b->mean) / se : 0.0;
}

/**
 * Measures rate, gaps and departure offsets from the recorded arrivals.
 *
 * @param r  the received packets
 * @return the measurements; all zero with fewer than two packets
 */
static timing_t analyse(const received_t *r)
{
    timing_t t = {0};
    size_t n = r->packets < MAX_PACKETS ? r->packets : MAX_PACKETS;
    if (n < 2) {
        return t;
    }
    const arrival_t *a = r->arrivals;
    t.ticks        = a[n - 1].counter - a[0].counter + 1;
    t.missed_ticks = t.ticks - n;
    t.tick_rate    = (double)(t.ticks - 1) * 1e6 / (double)(a[n - 1].arrival_us - a[0].arrival_us);
    t.gaps         = n - 1;

    int64_t *gaps = malloc(t.gaps * sizeof *gaps);
    if (gaps == NULL) {
        perror("malloc");
        exit(2);
    }
    for (size_t i = 1; i < n; i++) {
        if (a[i].counter <= a[i - 1].counter) {
            t.counter_not_increasing++;
            gaps[i - 1] = 0;
            continue;
        }
        int64_t  gap   = a[i].arrival_us - a[i - 1].arrival_us;
        uint64_t ticks = a[i].counter - a[i - 1].counter;
        gaps[i - 1] = gap;
        if (gap < INTERVAL_US / 2) {
            t.short_gaps++;
        }
        int64_t off = gap - (int64_t)ticks * INTERVAL_US;
        if (off > INTERVAL_US / 2 || off < -INTERVAL_US / 2) {
            t.off_schedule++;
        }
        if (gap > t.largest_gap_us) {
            t.largest_gap_us    = gap;
            t.largest_gap_ticks = ticks;
        }
    }
    qsort(gaps, t.gaps, sizeof *gaps, compare_int64);
    t.gap_min_us    = gaps[0];
    t.gap_median_us = gaps[t.gaps / 2];
    t.gap_p99_us    = gaps[(t.gaps * 99) / 100];
    t.gap_max_us    = gaps[t.gaps - 1];
    free(gaps);

    /*
     * Departure offsets.  Fit arrival time = a + b * counter by least squares
     * over every packet: the line is the tick schedule as seen by the
     * receiver's clock (the fit absorbs any rate error and clock drift).
     * Each packet's residual is how early or late it left its tick.  Split
     * by kind, the two means should agree.
     */
    double sum_c = 0, sum_t = 0, sum_cc = 0, sum_ct = 0;
    for (size_t i = 0; i < n; i++) {
        double c = (double)(a[i].counter - a[0].counter);
        double y = (double)(a[i].arrival_us - a[0].arrival_us);
        sum_c += c; sum_t += y; sum_cc += c * c; sum_ct += c * y;
    }
    double denominator = (double)n * sum_cc - sum_c * sum_c;
    double slope       = denominator != 0 ? ((double)n * sum_ct - sum_c * sum_t) / denominator : 0;
    double intercept   = (sum_t - slope * sum_c) / (double)n;
    stat_t data_stat = {0}, dummy_stat = {0};
    for (size_t i = 0; i < n; i++) {
        double c = (double)(a[i].counter - a[0].counter);
        double y = (double)(a[i].arrival_us - a[0].arrival_us);
        stat_add(a[i].kind == KIND_DATA ? &data_stat : &dummy_stat, y - (intercept + slope * c));
    }
    t.data_samples    = data_stat.n;
    t.dummy_samples   = dummy_stat.n;
    t.data_offset_us  = data_stat.mean;
    t.dummy_offset_us = dummy_stat.mean;
    t.shift_noise_us  = welch_se(&data_stat, &dummy_stat);
    t.t_statistic     = welch_t(&data_stat, &dummy_stat);
    return t;
}

/**
 * Checks common to every run, and reports them: exit status, size, content,
 * rate and spacing.
 *
 * @param r              the received packets
 * @param t              their measurements
 * @param status         the sender's wait status
 * @param excused_ticks  missed ticks the test caused on purpose
 */
static void check_run(const received_t *r, const timing_t *t, int status, uint64_t excused_ticks)
{
    CHECK(r->packets <= MAX_PACKETS);   /* the test's own buffer; never expected to fail */

    section("Delivery");
    note("%zu packets received: %u carrying data, %u dummies.",
         r->packets, r->data_packets, r->dummy_packets);
    if (WIFEXITED(status)) {
        row(WEXITSTATUS(status) == 0, "The sender exited with status %d (want: 0).", WEXITSTATUS(status));
    } else {
        row(0, "The sender did not exit normally (wait status %d).", status);
    }
    row(r->wrong_size == 0, "%u packets were not %d bytes long (want: 0).",
        r->wrong_size, (int)PACKET_BYTES);
    row(r->data_packets == LINES, "%u data packets arrived for the %d lines sent (want: one each).",
        r->data_packets, (int)LINES);
    row(r->bad_content == 0,
        "%u packets had the wrong content (want: 0; each line in order, byte for\n"
        "byte, then zeros; every dummy all zeros).", r->bad_content);
    row(r->dummy_packets > 0, "%u dummies filled the ticks with no data to send (want: some).",
        r->dummy_packets);
    row(r->no_timestamp == 0, "%u packets had no kernel arrival timestamp (want: 0).", r->no_timestamp);

    section("Rate (one packet per tick; one tick = %d us)", (int)INTERVAL_US);
    double rate_min = (double)RATE_PPS * (1 - RATE_TOLERANCE), rate_max = (double)RATE_PPS * (1 + RATE_TOLERANCE);
    row(t->tick_rate > rate_min && t->tick_rate < rate_max,
        "The packet counter advanced %.2f ticks a second (want: %.0f to %.0f).",
        t->tick_rate, rate_min, rate_max);
    row(t->counter_not_increasing == 0, "The counter went backwards or repeated %d times (want: 0).",
        t->counter_not_increasing);
    uint64_t missed = t->missed_ticks > excused_ticks ? t->missed_ticks - excused_ticks : 0;
    unsigned long long missed_max = (unsigned long long)(t->ticks * MISSED_FRACTION_MAX);
    if (excused_ticks > 0) {
        row(missed <= t->ticks * MISSED_FRACTION_MAX,
            "%llu of %llu ticks had no packet; %llu of those were the deliberate stall,\n"
            "leaving %llu (allowed: %llu, i.e. %g%%).",
            (unsigned long long)t->missed_ticks, (unsigned long long)t->ticks,
            (unsigned long long)(t->missed_ticks - missed), (unsigned long long)missed,
            missed_max, MISSED_FRACTION_MAX * 100);
    } else {
        row(missed <= t->ticks * MISSED_FRACTION_MAX,
            "%llu of %llu ticks had no packet (allowed: %llu, i.e. %g%%).",
            (unsigned long long)missed, (unsigned long long)t->ticks,
            missed_max, MISSED_FRACTION_MAX * 100);
    }

    section("Spacing between packets");
    note("Usually %lld us apart; shortest %lld us, longest %lld us; 99%% were %lld us or less.",
         (long long)t->gap_median_us, (long long)t->gap_min_us,
         (long long)t->gap_max_us, (long long)t->gap_p99_us);
    unsigned long long off_max = (unsigned long long)(t->gaps * OFF_SCHEDULE_FRACTION_MAX);
    row(t->off_schedule <= t->gaps * OFF_SCHEDULE_FRACTION_MAX,
        "%zu of %zu packets arrived more than half a tick (%d us) early or late,\n"
        "judged from the packet before (allowed: %llu, i.e. %g%%).",
        t->off_schedule, t->gaps, (int)INTERVAL_US / 2, off_max, OFF_SCHEDULE_FRACTION_MAX * 100);
    unsigned long long short_max = (unsigned long long)(t->gaps * SHORT_GAP_FRACTION_MAX);
    row(t->short_gaps <= t->gaps * SHORT_GAP_FRACTION_MAX,
        "%zu packets arrived less than %d us after the one before, i.e. in a burst\n"
        "(allowed: %llu, i.e. %g%%).",
        t->short_gaps, (int)INTERVAL_US / 2, short_max, SHORT_GAP_FRACTION_MAX * 100);
}

/* ------------------------------------------------------------------------ */
/* Tests                                                                    */
/* ------------------------------------------------------------------------ */

/** Every line arrives intact, at the requested rate, with no bursts. */
static void test_steady_rate(void)
{
    received_t r = { .arrivals = calloc(MAX_PACKETS, sizeof(arrival_t)) };
    int status;
    CHECK(r.arrivals != NULL);
    if (r.arrivals == NULL || run_sender(0, 0, &r, &status) != 0) {
        checks_failed++;
        free(r.arrivals);
        return;
    }
    timing_t t = analyse(&r);
    check_run(&r, &t, status, 0);
    free(r.arrivals);
}

/**
 * Data packets and dummies leave at the same offset from their tick.
 *
 * If the sender did data-dependent work between the tick and send() -- a
 * dummy is a memset where data is a copy, and encryption will cost more --
 * data packets would leave later after their tick than dummies.  This
 * compares the mean departure offset of the two kinds.  Lines are fed one
 * every two ticks, so the kinds alternate: a slow wander between the
 * sender's clock and the kernel's timestamps then shifts both alike, where
 * with data and dummies in separate blocks of time it would look like a
 * difference.  It can see shifts of a few microseconds; finer ones are
 * below the timestamps' resolution.
 * (It reads the kind field, so it works only while packets are unencrypted;
 * afterwards it needs the key.)
 */
static void test_data_and_dummy_timing_match(void)
{
    received_t r = { .arrivals = calloc(MAX_PACKETS, sizeof(arrival_t)) };
    int status;
    CHECK(r.arrivals != NULL);
    if (r.arrivals == NULL || run_sender(0, 1, &r, &status) != 0) {
        checks_failed++;
        free(r.arrivals);
        return;
    }
    timing_t t = analyse(&r);
    check_run(&r, &t, status, 0);

    section("Departure timing (does a packet leave later after its tick if it carries data?)");
    note("Each packet's arrival is compared with a straight line fitted through every\n"
         "packet's (counter, arrival time): the tick schedule as the receiver's clock\n"
         "sees it.  0 us would be exactly on schedule.");
    note("Data packets were on average %.2f us %s (%zu packets).",
         fabs(t.data_offset_us), t.data_offset_us < 0 ? "early" : "late", t.data_samples);
    note("Dummies were on average %.2f us %s (%zu packets).",
         fabs(t.dummy_offset_us), t.dummy_offset_us < 0 ? "early" : "late", t.dummy_samples);
    row(t.data_samples >= TIMING_SAMPLES_MIN && t.dummy_samples >= TIMING_SAMPLES_MIN,
        "Enough of each kind to compare (want: at least %d of each).", TIMING_SAMPLES_MIN);

    /* |t| is the difference in units of its standard error: "times the noise". */
    double shift = t.data_offset_us - t.dummy_offset_us;
    double times_noise = fabs(t.t_statistic);
    int clear = times_noise > T_STATISTIC_MAX;
    int large = fabs(shift) > MEAN_SHIFT_MAX_US;
    const char *verdict = !clear ? "so the two kinds are indistinguishable"
                        : !large ? "so it is real, but too small to matter"
                        : "so DATA PACKETS CAN BE TOLD APART BY THEIR TIMING";
    row(!(clear && large),
        "Data packets left %.2f us %s than dummies, +/- %.2f us of random jitter.\n"
        "The difference is %.1f times the noise, %s.\n"
        "(Fails only if it is over %.1f us AND over %.1f times the noise.)",
        fabs(shift), shift > 0 ? "later" : "earlier", t.shift_noise_us,
        times_noise, verdict, MEAN_SHIFT_MAX_US, T_STATISTIC_MAX);
    free(r.arrivals);
}

/** A stalled sender drops the ticks it missed rather than sending them in a burst. */
static void test_stall_drops_missed_ticks(void)
{
    received_t r = { .arrivals = calloc(MAX_PACKETS, sizeof(arrival_t)) };
    int status;
    CHECK(r.arrivals != NULL);
    if (r.arrivals == NULL || run_sender(1, 0, &r, &status) != 0) {
        checks_failed++;
        free(r.arrivals);
        return;
    }
    timing_t t = analyse(&r);
    check_run(&r, &t, status, t.largest_gap_ticks - 1);

    /*
     * The stall shows as one long gap.  The ticks inside it were dropped:
     * the counter jumps by as many ticks as the gap lasted, and no burst of
     * catch-up packets follows (checked with the short gaps in check_run).
     */
    section("Stall (the sender is frozen for %d ms partway through, then resumed)", (int)STALL_MS);
    row(t.largest_gap_us >= (int64_t)STALL_MS * 1000 * 3 / 4,
        "The longest silence was %.1f ms (want: at least %d ms, so the stall really\n"
        "happened).", (double)t.largest_gap_us / 1000, (int)STALL_MS * 3 / 4);
    int64_t off = t.largest_gap_us - (int64_t)t.largest_gap_ticks * INTERVAL_US;
    row(off <= INTERVAL_US && off >= -INTERVAL_US,
        "Across it the counter jumped %llu ticks (%.1f ms worth), matching the silence\n"
        "to within %lld us (want: within one tick, %d us): the missed ticks were\n"
        "dropped, not sent late.",
        (unsigned long long)t.largest_gap_ticks,
        (double)t.largest_gap_ticks * (double)INTERVAL_US / 1000,
        (long long)(off < 0 ? -off : off), (int)INTERVAL_US);
    free(r.arrivals);
}

/* ------------------------------------------------------------------------ */
/* Runner                                                                   */
/* ------------------------------------------------------------------------ */

/* A test, with the sentence printed above its report. */
typedef struct {
    test_case_t test;
    const char *about;
} link_test_t;

static const link_test_t tests[] = {
    { TEST(test_steady_rate),
      "Every line arrives intact, at the requested rate, with no bursts." },
    { TEST(test_data_and_dummy_timing_match),
      "Data packets and dummies leave at the same time after their tick, so timing\n"
      "does not reveal which packets carry data." },
    { TEST(test_stall_drops_missed_ticks),
      "A sender that is held up drops the ticks it missed instead of catching up\n"
      "in a burst." },
};

/**
 * Runs every test in tests[] against the given program.
 *
 * @param argc  argument count; must be 2
 * @param argv  program name, then the path to cdslink
 * @return EXIT_SUCCESS if all passed, EXIT_FAILURE if any failed, 2 on bad arguments
 */
int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s PATH_TO_CDSLINK\n", argv[0]);
        return 2;
    }
    sender_path = argv[1];
    signal(SIGPIPE, SIG_IGN);   /* a sender that dies early fails the test, not the runner */

    enum { N_TESTS = sizeof tests / sizeof tests[0] };
    const char *failed[N_TESTS];
    size_t n_failed = 0;
    for (size_t i = 0; i < N_TESTS; i++) {
        checks_failed = 0;
        printf("=== %s ===\n%s\n", tests[i].test.name, tests[i].about);
        fflush(stdout);
        tests[i].test.fn();
        printf("\n[%s] %s\n\n", checks_failed == 0 ? "PASS" : "FAIL", tests[i].test.name);
        fflush(stdout);
        if (checks_failed != 0) {
            failed[n_failed++] = tests[i].test.name;
        }
    }
    printf("%zu/%zu tests passed\n", (size_t)N_TESTS - n_failed, (size_t)N_TESTS);
    for (size_t i = 0; i < n_failed; i++) {
        printf("  failed: %s\n", failed[i]);
    }
    return n_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
