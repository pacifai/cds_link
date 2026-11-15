/*
 * test_link.c -- end-to-end tests of the real sender over UDP on loopback.
 *
 * Each test runs the sender program (fixed_rate_sender/sender.c) as a child
 * process, feeds it lines on standard input, and receives its packets on
 * 127.0.0.1 in place of receiver.c.  Every packet is timestamped by the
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
 * Usage:  test_link PATH_TO_SENDER     (`make link` in this directory)
 * The sender needs real-time priority and locked memory, and refuses to run
 * without them; on Linux that usually means root (see sender.c).
 */
#define _DEFAULT_SOURCE   /* POSIX and socket declarations under -std=c11 on Linux */

#include "check.h"
#include "constants.h"

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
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

/* Line n: length 0 to PAYLOAD_BYTES, printable, different for every n. */
static size_t line_length(uint32_t n)
{
    return (n * 37u) % (PAYLOAD_BYTES + 1);
}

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

static void sleep_us(long us)
{
    struct timespec t = { .tv_sec = us / 1000000, .tv_nsec = (us % 1000000) * 1000L };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {
    }
}

static void sleep_ms(long ms)
{
    sleep_us(ms * 1000);
}

static uint64_t read_u64_big_endian(const uint8_t *source)
{
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        value = (value << 8) | source[i];
    }
    return value;
}

static int all_zero(const uint8_t *buf, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        if (buf[i] != 0) {
            return 0;
        }
    }
    return 1;
}

static int compare_int64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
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

static int write_line(int fd, uint32_t n)
{
    char buf[PAYLOAD_BYTES + 1];
    fill_line(buf, n);
    buf[line_length(n)] = '\n';
    return write_all(fd, buf, line_length(n) + 1);
}

/*
 * Writes the lines.  Normally in two bursts with a pause between, so the
 * sender sends dummies for a while; in the stall test, the pause also holds
 * the sender up with SIGSTOP.  In alternating mode, one line every two
 * ticks: data and dummies then interleave finely, so any slow wander
 * between the sender's clock and the receiver's affects both alike.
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

/* Opens a UDP socket on 127.0.0.1 at a port the system picks; *port gets it. */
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

/* Checks one packet of the right size and records its arrival. */
static void record_packet(received_t *r, const uint8_t *bytes, int64_t arrival_us)
{
    uint64_t counter = read_u64_big_endian(bytes + OFFSET_COUNTER);
    uint8_t  kind    = bytes[OFFSET_KIND];
    uint16_t length  = (uint16_t)((bytes[OFFSET_LENGTH] << 8) | bytes[OFFSET_LENGTH + 1]);
    const uint8_t *payload = bytes + OFFSET_PAYLOAD;

    if (r->packets < MAX_PACKETS) {
        r->arrivals[r->packets].counter    = counter;
        r->arrivals[r->packets].arrival_us = arrival_us;
        r->arrivals[r->packets].kind       = kind;
    }
    r->packets++;

    if (kind == KIND_DUMMY) {
        r->dummy_packets++;
        if (length != 0 || !all_zero(payload, PAYLOAD_BYTES)) {
            r->bad_content++;
        }
        return;
    }
    uint32_t n = r->data_packets++;
    char expected[PAYLOAD_BYTES];
    fill_line(expected, n);
    if (kind != KIND_DATA
        || n >= LINES
        || length != line_length(n)
        || memcmp(payload, expected, length) != 0
        || !all_zero(payload + length, PAYLOAD_BYTES - length)) {
        if (r->bad_content++ < 5) {
            fprintf(stderr, "    packet %llu (data item %u) is wrong: kind %u, length %u\n",
                    (unsigned long long)counter, n, kind, length);
        }
    }
}

/* Receives until the sender has exited and no packet has come for a while. */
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

/* Runs the sender with LINES lines of input and receives everything it sends.
 * Returns 0 on success; *r holds the packets and *status the exit status. */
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
        execl(sender_path, sender_path, "127.0.0.1", port_text, rate_text, (char *)NULL);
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
    double   t_statistic;                       /* Welch's t for the two means */
} timing_t;

/* Running mean and variance (Welford). */
typedef struct {
    size_t n;
    double mean;
    double m2;
} stat_t;

static void stat_add(stat_t *s, double x)
{
    s->n++;
    double delta = x - s->mean;
    s->mean += delta / (double)s->n;
    s->m2   += delta * (x - s->mean);
}

static double stat_variance(const stat_t *s)
{
    return s->n > 1 ? s->m2 / (double)(s->n - 1) : 0.0;
}

/* Welch's t-statistic for the difference of two means; 0 if either side is too small. */
static double welch_t(const stat_t *a, const stat_t *b)
{
    if (a->n < 2 || b->n < 2) {
        return 0.0;
    }
    double se2 = stat_variance(a) / (double)a->n + stat_variance(b) / (double)b->n;
    return se2 > 0 ? (a->mean - b->mean) / sqrt(se2) : 0.0;
}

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
    t.t_statistic     = welch_t(&data_stat, &dummy_stat);
    return t;
}

static void print_summary(const received_t *r, const timing_t *t)
{
    printf("    %zu packets (%u data, %u dummy), %llu ticks, %llu missed; "
           "tick rate %.2f/s (asked %d)\n",
           r->packets, r->data_packets, r->dummy_packets,
           (unsigned long long)t->ticks, (unsigned long long)t->missed_ticks,
           t->tick_rate, RATE_PPS);
    printf("    gaps (us): min %lld, median %lld, p99 %lld, max %lld; "
           "%zu short, %zu off schedule\n",
           (long long)t->gap_min_us, (long long)t->gap_median_us,
           (long long)t->gap_p99_us, (long long)t->gap_max_us,
           t->short_gaps, t->off_schedule);
    printf("    offset from schedule (us): data mean %+.2f (n=%zu), dummies mean %+.2f (n=%zu), t = %.2f\n",
           t->data_offset_us, t->data_samples, t->dummy_offset_us, t->dummy_samples, t->t_statistic);
}

/* Checks common to every run: size, content, rate and spacing.
 * `excused_ticks` are missed ticks the test caused on purpose. */
static void check_run(const received_t *r, const timing_t *t, int status, uint64_t excused_ticks)
{
    CHECK(WIFEXITED(status));
    CHECK_EQ(WIFEXITED(status) ? WEXITSTATUS(status) : -1, 0);

    /* Size. */
    CHECK_EQ(r->wrong_size, 0);
    CHECK(r->packets <= MAX_PACKETS);

    /* Content: every line, once, in order. */
    CHECK_EQ(r->bad_content, 0);
    CHECK_EQ(r->data_packets, LINES);
    CHECK(r->dummy_packets > 0);
    CHECK_EQ(r->no_timestamp, 0);

    /* Rate and spacing. */
    CHECK_EQ(t->counter_not_increasing, 0);
    CHECK(t->tick_rate > RATE_PPS * (1 - RATE_TOLERANCE));
    CHECK(t->tick_rate < RATE_PPS * (1 + RATE_TOLERANCE));
    uint64_t missed = t->missed_ticks > excused_ticks ? t->missed_ticks - excused_ticks : 0;
    CHECK(missed <= t->ticks * MISSED_FRACTION_MAX);
    CHECK(t->off_schedule <= t->gaps * OFF_SCHEDULE_FRACTION_MAX);
    CHECK(t->short_gaps   <= t->gaps * SHORT_GAP_FRACTION_MAX);
}

/* ------------------------------------------------------------------------ */
/* Tests                                                                    */
/* ------------------------------------------------------------------------ */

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
    print_summary(&r, &t);
    check_run(&r, &t, status, 0);
    free(r.arrivals);
}

/*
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
    print_summary(&r, &t);
    check_run(&r, &t, status, 0);

    CHECK(t.data_samples  >= TIMING_SAMPLES_MIN);
    CHECK(t.dummy_samples >= TIMING_SAMPLES_MIN);
    double shift = t.data_offset_us - t.dummy_offset_us;
    int distinguishable = (t.t_statistic > T_STATISTIC_MAX || t.t_statistic < -T_STATISTIC_MAX)
                          && (shift > MEAN_SHIFT_MAX_US || shift < -MEAN_SHIFT_MAX_US);
    if (distinguishable) {
        fprintf(stderr, "    data packets leave %.2f us %s than dummies (t = %.2f)\n",
                shift < 0 ? -shift : shift, shift > 0 ? "later" : "earlier", t.t_statistic);
    }
    CHECK(!distinguishable);
    free(r.arrivals);
}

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
    print_summary(&r, &t);
    printf("    stall: largest gap %lld us, spanning %llu ticks\n",
           (long long)t.largest_gap_us, (unsigned long long)t.largest_gap_ticks);

    /*
     * The stall shows as one long gap.  The ticks inside it were dropped:
     * the counter jumps by as many ticks as the gap lasted, and no burst of
     * catch-up packets follows (checked with the short gaps in check_run).
     */
    CHECK(t.largest_gap_us >= (int64_t)STALL_MS * 1000 * 3 / 4);
    int64_t off = t.largest_gap_us - (int64_t)t.largest_gap_ticks * INTERVAL_US;
    CHECK(off <= INTERVAL_US && off >= -INTERVAL_US);
    check_run(&r, &t, status, t.largest_gap_ticks - 1);
    free(r.arrivals);
}

/* ------------------------------------------------------------------------ */
/* Runner                                                                   */
/* ------------------------------------------------------------------------ */

static const test_case_t tests[] = {
    TEST(test_steady_rate),
    TEST(test_data_and_dummy_timing_match),
    TEST(test_stall_drops_missed_ticks),
};

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s PATH_TO_SENDER\n", argv[0]);
        return 2;
    }
    sender_path = argv[1];
    signal(SIGPIPE, SIG_IGN);   /* a sender that dies early fails the test, not the runner */

    size_t n_tests = sizeof tests / sizeof tests[0];
    size_t n_failed = 0;
    for (size_t i = 0; i < n_tests; i++) {
        checks_failed = 0;
        printf("%s\n", tests[i].name);
        fflush(stdout);
        tests[i].fn();
        printf("[%s] %s\n", checks_failed == 0 ? "PASS" : "FAIL", tests[i].name);
        if (checks_failed != 0) {
            n_failed++;
        }
    }
    printf("\n%zu/%zu tests passed\n", n_tests - n_failed, n_tests);
    return n_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
