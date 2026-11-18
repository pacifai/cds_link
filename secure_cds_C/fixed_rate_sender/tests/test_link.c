/*
 * test_link.c -- end-to-end tests of the real sender over UDP on loopback.
 *
 * Each test runs the program (fixed_rate_sender/main.c) as a child process in
 * --sender mode with a shared passphrase, feeds it a byte stream on standard
 * input, and receives its packets on 127.0.0.1 in place of --receiver.  The
 * test holds the peer's keys, so it unmasks, authenticates, decrypts and
 * reassembles exactly as the receiver would, and checks:
 *
 *   size      every packet is exactly the channel's packet size;
 *   content   the recovered byte stream equals the bytes fed in;
 *   rate      the packet counter advances at the requested rate;
 *   spacing   packets arrive on schedule, and never in a burst;
 *   stalls    when the sender is held up, the ticks it missed are dropped;
 *   timing    data and decoy packets leave at the same offset from their
 *             tick: the sender's work does not show in the departure time.
 *
 * The sender role is external, so it sends the forward channel; the test
 * derives the enclave's receive keys from the same passphrase.
 *
 * Usage:  test_link PATH_TO_CDSLINK     (`make link` in this directory)
 * The sender needs real-time priority and locked memory, and refuses to run
 * without them; on Linux that usually means root (see main.c).
 */
#define _DEFAULT_SOURCE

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

#include "check.h"
#include "constants.h"
#include "kdf.h"
#include "session.h"
#include "wire.h"
#include "block.h"

/* ------------------------------------------------------------------------ */
/* Parameters                                                               */
/* ------------------------------------------------------------------------ */

enum {
    RATE_PPS     = 1000,
    INTERVAL_US  = 1000000 / RATE_PPS,

    TOTAL_BYTES  = 300000,                  /* byte stream fed in each content test  */
    PAUSE_MS     = 1000,                    /* pause halfway, so the sender sends decoys */

    STALL_AFTER_MS = 300,
    STALL_MS       = 200,

    ALTERNATE_CHUNK = 400,                  /* timing test: a small chunk every 2 ticks */

    MAX_PACKETS  = 40000,
    RECV_TIMEOUT_MS = 300,
    TIMEOUT_SECONDS = 60
};

#define PASSPHRASE "test-link passphrase"

#define RATE_TOLERANCE            0.01
#define MISSED_FRACTION_MAX       0.01
#define OFF_SCHEDULE_FRACTION_MAX 0.01
#define SHORT_GAP_FRACTION_MAX    0.001
#define T_STATISTIC_MAX           4.5
#define MEAN_SHIFT_MAX_US         2.0
#define TIMING_SAMPLES_MIN        100

/* The forward channel the external sender uses. */
#define CH (&CHANNEL_FORWARD)

/* ------------------------------------------------------------------------ */
/* The byte stream fed in                                                   */
/* ------------------------------------------------------------------------ */

/** The byte at position i of the fed stream: distinct, reproducible. */
static uint8_t stream_byte(size_t i)
{
    return (uint8_t)(i * 131u + (i >> 8) * 7u + 11u);
}

/* ------------------------------------------------------------------------ */
/* Report (plain sentences, as the old test printed)                        */
/* ------------------------------------------------------------------------ */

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

__attribute__((format(printf, 2, 3)))
static void row(int ok, const char *fmt, ...)
{
    va_list args; va_start(args, fmt);
    print_row(ok ? "ok" : "FAIL", fmt, args);
    va_end(args);
    if (!ok) {
        checks_failed++;
    }
}

__attribute__((format(printf, 1, 2)))
static void note(const char *fmt, ...)
{
    va_list args; va_start(args, fmt);
    print_row("", fmt, args);
    va_end(args);
}

__attribute__((format(printf, 1, 2)))
static void section(const char *fmt, ...)
{
    va_list args; va_start(args, fmt);
    fputs("\n  ", stdout);
    vprintf(fmt, args);
    putchar('\n');
    va_end(args);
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
    int    fd;
    pid_t  sender_pid;
    size_t total;          /* bytes to feed */
    int    stall;
    int    alternate;      /* feed a small chunk every two ticks (interleaves data and decoys) */
} feeder_t;

static int write_all(int fd, const uint8_t *buf, size_t length)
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

static void sleep_us(long us)
{
    struct timespec t = { .tv_sec = us / 1000000, .tv_nsec = (us % 1000000) * 1000L };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {
    }
}
static void sleep_ms(long ms) { sleep_us(ms * 1000); }

/** Writes the stream, in two bursts (or in small timed chunks, or with a stall). */
static void *feeder_thread(void *arg)
{
    feeder_t *f = arg;
    uint8_t   buf[4096];
    size_t    sent = 0;
    int       paused = 0;      /* the halfway pause/stall happens once, when sent crosses total/2 */

    while (sent < f->total) {
        size_t want = f->total - sent;
        if (f->alternate && want > ALTERNATE_CHUNK) {
            want = ALTERNATE_CHUNK;
        } else if (want > sizeof buf) {
            want = sizeof buf;
        }
        for (size_t i = 0; i < want; i++) {
            buf[i] = stream_byte(sent + i);
        }
        if (write_all(f->fd, buf, want) != 0) {
            break;
        }
        sent += want;
        if (f->alternate) {
            sleep_us(2 * INTERVAL_US);
        } else if (!paused && sent >= f->total / 2) {
            paused = 1;
            if (f->stall) {
                sleep_ms(STALL_AFTER_MS);
                kill(f->sender_pid, SIGSTOP);
                sleep_ms(STALL_MS);
                kill(f->sender_pid, SIGCONT);
                sleep_ms(PAUSE_MS - STALL_AFTER_MS - STALL_MS);
            } else {
                sleep_ms(PAUSE_MS);
            }
        }
    }
    close(f->fd);   /* end of input: the sender drains and exits */
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* Receiving: open and reassemble, as the receiver does                     */
/* ------------------------------------------------------------------------ */

typedef enum { KIND_DATA_SYMBOL, KIND_DUMMY_SYMBOL, KIND_REPAIR } packet_kind_t;

typedef struct {
    uint64_t      counter;
    int64_t       arrival_us;
    packet_kind_t kind;
} arrival_t;

typedef struct {
    arrival_t *arrivals;
    size_t     packets;          /* packets of the right size that authenticated */
    uint32_t   wrong_size;
    uint32_t   auth_failed;
    uint32_t   no_timestamp;
    /* the recovered byte stream */
    uint8_t   *stream;
    size_t     stream_len;
    /* keys, derived once the first packet's session id is seen */
    int            have_keys;
    uint8_t        psk[32];
    uint8_t        static_ss[32];
    session_keys_t keys;
    rx_window_t    window;
    rs_t           rs;
} received_t;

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

/** Appends a delivered block's application bytes to the recovered stream. */
static void collect(received_t *r, const uint8_t *sources[K_MAX])
{
    for (unsigned j = 0; j < CH->k; j++) {
        uint8_t type; const uint8_t *body; size_t n;
        if (symbol_parse(sources[j], CH->payload_bytes, &type, &body, &n) && type == T_APP && n > 0) {
            memcpy(r->stream + r->stream_len, body, n);
            r->stream_len += n;
        }
    }
}

/** Opens one packet of the right size, records its arrival and reassembles it. */
static void record_packet(received_t *r, const uint8_t *bytes, int64_t arrival_us)
{
    wire_header_t h;
    if (wire_unpack_header(bytes, CH->packet_bytes, CH->packet_bytes, &h) != WIRE_OK) {
        r->auth_failed++;
        return;
    }
    if (!r->have_keys) {
        session_derive(r->psk, r->static_ss, h.session_id, &r->keys);
        rx_window_reset(&r->window, h.counter / CH->m);
        r->have_keys = 1;
    }
    uint32_t gen = wire_mask_gen(r->keys.mask_key, h.counter, h.wire_gen);
    uint8_t  symbol[PAYLOAD_BYTES_MAX];
    if (gen != GEN_NONE || !wire_open(r->keys.data_key, gen, bytes, CH->packet_bytes, symbol)) {
        r->auth_failed++;
        return;
    }

    if (r->packets < MAX_PACKETS) {
        unsigned      index = (unsigned)(h.counter % CH->m);
        packet_kind_t kind;
        if (index >= CH->k) {
            kind = KIND_REPAIR;
        } else {
            uint8_t type; const uint8_t *body; size_t n;
            symbol_parse(symbol, CH->payload_bytes, &type, &body, &n);
            kind = (type == T_APP) ? KIND_DATA_SYMBOL : KIND_DUMMY_SYMBOL;
        }
        r->arrivals[r->packets].counter    = h.counter;
        r->arrivals[r->packets].arrival_us = arrival_us;
        r->arrivals[r->packets].kind       = kind;
    }
    r->packets++;

    uint64_t    lost = 0;
    rx_insert_t placed = rx_window_insert(&r->window, CH, h.counter / CH->m, (unsigned)(h.counter % CH->m),
                                          symbol, &lost);
    if (placed == RX_INSERTED) {
        const uint8_t *out[K_MAX];
        rx_drain_t d;
        while ((d = rx_window_next(&r->window, CH, &r->rs, out)) != RX_NOTHING) {
            if (d == RX_DELIVERED || d == RX_RECOVERED) {
                collect(r, out);
            }
        }
    }
}

static void receive_all(int fd, pid_t sender_pid, received_t *r, int *sender_status)
{
    uint8_t bytes[RECEIVE_BYTES_MAX];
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
        if (size != CH->packet_bytes || (msg.msg_flags & MSG_TRUNC)) {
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

/** Allocates a received_t and derives the enclave's long-term secrets. */
static received_t *new_received(void)
{
    received_t *r = calloc(1, sizeof *r);
    if (r == NULL) {
        perror("calloc");
        exit(2);
    }
    r->arrivals = calloc(MAX_PACKETS, sizeof(arrival_t));
    r->stream   = malloc(TOTAL_BYTES + CH->app_per_symbol * CH->k);   /* room for a final partial block */
    if (r->arrivals == NULL || r->stream == NULL) {
        perror("alloc");
        exit(2);
    }
    session_identity((const uint8_t *)PASSPHRASE, strlen(PASSPHRASE), ROLE_ENCLAVE, r->psk, r->static_ss);
    rs_init(&r->rs, CH->k, CH->m);
    return r;
}

static void free_received(received_t *r)
{
    free(r->arrivals);
    free(r->stream);
    free(r);
}

/**
 * Runs the sender (role external) with a byte stream and receives everything.
 *
 * @return 0, or -1 if the run could not be set up or the sender refused to run
 */
static int run_sender(size_t total, int stall, int alternate, received_t *r, int *status)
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
        close(fd); close(input[0]); close(input[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(input[0], STDIN_FILENO);
        close(input[0]); close(input[1]); close(fd);
        execl(sender_path, sender_path, "--sender", "127.0.0.1", port_text, rate_text,
              "--secret", PASSPHRASE, "--role", "external", (char *)NULL);
        perror(sender_path);
        _exit(127);
    }
    close(input[0]);

    feeder_t feeder = { .fd = input[1], .sender_pid = pid, .total = total, .stall = stall, .alternate = alternate };
    pthread_t feeder_tid;
    int feeding = (pthread_create(&feeder_tid, NULL, feeder_thread, &feeder) == 0);
    if (!feeding) {
        close(input[1]);
    }

    alarm(TIMEOUT_SECONDS);
    *status = -1;
    receive_all(fd, pid, r, status);
    if (*status == -1) {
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
/* Analysis (rate, spacing, departure timing by kind)                       */
/* ------------------------------------------------------------------------ */

typedef struct {
    double   tick_rate;
    uint64_t ticks, missed_ticks;
    size_t   gaps, short_gaps, off_schedule;
    int      counter_not_increasing;
    int64_t  largest_gap_us;
    uint64_t largest_gap_ticks;
    int64_t  gap_min_us, gap_median_us, gap_p99_us, gap_max_us;
    size_t   data_samples, dummy_samples;
    double   data_offset_us, dummy_offset_us, shift_noise_us, t_statistic;
} timing_t;

typedef struct { size_t n; double mean, m2; } stat_t;
static void stat_add(stat_t *s, double x)
{
    s->n++;
    double d = x - s->mean;
    s->mean += d / (double)s->n;
    s->m2   += d * (x - s->mean);
}
static double stat_variance(const stat_t *s) { return s->n > 1 ? s->m2 / (double)(s->n - 1) : 0.0; }
static double welch_se(const stat_t *a, const stat_t *b)
{
    if (a->n < 2 || b->n < 2) {
        return 0.0;
    }
    return sqrt(stat_variance(a) / (double)a->n + stat_variance(b) / (double)b->n);
}
static double welch_t(const stat_t *a, const stat_t *b)
{
    double se = welch_se(a, b);
    return se > 0 ? (a->mean - b->mean) / se : 0.0;
}

static timing_t analyze(const received_t *r)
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
    t.gap_min_us = gaps[0];
    t.gap_median_us = gaps[t.gaps / 2];
    t.gap_p99_us = gaps[(t.gaps * 99) / 100];
    t.gap_max_us = gaps[t.gaps - 1];
    free(gaps);

    double sum_c = 0, sum_t = 0, sum_cc = 0, sum_ct = 0;
    for (size_t i = 0; i < n; i++) {
        double c = (double)(a[i].counter - a[0].counter);
        double y = (double)(a[i].arrival_us - a[0].arrival_us);
        sum_c += c; sum_t += y; sum_cc += c * c; sum_ct += c * y;
    }
    double denom = (double)n * sum_cc - sum_c * sum_c;
    double slope = denom != 0 ? ((double)n * sum_ct - sum_c * sum_t) / denom : 0;
    double intercept = (sum_t - slope * sum_c) / (double)n;
    stat_t data_stat = {0}, dummy_stat = {0};
    for (size_t i = 0; i < n; i++) {
        double c = (double)(a[i].counter - a[0].counter);
        double y = (double)(a[i].arrival_us - a[0].arrival_us);
        double residual = y - (intercept + slope * c);
        if (a[i].kind == KIND_DATA_SYMBOL) {
            stat_add(&data_stat, residual);
        } else if (a[i].kind == KIND_DUMMY_SYMBOL) {
            stat_add(&dummy_stat, residual);
        }
    }
    t.data_samples = data_stat.n;
    t.dummy_samples = dummy_stat.n;
    t.data_offset_us = data_stat.mean;
    t.dummy_offset_us = dummy_stat.mean;
    t.shift_noise_us = welch_se(&data_stat, &dummy_stat);
    t.t_statistic = welch_t(&data_stat, &dummy_stat);
    return t;
}

/* ------------------------------------------------------------------------ */
/* Shared checks                                                            */
/* ------------------------------------------------------------------------ */

static void check_rate_and_spacing(const received_t *r, const timing_t *t, int status, uint64_t excused_ticks)
{
    CHECK(r->packets <= MAX_PACKETS);
    section("Delivery");
    note("%zu packets authenticated; %u recovered bytes.", r->packets, (unsigned)r->stream_len);
    if (WIFEXITED(status)) {
        row(WEXITSTATUS(status) == 0, "The sender exited with status %d (want: 0).", WEXITSTATUS(status));
    } else {
        row(0, "The sender did not exit normally (wait status %d).", status);
    }
    row(r->wrong_size == 0, "%u packets were not %d bytes (want: 0).", r->wrong_size, (int)CH->packet_bytes);
    row(r->auth_failed == 0, "%u packets did not authenticate (want: 0).", r->auth_failed);
    row(r->no_timestamp == 0, "%u packets had no kernel timestamp (want: 0).", r->no_timestamp);

    section("Rate (one packet per tick; one tick = %d us)", (int)INTERVAL_US);
    double lo = (double)RATE_PPS * (1 - RATE_TOLERANCE), hi = (double)RATE_PPS * (1 + RATE_TOLERANCE);
    row(t->tick_rate > lo && t->tick_rate < hi, "The counter advanced %.2f ticks a second (want: %.0f to %.0f).",
        t->tick_rate, lo, hi);
    row(t->counter_not_increasing == 0, "The counter went backwards %d times (want: 0).", t->counter_not_increasing);
    uint64_t missed = t->missed_ticks > excused_ticks ? t->missed_ticks - excused_ticks : 0;
    row(missed <= t->ticks * MISSED_FRACTION_MAX, "%llu of %llu ticks had no packet, excluding any deliberate stall "
        "(allowed: %g%%).", (unsigned long long)missed, (unsigned long long)t->ticks, MISSED_FRACTION_MAX * 100);

    section("Spacing between packets");
    note("Usually %lld us apart; shortest %lld, longest %lld; 99%% within %lld.",
         (long long)t->gap_median_us, (long long)t->gap_min_us, (long long)t->gap_max_us, (long long)t->gap_p99_us);
    row(t->off_schedule <= t->gaps * OFF_SCHEDULE_FRACTION_MAX,
        "%zu of %zu gaps were over half a tick off schedule (allowed: %g%%).",
        t->off_schedule, t->gaps, OFF_SCHEDULE_FRACTION_MAX * 100);
    row(t->short_gaps <= t->gaps * SHORT_GAP_FRACTION_MAX,
        "%zu gaps were under half a tick, i.e. a burst (allowed: %g%%).", t->short_gaps, SHORT_GAP_FRACTION_MAX * 100);
}

/** Checks the recovered stream equals the bytes fed. */
static void check_content(const received_t *r, size_t total)
{
    section("Content (the recovered byte stream)");
    int match = r->stream_len >= total;
    size_t first_bad = total;
    for (size_t i = 0; i < total && i < r->stream_len; i++) {
        if (r->stream[i] != stream_byte(i)) {
            match = 0;
            if (first_bad == total) {
                first_bad = i;
            }
            break;
        }
    }
    row(r->stream_len >= total, "%u of %u fed bytes were recovered (want: all).",
        (unsigned)(r->stream_len < total ? r->stream_len : total), (unsigned)total);
    row(match, "The recovered stream matches the bytes fed%s.",
        match ? "" : " until the first difference");
    if (!match && first_bad < total) {
        note("First difference at byte %u.", (unsigned)first_bad);
    }
}

/* ------------------------------------------------------------------------ */
/* Tests                                                                    */
/* ------------------------------------------------------------------------ */

/** The whole byte stream arrives intact, at the requested rate, with no bursts. */
static void test_steady_rate(void)
{
    received_t *r = new_received();
    int status;
    if (run_sender(TOTAL_BYTES, 0, 0, r, &status) != 0) {
        checks_failed++;
        note("The sender could not be run (real-time priority or locked memory denied?).");
        free_received(r);
        return;
    }
    timing_t t = analyze(r);
    check_rate_and_spacing(r, &t, status, 0);
    check_content(r, TOTAL_BYTES);
    free_received(r);
}

/**
 * Data packets and decoys leave at the same offset from their tick, so timing
 * does not reveal which carry data.  Classified by the decrypted symbol type.
 */
static void test_data_and_dummy_timing_match(void)
{
    received_t *r = new_received();
    int status;
    /* Feed the whole stream in small timed chunks: the stream often underflows, so data
     * symbols and decoys both arrive in quantity, interleaved finely in time. */
    if (run_sender(TOTAL_BYTES, 0, 1, r, &status) != 0) {
        checks_failed++;
        note("The sender could not be run.");
        free_received(r);
        return;
    }
    timing_t t = analyze(r);
    check_rate_and_spacing(r, &t, status, 0);
    check_content(r, TOTAL_BYTES);

    section("Departure timing (does a packet leave later after its tick if it carries data?)");
    note("Data packets were on average %.2f us %s (%zu packets).",
         fabs(t.data_offset_us), t.data_offset_us < 0 ? "early" : "late", t.data_samples);
    note("Decoys were on average %.2f us %s (%zu packets).",
         fabs(t.dummy_offset_us), t.dummy_offset_us < 0 ? "early" : "late", t.dummy_samples);
    row(t.data_samples >= TIMING_SAMPLES_MIN && t.dummy_samples >= TIMING_SAMPLES_MIN,
        "Enough of each kind to compare (want: at least %d of each).", TIMING_SAMPLES_MIN);
    double shift = t.data_offset_us - t.dummy_offset_us;
    double times_noise = fabs(t.t_statistic);
    int clear = times_noise > T_STATISTIC_MAX;
    int large = fabs(shift) > MEAN_SHIFT_MAX_US;
    const char *verdict = !clear ? "so the two kinds are indistinguishable"
                        : !large ? "so it is real, but too small to matter"
                        : "so DATA PACKETS CAN BE TOLD APART BY THEIR TIMING";
    row(!(clear && large),
        "Data left %.2f us %s than decoys, +/- %.2f us of jitter; %.1f times the noise, %s.",
        fabs(shift), shift > 0 ? "later" : "earlier", t.shift_noise_us, times_noise, verdict);
    free_received(r);
}

/** A stalled sender drops the ticks it missed rather than sending them in a burst. */
static void test_stall_drops_missed_ticks(void)
{
    received_t *r = new_received();
    int status;
    if (run_sender(TOTAL_BYTES, 1, 0, r, &status) != 0) {
        checks_failed++;
        note("The sender could not be run.");
        free_received(r);
        return;
    }
    timing_t t = analyze(r);
    check_rate_and_spacing(r, &t, status, t.largest_gap_ticks - 1);

    section("Stall (the sender is frozen for %d ms partway through, then resumed)", (int)STALL_MS);
    row(t.largest_gap_us >= (int64_t)STALL_MS * 1000 * 3 / 4,
        "The longest silence was %.1f ms (want: at least %d ms).",
        (double)t.largest_gap_us / 1000, (int)STALL_MS * 3 / 4);
    int64_t off = t.largest_gap_us - (int64_t)t.largest_gap_ticks * INTERVAL_US;
    row(off <= INTERVAL_US && off >= -INTERVAL_US,
        "Across it the counter jumped %llu ticks, matching the silence to within one tick: "
        "the missed ticks were dropped, not sent late.", (unsigned long long)t.largest_gap_ticks);
    free_received(r);
}

/* ------------------------------------------------------------------------ */
/* Runner                                                                   */
/* ------------------------------------------------------------------------ */

typedef struct { test_case_t test; const char *about; } link_test_t;

static const link_test_t tests[] = {
    { TEST(test_steady_rate),
      "The whole byte stream arrives intact, at the requested rate, with no bursts." },
    { TEST(test_data_and_dummy_timing_match),
      "Data packets and decoys leave at the same time after their tick, so timing\n"
      "does not reveal which carry data (classified after decryption)." },
    { TEST(test_stall_drops_missed_ticks),
      "A sender that is held up drops the ticks it missed instead of catching up." },
};

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s PATH_TO_CDSLINK\n", argv[0]);
        return 2;
    }
    sender_path = argv[1];
    signal(SIGPIPE, SIG_IGN);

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
