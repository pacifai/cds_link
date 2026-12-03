/*
 * test_link.c -- end-to-end tests of the real program over UDP on loopback.
 *
 * The first three tests run one `cdslink` peer as a child process, feed it a
 * byte stream on standard input, and receive the channel it sends in this
 * process, which holds the other role's keys and so authenticates, decrypts
 * and reassembles exactly as the receiving peer would.  (A peer that never
 * hears from its counterpart stays under K0, PROTOCOL-edge.md 4.1, so the test
 * can open everything with the run's K0.)  They check:
 *
 *   size      every packet is exactly the channel's packet size;
 *   content   the recovered byte stream equals the bytes fed in;
 *   key rows  the first key_rows rows of every block carry key frames;
 *   rate      the packet counter advances at the requested rate;
 *   spacing   packets arrive on schedule, and never in a burst;
 *   stalls    when the peer is held up, the ticks it missed are dropped;
 *   timing    data and decoy packets leave at the same offset from their
 *             tick: the peer's work does not show in the departure time.
 *
 * The remaining tests run two peers, one in each role, and compare the
 * receiving peer's standard output with the bytes fed to the sending one.
 * A relay in this process can sit between them and play the network
 * adversary (loss, tampering, duplicates, reordering, replay, forgery, junk,
 * made-up run ids, a recorded earlier run) and watch which packets still
 * open under K0, so the tests also prove that the two peers move the data
 * rows onto fresh era keys, that a replayed earlier run is dropped without
 * key work, that a made-up run id costs no more than a bad tag, and that the
 * persisted counters survive a restart of either end.
 *
 * Every test runs in one mode: quantum-safe, unless `classical` is named.
 * Classical mode is deprecated and switched off, so a classical run needs a
 * program built with the switch on (`make CLASSICAL=1 link` builds one and
 * runs this file against it).
 *
 * Usage:  test_link PATH_TO_CDSLINK [pq|classical]     (`make link` in this directory)
 * The transmit thread needs real-time priority and locked memory and refuses
 * to run without them; on Linux that usually means root (see main.c).
 */
#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "bytes.h"
#include "check.h"
#include "constants.h"
#include "era.h"
#include "kdf.h"
#include "persist.h"
#include "platform.h"
#include "session.h"
#include "wire.h"
#include "block.h"

/* ------------------------------------------------------------------------ */
/* Parameters                                                               */
/* ------------------------------------------------------------------------ */

enum {
    RATE_PPS     = 1000,
    INTERVAL_US  = 1000000 / RATE_PPS,

    TOTAL_BYTES  = 300000,                  /* byte stream fed in each single-peer test   */
    PAUSE_MS     = 1000,                    /* pause halfway, so the peer sends decoys    */

    STALL_AFTER_MS = 300,
    STALL_MS       = 200,

    ALTERNATE_CHUNK = 400,                  /* timing test: a small chunk every 2 ticks   */

    MAX_PACKETS  = 40000,
    RECV_TIMEOUT_MS = 300,
    TIMEOUT_SECONDS = 120
};

#define PASSPHRASE "test-link passphrase"

#define RATE_TOLERANCE            0.01
#define MISSED_FRACTION_MAX       0.01
#define OFF_SCHEDULE_FRACTION_MAX 0.01
#define SHORT_GAP_FRACTION_MAX    0.001
#define T_STATISTIC_MAX           4.5
#define MEAN_SHIFT_MAX_US         2.0
#define TIMING_SAMPLES_MIN        100

/* The forward channel the external peer sends; the single-peer tests receive it. */
#define CH (&CHANNEL_FORWARD)

static const char *cdslink_path;
static int         verbose_children;     /* CDSLINK_VERBOSE set: children keep their standard error */

/* The mode every peer of this run is started in, and the same for this process's own key derivations. */
static const char *link_mode    = "pq";
static link_mode_t link_mode_id = MODE_PQ;

/* ------------------------------------------------------------------------ */
/* The byte stream fed in                                                   */
/* ------------------------------------------------------------------------ */

/** The byte at position i of the fed stream: distinct, reproducible. */
static uint8_t stream_byte(size_t i)
{
    return (uint8_t)(i * 131u + (i >> 8) * 7u + 11u);
}

/* ------------------------------------------------------------------------ */
/* Report (plain sentences)                                                 */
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

/** One checked statement: PASS or FAIL, counted. */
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

/** An observation, not a check. */
static void note(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    print_row("", fmt, args);
    va_end(args);
}

static void section(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    printf("  ");
    vprintf(fmt, args);
    printf("\n");
    va_end(args);
}

static int compare_int64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static void sleep_us(long us)
{
    struct timespec t = { .tv_sec = us / 1000000, .tv_nsec = (us % 1000000) * 1000L };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {
    }
}
static void sleep_ms(long ms) { sleep_us(ms * 1000); }

/* ------------------------------------------------------------------------ */
/* Sockets and child processes                                              */
/* ------------------------------------------------------------------------ */

/** A loopback UDP socket bound to a free port, with a receive timeout and a kernel timestamp. */
static int bound_socket(uint16_t *port, int timeout_ms)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    struct timeval timeout = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    int buffer_bytes = SOCKET_BUFFER_BYTES;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer_bytes, sizeof buffer_bytes);
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &on, sizeof on);
    struct sockaddr_in local = {0};
    local.sin_family      = AF_INET;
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

/** A free loopback port for a child to bind. */
static uint16_t free_port(void)
{
    uint16_t port = 0;
    int fd = bound_socket(&port, 1);
    if (fd >= 0) {
        close(fd);
    }
    return port;
}

/* How one peer is started. */
typedef struct {
    role_t      role;
    const char *passphrase;
    const char *mode;              /* "pq" or "classical"; NULL: the run's (link_mode)     */
    uint16_t    listen;            /* its own port                                         */
    uint16_t    dest;              /* where it sends (the other peer, or a relay)          */
    long        pps;
    int         exit_after_eof;    /* a sending peer: exits once its input has gone out    */
    int         stdin_fd;          /* -1: /dev/null                                        */
    int         stdout_fd;         /* -1: /dev/null                                        */
    const char *counter_file;      /* NULL: none                                           */
    const char *high_water_file;   /* NULL: none                                           */
    int         insecure_k0_data;  /* a lone peer: send data under K0 (test-only flag)     */
    int         stderr_fd;         /* 0 or -1: /dev/null (or the test's, with CDSLINK_VERBOSE) */
} peer_spec_t;

/** Starts one `cdslink` peer.  @return its pid, or -1 */
static pid_t spawn_peer(const peer_spec_t *s)
{
    char listen_text[8], dest_text[32], pps_text[16];
    snprintf(listen_text, sizeof listen_text, "%u", s->listen);
    snprintf(dest_text, sizeof dest_text, "127.0.0.1:%u", s->dest);
    snprintf(pps_text, sizeof pps_text, "%ld", s->pps);
    const char *argv[24];
    int n = 0;
    argv[n++] = cdslink_path;
    argv[n++] = "--role";   argv[n++] = role_name(s->role);
    argv[n++] = "--secret"; argv[n++] = s->passphrase;
    argv[n++] = "--listen"; argv[n++] = listen_text;
    argv[n++] = "--dest";   argv[n++] = dest_text;
    argv[n++] = "--pps";    argv[n++] = pps_text;
    argv[n++] = "--mode";   argv[n++] = s->mode != NULL ? s->mode : link_mode;
    if (s->exit_after_eof) {
        argv[n++] = "--exit-after-eof";
    }
    if (s->insecure_k0_data) {
        argv[n++] = "--insecure-k0-data";
    }
    if (s->counter_file != NULL) {
        argv[n++] = "--counter-file";    argv[n++] = s->counter_file;
    }
    if (s->high_water_file != NULL) {
        argv[n++] = "--high-water-file"; argv[n++] = s->high_water_file;
    }
    argv[n] = NULL;

    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        int null_fd = open("/dev/null", O_RDWR);
        dup2(s->stdin_fd >= 0 ? s->stdin_fd : null_fd, STDIN_FILENO);
        dup2(s->stdout_fd >= 0 ? s->stdout_fd : null_fd, STDOUT_FILENO);
        if (s->stderr_fd > 0) {
            dup2(s->stderr_fd, STDERR_FILENO);
        } else if (!verbose_children) {
            dup2(null_fd, STDERR_FILENO);
        }
        for (int fd = 3; fd < 1024; fd++) {
            close(fd);                 /* no pipe ends or sockets of the test leak into the peer */
        }
        execv(cdslink_path, (char *const *)argv);
        _exit(127);
    }
    return pid;
}

/* ------------------------------------------------------------------------ */
/* Feeding a peer                                                           */
/* ------------------------------------------------------------------------ */

typedef struct {
    int    fd;
    pid_t  peer_pid;
    size_t total;          /* bytes to feed */
    size_t base;           /* the stream is stream_byte(base), stream_byte(base + 1), ... */
    int    stall;          /* freeze the peer with SIGSTOP partway through */
    int    alternate;      /* feed a small chunk every two ticks (interleaves data and decoys) */
    long   pace_us;        /* > 0: sleep this long after each 4 KiB chunk, so the run lasts */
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

/** Writes the stream, in two bursts (or in small timed chunks, or paced, or with a stall). */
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
            buf[i] = stream_byte(f->base + sent + i);
        }
        if (write_all(f->fd, buf, want) != 0) {
            break;
        }
        sent += want;
        if (f->alternate) {
            sleep_us(2 * INTERVAL_US);
        } else if (f->pace_us > 0) {
            sleep_us(f->pace_us);
        } else if (!paused && sent >= f->total / 2) {
            paused = 1;
            if (f->stall) {
                sleep_ms(STALL_AFTER_MS);
                kill(f->peer_pid, SIGSTOP);
                sleep_ms(STALL_MS);
                kill(f->peer_pid, SIGCONT);
                sleep_ms(PAUSE_MS - STALL_AFTER_MS - STALL_MS);
            } else {
                sleep_ms(PAUSE_MS);
            }
        }
    }
    close(f->fd);   /* end of input: the peer drains and exits */
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* Receiving in this process: open and reassemble, as the receiver does     */
/* ------------------------------------------------------------------------ */

typedef enum { KIND_DATA_SYMBOL, KIND_DUMMY_SYMBOL, KIND_KEY_SYMBOL, KIND_REPAIR } packet_kind_t;

typedef struct {
    uint64_t      counter;
    int64_t       arrival_us;
    packet_kind_t kind;
} arrival_t;

typedef struct {
    arrival_t *arrivals;
    size_t     packets;          /* packets of the right size that authenticated */
    size_t     key_symbols;      /* symbols of type T_KEY                        */
    size_t     key_rows_wrong;   /* key-row positions whose symbol was not T_KEY, or T_KEY elsewhere */
    uint32_t   wrong_size;
    uint32_t   auth_failed;
    uint32_t   no_timestamp;
    /* the recovered byte stream */
    uint8_t   *stream;
    size_t     stream_len;
    /* keys, derived once the first packet's run id is seen */
    int         have_keys;
    uint8_t     psk[32];
    uint8_t     static_ss[32];
    run_keys_t  keys;
    unsigned    key_rows;
    rx_window_t window;
    rs_t        rs;
} received_t;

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
        run_keys_derive(r->psk, r->static_ss, h.run_id, &r->keys);
        rx_window_reset(&r->window, h.counter / CH->m);
        r->have_keys = 1;
    }
    uint8_t symbol[PAYLOAD_BYTES_MAX];
    if (memcmp(h.run_id, r->keys.run_id, RUN_ID_BYTES) != 0 || !wire_open(r->keys.K0, bytes, CH->packet_bytes, symbol)) {
        r->auth_failed++;
        return;
    }

    unsigned      index = (unsigned)(h.counter % CH->m);
    packet_kind_t kind;
    if (index >= CH->k) {
        kind = KIND_REPAIR;
    } else {
        uint8_t type; const uint8_t *body; size_t n;
        symbol_parse(symbol, CH->payload_bytes, &type, &body, &n);
        kind = (type == T_APP) ? KIND_DATA_SYMBOL : (type == T_KEY) ? KIND_KEY_SYMBOL : KIND_DUMMY_SYMBOL;
        if (type == T_KEY) {
            r->key_symbols++;
        }
        if ((index < r->key_rows) != (type == T_KEY)) {
            r->key_rows_wrong++;
        }
    }
    if (r->packets < MAX_PACKETS) {
        r->arrivals[r->packets].counter    = h.counter;
        r->arrivals[r->packets].arrival_us = arrival_us;
        r->arrivals[r->packets].kind       = kind;
    }
    r->packets++;

    uint64_t    lost = 0;
    rx_insert_t placed = rx_window_insert(&r->window, CH, h.counter / CH->m, index, symbol, &lost);
    while (placed == RX_INSERTED || placed == RX_DRAIN_FIRST) {
        const uint8_t *out[K_MAX];
        rx_drain_t d;
        while ((d = rx_window_next(&r->window, CH, &r->rs, out)) != RX_NOTHING) {
            if (d == RX_DELIVERED || d == RX_RECOVERED) {
                collect(r, out);
            }
        }
        if (placed == RX_INSERTED) {
            break;
        }
        placed = rx_window_insert(&r->window, CH, h.counter / CH->m, index, symbol, &lost);   /* after the drain */
    }
}

/** Receives until the peer has exited and the socket has been quiet for one timeout. */
static void receive_all(int fd, pid_t peer_pid, received_t *r, int *peer_status)
{
    uint8_t bytes[RECEIVE_BYTES_MAX];
    union {
        struct cmsghdr header;
        uint8_t        space[CMSG_SPACE(sizeof(struct timeval))];
    } control;
    int peer_exited = 0;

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
                if (!peer_exited && waitpid(peer_pid, peer_status, WNOHANG) == peer_pid) {
                    peer_exited = 1;
                }
                if (peer_exited) {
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

/** Allocates a received_t able to hold `total` stream bytes, and derives the enclave's long-term secrets. */
static received_t *new_received(size_t total)
{
    received_t *r = calloc(1, sizeof *r);
    if (r == NULL) {
        perror("calloc");
        exit(2);
    }
    r->arrivals = calloc(MAX_PACKETS, sizeof(arrival_t));
    r->stream   = malloc(total + (size_t)CH->app_per_symbol * CH->k);   /* room for a final partial block */
    if (r->arrivals == NULL || r->stream == NULL) {
        perror("alloc");
        exit(2);
    }
    identity_t id;
    session_identity((const uint8_t *)PASSPHRASE, strlen(PASSPHRASE), ROLE_ENCLAVE, link_mode_id, &id);
    memcpy(r->psk, id.psk, 32);
    memcpy(r->static_ss, id.static_ss, 32);
    r->key_rows = channel_key_rows(CH, link_mode_id);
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
 * Runs one external peer with a byte stream and receives its forward channel here.
 *
 * @return 0, or -1 if the run could not be set up or the peer refused to run
 */
static int run_single_peer(size_t total, int stall, int alternate, received_t *r, int *status)
{
    uint16_t port;
    int fd = bound_socket(&port, RECV_TIMEOUT_MS);
    if (fd < 0) {
        return -1;
    }
    int input[2];
    if (pipe(input) != 0) {
        perror("pipe");
        close(fd);
        return -1;
    }
    peer_spec_t spec = { .role = ROLE_EXTERNAL, .passphrase = PASSPHRASE, .listen = free_port(), .dest = port,
                         .pps = RATE_PPS, .exit_after_eof = 1, .stdin_fd = input[0], .stdout_fd = -1,
                         .insecure_k0_data = 1 };   /* no partner, so no era key: data must go under K0 */
    pid_t pid = spawn_peer(&spec);
    close(input[0]);
    if (pid < 0) {
        close(fd); close(input[1]);
        return -1;
    }

    feeder_t feeder = { .fd = input[1], .peer_pid = pid, .total = total, .stall = stall, .alternate = alternate };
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
        row(WEXITSTATUS(status) == 0, "The peer exited with status %d (want: 0).", WEXITSTATUS(status));
    } else {
        row(0, "The peer did not exit normally (wait status %d).", status);
    }
    row(r->wrong_size == 0, "%u packets were not %d bytes (want: 0).", r->wrong_size, (int)CH->packet_bytes);
    row(r->auth_failed == 0, "%u packets did not authenticate under K0 (want: 0: with no peer, every era is under K0).",
        r->auth_failed);
    row(r->no_timestamp == 0, "%u packets had no kernel timestamp (want: 0).", r->no_timestamp);

    section("Key rows");
    row(r->key_symbols > 0 && r->key_rows_wrong == 0,
        "%zu key frames arrived, exactly in the first %u row%s of every block (%zu misplaced; want: 0).",
        r->key_symbols, r->key_rows, r->key_rows == 1 ? "" : "s", r->key_rows_wrong);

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
    row(match, "The recovered stream matches the bytes fed%s.", match ? "" : " until the first difference");
    if (!match && first_bad < total) {
        note("First difference at byte %u.", (unsigned)first_bad);
    }
}

/* ------------------------------------------------------------------------ */
/* Single-peer tests                                                        */
/* ------------------------------------------------------------------------ */

/** The whole byte stream arrives intact, at the requested rate, with no bursts; key rows in place. */
static void test_steady_rate(void)
{
    received_t *r = new_received(TOTAL_BYTES);
    int status;
    if (run_single_peer(TOTAL_BYTES, 0, 0, r, &status) != 0) {
        checks_failed++;
        note("The peer could not be run (real-time priority or locked memory denied?).");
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
    received_t *r = new_received(TOTAL_BYTES);
    int status;
    /* Feed the whole stream in small timed chunks: the stream often underflows, so data
     * symbols and decoys both arrive in quantity, interleaved finely in time. */
    if (run_single_peer(TOTAL_BYTES, 0, 1, r, &status) != 0) {
        checks_failed++;
        note("The peer could not be run.");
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

/** A stalled peer drops the ticks it missed rather than sending them in a burst. */
static void test_stall_drops_missed_ticks(void)
{
    received_t *r = new_received(TOTAL_BYTES);
    int status;
    if (run_single_peer(TOTAL_BYTES, 1, 0, r, &status) != 0) {
        checks_failed++;
        note("The peer could not be run.");
        free_received(r);
        return;
    }
    timing_t t = analyze(r);
    check_rate_and_spacing(r, &t, status, t.largest_gap_ticks - 1);

    section("Stall (the peer is frozen for %d ms partway through, then resumed)", (int)STALL_MS);
    row(t.largest_gap_us >= (int64_t)STALL_MS * 1000 * 3 / 4,
        "The longest silence was %.1f ms (want: at least %d ms).",
        (double)t.largest_gap_us / 1000, (int)STALL_MS * 3 / 4);
    int64_t off = t.largest_gap_us - (int64_t)t.largest_gap_ticks * INTERVAL_US;
    row(off <= INTERVAL_US && off >= -INTERVAL_US,
        "Across it the counter jumped %llu ticks, %+.0f us off the silence (want: within one tick, "
        "i.e. missed ticks dropped, not sent late).", (unsigned long long)t.largest_gap_ticks, (double)off);
    free_received(r);
}

/* ------------------------------------------------------------------------ */
/* Two peers, with an adversary in between                                  */
/* ------------------------------------------------------------------------ */

/*
 * These tests run two real peers: the "sender" is fed the stream and exits
 * once it has gone out; the "receiver" writes what it recovers to a file
 * until it is stopped.  Both send all the time, so the two directions carry
 * each other's key frames and the data rows move onto era keys.  A relay in
 * this process can sit on the attacked direction and play the network
 * adversary, deterministically from a seeded generator, and can watch which
 * forwarded packets still open under the run's K0.
 */

enum {
    E2E_FWD_PPS     = 2000,
    E2E_BWD_PPS     = 500,
    E2E_FWD_BYTES   = 300000,     /* fed on the forward channel: about 0.2 s at 2,000 pps              */
    E2E_BWD_BYTES   = 60000,      /* fed on the backward channel: about 0.8 s at 500 pps               */
    E2E_LONG_FWD    = 4500000,    /* a run of more than three forward eras (90 blocks of 22 at 2,000 pps) */
    E2E_LONG_BWD    = 230000,     /* a run of more than three backward eras (40 blocks of 12 at 500 pps)  */
    E2E_SETTLE_MS   = 400,        /* for a peer to bind, and for the last packets to land              */
    E2E_SENDER_MAX_S = 90,        /* a sending peer that has not drained by then is stopped (it waits for
                                     an era key before sending data: PROTOCOL-edge.md 4.1)             */
    RELAY_HOLD_MAX  = 4,          /* packets the relay may hold back for reordering                    */
    RELAY_TIMEOUT_MS = 50,
    ERAS_WATCHED    = 8           /* eras, from the first seen, whose K0 trials the relay counts        */
};

/* Packets recorded by one relay run, for another run to inject (a replayed earlier run). */
typedef struct {
    uint8_t (*packets)[PACKET_BYTES_MAX_CHANNEL];
    size_t   count, capacity, next;
} recording_t;

/*
 * What the relay does to the packets: per-packet probabilities, one
 * deliberate burst loss, and per real packet a number of injected copies
 * (bad tag: the real run id and a flipped ciphertext byte; bogus run: a run
 * id the receiver has never seen).  `record` keeps every forwarded packet;
 * `inject` sends one recorded packet of an earlier run per real packet.
 * `budget`, when not 0, is the most packets of any one block the random
 * `drop` and `tamper` may erase between them: the loss stays one the code
 * can repair, whatever the seed and however long the run.
 */
typedef struct {
    double       drop, tamper, duplicate, reorder, replay, forge, junk, bogus_run;
    unsigned     budget;
    int64_t      burst_block;     /* -1, or the block (from the first seen) whose first `burst_len` packets are dropped */
    unsigned     burst_len;
    unsigned     bad_tag_copies, bogus_run_copies;
    recording_t *record, *inject;
} attack_t;

typedef struct {
    int                in_fd;                 /* the sending peer sends here                   */
    int                out_fd;                /* the relay sends to the receiving peer from here */
    struct sockaddr_in to;                    /* the receiving peer                            */
    const channel_t   *ch;
    unsigned           key_rows;
    link_mode_t        mode;                  /* the peers' mode: the relay derives K0 as they do   */
    attack_t           attack;
    atomic_bool        stop;
    uint64_t           prng;
    uint8_t            held[RELAY_HOLD_MAX][PACKET_BYTES_MAX_CHANNEL];
    unsigned           held_count, since_hold;
    uint8_t            old[PACKET_BYTES_MAX_CHANNEL];     /* a packet kept for replay */
    int                have_old;
    unsigned           forwarded, dropped, tampered, duplicated, reordered, replayed, forged, junked, bogus;
    unsigned           injected_bad_tag, injected_bogus, injected_old;
    uint64_t           erased_block;          /* the block whose erasures `erased` counts (attack.budget)  */
    unsigned           erased, spared;        /* erased of that block; packets the budget saved, in all    */
    /* watching the keys: which data rows still open under K0, by era from the first seen */
    int                have_run;
    uint8_t            run_id[RUN_ID_BYTES];
    run_keys_t         keys;
    uint64_t           first_block;
    unsigned           data_rows[ERAS_WATCHED], under_k0[ERAS_WATCHED];
    unsigned           runs_seen;
} relay_t;

/** xorshift64*: a fixed-seed generator, so every run attacks the same way. */
static double relay_rand(relay_t *r)
{
    uint64_t x = r->prng;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    r->prng = x;
    return (double)((x * UINT64_C(2685821657736338717)) >> 11) / 9007199254740992.0;
}

static void relay_send(relay_t *r, const uint8_t *packet, size_t length)
{
    sendto(r->out_fd, packet, length, 0, (struct sockaddr *)&r->to, sizeof r->to);
}

static void relay_release_held(relay_t *r)
{
    for (unsigned i = 0; i < r->held_count; i++) {
        relay_send(r, r->held[i], r->ch->packet_bytes);
        r->reordered++;
    }
    r->held_count = 0;
    r->since_hold = 0;
}

/** Notes whether a genuine data row or repair still opens under the run's K0. */
static void relay_watch_keys(relay_t *r, const uint8_t *packet)
{
    wire_header_t h;
    if (wire_unpack_header(packet, r->ch->packet_bytes, r->ch->packet_bytes, &h) != WIRE_OK) {
        return;
    }
    if (!r->have_run || memcmp(h.run_id, r->run_id, RUN_ID_BYTES) != 0) {
        identity_t id;
        role_t     receiver = r->ch == &CHANNEL_FORWARD ? ROLE_ENCLAVE : ROLE_EXTERNAL;
        session_identity((const uint8_t *)PASSPHRASE, strlen(PASSPHRASE), receiver, r->mode, &id);
        run_keys_derive(id.psk, id.static_ss, h.run_id, &r->keys);
        memcpy(r->run_id, h.run_id, RUN_ID_BYTES);
        r->have_run    = 1;
        r->first_block = h.counter / r->ch->m;
        r->runs_seen++;
    }
    unsigned index = (unsigned)(h.counter % r->ch->m);
    if (index < r->key_rows) {
        return;
    }
    uint64_t era = (h.counter / r->ch->m - r->first_block) / r->ch->era_blocks;
    if (era < ERAS_WATCHED) {
        uint8_t symbol[PAYLOAD_BYTES_MAX];
        r->data_rows[era]++;
        if (wire_open(r->keys.K0, packet, r->ch->packet_bytes, symbol)) {
            r->under_k0[era]++;
        }
    }
}

/**
 * Whether the random loss may erase one more packet of `block`: always, unless
 * the attack has a budget per block and this block has used it.
 */
static int relay_may_erase(relay_t *r, uint64_t block)
{
    if (r->attack.budget == 0) {
        return 1;
    }
    if (block != r->erased_block) {
        r->erased_block = block;
        r->erased       = 0;
    }
    if (r->erased >= r->attack.budget) {
        r->spared++;
        return 0;
    }
    r->erased++;
    return 1;
}

/** One packet through the adversary. */
static void relay_packet(relay_t *r, uint8_t *packet)
{
    const attack_t *a  = &r->attack;
    size_t          n  = r->ch->packet_bytes;
    uint64_t        counter = load_u64_be(packet + OFFSET_COUNTER);

    relay_watch_keys(r, packet);
    if (a->record != NULL && a->record->count < a->record->capacity) {
        memcpy(a->record->packets[a->record->count++], packet, n);
    }
    if (a->inject != NULL && a->inject->count > 0) {    /* a packet of an earlier, recorded run */
        relay_send(r, a->inject->packets[a->inject->next++ % a->inject->count], n);
        r->injected_old++;
    }
    for (unsigned i = 0; i < a->bad_tag_copies; i++) {    /* the real run, a broken tag */
        uint8_t copy[PACKET_BYTES_MAX_CHANNEL];
        memcpy(copy, packet, n);
        copy[HEADER_BYTES + i % 16] ^= 0x01;
        relay_send(r, copy, n);
        r->injected_bad_tag++;
    }
    for (unsigned i = 0; i < a->bogus_run_copies; i++) {  /* a run id never seen, above the high-water mark */
        uint8_t copy[PACKET_BYTES_MAX_CHANNEL];
        memcpy(copy, packet, n);
        for (unsigned b = 0; b < RUN_ID_BYTES; b++) {
            copy[OFFSET_RUN_ID + b] = (uint8_t)(relay_rand(r) * 256);
        }
        store_u64_be(copy + OFFSET_COUNTER, counter + 1);
        relay_send(r, copy, n);
        r->injected_bogus++;
    }

    int64_t block_from_first = r->have_run ? (int64_t)(counter / r->ch->m - r->first_block) : -1;
    if (a->burst_block >= 0 && block_from_first == a->burst_block && counter % r->ch->m < a->burst_len) {
        r->dropped++;
        return;
    }
    if (relay_rand(r) < a->drop && relay_may_erase(r, counter / r->ch->m)) {
        r->dropped++;
        return;
    }
    if (relay_rand(r) < a->junk) {                        /* junk the receiver must reject before any key work */
        uint8_t junk[PACKET_BYTES_MAX_CHANNEL + 1];
        memcpy(junk, packet, n);
        relay_send(r, junk, n - 1);                       /* too short                      */
        relay_send(r, junk, n + 1);                       /* too long (the extra byte shows) */
        junk[OFFSET_VERSION] = WIRE_VERSION + 1;
        relay_send(r, junk, n);                           /* wrong version                  */
        junk[OFFSET_VERSION] = WIRE_VERSION;
        junk[OFFSET_RESERVED + 2] = 0x80;
        relay_send(r, junk, n);                           /* reserved byte set              */
        r->junked += 4;
    }
    if (relay_rand(r) < a->forge) {                       /* the real header, a made-up body: must fail the tag */
        uint8_t forged[PACKET_BYTES_MAX_CHANNEL];
        memcpy(forged, packet, n);
        for (size_t i = HEADER_BYTES; i < n; i++) {
            forged[i] = (uint8_t)(relay_rand(r) * 256);
        }
        relay_send(r, forged, n);
        r->forged++;
    }
    if (relay_rand(r) < a->bogus_run) {                   /* a made-up run id with a plausible counter */
        uint8_t bogus[PACKET_BYTES_MAX_CHANNEL];
        memcpy(bogus, packet, n);
        for (unsigned b = 0; b < RUN_ID_BYTES; b++) {
            bogus[OFFSET_RUN_ID + b] = (uint8_t)(relay_rand(r) * 256);
        }
        store_u64_be(bogus + OFFSET_COUNTER, counter + r->ch->m);
        relay_send(r, bogus, n);
        r->bogus++;
    }
    if (relay_rand(r) < a->tamper && relay_may_erase(r, counter / r->ch->m)) {   /* one flipped bit anywhere: an erasure */
        size_t at = (size_t)(relay_rand(r) * (double)n);
        packet[at] ^= (uint8_t)(1u << (unsigned)(relay_rand(r) * 8));
        r->tampered++;
    }
    if (relay_rand(r) < a->reorder && r->held_count < RELAY_HOLD_MAX) {
        memcpy(r->held[r->held_count++], packet, n);      /* held back; released a few packets later */
    } else {
        relay_send(r, packet, n);
        r->forwarded++;
        if (relay_rand(r) < a->duplicate) {
            relay_send(r, packet, n);
            r->duplicated++;
        }
    }
    if (r->held_count > 0 && ++r->since_hold >= 3) {
        relay_release_held(r);
    }
    if (relay_rand(r) < a->replay) {
        if (r->have_old) {
            relay_send(r, r->old, n);                     /* a packet from an earlier block: late or repeated */
            r->replayed++;
        }
        memcpy(r->old, packet, n);
        r->have_old = 1;
    }
}

static void *relay_thread(void *arg)
{
    relay_t *r = arg;
    uint8_t  packet[PACKET_BYTES_MAX_CHANNEL + 1];
    while (!atomic_load(&r->stop)) {
        ssize_t n = recv(r->in_fd, packet, sizeof packet, 0);
        if (n == (ssize_t)r->ch->packet_bytes) {
            relay_packet(r, packet);
        }
    }
    relay_release_held(r);
    return NULL;
}

/* One end-to-end run: a receiving peer that may outlive several sending peers, and what it wrote. */
typedef struct {
    role_t      receiver_role;
    const char *mode;
    pid_t       receiver;
    uint16_t    recv_port;       /* the receiving peer's port                                 */
    uint16_t    send_port;       /* the sending peer's own port (the receiver's destination)  */
    int         out_fd;
    int         err_fd;          /* the receiving peer's standard error, for its alarms       */
    unsigned    stall_alarms;    /* "ALARM stall" lines the receiving peer printed            */
    unsigned    silence_alarms;  /* of those, the ones raised for silence (no new packet of the run) */
    uint8_t    *out;             /* what the receiving peer wrote                             */
    size_t      out_len;
    int         sender_status, receiver_status;
    int         sender_stopped;  /* the sender had not drained within the deadline and was stopped */
    double      receiver_cpu_s;  /* CPU time the receiving peer used, user plus system        */
    relay_t     relay;           /* counters of the last relay, when one was used             */
    const char *high_water_file; /* the receiving peer's, or NULL                             */
    long        sender_max_s;    /* a per-run deadline for the sender; 0: E2E_SENDER_MAX_S    */
} e2e_t;

/** Starts the receiving peer with its standard output captured.  @return 0, or -1 */
static int e2e_open(e2e_t *e, role_t receiver_role, const char *recv_passphrase, const char *mode,
                    const char *high_water_file)
{
    long sender_max_s = e->sender_max_s;                  /* a caller's deadline survives the reset */
    memset(e, 0, sizeof *e);
    e->sender_max_s = sender_max_s;
    e->receiver_role   = receiver_role;
    e->mode            = mode;
    e->high_water_file = high_water_file;

    char out_path[] = "/tmp/cdslink-e2e-XXXXXX";
    e->out_fd = mkstemp(out_path);
    if (e->out_fd < 0) {
        perror("mkstemp");
        return -1;
    }
    unlink(out_path);
    char err_path[] = "/tmp/cdslink-e2e-err-XXXXXX";
    e->err_fd = mkstemp(err_path);
    if (e->err_fd < 0) {
        perror("mkstemp");
        close(e->out_fd);
        return -1;
    }
    unlink(err_path);

    e->recv_port = free_port();
    e->send_port = free_port();
    peer_spec_t spec = { .role = receiver_role, .passphrase = recv_passphrase, .mode = mode, .listen = e->recv_port,
                         .dest = e->send_port, .pps = receiver_role == ROLE_ENCLAVE ? E2E_BWD_PPS : E2E_FWD_PPS,
                         .stdin_fd = -1, .stdout_fd = e->out_fd, .high_water_file = high_water_file,
                         .stderr_fd = e->err_fd };
    e->receiver = spawn_peer(&spec);
    if (e->receiver < 0) {
        close(e->out_fd);
        close(e->err_fd);
        return -1;
    }
    sleep_ms(E2E_SETTLE_MS);
    return 0;
}

/**
 * Runs one sending peer (in the role opposite the receiver's) to completion,
 * feeding it `total` bytes of the pattern from `base`, through a relay if
 * `attack` is given.  `pace_us` > 0 spreads the feed so the run lasts.
 *
 * @return 0, or -1 if the run could not be set up
 */
static int e2e_send(e2e_t *e, size_t total, size_t base, long pace_us, const attack_t *attack,
                    const char *counter_file)
{
    role_t           sender_role = e->receiver_role == ROLE_ENCLAVE ? ROLE_EXTERNAL : ROLE_ENCLAVE;
    const channel_t *ch          = channel_for(sender_role, true);

    /* The adversary, if any, sits on its own port between the two. */
    uint16_t  dest_port = e->recv_port;
    pthread_t relay_tid;
    int       relaying = 0;
    if (attack != NULL) {
        relay_t *r = &e->relay;
        memset(r, 0, sizeof *r);
        uint16_t relay_port;
        r->in_fd  = bound_socket(&relay_port, RELAY_TIMEOUT_MS);
        r->out_fd = socket(AF_INET, SOCK_DGRAM, 0);
        r->to.sin_family      = AF_INET;
        r->to.sin_port        = htons(e->recv_port);
        r->to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        r->ch       = ch;
        r->mode     = strcmp(e->mode != NULL ? e->mode : link_mode, "pq") == 0 ? MODE_PQ : MODE_CLASSICAL;
        r->key_rows = channel_key_rows(ch, r->mode);
        r->attack   = *attack;
        r->prng     = UINT64_C(0x9E3779B97F4A7C15);
        if (r->in_fd < 0 || r->out_fd < 0 || pthread_create(&relay_tid, NULL, relay_thread, r) != 0) {
            return -1;
        }
        relaying  = 1;
        dest_port = relay_port;
    }

    int input[2];
    if (pipe(input) != 0) {
        return -1;
    }
    peer_spec_t spec = { .role = sender_role, .passphrase = PASSPHRASE, .mode = e->mode, .listen = e->send_port,
                         .dest = dest_port, .pps = sender_role == ROLE_ENCLAVE ? E2E_BWD_PPS : E2E_FWD_PPS,
                         .exit_after_eof = 1, .stdin_fd = input[0], .stdout_fd = -1, .counter_file = counter_file };
    pid_t sender = spawn_peer(&spec);
    close(input[0]);
    if (sender < 0) {
        close(input[1]);
        return -1;
    }
    feeder_t  feeder = { .fd = input[1], .peer_pid = sender, .total = total, .base = base, .pace_us = pace_us };
    pthread_t feeder_tid;
    int feeding = (pthread_create(&feeder_tid, NULL, feeder_thread, &feeder) == 0);
    if (!feeding) {
        close(input[1]);
    }

    /* The sender exits once its stream has drained.  It does not drain while it holds no era key
     * (data waits under K0), so the wait is bounded: past the deadline it is stopped and the fact
     * recorded, for the tests where no key can ever arrive. */
    long deadline_s = e->sender_max_s > 0 ? e->sender_max_s : E2E_SENDER_MAX_S;
    long waited_ms  = 0;
    e->sender_stopped = 0;
    while (waitpid(sender, &e->sender_status, WNOHANG) == 0) {
        if (waited_ms >= deadline_s * 1000) {
            kill(sender, SIGINT);
            e->sender_stopped = 1;
            waitpid(sender, &e->sender_status, 0);
            break;
        }
        sleep_ms(20);
        waited_ms += 20;
    }
    if (feeding) {                                        /* a stopped sender gives the feeder EPIPE */
        pthread_join(feeder_tid, NULL);
    }
    sleep_ms(E2E_SETTLE_MS);
    if (relaying) {
        atomic_store(&e->relay.stop, true);
        pthread_join(relay_tid, NULL);
        close(e->relay.in_fd);
        close(e->relay.out_fd);
        sleep_ms(E2E_SETTLE_MS);
    }
    alarm(0);
    return 0;
}

/** Stops the receiving peer (SIGINT), records its CPU time and collects what it wrote. */
static void e2e_close(e2e_t *e)
{
    struct rusage usage;
    kill(e->receiver, SIGINT);
    wait4(e->receiver, &e->receiver_status, 0, &usage);
    e->receiver_cpu_s = (double)usage.ru_utime.tv_sec + (double)usage.ru_utime.tv_usec / 1e6
                      + (double)usage.ru_stime.tv_sec + (double)usage.ru_stime.tv_usec / 1e6;

    off_t size = lseek(e->out_fd, 0, SEEK_END);
    e->out = malloc(size > 0 ? (size_t)size : 1);
    if (e->out == NULL) {
        perror("malloc");
        exit(2);
    }
    lseek(e->out_fd, 0, SEEK_SET);
    while (e->out_len < (size_t)size) {
        ssize_t n = read(e->out_fd, e->out + e->out_len, (size_t)size - e->out_len);
        if (n <= 0) {
            break;
        }
        e->out_len += (size_t)n;
    }
    close(e->out_fd);

    /* Its standard error: the alarms it raised (the start-up report and warnings are there too). */
    e->stall_alarms = e->silence_alarms = 0;
    off_t err_size = lseek(e->err_fd, 0, SEEK_END);
    if (err_size > 0) {
        char *err = malloc((size_t)err_size + 1);
        if (err != NULL) {
            lseek(e->err_fd, 0, SEEK_SET);
            ssize_t got = read(e->err_fd, err, (size_t)err_size);
            err[got > 0 ? got : 0] = '\0';
            static const char silence[] = "ALARM stall: no new packet of the peer's run";
            for (const char *p = err; (p = strstr(p, "ALARM stall")) != NULL; p++) {
                e->stall_alarms++;
                if (strncmp(p, silence, sizeof silence - 1) == 0) {
                    e->silence_alarms++;
                }
            }
            free(err);
        }
    }
    close(e->err_fd);
}

/**
 * One sending peer, one receiving peer: feeds `total` pattern bytes through
 * sender -> [relay] -> receiver, and collects the receiver's output.
 *
 * @return 0, or -1 if the run could not be set up
 */
static int run_pair(role_t sender_role, const char *recv_passphrase, const char *mode, size_t total, long pace_us,
                    const attack_t *attack, e2e_t *e)
{
    role_t receiver_role = sender_role == ROLE_ENCLAVE ? ROLE_EXTERNAL : ROLE_ENCLAVE;
    if (e2e_open(e, receiver_role, recv_passphrase, mode, NULL) != 0) {
        return -1;
    }
    if (e2e_send(e, total, 0, pace_us, attack, NULL) != 0) {
        kill(e->receiver, SIGKILL);
        waitpid(e->receiver, NULL, 0);
        close(e->out_fd);
        return -1;
    }
    e2e_close(e);
    return 0;
}

static void free_e2e(e2e_t *e)
{
    free(e->out);
}

/** Both peers exited cleanly: the sender by itself, the receiver on SIGINT. */
static void check_exits(const e2e_t *e)
{
    section("The two peers");
    row(WIFEXITED(e->sender_status) && WEXITSTATUS(e->sender_status) == 0,
        "The sending peer exited with status %d (want: 0).", WIFEXITED(e->sender_status) ? WEXITSTATUS(e->sender_status) : -1);
    row(WIFEXITED(e->receiver_status) && WEXITSTATUS(e->receiver_status) == 0,
        "The receiving peer exited with status %d on SIGINT (want: 0).",
        WIFEXITED(e->receiver_status) ? WEXITSTATUS(e->receiver_status) : -1);
}

/** The receiving peer's output is exactly the bytes fed (from `base`). */
static void check_output_exact_from(const e2e_t *e, size_t base, size_t total)
{
    section("Content (the receiving peer's standard output)");
    size_t first_bad = e->out_len;
    for (size_t i = 0; i < e->out_len && i < total; i++) {
        if (e->out[i] != stream_byte(base + i)) {
            first_bad = i;
            break;
        }
    }
    row(e->out_len == total, "The receiving peer wrote %zu bytes (want: %zu).", e->out_len, total);
    row(first_bad == e->out_len && e->out_len <= total, "Every byte written equals the byte fed%s.",
        first_bad == e->out_len ? "" : " until the first difference");
    if (first_bad != e->out_len) {
        note("First difference at byte %zu.", first_bad);
    }
}

static void check_output_exact(const e2e_t *e, size_t total)
{
    check_output_exact_from(e, 0, total);
}

/**
 * The receiving peer's output is the input with one contiguous hole of at
 * most `max_hole` bytes: a lost block is a hole, never corruption or reordering.
 */
static void check_output_single_hole(const e2e_t *e, size_t total, size_t max_hole)
{
    section("Content (one block was lost: the stream should have exactly one hole)");
    size_t prefix = 0;
    while (prefix < e->out_len && prefix < total && e->out[prefix] == stream_byte(prefix)) {
        prefix++;
    }
    size_t hole = total - e->out_len;
    int    suffix_ok = e->out_len <= total;
    for (size_t i = prefix; suffix_ok && i < e->out_len; i++) {
        if (e->out[i] != stream_byte(i + hole)) {
            suffix_ok = 0;
        }
    }
    row(e->out_len < total, "The receiving peer wrote %zu of %zu bytes (want: fewer).", e->out_len, total);
    row(hole <= max_hole, "The hole is %zu bytes (want: at most one block, %zu).", hole, max_hole);
    row(suffix_ok, "Before the hole, after it, the bytes are the ones fed, in order (prefix %zu bytes).", prefix);
}

static void note_relay(const relay_t *r)
{
    note("Relay: %u forwarded, %u dropped, %u tampered, %u duplicated, %u reordered, %u replayed, %u forged, "
         "%u junk, %u made-up run ids.",
         r->forwarded, r->dropped, r->tampered, r->duplicated, r->reordered, r->replayed, r->forged, r->junked, r->bogus);
}

/** The relay's view of the keys: data rows leave K0 by the third era and never come back. */
static void check_era_keys(const relay_t *r, unsigned eras_wanted)
{
    section("Era keys (the relay tries every data row and repair under the run's K0)");
    unsigned seen = 0;
    char line[256] = "";
    for (unsigned g = 0; g < ERAS_WATCHED && r->data_rows[g] > 0; g++) {
        seen = g + 1;
        char part[48];
        snprintf(part, sizeof part, "%sera %u: %u/%u", g ? ", " : "", g, r->under_k0[g], r->data_rows[g]);
        strncat(line, part, sizeof line - strlen(line) - 1);
    }
    note("Rows under K0, by era of the run: %s.", line);
    row(r->runs_seen == 1, "%u run id%s seen (want: 1).", r->runs_seen, r->runs_seen == 1 ? "" : "s");
    row(seen >= eras_wanted, "The run covered %u eras (want: at least %u).", seen, eras_wanted);
    row(seen > 0 && r->under_k0[0] == r->data_rows[0], "Era 0: %u of %u rows under K0 (want: all, PROTOCOL-edge.md 4.1).",
        seen > 0 ? r->under_k0[0] : 0, seen > 0 ? r->data_rows[0] : 0);
    int keyed = seen >= 3;
    unsigned late_k0 = 0;
    for (unsigned g = 2; g < seen; g++) {
        keyed = keyed && r->under_k0[g] == 0;
        late_k0 += r->under_k0[g];
    }
    row(keyed, "From era 2 on: %u data rows and repairs opened under K0 over %u eras (want: 0 over at least 1).",
        late_k0, seen > 2 ? seen - 2 : 0);
}

/* ---- the tests ---------------------------------------------------------- */

/**
 * Both channels, in the run's mode: the receiving peer's output equals the
 * bytes fed, and over a run of more than three eras the relay sees the data
 * rows leave K0 from era 2 on (the exchange ran over the reverse channel).
 */
static void test_end_to_end_both_channels(void)
{
    static const struct { role_t sender; size_t total; long pace_us; const char *what; } runs[] = {
        { ROLE_EXTERNAL, E2E_LONG_FWD, 0, "forward channel: external -> enclave" },
        { ROLE_ENCLAVE,  E2E_LONG_BWD, 0, "backward channel: enclave -> external" },
    };
    attack_t transparent = { .burst_block = -1 };
    for (size_t i = 0; i < sizeof runs / sizeof runs[0]; i++) {
        e2e_t e;
        section("%s, %s mode", runs[i].what, link_mode_id == MODE_PQ ? "quantum-safe" : "classical");
        if (run_pair(runs[i].sender, PASSPHRASE, link_mode, runs[i].total, runs[i].pace_us, &transparent, &e) != 0) {
            checks_failed++;
            note("The peers could not be run.");
            continue;
        }
        check_exits(&e);
        check_output_exact(&e, runs[i].total);
        check_era_keys(&e.relay, 3);
        row(e.stall_alarms == 0, "The receiving peer raised %u stall alarms (want: 0: its era keys kept arriving).",
            e.stall_alarms);
        free_e2e(&e);
    }
}

/**
 * A receiving peer with another passphrase authenticates nothing and writes
 * nothing; and since no era key can be agreed, the sending peer never puts
 * its data on the wire at all (it waits under K0), so it has to be stopped.
 */
static void test_wrong_passphrase_delivers_nothing(void)
{
    e2e_t e;
    memset(&e, 0, sizeof e);
    e.sender_max_s = 10;
    if (run_pair(ROLE_EXTERNAL, "not the " PASSPHRASE, link_mode, E2E_FWD_BYTES / 4, 0, NULL, &e) != 0) {
        checks_failed++;
        note("The peers could not be run.");
        return;
    }
    section("The two peers");
    row(e.sender_stopped, "The sending peer was still holding its data after %ld s with no era key, and was stopped "
        "(want: stopped; it must not send data under K0).", e.sender_max_s);
    row(WIFEXITED(e.receiver_status) && WEXITSTATUS(e.receiver_status) == 0,
        "The receiving peer exited with status %d on SIGINT (want: 0).",
        WIFEXITED(e.receiver_status) ? WEXITSTATUS(e.receiver_status) : -1);
    section("Content");
    row(e.out_len == 0, "The receiving peer wrote %zu bytes (want: 0).", e.out_len);
    section("The stall alarm (PROTOCOL-edge.md 5.6)");
    row(e.stall_alarms >= 1, "The receiving peer, flooded with packets it could never authenticate, raised %u stall "
        "alarm(s) (want: at least 1 within %ld s: the check runs on every datagram, by packet count).",
        e.stall_alarms, e.sender_max_s);
    free_e2e(&e);
}

/**
 * The silence alarm (PROTOCOL-edge.md 5.6): the sending peer is frozen for longer
 * than STALL_ERAS eras of its channel, and the receiving peer, with no packet
 * to prompt it, reports the silence from its receive loop's poll timeouts,
 * which look at the time.  (Junk and replays, which must not hold the alarm
 * off either, are the threat suite's "Junk and replays against the silence
 * alarm".)
 */
static void test_silence_raises_stall_alarm(void)
{
    enum { RUN_MS = 1500, SILENCE_MS = 4500 };
    e2e_t e;
    memset(&e, 0, sizeof e);
    if (e2e_open(&e, ROLE_ENCLAVE, PASSPHRASE, link_mode, NULL) != 0) {
        checks_failed++;
        note("The receiving peer could not be run.");
        return;
    }
    /* The sending peer, fed nothing: key rows and decoys at the forward rate. */
    peer_spec_t spec = { .role = ROLE_EXTERNAL, .passphrase = PASSPHRASE, .mode = link_mode, .listen = e.send_port,
                         .dest = e.recv_port, .pps = E2E_FWD_PPS, .stdin_fd = -1, .stdout_fd = -1 };
    pid_t sender = spawn_peer(&spec);
    if (sender < 0) {
        checks_failed++;
        note("The sending peer could not be run.");
        e2e_close(&e);
        free_e2e(&e);
        return;
    }
    sleep_ms(RUN_MS);                        /* the receiver adopts the run and hears its key rows */
    kill(sender, SIGSTOP);
    sleep_ms(SILENCE_MS);                    /* more than STALL_ERAS eras at the forward preset (about 3 s) */
    kill(sender, SIGCONT);
    sleep_ms(300);
    kill(sender, SIGINT);
    int status;
    waitpid(sender, &status, 0);
    e2e_close(&e);

    section("The stall alarm on silence (PROTOCOL-edge.md 5.6)");
    row(WIFEXITED(e.receiver_status) && WEXITSTATUS(e.receiver_status) == 0,
        "The receiving peer exited with status %d on SIGINT (want: 0).",
        WIFEXITED(e.receiver_status) ? WEXITSTATUS(e.receiver_status) : -1);
    row(e.silence_alarms >= 1, "The receiving peer raised %u silence alarm(s) while its peer was frozen for %d ms "
        "(want: at least 1: %d eras of the forward channel are about 3 s).", e.silence_alarms, SILENCE_MS, STALL_ERAS);
    row(e.silence_alarms <= 2, "It raised %u silence alarm(s) in all (want: at most 2: one per %d eras of silence).",
        e.silence_alarms, STALL_ERAS);
    row(e.out_len == 0, "The receiving peer wrote %zu bytes (want: 0: the sender had nothing to send).", e.out_len);
    free_e2e(&e);
}

/**
 * The network adversary: random loss within the code's budget, tampering,
 * duplicates, reordering, replays, forgeries, junk and made-up run ids, all
 * at once, on each channel.  The stream still arrives intact; nothing
 * injected is delivered.
 *
 * "Within the budget" is kept by the relay, not left to the seed: it erases
 * (drops or tampers with) at most r packets of any one block.  At these
 * rates the limit is rarely reached.  With the fixed seed it is reached once
 * in a backward run's first 400 blocks, in block 128, which would lose five
 * packets where r is four.  A classical run ends before that block; a
 * quantum-safe run, whose blocks carry six data rows in place of seven and
 * so needs more of them for the same bytes, has data in it.
 */
static void test_adversary_within_budget(void)
{
    attack_t attack = { .drop = 0.03, .tamper = 0.03, .duplicate = 0.05, .reorder = 0.05, .replay = 0.05,
                        .forge = 0.05, .junk = 0.02, .bogus_run = 0.05, .burst_block = -1, .burst_len = 0 };
    static const struct { role_t sender; size_t total; const char *what; } runs[] = {
        { ROLE_EXTERNAL, E2E_FWD_BYTES, "forward channel under attack" },
        { ROLE_ENCLAVE,  E2E_BWD_BYTES, "backward channel under attack" },
    };
    for (size_t i = 0; i < sizeof runs / sizeof runs[0]; i++) {
        e2e_t e;
        section("%s", runs[i].what);
        attack.budget = channel_for(runs[i].sender, true)->r;    /* the channel this sender sends */
        if (run_pair(runs[i].sender, PASSPHRASE, link_mode, runs[i].total, 0, &attack, &e) != 0) {
            checks_failed++;
            note("The peers could not be run.");
            continue;
        }
        note_relay(&e.relay);
        note("Loss kept to r = %u packets a block: %u packet%s spared that the random loss would have erased beyond it.",
             attack.budget, e.relay.spared, e.relay.spared == 1 ? "" : "s");
        row(e.relay.tampered > 0 && e.relay.replayed > 0 && e.relay.forged > 0 && e.relay.reordered > 0
            && e.relay.bogus > 0,
            "Every kind of attack was exercised: tampered %u, replayed %u, forged %u, reordered %u, bogus run %u (want: all > 0).",
            e.relay.tampered, e.relay.replayed, e.relay.forged, e.relay.reordered, e.relay.bogus);
        check_exits(&e);
        check_output_exact(&e, runs[i].total);
        free_e2e(&e);
    }
}

/** A burst longer than the repair budget loses exactly that block: a hole in the stream, nothing else. */
static void test_loss_beyond_budget_is_one_hole(void)
{
    const channel_t *ch = &CHANNEL_FORWARD;
    /* Data starts in era 2 of the run (eras 0 and 1 are under K0 and carry decoys), so the burst hits a
     * block a little into that era: r + 1 of its packets. */
    attack_t attack = { .burst_block = 2 * ch->era_blocks + 6, .burst_len = ch->r + 1 };
    e2e_t e;
    if (run_pair(ROLE_EXTERNAL, PASSPHRASE, link_mode, E2E_FWD_BYTES, 0, &attack, &e) != 0) {
        checks_failed++;
        note("The peers could not be run.");
        return;
    }
    note_relay(&e.relay);
    check_exits(&e);
    check_output_single_hole(&e, E2E_FWD_BYTES, (size_t)(ch->k - 1) * ch->app_per_symbol);
    free_e2e(&e);
}

/** Exactly r losses in a block are repaired: the budget is the full r, not r - 1. */
static void test_loss_at_budget_is_repaired(void)
{
    const channel_t *ch = &CHANNEL_FORWARD;
    attack_t attack = { .burst_block = 2 * ch->era_blocks + 6, .burst_len = ch->r };   /* the same block, r packets */
    e2e_t e;
    if (run_pair(ROLE_EXTERNAL, PASSPHRASE, link_mode, E2E_FWD_BYTES, 0, &attack, &e) != 0) {
        checks_failed++;
        note("The peers could not be run.");
        return;
    }
    note_relay(&e.relay);
    row(e.relay.dropped == ch->r, "The relay dropped %u packets of one block (want: r = %u).", e.relay.dropped, ch->r);
    check_exits(&e);
    check_output_exact(&e, E2E_FWD_BYTES);
    free_e2e(&e);
}

enum {
    RUN_BYTES        = 100000,    /* fed per sending peer in the multi-run tests                  */
    RECORD_CAPACITY  = 4000,      /* packets the relay records (a 100 KB run is about 2,250)       */
    FLOOD_COPIES     = 20         /* injected packets per real one in the cost comparison          */
};
#define UNKNOWN_RUN_COST_MAX 1.5  /* a packet of an unknown run may cost at most this many bad-tag rejections */

/**
 * The sending peer restarts (a new run id, a higher counter); every packet of
 * the earlier run is replayed into the new one.  The receiving peer adopts
 * the new run within a block and delivers A's bytes once, then B's bytes
 * once, and nothing else: the replays are below its high-water mark
 * (PROTOCOL-edge.md 5.3).
 */
static void test_old_run_is_not_replayed(void)
{
    static uint8_t recorded[RECORD_CAPACITY][PACKET_BYTES_MAX_CHANNEL];
    recording_t rec    = { .packets = recorded, .capacity = RECORD_CAPACITY };
    attack_t    record = { .burst_block = -1, .record = &rec };
    attack_t    inject = { .burst_block = -1, .inject = &rec };
    e2e_t e;
    if (e2e_open(&e, ROLE_ENCLAVE, PASSPHRASE, link_mode, NULL) != 0) {
        checks_failed++;
        note("The receiving peer could not be run.");
        return;
    }
    section("Run A, every packet recorded by the relay");
    int ok = e2e_send(&e, RUN_BYTES, 0, 0, &record, NULL) == 0;
    note("%zu packets recorded.", rec.count);
    section("Run B (the sending peer restarted), with one recorded packet of run A injected per packet");
    ok = ok && e2e_send(&e, RUN_BYTES, RUN_BYTES, 0, &inject, NULL) == 0;
    note("%u packets of run A injected.", e.relay.injected_old);
    e2e_close(&e);
    if (!ok) {
        checks_failed++;
        note("A sending peer could not be run.");
        free_e2e(&e);
        return;
    }
    check_exits(&e);
    row(e.relay.injected_old > 0, "%u packets of run A were replayed into run B (want: > 0).", e.relay.injected_old);
    row(e.relay.runs_seen == 1, "The relay saw %u run id(s) in the second run (want: 1).", e.relay.runs_seen);
    check_output_exact(&e, 2 * RUN_BYTES);   /* A's bytes once, then B's bytes once, nothing else */
    free_e2e(&e);
}

/**
 * A packet whose run id the receiver has never seen costs no more than a
 * packet with a bad tag: the trial budget of PROTOCOL-edge.md 5.3.  Measured
 * as the receiving peer's CPU time (user plus system) per injected packet,
 * each above a run with nothing injected.
 */
static void test_unknown_run_costs_no_more_than_a_bad_tag(void)
{
    attack_t none    = { .burst_block = -1 };
    attack_t bad_tag = { .burst_block = -1, .bad_tag_copies = FLOOD_COPIES };
    attack_t bogus   = { .burst_block = -1, .bogus_run_copies = FLOOD_COPIES };
    e2e_t    base, tag, run;
    if (run_pair(ROLE_EXTERNAL, PASSPHRASE, link_mode, RUN_BYTES, 0, &none, &base) != 0 ||
        run_pair(ROLE_EXTERNAL, PASSPHRASE, link_mode, RUN_BYTES, 0, &bad_tag, &tag) != 0 ||
        run_pair(ROLE_EXTERNAL, PASSPHRASE, link_mode, RUN_BYTES, 0, &bogus, &run) != 0) {
        checks_failed++;
        note("The peers could not be run.");
        return;
    }
    section("Delivery under the floods");
    check_exits(&tag);
    check_output_exact(&tag, RUN_BYTES);
    check_exits(&run);
    check_output_exact(&run, RUN_BYTES);

    section("Receiving peer CPU time");
    note("Nothing injected: %.3f s.  %u bad-tag packets: %.3f s.  %u unknown-run packets: %.3f s.",
         base.receiver_cpu_s, tag.relay.injected_bad_tag, tag.receiver_cpu_s,
         run.relay.injected_bogus, run.receiver_cpu_s);
    double per_tag = (tag.receiver_cpu_s - base.receiver_cpu_s) * 1e6 / (double)tag.relay.injected_bad_tag;
    double per_run = (run.receiver_cpu_s - base.receiver_cpu_s) * 1e6 / (double)run.relay.injected_bogus;
    row(per_tag > 0, "The bad-tag flood cost measurable CPU time (%.2f us per packet).", per_tag);
    row(per_tag > 0 && per_run <= UNKNOWN_RUN_COST_MAX * per_tag,
        "Rejecting an unknown run id costs %.2f us, %.2f times a bad-tag rejection (want: at most %.1f).",
        per_run, per_tag > 0 ? per_run / per_tag : 0.0, UNKNOWN_RUN_COST_MAX);
    free_e2e(&base);
    free_e2e(&tag);
    free_e2e(&run);
}

/**
 * The persisted counters (PROTOCOL-edge.md 5.1, 5.3): the sending peer keeps a
 * counter file, the receiving peer a high-water file.  After BOTH restart,
 * run A's recorded packets are replayed into run B: the restarted receiver
 * still drops them, because its high-water mark survived, and B's counters
 * start above the reserve A had written.
 */
static void test_persisted_counters_survive_restarts(void)
{
    static uint8_t recorded[RECORD_CAPACITY][PACKET_BYTES_MAX_CHANNEL];
    recording_t rec    = { .packets = recorded, .capacity = RECORD_CAPACITY };
    attack_t    record = { .burst_block = -1, .record = &rec };
    attack_t    inject = { .burst_block = -1, .inject = &rec };
    char counter_file[] = "/tmp/cdslink-counter-XXXXXX", high_file[] = "/tmp/cdslink-high-XXXXXX";
    int cfd = mkstemp(counter_file), hfd = mkstemp(high_file);
    if (cfd < 0 || hfd < 0) {
        checks_failed++;
        note("Could not make the counter files.");
        return;
    }
    close(cfd); close(hfd);
    unlink(counter_file); unlink(high_file);          /* absent files: both start from nothing */

    e2e_t a, b;
    section("Run A: sending peer with --counter-file, receiving peer with --high-water-file");
    if (e2e_open(&a, ROLE_ENCLAVE, PASSPHRASE, link_mode, high_file) != 0 ||
        e2e_send(&a, RUN_BYTES, 0, 0, &record, counter_file) != 0) {
        checks_failed++;
        note("The peers could not be run.");
        return;
    }
    e2e_close(&a);
    uint64_t reserved = 0, high = 0, last_a = 0;
    persist_read_u64(counter_file, &reserved);
    persist_read_u64(high_file, &high);
    if (rec.count > 0) {
        last_a = load_u64_be(rec.packets[rec.count - 1] + OFFSET_COUNTER);
    }
    check_exits(&a);
    check_output_exact(&a, RUN_BYTES);
    note("%zu packets recorded; the last counter sent was %llu.", rec.count, (unsigned long long)last_a);
    row(reserved > last_a, "The counter file holds %llu, above every counter A used (want: a reserve ahead).",
        (unsigned long long)reserved);
    row(high >= last_a, "The high-water file holds %llu, at or above A's last counter %llu (written at the clean stop).",
        (unsigned long long)high, (unsigned long long)last_a);

    section("Both restart; run B with every packet of run A replayed into it");
    if (e2e_open(&b, ROLE_ENCLAVE, PASSPHRASE, link_mode, high_file) != 0 ||
        e2e_send(&b, RUN_BYTES, RUN_BYTES, 0, &inject, counter_file) != 0) {
        checks_failed++;
        note("The peers could not be run.");
        free_e2e(&a);
        return;
    }
    e2e_close(&b);
    uint64_t first_b = b.relay.have_run ? b.relay.first_block * CHANNEL_FORWARD.m : 0;
    check_exits(&b);
    row(b.relay.injected_old > 0, "%u packets of run A were replayed into run B.", b.relay.injected_old);
    row(first_b >= reserved, "Run B started at counter %llu, at or above the reserve A left (%llu): no counter reused.",
        (unsigned long long)first_b, (unsigned long long)reserved);
    row(b.relay.runs_seen == 1, "The relay saw %u run id(s) in run B (want: 1).", b.relay.runs_seen);
    check_output_exact_from(&b, RUN_BYTES, RUN_BYTES);   /* B's bytes only: nothing of A came back */
    free_e2e(&a);
    free_e2e(&b);
    unlink(counter_file);
    unlink(high_file);
}

/* ------------------------------------------------------------------------ */
/* Runner                                                                   */
/* ------------------------------------------------------------------------ */

/*
 * needs_realtime: the test fails by chance when the sender has no real-time
 * priority or locked memory, so it is skipped then.  Without them the sender
 * is held up now and then and skips ticks (src/sender.c, skip_tick), each one
 * a lost packet: the timing tests see the gaps, and wherever more than r
 * skips fall in one block that block is lost, so every test that wants the
 * stream delivered exactly is exposed (on a loaded Linux host, up to 56 skips
 * in an era cost whole blocks with no relay attack at all).  The two left run
 * because they want nothing delivered.
 */
typedef struct { test_case_t test; const char *about; int needs_realtime; } link_test_t;

static const link_test_t tests[] = {
    { TEST(test_steady_rate),
      "The whole byte stream arrives intact, at the requested rate, with no bursts;\n"
      "every block's first row carries a key frame.", 1 },
    { TEST(test_data_and_dummy_timing_match),
      "Data packets and decoys leave at the same time after their tick, so timing\n"
      "does not reveal which carry data (classified after decryption).", 1 },
    { TEST(test_stall_drops_missed_ticks),
      "A peer that is held up drops the ticks it missed instead of catching up.", 1 },
    { TEST(test_end_to_end_both_channels),
      "Two real peers deliver the stream intact both ways; over three eras the data\n"
      "rows move from K0 to era keys agreed over the reverse channel.", 1 },
    { TEST(test_wrong_passphrase_delivers_nothing),
      "A receiving peer with a different passphrase authenticates and writes nothing.", 0 },
    { TEST(test_silence_raises_stall_alarm),
      "A peer whose counterpart falls silent raises the stall alarm from its receive\n"
      "loop's poll timeouts, with no packet to prompt it.", 0 },
    { TEST(test_adversary_within_budget),
      "Through a relay that drops, tampers with, duplicates, reorders, replays and\n"
      "forges packets and injects junk and made-up run ids, the stream arrives intact\n"
      "and nothing injected is delivered.", 1 },
    { TEST(test_loss_beyond_budget_is_one_hole),
      "Losing r + 1 packets of a block loses just that block: one hole, no corruption.", 1 },
    { TEST(test_loss_at_budget_is_repaired),
      "Losing exactly r packets of one block is repaired in full.", 1 },
    { TEST(test_old_run_is_not_replayed),
      "Every packet of an earlier run replayed after the sender restarts is dropped\n"
      "below the high-water mark: A's bytes once, B's bytes once, nothing else.", 1 },
    { TEST(test_unknown_run_costs_no_more_than_a_bad_tag),
      "A flood of made-up run ids costs the receiver no more CPU than one of bad tags.", 1 },
    { TEST(test_persisted_counters_survive_restarts),
      "With --counter-file and --high-water-file, both ends restart and still reject\n"
      "the earlier run's packets; the new run starts above the old run's reserve.", 1 },
};

typedef struct {
    long              interval_ns;
    realtime_status_t rt;
    int               memory_error;
} realtime_probe_t;

/** On a scratch thread: asks for what the peer's sender thread asks for, then gives the locked memory back. */
static void *realtime_probe_thread(void *arg)
{
    realtime_probe_t *probe = arg;
    probe->rt = realtime_setup(-1, probe->interval_ns);
    probe->memory_error = lock_memory(probe, sizeof *probe, pthread_self());
    if (probe->memory_error == 0) {
#if defined(__linux__)
        munlockall();                      /* lock_memory() locked the whole process */
#else
        munlock(probe, sizeof *probe);     /* the thread's stack goes when it exits */
#endif
    }
    return NULL;   /* the scheduling policy ends with the thread */
}

/**
 * Checks, as the peer's sender will, for real-time priority at each rate the
 * tests that need it use, and for locked memory.  The peers run as this user,
 * with the same limits, so they get the same answer.
 *
 * @return 1 if both are available; 0 with the reason written to `why`
 */
static int realtime_available(char *why, size_t size)
{
    static const long rates[] = { RATE_PPS, E2E_FWD_PPS, E2E_BWD_PPS };
    for (size_t i = 0; i < sizeof rates / sizeof rates[0]; i++) {
        realtime_probe_t probe = { .interval_ns = NANOSECONDS_PER_SECOND / rates[i] };
        pthread_t thread;
        int error = pthread_create(&thread, NULL, realtime_probe_thread, &probe);
        if (error != 0) {
            snprintf(why, size, "could not start a thread to check for real-time priority: %s", strerror(error));
            return 0;
        }
        pthread_join(thread, NULL);
        if (!probe.rt.realtime) {
            snprintf(why, size, "no real-time priority at %ld pps: %s", rates[i],
                     probe.rt.realtime_detail != NULL ? probe.rt.realtime_detail : strerror(probe.rt.realtime_error));
            return 0;
        }
        if (probe.memory_error != 0) {
            snprintf(why, size, "memory cannot be locked: %s", strerror(probe.memory_error));
            return 0;
        }
    }
    return 1;
}

int main(int argc, char **argv)
{
    if (argc < 2 || argc > 3 || (argc == 3 && strcmp(argv[2], "pq") != 0 && strcmp(argv[2], "classical") != 0)) {
        fprintf(stderr, "usage: %s PATH_TO_CDSLINK [pq|classical]\n", argv[0]);
        return 2;
    }
    cdslink_path     = argv[1];
    verbose_children = getenv("CDSLINK_VERBOSE") != NULL;
    signal(SIGPIPE, SIG_IGN);
    if (argc == 3 && strcmp(argv[2], "classical") == 0) {
        link_mode    = "classical";
        link_mode_id = MODE_CLASSICAL;
        printf("Every test below runs in classical mode, which is deprecated and switched off: the program\n"
               "under test must be one built with the switch on (CLASSICAL_MODE; `make CLASSICAL=1 link`\n"
               "builds and uses one).  A program built as shipped refuses the mode, and every test fails.\n\n");
    } else {
        printf("Every test below runs in quantum-safe mode.\n\n");
    }

    size_t n_tests = sizeof tests / sizeof tests[0];
    size_t n_needing = 0;
    for (size_t i = 0; i < n_tests; i++) {
        n_needing += tests[i].needs_realtime != 0;
    }
    char why[200];
    int  realtime = realtime_available(why, sizeof why);
    if (!realtime) {
        printf("NOTICE: %s.\n"
               "  Skipping the %zu tests that need real-time priority and locked memory: without\n"
               "  them the sender skips ticks, and those tests would fail by chance.\n%s\n",
               why, n_needing, unprotected_timing_advice);
    }

    const char *failed[sizeof tests / sizeof tests[0]];
    const char *skipped[sizeof tests / sizeof tests[0]];
    size_t n_failed = 0, n_skipped = 0;
    for (size_t i = 0; i < n_tests; i++) {
        checks_failed = 0;
        printf("=== %s ===\n%s\n", tests[i].test.name, tests[i].about);
        fflush(stdout);
        if (tests[i].needs_realtime && !realtime) {
            printf("\n[SKIP] %s (needs real-time priority)\n\n", tests[i].test.name);
            skipped[n_skipped++] = tests[i].test.name;
            continue;
        }
        tests[i].test.fn();
        printf("\n[%s] %s\n\n", checks_failed == 0 ? "PASS" : "FAIL", tests[i].test.name);
        fflush(stdout);
        if (checks_failed != 0) {
            failed[n_failed++] = tests[i].test.name;
        }
    }
    printf("%zu/%zu tests passed", n_tests - n_failed - n_skipped, n_tests);
    if (n_skipped > 0) {
        printf(", %zu skipped (no real-time priority)", n_skipped);
    }
    printf("\n");
    for (size_t i = 0; i < n_failed; i++) {
        printf("  failed: %s\n", failed[i]);
    }
    for (size_t i = 0; i < n_skipped; i++) {
        printf("  skipped: %s\n", skipped[i]);
    }
    return n_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
