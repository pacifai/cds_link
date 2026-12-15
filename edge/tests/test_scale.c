/*
 * test_scale.c -- the live throughput and latency sweep of the C link: two real
 * `cdslink` peers on this host, the forward packet rate stepped up, the
 * backward channel held at its preset (256-byte packets, 500 a second).  The
 * C counterpart of `ref_python/link_tests.py sweep`, with latency added.
 *
 * For each mode and each forward rate:
 *
 *   - the external and the enclave peer are started (a DEBUG build, so each
 *     prints its own counters at exit), each sending through a relay in this
 *     process, which forwards every packet and timestamps it in the kernel;
 *   - once a probe record has crossed each channel (both ends hold era keys),
 *     both senders are offered records at a fixed fraction (--load) of their
 *     channel's goodput bound for --seconds, written in batches every
 *     --batch-ms (default 1 ms) as an application writing a buffer would.
 *     Offering is open loop: each record carries the time it was *due*, so a
 *     sender that falls behind, and the wait for the next batch, show up as
 *     latency rather than as a slower offer;
 *   - the receiving peers' standard output is read here, every record checked
 *     byte for byte, and its latency taken as arrival time minus due time.
 *
 * Reported per rate, from three viewpoints:
 *
 *   wire (the relay)   the achieved packet rate, and the share of packets more
 *                      than half an interval (and at least 0.2 ms) behind the
 *                      sender's schedule, as link_tests.py counts "slips";
 *   the peers          late packets and the worst lateness the transmit thread
 *                      measured itself, lost blocks, packets dropped as "not
 *                      ready", eras begun with a late engine snapshot, CTs for a
 *                      decapsulation key no longer held;
 *   the application    goodput delivered, records missing, and end-to-end
 *                      latency percentiles, also in block times (m packet
 *                      intervals): a record is delivered when its block is.
 *
 * A rate is "sustained" when the wire rate is within 5 % of the target, under
 * 5 % of packets are late on the wire, no block is lost in either direction,
 * no record is missing, and both channels are keyed.  Otherwise the verdict
 * names what failed.  Nothing here is pass/fail for the test suite: like the
 * Python sweep, it is a measurement (exit status 0 unless a run could not be
 * set up at all).
 *
 * A rate a peer will not start at is reported with the peer's reason.  On
 * macOS that happens above 2,000 packets a second: the transmit thread asks
 * the scheduler for a tenth of its interval as computation time, and the
 * kernel rejects a reservation under 50 us (src/platform/sender_mac.c).
 *
 * Usage:  test_scale PATH_TO_CDSLINK_DBG [--modes pq,classical] [--pps-list 1000,2000,...]
 *                    [--seconds S] [--load F] [--record BYTES] [--batch-ms MS]
 *         (`make scale` in this directory, or from the repository root)
 * The sweep runs quantum-safe mode unless --modes says otherwise.  Classical
 * mode is deprecated and switched off: sweeping it needs a program built with
 * the switch on, which `make CLASSICAL=1 scale` builds and uses.
 */
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "constants.h"

/* ------------------------------------------------------------------------ */
/* Parameters                                                               */
/* ------------------------------------------------------------------------ */

#define PASSPHRASE      "test-scale passphrase"
#define RECORD_MAGIC    0x5343414cu        /* "SCAL" */
#define HEADER_BYTES_R  24                 /* magic(4) flags(4) seq(8) due_ns(8) */
#define FLAG_PROBE      1u

enum {
    BACKWARD_PPS      = 500,
    PROBE_EVERY_MS    = 200,
    KEYED_TIMEOUT_MS  = 20000,           /* both channels keyed within this, or measured anyway */
    SETTLE_MS         = 300,             /* after keying, before the window opens               */
    DRAIN_MS          = 1500,            /* after the window, for records still in flight        */
    STOP_DEADLINE_MS  = 5000,            /* a peer that has not exited this long after SIGINT is killed */
    RECORD_MIN        = 64,
    RECORD_MAX        = 16384
};

#define LATE_FLOOR_US     200.0          /* link_tests.py: late = over half an interval, and over 0.2 ms */
#define SUSTAIN_RATE      0.95
#define SUSTAIN_LATE      0.05

static const char *cdslink_path;
static double      seconds    = 5.0;
static double      load       = 0.9;
static size_t      record     = 1000;
static int64_t     batch_ns   = 1000000;   /* offer what is due at most this often (0: each record when due) */

/* ------------------------------------------------------------------------ */
/* Time                                                                     */
/* ------------------------------------------------------------------------ */

static int64_t mono_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static void sleep_ns(int64_t ns)
{
    if (ns <= 0) {
        return;
    }
    struct timespec t = { .tv_sec = ns / 1000000000, .tv_nsec = ns % 1000000000 };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {
    }
}

static void sleep_ms(long ms) { sleep_ns((int64_t)ms * 1000000); }

static int compare_int64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static int compare_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* ------------------------------------------------------------------------ */
/* One direction of the link                                                */
/* ------------------------------------------------------------------------ */

/* Shared by every thread of one run. */
static atomic_llong window_start;        /* monotonic ns; 0 until set */
static atomic_llong window_end;
static atomic_int   feed_stop;           /* feeders: stop offering    */
static atomic_int   relay_stop;          /* relays: stop forwarding   */

typedef struct {
    const char      *name;               /* "forward" or "backward"                       */
    const channel_t *ch;
    unsigned         key_rows;
    long             pps;
    double           bound_bps;          /* goodput bound: (k - key_rows) data rows of m  */
    double           offered_bps;

    int              in_fd;              /* the sending peer's standard input (we write)  */
    int              out_fd;             /* the receiving peer's standard output (we read) */
    atomic_int       keyed;              /* a probe record has crossed                     */
    int64_t          keyed_ns;

    /* feeder */
    uint64_t         scheduled;          /* records due in the window                      */

    /* reader */
    int64_t         *lat;                /* latency of each record due in the window, ns   */
    size_t           nlat, caplat;
    uint64_t         damaged;            /* records cut by a hole in the stream            */

    /* relay */
    int              relay_fd;
    uint16_t         dest_port;          /* the receiving peer's port                      */
    double          *arr_us;             /* kernel arrival time, packets in the window     */
    uint64_t        *ctr;                /* their counters                                 */
    size_t           narr, caparr;
    uint64_t         relayed;

    pthread_t        feeder, reader, relay;
} dir_t;

static void make_record(uint8_t *r, uint64_t seq, uint32_t flags, int64_t due_ns)
{
    uint32_t magic = RECORD_MAGIC;
    memcpy(r, &magic, 4);
    memcpy(r + 4, &flags, 4);
    memcpy(r + 8, &seq, 8);
    memcpy(r + 16, &due_ns, 8);
    for (size_t i = HEADER_BYTES_R; i < record; i++) {
        r[i] = (uint8_t)(seq * 131u + i * 7u + 11u);
    }
}

/** Writes all of buf, waiting while the pipe is full; gives up once the feeders are stopped. */
static int write_all(int fd, const uint8_t *buf, size_t length)
{
    while (length > 0) {
        struct pollfd p = { .fd = fd, .events = POLLOUT };
        int ready = poll(&p, 1, 100);
        if (atomic_load(&feed_stop) && ready <= 0) {
            return -1;
        }
        if (ready <= 0) {
            continue;
        }
        ssize_t n = write(fd, buf, length);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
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
 * Probes until the channel is keyed (or the window opens regardless), then offers
 * records at load x bound for the window, each stamped with the time it was due.
 */
static void *feeder_thread(void *arg)
{
    dir_t   *d = arg;
    uint8_t *r = malloc(record);
    uint64_t seq = 0;

    while (!atomic_load(&d->keyed) && atomic_load(&window_start) == 0 && !atomic_load(&feed_stop)) {
        make_record(r, seq++, FLAG_PROBE, mono_ns());
        if (write_all(d->in_fd, r, record) != 0) {
            goto done;
        }
        sleep_ms(PROBE_EVERY_MS);
    }
    int64_t start;
    while ((start = atomic_load(&window_start)) == 0 && !atomic_load(&feed_stop)) {
        sleep_ms(2);
    }
    /* Every --batch-ms, everything due by then is written at once (stamped with its own due time). */
    double   ns_per_record = 1e9 * 8.0 * (double)record / d->offered_bps;
    uint64_t n = 0;
    while (n < d->scheduled && !atomic_load(&feed_stop)) {
        int64_t now = mono_ns();
        while (n < d->scheduled && start + (int64_t)((double)n * ns_per_record) <= now) {
            make_record(r, seq++, 0, start + (int64_t)((double)n * ns_per_record));
            if (write_all(d->in_fd, r, record) != 0) {
                goto done;
            }
            n++;
        }
        int64_t next = start + (int64_t)((double)n * ns_per_record);
        if (next < now + batch_ns) {
            next = now + batch_ns;
        }
        sleep_ns(next - mono_ns());
    }
done:
    free(r);
    return NULL;
}

/** Checks a record in place.  @return 1 good, 0 damaged */
static int record_intact(const uint8_t *r, uint64_t seq)
{
    for (size_t i = HEADER_BYTES_R; i < record; i++) {
        if (r[i] != (uint8_t)(seq * 131u + i * 7u + 11u)) {
            return 0;
        }
    }
    return 1;
}

/** Reads the receiving peer's output to its end, checking and timing every record. */
static void *reader_thread(void *arg)
{
    dir_t   *d   = arg;
    size_t   cap = 1 << 18, len = 0;
    uint8_t *buf = malloc(cap);
    uint64_t last_seq = 0;
    int      have_last = 0;

    for (;;) {
        ssize_t n = read(d->out_fd, buf + len, cap - len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        int64_t now = mono_ns();
        len += (size_t)n;
        size_t pos = 0;
        while (len - pos >= record) {
            uint32_t magic, flags;
            uint64_t seq;
            int64_t  due;
            memcpy(&magic, buf + pos, 4);
            memcpy(&flags, buf + pos + 4, 4);
            memcpy(&seq, buf + pos + 8, 8);
            memcpy(&due, buf + pos + 16, 8);
            int plausible = magic == RECORD_MAGIC && (!have_last || seq > last_seq);
            if (!plausible || !record_intact(buf + pos, seq)) {
                if (magic == RECORD_MAGIC) {
                    d->damaged++;      /* its tail was lost with a block: skip to the next header */
                }
                pos++;
                continue;
            }
            last_seq = seq;
            have_last = 1;
            if (flags & FLAG_PROBE) {
                if (!atomic_load(&d->keyed)) {
                    d->keyed_ns = now;
                    atomic_store(&d->keyed, 1);
                }
            } else {
                int64_t ws = atomic_load(&window_start), we = atomic_load(&window_end);
                if (ws != 0 && due >= ws && due < we && d->nlat < d->caplat) {
                    d->lat[d->nlat++] = now - due;
                }
            }
            pos += record;
        }
        memmove(buf, buf + pos, len - pos);
        len -= pos;
    }
    free(buf);
    return NULL;
}

/** Forwards one channel to its receiving peer, timestamping the packets of the window. */
static void *relay_thread(void *arg)
{
    dir_t  *d = arg;
    uint8_t packet[2048];
    char    control[256];
    struct sockaddr_in dest = {0};
    dest.sin_family      = AF_INET;
    dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dest.sin_port        = htons(d->dest_port);

    while (!atomic_load(&relay_stop)) {
        struct iovec  io  = { .iov_base = packet, .iov_len = sizeof packet };
        struct msghdr msg = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = control,
                              .msg_controllen = sizeof control };
        ssize_t n = recvmsg(d->relay_fd, &msg, 0);
        if (n <= 0) {
            continue;          /* the receive timeout: look at the stop flag */
        }
        sendto(d->relay_fd, packet, (size_t)n, 0, (struct sockaddr *)&dest, sizeof dest);
        d->relayed++;
        int64_t now = mono_ns();
        int64_t ws = atomic_load(&window_start), we = atomic_load(&window_end);
        if (ws == 0 || now < ws || now >= we || d->narr >= d->caparr || n < HEADER_BYTES) {
            continue;
        }
        double t_us = (double)now / 1000.0;
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMP) {
                struct timeval tv;
                memcpy(&tv, CMSG_DATA(c), sizeof tv);
                t_us = (double)tv.tv_sec * 1e6 + (double)tv.tv_usec;
            }
        }
        uint64_t counter = 0;
        for (int i = 0; i < COUNTER_BYTES; i++) {
            counter = counter << 8 | packet[OFFSET_COUNTER + i];
        }
        d->arr_us[d->narr] = t_us;
        d->ctr[d->narr]    = counter;
        d->narr++;
    }
    return NULL;
}

/* ------------------------------------------------------------------------ */
/* Sockets and peers                                                        */
/* ------------------------------------------------------------------------ */

static int bound_socket(uint16_t *port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct timeval timeout = { .tv_sec = 0, .tv_usec = 100000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    int bytes = SOCKET_BUFFER_BYTES;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof bytes);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof bytes);
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &on, sizeof on);
    struct sockaddr_in local = {0};
    local.sin_family      = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof local;
    if (bind(fd, (struct sockaddr *)&local, sizeof local) != 0 ||
        getsockname(fd, (struct sockaddr *)&local, &length) != 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(local.sin_port);
    return fd;
}

static uint16_t free_port(void)
{
    uint16_t port = 0;
    int fd = bound_socket(&port);
    if (fd >= 0) {
        close(fd);
    }
    return port;
}

/** Starts one peer with the given standard input, output and error.  @return its pid, or -1 */
static pid_t spawn_peer(const char *role, const char *mode, uint16_t listen, uint16_t dest, long pps,
                        long peer_pps, int in_fd, int out_fd, int err_fd)
{
    char listen_text[8], dest_text[32], pps_text[16], peer_pps_text[16];
    snprintf(listen_text, sizeof listen_text, "%u", listen);
    snprintf(dest_text, sizeof dest_text, "127.0.0.1:%u", dest);
    snprintf(pps_text, sizeof pps_text, "%ld", pps);
    snprintf(peer_pps_text, sizeof peer_pps_text, "%ld", peer_pps);
    /* --peer-pps: the receiving end derives the other channel's eras from its rate (PROTOCOL-edge.md 3.1). */
    const char *argv[] = { cdslink_path, "--role", role, "--secret", PASSPHRASE, "--listen", listen_text,
                           "--dest", dest_text, "--pps", pps_text, "--peer-pps", peer_pps_text, "--mode", mode, NULL };
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        dup2(in_fd, STDIN_FILENO);
        dup2(out_fd, STDOUT_FILENO);
        dup2(err_fd, STDERR_FILENO);
        for (int fd = 3; fd < 1024; fd++) {
            close(fd);
        }
        execv(cdslink_path, (char *const *)argv);
        _exit(127);
    }
    return pid;
}

/** SIGINT, then waits; SIGKILL after the deadline.  @return the exit status, or -1 if killed */
static int stop_peer(pid_t pid)
{
    kill(pid, SIGINT);
    int64_t until = mono_ns() + (int64_t)STOP_DEADLINE_MS * 1000000;
    int     status;
    while (mono_ns() < until) {
        if (waitpid(pid, &status, WNOHANG) == pid) {
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        }
        sleep_ms(10);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return -1;
}

/* ------------------------------------------------------------------------ */
/* The peers' own counters (DEBUG build, standard error)                     */
/* ------------------------------------------------------------------------ */

typedef struct {
    int                have;           /* the statistics were printed (a DEBUG build) */
    unsigned long long sent, data_symbols, app_bytes, eras, late_snapshots, missed, late;
    double             worst_ms;
    unsigned long long delivered_blocks, recovered, lost, stall_alarms, not_ready;
    unsigned long long cts, cts_unknown, stale_eks, own_eras_keyed;
    char               error[200];     /* the first "ERROR:" line, if the peer printed one */
} peer_stats_t;

static void parse_stats(FILE *f, peer_stats_t *s)
{
    memset(s, 0, sizeof *s);
    char line[1024];
    rewind(f);
    while (fgets(line, sizeof line, f) != NULL) {
        unsigned bytes;
        unsigned long long a, b, c, d, e;
        const char *err = strstr(line, "ERROR:");
        if (err != NULL && s->error[0] == '\0') {
            snprintf(s->error, sizeof s->error, "%s", err);
            s->error[strcspn(s->error, "\n")] = '\0';
        }
        if (sscanf(line, "sent %llu packets of %u bytes: %llu data, %llu decoy, %llu key, %llu repair; %llu app bytes; "
                         "%llu eras (%llu with a late snapshot)",
                   &s->sent, &bytes, &s->data_symbols, &b, &c, &d, &s->app_bytes, &s->eras, &s->late_snapshots) == 9) {
            s->have = 1;
        }
        sscanf(line, " missed ticks %llu, late %llu, worst lateness %lf ms", &s->missed, &s->late, &s->worst_ms);
        sscanf(line, " blocks: %llu delivered, %llu recovered, %llu lost; %llu runs, %llu rejoins, %llu key objects, "
                     "%llu eras keyed (%llu retired), %llu stall alarms",
               &s->delivered_blocks, &s->recovered, &s->lost, &a, &b, &c, &d, &e, &s->stall_alarms);
        sscanf(line, " dropped: %llu late, %llu repeated, %llu not ready", &a, &b, &s->not_ready);
        sscanf(line, " exchange: %llu peer EKs (%llu dropped as stale), %llu peer CTs (%llu for a key not held, "
                     "%llu rejected), %llu own eras keyed",
               &a, &s->stale_eks, &s->cts, &s->cts_unknown, &b, &s->own_eras_keyed);
    }
}

/* ------------------------------------------------------------------------ */
/* One run                                                                  */
/* ------------------------------------------------------------------------ */

typedef struct {
    double achieved_pps, wire_late_frac, wire_p99_late_ms;
    double goodput_bps;
    uint64_t missing;
    double p50, p90, p99, max;           /* latency, ms */
    int    keyed;
} dir_result_t;

/** The wire view: achieved rate and lateness against the sender's schedule, from the relay's timestamps. */
static void wire_view(const dir_t *d, dir_result_t *out)
{
    out->achieved_pps = (double)d->narr / seconds;
    out->wire_late_frac = 0;
    out->wire_p99_late_ms = 0;
    if (d->narr < 2) {
        return;
    }
    double  interval_us = 1e6 / (double)d->pps;
    double *res = malloc(d->narr * sizeof *res);
    double  base = INFINITY;
    for (size_t i = 0; i < d->narr; i++) {
        res[i] = d->arr_us[i] - (double)(int64_t)(d->ctr[i] - d->ctr[0]) * interval_us;
        if (res[i] < base) {
            base = res[i];
        }
    }
    double threshold = fmax(interval_us / 2.0, LATE_FLOOR_US);
    size_t late = 0;
    for (size_t i = 0; i < d->narr; i++) {
        res[i] -= base;
        late += res[i] > threshold;
    }
    qsort(res, d->narr, sizeof *res, compare_double);
    out->wire_late_frac   = (double)late / (double)d->narr;
    out->wire_p99_late_ms = res[(size_t)(0.99 * (double)(d->narr - 1))] / 1000.0;
    free(res);
}

static void app_view(dir_t *d, dir_result_t *out)
{
    out->keyed       = atomic_load(&d->keyed);
    out->goodput_bps = (double)d->nlat * (double)record * 8.0 / seconds;
    out->missing     = d->scheduled > d->nlat ? d->scheduled - d->nlat : 0;
    out->p50 = out->p90 = out->p99 = out->max = NAN;
    if (d->nlat == 0) {
        return;
    }
    qsort(d->lat, d->nlat, sizeof *d->lat, compare_int64);
    size_t n = d->nlat;
    out->p50 = (double)d->lat[(size_t)(0.50 * (double)(n - 1))] / 1e6;
    out->p90 = (double)d->lat[(size_t)(0.90 * (double)(n - 1))] / 1e6;
    out->p99 = (double)d->lat[(size_t)(0.99 * (double)(n - 1))] / 1e6;
    out->max = (double)d->lat[n - 1] / 1e6;
}

static void setup_dir(dir_t *d, const char *name, const channel_t *ch, const char *mode, long pps)
{
    memset(d, 0, sizeof *d);
    d->name     = name;
    d->ch       = ch;
    d->key_rows = strcmp(mode, "pq") == 0 ? ch->key_rows_pq : ch->key_rows_classical;
    d->pps      = pps;
    d->bound_bps   = (double)(ch->k - d->key_rows) * ch->app_per_symbol * 8.0 * (double)pps / (double)ch->m;
    d->offered_bps = load * d->bound_bps;
    d->scheduled   = (uint64_t)(d->offered_bps / 8.0 / (double)record * seconds);
    d->caplat = d->scheduled + 16;
    d->lat    = malloc(d->caplat * sizeof *d->lat);
    d->caparr = (size_t)((double)pps * seconds * 1.3) + 1024;
    d->arr_us = malloc(d->caparr * sizeof *d->arr_us);
    d->ctr    = malloc(d->caparr * sizeof *d->ctr);
}

static void free_dir(dir_t *d)
{
    free(d->lat);
    free(d->arr_us);
    free(d->ctr);
}

/**
 * Runs one forward rate in one mode and prints its rows.
 * @return 0, or -1 if the run could not be set up
 */
static int run_one(const char *mode, long fwd_pps, char *latency_rows, size_t latency_cap)
{
    dir_t fwd, bwd;
    setup_dir(&fwd, "forward", &CHANNEL_FORWARD, mode, fwd_pps);
    setup_dir(&bwd, "backward", &CHANNEL_BACKWARD, mode, BACKWARD_PPS);
    atomic_store(&window_start, 0);
    atomic_store(&window_end, 0);
    atomic_store(&feed_stop, 0);
    atomic_store(&relay_stop, 0);

    uint16_t external_port = free_port(), enclave_port = free_port(), rf, rb;
    fwd.relay_fd = bound_socket(&rf);
    bwd.relay_fd = bound_socket(&rb);
    fwd.dest_port = enclave_port;
    bwd.dest_port = external_port;
    int ext_in[2], ext_out[2], enc_in[2], enc_out[2];
    FILE *ext_err = tmpfile(), *enc_err = tmpfile();
    if (fwd.relay_fd < 0 || bwd.relay_fd < 0 || pipe(ext_in) || pipe(ext_out) || pipe(enc_in) || pipe(enc_out) ||
        ext_err == NULL || enc_err == NULL) {
        fprintf(stderr, "cannot set up the run\n");
        return -1;
    }
    pid_t ext = spawn_peer("external", mode, external_port, rf, fwd_pps, BACKWARD_PPS, ext_in[0], ext_out[1],
                           fileno(ext_err));
    pid_t enc = spawn_peer("enclave", mode, enclave_port, rb, BACKWARD_PPS, fwd_pps, enc_in[0], enc_out[1],
                           fileno(enc_err));
    close(ext_in[0]); close(ext_out[1]); close(enc_in[0]); close(enc_out[1]);
    fwd.in_fd = ext_in[1];  fwd.out_fd = enc_out[0];
    bwd.in_fd = enc_in[1];  bwd.out_fd = ext_out[0];

    dir_t *dirs[2] = { &fwd, &bwd };
    for (int i = 0; i < 2; i++) {
        pthread_create(&dirs[i]->relay, NULL, relay_thread, dirs[i]);
        pthread_create(&dirs[i]->reader, NULL, reader_thread, dirs[i]);
        pthread_create(&dirs[i]->feeder, NULL, feeder_thread, dirs[i]);
    }

    /* Wait until both channels carry data under era keys, then open the window. */
    int64_t t0 = mono_ns();
    while ((!atomic_load(&fwd.keyed) || !atomic_load(&bwd.keyed)) &&
           mono_ns() - t0 < (int64_t)KEYED_TIMEOUT_MS * 1000000) {
        sleep_ms(10);
    }
    int64_t ws = mono_ns() + (int64_t)SETTLE_MS * 1000000;
    atomic_store(&window_end, ws + (int64_t)(seconds * 1e9));
    atomic_store(&window_start, ws);
    /* The feeders stop by themselves after their last record; the flag only frees one stuck on a full pipe. */
    sleep_ns(ws + (int64_t)(seconds * 1e9) + 100000000 - mono_ns());
    atomic_store(&feed_stop, 1);
    pthread_join(fwd.feeder, NULL);
    pthread_join(bwd.feeder, NULL);
    sleep_ms(DRAIN_MS);

    int ext_status = stop_peer(ext), enc_status = stop_peer(enc);
    close(fwd.in_fd);
    close(bwd.in_fd);
    pthread_join(fwd.reader, NULL);
    pthread_join(bwd.reader, NULL);
    atomic_store(&relay_stop, 1);
    pthread_join(fwd.relay, NULL);
    pthread_join(bwd.relay, NULL);
    close(fwd.relay_fd); close(bwd.relay_fd); close(fwd.out_fd); close(bwd.out_fd);

    peer_stats_t es, ns;            /* external: forward sender, backward receiver; enclave: the reverse */
    parse_stats(ext_err, &es);
    parse_stats(enc_err, &ns);
    fclose(ext_err);
    fclose(enc_err);

    dir_result_t f, b;
    wire_view(&fwd, &f);
    wire_view(&bwd, &b);
    app_view(&fwd, &f);
    app_view(&bwd, &b);

    /* The verdict. */
    char why[256] = "";
    int  refused  = (ext_status != 0 && !es.have) || (enc_status != 0 && !ns.have);
    if (refused) {
        /* A peer that will not start sends nothing: every other check would only repeat that. */
        snprintf(why, sizeof why, "%s refused to start  ", ext_status != 0 && !es.have ? "external" : "enclave");
    } else {
        if (!f.keyed || !b.keyed) {
            snprintf(why + strlen(why), sizeof why - strlen(why), "%s not keyed; ",
                     !f.keyed && !b.keyed ? "neither channel" : !f.keyed ? "forward" : "backward");
        }
        if (f.achieved_pps < SUSTAIN_RATE * (double)fwd_pps) {
            snprintf(why + strlen(why), sizeof why - strlen(why), "rate short; ");
        }
        if (f.wire_late_frac >= SUSTAIN_LATE) {
            snprintf(why + strlen(why), sizeof why - strlen(why), "late > 5 %%; ");
        }
        if (ns.lost > 0 || es.lost > 0) {
            snprintf(why + strlen(why), sizeof why - strlen(why), "blocks lost; ");
        }
        if (f.missing > 0 || b.missing > 0) {
            snprintf(why + strlen(why), sizeof why - strlen(why), "records missing; ");
        }
    }
    if (why[0] != '\0') {
        why[strlen(why) - 2] = '\0';
    }

    /* The share of the forward sender's eras sealed under an era key; the rest carry decoys while data waits. */
    double fill = es.eras > 0 ? (double)es.own_eras_keyed / (double)es.eras : NAN;
    printf("  %8ld %9.0f %5.1f%% %5.1f%% %8.2f %7.2f/%-6.2f %4.0f%% %5llu %6llu %6llu %8.3f %5llu %6llu  %s\n",
           fwd_pps, f.achieved_pps, 100.0 * f.wire_late_frac,
           es.have && es.sent ? 100.0 * (double)es.late / (double)es.sent : NAN,
           es.worst_ms, f.goodput_bps / 1e6, fwd.bound_bps / 1e6, 100.0 * fill,
           ns.lost, ns.not_ready, (unsigned long long)f.missing,
           b.goodput_bps / 1e6, es.lost, es.late_snapshots + ns.late_snapshots,
           why[0] == '\0' ? "sustained" : why);
    if (refused) {
        printf("           (%s)\n", es.error[0] != '\0' ? es.error : ns.error[0] != '\0' ? ns.error : "no reason printed");
    } else if (!es.have || !ns.have) {
        printf("           (a peer printed no statistics: build it with DEBUG=1; peer columns are blank)\n");
    }
    if (!refused && es.stale_eks > 1 && fill < 0.9) {
        printf("           (the external dropped the enclave's EK as stale %llu times: more than %u of its eras passed\n"
               "            between the enclave's new EKs, so an era prepared then was under K0 and its data held back.\n"
               "            Eras keep the same length in seconds at every rate (PROTOCOL-edge.md 3.1) unless the two ends\n"
               "            derive them from different rates: check --pps against the other end's --peer-pps)\n",
               es.stale_eks, SCH_KEEP_DK - 1);
    }
    if (es.cts_unknown > 0 && !b.keyed) {
        printf("           (the external dropped %llu backward CTs for a decapsulation key it no longer held: its eras\n"
               "            are too short for the backward carousel, PROTOCOL-edge.md 4.1)\n", es.cts_unknown);
    }
    if (!refused && (ext_status != 0 || enc_status != 0)) {
        printf("           (exit status: external %d, enclave %d)\n", ext_status, enc_status);
    }

    double fblock = (double)CHANNEL_FORWARD.m * 1000.0 / (double)fwd_pps;
    double bblock = (double)CHANNEL_BACKWARD.m * 1000.0 / (double)BACKWARD_PPS;
    size_t used = strlen(latency_rows);
    snprintf(latency_rows + used, latency_cap - used,
             "  %8ld  forward  %6.2f %8.2f %8.2f %8.2f %8.2f   %5.1f  %6zu\n"
             "  %8s  backward %6.2f %8.2f %8.2f %8.2f %8.2f   %5.1f  %6zu\n",
             fwd_pps, fblock, f.p50, f.p90, f.p99, f.max, f.p50 / fblock, fwd.nlat,
             "", bblock, b.p50, b.p90, b.p99, b.max, b.p50 / bblock, bwd.nlat);
    free_dir(&fwd);
    free_dir(&bwd);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Main                                                                     */
/* ------------------------------------------------------------------------ */

static void usage(const char *self)
{
    fprintf(stderr, "usage: %s PATH_TO_CDSLINK_DBG [--modes pq,classical] [--pps-list 2000,5000,...] "
                    "[--seconds S] [--load F] [--record BYTES] [--batch-ms MS]\n", self);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
    cdslink_path = argv[1];
    char modes[64]   = "pq";
    char pps_list[256] = "1000,2000,4000,8000,16000";
    for (int i = 2; i < argc; i++) {
        if (i + 1 < argc && strcmp(argv[i], "--modes") == 0) {
            snprintf(modes, sizeof modes, "%s", argv[++i]);
        } else if (i + 1 < argc && strcmp(argv[i], "--pps-list") == 0) {
            snprintf(pps_list, sizeof pps_list, "%s", argv[++i]);
        } else if (i + 1 < argc && strcmp(argv[i], "--seconds") == 0) {
            seconds = atof(argv[++i]);
        } else if (i + 1 < argc && strcmp(argv[i], "--load") == 0) {
            load = atof(argv[++i]);
        } else if (i + 1 < argc && strcmp(argv[i], "--record") == 0) {
            record = (size_t)atol(argv[++i]);
        } else if (i + 1 < argc && strcmp(argv[i], "--batch-ms") == 0) {
            batch_ns = (int64_t)(atof(argv[++i]) * 1e6);
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (seconds <= 0 || load <= 0 || load > 1.5 || record < RECORD_MIN || record > RECORD_MAX || batch_ns < 0 ||
        access(cdslink_path, X_OK) != 0) {
        usage(argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    printf("C link scaling sweep: two cdslink peers and a relay per channel on this host (%ld CPU cores); "
           "%.0f s per rate; records of %zu bytes offered at %.0f %% of each channel's goodput bound, "
           "written every %.1f ms\n", ncpu, seconds, record, 100.0 * load, (double)batch_ns / 1e6);

    int failed = 0;
    char *saveptr_m = NULL;
    for (char *mode = strtok_r(modes, ",", &saveptr_m); mode != NULL; mode = strtok_r(NULL, ",", &saveptr_m)) {
        printf("\n=== THROUGHPUT — %s mode (forward 1,024 B packets; backward fixed at 256 B @ 500/s) ===\n", mode);
        printf("  %8s %9s %6s %6s %8s %14s %5s %5s %6s %6s %8s %5s %6s  %s\n",
               "fwd pps", "achieved", "late", "late", "worst", "fwd goodput", "keyed", "lost", "not", "fwd", "bwd",
               "bwd", "late", "verdict");
        printf("  %8s %9s %6s %6s %8s %14s %5s %5s %6s %6s %8s %5s %6s\n",
               "target", "(wire)", "(wire)", "(tx)", "late ms", "Mb/s / bound", "eras", "fwd", "ready", "miss",
               "Mb/s", "lost", "snaps");
        char latency[8192] = "";
        char list[256];
        snprintf(list, sizeof list, "%s", pps_list);
        char *saveptr_p = NULL;
        for (char *p = strtok_r(list, ",", &saveptr_p); p != NULL; p = strtok_r(NULL, ",", &saveptr_p)) {
            long pps = atol(p);
            if (pps < PACKETS_PER_SECOND_MIN || run_one(mode, pps, latency, sizeof latency) != 0) {
                failed = 1;
            }
        }
        printf("\n=== LATENCY — %s mode (record due -> delivered at the far end, ms; open-loop offer) ===\n", mode);
        printf("  %8s  %-8s %6s %8s %8s %8s %8s   %5s  %6s\n", "fwd pps", "channel", "block", "p50", "p90", "p99",
               "max", "p50/blk", "records");
        fputs(latency, stdout);
    }
    printf("\nwire: the relay's view.  late = over half an interval (and 0.2 ms) behind the sender's schedule.\n"
           "tx: the transmit thread's own count of packets sent over half an interval late.  snaps: eras begun with\n"
           "a late engine snapshot (both ends).  goodput counts whole records delivered in the window.  keyed eras:\n"
           "the forward sender's eras sealed under an era key, over the whole run including the first two (under\n"
           "K0 by design); an era under K0 carries decoys while data waits.  block: one block of m packet\n"
           "intervals, the unit in which data is delivered.\n");
    return failed;
}
