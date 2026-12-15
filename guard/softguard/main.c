/*
 * main.c -- softguard: one guard as a program, with the C model standing in
 * for the hardware datapath (model/) and the control plane as it would run
 * in firmware (fw/).  Two softguard processes joined by a TCP connection
 * behave as a guard pair:
 *
 *     TLPs in --> [ softguard host ] ==== cells over TCP ==== [ softguard accelerator ] --> TLPs out
 *     TLPs out <--                                                                       <-- TLPs in
 *
 * TCP stands in for the PCIe link between the guards: like it, it delivers
 * in order and exactly once.  The local side, which on a real guard is the
 * PCIe link to the host's root port or to the accelerator, is a stream of
 * TLPs back to back, read from --tlp-in and written to --tlp-out
 * (tools/tlp.py makes and prints such streams).
 *
 *     softguard host        --secret PHRASE --connect 127.0.0.1:9100 --tlp-in a.tlp --tlp-out b.tlp
 *     softguard accelerator --secret PHRASE --listen 9100            --tlp-in c.tlp --tlp-out d.tlp
 *
 * --listen PORT listens on the loopback address only; --listen HOST:PORT on
 * HOST (0.0.0.0:PORT for every IPv4 address).
 *
 * One cell goes out every cell time whatever is offered (--cells-per-second,
 * 200 by default: the model's AES-GCM is a readable reference, not a fast
 * one).  Events and alarms go to stderr.  `softguard --help` lists the options.
 *
 * This is a test bench, not a product: the model's AES uses table lookups
 * (aes256gcm.h), --secret derives every key from one phrase, and the policy
 * comes from the command line unsigned.  It must not carry production traffic.
 */

#define _DEFAULT_SOURCE     /* getentropy, getaddrinfo, clock_gettime, sigaction under -std=c11 */
#define _DARWIN_C_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "bytes.h"
#include "guard.h"

static guard_t              guard;                  /* static: about 3 MiB */
static volatile sig_atomic_t stop_requested;

typedef struct {
    role_t      role;
    const char *secret, *key_file, *share_file;
    const char *listen_port, *connect_to;
    const char *tlp_in, *tlp_out;
    unsigned    cells_per_second;
    double      duration;
    bool        quiet;
    fw_config_t fw;
} options_t;

static const char *const USAGE =
    "usage: softguard host|accelerator OPTIONS\n"
    "\n"
    "keys (one of)\n"
    "  --secret PHRASE              every key from one phrase, the same at both ends (testing only)\n"
    "  --key-file F --share-file F  this guard's key file and the second PSK share (tools/guard_keygen)\n"
    "the hop to the other guard (one of)\n"
    "  --listen [HOST:]PORT         wait for the other guard on this TCP port, on HOST (default 127.0.0.1)\n"
    "  --connect HOST:PORT          connect to it\n"
    "the local side\n"
    "  --tlp-in FILE                TLPs to carry to the far side, back to back (default: standard input)\n"
    "  --tlp-out FILE               TLPs arriving from the far side, mode 0600, not through a symlink;\n"
    "                               an existing file must be this user's and have no other link\n"
    "                               (default: standard output)\n"
    "clock\n"
    "  --cells-per-second N         cell times per second, 1 to 1000 (default 200)\n"
    "  --era-cells N                cell times per era (default: one second's worth)\n"
    "  --bringup-cells N            cell times per era while under the bootstrap key (default: an eighth of an era)\n"
    "  --grace N                    eras a key may be kept when the next is late (default 5); a key's\n"
    "                               1 + N eras must stay within one AES-GCM key's limit\n"
    "  --duration SECONDS           stop after this long (default: run until interrupted)\n"
    "policy, accelerator guard (default: the wire profile, which meters and filters nothing)\n"
    "  --guarded                    the guarded profile: outbound sealed or metered, inbound by allow-list;\n"
    "                               the options below need it\n"
    "  --cap BYTES                  readable bytes per era (default 60000)\n"
    "  --intervals N                release intervals per era (default 64, at most the era's cell times)\n"
    "  --sealed-window BASE:BYTES   host addresses that receive sealed records (whole 4 KiB pages)\n"
    "  --unseal-window BASE:BYTES:RESTORE   where the host writes records back (whole 4 KiB pages), and\n"
    "                               where their data goes (4 KiB aligned); a record is restored only\n"
    "                               if it fits in --sealed-window; either window needs a storage key\n"
    "                               (--secret, or storage-key in --key-file)\n"
    "  --allow KINDS:BASE:BYTES     an allow-list row; KINDS from r (read) w (write) c (completion)\n"
    "                               f (configuration) m (message) i (I/O) a (atomic: FetchAdd, Swap,\n"
    "                               CAS, deferrable write); BYTES 0 for any address\n"
    "policy, host guard\n"
    "  --expect-policy HEX          let data flow only if the accelerator guard reports this policy hash\n"
    "  --quiet                      report alarms only\n";

/* ------------------------------------------------------------------------ */
/* Small helpers                                                            */
/* ------------------------------------------------------------------------ */

static double now_seconds(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}

static void os_random(void *context, uint8_t *out, size_t length)
{
    (void)context;
    while (length > 0) {
        size_t piece = length > 256 ? 256 : length;         /* getentropy fills at most 256 bytes a call */
        if (getentropy(out, piece) != 0) {
            perror("softguard: getentropy");
            exit(1);
        }
        out    += piece;
        length -= piece;
    }
}

static void on_signal(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

/* Parses "A:B[:C]" as unsigned numbers (decimal or 0x...).  Returns how many were read. */
static int parse_numbers(const char *text, uint64_t out[3])
{
    int n = 0;
    while (n < 3) {
        char *end;
        errno  = 0;
        out[n] = strtoull(text, &end, 0);
        if (end == text || errno != 0) {
            return -1;
        }
        n++;
        if (*end == '\0') {
            return n;
        }
        if (*end != ':') {
            return -1;
        }
        text = end + 1;
    }
    return -1;
}

static bool parse_hex32(const char *text, uint8_t out[32])
{
    if (strlen(text) != 64) {
        return false;
    }
    for (int i = 0; i < 32; i++) {
        unsigned v;
        if (sscanf(text + 2 * i, "%2x", &v) != 1) {
            return false;
        }
        out[i] = (uint8_t)v;
    }
    return true;
}

static void print_hex(FILE *f, const uint8_t *bytes, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        fprintf(f, "%02x", bytes[i]);
    }
}

/* ------------------------------------------------------------------------ */
/* Options                                                                  */
/* ------------------------------------------------------------------------ */

static bool parse_allow(policy_t *p, const char *text)
{
    static const struct { char letter; uint32_t kind; } LETTERS[] = {
        { 'r', TLP_MRD }, { 'w', TLP_MWR }, { 'c', TLP_CPL }, { 'f', TLP_CFG }, { 'm', TLP_MSG }, { 'i', TLP_IO },
        { 'a', TLP_ATOMIC },
    };
    const char *colon = strchr(text, ':');
    uint64_t    v[3];
    if (colon == NULL || p->allow_count == POLICY_ALLOW_ENTRIES || parse_numbers(colon + 1, v) != 2) {
        return false;
    }
    uint32_t kinds = 0;
    for (const char *c = text; c < colon; c++) {
        uint32_t kind = 0;
        for (size_t i = 0; i < sizeof LETTERS / sizeof LETTERS[0]; i++) {
            if (*c == LETTERS[i].letter) {
                kind = LETTERS[i].kind;
            }
        }
        if (kind == 0) {
            return false;
        }
        kinds |= kind;
    }
    p->allow[p->allow_count].kinds = kinds;
    p->allow[p->allow_count].base  = v[0];
    p->allow[p->allow_count].bytes = v[1];
    p->allow_count++;
    return kinds != 0;
}

static bool parse_options(int argc, char **argv, options_t *o)
{
    uint64_t    v[3];
    uint32_t    era_cells = 0, bringup_cells = 0;
    policy_t    guarded;
    bool        want_guarded = false;
    const char *guarded_only = NULL;            /* the first option given that only the guarded profile has */

    memset(o, 0, sizeof *o);
    o->cells_per_second = 200;
    o->fw.grace_eras    = GRACE_ERAS_GEN5;
    policy_guarded_default(&guarded);
    if (argc < 2 || (strcmp(argv[1], "host") != 0 && strcmp(argv[1], "accelerator") != 0)) {
        return false;
    }
    o->role = strcmp(argv[1], "host") == 0 ? ROLE_HOST : ROLE_ACCELERATOR;

    for (int i = 2; i < argc; i++) {
        const char *name  = argv[i];
        const char *value = i + 1 < argc ? argv[i + 1] : NULL;
        bool        takes_value = true, ok = true;
        if (strcmp(name, "--quiet") == 0) {
            o->quiet    = true;
            takes_value = false;
        } else if (strcmp(name, "--guarded") == 0) {
            want_guarded = true;
            takes_value  = false;
        } else if (value == NULL) {
            ok = false;
        } else if (strcmp(name, "--secret") == 0) {
            o->secret = value;
        } else if (strcmp(name, "--key-file") == 0) {
            o->key_file = value;
        } else if (strcmp(name, "--share-file") == 0) {
            o->share_file = value;
        } else if (strcmp(name, "--listen") == 0) {
            o->listen_port = value;
        } else if (strcmp(name, "--connect") == 0) {
            o->connect_to = value;
        } else if (strcmp(name, "--tlp-in") == 0) {
            o->tlp_in = value;
        } else if (strcmp(name, "--tlp-out") == 0) {
            o->tlp_out = value;
        } else if (strcmp(name, "--cells-per-second") == 0) {
            ok = parse_numbers(value, v) == 1 && v[0] >= 1 && v[0] <= 1000;
            o->cells_per_second = (unsigned)v[0];
        } else if (strcmp(name, "--era-cells") == 0) {
            ok = parse_numbers(value, v) == 1 && v[0] <= UINT32_MAX;
            era_cells = (uint32_t)v[0];
        } else if (strcmp(name, "--bringup-cells") == 0) {
            ok = parse_numbers(value, v) == 1 && v[0] <= UINT32_MAX;
            bringup_cells = (uint32_t)v[0];
        } else if (strcmp(name, "--grace") == 0) {
            ok = parse_numbers(value, v) == 1 && v[0] <= 1000;
            o->fw.grace_eras = (uint32_t)v[0];
        } else if (strcmp(name, "--duration") == 0) {
            o->duration = atof(value);
            ok = o->duration > 0;
        } else if (strcmp(name, "--cap") == 0) {
            ok = parse_numbers(value, v) == 1 && v[0] <= UINT32_MAX;
            guarded.readable_bytes_per_era = (uint32_t)v[0];
        } else if (strcmp(name, "--intervals") == 0) {
            ok = parse_numbers(value, v) == 1 && v[0] <= UINT32_MAX;
            guarded.release_intervals_per_era = (uint32_t)v[0];
        } else if (strcmp(name, "--sealed-window") == 0) {
            ok = parse_numbers(value, v) == 2;
            guarded.sealed_base  = v[0];
            guarded.sealed_bytes = v[1];
        } else if (strcmp(name, "--unseal-window") == 0) {
            ok = parse_numbers(value, v) == 3;
            guarded.unseal_base  = v[0];
            guarded.unseal_bytes = v[1];
            guarded.restore_base = v[2];
        } else if (strcmp(name, "--allow") == 0) {
            ok = parse_allow(&guarded, value);
        } else if (strcmp(name, "--expect-policy") == 0) {
            ok = parse_hex32(value, o->fw.expected_policy);
            o->fw.expect_policy = true;
        } else {
            ok = false;
        }
        if (!ok) {
            fprintf(stderr, "softguard: cannot use %s%s%s\n", name, value && takes_value ? " " : "",
                    value && takes_value ? value : "");
            return false;
        }
        if (guarded_only == NULL && (strcmp(name, "--cap") == 0 || strcmp(name, "--intervals") == 0
                                     || strcmp(name, "--sealed-window") == 0 || strcmp(name, "--unseal-window") == 0
                                     || strcmp(name, "--allow") == 0)) {
            guarded_only = name;
        }
        i += takes_value ? 1 : 0;
    }
    if (guarded_only != NULL && !want_guarded) {
        /* Without --guarded the wire profile passes everything: a policy option would be silently ignored. */
        fprintf(stderr, "softguard: %s is part of the guarded profile's policy: give --guarded as well "
                        "(the wire profile, the default, meters and filters nothing)\n", guarded_only);
        return false;
    }

    o->fw.role              = o->role;
    o->fw.era_cells         = era_cells != 0 ? era_cells : o->cells_per_second;
    o->fw.bringup_era_cells = bringup_cells != 0 ? bringup_cells : o->fw.era_cells / 8;
    if (want_guarded) {
        if (guarded.release_intervals_per_era > o->fw.era_cells) {
            guarded.release_intervals_per_era = o->fw.era_cells;
        }
        guarded.era_cells = o->fw.era_cells;            /* the cap is per era: the hash names the era */
        o->fw.policy = guarded;
    } else {
        policy_wire(&o->fw.policy);
    }
    if ((1 + (uint64_t)o->fw.grace_eras) * o->fw.era_cells > KEY_CELLS_MAX) {
        fprintf(stderr, "softguard: an era key would seal (1 + %u grace) x %u cells, past the %llu one AES-GCM key "
                        "may: give fewer --era-cells or a smaller --grace\n", o->fw.grace_eras, o->fw.era_cells,
                (unsigned long long)KEY_CELLS_MAX);
        return false;
    }
    if ((o->secret == NULL) == (o->key_file == NULL) || (o->key_file != NULL && o->share_file == NULL)) {
        fprintf(stderr, "softguard: give --secret, or --key-file and --share-file\n");
        return false;
    }
    if ((o->listen_port == NULL) == (o->connect_to == NULL)) {
        fprintf(stderr, "softguard: give --listen or --connect\n");
        return false;
    }
    if (want_guarded && o->role != ROLE_ACCELERATOR) {
        fprintf(stderr, "softguard: the guarded profile is the accelerator guard's (the host guard reports it: --expect-policy)\n");
        return false;
    }
    const char *wrong = policy_check(&o->fw.policy, o->fw.era_cells);
    if (wrong != NULL) {
        fprintf(stderr, "softguard: policy refused: %s\n", wrong);
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------ */
/* The hop: a TCP connection                                                */
/* ------------------------------------------------------------------------ */

/**
 * Opens --tlp-out, which receives plaintext.  A new file is created with mode
 * 0600.  An existing regular file keeps its inode, and with it its owner and
 * mode, so it must be this user's and have no other name (a hard link would
 * aim the write at another file); it is then set to mode 0600 and emptied.
 * A pipe or a device (/dev/null, a terminal) is taken as it is.
 * @return the descriptor, or -1 with errno set
 */
static int open_tlp_out(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    int         err = 0;
    if (fstat(fd, &st) != 0) {
        err = errno;
    } else if (S_ISREG(st.st_mode)) {
        if (st.st_uid != geteuid() || st.st_nlink != 1) {
            err = EPERM;
        } else if (fchmod(fd, 0600) != 0 || ftruncate(fd, 0) != 0) {
            err = errno;
        }
    } else if (!S_ISFIFO(st.st_mode) && !S_ISCHR(st.st_mode)) {
        err = EINVAL;
    }
    if (err != 0) {
        close(fd);
        errno = err;
        return -1;
    }
    return fd;
}

static int open_hop(const options_t *o)
{
    struct addrinfo hints, *list = NULL;
    char            host[256];
    const char     *port = o->listen_port;
    int             fd = -1, one = 1;

    memset(&hints, 0, sizeof hints);
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    const char *address = o->connect_to != NULL ? o->connect_to : o->listen_port;
    const char *colon   = strrchr(address, ':');
    if (colon != NULL) {
        if ((size_t)(colon - address) >= sizeof host) {
            fprintf(stderr, "softguard: %s: host name too long\n", address);
            return -1;
        }
        memcpy(host, address, (size_t)(colon - address));
        host[colon - address] = '\0';
        port = colon + 1;
    } else if (o->connect_to != NULL) {
        fprintf(stderr, "softguard: --connect needs HOST:PORT\n");
        return -1;
    } else {
        strcpy(host, "127.0.0.1");                      /* the loopback address unless a host is named */
    }
    int err = getaddrinfo(host, port, &hints, &list);
    if (err != 0) {
        fprintf(stderr, "softguard: %s\n", gai_strerror(err));
        return -1;
    }
    for (struct addrinfo *a = list; a != NULL && fd < 0; a = a->ai_next) {
        int s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (s < 0) {
            continue;
        }
        if (o->connect_to != NULL) {
            /* The other guard may not be listening yet: try for a few seconds. */
            for (int attempt = 0; attempt < 50 && fd < 0 && !stop_requested; attempt++) {
                if (connect(s, a->ai_addr, a->ai_addrlen) == 0) {
                    fd = s;
                } else {
                    close(s);
                    usleep(100000);
                    s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
                }
            }
            if (fd < 0 && s >= 0) {
                close(s);
            }
        } else {
            setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            if (bind(s, a->ai_addr, a->ai_addrlen) == 0 && listen(s, 1) == 0) {
                fd = accept(s, NULL, NULL);
            }
            close(s);
        }
    }
    freeaddrinfo(list);
    if (fd < 0) {
        perror("softguard: the hop");
        return -1;
    }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return fd;
}

/* ------------------------------------------------------------------------ */
/* Reporting                                                                */
/* ------------------------------------------------------------------------ */

static struct {
    const char *role;
    double      started;
    bool        quiet;
} report;

static void on_event(void *context, fw_event_t event)
{
    (void)context;
    bool routine = event == FW_KEY_TX || event == FW_KEY_RX;
    if (routine || (report.quiet && (event == FW_RUN_START || event == FW_LINK_UP))) {
        return;
    }
    fprintf(stderr, "softguard %s %8.3f s  %s\n", report.role, now_seconds() - report.started, fw_event_name(event));
}

static void report_peer_gone(const options_t *o)
{
    if (!o->quiet) {
        fprintf(stderr, "softguard %s: the other guard has gone\n", report.role);
    }
}

static void print_summary(const options_t *o)
{
    csr_counters_t n;
    const fw_t    *fw = &guard.fw;
    csr_counters(&guard.dp, &n);
    fprintf(stderr, "softguard %s: %llu runs, %llu new keys sent under, %llu stall alarms\n", report.role,
            (unsigned long long)fw->runs, (unsigned long long)fw->events[FW_KEY_TX],
            (unsigned long long)fw->events[FW_STALL]);
    fprintf(stderr, "  cells sent %llu (hello %llu, data %llu, control %llu, fill %llu); received %llu (refused %llu)\n",
            (unsigned long long)n.tx_cells, (unsigned long long)n.tx_hello, (unsigned long long)n.tx_data,
            (unsigned long long)n.tx_ctrl, (unsigned long long)n.tx_fill, (unsigned long long)n.rx_cells,
            (unsigned long long)n.rx_rejected);
    fprintf(stderr, "  TLPs taken %llu, delivered %llu; %llu bytes lost with runs that ended\n",
            (unsigned long long)n.tlps_in, (unsigned long long)n.tlps_out, (unsigned long long)n.flushed_bytes);
    if (o->fw.policy.profile == POLICY_GUARDED) {
        fprintf(stderr, "  policy: %llu sealed records, %llu readable TLPs (%llu bytes), %llu waits for the cap, "
                        "%llu refused inbound, %llu records restored, %llu refused for restore\n",
                (unsigned long long)n.sealed_records, (unsigned long long)n.readable_tlps,
                (unsigned long long)n.readable_bytes, (unsigned long long)n.cap_waits,
                (unsigned long long)n.filter_refused, (unsigned long long)n.unsealed_records,
                (unsigned long long)n.unseal_failures);
    }
}

/* ------------------------------------------------------------------------ */
/* The loop                                                                 */
/* ------------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    static identity_t id;
    static uint8_t    hop_in[4 * CELL_WIRE_BYTES], hop_out[CELL_WIRE_BYTES], local_in[2 * TLP_BYTES_MAX], tlp[TLP_BYTES_MAX];
    size_t            hop_in_have = 0, hop_out_left = 0, local_have = 0;
    options_t         o;
    struct sigaction  sa;
    int               status = 0;

    if (argc >= 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        fputs(USAGE, stdout);
        return 0;
    }
    if (!parse_options(argc, argv, &o)) {
        fputs(USAGE, stderr);
        return 2;
    }
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    /* Keys. */
    bool keys_ok = o.secret != NULL
                 ? session_identity((const uint8_t *)o.secret, strlen(o.secret), o.role, MODE_PQ1024, &id)
                 : session_load_keys(o.key_file, o.share_file, o.role, MODE_PQ1024, &id);
    if (!keys_ok) {
        secure_zero(&id, sizeof id);
        fprintf(stderr, "softguard: no keys\n");
        return 1;
    }
    if (o.role == ROLE_ACCELERATOR) {
        if (o.secret != NULL) {
            kdf10_demo_storage_key((const uint8_t *)o.secret, strlen(o.secret), o.fw.storage_key);
            o.fw.have_storage_key = true;
        } else {
            o.fw.have_storage_key = session_read_key_field(o.key_file, "storage-key", o.fw.storage_key);
        }
        if (!o.fw.have_storage_key && o.fw.policy.profile == POLICY_GUARDED
            && (o.fw.policy.sealed_bytes != 0 || o.fw.policy.unseal_bytes != 0)) {
            /* Without it the guard would seal nothing: the sealed window's writes would leave as readable output. */
            secure_zero(&id, sizeof id);
            fprintf(stderr, "softguard: %s has no valid storage-key line, and the policy has a sealed or unseal "
                            "window: a guard without a storage key can neither seal nor restore\n", o.key_file);
            return 1;
        }
    }

    report.role  = role_name(o.role);
    report.quiet = o.quiet;
    bool init_ok = guard_init(&guard, &o.fw, &id, os_random, NULL);
    secure_zero(&id, sizeof id);
    secure_zero(o.fw.storage_key, sizeof o.fw.storage_key);         /* fw_init keeps its own copy */
    if (!init_ok) {
        fprintf(stderr, "softguard: this configuration cannot work: a bring-up era needs at least %d cell times, an era "
                        "at least three bring-up eras\n", 2 * CTRL_QUEUE_SLOTS);
        return 2;
    }
    guard.fw.on_event = on_event;
    if (o.role == ROLE_ACCELERATOR && !o.quiet) {
        uint8_t hash[POLICY_HASH_BYTES];
        policy_hash(&o.fw.policy, hash);
        fprintf(stderr, "softguard accelerator: policy %s, hash ", o.fw.policy.profile == POLICY_GUARDED ? "guarded" : "wire");
        print_hex(stderr, hash, sizeof hash);
        fputc('\n', stderr);
    }

    /* The local side and the hop. */
    int in_fd  = o.tlp_in != NULL ? open(o.tlp_in, O_RDONLY) : STDIN_FILENO;
    int out_fd = o.tlp_out != NULL ? open_tlp_out(o.tlp_out) : STDOUT_FILENO;
    if (in_fd < 0 || out_fd < 0) {
        perror(in_fd < 0 ? o.tlp_in : o.tlp_out);
        fw_wipe(&guard.fw);
        return 1;
    }
    int hop = open_hop(&o);
    if (hop < 0) {
        fw_wipe(&guard.fw);
        return 1;
    }

    report.started = now_seconds();
    const double period = 1.0 / o.cells_per_second;
    double       next   = report.started;
    bool         in_open = true;
    bool         head_refused = false;      /* the first TLP of local_in was offered while the link was down */
    uint64_t     in_offset = 0;

    while (!stop_requested && (o.duration <= 0 || now_seconds() - report.started < o.duration)) {
        struct pollfd fds[2];
        double        wait = next - now_seconds();
        bool          want_local = in_open && dp_link_up(&guard.dp) && local_have < sizeof local_in;
        fds[0].fd      = hop;
        fds[0].events  = (short)(POLLIN | (hop_out_left > 0 ? POLLOUT : 0));
        fds[1].fd      = want_local ? in_fd : -1;
        fds[1].events  = POLLIN;
        fds[1].revents = 0;
        if (poll(fds, 2, wait > 0 ? (int)(wait * 1000) + 1 : 0) < 0 && errno != EINTR) {
            perror("softguard: poll");
            status = 1;
            break;
        }

        /* Cells in. */
        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = read(hop, hop_in + hop_in_have, sizeof hop_in - hop_in_have);
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
                report_peer_gone(&o);
                break;
            }
            if (n > 0) {
                hop_in_have += (size_t)n;
            }
            size_t at = 0;
            for (; at + CELL_WIRE_BYTES <= hop_in_have; at += CELL_WIRE_BYTES) {
                dp_rx_cell(&guard.dp, hop_in + at);
                fw_step(&guard.fw);
            }
            memmove(hop_in, hop_in + at, hop_in_have - at);
            hop_in_have -= at;
        }

        /* TLPs in from the local side: whole ones are offered; the datapath takes what it has room for. */
        if (want_local && (fds[1].revents & (POLLIN | POLLHUP))) {
            ssize_t n = read(in_fd, local_in + local_have, sizeof local_in - local_have);
            if (n <= 0) {
                in_open = n < 0 && (errno == EAGAIN || errno == EINTR);
            } else {
                local_have += (size_t)n;
            }
        }
        size_t used = 0;
        while (local_have - used >= 12) {
            unsigned length = tlp_total_bytes(local_in + used);
            if (length == 0) {
                fprintf(stderr, "softguard %s: --tlp-in is not a TLP stream at byte %llu\n", report.role,
                        (unsigned long long)(in_offset + used));
                status  = 1;
                in_open = false;
                local_have = used;
                break;
            }
            if (local_have - used < length || (head_refused && !dp_link_up(&guard.dp))) {
                break;                      /* not all here yet; or refused once, and counted: it waits for the link */
            }
            if (!dp_push_tlp(&guard.dp, local_in + used, length)) {
                head_refused = head_refused || !dp_link_up(&guard.dp);
                break;
            }
            head_refused = false;
            used += length;
        }
        memmove(local_in, local_in + used, local_have - used);
        local_have -= used;
        in_offset  += used;

        /* TLPs out to the local side. */
        size_t length;
        /* A write that fails ends the run at once: no further TLP is taken off the queue (and its
         * credit returned) only to be lost. */
        bool out_failed = false;
        while (!out_failed && (length = dp_pop_tlp(&guard.dp, tlp)) != 0) {
            for (size_t done = 0; done < length; ) {
                ssize_t n = write(out_fd, tlp + done, length - done);
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    struct pollfd w = {.fd = out_fd, .events = POLLOUT};
                    (void)poll(&w, 1, 100);                  /* a non-blocking pipe or terminal is full */
                    continue;
                }
                if (n < 0 && errno != EINTR) {
                    perror("softguard: --tlp-out");
                    stop_requested = 1;
                    status = 1;
                    out_failed = true;
                    break;
                }
                done += n > 0 ? (size_t)n : 0;
            }
        }
        fw_step(&guard.fw);

        /* One cell out per cell time; a cell the hop has not taken yet goes first. */
        if (hop_out_left == 0 && now_seconds() >= next) {
            if (dp_tx_cell(&guard.dp, hop_out)) {
                hop_out_left = CELL_WIRE_BYTES;
            }
            next += period;
            if (now_seconds() - next > 1.0) {
                next = now_seconds();                       /* held up for a second or more: do not send a burst */
            }
        }
        if (hop_out_left > 0) {
            ssize_t n = write(hop, hop_out + CELL_WIRE_BYTES - hop_out_left, hop_out_left);
            if (n > 0) {
                hop_out_left -= (size_t)n;
            } else if (n < 0 && errno != EAGAIN && errno != EINTR) {
                report_peer_gone(&o);
                break;
            }
        }
    }

    if (!o.quiet) {
        print_summary(&o);
    }
    fw_wipe(&guard.fw);
    secure_zero(&guard.dp, sizeof guard.dp);
    close(hop);
    return status;
}
