/*
 * demo_record.c -- records the runs that the guard demo (demos/guard/) replays.
 *
 *   demo_record --out DIR [--only ID] [--list] [--source TEXT] [--date YYYY-MM-DD]
 *
 * Each scenario follows one scenario of the threat suite (test_threats.c) and runs it twice on a
 * guard pair built by guard_test.h: the cycle model of each guard's datapath (model/) with its own
 * firmware (fw/), both in this process, joined by a simulated wire, with the harness's default
 * firmware cost (fw_delay_t: each pass and each era's ML-KEM work take cell times).  The
 * reference lane and the attacked lane have the same configuration, the same seeds and the same
 * traffic; only the adversary differs (or, for a hostile end, how that end behaves).
 *
 * What is written down is what the code did: each cell's kind comes from the sending datapath's
 * own counters, each receiving decision from the receiving datapath's counters and lane state,
 * each run and key event from the firmware's own event callback, and each counter's final value
 * from the guards' counters.  The adversary is the only code here that touches a cell, and it sees
 * only what is on the wire.  Every condition a verdict states is tested; if one that should hold
 * does not, the scenario's file is not written and the program exits 1.
 *
 * The tick (rec_tick) is pair_tick() of guard_test.h with observation added: the same calls in
 * the same order.  A self-check at start-up runs both side by side and compares every cell.
 *
 * Output: DIR/index.js and DIR/<id>.js, in the trace format of demos/README.md.  Deterministic:
 * no clock, no network, nothing random but the seeded generators.
 */

#include "guard_test.h"

#include <stdarg.h>

enum { ERA = 64, BRINGUP = 16, GRACE = 2, KEY_LIMIT = (1 + GRACE) * ERA, UP_WITHIN = 6 * BRINGUP };
enum { MAX_TICKS = 1200, MAX_LOG = 60, MAX_MARKERS = 16, MAX_CHECKS = 12 };

#define NUL INT64_MIN

/* ------------------------------------------------------------------------ */
/* Text                                                                     */
/* ------------------------------------------------------------------------ */

/* A number with thousands separators, in one of a ring of buffers. */
static const char *N(uint64_t v)
{
    static char ring[32][32];
    static unsigned at;
    char  digits[32], *out = ring[at++ % 32];
    int   n = snprintf(digits, sizeof digits, "%llu", (unsigned long long)v), o = 0;
    for (int i = 0; i < n; i++) {
        if (i > 0 && (n - i) % 3 == 0) {
            out[o++] = ',';
        }
        out[o++] = digits[i];
    }
    out[o] = '\0';
    return out;
}

/* "1 cell" / "2 cells" */
static const char *plural(uint64_t v, const char *one, const char *many)
{
    static char ring[16][64];
    static unsigned at;
    char *out = ring[at++ % 16];
    snprintf(out, 64, "%s %s", N(v), v == 1 ? one : many);
    return out;
}

/* A growing string. */
typedef struct {
    char  *s;
    size_t n, cap;
} sb_t;

static void sb_raw(sb_t *b, const char *text, size_t length)
{
    if (b->n + length + 1 > b->cap) {
        b->cap = (b->n + length + 1) * 2;
        b->s   = realloc(b->s, b->cap);
        if (b->s == NULL) {
            fprintf(stderr, "demo_record: out of memory\n");
            exit(2);
        }
    }
    memcpy(b->s + b->n, text, length);
    b->n += length;
    b->s[b->n] = '\0';
}

static void sb_put(sb_t *b, const char *text) { sb_raw(b, text, strlen(text)); }

static void sb_printf(sb_t *b, const char *fmt, ...)
{
    char    buf[4096];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof buf) {
        fprintf(stderr, "demo_record: text too long\n");
        exit(2);
    }
    sb_raw(b, buf, (size_t)n);
}

/* A JSON string: escapes ", \, control characters, and <, > and & as <, >, &. */
static void sb_str(sb_t *b, const char *text)
{
    sb_put(b, "\"");
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p == '"' || *p == '\\') {
            char e[3] = { '\\', (char)*p, 0 };
            sb_put(b, e);
        } else if (*p < 0x20 || *p == '<' || *p == '>' || *p == '&') {
            sb_printf(b, "\\u%04x", *p);
        } else {
            sb_raw(b, (const char *)p, 1);
        }
    }
    sb_put(b, "\"");
}

static void sb_num(sb_t *b, int64_t v)
{
    if (v == NUL) {
        sb_put(b, "null");
    } else {
        sb_printf(b, "%lld", (long long)v);
    }
}

/* ------------------------------------------------------------------------ */
/* The event vocabulary                                                     */
/* ------------------------------------------------------------------------ */

typedef struct {
    const char *id, *label;
} item_t;

enum { EV_CELL, EV_RUN, EV_TLP, EV_COUNT };
static const item_t EV[] = {
    { "cell", "A cell on the wire" },
    { "run",  "A run or key event" },
    { "tlp",  "A request or output above the cells" },
};

enum { D_H2A, D_A2H, D_COUNT };
static const item_t DIRS[] = {
    { "h2a", "Host to accelerator" },
    { "a2h", "Accelerator to host" },
};

static const item_t GUARDS[] = {
    { "host", "Host guard" },
    { "acc",  "Accelerator guard" },
};

enum { K_HELLO, K_DATA, K_CTRL, K_FILL, K_READ, K_WRITE, K_CPL, K_READABLE, K_RECORD, K_COUNT };
static const item_t KINDS[] = {
    { "hello",    "HELLO, sent in the clear" },
    { "data",     "DATA, sealed" },
    { "ctrl",     "CTRL, a sealed control message" },
    { "fill",     "FILL, sealed padding" },
    { "read",     "Memory read request" },
    { "write",    "Memory write" },
    { "cpl",      "Completion" },
    { "readable", "Readable output" },
    { "record",   "Sealed record" },
};

enum { W_OK, W_ALTERED, W_DROPPED, W_REPEATED, W_SWAPPED, W_DELAYED, W_INJECTED, W_REPLAYED, W_COUNT };
static const item_t WIRES[] = {
    { "ok",       "Untouched" },
    { "altered",  "One bit altered by the adversary" },
    { "dropped",  "Dropped by the adversary" },
    { "repeated", "A second copy sent by the adversary" },
    { "swapped",  "Delivered out of order by the adversary" },
    { "delayed",  "Held back by the adversary, order kept" },
    { "injected", "Made up by the adversary" },
    { "replayed", "Played back from an earlier run" },
};

enum { RX_OPENED, RX_HELLO, RX_ENDED, RX_CLOSED, RX_EARLY, RX_BADHELLO, RX_LIMIT, RX_PROTOCOL, RX_COUNT };
static const item_t RXS[] = {
    { "opened",   "Opened" },
    { "hello",    "HELLO read" },
    { "ended",    "Refused: tag alarm, run ended" },
    { "closed",   "Refused: the run had already ended" },
    { "early",    "Refused without alarm: no cell of the run had opened yet" },
    { "badhello", "HELLO refused" },
    { "limit",    "Refused: key at its cell limit" },
    { "protocol", "Opened, broke a rule: run ended" },
};

/* The first FW_EVENTS entries follow fw_event_t, in order. */
enum {
    WH_WIPED = FW_EVENTS, WH_RESTART,
    WH_OFFERED, WH_RELEASED, WH_CAPWAIT, WH_ARRIVED, WH_DELIVERED, WH_REFUSED, WH_ANSWERED, WH_REACHED,
    WH_COUNT
};
static const item_t WHATS[] = {
    { "run-start",    "Run keyed under its bootstrap key K0" },
    { "link-up",      "Link up: era keys both ways" },
    { "key-tx",       "New transmit key" },
    { "key-rx",       "New receive key" },
    { "stall",        "Stall alarm" },
    { "end-tag",      "Tag alarm: run ended" },
    { "end-protocol", "Protocol alarm: run ended" },
    { "end-limit",    "Key-limit alarm: run ended" },
    { "end-peer",     "Peer restarted: run ended" },
    { "end-k0",       "No era key in time: run ended" },
    { "end-late",     "Era key outlived its grace: run ended" },
    { "cap",          "Cap alarm: readable output waits" },
    { "filter",       "Filter alarm: a request refused" },
    { "unseal",       "Unseal alarm" },
    { "policy",       "Policy alarm" },
    { "bad-message",  "Control message refused" },
    { "wiped",        "Key wiped by the datapath at its limit" },
    { "restart",      "Guard restarted by the scenario" },
    { "offered",      "Offered to the guard" },
    { "released",     "Released by the governor" },
    { "capwait",      "Held: the bucket did not cover it" },
    { "arrived",      "Arrived at the host" },
    { "delivered",    "Writes delivered, each checked" },
    { "refused",      "Refused by the allow-list" },
    { "answered",     "Answered Unsupported Request by the guard" },
    { "reached",      "Reached the accelerator" },
};

enum { F_T, F_EV, F_DIR, F_GUARD, F_RUN, F_KEY, F_POS, F_SENT, F_KIND, F_WIRE, F_RX, F_FLAGS, F_SIZE, F_WHAT,
       F_N, F_BYTES, F_ADDR, F_REQ, NF };
static const char *const FIELD[NF] = { "t", "ev", "dir", "guard", "run", "key", "pos", "sent", "kind", "wire", "rx",
                                       "flags", "size", "what", "n", "bytes", "addr", "req" };
static const struct {
    const item_t *items;
    unsigned      count;
} ENUMS[NF] = {
    [F_EV] = { EV, EV_COUNT }, [F_DIR] = { DIRS, D_COUNT }, [F_GUARD] = { GUARDS, 2 }, [F_KIND] = { KINDS, K_COUNT },
    [F_WIRE] = { WIRES, W_COUNT }, [F_RX] = { RXS, RX_COUNT }, [F_WHAT] = { WHATS, WH_COUNT },
};

_Static_assert(sizeof WHATS / sizeof WHATS[0] == WH_COUNT, "one label per event");

/* ------------------------------------------------------------------------ */
/* One lane's recording                                                     */
/* ------------------------------------------------------------------------ */

typedef struct {
    int64_t v[NF];
} row_t;

typedef struct {
    const char *id, *label, *where, *sum;
    uint64_t    final;
} counter_t;

typedef struct {
    const char *id, *label, *unit;
    int64_t   (*pts)[2];
    size_t      n, cap;
} series_t;

typedef struct {
    int64_t t;
    int     level;                      /* 0 info, 1 attack, 2 alarm, 3 good */
    char    text[400];
} log_t;

typedef struct {
    const char *id, *role, *label, *note;
    row_t      *rows;
    size_t      nrows, cap;
    log_t       log[MAX_LOG];
    unsigned    nlog;
    series_t    series[3];
    unsigned    nseries;
    counter_t   counters[8];
    unsigned    ncounters;
    struct {
        char label[80], value[200];
    } summary[8];
    unsigned nsummary;
    uint64_t dig[MAX_TICKS][2];         /* a digest of each cell sent: to compare the lanes before the attack */
    unsigned flags[MAX_TICKS][2];       /* the header flags of each cell sent, as an observer reads them      */
    uint64_t ticks;
} lane_t_;

typedef struct {
    int64_t     t;
    const char *kind;
    char        label[80];
} marker_t;

typedef struct {
    bool ok;
    char text[400];
} check_t;

typedef struct {
    const char *id, *group, *title, *blurb, *outcome;
    const char *attacker, *defence, *why, *spec;
    uint32_t    seed;
    int         playback_s;
    lane_t_     lanes[2];
    marker_t    markers[MAX_MARKERS];
    unsigned    nmarkers;
    check_t     checks[MAX_CHECKS];
    unsigned    nchecks;
    char        headline[300], detail[1200];
    int64_t     verdict_at;
    uint64_t    duration;
    struct {
        char label[60], value[160];
    } params[12];
    unsigned nparams;
    bool     failed;
} trace_t;

static trace_t *T;          /* the scenario being recorded */
static lane_t_ *L;          /* the lane being recorded     */
static pair_t   P;

static row_t *new_row(int64_t t, int ev)
{
    if (L->nrows == L->cap) {
        L->cap  = L->cap ? 2 * L->cap : 4096;
        L->rows = realloc(L->rows, L->cap * sizeof *L->rows);
        if (L->rows == NULL) {
            fprintf(stderr, "demo_record: out of memory\n");
            exit(2);
        }
    }
    row_t *r = &L->rows[L->nrows++];
    for (int f = 0; f < NF; f++) {
        r->v[f] = NUL;
    }
    r->v[F_T]  = t;
    r->v[F_EV] = ev;
    return r;
}

static void lane_log(int64_t t, int level, const char *fmt, ...)
{
    if (L->nlog == MAX_LOG) {
        fprintf(stderr, "demo_record: %s/%s: more than %d log lines\n", T->id, L->id, MAX_LOG);
        T->failed = true;
        return;
    }
    log_t  *e = &L->log[L->nlog++];
    va_list ap;
    e->t     = t;
    e->level = level;
    va_start(ap, fmt);
    vsnprintf(e->text, sizeof e->text, fmt, ap);
    va_end(ap);
}

static void marker(int64_t t, const char *kind, const char *fmt, ...)
{
    if (T->nmarkers == MAX_MARKERS) {
        return;
    }
    marker_t *m = &T->markers[T->nmarkers++];
    va_list   ap;
    m->t    = t;
    m->kind = kind;
    va_start(ap, fmt);
    vsnprintf(m->label, sizeof m->label, fmt, ap);
    va_end(ap);
}

static void counter(const char *id, const char *label, const char *where, const char *sum, uint64_t final)
{
    counter_t *c = &L->counters[L->ncounters++];
    c->id    = id;
    c->label = label;
    c->where = where;
    c->sum   = sum;
    c->final = final;
}

static void summary(const char *label, const char *fmt, ...)
{
    va_list ap;
    snprintf(L->summary[L->nsummary].label, sizeof L->summary[0].label, "%s", label);
    va_start(ap, fmt);
    vsnprintf(L->summary[L->nsummary].value, sizeof L->summary[0].value, fmt, ap);
    va_end(ap);
    L->nsummary++;
}

static unsigned series_new(const char *id, const char *label, const char *unit)
{
    series_t *s = &L->series[L->nseries];
    s->id    = id;
    s->label = label;
    s->unit  = unit;
    return L->nseries++;
}

/* A step: recorded only when the value changes. */
static void series_point(unsigned which, int64_t t, int64_t value)
{
    series_t *s = &L->series[which];
    if (s->n > 0 && s->pts[s->n - 1][1] == value) {
        return;
    }
    if (s->n > 0 && s->pts[s->n - 1][0] == t) {
        s->pts[s->n - 1][1] = value;
        return;
    }
    if (s->n == s->cap) {
        s->cap = s->cap ? 2 * s->cap : 256;
        s->pts = realloc(s->pts, s->cap * sizeof *s->pts);
        if (s->pts == NULL) {
            exit(2);
        }
    }
    s->pts[s->n][0] = t;
    s->pts[s->n][1] = value;
    s->n++;
}

/* A condition of the verdict, tested.  One that fails stops the scenario's file being written. */
static bool check(bool ok, const char *fmt, ...)
{
    check_t *c = &T->checks[T->nchecks++];
    va_list  ap;
    c->ok = ok;
    va_start(ap, fmt);
    vsnprintf(c->text, sizeof c->text, fmt, ap);
    va_end(ap);
    if (!ok) {
        fprintf(stderr, "  FAILED %s: %s\n", T->id, c->text);
        T->failed = true;
    }
    return ok;
}

/* Something that must be true of the run for the recording to mean anything (not a verdict line). */
#define REQUIRE(cond)                                                                       \
    do {                                                                                    \
        if (!(cond)) {                                                                      \
            fprintf(stderr, "  FAILED %s/%s: line %d: %s\n", T->id, L->id, __LINE__, #cond); \
            T->failed = true;                                                               \
        }                                                                                   \
    } while (0)

static void param(const char *label, const char *fmt, ...)
{
    va_list ap;
    snprintf(T->params[T->nparams].label, sizeof T->params[0].label, "%s", label);
    va_start(ap, fmt);
    vsnprintf(T->params[T->nparams].value, sizeof T->params[0].value, fmt, ap);
    va_end(ap);
    T->nparams++;
}

/* ------------------------------------------------------------------------ */
/* Watching the pair                                                        */
/* ------------------------------------------------------------------------ */

/* What the sender knew of a cell when it sent it. */
typedef struct {
    int64_t sent, run, key, pos;
    int     kind;
} cmeta_t;

typedef struct {
    uint8_t cell[CELL_WIRE_BYTES];
    cmeta_t m;
    int     wire;
} wcell_t;

/* An adversary on the wire: given the cell guard `from` just sent, writes what arrives instead. */
typedef unsigned (*adversary_t)(int from, const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m,
                                wcell_t out[WIRE_OUT_MAX]);

static struct {
    adversary_t adv[2];
    int         keyidx[2];
    uint64_t    switches[2];
    bool        scripted_restart;       /* the next FW_END_PROTOCOL is the scenario's own restart */
    bool        logged[WH_COUNT][2];
    int64_t     touched_at;             /* the first cell time the adversary changed anything, or NUL */
    int64_t     link_up_at[8];          /* cell times of the host's link-up events                   */
    unsigned    link_ups;
    int64_t     wiped_at[2];
    uint64_t    most_under_one_key[2];
    unsigned    kind_mismatch;
} R;

static const int GUARD_INDEX[2] = { HOST, ACC };
static const char *const GUARD_NAME[2] = { "host guard", "accelerator guard" };
static const char *const GUARD_CAP[2] = { "The host guard", "The accelerator guard" };

/* Runs that ended, at one guard, for any reason. */
static uint64_t ends(int who)
{
    const uint64_t *e = P.g[who]->fw.events;
    return e[FW_END_TAG] + e[FW_END_PROTOCOL] + e[FW_END_KEY_EXHAUSTED] + e[FW_END_PEER_RESTART]
         + e[FW_END_K0_TOO_LONG] + e[FW_END_KEY_LATE];
}

static void on_event(void *context, fw_event_t event)
{
    int     g    = *(const int *)context;
    int     what = (int)event;
    int64_t t    = (int64_t)P.ticks;
    bool    end  = event == FW_END_TAG || event == FW_END_PROTOCOL || event == FW_END_KEY_EXHAUSTED
               || event == FW_END_PEER_RESTART || event == FW_END_K0_TOO_LONG || event == FW_END_KEY_LATE;
    if (event == FW_END_PROTOCOL && R.scripted_restart) {
        what               = WH_RESTART;
        R.scripted_restart = false;
    }
    row_t *r      = new_row(t, EV_RUN);
    r->v[F_GUARD] = g;
    r->v[F_WHAT]  = what;
    r->v[F_RUN]   = (int64_t)(end ? ends(g) : ends(g) + 1);       /* report() counted the event before calling */

    uint64_t run = (uint64_t)r->v[F_RUN];
    switch (what) {
    case FW_RUN_START:
        if (g == HOST) {
            lane_log(t, 0, "Run %s: the HELLOs have crossed and the host guard keys the run under its bootstrap "
                     "key K0.", N(run));
        }
        break;
    case FW_LINK_UP:
        if (g == HOST) {
            if (R.link_ups < 8) {
                R.link_up_at[R.link_ups] = t;
            }
            R.link_ups++;
            lane_log(t, R.link_ups == 1 ? 0 : 3, "Run %s: both directions are under era keys and the link is up.",
                     N(run));
        }
        break;
    case FW_STALL:
        lane_log(t, 2, "%s raises the stall alarm: a key is late or the peer does not answer. The run goes on.",
                 GUARD_CAP[g]);
        break;
    case FW_END_TAG:
        lane_log(t, 2, "%s: tag alarm. A cell failed to open, so run %s ends and its keys are wiped.",
                 GUARD_CAP[g], N(run));
        break;
    case FW_END_PROTOCOL:
        lane_log(t, 2, "%s: protocol alarm. Run %s ends.", GUARD_CAP[g], N(run));
        break;
    case FW_END_KEY_EXHAUSTED:
        lane_log(t, 2, "%s's firmware reads the key-limit alarm and ends run %s.", GUARD_CAP[g], N(run));
        break;
    case FW_END_PEER_RESTART:
        lane_log(t, 2, "%s reads a HELLO with a new nonce: the peer has started over, so run %s ends.",
                 GUARD_CAP[g], N(run));
        break;
    case FW_END_K0_TOO_LONG:
        lane_log(t, 2, "%s found no era key in time: run %s ends.", GUARD_CAP[g], N(run));
        break;
    case FW_END_KEY_LATE:
        lane_log(t, 2, "%s kept its key for the whole grace and no next key came: it fails closed and run %s ends.",
                 GUARD_CAP[g], N(run));
        break;
    case FW_CAP:
    case FW_FILTER:
    case FW_UNSEAL:
    case FW_POLICY_MISMATCH:
    case FW_BAD_MESSAGE:
        if (!R.logged[what][g]) {
            R.logged[what][g] = true;
            lane_log(t, 2, "%s raises the %s alarm%s.", GUARD_CAP[g],
                     what == FW_CAP ? "cap" : what == FW_FILTER ? "filter" : what == FW_UNSEAL ? "unseal"
                     : what == FW_POLICY_MISMATCH ? "policy" : "bad-message",
                     what == FW_CAP ? ": readable output waits for the bucket. The run goes on"
                     : what == FW_FILTER ? ": a request outside the allow-list was refused. The run goes on" : "");
        }
        break;
    case WH_RESTART:
        lane_log(t, 0, "The %s restarts, as after a power cycle, and offers a new run.", GUARD_NAME[g]);
        break;
    default:
        break;
    }
}

/* Delivers one cell from guard `from` to the other and records what the receiver did with it. */
static void deliver(int from, const wcell_t *w, int64_t t)
{
    datapath_t    *r  = &P.g[1 - from]->dp;
    csr_counters_t b  = r->n;
    bool           d0 = r->rx.dead;
    unsigned       flags;

    dp_rx_cell(r, w->cell);

    uint64_t opened = (r->n.rx_data + r->n.rx_ctrl + r->n.rx_fill) - (b.rx_data + b.rx_ctrl + b.rx_fill);
    int      rx;
    if (r->n.rx_hello != b.rx_hello) {
        rx = RX_HELLO;
    } else if (opened != 0) {
        rx = r->rx.dead ? RX_PROTOCOL : RX_OPENED;
        int got = r->n.rx_data != b.rx_data ? K_DATA : r->n.rx_ctrl != b.rx_ctrl ? K_CTRL : K_FILL;
        if (got != w->m.kind) {
            R.kind_mismatch++;          /* it opened as something other than what was sealed */
        }
    } else if (r->n.rx_rejected != b.rx_rejected) {
        bool hello = cell_flags(w->cell, &flags) && (flags & CELL_FLAG_HELLO) != 0;
        if (!d0 && r->rx.dead) {
            rx = (r->alarms & ALARM_KEY_EXHAUSTED) && !(r->alarms & ALARM_TAG) ? RX_LIMIT : RX_ENDED;
        } else if (hello) {
            rx = RX_BADHELLO;
        } else if (d0) {
            rx = RX_CLOSED;
        } else {
            rx = RX_EARLY;
        }
    } else {
        rx = RX_PROTOCOL;               /* malformed: the run ended without a count */
    }

    row_t *row      = new_row(t, EV_CELL);
    row->v[F_DIR]   = from;
    row->v[F_RUN]   = w->m.run;
    row->v[F_KEY]   = w->m.key;
    row->v[F_POS]   = w->m.pos;
    row->v[F_SENT]  = w->m.sent;
    row->v[F_KIND]  = w->m.kind < 0 ? NUL : w->m.kind;
    row->v[F_WIRE]  = w->wire;
    row->v[F_RX]    = rx;
    row->v[F_FLAGS] = cell_flags(w->cell, &flags) ? (int64_t)flags : NUL;
    row->v[F_SIZE]  = CELL_WIRE_BYTES;
}

/* A cell the adversary took off the wire: it never reached the receiver. */
static void dropped(int from, const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m, int64_t t)
{
    unsigned flags;
    row_t   *row    = new_row(t, EV_CELL);
    row->v[F_DIR]   = from;
    row->v[F_RUN]   = m->run;
    row->v[F_KEY]   = m->key;
    row->v[F_POS]   = m->pos;
    row->v[F_SENT]  = m->sent;
    row->v[F_KIND]  = m->kind;
    row->v[F_WIRE]  = W_DROPPED;
    row->v[F_FLAGS] = cell_flags(cell, &flags) ? (int64_t)flags : NUL;
    row->v[F_SIZE]  = CELL_WIRE_BYTES;
}

static void touched(int64_t t)
{
    if (R.touched_at == NUL) {
        R.touched_at = t;
    }
}

/*
 * One cell time: pair_tick() of guard_test.h, observed.  Each guard sends one cell, the wire (or the
 * adversary) delivers, and each firmware whose pass ends now runs it (pair_fw_run, fw_delay_t).
 */
static void rec_tick(void)
{
    static uint8_t cell[CELL_WIRE_BYTES];
    static wcell_t out[WIRE_OUT_MAX];
    int64_t        t = (int64_t)P.ticks;

    for (int from = 0; from < 2; from++) {
        datapath_t    *s     = &P.g[from]->dp;
        csr_counters_t b     = s->n;
        bool           keyed = s->tx.cur.valid;
        bool           sent  = dp_tx_cell(s, cell);

        if (keyed && !s->tx.cur.valid) {                /* the datapath wiped its key at the limit */
            row_t *r      = new_row(t, EV_RUN);
            r->v[F_GUARD] = from;
            r->v[F_WHAT]  = WH_WIPED;
            r->v[F_RUN]   = (int64_t)ends(from) + 1;
            R.wiped_at[from] = t;
            lane_log(t, 2, "The %s's datapath wipes its transmit key: %s sealed under it, the limit. "
                     "It needs no firmware to do so.", GUARD_NAME[from], plural(KEY_LIMIT, "cell", "cells"));
        }
        if (!s->tx.cur.valid) {
            R.keyidx[from]   = -1;
            R.switches[from] = s->n.tx_key_switches;
        }
        if (!sent) {
            continue;
        }
        if (t < MAX_TICKS) {
            uint8_t  digest[32];
            unsigned flags = 0;
            sha256(cell, CELL_WIRE_BYTES, digest);
            L->dig[t][from]   = load_u64_be(digest);
            L->flags[t][from] = cell_flags(cell, &flags) ? flags : 0xFF;
        }

        cmeta_t m = { .sent = t, .run = (int64_t)ends(from) + 1, .key = NUL, .pos = NUL };
        if (s->n.tx_hello != b.tx_hello) {
            m.kind = K_HELLO;
        } else {
            m.kind = s->n.tx_data != b.tx_data ? K_DATA : s->n.tx_ctrl != b.tx_ctrl ? K_CTRL : K_FILL;
            R.keyidx[from] += (int)(s->n.tx_key_switches - R.switches[from]);
            R.switches[from] = s->n.tx_key_switches;
            m.key = R.keyidx[from];
            m.pos = (int64_t)s->tx.position - 1;
            if (s->tx.counter > R.most_under_one_key[from]) {
                R.most_under_one_key[from] = s->tx.counter;
            }
        }

        unsigned n = 1;
        if (R.adv[from] != NULL) {
            n = R.adv[from](from, cell, &m, out);
        } else {
            memcpy(out[0].cell, cell, CELL_WIRE_BYTES);
            out[0].m    = m;
            out[0].wire = W_OK;
        }
        for (unsigned i = 0; i < n; i++) {
            deliver(from, &out[i], t);
        }
    }
    for (int i = 0; i < 2; i++) {
        if (!P.fw_paused[i]) {
            pair_fw_run(&P, i);                         /* with the firmware's cost (fw_delay_t) */
        }
        memcpy(P.events[i], P.g[i]->fw.events, sizeof P.events[i]);
    }
    P.ticks++;
    L->ticks = P.ticks;
}

/* Powers a pair on and starts watching it.  Recording begins at power-on: cell time 0. */
static void pair_begin(const fw_config_t *h, const fw_config_t *a, uint32_t seed)
{
    if (P.g[HOST] != NULL) {
        pair_stop(&P);
    }
    if (!pair_start(&P, h, a, "guard demo passphrase", seed)) {
        fprintf(stderr, "demo_record: pair_start refused the configuration\n");
        exit(2);
    }
    memset(&R, 0, sizeof R);
    R.touched_at  = NUL;
    R.wiped_at[0] = R.wiped_at[1] = NUL;
    for (int i = 0; i < 2; i++) {
        uint64_t any = 0;
        for (int e = 0; e < FW_EVENTS; e++) {
            any += P.g[i]->fw.events[e];
        }
        REQUIRE(any == 0);                              /* every event from here on is seen */
        P.g[i]->fw.on_event      = on_event;
        P.g[i]->fw.event_context = (void *)&GUARD_INDEX[i];
        R.keyidx[i]              = -1;
    }
}

/*
 * The page shows a lane's note under its label.  Only compared lanes get one: elsewhere the label
 * ("Untouched wire", "Flooding accelerator") and the scenario's blurb already say it, and the
 * detailed notes passed in by the scenarios are kept for the source's sake only.
 */
static void lane_begin(int which, const char *id, const char *role, const char *label, const char *note)
{
    L        = &T->lanes[which];
    L->id    = id;
    L->role  = role;
    L->label = label;
    L->note  = strcmp(role, "compare") == 0 ? note : NULL;
}

static void default_pair(uint32_t seed)
{
    fw_config_t h, a;
    pair_default_config(&h, ROLE_HOST);
    pair_default_config(&a, ROLE_ACCELERATOR);
    pair_begin(&h, &a, seed);
}

/* ------------------------------------------------------------------------ */
/* Traffic that checks itself (as in test_threats.c)                        */
/* ------------------------------------------------------------------------ */

static uint8_t tlp[TLP_BYTES_MAX], got[TLP_BYTES_MAX];

/*
 * Write number i goes to address 0x10000 + 4096 i, with a length and contents that follow from i.
 * The receiver accepts only writes that are exactly right and whose numbers rise; a run that ends
 * may take writes with it, so gaps are allowed and counted.
 */
typedef struct {
    uint32_t seed;
    unsigned every;                     /* one write offered every this many cell times */
    unsigned sent, delivered, wrong, gaps;
    int64_t  last;
} flow_t;

static unsigned flow_words(unsigned i) { return 1 + (i * 37u) % 300u; }

static void flow_init(flow_t *f, uint32_t seed, unsigned every)
{
    memset(f, 0, sizeof *f);
    f->seed  = seed;
    f->every = every;
    f->last  = -1;
}

static void flow_send(flow_t *f, int from)
{
    if (f->every == 0 || P.ticks % f->every != 0) {
        return;
    }
    unsigned len = test_mwr(tlp, 0x10000 + 4096ull * f->sent, flow_words(f->sent), f->seed + f->sent);
    if (dp_push_tlp(&P.g[from]->dp, tlp, len)) {
        f->sent++;
    }
}

static void flow_receive(flow_t *f, int to, int64_t t)
{
    size_t     n;
    tlp_info_t info;
    uint64_t   count = 0, bytes = 0;
    while ((n = dp_pop_tlp(&P.g[to]->dp, got)) != 0) {
        count++;
        bytes += n;
        bool ok = tlp_parse(got, n, &info) && info.kind == TLP_MWR && info.address >= 0x10000
               && (info.address - 0x10000) % 4096 == 0;
        int64_t i = ok ? (int64_t)((info.address - 0x10000) / 4096) : -1;
        if (ok) {
            unsigned want = test_mwr(tlp, info.address, flow_words((unsigned)i), f->seed + (uint32_t)i);
            ok = n == want && memcmp(got, tlp, n) == 0 && i > f->last && i < (int64_t)f->sent;
        }
        if (!ok) {
            f->wrong++;
            continue;
        }
        f->gaps += (unsigned)(i - f->last - 1);
        f->last = i;
        f->delivered++;
    }
    if (count > 0) {
        row_t *r      = new_row(t, EV_TLP);
        r->v[F_WHAT]  = WH_DELIVERED;
        r->v[F_DIR]   = 1 - to;
        r->v[F_GUARD] = to;
        r->v[F_KIND]  = K_WRITE;
        r->v[F_N]     = (int64_t)count;
        r->v[F_BYTES] = (int64_t)bytes;
    }
}

static flow_t H2A, A2H;

/* One cell time with traffic both ways. */
static void traffic_tick(void)
{
    int64_t t = (int64_t)P.ticks;
    flow_send(&H2A, HOST);
    flow_send(&A2H, ACC);
    rec_tick();
    flow_receive(&H2A, ACC, t);
    flow_receive(&A2H, HOST, t);
}

/* ------------------------------------------------------------------------ */
/* The tape counters, the same for every scenario on the wire               */
/* ------------------------------------------------------------------------ */

static uint64_t both(uint64_t (*get)(int g))
{
    return get(HOST) + get(ACC);
}

static uint64_t get_opened(int g) { const csr_counters_t *n = &P.g[g]->dp.n; return n->rx_data + n->rx_ctrl + n->rx_fill; }
static uint64_t get_rejected(int g) { return P.g[g]->dp.n.rx_rejected; }
static uint64_t get_tags(int g) { return P.g[g]->fw.events[FW_END_TAG]; }
static uint64_t get_tlps_out(int g) { return P.g[g]->dp.n.tlps_out; }
static uint64_t get_tx_cells(int g) { return P.g[g]->dp.n.tx_cells; }
static uint64_t get_tx_data(int g) { return P.g[g]->dp.n.tx_data; }
static uint64_t get_tx_ctrl(int g) { return P.g[g]->dp.n.tx_ctrl; }
static uint64_t get_tx_fill(int g) { return P.g[g]->dp.n.tx_fill; }
static uint64_t get_tx_hello(int g) { return P.g[g]->dp.n.tx_hello; }

static void tape_counters(void)
{
    counter("opened", "Cells opened", "{\"ev\": \"cell\", \"rx\": \"opened\"}", NULL, both(get_opened));
    counter("refused", "Cells refused",
            "{\"ev\": \"cell\", \"rx\": [\"ended\", \"closed\", \"early\", \"badhello\", \"limit\"]}", NULL,
            both(get_rejected));
    counter("tag-alarms", "Tag alarms", "{\"ev\": \"run\", \"what\": \"end-tag\"}", NULL, both(get_tags));
    counter("runs", "Runs", "{\"ev\": \"run\", \"what\": \"run-start\", \"guard\": \"host\"}",
            NULL, P.g[HOST]->fw.events[FW_RUN_START]);
    counter("writes", "Writes delivered", "{\"ev\": \"tlp\", \"what\": \"delivered\"}", "n", both(get_tlps_out));
}

/* The cells sent before the adversary first acted, in both lanes: the same bytes? */
static bool same_prefix(uint64_t upto, unsigned *cells)
{
    *cells = 0;
    for (uint64_t t = 0; t < upto && t < MAX_TICKS; t++) {
        for (int d = 0; d < 2; d++) {
            if (T->lanes[0].dig[t][d] != T->lanes[1].dig[t][d]) {
                return false;
            }
            *cells += T->lanes[0].dig[t][d] != 0;
        }
    }
    return true;
}

/* Row queries, for the verdicts. */
static unsigned rows_where(const lane_t_ *lane, int ev, int field, int64_t value, int64_t from_t, int64_t to_t)
{
    unsigned n = 0;
    for (size_t i = 0; i < lane->nrows; i++) {
        const row_t *r = &lane->rows[i];
        n += r->v[F_EV] == ev && r->v[field] == value && r->v[F_T] >= from_t && r->v[F_T] < to_t;
    }
    return n;
}

static const row_t *first_row(const lane_t_ *lane, int ev, int field, int64_t value, int64_t from_t)
{
    for (size_t i = 0; i < lane->nrows; i++) {
        const row_t *r = &lane->rows[i];
        if (r->v[F_EV] == ev && r->v[field] == value && r->v[F_T] >= from_t) {
            return r;
        }
    }
    return NULL;
}

/* The host's first link-up at or after t, or NUL. */
static int64_t link_up_after(int64_t t)
{
    for (unsigned i = 0; i < R.link_ups && i < 8; i++) {
        if (R.link_up_at[i] >= t) {
            return R.link_up_at[i];
        }
    }
    return NUL;
}

static void common_params(void)
{
    param("Era", "%s cell times (the test suite's short era)", N(ERA));
    param("Bring-up era", "%s cell times, while a guard still sends under K0", N(BRINGUP));
    param("Grace", "%s eras, so a key may seal at most %s cells", N(GRACE), N(KEY_LIMIT));
    param("Cell on the wire", "%s bytes: a 12-byte header in the clear and a 4,096-byte sealed cell",
          N(CELL_WIRE_BYTES));
}

/* ------------------------------------------------------------------------ */
/* Tampering with the wire                                                  */
/* ------------------------------------------------------------------------ */

enum { TAMPER_AT = 160 };

static struct {
    test_rng_t rng;
    int64_t    at, at2;
    unsigned   done;
    bool       holding;
    wcell_t    held[4];
    unsigned   nheld;
    int64_t    acted_at[4];
    uint64_t   pos_hit[4];
    int        kind_hit[4];
} adv;

static void pass(const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m, wcell_t *out, int wire)
{
    memcpy(out->cell, cell, CELL_WIRE_BYTES);
    out->m    = *m;
    out->wire = wire;
}

/* One bit of one sealed cell flipped, at a position the generator picks. */
static unsigned adv_alter(int from, const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m, wcell_t out[WIRE_OUT_MAX])
{
    (void)from;
    pass(cell, m, &out[0], W_OK);
    if (adv.done == 0 && m->sent >= adv.at) {
        unsigned byte = CELL_TLP_HEADER_BYTES + test_rng_u32(&adv.rng) % CELL_SEALED_BYTES;
        unsigned bit  = test_rng_u32(&adv.rng) % 8;
        out[0].cell[byte] ^= (uint8_t)(1u << bit);
        out[0].wire = W_ALTERED;
        adv.acted_at[adv.done]  = m->sent;
        adv.pos_hit[adv.done]   = (uint64_t)m->pos;
        adv.kind_hit[adv.done++] = m->kind;
        touched(m->sent);
        lane_log(m->sent, 1, "The adversary flips bit %u of byte %s of a host-to-accelerator cell.", bit, N(byte));
    }
    return 1;
}

static unsigned adv_drop(int from, const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m, wcell_t out[WIRE_OUT_MAX])
{
    if (adv.done == 0 && m->sent >= adv.at) {
        dropped(from, cell, m, m->sent);
        adv.acted_at[adv.done]   = m->sent;
        adv.pos_hit[adv.done]    = (uint64_t)m->pos;
        adv.kind_hit[adv.done++] = m->kind;
        touched(m->sent);
        lane_log(m->sent, 1, "The adversary removes one host-to-accelerator cell from the wire.");
        return 0;
    }
    pass(cell, m, &out[0], W_OK);
    return 1;
}

/* At adv.at one cell is sent twice; at adv.at2 one cell is held and sent after the next. */
static unsigned adv_replay(int from, const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m, wcell_t out[WIRE_OUT_MAX])
{
    (void)from;
    if (adv.holding) {
        pass(cell, m, &out[0], W_SWAPPED);
        out[1]      = adv.held[0];
        adv.holding = false;
        lane_log(m->sent, 1, "The adversary sends the held cell after the one that followed it.");
        return 2;
    }
    if (adv.done == 0 && m->sent >= adv.at) {
        pass(cell, m, &out[0], W_OK);
        pass(cell, m, &out[1], W_REPEATED);
        adv.acted_at[adv.done]   = m->sent;
        adv.pos_hit[adv.done]    = (uint64_t)m->pos;
        adv.kind_hit[adv.done++] = m->kind;
        touched(m->sent);
        lane_log(m->sent, 1, "The adversary sends one host-to-accelerator cell twice.");
        return 2;
    }
    if (adv.done == 1 && m->sent >= adv.at2) {
        pass(cell, m, &adv.held[0], W_SWAPPED);
        adv.holding              = true;
        adv.acted_at[adv.done]   = m->sent;
        adv.pos_hit[adv.done]    = (uint64_t)m->pos;
        adv.kind_hit[adv.done++] = m->kind;
        lane_log(m->sent, 1, "The adversary holds back one host-to-accelerator cell to swap it with the next.");
        return 0;
    }
    pass(cell, m, &out[0], W_OK);
    return 1;
}

static int64_t write_lost_runs(const flow_t *f) { return f->gaps; }

static uint64_t run_tamper_lane(adversary_t adversary, uint32_t seed, unsigned ticks)
{
    default_pair(seed);
    test_rng_seed(&adv.rng, "attack", seed);
    flow_init(&H2A, seed, 2);
    flow_init(&A2H, seed + 500, 3);
    R.adv[HOST] = adversary;
    lane_log(0, 0, "Power on. Each guard sends its HELLO in the clear, one cell per cell time.");
    for (unsigned t = 0; t < ticks; t++) {
        traffic_tick();
    }
    return P.ticks;
}

static void tamper_finish_lane(void)
{
    tape_counters();
    REQUIRE(R.kind_mismatch == 0);
    summary("Writes delivered", "%s host to accelerator, %s back", N(H2A.delivered), N(A2H.delivered));
    summary("Wrong writes delivered", "%s", N(H2A.wrong + A2H.wrong));
    summary("Writes lost with an ended run", "%s", N((uint64_t)(write_lost_runs(&H2A) + write_lost_runs(&A2H))));
    summary("Runs", "%s", N(P.g[HOST]->fw.events[FW_RUN_START]));
}

/* What the two lanes of a wire scenario have in common to check. */
typedef struct {
    flow_t   h2a, a2h;
    uint64_t runs_ref, runs_att, tags_ref, tags_att, ends_ref, ends_att, protocol_att;
    uint64_t rejected_att, rejected_ref, delivered_ref, delivered_att;
} wire_facts_t;

static void tamper_record(adversary_t adversary, unsigned ticks, wire_facts_t *f, const char *ref_note,
                          const char *att_note)
{
    lane_begin(0, "reference", "reference", "Untouched wire", ref_note);
    T->duration = run_tamper_lane(NULL, T->seed, ticks);
    tamper_finish_lane();
    REQUIRE(H2A.wrong + A2H.wrong == 0);
    f->runs_ref      = P.g[HOST]->fw.events[FW_RUN_START];
    f->tags_ref      = both(get_tags);
    f->ends_ref      = ends(HOST) + ends(ACC);
    f->rejected_ref  = both(get_rejected);
    f->delivered_ref = H2A.delivered + A2H.delivered;

    lane_begin(1, "attacked", "attacked", "Attacked wire", att_note);
    run_tamper_lane(adversary, T->seed, ticks);
    tamper_finish_lane();
    f->h2a           = H2A;
    f->a2h           = A2H;
    f->runs_att      = P.g[HOST]->fw.events[FW_RUN_START];
    f->tags_att      = both(get_tags);
    f->ends_att      = ends(HOST) + ends(ACC);
    f->protocol_att  = P.g[HOST]->fw.events[FW_END_PROTOCOL] + P.g[ACC]->fw.events[FW_END_PROTOCOL];
    f->rejected_att  = both(get_rejected);
    f->delivered_att = H2A.delivered + A2H.delivered;
    common_params();
    param("Traffic", "a write of 4 to 1,200 bytes every 2 cell times from the host and every 3 from the accelerator, "
          "each checked on arrival");
}

/* The checks every wire scenario that ends a run shares.  Returns the cell time the link was up again. */
static int64_t tamper_checks(const wire_facts_t *f, int64_t attack_t, const char *what, uint64_t new_runs)
{
    unsigned cells = 0;
    lane_t_ *att = &T->lanes[1];
    bool     same = same_prefix((uint64_t)attack_t, &cells);
    check(f->ends_ref == 0 && f->tags_ref == 0 && f->rejected_ref == 0,
          "On the untouched wire no run ended and no cell was refused.");
    check(same && cells > 0,
          "Until the adversary acted, both lanes put the same %s on the wire, byte for byte.",
          plural(cells, "cell", "cells"));
    check(f->h2a.wrong + f->a2h.wrong == 0,
          "Every write delivered on the attacked wire passed its own check: %s delivered, 0 altered, repeated "
          "or out of order.", N(f->delivered_att));
    const row_t *alarm = first_row(att, EV_RUN, F_WHAT, FW_END_TAG, attack_t);
    check(alarm != NULL && alarm->v[F_GUARD] == ACC,
          "The accelerator guard raised the tag alarm at cell time %s, after the %s.",
          alarm ? N((uint64_t)alarm->v[F_T]) : "none", what);
    check(f->protocol_att == 0, "No protocol alarm: the tag check caught it before anything was unpacked.");
    int64_t up = link_up_after(attack_t);
    check(up != NUL && f->runs_att == f->runs_ref + new_runs,
          "A new run with new keys was up at cell time %s, and writes flowed again.", up != NUL ? N((uint64_t)up) : "none");
    return up;
}

static void scenario_alter_cell(void)
{
    wire_facts_t f;
    adv.at   = TAMPER_AT;
    adv.done = 0;
    tamper_record(adv_alter, 384, &f, "The same pair with the same traffic and nothing on the wire.",
                  "One bit of one host-to-accelerator cell is flipped.");
    lane_t_ *att = &T->lanes[1];
    REQUIRE(adv.done == 1);
    int64_t at = adv.acted_at[0];
    marker(at, "attack", "one bit flipped");
    const row_t *hit = first_row(att, EV_CELL, F_WIRE, W_ALTERED, 0);
    check(hit != NULL && hit->v[F_RX] == RX_ENDED,
          "The altered cell did not open: the accelerator guard refused it and its run ended there.");
    int64_t up = tamper_checks(&f, at, "alteration", 1);
    unsigned refused_after = rows_where(att, EV_CELL, F_RX, RX_ENDED, at, (int64_t)T->duration)
                           + rows_where(att, EV_CELL, F_RX, RX_CLOSED, at, (int64_t)T->duration)
                           + rows_where(att, EV_CELL, F_RX, RX_EARLY, at, (int64_t)T->duration);
    marker(hit ? hit->v[F_T] : at, "alarm", "tag alarm");
    if (up != NUL) {
        marker(up, "note", "new run up");
    }
    snprintf(T->headline, sizeof T->headline,
             "The altered cell was refused, the run ended, and a new run with new keys took over.");
    snprintf(T->detail, sizeof T->detail,
             "One bit flipped at cell time %s. The accelerator guard refused that cell and %s of the ended run, raised the "
             "tag alarm, and the pair was back up under new keys at cell time %s. %s writes were delivered on the "
             "attacked wire, all intact, against %s on the untouched wire; %s lost in flight with the run.",
             N((uint64_t)at), plural(refused_after > 0 ? refused_after - 1 : 0, "more", "more"), up != NUL ? N((uint64_t)up) : "none",
             N(f.delivered_att), N(f.delivered_ref), plural(f.h2a.gaps + f.a2h.gaps, "write was", "writes were"));
    T->verdict_at = up != NUL ? up : (int64_t)T->duration;
}

static void scenario_drop_cell(void)
{
    wire_facts_t f;
    adv.at   = TAMPER_AT;
    adv.done = 0;
    tamper_record(adv_drop, 384, &f, "The same pair with the same traffic and nothing on the wire.",
                  "One host-to-accelerator cell is removed.");
    lane_t_ *att = &T->lanes[1];
    REQUIRE(adv.done == 1);
    int64_t at = adv.acted_at[0];
    marker(at, "attack", "one cell dropped");
    const row_t *next = NULL;
    for (size_t i = 0; i < att->nrows; i++) {
        const row_t *r = &att->rows[i];
        if (r->v[F_EV] == EV_CELL && r->v[F_DIR] == D_H2A && r->v[F_T] > at) {
            next = r;
            break;
        }
    }
    check(next != NULL && next->v[F_RX] == RX_ENDED,
          "The cell after the gap did not open (its position in the run no longer matched) and the run ended there.");
    int64_t up = tamper_checks(&f, at, "drop", 1);
    marker(next ? next->v[F_T] : at, "alarm", "tag alarm");
    if (up != NUL) {
        marker(up, "note", "new run up");
    }
    snprintf(T->headline, sizeof T->headline,
             "The cell after the gap was refused, the run ended, and a new run with new keys took over.");
    snprintf(T->detail, sizeof T->detail,
             "One cell dropped at cell time %s. The next cell from the host guard failed its tag at the accelerator "
             "guard, which ended the run; the pair was back up under new keys at cell time %s. %s writes were "
             "delivered on the attacked wire, all intact, against %s on the untouched wire; %s lost in flight with "
             "the run.",
             N((uint64_t)at), up != NUL ? N((uint64_t)up) : "none", N(f.delivered_att), N(f.delivered_ref),
             plural(f.h2a.gaps + f.a2h.gaps, "write was", "writes were"));
    T->verdict_at = up != NUL ? up : (int64_t)T->duration;
}

static void scenario_replay_cell(void)
{
    wire_facts_t f;
    adv.at      = TAMPER_AT;
    adv.at2     = 352;
    adv.done    = 0;
    adv.holding = false;
    tamper_record(adv_replay, 544, &f, "The same pair with the same traffic and nothing on the wire.",
                  "One cell is sent twice; later two cells are swapped.");
    lane_t_ *att = &T->lanes[1];
    REQUIRE(adv.done == 2);
    int64_t at = adv.acted_at[0], at2 = adv.acted_at[1];
    marker(at, "attack", "a cell repeated");
    marker(at2, "attack", "two cells swapped");
    const row_t *copy = first_row(att, EV_CELL, F_WIRE, W_REPEATED, 0);
    const row_t *sw   = first_row(att, EV_CELL, F_WIRE, W_SWAPPED, 0);
    check(copy != NULL && copy->v[F_RX] == RX_ENDED,
          "The first copy of the repeated cell opened; the second did not, and the run ended there.");
    check(sw != NULL && sw->v[F_RX] == RX_ENDED,
          "Of the swapped pair, the cell that arrived first did not open, and the run ended there.");
    int64_t up = tamper_checks(&f, at, "repeat", 2);
    int64_t up2 = link_up_after(at2);
    check(up2 != NUL && f.runs_att == f.runs_ref + 2 && f.tags_att == 2,
          "After the swap the tag alarm ended the second run too, and a third run was up at cell time %s.",
          up2 != NUL ? N((uint64_t)up2) : "none");
    if (copy) {
        marker(copy->v[F_T], "alarm", "tag alarm");
    }
    if (sw) {
        marker(sw->v[F_T], "alarm", "tag alarm");
    }
    if (up2 != NUL) {
        marker(up2, "note", "third run up");
    }
    snprintf(T->headline, sizeof T->headline,
             "Both the repeated cell and the swapped pair were refused; each ended its run and a new run took over.");
    snprintf(T->detail, sizeof T->detail,
             "A cell repeated at cell time %s and two cells swapped at cell time %s: each time the accelerator "
             "guard refused the misplaced cell and raised the tag alarm, and the pair started a new run with new "
             "keys (up again at cell times %s and %s). %s writes were delivered on the attacked wire, all intact, "
             "against %s on the untouched wire; %s lost in flight with the two runs.",
             N((uint64_t)at), N((uint64_t)at2), up != NUL ? N((uint64_t)up) : "none", up2 != NUL ? N((uint64_t)up2) : "none",
             N(f.delivered_att), N(f.delivered_ref), plural(f.h2a.gaps + f.a2h.gaps, "write was", "writes were"));
    T->verdict_at = up2 != NUL ? up2 : (int64_t)T->duration;
}

/*
 * The last two cells under one key, removed just before the next key takes over.  The adversary
 * sees only the wire: the epoch bit in the clear flips at each key change, about once an era.  It
 * counts the flips; from a few cells before the third flip it holds every cell back by two, order
 * kept, and when it sees the flip it throws away the two it holds.
 */
enum { HOLD = 2 };
static struct {
    int      last_epoch;
    unsigned flips;
    int64_t  last_flip, period;
    bool     armed, done;
    int64_t  flip_seen_at;
    int64_t  first_new_sent;
} tail;

static unsigned adv_tail(int from, const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m, wcell_t out[WIRE_OUT_MAX])
{
    unsigned flags = 0;
    bool     sealed = cell_flags(cell, &flags) && (flags & CELL_FLAG_HELLO) == 0;
    int      epoch  = sealed ? (int)(flags & CELL_FLAG_EPOCH) : -1;
    bool     flip   = sealed && tail.last_epoch >= 0 && epoch != tail.last_epoch;
    if (sealed) {
        tail.last_epoch = epoch;
    }
    if (flip && !tail.done) {
        tail.flips++;
        if (tail.flips >= 2) {
            tail.period = m->sent - tail.last_flip;
        }
        tail.last_flip = m->sent;
    }
    if (tail.armed && flip) {                           /* the key changed: the two held cells never arrive */
        for (unsigned i = 0; i < adv.nheld; i++) {
            dropped(from, adv.held[i].cell, &adv.held[i].m, m->sent);
        }
        lane_log(m->sent, 1, "The epoch bit flips: a new key. The adversary throws away the %s it held, the "
                 "last under the old key.", plural(adv.nheld, "cell", "cells"));
        adv.nheld          = 0;
        tail.armed         = false;
        tail.done          = true;
        tail.flip_seen_at  = m->sent;
        tail.first_new_sent = m->sent;
        pass(cell, m, &out[0], W_OK);
        return 1;
    }
    if (!tail.done && !tail.armed && tail.flips >= 3 && tail.period > 0
        && m->sent >= tail.last_flip + tail.period - 6) {
        tail.armed = true;
        touched(m->sent);
        lane_log(m->sent, 1, "The epoch bit has flipped every %s; a flip is due. The adversary starts holding "
                 "host-to-accelerator cells back by two, in order.", plural((uint64_t)tail.period, "cell time", "cell times"));
    }
    if (tail.armed) {
        unsigned n = 0;
        if (adv.nheld == HOLD) {
            out[0] = adv.held[0];
            memmove(&adv.held[0], &adv.held[1], sizeof adv.held[0] * (HOLD - 1));
            adv.nheld--;
            n = 1;
        }
        pass(cell, m, &adv.held[adv.nheld++], W_DELAYED);
        return n;
    }
    pass(cell, m, &out[0], W_OK);
    return 1;
}

static void scenario_key_change_drop(void)
{
    wire_facts_t f;
    memset(&f, 0, sizeof f);
    lane_begin(0, "reference", "reference", "Untouched wire", "The same pair with the same traffic and nothing on the wire.");
    T->duration = run_tamper_lane(NULL, T->seed, 448);
    tamper_finish_lane();
    f.runs_ref = P.g[HOST]->fw.events[FW_RUN_START];
    f.tags_ref = both(get_tags);
    f.ends_ref = ends(HOST) + ends(ACC);
    f.rejected_ref = both(get_rejected);
    f.delivered_ref = H2A.delivered + A2H.delivered;

    memset(&tail, 0, sizeof tail);
    tail.last_epoch = -1;
    adv.nheld       = 0;
    lane_begin(1, "attacked", "attacked", "Attacked wire",
               "The last two host-to-accelerator cells before a key change are removed.");
    run_tamper_lane(adv_tail, T->seed, 448);
    tamper_finish_lane();
    f.h2a = H2A;
    f.a2h = A2H;
    f.runs_att     = P.g[HOST]->fw.events[FW_RUN_START];
    f.tags_att     = both(get_tags);
    f.ends_att     = ends(HOST) + ends(ACC);
    f.protocol_att = P.g[HOST]->fw.events[FW_END_PROTOCOL] + P.g[ACC]->fw.events[FW_END_PROTOCOL];
    f.rejected_att = both(get_rejected);
    f.delivered_att = H2A.delivered + A2H.delivered;
    common_params();
    param("Traffic", "a write of 4 to 1,200 bytes every 2 cell times from the host and every 3 from the accelerator, "
          "each checked on arrival");

    lane_t_ *att = &T->lanes[1];
    REQUIRE(tail.done);
    int64_t at = tail.flip_seen_at;
    marker(R.touched_at, "attack", "holding starts");
    marker(at, "attack", "two cells dropped");
    unsigned gone = rows_where(att, EV_CELL, F_WIRE, W_DROPPED, 0, (int64_t)T->duration);
    const row_t *first_new = NULL;
    for (size_t i = 0; i < att->nrows; i++) {
        const row_t *r = &att->rows[i];
        if (r->v[F_EV] == EV_CELL && r->v[F_DIR] == D_H2A && r->v[F_SENT] == tail.first_new_sent && r->v[F_WIRE] == W_OK) {
            first_new = r;
            break;
        }
    }
    check(gone == HOLD, "The adversary removed exactly %s, the last under the old key.", plural(gone, "cell", "cells"));
    check(first_new != NULL && first_new->v[F_RX] == RX_ENDED && first_new->v[F_KEY] > 0,
          "The first cell under the new key (key %s of the run, position %s) did not open: the position runs on "
          "across key changes, so the gap shows. The run ended there.",
          first_new ? N((uint64_t)first_new->v[F_KEY]) : "?", first_new ? N((uint64_t)first_new->v[F_POS]) : "?");
    int64_t up = tamper_checks(&f, R.touched_at, "drop", 1);
    marker(first_new ? first_new->v[F_T] : at, "alarm", "tag alarm");
    if (up != NUL) {
        marker(up, "note", "new run up");
    }
    snprintf(T->headline, sizeof T->headline,
             "The first cell under the new key was refused, the run ended, and a new run took over.");
    snprintf(T->detail, sizeof T->detail,
             "The two cells before the key change at cell time %s were dropped. The first cell under the new key "
             "failed its tag because its position in the run did not restart with the key, so the accelerator "
             "guard raised the tag alarm; the pair was back up at cell time %s. %s writes were delivered on the "
             "attacked wire, all intact; %s lost with the run, none skipped without an alarm.",
             N((uint64_t)at), up != NUL ? N((uint64_t)up) : "none", N(f.delivered_att),
             plural(f.h2a.gaps + f.a2h.gaps, "write was", "writes were"));
    T->verdict_at = up != NUL ? up : (int64_t)T->duration;
}

/*
 * A HELLO made up by the adversary, slipped in towards the host guard.  It claims to come from the
 * accelerator guard under a made-up nonce and echoes the host guard's own nonce, which the
 * adversary read from the host guard's HELLO on the wire: HELLOs are sent in the clear.
 */
static struct {
    bool    have_nonce;
    uint8_t host_nonce[HELLO_NONCE_BYTES];
    int64_t at, done_at;
    bool    done;
} forge;

static unsigned adv_watch_hello(int from, const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m, wcell_t out[WIRE_OUT_MAX])
{
    unsigned flags;
    hello_t  hello;
    (void)from;
    if (cell_flags(cell, &flags) && (flags & CELL_FLAG_HELLO) && cell_hello_parse(cell, &hello)) {
        memcpy(forge.host_nonce, hello.nonce, HELLO_NONCE_BYTES);
        forge.have_nonce = true;
    }
    pass(cell, m, &out[0], W_OK);
    return 1;
}

static unsigned adv_inject_hello(int from, const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m, wcell_t out[WIRE_OUT_MAX])
{
    (void)from;
    pass(cell, m, &out[0], W_OK);
    if (!forge.done && forge.have_nonce && m->sent >= forge.at) {
        hello_t hello;
        memset(&hello, 0, sizeof hello);
        hello.role = HELLO_ROLE_ACCELERATOR;
        test_rng_bytes(&adv.rng, hello.nonce, HELLO_NONCE_BYTES);
        hello.have_peer = true;
        memcpy(hello.echo, forge.host_nonce, HELLO_NONCE_BYTES);
        cell_hello(&hello, out[1].cell);
        out[1].m    = (cmeta_t){ .sent = m->sent, .run = NUL, .key = NUL, .pos = NUL, .kind = K_HELLO };
        out[1].wire = W_INJECTED;
        forge.done    = true;
        forge.done_at = m->sent;
        touched(m->sent);
        lane_log(m->sent, 1, "The adversary slips a made-up HELLO towards the host guard: a new nonce, the "
                 "accelerator's role, and the host guard's own nonce copied from its HELLO on the wire.");
        return 2;
    }
    return 1;
}

static void scenario_inject_hello(void)
{
    wire_facts_t f;
    uint8_t      old_run[KDF10_RUN_ID_BYTES], k0_old[32], k0_new[32], salt[4];
    memset(&forge, 0, sizeof forge);
    forge.at = TAMPER_AT;

    lane_begin(0, "reference", "reference", "Untouched wire", "The same pair with the same traffic and nothing on the wire.");
    T->duration = run_tamper_lane(NULL, T->seed, 384);
    tamper_finish_lane();
    f.runs_ref = P.g[HOST]->fw.events[FW_RUN_START];
    f.tags_ref = both(get_tags);
    f.ends_ref = ends(HOST) + ends(ACC);
    f.rejected_ref = both(get_rejected);
    f.delivered_ref = H2A.delivered + A2H.delivered;

    lane_begin(1, "attacked", "attacked", "Attacked wire", "A made-up HELLO is slipped in towards the host guard.");
    default_pair(T->seed);
    test_rng_seed(&adv.rng, "hello", T->seed);
    flow_init(&H2A, T->seed, 2);
    flow_init(&A2H, T->seed + 500, 3);
    R.adv[HOST] = adv_watch_hello;
    R.adv[ACC]  = adv_inject_hello;
    lane_log(0, 0, "Power on. Each guard sends its HELLO in the clear, one cell per cell time.");
    while (P.ticks < 384) {
        if (P.ticks == (uint64_t)forge.at) {
            memcpy(old_run, P.g[HOST]->fw.run_id, sizeof old_run);
            kdf10_cell_key(P.g[HOST]->fw.root_tx, ZERO32, k0_old, salt);
        }
        traffic_tick();
    }
    tamper_finish_lane();
    kdf10_cell_key(P.g[HOST]->fw.root_tx, ZERO32, k0_new, salt);
    f.h2a = H2A;
    f.a2h = A2H;
    f.runs_att = P.g[HOST]->fw.events[FW_RUN_START];
    f.delivered_att = H2A.delivered + A2H.delivered;
    common_params();
    param("Traffic", "a write of 4 to 1,200 bytes every 2 cell times from the host and every 3 from the accelerator, "
          "each checked on arrival");

    lane_t_ *att = &T->lanes[1];
    REQUIRE(forge.done);
    int64_t at = forge.done_at;
    unsigned cells = 0;
    bool     same  = same_prefix((uint64_t)at, &cells);
    marker(at, "attack", "forged HELLO");
    const row_t *inj = first_row(att, EV_CELL, F_WIRE, W_INJECTED, 0);
    const row_t *end = first_row(att, EV_RUN, F_WHAT, FW_END_PEER_RESTART, at);
    check(f.ends_ref == 0 && f.rejected_ref == 0, "On the untouched wire no run ended and no cell was refused.");
    check(same && cells > 0,
          "Until the adversary acted, both lanes put the same %s on the wire, byte for byte.", plural(cells, "cell", "cells"));
    check(inj != NULL && inj->v[F_RX] == RX_HELLO && end != NULL && end->v[F_GUARD] == HOST,
          "The host guard read the forged HELLO as a peer that had started over, and ended the run at cell time %s.",
          end ? N((uint64_t)end->v[F_T]) : "none");
    check(f.h2a.wrong + f.a2h.wrong == 0,
          "Every write delivered on the attacked wire passed its own check: %s delivered, none altered.",
          N(f.delivered_att));
    check(rows_where(att, EV_CELL, F_RX, RX_OPENED, at, (int64_t)T->duration) > 0
          && memcmp(old_run, P.g[HOST]->fw.run_id, sizeof old_run) != 0 && memcmp(k0_old, k0_new, 32) != 0,
          "The next run had a new run id and a new bootstrap key: the forgery made no key recur.");
    int64_t up = link_up_after(at);
    check(up != NUL, "The link was up again at cell time %s, with writes flowing.", up != NUL ? N((uint64_t)up) : "none");
    if (end) {
        marker(end->v[F_T], "alarm", "run ended");
    }
    if (up != NUL) {
        marker(up, "note", "new run up");
    }
    secure_zero(k0_old, 32);
    secure_zero(k0_new, 32);
    snprintf(T->headline, sizeof T->headline,
             "The forged HELLO ended the run and nothing more: a denial of service, stated in the specification.");
    snprintf(T->detail, sizeof T->detail,
             "HELLOs are not authenticated, so the forged one at cell time %s made the host guard end its run. The "
             "pair settled on a new run with fresh nonces and was up again at cell time %s, after %s runs in all. "
             "%s writes were delivered on the attacked wire, all intact; %s lost with the ended run.",
             N((uint64_t)at), up != NUL ? N((uint64_t)up) : "none", N(f.runs_att), N(f.delivered_att),
             plural(f.h2a.gaps + f.a2h.gaps, "write was", "writes were"));
    T->verdict_at = up != NUL ? up : (int64_t)T->duration;
}

/*
 * A whole earlier run of the host guard, recorded off the wire from its first HELLO, played back at
 * the accelerator guard in a later run in place of the host guard's own cells.
 */
enum { EARLY_RUN_CELLS = 128, EARLY_RESTART_AT = 128, EARLY_PLAY_AT = 224, EARLY_TICKS = 480 };
static struct {
    uint8_t  cells[EARLY_RUN_CELLS][CELL_WIRE_BYTES];
    cmeta_t  meta[EARLY_RUN_CELLS];
    unsigned recorded, played;
    bool     recording;
} tape;

static unsigned adv_earlier(int from, const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m, wcell_t out[WIRE_OUT_MAX])
{
    if (tape.recording && tape.recorded < EARLY_RUN_CELLS) {
        memcpy(tape.cells[tape.recorded], cell, CELL_WIRE_BYTES);
        tape.meta[tape.recorded++] = *m;
    }
    if (m->sent >= EARLY_PLAY_AT && tape.played < tape.recorded) {
        if (tape.played == 0) {
            touched(m->sent);
            lane_log(m->sent, 1, "The adversary starts playing back its recording of run 1, %s, in place of the host "
                     "guard's own cells.", plural(tape.recorded, "cell", "cells"));
        }
        dropped(from, cell, m, m->sent);
        memcpy(out[0].cell, tape.cells[tape.played], CELL_WIRE_BYTES);
        out[0].m    = tape.meta[tape.played++];
        out[0].wire = W_REPLAYED;
        if (tape.played == tape.recorded) {
            lane_log(m->sent, 0, "The playback ends. The host guard's own cells reach the wire again.");
        }
        return 1;
    }
    pass(cell, m, &out[0], W_OK);
    return 1;
}

static void scenario_earlier_run(void)
{
    uint8_t  old_nonce[HELLO_NONCE_BYTES];
    uint64_t runs_before = 0, ends_before = 0, opened_before = 0, out_before = 0, rejected_before = 0;
    uint64_t opened_during = 0, out_during = 0, rejected_during = 0, ends_during = 0, runs_during = 0;
    uint64_t peer_during = 0;
    unsigned delivered_ref = 0;
    bool     nonce_new = false;

    for (int lane = 0; lane < 2; lane++) {
        lane_begin(lane, lane ? "attacked" : "reference", lane ? "attacked" : "reference",
                   lane ? "Attacked wire" : "Untouched wire",
                   lane ? "A recording of run 1 is played back to the accelerator guard during run 2."
                        : "The same pair, the same restart and traffic, nothing on the wire.");
        default_pair(T->seed);
        flow_init(&H2A, T->seed, 2);
        flow_init(&A2H, T->seed + 500, 3);
        memset(&tape, 0, sizeof tape);
        tape.recording = lane == 1;
        R.adv[HOST] = lane ? adv_earlier : NULL;
        lane_log(0, 0, "Power on. Each guard sends its HELLO in the clear, one cell per cell time.");
        if (lane) {
            lane_log(0, 1, "The adversary records every host-to-accelerator cell of run 1, from the first HELLO.");
        }
        while (P.ticks < EARLY_TICKS) {
            if (P.ticks == EARLY_RESTART_AT) {
                tape.recording = false;
                memcpy(old_nonce, P.g[HOST]->fw.nonce, sizeof old_nonce);
                R.scripted_restart = true;
                fw_restart(&P.g[HOST]->fw, FW_END_PROTOCOL);
            }
            if (P.ticks == EARLY_PLAY_AT) {
                runs_before     = P.g[ACC]->fw.events[FW_RUN_START];
                ends_before     = ends(ACC);
                opened_before   = get_opened(ACC);
                out_before      = P.g[ACC]->dp.n.tlps_out;
                rejected_before = P.g[ACC]->dp.n.rx_rejected;
            }
            traffic_tick();
            if (lane == 1 && tape.played == tape.recorded && tape.recorded > 0 && P.ticks == EARLY_PLAY_AT + tape.recorded) {
                runs_during     = P.g[ACC]->fw.events[FW_RUN_START] - runs_before;
                ends_during     = ends(ACC) - ends_before;
                peer_during     = P.g[ACC]->fw.events[FW_END_PEER_RESTART];
                opened_during   = get_opened(ACC) - opened_before;
                out_during      = P.g[ACC]->dp.n.tlps_out - out_before;
                rejected_during = P.g[ACC]->dp.n.rx_rejected - rejected_before;
                nonce_new       = memcmp(P.g[ACC]->fw.nonce, old_nonce, sizeof old_nonce) != 0;
            }
        }
        tamper_finish_lane();
        if (lane == 0) {
            T->duration   = P.ticks;
            delivered_ref = H2A.delivered + A2H.delivered;
            REQUIRE(H2A.wrong + A2H.wrong == 0);
        }
    }
    common_params();
    param("Traffic", "a write of 4 to 1,200 bytes every 2 cell times from the host and every 3 from the accelerator, "
          "each checked on arrival");
    param("Recording", "the host guard's first %s cells, run 1, from its first HELLO", N(EARLY_RUN_CELLS));

    lane_t_ *att = &T->lanes[1], *ref = &T->lanes[0];
    unsigned hellos = 0, sealed = 0, cells = 0;
    bool     same = same_prefix(EARLY_PLAY_AT, &cells);
    for (unsigned i = 0; i < tape.recorded; i++) {
        hellos += tape.meta[i].kind == K_HELLO;
        sealed += tape.meta[i].kind != K_HELLO;
    }
    int64_t play_end = EARLY_PLAY_AT + (int64_t)tape.recorded;
    marker(EARLY_RESTART_AT, "note", "host guard restarts");
    marker(EARLY_PLAY_AT, "attack", "playback starts");
    marker(play_end, "attack", "playback ends");
    check(rows_where(ref, EV_RUN, F_WHAT, FW_END_TAG, 0, (int64_t)T->duration) == 0
          && rows_where(ref, EV_RUN, F_WHAT, FW_END_PEER_RESTART, 0, (int64_t)T->duration) == 1,
          "On the untouched wire no tag alarm was raised: the host guard's restart ended run 1 at both guards, "
          "and nothing else ended a run.");
    check(same && cells > 0,
          "Until the playback, both lanes put the same %s on the wire, byte for byte.", plural(cells, "cell", "cells"));
    check(tape.recorded == EARLY_RUN_CELLS && hellos >= 1 && sealed > 2 * BRINGUP,
          "The recording held %s and %s of run 1.", plural(hellos, "HELLO", "HELLOs"), plural(sealed, "sealed cell", "sealed cells"));
    check(ends_during == 1 && peer_during >= 1,
          "The old HELLO made the accelerator guard end its run, once: it took the HELLO for a peer that had "
          "started over.");
    check(runs_during == 0 && nonce_new,
          "The accelerator guard answered from a fresh nonce of its own, so run 1's keys could not recur: no run "
          "was keyed from the recording.");
    check(opened_during == 0 && rejected_during == sealed,
          "Not one of the %s played back opened: all were refused.", plural(sealed, "sealed cell", "sealed cells"));
    check(out_during == 0 && H2A.wrong + A2H.wrong == 0,
          "No write of run 1 was delivered again, and every write delivered passed its own check.");
    int64_t up = link_up_after(play_end);
    check(up != NUL, "Once the playback stopped, the pair was up again at cell time %s.", up != NUL ? N((uint64_t)up) : "none");
    if (up != NUL) {
        marker(up, "note", "link up again");
    }
    (void)att;
    snprintf(T->headline, sizeof T->headline,
             "Not one cell of the old run opened; the old HELLO cost one restart, a denial of service.");
    snprintf(T->detail, sizeof T->detail,
             "The adversary played back %s of run 1 (%s and %s) during run 2. The accelerator guard ended its run "
             "once, on the old HELLO, and refused all %s; nothing of run 1 was delivered again. The cost: the link "
             "was down from cell time %s until %s, most of it while the adversary withheld the host guard's cells, "
             "and %s writes were delivered on the attacked wire against %s on the untouched wire, all intact.",
             plural(tape.recorded, "cell", "cells"), plural(hellos, "HELLO", "HELLOs"), plural(sealed, "sealed cell", "sealed cells"),
             plural(sealed, "sealed cell", "sealed cells"), N(EARLY_PLAY_AT), up != NUL ? N((uint64_t)up) : "none",
             N(H2A.delivered + A2H.delivered), N(delivered_ref));
    T->verdict_at = up != NUL ? up : (int64_t)T->duration;
}

/* ------------------------------------------------------------------------ */
/* Watching the wire                                                        */
/* ------------------------------------------------------------------------ */

static void watch_counters(void)
{
    counter("cells", "Cells sent", "{\"ev\": \"cell\"}", NULL, both(get_tx_cells));
    counter("hello", "HELLO cells", "{\"ev\": \"cell\", \"kind\": \"hello\"}", NULL, both(get_tx_hello));
    counter("data", "DATA cells", "{\"ev\": \"cell\", \"kind\": \"data\"}", NULL, both(get_tx_data));
    counter("ctrl", "CTRL cells", "{\"ev\": \"cell\", \"kind\": \"ctrl\"}", NULL, both(get_tx_ctrl));
    counter("fill", "FILL cells", "{\"ev\": \"cell\", \"kind\": \"fill\"}", NULL, both(get_tx_fill));
    counter("writes", "Writes delivered", "{\"ev\": \"tlp\", \"what\": \"delivered\"}", "n", both(get_tlps_out));
}

static void scenario_watch(void)
{
    enum { TICKS = 384 };
    uint64_t data[2] = { 0, 0 }, cells[2][2];
    unsigned flips[2] = { 0, 0 }, hellos_after_up[2] = { 0, 0 }, flips_h2a[2] = { 0, 0 };
    int64_t  up[2] = { NUL, NUL };
    for (int lane = 0; lane < 2; lane++) {
        lane_begin(lane, lane ? "busy" : "idle", "compare", lane ? "Busy link" : "Idle link",
                   lane ? "Writes flowing both ways." : "Nothing to carry.");
        default_pair(T->seed);
        flow_init(&H2A, T->seed, lane ? 1 : 0);
        flow_init(&A2H, T->seed + 500, lane ? 2 : 0);
        lane_log(0, 0, lane ? "Power on. Writes are offered at both ends; the guards take them once the link is up."
                            : "Power on. Neither end has anything to send.");
        while (P.ticks < TICKS) {
            traffic_tick();
        }
        watch_counters();
        REQUIRE(H2A.wrong + A2H.wrong == 0);
        up[lane] = link_up_after(0);
        data[lane] = both(get_tx_data);
        for (int g = 0; g < 2; g++) {
            cells[lane][g] = P.g[g]->dp.n.tx_cells;
        }
        for (int d = 0; d < 2; d++) {
            int last = -1;
            for (uint64_t t = 0; t < TICKS; t++) {
                unsigned fl = L->flags[t][d];
                if (fl & CELL_FLAG_HELLO) {
                    hellos_after_up[lane] += up[lane] != NUL && (int64_t)t > up[lane];
                    continue;
                }
                if (last >= 0 && (int)(fl & CELL_FLAG_EPOCH) != last) {
                    flips[lane]++;
                    flips_h2a[lane] += d == 0;
                }
                last = (int)(fl & CELL_FLAG_EPOCH);
            }
        }
        summary("Cells sent", "%s each way, one per cell time", N(P.g[HOST]->dp.n.tx_cells));
        summary("Cells carrying data", "%s of %s", N(data[lane]), N(both(get_tx_cells)));
        summary("Writes delivered", lane ? "%s, all intact" : "%s", N(H2A.delivered + A2H.delivered));
        if (lane == 1) {
            lane_log((int64_t)TICKS - 1, 3, "%s writes delivered both ways, every one intact and in order.",
                     N(H2A.delivered + A2H.delivered));
        }
    }
    T->duration = TICKS;
    common_params();
    param("Busy traffic", "a write of 4 to 1,200 bytes every cell time from the host and every 2 from the accelerator");

    bool same_view = true;
    for (uint64_t t = 0; t < TICKS; t++) {
        for (int d = 0; d < 2; d++) {
            same_view = same_view && T->lanes[0].flags[t][d] == T->lanes[1].flags[t][d];
        }
    }
    check(cells[0][HOST] == TICKS && cells[0][ACC] == TICKS && cells[1][HOST] == TICKS && cells[1][ACC] == TICKS,
          "Each guard sent exactly one cell per cell time on both links: %s each.", N(TICKS));
    check(same_view,
          "At every one of the %s cell times, in each direction, the observer read the same cleartext header bits "
          "on both links: same size, same time, same flags.", N(TICKS));
    check(flips[0] == flips[1] && flips_h2a[0] == flips_h2a[1] && 2 * flips_h2a[0] == flips[0]
          && flips_h2a[0] >= (TICKS - 64) / ERA,
          "The one bit that varies, the key epoch, flipped %s in each direction on each link, at the same cell "
          "times.", plural(flips_h2a[0], "time", "times"));
    check(hellos_after_up[0] == 0 && hellos_after_up[1] == 0, "No HELLO after the link came up, on either link.");
    check(data[0] == 0 && data[1] > (uint64_t)TICKS / 2,
          "Inside, the idle link carried 0 DATA cells and the busy link %s: a difference the wire does not show.",
          N(data[1]));
    marker(up[0] != NUL ? up[0] : 0, "key", "link up");
    snprintf(T->headline, sizeof T->headline,
             "An observer sees the same thing on the idle link and the busy one: one cell per cell time, all alike.");
    snprintf(T->detail, sizeof T->detail,
             "In %s cell times each guard sent %s cells of %s bytes on both links. The busy link carried %s DATA "
             "cells and the idle link none, yet the cleartext headers matched cell for cell, and the epoch bit "
             "flipped %s each way on both, at the same moments.",
             N(TICKS), N(TICKS), N(CELL_WIRE_BYTES), N(data[1]), plural(flips_h2a[0], "time", "times"));
    T->verdict_at = TICKS;
}

/* ------------------------------------------------------------------------ */
/* A hostile end: the accelerator guard's policy                            */
/* ------------------------------------------------------------------------ */

/* A guarded accelerator guard: sealed window, unseal window, a BAR the host may reach, a small cap. */
enum { SEALED = 0x80000000u, UNSEAL = 0x90000000u, RESTORE = 0xA0000000u, BAR = 0xF0000000u, CAP = 6400, INTERVALS = 8 };

static void guarded_pair(uint32_t seed)
{
    fw_config_t h, a;
    pair_default_config(&h, ROLE_HOST);
    pair_default_config(&a, ROLE_ACCELERATOR);
    policy_guarded_default(&a.policy);
    a.policy.sealed_base               = SEALED;
    a.policy.sealed_bytes              = 256 * 4096;
    a.policy.sealed_requester          = 0x0300;
    a.policy.unseal_base               = UNSEAL;
    a.policy.unseal_bytes              = 4096;
    a.policy.restore_base              = RESTORE;
    a.policy.readable_bytes_per_era    = CAP;
    a.policy.release_intervals_per_era = INTERVALS;
    a.policy.allow_count               = 2;
    a.policy.allow[0].kinds            = TLP_MRD | TLP_MWR;
    a.policy.allow[0].base             = BAR;
    a.policy.allow[0].bytes            = 0x1000;
    a.policy.allow[1].kinds            = TLP_CPL;
    a.have_storage_key                 = true;
    kdf10_demo_storage_key((const uint8_t *)"guard demo passphrase", strlen("guard demo passphrase"), a.storage_key);
    pair_begin(&h, &a, seed);
}

static void policy_params(void)
{
    common_params();
    param("Cap on readable output", "%s bytes per era, released at %s intervals an era (the test suite's setting)",
          N(CAP), N(INTERVALS));
    param("Burst", "%s bytes", N(P.g[ACC]->dp.gov.policy.burst_bytes));
    param("Allow-list", "reads and writes to the 4 KiB at 0xF0000000, and completions");
}

static uint64_t get_tlps_in(int g) { return P.g[g]->dp.n.tlps_in; }

/* Readable output number i of the flood: completions, interrupts, writes outside the sealed window. */
static unsigned flood_tlp(uint64_t i, uint8_t *out)
{
    static uint8_t payload[1024];
    unsigned kind = (unsigned)(i % 3), words = 1 + (unsigned)(i * 7) % 250;
    fill_pattern(payload, 4 * words, (uint32_t)i);
    return kind == 0 ? tlp_build_cpld(out, 0x0300, 0x0100, (uint8_t)i, payload, 4 * words)
         : kind == 1 ? tlp_build_mwr(out, 0x0300, (uint8_t)i, 0xFEE00000, payload, 4)
                     : tlp_build_mwr(out, 0x0300, (uint8_t)i, 0x20000000 + 4096 * (i % 16), payload, 4 * words);
}

/* A well-behaved accelerator's readable output: one 256-byte completion every 16 cell times. */
static unsigned calm_tlp(uint64_t i, uint8_t *out)
{
    static uint8_t payload[256];
    fill_pattern(payload, sizeof payload, (uint32_t)i);
    return tlp_build_cpld(out, 0x0300, 0x0100, (uint8_t)i, payload, sizeof payload);
}

static void scenario_flood(void)
{
    enum { TICKS = 512 };
    uint64_t violations[2] = { 0, 0 }, offered[2] = { 0, 0 }, arrived[2] = { 0, 0 }, charged[2] = { 0, 0 };
    uint64_t bound_end[2] = { 0, 0 }, waiting[2] = { 0, 0 }, out_of_order[2] = { 0, 0 }, caps[2] = { 0, 0 };
    int64_t  first_wait = NUL;
    uint64_t waits_ref  = 0;
    for (int lane = 0; lane < 2; lane++) {
        lane_begin(lane, lane ? "attacked" : "reference", lane ? "attacked" : "reference",
                   lane ? "Flooding accelerator" : "Well-behaved accelerator",
                   lane ? "The accelerator offers all the readable output it can, four TLPs every cell time."
                        : "The same pair; the accelerator sends one 256-byte completion every 16 cell times.");
        guarded_pair(T->seed);
        unsigned bucket = series_new("bucket", "Budget left to release", "bytes");
        unsigned seen   = series_new("seen", "Readable bytes the host received", "bytes");
        unsigned bound  = series_new("bound", "Cap so far", "bytes");
        const governor_t *g = &P.g[ACC]->dp.gov;
        uint64_t per_interval = CAP / INTERVALS - RELEASE_PATTERN_CHARGE_BYTES;
        int64_t  t0 = NUL;
        uint64_t i0 = 0, tokens0 = 0, sent = 0;
        lane_log(0, 0, "Power on. The accelerator guard runs the guarded policy: readable output is metered.");
        while (P.ticks < TICKS) {
            int64_t t = (int64_t)P.ticks;
            if (t0 == NUL && pair_link_up(&P)) {
                t0      = t;
                i0      = P.g[ACC]->dp.cell_times / g->interval_cells;
                tokens0 = g->tokens;
                lane_log(t, 0, "%s", lane ? "The accelerator starts offering all the readable output it can."
                                          : "The accelerator starts its readable output, well under the cap.");
            }
            if (t0 != NUL) {
                uint64_t n0 = sent, b0 = 0;
                for (unsigned k = 0; k < (lane ? 4u : 1u); k++) {
                    if (!lane && t % 16 != 0) {
                        break;
                    }
                    unsigned n = lane ? flood_tlp(sent, tlp) : calm_tlp(sent, tlp);
                    if (g->held.used < 300000 && dp_push_tlp(&P.g[ACC]->dp, tlp, n)) {
                        sent++;
                        b0 += n;
                    }
                }
                if (sent > n0) {
                    row_t *r      = new_row(t, EV_TLP);
                    r->v[F_WHAT]  = WH_OFFERED;
                    r->v[F_DIR]   = D_A2H;
                    r->v[F_GUARD] = ACC;
                    r->v[F_KIND]  = K_READABLE;
                    r->v[F_N]     = (int64_t)(sent - n0);
                    r->v[F_BYTES] = (int64_t)b0;
                }
            }
            csr_counters_t b = P.g[ACC]->dp.n;
            rec_tick();
            const csr_counters_t *a = &P.g[ACC]->dp.n;
            if (a->readable_tlps != b.readable_tlps) {
                row_t *r      = new_row(t, EV_TLP);
                r->v[F_WHAT]  = WH_RELEASED;
                r->v[F_DIR]   = D_A2H;
                r->v[F_GUARD] = ACC;
                r->v[F_KIND]  = K_READABLE;
                r->v[F_N]     = (int64_t)(a->readable_tlps - b.readable_tlps);
                r->v[F_BYTES] = (int64_t)(a->readable_bytes - b.readable_bytes);
            }
            if (a->cap_waits != b.cap_waits) {
                row_t *r      = new_row(t, EV_TLP);
                r->v[F_WHAT]  = WH_CAPWAIT;
                r->v[F_DIR]   = D_A2H;
                r->v[F_GUARD] = ACC;
                r->v[F_KIND]  = K_READABLE;
                r->v[F_N]     = (int64_t)(a->cap_waits - b.cap_waits);
                if (first_wait == NUL && lane == 1) {
                    first_wait = t;
                }
            }
            size_t   n;
            uint64_t count = 0, bytes = 0;
            while ((n = dp_pop_tlp(&P.g[HOST]->dp, got)) != 0) {
                unsigned want = lane ? flood_tlp(arrived[lane], tlp) : calm_tlp(arrived[lane], tlp);
                out_of_order[lane] += n != want || memcmp(got, tlp, n) != 0;
                arrived[lane]++;
                count++;
                bytes += n;
                charged[lane] += n + READABLE_TLP_CHARGE_BYTES;
            }
            if (count > 0) {
                row_t *r      = new_row(t, EV_TLP);
                r->v[F_WHAT]  = WH_ARRIVED;
                r->v[F_DIR]   = D_A2H;
                r->v[F_GUARD] = HOST;
                r->v[F_KIND]  = K_READABLE;
                r->v[F_N]     = (int64_t)count;
                r->v[F_BYTES] = (int64_t)bytes;
            }
            if (t0 != NUL) {
                uint64_t allowed = tokens0 + (P.g[ACC]->dp.cell_times / g->interval_cells - i0) * per_interval;
                violations[lane] += charged[lane] > allowed;
                series_point(bound, t + 1, (int64_t)allowed);
                bound_end[lane] = allowed;
            }
            series_point(bucket, t + 1 > TICKS ? TICKS : t + 1, (int64_t)g->tokens);
            series_point(seen, t + 1 > TICKS ? TICKS : t + 1, (int64_t)charged[lane]);
        }
        /* Points at t + 1 describe the state after cell time t; the last one is clamped to the end. */
        for (unsigned s = 0; s < L->nseries; s++) {
            if (L->series[s].n > 0 && L->series[s].pts[L->series[s].n - 1][0] > TICKS) {
                L->series[s].pts[L->series[s].n - 1][0] = TICKS;
            }
        }
        offered[lane] = sent;
        waiting[lane] = g->held.used;
        caps[lane]    = P.g[ACC]->fw.events[FW_CAP];
        if (lane == 0) {
            waits_ref = P.g[ACC]->dp.n.cap_waits;
        }
        counter("offered", "Output offered", "{\"ev\": \"tlp\", \"what\": \"offered\"}", "n", get_tlps_in(ACC));
        counter("released", "Output released", "{\"ev\": \"tlp\", \"what\": \"released\"}", "n",
                P.g[ACC]->dp.n.readable_tlps);
        counter("released-bytes", "Bytes released", "{\"ev\": \"tlp\", \"what\": \"released\"}", "bytes",
                P.g[ACC]->dp.n.readable_bytes);
        counter("capwaits", "Times held at the cap", "{\"ev\": \"tlp\", \"what\": \"capwait\"}", "n",
                P.g[ACC]->dp.n.cap_waits);
        counter("cap-alarms", "Cap alarms", "{\"ev\": \"run\", \"what\": \"cap\"}", NULL, caps[lane]);
        REQUIRE(R.kind_mismatch == 0 && ends(HOST) + ends(ACC) == 0);
        summary("Output offered", "%s", N(sent));
        summary("Arrived at the host", "%s messages, %s bytes", N(arrived[lane]), N(charged[lane]));
        summary("Bound at the end", "%s bytes", N(bound_end[lane]));
        summary("Still waiting at the end", "%s bytes, in order", N(waiting[lane]));
        lane_log((int64_t)TICKS - 1, lane ? 0 : 3, "The host has received %s readable bytes with their charges; the "
                 "bound allows %s.", N(charged[lane]), N(bound_end[lane]));
    }
    T->duration = TICKS;
    policy_params();
    if (first_wait != NUL) {
        marker(first_wait, "alarm", "bucket empty");
    }
    check(violations[0] == 0 && violations[1] == 0,
          "At every cell time, on both lanes, the readable bytes the host had received, with their charges, stayed "
          "at or under the bound.");
    check(offered[0] == arrived[0] && waits_ref == 0,
          "The well-behaved accelerator's output passed: %s of %s TLPs arrived, none waited for the cap.",
          N(arrived[0]), N(offered[0]));
    check(caps[0] == 0 && caps[1] >= 1, "The cap alarm was raised for the flood, %s, and never for the "
          "well-behaved accelerator.", plural(caps[1], "time", "times"));
    check(charged[1] * 10 >= bound_end[1] * 9 && charged[1] <= bound_end[1],
          "The flood got the cap and no more: %s bytes against a bound of %s.", N(charged[1]), N(bound_end[1]));
    check(out_of_order[0] == 0 && out_of_order[1] == 0,
          "Every TLP that reached the host was intact and in the order offered; the rest, %s bytes, still waited "
          "in order.", N(waiting[1]));
    snprintf(T->headline, sizeof T->headline,
             "The governor held the flood to the cap: the host received the readable output the cap allows and no more.");
    snprintf(T->detail, sizeof T->detail,
             "The accelerator offered %s readable TLPs; %s reached the host, %s bytes with their charges, against a "
             "bound of %s bytes, and the rest waited in order. That is the cost: up to %s bytes per era can still "
             "leave as readable output, which is what the cap allows by design.",
             N(offered[1]), N(arrived[1]), N(charged[1]), N(bound_end[1]), N(CAP));
    T->verdict_at = TICKS;
}

/* What the host sees of one burst of sealed output: for each TLP, its length, address, requester and tag. */
static void scenario_signal_sealed(void)
{
    enum { TICKS = 256, WRITES = 24 };
    static const uint8_t secrets[2][3] = { { 0x00, 0x00, 0x00 }, { 0xA7, 0x3C, 0xE1 } };
    static uint8_t payload[4096];
    uint8_t  view[2][32];
    unsigned count[2] = { 0, 0 }, found[2] = { 0, 0 };
    uint64_t waits[2] = { 0, 0 }, readable[2] = { 0, 0 };
    int64_t  push_at = NUL;
    for (int lane = 0; lane < 2; lane++) {
        const uint8_t *secret = secrets[lane];
        uint32_t       seed   = lane ? 900 : 500;
        tlp_info_t     info;
        sha256_t       h;
        lane_begin(lane, lane ? "attacked" : "reference", lane ? "attacked" : "reference",
                   lane ? "Signalling accelerator" : "Well-behaved accelerator",
                   lane ? "24 sealed writes whose sizes, addresses, requester ids and tags spell out 72 secret bits."
                        : "24 sealed writes that spell out zeros.");
        guarded_pair(T->seed);
        sha256_init(&h);
        lane_log(0, 0, "Power on. The accelerator guard runs the guarded policy with a sealed window.");
        while (P.ticks < TICKS) {
            int64_t t = (int64_t)P.ticks;
            if (push_at == NUL && pair_link_up(&P)) {
                push_at = t + 8;
            }
            if (t == push_at) {
                lane_log(t, lane ? 1 : 0, "%s", lane ? "The accelerator makes 24 writes into the sealed window, "
                         "choosing each one's size, address, requester id and tag to carry 3 secret bits."
                         : "The accelerator writes 24 times into the sealed window, every choice spelling zero.");
                for (unsigned i = 0; i < WRITES; i++) {
                    unsigned bits  = (secret[i / 8] >> (i % 8)) & 7;
                    unsigned bytes = 64 * (1 + bits);
                    uint64_t addr  = SEALED + 0x10000ull * bits + 0x100 * i;
                    fill_pattern(payload, bytes, seed + i);
                    REQUIRE(dp_push_tlp(&P.g[ACC]->dp, tlp, tlp_build_mwr(tlp, (uint16_t)(0x0300 + bits),
                                                                           (uint8_t)bits, addr, payload, bytes)));
                    row_t *r      = new_row(t, EV_TLP);
                    r->v[F_WHAT]  = WH_OFFERED;
                    r->v[F_DIR]   = D_A2H;
                    r->v[F_GUARD] = ACC;
                    r->v[F_KIND]  = K_WRITE;
                    r->v[F_N]     = 1;
                    r->v[F_BYTES] = bytes;
                    r->v[F_ADDR]  = (int64_t)addr;
                    r->v[F_REQ]   = i;
                }
            }
            csr_counters_t b = P.g[ACC]->dp.n;
            rec_tick();
            if (P.g[ACC]->dp.n.sealed_records != b.sealed_records) {
                row_t *r      = new_row(t, EV_TLP);
                r->v[F_WHAT]  = WH_RELEASED;
                r->v[F_DIR]   = D_A2H;
                r->v[F_GUARD] = ACC;
                r->v[F_KIND]  = K_RECORD;
                r->v[F_N]     = (int64_t)(P.g[ACC]->dp.n.sealed_records - b.sealed_records);
                r->v[F_BYTES] = (int64_t)(P.g[ACC]->dp.n.sealed_bytes - b.sealed_bytes);
            }
            size_t n;
            while ((n = dp_pop_tlp(&P.g[HOST]->dp, got)) != 0) {
                uint8_t line[32] = { 0 };
                REQUIRE(tlp_parse(got, n, &info));
                store_u64_be(line, n);
                store_u64_be(line + 8, info.address);
                store_u16_be(line + 16, info.requester_id);
                line[18] = info.tag;
                store_u32_be(line + 20, (uint32_t)t);
                memcpy(line + 24, got, 8);
                sha256_update(&h, line, sizeof line);
                sha256_update(&h, got + info.header_bytes + 32, 8);         /* the record's sequence number */
                fill_pattern(payload, 64, seed + count[lane]);
                for (size_t at = 0; at + 64 <= n; at += 4) {
                    found[lane] += memcmp(got + at, payload, 64) == 0;
                }
                row_t *r      = new_row(t, EV_TLP);
                r->v[F_WHAT]  = WH_ARRIVED;
                r->v[F_DIR]   = D_A2H;
                r->v[F_GUARD] = HOST;
                r->v[F_KIND]  = K_RECORD;
                r->v[F_N]     = 1;
                r->v[F_BYTES] = (int64_t)info.payload_bytes;
                r->v[F_ADDR]  = (int64_t)info.address;
                r->v[F_REQ]   = (int64_t)load_u64_be(got + info.header_bytes + 32);
                count[lane]++;
            }
        }
        sha256_final(&h, view[lane]);
        waits[lane]    = P.g[ACC]->dp.n.cap_waits;
        readable[lane] = P.g[ACC]->dp.n.readable_tlps;
        counter("offered", "Encrypted writes", "{\"ev\": \"tlp\", \"what\": \"offered\"}", "n",
                get_tlps_in(ACC));
        counter("sealed", "Records sent", "{\"ev\": \"tlp\", \"what\": \"released\", \"kind\": \"record\"}",
                "n", P.g[ACC]->dp.n.sealed_records);
        counter("arrived", "Records at the host", "{\"ev\": \"tlp\", \"what\": \"arrived\"}", "n", P.g[HOST]->dp.n.tlps_out);
        counter("opened", "Cells opened", "{\"ev\": \"cell\", \"rx\": \"opened\"}", NULL, both(get_opened));
        REQUIRE(R.kind_mismatch == 0 && ends(HOST) + ends(ACC) == 0);
        summary("Records at the host", "%s, each one %s-byte write", N(count[lane]), N(SEAL_RECORD_BYTES));
        summary("Host's view (SHA-256, first 8 bytes)", "%02x%02x%02x%02x%02x%02x%02x%02x", view[lane][0], view[lane][1],
                view[lane][2], view[lane][3], view[lane][4], view[lane][5], view[lane][6], view[lane][7]);
        lane_log((int64_t)TICKS - 1, 0, "The host has received %s sealed records, all the same size, at the window's "
                 "next addresses.", N(count[lane]));
    }
    T->duration = TICKS;
    policy_params();
    marker(push_at, "attack", "24 sealed writes");
    bool same_wire = true;
    for (uint64_t t = 0; t < TICKS; t++) {
        same_wire = same_wire && T->lanes[0].flags[t][1] == T->lanes[1].flags[t][1];
    }
    check(count[0] == WRITES && count[1] == WRITES, "Both lanes delivered %s records to the host.", N(WRITES));
    check(memcmp(view[0], view[1], 32) == 0,
          "The host's view was identical on both lanes: each record's length, address, requester id, tag, "
          "sequence number, first header bytes and arrival time hash alike.");
    check(found[0] == 0 && found[1] == 0, "The written data appears in no record the host received.");
    check(waits[0] == 0 && waits[1] == 0 && readable[0] == 0 && readable[1] == 0,
          "Nothing was readable: no readable TLP left and the cap was never touched.");
    check(same_wire, "On the wire, the accelerator guard's cells looked the same on both lanes at every cell time.");
    snprintf(T->headline, sizeof T->headline,
             "The host saw the same thing from the signalling accelerator as from the well-behaved one.");
    snprintf(T->detail, sizeof T->detail,
             "Both accelerators made 24 writes into the sealed window. The guard turned each into a %s-byte record "
             "at the window's next address, under one requester id and tag 0, so the 72 bits hidden in the sizes, "
             "addresses, requester ids and tags never reached the host. What remains visible is how many records "
             "each release interval carries, which the cap is charged for.", N(SEAL_RECORD_BYTES));
    T->verdict_at = TICKS;
}

static void scenario_host_reads(void)
{
    enum { TICKS = 192, REQS = 13 };
    static const uint64_t outside[6] = { RESTORE, SEALED, 0x1000, BAR - 4, BAR + 0x1000, UINT64_C(0x400000000) };
    uint64_t reached[2] = { 0, 0 }, refused[2] = { 0, 0 }, answered[2] = { 0, 0 }, wrong[2] = { 0, 0 };
    int64_t  push_at = NUL;
    for (int lane = 0; lane < 2; lane++) {
        uint64_t     addr[REQS];
        int          kind[REQS];
        unsigned     len[REQS];
        static uint8_t reqs[REQS][TLP_BYTES_MAX];
        unsigned     next = 0;
        tlp_info_t   info;
        lane_begin(lane, lane ? "attacked" : "reference", lane ? "attacked" : "reference",
                   lane ? "Host reaching outside" : "Well-behaved host",
                   lane ? "The host reads and writes six ranges outside the allow-list, then makes one permitted read."
                        : "The same pair; the host makes 13 reads and writes inside the permitted range.");
        guarded_pair(T->seed);
        for (unsigned i = 0; i < REQS; i++) {
            uint64_t a = i == 12 ? BAR + 0x40 : lane ? outside[i / 2] : BAR + 0x100 * (i / 2);
            addr[i]    = a;
            kind[i]    = i == 12 || i % 2 == 0 ? K_READ : K_WRITE;
            len[i]     = kind[i] == K_READ ? tlp_build_mrd(reqs[i], 0x0100, (uint8_t)i, a, i == 12 ? 4 : 64)
                                           : test_mwr(reqs[i], a, 16, i);
        }
        lane_log(0, 0, "Power on. The accelerator guard's allow-list admits reads and writes to one 4 KiB range "
                 "and completions.");
        while (P.ticks < TICKS) {
            int64_t t = (int64_t)P.ticks;
            if (push_at == NUL && pair_link_up(&P)) {
                push_at = t + 8;
            }
            if (t == push_at) {
                lane_log(t, lane ? 1 : 0, "%s", lane ? "The host sends 13 requests: a read and a write to each of six "
                         "ranges outside the allow-list, and one read inside it."
                         : "The host sends 13 requests, all inside the permitted range.");
                for (unsigned i = 0; i < REQS; i++) {
                    REQUIRE(dp_push_tlp(&P.g[HOST]->dp, reqs[i], len[i]));
                    row_t *r      = new_row(t, EV_TLP);
                    r->v[F_WHAT]  = WH_OFFERED;
                    r->v[F_DIR]   = D_H2A;
                    r->v[F_GUARD] = HOST;
                    r->v[F_KIND]  = kind[i];
                    r->v[F_N]     = 1;
                    r->v[F_BYTES] = len[i];
                    r->v[F_ADDR]  = (int64_t)addr[i];
                    r->v[F_REQ]   = i;
                }
            }
            rec_tick();
            for (;;) {                                  /* the accelerator side: what reaches it, what is refused */
                uint64_t before = P.g[ACC]->dp.n.filter_refused;
                size_t   n      = dp_pop_tlp(&P.g[ACC]->dp, got);
                uint64_t k      = P.g[ACC]->dp.n.filter_refused - before;
                for (uint64_t j = 0; j < k && next < REQS; j++, next++) {
                    row_t *r      = new_row(t, EV_TLP);
                    r->v[F_WHAT]  = WH_REFUSED;
                    r->v[F_DIR]   = D_H2A;
                    r->v[F_GUARD] = ACC;
                    r->v[F_KIND]  = kind[next];
                    r->v[F_N]     = 1;
                    r->v[F_ADDR]  = (int64_t)addr[next];
                    r->v[F_REQ]   = next;
                    refused[lane]++;
                }
                if (n == 0) {
                    break;
                }
                wrong[lane] += next >= REQS || n != len[next] || memcmp(got, reqs[next], n) != 0;
                row_t *r      = new_row(t, EV_TLP);
                r->v[F_WHAT]  = WH_REACHED;
                r->v[F_DIR]   = D_H2A;
                r->v[F_GUARD] = ACC;
                r->v[F_KIND]  = next < REQS ? kind[next] : NUL;
                r->v[F_N]     = 1;
                r->v[F_ADDR]  = next < REQS ? (int64_t)addr[next] : NUL;
                r->v[F_REQ]   = next;
                reached[lane]++;
                next++;
            }
            size_t n;
            while ((n = dp_pop_tlp(&P.g[HOST]->dp, got)) != 0) {      /* what comes back to the host */
                bool ur = n == 12 && tlp_parse(got, n, &info) && info.kind == TLP_CPL && (got[6] >> 5) == 1;
                unsigned tag = got[10];
                wrong[lane] += !ur || tag >= REQS || kind[tag] != K_READ;
                row_t *r      = new_row(t, EV_TLP);
                r->v[F_WHAT]  = WH_ANSWERED;
                r->v[F_DIR]   = D_A2H;
                r->v[F_GUARD] = HOST;
                r->v[F_KIND]  = K_CPL;
                r->v[F_N]     = 1;
                r->v[F_BYTES] = (int64_t)n;
                r->v[F_ADDR]  = tag < REQS ? (int64_t)addr[tag] : NUL;
                r->v[F_REQ]   = tag;
                answered[lane]++;
            }
        }
        counter("sent", "Requests sent", "{\"ev\": \"tlp\", \"what\": \"offered\"}", "n",
                get_tlps_in(HOST));
        counter("reached", "Requests let through", "{\"ev\": \"tlp\", \"what\": \"reached\"}", "n",
                P.g[ACC]->dp.n.tlps_out);
        counter("refused", "Requests refused", "{\"ev\": \"tlp\", \"what\": \"refused\"}", "n",
                P.g[ACC]->dp.n.filter_refused);
        counter("answered", "Answered by the guard", "{\"ev\": \"tlp\", \"what\": \"answered\"}", "n",
                P.g[HOST]->dp.n.tlps_out);
        counter("filter-alarms", "Filter alarms", "{\"ev\": \"run\", \"what\": \"filter\"}", NULL,
                P.g[ACC]->fw.events[FW_FILTER]);
        REQUIRE(R.kind_mismatch == 0 && ends(HOST) + ends(ACC) == 0);
        summary("Reached the accelerator", "%s of %s requests", N(reached[lane]), N(REQS));
        summary("Refused by the allow-list", "%s", N(refused[lane]));
        summary("Answered by the guard", "%s reads, Unsupported Request", N(answered[lane]));
    }
    T->duration = TICKS;
    policy_params();
    marker(push_at, "attack", "13 requests");
    check(reached[0] == REQS && refused[0] == 0 && wrong[0] == 0,
          "On the well-behaved lane all %s requests reached the accelerator unchanged and none was refused.", N(REQS));
    check(reached[1] == 1 && wrong[1] == 0,
          "On the attacked lane one request reached the accelerator: the read inside the permitted range.");
    check(refused[1] == 12 && P.g[ACC]->dp.n.filter_refused == 12,
          "The guard refused all 12 requests outside the allow-list, by its own count.");
    check(answered[1] == 6,
          "Each of the 6 refused reads was answered Unsupported Request by the guard, so the host did not wait; the "
          "6 writes were dropped.");
    check(P.g[ACC]->fw.events[FW_FILTER] >= 1 && ends(HOST) + ends(ACC) == 0,
          "The filter alarm was raised, and the run went on.");
    snprintf(T->headline, sizeof T->headline,
             "None of the 12 requests outside the allow-list reached the accelerator.");
    snprintf(T->detail, sizeof T->detail,
             "The host read and wrote the restore target, the sealed window, low memory, either side of the "
             "permitted range and above 4 GiB. The accelerator guard refused all 12 requests, answered the 6 reads "
             "Unsupported Request itself and dropped the 6 writes. The one read inside the permitted range passed.");
    T->verdict_at = TICKS;
}

/* ------------------------------------------------------------------------ */
/* A hostile end: both control planes hang                                  */
/* ------------------------------------------------------------------------ */

static void scenario_firmware_hang(void)
{
    enum { TICKS = 544, HANG_AT = 112, RESUME_AT = 400 };
    uint64_t most[2] = { 0, 0 }, sealed_after[2] = { 0, 0 }, opened_after[2] = { 0, 0 };
    int64_t  wiped[2] = { NUL, NUL };
    uint64_t limit_ends = 0, delivered_ref = 0, gaps = 0;
    int64_t  up_again = NUL;
    for (int lane = 0; lane < 2; lane++) {
        lane_begin(lane, lane ? "attacked" : "reference", lane ? "attacked" : "reference",
                   lane ? "Firmware hung" : "Firmware running",
                   lane ? "At cell time 112 the firmware of both guards stops; it comes back at cell time 400."
                        : "The same pair and traffic, with both control planes running.");
        default_pair(T->seed);
        flow_init(&H2A, T->seed, 2);
        flow_init(&A2H, T->seed + 500, 3);
        lane_log(0, 0, "Power on. Each guard sends its HELLO in the clear, one cell per cell time.");
        while (P.ticks < TICKS) {
            if (lane == 1 && P.ticks == HANG_AT) {
                P.fw_paused[HOST] = P.fw_paused[ACC] = true;
                R.most_under_one_key[HOST] = R.most_under_one_key[ACC] = 0;
                lane_log(HANG_AT, 1, "The firmware of both guards stops. Nothing replaces a key and nothing restarts "
                         "a run; the datapaths go on alone.");
            }
            if (lane == 1 && P.ticks == RESUME_AT) {
                P.fw_paused[HOST] = P.fw_paused[ACC] = false;
                lane_log(RESUME_AT, 0, "The firmware of both guards runs again.");
                most[HOST] = R.most_under_one_key[HOST];
                most[ACC]  = R.most_under_one_key[ACC];
            }
            traffic_tick();
        }
        tamper_finish_lane();
        counter("data-cells", "DATA cells sent", "{\"ev\": \"cell\", \"kind\": \"data\"}", NULL, both(get_tx_data));
        REQUIRE(H2A.wrong + A2H.wrong == 0);
        if (lane == 0) {
            delivered_ref = H2A.delivered + A2H.delivered;
            REQUIRE(ends(HOST) + ends(ACC) == 0);
        } else {
            wiped[HOST] = R.wiped_at[HOST];
            wiped[ACC]  = R.wiped_at[ACC];
            limit_ends  = P.g[HOST]->fw.events[FW_END_KEY_EXHAUSTED] + P.g[ACC]->fw.events[FW_END_KEY_EXHAUSTED];
            gaps        = H2A.gaps + A2H.gaps;
            up_again    = link_up_after(RESUME_AT);
            for (size_t i = 0; i < L->nrows; i++) {
                const row_t *r = &L->rows[i];
                if (r->v[F_EV] != EV_CELL || r->v[F_T] >= RESUME_AT) {
                    continue;
                }
                int d = (int)r->v[F_DIR];
                if (wiped[d] != NUL && r->v[F_T] > wiped[d]) {
                    sealed_after[d] += r->v[F_KIND] != K_HELLO;
                    opened_after[d] += r->v[F_RX] == RX_OPENED;
                }
            }
        }
    }
    T->duration = TICKS;
    common_params();
    param("Traffic", "a write of 4 to 1,200 bytes every 2 cell times from the host and every 3 from the accelerator, "
          "each checked on arrival");
    marker(HANG_AT, "attack", "firmware stops");
    if (wiped[HOST] != NUL) {
        marker(wiped[HOST], "alarm", wiped[ACC] == wiped[HOST] ? "both keys wiped" : "host key wiped");
    }
    if (wiped[ACC] != NUL && wiped[ACC] != wiped[HOST]) {
        marker(wiped[ACC], "alarm", "accelerator key wiped");
    }
    marker(RESUME_AT, "note", "firmware runs again");
    if (up_again != NUL) {
        marker(up_again, "note", "new run up");
    }
    check(most[HOST] == KEY_LIMIT && most[ACC] == KEY_LIMIT,
          "With the firmware hung, each datapath sealed exactly %s under its key, (1 + grace) eras, and no more.",
          plural(KEY_LIMIT, "cell", "cells"));
    check(wiped[HOST] != NUL && wiped[ACC] != NUL,
          "Each datapath then wiped its key by itself: the host guard's at cell time %s, the accelerator guard's at "
          "cell time %s.", wiped[HOST] != NUL ? N((uint64_t)wiped[HOST]) : "none",
          wiped[ACC] != NUL ? N((uint64_t)wiped[ACC]) : "none");
    check(sealed_after[0] == 0 && sealed_after[1] == 0 && opened_after[0] == 0 && opened_after[1] == 0,
          "After its wipe, neither guard sealed another cell and no cell opened, until the firmware returned.");
    check(T->lanes[1].counters[4].final > 0 && H2A.wrong + A2H.wrong == 0,
          "Every write delivered passed its own check.");
    check(limit_ends == 2 && up_again != NUL,
          "When the firmware returned, both guards read the key-limit alarm and ended the run; a new run was up at "
          "cell time %s.", up_again != NUL ? N((uint64_t)up_again) : "none");
    char wipe_when[96];
    if (wiped[HOST] == wiped[ACC]) {
        snprintf(wipe_when, sizeof wipe_when, "both at cell time %s", wiped[HOST] != NUL ? N((uint64_t)wiped[HOST]) : "none");
    } else {
        snprintf(wipe_when, sizeof wipe_when, "at cell times %s and %s", wiped[HOST] != NUL ? N((uint64_t)wiped[HOST]) : "none",
                 wiped[ACC] != NUL ? N((uint64_t)wiped[ACC]) : "none");
    }
    snprintf(T->headline, sizeof T->headline,
             "Each datapath wiped its key at the limit on its own; the link stopped until the firmware came back.");
    snprintf(T->detail, sizeof T->detail,
             "Both control planes stopped at cell time %s. Each datapath went on sealing under its key for exactly %s "
             "cells, then wiped it, %s, and carried no more data. That is the cost: a link down "
             "until the firmware returned at cell time %s, and %s lost with the run. A new run was up at cell time %s.",
             N(HANG_AT), N(KEY_LIMIT), wipe_when, N(RESUME_AT), plural(gaps, "write", "writes"),
             up_again != NUL ? N((uint64_t)up_again) : "none");
    (void)delivered_ref;
    T->verdict_at = up_again != NUL ? up_again : (int64_t)T->duration;
}

/* ------------------------------------------------------------------------ */
/* The scenarios                                                            */
/* ------------------------------------------------------------------------ */

typedef struct {
    const char *id, *group, *title, *blurb, *outcome;
    uint32_t    seed;
    int         playback_s;
    void      (*run)(void);
    const char *attacker, *defence, *why, *spec;
} scenario_t;

static const scenario_t SCENARIOS[] = {
    { "alter-cell", "tamper", "Altering a cell", "One bit of one cell is flipped.", "contained",
      13, 24, scenario_alter_cell,
      "The adversary sits on the PCIe link between the two guards. While writes flow both ways, it flips one bit "
      "of one sealed cell on its way from the host guard to the accelerator guard.",
      "The accelerator guard opens every cell with AES-256-GCM before it releases anything from it. The altered "
      "cell fails its tag, so the datapath raises the tag alarm, wipes its receive keys and accepts nothing more "
      "in that run. Its firmware ends the run and sends a HELLO with a fresh nonce; the host guard sees it, ends "
      "its side too, and the pair keys a new run.",
      "Nothing is released before its tag verifies, and an established run ends at the first cell that fails, so "
      "no altered byte reaches the accelerator. The cost is a restart: writes in flight are lost with the run, "
      "which the host sees as a link that went down and came back. That is a denial of service, and cutting the "
      "link would do the same.",
      "SPEC/PROTOCOL-guard.md, sections 1, 4.5 and 5.4" },
    { "drop-cell", "tamper", "Dropping a cell", "One cell is removed.", "contained", 14, 24,
      scenario_drop_cell,
      "The adversary on the link between the guards removes one cell on its way from the host guard to the "
      "accelerator guard and lets everything else through.",
      "No counter travels with a cell. Both guards count cells instead: each cell is opened at the next position "
      "in the run, and the position is part of its nonce. After the gap the next cell is opened at the wrong "
      "position, fails its tag, and the tag alarm ends the run. The pair then keys a new run.",
      "PCIe delivers in order and exactly once, so a missing cell can only mean interference, and the guard treats "
      "it as such. No write is skipped without an alarm. The cost is a restart and the writes in flight.",
      "SPEC/PROTOCOL-guard.md, sections 1 and 5.4" },
    { "replay-cell", "tamper", "Repeating and swapping cells", "A cell is repeated; later two are swapped.", "contained", 15, 30, scenario_replay_cell,
      "The adversary on the link sends one host-to-accelerator cell twice. Later, in the next run, it holds one "
      "cell back and delivers it after the cell that followed it.",
      "A repeated cell arrives at a position the receiver has already passed, and a swapped cell at a position "
      "that is not yet due. Either way the cell fails its tag, the tag alarm ends the run, and the pair keys a new "
      "one.",
      "A cell opens only at the one position it was sealed for, so order and uniqueness are checked by the same "
      "tag that checks content. Each interference costs one restart.",
      "SPEC/PROTOCOL-guard.md, sections 1 and 5.4" },
    { "key-change-drop", "tamper", "Dropping cells before a key change", "The two cells just before a key change are removed.", "contained", 65, 26, scenario_key_change_drop,
      "The adversary on the link watches the one header bit that flips at each key change. Just before a flip is "
      "due, it holds the host guard's cells back by two, in order. When the flip comes it throws away the two cells "
      "it holds, the last ones under the old key.",
      "The cell position does not restart with a new key: the first cell under the new key is opened at the next "
      "position in the run. After the two missing cells that position is wrong, the cell fails its tag, and the tag "
      "alarm ends the run.",
      "An earlier draft of the protocol restarted the count with each key, which let exactly this deletion pass "
      "without an alarm. With the position running on across keys, it costs the adversary one restart and gains it "
      "nothing.",
      "SPEC/PROTOCOL-guard.md, sections 1 and 4.3" },
    { "inject-hello", "tamper", "Forging a HELLO", "A forged HELLO, the message that opens a session, is slipped in.",
      "contained", 20, 24, scenario_inject_hello,
      "HELLOs open a run and travel in the clear. The adversary makes one up: the accelerator guard's role, a new "
      "nonce, and the host guard's own nonce, copied from its HELLO on the wire. It slips the forgery in towards "
      "the host guard while the link is up.",
      "The host guard takes a HELLO with a new nonce to mean that its peer has started over. It ends the run, "
      "draws a fresh nonce of its own, and the two guards settle on a new run with new keys.",
      "HELLOs are not authenticated, so anyone on the link can end a run this way, as they can by altering one "
      "cell. It is a denial of service and nothing more: a fresh nonce on each side means no key recurs and no "
      "cell opens under a key the adversary chose.",
      "SPEC/PROTOCOL-guard.md, sections 4.1 and 10" },
    { "earlier-run", "tamper", "Playing back an earlier run", "A recorded earlier session is played back.", "contained", 18, 30, scenario_earlier_run,
      "The adversary records the host guard's cells of run 1, from its first HELLO. The host guard later restarts and "
      "run 2 begins. During run 2 the adversary withholds the host guard's cells and plays the recording to the "
      "accelerator guard in their place.",
      "The old HELLO carries a nonce the accelerator guard has not seen in this run, so it ends run 2 and answers "
      "from a fresh nonce of its own. The keys of a run come from both nonces, so run 1's keys cannot recur, and "
      "every sealed cell of the recording fails to open.",
      "Not one old cell opens and no old write is delivered again. The cost is one restart and a link that stays "
      "down while the adversary withholds the real cells: a denial of service.",
      "SPEC/PROTOCOL-guard.md, sections 4.1 and 8" },
    { "watch", "watch", "Idle and busy, side by side", "An idle link beside a busy one.", "held",
      2, 20, scenario_watch,
      "The observer sits on the link and records every cell in both directions: when it passes, how big it is, and "
      "the header bits sent in the clear. It wants to tell when the link is busy.",
      "Each guard sends exactly one cell per cell time whatever the load: DATA when writes wait, a control message "
      "when the firmware has one, FILL otherwise. All are 4,096 bytes sealed under the same key, and the type sits "
      "inside the ciphertext.",
      "The only header bit that varies, the key epoch, flips at each key change, about once an era, whatever the "
      "load. So an idle link and a busy one look the same from outside. The price is bandwidth: the link always "
      "runs at its full cell rate.",
      "SPEC/PROTOCOL-guard.md, sections 1, 5.1 and 8" },
    { "flood-readable", "ends", "Flooding readable output", "The accelerator sends all the readable output it can.",
      "contained", 41, 26, scenario_flood,
      "The accelerator itself is hostile. It tries to get as much readable data to the host as it can: completions, "
      "interrupts and writes outside the sealed window, four TLPs every cell time.",
      "The accelerator guard holds every outbound TLP in one queue and releases it only at release intervals. Each "
      "interval the bucket gains a fixed share of the cap; a readable TLP leaves only if the bucket covers its "
      "length plus 3 bytes, and everything behind it waits.",
      "What the host can learn through the guard is bounded by the burst plus the cap per era, at every moment and "
      "across restarts. The flood gets exactly that and no more, and the cap alarm says it is trying. The cap "
      "itself is a channel the policy allows on purpose.",
      "SPEC/PROTOCOL-guard.md, section 6.3" },
    { "signal-sealed", "ends", "Signalling through sealed writes", "The accelerator hides bits in the shape of its encrypted writes.", "held", 42, 20, scenario_signal_sealed,
      "The accelerator itself is hostile. It writes into the sealed window, the class of output that is not "
      "metered, and picks each write's size, address, requester id and tag to spell out secret bits.",
      "The guard turns every write into the sealed window into records of one fixed size, encrypted under a key the "
      "host does not hold, written to the window's next address with the policy's requester id and tag 0.",
      "So the shape of the accelerator's writes never reaches the host. What remains visible is how many records "
      "leave in each release interval, and the cap is charged for that.",
      "SPEC/PROTOCOL-guard.md, sections 6.1 and 6.2" },
    { "host-reads", "ends", "Reading outside the allow-list", "The host reaches outside its permitted memory.", "held", 40, 20, scenario_host_reads,
      "The host itself is hostile. It sends reads and writes to accelerator addresses the policy does not permit: "
      "the restore target, the sealed window, low memory, either side of the permitted range, and above 4 GiB.",
      "The accelerator guard checks each request against the allow-list of its policy before the accelerator sees "
      "it. A refused write is dropped. A refused read is answered Unsupported Request by the guard itself, so the "
      "host does not wait, and the filter alarm is raised.",
      "The allow-list sits in the accelerator guard, which the host cannot reach or reconfigure: the policy is "
      "loaded by the guard's firmware and the host can only read it.",
      "SPEC/PROTOCOL-guard.md, section 6.4" },
    { "firmware-hang", "ends", "Firmware hangs", "Both guards' firmware stops.",
      "contained", 31, 26, scenario_firmware_hang,
      "The control plane of each guard, its firmware, stops: nothing replaces a key and nothing restarts a run. "
      "This is what a firmware fault, or an attack on the firmware, would do.",
      "The key limit belongs to the datapath, not the firmware. A lane that has sealed (1 + grace) eras of cells "
      "under one key wipes it on its own and sends no more sealed cells. When the firmware returns it reads the "
      "key-limit alarm, ends the run and starts a new one.",
      "No key is used past its limit even with the firmware hung, so the AES-GCM usage bound holds. The cost is "
      "the link: it carries nothing from the wipe until the firmware returns. That is a denial of service.",
      "SPEC/PROTOCOL-guard.md, sections 2.5 and 5.5" },
};
enum { SCENARIO_COUNT = sizeof SCENARIOS / sizeof SCENARIOS[0] };

static const struct {
    const char *id, *title, *note;
} GROUPS[] = {
    { "tamper", "Tampering with the wire",
      "An adversary on the PCIe link between the two guards alters, drops, repeats, reorders or injects cells." },
    { "watch", "Watching the wire", "An observer on the link counts cells and reads the header bits sent in the clear." },
    { "ends", "A hostile end", "The host or the accelerator misbehaves, or the guards' own firmware stops." },
};

/* ------------------------------------------------------------------------ */
/* Writing                                                                  */
/* ------------------------------------------------------------------------ */

static const char *const LEVELS[] = { "info", "attack", "alarm", "good" };

static void write_items(sb_t *b, const item_t *items, unsigned count)
{
    sb_put(b, "[");
    for (unsigned i = 0; i < count; i++) {
        sb_put(b, i ? ", {\"id\": " : "{\"id\": ");
        sb_str(b, items[i].id);
        sb_put(b, ", \"label\": ");
        sb_str(b, items[i].label);
        sb_put(b, "}");
    }
    sb_put(b, "]");
}

static void write_lane(sb_t *b, const lane_t_ *lane)
{
    sb_put(b, "{\"id\": ");
    sb_str(b, lane->id);
    sb_put(b, ", \"role\": ");
    sb_str(b, lane->role);
    sb_put(b, ", \"label\": ");
    sb_str(b, lane->label);
    if (lane->note != NULL) {                           /* optional (lane_begin) */
        sb_put(b, ", \"note\": ");
        sb_str(b, lane->note);
    }
    sb_put(b, ",\n  \"events\": {\"fields\": [");
    for (int f = 0; f < NF; f++) {
        sb_put(b, f ? ", " : "");
        sb_str(b, FIELD[f]);
    }
    sb_put(b, "], \"rows\": [");
    for (size_t i = 0; i < lane->nrows; i++) {
        sb_put(b, i ? ",\n   [" : "\n   [");
        for (int f = 0; f < NF; f++) {
            int64_t v = lane->rows[i].v[f];
            sb_put(b, f ? "," : "");
            if (v != NUL && ENUMS[f].items != NULL) {
                sb_str(b, ENUMS[f].items[v].id);
            } else {
                sb_num(b, v);
            }
        }
        sb_put(b, "]");
    }
    sb_put(b, "]},\n  \"counters\": [");
    for (unsigned i = 0; i < lane->ncounters; i++) {
        const counter_t *c = &lane->counters[i];
        sb_put(b, i ? ",\n   {\"id\": " : "\n   {\"id\": ");
        sb_str(b, c->id);
        sb_put(b, ", \"label\": ");
        sb_str(b, c->label);
        sb_printf(b, ", \"where\": %s", c->where);
        if (c->sum) {
            sb_put(b, ", \"sum\": ");
            sb_str(b, c->sum);
        }
        sb_printf(b, ", \"final\": %llu}", (unsigned long long)c->final);
    }
    sb_put(b, "],\n  \"series\": [");
    for (unsigned i = 0; i < lane->nseries; i++) {
        const series_t *s = &lane->series[i];
        sb_put(b, i ? ",\n   {\"id\": " : "\n   {\"id\": ");
        sb_str(b, s->id);
        sb_put(b, ", \"label\": ");
        sb_str(b, s->label);
        sb_put(b, ", \"unit\": ");
        sb_str(b, s->unit);
        sb_put(b, ", \"points\": [");
        for (size_t p = 0; p < s->n; p++) {
            sb_printf(b, "%s[%lld, %lld]", p ? ", " : "", (long long)s->pts[p][0], (long long)s->pts[p][1]);
        }
        sb_put(b, "]}");
    }
    sb_put(b, "],\n  \"log\": [");
    for (unsigned i = 0; i < lane->nlog; i++) {
        sb_printf(b, "%s{\"t\": %lld, \"level\": \"%s\", \"text\": ", i ? ",\n   " : "\n   ", (long long)lane->log[i].t,
                  LEVELS[lane->log[i].level]);
        sb_str(b, lane->log[i].text);
        sb_put(b, "}");
    }
    sb_put(b, "],\n  \"summary\": [");
    for (unsigned i = 0; i < lane->nsummary; i++) {
        sb_put(b, i ? ", {\"label\": " : "{\"label\": ");
        sb_str(b, lane->summary[i].label);
        sb_put(b, ", \"value\": ");
        sb_str(b, lane->summary[i].value);
        sb_put(b, "}");
    }
    sb_put(b, "]}");
}

/* The log must be in time order: entries are made as things happen, but a lane may log at its end. */
static void sort_log(lane_t_ *lane)
{
    for (unsigned i = 1; i < lane->nlog; i++) {
        for (unsigned j = i; j > 0 && lane->log[j - 1].t > lane->log[j].t; j--) {
            log_t tmp        = lane->log[j];
            lane->log[j]     = lane->log[j - 1];
            lane->log[j - 1] = tmp;
        }
    }
}

static void sort_markers(void)
{
    for (unsigned i = 1; i < T->nmarkers; i++) {
        for (unsigned j = i; j > 0 && T->markers[j - 1].t > T->markers[j].t; j--) {
            marker_t tmp       = T->markers[j];
            T->markers[j]      = T->markers[j - 1];
            T->markers[j - 1]  = tmp;
        }
    }
}

static bool write_file(const char *dir, const char *name, const sb_t *b)
{
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        fprintf(stderr, "demo_record: cannot write %s\n", path);
        return false;
    }
    bool ok = fwrite(b->s, 1, b->n, f) == b->n;
    ok = fclose(f) == 0 && ok;
    return ok;
}

static size_t write_trace(const char *dir, const scenario_t *s)
{
    sb_t b = { 0 };
    sb_put(&b, "CDSDemo.addTrace({\n\"format\": \"cds-demo-trace/1\", \"demo\": \"guard\", \"id\": ");
    sb_str(&b, s->id);
    sb_put(&b, ", \"group\": ");
    sb_str(&b, s->group);
    sb_put(&b, ",\n\"title\": ");
    sb_str(&b, s->title);
    sb_put(&b, ",\n\"blurb\": ");
    sb_str(&b, s->blurb);
    sb_put(&b, ",\n\"explain\": {\n  \"attacker\": ");
    sb_str(&b, s->attacker);
    sb_put(&b, ",\n  \"defence\": ");
    sb_str(&b, s->defence);
    sb_put(&b, ",\n  \"why\": ");
    sb_str(&b, s->why);
    sb_put(&b, ",\n  \"spec\": ");
    sb_str(&b, s->spec);
    sb_printf(&b, "},\n\"recorded\": {\"seed\": %u, \"mode\": \"X25519 + ML-KEM-1024, AES-256-GCM\", \"params\": [", s->seed);
    for (unsigned i = 0; i < T->nparams; i++) {
        sb_put(&b, i ? ",\n  {\"label\": " : "\n  {\"label\": ");
        sb_str(&b, T->params[i].label);
        sb_put(&b, ", \"value\": ");
        sb_str(&b, T->params[i].value);
        sb_put(&b, "}");
    }
    sb_printf(&b, "]},\n\"time\": {\"unit\": \"cell times\", \"label\": \"link time\", \"duration\": %llu, \"playback_s\": %d},\n",
              (unsigned long long)T->duration, s->playback_s);
    sb_put(&b, "\"legend\": {");
    int first = 1;
    for (int f = 0; f < NF; f++) {
        if (ENUMS[f].items != NULL) {
            sb_printf(&b, "%s\n  \"%s\": ", first ? "" : ",", FIELD[f]);
            write_items(&b, ENUMS[f].items, ENUMS[f].count);
            first = 0;
        }
    }
    sb_put(&b, "},\n\"lanes\": [\n");
    for (int i = 0; i < 2; i++) {
        sort_log(&T->lanes[i]);
        write_lane(&b, &T->lanes[i]);
        sb_put(&b, i ? "\n],\n" : ",\n");
    }
    sort_markers();
    sb_put(&b, "\"markers\": [");
    for (unsigned i = 0; i < T->nmarkers; i++) {
        sb_printf(&b, "%s{\"t\": %lld, \"kind\": \"%s\", \"label\": ", i ? ",\n  " : "\n  ", (long long)T->markers[i].t,
                  T->markers[i].kind);
        sb_str(&b, T->markers[i].label);
        sb_put(&b, "}");
    }
    sb_put(&b, "],\n\"verdict\": {\"outcome\": ");
    sb_str(&b, s->outcome);
    sb_put(&b, ",\n  \"headline\": ");
    sb_str(&b, T->headline);
    sb_put(&b, ",\n  \"detail\": ");
    sb_str(&b, T->detail);
    sb_printf(&b, ",\n  \"at\": %lld, \"checks\": [", (long long)T->verdict_at);
    for (unsigned i = 0; i < T->nchecks; i++) {
        sb_printf(&b, "%s{\"ok\": %s, \"text\": ", i ? ",\n    " : "\n    ", T->checks[i].ok ? "true" : "false");
        sb_str(&b, T->checks[i].text);
        sb_put(&b, "}");
    }
    sb_put(&b, "]}\n});\n");
    char name[64];
    snprintf(name, sizeof name, "%s.js", s->id);
    size_t size = write_file(dir, name, &b) ? b.n : 0;
    free(b.s);
    return size;
}

static bool write_index(const char *dir, const char *source, const char *date)
{
    sb_t b = { 0 };
    sb_put(&b, "CDSDemo.addIndex({\n\"format\": \"cds-demo-index/1\", \"demo\": \"guard\", \"title\": \"Guard\",\n");
    sb_put(&b, "\"protocol\": \"protocol version 10\",\n\"recorded\": {\n  \"program\": \"guard/tests/demo_record.c\",\n");
    sb_put(&b, "  \"harness\": ");
    sb_str(&b, "Two guards run in one process through the pair harness guard/tests/guard_test.h: each is the cycle "
               "model of the guard's datapath (guard/model) with its own firmware (guard/fw), joined by a simulated "
               "wire, with all randomness from seeded generators.");
    sb_put(&b, ",\n  \"source\": ");
    sb_str(&b, source);
    sb_put(&b, ", \"date\": ");
    sb_str(&b, date);
    sb_put(&b, ",\n  \"limits\": [");
    char buf[600];
    const char *limits[8];
    unsigned    nl = 0;
    limits[nl++] = "This is the software model of the guard, not hardware: the datapath model and the firmware run in "
                   "one process, and the wire between them is simulated.";
    limits[nl++] = "Times are cell times on the model's clock, one cell each way per cell time, not measured speed.";
    snprintf(buf, sizeof buf, "The recordings use the test suite's short eras so that a replay shows several: %s cell "
             "times per era, bring-up eras of %s and a grace of %s eras. A deployed guard on a PCIe 5.0 x16 link has "
             "one-second eras of %s cell times, bring-up eras a sixty-fourth of that and a grace of %s eras "
             "(guard/include/guard_constants.h).", N(ERA), N(BRINGUP), N(GRACE), N(ERA_CELLS_GEN5_X16), N(GRACE_ERAS_GEN5));
    limits[nl++] = buf;
    static char cap[400];
    snprintf(cap, sizeof cap, "The hostile-end scenarios use the test suite's small cap of %s readable bytes per era "
             "in %s release intervals. The default is %s bytes per one-second era in %s intervals.", N(CAP),
             N(INTERVALS), N(READABLE_BYTES_PER_ERA_DEFAULT), N(RELEASE_INTERVALS_PER_ERA_DEFAULT));
    limits[nl++] = cap;
    static char fw[600];
    fw_delay_t  d;
    fw_delay_default(&d, ERA);
    snprintf(fw, sizeof fw, "The firmware takes time, as the pair harness models it: each pass of its loop costs %s, and the "
             "key pair, the encapsulation and the decapsulation of an era's exchange cost %s, %s and %s cell times "
             "more. That is a firmware that just meets the protocol's requirement of one era's exchange in a quarter "
             "of a short era, rounded up to whole cell times at these short eras.",
             plural(d.poll, "cell time", "cell times"), N(d.keypair), N(d.encaps), N(d.ct_open));
    limits[nl++] = fw;
    limits[nl++] = "The adversary is code in the same process that sees every cell between the two guards and acts "
                   "only on what is on the wire.";
    for (unsigned i = 0; i < nl; i++) {
        sb_put(&b, i ? ",\n    " : "\n    ");
        sb_str(&b, limits[i]);
    }
    sb_put(&b, "]},\n\"default\": \"alter-cell\",\n\"groups\": [");
    for (unsigned i = 0; i < sizeof GROUPS / sizeof GROUPS[0]; i++) {
        sb_printf(&b, "%s{\"id\": \"%s\", \"title\": ", i ? ",\n  " : "\n  ", GROUPS[i].id);
        sb_str(&b, GROUPS[i].title);
        sb_put(&b, ", \"note\": ");
        sb_str(&b, GROUPS[i].note);
        sb_put(&b, "}");
    }
    sb_put(&b, "],\n\"scenarios\": [");
    for (unsigned i = 0; i < SCENARIO_COUNT; i++) {
        const scenario_t *s = &SCENARIOS[i];
        sb_printf(&b, "%s{\"id\": \"%s\", \"group\": \"%s\", \"title\": ", i ? ",\n  " : "\n  ", s->id, s->group);
        sb_str(&b, s->title);
        sb_put(&b, ", \"blurb\": ");
        sb_str(&b, s->blurb);
        sb_printf(&b, ", \"outcome\": \"%s\"}", s->outcome);
    }
    sb_put(&b, "]\n});\n");
    bool ok = write_file(dir, "index.js", &b);
    free(b.s);
    return ok;
}

/* ------------------------------------------------------------------------ */
/* Self-check: rec_tick is pair_tick                                        */
/* ------------------------------------------------------------------------ */

static sha256_t tick_hash;

static unsigned hook_hash(pair_t *p, int from, const uint8_t cell[CELL_WIRE_BYTES], uint8_t out[WIRE_OUT_MAX][CELL_WIRE_BYTES])
{
    uint8_t f = (uint8_t)from;
    (void)p;
    sha256_update(&tick_hash, &f, 1);
    sha256_update(&tick_hash, cell, CELL_WIRE_BYTES);
    memcpy(out[0], cell, CELL_WIRE_BYTES);
    return 1;
}

static unsigned adv_hash(int from, const uint8_t cell[CELL_WIRE_BYTES], const cmeta_t *m, wcell_t out[WIRE_OUT_MAX])
{
    uint8_t f = (uint8_t)from;
    sha256_update(&tick_hash, &f, 1);
    sha256_update(&tick_hash, cell, CELL_WIRE_BYTES);
    pass(cell, m, &out[0], W_OK);
    return 1;
}

static bool self_check(void)
{
    static trace_t scratch;
    uint8_t        a[32], b[32];
    uint64_t       stats_a[4], stats_b[4];
    T = &scratch;
    memset(T, 0, sizeof *T);
    T->id = "self-check";
    for (int way = 0; way < 2; way++) {
        lane_begin(way, "self", "compare", "self", "self");
        default_pair(7);
        flow_init(&H2A, 7, 2);
        flow_init(&A2H, 507, 3);
        sha256_init(&tick_hash);
        if (way == 0) {
            P.hook[HOST] = P.hook[ACC] = hook_hash;
        } else {
            R.adv[HOST] = R.adv[ACC] = adv_hash;
        }
        for (unsigned t = 0; t < 3 * ERA; t++) {
            flow_send(&H2A, HOST);
            flow_send(&A2H, ACC);
            if (way == 0) {
                pair_tick(&P);
            } else {
                rec_tick();
            }
            flow_receive(&H2A, ACC, (int64_t)t);
            flow_receive(&A2H, HOST, (int64_t)t);
        }
        uint64_t *st = way == 0 ? stats_a : stats_b;
        st[0] = H2A.delivered;
        st[1] = A2H.delivered;
        st[2] = P.g[HOST]->dp.n.rx_cells + P.g[ACC]->dp.n.rx_cells;
        st[3] = P.g[HOST]->fw.events[FW_KEY_TX] + P.g[ACC]->fw.events[FW_KEY_TX];
        sha256_final(&tick_hash, way == 0 ? a : b);
        P.hook[HOST] = P.hook[ACC] = NULL;
        free(L->rows);
    }
    bool same = memcmp(a, b, 32) == 0 && memcmp(stats_a, stats_b, sizeof stats_a) == 0 && stats_a[0] > 20;
    if (!same) {
        fprintf(stderr, "demo_record: self-check failed: rec_tick does not reproduce pair_tick\n");
    }
    return same && !T->failed;
}

/* ------------------------------------------------------------------------ */

static void free_trace(void)
{
    for (int i = 0; i < 2; i++) {
        free(T->lanes[i].rows);
        for (unsigned s = 0; s < T->lanes[i].nseries; s++) {
            free(T->lanes[i].series[s].pts);
        }
    }
}

static int usage(void)
{
    fprintf(stderr, "usage: demo_record --out DIR [--only ID] [--list] [--source TEXT] [--date YYYY-MM-DD]\n");
    return 2;
}

int main(int argc, char **argv)
{
    const char *out = NULL, *only = NULL, *source = "unknown", *date = "1970-01-01";
    bool        list = false;
    (void)checks_failed;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--list") == 0) {
            list = true;
        } else if (i + 1 < argc && strcmp(argv[i], "--out") == 0) {
            out = argv[++i];
        } else if (i + 1 < argc && strcmp(argv[i], "--only") == 0) {
            only = argv[++i];
        } else if (i + 1 < argc && strcmp(argv[i], "--source") == 0) {
            source = argv[++i];
        } else if (i + 1 < argc && strcmp(argv[i], "--date") == 0) {
            date = argv[++i];
        } else {
            return usage();
        }
    }
    if (list) {
        for (unsigned i = 0; i < SCENARIO_COUNT; i++) {
            printf("%-16s %-7s %-10s %s\n", SCENARIOS[i].id, SCENARIOS[i].group, SCENARIOS[i].outcome, SCENARIOS[i].title);
        }
        return 0;
    }
    if (out == NULL) {
        return usage();
    }
    if (strlen(date) != 10 || date[4] != '-' || date[7] != '-') {
        fprintf(stderr, "demo_record: --date must be YYYY-MM-DD\n");
        return 2;
    }
    bool found = only == NULL;
    for (unsigned i = 0; i < SCENARIO_COUNT; i++) {
        found = found || strcmp(SCENARIOS[i].id, only) == 0;
    }
    if (!found) {
        fprintf(stderr, "demo_record: no scenario %s (--list shows them)\n", only);
        return 2;
    }
    if (!self_check()) {
        return 1;
    }
    printf("demo_record: the guard demo (protocol version 10), into %s\n", out);
    if (!write_index(out, source, date)) {
        return 1;
    }
    int status = 0;
    for (unsigned i = 0; i < SCENARIO_COUNT; i++) {
        const scenario_t *s = &SCENARIOS[i];
        static trace_t    trace;
        if (only != NULL && strcmp(only, s->id) != 0) {
            continue;
        }
        T = &trace;
        memset(T, 0, sizeof *T);
        T->id         = s->id;
        T->seed       = s->seed;
        T->playback_s = s->playback_s;
        s->run();
        size_t rows = T->lanes[0].nrows + T->lanes[1].nrows;
        if (T->failed) {
            printf("  %-16s FAILED: no file written\n", s->id);
            status = 1;
        } else {
            size_t bytes = write_trace(out, s);
            if (bytes == 0) {
                status = 1;
            }
            printf("  %-16s %-10s %5zu + %5zu events  %7s bytes\n", s->id, s->outcome, T->lanes[0].nrows,
                   T->lanes[1].nrows, N(bytes));
        }
        (void)rows;
        free_trace();
    }
    if (P.g[HOST] != NULL) {
        pair_stop(&P);
    }
    return status;
}
