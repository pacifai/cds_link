/*
 * demo_record.c -- records the scenarios of the edge link replay demo
 * (demos/edge/, trace format in demos/README.md).
 *
 *   demo_record --out DIR [--only ID] [--list] [--source TEXT] [--date YYYY-MM-DD]
 *
 * Every scenario is a pair of runs of the link's own code: peer.c, sender.c
 * and receiver.c, built into this program through the in-process simulator
 * link_sim.h, as the threat suite (test_threats.c) builds them.  Both runs of
 * a pair use the same mode, the same seed and the same input bytes; only the
 * adversary differs (or, for the two compare scenarios, the load or the mode).
 *
 * What is written down, and where it comes from:
 *   - what each packet carried: the sender's own counters (sender_stats_t),
 *     read before and after the packet is sent;
 *   - what the adversary did: the adversary hooks below, which are the threat
 *     suite's, record each packet they drop, alter, inject, replay or delay;
 *   - what the receiver did with each packet: its own counters
 *     (receiver_stats_t), read before and after the packet is handed to it,
 *     and the number of AEAD opens it made (sim_aead_opens);
 *   - what became of each block: the return values of the receiver's reorder
 *     window (rx_window_next, rx_window_insert), seen through two thin
 *     wrappers below, and the bytes the receiver delivered in between.
 * Counters in a trace carry the receiver's own totals over the recorded
 * window (its statistics at the end minus at the start); the validator
 * recounts them from the rows.  Every check under a verdict is tested here;
 * if one that should hold fails, nothing is written for that scenario and
 * the program exits 1.
 *
 * Deterministic: the adversaries draw from fixed seeds and the clock is
 * virtual.  The key material comes from the operating system, as in the
 * program; nothing recorded depends on its value.
 */
#if defined(__linux__)
#define _GNU_SOURCE
#endif
#define _DEFAULT_SOURCE

#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "bytes.h"
#include "constants.h"
#include "kdf.h"
#include "keyframe.h"
#include "mlkem768.h"
#include "sha256.h"
#include "wire.h"
#include "x25519.h"
#include "block.h"

/*
 * The receiver's reorder window, observed.  receiver.c (compiled inside
 * link_sim.h) calls these two functions of block.c; the macros route its
 * calls through the wrappers further down, which call the real functions and
 * note what they returned.  Nothing else changes.
 */
static rx_drain_t  demo_window_next(rx_window_t *window, const channel_t *channel, const rs_t *rs,
                                    const uint8_t *out[K_MAX]);
static rx_insert_t demo_window_insert(rx_window_t *window, const channel_t *channel, uint64_t block_id,
                                      unsigned index, const uint8_t *symbol, uint64_t *lost_blocks);
#define rx_window_next   demo_window_next
#define rx_window_insert demo_window_insert
#include "link_sim.h"
#undef rx_window_next
#undef rx_window_insert

/* ------------------------------------------------------------------------ */
/* The shape of a recording                                                 */
/* ------------------------------------------------------------------------ */

enum {
    WINDOW_FWD_BLOCKS = 48,                               /* forward blocks recorded per lane           */
    WINDOW_TICKS      = WINDOW_FWD_BLOCKS * FWD_M / FWD_PER_TICK,   /* 264: also 22 whole backward blocks */
    ATTACK_FROM       = 2,                                /* forward blocks under attack: [FROM, TO)    */
    ATTACK_TO         = 40,
    INPUT_BYTES       = 500000,                           /* fed to the sender at the window's start    */
    ERA_CHANGE_AT     = 24,                               /* the forward era changes at this block      */
    PLAYBACK_S        = 24
};
_Static_assert(WINDOW_FWD_BLOCKS * FWD_M % FWD_PER_TICK == 0, "the window is whole ticks");
_Static_assert(WINDOW_TICKS % BWD_M == 0, "the window is whole backward blocks");

/* ------------------------------------------------------------------------ */
/* Event vocabulary                                                         */
/* ------------------------------------------------------------------------ */

typedef struct {
    const char *id, *label;
} item_t;

enum { CH_FWD, CH_BWD, N_CH };
static const item_t CH[] = {{"fwd", "External to Enclave"}, {"bwd", "Enclave to External"}};

enum { K_DATA, K_KEYROW, K_FILL, K_REPAIR, N_KIND };
static const item_t KIND[] = {{"data", "application data"},
                              {"key", "key row"},
                              {"fill", "filler (decoy)"},
                              {"repair", "repair"}};

enum { WR_OK, WR_DROPPED, WR_ALTERED, WR_INJECTED, WR_FORGED, WR_REPLAYED, WR_DELAYED, WR_EARLIER, N_WR };
static const item_t WIRE[] = {{"ok", "untouched"},
                              {"dropped", "dropped by the adversary"},
                              {"altered", "one bit flipped by the adversary"},
                              {"injected", "random bytes injected by the adversary"},
                              {"forged", "forged with a well-formed header"},
                              {"replayed", "sent again by the adversary"},
                              {"delayed", "held back and reordered by the adversary"},
                              {"earlier-run", "replayed from an earlier run"}};

enum {
    R_ACCEPTED, R_DUPLICATE, R_LATE, R_LATE_OPENED, R_BAD_TAG, R_NO_KEY, R_OLD_RUN, R_UNTRIED, R_OWN_RUN,
    R_WRONG_SIZE, R_BAD_VERSION, R_BAD_RESERVED, N_RX
};
static const item_t RX[] = {{"accepted", "accepted"},
                            {"duplicate", "opened, already held: discarded"},
                            {"late", "not needed: its block was already done, so it was not opened"},
                            {"late-opened", "opened, but not needed: its block was already done"},
                            {"bad-tag", "refused: authentication failed"},
                            {"no-key", "refused: no key for its era"},
                            {"old-run", "refused unopened: from an earlier run"},
                            {"untried", "refused unopened: unknown run, over the trial budget"},
                            {"own-run", "refused: this end's own run"},
                            {"wrong-size", "refused: wrong size"},
                            {"bad-version", "refused: wrong version byte"},
                            {"bad-reserved", "refused: reserved bytes not zero"}};
static bool rx_is_accepted(int rx)
{
    return rx == R_ACCEPTED || rx == R_DUPLICATE || rx == R_LATE_OPENED;
}
static bool rx_is_refused(int rx)
{
    return rx >= R_BAD_TAG;
}

enum { F_COMPLETE, F_REBUILT, F_LOST, N_FATE };
static const item_t FATE[] = {{"complete", "delivered complete"},
                              {"rebuilt", "rebuilt from repair packets"},
                              {"lost", "reported lost"}};

enum { S_OPENED, S_FAILED, N_SPY };
static const item_t SPY[] = {{"opened", "the attacker decrypted it"}, {"failed", "the attacker could not decrypt it"}};

/* One event.  Enumerated fields hold an index or -1 (null); numeric fields NUL_I when null. */
#define NUL_I INT64_MIN
typedef struct {
    double  t;
    int8_t  ch, kind, wire, rx, fate, spy;
    int64_t blk, idx, aead, held, rebuilt, out, size;
    double  sent;                      /* < 0: null */
} row_t;

static row_t row_blank(double t, int ch)
{
    row_t r = {t, (int8_t)ch, -1, -1, -1, -1, -1, NUL_I, NUL_I, NUL_I, NUL_I, NUL_I, NUL_I, NUL_I, -1.0};
    return r;
}

typedef struct {
    double t;
    int    level;                      /* 0 info, 1 attack, 2 alarm, 3 good */
    char   text[300];
} log_t;
static const char *LEVEL[] = {"info", "attack", "alarm", "good"};

typedef struct {
    double t;
    int    kind;                       /* 0 attack, 1 alarm, 2 key, 3 note */
    char   label[80];
} marker_t;
static const char *MARKER_KIND[] = {"attack", "alarm", "key", "note"};

/* ------------------------------------------------------------------------ */
/* Text helpers                                                             */
/* ------------------------------------------------------------------------ */

/** A number with thousands separators, in one of eight rotating buffers. */
static const char *num(uint64_t v)
{
    static char ring[8][32];
    static int  at;
    char       *out = ring[at++ % 8];
    char        raw[32];
    snprintf(raw, sizeof raw, "%llu", (unsigned long long)v);
    size_t n = strlen(raw), o = 0;
    for (size_t i = 0; i < n; i++) {
        if (i > 0 && (n - i) % 3 == 0) {
            out[o++] = ',';
        }
        out[o++] = raw[i];
    }
    out[o] = 0;
    return out;
}

/** "1 packet" / "2 packets" */
static const char *count_of(uint64_t v, const char *one, const char *many)
{
    static char ring[8][64];
    static int  at;
    char       *out = ring[at++ % 8];
    snprintf(out, 64, "%s %s", num(v), v == 1 ? one : many);
    return out;
}

static const char *ms(double t)
{
    static char ring[8][32];
    static int  at;
    char       *out = ring[at++ % 8];
    snprintf(out, 32, "%.1f ms", t);
    return out;
}

static const char *mode_text(link_mode_t mode)
{
    return mode == MODE_CLASSICAL ? "classical" : "quantum-safe";
}

/** @return whether `key` authenticates the packet (as test_threats.c, opens) */
static bool opens(const uint8_t key[32], const uint8_t *packet, const channel_t *ch)
{
    uint8_t symbol[PAYLOAD_BYTES_MAX];
    return wire_open(key, packet, ch->packet_bytes, symbol);
}

/** A packet made by hand: HDR || AEAD(key, nonce(counter), symbol, aad = HDR) (as test_threats.c, seal_by_hand) */
static void seal_by_hand(uint8_t *out, const uint8_t key[32], const uint8_t run_id[RUN_ID_BYTES], uint64_t counter,
                         uint8_t type, const void *body, size_t length, const channel_t *ch)
{
    uint8_t symbol[PAYLOAD_BYTES_MAX];
    symbol_make(symbol, ch->payload_bytes, type, body, length);
    wire_seal(key, run_id, counter, symbol, ch->payload_bytes, out);
}

static void hex16(const uint8_t *d, char *out)
{
    for (int i = 0; i < 8; i++) {
        sprintf(out + 2 * i, "%02x", d[i]);
    }
}

/* A growing string. */
typedef struct {
    char  *b;
    size_t len, cap;
} str_t;

static void s_add(str_t *s, const char *p, size_t n)
{
    if (s->len + n + 1 > s->cap) {
        size_t cap = s->cap ? s->cap : 65536;
        while (cap < s->len + n + 1) {
            cap *= 2;
        }
        s->b = realloc(s->b, cap);
        if (s->b == NULL) {
            perror("realloc");
            exit(2);
        }
        s->cap = cap;
    }
    memcpy(s->b + s->len, p, n);
    s->len += n;
    s->b[s->len] = 0;
}

static void s_cat(str_t *s, const char *p)
{
    s_add(s, p, strlen(p));
}

static void s_fmt(str_t *s, const char *fmt, ...)
{
    char    tmp[2048];
    va_list a;
    va_start(a, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, a);
    va_end(a);
    if (n < 0 || (size_t)n >= sizeof tmp) {
        fprintf(stderr, "internal error: text too long\n");
        exit(2);
    }
    s_add(s, tmp, (size_t)n);
}

/** A JSON string: quotes, backslash and control characters escaped, and < > & as \u escapes. */
static void j_str(str_t *s, const char *v)
{
    s_cat(s, "\"");
    for (const unsigned char *p = (const unsigned char *)v; *p; p++) {
        if (*p == '"' || *p == '\\') {
            char e[3] = {'\\', (char)*p, 0};
            s_cat(s, e);
        } else if (*p < 0x20 || *p == '<' || *p == '>' || *p == '&') {
            s_fmt(s, "\\u%04x", *p);
        } else {
            s_add(s, (const char *)p, 1);
        }
    }
    s_cat(s, "\"");
}

/** A number with at most three decimals, trailing zeros dropped. */
static void j_num(str_t *s, double v)
{
    char tmp[48];
    snprintf(tmp, sizeof tmp, "%.3f", v);
    char *dot = strchr(tmp, '.');
    if (dot != NULL) {
        char *end = tmp + strlen(tmp) - 1;
        while (end > dot && *end == '0') {
            *end-- = 0;
        }
        if (end == dot) {
            *end = 0;
        }
    }
    if (strcmp(tmp, "-0") == 0) {
        strcpy(tmp, "0");
    }
    s_cat(s, tmp);
}

static void j_int(str_t *s, int64_t v)
{
    if (v == NUL_I) {
        s_cat(s, "null");
    } else {
        s_fmt(s, "%lld", (long long)v);
    }
}

static void j_enum(str_t *s, const item_t *items, int v)
{
    if (v < 0) {
        s_cat(s, "null");
    } else {
        j_str(s, items[v].id);
    }
}

/* ------------------------------------------------------------------------ */
/* Recording one lane                                                       */
/* ------------------------------------------------------------------------ */

typedef struct lane     lane_t;
typedef struct scenario scenario_t;

/* What the sender put in a packet, known as it leaves. */
typedef struct {
    int      ch, kind, idx;
    int64_t  blk;
    double   t;
    uint64_t counter;
} pkt_t;

/* One direction of one lane. */
typedef struct {
    lane_t          *lane;
    int              ch;
    node_t          *tx, *rx;            /* the sending end, the receiving end                        */
    const channel_t *channel;
    uint64_t         base_block;         /* the first block of the recorded window                    */
    sender_stats_t   tx_last;            /* the sender's counters before the packet in flight         */
    receiver_stats_t rx0;                /* the receiver's counters at the window's start             */
    uint64_t         app0;               /* the sender's application bytes at the window's start      */
    uint64_t         app_mark;           /* the same at the start of the block being sent             */
    int64_t          block_bytes[WINDOW_FWD_BLOCKS + 4];   /* input bytes each block carried             */
    int8_t           block_fate[WINDOW_FWD_BLOCKS + 4];    /* -1 until known                              */
    row_t            fates[WINDOW_BLOCKS + 4];             /* block fates noted during one receive        */
    unsigned         n_fates;
    int              open_fate;          /* fates[] index awaiting its delivered-byte count, or -1     */
    uint64_t         bytes_mark;         /* delivered_bytes when that fate was noted                   */
    size_t           got0;               /* bytes the receiving end had delivered before the window   */
} chan_t;

typedef struct {
    const char *id, *role, *label, *note;
    link_mode_t mode;
    bool        feed;                    /* feed the input bytes                                       */
    bool        attacked;                /* the scenario's adversary acts in this lane                 */
    bool        spy;                     /* the passive quantum attacker tries every packet            */
} lane_spec_t;

#define MAX_ROWS 6000
#define MAX_LOG 60

struct lane {
    const scenario_t  *sc;
    const lane_spec_t *spec;
    sim_t             *sim;
    uint64_t           t0;
    chan_t             fwd, bwd;
    rng_t              adv;              /* the adversary's own seeded generator                      */
    row_t             *rows;
    size_t             n_rows;
    log_t              log[MAX_LOG];
    size_t             n_log;
    marker_t           marks[8];
    size_t             n_marks;
    const uint8_t     *input;
    size_t             input_len;
    bool               attacking, attack_done;
    double             attack_t0, attack_t1;
    uint64_t           last_keyed_era;
    bool               have_era;
    int                first_rx[N_WR][N_RX];   /* logged once per (wire, rx) pair                    */
    unsigned           fates_logged[N_FATE];
    bool               failed;           /* an internal inconsistency: the recording is not trusted    */
    char               why[300];
    void              *state;            /* the scenario's adversary state                             */
    buf_t              wire_fwd;         /* the forward packets as they left the sender (watch)        */
    bool               capture_wire;
    /* filled in at the end */
    receiver_stats_t   df, db;           /* receiver counters over the window: forward, backward       */
    const uint8_t     *got;
    size_t             got_len;
    uint8_t            got_sha[32];
    uint64_t           spy_tries, spy_opened;
    bool               spy_sanity_done, spy_sanity_ok;
    unsigned           spy_eras;
};

static lane_t *active;                   /* the lane being recorded                                    */

static void fail_lane(lane_t *L, const char *fmt, ...)
{
    if (L->failed) {
        return;
    }
    L->failed = true;
    va_list a;
    va_start(a, fmt);
    vsnprintf(L->why, sizeof L->why, fmt, a);
    va_end(a);
}

static double now(const lane_t *L)
{
    return (double)(L->sim->clock_ns - L->t0) / 1e6;
}

static void add_row(lane_t *L, const row_t *r)
{
    if (L->n_rows >= MAX_ROWS) {
        fail_lane(L, "more than %d rows", MAX_ROWS);
        return;
    }
    L->rows[L->n_rows++] = *r;
}

static void add_log(lane_t *L, double t, int level, const char *fmt, ...)
{
    if (L->n_log >= MAX_LOG) {
        return;
    }
    log_t *e = &L->log[L->n_log++];
    e->t     = t;
    e->level = level;
    va_list a;
    va_start(a, fmt);
    vsnprintf(e->text, sizeof e->text, fmt, a);
    va_end(a);
}

static void add_mark(lane_t *L, double t, int kind, const char *label)
{
    if (L->n_marks < sizeof L->marks / sizeof L->marks[0]) {
        marker_t *m = &L->marks[L->n_marks++];
        m->t        = t;
        m->kind     = kind;
        snprintf(m->label, sizeof m->label, "%s", label);
    }
}

/* ---- The receiver's counters ------------------------------------------- */

#define N_RSTAT (sizeof(receiver_stats_t) / sizeof(uint64_t))
_Static_assert(sizeof(receiver_stats_t) % sizeof(uint64_t) == 0, "receiver_stats_t is all uint64_t");

static receiver_stats_t stats_sub(const receiver_stats_t *a, const receiver_stats_t *b)
{
    receiver_stats_t r;
    uint64_t        *pr = (uint64_t *)&r;
    const uint64_t  *pa = (const uint64_t *)a, *pb = (const uint64_t *)b;
    for (size_t i = 0; i < N_RSTAT; i++) {
        pr[i] = pa[i] - pb[i];
    }
    return r;
}

/** What the receiver did with one packet, from the change in its counters.  @return -1 if unrecognised */
static int classify(const receiver_stats_t *d)
{
    if (d->packets == 1) {
        if (d->repeated == 1) {
            return R_DUPLICATE;
        }
        if (d->late == 1) {
            return R_LATE_OPENED;
        }
        return d->repeated == 0 && d->late == 0 ? R_ACCEPTED : -1;
    }
    if (d->packets != 0) {
        return -1;
    }
    const struct {
        uint64_t v;
        int      rx;
    } reasons[] = {{d->late, R_LATE},       {d->auth_failed, R_BAD_TAG}, {d->not_ready, R_NO_KEY},
                   {d->old_run, R_OLD_RUN}, {d->untried, R_UNTRIED},     {d->own_run, R_OWN_RUN},
                   {d->wrong_size, R_WRONG_SIZE}, {d->bad_version, R_BAD_VERSION},
                   {d->bad_reserved, R_BAD_RESERVED}};
    int found = -1;
    for (size_t i = 0; i < sizeof reasons / sizeof reasons[0]; i++) {
        if (reasons[i].v == 1 && found < 0) {
            found = reasons[i].rx;
        } else if (reasons[i].v != 0) {
            return -1;
        }
    }
    return found;
}

/* ---- The reorder window, observed --------------------------------------- */

static chan_t *chan_of_window(const rx_window_t *w)
{
    if (active == NULL) {
        return NULL;
    }
    if (w == &active->fwd.rx->peer.receiver.window) {
        return &active->fwd;
    }
    if (w == &active->bwd.rx->peer.receiver.window) {
        return &active->bwd;
    }
    return NULL;
}

/** The bytes delivered since the last block fate belong to that block. */
static void settle_bytes(chan_t *c)
{
    if (c->open_fate >= 0) {
        c->fates[c->open_fate].out = (int64_t)(c->rx->peer.receiver.stats.delivered_bytes - c->bytes_mark);
        c->open_fate               = -1;
    }
}

static void note_fate(chan_t *c, uint64_t block, int fate, int64_t held, int64_t rebuilt)
{
    if (c->n_fates >= sizeof c->fates / sizeof c->fates[0]) {
        fail_lane(c->lane, "too many block fates in one receive");
        return;
    }
    row_t *r   = &c->fates[c->n_fates];
    *r         = row_blank(now(c->lane), c->ch);
    r->blk     = (int64_t)block - (int64_t)c->base_block;
    r->fate    = (int8_t)fate;
    r->held    = held;
    r->rebuilt = rebuilt;
    r->out     = fate == F_LOST ? 0 : NUL_I;
    if (fate != F_LOST) {
        c->open_fate  = (int)c->n_fates;
        c->bytes_mark = c->rx->peer.receiver.stats.delivered_bytes;
    }
    c->n_fates++;
}

static unsigned popcount32(uint32_t x)
{
    unsigned n = 0;
    for (; x; x &= x - 1) {
        n++;
    }
    return n;
}

static rx_drain_t demo_window_next(rx_window_t *window, const channel_t *channel, const rs_t *rs,
                                   const uint8_t *out[K_MAX])
{
    chan_t *c = chan_of_window(window);
    if (c != NULL) {
        settle_bytes(c);
    }
    uint64_t   block   = window->next_block;
    rx_slot_t *slot    = &window->slots[block % WINDOW_BLOCKS];
    uint32_t   present = slot->used && slot->block_id == block ? slot->present : 0;
    rx_drain_t result  = rx_window_next(window, channel, rs, out);
    if (c != NULL) {
        uint32_t sources = (UINT32_C(1) << channel->k) - 1;
        switch (result) {
        case RX_DELIVERED:
            note_fate(c, block, F_COMPLETE, popcount32(present), 0);
            break;
        case RX_RECOVERED:
            note_fate(c, block, F_REBUILT, popcount32(present), channel->k - popcount32(present & sources));
            break;
        case RX_LOST:
            note_fate(c, block, F_LOST, popcount32(present), NUL_I);
            break;
        case RX_PREJOIN:
        case RX_NOTHING:
            break;
        }
    }
    return result;
}

static rx_insert_t demo_window_insert(rx_window_t *window, const channel_t *channel, uint64_t block_id,
                                      unsigned index, const uint8_t *symbol, uint64_t *lost_blocks)
{
    chan_t  *c     = chan_of_window(window);
    uint64_t from  = window->next_block;
    uint64_t lost0 = *lost_blocks;
    uint32_t present[WINDOW_BLOCKS];
    for (unsigned i = 0; i < WINDOW_BLOCKS; i++) {
        rx_slot_t *slot = &window->slots[(from + i) % WINDOW_BLOCKS];
        present[i]      = slot->used && slot->block_id == from + i ? slot->present : 0;
    }
    rx_insert_t result = rx_window_insert(window, channel, block_id, index, symbol, lost_blocks);
    if (c != NULL) {
        /* Blocks pushed out of the window: losses, unless before the block the run was joined in. */
        uint64_t noted = 0;
        for (uint64_t b = from; b < window->next_block; b++) {
            if (b > window->first_block) {
                note_fate(c, b, F_LOST, b - from < WINDOW_BLOCKS ? popcount32(present[b - from]) : 0, NUL_I);
                noted++;
            }
        }
        if (noted != *lost_blocks - lost0) {
            fail_lane(c->lane, "the window pushed out %llu blocks but counted %llu lost", (unsigned long long)noted,
                      (unsigned long long)(*lost_blocks - lost0));
        }
    }
    return result;
}

/* ---- Packets ------------------------------------------------------------ */

/** What the packet just sent carried, from the change in the sender's counters. */
static pkt_t sent_packet(chan_t *c, const uint8_t *p)
{
    const sender_stats_t *s = &c->tx->peer.sender.stats;
    pkt_t                 k;
    k.ch      = c->ch;
    k.t       = now(c->lane);
    k.counter = load_u64_be(p + OFFSET_COUNTER);
    k.blk     = (int64_t)(k.counter / c->channel->m) - (int64_t)c->base_block;
    k.idx     = (int)(k.counter % c->channel->m);
    if (s->repair_packets == c->tx_last.repair_packets + 1) {
        k.kind = K_REPAIR;
    } else if (s->key_symbols == c->tx_last.key_symbols + 1) {
        k.kind = K_KEYROW;
    } else if (s->data_symbols == c->tx_last.data_symbols + 1) {
        k.kind = K_DATA;
    } else if (s->dummy_symbols == c->tx_last.dummy_symbols + 1) {
        k.kind = K_FILL;
    } else {
        k.kind = -1;
        fail_lane(c->lane, "the sender's counters did not say what packet %llu carried", (unsigned long long)k.counter);
    }
    if (s->packets != c->tx_last.packets + 1) {
        fail_lane(c->lane, "the sender counted %llu packets for one", (unsigned long long)(s->packets - c->tx_last.packets));
    }
    if (k.idx == 0 && k.blk >= 0 && k.blk < (int64_t)(sizeof c->block_bytes / sizeof c->block_bytes[0])) {
        /* The block was built (and took its bytes from the stream) as its first packet was prepared. */
        c->block_bytes[k.blk] = (int64_t)(s->app_bytes - c->app_mark);
        c->app_mark           = s->app_bytes;
    }
    c->tx_last = *s;
    return k;
}

static const char *what_rx(int rx)
{
    switch (rx) {
    case R_ACCEPTED:     return "is accepted";
    case R_DUPLICATE:    return "is opened and discarded as a duplicate";
    case R_LATE:         return "is not needed, as its block is already done, and is not opened";
    case R_LATE_OPENED:  return "is opened, but not needed, as its block is already done";
    case R_BAD_TAG:      return "is refused: its authentication tag fails";
    case R_NO_KEY:       return "is refused: the receiver holds no key for its era";
    case R_OLD_RUN:      return "is refused without decryption, as a packet of an earlier run";
    case R_UNTRIED:      return "is refused without decryption, as an unknown run over the trial budget";
    case R_OWN_RUN:      return "is refused: it carries the receiver's own run id";
    case R_WRONG_SIZE:   return "is refused: wrong size";
    case R_BAD_VERSION:  return "is refused before decryption: wrong version byte";
    case R_BAD_RESERVED: return "is refused before decryption: reserved bytes not zero";
    }
    return "?";
}

static const char *what_wire(int wire)
{
    switch (wire) {
    case WR_ALTERED:  return "altered packet";
    case WR_INJECTED: return "packet of random bytes";
    case WR_FORGED:   return "forged packet with a well-formed header";
    case WR_REPLAYED: return "replayed packet";
    case WR_DELAYED:  return "reordered packet";
    case WR_EARLIER:  return "packet replayed from the earlier run";
    }
    return "packet";
}

/** Hands one packet to the receiving end and writes down what it did, then the block fates it caused. */
static int pass(chan_t *c, const uint8_t *p, size_t size, const pkt_t *k, int wire)
{
    lane_t          *L  = c->lane;
    receiver_stats_t a  = *rx_stats(c->rx);
    uint64_t         o0 = sim_aead_opens;
    c->n_fates          = 0;
    c->open_fate        = -1;
    node_receive(c->rx, p, size);
    settle_bytes(c);
    receiver_stats_t d  = stats_sub(rx_stats(c->rx), &a);
    int              rx = classify(&d);
    if (rx < 0) {
        fail_lane(L, "the receiver's counters changed in an unrecognised way for one packet");
        rx = R_BAD_TAG;
    }
    row_t r = row_blank(now(L), c->ch);
    if (k != NULL) {
        r.kind = (int8_t)k->kind;
        r.blk  = k->blk;
        r.idx  = k->idx;
        if (wire == WR_DELAYED) {
            r.sent = k->t;
        }
    }
    r.wire = (int8_t)wire;
    r.rx   = (int8_t)rx;
    r.aead = (int64_t)(sim_aead_opens - o0);
    r.size = (int64_t)size;
    add_row(L, &r);
    for (unsigned i = 0; i < c->n_fates; i++) {
        row_t *f = &c->fates[i];
        add_row(L, f);
        if (f->blk >= 0 && f->blk < (int64_t)(sizeof c->block_fate)) {
            c->block_fate[f->blk] = f->fate;
        }
        if (c->ch == CH_FWD && f->fate != F_COMPLETE && L->fates_logged[f->fate] < 3) {
            L->fates_logged[f->fate]++;
            if (f->fate == F_REBUILT) {
                add_log(L, f->t, 0, "Block %lld is rebuilt from repair packets: %s of its first 16 packets %s missing.",
                        (long long)f->blk, num((uint64_t)f->rebuilt), f->rebuilt == 1 ? "was" : "were");
            } else {
                add_log(L, f->t, 2, "Block %lld is reported lost: only %s of its 22 packets arrived, and 16 are needed.",
                        (long long)f->blk, num((uint64_t)f->held));
            }
        }
    }
    if (d.stall_alarms != 0) {
        add_log(L, r.t, 2, "The receiver raised a stall alarm.");
    }
    if (wire != WR_OK && c->ch == CH_FWD && !L->first_rx[wire][rx]) {
        L->first_rx[wire][rx] = 1;
        add_log(L, r.t, rx_is_accepted(rx) && wire != WR_DELAYED && wire != WR_REPLAYED ? 2 : 0, "The first %s %s.",
                what_wire(wire), what_rx(rx));
    }
    if (c->ch == CH_FWD) {
        receiver_t *rv = &c->rx->peer.receiver;
        if (rv->have_keyed_era && (!L->have_era || rv->last_keyed_era != L->last_keyed_era)) {
            if (L->have_era) {
                add_log(L, r.t, 0, "The forward channel moves to the next era key, made by a fresh key exchange.");
                add_mark(L, r.t, 2, "new keys");
            }
            L->have_era       = true;
            L->last_keyed_era = rv->last_keyed_era;
        }
    }
    return rx;
}

static void drop_row(chan_t *c, const pkt_t *k)
{
    row_t r = row_blank(now(c->lane), c->ch);
    r.kind  = (int8_t)k->kind;
    r.blk   = k->blk;
    r.idx   = k->idx;
    r.wire  = WR_DROPPED;
    r.size  = (int64_t)c->channel->packet_bytes;
    add_row(c->lane, &r);
}

/* ------------------------------------------------------------------------ */
/* Scenarios                                                                */
/* ------------------------------------------------------------------------ */

typedef struct {
    bool ok, expect;
    char text[400];
} check_t;

typedef struct {
    const scenario_t *sc;
    lane_t           *lanes[2];
    check_t           checks[12];
    unsigned          n_checks;
    char              headline[300], detail[600];
    bool              failed;
} trace_t;

struct scenario {
    const char *id, *group, *title, *blurb, *outcome;
    const char *attacker, *defence, *why, *spec;
    const char *attack_log;            /* the log line as the attack starts                         */
    const char *attack_mark;
    uint64_t    seed, adv_seed;
    lane_spec_t lanes[2];
    bool        phrase_input;          /* the input is a repeated phrase, not random bytes           */
    void (*pre)(lane_t *);             /* before the link is keyed (the earlier run)                 */
    void (*attack)(chan_t *, const uint8_t *, size_t, const pkt_t *);
    void (*attack_end)(chan_t *);      /* the attack window closes                                    */
    void (*judge)(trace_t *);
};

static void check(trace_t *T, bool ok, bool expect, const char *fmt, ...)
{
    check_t *c = &T->checks[T->n_checks++];
    c->ok      = ok;
    c->expect  = expect;
    va_list a;
    va_start(a, fmt);
    vsnprintf(c->text, sizeof c->text, fmt, a);
    va_end(a);
}

/* Row tallies used by several judges. */
static uint64_t tally(const lane_t *L, int ch, int wire, bool (*rx_ok)(int))
{
    uint64_t n = 0;
    for (size_t i = 0; i < L->n_rows; i++) {
        const row_t *r = &L->rows[i];
        if (r->fate < 0 && r->ch == ch && (wire < 0 || r->wire == wire) && (rx_ok == NULL || (r->rx >= 0 && rx_ok(r->rx)))) {
            n++;
        }
    }
    return n;
}

static uint64_t tally_aead(const lane_t *L, int wire)
{
    uint64_t n = 0;
    for (size_t i = 0; i < L->n_rows; i++) {
        if (L->rows[i].fate < 0 && L->rows[i].ch == CH_FWD && L->rows[i].wire == wire && L->rows[i].aead > 0) {
            n += (uint64_t)L->rows[i].aead;
        }
    }
    return n;
}

static bool intact(const lane_t *L)
{
    return L->got_len == L->input_len && memcmp(L->got, L->input, L->input_len) == 0;
}

/** Checks every lane shares: the delivered bytes against the input, by SHA-256. */
static void check_intact(trace_t *T, const lane_t *L, const char *who)
{
    uint8_t in_sha[32];
    sha256(L->input, L->input_len, in_sha);
    bool same = L->got_len == L->input_len && memcmp(in_sha, L->got_sha, 32) == 0 && intact(L);
    check(T, same, true, "%s delivered %s of %s input bytes, and their SHA-256 equals the input's.", who,
          num(L->got_len), num(L->input_len));
}

static bool never_refused_genuine(const lane_t *L)
{
    for (size_t i = 0; i < L->n_rows; i++) {
        const row_t *r = &L->rows[i];
        if (r->fate < 0 && (r->wire == WR_OK || r->wire == WR_DELAYED) && r->rx >= 0 && rx_is_refused(r->rx)) {
            return false;
        }
    }
    return true;
}

/* ---- drop-within-budget -------------------------------------------------- */

typedef struct {
    int64_t  block;
    unsigned in_block, max_in_block, n;
} drop_state_t;

/** 12 % random loss, never more than r packets of one block (test_threats.c, hook_drop_within). */
static void attack_drop_within(chan_t *c, const uint8_t *p, size_t size, const pkt_t *k)
{
    drop_state_t *s = c->lane->state;
    if (k->blk != s->block) {
        s->block    = k->blk;
        s->in_block = 0;
    }
    if (s->in_block < c->channel->r && rng_unit(&c->lane->adv) < 0.12) {
        s->n++;
        if (++s->in_block > s->max_in_block) {
            s->max_in_block = s->in_block;
        }
        drop_row(c, k);
        return;
    }
    pass(c, p, size, k, WR_OK);
}

static void judge_drop_within(trace_t *T)
{
    lane_t       *R = T->lanes[0], *A = T->lanes[1];
    drop_state_t *s = A->state;
    check_intact(T, R, "The untouched run");
    check_intact(T, A, "The attacked run");
    check(T, A->df.lost_blocks == 0, true, "The receiver reported no block lost.");
    check(T, A->df.recovered_blocks > 0, true, "The receiver rebuilt %s from repair packets.",
          count_of(A->df.recovered_blocks, "block", "blocks"));
    check(T, s->max_in_block <= FWD_R, true, "The adversary dropped %s, at most %s of any one block, within the budget of %d repairs.",
          count_of(s->n, "packet", "packets"), num(s->max_in_block), FWD_R);
    snprintf(T->headline, sizeof T->headline, "Every dropped packet was made good by the repair packets of its block.");
    snprintf(T->detail, sizeof T->detail,
             "The adversary dropped %s of the forward channel. The receiver rebuilt %s and delivered all %s bytes, "
             "the same bytes as the untouched run.",
             count_of(s->n, "packet", "packets"), count_of(A->df.recovered_blocks, "block", "blocks"),
             num(A->got_len));
}

/* ---- drop-burst ------------------------------------------------------------ */

typedef struct {
    unsigned count, n;
} burst_state_t;

/** Bursts of 9 consecutive packets every 60 (test_threats.c, hook_burst): more than r = 6 of a block. */
static void attack_burst(chan_t *c, const uint8_t *p, size_t size, const pkt_t *k)
{
    burst_state_t *s = c->lane->state;
    if (s->count++ % 60 < 9) {
        s->n++;
        drop_row(c, k);
        return;
    }
    pass(c, p, size, k, WR_OK);
}

/** The input with the bytes of every block the receiver reported lost cut out. */
static bool equals_input_less_lost(const lane_t *L, uint64_t *expected_len)
{
    const chan_t *c   = &L->fwd;
    size_t        at  = 0, out = 0;
    bool          ok  = true;
    for (int b = 0; b < WINDOW_FWD_BLOCKS; b++) {
        size_t n = (size_t)c->block_bytes[b];
        if (c->block_fate[b] < 0) {
            return false;
        }
        if (c->block_fate[b] != F_LOST) {
            ok = ok && out + n <= L->got_len && memcmp(L->got + out, L->input + at, n) == 0;
            out += n;
        }
        at += n;
    }
    *expected_len = out;
    return ok && out == L->got_len && at == L->input_len;
}

static void judge_burst(trace_t *T)
{
    lane_t        *R = T->lanes[0], *A = T->lanes[1];
    burst_state_t *s = A->state;
    uint64_t       expected;
    bool           exact = equals_input_less_lost(A, &expected);
    check_intact(T, R, "The untouched run");
    check(T, A->df.lost_blocks > 0, true, "The receiver reported %s lost.", count_of(A->df.lost_blocks, "block", "blocks"));
    check(T, exact, true,
          "Every byte the attacked run delivered is the input's own, in order: the input less the %s bytes of the "
          "lost blocks.", num(A->input_len - A->got_len));
    check(T, never_refused_genuine(A), true, "No packet that reached the receiver unchanged was refused.");
    snprintf(T->headline, sizeof T->headline, "Blocks that lost more than six packets were reported lost, and nothing false was delivered.");
    snprintf(T->detail, sizeof T->detail,
             "The adversary dropped %s in bursts of nine. The receiver rebuilt %s, reported %s lost and delivered "
             "%s of %s bytes, each one in its right place.",
             count_of(s->n, "packet", "packets"), count_of(A->df.recovered_blocks, "block", "blocks"),
             count_of(A->df.lost_blocks, "block", "blocks"), num(A->got_len), num(A->input_len));
}

/* ---- corrupt --------------------------------------------------------------- */

typedef struct {
    unsigned n;
    bool     control;                  /* drop the chosen packets instead of altering them          */
} corrupt_state_t;

/** 8 % of packets get one bit flipped anywhere, header included (test_threats.c, hook_corrupt). */
static void attack_corrupt(chan_t *c, const uint8_t *p, size_t size, const pkt_t *k)
{
    corrupt_state_t *s = c->lane->state;
    if (rng_unit(&c->lane->adv) < 0.08) {
        uint8_t  b[PACKET_BYTES_MAX_CHANNEL];
        uint32_t at = rng_below(&c->lane->adv, (uint32_t)size), bit = rng_below(&c->lane->adv, 8);
        s->n++;
        if (s->control) {
            drop_row(c, k);
            return;
        }
        memcpy(b, p, size);
        b[at] ^= (uint8_t)(1u << bit);
        pass(c, b, size, k, WR_ALTERED);
        return;
    }
    pass(c, p, size, k, WR_OK);
}

static lane_t *record_lane(const scenario_t *sc, const lane_spec_t *spec, const uint8_t *input, size_t n, bool control);
static void    lane_free(lane_t *L);

static void judge_corrupt(trace_t *T)
{
    lane_t          *R = T->lanes[0], *A = T->lanes[1];
    corrupt_state_t *s = A->state;
    uint64_t altered = tally(A, CH_FWD, WR_ALTERED, NULL), altered_in = tally(A, CH_FWD, WR_ALTERED, rx_is_accepted);
    /* The threat suite's control: the same run, the same choices, with the chosen packets dropped instead. */
    lane_t *C = record_lane(T->sc, &T->sc->lanes[1], A->input, A->input_len, true);
    bool    same = C != NULL && !C->failed && C->df.packets == A->df.packets &&
                C->df.recovered_blocks == A->df.recovered_blocks && C->df.lost_blocks == A->df.lost_blocks &&
                C->got_len == A->got_len && memcmp(C->got_sha, A->got_sha, 32) == 0;
    check_intact(T, R, "The untouched run");
    check_intact(T, A, "The attacked run");
    check(T, altered_in == 0, true, "None of the %s altered packets was accepted.", num(altered));
    check(T, A->df.lost_blocks == 0, true, "The receiver reported no block lost.");
    check(T, same, true,
          "A third run that dropped the same %s packets instead gave the receiver the same counts: %s accepted, %s "
          "rebuilt, the same bytes delivered.", num(altered), count_of(C ? C->df.packets : 0, "packet", "packets"),
          count_of(C ? C->df.recovered_blocks : 0, "block", "blocks"));
    snprintf(T->headline, sizeof T->headline, "Altered packets failed their checks and were treated as lost, and the repairs made them good.");
    snprintf(T->detail, sizeof T->detail,
             "The adversary flipped one bit in each of %s. The receiver refused every one, rebuilt %s and delivered "
             "all %s bytes unchanged.",
             count_of(s->n, "packet", "packets"), count_of(A->df.recovered_blocks, "block", "blocks"), num(A->got_len));
    lane_free(C);
}

/* ---- inject ---------------------------------------------------------------- */

typedef struct {
    unsigned random, forged;
} inject_state_t;

/**
 * Beside a genuine packet, sometimes random bytes of the packet's size (hook_inject_random), sometimes the
 * genuine header with a counter 1 to 63 ahead and a made-up body (hook_forge_header).
 */
static void attack_inject(chan_t *c, const uint8_t *p, size_t size, const pkt_t *k)
{
    inject_state_t *s = c->lane->state;
    rng_t          *g = &c->lane->adv;
    pass(c, p, size, k, WR_OK);
    double u = rng_unit(g);
    uint8_t b[PACKET_BYTES_MAX_CHANNEL];
    if (u < 0.15) {
        rng_bytes(g, b, size);
        pass(c, b, size, NULL, WR_INJECTED);
        s->random++;
    } else if (u < 0.30) {
        memcpy(b, p, HEADER_BYTES);
        store_u64_be(b + OFFSET_COUNTER, load_u64_be(p + OFFSET_COUNTER) + 1 + rng_below(g, 63));
        rng_bytes(g, b + HEADER_BYTES, size - HEADER_BYTES);
        pass(c, b, size, NULL, WR_FORGED);
        s->forged++;
    }
}

static void judge_inject(trace_t *T)
{
    lane_t         *R = T->lanes[0], *A = T->lanes[1];
    inject_state_t *s = A->state;
    uint64_t        in_r = tally(A, CH_FWD, WR_INJECTED, rx_is_accepted), in_f = tally(A, CH_FWD, WR_FORGED, rx_is_accepted);
    check_intact(T, R, "The untouched run");
    check_intact(T, A, "The attacked run");
    check(T, in_r == 0 && in_f == 0, true, "None of the %s forgeries was accepted: %s of random bytes, %s with a genuine header.",
          num(s->random + s->forged), num(s->random), num(s->forged));
    check(T, A->df.packets == R->df.packets, true,
          "The attacked receiver accepted %s, exactly as many as the untouched one.", count_of(A->df.packets, "packet", "packets"));
    check(T, A->df.runs == 0 && A->df.rejoin == 0, true, "The receiver kept the sender's run and its reorder window throughout.");
    snprintf(T->headline, sizeof T->headline, "Every forged packet was refused, and the real traffic went through unchanged.");
    snprintf(T->detail, sizeof T->detail,
             "The adversary slipped %s into the forward channel. The receiver refused all of them (%s on the version "
             "or reserved bytes before any decryption, %s on the authentication tag) and delivered all %s bytes.",
             count_of(s->random + s->forged, "forged packet", "forged packets"),
             num(A->df.bad_version + A->df.bad_reserved), num(A->df.auth_failed), num(A->got_len));
}

/* ---- replay ---------------------------------------------------------------- */

typedef struct {
    uint8_t  early[40][PACKET_BYTES_MAX_CHANNEL];
    pkt_t    early_k[40];
    unsigned n_early, replayed_old, doubled;
    double   old_t0;
} replay_state_t;

enum { DOUBLE_TO = 14, OLD_FROM = 20 };

/**
 * Every packet of blocks 2 to 13 sent twice, the first 40 kept; from block 20, one of those 40 beside each
 * packet (test_threats.c, hook_duplicate and the replay that follows it).
 */
static void attack_replay(chan_t *c, const uint8_t *p, size_t size, const pkt_t *k)
{
    replay_state_t *s = c->lane->state;
    if (k->blk < DOUBLE_TO) {
        if (s->n_early < 40) {
            memcpy(s->early[s->n_early], p, size);
            s->early_k[s->n_early++] = *k;
        }
        pass(c, p, size, k, WR_OK);
        pass(c, p, size, k, WR_REPLAYED);
        s->doubled++;
        return;
    }
    pass(c, p, size, k, WR_OK);
    if (k->blk >= OLD_FROM && s->replayed_old < s->n_early) {
        if (s->replayed_old == 0) {
            s->old_t0 = k->t;
        }
        pass(c, s->early[s->replayed_old], size, &s->early_k[s->replayed_old], WR_REPLAYED);
        s->replayed_old++;
    }
}

static void judge_replay(trace_t *T)
{
    lane_t         *R = T->lanes[0], *A = T->lanes[1];
    replay_state_t *s = A->state;
    uint64_t        rep = tally(A, CH_FWD, WR_REPLAYED, NULL), dups = 0;
    /* The old replays: rows of replayed packets from blocks before DOUBLE_TO, sent after OLD_FROM began. */
    uint64_t old_rows = 0, old_opens = 0, old_late = 0, fresh_accepted = 0;
    for (size_t i = 0; i < A->n_rows; i++) {
        const row_t *r = &A->rows[i];
        if (r->fate >= 0 || r->ch != CH_FWD || r->wire != WR_REPLAYED) {
            continue;
        }
        if (r->rx == R_ACCEPTED) {
            fresh_accepted++;
        }
        dups += r->rx == R_DUPLICATE;
        if (s->replayed_old > 0 && r->t >= s->old_t0) {
            old_rows++;
            old_opens += (uint64_t)r->aead;
            old_late += r->rx == R_LATE;
        }
    }
    check_intact(T, R, "The untouched run");
    check_intact(T, A, "The attacked run");
    check(T, fresh_accepted == 0, true, "None of the %s replayed packets was taken as new.", num(rep));
    check(T, old_rows == s->replayed_old && old_late == old_rows && old_opens == 0, true,
          "All %s packets replayed from long-finished blocks were set aside without a single decryption.",
          num(s->replayed_old));
    snprintf(T->headline, sizeof T->headline, "Replayed packets were set aside, and every byte was delivered exactly once.");
    snprintf(T->detail, sizeof T->detail,
             "The adversary sent %s twice and later replayed %s of them again. The receiver opened and discarded %s "
             "as duplicates, set %s aside without decryption, and delivered all %s bytes once.",
             count_of(s->doubled, "packet", "packets"), num(s->replayed_old), num(dups), num(rep - dups), num(A->got_len));
}

/* ---- reorder --------------------------------------------------------------- */

typedef struct {
    uint8_t  pool[25][PACKET_BYTES_MAX_CHANNEL];
    pkt_t    pool_k[25];
    unsigned n, moved;
} reorder_state_t;

/** 24-deep random reordering: a packet joins a pool and a random one of 25 leaves (hook_reorder). */
static void attack_reorder(chan_t *c, const uint8_t *p, size_t size, const pkt_t *k)
{
    reorder_state_t *s = c->lane->state;
    memcpy(s->pool[s->n], p, size);
    s->pool_k[s->n++] = *k;
    if (s->n > 24) {
        unsigned i = rng_below(&c->lane->adv, s->n);
        uint8_t  out[PACKET_BYTES_MAX_CHANNEL];
        pkt_t    ok = s->pool_k[i];
        memcpy(out, s->pool[i], size);
        memmove(s->pool[i], s->pool[i + 1], (size_t)(s->n - i - 1) * sizeof s->pool[0]);
        memmove(&s->pool_k[i], &s->pool_k[i + 1], (size_t)(s->n - i - 1) * sizeof s->pool_k[0]);
        s->n--;
        s->moved++;
        pass(c, out, size, &ok, WR_DELAYED);
    }
}

static void end_reorder(chan_t *c)
{
    reorder_state_t *s = c->lane->state;
    for (unsigned i = 0; i < s->n; i++) {
        s->moved++;
        pass(c, s->pool[i], c->channel->packet_bytes, &s->pool_k[i], WR_DELAYED);
    }
    s->n = 0;
}

static void judge_reorder(trace_t *T)
{
    lane_t          *R = T->lanes[0], *A = T->lanes[1];
    reorder_state_t *s = A->state;
    double           worst = 0;
    uint64_t         out_of_order = 0;
    uint64_t         last_counter = 0;
    for (size_t i = 0; i < A->n_rows; i++) {
        const row_t *r = &A->rows[i];
        if (r->fate < 0 && r->ch == CH_FWD && r->wire == WR_DELAYED) {
            if (r->t - r->sent > worst) {
                worst = r->t - r->sent;
            }
            uint64_t counter = (uint64_t)(r->blk * FWD_M + r->idx);
            out_of_order += counter < last_counter;
            last_counter = counter > last_counter ? counter : last_counter;
        }
    }
    check_intact(T, R, "The untouched run");
    check_intact(T, A, "The attacked run");
    check(T, A->df.lost_blocks == 0, true, "The receiver reported no block lost.");
    check(T, never_refused_genuine(A), true, "No delayed packet was refused.");
    snprintf(T->headline, sizeof T->headline, "Shuffled packets were put back in order inside the reorder window.");
    snprintf(T->detail, sizeof T->detail,
             "The adversary held back all %s of the attack and released them in a shuffled order, %s arriving after "
             "a later packet, each delayed by up to %s. The receiver delivered all %s bytes in order.",
             count_of(s->moved, "packet", "packets"), num(out_of_order), ms(worst), num(A->got_len));
}

/* ---- earlier-run ----------------------------------------------------------- */

typedef struct {
    buf_t     recorded;                /* run A's forward packets                                      */
    unsigned  count, *order, used;
    bool      adopted;
    uint64_t  runs_after;
    size_t    a_bytes;
    uint8_t   run_b[RUN_ID_BYTES];
} earlier_state_t;

static void hook_record_a(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    earlier_state_t *s = ctx;
    buf_add(&s->recorded, p, size);
    node_receive(to, p, size);
}

static bool runs_two(sim_t *sim, void *ctx)
{
    (void)ctx;
    return rx_stats(sim->enclave)->runs == 2;
}

/** Run A, recorded by the adversary; then the sender restarts as run B (test_threats.c, s_replay_old_run). */
static void pre_earlier(lane_t *L)
{
    earlier_state_t *s   = L->state;
    sim_t           *sim = L->sim;
    sim_key_up(sim);
    rng_t    mr    = {0x5eed22};
    uint8_t *first = random_message(&mr, 20000);
    node_feed(sim->external, first, 20000);
    sim_run(sim, 200, (adversary_t){hook_record_a, s}, NONE);
    free(first);
    node_t *old   = sim->external;
    sim->external = node_new(ROLE_EXTERNAL, sim->mode, sim->clock_ns, &sim->rng);
    node_free(old);
    sim_run_until(sim, runs_two, NULL, 200, 1, NONE, NONE);
    s->adopted = rx_stats(sim->enclave)->runs == 2 &&
                 memcmp(sim->enclave->peer.receiver.keys.run_id, sim->external->peer.keys.run_id, RUN_ID_BYTES) == 0;
    memcpy(s->run_b, sim->external->peer.keys.run_id, RUN_ID_BYTES);
    s->count = (unsigned)(s->recorded.len / FWD_PACKET_BYTES);
    s->order = malloc(s->count * sizeof *s->order);
    for (unsigned i = 0; i < s->count; i++) {
        s->order[i] = i;
    }
    for (unsigned i = 0; i < s->count; i++) {     /* the replay order: a shuffle of the recording */
        unsigned j = i + rng_below(&L->adv, s->count - i), t = s->order[i];
        s->order[i] = s->order[j];
        s->order[j] = t;
    }
    s->a_bytes = sim->enclave->got.len;
}

/** Beside every other packet of run B, one packet of run A, each once, in shuffled order: 300 in all. */
static void attack_earlier(chan_t *c, const uint8_t *p, size_t size, const pkt_t *k)
{
    earlier_state_t *s = c->lane->state;
    pass(c, p, size, k, WR_OK);
    if (k->idx % 2 == 1 && s->used < 300 && s->used < s->count) {
        pass(c, s->recorded.b + (size_t)s->order[s->used++] * size, size, NULL, WR_EARLIER);
    }
}

static void judge_earlier(trace_t *T)
{
    lane_t          *R = T->lanes[0], *A = T->lanes[1];
    earlier_state_t *s = A->state;
    uint64_t         n = tally(A, CH_FWD, WR_EARLIER, NULL);
    uint64_t         old = 0;
    for (size_t i = 0; i < A->n_rows; i++) {
        old += A->rows[i].fate < 0 && A->rows[i].wire == WR_EARLIER && A->rows[i].rx == R_OLD_RUN;
    }
    uint64_t opens = tally_aead(A, WR_EARLIER);
    bool     kept  = memcmp(A->sim->enclave->peer.receiver.keys.run_id, s->run_b, RUN_ID_BYTES) == 0;
    check(T, s->adopted && ((earlier_state_t *)R->state)->adopted, true,
          "In both runs the receiver adopted the restarted sender's new run before the recording began.");
    check_intact(T, R, "The untouched run");
    check_intact(T, A, "The attacked run");
    check(T, n == 300 && old == n, true, "All %s packets of the earlier run were refused as an earlier run's.", num(n));
    check(T, opens == 0, true, "Refusing them cost no decryption at all: the counter check comes first.");
    check(T, kept && A->df.runs == 0, true, "The receiver kept the current run: no run was adopted during the replay.");
    snprintf(T->headline, sizeof T->headline, "The recorded earlier run was refused on sight, and the current run carried on.");
    snprintf(T->detail, sizeof T->detail,
             "The adversary replayed %s it had recorded before the sender restarted. The receiver refused all of them "
             "by their counters, with no decryption, and delivered all %s bytes of the current run.",
             count_of(n, "packet", "packets"), num(A->got_len));
}

/* ---- watch ----------------------------------------------------------------- */

static void judge_watch(trace_t *T)
{
    lane_t  *I = T->lanes[0], *B = T->lanes[1];
    uint64_t pkts[2][N_CH] = {{0}}, wrong[2] = {0}, keyrows[2] = {0}, data[2] = {0};
    bool     same_times = true;
    size_t   ri[2] = {0, 0};
    for (int l = 0; l < 2; l++) {
        lane_t *L = T->lanes[l];
        for (size_t i = 0; i < L->n_rows; i++) {
            const row_t *r = &L->rows[i];
            if (r->fate >= 0) {
                continue;
            }
            pkts[l][r->ch]++;
            wrong[l] += r->size != (r->ch == CH_FWD ? FWD_PACKET_BYTES : BWD_PACKET_BYTES);
            keyrows[l] += r->kind == K_KEYROW;
            data[l] += r->kind == K_DATA;
        }
    }
    /* The packet times, channel by channel, side by side. */
    for (;;) {
        while (ri[0] < I->n_rows && I->rows[ri[0]].fate >= 0) {
            ri[0]++;
        }
        while (ri[1] < B->n_rows && B->rows[ri[1]].fate >= 0) {
            ri[1]++;
        }
        if (ri[0] >= I->n_rows || ri[1] >= B->n_rows) {
            same_times = same_times && ri[0] >= I->n_rows && ri[1] >= B->n_rows;
            break;
        }
        const row_t *a = &I->rows[ri[0]++], *b = &B->rows[ri[1]++];
        same_times = same_times && a->t == b->t && a->ch == b->ch && a->size == b->size && a->idx == b->idx;
    }
    /* The busy run's input is a repeated phrase: look for pieces of it in what went on the wire. */
    bool leak = false;
    for (size_t i = 0; i + 16 <= B->input_len && i < 4000; i += 97) {
        leak = leak || memmem(B->wire_fwd.b, B->wire_fwd.len, B->input + i, 16) != NULL;
    }
    check(T, wrong[0] == 0 && wrong[1] == 0, true,
          "Every forward packet in both runs was %s bytes and every backward packet %s bytes.", num(FWD_PACKET_BYTES),
          num(BWD_PACKET_BYTES));
    check(T, same_times && pkts[0][CH_FWD] == pkts[1][CH_FWD] && pkts[0][CH_BWD] == pkts[1][CH_BWD], true,
          "Both runs sent the same packets at the same link times: %s forward and %s backward.", num(pkts[1][CH_FWD]),
          num(pkts[1][CH_BWD]));
    check(T, keyrows[0] == keyrows[1], true, "Both runs carried key rows in the same places: %s each.", num(keyrows[1]));
    check(T, !leak, true, "No 16-byte piece of the busy run's text appears anywhere in its packets.");
    check(T, data[0] == 0 && I->got_len == 0, true, "The idle run carried no application data.");
    check_intact(T, B, "The busy run");
    snprintf(T->headline, sizeof T->headline, "An observer sees the same packets at the same times whether the link is idle or busy.");
    snprintf(T->detail, sizeof T->detail,
             "Both runs sent %s forward and %s backward packets of fixed size on the same schedule. The busy run "
             "carried %s data packets holding %s bytes, where the idle run sent filler.",
             num(pkts[1][CH_FWD]), num(pkts[1][CH_BWD]), num(data[1]), num(B->got_len));
}

/* ---- quantum --------------------------------------------------------------- */

typedef struct {
    bool    have[4];
    uint64_t era[4];
    uint8_t key[4][32];
} spy_cache_t;

/*
 * The passive attacker of test_threats.c, s_quantum_passive: it holds the pre-shared key and a quantum
 * computer, so every X25519 value is known to it.  The computer is stood in for by reading the X25519
 * secrets out of the receiving end, as the threat suite does.  For the era of a packet it takes the CT
 * that era's key rows carried, works out root and the era secret from the X25519 terms alone, and tries
 * the key on the packet.  It changes nothing on the wire.
 */
static bool spy_key(lane_t *L, uint64_t g, uint8_t key[32])
{
    spy_cache_t *s = L->state;
    for (int i = 0; i < 4; i++) {
        if (s->have[i] && s->era[i] == g) {
            memcpy(key, s->key[i], 32);
            return true;
        }
    }
    node_t            *enc = L->sim->enclave, *ext = L->sim->external;
    const ct_record_t *ct  = ct_record(ext, g);
    if (ct == NULL) {
        return false;
    }
    const dk_t *dk = engine_dk(enc, load_u64_be(ct->obj));
    if (dk == NULL) {
        return false;
    }
    const exchange_identity_t *id = &enc->peer.id.ex;
    uint8_t x_static[32], root[32], ee[32], es[32], se[32], S[32];
    x25519(x_static, id->own_sk, id->peer_pk);
    kdf_root(enc->peer.id.psk, ext->peer.keys.run_id, x_static, root);
    const uint8_t *fresh = ct->obj + 8;
    x25519(ee, dk->xs, fresh);
    x25519(es, id->own_sk, fresh);
    x25519(se, dk->xs, id->peer_pk);
    kdf_era_secret(ee, es, se, NULL, 0, S);
    kdf_packet_key(root, S, key);
    if (L->sim->mode == MODE_PQ && !L->spy_sanity_done) {
        /* The same derivation with the ML-KEM secrets and the true root: it must give the real key. */
        uint8_t kem[KDF_ERA_KEM_TERMS][32], S2[32], real[32];
        mlkem768_decaps(dk->kem, fresh + 32, kem[0]);
        mlkem768_decaps(id->own_kem_dk, fresh + 32 + MLKEM768_CT_BYTES, kem[1]);
        memcpy(kem[2], dk->kem_se, 32);
        kdf_era_secret(ee, es, se, (const uint8_t (*)[32])kem, KDF_ERA_KEM_TERMS, S2);
        kdf_packet_key(enc->peer.receiver.keys.root, S2, real);
        const uint8_t *held = era_key(&enc->peer.receiver, g);
        L->spy_sanity_done  = true;
        L->spy_sanity_ok    = held != NULL && memcmp(held, real, 32) == 0;
    }
    int slot = (int)(L->spy_eras++ % 4);
    s->have[slot] = true;
    s->era[slot]  = g;
    memcpy(s->key[slot], key, 32);
    return true;
}

static void spy_on(chan_t *c, const uint8_t *p, const pkt_t *k)
{
    lane_t *L = c->lane;
    if (k->idx < (int)L->sim->external->peer.send_key_rows) {
        return;                         /* key rows carry only public key material */
    }
    uint64_t g = k->counter / c->channel->m / c->channel->era_blocks;
    uint8_t  key[32];
    if (!spy_key(L, g, key)) {
        fail_lane(L, "the attacker's inputs for era %llu were not available", (unsigned long long)g);
        return;
    }
    bool opened = opens(key, p, c->channel);
    L->spy_tries++;
    L->spy_opened += opened;
    /* The packet's row was the last one written for it (the block fates follow it). */
    for (size_t i = L->n_rows; i-- > 0;) {
        row_t *r = &L->rows[i];
        if (r->fate < 0 && r->ch == CH_FWD && r->blk == k->blk && r->idx == k->idx) {
            r->spy = opened ? S_OPENED : S_FAILED;
            break;
        }
    }
}

static void judge_quantum(trace_t *T)
{
    lane_t *C = T->lanes[0], *Q = T->lanes[1];
    check_intact(T, C, "The classical-mode run");
    check_intact(T, Q, "The quantum-safe run");
    check(T, Q->spy_tries > 0 && Q->spy_opened == 0, true,
          "In quantum-safe mode the attacker decrypted none of the %s packets it tried.", num(Q->spy_tries));
    check(T, Q->spy_sanity_ok, true,
          "With the ML-KEM secrets and the true root added, the same derivation gives the receiver's own era key, so "
          "the attempt was otherwise right.");
    check(T, C->spy_opened == 0, false,
          "In classical mode the attacker decrypted %s of the %s packets it tried: this is the documented gap.",
          num(C->spy_opened), num(C->spy_tries));
    snprintf(T->headline, sizeof T->headline, "Classical mode falls to a quantum attacker who holds the pre-shared key; quantum-safe mode does not.");
    snprintf(T->detail, sizeof T->detail,
             "Holding the pre-shared key and every X25519 secret, the attacker decrypted %s of %s recorded packets "
             "sealed under era keys in classical mode and %s of %s in quantum-safe mode. The quantum-safe mode closes the gap.",
             num(C->spy_opened), num(C->spy_tries), num(Q->spy_opened), num(Q->spy_tries));
}

/* ---- stolen-key ------------------------------------------------------------ */

typedef struct {
    bool     ready;
    uint8_t  guess_ss[32];             /* the thief's stand-in for the static secret it lacks         */
    uint8_t  fake_run[RUN_ID_BYTES];   /* the run id of its spoofed new run                            */
    uint8_t  key[32];                  /* the packet key it derives for the sender's run               */
    uint8_t  fake_key[32];             /* the K0 of its spoofed run                                     */
    uint8_t  run_id[RUN_ID_BYTES];
    unsigned new_run, same_run;
    bool     sanity_done, sanity_ok;
} thief_t;

/*
 * The thief of test_threats.c, s_stolen_psk: it holds the whole pre-shared key, both shares, and neither
 * end's key file.  root = HKDF(run_id, psk || static_secret) needs the static secret, which it does not
 * have; it uses a guess (seeded random bytes), derives the packet key K0 would be under that guess, and
 * tries it on every packet.  It also forges packets under keys it can derive: a spoofed new run, and
 * packets of the sender's own run.  None of these touches a key row or a key exchange message.
 */
static void thief_ready(lane_t *L, const uint8_t *p)
{
    thief_t *s = L->state;
    if (s->ready) {
        return;
    }
    const uint8_t *psk = L->sim->external->peer.id.psk;
    uint8_t        root[32];
    rng_bytes(&L->adv, s->guess_ss, 32);
    rng_bytes(&L->adv, s->fake_run, RUN_ID_BYTES);
    memcpy(s->run_id, p + OFFSET_RUN_ID, RUN_ID_BYTES);
    kdf_root(psk, s->run_id, s->guess_ss, root);
    kdf_packet_key(root, ZERO32, s->key);
    kdf_root(psk, s->fake_run, s->guess_ss, root);
    kdf_packet_key(root, ZERO32, s->fake_key);
    s->ready = true;
}

static void thief_spy(chan_t *c, const uint8_t *p, const pkt_t *k)
{
    lane_t  *L = c->lane;
    thief_t *s = L->state;
    thief_ready(L, p);
    bool opened = opens(s->key, p, c->channel);
    if (!s->sanity_done && k->idx < (int)L->sim->external->peer.send_key_rows) {
        /* The real K0 of the run opens the same key row: the attempt was otherwise right. */
        s->sanity_done = true;
        s->sanity_ok   = opens(L->sim->external->peer.keys.K0, p, c->channel);
    }
    L->spy_tries++;
    L->spy_opened += opened;
    for (size_t i = L->n_rows; i-- > 0;) {
        row_t *r = &L->rows[i];
        if (r->fate < 0 && r->ch == CH_FWD && r->blk == k->blk && r->idx == k->idx && r->wire == WR_OK) {
            r->spy = opened ? S_OPENED : S_FAILED;
            break;
        }
    }
}

/** Beside every 11th forward packet, a forgery: alternately a spoofed new run and a packet of the sender's run. */
static void attack_stolen(chan_t *c, const uint8_t *p, size_t size, const pkt_t *k)
{
    lane_t  *L = c->lane;
    thief_t *s = L->state;
    pass(c, p, size, k, WR_OK);
    thief_spy(c, p, k);
    if (k->idx != 5 && k->idx != 16) {
        return;
    }
    receiver_t *rx = &c->rx->peer.receiver;
    unsigned    m  = c->channel->m;
    uint8_t     b[PACKET_BYTES_MAX_CHANNEL];
    if (k->idx == 5) {
        /* a new run, its counter above the high-water mark, in a data row (not a key row) */
        uint64_t counter = (atomic_load(&rx->high) / m + 2) * m + 3;
        seal_by_hand(b, s->fake_key, s->fake_run, counter, T_APP, "takeover", 8, c->channel);
        s->new_run++;
    } else {
        /* the sender's own run, a data row of the next block, sealed under the thief's derived key */
        uint64_t counter = (k->counter / m + 1) * m + 7;
        seal_by_hand(b, s->key, s->run_id, counter, T_APP, "inject", 6, c->channel);
        s->same_run++;
    }
    pass(c, b, size, NULL, WR_FORGED);
}

static void judge_stolen(trace_t *T)
{
    lane_t  *R = T->lanes[0], *A = T->lanes[1];
    thief_t *s = A->state;
    uint64_t forged = tally(A, CH_FWD, WR_FORGED, NULL), in = tally(A, CH_FWD, WR_FORGED, rx_is_accepted);
    bool     kept = memcmp(A->sim->enclave->peer.receiver.keys.run_id, s->run_id, RUN_ID_BYTES) == 0;
    check_intact(T, R, "The untouched run");
    check_intact(T, A, "The attacked run");
    check(T, A->spy_tries > 0 && A->spy_opened == 0, true,
          "With the pre-shared key and no key file, the thief decrypted none of the %s packets it tried.",
          num(A->spy_tries));
    check(T, s->sanity_done && s->sanity_ok, true,
          "The run's real K0 opens the key row the thief tried, so its attempt was otherwise right.");
    check(T, forged == s->new_run + s->same_run && in == 0, true,
          "None of the %s forged packets was accepted: %s posing as a new run, %s in the sender's run.",
          num(forged), num(s->new_run), num(s->same_run));
    check(T, kept && A->df.runs == 0, true, "The receiver adopted no new run and kept the sender's.");
    snprintf(T->headline, sizeof T->headline, "With the stolen pre-shared key alone, the thief could neither read the traffic nor pose as the sender.");
    snprintf(T->detail, sizeof T->detail,
             "The thief tried its derived key on %s packets and opened none. The receiver refused all %s of its "
             "forgeries%s and delivered all %s bytes.",
             num(A->spy_tries), num(forged),
             A->df.untried == 0 ? " on the authentication tag" : " on the authentication tag or the trial budget",
             num(A->got_len));
}

/* ---- The table ------------------------------------------------------------- */

#define REF(mode_, note_) {"reference", "reference", "Untouched wire", note_, mode_, true, false, false}
#define ATK(mode_, note_) {"attacked", "attacked", "Attacked wire", note_, mode_, true, true, false}
#define REF_NOTE NULL                  /* "Untouched wire" says it */

static const scenario_t SCENARIOS[] = {
    {"drop-within-budget", "tamper", "Dropping packets", "Up to six packets of a block are dropped; the repair packets rebuild them.",
     "held",
     "The adversary on the wire drops 12 percent of the forward packets at random, never more than six of any one block.",
     "The receiver waits for any 16 of a block's 22 packets. With some missing, it rebuilds the missing data rows from the six repair packets, a Reed-Solomon erasure code, and delivers the block in order.",
     "Six repair packets per block can stand in for any six lost ones, so loss within that budget costs nothing. The repairs are sent whether or not they are needed, so the price is paid up front, in bandwidth.",
     "SPEC/PROTOCOL-edge.md, section 5.2",
     "The adversary starts dropping packets, never more than six of a block.", "drops begin",
     16, 0xd1, {REF(MODE_PQ, REF_NOTE), ATK(MODE_PQ, NULL)},
     false, NULL, attack_drop_within, NULL, judge_drop_within},
    {"drop-burst", "tamper", "Dropping bursts", "Bursts of drops beat the repairs: those blocks are reported lost, and nothing false is delivered.",
     "contained",
     "The adversary drops nine packets in a row out of every 60 on the forward channel, so some blocks lose more than their six repair packets can cover.",
     "A block with fewer than 16 of its 22 packets cannot be rebuilt. Once two blocks' worth of later packets have arrived, the receiver gives it up, counts it lost and moves on, delivering the blocks after it in order.",
     "Nothing is delivered from a block that cannot be rebuilt, so a loss is a gap in the stream and never a corruption. The link does not retransmit, so the application must accept or repair gaps. This is a denial of service and no more.",
     "SPEC/PROTOCOL-edge.md, section 5.2",
     "The adversary starts dropping bursts of nine packets.", "bursts begin",
     17, 0xd2, {REF(MODE_PQ, REF_NOTE), ATK(MODE_PQ, NULL)},
     false, NULL, attack_burst, NULL, judge_burst},
    {"corrupt", "tamper", "Flipping bits", "Bits are flipped in transit: altered packets are refused and rebuilt like lost ones.",
     "held",
     "The adversary flips one bit, anywhere in the packet and header included, in 8 percent of the forward packets.",
     "Every packet carries a ChaCha20-Poly1305 tag over its header and contents. A wrong version or reserved byte is refused before any decryption; anything else fails the tag check. A refused packet is simply missing, and the repair packets cover it.",
     "Altering a packet gains the adversary no more than dropping it. The receiver's counts match those of a run that dropped the same packets, and no delivered byte changes.",
     "SPEC/PROTOCOL-edge.md, section 4.2",
     "The adversary starts flipping bits.", "bit flips begin",
     15, 0xd3, {REF(MODE_PQ, REF_NOTE), ATK(MODE_PQ, NULL)},
     false, NULL, attack_corrupt, NULL, judge_corrupt},
    {"inject", "tamper", "Injecting forgeries", "Forged packets are slipped in beside the real ones: all are refused.",
     "held",
     "Beside 30 percent of the forward packets the adversary injects a forgery of the right size: half are random bytes, half copy a genuine header with a counter a little ahead and a made-up body.",
     "The receiver checks size, version and reserved bytes first, then the authentication tag under the key for that position and era. Nothing about a packet changes the receiver's state until it authenticates.",
     "Without the keys a forgery cannot carry a valid tag, so it is refused and costs the receiver one decryption check at most. The real traffic is not delayed or disturbed.",
     "SPEC/PROTOCOL-edge.md, section 4.2",
     "The adversary starts injecting forged packets.", "injection begins",
     13, 0xd4, {REF(MODE_PQ, REF_NOTE), ATK(MODE_PQ, NULL)},
     false, NULL, attack_inject, NULL, judge_inject},
    {"replay", "tamper", "Replaying packets", "Packets are sent twice or replayed later: each is delivered once.",
     "held",
     "The adversary sends every packet of forward blocks 2 to 13 twice, keeps the first 40, and from block 20 on replays those 40 one by one.",
     "Each packet's counter fixes its block and row. A copy of a row already held is opened and discarded; a packet of a block already delivered is set aside before any decryption.",
     "The reorder window remembers what it holds and how far delivery has got, so a replay can never deliver a byte twice. The cost to the receiver is at most one decryption per copy.",
     "SPEC/PROTOCOL-edge.md, section 4.2",
     "The adversary starts sending every packet twice.", "replays begin",
     18, 0xd5, {REF(MODE_PQ, REF_NOTE), ATK(MODE_PQ, NULL)},
     false, NULL, attack_replay, NULL, judge_replay},
    {"reorder", "tamper", "Reordering packets", "Packets are shuffled and delayed: the receiver puts them back in order.",
     "held",
     "The adversary holds the forward packets in a pool of 25 and lets a random one go each time a new one arrives, so packets arrive shuffled and delayed by varying amounts.",
     "The receiver keeps a reorder window of eight blocks. A packet goes into its block by its counter whatever order it arrives in, and blocks are delivered strictly in order.",
     "Delay and reordering within the window cost nothing. A packet delayed beyond the window would count as lost and be covered by the repairs. The receiver raises no alarm for delay alone.",
     "SPEC/PROTOCOL-edge.md, section 4.2",
     "The adversary starts shuffling packets.", "shuffling begins",
     19, 0xd6, {REF(MODE_PQ, REF_NOTE), ATK(MODE_PQ, NULL)},
     false, NULL, attack_reorder, end_reorder, judge_reorder},
    {"earlier-run", "tamper", "Replaying an earlier run", "An earlier session is played back after a restart: all of it is refused.",
     "held",
     "The adversary records the forward channel of one run of the sender. The sender restarts with a new run id and higher counters, and the adversary plays 300 of the recorded packets into the new run, in shuffled order.",
     "A packet with an unknown run id and a counter at or below the receiver's high-water mark is refused on that comparison alone, before any key is derived or any decryption tried.",
     "Counters only grow, across restarts too, so every packet of an earlier run sits below the mark. The replay cannot restart the exchange, move the window or cost the receiver any cryptography.",
     "SPEC/PROTOCOL-edge.md, section 5.3",
     "The adversary starts replaying the earlier run.", "replay begins",
     22, 0xd7,
     {REF(MODE_PQ, REF_NOTE), ATK(MODE_PQ, NULL)},
     false, pre_earlier, attack_earlier, NULL, judge_earlier},
    {"watch", "watch", "Watching the wire", "An idle link beside a busy one: same sizes, same rate, same pattern.",
     "held",
     "The adversary only watches the wire. It sees every packet's size and time and its cleartext header, and would like to learn when and how much the enclave sends.",
     "Each end sends one packet every tick whatever the load: 2,000 a second forward and 500 backward, all of one size per direction. With nothing to send, the data rows carry filler, sealed like everything else. Key rows sit in the same places in every block.",
     "Size, rate and position say nothing about content or load, and every payload is encrypted. What remains visible is that the link exists and runs. The protocol does not stop other software from sending beside it; the deployment must close that with the boundary controls the spec lists.",
     "SPEC/PROTOCOL-edge.md, section 5.6",
     NULL, NULL,
     11, 0,
     {{"idle", "compare", "Idle link", "Nothing to send.", MODE_PQ, false, false, false},
      {"busy", "compare", "Busy link", "500,000 bytes to send.", MODE_PQ, true, false, false}},
     true, NULL, NULL, NULL, judge_watch},
    {"stolen-key", "keys", "A stolen pre-shared key", "A thief with the pre-shared key but no key file can neither read nor forge.",
     "held",
     "The thief holds the whole pre-shared key, both of its shares, but neither end's key file. It records the forward channel and tries the key it can derive on every packet. Beside the traffic it forges packets under keys it can derive: some claim to start a new run of the sender, some claim to belong to the sender's current run.",
     "Every packet key comes from the run's root, and the root needs the static secret as well as the pre-shared key. In quantum-safe mode the static secret mixes the identity keys with a pair secret held only in the two key files. A new run is adopted only if its packet authenticates under that run's keys.",
     "Without a key file the thief's root is wrong, so every key it derives is wrong: nothing opens and every forgery fails its tag. The pre-shared key is kept as two shares in two places, so one leaked location gives even less.",
     "SPEC/PROTOCOL-edge.md, section 5.6",
     "The thief starts forging packets beside the traffic.", "forgeries begin",
     25, 0xd8,
     {REF(MODE_PQ, REF_NOTE),
      {"attacked", "attacked", "Attacked wire", NULL, MODE_PQ, true, true, true}},
     false, NULL, attack_stolen, NULL, judge_stolen},
    {"quantum", "keys", "A quantum attacker", "A quantum computer plus the pre-shared key reads classical mode; quantum-safe mode stays sealed.",
     "gap",
     "The attacker records the forward channel. It holds the pre-shared key, and a quantum computer gives it every X25519 secret: the identity keys and each era's one-time keys. The recorder stands in for the computer by reading those secrets out of the receiving end, as the threat suite does.",
     "In classical mode every era key rests on X25519 alone. In quantum-safe mode each era secret also includes ML-KEM-768 exchanges, and the run's root needs a pair secret held only in the two ends' key files.",
     "Classical mode is the documented gap: a recording plus the pre-shared key is enough once X25519 falls. Quantum-safe mode closes it. Those packets stay sealed even with every X25519 secret known.",
     "SPEC/PROTOCOL-edge.md, section 5.6",
     NULL, NULL,
     32, 0,
     {{"classical", "compare", "Classical mode", "X25519 keys only.", MODE_CLASSICAL, true, false, true},
      {"quantum-safe", "compare", "Quantum-safe mode", "X25519 plus ML-KEM-768 keys.", MODE_PQ, true, false, true}},
     false, NULL, NULL, NULL, judge_quantum},
};
#define N_SCENARIOS (sizeof SCENARIOS / sizeof SCENARIOS[0])

static const struct {
    const char *id, *title, *note;
} GROUPS[] = {
    {"tamper", "Tampering with the wire", "An adversary on the wire drops, alters, forges, replays or reorders packets."},
    {"watch", "Watching the wire", "An adversary that only looks at the traffic."},
    {"keys", "Keys", "An adversary that holds some of the secrets."},
};

/* ------------------------------------------------------------------------ */
/* Running a lane                                                           */
/* ------------------------------------------------------------------------ */

static size_t state_size(const scenario_t *sc)
{
    if (sc->attack == attack_drop_within) return sizeof(drop_state_t);
    if (sc->attack == attack_burst) return sizeof(burst_state_t);
    if (sc->attack == attack_corrupt) return sizeof(corrupt_state_t);
    if (sc->attack == attack_inject) return sizeof(inject_state_t);
    if (sc->attack == attack_replay) return sizeof(replay_state_t);
    if (sc->attack == attack_reorder) return sizeof(reorder_state_t);
    if (sc->attack == attack_earlier) return sizeof(earlier_state_t);
    if (sc->attack == attack_stolen) return sizeof(thief_t);
    if (sc->lanes[0].spy) return sizeof(spy_cache_t);
    return 1;
}

static void tap(lane_t *L, chan_t *c, node_t *to, const uint8_t *p, size_t size)
{
    (void)to;
    if (L->failed) {
        node_receive(c->rx, p, size);
        return;
    }
    pkt_t k = sent_packet(c, p);
    if (c->ch == CH_FWD && L->capture_wire) {
        buf_add(&L->wire_fwd, p, size);
    }
    bool in_window = c->ch == CH_FWD && k.blk >= ATTACK_FROM && k.blk < ATTACK_TO;
    if (L->spec->attacked && c->ch == CH_FWD) {
        if (in_window && !L->attacking && !L->attack_done) {
            L->attacking = true;
            L->attack_t0 = k.t;
            add_log(L, k.t, 1, "%s", L->sc->attack_log);
            add_mark(L, k.t, 0, L->sc->attack_mark);
        } else if (!in_window && L->attacking) {
            L->attacking   = false;
            L->attack_done = true;
            L->attack_t1   = k.t;
            if (L->sc->attack_end != NULL) {
                L->sc->attack_end(c);
            }
            add_log(L, k.t, 1, "The adversary stops.");
            add_mark(L, k.t, 0, "attack ends");
        }
    }
    if (L->attacking && c->ch == CH_FWD) {
        L->sc->attack(c, p, size, &k);
    } else {
        pass(c, p, size, &k, WR_OK);
    }
    if (L->spec->spy && c->ch == CH_FWD) {
        if (L->sc->attack == attack_stolen) {
            if (!L->attacking) {
                thief_spy(c, p, &k);       /* inside the attack window, attack_stolen has tried it */
            }
        } else {
            spy_on(c, p, &k);
        }
    }
}

static void tap_fwd(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    lane_t *L = ctx;
    tap(L, &L->fwd, to, p, size);
}

static void tap_bwd(void *ctx, node_t *to, const uint8_t *p, size_t size)
{
    lane_t *L = ctx;
    tap(L, &L->bwd, to, p, size);
}

static void chan_begin(lane_t *L, chan_t *c, int ch, node_t *tx, node_t *rx)
{
    c->lane       = L;
    c->ch         = ch;
    c->tx         = tx;
    c->rx         = rx;
    c->channel    = tx->peer.send_channel;
    c->base_block = atomic_load(&tx->peer.sender.tx_counter) / c->channel->m;
    c->tx_last    = tx->peer.sender.stats;
    c->rx0        = *rx_stats(rx);
    c->app0       = tx->peer.sender.stats.app_bytes;
    c->app_mark   = c->app0;
    c->open_fate  = -1;
    c->got0       = rx->got.len;
    memset(c->block_fate, -1, sizeof c->block_fate);
}

/** Records one lane.  @return the lane, possibly marked failed; NULL only if the link would not key */
static lane_t *record_lane(const scenario_t *sc, const lane_spec_t *spec, const uint8_t *input, size_t n, bool control)
{
    lane_t *L = calloc(1, sizeof *L);
    L->rows   = calloc(MAX_ROWS, sizeof *L->rows);
    L->state  = calloc(1, state_size(sc));
    if (L == NULL || L->rows == NULL || L->state == NULL) {
        perror("calloc");
        exit(2);
    }
    L->sc    = sc;
    L->spec  = spec;
    L->adv.s = (sc->adv_seed ? sc->adv_seed : 1) * UINT64_C(0x9E3779B97F4A7C15) | 1;
    if (sc->attack == attack_corrupt) {
        ((corrupt_state_t *)L->state)->control = control;
    }
    if (sc->attack == attack_drop_within) {
        ((drop_state_t *)L->state)->block = INT64_MIN;
    }
    L->sim = sim_new(spec->mode, sc->seed);
    sim_t *sim = L->sim;
    if (sc->pre != NULL) {
        sc->pre(L);
    }
    if (!sim_run_until(sim, both_keyed, NULL, 8 * era_ticks(sim), 10, NONE, NONE)) {
        fail_lane(L, "the link did not key within eight eras");
        return L;
    }
    /* Run on, both channels together, until the forward era will change ERA_CHANGE_AT blocks into the
     * window; then start both channels at a block boundary, as sim_key_up() does for the forward one. */
    const channel_t *fc     = sim->external->peer.send_channel;
    uint64_t         target = (fc->era_blocks - ERA_CHANGE_AT - 1) % fc->era_blocks;
    for (unsigned i = 0; i < 2 * era_ticks(sim); i++) {
        if (atomic_load(&sim->external->peer.sender.tx_counter) / fc->m % fc->era_blocks == target) {
            break;
        }
        sim_run(sim, 1, NONE, NONE);
    }
    while (atomic_load(&sim->external->peer.sender.tx_counter) % FWD_M != 0) {
        sim_fwd(sim, 1, NONE, NULL);
    }
    while (atomic_load(&sim->enclave->peer.sender.tx_counter) % BWD_M != 0) {
        sim_bwd(sim, NONE);
    }
    L->t0 = sim->clock_ns;
    chan_begin(L, &L->fwd, CH_FWD, sim->external, sim->enclave);
    chan_begin(L, &L->bwd, CH_BWD, sim->enclave, sim->external);
    if (spec->feed) {
        L->input     = input;
        L->input_len = n;
        node_feed(sim->external, input, n);
    }
    L->capture_wire = sc->phrase_input;
    L->have_era       = sim->enclave->peer.receiver.have_keyed_era;
    L->last_keyed_era = sim->enclave->peer.receiver.last_keyed_era;
    if (spec->feed) {
        add_log(L, 0, 0, "Era keys are in use on both channels. The sender is given %s bytes to send.", num(n));
    } else {
        add_log(L, 0, 0, "Era keys are in use on both channels. The sender is given nothing to send.");
    }
    active = L;
    sim_run(sim, WINDOW_TICKS, (adversary_t){tap_fwd, L}, (adversary_t){tap_bwd, L});
    if (L->attacking) {
        fail_lane(L, "the attack window did not close inside the recording");
    }
    active = NULL;

    L->df      = stats_sub(rx_stats(sim->enclave), &L->fwd.rx0);
    L->db      = stats_sub(rx_stats(sim->external), &L->bwd.rx0);
    L->got     = sim->enclave->got.b + L->fwd.got0;
    L->got_len = sim->enclave->got.len - L->fwd.got0;
    sha256(L->got ? L->got : (const uint8_t *)"", L->got_len, L->got_sha);

    /* The recording's own consistency: every forward block of the window has exactly one fate. */
    for (int b = 0; b < WINDOW_FWD_BLOCKS; b++) {
        if (L->fwd.block_fate[b] < 0) {
            fail_lane(L, "forward block %d of the window has no fate", b);
        }
    }
    if (L->df.k0_data_dropped != 0 || L->df.stall_alarms != 0) {
        fail_lane(L, "the forward channel left its era keys during the window");
    }
    if (L->db.delivered_bytes != 0) {
        fail_lane(L, "the backward channel delivered bytes nobody sent");
    }
    if (L->spec->feed && L->input_len > 0) {
        if (!(L->fwd.block_fate[WINDOW_FWD_BLOCKS - 1] >= 0)) {
            fail_lane(L, "the window ended before the last block");
        }
    }
    if (L->spec->spy && L->spy_tries == 0) {
        fail_lane(L, "the attacker tried no packet");
    }
    if (L->n_log < MAX_LOG) {
        double end = now(L);
        if (L->df.lost_blocks > 0) {
            add_log(L, end, 2, "%s reported lost; %s of %s bytes delivered.", count_of(L->df.lost_blocks, "block", "blocks"),
                    num(L->got_len), num(L->input_len));
        } else if (L->input_len > 0 && intact(L)) {
            add_log(L, end, 3, "All %s bytes delivered, identical to the input.", num(L->got_len));
        } else if (L->input_len == 0) {
            add_log(L, end, 3, "%s delivered, as nothing was sent.", count_of(L->got_len, "byte", "bytes"));
        } else {
            add_log(L, end, 2, "%s of %s bytes delivered.", num(L->got_len), num(L->input_len));
        }
    }
    return L;
}

static void lane_free(lane_t *L)
{
    if (L == NULL) {
        return;
    }
    if (L->sc->attack == attack_earlier) {
        earlier_state_t *s = L->state;
        buf_free(&s->recorded);
        free(s->order);
    }
    buf_free(&L->wire_fwd);
    sim_free(L->sim);
    free(L->rows);
    free(L->state);
    free(L);
}

/* ------------------------------------------------------------------------ */
/* Writing                                                                  */
/* ------------------------------------------------------------------------ */

static const char *source_text = "unknown", *date_text = "1970-01-01";

static void j_key(str_t *s, const char *k)
{
    j_str(s, k);
    s_cat(s, ":");
}

static void legend_list(str_t *s, const char *field, const item_t *items, int n, const bool *used, bool *first)
{
    bool any = false;
    for (int i = 0; i < n; i++) {
        any = any || used[i];
    }
    if (!any) {
        return;
    }
    s_cat(s, *first ? "\n    " : ",\n    ");
    *first = false;
    j_key(s, field);
    s_cat(s, "[");
    bool f = true;
    for (int i = 0; i < n; i++) {
        if (!used[i]) {
            continue;
        }
        s_cat(s, f ? "" : ", ");
        f = false;
        s_cat(s, "{\"id\":");
        j_str(s, items[i].id);
        s_cat(s, ",\"label\":");
        j_str(s, items[i].label);
        s_cat(s, "}");
    }
    s_cat(s, "]");
}

typedef struct {
    const char *id, *label;
    int         ch;
    const int  *rx;                    /* list of rx values, -1 terminated, or NULL   */
    const int  *fate;                  /* list of fates, -1 terminated, or NULL       */
    int         spy;                   /* -1 or a spy value                           */
    bool        sum_out;
} counter_t;

static const int RX_OK[]      = {R_ACCEPTED, R_DUPLICATE, R_LATE_OPENED, -1};
static const int RX_REFUSED[] = {R_BAD_TAG, R_NO_KEY, R_OLD_RUN, R_UNTRIED, R_OWN_RUN, R_WRONG_SIZE, R_BAD_VERSION, R_BAD_RESERVED, -1};
static const int FT_COMPLETE[] = {F_COMPLETE, -1};
static const int FT_REBUILT[]  = {F_REBUILT, -1};
static const int FT_LOST[]     = {F_LOST, -1};
static const int FT_ANY[]      = {F_COMPLETE, F_REBUILT, F_LOST, -1};

static const counter_t COUNTERS[] = {
    {"fwd-accepted", "Packets accepted", CH_FWD, RX_OK, NULL, -1, false},
    {"fwd-refused", "Packets refused", CH_FWD, RX_REFUSED, NULL, -1, false},
    {"blocks-complete", "Blocks complete", CH_FWD, NULL, FT_COMPLETE, -1, false},
    {"blocks-rebuilt", "Blocks rebuilt", CH_FWD, NULL, FT_REBUILT, -1, false},
    {"blocks-lost", "Blocks lost", CH_FWD, NULL, FT_LOST, -1, false},
    {"bytes", "Bytes delivered", CH_FWD, NULL, FT_ANY, -1, true},
};
static const counter_t SPY_COUNTERS[] = {
    {"spy-opened", "Read by the attacker", CH_FWD, NULL, NULL, S_OPENED, false},
    {"spy-failed", "Unreadable to the attacker", CH_FWD, NULL, NULL, S_FAILED, false},
};

/** The receiver's own figure for a counter (the attacker's own, for the two spy counters). */
static uint64_t counter_final(const lane_t *L, const counter_t *c)
{
    const receiver_stats_t *d = c->ch == CH_FWD ? &L->df : &L->db;
    if (strcmp(c->id, "fwd-accepted") == 0) return d->packets;
    if (strcmp(c->id, "fwd-refused") == 0) return refused(d);
    if (strcmp(c->id, "blocks-complete") == 0) return d->delivered_blocks;
    if (strcmp(c->id, "blocks-rebuilt") == 0) return d->recovered_blocks;
    if (strcmp(c->id, "blocks-lost") == 0) return d->lost_blocks;
    if (strcmp(c->id, "bytes") == 0) return d->delivered_bytes;
    if (strcmp(c->id, "spy-opened") == 0) return L->spy_opened;
    if (strcmp(c->id, "spy-failed") == 0) return L->spy_tries - L->spy_opened;
    return 0;
}

static void j_idlist(str_t *s, const item_t *items, const int *list)
{
    s_cat(s, "[");
    for (int i = 0; list[i] >= 0; i++) {
        s_cat(s, i ? "," : "");
        j_str(s, items[list[i]].id);
    }
    s_cat(s, "]");
}

static void write_counter(str_t *s, const lane_t *L, const counter_t *c, bool first)
{
    s_cat(s, first ? "\n        " : ",\n        ");
    s_cat(s, "{\"id\":");
    j_str(s, c->id);
    s_cat(s, ",\"label\":");
    j_str(s, c->label);
    s_cat(s, ",\"where\":{\"ch\":");
    j_str(s, CH[c->ch].id);
    if (c->rx != NULL) {
        s_cat(s, ",\"rx\":");
        j_idlist(s, RX, c->rx);
    }
    if (c->fate != NULL) {
        s_cat(s, ",\"fate\":");
        j_idlist(s, FATE, c->fate);
    }
    if (c->spy >= 0) {
        s_cat(s, ",\"spy\":");
        j_str(s, SPY[c->spy].id);
    }
    s_cat(s, "}");
    if (c->sum_out) {
        s_cat(s, ",\"sum\":\"out\"");
    }
    s_fmt(s, ",\"final\":%llu}", (unsigned long long)counter_final(L, c));
}

static bool has_spy(const trace_t *T)
{
    return T->sc->lanes[0].spy || T->sc->lanes[1].spy;
}

static void write_lane(str_t *s, const trace_t *T, const lane_t *L)
{
    bool spy = has_spy(T);
    s_cat(s, "{\"id\":");
    j_str(s, L->spec->id);
    s_cat(s, ",\"role\":");
    j_str(s, L->spec->role);
    s_cat(s, ",\"label\":");
    j_str(s, L->spec->label);
    if (L->spec->note != NULL) {                    /* optional: only where the label needs it */
        s_cat(s, ",\"note\":");
        j_str(s, L->spec->note);
    }
    s_cat(s, ",\n      \"events\":{\"fields\":[\"t\",\"ch\",\"kind\",\"blk\",\"idx\",\"wire\",\"rx\",\"aead\",\"fate\",\"held\","
             "\"rebuilt\",\"out\",\"size\",\"sent\"");
    if (spy) {
        s_cat(s, ",\"spy\"");
    }
    s_cat(s, "],\"rows\":[");
    for (size_t i = 0; i < L->n_rows; i++) {
        const row_t *r = &L->rows[i];
        s_cat(s, i ? ",\n        [" : "\n        [");
        j_num(s, r->t);
        s_cat(s, ",");
        j_enum(s, CH, r->ch);
        s_cat(s, ",");
        j_enum(s, KIND, r->kind);
        s_cat(s, ",");
        j_int(s, r->blk);
        s_cat(s, ",");
        j_int(s, r->idx);
        s_cat(s, ",");
        j_enum(s, WIRE, r->wire);
        s_cat(s, ",");
        j_enum(s, RX, r->rx);
        s_cat(s, ",");
        j_int(s, r->aead);
        s_cat(s, ",");
        j_enum(s, FATE, r->fate);
        s_cat(s, ",");
        j_int(s, r->held);
        s_cat(s, ",");
        j_int(s, r->rebuilt);
        s_cat(s, ",");
        j_int(s, r->out);
        s_cat(s, ",");
        j_int(s, r->size);
        s_cat(s, ",");
        if (r->sent < 0) {
            s_cat(s, "null");
        } else {
            j_num(s, r->sent);
        }
        if (spy) {
            s_cat(s, ",");
            j_enum(s, SPY, r->spy);
        }
        s_cat(s, "]");
    }
    s_cat(s, "]},\n      \"counters\":[");
    bool first = true;
    for (size_t i = 0; i < sizeof COUNTERS / sizeof COUNTERS[0]; i++) {
        write_counter(s, L, &COUNTERS[i], first);
        first = false;
    }
    if (spy) {
        for (size_t i = 0; i < sizeof SPY_COUNTERS / sizeof SPY_COUNTERS[0]; i++) {
            write_counter(s, L, &SPY_COUNTERS[i], false);
        }
    }
    s_cat(s, "],\n      \"series\":[],\n      \"log\":[");
    for (size_t i = 0; i < L->n_log; i++) {
        s_cat(s, i ? ",\n        {\"t\":" : "\n        {\"t\":");
        j_num(s, L->log[i].t);
        s_cat(s, ",\"level\":");
        j_str(s, LEVEL[L->log[i].level]);
        s_cat(s, ",\"text\":");
        j_str(s, L->log[i].text);
        s_cat(s, "}");
    }
    s_cat(s, "],\n      \"summary\":[");
    char v[200], h[24];
    hex16(L->got_sha, h);
    if (L->input_len > 0) {
        snprintf(v, sizeof v, "%s of %s", num(L->got_len), num(L->input_len));
    } else {
        snprintf(v, sizeof v, "%s (nothing was sent)", num(L->got_len));
    }
    s_cat(s, "{\"label\":\"Bytes delivered\",\"value\":");
    j_str(s, v);
    s_cat(s, "},{\"label\":\"SHA-256 of the delivered bytes\",\"value\":");
    if (L->input_len > 0) {
        snprintf(v, sizeof v, "%s..., %s", h, intact(L) ? "equal to the input's" : "different from the input's");
    } else {
        snprintf(v, sizeof v, "%s..., of no bytes", h);
    }
    j_str(s, v);
    s_cat(s, "},{\"label\":\"Forward blocks\",\"value\":");
    snprintf(v, sizeof v, "%s complete, %s rebuilt, %s lost", num(L->df.delivered_blocks), num(L->df.recovered_blocks),
             num(L->df.lost_blocks));
    j_str(s, v);
    s_cat(s, "},{\"label\":\"Decryptions by the receiver\",\"value\":");
    uint64_t opens = 0;
    for (size_t i = 0; i < L->n_rows; i++) {
        opens += L->rows[i].aead > 0 ? (uint64_t)L->rows[i].aead : 0;
    }
    snprintf(v, sizeof v, "%s, both channels", num(opens));
    j_str(s, v);
    s_cat(s, "}]}");
}

static void param(str_t *s, bool *first, const char *label, const char *value)
{
    s_cat(s, *first ? "{\"label\":" : ",\n      {\"label\":");
    *first = false;
    j_str(s, label);
    s_cat(s, ",\"value\":");
    j_str(s, value);
    s_cat(s, "}");
}

static bool write_file(const char *dir, const char *name, const str_t *s)
{
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (f == NULL || fwrite(s->b, 1, s->len, f) != s->len || fclose(f) != 0) {
        fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
        return false;
    }
    return true;
}

static void write_trace(str_t *s, const trace_t *T)
{
    const scenario_t *sc = T->sc;
    const lane_t     *A  = T->lanes[0], *B = T->lanes[1];
    s_cat(s, "CDSDemo.addTrace({\n  \"format\":\"cds-demo-trace/1\",\"demo\":\"edge\",\"id\":");
    j_str(s, sc->id);
    s_cat(s, ",\"group\":");
    j_str(s, sc->group);
    s_cat(s, ",\n  \"title\":");
    j_str(s, sc->title);
    s_cat(s, ",\n  \"blurb\":");
    j_str(s, sc->blurb);
    s_cat(s, ",\n  \"explain\":{\n    \"attacker\":");
    j_str(s, sc->attacker);
    s_cat(s, ",\n    \"defence\":");
    j_str(s, sc->defence);
    s_cat(s, ",\n    \"why\":");
    j_str(s, sc->why);
    s_cat(s, ",\n    \"spec\":");
    j_str(s, sc->spec);
    s_fmt(s, "},\n  \"recorded\":{\"seed\":%llu,\"mode\":", (unsigned long long)sc->seed);
    j_str(s, sc->lanes[0].mode == sc->lanes[1].mode ? mode_text(sc->lanes[0].mode) : "classical beside quantum-safe");
    s_cat(s, ",\"params\":[\n      ");
    bool       first = true;
    char       v[200];
    const channel_t *fc = A->sim->external->peer.send_channel, *bc = A->sim->enclave->peer.send_channel;
    snprintf(v, sizeof v, "%s bytes forward, %s backward", num(fc->packet_bytes), num(bc->packet_bytes));
    param(s, &first, "Packet size", v);
    snprintf(v, sizeof v, "%s a second forward, %s backward", num((uint64_t)preset_pps(fc)), num((uint64_t)preset_pps(bc)));
    param(s, &first, "Packet rate", v);
    snprintf(v, sizeof v, "%u data + %u repair forward, %u + %u backward", fc->k, fc->r, bc->k, bc->r);
    param(s, &first, "Block", v);
    if (sc->lanes[0].mode == sc->lanes[1].mode) {
        snprintf(v, sizeof v, "%u per block forward, %u backward", A->sim->external->peer.send_key_rows,
                 A->sim->enclave->peer.send_key_rows);
    } else {
        snprintf(v, sizeof v, "forward %u per block in both modes; backward %u classical, %u quantum-safe",
                 A->sim->external->peer.send_key_rows, A->sim->enclave->peer.send_key_rows,
                 B->sim->enclave->peer.send_key_rows);
    }
    param(s, &first, "Key rows", v);
    snprintf(v, sizeof v, "%s blocks forward (%s ms), %s backward", num(fc->era_blocks),
             num((uint64_t)fc->era_blocks * fc->m * 1000 / (uint64_t)preset_pps(fc)), num(bc->era_blocks));
    param(s, &first, "Era", v);
    snprintf(v, sizeof v, "%d forward blocks, %d backward, from a block boundary with era keys in use", WINDOW_FWD_BLOCKS,
             WINDOW_TICKS / BWD_M);
    param(s, &first, "Recorded window", v);
    if (sc->lanes[0].feed || sc->lanes[1].feed) {
        snprintf(v, sizeof v, "%s bytes of %s, fed to the External end at the window's start", num(INPUT_BYTES),
                 sc->phrase_input ? "repeated text" : "seeded random data");
        param(s, &first, "Input", v);
    }
    if (sc->attack != NULL) {
        snprintf(v, sizeof v, "forward blocks %d to %d", ATTACK_FROM, ATTACK_TO - 1);
        param(s, &first, "Attack", v);
    }
    double duration = 0;
    for (int l = 0; l < 2; l++) {
        const lane_t *L = T->lanes[l];
        if (L->n_rows > 0 && L->rows[L->n_rows - 1].t > duration) {
            duration = L->rows[L->n_rows - 1].t;
        }
        if (L->n_log > 0 && L->log[L->n_log - 1].t > duration) {
            duration = L->log[L->n_log - 1].t;
        }
    }
    s_cat(s, "]},\n  \"time\":{\"unit\":\"ms\",\"label\":\"link time\",\"duration\":");
    j_num(s, duration);
    s_fmt(s, ",\"playback_s\":%d},\n  \"legend\":{", PLAYBACK_S);
    bool used_ch[N_CH] = {0}, used_kind[N_KIND] = {0}, used_wire[N_WR] = {0}, used_rx[N_RX] = {0},
         used_fate[N_FATE] = {0}, used_spy[N_SPY] = {0};
    for (int l = 0; l < 2; l++) {
        const lane_t *L = T->lanes[l];
        for (size_t i = 0; i < L->n_rows; i++) {
            const row_t *r = &L->rows[i];
            used_ch[r->ch] = true;
            if (r->kind >= 0) used_kind[r->kind] = true;
            if (r->wire >= 0) used_wire[r->wire] = true;
            if (r->rx >= 0) used_rx[r->rx] = true;
            if (r->fate >= 0) used_fate[r->fate] = true;
            if (r->spy >= 0) used_spy[r->spy] = true;
        }
    }
    /* Every id a counter names is in the legend, used or not. */
    for (size_t i = 0; i < sizeof COUNTERS / sizeof COUNTERS[0]; i++) {
        for (int j = 0; COUNTERS[i].rx && COUNTERS[i].rx[j] >= 0; j++) used_rx[COUNTERS[i].rx[j]] = true;
        for (int j = 0; COUNTERS[i].fate && COUNTERS[i].fate[j] >= 0; j++) used_fate[COUNTERS[i].fate[j]] = true;
    }
    if (has_spy(T)) {
        used_spy[S_OPENED] = used_spy[S_FAILED] = true;
    }
    first = true;
    legend_list(s, "ch", CH, N_CH, used_ch, &first);
    legend_list(s, "kind", KIND, N_KIND, used_kind, &first);
    legend_list(s, "wire", WIRE, N_WR, used_wire, &first);
    legend_list(s, "rx", RX, N_RX, used_rx, &first);
    legend_list(s, "fate", FATE, N_FATE, used_fate, &first);
    if (has_spy(T)) {
        legend_list(s, "spy", SPY, N_SPY, used_spy, &first);
    }
    s_cat(s, "},\n  \"lanes\":[\n    ");
    write_lane(s, T, A);
    s_cat(s, ",\n    ");
    write_lane(s, T, B);
    s_cat(s, "],\n  \"markers\":[");
    /* The attack markers from the attacked lane; the era markers from the first lane. */
    const lane_t *M = sc->lanes[1].attacked ? B : A;
    marker_t      all[16];
    size_t        n = 0;
    for (size_t i = 0; i < M->n_marks && n < 16; i++) {
        if (M == A || M->marks[i].kind != 2) {
            all[n++] = M->marks[i];
        }
    }
    if (M != A) {
        for (size_t i = 0; i < A->n_marks && n < 16; i++) {
            if (A->marks[i].kind == 2) {
                all[n++] = A->marks[i];
            }
        }
    }
    for (size_t i = 1; i < n; i++) {           /* by time */
        for (size_t j = i; j > 0 && all[j].t < all[j - 1].t; j--) {
            marker_t t = all[j];
            all[j]     = all[j - 1];
            all[j - 1] = t;
        }
    }
    for (size_t i = 0; i < n; i++) {
        s_cat(s, i ? ",\n    {\"t\":" : "\n    {\"t\":");
        j_num(s, all[i].t);
        s_cat(s, ",\"label\":");
        j_str(s, all[i].label);
        s_cat(s, ",\"kind\":");
        j_str(s, MARKER_KIND[all[i].kind]);
        s_cat(s, "}");
    }
    s_cat(s, "],\n  \"verdict\":{\"outcome\":");
    j_str(s, sc->outcome);
    s_cat(s, ",\n    \"headline\":");
    j_str(s, T->headline);
    s_cat(s, ",\n    \"detail\":");
    j_str(s, T->detail);
    s_cat(s, ",\"at\":");
    j_num(s, duration);
    s_cat(s, ",\n    \"checks\":[");
    for (unsigned i = 0; i < T->n_checks; i++) {
        s_cat(s, i ? ",\n      {\"ok\":" : "\n      {\"ok\":");
        s_cat(s, T->checks[i].ok ? "true" : "false");
        s_cat(s, ",\"text\":");
        j_str(s, T->checks[i].text);
        s_cat(s, "}");
    }
    s_cat(s, "]}\n});\n");
}

static void write_index(str_t *s)
{
    s_cat(s, "CDSDemo.addIndex({\n  \"format\":\"cds-demo-index/1\",\"demo\":\"edge\",\"title\":\"Edge link\",");
    s_cat(s, "\"protocol\":\"protocol version 9\",\n  \"recorded\":{\"program\":\"edge/tests/demo_record.c\",\n    \"harness\":");
    j_str(s, "Both ends run the link's own C code (peer.c, sender.c, receiver.c) in one process through the test "
             "simulator edge/tests/link_sim.h, which plays the wire and keeps a virtual clock.");
    s_cat(s, ",\n    \"source\":");
    j_str(s, source_text);
    s_cat(s, ",\"date\":");
    j_str(s, date_text);
    s_cat(s, ",\n    \"limits\":[");
    j_str(s, "One process: no network, no operating system scheduling and no real hardware.");
    s_cat(s, ",\n      ");
    j_str(s, "The wire is simulated and the clock is virtual, so times on the page are link time, not measured speed.");
    s_cat(s, ",\n      ");
    j_str(s, "Each recording is a window of 48 forward blocks taken once era keys are in use; the counters cover that window.");
    s_cat(s, ",\n      ");
    j_str(s, "The adversaries are those of the threat suite, edge/tests/test_threats.c, run with fixed seeds.");
    s_cat(s, ",\n      ");
    j_str(s, "The quantum attacker is simulated by reading the X25519 secrets out of the receiving end; no quantum computation is run.");
    s_cat(s, "]},\n  \"default\":\"drop-within-budget\",\n  \"groups\":[");
    for (size_t i = 0; i < sizeof GROUPS / sizeof GROUPS[0]; i++) {
        s_cat(s, i ? ",\n    {\"id\":" : "\n    {\"id\":");
        j_str(s, GROUPS[i].id);
        s_cat(s, ",\"title\":");
        j_str(s, GROUPS[i].title);
        s_cat(s, ",\"note\":");
        j_str(s, GROUPS[i].note);
        s_cat(s, "}");
    }
    s_cat(s, "],\n  \"scenarios\":[");
    for (size_t i = 0; i < N_SCENARIOS; i++) {
        const scenario_t *sc = &SCENARIOS[i];
        s_cat(s, i ? ",\n    {\"id\":" : "\n    {\"id\":");
        j_str(s, sc->id);
        s_cat(s, ",\"group\":");
        j_str(s, sc->group);
        s_cat(s, ",\"title\":");
        j_str(s, sc->title);
        s_cat(s, ",\n     \"blurb\":");
        j_str(s, sc->blurb);
        s_cat(s, ",\"outcome\":");
        j_str(s, sc->outcome);
        s_cat(s, "}");
    }
    s_cat(s, "]\n});\n");
}

/* ------------------------------------------------------------------------ */
/* Main                                                                     */
/* ------------------------------------------------------------------------ */

static uint8_t *make_input(const scenario_t *sc)
{
    uint8_t *m = malloc(INPUT_BYTES);
    if (m == NULL) {
        perror("malloc");
        exit(2);
    }
    if (sc->phrase_input) {
        const char *word = "ENCLAVE-PAYLOAD-NOT-FOR-THE-WIRE-";
        for (size_t i = 0; i < INPUT_BYTES; i++) {
            m[i] = (uint8_t)word[i % strlen(word)];
        }
    } else {
        rng_t r = {0x5eed00 + sc->seed};
        rng_bytes(&r, m, INPUT_BYTES);
    }
    return m;
}

/** Records one scenario.  @return 0 if written, 1 if a check failed or the recording is not trusted */
static int record(const scenario_t *sc, const char *dir)
{
    uint8_t *input = make_input(sc);
    trace_t  T;
    memset(&T, 0, sizeof T);
    T.sc = sc;
    for (int l = 0; l < 2; l++) {
        T.lanes[l] = record_lane(sc, &sc->lanes[l], input, INPUT_BYTES, false);
    }
    int status = 0;
    for (int l = 0; l < 2; l++) {
        if (T.lanes[l]->failed) {
            printf("  FAIL %-20s lane %s: %s\n", sc->id, sc->lanes[l].id, T.lanes[l]->why);
            status = 1;
        }
    }
    if (status == 0) {
        sc->judge(&T);
        bool gap_stated = false;
        for (unsigned i = 0; i < T.n_checks; i++) {
            if (T.checks[i].ok != T.checks[i].expect) {
                printf("  FAIL %-20s check: %s (%s)\n", sc->id, T.checks[i].text, T.checks[i].ok ? "held, expected to fail" : "failed");
                status = 1;
            }
            gap_stated = gap_stated || !T.checks[i].ok;
        }
        if ((strcmp(sc->outcome, "gap") == 0) != gap_stated) {
            printf("  FAIL %-20s the outcome %s does not match the checks\n", sc->id, sc->outcome);
            status = 1;
        }
    }
    if (status == 0) {
        str_t s = {0};
        write_trace(&s, &T);
        char name[64];
        snprintf(name, sizeof name, "%s.js", sc->id);
        if (!write_file(dir, name, &s)) {
            status = 1;
        }
        printf("  %-20s %-9s rows %5zu + %5zu   delivered %s + %s bytes   %5.1f kB\n", sc->id, sc->outcome,
               T.lanes[0]->n_rows, T.lanes[1]->n_rows, num(T.lanes[0]->got_len), num(T.lanes[1]->got_len),
               (double)s.len / 1000.0);
        free(s.b);
    }
    if (status != 0) {
        /* No trace for a scenario that failed, not even an older one: the validator will then say so. */
        char path[1024];
        snprintf(path, sizeof path, "%s/%s.js", dir, sc->id);
        remove(path);
    }
    fflush(stdout);
    lane_free(T.lanes[0]);
    lane_free(T.lanes[1]);
    free(input);
    return status;
}

/** mkdir -p */
static bool make_dirs(const char *path)
{
    char   p[1024];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof p) {
        return false;
    }
    memcpy(p, path, n + 1);
    for (size_t i = 1; i <= n; i++) {
        if (p[i] == '/' || p[i] == 0) {
            char c = p[i];
            p[i]   = 0;
            if (mkdir(p, 0755) != 0 && errno != EEXIST) {
                return false;
            }
            p[i] = c;
        }
    }
    return true;
}

static void usage(const char *argv0)
{
    fprintf(stderr, "usage: %s --out DIR [--only ID] [--list] [--source TEXT] [--date YYYY-MM-DD]\n", argv0);
}

int main(int argc, char **argv)
{
    const char *out = NULL, *only = NULL;
    bool        list = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out = argv[++i];
        } else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
            only = argv[++i];
        } else if (strcmp(argv[i], "--list") == 0) {
            list = true;
        } else if (strcmp(argv[i], "--source") == 0 && i + 1 < argc) {
            source_text = argv[++i];
        } else if (strcmp(argv[i], "--date") == 0 && i + 1 < argc) {
            date_text = argv[++i];
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (list) {
        for (size_t i = 0; i < N_SCENARIOS; i++) {
            printf("%-20s %-10s %s\n", SCENARIOS[i].id, SCENARIOS[i].outcome, SCENARIOS[i].title);
        }
        return 0;
    }
    if (out == NULL || source_text[0] == 0) {
        usage(argv[0]);
        return 2;
    }
    if (strlen(date_text) != 10 || date_text[4] != '-' || date_text[7] != '-') {
        fprintf(stderr, "--date must be YYYY-MM-DD\n");
        return 2;
    }
    bool found = only == NULL;
    for (size_t i = 0; i < N_SCENARIOS; i++) {
        found = found || strcmp(SCENARIOS[i].id, only) == 0;
    }
    if (!found) {
        fprintf(stderr, "no scenario %s (--list shows them)\n", only);
        return 2;
    }
    if (!make_dirs(out)) {
        fprintf(stderr, "cannot create %s: %s\n", out, strerror(errno));
        return 2;
    }
    sim_stdout = fopen("/dev/null", "w");
    sim_stderr = sim_stdout;
    if (sim_stdout == NULL) {
        perror("/dev/null");
        return 2;
    }
    printf("demo_record: edge link, %zu scenarios, into %s\n", N_SCENARIOS, out);
    int status = 0;
    for (size_t i = 0; i < N_SCENARIOS; i++) {
        if (only == NULL || strcmp(SCENARIOS[i].id, only) == 0) {
            status |= record(&SCENARIOS[i], out);
        }
    }
    /* The index lists every scenario, so it is written only by a full run that wrote them all. */
    if (only == NULL && status == 0) {
        str_t s = {0};
        write_index(&s);
        if (!write_file(out, "index.js", &s)) {
            status = 1;
        }
        free(s.b);
    } else if (only != NULL) {
        printf("demo_record: --only: %s.js written, index.js left as it was\n", only);
    }
    printf("demo_record: %s\n", status ? "FAILED: a check failed or a file could not be written; failing scenarios were not written"
                                       : "every check held");
    return status;
}
