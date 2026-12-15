/*
 * receiver.c -- the receive thread (PROTOCOL-edge.md 4.2 and 5.3).
 *
 *   UDP --> check header --> run and counter rules --> choose key by row and era -->
 *           open (AEAD) --> reorder window --> deliver blocks in order --> stdout
 *                                          \--> key rows --> reassemble --> engine
 *
 * There is no user-space queue beyond the reorder window: the operating
 * system's socket buffer (SOCKET_BUFFER_BYTES) is where packets wait while
 * this thread is busy.  Nothing here waits for another thread: era keys are
 * taken from the engine's mailbox between packets, and completed key objects
 * are handed over the same way.
 *
 * An unauthenticated packet changes only the count of datagrams seen (used
 * by the trial budgets and the stall alarm by count) and, if it was tried as
 * a new run, when the next trial may be.  The silence clock restarts only
 * for a new authenticated packet of the current run.
 */

#define _DEFAULT_SOURCE   /* struct timeval and the socket declarations under -std=c11 on Linux */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "block.h"
#include "bytes.h"
#include "constants.h"
#include "platform.h"
#include "receiver.h"
#include "session.h"
#include "wire.h"

/* ------------------------------------------------------------------------ */
/* Socket                                                                   */
/* ------------------------------------------------------------------------ */

static int open_receiving_socket(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    int buffer_bytes = SOCKET_BUFFER_BYTES;   /* best effort: the system may grant less */
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer_bytes, sizeof buffer_bytes);
    /* A short receive timeout, so the loop notices a stop request, takes era keys while the link is
     * quiet, and looks at the time while nothing arrives (the silence alarm). */
    struct timeval timeout = {0, RECEIVE_POLL_US};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);

    struct sockaddr_in local = {0};
    local.sin_family      = AF_INET;
    local.sin_port        = htons(port);
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&local, sizeof local) != 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    return fd;
}

/* ------------------------------------------------------------------------ */
/* Keys                                                                     */
/* ------------------------------------------------------------------------ */

/**
 * Takes every era key the engine has delivered for the current run into the
 * table.  A key's arrival changes no alarm state: the stall clock restarts
 * only when a new packet opens under an era key, so a holder of K0 feeding
 * ciphertexts that decapsulate to useless keys cannot keep it quiet.
 */
static void drain_keys(receiver_t *receiver)
{
    era_key_t k;
    while (ring_take(receiver->config.keys_in, &k)) {
        if (receiver->have_run && memcmp(k.run_id, receiver->keys.run_id, RUN_ID_BYTES) == 0) {
            era_key_slot_t *slot = &receiver->era_keys[k.era % KEEP_ERAS];
            slot->valid = true;
            slot->era   = k.era;
            memcpy(slot->key, k.key, 32);
            receiver->stats.eras_keyed++;
        }
        secure_zero(&k, sizeof k);
    }
}

/** @return the era key for `era`, or NULL if none is held */
static const uint8_t *era_key(const receiver_t *receiver, uint64_t era)
{
    const era_key_slot_t *slot = &receiver->era_keys[era % KEEP_ERAS];
    return slot->valid && slot->era == era ? slot->key : NULL;
}

/** Wipes the held era keys of every era up to `through`. */
static void wipe_era_keys_through(receiver_t *receiver, uint64_t through)
{
    for (unsigned i = 0; i < KEEP_ERAS; i++) {
        era_key_slot_t *slot = &receiver->era_keys[i];
        if (slot->valid && slot->era <= through) {
            secure_zero(slot, sizeof *slot);
            receiver->stats.era_keys_retired++;
        }
    }
}

/**
 * Wipes era keys KEEP_ERAS or more eras behind `era`, the era of an
 * authenticated packet of the current run, whatever key opened it.  The
 * peer's counter is the clock, so keys age out whether or not new ones
 * arrive (forward secrecy, PROTOCOL-edge.md 5.6).  When the peer's packets
 * stop coming, the stall alarm wipes them instead (forget_era_keys).
 */
static void retire_era_keys(receiver_t *receiver, uint64_t era)
{
    if (era >= KEEP_ERAS) {
        wipe_era_keys_through(receiver, era - KEEP_ERAS);
    }
}

/**
 * The stall alarm fired: wipes the era keys of every era up to `through`
 * (UINT64_MAX: all), which no new packet has come to age.  The CTs of those
 * eras are forgotten too, or the reassembler would ignore every later copy
 * of one it had completed, and a peer still in that era could not key it
 * again.  The carousel resends the current era's CT when traffic resumes
 * (PROTOCOL-edge.md 5.2).
 */
static void forget_era_keys(receiver_t *receiver, uint64_t through)
{
    wipe_era_keys_through(receiver, through);
    kf_reasm_forget_done(&receiver->reasm, K_CT, through);
}

static void drain(receiver_t *receiver);

/**
 * Delivers every complete block the window holds and gives up the rest, before the window is restarted
 * (PROTOCOL-edge.md 4.2 step 5: a block holding k packets is always delivered).
 */
static void flush_window(receiver_t *receiver)
{
    rx_window_close(&receiver->window);
    drain(receiver);
}

/** Forgets the previous run's keys and window: a new run of the peer was adopted. */
static void adopt_run(receiver_t *receiver, const run_keys_t *keys, uint64_t block_id, uint64_t counter)
{
    if (receiver->have_run) {
        flush_window(receiver);   /* under the old run's keys, which its key rows need: replaced next */
    }
    receiver->keys     = *keys;
    receiver->have_run = true;
    secure_zero(receiver->era_keys, sizeof receiver->era_keys);
    receiver->have_keyed_era = false;
    receiver->alarmed_era    = UINT64_MAX;
    receiver->stall_seen     = receiver->seen;        /* a run was adopted: the stall clock restarts */
    kf_reasm_clear(&receiver->reasm);
    rx_window_reset(&receiver->window, block_id);
    /* Only ever raised: the flush above may have delivered a block that spends counters past this one. */
    if (!atomic_load(&receiver->have_high) || counter > atomic_load(&receiver->high)) {
        atomic_store(&receiver->high, counter);
    }
    atomic_store(&receiver->have_high, true);
    atomic_fetch_add(&receiver->adoptions, 1);
    receiver->stats.runs++;
}

static void raise_high(receiver_t *receiver, uint64_t counter)
{
    if (!atomic_load(&receiver->have_high) || counter > atomic_load(&receiver->high)) {
        atomic_store(&receiver->high, counter);
        atomic_store(&receiver->have_high, true);
    }
}

/* ------------------------------------------------------------------------ */
/* Key frames                                                               */
/* ------------------------------------------------------------------------ */

/** Feeds one key-row symbol to the reassembler and hands a completed object to the engine. */
static void key_frame(receiver_t *receiver, const uint8_t *symbol)
{
    uint8_t        type;
    const uint8_t *body;
    size_t         length, olen;
    uint8_t        kind;
    uint64_t       num;
    if (!symbol_parse(symbol, receiver->channel->payload_bytes, &type, &body, &length) || type != T_KEY) {
        return;
    }
    if (kf_reasm_feed(&receiver->reasm, body, length, receiver->channel->frag_per_symbol, &kind, &num,
                      receiver->object, &olen) != KF_COMPLETE) {
        return;
    }
    receiver->stats.key_objects++;
    if (olen <= KEY_OBJ_MAX_BYTES) {
        key_object_t obj;
        memset(&obj, 0, sizeof obj);
        memcpy(obj.run_id, receiver->keys.run_id, RUN_ID_BYTES);
        memcpy(obj.peer_root, receiver->keys.root, 32);
        obj.run_epoch     = atomic_load(&receiver->adoptions);   /* which peer run this object belongs to */
        obj.heard_counter = receiver->config.own_counter != NULL ? atomic_load(receiver->config.own_counter)
                                                                 : UINT64_MAX;   /* when, in this end's time */
        obj.kind          = kind;
        obj.num           = num;
        obj.length        = (uint16_t)olen;
        memcpy(obj.bytes, receiver->object, olen);
        if (!ring_put(receiver->config.objects_out, &obj)) {
            /* The engine is behind and its mailbox is full.  The reassembler holds the object as done and
             * would ignore the carousel's later copies of it: forget it, so the next copy completes again. */
            kf_reasm_drop(&receiver->reasm, kind, num);
            receiver->stats.key_objects_dropped++;
        }
        secure_zero(&obj, sizeof obj);
    }
    secure_zero(receiver->object, sizeof receiver->object);
    kf_reasm_prune(&receiver->reasm, num > 3 ? num - 3 : 0);
}

/* ------------------------------------------------------------------------ */
/* Delivery                                                                 */
/* ------------------------------------------------------------------------ */

/**
 * Standard output could not be written: reports it once and stops the receiver, which ends the run
 * through peer_stop (the final high-water mark, the keys wiped).  main() ignores SIGPIPE so that a
 * reader that has gone shows up here, as EPIPE, rather than killing the process.
 */
static void stop_on_output_error(receiver_t *receiver, int err)
{
    if (!receiver->output_failed) {
        receiver->output_failed = true;
        fprintf(stderr, "cannot write the received data to standard output: %s; ending the run\n", strerror(err));
        atomic_store(&receiver->stop_requested, true);
    }
}

/**
 * Writes the application data of one delivered block's source symbols to
 * standard output, in order; key rows rebuilt by the erasure code are fed to
 * the reassembler (the ones that arrived were fed already).
 *
 * Data is delivered only from a block whose every data row and repair
 * opened under an era key (PROTOCOL-edge.md 4.2).  Rows under K0 can be read
 * and forged by anyone holding the PSK and an identity key, so senders never
 * put data there.  The window marks each K0 symbol as it is placed, so an
 * era key arriving before the block is delivered changes nothing.  Key rows
 * carry only key frames.
 */
static void deliver_block(receiver_t *receiver, const uint8_t *sources[K_MAX], bool recovered)
{
    const channel_t *channel   = receiver->channel;
    bool             era_keyed = receiver->window.delivered_k0_rows == 0;
    for (unsigned j = 0; j < channel->k; j++) {
        uint8_t        type;
        const uint8_t *body;
        size_t         length;
        bool           key_row = j < receiver->config.key_rows;
        if (!symbol_parse(sources[j], channel->payload_bytes, &type, &body, &length)) {
            continue;   /* a corrupt length field: skip this symbol */
        }
        if (type == T_APP && (key_row || !era_keyed)) {
            receiver->stats.k0_data_dropped++;     /* data in a K0 block, or in a key row: not delivered */
        } else if (type == T_APP && length > 0) {
            if (fwrite(body, 1, length, stdout) != length) {
                stop_on_output_error(receiver, errno);
            }
            receiver->stats.data_symbols++;
            receiver->stats.delivered_bytes += length;
        } else if (type == T_KEY && key_row) {
            receiver->stats.key_symbols++;
            if (recovered) {
                key_frame(receiver, sources[j]);   /* repeats of rows that arrived are ignored as done */
            }
        } else if (type == T_DUMMY) {
            receiver->stats.dummy_symbols++;
        }
    }
}

/** Delivers every block the window can now hand over, in order; a delivered block spends all its counters. */
static void drain(receiver_t *receiver)
{
    const uint8_t *sources[K_MAX];
    for (;;) {
        uint64_t   block  = receiver->window.next_block;
        rx_drain_t result = rx_window_next(&receiver->window, receiver->channel, &receiver->rs, sources);
        switch (result) {
        case RX_DELIVERED:
        case RX_RECOVERED:
            receiver->stats.delivered_blocks += result == RX_DELIVERED;
            receiver->stats.recovered_blocks += result == RX_RECOVERED;
            deliver_block(receiver, sources, result == RX_RECOVERED);
            raise_high(receiver, (block + 1) * receiver->channel->m - 1);
            break;
        case RX_LOST:
            receiver->stats.lost_blocks++;
            break;
        case RX_PREJOIN:
            break;   /* a block from before this run was joined: expected, not a loss */
        case RX_NOTHING:
            secure_zero(receiver->window.delivered, sizeof receiver->window.delivered);
            if (fflush(stdout) != 0 || ferror(stdout)) {
                stop_on_output_error(receiver, errno);
            }
            return;
        }
    }
}

/* ------------------------------------------------------------------------ */
/* The stall alarm                                                          */
/* ------------------------------------------------------------------------ */

/*
 * The stall alarm (PROTOCOL-edge.md 5.6): more than STALL_ERAS eras without an
 * era key, measured three ways:
 *   - by count: more than STALL_ERAS eras' worth of datagrams, of any kind,
 *     since a new packet last opened under an era key or a run was adopted.
 *     Catches a flood that never authenticates (junk at line rate, or a
 *     rolled-back counter file locking the peer out, 5.1); nothing
 *     unauthenticated can reset it.
 *   - by era: an authenticated data row of the current run opened under K0
 *     more than STALL_ERAS eras after the last era keyed (or the era joined
 *     in).  Checked only after authentication, so a made-up counter cannot
 *     trigger it.
 *   - by silence: more than STALL_ERAS eras' time, at the peer's rate, since
 *     the window last took a new authenticated packet of the current run
 *     (under any key).  Junk, other runs, late packets and replays never
 *     restart this clock, and it is checked after every datagram and poll
 *     timeout, so no trickle or flood can hold it off.
 * The count and silence alarms also wipe the era keys, which the peer's
 * counter cannot age while its packets are missing (the count alarm only if
 * no new packet of the run came meanwhile).  One alarm per STALL_ERAS eras
 * while the stall lasts.  It is printed in every build: it reveals nothing
 * about the traffic's content.
 */
static void stall_alarm(receiver_t *receiver, const char *format, ...)
{
    char    what[160];
    va_list args;
    va_start(args, format);
    vsnprintf(what, sizeof what, format, args);
    va_end(args);
    receiver->stats.stall_alarms++;
    receiver->stall_seen = receiver->seen;
    fprintf(stderr, "ALARM stall: %s%s\n", what, receiver->have_run ? "" : " (no run of the peer adopted yet)");
}

/** By count: called for every datagram, before anything else is done with it. */
static void check_stall_by_count(receiver_t *receiver)
{
    uint64_t per_era = era_packets(receiver->channel);
    if (receiver->seen - receiver->stall_seen > (uint64_t)STALL_ERAS * per_era) {
        bool none_new = receiver->fresh_seen <= receiver->stall_seen;   /* among the datagrams counted */
        stall_alarm(receiver, "%llu packets (over %d eras' worth) received without a packet under an era key",
                    (unsigned long long)(receiver->seen - receiver->stall_seen), STALL_ERAS);
        /* Wipe the keys of every era up to the newest the run has shown, but only if none of the
         * datagrams counted was a new packet of the run.  While new packets come, even under K0, the
         * counter ages the keys itself (retire_era_keys), and the key of the era just entered may have
         * arrived ahead of its data: wiping it would cost that era's data until the carousel brought
         * the CT again (a flood of junk during the first keyed era once did just that).  Keys for
         * later eras are kept for the same reason. */
        if (none_new) {
            forget_era_keys(receiver, receiver->have_run ? atomic_load(&receiver->high) / per_era : UINT64_MAX);
        }
    }
}

/** By era: called for an authenticated data row or repair of the current run that opened under K0. */
static void check_stall_by_era(receiver_t *receiver, uint64_t era)
{
    uint64_t since_era = receiver->have_keyed_era ? receiver->last_keyed_era
                                                  : receiver->window.first_block / receiver->channel->era_blocks;
    if (receiver->alarmed_era != UINT64_MAX && receiver->alarmed_era > since_era) {
        since_era = receiver->alarmed_era;
    }
    if (era > since_era + STALL_ERAS) {
        receiver->alarmed_era = era;
        stall_alarm(receiver, "data of era %llu is under K0, %llu eras after the last era under an era key",
                    (unsigned long long)era, (unsigned long long)(era - since_era));
    }
}

/** By silence: called after a poll timeout or a datagram that was not a new packet of the run. */
static void check_silence(receiver_t *receiver, int64_t now)
{
    if (now - receiver->fresh_ns > receiver->silence_ns) {
        receiver->fresh_ns = now;                 /* one alarm per STALL_ERAS eras while it lasts */
        receiver->stats.silence_alarms++;
        stall_alarm(receiver, "no new packet of the peer's run for over %d eras of its channel", STALL_ERAS);
        forget_era_keys(receiver, UINT64_MAX);    /* the peer's counter cannot age them while none of its packets come */
    }
}

/* ------------------------------------------------------------------------ */
/* The trial budget                                                         */
/* ------------------------------------------------------------------------ */

/**
 * @return a number drawn uniformly from [0, n), 0 < n <= 65,536.  The source
 * is a private keystream (ChaCha20 under config.trial_key, drawn at
 * start-up), so no system call is made; one block serves 32 draws, and
 * rejection sampling keeps the draw exactly uniform.
 */
static unsigned trial_draw(receiver_t *receiver, unsigned n)
{
    static const uint8_t nonce[CHACHA20_NONCE_BYTES] = {0};
    const uint32_t       limit = 65536u - 65536u % n;        /* draws from here up would favor small values */
    for (;;) {
        if (receiver->trial_used + 2 > sizeof receiver->trial_stream) {
            chacha20_block(receiver->config.trial_key, receiver->trial_block++, nonce, receiver->trial_stream);
            receiver->trial_used = 0;
        }
        uint32_t x = (uint32_t)receiver->trial_stream[receiver->trial_used] << 8 |
                     receiver->trial_stream[receiver->trial_used + 1];
        receiver->trial_used += 2;
        if (x < limit) {
            return x % n;
        }
    }
}

/* ------------------------------------------------------------------------ */
/* Receive loop                                                             */
/* ------------------------------------------------------------------------ */

/**
 * Handles one received datagram.
 *
 * @return true if it was a new packet of the current run, under whatever key
 *         (the packet that adopts a run included): the silence clock restarts
 */
static bool process_packet(receiver_t *receiver, const uint8_t *bytes, size_t size)
{
    const channel_t *channel = receiver->channel;
    wire_header_t    header;

    receiver->seen++;
    check_stall_by_count(receiver);                   /* every datagram, whatever becomes of it */

    switch (wire_unpack_header(bytes, size, channel->packet_bytes, &header)) {
    case WIRE_OK:                                     break;
    case WIRE_WRONG_SIZE:   receiver->stats.wrong_size++;   return false;
    case WIRE_BAD_VERSION:  receiver->stats.bad_version++;  return false;
    case WIRE_BAD_RESERVED: receiver->stats.bad_reserved++; return false;
    }
    uint64_t block_id = header.counter / channel->m;
    unsigned index    = (unsigned)(header.counter % channel->m);
    uint64_t era      = block_id / channel->era_blocks;
    bool     key_row  = index < receiver->config.key_rows;
    bool     under_era_key = false;

    if (!receiver->have_run || memcmp(header.run_id, receiver->keys.run_id, RUN_ID_BYTES) != 0) {
        /* A new run of the peer, a replay of an old one, or junk (PROTOCOL-edge.md 5.3).  This end's
         * own run is never the peer's: both ends derive the same K0 from a run id, so one of its
         * own packets reflected back would authenticate and be adopted.  A packet of an earlier run
         * of this end cannot get this far: it has the other channel's size, and peer_start refuses
         * channels of equal sizes for that reason. */
        if (memcmp(header.run_id, receiver->config.own_run_id, RUN_ID_BYTES) == 0) {
            receiver->stats.own_run++;
            return false;
        }
        if (atomic_load(&receiver->have_high) && header.counter <= atomic_load(&receiver->high)) {
            receiver->stats.old_run++;
            return false;
        }
        unsigned kind = key_row ? 0 : 1;
        if (receiver->seen < receiver->next_trial[kind]) {
            receiver->stats.untried++;
            return false;
        }
        /* The next trial of this kind waits m + r datagrams, r drawn uniformly from [0, m): still at most
         * one trial per m datagrams, but at a point an injector cannot foresee, so it cannot keep placing a
         * made-up run just ahead of the genuine packet that would have had the trial (PROTOCOL-edge.md 5.3). */
        receiver->next_trial[kind] = receiver->seen + channel->m + trial_draw(receiver, channel->m);
        run_keys_t trial;
        run_keys_derive(receiver->config.psk, receiver->config.static_ss, header.run_id, &trial);
        bool ok = wire_open(trial.K0, bytes, channel->packet_bytes, receiver->symbol);
        if (!ok) {
            secure_zero(&trial, sizeof trial);
            receiver->stats.auth_failed++;
            return false;
        }
        adopt_run(receiver, &trial, block_id, header.counter);
        secure_zero(&trial, sizeof trial);
    } else {
        if (block_id < receiver->window.next_block) {
            receiver->stats.late++;
            return false;
        }
        const uint8_t *key = receiver->keys.K0;
        if (!key_row) {
            const uint8_t *k = era_key(receiver, era);
            if (k != NULL) {
                key = k;
                under_era_key = true;
            }
        }
        if (!wire_open(key, bytes, channel->packet_bytes, receiver->symbol)) {
            if (!key_row && !under_era_key) {
                receiver->stats.not_ready++;          /* an era we hold no key for, or junk */
            } else {
                receiver->stats.auth_failed++;
            }
            return false;
        }
        raise_high(receiver, header.counter);
        if (block_id > receiver->window.high_block + REJOIN_BLOCKS) {
            flush_window(receiver);                          /* a reserve skip or a long outage */
            rx_window_reset(&receiver->window, block_id);
            receiver->stats.rejoin++;
        }
    }

    /* Authenticated, so its era number is the peer's: keys age by it whatever key opened the
     * packet, including K0 when the link has fallen back (PROTOCOL-edge.md 4.2 step 6). */
    receiver->stats.packets++;
    retire_era_keys(receiver, era);
    if (!key_row) {
        if (under_era_key) {
            if (index < channel->k) {
                receiver->stats.era_packets++;
            }
            if (!receiver->have_keyed_era || era > receiver->last_keyed_era) {
                receiver->last_keyed_era = era;
                receiver->have_keyed_era = true;
            }
        } else {
            if (index < channel->k) {
                receiver->stats.bootstrap_packets++;
            }
            check_stall_by_era(receiver, era);        /* genuine data of the current run, still under K0 */
        }
    }
    if (key_row) {
        key_frame(receiver, receiver->symbol);        /* key frames act at once */
    }
    rx_insert_t placed = rx_window_insert(&receiver->window, channel, block_id, index, receiver->symbol,
                                          &receiver->stats.lost_blocks);
    while (placed == RX_DRAIN_FIRST) {               /* a complete block is in the way: deliver it first */
        drain(receiver);
        placed = rx_window_insert(&receiver->window, channel, block_id, index, receiver->symbol,
                                  &receiver->stats.lost_blocks);
    }
    secure_zero(receiver->symbol, sizeof receiver->symbol);
    switch (placed) {
    case RX_INSERTED:                             break;
    case RX_LATE:     receiver->stats.late++;     return false;
    case RX_REPEATED: receiver->stats.repeated++; return false;   /* a replay proves nothing (5.6) */
    case RX_DRAIN_FIRST:                          return false;   /* not reached: the loop above */
    }
    if (under_era_key) {
        /* A new packet under an era key: the stall clock restarts.  Only a new one: a repeat, which
         * an attacker can replay at will while the window waits on its block, proves nothing
         * (PROTOCOL-edge.md 5.6). */
        receiver->stall_seen = receiver->seen;
    }
    receiver->fresh_seen = receiver->seen;           /* a new packet of the run, under whatever key */
    if (!key_row && !under_era_key) {
        rx_window_mark_k0(&receiver->window, block_id, index);   /* this block carries no data (4.2) */
    }
    drain(receiver);
    return true;
}

/**
 * One turn of the receive loop: a datagram of `size` bytes, or a poll timeout
 * if `size` is negative.  `read_clock` gives the time: now_ns in the loop,
 * the simulation's clock in the tests.  The time is read after the packet is
 * handled, which needs none.
 */
static void receive_turn(receiver_t *receiver, const uint8_t *bytes, ssize_t size, int64_t (*read_clock)(void))
{
    drain_keys(receiver);
    bool    fresh = size >= 0 && process_packet(receiver, bytes, (size_t)size);
    int64_t now   = read_clock();
    if (fresh) {
        receiver->fresh_ns = now;                     /* a new packet of the peer's run: the silence clock restarts */
    } else {
        check_silence(receiver, now);
    }
}

int receiver_run(receiver_t *receiver)
{
    uint8_t bytes[RECEIVE_BYTES_MAX];

    while (!atomic_load(&receiver->stop_requested)) {
        ssize_t size = recv(receiver->socket_fd, bytes, sizeof bytes, 0);
        if (size < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            if (errno == EINTR) {
                continue;   /* a signal: the loop condition decides */
            }
            if (atomic_load(&receiver->stop_requested)) {
                break;
            }
            perror("recv");
            return 1;
        }
        receive_turn(receiver, bytes, size, now_ns);  /* size < 0: the poll timed out */
    }
    secure_zero(bytes, sizeof bytes);
    return receiver->output_failed ? 1 : 0;
}

/* ------------------------------------------------------------------------ */
/* Starting and stopping                                                    */
/* ------------------------------------------------------------------------ */

int64_t receiver_silence_ns(const channel_t *channel, long peer_packets_per_second)
{
    uint64_t pps = (uint64_t)(peer_packets_per_second > 0 ? peer_packets_per_second : preset_pps(channel));
    /* At most 3 x 255 x 65,535 x 10^9, about 5 x 10^16: no overflow. */
    return (int64_t)((uint64_t)STALL_ERAS * era_packets(channel) * NANOSECONDS_PER_SECOND / pps);
}

/** Wipes the long-term secrets the receiver was configured with. */
static void wipe_config_secrets(receiver_t *receiver)
{
    secure_zero(receiver->config.psk, sizeof receiver->config.psk);
    secure_zero(receiver->config.static_ss, sizeof receiver->config.static_ss);
    secure_zero(receiver->config.trial_key, sizeof receiver->config.trial_key);
}

void receiver_stop(receiver_t *receiver)
{
    atomic_store(&receiver->stop_requested, true);   /* receiver_run() must have returned (or be about to) */
    close(receiver->socket_fd);
    wipe_config_secrets(receiver);
    secure_zero(receiver->trial_stream, sizeof receiver->trial_stream);
    secure_zero(&receiver->keys, sizeof receiver->keys);
    secure_zero(receiver->era_keys, sizeof receiver->era_keys);
    secure_zero(&receiver->reasm, sizeof receiver->reasm);
    secure_zero(&receiver->window, sizeof receiver->window);   /* slots and scratch held decrypted data */
    secure_zero(receiver->symbol, sizeof receiver->symbol);
    secure_zero(receiver->object, sizeof receiver->object);
}

int receiver_start(receiver_t *receiver, const receiver_config_t *config)
{
    memset(receiver, 0, sizeof *receiver);
    receiver->config  = *config;
    receiver->channel = config->channel;
    if (!rs_init(&receiver->rs, receiver->channel->k, receiver->channel->m)) {
        fprintf(stderr, "internal error: bad erasure-code parameters\n");
        wipe_config_secrets(receiver);   /* the copied config holds the PSK, static secret and trial key */
        return -1;
    }
    atomic_init(&receiver->high, config->high);
    atomic_init(&receiver->have_high, config->have_high);
    atomic_init(&receiver->adoptions, 0);
    receiver->next_trial[0] = receiver->next_trial[1] = 0;    /* the first packet of either kind may be tried */
    receiver->trial_used    = sizeof receiver->trial_stream;  /* no keystream drawn yet */
    receiver->alarmed_era   = UINT64_MAX;
    receiver->stall_seen    = receiver->seen;
    receiver->fresh_seen    = receiver->seen;
    receiver->fresh_ns      = now_ns();                       /* the silence clock starts with the receiver */
    receiver->silence_ns    = receiver_silence_ns(receiver->channel, config->peer_packets_per_second);

    receiver->socket_fd = open_receiving_socket(config->port);
    if (receiver->socket_fd < 0) {
        wipe_config_secrets(receiver);
        return -1;
    }
    return 0;
}
