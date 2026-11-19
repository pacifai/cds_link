/*
 * receiver.c -- the receive thread (PROTOCOL.md 4.2 and 5.3).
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
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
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
    /* A short receive timeout, so the loop notices a stop request and takes era keys while the link is quiet. */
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

/** Takes every era key the engine has delivered for the current run into the table. */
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
            if (!receiver->have_keyed_era || k.era > receiver->last_keyed_era) {
                receiver->last_keyed_era = k.era;
                receiver->have_keyed_era = true;
            }
            receiver->stall_seen = receiver->seen;        /* a key arrived: the stall clock restarts */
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

/** Forgets the previous run's keys and window: a new run of the peer was adopted. */
static void adopt_run(receiver_t *receiver, const run_keys_t *keys, uint64_t block_id, uint64_t counter)
{
    receiver->keys     = *keys;
    receiver->have_run = true;
    secure_zero(receiver->era_keys, sizeof receiver->era_keys);
    receiver->have_keyed_era = false;
    receiver->alarmed_era    = UINT64_MAX;
    receiver->stall_seen     = receiver->seen;        /* a run was adopted: the stall clock restarts */
    kf_reasm_clear(&receiver->reasm);
    rx_window_reset(&receiver->window, block_id);
    atomic_store(&receiver->high, counter);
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
        obj.kind   = kind;
        obj.num    = num;
        obj.length = (uint16_t)olen;
        memcpy(obj.bytes, receiver->object, olen);
        ring_put(receiver->config.objects_out, &obj);      /* a full mailbox drops the object; the carousel repeats it */
        secure_zero(&obj, sizeof obj);
    }
    secure_zero(receiver->object, sizeof receiver->object);
    kf_reasm_prune(&receiver->reasm, num > 3 ? num - 3 : 0);
}

/* ------------------------------------------------------------------------ */
/* Delivery                                                                 */
/* ------------------------------------------------------------------------ */

/**
 * Writes the application data of one delivered block's source symbols to
 * standard output, in order; key rows rebuilt by the erasure code are fed to
 * the reassembler (the ones that arrived were fed already).
 *
 * Application data is delivered only from data rows of an era held under an
 * era key (PROTOCOL.md 4.2): rows under K0 are readable and forgeable by
 * anyone holding the PSK and an identity key, so a sender never puts data
 * there and a receiver never delivers it.  A key row carries only key frames.
 */
static void deliver_block(receiver_t *receiver, uint64_t block_id, const uint8_t *sources[K_MAX], bool recovered)
{
    const channel_t *channel   = receiver->channel;
    bool             era_keyed = era_key(receiver, block_id / channel->era_blocks) != NULL;
    for (unsigned j = 0; j < channel->k; j++) {
        uint8_t        type;
        const uint8_t *body;
        size_t         length;
        bool           key_row = j < receiver->config.key_rows;
        if (!symbol_parse(sources[j], channel->payload_bytes, &type, &body, &length)) {
            continue;   /* a corrupt length field: skip this symbol */
        }
        if (type == T_APP && (key_row || !era_keyed)) {
            receiver->stats.k0_data_dropped++;     /* data under K0, or in a key row: not delivered */
        } else if (type == T_APP && length > 0) {
            fwrite(body, 1, length, stdout);
            receiver->stats.data_symbols++;
            receiver->stats.delivered_bytes += length;
        } else if (type == T_KEY && j < receiver->config.key_rows) {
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
        uint64_t   block = receiver->window.next_block;
        rx_drain_t result = rx_window_next(&receiver->window, receiver->channel, &receiver->rs, sources);
        switch (result) {
        case RX_DELIVERED:
        case RX_RECOVERED:
            receiver->stats.delivered_blocks += result == RX_DELIVERED;
            receiver->stats.recovered_blocks += result == RX_RECOVERED;
            deliver_block(receiver, block, sources, result == RX_RECOVERED);
            raise_high(receiver, (block + 1) * receiver->channel->m - 1);
            break;
        case RX_LOST:
            receiver->stats.lost_blocks++;
            break;
        case RX_PREJOIN:
            break;   /* a block from before this run was joined: expected, not a loss */
        case RX_NOTHING:
            secure_zero(receiver->window.delivered, sizeof receiver->window.delivered);
            fflush(stdout);
            return;
        }
    }
}

/* ------------------------------------------------------------------------ */
/* Receive loop                                                             */
/* ------------------------------------------------------------------------ */

/**
 * The stall alarm (PROTOCOL.md 5.6): more than STALL_ERAS eras without a
 * new era key.  Checked on every received datagram, two ways:
 *   - by era, for a data row of the current run that is not under an era key:
 *     its era is more than STALL_ERAS past the last keyed era (or the era
 *     joined in), so the link has stayed on K0;
 *   - by count, for any datagram: more than STALL_ERAS eras' worth of packets
 *     (era_blocks x m each, the peer's fixed rate) have arrived since a key
 *     last arrived or a run was adopted.  This needs no clock and fires under
 *     a flood of packets that never authenticate, such as a rolled-back
 *     counter file locking the peer out (5.1) or junk at line rate.
 * One alarm per STALL_ERAS eras while the stall lasts.  The alarm is printed
 * in every build: it says nothing about the traffic's content.
 */
static void check_stall(receiver_t *receiver, bool k0_data, uint64_t era)
{
    const channel_t *channel     = receiver->channel;
    uint64_t         era_packets = (uint64_t)channel->m * channel->era_blocks;
    uint64_t         since_era   = receiver->have_keyed_era ? receiver->last_keyed_era
                                                             : receiver->window.first_block / channel->era_blocks;
    if (receiver->alarmed_era != UINT64_MAX && receiver->alarmed_era > since_era) {
        since_era = receiver->alarmed_era;
    }
    bool by_era   = k0_data && era > since_era + STALL_ERAS;
    bool by_count = receiver->seen - receiver->stall_seen > (uint64_t)STALL_ERAS * era_packets;
    if (by_era || by_count) {
        receiver->stats.stall_alarms++;
        receiver->stall_seen = receiver->seen;
        if (by_era) {
            receiver->alarmed_era = era;
            fprintf(stderr, "ALARM stall: data of era %llu is under K0, %llu eras after the last era key\n",
                    (unsigned long long)era, (unsigned long long)(era - since_era));
        } else {
            fprintf(stderr, "ALARM stall: %llu packets (over %d eras' worth) received without a new era key%s\n",
                    (unsigned long long)(receiver->seen - receiver->stall_seen + (uint64_t)STALL_ERAS * era_packets),
                    STALL_ERAS, receiver->have_run ? "" : " (no run of the peer adopted yet)");
        }
    }
}

/** Handles one received datagram. */
static void process_packet(receiver_t *receiver, const uint8_t *bytes, size_t size)
{
    const channel_t *channel = receiver->channel;
    wire_header_t    header;

    receiver->seen++;
    switch (wire_unpack_header(bytes, size, channel->packet_bytes, &header)) {
    case WIRE_OK:                                     break;
    case WIRE_WRONG_SIZE:   receiver->stats.wrong_size++;   return;
    case WIRE_BAD_VERSION:  receiver->stats.bad_version++;  return;
    case WIRE_BAD_RESERVED: receiver->stats.bad_reserved++; return;
    }
    uint64_t block_id = header.counter / channel->m;
    unsigned index    = (unsigned)(header.counter % channel->m);
    uint64_t era      = block_id / channel->era_blocks;
    bool     key_row  = index < receiver->config.key_rows;
    bool     under_era_key = false;

    check_stall(receiver, false, 0);                  /* by count: every datagram, whatever becomes of it */

    if (!receiver->have_run || memcmp(header.run_id, receiver->keys.run_id, RUN_ID_BYTES) != 0) {
        /* A new run of the peer, a replay of an old one, or junk (PROTOCOL.md 5.3). */
        if (atomic_load(&receiver->have_high) && header.counter <= atomic_load(&receiver->high)) {
            receiver->stats.old_run++;
            return;
        }
        unsigned kind = key_row ? 0 : 1;
        if (receiver->seen - receiver->last_trial[kind] < channel->m) {
            receiver->stats.untried++;
            return;
        }
        receiver->last_trial[kind] = receiver->seen;
        run_keys_t trial;
        run_keys_derive(receiver->config.psk, receiver->config.static_ss, header.run_id, &trial);
        bool ok = wire_open(trial.K0, bytes, channel->packet_bytes, receiver->symbol);
        if (!ok) {
            secure_zero(&trial, sizeof trial);
            receiver->stats.auth_failed++;
            return;
        }
        adopt_run(receiver, &trial, block_id, header.counter);
        secure_zero(&trial, sizeof trial);
    } else {
        if (block_id < receiver->window.next_block) {
            receiver->stats.late++;
            return;
        }
        const uint8_t *key = receiver->keys.K0;
        if (!key_row) {
            const uint8_t *k = era_key(receiver, era);
            if (k != NULL) {
                key = k;
                under_era_key = true;
            }
        }
        if (!key_row && !under_era_key) {
            check_stall(receiver, true, era);         /* by era: data of the current run not under an era key */
        }
        if (!wire_open(key, bytes, channel->packet_bytes, receiver->symbol)) {
            if (!key_row && !under_era_key) {
                receiver->stats.not_ready++;          /* an era we hold no key for, or junk */
            } else {
                receiver->stats.auth_failed++;
            }
            return;
        }
        raise_high(receiver, header.counter);
        if (block_id > receiver->window.high_block + REJOIN_BLOCKS) {
            rx_window_reset(&receiver->window, block_id);   /* a reserve skip or a long outage */
            receiver->stats.rejoin++;
        }
    }

    /* Authenticated. */
    receiver->stats.packets++;
    if (!key_row && index < channel->k) {
        if (under_era_key) {
            receiver->stats.era_packets++;
        } else {
            receiver->stats.bootstrap_packets++;
        }
    }
    if (key_row) {
        key_frame(receiver, receiver->symbol);        /* key frames act at once */
    }
    rx_insert_t placed = rx_window_insert(&receiver->window, channel, block_id, index, receiver->symbol,
                                          &receiver->stats.lost_blocks);
    secure_zero(receiver->symbol, sizeof receiver->symbol);
    switch (placed) {
    case RX_INSERTED:                             break;
    case RX_LATE:     receiver->stats.late++;     return;
    case RX_REPEATED: receiver->stats.repeated++; return;
    }
    drain(receiver);
}

int receiver_run(receiver_t *receiver)
{
    uint8_t bytes[RECEIVE_BYTES_MAX];

    while (!atomic_load(&receiver->stop_requested)) {
        ssize_t size = recv(receiver->socket_fd, bytes, sizeof bytes, 0);
        drain_keys(receiver);
        if (size < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;   /* a signal or the poll timeout: the loop condition decides */
            }
            if (atomic_load(&receiver->stop_requested)) {
                break;
            }
            perror("recv");
            return 1;
        }
        process_packet(receiver, bytes, (size_t)size);
    }
    secure_zero(bytes, sizeof bytes);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Starting and stopping                                                    */
/* ------------------------------------------------------------------------ */

void receiver_stop(receiver_t *receiver)
{
    atomic_store(&receiver->stop_requested, true);   /* receiver_run() must have returned (or be about to) */
    close(receiver->socket_fd);
    secure_zero(receiver->config.psk, sizeof receiver->config.psk);
    secure_zero(receiver->config.static_ss, sizeof receiver->config.static_ss);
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
        return -1;
    }
    atomic_init(&receiver->high, config->high);
    atomic_init(&receiver->have_high, config->have_high);
    atomic_init(&receiver->adoptions, 0);
    receiver->last_trial[0] = receiver->last_trial[1] = 0;
    receiver->seen = (uint64_t)receiver->channel->m;          /* the first packet of either kind may be tried */
    receiver->alarmed_era = UINT64_MAX;
    receiver->stall_seen  = receiver->seen;

    receiver->socket_fd = open_receiving_socket(config->port);
    if (receiver->socket_fd < 0) {
        secure_zero(receiver->config.psk, sizeof receiver->config.psk);
        secure_zero(receiver->config.static_ss, sizeof receiver->config.static_ss);
        return -1;
    }
    return 0;
}
