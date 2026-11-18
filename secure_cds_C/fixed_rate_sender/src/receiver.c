/*
 * receiver.c -- receives the packets sender.c produces: checks, authenticates,
 * decrypts and reassembles them, and writes the recovered byte stream to
 * standard output.
 *
 *   UDP --> check header --> choose session key --> open (AEAD) -->
 *           place in the reorder window --> deliver blocks in order --> stdout
 *
 * The caller (see main.c) owns the receiver_t, decides when to stop (on
 * Ctrl-C) by setting stop_requested, and reports the statistics.  The
 * interface is in include/receiver.h.
 *
 * There is no receive thread and no user-space queue beyond the reorder
 * window: the operating system's socket buffer (SOCKET_BUFFER_BYTES) is where
 * packets wait while this program is busy.  A packet lost there, or on the
 * network, or skipped by the sender, is a gap the erasure code fills; a gap
 * too large for it is a lost block.
 *
 * Output is the raw byte stream, with no framing added: the link carries
 * bytes, not lines.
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
#include "kdf.h"
#include "receiver.h"
#include "session.h"
#include "wire.h"

/* ------------------------------------------------------------------------ */
/* Socket                                                                   */
/* ------------------------------------------------------------------------ */

/**
 * Opens a UDP socket that receives on every network interface.
 *
 * @param port  port to bind
 * @return the socket, or -1 after printing the reason
 */
static int open_receiving_socket(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    /* Room for packets to wait while this program is busy.  Best effort: the system may grant less. */
    int buffer_bytes = SOCKET_BUFFER_BYTES;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer_bytes, sizeof buffer_bytes);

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
/* Delivery                                                                 */
/* ------------------------------------------------------------------------ */

/**
 * Writes the application data of one delivered block's source symbols to
 * standard output, in order, and counts them.
 *
 * @param receiver  the receiver
 * @param sources   k pointers to the block's source symbols
 */
static void deliver_block(receiver_t *receiver, const uint8_t *sources[K_MAX])
{
    const channel_t *channel = receiver->channel;
    for (unsigned j = 0; j < channel->k; j++) {
        uint8_t        type;
        const uint8_t *body;
        size_t         length;
        if (!symbol_parse(sources[j], channel->payload_bytes, &type, &body, &length)) {
            continue;   /* a corrupt length field: skip this symbol */
        }
        if (type == T_APP && length > 0) {
            fwrite(body, 1, length, stdout);
            receiver->stats.data_symbols++;
            receiver->stats.delivered_bytes += length;
        } else if (type == T_DUMMY) {
            receiver->stats.dummy_symbols++;
        }
        /* T_KEY and anything else: not delivered here. */
    }
}

/**
 * Delivers every block the window can now hand over, in order.
 *
 * @param receiver  the receiver
 */
static void drain(receiver_t *receiver)
{
    const uint8_t *sources[K_MAX];
    for (;;) {
        switch (rx_window_next(&receiver->window, receiver->channel, &receiver->rs, sources)) {
        case RX_DELIVERED:
            receiver->stats.delivered_blocks++;
            deliver_block(receiver, sources);
            break;
        case RX_RECOVERED:
            receiver->stats.recovered_blocks++;
            deliver_block(receiver, sources);
            break;
        case RX_LOST:
            receiver->stats.lost_blocks++;
            break;
        case RX_PREJOIN:
            break;   /* a block from before this session was joined: expected, not a loss */
        case RX_NOTHING:
            secure_zero(receiver->window.delivered, sizeof receiver->window.delivered);   /* decrypted data, done with */
            fflush(stdout);
            return;
        }
    }
}

/* ------------------------------------------------------------------------ */
/* Receive loop                                                             */
/* ------------------------------------------------------------------------ */

/**
 * Handles one received datagram: checks the header, opens it under the right
 * session key, and places its symbol in the reorder window.
 *
 * @param receiver  the receiver
 * @param bytes     the received bytes
 * @param size      how many
 */
static void process_packet(receiver_t *receiver, const uint8_t *bytes, size_t size)
{
    const channel_t *channel = receiver->channel;
    wire_header_t    header;

    switch (wire_unpack_header(bytes, size, channel->packet_bytes, &header)) {
    case WIRE_OK:                                     break;
    case WIRE_WRONG_SIZE:   receiver->stats.wrong_size++;   return;
    case WIRE_BAD_VERSION:  receiver->stats.bad_version++;  return;
    case WIRE_BAD_RESERVED: receiver->stats.bad_reserved++; return;
    }

    /*
     * Choose the key.  A packet from the current session uses its keys; any
     * other session id is tried with freshly derived keys (three HKDFs), and
     * adopted only if a packet under it authenticates.
     */
    bool            known = receiver->have_session
                            && memcmp(header.session_id, receiver->keys.session_id, SESSION_ID_BYTES) == 0;
    session_keys_t  trial;
    session_keys_t *keys = &receiver->keys;
    if (!known) {
        session_derive(receiver->psk, receiver->static_ss, header.session_id, &trial);
        keys = &trial;
    }

    /* Unmask the generation.  This stage has only the bootstrap generation; anything else has no key. */
    uint32_t generation = wire_mask_gen(keys->mask_key, header.counter, header.wire_gen);
    if (generation != GEN_NONE) {
        receiver->stats.not_ready++;
        return;
    }

    if (!wire_open(keys->data_key, GEN_NONE, bytes, channel->packet_bytes, receiver->symbol)) {
        receiver->stats.auth_failed++;
        return;
    }
    receiver->stats.packets++;

    uint64_t block_id = header.counter / channel->m;
    if (!known) {
        /* First authenticated packet of a new session: adopt it and start a fresh window. */
        receiver->keys         = trial;
        receiver->have_session = true;
        receiver->stats.sessions++;
        rx_window_reset(&receiver->window, block_id);
    }

    rx_insert_t placed = rx_window_insert(&receiver->window, channel, block_id,
                                          (unsigned)(header.counter % channel->m), receiver->symbol,
                                          &receiver->stats.lost_blocks);
    secure_zero(receiver->symbol, sizeof receiver->symbol);   /* now copied into the window (or dropped) */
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
        if (size < 0) {
            if (errno == EINTR) {
                continue;   /* a signal: the loop condition decides */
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
    atomic_store(&receiver->stop_requested, true);
    close(receiver->socket_fd);
    secure_zero(receiver->psk, sizeof receiver->psk);
    secure_zero(receiver->static_ss, sizeof receiver->static_ss);
    secure_zero(&receiver->keys, sizeof receiver->keys);
    secure_zero(&receiver->window, sizeof receiver->window);   /* slots and scratch held decrypted data */
    secure_zero(receiver->symbol, sizeof receiver->symbol);
}

int receiver_start(receiver_t *receiver, const receiver_config_t *config)
{
    memset(receiver, 0, sizeof *receiver);
    receiver->config  = *config;
    receiver->channel = channel_for(config->role, false);   /* the channel this role receives on */
    if (!rs_init(&receiver->rs, receiver->channel->k, receiver->channel->m)) {
        fprintf(stderr, "internal error: bad erasure-code parameters\n");
        return -1;
    }
    session_identity((const uint8_t *)config->passphrase, strlen(config->passphrase), config->role,
                     receiver->psk, receiver->static_ss);

    receiver->socket_fd = open_receiving_socket(config->port);
    if (receiver->socket_fd < 0) {
        secure_zero(receiver->psk, sizeof receiver->psk);
        secure_zero(receiver->static_ss, sizeof receiver->static_ss);
        return -1;
    }
    return 0;
}
