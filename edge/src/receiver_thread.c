/*
 * receiver_thread.c -- the receive thread: takes datagrams from the socket and
 * gives each one to receiver.c (PROTOCOL-edge.md 4.2 and 5.3).
 *
 *   UDP --> receive_turn (receiver.c) --> delivered bytes --> stdout
 *                                    \--> alarms         --> stderr
 *
 * This file holds what needs the operating system: the socket, the clock,
 * standard output and standard error.  There is no user-space queue beyond
 * the reorder window: the operating system's socket buffer
 * (SOCKET_BUFFER_BYTES) is where packets wait while this thread is busy.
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
/* Output and alarms: what receiver.c hands back                            */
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

void receiver_write_output(receiver_t *receiver, const uint8_t *bytes, size_t length)
{
    if (fwrite(bytes, 1, length, stdout) != length) {
        stop_on_output_error(receiver, errno);
    }
}

void receiver_flush_output(receiver_t *receiver)
{
    if (fflush(stdout) != 0 || ferror(stdout)) {
        stop_on_output_error(receiver, errno);
    }
}

void receiver_print_alarm(const receiver_t *receiver, const char *format, va_list args)
{
    char what[160];
    vsnprintf(what, sizeof what, format, args);
    fprintf(stderr, "ALARM stall: %s%s\n", what, receiver->have_run ? "" : " (no run of the peer adopted yet)");
}

/* ------------------------------------------------------------------------ */
/* Receive loop                                                             */
/* ------------------------------------------------------------------------ */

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
