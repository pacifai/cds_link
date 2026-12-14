/*
 * peer.c -- see peer.h.  The engine of PROTOCOL-edge.md section 6, and the
 * glue that starts and stops the two other threads.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "bytes.h"
#include "constants.h"
#include "peer.h"
#include "persist.h"
#include "platform.h"

/* ------------------------------------------------------------------------ */
/* Eras                                                                     */
/* ------------------------------------------------------------------------ */

/**
 * The engine's clock (schedule_set_clock): the era the engine should be
 * preparing when the transmit thread is at `counter` (prepare_ahead starts
 * each era PREPARE_AHEAD_BLOCKS blocks early).  It follows the transmit
 * thread, not the engine, so a held-up engine neither keeps a peer EK alive
 * nor stops it ageing (PROTOCOL-edge.md 4.1).
 */
static uint64_t prepare_clock(const peer_t *peer, uint64_t counter)
{
    return (counter + (uint64_t)PREPARE_AHEAD_BLOCKS * peer->send_channel->m) / era_packets(peer->send_channel);
}

/**
 * Prepares and publishes the snapshot for one era of the sending channel,
 * with fresh seeds for the key pair and the encapsulation.
 *
 * @return false if the randomness source or key generation failed
 */
static bool publish_era(peer_t *peer, uint64_t era)
{
    uint8_t        keygen_seeds[SEEDS_MAX][32], encaps_seeds[SEEDS_MAX][32];
    era_snapshot_t snapshot;
    bool           ok = false;

    int err = platform_random(&keygen_seeds[0][0], sizeof keygen_seeds);
    if (err == 0) {
        err = platform_random(&encaps_seeds[0][0], sizeof encaps_seeds);
    }
    if (err != 0) {
        if (peer->stats.random_failures++ == 0) {            /* once: the engine retries every step */
            fprintf(stderr, "cannot read random bytes for era %llu: %s (retrying; the era is under the previous key)\n",
                    (unsigned long long)era, strerror(err));
        }
    } else if (!engine_prepare(&peer->engine, era, keygen_seeds, encaps_seeds, &snapshot)) {
        peer->stats.prepare_failed++;       /* ML-KEM rejected the seeds: the next step tries again */
    } else {
        snapshot_box_write(&peer->box, &snapshot);
        peer->prepared_era = era;
        peer->stats.eras_prepared++;
        ok = true;
    }
    secure_zero(keygen_seeds, sizeof keygen_seeds);
    secure_zero(encaps_seeds, sizeof encaps_seeds);
    secure_zero(&snapshot, sizeof snapshot);
    return ok;
}

/* ------------------------------------------------------------------------ */
/* Key objects                                                              */
/* ------------------------------------------------------------------------ */

/**
 * The receiver adopted a new run of the peer (its adoption count moved past
 * the epoch the engine's peer EK was heard under): the EK belongs to the old
 * run, whose decapsulation keys are gone, so the engine forgets it and the
 * next era stays under K0 until the new run's EK arrives.
 */
static void follow_peer_run(peer_t *peer, uint64_t epoch)
{
    if (epoch > peer->engine_epoch) {
        engine_forget_peer_ek(&peer->engine);
        peer->engine_epoch = epoch;
    }
}

/**
 * Turns every key object the receive thread completed into what the engine
 * keeps or the receive thread needs.  Objects completed under a run the
 * receiver has since replaced are dropped; one completed under a newer run
 * than the engine has seen carries the adoption with it.  An EK is aged from
 * when it arrived (the receive thread stamps it with this end's transmit
 * counter), so an engine that was held up does not take an old key for a
 * fresh one.
 */
static void take_objects(peer_t *peer)
{
    key_object_t obj;
    while (ring_take(&peer->objects, &obj)) {
        peer->stats.objects++;
        follow_peer_run(peer, obj.run_epoch);
        if (obj.run_epoch < peer->engine_epoch) {
            secure_zero(&obj, sizeof obj);              /* from a run the receiver has left behind */
            continue;
        }
        if (obj.kind == K_EK && obj.heard_counter != UINT64_MAX) {
            engine_on_peer_ek_at(&peer->engine, obj.run_id, obj.num, obj.bytes, obj.length,
                                 prepare_clock(peer, obj.heard_counter));
        } else if (obj.kind == K_EK) {
            engine_on_peer_ek(&peer->engine, obj.run_id, obj.num, obj.bytes, obj.length);   /* not stamped: now */
        } else if (obj.kind == K_CT) {
            era_key_t key;
            memcpy(key.run_id, obj.run_id, RUN_ID_BYTES);
            key.era = obj.num;
            if (engine_on_peer_ct(&peer->engine, obj.bytes, obj.length, obj.peer_root, key.key)) {
                if (ring_put(&peer->keys_ring, &key)) {
                    peer->stats.keys_delivered++;
                } else {
                    /* The key is lost: the receive thread, which empties this mailbox between packets, has
                     * been held up for eras, and its reassembler took the CT as done, so the carousel's
                     * copies of it are ignored.  That era's packets will not open (not_ready). */
                    peer->stats.keys_dropped++;
                }
            }
            secure_zero(&key, sizeof key);
        }
        secure_zero(&obj, sizeof obj);
    }
}

/* ------------------------------------------------------------------------ */
/* The persisted counters                                                   */
/* ------------------------------------------------------------------------ */

/* Counters reserved by one write of the counter file. */
static const uint64_t COUNTER_RESERVE = (uint64_t)1 << COUNTER_RESERVE_LOG2;

/** Reports a failed write the engine retries every step: once a second at most (every 1000 steps). */
static void report_write_error(peer_t *peer, const char *path, int err, const char *consequence)
{
    if (peer->stats.file_errors++ % 1000 == 0) {
        fprintf(stderr, "cannot write %s: %s%s\n", path, strerror(err), consequence);
    }
}

/** Keeps the counter file at least half a reserve ahead of the transmit thread (PROTOCOL-edge.md 5.1). */
static void keep_counter_reserved(peer_t *peer)
{
    if (peer->config.counter_file == NULL) {
        return;
    }
    uint64_t next = atomic_load(&peer->sender.tx_counter);
    /* Written as a sum, not reserved_to - next: if writes keep failing, next can pass
     * reserved_to (the transmit thread then stops sending), and the difference would wrap. */
    if (next + COUNTER_RESERVE / 2 >= peer->reserved_to) {
        uint64_t to  = peer->reserved_to + COUNTER_RESERVE;
        int      err = persist_write_u64(peer->config.counter_file, to);
        if (err != 0) {
            report_write_error(peer, peer->config.counter_file, err,
                               " (the transmit thread sends nothing past the reserve until it can be written)");
        } else {
            peer->reserved_to = to;
            atomic_store(&peer->sender.counter_limit, to);   /* only now may transmit use these counters */
            peer->stats.counter_reservations++;
        }
    }
}

/**
 * Writes the high-water mark when a run was adopted, once per era of the
 * peer, and at a clean stop (PROTOCOL-edge.md 5.3).
 */
static void persist_high_water(peer_t *peer, bool force)
{
    if (peer->config.high_water_file == NULL || !atomic_load(&peer->receiver.have_high)) {
        return;
    }
    uint64_t high      = atomic_load(&peer->receiver.high);
    uint64_t adoptions = atomic_load(&peer->receiver.adoptions);
    uint64_t era       = high / era_packets(peer->recv_channel);
    bool     due       = force || adoptions != peer->adoptions_seen || !peer->have_high_persisted
                         || era != peer->high_persisted_era;
    if (due && (!peer->have_high_persisted || high > peer->high_persisted)) {
        int err = persist_write_u64(peer->config.high_water_file, high);
        if (err != 0) {
            report_write_error(peer, peer->config.high_water_file, err, "");
        } else {
            peer->high_persisted      = high;
            peer->high_persisted_era  = era;
            peer->have_high_persisted = true;
            peer->stats.high_water_writes++;
        }
    }
    peer->adoptions_seen = adoptions;
}

/* ------------------------------------------------------------------------ */
/* The engine loop                                                          */
/* ------------------------------------------------------------------------ */

/**
 * Prepares the next era shortly before the transmit thread reaches it, so
 * that the encapsulation in it is to a fresh peer key (PROTOCOL-edge.md 4.1:
 * the schedule runs at the era boundary).  Eras are prepared in order; if
 * the engine has fallen behind, it catches up at once.
 */
static void prepare_ahead(peer_t *peer)
{
    uint64_t tx_era      = atomic_load(&peer->sender.tx_era);
    uint64_t tx_counter  = atomic_load(&peer->sender.tx_counter);
    uint64_t boundary    = (peer->prepared_era + 1) * era_packets(peer->send_channel);   /* where the next era starts */
    bool     behind      = tx_era > peer->prepared_era;
    bool     soon        = tx_counter + (uint64_t)PREPARE_AHEAD_BLOCKS * peer->send_channel->m >= boundary;
    if ((behind || soon) && peer->prepared_era <= tx_era) {
        publish_era(peer, peer->prepared_era + 1);
    }
}

/**
 * One step of the engine.  The order matters: a new peer run is followed,
 * and the key objects that have arrived are taken, before the next era is
 * prepared, so its reply goes to the peer's newest EK.  Otherwise an engine
 * back from a stall would first reply to the EK it held before, which the
 * peer may have wiped, and lose that era's data.  Retiring first is
 * harmless: a CT can only use a key pair still held, and preparing never
 * needs one taken in the same step.
 */
void peer_step(peer_t *peer)
{
    engine_retire(&peer->engine, atomic_load(&peer->sender.tx_era));
    follow_peer_run(peer, atomic_load(&peer->receiver.adoptions));   /* before preparing: no era to a dead run's EK */
    engine_set_clock(&peer->engine, prepare_clock(peer, atomic_load(&peer->sender.tx_counter)));
    take_objects(peer);
    prepare_ahead(peer);
    keep_counter_reserved(peer);
    persist_high_water(peer, false);
}

void peer_run(peer_t *peer)
{
    while (!atomic_load(&peer->stop_requested)) {
        peer_step(peer);
        sleep_until(now_ns() + ENGINE_STEP_NS);
    }
}

/* ------------------------------------------------------------------------ */
/* Starting and stopping                                                    */
/* ------------------------------------------------------------------------ */

static void *receive_thread(void *arg)
{
    peer_t *peer = arg;
    peer->receive_status = receiver_run(&peer->receiver);
    atomic_store(&peer->receive_thread_done, true);
    return NULL;
}

static uint64_t wall_clock_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * NANOSECONDS_PER_SECOND + (uint64_t)ts.tv_nsec;
}

/** The first counter of this run: from the counter file, or the clock (PROTOCOL-edge.md 5.1), at an era boundary. */
static bool choose_first_counter(peer_t *peer)
{
    uint64_t counter;
    if (peer->config.counter_file != NULL) {
        int err = persist_read_u64(peer->config.counter_file, &counter);
        if (err == ENOENT) {
            /* No file: the counter starts at 0 (PROTOCOL-edge.md 5.1).  Right for a first start, but a
             * mistyped or deleted file would reuse the counters of earlier runs (under new keys, so
             * never a nonce, but a lock-out until they pass the peer's mark): say so. */
            fprintf(stderr, "WARNING: %s does not exist: the counter starts at 0 and the file is created; "
                            "if this end has run before with a counter file, check the path\n",
                    peer->config.counter_file);
            counter = 0;
        } else if (err != 0) {
            fprintf(stderr, "cannot read %s: %s\n", peer->config.counter_file, strerror(err));
            return false;
        }
        if (counter > UINT64_MAX - COUNTER_RESERVE - era_packets(peer->send_channel)) {
            fprintf(stderr, "%s: the counter is too close to 2^64 to continue; this end needs new keys\n",
                    peer->config.counter_file);
            return false;
        }
        peer->reserved_to = counter + COUNTER_RESERVE;
        err = persist_write_u64(peer->config.counter_file, peer->reserved_to);
        if (err != 0) {
            fprintf(stderr, "cannot write %s: %s\n", peer->config.counter_file, strerror(err));
            return false;
        }
        peer->stats.counter_reservations++;
    } else {
        counter = wall_clock_ns();
    }
    uint64_t per_era    = era_packets(peer->send_channel);
    peer->first_counter = (counter + per_era - 1) / per_era * per_era;   /* the first era boundary at or above */
    return true;
}

/** The peer's high-water mark from its file, if the file exists. */
static bool read_high_water(peer_t *peer, bool *have, uint64_t *high)
{
    *have = false;
    *high = 0;
    if (peer->config.high_water_file == NULL) {
        return true;
    }
    int err = persist_read_u64(peer->config.high_water_file, high);
    if (err == ENOENT) {
        *high = 0;
        return true;                                   /* no file yet: nothing is known */
    }
    if (err != 0) {
        /* Any other error must not start the receiver without its mark: replays would be accepted. */
        fprintf(stderr, "cannot read %s: %s\n", peer->config.high_water_file, strerror(err));
        return false;
    }
    *have = true;
    peer->high_persisted      = *high;
    peer->high_persisted_era  = *high / era_packets(peer->recv_channel);
    peer->have_high_persisted = true;
    return true;
}

void peer_stop(peer_t *peer)
{
    atomic_store(&peer->stop_requested, true);
    if (peer->receive_thread_started) {
        atomic_store(&peer->receiver.stop_requested, true);
        pthread_join(peer->receive_thread, NULL);
        peer->receive_thread_started = false;
        persist_high_water(peer, true);      /* the final mark: nothing of this peer run can be replayed later */
        receiver_stop(&peer->receiver);
    }
    if (peer->sender_started) {
        sender_stop(&peer->sender);
        peer->sender_started = false;
    }
    /* Keep the schedule's statistics: the engine is wiped next. */
    peer->stats.peer_eks        = peer->engine.sch.stats.peer_eks;
    peer->stats.peer_cts        = peer->engine.sch.stats.peer_cts;
    peer->stats.cts_unknown_key = peer->engine.sch.stats.cts_unknown_key;
    peer->stats.cts_rejected    = peer->engine.sch.stats.cts_rejected;
    peer->stats.own_eras_keyed  = peer->engine.sch.stats.eras_keyed;
    peer->stats.stale_peer_eks  = peer->engine.sch.stats.stale_peer_eks;
    engine_wipe(&peer->engine);
    secure_zero(&peer->box, sizeof peer->box);
    secure_zero(peer->object_slots, sizeof peer->object_slots);
    secure_zero(peer->key_slots, sizeof peer->key_slots);
    secure_zero(&peer->id, sizeof peer->id);
    secure_zero(&peer->keys, sizeof peer->keys);
}

int peer_start(peer_t *peer, const peer_config_t *config)
{
    memset(peer, 0, sizeof *peer);
    peer->config        = *config;
    /* Eras keep the preset's length in seconds at any rate (PROTOCOL-edge.md 3.1): the channel this end sends
     * at its own rate, the one it receives at the peer's (--peer-pps, else that channel's preset). */
    const channel_t *send_preset = channel_for(config->role, true);
    const channel_t *recv_preset = channel_for(config->role, false);
    long             recv_pps    = config->peer_packets_per_second > 0 ? config->peer_packets_per_second
                                                                       : preset_pps(recv_preset);
    if (!era_channel_at_rate(send_preset, config->packets_per_second, &peer->send_at_rate) ||
        !era_channel_at_rate(recv_preset, recv_pps, &peer->recv_at_rate)) {
        fprintf(stderr, "a packet rate is too high for the era schedule: an era would need more than %u blocks\n",
                UINT16_MAX);
        return -1;
    }
    peer->send_channel  = &peer->send_at_rate;
    peer->recv_channel  = &peer->recv_at_rate;
    /* K0 is the same in both directions, so a packet of an earlier run of this end, sent back to it, would
     * open and be adopted as the peer's, locking the real peer out.  What stops that is the size: each end
     * receives only the other channel's packets.  One size for both would first need a direction label in
     * K0's derivation or the AD (PROTOCOL-edge.md 4.2, 8). */
    if (peer->send_channel->packet_bytes == peer->recv_channel->packet_bytes) {
        fprintf(stderr, "the two channels have the same packet size (%u bytes): this end's own earlier runs could "
                        "be sent back to it and taken for the peer's; their sizes must differ\n",
                (unsigned)peer->send_channel->packet_bytes);
        return -1;
    }
    peer->send_key_rows = channel_key_rows(peer->send_channel, config->mode);
    peer->recv_key_rows = channel_key_rows(peer->recv_channel, config->mode);
    atomic_init(&peer->stop_requested, false);
    atomic_init(&peer->receive_thread_done, false);
    peer->sender.socket_fd = -1;
    ring_init(&peer->objects, peer->object_slots, OBJECT_RING_SLOTS, sizeof(key_object_t));
    ring_init(&peer->keys_ring, peer->key_slots, KEY_RING_SLOTS, sizeof(era_key_t));
    snapshot_box_init(&peer->box);

    /* Every era must have room for two carousel cycles (PROTOCOL-edge.md 3.3). */
    const channel_t *channels[2] = {peer->send_channel, peer->recv_channel};
    unsigned         rows[2]     = {peer->send_key_rows, peer->recv_key_rows};
    for (int i = 0; i < 2; i++) {
        unsigned cycle = era_carousel_fragments(channels[i], config->mode);
        if (channels[i]->era_blocks * rows[i] < 2 * cycle) {
            fprintf(stderr, "internal error: the %s channel's era has %u key rows; two carousel passes need %u\n",
                    i == 0 ? "sending" : "receiving", channels[i]->era_blocks * rows[i],
                    2 * cycle);
            return -1;
        }
    }

    /* Keys: the long-term secrets from the key files (or, testing only, a passphrase), a fresh
     * run id, the run's root and K0. */
    if (config->key_file != NULL) {
        if (!session_load_keys(config->key_file, config->psk_share_file, config->role, config->mode, &peer->id)) {
            return -1;
        }
    } else if (!session_identity((const uint8_t *)config->passphrase, strlen(config->passphrase), config->role,
                                 config->mode, &peer->id)) {
        fprintf(stderr, "cannot derive the ML-KEM identity keys from the passphrase\n");
        return -1;
    }
    uint8_t run_id[RUN_ID_BYTES];
    int err = platform_random(run_id, sizeof run_id);
    if (err != 0) {
        fprintf(stderr, "cannot read random bytes: %s\n", strerror(err));
        peer_stop(peer);
        return -1;
    }
    run_keys_derive(peer->id.psk, peer->id.static_ss, run_id, &peer->keys);
    engine_init(&peer->engine, config->mode, peer->send_channel, &peer->keys, &peer->id.ex);

    if (!choose_first_counter(peer)) {
        peer_stop(peer);
        return -1;
    }
    uint64_t first_era = peer->first_counter / era_packets(peer->send_channel);
    peer->prepared_era = first_era - 1;
    for (int attempt = 0; attempt < 8 && peer->prepared_era != first_era; attempt++) {
        publish_era(peer, first_era);
    }
    if (peer->prepared_era != first_era) {
        fprintf(stderr, "cannot prepare the first era: %llu random-source failures, %llu key generations rejected\n",
                (unsigned long long)peer->stats.random_failures, (unsigned long long)peer->stats.prepare_failed);
        peer_stop(peer);
        return -1;
    }

    /* The receive side.  Its thread starts after the transmit thread's: sender_start keeps this thread off the
     * transmit thread's core, and a thread created afterward inherits that, with or without real-time
     * priority; and the transmit counter, which stamps key objects, is set by then. */
    receiver_config_t rc;
    memset(&rc, 0, sizeof rc);
    rc.port        = config->listen_port;
    rc.channel     = peer->recv_channel;
    rc.key_rows    = peer->recv_key_rows;
    memcpy(rc.psk, peer->id.psk, 32);
    memcpy(rc.static_ss, peer->id.static_ss, 32);
    memcpy(rc.own_run_id, peer->keys.run_id, RUN_ID_BYTES);
    rc.peer_packets_per_second = recv_pps;
    rc.own_counter = &peer->sender.tx_counter;
    rc.objects_out = &peer->objects;
    rc.keys_in     = &peer->keys_ring;
    err = platform_random(rc.trial_key, sizeof rc.trial_key);
    if (err != 0) {
        fprintf(stderr, "cannot read random bytes: %s\n", strerror(err));
    }
    if (err != 0 || !read_high_water(peer, &rc.have_high, &rc.high) || receiver_start(&peer->receiver, &rc) != 0) {
        secure_zero(&rc, sizeof rc);
        peer_stop(peer);
        return -1;
    }
    secure_zero(&rc, sizeof rc);

    /* The transmit thread. */
    sender_config_t sc;
    memset(&sc, 0, sizeof sc);
    sc.destination_ip     = config->destination_ip;
    sc.destination_port   = config->destination_port;
    sc.packets_per_second = config->packets_per_second;
    sc.cpu                = config->cpu;
    sc.channel            = peer->send_channel;
    sc.key_rows           = peer->send_key_rows;
    sc.first_counter      = peer->first_counter;
    sc.counter_limit      = config->counter_file != NULL ? peer->reserved_to : UINT64_MAX;
    sc.keys               = peer->keys;
    sc.box                = &peer->box;
    sc.insecure_k0_data   = config->insecure_k0_data;
    if (sender_start(&peer->sender, &sc) != 0) {        /* cleans up after itself on failure */
        secure_zero(&sc, sizeof sc);
        receiver_stop(&peer->receiver);
        peer_stop(peer);
        return -1;
    }
    peer->sender_started = true;
    secure_zero(&sc, sizeof sc);

    err = pthread_create(&peer->receive_thread, NULL, receive_thread, peer);
    if (err != 0) {
        fprintf(stderr, "cannot start the receive thread: %s\n", strerror(err));
        receiver_stop(&peer->receiver);
        peer_stop(peer);
        return -1;
    }
    peer->receive_thread_started = true;

    fprintf(stderr, "%s, %s mode: receiving on port %u, sending to %s:%u\n", role_name(config->role),
            mode_name(config->mode), config->listen_port, config->destination_ip, config->destination_port);
    fprintf(stderr, "  eras: %u blocks sent (%.2f s at %ld pps), %u blocks received (%.2f s at %ld pps%s)\n",
            peer->send_channel->era_blocks,
            (double)peer->send_channel->era_blocks * peer->send_channel->m / (double)config->packets_per_second,
            config->packets_per_second, peer->recv_channel->era_blocks,
            (double)peer->recv_channel->era_blocks * peer->recv_channel->m / (double)recv_pps, recv_pps,
            config->peer_packets_per_second > 0 ? ", --peer-pps" : ", the preset: the peer must send at this rate");
    if (config->counter_file == NULL) {
        fprintf(stderr, "  WARNING: no --counter-file: the counter starts from the clock, so replay protection "
                        "does not survive a restart (testing only)\n");
    }
    if (config->high_water_file == NULL) {
        fprintf(stderr, "  WARNING: no --high-water-file: an earlier run of the peer can be replayed after a "
                        "restart of this end (testing only)\n");
    }
    if (config->key_file == NULL) {
        fprintf(stderr, "  WARNING: keys from --secret: one passphrase gives the PSK and both identities, can be "
                        "guessed offline from one recorded packet, and is visible in ps (testing only; use "
                        "--key-file and --psk-share-file)\n");
    }
    if (config->insecure_k0_data) {
        fprintf(stderr, "  WARNING: --insecure-k0-data: data is sent under K0, readable with the keys alone "
                        "(testing only)\n");
    }
    if (config->mode == MODE_CLASSICAL) {
        fprintf(stderr, "  WARNING: classical mode is deprecated: a recording of this traffic can be read by someone "
                        "who later has a quantum computer and the PSK (testing only; use --mode pq)\n");
    }
    return 0;
}
