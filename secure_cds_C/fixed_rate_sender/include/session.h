/*
 * session.h -- the long-term identities, the keys of one sender run, and the
 * two roles (PROTOCOL.md section 2).
 *
 *   static_ss = X25519(own identity secret, peer identity public)      once
 *   root      = HKDF(salt = run id, psk || static_ss)                  per run
 *   K0        = HKDF(salt = ZERO32, root)                               per run: key rows, and data before a peer key
 *   K_g       = HKDF(salt = era secret, root)                           per era (exchange.h)
 *
 * Keys come from a passphrase, exactly as the Python's --secret mode
 * (derive_psk, derive_identity): a testing convenience, so that nothing but
 * the phrase has to be shared between the two ends.
 *
 * See src/session.c.
 */

#ifndef SESSION_H
#define SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "constants.h"
#include "exchange.h"

/* The two ends of the link.  The enclave sends the backward channel and receives the forward one. */
typedef enum {
    ROLE_ENCLAVE,
    ROLE_EXTERNAL
} role_t;

/* The keys of one sender run: ours, or the peer's as the receiver derives them. */
typedef struct {
    uint8_t run_id[RUN_ID_BYTES];
    uint8_t root[32];
    uint8_t K0[32];
} run_keys_t;

/* The long-term secrets of one end (PROTOCOL.md 2). */
typedef struct {
    uint8_t             psk[32];         /* the pre-shared key                                         */
    uint8_t             static_ss[32];   /* the static secret the run roots are derived from:
                                            X25519(ex.own_sk, ex.peer_pk), and in pq mode that mixed with
                                            the pair secret of the key files (kdf_pq_static_secret)   */
    exchange_identity_t ex;              /* the identity keys: this end's secrets, the peer's public
                                            keys; X25519, and in pq mode the static ML-KEM keys        */
} identity_t;

/**
 * Testing only: every long-term secret of one role from a shared passphrase,
 * as the Python reference's --secret.  One phrase gives the PSK and both
 * identities (X25519 and ML-KEM, and in pq mode the pair secret, as
 * derive_identity), and can be guessed offline; production uses
 * session_load_keys().
 *
 * @param passphrase  the shared phrase, UTF-8
 * @param length      its length in bytes
 * @param role        which end this is
 * @param mode        the mode: pq mixes the pair secret into the static secret
 * @param id          receives the secrets
 * @return true, or false (wiped) if ML-KEM key generation hit its sampling cap (about 2^-261)
 */
bool session_identity(const uint8_t *passphrase, size_t length, role_t role, link_mode_t mode, identity_t *id);

/**
 * The long-term secrets of one role from its two files (the format of
 * secure_cds_py/secure_link.py, load_keys): the key file holds "role",
 * "secret-key", "peer-public-key" and "psk-share-a" (64 hex digits each) and,
 * for quantum-safe mode, "kem-secret-key" (the static ML-KEM decapsulation key,
 * 4800 hex digits), "peer-kem-public-key" (2368) and "pair-secret" (64, the
 * same in both ends' key files); the share file, kept
 * elsewhere, holds "psk-share-b".  In pq mode the ML-KEM keys are checked: this
 * end's must decapsulate what is encapsulated to it, the peer's must be a valid
 * encapsulation key.
 *
 * @param key_file    this end's key file
 * @param share_file  the PSK's second share
 * @param role        which end this is; must match the key file
 * @param mode        the mode: pq requires the ML-KEM keys
 * @param id          receives the secrets (wiped on failure)
 * @return true, or false after printing why (unreadable, malformed, wrong
 *         role, a peer key that is a low-order point, or a bad ML-KEM key)
 */
bool session_load_keys(const char *key_file, const char *share_file, role_t role, link_mode_t mode, identity_t *id);

/**
 * The keys of one run.  The sender calls this once with its fresh run id;
 * the receiver, for a run id it is trying to adopt.
 *
 * @param psk        from session_identity
 * @param static_ss  from session_identity
 * @param run_id     the sender's 16 bytes
 * @param keys       receives the keys
 */
void run_keys_derive(const uint8_t psk[32], const uint8_t static_ss[32], const uint8_t run_id[RUN_ID_BYTES],
                     run_keys_t *keys);

/**
 * @param role     which end this is
 * @param sending  true for the channel this role sends on, false for the one it receives on
 * @return the channel preset (constants.h section 4)
 */
const channel_t *channel_for(role_t role, bool sending);

/**
 * @param channel  a channel
 * @param mode     the mode
 * @return rows of every block of that channel that carry key frames
 */
unsigned channel_key_rows(const channel_t *channel, link_mode_t mode);

/**
 * @param role  a role
 * @return its name, "enclave" or "external": also the label its identity is derived with
 */
const char *role_name(role_t role);

/**
 * @param mode  a mode
 * @return its name, "classical" or "pq"
 */
const char *mode_name(link_mode_t mode);

#endif /* SESSION_H */
