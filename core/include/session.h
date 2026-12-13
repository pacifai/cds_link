/*
 * session.h -- the long-term identities of one end, shared by both links, and
 * the keys of one edge-link sender run (SPEC/PROTOCOL-edge.md section 2,
 * SPEC/PROTOCOL-guard.md section 2).
 *
 *   static_ss = X25519(own identity secret, peer identity public)      once
 *   root      = HKDF(salt = run id, psk || static_ss)                  per run
 *   K0        = HKDF(salt = ZERO32, root)                               per run: key rows, and data before a peer key
 *   K_g       = HKDF(salt = era secret, root)                           per era (exchange.h)
 *
 * Keys can also come from a passphrase, exactly as in the Python's --secret
 * mode (derive_psk, derive_identity): a testing convenience, so that only the
 * phrase has to be shared between the two ends.
 *
 * The guard's mode (MODE_PQ1024) uses the same functions with the version-10
 * derivations (kdf10_* in kdf.h), the roles "host" and "accelerator", and
 * ML-KEM-1024 identity keys.  Its run keys are per direction and are derived
 * by the guard's firmware (guard/fw), not here.
 *
 * See ../src/session.c.
 */

#ifndef SESSION_H
#define SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "exchange.h"
#include "kdf.h"

/*
 * The ends of the two links.  Edge link: the enclave sends the backward channel and receives the
 * forward one.  Guard: the host guard faces the host's root port, the accelerator guard the accelerator.
 */
typedef enum {
    ROLE_ENCLAVE,
    ROLE_EXTERNAL,
    ROLE_HOST,
    ROLE_ACCELERATOR
} role_t;

/* The keys of one sender run: ours, or the peer's as the receiver derives them. */
typedef struct {
    uint8_t run_id[KDF_RUN_ID_BYTES];
    uint8_t root[32];
    uint8_t K0[32];
} run_keys_t;

/* The long-term secrets of one end (PROTOCOL-edge.md 2). */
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
 * as the Python reference's --secret does.  One phrase gives the PSK and both
 * identities (X25519 and ML-KEM, and in pq mode the pair secret, as
 * derive_identity), and can be guessed offline; production uses
 * session_load_keys().
 *
 * @param passphrase  the shared phrase, UTF-8
 * @param length      its length in bytes
 * @param role        which end this is
 * @param mode        the mode: pq and pq1024 mix the pair secret into the static secret;
 *                    pq1024 derives everything under the version-10 names (kdf10_demo_*)
 * @param id          receives the secrets
 * @return true, or false (wiped) if ML-KEM key generation hit its sampling cap (about 2^-261)
 */
bool session_identity(const uint8_t *passphrase, size_t length, role_t role, link_mode_t mode, identity_t *id);

/**
 * The long-term secrets of one role from its two files (the format of
 * ref_python/secure_link.py, load_keys): the key file holds "role",
 * "secret-key", "peer-public-key" and "psk-share-a" (64 hex digits each) and,
 * for quantum-safe mode, "kem-secret-key" (the static ML-KEM decapsulation key,
 * 4800 hex digits), "peer-kem-public-key" (2368) and "pair-secret" (64, the
 * same in both ends' key files); the share file, kept
 * elsewhere, holds "psk-share-b".  In pq mode the ML-KEM keys are checked: this
 * end's must decapsulate what is encapsulated to it, the peer's must be a valid
 * encapsulation key.  Both files must be their owner's alone (no permission
 * for group or others, as the key generators make them: mode 0600), and at
 * most 16,383 bytes (the share file 1,023).
 *
 * @param key_file    this end's key file
 * @param share_file  the PSK's second share
 * @param role        which end this is; must match the key file
 * @param mode        the mode: pq and pq1024 require the ML-KEM keys, of the mode's size
 *                    (for pq1024: 6336 and 3136 hex digits)
 * @param id          receives the secrets (wiped on failure)
 * @return true, or false after printing why (unreadable, open to other users,
 *         too long, malformed, wrong role, a peer key that is a low-order
 *         point, or a bad ML-KEM key)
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
void run_keys_derive(const uint8_t psk[32], const uint8_t static_ss[32], const uint8_t run_id[KDF_RUN_ID_BYTES],
                     run_keys_t *keys);

/**
 * One more 32-byte field of a key file, for fields only one link uses (the
 * accelerator guard's "storage-key").
 *
 * @param key_file  the key file
 * @param name      the field's name
 * @param out       receives 32 bytes
 * @return true, or false (out wiped) if the file is unreadable, open to other users (as session_load_keys)
 *         or has no such line of 64 hex digits
 */
bool session_read_key_field(const char *key_file, const char *name, uint8_t out[32]);

/**
 * @param role  a role
 * @return its name, "enclave", "external", "host" or "accelerator": also the label its identity is derived with
 */
const char *role_name(role_t role);

/**
 * @param role  a role
 * @return the role at the other end of the same link
 */
role_t role_peer(role_t role);

/**
 * @param mode  a mode
 * @return its name, "classical", "pq" or "pq1024"
 */
const char *mode_name(link_mode_t mode);

#endif /* SESSION_H */
