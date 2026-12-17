/*
 * session.h -- the long-term identities of one end, shared by both links, and
 * the keys of one edge-link sender run (SPEC/PROTOCOL-edge.md section 2,
 * SPEC/PROTOCOL-guard.md section 2).
 *
 *   static_ss = X25519(own identity secret, peer identity public)      once
 *   root      = HKDF(salt = run id, psk || static_ss)                  per run
 *   K0        = HKDF(salt = ZERO32, root)                               per run: key rows, and decoys before a peer key
 *   K_g       = HKDF(salt = era secret, root)                           per era (exchange.h)
 *
 * For testing, keys can also come from a passphrase shared by both ends, as
 * in the Python's --secret mode (derive_psk, derive_identity).
 *
 * The guard's mode (MODE_PQ1024) uses the same functions with the version-10
 * derivations (kdf10_* in kdf.h), the roles "host" and "accelerator", and
 * ML-KEM-1024 identity keys.  Its run keys are per direction and are derived
 * by the guard's firmware (guard/fw), not here.
 *
 * See ../src/session.c, and ../src/session_file.c for the two functions that read files.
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
    uint8_t             static_ss[32];   /* what run roots are derived from: X25519(ex.own_sk, ex.peer_pk),
                                            in the pq modes mixed with the key files' pair secret     */
    exchange_identity_t ex;              /* identity keys: this end's secrets, the peer's public keys  */
} identity_t;

/* The most text a key file and a share file hold, with the terminating zero. */
enum {
    SESSION_KEY_TEXT_BYTES   = 16384,
    SESSION_SHARE_TEXT_BYTES = 1024
};

/**
 * The long-term secrets of one role from the text of its two key files: what
 * session_load_keys() does once it has read them.  It opens no file, so a
 * program with no file system (the FPGA's engine firmware) calls it on text
 * from its own key storage.  Neither text is changed or wiped: the caller
 * wipes its copies.
 *
 * @param key_text    the key file's text, zero-terminated
 * @param share_text  the share file's text, zero-terminated
 * @param key_file    the key file's name, for the messages
 * @param share_file  the share file's name, for the messages
 * @param role        which end this is; must match the key file
 * @param mode        as for session_load_keys()
 * @param id          receives the secrets (wiped on failure)
 * @return true, or false after printing why (malformed, wrong role, a peer
 *         key that is a low-order point, or a bad ML-KEM key)
 */
bool session_parse_keys(const char *key_text, const char *share_text, const char *key_file, const char *share_file,
                        role_t role, link_mode_t mode, identity_t *id);

/**
 * One more 32-byte field from a key file's text: what
 * session_read_key_field() does once it has read the file.
 *
 * @param key_text  the key file's text, zero-terminated
 * @param name      the field's name
 * @param out       receives 32 bytes
 * @return true, or false (out wiped) if the text has no such line of 64 hex digits
 */
bool session_parse_key_field(const char *key_text, const char *name, uint8_t out[32]);

/**
 * Loads the long-term secrets of one role from its two files (the format of
 * ref_python/secure_link.py, load_keys).  In session_file.c, the only file
 * access in core/; the parsing is session_parse_keys().
 *
 *   key file    "role", and "secret-key", "peer-public-key", "psk-share-a"
 *               (64 hex digits each); in the quantum-safe modes also
 *               "kem-secret-key" (this end's static ML-KEM decapsulation key),
 *               "peer-kem-public-key" and "pair-secret" (64, the same in both
 *               ends' key files)
 *   share file  "psk-share-b", kept elsewhere
 *
 * The ML-KEM keys are checked: this end's must decapsulate what is
 * encapsulated to it, and the peer's must be a valid encapsulation key.  Both
 * files must give group and others no access (mode 0600, as the key
 * generators make them) and be at most 16,383 bytes (the share file 1,023).
 *
 * @param key_file    this end's key file
 * @param share_file  the PSK's second share
 * @param role        which end this is; must match the key file
 * @param mode        pq and pq1024 require the ML-KEM keys, in hex digits:
 *                    pq 4800 and 2368, pq1024 6336 and 3136
 * @param id          receives the secrets (wiped on failure)
 * @return true, or false after printing why (unreadable, open to other users,
 *         too long, malformed, wrong role, a peer key that is a low-order
 *         point, or a bad ML-KEM key)
 */
bool session_load_keys(const char *key_file, const char *share_file, role_t role, link_mode_t mode, identity_t *id);

/**
 * Testing only: derives every long-term secret of one role from a shared
 * passphrase, as the Python reference's --secret does.  A phrase can be
 * guessed offline; production uses session_load_keys().
 *
 * @param passphrase  the shared phrase, UTF-8
 * @param length      its length in bytes
 * @param role        which end this is
 * @param mode        pq and pq1024 mix the pair secret into the static secret;
 *                    pq1024 derives everything under the version-10 names (kdf10_demo_*)
 * @param id          receives the secrets
 * @return true, or false (wiped) if ML-KEM key generation hit its sampling cap (about 2^-261)
 */
bool session_identity(const uint8_t *passphrase, size_t length, role_t role, link_mode_t mode, identity_t *id);

/**
 * Derives the keys of one run: root and K0.  The sender calls this once with
 * its fresh run id; the receiver, for a run id it is trying to adopt.
 *
 * @param psk        identity_t.psk
 * @param static_ss  identity_t.static_ss
 * @param run_id     the sender's 16 bytes
 * @param keys       receives the keys
 */
void run_keys_derive(const uint8_t psk[32], const uint8_t static_ss[32], const uint8_t run_id[KDF_RUN_ID_BYTES],
                     run_keys_t *keys);

/**
 * Reads one more 32-byte field of a key file, for fields only one link uses
 * (the accelerator guard's "storage-key").
 * In session_file.c.
 *
 * @param key_file  the key file
 * @param name      the field's name
 * @param out       receives 32 bytes
 * @return true, or false (out wiped) if the file is unreadable, open to other
 *         users, or has no such line of 64 hex digits
 */
bool session_read_key_field(const char *key_file, const char *name, uint8_t out[32]);

/**
 * Names a role.
 *
 * @param role  a role
 * @return "enclave", "external", "host" or "accelerator": also the label its identity is derived with
 */
const char *role_name(role_t role);

/**
 * Gives the role at the other end of the same link.
 *
 * @param role  a role
 * @return the peer's role
 */
role_t role_peer(role_t role);

/**
 * Names a link mode.
 *
 * @param mode  a mode
 * @return "classical", "pq" or "pq1024"
 */
const char *mode_name(link_mode_t mode);

#endif /* SESSION_H */
