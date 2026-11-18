/*
 * session.h -- the keys of one session, and the two roles.
 *
 * A session is one run of a sender, named by its random 16-byte session id.
 * From the pre-shared key, the two sides' identity keys and that id, both
 * sides derive the same keys (the Python reference's derive_root,
 * packet_key and _mask_key):
 *
 *   static_ss  = X25519(own identity secret, peer identity public)      once
 *   root       = HKDF(salt = session id, psk || static_ss)              per session
 *   mask_key   = HKDF(root, "udp-link/v8 mask key")                     per session
 *   data_key   = HKDF(salt = generation secret, root)                   per generation
 *
 * This stage has no key exchange yet, so the only generation is GEN_NONE,
 * whose secret is all zeros: the "bootstrap" key, protected by the
 * pre-shared key and the identity keys alone.
 *
 * Keys come from a passphrase, exactly as the Python's --secret mode
 * (derive_psk, derive_identity): a testing convenience, so that nothing
 * but the phrase has to be shared between the two ends.
 *
 * See src/session.c.
 */

#ifndef SESSION_H
#define SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "constants.h"

/* The two ends of the link.  The enclave sends the backward channel and receives the forward one. */
typedef enum {
    ROLE_ENCLAVE,
    ROLE_EXTERNAL
} role_t;

/* Everything derived for one session. */
typedef struct {
    uint8_t session_id[SESSION_ID_BYTES];
    uint8_t root[32];
    uint8_t mask_key[32];
    uint8_t data_key[32];      /* the GEN_NONE packet key, this stage's only key */
} session_keys_t;

/**
 * The long-term secrets of one role, from the passphrase: the pre-shared key
 * and the X25519 secret shared with the other role's identity.  The identity
 * keys themselves are derived, used and zeroed inside.
 *
 * @param passphrase  the shared phrase, UTF-8
 * @param length      its length in bytes
 * @param role        which end this is
 * @param psk         receives the 32-byte pre-shared key
 * @param static_ss   receives the 32-byte static shared secret
 */
void session_identity(const uint8_t *passphrase, size_t length, role_t role,
                      uint8_t psk[32], uint8_t static_ss[32]);

/**
 * The keys of one session.  The sender calls this once with its fresh
 * session id; the receiver, for each session id it sees.
 *
 * @param psk         from session_identity
 * @param static_ss   from session_identity
 * @param session_id  the sender's 16 bytes
 * @param keys        receives the keys
 */
void session_derive(const uint8_t psk[32], const uint8_t static_ss[32], const uint8_t session_id[SESSION_ID_BYTES],
                    session_keys_t *keys);

/**
 * @param role     which end this is
 * @param sending  true for the channel this role sends on, false for the one it receives on
 * @return the channel preset (constants.h section 4)
 */
const channel_t *channel_for(role_t role, bool sending);

/**
 * @param role     which end this is
 * @param sending  true for the channel this role sends on, false for the one it receives on
 * @return that channel's key-schedule parameters (constants.h section 7)
 */
const kx_params_t *kx_params_for(role_t role, bool sending);

/**
 * @param role  a role
 * @return its name, "enclave" or "external": also the label its identity is derived with
 */
const char *role_name(role_t role);

#endif /* SESSION_H */
