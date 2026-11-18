/*
 * session.c -- see session.h.  Each function is a few lines of the Python
 * reference (make_peer, derive_psk, derive_identity, derive_root) made
 * explicit; the derivations themselves are in the primitives' kdf.
 */

#include <string.h>

#include "bytes.h"
#include "kdf.h"
#include "session.h"
#include "x25519.h"

const char *role_name(role_t role)
{
    return role == ROLE_ENCLAVE ? "enclave" : "external";
}

void session_identity(const uint8_t *passphrase, size_t length, role_t role,
                      uint8_t psk[32], uint8_t static_ss[32])
{
    /*
     * psk = derive_psk(secret); own (sk, pk) = derive_identity(secret, role); peer pk likewise
     * for the other role; static_ss = X25519(own sk, peer pk)  (ClassicalExchange.__init__).
     */
    const char *own  = role_name(role);
    const char *peer = role_name(role == ROLE_ENCLAVE ? ROLE_EXTERNAL : ROLE_ENCLAVE);
    uint8_t own_sk[32], own_pk[32], peer_sk[32], peer_pk[32];

    kdf_demo_psk(passphrase, length, psk);
    kdf_demo_x25519_identity(passphrase, length, (const uint8_t *)own, strlen(own), own_sk, own_pk);
    kdf_demo_x25519_identity(passphrase, length, (const uint8_t *)peer, strlen(peer), peer_sk, peer_pk);
    x25519(static_ss, own_sk, peer_pk);

    secure_zero(own_sk, sizeof own_sk);
    secure_zero(peer_sk, sizeof peer_sk);   /* derived only because the derivation yields both halves */
}

void session_derive(const uint8_t psk[32], const uint8_t static_ss[32], const uint8_t session_id[SESSION_ID_BYTES],
                    session_keys_t *keys)
{
    memcpy(keys->session_id, session_id, SESSION_ID_BYTES);
    kdf_session_root(psk, session_id, static_ss, keys->root);
    kdf_mask_key(keys->root, keys->mask_key);
    kdf_packet_key(keys->root, ZERO32, keys->data_key);     /* GEN_NONE: the bootstrap key */
}

const channel_t *channel_for(role_t role, bool sending)
{
    bool forward = (role == ROLE_EXTERNAL) == sending;    /* the external sends forward; the enclave receives it */
    return forward ? &CHANNEL_FORWARD : &CHANNEL_BACKWARD;
}

const kx_params_t *kx_params_for(role_t role, bool sending)
{
    bool forward = (role == ROLE_EXTERNAL) == sending;
    return forward ? &KX_FORWARD : &KX_BACKWARD;
}
