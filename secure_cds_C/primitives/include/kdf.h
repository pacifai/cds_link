/*
 * kdf.h -- the protocol's named key derivations, nonce and reserved values:
 * every place the Python reference turns one secret into another, with the
 * same labels, so the two implementations derive the same keys.
 *
 *     session_root = HKDF(salt = session_id, ikm = psk || static_ss, "udp-link/v6 session root")
 *     packet_key   = HKDF(salt = S,          ikm = session_root,    "udp-link/v6 packet key")
 *     mask_key     = HKDF(salt = empty,      ikm = session_root,    "udp-link/v8 mask key")
 *     gen_mask     = ChaCha20(mask_key, block 0, nonce(counter))[0..4)
 *
 * where static_ss is the X25519 secret between the two identity keys, and
 * S the generation secret (all zeros before the first generation).  The
 * quantum-safe exchange hashes its lattice secrets into S and into a beacon
 * secret with plain SHA-256, and fingerprints each response to the advert
 * it answers.  Line numbers refer to secure_link.py in compare_py (wire
 * format v8: the mask is one cipher block under a per-session key, so the
 * per-packet path needs no SHA-256).
 *
 * See src/kdf.c.
 */

#ifndef KDF_H
#define KDF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    KDF_KEY_BYTES        = 32,   /* psk, secrets, roots and packet keys are all 32 bytes */
    KDF_SESSION_ID_BYTES = 16,
    KDF_NONCE_BYTES      = 12,
    KDF_BIND_BYTES       = 8,    /* PQHybridExchange.BIND, line 316 */
    KDF_PQ_SK_BYTES      = 32 + 2400,   /* a quantum-safe identity: X25519 key then ML-KEM-768 key (derive_identity, line 1219) */
    KDF_PQ_PK_BYTES      = 32 + 1184
};

/*
 * Reserved values of the packet header's generation field (lines 216-218).
 * Typed constants rather than enum members: they do not fit an int.
 */
static const uint32_t GEN_NONE   = 0xFFFFFFFFu;   /* bootstrap: packet key from the session root alone (S = zeros) */
static const uint32_t GEN_BEACON = 0xFFFFFFFEu;   /* key frames under the quantum-safe beacon secret              */
static const uint32_t MAX_GEN    = 0xFFFF0000u;   /* real generation numbers stay below this                      */

/* S for the bootstrap generation (ZERO32, line 215). */
extern const uint8_t ZERO32[KDF_KEY_BYTES];

/* ------------------------------------------------------------------------ */
/* Session and packet keys                                                  */
/* ------------------------------------------------------------------------ */

/**
 * derive_root (line 425): the session root from the pre-shared key, this
 * sender's session id and the static identity secret.
 *
 * @param psk         the 32-byte pre-shared key
 * @param session_id  the sender's 16 random bytes for this run
 * @param static_ss   x25519(own static secret key, peer static public key)
 * @param root        receives the 32-byte session root
 */
void kdf_session_root(const uint8_t psk[KDF_KEY_BYTES], const uint8_t session_id[KDF_SESSION_ID_BYTES],
                      const uint8_t static_ss[KDF_KEY_BYTES], uint8_t root[KDF_KEY_BYTES]);

/**
 * packet_key (line 430): the AEAD key for one generation.
 *
 * @param root  the session root
 * @param S     the generation secret, or ZERO32 for GEN_NONE
 * @param key   receives the 32-byte key
 */
void kdf_packet_key(const uint8_t root[KDF_KEY_BYTES], const uint8_t S[KDF_KEY_BYTES], uint8_t key[KDF_KEY_BYTES]);

/**
 * _mask_key: the per-session key the generation mask is drawn from, derived
 * once from the session root.
 *
 * @param root      the session root
 * @param mask_key  receives 32 bytes
 */
void kdf_mask_key(const uint8_t root[KDF_KEY_BYTES], uint8_t mask_key[KDF_KEY_BYTES]);

/**
 * _gen_mask: the 4-byte keystream that hides the generation field of one
 * packet: the first 4 bytes of the ChaCha20 block with counter 0 and the
 * packet's nonce, under the mask key.  Masking and unmasking are the same
 * XOR (`_mask_gen` / `_unmask_gen`): wire_gen = used_gen ^ mask.
 *
 * @param mask_key  from kdf_mask_key
 * @param counter   the packet counter
 * @return the mask, as the big-endian value of the 4 bytes
 */
uint32_t kdf_gen_mask(const uint8_t mask_key[KDF_KEY_BYTES], uint64_t counter);

/**
 * _nonce (line 421): the AEAD nonce for one packet, 4 zero bytes then the
 * counter big-endian.
 *
 * @param counter  the packet counter
 * @param nonce    receives 12 bytes
 */
void nonce_from_counter(uint64_t counter, uint8_t nonce[KDF_NONCE_BYTES]);

/* ------------------------------------------------------------------------ */
/* Quantum-safe exchange                                                    */
/* ------------------------------------------------------------------------ */

/**
 * PQHybridExchange.secret (line 380): the generation secret from the
 * ephemeral X25519 result and four ML-KEM shared secrets, in the canonical
 * order (by the enclave, then by the external).
 *
 * @param dh    x25519 of the two ephemeral keys
 * @param by_e  KEM secret encapsulated by the enclave for this generation
 * @param by_x  KEM secret encapsulated by the external
 * @param s_e   KEM secret the enclave encapsulated to the external's static key
 * @param s_x   KEM secret the external encapsulated to the enclave's static key
 * @param S     receives the 32-byte generation secret
 */
void kdf_pq_gen_secret(const uint8_t dh[KDF_KEY_BYTES], const uint8_t by_e[KDF_KEY_BYTES],
                       const uint8_t by_x[KDF_KEY_BYTES], const uint8_t s_e[KDF_KEY_BYTES],
                       const uint8_t s_x[KDF_KEY_BYTES], uint8_t S[KDF_KEY_BYTES]);

/**
 * PQHybridExchange.beacon_secret (line 389): the stable per-session secret
 * that key frames are sealed under.
 *
 * @param s_e  as for kdf_pq_gen_secret
 * @param s_x  as for kdf_pq_gen_secret
 * @param out  receives 32 bytes
 */
void kdf_pq_beacon_secret(const uint8_t s_e[KDF_KEY_BYTES], const uint8_t s_x[KDF_KEY_BYTES],
                          uint8_t out[KDF_KEY_BYTES]);

/**
 * PQHybridExchange._bind (line 331): the fingerprint at the start of every
 * response, of the advert it answers and the response's own content, so a
 * restarted peer can reject responses meant for its previous instance.
 *
 * @param advert      the advert bytes
 * @param advert_len  their length
 * @param core        the response without its fingerprint
 * @param core_len    its length
 * @param bind        receives KDF_BIND_BYTES bytes (the first 8 of the SHA-256)
 */
void kdf_response_bind(const uint8_t *advert, size_t advert_len, const uint8_t *core, size_t core_len,
                       uint8_t bind[KDF_BIND_BYTES]);

/* ------------------------------------------------------------------------ */
/* Deterministic keys from a passphrase (testing only)                      */
/* ------------------------------------------------------------------------ */

/*
 * The Python's --secret mode (lines 1193-1216) derives the PSK and both
 * identities from one passphrase so that nothing but the phrase has to be
 * copied between machines.  As its comment says, this is a testing
 * convenience and not a substitute for real keys.
 */

/**
 * derive_psk (line 1200).
 *
 * @param secret  the passphrase, UTF-8, not NUL-terminated here
 * @param length  its length in bytes
 * @param psk     receives the 32-byte pre-shared key
 */
void kdf_demo_psk(const uint8_t *secret, size_t length, uint8_t psk[KDF_KEY_BYTES]);

/**
 * derive_identity (line 1204), classical mode: the X25519 identity for one
 * role.
 *
 * @param secret      the passphrase
 * @param length      its length in bytes
 * @param label       "enclave" or "external" (the role)
 * @param label_len   its length
 * @param secret_key  receives the 32-byte X25519 secret key
 * @param public_key  receives the matching public key
 */
void kdf_demo_x25519_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                              uint8_t secret_key[KDF_KEY_BYTES], uint8_t public_key[KDF_KEY_BYTES]);

/**
 * derive_identity (lines 1210-1219), quantum-safe mode: the X25519 identity
 * above followed by an ML-KEM-768 key pair whose seeds d and z are derived
 * from the passphrase too, laid out as the Python returns them.
 *
 * @param secret      the passphrase
 * @param length      its length in bytes
 * @param label       "enclave" or "external" (the role)
 * @param label_len   its length
 * @param secret_key  receives the X25519 secret key then the ML-KEM decapsulation key
 * @param public_key  receives the X25519 public key then the ML-KEM encapsulation key
 * @return true, or false in the 2^-261 case that ML-KEM key generation fails (see mlkem768.h);
 *         the Python raises in that case
 */
bool kdf_demo_pq_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                          uint8_t secret_key[KDF_PQ_SK_BYTES], uint8_t public_key[KDF_PQ_PK_BYTES]);

#endif /* KDF_H */
