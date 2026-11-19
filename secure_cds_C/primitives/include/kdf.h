/*
 * kdf.h -- the protocol's named key derivations, nonce and reserved values:
 * every place the Python reference turns one secret into another, with the
 * same labels, so the two implementations derive the same keys.
 *
 *     root       = HKDF(salt = run_id, ikm = psk || static_ss, "udp-link/v9 root")
 *     K0         = HKDF(salt = ZERO32, ikm = root,             "udp-link/v9 packet key")
 *     K_g        = HKDF(salt = ss_g,   ikm = root,             "udp-link/v9 packet key")
 *     ss_g       = SHA-256("udp-link/v9 era secret" || dh [|| kem_ss])
 *
 * where static_ss is the X25519 secret between the two identity keys, run_id
 * the sender run's 16 random bytes, dh the X25519 result of the era exchange
 * and kem_ss the ML-KEM shared secret (quantum-safe mode only).  K0 seals the
 * key rows and any data sent before a peer key is known; K_g seals the data
 * rows and repairs of era g.  PROTOCOL.md section 2;
 * the Python is compare_py/secure_link.py (derive_root, packet_key,
 * era_secret).
 *
 * See src/kdf.c.
 */

#ifndef KDF_H
#define KDF_H

#include <stddef.h>
#include <stdint.h>

enum {
    KDF_KEY_BYTES    = 32,   /* psk, secrets, roots and packet keys are all 32 bytes */
    KDF_RUN_ID_BYTES = 16,
    KDF_NONCE_BYTES  = 12
};

/* The salt of K0: an all-zero era secret (ZERO32 in the Python). */
extern const uint8_t ZERO32[KDF_KEY_BYTES];

/* ------------------------------------------------------------------------ */
/* Run and era keys                                                         */
/* ------------------------------------------------------------------------ */

/**
 * derive_root: the root of one sender run from the pre-shared key, the run id
 * and the static identity secret.
 *
 * @param psk        the 32-byte pre-shared key
 * @param run_id     the sender's 16 random bytes for this run
 * @param static_ss  x25519(own identity secret, peer identity public)
 * @param root       receives the 32-byte root
 */
void kdf_root(const uint8_t psk[KDF_KEY_BYTES], const uint8_t run_id[KDF_RUN_ID_BYTES],
              const uint8_t static_ss[KDF_KEY_BYTES], uint8_t root[KDF_KEY_BYTES]);

/**
 * packet_key: an AEAD key from the root and a secret.
 *
 * @param root  the run's root
 * @param S     an era secret (kdf_era_secret), or ZERO32 for K0
 * @param key   receives the 32-byte key
 */
void kdf_packet_key(const uint8_t root[KDF_KEY_BYTES], const uint8_t S[KDF_KEY_BYTES], uint8_t key[KDF_KEY_BYTES]);

/**
 * era_secret: the secret an era key is derived from (PROTOCOL.md section 2).
 *
 * The three X25519 terms bind the exchange to both identities, so an era key
 * needs either end's identity secret together with that end's fresh secret:
 *   ee  the sender's fresh secret with the receiver's EK          (forward secrecy)
 *   es  the sender's fresh secret with the receiver's identity    (only the real receiver can open it)
 *   se  the sender's identity with the receiver's EK              (only the real sender can make it)
 *
 * @param ee      X25519(fresh secret, EK), as the receiver: X25519(EK secret, fresh public)
 * @param es      X25519(fresh secret, receiver identity public), as the receiver: X25519(own identity, fresh public)
 * @param se      X25519(sender identity, EK), as the receiver: X25519(EK secret, sender identity public)
 * @param kem_ss  the 32-byte ML-KEM shared secret in quantum-safe mode, or NULL in classical mode
 * @param S       receives the 32-byte secret
 */
void kdf_era_secret(const uint8_t ee[KDF_KEY_BYTES], const uint8_t es[KDF_KEY_BYTES], const uint8_t se[KDF_KEY_BYTES],
                    const uint8_t *kem_ss, uint8_t S[KDF_KEY_BYTES]);

/**
 * psk_from_shares: the pre-shared key from its two shares, kept in two places
 * so that one leaked location does not give the PSK away.
 *
 * @param share_a  the first 32-byte share (in the key file)
 * @param share_b  the second 32-byte share (in the share file)
 * @param psk      receives the 32-byte PSK
 */
void kdf_psk_from_shares(const uint8_t share_a[KDF_KEY_BYTES], const uint8_t share_b[KDF_KEY_BYTES],
                         uint8_t psk[KDF_KEY_BYTES]);

/**
 * _nonce: the AEAD nonce for one packet, 4 zero bytes then the counter big-endian.
 *
 * @param counter  the packet counter
 * @param nonce    receives 12 bytes
 */
void nonce_from_counter(uint64_t counter, uint8_t nonce[KDF_NONCE_BYTES]);

/* ------------------------------------------------------------------------ */
/* Deterministic keys from a passphrase (testing only)                      */
/* ------------------------------------------------------------------------ */

/*
 * The Python's --secret mode (derive_psk, derive_identity) derives the PSK and
 * both identities from one passphrase so that nothing but the phrase has to be
 * copied between machines.  As its comment says, this is a testing convenience
 * and not a substitute for real keys.
 */

/**
 * derive_psk.
 *
 * @param secret  the passphrase, UTF-8, not NUL-terminated here
 * @param length  its length in bytes
 * @param psk     receives the 32-byte pre-shared key
 */
void kdf_demo_psk(const uint8_t *secret, size_t length, uint8_t psk[KDF_KEY_BYTES]);

/**
 * derive_identity: the X25519 identity for one role (the same in both modes).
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

#endif /* KDF_H */
