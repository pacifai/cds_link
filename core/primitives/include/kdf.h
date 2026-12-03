/*
 * kdf.h -- the protocol's named key derivations, nonce and reserved values:
 * every place the Python reference turns one secret into another, with the
 * same labels, so the two implementations derive the same keys.
 *
 *     root       = HKDF(salt = run_id, ikm = psk || static_ss, "udp-link/v9 root")
 *     K0         = HKDF(salt = ZERO32, ikm = root,             "udp-link/v9 packet key")
 *     K_g        = HKDF(salt = ss_g,   ikm = root,             "udp-link/v9 packet key")
 *     ss_g       = SHA-256("udp-link/v9 era secret" || ee || es || se [|| kem_ee || kem_es || kem_se])
 *
 * where static_ss is the X25519 secret between the two identity keys, run_id
 * the sender run's 16 random bytes, ee, es and se the X25519 terms of the era
 * exchange and the kem_ terms its ML-KEM shared secrets (quantum-safe mode only).  K0 seals the
 * key rows and any data sent before a peer key is known; K_g seals the data
 * rows and repairs of era g.  PROTOCOL-edge.md section 2;
 * the Python is ref_python/secure_link.py (derive_root, packet_key,
 * era_secret).
 *
 * See src/kdf.c.
 */

#ifndef KDF_H
#define KDF_H

#include <stdbool.h>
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

/** ML-KEM terms of the era secret in quantum-safe mode (none in classical mode). */
enum { KDF_ERA_KEM_TERMS = 3 };

/**
 * era_secret: the secret an era key is derived from (PROTOCOL-edge.md section 2).
 *
 * The three X25519 terms bind the exchange to both identities, so an era key
 * needs either end's identity secret together with that end's fresh secret:
 *   ee  the sender's fresh secret with the receiver's EK          (forward secrecy)
 *   es  the sender's fresh secret with the receiver's identity    (only the real receiver can open it)
 *   se  the sender's identity with the receiver's EK              (only the real sender can make it)
 * In quantum-safe mode three ML-KEM-768 shared secrets follow, the same three
 * roles against a quantum attacker:
 *   kem[0]  kem_ee: encapsulated by the sender to the receiver's ephemeral key
 *   kem[1]  kem_es: encapsulated by the sender to the receiver's static identity key
 *   kem[2]  kem_se: encapsulated by the receiver to the sender's static identity key
 *
 * @param ee         X25519(fresh secret, EK), as the receiver: X25519(EK secret, fresh public)
 * @param es         X25519(fresh secret, receiver identity public), as the receiver: X25519(own identity, fresh public)
 * @param se         X25519(sender identity, EK), as the receiver: X25519(EK secret, sender identity public)
 * @param kem        the ML-KEM shared secrets, in the order above; NULL in classical mode
 * @param kem_terms  KDF_ERA_KEM_TERMS in quantum-safe mode, 0 in classical mode
 * @param S          receives the 32-byte secret
 */
void kdf_era_secret(const uint8_t ee[KDF_KEY_BYTES], const uint8_t es[KDF_KEY_BYTES], const uint8_t se[KDF_KEY_BYTES],
                    const uint8_t kem[][KDF_KEY_BYTES], unsigned kem_terms, uint8_t S[KDF_KEY_BYTES]);

/**
 * pq_static_secret: the static secret of quantum-safe mode, the X25519 static
 * secret mixed with the pair secret held in both ends' key files:
 * HKDF(salt = none, ikm = x25519_static || pair, "udp-link/v9 pq static").
 * A quantum computer computes the X25519 static secret from the two identity
 * public keys; nothing public determines the pair secret, so the run root, K0
 * and every packet key need it, that is one end's key file, and the PSK.
 *
 * @param x25519_static  X25519(own identity secret, peer identity public)
 * @param pair           the 32-byte pair secret
 * @param out            receives the 32-byte static secret the run roots are derived from
 */
void kdf_pq_static_secret(const uint8_t x25519_static[KDF_KEY_BYTES], const uint8_t pair[KDF_KEY_BYTES],
                          uint8_t out[KDF_KEY_BYTES]);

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
 *
 * A role label is at most KDF_ROLE_BYTES_MAX bytes (the roles are "enclave",
 * "external", "host" and "accelerator").  A longer one is refused: the
 * function returns false and zeroes the keys it would have written.
 */

enum { KDF_ROLE_BYTES_MAX = 32 };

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
 * @param label_len   its length, at most KDF_ROLE_BYTES_MAX
 * @param secret_key  receives the 32-byte X25519 secret key
 * @param public_key  receives the matching public key
 * @return true, or false (both keys zeroed) for a label longer than KDF_ROLE_BYTES_MAX
 */
bool kdf_demo_x25519_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                              uint8_t secret_key[KDF_KEY_BYTES], uint8_t public_key[KDF_KEY_BYTES]);

/**
 * derive_identity's pair secret (quantum-safe mode): _kdf(secret, "pair"), the
 * same for both roles.
 *
 * @param secret  the passphrase
 * @param length  its length in bytes
 * @param pair    receives the 32-byte pair secret
 */
void kdf_demo_pair_secret(const uint8_t *secret, size_t length, uint8_t pair[KDF_KEY_BYTES]);

/**
 * derive_identity's ML-KEM half: the static ML-KEM-768 identity key for one
 * role, KeyGen_internal(d, z) with d = _kdf(secret, "id/mlkem-d/" || label)
 * and z = _kdf(secret, "id/mlkem-z/" || label).
 *
 * @param secret     the passphrase
 * @param length     its length in bytes
 * @param label      "enclave" or "external" (the role)
 * @param label_len  its length, at most KDF_ROLE_BYTES_MAX
 * @param ek         receives the 1184-byte encapsulation (public) key
 * @param dk         receives the 2400-byte decapsulation (secret) key
 * @return true, or false (both keys zeroed) for a label longer than KDF_ROLE_BYTES_MAX
 *         or if key generation hit ML-KEM's sampling cap (about 2^-261)
 */
bool kdf_demo_mlkem_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                             uint8_t *ek, uint8_t *dk);

/* ------------------------------------------------------------------------ */
/* Protocol version 10: the guard (SPEC/PROTOCOL-guard.md section 2)        */
/* ------------------------------------------------------------------------ */

/*
 * The same derivations under version-10 labels, with three differences that
 * follow from the guard's setting:
 *
 *   - One run covers both directions.  Its id is the two guards' fresh
 *     nonces, host's then accelerator's, and each direction has its own root:
 *         root_d = HKDF(salt = run_id, ikm = psk || static, "cds-link/v10 root " || d)
 *     with d = "h2a" (host to accelerator) or "a2h".
 *   - A cell key is 32 bytes of key and 4 bytes of nonce salt:
 *         key  = HKDF(salt = S, ikm = root_d, "cds-link/v10 cell key")
 *         salt = HKDF(salt = S, ikm = root_d, "cds-link/v10 cell salt"), its first 4 bytes
 *     where S is an era secret, or ZERO32 for K0.  The nonce of a cell is the
 *     salt, then the cell's counter under that key, big-endian.
 *   - There is one mode, quantum-safe, so the static secret always mixes in
 *     the pair secret.
 */

enum {
    KDF10_RUN_ID_BYTES    = 32,   /* host nonce (16) || accelerator nonce (16) */
    KDF10_CELL_SALT_BYTES = 4
};

/* The direction a key protects, named by its sender. */
typedef enum {
    KDF10_HOST_TO_ACCELERATOR = 0,
    KDF10_ACCELERATOR_TO_HOST = 1
} kdf10_direction_t;

/** psk = HKDF(salt = none, ikm = share_a || share_b, "cds-link/v10 psk"). */
void kdf10_psk_from_shares(const uint8_t share_a[KDF_KEY_BYTES], const uint8_t share_b[KDF_KEY_BYTES],
                           uint8_t psk[KDF_KEY_BYTES]);

/** static = HKDF(salt = none, ikm = x25519_static || pair, "cds-link/v10 static"). */
void kdf10_static_secret(const uint8_t x25519_static[KDF_KEY_BYTES], const uint8_t pair[KDF_KEY_BYTES],
                         uint8_t out[KDF_KEY_BYTES]);

/**
 * The root of one direction of one run.
 *
 * @param psk        the pre-shared key
 * @param run_id     the run id: the host's nonce, then the accelerator's
 * @param static_ss  kdf10_static_secret
 * @param direction  which direction's root
 * @param root       receives the 32-byte root
 */
void kdf10_root(const uint8_t psk[KDF_KEY_BYTES], const uint8_t run_id[KDF10_RUN_ID_BYTES],
                const uint8_t static_ss[KDF_KEY_BYTES], kdf10_direction_t direction, uint8_t root[KDF_KEY_BYTES]);

/**
 * A cell key and its nonce salt from a direction's root and a secret.
 *
 * @param root  the direction's root
 * @param S     an era secret (kdf10_era_secret), or ZERO32 for K0
 * @param key   receives the 32-byte AES-256-GCM key
 * @param salt  receives the 4-byte nonce salt
 */
void kdf10_cell_key(const uint8_t root[KDF_KEY_BYTES], const uint8_t S[KDF_KEY_BYTES],
                    uint8_t key[KDF_KEY_BYTES], uint8_t salt[KDF10_CELL_SALT_BYTES]);

/**
 * The era secret: SHA-256("cds-link/v10 era secret" || ee || es || se || kem_ee || kem_es || kem_se).
 * The terms are those of kdf_era_secret; all six are always present.
 */
void kdf10_era_secret(const uint8_t ee[KDF_KEY_BYTES], const uint8_t es[KDF_KEY_BYTES], const uint8_t se[KDF_KEY_BYTES],
                      const uint8_t kem[][KDF_KEY_BYTES], uint8_t S[KDF_KEY_BYTES]);

/**
 * The seal root of one run at an accelerator guard (PROTOCOL-guard.md 6.2):
 * root = HKDF(salt = run_id, ikm = storage_key, "cds-link/v10 seal key"), and the 4-byte nonce
 * salt of the run's records likewise under "cds-link/v10 seal salt".  The datapath derives from
 * the root the AES-256-GCM key of each epoch of 2^24 records (SEAL-1, guard/model/governor.c).
 * Only accelerator guards hold the storage key.
 */
void kdf10_seal_key(const uint8_t storage_key[KDF_KEY_BYTES], const uint8_t run_id[KDF10_RUN_ID_BYTES],
                    uint8_t key[KDF_KEY_BYTES], uint8_t salt[KDF10_CELL_SALT_BYTES]);

/** The nonce of one cell or sealed record: the salt, then the counter big-endian. */
void kdf10_nonce(const uint8_t salt[KDF10_CELL_SALT_BYTES], uint64_t counter, uint8_t nonce[KDF_NONCE_BYTES]);

/*
 * Testing only: every long-term secret of a guard pair from one passphrase,
 * as kdf_demo_* does for the edge link, under "v10/" names so that the two
 * links never share a key even when given the same phrase.
 *   psk = _kdf(secret, "v10/psk")              pair = _kdf(secret, "v10/pair")
 *   storage key = _kdf(secret, "v10/storage")
 *   X25519 identity: _kdf(secret, "v10/id/x25519/" || role)
 *   ML-KEM-1024 identity: KeyGen_internal(d, z), d = _kdf(secret, "v10/id/mlkem-d/" || role),
 *                                                z = _kdf(secret, "v10/id/mlkem-z/" || role)
 * with role "host" or "accelerator".  The two identity functions return
 * false, as their version-9 counterparts do, for a role longer than
 * KDF_ROLE_BYTES_MAX (keys zeroed) or, for ML-KEM, a failed key generation.
 */
void kdf10_demo_psk(const uint8_t *secret, size_t length, uint8_t psk[KDF_KEY_BYTES]);
void kdf10_demo_pair_secret(const uint8_t *secret, size_t length, uint8_t pair[KDF_KEY_BYTES]);
void kdf10_demo_storage_key(const uint8_t *secret, size_t length, uint8_t key[KDF_KEY_BYTES]);
bool kdf10_demo_x25519_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                                uint8_t secret_key[KDF_KEY_BYTES], uint8_t public_key[KDF_KEY_BYTES]);
bool kdf10_demo_mlkem_identity(const uint8_t *secret, size_t length, const uint8_t *label, size_t label_len,
                               uint8_t *ek, uint8_t *dk);

#endif /* KDF_H */
