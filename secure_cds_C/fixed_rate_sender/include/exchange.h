/*
 * exchange.h -- the era exchange (PROTOCOL.md section 2): the receiver of
 * a channel publishes an ephemeral public key EK, the sender encapsulates to
 * it, and both derive the era secret.
 *
 *   classical  EK = X25519 public key (32); CT = a fresh X25519 public key (32);
 *              ss = SHA-256("udp-link/v9 era secret" || ee || es || se).
 *   pq         EK = X25519 public key || ML-KEM-768 ek || ML-KEM ciphertext to the
 *                   sender's static key (2304);
 *              CT = fresh X25519 public key || ML-KEM ciphertext to the EK ||
 *                   ML-KEM ciphertext to the receiver's static key (2208);
 *              ss = SHA-256(label || ee || es || se || kem_ee || kem_es || kem_se).
 *
 * The X25519 terms bind each era to both ends' X25519 identities; in pq mode
 * the ML-KEM terms do the same for a quantum attacker, with each end's static
 * ML-KEM identity key: kem_es needs the receiver's static decapsulation key
 * to recover, kem_se the sender's.
 *
 * Randomness is the caller's: key generation and encapsulation take 32-byte
 * seeds, so tests can replay the Python's vectors and the engine feeds
 * entropy from outside the data path.  Nothing here keeps state.
 *
 * See src/exchange.c.
 */

#ifndef EXCHANGE_H
#define EXCHANGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "constants.h"
#include "mlkem768.h"

typedef enum {
    MODE_CLASSICAL,
    MODE_PQ
} mode_t_;
typedef mode_t_ link_mode_t;

enum {
    SEEDS_KEYGEN_CLASSICAL = 1,   /* the X25519 secret                                                 */
    SEEDS_KEYGEN_PQ        = 4,   /* X25519 secret, ML-KEM d, z, then the m of the encapsulation to the
                                     sender's static key                                                */
    SEEDS_ENCAPS_CLASSICAL = 1,   /* the fresh X25519 secret                                           */
    SEEDS_ENCAPS_PQ        = 3,   /* fresh X25519 secret, the m of the encapsulation to the EK, then the
                                     m of the one to the receiver's static key                          */
    SEEDS_MAX              = 4
};

/* One end's long-term keys, as the exchange needs them. */
typedef struct {
    uint8_t own_sk[32];                      /* this end's X25519 identity secret                       */
    uint8_t peer_pk[32];                     /* the other end's X25519 identity public key              */
    uint8_t own_kem_dk[MLKEM768_DK_BYTES];   /* pq: this end's static ML-KEM decapsulation key          */
    uint8_t peer_kem_ek[MLKEM768_EK_BYTES];  /* pq: the other end's static ML-KEM encapsulation key     */
} exchange_identity_t;

/* A decapsulation key: the receiver's half of one era's EK. */
typedef struct {
    uint8_t xs[32];                  /* X25519 secret                                                     */
    uint8_t kem[MLKEM768_DK_BYTES];  /* ML-KEM decapsulation key (pq only)                                */
    uint8_t kem_se[32];              /* the secret encapsulated to the sender's static key (pq only)      */
} dk_t;

/** @return the EK size for the mode: 32 or 2304 */
size_t exchange_ek_bytes(link_mode_t mode);

/** @return the CT size for the mode: 32 or 2208 */
size_t exchange_ct_bytes(link_mode_t mode);

/**
 * Exchange.keygen: the receiver's key pair for one era.
 *
 * @param mode   the mode
 * @param seeds  SEEDS_KEYGEN_* seeds of 32 bytes
 * @param id     this end's keys: in pq mode the EK carries an encapsulation to
 *               id->peer_kem_ek, the static key of the channel's sender
 * @param ek     receives exchange_ek_bytes(mode) bytes
 * @param dk     receives the decapsulation key
 * @return true, or false if ML-KEM key generation failed (its rejection-sampling
 *         cap) or the peer's static key is malformed; nothing is left in dk
 */
bool exchange_keygen(link_mode_t mode, const uint8_t seeds[][32], const exchange_identity_t *id,
                     uint8_t ek[EK_PQ_BYTES], dk_t *dk);

/**
 * Exchange.encaps: the sender's ciphertext and the era secret for a peer EK.
 * The secret binds both identities (kdf_era_secret): it needs the sender's
 * identity secret and the receiver's identity public key, in pq mode both
 * the X25519 and the ML-KEM halves.
 *
 * @param mode   the mode
 * @param ek     the peer's EK, exchange_ek_bytes(mode) bytes
 * @param id     this end's (the sender's) keys
 * @param seeds  SEEDS_ENCAPS_* seeds of 32 bytes
 * @param ct     receives exchange_ct_bytes(mode) bytes
 * @param ss     receives the 32-byte era secret
 * @return true, or false if EK or an identity is a low-order point, or an ML-KEM
 *         key is malformed (nothing is produced)
 */
bool exchange_encaps(link_mode_t mode, const uint8_t *ek, const exchange_identity_t *id,
                     const uint8_t seeds[][32], uint8_t ct[CT_PQ_BYTES], uint8_t ss[32]);

/**
 * Exchange.decaps: the era secret for a CT made for our dk.
 *
 * @param mode  the mode
 * @param dk    our decapsulation key
 * @param ct    the CT, exchange_ct_bytes(mode) bytes
 * @param id    this end's (the receiver's) keys
 * @param ss    receives the 32-byte era secret
 * @return true, or false if CT or an identity is a low-order point, or a dk is corrupt
 */
bool exchange_decaps(link_mode_t mode, const dk_t *dk, const uint8_t *ct, const exchange_identity_t *id,
                     uint8_t ss[32]);

#endif /* EXCHANGE_H */
