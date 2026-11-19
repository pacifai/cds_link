/*
 * exchange.h -- the era exchange (PROTOCOL.md section 2): the receiver of
 * a channel publishes an ephemeral public key EK, the sender encapsulates to
 * it, and both derive the era secret.
 *
 *   classical  EK = X25519 public key (32); CT = a fresh X25519 public key (32);
 *              ss = SHA-256("udp-link/v9 era secret" || X25519(fresh secret, EK)).
 *   pq         EK = X25519 public key || ML-KEM-768 ek (1216); CT = fresh X25519
 *              public key || ML-KEM ciphertext (1120);
 *              ss = SHA-256(label || X25519 result || ML-KEM shared secret).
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
    SEEDS_KEYGEN_CLASSICAL = 1,   /* the X25519 secret                       */
    SEEDS_KEYGEN_PQ        = 3,   /* X25519 secret, then ML-KEM d, then z     */
    SEEDS_ENCAPS_CLASSICAL = 1,   /* the fresh X25519 secret                 */
    SEEDS_ENCAPS_PQ        = 2,   /* fresh X25519 secret, then ML-KEM m       */
    SEEDS_MAX              = 3
};

/* A decapsulation key: the receiver's half of one era's EK. */
typedef struct {
    uint8_t xs[32];                  /* X25519 secret                        */
    uint8_t kem[MLKEM768_DK_BYTES];  /* ML-KEM decapsulation key (pq only)   */
} dk_t;

/** @return the EK size for the mode: 32 or 1216 */
size_t exchange_ek_bytes(link_mode_t mode);

/** @return the CT size for the mode: 32 or 1120 */
size_t exchange_ct_bytes(link_mode_t mode);

/**
 * Exchange.keygen: the receiver's key pair for one era.
 *
 * @param mode   the mode
 * @param seeds  SEEDS_KEYGEN_* seeds of 32 bytes
 * @param ek     receives exchange_ek_bytes(mode) bytes
 * @param dk     receives the decapsulation key
 * @return true, or false if ML-KEM key generation failed (its rejection-sampling cap)
 */
bool exchange_keygen(link_mode_t mode, const uint8_t seeds[][32], uint8_t ek[EK_PQ_BYTES], dk_t *dk);

/**
 * Exchange.encaps: the sender's ciphertext and the era secret for a peer EK.
 * The secret binds both identities (kdf_era_secret): it needs the sender's
 * identity secret and the receiver's identity public key.
 *
 * @param mode     the mode
 * @param ek       the peer's EK, exchange_ek_bytes(mode) bytes
 * @param own_sk   this end's (the sender's) identity secret key
 * @param peer_pk  the receiver's identity public key
 * @param seeds    SEEDS_ENCAPS_* seeds of 32 bytes
 * @param ct       receives exchange_ct_bytes(mode) bytes
 * @param ss       receives the 32-byte era secret
 * @return true, or false if EK or an identity is a low-order point (nothing is produced)
 */
bool exchange_encaps(link_mode_t mode, const uint8_t *ek, const uint8_t own_sk[32], const uint8_t peer_pk[32],
                     const uint8_t seeds[][32], uint8_t ct[CT_PQ_BYTES], uint8_t ss[32]);

/**
 * Exchange.decaps: the era secret for a CT made for our dk.
 *
 * @param mode     the mode
 * @param dk       our decapsulation key
 * @param ct       the CT, exchange_ct_bytes(mode) bytes
 * @param own_sk   this end's (the receiver's) identity secret key
 * @param peer_pk  the sender's identity public key
 * @param ss       receives the 32-byte era secret
 * @return true, or false if CT or an identity is a low-order point, or dk is corrupt
 */
bool exchange_decaps(link_mode_t mode, const dk_t *dk, const uint8_t *ct, const uint8_t own_sk[32],
                     const uint8_t peer_pk[32], uint8_t ss[32]);

#endif /* EXCHANGE_H */
