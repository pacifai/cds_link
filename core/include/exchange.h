/*
 * exchange.h -- the era exchange, shared by both links (SPEC/PROTOCOL-edge.md
 * section 2, SPEC/PROTOCOL-guard.md section 3): the receiver of a channel
 * publishes an ephemeral public key EK, the sender encapsulates to it, and
 * both derive the era secret.
 *
 *   classical  EK = X25519 public key (32); CT = a fresh X25519 public key (32);
 *              ss = SHA-256("udp-link/v9 era secret" || ee || es || se).
 *   pq         EK = X25519 public key || ML-KEM-768 ek || ML-KEM ciphertext to the
 *                   sender's static key (2304);
 *              CT = fresh X25519 public key || ML-KEM ciphertext to the EK ||
 *                   ML-KEM ciphertext to the receiver's static key (2208);
 *              ss = SHA-256(label || ee || es || se || kem_ee || kem_es || kem_se).
 *   pq1024     the pq exchange with ML-KEM-1024 in place of ML-KEM-768 and the
 *              version-10 label: EK and CT are 3168 bytes each.  The guard's
 *              only mode; the edge link does not offer it.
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
 * See ../src/exchange.c.
 */

#ifndef EXCHANGE_H
#define EXCHANGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mlkem1024.h"
#include "mlkem768.h"

typedef enum {
    MODE_CLASSICAL,   /* X25519 only                       (edge link)            */
    MODE_PQ,          /* X25519 + ML-KEM-768, "v9" labels   (edge link)            */
    MODE_PQ1024       /* X25519 + ML-KEM-1024, "v10" labels (guard: its only mode) */
} mode_t_;
typedef mode_t_ link_mode_t;

/*
 * Object sizes (layouts in the comment at the top).  A CT travels as an object: the number of the
 * EK it answers (8 bytes), then the CT.
 */
enum {
    EX_EK_CLASSICAL_BYTES = 32,
    EX_CT_CLASSICAL_BYTES = 32,
    EX_EK_PQ_BYTES        = 32 + MLKEM768_EK_BYTES + MLKEM768_CT_BYTES,   /* 2304 */
    EX_CT_PQ_BYTES        = 32 + MLKEM768_CT_BYTES + MLKEM768_CT_BYTES,   /* 2208 */
    EX_CT_OBJ_PQ_BYTES    = 8 + EX_CT_PQ_BYTES,                           /* 2216 */
    EX_EK_PQ1024_BYTES    = 32 + MLKEM1024_EK_BYTES + MLKEM1024_CT_BYTES, /* 3168 */
    EX_CT_PQ1024_BYTES    = 32 + MLKEM1024_CT_BYTES + MLKEM1024_CT_BYTES, /* 3168 */
    EX_CT_OBJ_PQ1024_BYTES = 8 + EX_CT_PQ1024_BYTES,                      /* 3176 */

    /* The largest of each over every mode: what buffers shared by both links are sized for. */
    EX_EK_MAX_BYTES     = EX_EK_PQ1024_BYTES,
    EX_CT_MAX_BYTES     = EX_CT_PQ1024_BYTES,
    EX_CT_OBJ_MAX_BYTES = EX_CT_OBJ_PQ1024_BYTES
};

_Static_assert(EX_EK_PQ_BYTES == 2304 && EX_CT_PQ_BYTES == 2208 && EX_EK_PQ1024_BYTES == 3168 && EX_CT_PQ1024_BYTES == 3168,
               "the EK and CT sizes of PROTOCOL-edge.md 2.3 and PROTOCOL-guard.md 3");

enum {
    EX_SEEDS_KEYGEN_CLASSICAL = 1, /* the X25519 secret                                                 */
    EX_SEEDS_KEYGEN_PQ        = 4, /* X25519 secret, ML-KEM d, z, then the m of the encapsulation to the
                                     sender's static key                                                */
    EX_SEEDS_ENCAPS_CLASSICAL = 1, /* the fresh X25519 secret                                           */
    EX_SEEDS_ENCAPS_PQ        = 3, /* fresh X25519 secret, the m of the encapsulation to the EK, then the
                                     m of the one to the receiver's static key                          */
    EX_SEEDS_MAX              = 4
};

/* One end's long-term keys, as the exchange needs them. */
typedef struct {
    uint8_t own_sk[32];                      /* this end's X25519 identity secret                       */
    uint8_t peer_pk[32];                     /* the other end's X25519 identity public key              */
    uint8_t own_kem_dk[MLKEM1024_DK_BYTES];  /* pq: this end's static ML-KEM decapsulation key (768 or 1024,
                                                by the mode; sized for the larger)                      */
    uint8_t peer_kem_ek[MLKEM1024_EK_BYTES]; /* pq: the other end's static ML-KEM encapsulation key     */
} exchange_identity_t;

/* A decapsulation key: the receiver's half of one era's EK. */
typedef struct {
    uint8_t xs[32];                  /* X25519 secret                                                     */
    uint8_t kem[MLKEM1024_DK_BYTES]; /* ML-KEM decapsulation key (pq modes only; sized for the larger)   */
    uint8_t kem_se[32];              /* the secret encapsulated to the sender's static key (pq only)      */
} dk_t;

/**
 * Makes the receiver's key pair for one era (the Python's Exchange.keygen).
 *
 * @param mode   the mode
 * @param seeds  EX_SEEDS_KEYGEN_* seeds of 32 bytes
 * @param id     this end's keys: in pq mode the EK carries an encapsulation to
 *               id->peer_kem_ek, the static key of the channel's sender
 * @param ek     receives exchange_ek_bytes(mode) bytes
 * @param dk     receives the decapsulation key
 * @return true (always, in classical mode), or false if ML-KEM key generation
 *         hit its rejection-sampling cap or the peer's static key is
 *         malformed; dk is then wiped
 */
bool exchange_keygen(link_mode_t mode, const uint8_t seeds[][32], const exchange_identity_t *id,
                     uint8_t *ek, dk_t *dk);

/**
 * Makes the sender's CT and the era secret for a peer EK (the Python's
 * Exchange.encaps).  The secret binds both identities: it needs the sender's
 * identity secret and the receiver's identity public key, in the pq modes
 * both the X25519 and the ML-KEM halves.
 *
 * @param mode   the mode
 * @param ek     the peer's EK, exchange_ek_bytes(mode) bytes
 * @param id     this end's (the sender's) keys
 * @param seeds  EX_SEEDS_ENCAPS_* seeds of 32 bytes
 * @param ct     receives exchange_ct_bytes(mode) bytes
 * @param ss     receives the 32-byte era secret
 * @return true, or false if EK or an identity is a low-order point, or an ML-KEM
 *         key is malformed; ct and ss are then zeroed
 */
bool exchange_encaps(link_mode_t mode, const uint8_t *ek, const exchange_identity_t *id,
                     const uint8_t seeds[][32], uint8_t *ct, uint8_t ss[32]);

/**
 * Recovers the era secret from a CT made for our EK (the Python's
 * Exchange.decaps).
 *
 * @param mode  the mode
 * @param dk    our decapsulation key
 * @param ct    the CT, exchange_ct_bytes(mode) bytes
 * @param id    this end's (the receiver's) keys
 * @param ss    receives the 32-byte era secret
 * @return true, or false (ss zeroed) if CT or an identity is a low-order point,
 *         or an ML-KEM decapsulation key is corrupt
 */
bool exchange_decaps(link_mode_t mode, const dk_t *dk, const uint8_t *ct, const exchange_identity_t *id,
                     uint8_t ss[32]);

/**
 * Gives the size of an EK in a mode.
 *
 * @param mode  the mode
 * @return 32, 2304 or 3168 bytes
 */
size_t exchange_ek_bytes(link_mode_t mode);

/**
 * Gives the size of a CT in a mode.
 *
 * @param mode  the mode
 * @return 32, 2208 or 3168 bytes
 */
size_t exchange_ct_bytes(link_mode_t mode);

#endif /* EXCHANGE_H */
