/*
 * kx.h -- the key exchange: per-generation ephemeral keys and the secrets
 * derived from them, in the two forms the Python reference has.
 *
 *   classical  ClassicalExchange: each side publishes an X25519 public key per
 *              generation (the advert); the generation secret is the raw
 *              X25519 result of the two.  No response, no beacon.
 *   pq         PQHybridExchange: the advert is an X25519 public key and an
 *              ML-KEM-768 encapsulation key; the side receiving an advert
 *              answers with a response carrying a ciphertext to that key and,
 *              until the peer has shown it holds it, a ciphertext to the
 *              peer's static key.  The generation secret hashes the X25519
 *              result with the four KEM secrets; the beacon secret hashes the
 *              two static ones and seals key frames for the whole session.
 *
 * One kx_t serves both forms; every function switches on the mode (no
 * function pointers).  Randomness is the caller's: key generation takes
 * seeds and encapsulation takes the 32-byte message, so tests can replay the
 * Python's vectors and the real peer feeds entropy from outside the data
 * path.  State is a fixed table of KX_GENS generations; the oldest is evicted
 * if it fills, which a well-behaved peer never causes.
 *
 * See src/kx.c.
 */

#ifndef KX_H
#define KX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "constants.h"
#include "mlkem768.h"
#include "session.h"

typedef enum {
    KX_CLASSICAL,
    KX_PQ
} kx_mode_t;

enum {
    KX_SEEDS_CLASSICAL = 1,   /* advert(): the X25519 secret                      */
    KX_SEEDS_PQ        = 3,   /* advert(): X25519 secret, then ML-KEM d, then z    */
    KX_SEEDS_MAX       = 3
};

/* This side's ephemeral keys for one generation (own[gen]). */
typedef struct {
    uint8_t xs[32], xp[32];                 /* X25519 secret and public key          */
    uint8_t dk[MLKEM768_DK_BYTES];          /* ML-KEM decapsulation key (pq only)    */
    uint8_t ek[MLKEM768_EK_BYTES];          /* ML-KEM encapsulation key (pq only)    */
} kx_own_t;

/* Everything known about one generation. */
typedef struct {
    bool     used;
    uint32_t gen;
    bool     have_own;      kx_own_t own;
    bool     have_peer;     uint8_t  peer_xpk[32], peer_ek[MLKEM768_EK_BYTES];   /* peer[gen] / peer_adv[gen] */
    bool     have_kss_mine; uint8_t  kss_mine[32];                              /* secret we encapsulated     */
    bool     have_kss_peer; uint8_t  kss_peer[32];                              /* secret the peer encapsulated */
    bool     have_resp;     uint16_t resp_len; uint8_t resp[KX_RESP_MAX_BYTES]; /* _resp[gen]: our answer, cached */
    bool     have_S;        uint8_t  S[32];                                     /* _S[gen]                    */
} kx_gen_t;

typedef struct {
    kx_mode_t mode;
    role_t    role;
    uint8_t   static_dk[MLKEM768_DK_BYTES];        /* pq: this side's static ML-KEM key   */
    uint8_t   peer_static_ek[MLKEM768_EK_BYTES];   /* pq: the peer's                       */
    bool      have_sss_mine, have_sss_peer, have_ct_static;
    uint8_t   sss_mine[32], sss_peer[32];          /* the static KEM secrets, this session */
    uint8_t   ct_static_mine[MLKEM768_CT_BYTES];   /* our static ciphertext, reused        */
    kx_gen_t  gens[KX_GENS];
    uint64_t  stale_resps;                         /* responses that answered another advert */
    uint64_t  evictions;                           /* generations dropped from a full table  */
} kx_t;

/**
 * __init__: records the mode, role and (pq) static ML-KEM keys.  The X25519
 * halves of the identities are the session layer's business (static_ss).
 *
 * @param kx              the exchange
 * @param mode            classical or pq
 * @param role            this side
 * @param static_sk       pq: x25519 sk (32) || ML-KEM dk (2400); classical: ignored (may be NULL)
 * @param peer_static_pk  pq: x25519 pk (32) || ML-KEM ek (1184); classical: ignored
 */
void kx_init(kx_t *kx, kx_mode_t mode, role_t role, const uint8_t *static_sk, const uint8_t *peer_static_pk);

/** reset_peer: forgets everything learned from the peer; keeps this side's own keys. */
void kx_reset_peer(kx_t *kx);

/**
 * The ephemeral keys for one generation from seeds (what advert() draws).
 * Pure: no state is touched, so the main thread can prepare key pairs ahead.
 *
 * @param mode   classical uses seeds[0]; pq uses seeds[0], [1], [2]
 * @param seeds  KX_SEEDS_* seeds of 32 bytes
 * @param out    receives the keys
 * @return true, or false if ML-KEM key generation failed (its rejection-sampling cap)
 */
bool kx_keygen(kx_mode_t mode, const uint8_t seeds[][32], kx_own_t *out);

/**
 * advert(): installs this side's keys for a generation, if it has none yet
 * ("if gen not in self.own").
 *
 * @return true if installed; false if the generation already had keys (the given ones are discarded)
 */
bool kx_install_own(kx_t *kx, uint32_t gen, const kx_own_t *own);

/** @return whether this side has keys for `gen` */
bool kx_has_own(const kx_t *kx, uint32_t gen);

/**
 * advert()'s return value: the public part of own[gen].
 *
 * @param out  receives 32 (classical) or 1216 (pq) bytes
 * @return the length, or 0 if this side has no keys for `gen`
 */
size_t kx_advert(const kx_t *kx, uint32_t gen, uint8_t out[KX_ADVERT_PQ_BYTES]);

/**
 * on_peer_advert.  Classical: records the peer's public key (the first seen
 * for the generation wins) and produces nothing.  pq: records it, encapsulates
 * to its ephemeral key with `m_eph` and, the first time in this peer session,
 * to the peer's static key with `m_static`, and produces the response; a
 * repeat for the same generation returns the cached response and consumes
 * nothing.
 *
 * @param peer_has_statics  Peer._peer_has_beacon: if set, the static ciphertext is left out
 * @param m_eph, m_static   32 random bytes each (pq); ignored in classical, may be NULL
 * @param resp              receives the response (pq)
 * @param resp_len          receives its length: 2185 with the static ciphertext, 1097 without
 * @return true if a response was produced; false otherwise (classical, or a malformed advert)
 */
bool kx_on_peer_advert(kx_t *kx, uint32_t gen, const uint8_t *data, size_t length, bool peer_has_statics,
                       const uint8_t m_eph[32], const uint8_t m_static[32],
                       uint8_t resp[KX_RESP_MAX_BYTES], size_t *resp_len);

/* Result of kx_on_peer_resp, as the Python's True / False / None. */
typedef enum {
    KX_RESP_ACCEPTED,     /* True: the ciphertexts were taken              */
    KX_RESP_STALE,        /* False: it answered another advert (bind differs) */
    KX_RESP_IGNORED       /* None: no own keys for the generation, or too short */
} kx_resp_result_t;

/**
 * on_peer_resp (pq): checks the response's fingerprint against this side's
 * own advert, decapsulates the ephemeral ciphertext (first one wins) and,
 * if present and not yet known, the static one.  Classical: KX_RESP_IGNORED.
 */
kx_resp_result_t kx_on_peer_resp(kx_t *kx, uint32_t gen, const uint8_t *data, size_t length);

/** established(gen). */
bool kx_established(const kx_t *kx, uint32_t gen);

/**
 * secret(gen), computed once and cached.
 *
 * @return true and the 32-byte secret, or false if the generation is not established
 */
bool kx_secret(kx_t *kx, uint32_t gen, uint8_t S[32]);

/**
 * beacon_secret(): pq, once both static secrets are known.
 *
 * @return true and 32 bytes, or false (always false in classical)
 */
bool kx_beacon_secret(const kx_t *kx, uint8_t out[32]);

/** prune(floor): forgets every generation below `floor`. */
void kx_prune(kx_t *kx, int64_t floor);

/** needs_resp: whether this mode answers adverts (the gate object for switching generations). */
bool kx_needs_resp(const kx_t *kx);

#endif /* KX_H */
