/*
 * mlkem768.h -- ML-KEM-768 key encapsulation (FIPS 203): the quantum-safe
 * half of the protocol's key exchange.
 *
 * A key encapsulation mechanism is public-key encryption of a random key:
 * the holder of an encapsulation key ek lets anyone produce a ciphertext
 * and a 32-byte shared secret, and only the matching decapsulation key dk
 * recovers the secret from the ciphertext.  The protocol's quantum-safe
 * exchange (secure_link.py, `_KEM` lines 177-212 and `PQHybridExchange`
 * lines 278-398) uses it twice per generation, once in each direction, and
 * once per session against each side's static key.  The passphrase-derived
 * identities (`derive_identity`, lines 1204-1219) need the key generation
 * to be deterministic from its seeds, which is why these are FIPS 203's
 * "internal" forms: randomness is the caller's.  Key generation takes the
 * two 32-byte seeds d and z, and encapsulation takes the 32-byte message m.
 * For real keys and real encapsulations they must be fresh random bytes.
 *
 * Every size is fixed: 1184-byte ek, 2400-byte dk, 1088-byte ciphertext,
 * 32-byte secret.  Arithmetic is on 16-bit coefficients modulo 3329 with a
 * Barrett reduction; nothing branches on, or indexes memory by, a secret,
 * and decapsulation's implicit rejection selects its answer by mask.  The
 * one loop the standard leaves unbounded, the rejection sampling of the
 * public matrix, is capped (see src/mlkem768.c); exceeding the cap, which
 * has probability about 2^-261, is reported as failure.
 *
 * See src/mlkem768.c.
 */

#ifndef MLKEM768_H
#define MLKEM768_H

#include <stdbool.h>
#include <stdint.h>

enum {
    MLKEM768_EK_BYTES   = 1184,   /* encapsulation (public) key: 3 polynomials of 384 bytes, then the 32-byte seed rho */
    MLKEM768_DK_BYTES   = 2400,   /* decapsulation (secret) key: dk_PKE (1152) || ek (1184) || H(ek) (32) || z (32)   */
    MLKEM768_CT_BYTES   = 1088,   /* ciphertext: u (3 x 320) || v (128)                                                 */
    MLKEM768_SS_BYTES   = 32,     /* shared secret                                                                      */
    MLKEM768_SEED_BYTES = 32      /* d, z and m are each 32 bytes                                                       */
};

/**
 * ML-KEM.KeyGen_internal (FIPS 203 Algorithm 16): the key pair for seeds d
 * and z.  d drives the lattice key; z is the secret used by implicit
 * rejection, and is stored in dk.
 *
 * @param d   32 random bytes
 * @param z   32 random bytes
 * @param ek  receives the encapsulation key
 * @param dk  receives the decapsulation key
 * @return true, or false if rejection sampling exceeded its cap (both outputs are then zero)
 */
bool mlkem768_keygen(const uint8_t d[MLKEM768_SEED_BYTES], const uint8_t z[MLKEM768_SEED_BYTES],
                     uint8_t ek[MLKEM768_EK_BYTES], uint8_t dk[MLKEM768_DK_BYTES]);

/**
 * ML-KEM.Encaps_internal (Algorithm 17), after the encapsulation key check
 * of §7.2: the shared secret and the ciphertext that carries it.
 *
 * @param ek  the other side's encapsulation key
 * @param m   32 random bytes
 * @param ct  receives the ciphertext
 * @param ss  receives the shared secret
 * @return true, or false if ek has a coefficient out of range (§7.2) or sampling exceeded its cap;
 *         the outputs are then zero
 */
bool mlkem768_encaps(const uint8_t ek[MLKEM768_EK_BYTES], const uint8_t m[MLKEM768_SEED_BYTES],
                     uint8_t ct[MLKEM768_CT_BYTES], uint8_t ss[MLKEM768_SS_BYTES]);

/**
 * ML-KEM.Decaps_internal (Algorithm 18), after the decapsulation key check
 * of §7.3: the shared secret for a ciphertext.  A ciphertext that was not
 * produced for this key yields a secret that looks random to the sender
 * (implicit rejection) rather than an error, so the caller cannot tell a
 * forgery from a valid ciphertext here; the protocol's authentication does.
 *
 * @param dk  own decapsulation key
 * @param ct  the received ciphertext
 * @param ss  receives the shared secret
 * @return true, or false if dk is corrupt (its stored hash does not match its ek, §7.3) or
 *         sampling exceeded its cap; ss is then zero
 */
bool mlkem768_decaps(const uint8_t dk[MLKEM768_DK_BYTES], const uint8_t ct[MLKEM768_CT_BYTES],
                     uint8_t ss[MLKEM768_SS_BYTES]);

#endif /* MLKEM768_H */
