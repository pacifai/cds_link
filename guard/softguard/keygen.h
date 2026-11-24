/*
 * keygen.h -- makes the key files of a guard pair (SPEC/PROTOCOL-guard.md
 * section 2), in the format core/src/session.c loads:
 *
 *   host.key, accelerator.key (one per guard, mode 0600)      psk-share-b.key (kept elsewhere)
 *     role <host|accelerator>                                   psk-share-b <64 hex>
 *     secret-key <64 hex>                 X25519 identity
 *     peer-public-key <64 hex>
 *     kem-secret-key <6336 hex>           ML-KEM-1024 identity
 *     peer-kem-public-key <3136 hex>
 *     pair-secret <64 hex>                the same in both
 *     psk-share-a <64 hex>                the same in both
 *     storage-key <64 hex>                accelerator.key only: what sealed records are opened with
 *
 * tools/guard_keygen is this as a program; the tests use it too.
 */

#ifndef KEYGEN_H
#define KEYGEN_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "bytes.h"
#include "fw.h"
#include "mlkem1024.h"
#include "x25519.h"

static inline void keygen_hex_line(FILE *f, const char *name, const uint8_t *value, size_t length)
{
    fprintf(f, "%s ", name);
    for (size_t i = 0; i < length; i++) {
        fprintf(f, "%02x", value[i]);
    }
    fputc('\n', f);
}

/* Creates a file that must not exist yet, readable by its owner only. */
static inline FILE *keygen_create(const char *directory, const char *name)
{
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", directory, name);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        if (errno == EEXIST) {
            fprintf(stderr, "%s: already exists, and key files are never overwritten\n", path);
        } else {
            perror(path);
        }
        return NULL;
    }
    return fdopen(fd, "w");
}

/**
 * Writes host.key, accelerator.key and psk-share-b.key into a directory that does not hold them yet.
 *
 * @param directory       where; it must exist
 * @param random          the source of randomness
 * @param random_context  passed to it
 * @return true if all three were written
 */
static inline bool guard_keygen(const char *directory, fw_random_fn random, void *random_context)
{
    static const char *const ROLES[2] = { "host", "accelerator" };
    static uint8_t ek[2][MLKEM1024_EK_BYTES], dk[2][MLKEM1024_DK_BYTES];
    uint8_t        sk[2][32], pk[2][32], seeds[2][32], share_a[32], share_b[32], pair[32], storage[32];
    bool           ok = true;

    random(random_context, share_a, 32);
    random(random_context, share_b, 32);
    random(random_context, pair, 32);
    random(random_context, storage, 32);
    for (int r = 0; r < 2; r++) {
        random(random_context, sk[r], 32);
        x25519_base(pk[r], sk[r]);
        do {                                                /* the sampling cap fails about once in 2^261 */
            random(random_context, (uint8_t *)seeds, sizeof seeds);
        } while (!mlkem1024_keygen(seeds[0], seeds[1], ek[r], dk[r]));
    }
    for (int r = 0; r < 2 && ok; r++) {
        char name[32];
        snprintf(name, sizeof name, "%s.key", ROLES[r]);
        FILE *f = keygen_create(directory, name);
        ok = f != NULL;
        if (ok) {
            fprintf(f, "# cds_link guard key file for the %s guard: keep secret (mode 0600)\n", ROLES[r]);
            fprintf(f, "role %s\n", ROLES[r]);
            keygen_hex_line(f, "secret-key", sk[r], 32);
            keygen_hex_line(f, "peer-public-key", pk[1 - r], 32);
            keygen_hex_line(f, "kem-secret-key", dk[r], MLKEM1024_DK_BYTES);
            keygen_hex_line(f, "peer-kem-public-key", ek[1 - r], MLKEM1024_EK_BYTES);
            keygen_hex_line(f, "pair-secret", pair, 32);
            keygen_hex_line(f, "psk-share-a", share_a, 32);
            if (r == 1) {
                keygen_hex_line(f, "storage-key", storage, 32);
            }
            ok = fclose(f) == 0;
        }
    }
    if (ok) {
        FILE *f = keygen_create(directory, "psk-share-b.key");
        ok = f != NULL;
        if (ok) {
            fprintf(f, "# second PSK share: install on both guards, apart from the .key file\n");
            keygen_hex_line(f, "psk-share-b", share_b, 32);
            ok = fclose(f) == 0;
        }
    }
    secure_zero(sk, sizeof sk);
    secure_zero(dk, sizeof dk);
    secure_zero(seeds, sizeof seeds);
    secure_zero(share_a, sizeof share_a);
    secure_zero(share_b, sizeof share_b);
    secure_zero(pair, sizeof pair);
    secure_zero(storage, sizeof storage);
    return ok;
}

#endif /* KEYGEN_H */
