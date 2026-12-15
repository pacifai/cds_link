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
#include <sys/types.h>
#include <string.h>
#include <unistd.h>

#include "bytes.h"
#include "fw.h"
#include "mlkem1024.h"
#include "x25519.h"

/*
 * A key file being written.  Not stdio: its buffer would leave secret hex in the heap.  Lines are
 * formatted into `buffer`, on the stack of the caller, and written out with write().
 */
typedef struct {
    int     fd;
    bool    ok;
    size_t  used;
    char    buffer[256];
} keygen_file_t;

/**
 * Writes out what is buffered and empties the buffer.  After a write error nothing more is written
 * and `ok` stays false.
 *
 * @param f  the file
 */
static inline void keygen_flush(keygen_file_t *f)
{
    for (size_t done = 0; f->ok && done < f->used; ) {
        ssize_t n = write(f->fd, f->buffer + done, f->used - done);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        f->ok = n > 0;
        done += n > 0 ? (size_t)n : 0;
    }
    f->used = 0;
}

/**
 * Appends one character, flushing first if the buffer is full.
 *
 * @param f  the file
 * @param c  the character
 */
static inline void keygen_char(keygen_file_t *f, char c)
{
    if (f->used == sizeof f->buffer) {
        keygen_flush(f);
    }
    f->buffer[f->used++] = c;
}

/**
 * Appends a string.
 *
 * @param f     the file
 * @param text  the string, NUL-terminated
 */
static inline void keygen_text(keygen_file_t *f, const char *text)
{
    for (; *text != '\0'; text++) {
        keygen_char(f, *text);
    }
}

/**
 * Appends a line "name hex", the value in lowercase hex.
 *
 * @param f       the file
 * @param name    the field name
 * @param value   the bytes
 * @param length  how many
 */
static inline void keygen_hex_line(keygen_file_t *f, const char *name, const uint8_t *value, size_t length)
{
    static const char HEX[] = "0123456789abcdef";
    keygen_text(f, name);
    keygen_text(f, " ");
    for (size_t i = 0; i < length; i++) {
        keygen_char(f, HEX[value[i] >> 4]);
        keygen_char(f, HEX[value[i] & 15]);
    }
    keygen_text(f, "\n");
}

/**
 * Creates a key file that must not exist yet, readable and writable by its owner only (0600, no
 * symbolic link followed).  Prints the reason to stderr if it cannot.
 *
 * @param f          receives the open file
 * @param directory  where
 * @param name       the file name
 * @param path       receives directory/name
 * @return true if the file was created
 */
static inline bool keygen_create(keygen_file_t *f, const char *directory, const char *name, char path[1024])
{
    int n = snprintf(path, 1024, "%s/%s", directory, name);
    memset(f, 0, sizeof *f);
    f->fd = -1;
    if (n < 0 || n >= 1024) {
        fprintf(stderr, "%s/%s: path too long\n", directory, name);   /* not a key file under a cut-off name */
        return false;
    }
    f->fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (f->fd < 0) {
        if (errno == EEXIST) {
            fprintf(stderr, "%s: already exists, and key files are never overwritten\n", path);
        } else {
            perror(path);
        }
        return false;
    }
    f->ok = true;
    return true;
}

/**
 * Writes out what is buffered, syncs the file to disk, closes it and wipes `f`.  Prints a message to
 * stderr on failure.
 *
 * @param f     the file
 * @param path  its path, for the message
 * @return true if every step succeeded
 */
static inline bool keygen_close(keygen_file_t *f, const char *path)
{
    keygen_flush(f);
    bool ok = f->ok && fsync(f->fd) == 0;
    ok = close(f->fd) == 0 && ok;
    if (!ok) {
        fprintf(stderr, "%s: could not be written\n", path);
    }
    secure_zero(f, sizeof *f);
    return ok;
}

/**
 * Syncs a directory, so that the new files' names are on disk as well as their contents.
 *
 * @param directory  the directory
 * @return true on success; otherwise the error is printed to stderr
 */
static inline bool keygen_sync_directory(const char *directory)
{
    int  fd = open(directory, O_RDONLY);
    bool ok = fd >= 0 && fsync(fd) == 0;
    if (fd >= 0) {
        close(fd);
    }
    if (!ok) {
        perror(directory);
    }
    return ok;
}

/**
 * Generates a guard pair's secrets and writes host.key, accelerator.key and psk-share-b.key into a
 * directory that does not hold them yet.  If any step fails, the files this call created are removed.
 *
 * @param directory       where; it must exist
 * @param random          the source of randomness
 * @param random_context  passed to it
 * @return true if all three were written and synced to disk
 */
static inline bool guard_keygen(const char *directory, fw_random_fn random, void *random_context)
{
    static const char *const NAMES[3] = { "host.key", "accelerator.key", "psk-share-b.key" };
    static const char *const ROLES[2] = { "host", "accelerator" };
    static uint8_t ek[2][MLKEM1024_EK_BYTES], dk[2][MLKEM1024_DK_BYTES];
    uint8_t        sk[2][32], pk[2][32], seeds[2][32], share_a[32], share_b[32], pair[32], storage[32];
    char           paths[3][1024];
    keygen_file_t  f;
    int            created = 0;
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
    for (int i = 0; i < 3 && ok; i++) {
        ok = keygen_create(&f, directory, NAMES[i], paths[i]);
        if (!ok) {
            break;
        }
        created++;
        if (i < 2) {
            keygen_text(&f, "# cds_link guard key file for the ");
            keygen_text(&f, ROLES[i]);
            keygen_text(&f, " guard: keep secret (mode 0600)\nrole ");
            keygen_text(&f, ROLES[i]);
            keygen_text(&f, "\n");
            keygen_hex_line(&f, "secret-key", sk[i], 32);
            keygen_hex_line(&f, "peer-public-key", pk[1 - i], 32);
            keygen_hex_line(&f, "kem-secret-key", dk[i], MLKEM1024_DK_BYTES);
            keygen_hex_line(&f, "peer-kem-public-key", ek[1 - i], MLKEM1024_EK_BYTES);
            keygen_hex_line(&f, "pair-secret", pair, 32);
            keygen_hex_line(&f, "psk-share-a", share_a, 32);
            if (i == 1) {
                keygen_hex_line(&f, "storage-key", storage, 32);
            }
        } else {
            keygen_text(&f, "# second PSK share: install on both guards, apart from the .key file\n");
            keygen_hex_line(&f, "psk-share-b", share_b, 32);
        }
        ok = keygen_close(&f, paths[i]);
    }
    ok = ok && keygen_sync_directory(directory);
    if (!ok) {
        for (int i = 0; i < created; i++) {
            unlink(paths[i]);                               /* only files this call created: O_EXCL */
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
