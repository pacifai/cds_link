/*
 * guard_keygen.c -- makes the key files of one guard pair.
 *
 *     guard_keygen DIRECTORY
 *
 * writes host.key, accelerator.key and psk-share-b.key into DIRECTORY, which
 * must exist and must not hold them yet (guard/softguard/keygen.h has the
 * format).  Install each .key file on its own guard, and psk-share-b.key on
 * both, somewhere other than the .key file: one leaked location then gives
 * no pre-shared key.  Then:
 *
 *     softguard host        --key-file host.key        --share-file psk-share-b.key ...
 *     softguard accelerator --key-file accelerator.key --share-file psk-share-b.key ...
 *
 * Randomness is the operating system's (getentropy).  Built by guard/Makefile.
 */

#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <unistd.h>

#include "keygen.h"

static void os_random(void *context, uint8_t *out, size_t length)
{
    (void)context;
    while (length > 0) {
        size_t piece = length > 256 ? 256 : length;
        if (getentropy(out, piece) != 0) {
            perror("guard_keygen: getentropy");
            exit(1);
        }
        out    += piece;
        length -= piece;
    }
}

int main(int argc, char **argv)
{
    if (argc != 2 || argv[1][0] == '-') {
        fprintf(stderr, "usage: guard_keygen DIRECTORY\n"
                        "writes host.key, accelerator.key and psk-share-b.key into DIRECTORY (which must not hold them yet)\n");
        return 2;
    }
    if (!guard_keygen(argv[1], os_random, NULL)) {
        fprintf(stderr, "guard_keygen: no new key files were written (any it began are removed); try again\n");
        return 1;
    }
    printf("wrote %s/host.key, %s/accelerator.key and %s/psk-share-b.key\n", argv[1], argv[1], argv[1]);
    return 0;
}
