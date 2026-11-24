/*
 * common.c -- the parts of platform.h that Linux and macOS share.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/random.h>
#include <unistd.h>

#include "platform.h"

int platform_random(uint8_t *out, size_t length)
{
    /* getentropy() fills at most 256 bytes per call, on both systems. */
    while (length > 0) {
        size_t piece = length > 256 ? 256 : length;
        if (getentropy(out, piece) != 0) {
            return errno;
        }
        out += piece;
        length -= piece;
    }
    return 0;
}
