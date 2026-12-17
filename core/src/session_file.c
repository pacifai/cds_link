/*
 * session_file.c -- the key files read from disk: the only file access in
 * core/.  See session.h.  The parsing and every check of the keys are in
 * session.c (session_parse_keys, session_parse_key_field), which a program
 * with no file system uses on text it holds: the FPGA's engine firmware
 * (docs/FPGA-PLAN-edge.md).
 */

#define _POSIX_C_SOURCE 200809L   /* fileno(), fstat() */

#include <stdio.h>
#include <sys/stat.h>

#include "bytes.h"
#include "session.h"

/**
 * Reads a small secret file (a key file or a share file) into buf,
 * NUL-terminated: up to size - 1 bytes.  A file that other users could read
 * or write is refused: the secrets in it may already have been read, and
 * using them would hide that.
 *
 * @return true on success; false after printing why
 */
static bool read_text(const char *path, char *buf, size_t size)
{
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        perror(path);
        return false;
    }
    struct stat st;
    if (fstat(fileno(f), &st) != 0) {
        perror(path);
        fclose(f);
        return false;
    }
    if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        fprintf(stderr, "%s: other users can read or write it (mode %04o); a file of secrets must be its owner's "
                        "alone: chmod 600 %s\n", path, (unsigned)(st.st_mode & 0777), path);
        fclose(f);
        return false;
    }
    size_t n        = fread(buf, 1, size - 1, f);
    bool   failed   = ferror(f) != 0;
    bool   too_long = !failed && n == size - 1 && fgetc(f) != EOF;   /* a file that fills buf exactly is whole */
    failed          = failed || ferror(f) != 0;
    fclose(f);
    buf[n] = '\0';
    if (failed) {
        fprintf(stderr, "%s: cannot be read\n", path);
        return false;
    }
    if (too_long) {
        fprintf(stderr, "%s: longer than %zu bytes, more than a key file can be\n", path, size - 1);
        return false;
    }
    return true;
}

bool session_load_keys(const char *key_file, const char *share_file, role_t role, link_mode_t mode, identity_t *id)
{
    static char key_text[SESSION_KEY_TEXT_BYTES];    /* a pq key file is about 7.5 KB, a pq1024 one 10 KB: off the stack */
    char        share_text[SESSION_SHARE_TEXT_BYTES];
    bool        ok = read_text(key_file, key_text, sizeof key_text) && read_text(share_file, share_text, sizeof share_text)
                     && session_parse_keys(key_text, share_text, key_file, share_file, role, mode, id);
    secure_zero(key_text, sizeof key_text);
    secure_zero(share_text, sizeof share_text);
    if (!ok) {
        secure_zero(id, sizeof *id);
    }
    return ok;
}

bool session_read_key_field(const char *key_file, const char *name, uint8_t out[32])
{
    static char key_text[SESSION_KEY_TEXT_BYTES];
    bool ok = read_text(key_file, key_text, sizeof key_text) && session_parse_key_field(key_text, name, out);
    secure_zero(key_text, sizeof key_text);
    if (!ok) {
        secure_zero(out, 32);
    }
    return ok;
}
