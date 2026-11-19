/*
 * session.c -- see session.h.  Each function is a few lines of the Python
 * reference (make_peer, derive_psk, derive_identity, derive_root, packet_key)
 * made explicit; the derivations themselves are in the primitives' kdf.
 */

#include <stdio.h>
#include <string.h>

#include "bytes.h"
#include "kdf.h"
#include "session.h"
#include "x25519.h"

const char *role_name(role_t role)
{
    return role == ROLE_ENCLAVE ? "enclave" : "external";
}

const char *mode_name(link_mode_t mode)
{
    return mode == MODE_PQ ? "pq" : "classical";
}

void session_identity(const uint8_t *passphrase, size_t length, role_t role, identity_t *id)
{
    /* psk = derive_psk(secret); own (sk, pk) = derive_identity(secret, role); the peer's likewise;
     * static_ss = X25519(own sk, peer pk).  The peer's secret key is derived only because the
     * derivation yields both halves; it is wiped at once. */
    const char *own  = role_name(role);
    const char *peer = role_name(role == ROLE_ENCLAVE ? ROLE_EXTERNAL : ROLE_ENCLAVE);
    uint8_t own_pk[32], peer_sk[32];

    kdf_demo_psk(passphrase, length, id->psk);
    kdf_demo_x25519_identity(passphrase, length, (const uint8_t *)own, strlen(own), id->own_sk, own_pk);
    kdf_demo_x25519_identity(passphrase, length, (const uint8_t *)peer, strlen(peer), peer_sk, id->peer_pk);
    x25519(id->static_ss, id->own_sk, id->peer_pk);

    secure_zero(peer_sk, sizeof peer_sk);
}

/**
 * Finds the line "name value" in a key file's text.  Only a line that starts
 * with the name counts, so a comment that mentions it does not.
 *
 * @return true if present; `value` and `len` then give the value with
 *         trailing spaces and a carriage return trimmed
 */
static bool field_value(const char *text, const char *name, const char **value, size_t *len)
{
    size_t name_len = strlen(name);
    for (const char *line = text; *line != '\0'; ) {
        const char *end = strchr(line, '\n');
        size_t      n   = end != NULL ? (size_t)(end - line) : strlen(line);
        if (n > name_len && strncmp(line, name, name_len) == 0 && line[name_len] == ' ') {
            *value = line + name_len + 1;
            *len   = n - name_len - 1;
            while (*len > 0 && ((*value)[*len - 1] == ' ' || (*value)[*len - 1] == '\r')) {
                (*len)--;
            }
            return true;
        }
        line += n + (end != NULL);
    }
    return false;
}

/** Finds "name <64 hex>" in a key file's text and decodes it.  @return true if present and well formed */
static bool key_field(const char *text, const char *name, uint8_t out[32])
{
    const char *hex;
    size_t      n;
    if (!field_value(text, name, &hex, &n) || n != 64) {
        return false;
    }
    for (size_t i = 0; i < 32; i++) {
        unsigned v = 0;
        for (int h = 0; h < 2; h++) {
            char     c = hex[2 * i + (size_t)h];
            unsigned d = (c >= '0' && c <= '9') ? (unsigned)(c - '0')
                       : (c >= 'a' && c <= 'f') ? (unsigned)(c - 'a' + 10)
                       : (c >= 'A' && c <= 'F') ? (unsigned)(c - 'A' + 10) : 16u;
            if (d > 15) {
                return false;
            }
            v = v * 16 + d;
        }
        out[i] = (uint8_t)v;
    }
    return true;
}

/** Reads a small text file into buf (NUL-terminated).  @return true on success */
static bool read_text(const char *path, char *buf, size_t size)
{
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        perror(path);
        return false;
    }
    size_t n = fread(buf, 1, size - 1, f);
    bool   too_long = !feof(f);
    fclose(f);
    buf[n] = '\0';
    if (too_long) {
        fprintf(stderr, "%s: longer than a key file can be\n", path);
        return false;
    }
    return true;
}

bool session_load_keys(const char *key_file, const char *share_file, role_t role, identity_t *id)
{
    char    key_text[2048], share_text[1024];
    uint8_t share_a[32], share_b[32];
    bool    ok = false;

    secure_zero(id, sizeof *id);
    if (!read_text(key_file, key_text, sizeof key_text) || !read_text(share_file, share_text, sizeof share_text)) {
        goto done;
    }
    const char *file_role;
    size_t      file_role_len;
    const char *want_role = role_name(role);
    if (!field_value(key_text, "role", &file_role, &file_role_len) || file_role_len != strlen(want_role) ||
        strncmp(file_role, want_role, file_role_len) != 0) {
        fprintf(stderr, "%s: not a key file for the %s\n", key_file, want_role);
        goto done;
    }
    if (!key_field(key_text, "secret-key", id->own_sk) || !key_field(key_text, "peer-public-key", id->peer_pk) ||
        !key_field(key_text, "psk-share-a", share_a)) {
        fprintf(stderr, "%s: needs secret-key, peer-public-key and psk-share-a lines of 64 hex digits\n", key_file);
        goto done;
    }
    if (!key_field(share_text, "psk-share-b", share_b)) {
        fprintf(stderr, "%s: needs a psk-share-b line of 64 hex digits\n", share_file);
        goto done;
    }
    kdf_psk_from_shares(share_a, share_b, id->psk);
    x25519(id->static_ss, id->own_sk, id->peer_pk);
    if (ct_equal(id->static_ss, ZERO32, 32)) {
        fprintf(stderr, "%s: the peer public key is a low-order point\n", key_file);
        goto done;
    }
    ok = true;
done:
    secure_zero(key_text, sizeof key_text);
    secure_zero(share_text, sizeof share_text);
    secure_zero(share_a, sizeof share_a);
    secure_zero(share_b, sizeof share_b);
    if (!ok) {
        secure_zero(id, sizeof *id);
    }
    return ok;
}

void run_keys_derive(const uint8_t psk[32], const uint8_t static_ss[32], const uint8_t run_id[RUN_ID_BYTES],
                     run_keys_t *keys)
{
    memcpy(keys->run_id, run_id, RUN_ID_BYTES);
    kdf_root(psk, run_id, static_ss, keys->root);
    kdf_packet_key(keys->root, ZERO32, keys->K0);
}

const channel_t *channel_for(role_t role, bool sending)
{
    bool forward = (role == ROLE_EXTERNAL) == sending;    /* the external sends forward; the enclave receives it */
    return forward ? &CHANNEL_FORWARD : &CHANNEL_BACKWARD;
}

unsigned channel_key_rows(const channel_t *channel, link_mode_t mode)
{
    return mode == MODE_PQ ? channel->key_rows_pq : channel->key_rows_classical;
}
