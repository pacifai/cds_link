/*
 * session.c -- see session.h.  Each function is a few lines of the Python
 * reference (make_peer, derive_psk, derive_identity, derive_root, packet_key)
 * made explicit; the derivations themselves are in the primitives' kdf.
 */

#define _POSIX_C_SOURCE 200809L   /* fileno(), fstat() */

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "bytes.h"
#include "kdf.h"
#include "session.h"
#include "x25519.h"

const char *role_name(role_t role)
{
    switch (role) {
    case ROLE_ENCLAVE:     return "enclave";
    case ROLE_EXTERNAL:    return "external";
    case ROLE_HOST:        return "host";
    default:               return "accelerator";
    }
}

role_t role_peer(role_t role)
{
    switch (role) {
    case ROLE_ENCLAVE:     return ROLE_EXTERNAL;
    case ROLE_EXTERNAL:    return ROLE_ENCLAVE;
    case ROLE_HOST:        return ROLE_ACCELERATOR;
    default:               return ROLE_HOST;
    }
}

const char *mode_name(link_mode_t mode)
{
    return mode == MODE_PQ1024 ? "pq1024" : mode == MODE_PQ ? "pq" : "classical";
}

/* The sizes of the static ML-KEM keys of a quantum-safe mode, and where the ek sits inside the dk. */
static size_t kem_dk_bytes(link_mode_t mode) { return mode == MODE_PQ1024 ? MLKEM1024_DK_BYTES : MLKEM768_DK_BYTES; }
static size_t kem_ek_bytes(link_mode_t mode) { return mode == MODE_PQ1024 ? MLKEM1024_EK_BYTES : MLKEM768_EK_BYTES; }

/** Every long-term secret of one guard role from a passphrase, under the version-10 names. */
static bool session_identity_v10(const uint8_t *passphrase, size_t length, role_t role, identity_t *id)
{
    const char    *own  = role_name(role);
    const char    *peer = role_name(role_peer(role));
    uint8_t        own_pk[32], peer_sk[32], pair[32];
    static uint8_t scratch_ek[MLKEM1024_EK_BYTES], scratch_dk[MLKEM1024_DK_BYTES];   /* the halves not kept */

    secure_zero(id, sizeof *id);
    kdf10_demo_psk(passphrase, length, id->psk);
    /* The identity derivations refuse a label over KDF_ROLE_BYTES_MAX; the role names are far shorter. */
    bool ok = kdf10_demo_x25519_identity(passphrase, length, (const uint8_t *)own, strlen(own), id->ex.own_sk, own_pk)
           && kdf10_demo_x25519_identity(passphrase, length, (const uint8_t *)peer, strlen(peer), peer_sk,
                                         id->ex.peer_pk);
    x25519(id->static_ss, id->ex.own_sk, id->ex.peer_pk);
    kdf10_demo_pair_secret(passphrase, length, pair);
    kdf10_static_secret(id->static_ss, pair, id->static_ss);
    ok = ok && kdf10_demo_mlkem_identity(passphrase, length, (const uint8_t *)own, strlen(own), scratch_ek,
                                        id->ex.own_kem_dk)
           && kdf10_demo_mlkem_identity(passphrase, length, (const uint8_t *)peer, strlen(peer), id->ex.peer_kem_ek,
                                        scratch_dk);
    secure_zero(pair, sizeof pair);
    secure_zero(peer_sk, sizeof peer_sk);
    secure_zero(scratch_dk, sizeof scratch_dk);
    if (!ok) {
        secure_zero(id, sizeof *id);
    }
    return ok;
}

bool session_identity(const uint8_t *passphrase, size_t length, role_t role, link_mode_t mode, identity_t *id)
{
    /* psk = derive_psk(secret); own (sk, pk) = derive_identity(secret, role); the peer's likewise;
     * static_ss = X25519(own sk, peer pk).  The peer's secret keys are derived only because the
     * derivation yields both halves; they are wiped at once. */
    if (mode == MODE_PQ1024) {
        return session_identity_v10(passphrase, length, role, id);
    }
    const char    *own  = role_name(role);
    const char    *peer = role_name(role_peer(role));
    uint8_t        own_pk[32], peer_sk[32];
    static uint8_t scratch_ek[MLKEM768_EK_BYTES], scratch_dk[MLKEM768_DK_BYTES];   /* the halves not kept */

    secure_zero(id, sizeof *id);
    kdf_demo_psk(passphrase, length, id->psk);
    /* The identity derivations refuse a label over KDF_ROLE_BYTES_MAX; the role names are far shorter. */
    bool ok = kdf_demo_x25519_identity(passphrase, length, (const uint8_t *)own, strlen(own), id->ex.own_sk, own_pk)
           && kdf_demo_x25519_identity(passphrase, length, (const uint8_t *)peer, strlen(peer), peer_sk, id->ex.peer_pk);
    x25519(id->static_ss, id->ex.own_sk, id->ex.peer_pk);
    ok = ok && kdf_demo_mlkem_identity(passphrase, length, (const uint8_t *)own, strlen(own), scratch_ek,
                                      id->ex.own_kem_dk)
           && kdf_demo_mlkem_identity(passphrase, length, (const uint8_t *)peer, strlen(peer), id->ex.peer_kem_ek,
                                      scratch_dk);

    if (mode == MODE_PQ) {
        uint8_t pair[32];
        kdf_demo_pair_secret(passphrase, length, pair);
        kdf_pq_static_secret(id->static_ss, pair, id->static_ss);
        secure_zero(pair, sizeof pair);
    }

    secure_zero(peer_sk, sizeof peer_sk);
    secure_zero(scratch_dk, sizeof scratch_dk);
    if (!ok) {
        secure_zero(id, sizeof *id);
    }
    return ok;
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

/** Finds "name <2 * bytes hex digits>" in a key file's text and decodes it.  @return true if present and well formed */
static bool hex_field(const char *text, const char *name, uint8_t *out, size_t bytes)
{
    const char *hex;
    size_t      n;
    if (!field_value(text, name, &hex, &n) || n != 2 * bytes) {
        return false;
    }
    for (size_t i = 0; i < bytes; i++) {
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

/** Finds "name <64 hex>": a 32-byte key. */
static bool key_field(const char *text, const char *name, uint8_t out[32])
{
    return hex_field(text, name, out, 32);
}

/**
 * Checks the static ML-KEM keys of a key file: this end's dk must decapsulate
 * what is encapsulated to the ek inside it (so it is whole and its hash
 * check passes), and the peer's ek must be a valid encapsulation key.
 */
static bool kem_keys_work(link_mode_t mode, const exchange_identity_t *ex)
{
    static const uint8_t m[MLKEM768_SEED_BYTES] = { 1 };
    uint8_t ct[MLKEM1024_CT_BYTES], ss1[MLKEM768_SS_BYTES], ss2[MLKEM768_SS_BYTES];
    bool    own, peer;
    if (mode == MODE_PQ1024) {
        enum { DK_EK_OFFSET = 1536 };                                /* dk = dk_PKE || ek || H(ek) || z */
        own = mlkem1024_encaps(ex->own_kem_dk + DK_EK_OFFSET, m, ct, ss1) && mlkem1024_decaps(ex->own_kem_dk, ct, ss2)
           && ct_equal(ss1, ss2, sizeof ss1);
        peer = mlkem1024_encaps(ex->peer_kem_ek, m, ct, ss1);
    } else {
        enum { DK_EK_OFFSET = 1152 };
        own = mlkem768_encaps(ex->own_kem_dk + DK_EK_OFFSET, m, ct, ss1) && mlkem768_decaps(ex->own_kem_dk, ct, ss2)
           && ct_equal(ss1, ss2, sizeof ss1);
        peer = mlkem768_encaps(ex->peer_kem_ek, m, ct, ss1);
    }
    secure_zero(ss1, sizeof ss1);
    secure_zero(ss2, sizeof ss2);
    return own && peer;
}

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
    static char key_text[16384];                 /* a pq key file is about 7.5 KB, a pq1024 one 10 KB: off the stack */
    bool        pq = mode == MODE_PQ || mode == MODE_PQ1024;
    char        share_text[1024];
    uint8_t     share_a[32], share_b[32], pair[32];
    bool        ok = false;

    secure_zero(id, sizeof *id);
    if (!read_text(key_file, key_text, sizeof key_text) || !read_text(share_file, share_text, sizeof share_text)) {
        goto done;
    }
    const char *file_role;
    size_t      file_role_len;
    const char *want_role = role_name(role);
    if (!field_value(key_text, "role", &file_role, &file_role_len)) {
        fprintf(stderr, "%s: not a key file for the %s (no role line)\n", key_file, want_role);
        goto done;
    }
    if (file_role_len != strlen(want_role) || strncmp(file_role, want_role, file_role_len) != 0) {
        fprintf(stderr, "%s: a key file for the %.*s, not for the %s\n", key_file, (int)file_role_len, file_role,
                want_role);
        goto done;
    }
    if (!key_field(key_text, "secret-key", id->ex.own_sk) || !key_field(key_text, "peer-public-key", id->ex.peer_pk) ||
        !key_field(key_text, "psk-share-a", share_a)) {
        fprintf(stderr, "%s: needs secret-key, peer-public-key and psk-share-a lines of 64 hex digits\n", key_file);
        goto done;
    }
    if (!key_field(share_text, "psk-share-b", share_b)) {
        fprintf(stderr, "%s: needs a psk-share-b line of 64 hex digits\n", share_file);
        goto done;
    }
    if (pq) {
        /* Name the line that is missing or of the wrong length: a key file made for the other link, or by an
         * older tool, has the X25519 lines but not these, or ML-KEM keys of the other size. */
        const char *bad    = NULL;
        size_t      digits = 0;
        if (!hex_field(key_text, "kem-secret-key", id->ex.own_kem_dk, kem_dk_bytes(mode))) {
            bad    = "kem-secret-key";
            digits = 2 * kem_dk_bytes(mode);
        } else if (!hex_field(key_text, "peer-kem-public-key", id->ex.peer_kem_ek, kem_ek_bytes(mode))) {
            bad    = "peer-kem-public-key";
            digits = 2 * kem_ek_bytes(mode);
        } else if (!key_field(key_text, "pair-secret", pair)) {
            bad    = "pair-secret";
            digits = 64;
        }
        if (bad != NULL) {
            fprintf(stderr, "%s: no %s line of %zu hex digits, which %s needs; make the key files with %s\n",
                    key_file, bad, digits,
                    mode == MODE_PQ1024 ? "the guard (ML-KEM-1024)" : "the edge link's quantum-safe mode (ML-KEM-768)",
                    mode == MODE_PQ1024 ? "tools/guard_keygen" : "ref_python/secure_link.py --keygen");
            goto done;
        }
        if (!kem_keys_work(mode, &id->ex)) {
            fprintf(stderr, "%s: an ML-KEM key is malformed (this end's does not decapsulate, or the peer's is "
                            "not a valid encapsulation key)\n", key_file);
            goto done;
        }
    }
    if (mode == MODE_PQ1024) {
        kdf10_psk_from_shares(share_a, share_b, id->psk);
    } else {
        kdf_psk_from_shares(share_a, share_b, id->psk);
    }
    x25519(id->static_ss, id->ex.own_sk, id->ex.peer_pk);
    if (ct_equal(id->static_ss, ZERO32, 32)) {
        fprintf(stderr, "%s: the peer public key is a low-order point\n", key_file);
        goto done;
    }
    if (mode == MODE_PQ1024) {
        kdf10_static_secret(id->static_ss, pair, id->static_ss);
    } else if (mode == MODE_PQ) {
        kdf_pq_static_secret(id->static_ss, pair, id->static_ss);   /* nothing public determines it */
    }
    ok = true;
done:
    secure_zero(key_text, sizeof key_text);
    secure_zero(share_text, sizeof share_text);
    secure_zero(share_a, sizeof share_a);
    secure_zero(share_b, sizeof share_b);
    secure_zero(pair, sizeof pair);
    if (!ok) {
        secure_zero(id, sizeof *id);
    }
    return ok;
}

bool session_read_key_field(const char *key_file, const char *name, uint8_t out[32])
{
    static char key_text[16384];
    bool ok = read_text(key_file, key_text, sizeof key_text) && key_field(key_text, name, out);
    secure_zero(key_text, sizeof key_text);
    if (!ok) {
        secure_zero(out, 32);
    }
    return ok;
}

void run_keys_derive(const uint8_t psk[32], const uint8_t static_ss[32], const uint8_t run_id[KDF_RUN_ID_BYTES],
                     run_keys_t *keys)
{
    memcpy(keys->run_id, run_id, KDF_RUN_ID_BYTES);
    kdf_root(psk, run_id, static_ss, keys->root);
    kdf_packet_key(keys->root, ZERO32, keys->K0);
}
