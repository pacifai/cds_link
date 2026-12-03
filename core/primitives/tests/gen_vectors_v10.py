#!/usr/bin/env python3
"""gen_vectors_v10.py -- expected values for the primitives added for protocol version 10.

    python3 -I gen_vectors_v10.py PATH/TO/ref_python vectors/ [PATH/TO/acvp-json-dir]

Writes into vectors/:

    aes256gcm_vectors.h    AES-256 and AES-256-GCM from the `cryptography` package (OpenSSL)
    mlkem1024_vectors.h    ML-KEM-1024 from kyber-py's seeded internal forms
    kdf10_vectors.h        the version-10 key derivations, from ref_python/guard_ref.py
    exchange10_vectors.h   the version-10 era exchange (X25519 + ML-KEM-1024), from ref_python/guard_ref.py
    cell_vectors.h         sealed cells, packing, sealed records (SEAL-1) and a policy, from ref_python/guard_ref.py

Exits with an error, writing none of the last three, if ref_python/guard_ref.py cannot be imported.
    mlkem1024_acvp.h       NIST ACVP vectors, only if the third argument names a directory holding
                           ML-KEM-keyGen-FIPS203.json and ML-KEM-encapDecap-FIPS203.json
                           (internalProjection.json of each, from github.com/usnistgov/ACVP-Server)

The values come from code that shares nothing with src/: OpenSSL through `cryptography`,
kyber-py, and NIST's own files.  Needs cryptography and kyber-py (written against 1.2.0).
"""
import hashlib
import json
import os
import sys

if len(sys.argv) < 3:
    sys.exit(__doc__)
REF, OUT = sys.argv[1], sys.argv[2]
ACVP = sys.argv[3] if len(sys.argv) > 3 else None
ACVP_COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"   # the commit mlkem768_acvp.h was taken from
sys.path.insert(0, REF)

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes   # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM                  # noqa: E402
from kyber_py.ml_kem import ML_KEM_1024 as KEM                                  # noqa: E402


def pattern(length, seed):
    """fill_pattern of tests/test_main.h: the same bytes the C tests make for themselves."""
    return bytes((seed * 131 + i * 7 + (i * i) // 3) & 0xFF for i in range(length))


def c_array(name, data):
    rows = [", ".join(f"0x{b:02x}" for b in data[i:i + 16]) for i in range(0, len(data), 16)]
    return f"static const uint8_t {name}[{len(data)}] = {{\n    " + ",\n    ".join(rows) + "\n};\n"


def write(name, guard, what, body):
    path = os.path.join(OUT, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"/*\n * {name} -- {what}\n * Written by tests/gen_vectors_v10.py; do not edit.\n */\n\n")
        f.write(f"#ifndef {guard}\n#define {guard}\n\n#include <stdint.h>\n\n")
        f.write(body)
        f.write(f"\n#endif /* {guard} */\n")
    print("wrote", path)


# ---------------------------------------------------------------------------- AES-256-GCM
def aes_vectors():
    out = []
    key = bytes(range(32))
    block = bytes.fromhex("00112233445566778899aabbccddeeff")          # FIPS 197 appendix C.3
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    out.append("/* FIPS 197 appendix C.3: AES-256, key 00..1f, one block. */\n")
    out.append(c_array("AESV_BLOCK_KEY", key) + c_array("AESV_BLOCK_PT", block)
               + c_array("AESV_BLOCK_CT", enc.update(block) + enc.finalize()))
    cases = [                                                          # (key seed, nonce seed, aad length, plaintext length)
        (0, 0, 0, 0), (0, 0, 0, 16),                                    # the GCM specification's test cases 13 and 14
        (1, 2, 0, 1), (3, 4, 12, 15), (5, 6, 12, 16), (7, 8, 13, 17), (9, 10, 20, 64), (11, 12, 1, 255),
        (13, 14, 12, 4080), (15, 16, 33, 1000),
    ]
    out.append(f"\nenum {{ AESV_GCM_CASES = {len(cases)} }};\n\n")
    rows = []
    for i, (ks, ns, alen, plen) in enumerate(cases):
        key = bytes(32) if ks == 0 else pattern(32, ks)
        nonce = bytes(12) if ns == 0 else pattern(12, ns)
        aad, pt = pattern(alen, 100 + i), (bytes(plen) if ks == 0 else pattern(plen, 200 + i))
        sealed = AESGCM(key).encrypt(nonce, pt, aad if alen else None)
        out.append(c_array(f"AESV_GCM_{i}_KEY", key) + c_array(f"AESV_GCM_{i}_NONCE", nonce))
        out.append(c_array(f"AESV_GCM_{i}_AAD", aad or b"\0") + c_array(f"AESV_GCM_{i}_PT", pt or b"\0"))
        out.append(c_array(f"AESV_GCM_{i}_SEALED", sealed))            # ciphertext || 16-byte tag
        rows.append(f"    {{ AESV_GCM_{i}_KEY, AESV_GCM_{i}_NONCE, AESV_GCM_{i}_AAD, {alen}, AESV_GCM_{i}_PT, {plen}, AESV_GCM_{i}_SEALED }}")
    out.append("\nstatic const struct { const uint8_t *key, *nonce, *aad; unsigned aad_len; const uint8_t *pt; "
               "unsigned pt_len; const uint8_t *sealed; } AESV_GCM[AESV_GCM_CASES] = {\n" + ",\n".join(rows) + "\n};\n")
    write("aes256gcm_vectors.h", "AES256GCM_VECTORS_H",
          "AES-256 and AES-256-GCM expected values from the `cryptography` package (OpenSSL).", "".join(out))


# ---------------------------------------------------------------------------- ML-KEM-1024 (kyber-py)
def mlkem_vectors():
    d, z, m = pattern(32, 41), pattern(32, 42), pattern(32, 43)
    ek, dk = KEM._keygen_internal(d, z)
    ss, ct = KEM._encaps_internal(ek, m)                              # kyber-py returns (K, c)
    bad = bytearray(ct)
    bad[700] ^= 0x10
    ss_bad = KEM._decaps_internal(dk, bytes(bad))
    body = "".join(c_array(n, v) for n, v in [
        ("PYV_MLKEM1024_D", d), ("PYV_MLKEM1024_Z", z), ("PYV_MLKEM1024_EK", ek), ("PYV_MLKEM1024_DK", dk),
        ("PYV_MLKEM1024_M", m), ("PYV_MLKEM1024_CT", ct), ("PYV_MLKEM1024_SS", ss),
        ("PYV_MLKEM1024_CT_BAD", bytes(bad)), ("PYV_MLKEM1024_SS_BAD", ss_bad)])
    # Many more seeds, by digest, so a wide comparison costs little space.
    n = 24
    rows = []
    for i in range(n):
        d, z, m = pattern(32, 500 + i), pattern(32, 600 + i), pattern(32, 700 + i)
        ek, dk = KEM._keygen_internal(d, z)
        ss, ct = KEM._encaps_internal(ek, m)
        digest = hashlib.sha256(ek + dk + ct + ss).digest()
        rows.append("    { " + ", ".join(f"0x{b:02x}" for b in digest) + " }")
    body += (f"\n/* SHA-256(ek || dk || ct || ss) for d, z, m = fill_pattern(32, 500 + i), (600 + i), (700 + i). */\n"
             f"enum {{ PYV_MLKEM1024_DIGESTS = {n} }};\n"
             f"static const uint8_t PYV_MLKEM1024_DIGEST[PYV_MLKEM1024_DIGESTS][32] = {{\n" + ",\n".join(rows) + "\n};\n")
    write("mlkem1024_vectors.h", "MLKEM1024_VECTORS_H",
          "ML-KEM-1024 expected values from kyber-py's seeded internal forms.", body)


# ---------------------------------------------------------------------------- ML-KEM-1024 (NIST ACVP)
def acvp_vectors():
    kg = json.load(open(os.path.join(ACVP, "ML-KEM-keyGen-FIPS203.json")))
    ed = json.load(open(os.path.join(ACVP, "ML-KEM-encapDecap-FIPS203.json")))

    def group(doc, **want):
        for g in doc["testGroups"]:
            if g["parameterSet"] == "ML-KEM-1024" and all(g.get(k) == v for k, v in want.items()):
                return g
        sys.exit(f"no ML-KEM-1024 group with {want}")

    def hexstr(name, value):
        lines = [value[i:i + 128] for i in range(0, len(value), 128)]
        return f"static const char {name}[] =\n" + "\n".join(f'    "{line}"' for line in lines) + ";\n"

    out = []
    g = group(kg)
    out.append(f"/* keyGen tgId {g['tgId']}: every case.  ek and dk are compared by SHA-256, computed here by Python. */\n")
    out.append(f"enum {{ ACVP1024_KEYGEN_CASES = {len(g['tests'])} }};\n")
    out.append("static const struct { int tc; const char *d, *z, *ek_sha256, *dk_sha256; } ACVP1024_KEYGEN[] = {\n")
    for t in g["tests"]:
        ekh = hashlib.sha256(bytes.fromhex(t["ek"])).hexdigest().upper()
        dkh = hashlib.sha256(bytes.fromhex(t["dk"])).hexdigest().upper()
        out.append(f'    {{ {t["tcId"]}, "{t["d"]}",\n      "{t["z"]}",\n      "{ekh}",\n      "{dkh}" }},\n')
    out.append("};\n\n")

    g = group(ed, function="encapsulation")
    cases = g["tests"][:5]
    out.append(f"/* encapsulation tgId {g['tgId']}: the first {len(cases)} cases, in full. */\n")
    out.append(f"enum {{ ACVP1024_ENCAPS_CASES = {len(cases)} }};\n")
    for i, t in enumerate(cases):
        out.append(f"/* tcId {t['tcId']} */\n" + hexstr(f"ACVP1024_ENCAPS_{i}_EK", t["ek"]) + hexstr(f"ACVP1024_ENCAPS_{i}_M", t["m"])
                   + hexstr(f"ACVP1024_ENCAPS_{i}_C", t["c"]) + hexstr(f"ACVP1024_ENCAPS_{i}_K", t["k"]))
    out.append("static const char *const ACVP1024_ENCAPS[ACVP1024_ENCAPS_CASES][4] = {\n" + "".join(
        f"    {{ ACVP1024_ENCAPS_{i}_EK, ACVP1024_ENCAPS_{i}_M, ACVP1024_ENCAPS_{i}_C, ACVP1024_ENCAPS_{i}_K }},\n"
        for i in range(len(cases))) + "};\n\n")

    g = group(ed, function="decapsulation")
    cases = g["tests"]
    out.append(f"/* decapsulation tgId {g['tgId']}: every case; some have modified ciphertexts (implicit rejection). */\n")
    out.append(f"enum {{ ACVP1024_DECAPS_CASES = {len(cases)} }};\n")
    for i, t in enumerate(cases):
        out.append(f"/* tcId {t['tcId']}: {t.get('reason', '')} */\n" + hexstr(f"ACVP1024_DECAPS_{i}_DK", t["dk"])
                   + hexstr(f"ACVP1024_DECAPS_{i}_C", t["c"]) + hexstr(f"ACVP1024_DECAPS_{i}_K", t["k"]))
    out.append("static const char *const ACVP1024_DECAPS[ACVP1024_DECAPS_CASES][3] = {\n" + "".join(
        f"    {{ ACVP1024_DECAPS_{i}_DK, ACVP1024_DECAPS_{i}_C, ACVP1024_DECAPS_{i}_K }},\n"
        for i in range(len(cases))) + "};\n\n")

    for fn, field, tag in (("encapsulationKeyCheck", "ek", "EK"), ("decapsulationKeyCheck", "dk", "DK")):
        g = group(ed, function=fn)
        cases = g["tests"]
        out.append(f"/* {fn} tgId {g['tgId']}: every case, with NIST's verdict. */\n")
        out.append(f"enum {{ ACVP1024_{tag}_CHECK_CASES = {len(cases)} }};\n")
        for i, t in enumerate(cases):
            out.append(f"/* tcId {t['tcId']}: {t.get('reason', '')} */\n" + hexstr(f"ACVP1024_{tag}_CHECK_{i}", t[field]))
        out.append(f"static const struct {{ const char *key; int valid; }} ACVP1024_{tag}_CHECK[ACVP1024_{tag}_CHECK_CASES] = {{\n"
                   + "".join(f"    {{ ACVP1024_{tag}_CHECK_{i}, {1 if t['testPassed'] else 0} }},\n" for i, t in enumerate(cases))
                   + "};\n\n")
    write("mlkem1024_acvp.h", "MLKEM1024_ACVP_H",
          "NIST ACVP vectors for ML-KEM-1024 (FIPS 203), independent of this library and of kyber-py.\n"
          " * Extracted from github.com/usnistgov/ACVP-Server, gen-val/json-files/ML-KEM-keyGen-FIPS203 and\n"
          f" * ML-KEM-encapDecap-FIPS203, internalProjection.json, at commit {ACVP_COMMIT[:12]}\n"
          f" * ({ACVP_COMMIT}), ML-KEM-1024 groups only.", "".join(out))


aes_vectors()
mlkem_vectors()
if ACVP:
    acvp_vectors()
try:
    import guard_ref                                                   # ref_python/guard_ref.py: the version-10 reference
except ImportError as e:
    # Not a note: a run that skipped these would leave the guard's vectors stale and still succeed.
    sys.exit(f"gen_vectors_v10.py: cannot import guard_ref from {REF} ({e}); kdf10, exchange10 and cell vectors not written")
guard_ref.write_vectors(OUT, write, c_array, pattern)
