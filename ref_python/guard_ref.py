#!/usr/bin/env python3
"""guard_ref.py -- the Python reference for protocol version 10, the guard
(SPEC/PROTOCOL-guard.md): its key derivations, the era exchange with
ML-KEM-1024, the cell codec, the packing of TLPs into cells, sealed records
and the policy's canonical bytes.

It is the counterpart of secure_link.py for the edge link, and smaller: PCIe
already delivers in order and exactly once, so there is no repair code,
carousel or reorder window.  It shares no code with the C (core/, guard/);
the two are compared byte for byte through the test vectors it writes,

    python3 -I core/primitives/tests/gen_vectors_v10.py ref_python core/primitives/tests/vectors

which the C tests read (core/primitives/tests/test_kdf.c, guard/tests/).

    python3 guard_ref.py selftest      runs the checks at the end of this file

Needs cryptography and kyber-py (written against 1.2.0).  Every function
that needs randomness takes it as seeds, as the C does.
"""
import hashlib
import hmac
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from kyber_py.ml_kem import ML_KEM_1024 as KEM

ZERO32 = bytes(32)

# ----------------------------------------------------------------------------- sizes (guard_constants.h)
VERSION = 10
CELL_TLP_HEADER, CELL_SEALED, CELL_TAG, CELL_HEADER = 12, 4096, 16, 4
CELL_BODY = CELL_SEALED - CELL_TAG - CELL_HEADER           # 4076
CELL_WIRE = CELL_TLP_HEADER + CELL_SEALED                  # 4108
CELL_DATA, CELL_CTRL, CELL_FILL = 0, 1, 2
CELL_NO_TLP = 1023
FLAG_EPOCH, FLAG_DIRECTION, FLAG_HELLO = 1, 2, 4
CTRL_EK, CTRL_CT, CTRL_READY, CTRL_POLICY = 1, 2, 3, 4
ROLE_HOST, ROLE_ACCELERATOR = 1, 2
KEM_EK, KEM_DK, KEM_CT = 1568, 3168, 1568
EK_BYTES = 32 + KEM_EK + KEM_CT                            # 3168
CT_BYTES = 32 + KEM_CT + KEM_CT                            # 3168
SEAL_RECORD, SEAL_CLEAR, SEAL_INNER, SEAL_DATA_MAX = 4096, 40, 4040, 4028
SEAL_EPOCH_SHIFT, SEAL_EPOCH_LABEL = 24, b"SEAL-1"
POLICY_ALLOW_ENTRIES = 8
TLP_MRD, TLP_MWR, TLP_IO, TLP_CFG, TLP_CPL, TLP_MSG, TLP_OTHER, TLP_ATOMIC = 1, 2, 4, 8, 16, 32, 64, 128


# ----------------------------------------------------------------------------- key derivations (kdf.c, kdf10_*)
def hkdf(salt, ikm, info, n=32):
    """HKDF-SHA-256 (RFC 5869)."""
    prk = hmac.new(salt if salt else bytes(32), ikm, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < n:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:n]


def x25519_public(sk):
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def x25519(sk, pk):
    """The shared secret, or None for a low-order point (the all-zero result)."""
    try:
        return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))
    except ValueError:
        return None


def psk_from_shares(share_a, share_b):
    return hkdf(b"", share_a + share_b, b"cds-link/v10 psk")


def static_secret(x25519_static, pair):
    return hkdf(b"", x25519_static + pair, b"cds-link/v10 static")


def run_id(host_nonce, accelerator_nonce):
    return host_nonce + accelerator_nonce


def root(psk, rid, static_ss, direction):
    """direction: 'h2a' (host to accelerator) or 'a2h'."""
    return hkdf(rid, psk + static_ss, b"cds-link/v10 root " + direction.encode())


def cell_key(root_d, S=ZERO32):
    """(key, salt) from a direction's root and an era secret; S = ZERO32 gives K0."""
    return hkdf(S, root_d, b"cds-link/v10 cell key"), hkdf(S, root_d, b"cds-link/v10 cell salt", 4)


def era_secret(ee, es, se, kem_ee, kem_es, kem_se):
    return hashlib.sha256(b"cds-link/v10 era secret" + ee + es + se + kem_ee + kem_es + kem_se).digest()


def seal_key(storage_key, rid):
    """A run's seal root and its records' nonce salt.  The root keys no record itself: see epoch_key."""
    return hkdf(rid, storage_key, b"cds-link/v10 seal key"), hkdf(rid, storage_key, b"cds-link/v10 seal salt", 4)


def epoch_key(root, epoch):
    """The key records of one epoch (sequence >> SEAL_EPOCH_SHIFT) are sealed under: AES-256 in counter mode,
    key = AES(root, B(epoch, 0)) || AES(root, B(epoch, 1)), B(e, i) = "SEAL-1" || 0 || i || e (8, big-endian)."""
    blocks = b"".join(SEAL_EPOCH_LABEL + bytes([0, i]) + epoch.to_bytes(8, "big") for i in (0, 1))
    enc = Cipher(algorithms.AES(root), modes.ECB()).encryptor()
    return enc.update(blocks) + enc.finalize()


def nonce(salt, counter):
    return salt + counter.to_bytes(8, "big")


def _demo(secret, info):
    return hkdf(b"secure-link/derive", secret.encode(), info)


def demo_keys(secret, role):
    """Testing only: every long-term secret of one role from a passphrase (session_identity, MODE_PQ1024).
    Returns a dict: psk, pair, storage, x_sk, x_pk, kem_ek, kem_dk."""
    label = role.encode()
    x_sk = _demo(secret, b"v10/id/x25519/" + label)
    ek, dk = KEM._keygen_internal(_demo(secret, b"v10/id/mlkem-d/" + label), _demo(secret, b"v10/id/mlkem-z/" + label))
    return {"psk": _demo(secret, b"v10/psk"), "pair": _demo(secret, b"v10/pair"),
            "storage": _demo(secret, b"v10/storage"), "x_sk": x_sk, "x_pk": x25519_public(x_sk),
            "kem_ek": bytes(ek), "kem_dk": bytes(dk)}


# ----------------------------------------------------------------------------- the era exchange (exchange.c, MODE_PQ1024)
def exchange_keygen(seeds, sender_kem_ek):
    """The receiver's EK and dk.  seeds: X25519 secret, ML-KEM d, z, then the m of the encapsulation
    to the sender's static key.  dk = (x secret, ML-KEM dk, kem_se)."""
    xs, d, z, m_se = seeds
    ek, dk = KEM._keygen_internal(d, z)
    kem_se, ct_se = KEM._encaps_internal(sender_kem_ek, m_se)
    return x25519_public(xs) + bytes(ek) + bytes(ct_se), (xs, bytes(dk), bytes(kem_se))


def exchange_encaps(ek, own_x_sk, own_kem_dk, peer_x_pk, peer_kem_ek, seeds):
    """The sender's (CT, era secret) for a peer EK; None if a point is low-order.  seeds: fresh X25519
    secret, the m of the encapsulation to the EK, then the m of the one to the receiver's static key."""
    if len(ek) != EK_BYTES:
        return None
    fresh, m_ee, m_es = seeds
    ee, es, se = x25519(fresh, ek[:32]), x25519(fresh, peer_x_pk), x25519(own_x_sk, ek[:32])
    if ee is None or es is None or se is None:
        return None
    kem_ee, ct_ee = KEM._encaps_internal(ek[32:32 + KEM_EK], m_ee)
    kem_es, ct_es = KEM._encaps_internal(peer_kem_ek, m_es)
    kem_se = KEM.decaps(own_kem_dk, ek[32 + KEM_EK:])
    return x25519_public(fresh) + bytes(ct_ee) + bytes(ct_es), era_secret(ee, es, se, kem_ee, kem_es, kem_se)


def exchange_decaps(dk, ct, own_x_sk, own_kem_dk, peer_x_pk):
    """The receiver's era secret for a CT made for its dk; None if a point is low-order."""
    if len(ct) != CT_BYTES:
        return None
    xs, kem_dk, kem_se = dk
    ee, es, se = x25519(xs, ct[:32]), x25519(own_x_sk, ct[:32]), x25519(xs, peer_x_pk)
    if ee is None or es is None or se is None:
        return None
    kem_ee = KEM.decaps(kem_dk, ct[32:32 + KEM_CT])
    kem_es = KEM.decaps(own_kem_dk, ct[32 + KEM_CT:])
    return era_secret(ee, es, se, kem_ee, kem_es, kem_se)


# ----------------------------------------------------------------------------- cells (guard/model/cell.c)
def cell_tlp_header(flags):
    """The 12 bytes in front of every cell: a 3-word memory write of 1024 words to a fixed address."""
    return bytes([0x40, 0, 0, 0, 0, 0, 0, 0xFF, 0xCD, 0x51, VERSION, flags << 2])


def cell_seal(key, salt, flags, counter, typ, first_tlp, used_words, credit, body):
    """One sealed cell.  body: the used part; zeros are added to CELL_BODY."""
    assert len(body) <= CELL_BODY and flags & FLAG_HELLO == 0
    header = cell_tlp_header(flags)
    plain = ((typ << 28) | (first_tlp << 18) | (used_words << 8) | credit).to_bytes(4, "big")
    plain += body + bytes(CELL_BODY - len(body))
    return header + AESGCM(key).encrypt(nonce(salt, counter), plain, header)


def cell_open(key, salt, flags, counter, cell):
    """(type, first_tlp, used_words, credit, body) or None."""
    if len(cell) != CELL_WIRE or cell[:12] != cell_tlp_header(flags):
        return None
    try:
        plain = AESGCM(key).decrypt(nonce(salt, counter), cell[12:], cell[:12])
    except Exception:
        return None
    h = int.from_bytes(plain[:4], "big")
    return h >> 28, (h >> 18) & 0x3FF, (h >> 8) & 0x3FF, h & 0xFF, plain[4:]


def cell_fill(key, salt, flags, counter, credit=0):
    return cell_seal(key, salt, flags, counter, CELL_FILL, CELL_NO_TLP, 0, credit, b"")


def cell_ctrl(key, salt, flags, counter, msg_type, payload, credit=0):
    """A CTRL cell: type (1) || 0 (1) || length (2) || payload."""
    body = bytes([msg_type, 0]) + len(payload).to_bytes(2, "big") + payload
    return cell_seal(key, salt, flags, counter, CELL_CTRL, CELL_NO_TLP, (len(body) + 3) // 4, credit, body)


def cell_hello(role, own_nonce, peer_nonce=None):
    """The unsealed cell that opens a run."""
    flags = FLAG_HELLO | (FLAG_DIRECTION if role == ROLE_ACCELERATOR else 0)
    body = b"CDSLv10\0" + bytes([VERSION, role, 1 if peer_nonce else 0, 0]) + own_nonce + (peer_nonce or bytes(16))
    return cell_tlp_header(flags) + body + bytes(CELL_SEALED - len(body))


# ----------------------------------------------------------------------------- TLPs and packing (tlp.c, datapath.c)
def tlp_total_bytes(first):
    """A TLP's length from its first word; 0 for a format this version does not carry."""
    fmt = first[0] >> 5
    if fmt > 3:
        return 0
    words = ((first[2] & 3) << 8 | first[3]) or 1024
    return (16 if fmt & 1 else 12) + (4 * words if fmt & 2 else 0) + (4 if first[2] & 0x80 else 0)


def _tlp_mem(with_data, requester, tag, address, words):
    """A memory request header: 3 words, or 4 for an address above 4 GiB."""
    wide = address > 0xFFFFFFFF
    head = bytes([((2 if with_data else 0) | (1 if wide else 0)) << 5, 0, (words >> 8) & 3, words & 0xFF])
    head += requester.to_bytes(2, "big") + bytes([tag, 0x0F if words == 1 else 0xFF])
    return head + address.to_bytes(8 if wide else 4, "big")


def tlp_mwr(requester, tag, address, payload):
    return _tlp_mem(True, requester, tag, address, len(payload) // 4) + payload


def tlp_mrd(requester, tag, address, words):
    return _tlp_mem(False, requester, tag, address, words)


def pack(tlps):
    """The DATA cells a guard with unlimited credit makes of TLPs queued together: a list of
    (first_tlp, used_words, body).  TLPs go end to end; one may straddle cells."""
    stream = b"".join(tlps)
    cells, remaining, at = [], 0, 0          # remaining: bytes of the TLP in progress still to send
    while at < len(stream):
        n = min(CELL_BODY, len(stream) - at)
        first = remaining // 4 if remaining < n else CELL_NO_TLP
        pos = remaining
        while pos < n:
            pos += tlp_total_bytes(stream[at + pos:at + pos + 4])
        remaining = pos - n
        cells.append((first, n // 4, stream[at:at + n]))
        at += n
    return cells


def unpack(cells):
    """The TLPs a receiver takes out of DATA cells, checking each cell's first-TLP offset."""
    tlps, part, need = [], b"", 0
    for first, used, body in cells:
        n = 4 * used
        missing = need - len(part)
        assert first == (missing // 4 if missing < n else CELL_NO_TLP), "first-TLP offset"
        at = 0
        while at < n:
            if not part:
                need = tlp_total_bytes(body[at:at + 4])
                assert need, "TLP format"
            take = min(need - len(part), n - at)
            part += body[at:at + take]
            at += take
            if len(part) == need:
                tlps.append(part)
                part, need = b"", 0
    return tlps


# ----------------------------------------------------------------------------- sealed records and policy (governor.c, policy.c)
def seal_record(root, salt, rid, sequence, offset, data):
    """One SEAL-1 record: run id (32) || sequence (8) || encrypted [offset (8) || length (4) || data || zeros] || tag,
    under the key of the record's epoch.  root, salt: seal_key of the run."""
    assert len(data) <= SEAL_DATA_MAX
    clear = rid + sequence.to_bytes(8, "big")
    inner = offset.to_bytes(8, "big") + len(data).to_bytes(4, "big") + data
    inner += bytes(SEAL_INNER - len(inner))
    key = epoch_key(root, sequence >> SEAL_EPOCH_SHIFT)
    return clear + AESGCM(key).encrypt(nonce(salt, sequence), inner, clear)


def unseal_record(storage_key, record):
    """(offset, data) or None.  Any accelerator guard holding the storage key can open any run's record."""
    if len(record) != SEAL_RECORD:
        return None
    root, salt = seal_key(storage_key, record[:32])
    sequence = int.from_bytes(record[32:40], "big")
    try:
        inner = AESGCM(epoch_key(root, sequence >> SEAL_EPOCH_SHIFT)).decrypt(nonce(salt, sequence), record[40:],
                                                                           record[:40])
    except Exception:
        return None
    length = int.from_bytes(inner[8:12], "big")
    return int.from_bytes(inner[:8], "big"), inner[12:12 + length]


def policy_encode(profile, sealed=(0, 0), sealed_requester=0, unseal=(0, 0), restore_base=0, cap=0, burst=0,
                  intervals=0, era_cells=0, allow=()):
    """A policy's canonical bytes (policy_encode in policy.c).  era_cells: the era the cap is per, in cell
    times.  allow: rows (kinds, base, bytes)."""
    out = b"CDSLpol" + bytes([VERSION])
    for v in (sealed[0], sealed[1], unseal[0], unseal[1], restore_base):
        out += v.to_bytes(8, "big")
    for v in (cap, burst, intervals, era_cells):
        out += v.to_bytes(4, "big")
    out += bytes([profile]) + sealed_requester.to_bytes(2, "big") + bytes([len(allow)])
    for kinds, base, size in allow:
        out += kinds.to_bytes(4, "big") + base.to_bytes(8, "big") + size.to_bytes(8, "big")
    return out + bytes(20 * (POLICY_ALLOW_ENTRIES - len(allow)))


def policy_hash(*args, **kw):
    return hashlib.sha256(policy_encode(*args, **kw)).digest()


# ----------------------------------------------------------------------------- vectors for the C tests
def write_vectors(out_dir, write, c_array, pattern):
    """Called by core/primitives/tests/gen_vectors_v10.py with its own helpers."""
    def sha(b):
        return hashlib.sha256(b).digest()

    # --- kdf10_vectors.h
    parts = ["/* Inputs are fill_pattern(seed) of tests/test_main.h unless a value is given. */\n",
             "enum { K10_SEED_SHARE_A = 31, K10_SEED_SHARE_B = 32, K10_SEED_X_STATIC = 33, K10_SEED_PAIR = 34,\n"
             "       K10_SEED_HOST_NONCE = 35, K10_SEED_ACC_NONCE = 36, K10_SEED_ERA_SECRET = 37, K10_SEED_STORAGE = 38,\n"
             "       K10_SEED_EE = 41, K10_SEED_ES = 42, K10_SEED_SE = 43, K10_SEED_KEM = 44 };\n"]
    psk = psk_from_shares(pattern(32, 31), pattern(32, 32))
    static = static_secret(pattern(32, 33), pattern(32, 34))
    rid = run_id(pattern(16, 35), pattern(16, 36))
    r_h2a, r_a2h = root(psk, rid, static, "h2a"), root(psk, rid, static, "a2h")
    k0, k0_salt = cell_key(r_h2a)
    kg, kg_salt = cell_key(r_a2h, pattern(32, 37))
    es_ = era_secret(pattern(32, 41), pattern(32, 42), pattern(32, 43), pattern(32, 44), pattern(32, 45), pattern(32, 46))
    sk_, sk_salt = seal_key(pattern(32, 38), rid)
    for name, value in (("K10_PSK", psk), ("K10_STATIC", static), ("K10_RUN_ID", rid), ("K10_ROOT_H2A", r_h2a),
                        ("K10_ROOT_A2H", r_a2h), ("K10_K0_H2A", k0), ("K10_K0_H2A_SALT", k0_salt),
                        ("K10_KEY_A2H", kg), ("K10_KEY_A2H_SALT", kg_salt), ("K10_ERA_SECRET", es_),
                        ("K10_SEAL_KEY", sk_), ("K10_SEAL_SALT", sk_salt),
                        ("K10_NONCE", nonce(k0_salt, 0x0102030405060708))):
        parts.append(c_array(name, value))
    secret = "guard_ref demo passphrase"
    parts.append(f'#define K10_DEMO_SECRET "{secret}"\n')
    for role in ("host", "accelerator"):
        d = demo_keys(secret, role)
        up = role.upper()
        if role == "host":
            parts += [c_array("K10_DEMO_PSK", d["psk"]), c_array("K10_DEMO_PAIR", d["pair"]),
                      c_array("K10_DEMO_STORAGE", d["storage"])]
        parts += [c_array(f"K10_DEMO_{up}_X_SK", d["x_sk"]), c_array(f"K10_DEMO_{up}_X_PK", d["x_pk"]),
                  c_array(f"K10_DEMO_{up}_KEM_EK_SHA256", sha(d["kem_ek"])),
                  c_array(f"K10_DEMO_{up}_KEM_DK_SHA256", sha(d["kem_dk"]))]
    h, a = demo_keys(secret, "host"), demo_keys(secret, "accelerator")
    parts.append(c_array("K10_DEMO_STATIC", static_secret(x25519(h["x_sk"], a["x_pk"]), h["pair"])))
    write("kdf10_vectors.h", "KDF10_VECTORS_H", "the version-10 key derivations (kdf10_* in src/kdf.c), from ref_python/guard_ref.py",
          "\n".join(parts))

    # --- exchange10_vectors.h
    parts = ["/* Seeds are fill_pattern(n).  The static ML-KEM-1024 identity keys are KeyGen_internal(d, z). */\n",
             "enum { X10_SENDER_X_SK = 61, X10_RECEIVER_X_SK = 62, X10_SENDER_KEM_D = 63, X10_SENDER_KEM_Z = 64,\n"
             "       X10_RECEIVER_KEM_D = 65, X10_RECEIVER_KEM_Z = 66,\n"
             "       X10_KEYGEN_XS = 71, X10_KEYGEN_D = 72, X10_KEYGEN_Z = 73, X10_KEYGEN_M_SE = 74,\n"
             "       X10_ENCAPS_XS = 75, X10_ENCAPS_M_EE = 76, X10_ENCAPS_M_ES = 77 };\n"]
    s_x, r_x = pattern(32, 61), pattern(32, 62)
    s_ek, s_dk = (bytes(v) for v in KEM._keygen_internal(pattern(32, 63), pattern(32, 64)))
    r_ek, r_dk = (bytes(v) for v in KEM._keygen_internal(pattern(32, 65), pattern(32, 66)))
    ek, dk = exchange_keygen([pattern(32, n) for n in (71, 72, 73, 74)], s_ek)
    ct, ss = exchange_encaps(ek, s_x, s_dk, x25519_public(r_x), r_ek, [pattern(32, n) for n in (75, 76, 77)])
    assert exchange_decaps(dk, ct, r_x, r_dk, x25519_public(s_x)) == ss and len(ek) == EK_BYTES and len(ct) == CT_BYTES
    for name, value in (("X10_SENDER_X_PK", x25519_public(s_x)), ("X10_RECEIVER_X_PK", x25519_public(r_x)),
                        ("X10_SENDER_KEM_EK_SHA256", sha(s_ek)), ("X10_RECEIVER_KEM_EK_SHA256", sha(r_ek)),
                        ("X10_EK_SHA256", sha(ek)), ("X10_EK_HEAD", ek[:48]), ("X10_DK_KEM_SE", dk[2]),
                        ("X10_CT_SHA256", sha(ct)), ("X10_CT_HEAD", ct[:48]), ("X10_SS", ss)):
        parts.append(c_array(name, value))
    write("exchange10_vectors.h", "EXCHANGE10_VECTORS_H",
          "the version-10 era exchange (core/src/exchange.c, MODE_PQ1024), from ref_python/guard_ref.py", "\n".join(parts))

    # --- cell_vectors.h
    parts = ["/* Sealed cells are given by their SHA-256 and their tag: equal digests are equal cells. */\n",
             "enum { CV_SEED_KEY = 81, CV_SEED_SALT = 82, CV_SEED_BODY = 83, CV_SEED_CTRL = 84, CV_SEED_NONCE = 85,\n"
             "       CV_SEED_PEER_NONCE = 86, CV_SEED_TLP = 87, CV_SEED_STORAGE = 38, CV_SEED_RECORD = 88 };\n"]
    key, salt = pattern(32, 81), pattern(4, 82)
    data = cell_seal(key, salt, FLAG_EPOCH | FLAG_DIRECTION, 0x0000000102030405, CELL_DATA, 5, 300, 17, pattern(1200, 83))
    ctrl = cell_ctrl(key, salt, 0, 7, CTRL_EK, pattern(8 + EK_BYTES, 84), credit=255)
    fill = cell_fill(key, salt, FLAG_EPOCH, 0)
    hello = cell_hello(ROLE_ACCELERATOR, pattern(16, 85), pattern(16, 86))
    parts.append("enum { CV_DATA_FIRST_TLP = 5, CV_DATA_USED_WORDS = 300, CV_DATA_CREDIT = 17, CV_CTRL_COUNTER = 7 };\n")
    parts.append("#define CV_DATA_COUNTER UINT64_C(0x0000000102030405)\n")
    for name, cell in (("CV_DATA", data), ("CV_CTRL", ctrl), ("CV_FILL", fill)):
        parts += [c_array(name + "_SHA256", sha(cell)), c_array(name + "_TAG", cell[-16:])]
    parts += [c_array("CV_DATA_HEAD", data[:44]), c_array("CV_HELLO_HEAD", hello[:12 + 44]),
              c_array("CV_HELLO_SHA256", sha(hello))]

    # Packing: a read, a full-size write and a write above 4 GiB, queued together.
    tlps = [tlp_mrd(0x0100, 1, 0x1000, 16), tlp_mwr(0x0100, 2, 0x2000, pattern(4096, 87)),
            tlp_mwr(0x0100, 3, 0x1_0000_0000, pattern(64, 88))]
    cells = pack(tlps)
    assert unpack(cells) == tlps
    parts.append(f"enum {{ CV_PACK_CELLS = {len(cells)} }};\n")
    parts.append("static const uint16_t CV_PACK_FIRST[CV_PACK_CELLS] = { " + ", ".join(str(c[0]) for c in cells) + " };\n")
    parts.append("static const uint16_t CV_PACK_USED[CV_PACK_CELLS] = { " + ", ".join(str(c[1]) for c in cells) + " };\n")
    # Counters from 1: a guard's first cell under a key (counter 0) goes out before its link is up.
    sealed = b"".join(cell_seal(key, salt, 0, i, CELL_DATA, c[0], c[1], 0, c[2]) for i, c in enumerate(cells, 1))
    parts.append(c_array("CV_PACK_SHA256", sha(sealed)))

    # Sealed records (SEAL-1): one in epoch 0, and one at the start of epoch 1, under that epoch's key.
    rid = run_id(pattern(16, 35), pattern(16, 36))
    sk_, sk_salt = seal_key(pattern(32, 38), rid)
    record = seal_record(sk_, sk_salt, rid, 5, 0x3000, pattern(100, 88))
    assert unseal_record(pattern(32, 38), record) == (0x3000, pattern(100, 88))
    later_seq = (1 << SEAL_EPOCH_SHIFT) + 3
    later = seal_record(sk_, sk_salt, rid, later_seq, 0x40, pattern(64, 89))
    assert unseal_record(pattern(32, 38), later) == (0x40, pattern(64, 89))
    parts += ["enum { CV_RECORD_SEQUENCE = 5, CV_RECORD_OFFSET = 0x3000, CV_RECORD_BYTES = 100 };\n",
              c_array("CV_RECORD_SHA256", sha(record)),
              f"enum {{ CV_SEAL_EPOCH_SHIFT = {SEAL_EPOCH_SHIFT}, CV_RECORD_LATER_OFFSET = 0x40, CV_RECORD_LATER_BYTES = 64,"
              " CV_SEED_RECORD_LATER = 89 };\n",
              f"#define CV_RECORD_LATER_SEQUENCE UINT64_C(0x{later_seq:x})\n",
              c_array("CV_RECORD_LATER_SHA256", sha(later))]
    encoded = policy_encode(1, sealed=(0x8000_0000, 16 * 4096), sealed_requester=0x0200,
                            unseal=(0x9000_0000, 4 * 4096), restore_base=0xA000_0000, cap=60000, burst=8238,
                            intervals=64, era_cells=64, allow=((TLP_MRD | TLP_MWR, 0xF000_0000, 0x10000), (TLP_CPL, 0, 0)))
    parts += [c_array("CV_POLICY_ENCODED", encoded), c_array("CV_POLICY_SHA256", sha(encoded))]
    write("cell_vectors.h", "CELL_VECTORS_H", "cells, packing, a sealed record and a policy (guard/model), from ref_python/guard_ref.py",
          "\n".join(parts))


# ----------------------------------------------------------------------------- self-test
def _selftest():
    import os
    rnd = os.urandom
    # A run: both ends derive the same K0 for each direction, and different ones for the two.
    psk, static = rnd(32), static_secret(rnd(32), rnd(32))
    rid = run_id(rnd(16), rnd(16))
    k_h2a, k_a2h = cell_key(root(psk, rid, static, "h2a")), cell_key(root(psk, rid, static, "a2h"))
    assert k_h2a != k_a2h
    # A cell opens under its key, counter and flags, and under nothing else.
    key, salt = k_h2a
    cell = cell_seal(key, salt, 0, 3, CELL_DATA, 0, 3, 9, b"\x40\0\0\1" + bytes(8))
    assert cell_open(key, salt, 0, 3, cell)[:4] == (CELL_DATA, 0, 3, 9)
    assert cell_open(key, salt, 0, 4, cell) is None and cell_open(key, salt, FLAG_EPOCH, 3, cell) is None
    assert cell_open(*k_a2h, 0, 3, cell) is None
    bad = bytearray(cell)
    bad[100] ^= 1
    assert cell_open(key, salt, 0, 3, bytes(bad)) is None
    assert len(cell) == CELL_WIRE and len(cell_fill(key, salt, 0, 0)) == CELL_WIRE
    assert len(cell_hello(ROLE_HOST, rnd(16))) == CELL_WIRE
    # The exchange: both ends reach the same era secret; a different receiver identity does not.
    s_x, r_x = rnd(32), rnd(32)
    s_ek, s_dk = (bytes(v) for v in KEM._keygen_internal(rnd(32), rnd(32)))
    r_ek, r_dk = (bytes(v) for v in KEM._keygen_internal(rnd(32), rnd(32)))
    ek, dk = exchange_keygen([rnd(32) for _ in range(4)], s_ek)
    ct, ss = exchange_encaps(ek, s_x, s_dk, x25519_public(r_x), r_ek, [rnd(32) for _ in range(3)])
    assert exchange_decaps(dk, ct, r_x, r_dk, x25519_public(s_x)) == ss
    o_ek, o_dk = (bytes(v) for v in KEM._keygen_internal(rnd(32), rnd(32)))
    assert exchange_decaps(dk, ct, r_x, o_dk, x25519_public(s_x)) != ss
    assert exchange_decaps(dk, ct, rnd(32), r_dk, x25519_public(s_x)) != ss
    # Packing: any mix of TLPs comes back as it went in.
    tlps = [tlp_mrd(1, i, 0x1000 * i, 1 + i) if i % 3 == 0 else tlp_mwr(1, i, 0x1000 * i, rnd(4 * (1 + (i * 97) % 1024)))
            for i in range(1, 40)]
    assert unpack(pack(tlps)) == tlps
    # Sealed records: fixed size, opened by the storage key alone, each epoch under its own key.
    storage = rnd(32)
    sk_, ssalt = seal_key(storage, rid)
    record = seal_record(sk_, ssalt, rid, 0, 64, b"data" * 10)
    assert len(record) == SEAL_RECORD and unseal_record(storage, record) == (64, b"data" * 10)
    assert unseal_record(rnd(32), record) is None
    later = seal_record(sk_, ssalt, rid, 3 << SEAL_EPOCH_SHIFT, 64, b"data" * 10)
    assert unseal_record(storage, later) == (64, b"data" * 10)
    assert len({epoch_key(sk_, e) for e in range(4)} | {sk_}) == 5
    moved = later[:32] + (2 << SEAL_EPOCH_SHIFT).to_bytes(8, "big") + later[40:]
    assert unseal_record(storage, moved) is None
    # A policy is 228 bytes, and its hash names the era length the cap is per.
    assert len(policy_encode(1, era_cells=64)) == 228
    assert policy_hash(1, cap=60000, era_cells=64) != policy_hash(1, cap=60000, era_cells=32)
    print("guard_ref selftest: ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        _selftest()
    else:
        sys.exit(__doc__)
