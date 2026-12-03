#!/usr/bin/env python3
"""
Secure two-way link between a WEIGHT ENCLAVE and an EXTERNAL peer.

  Forward  = External -> Weight Enclave   (high throughput)
  Backward = Weight Enclave -> External   (low throughput)

Each direction is an independent one-way data diode: fixed-size packets at a
constant rate (decoy packets when idle), every packet authenticated-encrypted,
losses repaired by Reed-Solomon erasure coding -- never by acknowledgements.

The protocol is written up in SPEC/PROTOCOL-edge.md.  This module (ref_python/secure_link.py)
is the reference the C port in edge/ is checked against.

Keys
  Every sender run has a random run_id and a packet counter that never repeats
  across restarts (persisted in --counter-file).  Time is counted in eras of
  era_blocks blocks:  block = counter // m,  era = block // era_blocks.

    static_ss = X25519(my identity secret, peer identity public)
    root      = HKDF(salt = run_id, ikm = PSK || static_ss, "udp-link/v9 root")
    K0        = HKDF(salt = zeros,  ikm = root, "udp-link/v9 packet key")     key rows, and data before a peer key is known
    K_g       = HKDF(salt = ss_g,   ikm = root, "udp-link/v9 packet key")     data rows and repairs of era g

  Each direction has its own exchange, driven by its receiver: every era the
  receiver publishes an ephemeral public key EK(j) on the channel it sends;
  the sender encapsulates to the newest one it holds and announces CT(g+1)
  during era g.  classical: X25519.  pq: X25519 + ML-KEM-768, hashed together.
  The key frames ride in the first key_rows rows of every block, always under
  K0, cycling through EK(g), CT(g), CT(g+1).

Dependencies: numpy, cryptography; for mode="pq": pqcrypto (C) or kyber-py (pure Python).
"""

import argparse
import collections
import hashlib
import heapq
import hmac
import os
import queue
import random
import socket
import stat
import struct
import sys
import threading
import time
from dataclasses import dataclass

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption


# =============================================================================
# Reed-Solomon erasure code over GF(2^8) (systematic, Cauchy generator, MDS)
# =============================================================================
_PRIM = 0x11D
GF_EXP, GF_LOG = [0] * 512, [0] * 256


def _init_gf():
    x = 1
    for i in range(255):
        GF_EXP[i], GF_LOG[x] = x, i
        x <<= 1
        if x & 0x100:
            x ^= _PRIM
    for i in range(255, 512):
        GF_EXP[i] = GF_EXP[i - 255]


_init_gf()
GF_EXP_NP = np.array(GF_EXP, dtype=np.uint8)
GF_LOG_NP = np.array(GF_LOG, dtype=np.int64)


def gf_inv(a):
    return GF_EXP[(255 - GF_LOG[a]) % 255]


def _gf_mul(a, b):
    return 0 if a == 0 or b == 0 else GF_EXP[GF_LOG[a] + GF_LOG[b]]


def _gf_mat_inv(mat):
    n = len(mat)
    M = [list(mat[i]) + [1 if j == i else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = next(r for r in range(col, n) if M[r][col] != 0)
        M[col], M[piv] = M[piv], M[col]
        inv = gf_inv(M[col][col])
        M[col] = [_gf_mul(inv, v) for v in M[col]]
        for r in range(n):
            if r != col and M[r][col] != 0:
                f = M[r][col]
                M[r] = [a ^ _gf_mul(f, b) for a, b in zip(M[r], M[col])]
    return [row[n:] for row in M]


def _scale_xor(acc, c, logvec, zero):
    if c == 0:
        return acc
    s = GF_EXP_NP[GF_LOG_NP[c] + logvec]
    s[zero] = 0
    return acc ^ s


class RSCode:
    def __init__(self, k, m):
        if not 1 <= k <= m <= 256:
            raise ValueError("require 1 <= k <= m <= 256")
        self.k, self.m, self.r = k, m, m - k
        self.C = [[gf_inv((k + i) ^ j) for j in range(k)] for i in range(self.r)]

    def encode(self, sources):
        L = len(sources[0])
        D = np.frombuffer(b"".join(sources), dtype=np.uint8).reshape(self.k, L)
        logD, zero = GF_LOG_NP[D.astype(np.int64)], D == 0
        out = [bytes(s) for s in sources]
        for i in range(self.r):
            acc = np.zeros(L, dtype=np.uint8)
            for j in range(self.k):
                acc = _scale_xor(acc, self.C[i][j], logD[j], zero[j])
            out.append(acc.tobytes())
        return out

    def decode(self, received):
        """Rebuild the k source symbols from any k (or more) of the k+r coded symbols.
        received maps symbol index (0 .. k+r-1) to its bytes.  Raises ValueError, rather than
        returning garbage or failing somewhere inside the algebra, if the input cannot decode."""
        k = self.k
        bad = [i for i in received if not (isinstance(i, int) and 0 <= i < self.m)]
        if bad:
            raise ValueError(f"symbol indices {sorted(bad, key=repr)} are outside 0..{self.m - 1}")
        if len(received) < k:
            raise ValueError(f"need at least k={k} symbols to decode, got {len(received)}")
        if len({len(v) for v in received.values()}) > 1:
            raise ValueError("received symbols differ in length")
        if all(i in received for i in range(k)):
            return [received[i] for i in range(k)]
        use = sorted(received)[:k]
        L = len(received[use[0]])
        A = [([1 if j == i else 0 for j in range(k)] if i < k else self.C[i - k]) for i in use]
        Ainv = _gf_mat_inv(A)
        R = np.frombuffer(b"".join(received[i] for i in use), dtype=np.uint8).reshape(k, L)
        logR, zero = GF_LOG_NP[R.astype(np.int64)], R == 0
        out = []
        for row in range(k):
            acc = np.zeros(L, dtype=np.uint8)
            for t in range(k):
                acc = _scale_xor(acc, Ainv[row][t], logR[t], zero[t])
            out.append(acc.tobytes())
        return out


# =============================================================================
# Primitives: X25519 and ML-KEM-768 (C-backed pqcrypto, else pure-Python kyber-py)
# =============================================================================
def x25519_keypair():
    sk = X25519PrivateKey.generate()
    return (sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
            sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def x25519(sk_raw, pk_raw):
    return X25519PrivateKey.from_private_bytes(sk_raw).exchange(X25519PublicKey.from_public_bytes(pk_raw))


def _x25519_or_none(sk_raw, pk_raw):
    """X25519, or None for a low-order point (an all-zero result; the library raises on it)."""
    try:
        dh = x25519(sk_raw, pk_raw)
    except ValueError:
        return None
    return None if hmac.compare_digest(dh, ZERO32) else dh


class _KEM:
    """Uniform ML-KEM-768 wrapper: keygen()->(pk,sk)  encaps(pk)->(ct,ss)  decaps(sk,ct)->ss."""
    PK, SK, CT, SS = 1184, 2400, 1088, 32

    def __init__(self):
        try:
            from pqcrypto.kem import ml_kem_768 as K
            self.backend = "pqcrypto (C)"
            self._kg, self._enc, self._dec = K.keygen, K.encaps, K.decaps
        except Exception:
            from kyber_py.ml_kem import ML_KEM_768 as K
            self.backend = "kyber-py (pure Python)"
            print("secure_link: pqcrypto is not installed; using kyber-py, a pure-Python ML-KEM that is "
                  "not constant-time (testing only)", file=sys.stderr)
            self._kg = lambda: K.keygen()
            self._enc = lambda pk: tuple(reversed(K.encaps(pk)))   # kyber-py returns (ss, ct)
            self._dec = lambda sk, ct: K.decaps(sk, ct)

    def keygen(self):
        pk, sk = self._kg()
        return bytes(pk), bytes(sk)

    def encaps(self, pk):
        ct, ss = self._enc(bytes(pk))
        return bytes(ct), bytes(ss)

    def decaps(self, sk, ct):
        return bytes(self._dec(bytes(sk), bytes(ct)))


_kem_singleton = None


def kem():
    global _kem_singleton
    if _kem_singleton is None:
        _kem_singleton = _KEM()
    return _kem_singleton


MLKEM_Q = 3329           # the ML-KEM modulus


def mlkem_ek_valid(ek):
    """FIPS 203 7.2's input check of an ML-KEM-768 encapsulation key: 1,184 bytes, and the modulus
    check, each 12-bit coefficient of its first 1,152 bytes below q = 3,329.  Done here rather than
    left to the library, so that both backends refuse the same keys and neither raises on one."""
    if len(ek) != _KEM.PK:
        return False
    t = np.frombuffer(bytes(ek[:_KEM.PK - 32]), dtype=np.uint8).astype(np.uint16).reshape(-1, 3)
    low, high = t[:, 0] | ((t[:, 1] & 0x0F) << 8), (t[:, 1] >> 4) | (t[:, 2] << 4)
    return bool((low < MLKEM_Q).all() and (high < MLKEM_Q).all())


def mlkem_dk_valid(dk):
    """FIPS 203 7.3's checks of an ML-KEM-768 decapsulation key, dk_PKE(1152) || ek(1184) || H(ek)(32)
    || z(32): 2,400 bytes, the hash check (the stored H(ek) is SHA3-256 of the ek inside), and that ek
    passing mlkem_ek_valid."""
    if len(dk) != _KEM.SK:
        return False
    ek, h = dk[1152:1152 + _KEM.PK], dk[1152 + _KEM.PK:1152 + _KEM.PK + 32]
    return mlkem_ek_valid(ek) and hmac.compare_digest(hashlib.sha3_256(ek).digest(), h)


ZERO32 = b"\x00" * 32
ROLES = ("enclave", "external")
MODES = ("classical", "pq")
EXCHANGES = MODES          # the mode names, for command-line choices

# Classical mode is DEPRECATED, and switched off.  The long-term strength of classical cryptography is uncertain
# (a quantum computer, or new attacks such as AI-driven ones), and classical mode does not protect a recording from
# someone who later breaks X25519 and holds the PSK (PROTOCOL-edge.md 5.6 and section 8).  Quantum-safe mode ("pq")
# is the only mode to deploy and the default of every tool here.
#   False (off): a Peer refuses mode="classical", so no link runs in it.
#   True  (on):  it is accepted, with a warning.  For the tests only, which go on checking the classical code
#                until it is taken out: unit_tests.py sets secure_link.CLASSICAL_MODE = True, and the
#                end-to-end tests (link_tests.py, pipe_tool.py) set it only when classical is named.
# The C peer has the same switch (edge/include/constants.h section 8).
CLASSICAL_MODE = False
DEFAULT_MODE = "pq"        # what the command-line tools run when --mode is not given


def classical_mode_off(mode):
    """The refusal to give when `mode` is the classical one and the switch above is off, or None."""
    if mode == "classical" and not CLASSICAL_MODE:
        return ("classical mode is deprecated and switched off: use the quantum-safe mode, 'pq' "
                "(secure_link.CLASSICAL_MODE; PROTOCOL-edge.md section 8)")
    return None


# =============================================================================
# Wire format
#   packet  = HEADER(32) || CIPHERTEXT(payload) || TAG(16)        (fixed size)
#   HEADER  = version(1) = 9 || reserved(3) = 0 || run_id(16) || counter(8 BE) || reserved(4) = 0
#   source symbol (plaintext) = len(2) || type(1) || body        type 0 = app, 1 = key frame, 2 = dummy
#   key frame body = kind(1) || num(8) || idx(1) || total(1) || fragment      kind 1 = EK (num = j), 2 = CT (num = era)
# =============================================================================
VERSION = 9
HDR = struct.Struct(">B3x16sQ4x")   # the pad bytes are written as zeros and skipped on unpack
TAG = 16
NONCE_PREFIX = b"\x00\x00\x00\x00"
SYM = struct.Struct(">HB")
KF = struct.Struct(">BQBB")        # kind, num (an era or key number, 64-bit like the counter), idx, total
T_APP, T_KEY, T_DUMMY = 0, 1, 2
K_EK, K_CT = 1, 2
MAX_FRAGMENTS = 64        # fragments per key object the reassembler accepts
MAX_REASSEMBLY = 16       # key objects in reassembly at once


def _nonce(counter):
    return NONCE_PREFIX + counter.to_bytes(8, "big")


def derive_root(psk, run_id, static_ss):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=run_id,
                info=b"udp-link/v9 root").derive(psk + static_ss)


def packet_key(root, S):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=S,
                info=b"udp-link/v9 packet key").derive(root)


def era_secret(ee, es, se, *kem):
    """The era secret (PROTOCOL-edge.md 2).  ee = fresh x EK gives forward secrecy; es = fresh x the
    receiver's identity means only the real receiver can open it; se = the sender's identity x EK means
    only the real sender can make it.  In quantum-safe mode three ML-KEM secrets follow, the same three
    roles against a quantum attacker: kem_ee (to the receiver's ephemeral key), kem_es (to the receiver's
    static identity key) and kem_se (from the receiver to the sender's static identity key)."""
    return hashlib.sha256(b"udp-link/v9 era secret" + ee + es + se + b"".join(kem)).digest()


def pq_static_secret(x25519_static, pair):
    """The static secret of quantum-safe mode (PROTOCOL-edge.md 2): the X25519 static secret mixed with the
    pair secret held in both ends' key files.  A quantum computer computes the X25519 static secret
    from the two identity public keys; nothing public determines the pair secret, so the run root, K0
    and every packet key need it (one end's key file) as well as the PSK."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"udp-link/v9 pq static").derive(x25519_static + pair)


def psk_from_shares(share_a, share_b):
    """The PSK from its two shares, kept in two places so that one leak does not give it away."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"udp-link/v9 psk").derive(share_a + share_b)


def make_symbol(body, typ, payload):
    return SYM.pack(len(body), typ) + body + bytes(payload - 3 - len(body))


def parse_symbol(sym):
    """(type, body); type None for a symbol whose length field runs past its end."""
    n, typ = SYM.unpack(sym[:3])
    if n > len(sym) - 3:
        return None, b""
    return typ, sym[3:3 + n]


# =============================================================================
# The per-direction key exchange: the receiver publishes EK, the sender encapsulates to it
# =============================================================================
def _x_part(key):
    """The X25519 half of an identity key: the key itself (classical) or the first of the pair (pq)."""
    return key[0] if isinstance(key, tuple) else key


class Exchange:
    """classical: EK = X25519 public key (32); CT = a fresh X25519 public key (32);
                  ss = H(label || ee || es || se), the three X25519 terms of era_secret.
       pq:        EK = X25519 public key || ML-KEM-768 ek || ML-KEM ciphertext to the sender's
                       static identity key (32 + 1184 + 1088);
                  CT = fresh X25519 public key || ML-KEM ciphertext to the EK || ML-KEM ciphertext
                       to the receiver's static identity key (32 + 1088 + 1088);
                  ss = H(label || ee || es || se || kem_ee || kem_es || kem_se).
       An identity key is an X25519 key in classical mode; in quantum-safe mode the secret half is
       (x25519 sk, ML-KEM dk, pair secret) and the public half (x25519 pk, ML-KEM ek), the pair secret
       being the one both ends' key files share (Peer mixes it into the static secret; the exchange
       does not use it).  The ML-KEM terms do for a quantum attacker what es and se do classically:
       kem_es needs the receiver's static dk to open, kem_se the sender's.
       A decapsulation key is a tuple the receiver keeps; nothing here keeps state."""

    def __init__(self, mode):
        if mode not in MODES:
            raise ValueError("mode must be 'classical' or 'pq'")
        self.mode = mode
        self.EK = 32 + (_KEM.PK + _KEM.CT if mode == "pq" else 0)
        self.CT = 32 + (2 * _KEM.CT if mode == "pq" else 0)

    @staticmethod
    def generate_identity(mode="classical", pair=None):
        """(secret key, public key): X25519 in classical mode; in quantum-safe mode
        ((x25519 sk, ML-KEM dk, pair secret), (x25519 pk, ML-KEM ek)).  The pair secret is shared by
        the two ends of a link: pass the same 32 bytes when making both; a fresh one is drawn if None."""
        xs, xp = x25519_keypair()
        if mode != "pq":
            return xs, xp
        kp, ks = kem().keygen()
        return (xs, ks, pair if pair is not None else os.urandom(32)), (xp, kp)

    def keygen(self, sender_pk=None):
        """The receiver's EK and dk for one era.  In quantum-safe mode sender_pk is the identity
        public key of the channel's sender: the EK carries an encapsulation to its static ML-KEM
        key, whose secret (kem_se) only the real sender can recover."""
        xs, xp = x25519_keypair()
        if self.mode == "classical":
            return xp, (xs,)
        kp, ks = kem().keygen()
        ct_se, ss_se = kem().encaps(sender_pk[1])
        return xp + kp + ct_se, (xs, ks, ss_se)

    def encaps(self, ek, own_sk, peer_pk):
        """(CT, ss) for the peer's EK, as the sender with identity secret own_sk to the receiver
        with identity public key peer_pk; None if EK is malformed: the wrong length, a low-order
        point, or (quantum-safe) an ML-KEM key that fails FIPS 203's modulus check.  The C refuses
        the same keys, and the sender then stays under K0 for the era (PROTOCOL-edge.md 4.1)."""
        if len(ek) != self.EK:
            return None
        fs, fp = x25519_keypair()
        ee = _x25519_or_none(fs, ek[:32])
        es = _x25519_or_none(fs, _x_part(peer_pk))
        se = _x25519_or_none(_x_part(own_sk), ek[:32])
        if ee is None or es is None or se is None:
            return None
        if self.mode == "classical":
            return fp, era_secret(ee, es, se)
        if not mlkem_ek_valid(ek[32:32 + _KEM.PK]):
            return None                                         # anyone holding K0 can put such a key in a key row
        try:
            ct_ee, kem_ee = kem().encaps(ek[32:32 + _KEM.PK])   # to the receiver's ephemeral key
        except ValueError:
            return None                                         # either backend's own refusal of a bad key
        ct_es, kem_es = kem().encaps(peer_pk[1])                # to the receiver's static key
        kem_se = kem().decaps(own_sk[1], ek[32 + _KEM.PK:])     # the receiver's, to our static key
        return fp + ct_ee + ct_es, era_secret(ee, es, se, kem_ee, kem_es, kem_se)

    def decaps(self, dk, ct, own_sk, peer_pk):
        """ss for a CT made for our dk, as the receiver with identity secret own_sk from the sender
        with identity public key peer_pk; None if CT is malformed or a low-order point."""
        if len(ct) != self.CT:
            return None
        ee = _x25519_or_none(dk[0], ct[:32])
        es = _x25519_or_none(_x_part(own_sk), ct[:32])
        se = _x25519_or_none(dk[0], _x_part(peer_pk))
        if ee is None or es is None or se is None:
            return None
        if self.mode == "classical":
            return era_secret(ee, es, se)
        kem_ee = kem().decaps(dk[1], ct[32:32 + _KEM.CT])
        kem_es = kem().decaps(own_sk[1], ct[32 + _KEM.CT:])
        return era_secret(ee, es, se, kem_ee, kem_es, dk[2])


# =============================================================================
# Configuration (one per direction) and presets
# =============================================================================
@dataclass
class ProtocolConfig:
    packet_size: int = 1024
    k: int = 16
    r: int = 6
    interval: float = 0.0005
    reorder_window: int = 8
    era_blocks: int = 90               # era length in blocks: keys change this often
    key_rows_classical: int = 1        # rows of every block that carry key frames (classical mode)
    key_rows_pq: int = 1               # the same in quantum-safe mode (larger key objects)
    keep_dk: int = 3                   # own receive keys kept, in own eras
    keep_eras: int = 4                 # peer era keys kept
    feed_buffer_chunks: int = 256
    clock_tolerance: float = 1e-4      # the delay baseline (phi_min) may creep up this many s/s: two clocks drift
    socket_buffer_s: float = 1.0       # kernel socket buffers sized to hold this many seconds of traffic
    loss_timeout_blocks: float = 2.0   # give up on a block this many block-times after the stream moved past it or went silent
    stall_eras: int = 3                # alarm if no era key has arrived for this many eras
    delay_alarm_s: float = 0.0         # alarm if a packet's lag beyond the fastest path exceeds this (0 = off)
    trial_interval_packets: int = 0    # unknown-run trials at most once per this many packets (0 = m)
    rejoin_blocks: int = 1000          # a counter jump beyond this many blocks restarts the window

    @property
    def m(self):
        return self.k + self.r

    @property
    def payload(self):
        return self.packet_size - HDR.size - TAG

    @property
    def app_per_symbol(self):
        return self.payload - 3

    @property
    def frag_per_symbol(self):
        return self.payload - 3 - KF.size

    @property
    def trial_interval(self):
        return self.trial_interval_packets or self.m

    def key_rows(self, mode):
        return self.key_rows_pq if mode == "pq" else self.key_rows_classical

    def validate(self):
        if self.m > 256 or self.payload < 3 + KF.size + 16:
            raise ValueError("bad k/r or packet_size too small")
        if self.era_blocks < 1:
            raise ValueError("era_blocks must be at least 1")
        if not (1 <= self.key_rows_classical < self.k and 1 <= self.key_rows_pq < self.k):
            raise ValueError("key_rows must be between 1 and k - 1")
        if self.keep_dk < 2 or self.keep_eras < 2:
            raise ValueError("keep_dk and keep_eras must be at least 2")
        for mode in MODES:                       # the reassembler takes at most MAX_FRAGMENTS per object
            x = Exchange(mode)
            if -(-max(x.EK, 8 + x.CT) // self.frag_per_symbol) > MAX_FRAGMENTS:
                raise ValueError(f"packet_size too small: a {mode} key object would need more than "
                                 f"{MAX_FRAGMENTS} fragments")

    def describe(self, name="", mode="classical"):
        wire = self.packet_size * 8 / self.interval
        good = (self.k - self.key_rows(mode)) * self.app_per_symbol * 8 / (self.m * self.interval)
        return (f"{name:9s} {self.packet_size}B pkts @ {1/self.interval:,.0f}/s  wire {wire/1e6:.2f} Mbit/s  "
                f"goodput<={good/1e6:.2f} Mbit/s  k={self.k} r={self.r}  era ~{self.era_blocks*self.m*self.interval:.2f}s")


def era_blocks_at_rate(preset, cfg):
    """era_blocks for `cfg`'s packet rate (PROTOCOL-edge.md 3.1, "Eras at other rates"): eras keep the
    preset's length in seconds, round(preset.era_blocks x pps / preset pps) rounded half up, and
    hold at least two carousel passes in the more demanding mode, so both modes and both ends
    agree.  The same rule as the C's era_channel_at_rate; at the preset rate it is the preset."""
    pps, preset_pps = round(1 / cfg.interval), round(1 / preset.interval)
    blocks = (preset.era_blocks * pps + preset_pps // 2) // preset_pps
    floor = max(-(-2 * Peer.carousel_fragments(cfg, mode) // cfg.key_rows(mode)) for mode in MODES)
    return max(blocks, floor)


def _preset(base, kw):
    """`base` with the keywords applied.  A rate given without era_blocks gets the eras of
    era_blocks_at_rate; an explicit era_blocks is kept as given (tests use short eras)."""
    c = ProtocolConfig(**vars(base))
    for a, v in kw.items():
        setattr(c, a, v)
    if "era_blocks" not in kw and c.interval != base.interval:
        c.era_blocks = era_blocks_at_rate(base, c)
    return c


def forward_config(**kw):
    """External -> Weight Enclave: high throughput."""
    return _preset(ProtocolConfig(packet_size=1024, k=16, r=6, interval=0.0005, era_blocks=90,
                                  key_rows_classical=1, key_rows_pq=1), kw)


def backward_config(**kw):
    """Weight Enclave -> External: low throughput."""
    return _preset(ProtocolConfig(packet_size=256, k=8, r=4, interval=0.002, era_blocks=40,
                                  key_rows_classical=1, key_rows_pq=2), kw)


# =============================================================================
# Persisted counters: one 8-byte big-endian value, written to a temporary name and renamed
# =============================================================================
COUNTER_RESERVE = 1 << 22       # counters claimed ahead per write: about 35 minutes at 2,000 packets a second


def read_u64_file(path):
    """The value in the file, or 0 if it does not exist.  Any other problem is an error."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        return 0
    if len(raw) != 8:
        raise ValueError(f"{path}: expected 8 bytes, found {len(raw)}")
    return int.from_bytes(raw, "big")


def write_u64_file(path, value):
    """Write to a temporary name, flush it, rename it into place, then flush the directory, so a
    crash or power loss leaves the old value or the new one, never a rolled-back rename.  A
    filesystem that cannot flush a directory is not an error (PROTOCOL-edge.md 5.1, as in the C):
    the value is in place, and only a power loss soon after could bring back the old one."""
    tmp = f"{path}.tmp.{os.getpid()}"
    # A new file, never one already there: not a symbolic link someone planted, which would turn this
    # write into one wherever it points, nor a file of another writer.  One left by a run that died
    # between creating and renaming it is removed once, then the creation tried again (as in the C).
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(tmp, flags, 0o600)
    except FileExistsError:
        os.unlink(tmp)
        fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(value.to_bytes(8, "big"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    except OSError:
        return                    # a directory that cannot be opened (Windows, some filesystems)
    try:
        os.fsync(dfd)
    except OSError:
        pass                      # or flushed
    finally:
        os.close(dfd)


# =============================================================================
# Peer
# =============================================================================
class _RxSession:
    """The receiver's view of the current peer run: the reorder window and its timers."""
    __slots__ = ("blocks", "k0_rows", "next_block", "high_block", "phi_min", "phi_time", "worst_delay",
                 "last_arrival", "moved_on_at", "first_block")

    def __init__(self, first_block, now):
        self.blocks, self.next_block, self.high_block, self.phi_min = {}, first_block, first_block, None
        self.k0_rows = {}          # block -> set of data-row/repair indices that opened under K0, not an era key
        self.phi_time = None       # perf_counter when phi_min was last updated
        self.last_arrival = None   # when the last new authenticated packet arrived (a repeat does not count)
        self.moved_on_at = None    # when a packet from a LATER block first arrived while next_block was incomplete
        self.first_block = first_block
        self.worst_delay = 0.0     # largest arrival lag beyond the fastest path seen


class Peer:
    def __init__(self, role, psk, send_cfg, recv_cfg, on_data, static_sk, peer_static_pk,
                 mode="classical", bind=("127.0.0.1", 0), dest=None, rcvbuf=None,
                 counter_file=None, high_water_file=None, insecure_k0_data=False, warnings=True):
        """bind = local (host, port) this peer receives on; dest = the other peer's (host, port),
        set here or as .dest before start().  rcvbuf = kernel receive buffer request in bytes.
        counter_file persists the packet counter across restarts (PROTOCOL-edge.md 5.1);
        high_water_file persists the highest counter accepted from the peer.  Without them
        the counter starts from the wall clock and no high-water mark is kept: a testing mode,
        reported on standard error.  insecure_k0_data (testing only) lets data go out before an
        era key exists, under K0, for a peer that has no partner.  warnings=False silences the
        testing-mode warnings (for the in-process test links of make_link).
        mode: classical mode is deprecated and refused unless CLASSICAL_MODE is switched on, as the
        tests switch it; every link is to run mode="pq"."""
        if role not in ROLES:
            raise ValueError("role must be 'enclave' or 'external'")
        if classical_mode_off(mode):
            raise ValueError(classical_mode_off(mode))
        send_cfg.validate(); recv_cfg.validate()
        if send_cfg.packet_size == recv_cfg.packet_size:
            # Both ends derive the same K0 from a run id, and only this run's id is caught as this end's
            # own (own_run): a packet of an EARLIER run of this end, recorded and sent back to it with its
            # counter above the high-water mark, would open as a new run of the peer and lock the real
            # peer out.  With two sizes it is dropped by its size (PROTOCOL-edge.md 4.2).
            raise ValueError(f"both channels use {send_cfg.packet_size}-byte packets: the two packet sizes must "
                             f"differ, or a packet this end sent could be sent back to it and adopted as a run of "
                             f"the peer")
        if mode == "pq" and not (isinstance(static_sk, tuple) and isinstance(peer_static_pk, tuple)
                                 and len(static_sk) == 3 and len(static_sk[1]) == _KEM.SK and len(static_sk[2]) == 32
                                 and len(peer_static_pk[1]) == _KEM.PK):
            raise ValueError("quantum-safe mode needs identity keys with an ML-KEM half and the pair secret: "
                             "(x25519 sk, ML-KEM dk, pair secret) and the peer's (x25519 pk, ML-KEM ek); "
                             "see Exchange.generate_identity('pq')")
        if mode == "pq" and not (mlkem_dk_valid(static_sk[1]) and mlkem_ek_valid(peer_static_pk[1])):
            # Checked once here, so that no ML-KEM call on the identity keys can fail in a running thread.
            raise ValueError("an ML-KEM identity key is malformed: this end's dk fails the checks of FIPS 203 7.3, "
                             "or the peer's ek the modulus check of 7.2")
        self.role, self.psk, self.mode = role, psk, mode
        self.scfg, self.rcfg, self.on_data = send_cfg, recv_cfg, on_data
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        want_rx = int(rcvbuf) if rcvbuf is not None else \
            int(max(4 << 20, recv_cfg.socket_buffer_s * recv_cfg.packet_size / recv_cfg.interval))
        want_tx = int(max(1 << 20, send_cfg.socket_buffer_s * send_cfg.packet_size / send_cfg.interval))
        for opt, want in ((socket.SO_RCVBUF, want_rx), (socket.SO_SNDBUF, want_tx)):
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, opt, want)
            except OSError:
                pass
        self.socket_buffers = {"rx_requested": want_rx, "rx_granted": self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                               "tx_requested": want_tx, "tx_granted": self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)}
        self.sock.bind(bind); self.sock.settimeout(0.05)
        self.addr, self.dest = self.sock.getsockname(), dest

        self._static_sk, self._peer_static_pk = static_sk, peer_static_pk
        self.exchange = Exchange(mode)
        self.static_ss = _x25519_or_none(_x_part(static_sk), _x_part(peer_static_pk))
        if self.static_ss is not None and mode == "pq":
            self.static_ss = pq_static_secret(self.static_ss, static_sk[2])
        if self.static_ss is None:
            raise ValueError("the peer's identity public key is a low-order point")
        self.insecure_k0_data = insecure_k0_data
        self.run_id = os.urandom(16)
        self.root = derive_root(psk, self.run_id, self.static_ss)
        self.K0 = packet_key(self.root, ZERO32)
        self.key_rows, self.rkey_rows = send_cfg.key_rows(mode), recv_cfg.key_rows(mode)
        self.lock = threading.Lock()
        self.rs_tx, self.rs_rx = RSCode(send_cfg.k, send_cfg.m), RSCode(recv_cfg.k, recv_cfg.m)

        for cfg, what in ((send_cfg, "send"), (recv_cfg, "receive")):
            rows, cycle = cfg.era_blocks * cfg.key_rows(mode), self.carousel_fragments(cfg, mode)
            if rows < 2 * cycle:
                raise ValueError(f"{what} config: an era has {rows} key rows but two carousel passes need "
                                 f"{2 * cycle}; raise era_blocks or key rows")

        # ---- the counter (5.1); validated configuration first, so a bad one burns no reserve
        self._counter_file, self._high_water_file = counter_file, high_water_file
        for path, what in ((counter_file, "--counter-file / counter_file: the counter starts from the clock"),
                           (high_water_file, "--high-water-file / high_water_file: no high-water mark is kept, "
                                             "so an earlier run of the peer can be replayed after a restart")):
            if path is None and warnings:
                print(f"[{role}] WARNING: no {what} (testing only)", file=sys.stderr)
        if insecure_k0_data and warnings:
            print(f"[{role}] WARNING: insecure_k0_data: data is sent under K0 (testing only)", file=sys.stderr)
        if mode == "classical" and warnings:
            print(f"[{role}] WARNING: classical mode is deprecated: a recording of this traffic can be read by "
                  f"someone who later has a quantum computer and the PSK (testing only; use mode 'pq')", file=sys.stderr)
        if counter_file is not None:
            self._counter = read_u64_file(counter_file)
            self._reserved_to = self._counter + COUNTER_RESERVE
            write_u64_file(counter_file, self._reserved_to)
        else:
            self._counter, self._reserved_to = time.time_ns(), None
        era_packets = send_cfg.m * send_cfg.era_blocks
        self._counter = -(-self._counter // era_packets) * era_packets    # start at an era boundary: every era is whole
        self.first_counter = self._counter

        # ---- send side (the channel this peer sends on)
        self._inq = queue.Queue(maxsize=send_cfg.feed_buffer_chunks)
        self._buf = bytearray()
        self._blk = None
        self._era = None                    # era of the block being built
        self._era_key = (None, self.K0)     # (era, key) the current era's data rows and repairs are under
        self._next_key = None               # (era + 1, key) prepared at this era's start, or None
        self._ct_cur = self._ct_next = None # CT(era), CT(era + 1): j(8) || CT, or None
        self._carousel = collections.deque()
        self._peer_ek = None                # (j, EK bytes, own era last heard): the newest key the peer published
        self._ready, self._cond = collections.deque(), threading.Condition()
        self._send_hook = None              # optional attacker on this peer's OUTGOING channel

        # ---- receive side (the channel this peer receives on)
        self._dks = {}                      # own era j -> decapsulation key, the last keep_dk eras
        self._rx_keys = {}                  # peer era g -> K_g, the last keep_eras eras
        self._peer_run = self._peer_root = self._peer_K0 = None
        self._high = None                   # highest counter spent by the peer: accepted, or in a delivered block
        self._high_persisted = None         # (era, value) last written to the high-water file
        if high_water_file and os.path.exists(high_water_file):
            self._high = self._high_persisted = read_u64_file(high_water_file)
        self._seen = 0                      # packets of any kind received, for the trial budgets
        # The trial budgets (PROTOCOL-edge.md 5.3), key rows and data rows: after a trial of a kind, the
        # next one opens trial_interval + r packets later, r drawn uniformly from [0, trial_interval)
        # by a generator seeded from the OS.  A fixed gap would let an attacker who sends one packet
        # just before each genuine key row of a new run take every opening, and keep the run out.
        self._trial_rng = random.Random(os.urandom(32))
        self._next_trial = [0, 0]           # the packet count from which the next trial of each kind is allowed
        self._sess = None
        self._reasm = {}
        # The stall alarm (PROTOCOL-edge.md 5.6): checked on every received datagram and when idle,
        # against the time an era key last arrived (or a run was adopted, or the peer started).
        self._key_time = time.perf_counter()
        self._alarm_time = None

        self.tx = {"sent": 0, "slips": 0, "max_late_s": 0.0, "key_bytes": 0, "key_symbols": 0, "app_bytes": 0,
                   "eras": 0, "eras_keyed": 0, "stale_peer_eks": 0, "errors": 0}
        self.rx = {"accepted": 0, "rejected": 0, "not_ready": 0, "late": 0, "old_run": 0,
                   "untried": 0, "own_run": 0, "runs": 0, "rejoin": 0,
                   "recovered_blocks": 0, "lost_blocks": 0, "lost_by_timeout": 0, "delivered_bytes": 0,
                   "key_objects": 0, "eras_keyed": 0, "max_used_gen": -1, "bootstrap_pkts": 0,
                   "gen_stall_alarms": 0, "delay_alarms": 0, "worst_delay_s": 0.0, "prejoin_blocks": 0,
                   "k0_data_dropped": 0, "errors": 0}
        self.on_alarm = None     # optional callback(kind:str, detail:str)

    # ------------------------------------------------------------------ input
    def feed(self, data):
        self._inq.put(bytes(data))

    def pending_chunks(self):
        """How many feed() chunks are still waiting to be put into packets."""
        return self._inq.qsize()

    def _take(self, n):
        out = bytearray()
        while len(out) < n:
            if not self._buf:
                try:
                    self._buf += self._inq.get_nowait()
                except queue.Empty:
                    break
            if not self._buf:
                break
            t = min(n - len(out), len(self._buf))
            out += self._buf[:t]
            del self._buf[:t]
        return bytes(out)

    # ------------------------------------------------------------------ send side: eras and key frames
    @staticmethod
    def carousel_fragments(cfg, mode):
        """Fragments in one carousel cycle on `cfg`: EK(g), CT(g), CT(g+1) (PROTOCOL-edge.md 3.3)."""
        x = Exchange(mode)
        frag = lambda n: -(-n // cfg.frag_per_symbol)
        return frag(x.EK) + 2 * frag(8 + x.CT)

    def _fragments(self, kind, num, data):
        fps = self.scfg.frag_per_symbol
        parts = [data[i:i + fps] for i in range(0, len(data), fps)] or [b""]
        return [KF.pack(kind, num, i, len(parts)) + part for i, part in enumerate(parts)]

    def _era_start(self, era):
        """The first block of an own era (PROTOCOL-edge.md 4.1): a fresh key pair for the channel we
        receive, an encapsulation for the channel we send, and the carousel for this era."""
        cfg = self.scfg
        with self.lock:
            ek, dk = self.exchange.keygen(self._peer_static_pk)
            self._dks[era] = dk
            for j in [j for j in self._dks if j < era - cfg.keep_dk + 1]:
                del self._dks[j]
            self._era_key = self._next_key if self._next_key and self._next_key[0] == era else (era, self.K0)
            self._ct_cur = self._ct_next if self._ct_next and self._ct_next[0] == era else None
            self._next_key = self._ct_next = None
            heard = self._peer_ek[2] if self._peer_ek is not None else None
            if heard is not None and era - heard > cfg.keep_dk - 1:
                # Not heard for keep_dk - 1 eras: the peer has likely wiped its key (the channel we
                # receive is down).  Encapsulating to it would put data the peer cannot open under a
                # key; K0 keeps the data back instead, and the next EK heard is taken whatever its j.
                self._peer_ek = None
                self.tx["stale_peer_eks"] += 1
            if self._peer_ek is not None:
                j, peer_ek, _ = self._peer_ek
                res = self.exchange.encaps(peer_ek, self._static_sk, self._peer_static_pk)
                if res is not None:
                    ct, ss = res
                    self._next_key = (era + 1, packet_key(self.root, ss))
                    self._ct_next = (era + 1, j.to_bytes(8, "big") + ct)
                    self.tx["eras_keyed"] += 1
            self._era = era
            self.tx["eras"] += 1
            frags = self._fragments(K_EK, era, ek)
            if self._ct_cur:
                frags += self._fragments(K_CT, self._ct_cur[0], self._ct_cur[1])
            if self._ct_next:
                frags += self._fragments(K_CT, self._ct_next[0], self._ct_next[1])
            self._carousel = collections.deque(frags)

    def _next_packet(self):
        cfg = self.scfg
        block_id, idx = divmod(self._counter, cfg.m)
        if self._blk is None or idx == 0:
            era = block_id // cfg.era_blocks
            if era != self._era:
                self._era_start(era)
            srcs, keyed = [], []
            for row in range(cfg.k):
                if row < self.key_rows:
                    body = self._carousel[0]; self._carousel.rotate(-1)
                    self.tx["key_bytes"] += len(body); self.tx["key_symbols"] += 1
                    srcs.append(make_symbol(body, T_KEY, cfg.payload)); keyed.append(self.K0)
                else:
                    # Data only under an era key (PROTOCOL-edge.md 4.1): K0 rows carry decoys.
                    keyed_era = self._era_key[1] != self.K0 or self.insecure_k0_data
                    app = self._take(cfg.app_per_symbol) if keyed_era else b""
                    self.tx["app_bytes"] += len(app)
                    srcs.append(make_symbol(app, T_APP, cfg.payload) if app else make_symbol(b"", T_DUMMY, cfg.payload))
                    keyed.append(self._era_key[1])
            syms = self.rs_tx.encode(srcs)
            keyed += [self._era_key[1]] * cfg.r               # repairs under the era key
            self._blk = (syms, keyed)
        syms, keyed = self._blk
        hdr = HDR.pack(VERSION, self.run_id, self._counter)
        pkt = hdr + ChaCha20Poly1305(keyed[idx]).encrypt(_nonce(self._counter), syms[idx], hdr)
        self._counter += 1
        if self._reserved_to is not None and self._counter > self._reserved_to - COUNTER_RESERVE // 2:
            self._reserved_to += COUNTER_RESERVE
            write_u64_file(self._counter_file, self._reserved_to)
        return pkt

    # ------------------------------------------------------------------ threads
    def _guarded(self, target, what, stop, *args):
        """Runs a thread body; an exception stops the peer and raises an alarm instead of ending
        the thread silently."""
        try:
            target(stop, *args)
        except Exception as e:                           # noqa: BLE001 - reported, then the peer stops
            (self.tx if what != "receive" else self.rx)["errors"] += 1
            print(f"[{self.role}] ERROR in the {what} thread: {e!r}; stopping", file=sys.stderr)
            if self.on_alarm:
                self.on_alarm("error", f"{what} thread: {e!r}")
            stop.set()

    def _producer(self, stop):
        cap = 2 * self.scfg.m
        while not stop.is_set():
            with self._cond:
                while len(self._ready) >= cap and not stop.is_set():
                    self._cond.wait(0.05)
                if stop.is_set():
                    return
            pkt = self._next_packet()
            with self._cond:
                self._ready.append(pkt); self._cond.notify_all()

    def _pacer(self, stop):
        interval, tol = self.scfg.interval, max(self.scfg.interval / 2, 2e-4)
        start, n = None, 0
        while not stop.is_set():
            with self._cond:
                while not self._ready and not stop.is_set():
                    self._cond.wait(0.05)
                if stop.is_set():
                    break
                pkt = self._ready.popleft(); self._cond.notify_all()
            if start is None:
                start = time.perf_counter()
            deadline = start + n * interval
            d = deadline - time.perf_counter()
            if d > 0:
                time.sleep(d)
            late = time.perf_counter() - deadline
            for p in (self._send_hook(pkt, time.perf_counter()) if self._send_hook else (pkt,)):
                self.sock.sendto(p, self.dest); self.tx["sent"] += 1
            n += 1
            if late > tol:
                self.tx["slips"] += 1
            self.tx["max_late_s"] = max(self.tx["max_late_s"], late)
        if self._send_hook is not None and hasattr(self._send_hook, "flush"):
            for p in self._send_hook.flush():          # release packets an attack was holding (reorder/delay)
                self.sock.sendto(p, self.dest); self.tx["sent"] += 1

    def _recv_loop(self, stop, hook):
        while not stop.is_set():
            try:
                data, _ = self.sock.recvfrom(65535)
            except socket.timeout:
                self.tick()        # idle: still age out lost blocks / fire stall alarms (same thread as process)
                continue
            except ConnectionResetError:
                continue           # Windows reports an ICMP port-unreachable (peer not up yet) here; keep streaming
            if hook is not None:
                data = hook(data)
                if data is None:
                    continue
            self.process(data)

    def start(self, stop, recv_hook=None, send_hook=None):
        if self.dest is None:
            raise RuntimeError("dest=(host, port) of the remote peer must be set before start()")
        self._send_hook = send_hook        # tamper with THIS peer's outgoing channel
        self._threads = [threading.Thread(target=self._guarded, args=(t, what, stop, *a), daemon=True)
                         for t, what, a in ((self._producer, "producer", ()), (self._pacer, "pacer", ()),
                                            (self._recv_loop, "receive", (recv_hook,)))]
        for t in self._threads:
            t.start()

    def join(self):
        """Wait for the threads, then write the final high-water mark (PROTOCOL-edge.md 5.1)."""
        for t in self._threads:
            t.join(2)
        self._persist_high(force=True)

    def close(self):
        """Release the UDP port (after the stop event is set and join() has returned)."""
        try:
            self.sock.close()
        except OSError:
            pass

    # ------------------------------------------------------------------ receive side
    def _adopt(self, run_id, root, K0, block_id, counter, now):
        """A packet of a new run of the peer authenticated (PROTOCOL-edge.md 5.3)."""
        self._peer_run, self._peer_root, self._peer_K0 = run_id, root, K0
        self._rx_keys.clear(); self._reasm.clear()
        self._peer_ek = None          # its keys belong to the old run; take the new run's whatever their j
        self._sess = _RxSession(block_id, now)
        self._key_time, self._alarm_time = now, None   # a run was adopted: the stall clock restarts
        self.rx["runs"] += 1
        self._set_high(counter)
        self._persist_high(force=True)

    def _set_high(self, counter):
        if self._high is None or counter > self._high:
            self._high = counter

    def _persist_high(self, force=False):
        """Write the high-water mark on adoption and then once per era (PROTOCOL-edge.md 5.1)."""
        if self._high_water_file and self._high is not None:
            era = self._high // (self.rcfg.m * self.rcfg.era_blocks)
            if (force and self._high != self._high_persisted) or self._high_persisted is None \
                    or era != self._high_persisted // (self.rcfg.m * self.rcfg.era_blocks):
                write_u64_file(self._high_water_file, self._high)
                self._high_persisted = self._high

    def process(self, data):
        cfg = self.rcfg
        now = time.perf_counter()
        self._seen += 1
        self._check_stall(now)                        # every datagram, whatever becomes of it (5.6)
        self._check_silence(now)                      # likewise: junk arriving in an outage cannot hold it off
        if len(data) != cfg.packet_size:
            self.rx["rejected"] += 1; return
        try:
            version, run_id, counter = HDR.unpack(data[:HDR.size])
        except struct.error:
            self.rx["rejected"] += 1; return
        if version != VERSION or data[1:4] != b"\x00\x00\x00" or data[28:32] != b"\x00\x00\x00\x00":
            self.rx["rejected"] += 1; return              # reserved bytes: checked before any key work
        block_id, index = divmod(counter, cfg.m)
        era = block_id // cfg.era_blocks
        hdr = data[:HDR.size]

        if run_id != self._peer_run:
            # A new run of the peer, or a replay of an old one, or junk.  Order first, then budget.
            # This end's own run is never the peer's: both ends derive the same K0 from a run id,
            # so one of its own packets reflected back would authenticate and be adopted.
            if run_id == self.run_id:
                self.rx["own_run"] += 1; return
            if self._high is not None and counter <= self._high:
                self.rx["old_run"] += 1; return
            # Key rows are always under K0; so are the data rows of a run's first era.  Each kind has
            # its own budget of one trial per trial_interval packets or more, so a lost key row cannot
            # delay a new run's adoption, and a run already past its first era is adopted at its next
            # key row.  The gaps are random (see __init__), so junk cannot be timed to take every trial.
            kind = 0 if index < self.rkey_rows else 1
            if self._seen < self._next_trial[kind]:
                self.rx["untried"] += 1; return
            gap = cfg.trial_interval
            self._next_trial[kind] = self._seen + gap + self._trial_rng.randrange(gap)
            root = derive_root(self.psk, run_id, self.static_ss)
            K0 = packet_key(root, ZERO32)
            try:
                pt = ChaCha20Poly1305(K0).decrypt(_nonce(counter), data[HDR.size:], hdr)
            except InvalidTag:
                self.rx["rejected"] += 1; return
            with self.lock:
                self._adopt(run_id, root, K0, block_id, counter, now)
            sess, key_is_era = self._sess, False
        else:
            sess = self._sess
            if block_id < sess.next_block:
                self.rx["late"] += 1; return
            if index < self.rkey_rows:
                key, key_is_era = self._peer_K0, False
            else:
                key = self._rx_keys.get(era)
                key_is_era = key is not None
                if key is None:
                    key = self._peer_K0
            try:
                pt = ChaCha20Poly1305(key).decrypt(_nonce(counter), data[HDR.size:], hdr)
            except InvalidTag:
                if index >= self.rkey_rows and not key_is_era:
                    self.rx["not_ready"] += 1             # an era we hold no key for
                else:
                    self.rx["rejected"] += 1
                return
            self._set_high(counter)
            self._persist_high()
            if block_id - sess.high_block > cfg.rejoin_blocks:
                sess = self._sess = _RxSession(block_id, now)   # a reserve skip or a long outage: start over here
                self.rx["rejoin"] += 1

        # ---- authenticated: commit ----
        # Its era number is the peer's: keys age by it, not by new arrivals, whatever key opened the
        # packet -- including K0 when the link has fallen back (PROTOCOL-edge.md 4.2 step 6).
        for g in [g for g in self._rx_keys if g < era - cfg.keep_eras + 1]:
            del self._rx_keys[g]
        # Only a packet not already held counts as progress: a repeat, which an attacker can replay
        # at will while the block it belongs to is still awaited, restarts no clock (5.6).
        fresh = index not in sess.blocks.get(block_id, ())
        if index >= self.rkey_rows:
            if key_is_era:
                self.rx["max_used_gen"] = max(self.rx["max_used_gen"], era)
                if fresh:
                    self._key_time = now                   # a new packet under an era key: the stall clock restarts
            else:
                self.rx["bootstrap_pkts"] += 1
        # The send time is counted from the session's first block, so the product stays small and exact:
        # a counter taken from the clock (about 1.8e18) times the interval rounds to steps of 0.125 to 0.5 s.
        phi = now - (counter - sess.first_block * cfg.m) * cfg.interval
        if sess.phi_min is None:
            sess.phi_min = phi
        else:
            lag = phi - sess.phi_min                   # how far behind the fastest path this packet arrived
            if lag > sess.worst_delay:
                sess.worst_delay = lag
                self.rx["worst_delay_s"] = max(self.rx["worst_delay_s"], lag)
            if cfg.delay_alarm_s and lag > cfg.delay_alarm_s:
                self.rx["delay_alarms"] += 1
                if self.on_alarm:
                    self.on_alarm("delay", f"packet {lag*1e3:.1f} ms behind the fastest path")
            # Two machines, two clocks: let the baseline creep up by at most clock_tolerance s/s so
            # steady drift is absorbed, while a genuinely faster arrival still pulls it down at once.
            crept = sess.phi_min + cfg.clock_tolerance * (now - sess.phi_time)
            sess.phi_min = min(phi, crept)
        sess.phi_time = now
        sess.blocks.setdefault(block_id, {})[index] = pt
        if index >= self.rkey_rows and not key_is_era:
            sess.k0_rows.setdefault(block_id, set()).add(index)    # this block carries no data (4.2)
        sess.high_block = max(sess.high_block, block_id)
        if fresh:
            sess.last_arrival = now                     # the silence clock: a replayed repeat restarts it no more than junk
        if block_id > sess.next_block and sess.moved_on_at is None:
            sess.moved_on_at = now
        self.rx["accepted"] += 1
        if index < self.rkey_rows:                      # a key row: key frames act at once
            typ, body = parse_symbol(pt)
            if typ == T_KEY and len(body) >= KF.size:
                self._key_frame(body, now)
        self._drain(sess, now)

    def _emit(self, buf, now, block_id):
        """Deliver one block.  Application data counts only from a block whose every data row and
        repair opened under an era key, decided per symbol as it was placed (PROTOCOL-edge.md 4.2): K0
        rows can be read and forged with the PSK and an identity key, so a sender never puts data
        there and a receiver never delivers it, even if the era key arrived before delivery."""
        era_keyed = not self._sess.k0_rows.pop(block_id, None)
        for i, s in enumerate(self.rs_rx.decode(buf)):
            typ, body = parse_symbol(s)
            if typ == T_APP and (i < self.rkey_rows or not era_keyed):
                self.rx["k0_data_dropped"] += 1
            elif typ == T_APP:
                if body:
                    self.rx["delivered_bytes"] += len(body); self.on_data(body)
            elif typ == T_KEY and i < self.rkey_rows and len(body) >= KF.size:
                self._key_frame(body, now)     # a key row rebuilt by FEC: the one that arrived was fed already
            # T_DUMMY (and anything unknown) is a decoy
        self.rx["recovered_blocks"] += 1

    def _key_frame(self, body, now):
        """Feed one key-frame fragment to the reassembler; act on a completed object."""
        kind, num, idx, total = KF.unpack(body[:KF.size])
        if kind not in (K_EK, K_CT):
            return
        entry = self._reasm.get((kind, num))
        if entry is None:
            if total == 0 or total > MAX_FRAGMENTS or idx >= total:
                return
            if len(self._reasm) >= MAX_REASSEMBLY:          # bounded: drop the oldest object in progress
                del self._reasm[min(self._reasm, key=lambda k_: k_[1])]
            entry = self._reasm[(kind, num)] = {"total": total, "parts": {}, "done": False}
        if entry["done"] or total != entry["total"] or idx >= entry["total"]:
            return
        part = body[KF.size:]
        if idx in entry["parts"]:
            if entry["parts"][idx] != part:                # conflicting fragments: start this object over
                del self._reasm[(kind, num)]
            return
        entry["parts"][idx] = part
        if len(entry["parts"]) < entry["total"]:
            return
        entry["done"] = True
        data = b"".join(entry["parts"][i] for i in range(entry["total"]))
        self.rx["key_objects"] += 1
        with self.lock:
            if kind == K_EK and len(data) == self.exchange.EK:
                if self._peer_ek is None or num > self._peer_ek[0]:
                    self._peer_ek = (num, data, self._era)   # the sending side uses it at its next era start
                elif num == self._peer_ek[0]:
                    self._peer_ek = (num, self._peer_ek[1], self._era)   # a repeat: still current
            elif kind == K_CT and len(data) > 8:
                j = int.from_bytes(data[:8], "big")
                dk = self._dks.get(j)
                ss = self.exchange.decaps(dk, data[8:], self._static_sk, self._peer_static_pk) if dk is not None else None
                if ss is not None and num not in self._rx_keys:
                    self._rx_keys[num] = packet_key(self._peer_root, ss)
                    for g in [g for g in self._rx_keys if g < num - self.rcfg.keep_eras + 1]:
                        del self._rx_keys[g]
                    self.rx["eras_keyed"] += 1
                    # The stall clock restarts only when a new packet opens under an era key (process),
                    # not here: a holder of K0 could feed ciphertexts that yield useless keys.
        for key in [k_ for k_ in self._reasm if k_[1] < num - 3]:
            del self._reasm[key]

    def _drain(self, sess, now=None, idle=False):
        """Deliver what is complete, in order, and give up on what is lost.  `idle` is True when
        called from tick() (the socket timed out): only then is silence evidence, because a
        receiver that was merely starved of CPU sees its backlog as a burst, not as a gap."""
        cfg = self.rcfg
        now = now if now is not None else time.perf_counter()
        while True:
            nd = sess.next_block
            buf = sess.blocks.get(nd)
            if buf is not None and len(buf) >= cfg.k:
                self._emit(buf, now, nd); sess.blocks.pop(nd, None); self._advance(sess, nd + 1, now)
                self._set_high((nd + 1) * cfg.m - 1)        # a delivered block spends all of its counters
                continue
            # A block is given up only on evidence from ARRIVALS, never from the sender's schedule:
            #   (a) the stream has moved on: a later block started arriving `grace` seconds ago, or
            #   (b) the socket is idle and nothing new has arrived for `grace` seconds, and this block
            #       is one we know exists.
            grace = cfg.loss_timeout_blocks * cfg.m * cfg.interval
            moved_on = sess.moved_on_at is not None and now - sess.moved_on_at >= grace
            silent = (idle and nd <= sess.high_block and sess.last_arrival is not None
                      and now - sess.last_arrival >= grace)
            overdue = moved_on or silent
            if sess.high_block - nd > cfg.reorder_window or overdue:
                # Blocks before the first one we saw were sent before we were listening: not losses.
                sess.k0_rows.pop(nd, None)
                if sess.first_block > 0 and (nd < sess.first_block and not buf or nd == sess.first_block):
                    self.rx["prejoin_blocks"] += 1
                    sess.blocks.pop(nd, None); self._advance(sess, nd + 1, now); continue
                self.rx["lost_blocks"] += 1
                if overdue:
                    self.rx["lost_by_timeout"] += 1
                if self.on_alarm:
                    self.on_alarm("loss", f"block {nd} unrecoverable")
                sess.blocks.pop(nd, None); self._advance(sess, nd + 1, now); continue
            break

    @staticmethod
    def _advance(sess, new_next, now):
        sess.next_block = new_next
        sess.moved_on_at = now if sess.high_block > new_next else None

    def _check_stall(self, now):
        """Alarm when no new packet has opened under an era key for more than stall_eras of the
        peer's eras, whatever has been arriving meanwhile: nothing (the peer is silent), data under
        K0, junk, or an earlier run replayed or locked out by a rolled-back counter file (5.1).

        As the C's alarm by count does, the alarm wipes era keys only if no new packet of the run
        (one that authenticated under any key, a K0 key row or the adopting packet included, and that
        the window took as new) arrived since the stall clock last restarted, and then only the keys
        of eras up to the newest the run has shown (all of them before a run is adopted).  While new
        packets come, even under K0, the peer's counter ages the keys, and a key that came in ahead
        of its era is about to open that era's data: wiping it would lose the data until the
        carousel brought the CT again, as a flood of junk while the first keyed era began did in the
        C.  (Here the silence rule, _check_silence, wipes them all when no new packet has come for as
        long.)"""
        cfg = self.rcfg
        window = cfg.stall_eras * cfg.era_blocks * cfg.m * cfg.interval
        since = self._key_time if self._alarm_time is None else max(self._key_time, self._alarm_time)
        if now - since > window:                         # one alarm per stall window while the stall lasts
            self.rx["gen_stall_alarms"] += 1
            self._alarm_time = now
            sess = self._sess
            none_new = sess is None or sess.last_arrival is None or sess.last_arrival <= since
            if self._rx_keys and none_new:
                self._forget_era_keys(None if sess is None or self._high is None
                                      else self._high // (cfg.m * cfg.era_blocks))
            if self.on_alarm:
                what = "no run of the peer adopted" if self._sess is None else "no new era key"
                self.on_alarm("stall", f"{what} for over {cfg.stall_eras} eras")

    def _check_silence(self, now):
        """Nothing new and authenticated from the current peer run for stall_eras of its eras: its
        counter cannot age the era keys, so forget them (PROTOCOL-edge.md 4.2 step 6, 5.6).  Measured
        on the monotonic clock from the last packet of the run that authenticated, under any key, and
        was not a repeat of one already held: a replayed repeat restarts it no more than junk does, or
        one replay every ~2.9 s would keep the keys for hours.  Checked on every datagram as well as
        when the socket is idle, so junk arriving faster than the receive timeout cannot put it off."""
        sess = self._sess
        if self._rx_keys and sess is not None and sess.last_arrival is not None:
            era_s = self.rcfg.era_blocks * self.rcfg.m * self.rcfg.interval
            if now - sess.last_arrival > self.rcfg.stall_eras * era_s:
                self._forget_era_keys()

    def _forget_era_keys(self, through=None):
        """Wipe the era keys of every era up to `through` (None: all of them), and the CT objects
        they came from: the reassembler ignores repeats of an object it has finished, and the
        carousel's repeats of the current era's CT must derive its key again when traffic resumes
        (PROTOCOL-edge.md 5.2)."""
        with self.lock:
            for g in [g for g in self._rx_keys if through is None or g <= through]:
                del self._rx_keys[g]
            for key in [k_ for k_ in self._reasm if k_[0] == K_CT and (through is None or k_[1] <= through)]:
                del self._reasm[key]

    def tick(self):
        """Call periodically so loss and stall alarms fire even when no packets arrive."""
        now = time.perf_counter()
        if self._sess is not None:
            self._drain(self._sess, now, idle=True)
        self._check_silence(now)
        self._check_stall(now)
        return self.health()

    def gen_stalled(self):
        era_s = self.rcfg.era_blocks * self.rcfg.m * self.rcfg.interval
        return time.perf_counter() - self._key_time > self.rcfg.stall_eras * era_s

    def health(self):
        return {"max_used_gen": self.rx["max_used_gen"], "gen_stalled": self.gen_stalled(),
                "worst_delay_s": self.rx["worst_delay_s"], "lost_blocks": self.rx["lost_blocks"],
                "lost_by_timeout": self.rx["lost_by_timeout"], "gen_stall_alarms": self.rx["gen_stall_alarms"],
                "delay_alarms": self.rx["delay_alarms"]}

    def flush(self):
        sess = self._sess
        if sess is None:
            return
        while True:
            buf = sess.blocks.get(sess.next_block)
            if buf is not None and len(buf) >= self.rcfg.k:
                self._emit(buf, time.perf_counter(), sess.next_block); sess.blocks.pop(sess.next_block, None)
                self._set_high((sess.next_block + 1) * self.rcfg.m - 1)   # a delivered block spends its counters
                self._advance(sess, sess.next_block + 1, time.perf_counter())
            else:
                break


def make_link(mode, fwd=None, bwd=None, psk=None, on_enclave_data=None, on_external_data=None):
    """Build an (enclave, external) peer pair wired to each other over loopback.
    Forward = external.send (high) -> enclave.recv; backward = enclave.send (low) -> external.recv."""
    fwd, bwd = fwd or forward_config(), bwd or backward_config()
    psk = psk or os.urandom(32)
    pair = os.urandom(32)                  # quantum-safe mode: the pair secret both ends share
    e_sk, e_pk = Exchange.generate_identity(mode, pair)
    x_sk, x_pk = Exchange.generate_identity(mode, pair)
    enclave = Peer("enclave", psk, send_cfg=bwd, recv_cfg=fwd, on_data=on_enclave_data or (lambda b: None),
                   static_sk=e_sk, peer_static_pk=x_pk, mode=mode, warnings=False)
    external = Peer("external", psk, send_cfg=fwd, recv_cfg=bwd, on_data=on_external_data or (lambda b: None),
                    static_sk=x_sk, peer_static_pk=e_pk, mode=mode, warnings=False)
    enclave.dest, external.dest = external.addr, enclave.addr
    return enclave, external, psk


# =============================================================================
# Two machines  (run `python secure_link.py --help` for all flags)
# =============================================================================
def make_peer(role, psk, static_sk, peer_static_pk, mode, bind, dest, on_data, fwd=None, bwd=None,
              counter_file=None, high_water_file=None):
    """One end of the link.  Both machines must build fwd/bwd from the same presets with the same
    overrides (packet_size, k, r, interval, era_blocks, key rows all go into the wire format or the
    receiver's timing), or every packet is rejected."""
    fwd, bwd = fwd or forward_config(), bwd or backward_config()
    send_cfg, recv_cfg = (bwd, fwd) if role == "enclave" else (fwd, bwd)
    return Peer(role, psk, send_cfg, recv_cfg, on_data, static_sk, peer_static_pk,
                mode=mode, bind=bind, dest=dest, counter_file=counter_file, high_water_file=high_water_file)


def write_hex(path, data, secret=False):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if secret else 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(data.hex() + "\n")


def read_hex(path):
    with open(path) as f:
        return bytes.fromhex(f.read().strip())


# =============================================================================
# Key files (PROTOCOL-edge.md 2): what each end holds in production
#   key file   (one per end, mode 0600)        share file (the second location)
#     role <enclave|external>                    psk-share-b <64 hex>
#     secret-key <64 hex>
#     peer-public-key <64 hex>
#     kem-secret-key <4800 hex>                  (quantum-safe mode: this end's static ML-KEM dk)
#     peer-kem-public-key <2368 hex>             (quantum-safe mode: the peer's static ML-KEM ek)
#     pair-secret <64 hex>                       (quantum-safe mode: the same in both key files)
#     psk-share-a <64 hex>
# psk = psk_from_shares(share_a, share_b).  Keep the share file somewhere else than the key file
# (another disk, a token, a separately provisioned secret store): one leaked location gives no PSK.
# =============================================================================
def _read_fields(path):
    """The `name value` lines of a key file or a share file.  As the C does (core/src/session.c), a
    file that other users could read or write is refused: its secrets may already have been read,
    and using them would hide that."""
    fields = {}
    with open(path) as f:
        mode = os.fstat(f.fileno()).st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ValueError(f"{path}: other users can read or write it (mode {mode & 0o777:04o}); a file of "
                             f"secrets must be its owner's alone: chmod 600 {path}")
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                name, _, value = line.partition(" ")
                fields[name] = value.strip()
    return fields


def _hex32(fields, name, path, n=32):
    try:
        value = bytes.fromhex(fields[name])
    except KeyError:
        raise ValueError(f"{path}: no '{name}' line") from None
    except ValueError:
        raise ValueError(f"{path}: '{name}' is not hex") from None
    if len(value) != n:
        raise ValueError(f"{path}: '{name}' must be {n} bytes ({2 * n} hex digits)")
    return value


def _kem_keys_work(dk, peer_ek):
    """The C's check of a key file's static ML-KEM keys (core/src/session.c): this end's dk passes
    FIPS 203's checks and decapsulates what is encapsulated to the ek inside it, and the peer's ek
    passes the modulus check."""
    if not (mlkem_dk_valid(dk) and mlkem_ek_valid(peer_ek)):
        return False
    try:
        ct, ss = kem().encaps(dk[1152:1152 + _KEM.PK])
        return hmac.compare_digest(kem().decaps(dk, ct), ss)
    except ValueError:                  # a backend's own refusal (kyber-py and pqcrypto raise ValueError)
        return False


def load_keys(role, key_file, share_file, mode="classical"):
    """(psk, identity secret key, peer identity public key) from this end's two files.  In
    quantum-safe mode the identity keys are the pairs of Exchange.generate_identity('pq'), and the
    key file must hold the ML-KEM halves (kem-secret-key, peer-kem-public-key).  The keys are checked
    as the C checks them, and a bad one is a ValueError naming the file: the peer's X25519 key must
    not be a low-order point, this end's ML-KEM key must decapsulate, and the peer's must pass FIPS
    203's modulus check."""
    k, s = _read_fields(key_file), _read_fields(share_file)
    if k.get("role") != role:
        raise ValueError(f"{key_file}: made for role '{k.get('role')}', not '{role}'")
    psk = psk_from_shares(_hex32(k, "psk-share-a", key_file), _hex32(s, "psk-share-b", share_file))
    sk, pk = _hex32(k, "secret-key", key_file), _hex32(k, "peer-public-key", key_file)
    if _x25519_or_none(sk, pk) is None:
        raise ValueError(f"{key_file}: the peer public key is a low-order point")
    if mode == "pq":
        sk = (sk, _hex32(k, "kem-secret-key", key_file, _KEM.SK), _hex32(k, "pair-secret", key_file))
        pk = (pk, _hex32(k, "peer-kem-public-key", key_file, _KEM.PK))
        if not _kem_keys_work(sk[1], pk[1]):
            raise ValueError(f"{key_file}: an ML-KEM key is malformed (this end's does not decapsulate, or the "
                             f"peer's is not a valid encapsulation key)")
    return psk, sk, pk


def generate_keys(directory):
    """Writes enclave.key, external.key and psk-share-b.key into `directory` (which must not hold them
    yet).  Install each .key file on its own end and psk-share-b.key on both, in a second location."""
    os.makedirs(directory, exist_ok=True)
    share_a, share_b, pair = os.urandom(32), os.urandom(32), os.urandom(32)
    keys = {r: x25519_keypair() for r in ROLES}
    try:
        kem_keys = {r: kem().keygen() for r in ROLES}           # (ek, dk): the quantum-safe mode's identities
    except Exception:
        kem_keys = None
        print("generate_keys: no ML-KEM library: the key files hold no ML-KEM identity and work in classical "
              "mode only, which is deprecated and switched off; install pqcrypto or kyber-py and make them again",
              file=sys.stderr)

    def write(name, text):
        fd = os.open(os.path.join(directory, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
    for role in ROLES:
        other = ROLES[1 - ROLES.index(role)]
        kem_lines = (f"kem-secret-key {kem_keys[role][1].hex()}\npeer-kem-public-key {kem_keys[other][0].hex()}\n"
                     f"pair-secret {pair.hex()}\n" if kem_keys else "")
        write(f"{role}.key", f"# secure link key file for the {role}: keep secret (mode 0600)\n"
                             f"role {role}\nsecret-key {keys[role][0].hex()}\n"
                             f"peer-public-key {keys[other][1].hex()}\n{kem_lines}psk-share-a {share_a.hex()}\n")
    write("psk-share-b.key", "# second PSK share: install on both ends, apart from the .key file\n"
                             f"psk-share-b {share_b.hex()}\n")


def hostport(s):
    host, port = s.rsplit(":", 1)
    return host, int(port)


def _selftest():
    """Both peers in this process over loopback."""
    for mode in MODES:
        if classical_mode_off(mode):
            print("[classical] skipped: deprecated and switched off (CLASSICAL_MODE)")
            continue
        if mode == "pq":
            try:
                kem()
            except Exception:
                print("[pq] skipped: no ML-KEM library is installed (pip install pqcrypto, or kyber-py)")
                continue
        got_e, got_x = bytearray(), bytearray()
        fwd, bwd = forward_config(era_blocks=24), backward_config()     # room for the quantum-safe carousels
        enclave, external, _ = make_link(mode, fwd, bwd, on_enclave_data=got_e.extend, on_external_data=got_x.extend)
        stop = threading.Event()
        enclave.start(stop); external.start(stop)
        msg_fwd, msg_bwd = os.urandom(200_000), os.urandom(20_000)
        external.feed(msg_fwd); enclave.feed(msg_bwd)
        time.sleep(4.5); stop.set(); enclave.join(); external.join(); enclave.flush(); external.flush()
        print(f"[{mode}] forward intact={bytes(got_e)==msg_fwd} eras keyed={enclave.rx['eras_keyed']}  "
              f"backward intact={bytes(got_x)==msg_bwd} eras keyed={external.rx['eras_keyed']}  "
              f"key bytes fwd={external.tx['key_bytes']} bwd={enclave.tx['key_bytes']}")


# =============================================================================
# Deterministic key material from a shared passphrase (testing convenience)
# =============================================================================
DEMO_SECRET = "secure-link demo passphrase -- CHANGE ME"


def _kdf(secret, info, n=32):
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=b"secure-link/derive", info=info).derive(secret.encode())


def derive_psk(secret):
    return _kdf(secret, b"psk")


def derive_identity(secret, label, mode="classical"):
    """The identity for a role, deterministically from (secret, label), so both machines compute
    the same (sk, pk) without exchanging key files.  Classical: the X25519 pair.  Quantum-safe:
    ((x25519 sk, ML-KEM dk), (x25519 pk, ML-KEM ek)), the ML-KEM key from KeyGen_internal(d, z)
    with d and z derived from the secret; that needs kyber-py, the one library here with the
    seeded internal form of FIPS 203."""
    x_sk = _kdf(secret, b"id/x25519/" + label)
    x_pk = X25519PrivateKey.from_private_bytes(x_sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if mode != "pq":
        return x_sk, x_pk
    try:
        from kyber_py.ml_kem import ML_KEM_768 as KY
    except ImportError:
        raise RuntimeError("a quantum-safe identity from a passphrase needs kyber-py (pip install kyber-py); "
                           "or use key files (--keygen)") from None
    ek, dk = KY._keygen_internal(_kdf(secret, b"id/mlkem-d/" + label), _kdf(secret, b"id/mlkem-z/" + label))
    return (x_sk, bytes(dk), _kdf(secret, b"pair")), (x_pk, bytes(ek))


# =============================================================================
# Threat models: attacks injected onto this peer's OUTGOING channel.
# A hook is callable(pkt, now)->iterable[bytes]; optional flush()->iterable.
# =============================================================================
class _Attack:
    name = "none"

    def __init__(self, cfg, rate=0.0, window=8, ms=40.0, seed=None):
        self.cfg, self.rate, self.window, self.ms = cfg, rate, window, ms
        self.rng = random.Random(seed)
        self.n_in = self.n_out = self.n_hit = 0

    def __call__(self, pkt, now):
        self.n_in += 1
        out = list(self._apply(pkt, now))
        self.n_out += len(out)
        return out

    def _apply(self, pkt, now):
        yield pkt

    def flush(self):
        return []

    def report(self):
        return f"attack {self.name}: saw {self.n_in} pkts, emitted {self.n_out}, affected {self.n_hit}"


class _Tamper(_Attack):
    name = "tamper"      # flip a ciphertext/tag bit -> AEAD InvalidTag -> rejected

    def _apply(self, pkt, now):
        if self.rng.random() < self.rate:
            self.n_hit += 1
            b = bytearray(pkt)
            i = self.rng.randrange(HDR.size, len(b))          # leave the parseable header; corrupt ct/tag
            b[i] ^= 1 << self.rng.randrange(8)
            yield bytes(b)
        else:
            yield pkt


class _Drop(_Attack):
    name = "drop"        # delete packets -> Reed-Solomon recovers up to r per block

    def _apply(self, pkt, now):
        if self.rng.random() < self.rate:
            self.n_hit += 1
            return
        yield pkt


class _Duplicate(_Attack):
    name = "duplicate"   # resend the same packet -> same (block,index) slot; block emits once

    def _apply(self, pkt, now):
        yield pkt
        if self.rng.random() < self.rate:
            self.n_hit += 1
            yield pkt


class _Forge(_Attack):
    name = "forge"       # inject well-formed garbage under the real run id -> AEAD rejects

    def _apply(self, pkt, now):
        yield pkt
        if self.rng.random() < self.rate:
            self.n_hit += 1
            v, run_id, counter = HDR.unpack(pkt[:HDR.size])
            hdr = HDR.pack(VERSION, run_id, counter + self.rng.randrange(1, 64))
            yield hdr + os.urandom(len(pkt) - HDR.size)


class _Replay(_Attack):
    name = "replay"      # re-send an earlier packet -> old counter is late/duplicate, never re-delivered

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.hist = collections.deque(maxlen=512)

    def _apply(self, pkt, now):
        yield pkt
        if self.hist and self.rng.random() < self.rate:
            self.n_hit += 1
            yield self.rng.choice(self.hist)
        self.hist.append(pkt)


class _Reorder(_Attack):
    name = "reorder"     # shuffle within a window -> reorder window + erasure absorb it

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.buf = []

    def _apply(self, pkt, now):
        self.buf.append(pkt)
        if len(self.buf) >= self.window:
            self.rng.shuffle(self.buf)
            self.n_hit += len(self.buf)
            yield from self.buf
            self.buf = []

    def flush(self):
        self.rng.shuffle(self.buf)
        out, self.buf = self.buf, []
        return out


class _Delay(_Attack):
    name = "delay"       # hold a fraction of packets by ms (jitter) -> future margin + loss timeout tolerate it

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.heap, self.seq = [], 0

    def _apply(self, pkt, now):
        if self.rng.random() < self.rate:
            self.n_hit += 1
            heapq.heappush(self.heap, (now + self.ms / 1000.0, self.seq, pkt)); self.seq += 1
        else:
            yield pkt
        while self.heap and self.heap[0][0] <= now:
            yield heapq.heappop(self.heap)[2]

    def flush(self):
        out = [p for _, _, p in sorted(self.heap)]; self.heap = []
        return out


ATTACKS = {c.name: c for c in (_Tamper, _Drop, _Duplicate, _Forge, _Replay, _Reorder, _Delay)}
_ATTACK_DEFAULTS = {"tamper": dict(rate=0.05), "drop": dict(rate=0.10), "duplicate": dict(rate=0.20),
                    "forge": dict(rate=0.10), "replay": dict(rate=0.10), "reorder": dict(window=8),
                    "delay": dict(rate=0.15, ms=40.0)}


def make_attack(name, cfg, rate=None, window=None, ms=None, seed=None):
    if name in (None, "none"):
        return None
    d = _ATTACK_DEFAULTS.get(name, {})
    return ATTACKS[name](cfg,
                         rate=d.get("rate", 0.0) if rate is None else rate,
                         window=d.get("window", 8) if window is None else window,
                         ms=d.get("ms", 40.0) if ms is None else ms, seed=seed)


# =============================================================================
# Run one end of the link, generating and logging a labelled plaintext stream
# =============================================================================
def _line_logger(tag):
    buf = bytearray()

    def on_data(b):
        buf.extend(b)
        while True:
            i = buf.find(b"\n")
            if i < 0:
                return
            line = bytes(buf[:i]); del buf[:i + 1]
            print(f"[{tag}] RX  {line.decode('utf-8', 'replace')}", flush=True)
    return on_data


def _sender(stop, peer, role, rate):
    while not stop.is_set() and peer.rx["accepted"] == 0:
        if stop.wait(0.05):
            return
    n, period, nxt = 0, 1.0 / rate, time.perf_counter()
    while not stop.is_set():
        content = f"{role}#{n:06d} {os.urandom(4).hex()}"
        print(f"[{role}] TX  {content}", flush=True)
        peer.feed((content + "\n").encode())
        n += 1; nxt += period
        d = nxt - time.perf_counter()
        if d > 0:
            stop.wait(d)


def _run(role, address, a):
    if a.key_file is not None:
        if a.psk_share_file is None:
            raise SystemExit("--key-file needs --psk-share-file (the PSK's second share)")
        try:
            psk, static_sk, peer_pk = load_keys(role, a.key_file, a.psk_share_file, a.mode)
        except (OSError, ValueError) as e:
            raise SystemExit(f"[{role}] {e}") from None
    else:
        secret = a.secret or DEMO_SECRET
        print(f"[{role}] WARNING: keys derived from {'--secret' if a.secret else 'the built-in demo passphrase'}: "
              f"one passphrase gives the PSK and both identity keys, can be guessed offline from one recorded "
              f"packet, and is visible in ps.  Testing only; use --key-file and --psk-share-file.", file=sys.stderr)
        psk = derive_psk(secret)
        e_sk, e_pk = derive_identity(secret, b"enclave", a.mode)
        x_sk, x_pk = derive_identity(secret, b"external", a.mode)
        static_sk, peer_pk = (e_sk, x_pk) if role == "enclave" else (x_sk, e_pk)

    peer_host, peer_port = hostport(address)
    bind = (a.bind, a.listen if a.listen is not None else peer_port)
    peer = make_peer(role, psk, static_sk, peer_pk, a.mode, bind=bind, dest=(peer_host, peer_port),
                     on_data=_line_logger(role), counter_file=a.counter_file, high_water_file=a.high_water_file)
    peer.on_alarm = lambda kind, detail: print(f"[{role}] ALARM {kind}: {detail}", file=sys.stderr)
    attack = make_attack(a.attack, peer.scfg, rate=a.attack_rate, window=a.attack_window, ms=a.attack_ms)

    stop = threading.Event()
    peer.start(stop, send_hook=attack)
    threading.Thread(target=_sender, args=(stop, peer, role, a.msg_rate), daemon=True).start()
    verb = "initiating to" if role == "enclave" else "waiting for"
    note = f", injecting '{attack.name}' on {role}->{'external' if role=='enclave' else 'enclave'}" if attack else ""
    print(f"[{role}] {a.mode}: listening on {peer.addr}, {verb} {peer.dest}{note}. Ctrl-C to stop.", file=sys.stderr)
    try:
        if a.seconds:
            stop.wait(a.seconds)
        else:
            while not stop.wait(0.5):
                pass
    except KeyboardInterrupt:
        pass
    stop.set(); peer.join(); peer.flush()
    if attack:
        print(f"[{role}] {attack.report()}", file=sys.stderr)
    print(f"[{role}] tx={peer.tx}", file=sys.stderr)
    print(f"[{role}] rx={peer.rx}", file=sys.stderr)


def _cli(argv):
    ap = argparse.ArgumentParser(
        description="Secure enclave <-> external link. With no role flag, runs the loopback self-test.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="threat models for --attack: " + ", ".join(ATTACKS))
    role = ap.add_mutually_exclusive_group()
    role.add_argument("--enclave", metavar="EXTERNAL_ADDR",
                      help="run as the enclave and initiate the link to the external at host:port")
    role.add_argument("--external", metavar="ENCLAVE_ADDR",
                      help="run as the external and wait for the enclave at host:port")
    ap.add_argument("--mode", choices=MODES, default=DEFAULT_MODE,
                    help="key-exchange mode (default: pq; classical is deprecated and switched off)")
    ap.add_argument("--key-file", help="this end's key file (see --keygen); production keys")
    ap.add_argument("--psk-share-file", help="the PSK's second share, kept apart from the key file")
    ap.add_argument("--keygen", metavar="DIR", help="write enclave.key, external.key and psk-share-b.key into DIR, then exit")
    ap.add_argument("--secret", help="testing only: a passphrase both sides derive every key from")
    ap.add_argument("--counter-file", help="file holding this sender's packet counter across restarts")
    ap.add_argument("--high-water-file", help="file holding the highest counter accepted from the peer")
    ap.add_argument("--listen", type=int, metavar="PORT",
                    help="local UDP port to receive on (default: same port as the peer address)")
    ap.add_argument("--bind", default="0.0.0.0", help="local interface to bind (default: 0.0.0.0)")
    ap.add_argument("--attack", choices=["none", *ATTACKS], default="none",
                    help="inject a threat model on this side's outgoing channel (default: none)")
    ap.add_argument("--attack-rate", type=float, help="probability per packet for tamper/drop/duplicate/forge/replay/delay")
    ap.add_argument("--attack-window", type=int, help="shuffle window for reorder")
    ap.add_argument("--attack-ms", type=float, help="hold time in ms for delay")
    ap.add_argument("--msg-rate", type=float, default=2.0, help="plaintext lines generated per second (default: 2)")
    ap.add_argument("--seconds", type=float, default=0.0, help="run for this long then stop (default: 0 = until Ctrl-C)")
    a = ap.parse_args(argv)
    if classical_mode_off(a.mode):
        ap.error("--mode classical: " + classical_mode_off(a.mode))
    if a.keygen:
        generate_keys(a.keygen)
        print(f"wrote {a.keygen}/enclave.key, external.key, psk-share-b.key", file=sys.stderr)
    elif a.enclave:
        _run("enclave", a.enclave, a)
    elif a.external:
        _run("external", a.external, a)
    else:
        _selftest()


if __name__ == "__main__":
    _cli(sys.argv[1:])
