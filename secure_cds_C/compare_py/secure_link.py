#!/usr/bin/env python3
"""
Secure two-way link between a WEIGHT ENCLAVE and an EXTERNAL peer.

  Forward  = External -> Weight Enclave   (high throughput)
  Backward = Weight Enclave -> External   (low throughput)

Each direction is an independent one-way data diode: fixed-size packets at a
constant rate (decoy packets when idle), every packet authenticated-encrypted,
losses repaired by Reed-Solomon erasure coding -- never by acknowledgements.

Two interchangeable key-exchange modes share everything else:

  mode="classical"   per-generation X25519 ratchet; identity = static X25519.
  mode="pq"          hybrid X25519 + ML-KEM-768 ratchet; identity = static
                     X25519 (hybrid) + static ML-KEM-768.  Quantum-safe.

Key material travels IN-BAND, as fragments inside the error-corrected stream
(the lattice keys are too big for a per-packet header).  A generation's key
objects are repeated every few blocks until the generation is superseded, so
loss only delays the ratchet.

Wire format v8.  This copy (secure_cds_C/compare_py) is the reference for the C
port in secure_cds_C/fixed_rate_sender; it differs from secure_cds only in the
wire format: a 32-byte header (three reserved zero bytes after the version), a
generation mask from one ChaCha20 block under a per-session key, and an explicit
dummy symbol type.  Key labels and the key schedule are unchanged.

Key schedule (both modes)
  session_root = HKDF(PSK || X25519(static_me, static_peer), salt = session_id)
  packet_key   = HKDF(session_root, salt = S_g)      S_NONE = zeros (bootstrap)
  mask_key     = HKDF(session_root, salt = none, info = "udp-link/v8 mask key")
  gen mask     = ChaCha20(mask_key, block 0, nonce = 0^4 || counter)[0:4], XORed onto the header's generation
  classical:   S_g = X25519(eph_me_g, eph_peer_g)
  pq:          S_g = H(X25519 part || KEM secrets of generation g (both directions)
                        || KEM secrets to the two STATIC identity keys)
A quantum adversary breaks the X25519 parts only; in pq mode every packet key
also needs lattice secrets, and every session needs the static lattice secrets,
so neither confidentiality nor authentication falls.

Dependencies: numpy, cryptography; for mode="pq": pqcrypto (C) or kyber-py (pure Python).

Running the two roles on separate machines: see the "Two machines" section at the end
(`keygen` / `psk` / `run` subcommands, and make_peer() for embedding).
"""

import argparse
import collections
import hashlib
import heapq
import os
import queue
import random
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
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


ZERO32 = b"\x00" * 32
GEN_NONE = 0xFFFFFFFF      # bootstrap: root key only
GEN_BEACON = 0xFFFFFFFE    # key frames: root + static lattice secrets (pq) -- always derivable
MAX_GEN = 0xFFFF0000            # real generation numbers stay below this; above are reserved markers
ROLES = ("enclave", "external")


# =============================================================================
# Key exchange strategies
# =============================================================================
class ClassicalExchange:
    """Per-generation X25519.  Identity: static X25519 (bound into the session root)."""
    name = "classical"
    needs_resp = False

    @staticmethod
    def generate_identity():
        return x25519_keypair()

    def __init__(self, role, static_sk, peer_static_pk):
        self.role = role
        self.static_ss = x25519(static_sk, peer_static_pk)
        self.own, self.peer, self._S = {}, {}, {}

    def reset_peer(self):
        self.peer.clear()
        self._S.clear()

    def advert(self, gen):
        if gen not in self.own:
            self.own[gen] = x25519_keypair()
        return self.own[gen][1]

    def on_peer_advert(self, gen, data, peer_has_statics=False):
        if len(data) != 32:
            return None
        self.peer.setdefault(gen, data)
        return None

    def on_peer_resp(self, gen, data):
        pass

    def established(self, gen):
        return gen in self.own and gen in self.peer

    def secret(self, gen):
        s = self._S.get(gen)
        if s is None:
            s = self._S[gen] = x25519(self.own[gen][0], self.peer[gen])
        return s

    def beacon_secret(self):
        return None                                  # classical: key frames ride under the root key

    def prune(self, floor):
        for d in (self.own, self.peer, self._S):
            for g in [g for g in d if g < floor]:
                del d[g]

    def snapshot(self):
        return {"own": dict(self.own), "peer": dict(self.peer), "S": dict(self._S)}


class PQHybridExchange:
    """Hybrid X25519 + ML-KEM-768 per generation.  Identity: static X25519 (hybrid,
    in the session root) + static ML-KEM-768 (encapsulated once per session, both
    directions, mixed into every generation secret)."""
    name = "pq"
    needs_resp = True

    @staticmethod
    def generate_identity():
        xs, xp = x25519_keypair()
        kp, ks = kem().keygen()
        return xs + ks, xp + kp                       # sk = x(32)||kem_sk ; pk = x(32)||kem_pk(1184)

    def __init__(self, role, static_sk, peer_static_pk):
        self.stale_resps = 0                         # responses ignored because they answered another advert
        self.role = role
        self.static_ss = x25519(static_sk[:32], peer_static_pk[:32])
        self._static_kem_sk = static_sk[32:]
        self._peer_static_kem_pk = peer_static_pk[32:]
        self.own, self.peer_adv = {}, {}
        self.kss_mine, self.kss_peer, self._resp, self._S = {}, {}, {}, {}
        self.sss_mine = self.sss_peer = None         # static KEM secrets (this peer session)
        self._ct_static_mine = None

    def reset_peer(self):
        self.peer_adv.clear(); self.kss_mine.clear(); self.kss_peer.clear()
        self._resp.clear(); self._S.clear()
        self.sss_mine = self.sss_peer = None
        self._ct_static_mine = None

    def advert(self, gen):
        if gen not in self.own:
            xs, xp = x25519_keypair()
            kp, ks = kem().keygen()
            self.own[gen] = (xs, xp, ks, kp)
        o = self.own[gen]
        return o[1] + o[3]                           # 32 + 1184 bytes

    BIND = 8                                         # bytes of advert fingerprint at the start of every response

    @staticmethod
    def _bind(advert, core):
        """Fingerprint of (the advert a response answers, the response's own content).

        A peer can receive a response that was not meant for it: one its partner wrote for a
        PREVIOUS instance of this peer (a restart), still in the partner's send pipeline or delayed
        in the network.  Its ciphertexts were made for that instance's keys, so decrypting them
        yields a different secret; and because the first response for a generation (and the first
        static ciphertext of a session) is kept, accepting it breaks that generation's keys, or,
        through the static secret, every generation of the session.  Fragments of such a stale
        response can also mix, in reassembly, with fragments of the real one.  The receiver
        recomputes the fingerprint from its OWN advert and what it reassembled, so either case is
        detected and the object ignored."""
        return hashlib.sha256(b"udp-link/v7 response bind" + advert + core).digest()[:PQHybridExchange.BIND]

    def on_peer_advert(self, gen, data, peer_has_statics=False):
        if len(data) != 32 + _KEM.PK:
            return None
        if gen in self._resp:
            return self._resp[gen]                   # idempotent: resend the same response
        self.peer_adv[gen] = (data[:32], data[32:])
        ct, ss = kem().encaps(data[32:])
        self.kss_mine[gen] = ss
        if self._ct_static_mine is None:             # once per peer session
            self._ct_static_mine, self.sss_mine = kem().encaps(self._peer_static_kem_pk)
        include_static = not peer_has_statics        # until the peer proves it holds our static secret
        core = bytes([1 if include_static else 0]) + ct + (self._ct_static_mine if include_static else b"")
        resp = core[:1] + self._bind(data, core) + core[1:]
        self._resp[gen] = resp
        return resp

    def on_peer_resp(self, gen, data):
        """Returns False if the response was ignored (not for our advert, or reassembled from
        fragments of different responses), so the caller can discard it and await a clean copy."""
        b = self.BIND
        if gen not in self.own or len(data) < 1 + b + _KEM.CT:
            return None
        o = self.own[gen]
        if data[1:1 + b] != self._bind(o[1] + o[3], data[:1] + data[1 + b:]):
            self.stale_resps += 1
            return False
        ct = data[1 + b:1 + b + _KEM.CT]
        if gen not in self.kss_peer:
            self.kss_peer[gen] = kem().decaps(o[2], ct)
        if data[0] == 1 and self.sss_peer is None and len(data) >= 1 + b + 2 * _KEM.CT:
            self.sss_peer = kem().decaps(self._static_kem_sk, data[1 + b + _KEM.CT:1 + b + 2 * _KEM.CT])
        return True

    def established(self, gen):
        return (gen in self.own and gen in self.peer_adv and gen in self.kss_mine
                and gen in self.kss_peer and self.sss_mine is not None and self.sss_peer is not None)

    def secret(self, gen):
        s = self._S.get(gen)
        if s is None:
            dh = x25519(self.own[gen][0], self.peer_adv[gen][0])
            mine, peer = self.kss_mine[gen], self.kss_peer[gen]
            smine, speer = self.sss_mine, self.sss_peer
            if self.role == "enclave":   # canonical order: (by enclave, by external)
                by_e, by_x, s_e, s_x = mine, peer, smine, speer
            else:
                by_e, by_x, s_e, s_x = peer, mine, speer, smine
            s = self._S[gen] = hashlib.sha256(b"udp-link/pq-gen" + dh + by_e + by_x + s_e + s_x).digest()
        return s

    def beacon_secret(self):
        """Stable per-session secret from the two static lattice encapsulations: key frames
        sealed under it are quantum-authenticated and readable regardless of generation."""
        if self.sss_mine is None or self.sss_peer is None:
            return None
        s_e, s_x = (self.sss_mine, self.sss_peer) if self.role == "enclave" else (self.sss_peer, self.sss_mine)
        return hashlib.sha256(b"udp-link/pq-beacon" + s_e + s_x).digest()

    def prune(self, floor):
        for d in (self.own, self.peer_adv, self.kss_mine, self.kss_peer, self._resp, self._S):
            for g in [g for g in d if g < floor]:
                del d[g]

    def snapshot(self):
        return {"own": dict(self.own), "peer_adv": dict(self.peer_adv), "kss_mine": dict(self.kss_mine),
                "kss_peer": dict(self.kss_peer), "S": dict(self._S), "sss": (self.sss_mine, self.sss_peer)}


EXCHANGES = {"classical": ClassicalExchange, "pq": PQHybridExchange}


# =============================================================================
# Wire format
#   packet  = HEADER(32) || CIPHERTEXT(payload) || TAG(16)        (fixed size)
#   HEADER  = version(1) = 8 || reserved(3) = 0 || session_id(16) || counter(8 BE) || masked_gen(4 BE)
#   source symbol (plaintext) = len(2) || type(1) || body        type 0 = app, 1 = key frame, 2 = dummy (body empty)
#   key frame body = kind(1) || gen(4) || idx(1) || total(1) || fragment
# =============================================================================
VERSION = 8          # 8: 32-byte header with reserved bytes, ChaCha20 generation mask, explicit dummy symbol type
HDR = struct.Struct(">B3x16sQI")   # the 3 pad bytes are written as zeros and skipped on unpack
TAG = 16
NONCE_PREFIX = b"\x00\x00\x00\x00"
SYM = struct.Struct(">HB")
KF = struct.Struct(">BIBB")
T_APP, T_KEY, T_DUMMY = 0, 1, 2
K_ADVERT, K_RESP = 1, 2


def _nonce(counter):
    return NONCE_PREFIX + counter.to_bytes(8, "big")


def derive_root(psk, session_id, static_ss):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=session_id,
                info=b"udp-link/v6 session root").derive(psk + static_ss)


def packet_key(session_root, S):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=S,
                info=b"udp-link/v6 packet key").derive(session_root)


def _mask_key(session_root):
    """Per-session key for the generation mask: one HKDF per session, not per packet.
    Depends only on the session root (known to both peers from the first packet)."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"udp-link/v8 mask key").derive(session_root)


def _gen_mask(mask_key, counter):
    """4-byte keystream masking the generation field in the clear header, so an
    observer cannot see which packets carry keys or which generation is in use:
    the first 4 bytes of ChaCha20(mask_key, block counter 0, nonce = _nonce(counter)).
    The receiver can unmask before it knows the generation."""
    enc = Cipher(algorithms.ChaCha20(mask_key, NONCE_PREFIX + _nonce(counter)), mode=None).encryptor()
    return enc.update(b"\x00" * 4)


def _mask_gen(mask_key, counter, used_gen):
    m = int.from_bytes(_gen_mask(mask_key, counter), "big")
    return (used_gen ^ m) & 0xFFFFFFFF


def _unmask_gen(mask_key, counter, wire_gen):
    return _mask_gen(mask_key, counter, wire_gen)      # XOR is its own inverse


def make_symbol(body, typ, payload):
    return SYM.pack(len(body), typ) + body + bytes(payload - 3 - len(body))


def parse_symbol(sym):
    n, typ = SYM.unpack(sym[:3])
    return typ, sym[3:3 + n]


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
    era_blocks: int = 90          # generation length in blocks
    keep_generations: int = 4
    key_repeat_blocks: int = 6    # re-send current key objects every N blocks
    key_switch_blocks: int = 12   # use a generation only this long after announcing it
    feed_buffer_chunks: int = 256
    clock_tolerance: float = 1e-4
    future_margin_s: float = 0.25
    key_share: float = 0.5             # at most this fraction of a block's source symbols may carry key material while data is waiting
    socket_buffer_s: float = 1.0       # kernel socket buffers sized to hold this many seconds of traffic
    loss_timeout_blocks: float = 2.0   # give up on a block this many block-times after the stream moved past it or went silent
    stall_generations: int = 3         # alarm if the peer's generation has not advanced for this many eras
    delay_alarm_s: float = 0.0         # alarm if a packet's lag beyond the fastest path exceeds this (0 = off)
    max_sessions: int = 1024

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

    def validate(self):
        if self.m > 256 or self.payload < 3 + KF.size + 16:
            raise ValueError("bad k/r or packet_size too small")
        if self.era_blocks < 1 or self.keep_generations < 2 or self.key_repeat_blocks < 1:
            raise ValueError("bad era/keep/repeat")
        if not 0 < self.key_share <= 1:
            raise ValueError("key_share must be in (0, 1]")
        if self.key_switch_blocks > self.era_blocks:
            # A new key is put into use key_switch_blocks after it is announced.  If that takes
            # longer than a key period, generations are announced faster than they can come into
            # use: the generation in use falls ever further behind the one being announced, and
            # after a restart the two ends cannot reliably meet on a common generation.
            raise ValueError(f"key_switch_blocks ({self.key_switch_blocks}) must not exceed era_blocks ({self.era_blocks})")

    def describe(self, name=""):
        wire = self.packet_size * 8 / self.interval
        good = self.k * self.app_per_symbol * 8 / (self.m * self.interval)
        return (f"{name:9s} {self.packet_size}B pkts @ {1/self.interval:,.0f}/s  wire {wire/1e6:.2f} Mbit/s  "
                f"goodput<={good/1e6:.2f} Mbit/s  k={self.k} r={self.r}  generation ~{self.era_blocks*self.m*self.interval:.2f}s")


def forward_config(**kw):
    """External -> Weight Enclave: high throughput."""
    c = ProtocolConfig(packet_size=1024, k=16, r=6, interval=0.0005, era_blocks=90)
    for a, v in kw.items():
        setattr(c, a, v)
    return c


def backward_config(**kw):
    """Weight Enclave -> External: low throughput."""
    c = ProtocolConfig(packet_size=256, k=8, r=4, interval=0.002, era_blocks=40)
    for a, v in kw.items():
        setattr(c, a, v)
    return c


# =============================================================================
# Peer
# =============================================================================
class _RxSession:
    __slots__ = ("blocks", "next_block", "high_block", "phi_min", "phi_time", "pending",
                 "last_gen_time", "last_gen", "worst_delay", "last_arrival", "moved_on_at", "first_block")

    def __init__(self, first_block):
        self.blocks, self.next_block, self.high_block, self.phi_min = {}, max(0, first_block), first_block, None
        self.phi_time = None       # perf_counter when phi_min was last updated
        self.last_arrival = None   # when the last authenticated packet of this session arrived
        self.moved_on_at = None    # when a packet from a LATER block first arrived while next_block was incomplete
        self.first_block = first_block   # the block of the first packet seen (set when the session is created)
        self.pending = {}         # generation -> packets parked until its key frames arrive
        self.last_gen_time = None  # perf_counter when the peer's generation last advanced
        self.last_gen = -1
        self.worst_delay = 0.0     # largest arrival lag beyond the fastest path seen, this session


class Peer:
    def __init__(self, role, psk, send_cfg, recv_cfg, on_data, static_sk, peer_static_pk,
                 mode="classical", bind=("127.0.0.1", 0), dest=None, rcvbuf=None):
        """bind = local (host, port) this peer receives on: ("0.0.0.0", <fixed port>) when the
        other peer is on another machine.  dest = the other peer's (host, port); it must be
        set (here or as .dest) before start().  rcvbuf = kernel receive buffer request in bytes;
        None (default) sizes it to recv_cfg.socket_buffer_s seconds of traffic, at least 4 MiB.
        The sizes the kernel actually granted are recorded in .socket_buffers."""
        if role not in ROLES:
            raise ValueError("role must be 'enclave' or 'external'")
        send_cfg.validate(); recv_cfg.validate()
        self.role, self.psk, self.mode = role, psk, mode
        self.scfg, self.rcfg, self.on_data = send_cfg, recv_cfg, on_data
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # A constant 2000 pkt/s stream overruns the default ~200 KB kernel buffer in ~100 ms if the
        # receive thread stalls, and the burst the kernel then drops silently is beyond what the
        # error-correction coding can repair.  The kernel may cap the request (Linux:
        # net.core.rmem_max / wmem_max), so the granted sizes are recorded.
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
        self.kx = EXCHANGES[mode](role, static_sk, peer_static_pk)
        self.session_id = os.urandom(16)
        self.session_root = derive_root(psk, self.session_id, self.kx.static_ss)
        self.mask_key = _mask_key(self.session_root)
        self.lock = threading.Lock()
        self.rs_tx, self.rs_rx = RSCode(send_cfg.k, send_cfg.m), RSCode(recv_cfg.k, recv_cfg.m)

        self._inq = queue.Queue(maxsize=send_cfg.feed_buffer_chunks)
        self._buf = bytearray()
        self._counter, self._blk, self._own_gen = 0, None, -1
        # Generation numbering.  own generation = _gen_base + (block - _gen_anchor) // era_blocks.
        # It normally advances on this sender's own schedule, but when the peer announces a HIGHER
        # number this side adopts it (and re-anchors its schedule there), so both ends converge on
        # one numbering however far apart they started and however their clocks or rates differ.
        self._gen_base, self._gen_anchor = 0, 0
        self._gen_target = -1          # highest generation the peer has announced in this peer session
        self._objs, self._keyq, self._first_sent, self._frags = {}, collections.deque(), {}, collections.deque()
        self._okey = {}
        self._ready, self._cond = collections.deque(), threading.Condition()
        self._out_used, self._in_used_max = None, -1
        self._send_hook = None            # optional attacker on this peer's OUTGOING channel
        self._peer_has_beacon = False     # peer proved it holds the static secrets
        self._dh_budget_gen, self._dh_budget = -1, 0

        self._roots, self._mkeys, self._ikey, self._rx = {}, {}, {}, {}
        self._peer_session, self._reasm = None, {}
        self.tx = {"sent": 0, "slips": 0, "max_late_s": 0.0, "key_bytes": 0, "key_symbols": 0, "app_bytes": 0,
                   "gen_jumps": 0}
        self.rx = {"accepted": 0, "rejected": 0, "rejected_future": 0, "not_ready": 0, "late": 0,
                   "recovered_blocks": 0, "lost_blocks": 0, "lost_by_timeout": 0, "delivered_bytes": 0,
                   "key_objects": 0, "max_used_gen": -1, "bootstrap_pkts": 0,
                   "gen_stall_alarms": 0, "delay_alarms": 0, "worst_delay_s": 0.0, "prejoin_blocks": 0}
        self.on_alarm = None     # optional callback(kind:str, detail:str)

    # ------------------------------------------------------------------ input
    def feed(self, data):
        self._inq.put(bytes(data))

    def pending_chunks(self):
        """How many feed() chunks are still waiting to be put into packets.  feed() blocks when
        the queue is full; a caller that would rather pace itself can check this first."""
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

    # ------------------------------------------------------------------ key objects (send side)
    def _enqueue(self, kind, gen, data):
        self._objs[(kind, gen)] = data
        self._keyq.append((kind, gen, data))

    def _fragment(self, kind, gen, data, block_id):
        fps = self.scfg.frag_per_symbol
        parts = [data[i:i + fps] for i in range(0, len(data), fps)] or [b""]
        self._first_sent.setdefault((kind, gen), block_id)
        for i, part in enumerate(parts):
            self._frags.append(KF.pack(kind, gen, i, len(parts)) + part)

    def _next_symbol(self, block_id, key_allowed=True):
        cfg = self.scfg
        if key_allowed:
            if not self._frags and self._keyq:
                kind, gen, data = self._keyq.popleft()
                self._fragment(kind, gen, data, block_id)
            if self._frags:
                body = self._frags.popleft()
                self.tx["key_bytes"] += len(body); self.tx["key_symbols"] += 1
                return make_symbol(body, T_KEY, cfg.payload), True
        app = self._take(cfg.app_per_symbol)
        self.tx["app_bytes"] += len(app)
        if not app:
            return make_symbol(b"", T_DUMMY, cfg.payload), False   # decoy: nothing to send this symbol
        return make_symbol(app, T_APP, cfg.payload), False

    def _block_start(self, block_id):
        cfg = self.scfg
        with self.lock:
            own_gen = self._gen_base + (block_id - self._gen_anchor) // cfg.era_blocks
            if self._gen_target > own_gen:
                # The peer is ahead: adopt its number and restart this side's key period here, so
                # the two schedules do not both add generations (which would double the key traffic).
                own_gen = self._gen_base = self._gen_target
                self._gen_anchor = block_id
                self.tx["gen_jumps"] += 1
            if own_gen != self._own_gen:
                self._own_gen = own_gen
                self._enqueue(K_ADVERT, own_gen, self.kx.advert(own_gen))
            elif block_id % cfg.key_repeat_blocks == 0:
                queued = {(k_, g_) for k_, g_, _ in self._keyq}
                for g in (own_gen - 1, own_gen):
                    for kind in (K_ADVERT, K_RESP):
                        if (kind, g) in self._objs and (kind, g) not in queued:
                            self._keyq.append((kind, g, self._objs[(kind, g)]))
            used = GEN_NONE
            gate = K_RESP if self.kx.needs_resp else K_ADVERT
            for g in range(own_gen, -1, -1):
                fs = self._first_sent.get((gate, g))
                if fs is not None and block_id - fs >= cfg.key_switch_blocks and self.kx.established(g):
                    used = g
                    break
            S = self.kx.secret(used) if used != GEN_NONE else ZERO32
            self._out_used = None if used == GEN_NONE else used
            est = [g for g in (self._out_used, self._in_used_max if self._in_used_max >= 0 else None) if g is not None]
            # Keep keep_generations below the oldest generation in use -- or, when none is in use
            # (waiting for a peer, or just after it restarted), below the current one, so that
            # keys do not pile up for as long as the wait lasts.
            floor = (min(est) if est else own_gen) - cfg.keep_generations + 1
            self.kx.prune(floor)
            for key in [k_ for k_ in self._objs if k_[1] < floor]:
                self._objs.pop(key, None); self._first_sent.pop(key, None)
            bs = self.kx.beacon_secret() if self._peer_has_beacon else None
        beacon = (GEN_NONE, ZERO32) if bs is None else (GEN_BEACON, bs)
        keys = {}
        for u, sec in ((used, S), beacon):
            k_ = self._okey.get(u)
            if k_ is None:
                k_ = packet_key(self.session_root, sec)
            keys[u] = k_
        self._okey = keys
        return (used, keys[used]), (beacon[0], keys[beacon[0]])

    def _next_packet(self):
        cfg = self.scfg
        block_id, idx = divmod(self._counter, cfg.m)
        if idx == 0:
            data_k, beacon_k = self._block_start(block_id)
            srcs, keyed = [], []
            # Key material goes first, but while application data is waiting it may fill at most
            # key_share of the block: otherwise large (quantum-safe) key objects with short key
            # periods can occupy a small channel completely and starve the data indefinitely.
            key_cap, n_key = max(1, int(cfg.k * cfg.key_share)), 0
            for _ in range(cfg.k):
                data_waiting = bool(self._buf) or not self._inq.empty()
                sym, is_key = self._next_symbol(block_id, n_key < key_cap or not data_waiting)
                n_key += is_key
                srcs.append(sym); keyed.append(beacon_k if is_key else data_k)
            syms = self.rs_tx.encode(srcs)
            keyed += [data_k] * cfg.r                  # repair symbols under the data key
            self._blk = (syms, keyed)
        syms, keyed = self._blk
        used, key = keyed[idx]
        wire_gen = _mask_gen(self.mask_key, self._counter, used)
        hdr = HDR.pack(VERSION, self.session_id, self._counter, wire_gen)
        aad = hdr + used.to_bytes(4, "big")            # bind the TRUE generation, not the masked one
        pkt = hdr + ChaCha20Poly1305(key).encrypt(_nonce(self._counter), syms[idx], aad)
        self._counter += 1
        return pkt

    # ------------------------------------------------------------------ threads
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
        self._send_hook = send_hook        # tamper with THIS peer's outgoing channel (enclave->external, or external->enclave)
        self._threads = [threading.Thread(target=t, args=a, daemon=True) for t, a in
                         ((self._producer, (stop,)), (self._pacer, (stop,)), (self._recv_loop, (stop, recv_hook)))]
        for t in self._threads:
            t.start()

    def join(self):
        for t in self._threads:
            t.join(2)

    def close(self):
        """Release the UDP port (after the stop event is set and join() has returned), so another
        Peer can bind it -- e.g. a test harness that restarts the link with different settings."""
        try:
            self.sock.close()
        except OSError:
            pass

    # ------------------------------------------------------------------ receive side
    def _root_for(self, sid):
        r = self._roots.get(sid)
        if r is None:
            if len(self._roots) >= self.rcfg.max_sessions:
                old = next(iter(self._roots))
                self._roots.pop(old); self._mkeys.pop(old, None)
            r = self._roots[sid] = derive_root(self.psk, sid, self.kx.static_ss)
            self._mkeys[sid] = _mask_key(r)
        return r

    def _mask_key_for(self, sid):
        self._root_for(sid)
        return self._mkeys[sid]

    def process(self, data, _reprocess=False):
        cfg = self.rcfg
        now = time.perf_counter()
        if len(data) != cfg.packet_size:
            self.rx["rejected"] += 1; return
        try:
            version, sid, counter, wire_gen = HDR.unpack(data[:HDR.size])
        except struct.error:
            self.rx["rejected"] += 1; return
        if version != VERSION:
            self.rx["rejected"] += 1; return
        if data[1:4] != b"\x00\x00\x00":                    # reserved bytes, checked before any key work
            self.rx["rejected"] += 1; return
        used = _unmask_gen(self._mask_key_for(sid), counter, wire_gen)
        block_id, index = divmod(counter, cfg.m)
        sess = self._rx.get(sid)
        if sess is not None:
            if block_id < sess.next_block:
                self.rx["late"] += 1; return
            if sess.phi_min is not None:
                c_max = (now - sess.phi_min) / cfg.interval * (1 + cfg.clock_tolerance) + cfg.future_margin_s / cfg.interval
                if counter > c_max:
                    self.rx["rejected_future"] += 1; return
        ckey = (sid, used)
        key = self._ikey.get(ckey)
        if key is None:
            if used == GEN_NONE:
                S = ZERO32
            else:
                with self.lock:
                    same = sid == self._peer_session
                    if used == GEN_BEACON:
                        S = self.kx.beacon_secret() if same else None
                    else:
                        S = self.kx.secret(used) if (same and self.kx.established(used)) else None
                    near = same and used != GEN_BEACON and used < MAX_GEN and (
                        used <= self._in_used_max + 3 or abs(used - self._own_gen) <= 3)
                if S is None:
                    if near and sess is not None and not _reprocess:   # park until the key frame lands
                        q = sess.pending.setdefault(used, collections.deque(maxlen=4 * cfg.m))
                        q.append(data)
                    else:
                        self.rx["not_ready"] += 1
                    return
            key = packet_key(self._root_for(sid), S)
        aad = data[:HDR.size] + used.to_bytes(4, "big")
        try:
            pt = ChaCha20Poly1305(key).decrypt(_nonce(counter), data[HDR.size:], aad)
        except InvalidTag:
            self.rx["rejected"] += 1; return
        # ---- authenticated: commit ----
        if len(self._ikey) > 4096:
            self._ikey.clear()
        self._ikey[ckey] = key
        if sid != self._peer_session:
            with self.lock:
                self._peer_session = sid
                self.kx.reset_peer()
                self._reasm.clear()
                for k_ in [k_ for k_ in self._objs if k_[0] == K_RESP]:
                    self._objs.pop(k_, None); self._first_sent.pop(k_, None)
                self._keyq = collections.deque(x for x in self._keyq if x[0] != K_RESP)
                self._frags = collections.deque(f for f in self._frags if KF.unpack(f[:KF.size])[0] != K_RESP)
                # This peer has heard none of our earlier announcements (it was not there, or it
                # has restarted and forgotten them).  Forget when they were sent, so no generation
                # is used for data until its announcement has gone out again in THIS peer session,
                # and send the current ones now rather than at the next scheduled repeat.
                self._first_sent.clear()
                queued = {(k_, g_) for k_, g_, _ in self._keyq}
                for g_ in (self._own_gen - 1, self._own_gen):
                    if (K_ADVERT, g_) in self._objs and (K_ADVERT, g_) not in queued:
                        self._keyq.append((K_ADVERT, g_, self._objs[(K_ADVERT, g_)]))
                self._gen_target = -1                  # the old peer session's numbering no longer applies
                self._in_used_max = -1
                self._peer_has_beacon = False
                self._ikey = {ckey: key}
        if used != GEN_NONE:
            with self.lock:
                self._peer_has_beacon = True           # beacon or established gen => peer has the statics
        if used == GEN_NONE:
            self.rx["bootstrap_pkts"] += 1
        elif used != GEN_BEACON:
            with self.lock:
                self._in_used_max = max(self._in_used_max, used)
            self.rx["max_used_gen"] = max(self.rx["max_used_gen"], used)
        if sess is None:
            sess = self._rx[sid] = _RxSession(max(0, block_id - cfg.reorder_window))
            sess.high_block = block_id
            sess.first_block = block_id
            sess.last_gen_time = now
            # seed only from a real generation: the first packet is normally a bootstrap packet
            # (GEN_NONE = 0xFFFFFFFF), and no real generation ever compares greater than that
            sess.last_gen = used if used not in (GEN_NONE, GEN_BEACON) else -1
        phi = now - counter * cfg.interval
        if sess.phi_min is not None:
            lag = phi - sess.phi_min                   # how far behind the fastest path this packet arrived
            if lag > sess.worst_delay:
                sess.worst_delay = lag
                self.rx["worst_delay_s"] = max(self.rx["worst_delay_s"], lag)
            if cfg.delay_alarm_s and lag > cfg.delay_alarm_s:
                self.rx["delay_alarms"] += 1
                if self.on_alarm:
                    self.on_alarm("delay", f"packet {lag*1e3:.1f} ms behind the fastest path")
        if sess.phi_min is None:
            sess.phi_min = phi
        else:
            # Two machines, two clocks.  A sender whose clock runs slightly slow looks like
            # ever-growing delay; with phi_min pinned to the all-time fastest arrival, the loss
            # timeout in _drain() would eventually fire on every block (25 ms of lag at 20 ppm
            # takes ~20 min).  Let the baseline creep up by at most clock_tolerance s/s so steady
            # drift is absorbed, while a genuinely faster arrival still pulls it down at once.
            sess.phi_min = min(phi, sess.phi_min + cfg.clock_tolerance * (now - sess.phi_time))
        sess.phi_time = now
        if used != GEN_NONE and used != GEN_BEACON and used > sess.last_gen:
            sess.last_gen, sess.last_gen_time = used, now
        sess.blocks.setdefault(block_id, {})[index] = pt
        sess.high_block = max(sess.high_block, block_id)
        sess.last_arrival = now
        if block_id > sess.next_block and sess.moved_on_at is None:
            sess.moved_on_at = now                     # the stream has moved past the awaited block
        self.rx["accepted"] += 1
        newly = []
        if index < cfg.k:                              # a source symbol: key frames act at once
            typ, body = parse_symbol(pt)
            if typ == T_KEY and len(body) >= KF.size:
                newly = self._key_frame(body)
        self._drain(sess, now)
        self._check_stall(sess, now)
        for g in newly:                                # keys arrived: retry parked packets
            for q in [sess.pending.pop(g, None)]:
                for d in (q or ()):
                    self.process(d, _reprocess=True)

    def _emit(self, buf):
        for s in self.rs_rx.decode(buf):
            typ, body = parse_symbol(s)
            if typ == T_APP:
                if body:
                    self.rx["delivered_bytes"] += len(body); self.on_data(body)
            elif typ == T_KEY and len(body) >= KF.size:
                self._key_frame(body)
            # T_DUMMY (and anything unknown): a decoy, nothing to deliver
        self.rx["recovered_blocks"] += 1

    def _key_frame(self, body):
        """Feed one key-frame fragment to the reassembler.  Returns the generations that
        became established as a result (so parked packets can be retried)."""
        kind, gen, idx, total = KF.unpack(body[:KF.size])
        if gen >= MAX_GEN:
            return []                                  # reserved range: never a real generation
        entry = self._reasm.get((kind, gen))
        if entry is None:
            if total == 0 or total > 64:
                return []
            entry = self._reasm[(kind, gen)] = {"total": total, "parts": {}, "done": False}
        if entry["done"] or idx >= entry["total"]:
            return []
        entry["parts"][idx] = body[KF.size:]
        if len(entry["parts"]) < entry["total"]:
            return []
        entry["done"] = True
        data = b"".join(entry["parts"][i] for i in range(entry["total"]))
        self.rx["key_objects"] += 1
        newly = []
        with self.lock:
            before = {g for g in self.kx.own if self.kx.established(g)}
            if kind == K_ADVERT:
                if gen > self._gen_target:
                    self._gen_target = gen             # the sender adopts it at its next block
                resp = self.kx.on_peer_advert(gen, data, self._peer_has_beacon)
                if resp is not None and (K_RESP, gen) not in self._objs:
                    self._enqueue(K_RESP, gen, resp)
            elif kind == K_RESP:
                if self.kx.on_peer_resp(gen, data) is not True:
                    # Not used: stale, mixed from two responses, or for a generation we have no keys for
                    # yet.  Forget it, so a later copy (responses are repeated) can complete and be used;
                    # keeping the slot "complete" would make every later copy be ignored.
                    self._reasm.pop((kind, gen), None)
            newly = [g for g in self.kx.own if self.kx.established(g) and g not in before]
            if self.kx.beacon_secret() is not None:
                newly.append(GEN_BEACON)
        for key in [k_ for k_ in self._reasm if k_[1] < gen - 3]:
            del self._reasm[key]
        return newly

    def _drain(self, sess, now=None):
        cfg = self.rcfg
        now = now if now is not None else time.perf_counter()
        while True:
            nd = sess.next_block
            buf = sess.blocks.get(nd)
            if buf is not None and len(buf) >= cfg.k:
                self._emit(buf); sess.blocks.pop(nd, None); self._advance(sess, nd + 1, now); continue
            # Time-based loss.  A block is given up only on evidence from ARRIVALS, never from the
            # sender's schedule: a sender that runs late is still delivering, and treating lateness as
            # loss would discard packets that are on their way (and the key frames inside them).
            #   (a) the stream has moved on: a later block started arriving `grace` seconds ago, or
            #   (b) the stream has gone silent for `grace` seconds, and this block is one we know exists.
            # Rule (b) gives up only blocks at or below the highest block seen, so a paused or dead
            # peer produces one loss report for its half-delivered block, not an unbounded run of
            # reports for blocks it never sent; the stall alarm reports the silence itself.
            grace = cfg.loss_timeout_blocks * cfg.m * cfg.interval
            moved_on = sess.moved_on_at is not None and now - sess.moved_on_at >= grace
            silent = (nd <= sess.high_block and sess.last_arrival is not None
                      and now - sess.last_arrival >= grace)
            overdue = moved_on or silent
            if sess.high_block - nd > cfg.reorder_window or overdue:
                # Joining a stream that was already running: blocks before the first one we saw
                # (kept open only so early reordered packets are not discarded), and that first
                # block itself if we caught only its tail, were sent before we were listening.
                # They are not losses on this link, so they are counted separately, with no alarm.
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
        """Move the delivery point forward.  If packets for blocks beyond the new point are
        already buffered, the stream has demonstrably moved on, so the timer restarts now;
        otherwise it waits for the next later-block arrival."""
        sess.next_block = new_next
        sess.moved_on_at = now if sess.high_block > new_next else None

    def _check_stall(self, sess, now):
        """Alarm when the peer's generation has not advanced for stall_generations eras,
        while the session is still live. Uses the sender's own era length (recv side)."""
        cfg = self.rcfg
        if sess.last_gen_time is None:
            return
        era_s = cfg.era_blocks * cfg.m * cfg.interval
        if now - sess.last_gen_time > cfg.stall_generations * era_s:
            self.rx["gen_stall_alarms"] += 1
            sess.last_gen_time = now                     # re-arm; one alarm per stall interval
            if self.on_alarm:
                what = "no generation established" if sess.last_gen < 0 else f"peer generation stuck at {sess.last_gen}"
                self.on_alarm("stall", f"{what} for over {cfg.stall_generations} key periods")

    def tick(self):
        """Call periodically (e.g. every interval) so loss and stall alarms fire even when
        no packets are arriving at all. Returns the current health view."""
        now = time.perf_counter()
        for sess in list(self._rx.values()):
            self._drain(sess, now)
            self._check_stall(sess, now)
        return self.health()

    def gen_stalled(self):
        now = time.perf_counter()
        era_s = self.rcfg.era_blocks * self.rcfg.m * self.rcfg.interval
        return any(s.last_gen_time is not None and now - s.last_gen_time > self.rcfg.stall_generations * era_s
                   for s in self._rx.values())

    def health(self):
        return {"max_used_gen": self.rx["max_used_gen"], "gen_stalled": self.gen_stalled(),
                "worst_delay_s": self.rx["worst_delay_s"], "lost_blocks": self.rx["lost_blocks"],
                "lost_by_timeout": self.rx["lost_by_timeout"], "gen_stall_alarms": self.rx["gen_stall_alarms"],
                "delay_alarms": self.rx["delay_alarms"]}

    def flush(self):
        for sess in self._rx.values():
            while True:
                buf = sess.blocks.get(sess.next_block)
                if buf is not None and len(buf) >= self.rcfg.k:
                    self._emit(buf); sess.blocks.pop(sess.next_block, None)
                    self._advance(sess, sess.next_block + 1, time.perf_counter())
                else:
                    break


def make_link(mode, fwd=None, bwd=None, psk=None, on_enclave_data=None, on_external_data=None):
    """Build an (enclave, external) peer pair wired to each other over loopback.
    Forward = external.send (high) -> enclave.recv; backward = enclave.send (low) -> external.recv."""
    fwd, bwd = fwd or forward_config(), bwd or backward_config()
    psk = psk or os.urandom(32)
    X = EXCHANGES[mode]
    e_sk, e_pk = X.generate_identity()
    x_sk, x_pk = X.generate_identity()
    enclave = Peer("enclave", psk, send_cfg=bwd, recv_cfg=fwd, on_data=on_enclave_data or (lambda b: None),
                   static_sk=e_sk, peer_static_pk=x_pk, mode=mode)
    external = Peer("external", psk, send_cfg=fwd, recv_cfg=bwd, on_data=on_external_data or (lambda b: None),
                    static_sk=x_sk, peer_static_pk=e_pk, mode=mode)
    enclave.dest, external.dest = external.addr, enclave.addr
    return enclave, external, psk


# =============================================================================
# Two machines  (run `python secure_link.py --help` for all flags)
#
#   No flags            -> self-test: both peers in one process over loopback (unchanged).
#
#   On the EXTERNAL box, waiting for the enclave:
#     $ python secure_link.py --external <enclave-ip>:5000 --secret "<shared>" --listen 5001
#   On the ENCLAVE box, initiating to the external:
#     $ python secure_link.py --enclave  <external-ip>:5001 --secret "<shared>" --listen 5000
#
# Each side generates a labelled plaintext stream, logs every line it SENDS (TX) and every line
# it RECEIVES (RX) to its terminal, so the two terminals can be diffed for correctness.  --attack
# injects one threat model onto THIS side's outgoing channel (enclave->external on the enclave,
# external->enclave on the external); see ATTACKS below.
#
# Key material: --secret derives the PSK and both static identities deterministically on both
# machines, so nothing has to be copied but the passphrase.  This is a TESTING convenience -- a
# passphrase is not a substitute for real keys.  For production, generate real identities and a
# random PSK out of band and build the peer with make_peer() (keeping each secret key local).
# =============================================================================
def make_peer(role, psk, static_sk, peer_static_pk, mode, bind, dest, on_data, fwd=None, bwd=None):
    """One end of the link.  Forward (external -> enclave) is the enclave's recv config and the
    external's send config, backward the reverse -- so both machines must build fwd/bwd from the
    same presets with the same overrides (packet_size, k, r, interval, era_blocks all go into the
    wire format or the receiver's timing), or every packet is rejected."""
    fwd, bwd = fwd or forward_config(), bwd or backward_config()
    send_cfg, recv_cfg = (bwd, fwd) if role == "enclave" else (fwd, bwd)
    return Peer(role, psk, send_cfg, recv_cfg, on_data, static_sk, peer_static_pk,
                mode=mode, bind=bind, dest=dest)


def write_hex(path, data, secret=False):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if secret else 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(data.hex() + "\n")


def read_hex(path):
    with open(path) as f:
        return bytes.fromhex(f.read().strip())


def hostport(s):
    host, port = s.rsplit(":", 1)
    return host, int(port)


def _selftest():
    """Both peers in this process over loopback (the original demo)."""
    for mode in ("classical", "pq"):
        if mode == "pq":
            try:
                kem()
            except Exception:
                print("[pq] skipped: no ML-KEM library is installed (pip install pqcrypto, or kyber-py)")
                continue
        got_e, got_x = bytearray(), bytearray()
        fwd, bwd = forward_config(era_blocks=12, key_switch_blocks=6), backward_config(era_blocks=6, key_switch_blocks=4)
        enclave, external, _ = make_link(mode, fwd, bwd, on_enclave_data=got_e.extend, on_external_data=got_x.extend)
        stop = threading.Event()
        enclave.start(stop); external.start(stop)
        msg_fwd, msg_bwd = os.urandom(200_000), os.urandom(20_000)
        external.feed(msg_fwd); enclave.feed(msg_bwd)
        time.sleep(2.5); stop.set(); enclave.join(); external.join(); enclave.flush(); external.flush()
        print(f"[{mode}] forward intact={bytes(got_e)==msg_fwd} gen={enclave.rx['max_used_gen']}  "
              f"backward intact={bytes(got_x)==msg_bwd} gen={external.rx['max_used_gen']}  "
              f"key bytes fwd={external.tx['key_bytes']} bwd={enclave.tx['key_bytes']}")


# =============================================================================
# Deterministic key material from a shared passphrase (testing convenience; see note above)
# =============================================================================
DEMO_SECRET = "secure-link demo passphrase -- CHANGE ME"


def _kdf(secret, info, n=32):
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=b"secure-link/derive", info=info).derive(secret.encode())


def derive_psk(secret):
    return _kdf(secret, b"psk")


def derive_identity(secret, label, mode):
    """Reproduce EXCHANGES[mode].generate_identity() deterministically from (secret, label), so both
    machines compute the same (sk, pk) for each role without exchanging key files."""
    x_sk = _kdf(secret, b"id/x25519/" + label)
    x_pk = X25519PublicKey.from_public_bytes(                      # round-trip to the public half
        X25519PrivateKey.from_private_bytes(x_sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).public_bytes(Encoding.Raw, PublicFormat.Raw)
    if mode == "classical":
        return x_sk, x_pk
    try:
        from kyber_py.ml_kem import ML_KEM_768 as K          # needs the pure-Python backend for seeded keygen
    except Exception:
        sys.exit("--secret with --mode pq needs kyber-py (pip install kyber-py); "
                 "or use --mode classical, or build the peer with explicit key files via make_peer()")
    ek, dk = K._keygen_internal(_kdf(secret, b"id/mlkem-d/" + label), _kdf(secret, b"id/mlkem-z/" + label))
    return x_sk + bytes(dk), x_pk + bytes(ek)                 # sk = x||kem_sk ; pk = x||kem_pk


# =============================================================================
# Threat models: attacks injected onto this peer's OUTGOING channel.
# Each is applied to the post-encryption packet stream a wire attacker would see, so each exercises
# a specific protection; with default rates the link still delivers every line (the protection
# holds and the stats show the attack), and turning the rate up past the erasure budget is how you
# watch it finally break.  A hook is callable(pkt, now)->iterable[bytes]; optional flush()->iterable.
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
    name = "tamper"      # flip a ciphertext/tag bit -> AEAD InvalidTag -> rejected (tests authentication)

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
    name = "drop"        # delete packets -> Reed-Solomon recovers up to r per block (tests erasure coding)

    def _apply(self, pkt, now):
        if self.rng.random() < self.rate:
            self.n_hit += 1
            return
        yield pkt


class _Duplicate(_Attack):
    name = "duplicate"   # resend the same packet -> same (block,index) slot overwrites; block emits once (tests dedup)

    def _apply(self, pkt, now):
        yield pkt
        if self.rng.random() < self.rate:
            self.n_hit += 1
            yield pkt


class _Forge(_Attack):
    name = "forge"       # inject well-formed garbage under the real session id -> AEAD/future-check rejects (tests forgery resistance)

    def _apply(self, pkt, now):
        yield pkt
        if self.rng.random() < self.rate:
            self.n_hit += 1
            sid = pkt[4:4 + 16]
            hdr = HDR.pack(VERSION, sid, self.rng.getrandbits(64), self.rng.getrandbits(32))
            yield hdr + os.urandom(len(pkt) - HDR.size)


class _Replay(_Attack):
    name = "replay"      # re-send an earlier packet -> old counter is late/duplicate, never re-delivered (tests replay protection)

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
    name = "reorder"     # shuffle within a window -> reorder window + erasure absorb it (tests ordering resilience)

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
    name = "delay"       # hold a fraction of packets by ms (jitter) -> future margin + loss timeout tolerate it (tests the delay model)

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
    """Reassemble the newline-framed peer stream and log each complete line as RX <line>."""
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
    """Feed one labelled, numbered line every 1/rate s and log it as TX; wait until we've heard an
    authenticated packet from the peer first, so startup decoys/bootstrap don't look like loss."""
    while not stop.is_set() and peer.rx["accepted"] == 0:
        if stop.wait(0.05):
            return
    n, period, nxt = 0, 1.0 / rate, time.perf_counter()
    while not stop.is_set():
        content = f"{role}#{n:06d} {os.urandom(4).hex()}"
        print(f"[{role}] TX  {content}", flush=True)          # same text the peer will log as RX
        peer.feed((content + "\n").encode())
        n += 1; nxt += period
        d = nxt - time.perf_counter()
        if d > 0:
            stop.wait(d)


def _run(role, address, a):
    secret = a.secret or DEMO_SECRET
    if a.secret is None:
        print(f"[{role}] WARNING: no --secret given; using the built-in demo passphrase. Keys are PUBLIC -- "
              f"this authenticates nothing against anyone who has this file. Testing only.", file=sys.stderr)
    psk = derive_psk(secret)
    e_sk, e_pk = derive_identity(secret, b"enclave", a.mode)
    x_sk, x_pk = derive_identity(secret, b"external", a.mode)
    static_sk, peer_pk = (e_sk, x_pk) if role == "enclave" else (x_sk, e_pk)

    peer_host, peer_port = hostport(address)                  # the OTHER side
    bind = (a.bind, a.listen if a.listen is not None else peer_port)
    peer = make_peer(role, psk, static_sk, peer_pk, a.mode, bind=bind, dest=(peer_host, peer_port),
                     on_data=_line_logger(role))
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
    ap.add_argument("--mode", choices=EXCHANGES, default="classical", help="key-exchange mode (default: classical)")
    ap.add_argument("--secret", help="shared passphrase both sides derive keys from (default: built-in demo passphrase)")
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
    if a.enclave:
        _run("enclave", a.enclave, a)
    elif a.external:
        _run("external", a.external, a)
    else:
        _selftest()


if __name__ == "__main__":
    _cli(sys.argv[1:])
