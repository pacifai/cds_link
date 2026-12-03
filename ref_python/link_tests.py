#!/usr/bin/env python3
"""
Test harness for secure_link.py: end-to-end, both ends of the link in one process.

  python3 link_tests.py                    # threat suite + scalability
  python3 link_tests.py threats [MODE]     # threat suite only
  python3 link_tests.py bench [MODE]       # micro-benchmarks only
  python3 link_tests.py sweep [MODE]       # live loopback throughput sweep only
  python3 link_tests.py scale [MODE]       # bench + sweep

MODE is pq, the quantum-safe mode, and that is what runs when none is named.
Classical mode is deprecated and switched off in secure_link (CLASSICAL_MODE):
its runs remain, but only `classical` on the command line runs them, as in
`python3 link_tests.py threats classical`, and only then is the switch turned on.

Part (i)  THREAT SUITE: one scenario per adversary capability.  PASS = the
          protocol held; GAP = a documented, expected weakness
          (printed so the gap stays visible); FAIL = unexpected.
Part (ii) SCALABILITY: micro-benchmarks of the send/receive pipeline and of the
          per-era key exchange, then a live loopback sweep that raises the
          forward rate until the pacer or receiver can no longer sustain it.

The offline scenarios drive both peers' packet generators and receivers directly
(no sockets, no threads) and are deterministic; the ones about timing run on a
virtual clock so they do not depend on machine load.  The last two scenarios of
each mode use sockets and real time.
"""
import collections
import contextlib
import math
import os
import queue
import random
import sys
import threading
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import secure_link as L


# ----------------------------------------------------------------------------- helpers
def pct(a, b):
    return 100.0 * a / b if b else 0.0


def entropy(data):
    counts = collections.Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def hdr(p):
    """(version, run_id, counter) of a packet."""
    return L.HDR.unpack(p[:L.HDR.size])


def pos(cfg, p):
    """(era, block, index) of a packet on a channel configured by cfg."""
    block, index = divmod(hdr(p)[2], cfg.m)
    return block // cfg.era_blocks, block, index


def open_packet(key, p):
    """The symbol a packet carries under `key`, or None if the key does not authenticate it."""
    v, run_id, counter = hdr(p)
    try:
        return ChaCha20Poly1305(key).decrypt(L._nonce(counter), p[L.HDR.size:], p[:L.HDR.size])
    except InvalidTag:
        return None


def seal(key, run_id, counter, symbol):
    """A packet made by hand: HDR || AEAD(key, nonce(counter), symbol, aad = HDR)."""
    h = L.HDR.pack(L.VERSION, run_id, counter)
    return h + ChaCha20Poly1305(key).encrypt(L._nonce(counter), symbol, h)


def key_row_above(receiver, m):
    """A key-row counter just above the receiver's high-water mark: the one kind of position at
    which a packet of a foreign run id is ever tried (PROTOCOL-edge.md 5.3)."""
    return (receiver._high // m + 2) * m


class VirtualClock:
    """Replaces the module's clock for the duration of a scenario.  Time moves only when the
    scenario says: the Sim advances it one forward interval per forward packet (the sender's
    schedule) and sleep(dt) models a pause.  Peers created under it take their starting counter
    from its time_ns(), as they would from the wall clock."""

    def __init__(self, start=1000.0):
        self.now = start

    def perf_counter(self):
        return self.now

    def time_ns(self):
        return int(self.now * 1e9)

    def sleep(self, dt):
        self.now += max(0.0, dt)

    def advance(self, dt):
        self.now += dt

    def __enter__(self):
        self._real = L.time
        L.time = self
        return self

    def __exit__(self, *exc):
        L.time = self._real
        return False


@contextlib.contextmanager
def aead_decrypts():
    """Swap the module's AEAD for a counting stand-in, to prove a packet was dropped BEFORE any
    cryptography: yields a dict whose "n" is the number of decrypt calls made."""
    real = L.ChaCha20Poly1305
    count = {"n": 0}

    class Spy:
        def __init__(self, key):
            self._real = real(key)

        def encrypt(self, nonce, pt, aad):
            return self._real.encrypt(nonce, pt, aad)

        def decrypt(self, nonce, ct, aad):
            count["n"] += 1
            return self._real.decrypt(nonce, ct, aad)

    L.ChaCha20Poly1305 = Spy
    try:
        yield count
    finally:
        L.ChaCha20Poly1305 = real


def identity_public(sk):
    """The public half of an identity secret: the X25519 public key, and in quantum-safe mode the
    static ML-KEM ek, which FIPS 203 stores inside the dk (dk = dk_PKE || ek || H(ek) || z)."""
    x_pk = X25519PrivateKey.from_private_bytes(L._x_part(sk)).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return (x_pk, sk[1][1152:1152 + 1184]) if isinstance(sk, tuple) else x_pk


def current_ek(peer):
    """The EK the peer is publishing this era, reassembled from its carousel."""
    parts = {}
    for body in peer._carousel:
        kind, num, idx, total = L.KF.unpack(body[:L.KF.size])
        if kind == L.K_EK and num == peer._era:
            parts[idx] = body[L.KF.size:]
    return b"".join(parts[i] for i in range(len(parts)))


class Sim:
    """Deterministic offline simulator: drives both peers' packet generators and receivers
    directly (no sockets, no threads).  Forward:backward packet ratio 4:1 reflects the
    asymmetric link; with a VirtualClock that ratio keeps both channels exactly on schedule
    (4 x 0.5 ms forward = one 2 ms backward interval).  Eras are short: forward 18 blocks
    (396 packets), backward 16 blocks of 512-byte packets (192 packets); both hold two carousel
    passes in either mode.  The rate-plausibility filter and the wall-clock loss timeout are
    disabled because packets are produced faster than real time; each has its own scenario."""

    def __init__(self, mode, seed=1, fwd_kw=None, bwd_kw=None, clock=None):
        self.mode, self.clock = mode, clock
        self.got_e, self.got_x = bytearray(), bytearray()
        fwd = L.forward_config(**{**dict(era_blocks=18, loss_timeout_blocks=1e9), **(fwd_kw or {})})
        bwd = L.backward_config(**{**dict(packet_size=512, era_blocks=16, loss_timeout_blocks=1e9),
                                   **(bwd_kw or {})})
        self.enclave, self.external, self.psk = L.make_link(mode, fwd, bwd, on_enclave_data=self.got_e.extend,
                                                              on_external_data=self.got_x.extend)
        self.rng = random.Random(seed)
        self.fwd_log, self.bwd_log = [], []

    def key_up(self, max_ticks=600):
        """Runs until the forward channel carries data under an era key (PROTOCOL-edge.md 4.1: nothing
        is sent under K0) and the external is at a block boundary, so a scenario that feeds bytes and
        counts the blocks they take starts from a whole, keyed block."""
        self.run_until(lambda: self.fwd_keyed() and self.external._era_key[1] != self.external.K0, max_ticks)
        while self.external._counter % self.external.scfg.m:
            self.fwd(1)

    def fwd(self, n=1, hook=None, log=False):
        """n forward packets (external -> enclave); a hook maps a packet to the list to deliver."""
        out = []
        for _ in range(n):
            p = self.external._next_packet()
            if self.clock is not None:
                self.clock.advance(self.external.scfg.interval)
            if log:
                self.fwd_log.append(p)
            out.append(p)
            for q in (hook(p) if hook else [p]) or []:
                self.enclave.process(q)
        return out

    def run(self, ticks, fwd_per_tick=4, bwd_per_tick=1, hook_fwd=None, hook_bwd=None, log=False):
        for _ in range(ticks):
            self.fwd(fwd_per_tick, hook_fwd, log)
            for _ in range(bwd_per_tick):
                p = self.enclave._next_packet()
                if log:
                    self.bwd_log.append(p)
                for q in (hook_bwd(p) if hook_bwd else [p]) or []:
                    self.external.process(q)

    def run_until(self, pred, max_ticks, step=10, **kw):
        """run() in steps until pred() holds; returns whether it did within max_ticks."""
        for _ in range(0, max_ticks, step):
            if pred():
                return True
            self.run(step, **kw)
        return pred()

    def fwd_keyed(self):
        return self.enclave.rx["max_used_gen"] >= 0

    def both_keyed(self):
        return self.fwd_keyed() and self.external.rx["max_used_gen"] >= 0

    def restart_external(self):
        """Replace the external by a fresh instance with the same identity, PSK and configs: a
        new run id and, in test mode, a counter from the (possibly virtual) clock."""
        old = self.external
        fresh = L.Peer(old.role, old.psk, old.scfg, old.rcfg, self.got_x.extend, old._static_sk, old._peer_static_pk, mode=old.mode)
        fresh.dest = old.dest
        old.close()
        self.external = fresh
        return fresh

    def finish(self):
        self.enclave.flush(); self.external.flush()


def accepted_baseline(mode, seed, msg, ticks=300):
    """The receiver's accepted count for an attack-free run of the same length and data."""
    ctrl = Sim(mode, seed); ctrl.external.feed(msg); ctrl.run(ticks); ctrl.finish()
    return ctrl.enclave.rx["accepted"]


# ----------------------------------------------------------------------------- threat scenarios
def replay_awaited_packet(mode):
    """Scenario 23: an attacker drops everything and replays one recorded data row of the block the
    receiver is waiting on (short of k symbols, nothing later received).  The replay is not late, so
    it opens under the era key while the key is held, but only a packet the receiver had not already
    received restarts the stall clock, or the silence clock, so the alarm still comes once per stall
    interval (PROTOCOL-edge.md 5.6).  The first alarm wipes the era keys: from then on the replay
    opens under nothing."""
    with VirtualClock() as clock:
        sim = Sim(mode, seed=31, clock=clock)
        enc, ext = sim.enclave, sim.external
        alarms = []
        enc.on_alarm = lambda kind, detail: alarms.append(kind)
        sim.key_up()
        cfg, rows = ext.scfg, ext.key_rows
        for _ in range(10 * cfg.m * cfg.era_blocks):
            if ext._counter % cfg.m == 0 and ext._counter // cfg.m // cfg.era_blocks in enc._rx_keys:
                break                                   # a block boundary in an era keyed at both ends
            sim.fwd(1)
        sim.fwd(rows)                                   # the next block's key rows...
        accepted0, k0_0 = enc.rx["accepted"], enc.rx["bootstrap_pkts"]
        recorded = sim.fwd(1)[0]                        # ...and its first data row; then nothing gets through
        keyed = enc.rx["accepted"] == accepted0 + 1 and enc.rx["bootstrap_pkts"] == k0_0
        stall_s = enc.rcfg.stall_eras * enc.rcfg.era_blocks * enc.rcfg.m * enc.rcfg.interval
        late0, t0, last_new, before, after = enc.rx["late"], clock.now, enc._sess.last_arrival, [], []
        while clock.now - t0 < 2.5 * stall_s:
            clock.advance(cfg.interval)
            accepted = enc.rx["accepted"]
            enc.process(recorded)
            (before if not alarms else after).append(enc.rx["accepted"] > accepted)
        n_alarms = alarms.count("stall")
        opened = enc.rx["late"] == late0 and all(before) and not any(after)
        wiped = enc._rx_keys == {} and enc._sess.last_arrival == last_new
    ok = keyed and opened and wiped and n_alarms == 2
    return ("Replaying a packet the window waits on", "PASS" if ok else "FAIL",
            f"everything dropped but one recorded data row of a block short of k, replayed {len(before) + len(after)} "
            f"times over 2.5 stall intervals: {sum(before)} of the {len(before)} before the first alarm opened under "
            f"the era key, none restarted the stall or silence clock, stall alarm x{n_alarms}; the alarm wiped the era "
            f"keys{'' if wiped else ' (NOT)'}, and {sum(after)} of the {len(after)} after it opened")


def scenario_results(mode):
    R = []

    def rec(name, status, evidence):
        # Evidence strings state what a pass looks like; on a failure, mark them as the expectation
        # so the line does not read as a claim that held.
        if status == "FAIL":
            evidence = "expected: " + evidence
        R.append((name, status, evidence))

    # 1. Reading the traffic ------------------------------------------------------
    sim = Sim(mode, seed=11)
    msg = (b"WEIGHT-ENCLAVE-SECRET-" * 2000)[:60_000]
    sim.external.feed(msg)
    sim.run(300, log=True); sim.finish()
    wire = b"".join(sim.fwd_log)
    leak = any(msg[i:i + 16] in wire for i in range(0, 2000, 97))
    H = entropy(wire[:200_000])
    ok = not leak and H > 7.9 and bytes(sim.got_e) == msg and sim.fwd_keyed()
    rec("Reading the traffic", "PASS" if ok else "FAIL",
        f"no plaintext on the wire; ciphertext entropy {H:.2f} bits/byte; forward delivered intact, "
        f"eras up to {sim.enclave.rx['max_used_gen'] - sim.external.first_counter // sim.external.scfg.m // sim.external.scfg.era_blocks} of the run under era keys")

    # 2. Fixed size and constant rate regardless of data ----------------------------
    sizes = {len(p) for p in sim.fwd_log} | {len(p) for p in sim.bwd_log}
    idle = Sim(mode, seed=12); idle.run(300, log=True)
    ok = (sizes == {sim.external.scfg.packet_size, sim.enclave.scfg.packet_size}
          and len(idle.fwd_log) == len(sim.fwd_log) and len(idle.bwd_log) == len(sim.bwd_log)
          and idle.external.tx["key_symbols"] == sim.external.tx["key_symbols"] and idle.external.tx["app_bytes"] == 0)
    rec("Watching packet size and volume", "PASS" if ok else "FAIL",
        f"every forward packet {sim.external.scfg.packet_size} B, every backward {sim.enclave.scfg.packet_size} B; "
        f"idle link emits {len(idle.fwd_log)} packets where the busy one emits {len(sim.fwd_log)}, key rows in both")

    # 3. Injecting random packets --------------------------------------------------
    msg = bytes(40_000)
    ctrl_acc = accepted_baseline(mode, 13, msg)
    sim = Sim(mode, seed=13); sim.external.feed(msg)
    rng, n_inj = sim.rng, [0]

    def inject(p):
        out = [p]
        if rng.random() < 0.3:
            out.append(os.urandom(len(p))); n_inj[0] += 1
        return out
    sim.run(300, hook_fwd=inject); sim.finish()
    ok = bytes(sim.got_e) == msg and sim.enclave.rx["accepted"] == ctrl_acc and sim.enclave.rx["rejected"] == n_inj[0]
    rec("Injecting random packets", "PASS" if ok else "FAIL",
        f"{n_inj[0]} random forgeries: all rejected, none accepted (accepted count equals an attack-free control run); data intact")

    # 4. Injecting packets with a genuine header ------------------------------------
    ctrl_acc = accepted_baseline(mode, 14, msg)
    sim = Sim(mode, seed=14); sim.external.feed(msg)
    rng, n_inj = sim.rng, [0]

    def inject_hdr(p):
        v, run_id, c = hdr(p)
        n_inj[0] += 1
        return [p, L.HDR.pack(v, run_id, c + rng.randrange(1, 64)) + os.urandom(len(p) - L.HDR.size)]
    sim.run(300, hook_fwd=inject_hdr); sim.finish()
    ok = bytes(sim.got_e) == msg and sim.enclave.rx["accepted"] == ctrl_acc and sim.enclave.rx["runs"] == 1
    rec("Forging with a genuine header", "PASS" if ok else "FAIL",
        f"{n_inj[0]} forgeries carrying the real run id and a plausible counter (key, data and repair rows): "
        f"none accepted, data intact")

    # 5. Corrupting packets --------------------------------------------------------
    # A corrupted packet must be exactly as good to the attacker as a lost one: the run is
    # repeated with the same decisions dropping instead of corrupting, and the receiver's
    # counts must agree (the corruption is rejected before or at authentication, never acted on).
    msg = os.urandom(40_000)
    counts, n_cor = [], [0]
    for corrupting in (True, False):
        sim = Sim(mode, seed=15); sim.external.feed(msg)
        rng = sim.rng

        def corrupt(p):
            if rng.random() < 0.08:
                b = bytearray(p); b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
                if corrupting:
                    n_cor[0] += 1
                return [bytes(b)] if corrupting else []
            return [p]
        sim.run(300, hook_fwd=corrupt); sim.finish()
        rx = sim.enclave.rx
        counts.append((bytes(sim.got_e) == msg, rx["lost_blocks"], rx["accepted"], rx["recovered_blocks"], rx["delivered_bytes"]))
    ok = counts[0][0] and counts[0][1] == 0 and counts[0] == counts[1]
    rec("Corrupting packets", "PASS" if ok else "FAIL",
        f"{n_cor[0]} single-bit corruptions (8 %, header bytes included): none accepted; the receiver's accepted, "
        f"recovered and delivered counts equal a run that dropped those packets instead; FEC rebuilt every block, "
        f"data intact, no block lost")

    # 6. Dropping packets: within budget, and beyond it ----------------------------
    sim = Sim(mode, seed=16); msg = os.urandom(40_000); sim.external.feed(msg)
    rng, n_drop, per_block = sim.rng, [0], collections.Counter()
    r = sim.external.scfg.r

    def drop(p):                              # 12 % random loss, never more than r of one block
        blk = pos(sim.external.scfg, p)[1]
        if per_block[blk] < r and rng.random() < 0.12:
            n_drop[0] += 1; per_block[blk] += 1; return []
        return [p]
    sim.run(300, hook_fwd=drop); sim.finish()
    within = bytes(sim.got_e) == msg and sim.enclave.rx["lost_blocks"] == 0
    sim2 = Sim(mode, seed=17); msg2 = os.urandom(40_000); sim2.external.feed(msg2)
    burst = [0]

    def burst_drop(p):   # bursts of 9 consecutive packets every 60 (> r = 6)
        burst[0] += 1
        return [] if (burst[0] % 60) < 9 else [p]
    sim2.run(300, hook_fwd=burst_drop); sim2.finish()
    delivered = bytes(sim2.got_e)
    clean = all(delivered[i:i + 64] in msg2 for i in range(0, len(delivered), 977))
    beyond = sim2.enclave.rx["lost_blocks"] > 0 and clean and len(delivered) < len(msg2)
    rec("Dropping packets", "PASS" if within and beyond else "FAIL",
        f"12 % random loss ({n_drop[0]} pkts, at most {max(per_block.values())} of a block, r={r}): intact, no block lost. "
        f"Bursts of 9 > r: {sim2.enclave.rx['lost_blocks']} blocks reported lost, no corrupted bytes delivered")

    # 7. Replaying packets within a run -------------------------------------------
    sim = Sim(mode, seed=18); msg = os.urandom(40_000); sim.external.feed(msg)
    early = []

    def dup(p):
        if len(early) < 40:
            early.append(p)
        return [p, p]
    sim.run(200, hook_fwd=dup)
    acc0, late0 = sim.enclave.rx["accepted"], sim.enclave.rx["late"]
    with aead_decrypts() as count:
        for p in early:
            sim.enclave.process(p)              # replay packets from blocks delivered long ago
    replays_late = sim.enclave.rx["accepted"] == acc0 and sim.enclave.rx["late"] == late0 + len(early) and count["n"] == 0
    sim.run(100); sim.finish()
    ok = bytes(sim.got_e) == msg and replays_late
    rec("Replaying packets", "PASS" if ok else "FAIL",
        f"every packet sent twice and {len(early)} old packets replayed: delivered exactly once, replays counted late "
        f"without cryptography")

    # 8. Reordering ----------------------------------------------------------------
    sim = Sim(mode, seed=19); msg = os.urandom(40_000); sim.external.feed(msg)
    rng, pending = sim.rng, []

    def reorder(p):
        pending.append(p)
        if len(pending) > 24:
            return [pending.pop(rng.randrange(len(pending)))]
        return []
    sim.run(300, hook_fwd=reorder)
    for q in pending:
        sim.enclave.process(q)
    sim.finish()
    ok = bytes(sim.got_e) == msg and sim.enclave.rx["lost_blocks"] == 0
    rec("Reordering packets", "PASS" if ok else "FAIL", "24-deep random reordering: data intact, no block lost")

    # 9. Spoofed far-future counters of the real run id ------------------------------
    sim = Sim(mode, seed=20); sim.run(60)
    enc, ext = sim.enclave, sim.external
    sess = enc._sess
    state = (sess.next_block, sess.high_block, enc._high, enc._peer_run, dict(enc._rx_keys))
    fut = L.HDR.pack(L.VERSION, ext.run_id, ext._counter + 10_000_000) + os.urandom(ext.scfg.packet_size - L.HDR.size)
    refused = lambda: enc.rx["rejected"] + enc.rx["not_ready"]     # a data row of an era with no key counts as not_ready
    rej0, acc0 = refused(), enc.rx["accepted"]
    with aead_decrypts() as count:
        t = time.perf_counter()
        for _ in range(500):
            enc.process(fut)
        us = (time.perf_counter() - t) / 500 * 1e6
    untouched = (sess.next_block, sess.high_block, enc._high, enc._peer_run, dict(enc._rx_keys)) == state
    ok = (refused() == rej0 + 500 and enc.rx["accepted"] == acc0 and count["n"] == 500 and enc.rx["rejoin"] == 0
          and untouched and us < 100)
    rec("Spoofing far-future counters", "PASS" if ok else "FAIL",
        f"500 spoofs of the real run id 10 million counters ahead: each costs one failed AEAD ({us:.1f} µs) and "
        f"nothing else; no rejoin, window, high-water mark, run and keys untouched (nothing reacts to a counter "
        f"before authentication)")

    # 10. Flooding with unknown run ids (bounded cost) ------------------------------
    sim = Sim(mode, seed=21); sim.run(60)
    enc, ext = sim.enclave, sim.external
    m, high, N = ext.scfg.m, enc._high, 10 * ext.scfg.m
    before = dict(enc.rx)
    with aead_decrypts() as count:
        t = time.perf_counter()
        for i in range(N):
            c = (high // m + 1 + i) * m          # a key-row position above the high-water mark: the only kind ever tried
            enc.process(L.HDR.pack(L.VERSION, os.urandom(16), c) + os.urandom(ext.scfg.packet_size - L.HDR.size))
        us = (time.perf_counter() - t) / N * 1e6
    tried = enc.rx["rejected"] - before["rejected"]
    untried = enc.rx["untried"] - before["untried"]
    bounded = (tried <= N // m + 1 and tried + untried == N and count["n"] == tried
               and enc.rx["runs"] == 1 and enc._peer_run == ext.run_id and enc._high == high)
    with aead_decrypts() as count2:
        for i in range(200):
            c = high - sim.rng.randrange(0, 1000)
            enc.process(L.HDR.pack(L.VERSION, os.urandom(16), c) + os.urandom(ext.scfg.packet_size - L.HDR.size))
    old = enc.rx["old_run"] == before["old_run"] + 200 and count2["n"] == 0 and enc.rx["runs"] == 1
    rec("Flooding with unknown run ids", "PASS" if bounded and old else "FAIL",
        f"{N} packets with random run ids above the high-water mark: {tried} tried (at most one per {m} packets), "
        f"{untried} dropped untried, {us:.1f} µs each, nothing adopted; 200 below the mark: all dropped as old_run, no cryptography")

    # 11. Replaying a recorded earlier run ------------------------------------------
    sim = Sim(mode, seed=22); sim.external.feed(os.urandom(20_000))
    sim.run(200, log=True); recorded = list(sim.fwd_log)
    enc = sim.enclave
    fresh = sim.restart_external()
    sim.run(200)
    adopted = enc.rx["runs"] == 2 and enc._peer_run == fresh.run_id
    state = (dict(enc.rx), dict(enc._rx_keys), len(sim.got_e))
    with aead_decrypts() as count:
        for p in sim.rng.sample(recorded, 300):
            enc.process(p)
    untouched = (count["n"] == 0 and enc.rx["old_run"] == state[0]["old_run"] + 300
                 and enc.rx["accepted"] == state[0]["accepted"] and enc._rx_keys == state[1]
                 and len(sim.got_e) == state[2] and enc._peer_run == fresh.run_id and enc.rx["runs"] == 2)
    before_len = len(sim.got_e); msg = os.urandom(20_000); fresh.feed(msg)
    sim.run(150); sim.finish()
    intact = bytes(sim.got_e[before_len:]) == msg
    rec("Replaying a recorded earlier run", "PASS" if adopted and untouched and intact else "FAIL",
        f"300 packets of run A replayed into the live run B: all dropped as old_run before any cryptography, "
        f"keys and eras untouched, B's data intact")

    # 12. Recording now, decrypting later (forward secrecy) -------------------------
    sim = Sim(mode, seed=23); enc, ext = sim.enclave, sim.external
    ext.feed(os.urandom(1_000_000))
    sim.run_until(lambda: ext._ct_cur is not None and ext._era in enc._rx_keys, 600)
    g0, ct_g0 = ext._era, ext._ct_cur[1]
    j0 = int.from_bytes(ct_g0[:8], "big")
    k_g0 = enc._rx_keys[g0]
    cap = []
    while ext._era == g0 and len(cap) < 6:
        p = sim.fwd(1)[0]
        if pos(ext.scfg, p)[2] >= ext.key_rows:
            cap.append(p)
    readable_now = cap and all(open_packet(k_g0, p) is not None for p in cap) and j0 in enc._dks
    sim.run_until(lambda: g0 not in enc._rx_keys and j0 not in enc._dks, 1500, step=30)
    gone = g0 not in enc._rx_keys and j0 not in enc._dks
    # the attacker now breaks into BOTH ends and tries everything they still hold
    keys = list(enc._rx_keys.values()) + [enc._peer_K0, ext.K0, ext._era_key[1]] + ([ext._next_key[1]] if ext._next_key else [])
    for dk in enc._dks.values():
        ss = enc.exchange.decaps(dk, ct_g0[8:], enc._static_sk, enc._peer_static_pk)
        if ss is not None:
            keys.append(L.packet_key(enc._peer_root, ss))
    opened = sum(1 for p in cap for k_ in keys if open_packet(k_, p) is not None)
    rec("Recording now, decrypting later", "PASS" if readable_now and gone and opened == 0 else "FAIL",
        f"{len(cap)} data packets of era {g0 - ext.first_counter // ext.scfg.m // ext.scfg.era_blocks} of the run recorded (readable then); "
        f"{enc.rx['max_used_gen'] - g0} eras later K_g and dk_j are wiped: none of the {len(keys)} keys and decapsulations "
        f"both ends still hold opens them")

    # 13. Breaking into a peer (post-compromise security) ---------------------------
    sim = Sim(mode, seed=24); enc, ext = sim.enclave, sim.external
    sim.run_until(sim.fwd_keyed, 600)
    T, snap_keys, snap_dks = enc.rx["max_used_gen"], dict(enc._rx_keys), dict(enc._dks)
    jT = max(snap_dks)

    def healed():
        ct = ext._ct_cur
        return ct is not None and int.from_bytes(ct[1][:8], "big") > jT and ext._era in enc._rx_keys
    sim.run_until(healed, 2000, step=20)
    g, ct = ext._era, ext._ct_cur[1]
    live_key = enc._rx_keys.get(g)
    p = None
    while p is None:
        q = sim.fwd(1)[0]
        if pos(ext.scfg, q)[0] == g and pos(ext.scfg, q)[2] >= ext.key_rows:
            p = q
    derived = []
    for dk in snap_dks.values():                 # the copy's decapsulation keys against the current CT
        ss = enc.exchange.decaps(dk, ct[8:], enc._static_sk, enc._peer_static_pk)
        if ss is not None:
            derived.append(L.packet_key(enc._peer_root, ss))
    opened = any(open_packet(k_, p) is not None for k_ in derived + list(snap_keys.values()))
    ok = healed() and live_key is not None and live_key not in snap_keys.values() and not opened and open_packet(live_key, p) is not None
    rec("Breaking into a peer", "PASS" if ok else "FAIL",
        f"receiver state copied at era {T - ext.first_counter // ext.scfg.m // ext.scfg.era_blocks} of the run; {g - T} eras later the data key "
        f"is not in the copy and the copy's {len(snap_dks)} decapsulation keys do not yield it (fresh key pair since)")

    # 14. Stealing the pre-shared key: decryption -----------------------------------
    sim = Sim(mode, seed=25); enc, ext = sim.enclave, sim.external
    ext.feed(os.urandom(1_000_000))
    boot, estab = [], []

    def cap2(p):
        if pos(ext.scfg, p)[2] >= ext.key_rows:
            (boot if ext._era_key[1] == ext.K0 else estab).append(p)
        return [p]
    sim.run(300, hook_fwd=cap2)
    psk, run_id = sim.psk, ext.run_id
    fails = tries = 0
    for p in boot[:3] + estab[-3:]:
        for guess_ss in (L.ZERO32, os.urandom(32)):          # the thief lacks the identity secrets
            root = L.derive_root(psk, run_id, guess_ss)
            for S in (L.ZERO32, os.urandom(32)):
                tries += 1; fails += open_packet(L.packet_key(root, S), p) is None
    legit = open_packet(ext.K0, boot[0]) is not None and open_packet(enc._rx_keys[pos(ext.scfg, estab[-1])[0]], estab[-1]) is not None
    rec("Stealing the pre-shared key (decrypt)", "PASS" if boot and estab and fails == tries == 24 and legit else "FAIL",
        f"with the pre-shared key alone, {tries} attempts on bootstrap (K0) and era-keyed packets all fail; "
        f"the real keys open them")

    # 15. Stealing the pre-shared key: impersonation / spoofed new run --------------
    m = ext.scfg.m
    runs0, acc0, rej0 = enc.rx["runs"], enc.rx["accepted"], enc.rx["rejected"]
    fake_run = os.urandom(16)
    bad_root = L.derive_root(psk, fake_run, os.urandom(32))
    fake = seal(L.packet_key(bad_root, L.ZERO32), fake_run, key_row_above(enc, m), L.make_symbol(b"takeover", L.T_APP, ext.scfg.payload))
    enc.process(fake)
    spoof_rejected = enc.rx["rejected"] == rej0 + 1 and enc.rx["runs"] == runs0 and enc._peer_run == ext.run_id and enc.rx["accepted"] == acc0
    sim.run(2 * m // 4)                          # the trial budget: one trial per m packets
    good_run = os.urandom(16)
    good_root = L.derive_root(psk, good_run, enc.static_ss)          # the identity holder
    good = seal(L.packet_key(good_root, L.ZERO32), good_run, key_row_above(enc, m), L.make_symbol(b"legit", L.T_APP, ext.scfg.payload))
    acc0 = enc.rx["accepted"]; enc.process(good)
    adopted = enc.rx["runs"] == runs0 + 1 and enc.rx["accepted"] == acc0 + 1 and enc._peer_run == good_run
    rec("Stealing the pre-shared key (impersonate)", "PASS" if spoof_rejected and adopted else "FAIL",
        "a spoofed new run without the identity key is rejected and nothing is adopted; one by the identity holder is adopted")

    # 16. Peer restart recovers -----------------------------------------------------
    sim = Sim(mode, seed=26); enc = sim.enclave
    sim.run_until(sim.both_keyed, 600)
    keyed_e0, dks0 = enc.rx["eras_keyed"], dict(enc._dks)
    fresh = sim.restart_external()
    runs0 = enc.rx["runs"]
    for _ in range(fresh.scfg.m):
        enc.process(fresh._next_packet())
    adopted = enc.rx["runs"] == runs0 + 1 and enc._peer_run == fresh.run_id and enc._dks == dks0
    bwd = fresh.rcfg
    sim.run(2 * bwd.era_blocks * bwd.m + fresh.scfg.era_blocks * fresh.scfg.m // 4)     # two backward eras and a forward one
    sim.run((bwd.reorder_window + 1) * bwd.m)     # blocks of the transition still in the reorder window are given up
    window = fresh.rx["lost_blocks"]
    rekeyed = (fresh.rx["eras_keyed"] >= 1 and fresh.rx["max_used_gen"] >= 0 and enc.rx["eras_keyed"] > keyed_e0
               and enc.rx["max_used_gen"] >= fresh._era - 1 and window <= 2 * bwd.era_blocks + 2 * bwd.reorder_window)
    sim.got_e.clear(); sim.got_x.clear()
    msg_f, msg_b = os.urandom(20_000), os.urandom(3_000)
    fresh.feed(msg_f); enc.feed(msg_b)
    sim.run(200); sim.finish()
    intact = bytes(sim.got_e) == msg_f and bytes(sim.got_x) == msg_b and fresh.rx["lost_blocks"] == window
    rec("Peer restart", "PASS" if adopted and rekeyed and intact else "FAIL",
        f"external restarted with a new run id: adopted within one block, own keys kept; both directions under fresh "
        f"era keys again within two eras ({window} backward blocks lost meanwhile), then data intact both ways")

    # 17. A stolen identity key (documented gap) ------------------------------------
    sim = Sim(mode, seed=27); sim.run(60); enc, ext = sim.enclave, sim.external
    stolen_ss = enc.static_ss                    # what a thief of the enclave's identity key can compute
    fake_run = os.urandom(16)
    rt = L.derive_root(sim.psk, fake_run, stolen_ss)
    fake = seal(L.packet_key(rt, L.ZERO32), fake_run, key_row_above(enc, ext.scfg.m), L.make_symbol(b"x", L.T_APP, ext.scfg.payload))
    runs0 = enc.rx["runs"]; enc.process(fake)
    hijacked = enc.rx["runs"] == runs0 + 1 and enc._peer_run == fake_run
    # The adopted fake run is under K0, which carries no data (PROTOCOL-edge.md 4.1).  To carry data the
    # thief must key an era: a CT to the enclave's EK whose secret the enclave also derives.  That secret
    # binds the sender's identity (the external's secret key), which the thief of the ENCLAVE's key does
    # not hold: the enclave derives another key and the thief's data never opens.
    ek_enc = current_ek(enc)
    mal_sk, _ = L.Exchange.generate_identity(mode)
    enc_pk = identity_public(enc._static_sk)
    ct_thief, ss_thief = enc.exchange.encaps(ek_enc, mal_sk, enc_pk)
    g_fake = (key_row_above(enc, ext.scfg.m) // ext.scfg.m) // ext.scfg.era_blocks + 1
    for frag in ext._fragments(L.K_CT, g_fake, enc._era.to_bytes(8, "big") + ct_thief):
        enc._key_frame(frag, 0.0)
    enc_key = enc._rx_keys.get(g_fake)
    thief_key = L.packet_key(rt, ss_thief)
    forged = seal(thief_key, fake_run, g_fake * ext.scfg.era_blocks * ext.scfg.m + ext.key_rows, L.make_symbol(b"x", L.T_APP, ext.scfg.payload))
    delivered0, rejected0 = enc.rx["delivered_bytes"], enc.rx["rejected"]
    enc.process(forged)
    data_forgery_fails = (enc_key is not None and enc_key != thief_key and enc.rx["delivered_bytes"] == delivered0
                          and enc.rx["rejected"] == rejected0 + 1)
    rec("Stolen identity key + pre-shared key", "PASS" if hijacked and data_forgery_fails else "FAIL",
        "a thief holding the enclave's identity key and the pre-shared key can start a run the enclave adopts (a "
        "denial of service: the window resets), but every era key also needs the external's identity secret, so the "
        "thief's CT yields the enclave a different key and the thief's data packet is rejected, none delivered")

    # 18. Key rows at public positions: targeted loss -------------------------------
    with VirtualClock() as clock:
        # (a) the receiver holds the era key: every key row of half an era destroyed
        sim = Sim(mode, seed=28, clock=clock); enc, ext = sim.enclave, sim.external
        m, rows = ext.scfg.m, ext.key_rows
        sim.run_until(sim.fwd_keyed, 600)
        keyed0, lost0 = enc.rx["eras_keyed"], enc.rx["lost_blocks"]
        killed = set()

        def kill(p):
            era, blk, idx = pos(ext.scfg, p)
            if idx < rows:
                killed.add(blk); return []
            return [p]
        msg = os.urandom(60_000); ext.feed(msg)
        sim.run(ext.scfg.era_blocks // 2 * m // 4, hook_fwd=kill)
        n_killed_a = len(killed)
        sim.run(200); sim.finish()
        held_ok = (bytes(sim.got_e) == msg and enc.rx["lost_blocks"] == lost0 and n_killed_a >= ext.scfg.era_blocks // 2
                   and enc.rx["eras_keyed"] > keyed0 and enc.rx["gen_stall_alarms"] == 0)
        # the stronger claim of PROTOCOL-edge.md 5.2: a receiver holding the key is unaffected however long the
        # drops last, because FEC-repaired key rows reach the reassembler (4.2 step 5)
        keyed1 = enc.rx["eras_keyed"]
        sim.run(2 * ext.scfg.era_blocks * m // 4, hook_fwd=kill)
        repaired_rows_feed_keys = enc.rx["eras_keyed"] > keyed1
        held_ok = held_ok and repaired_rows_feed_keys

        # (b) the receiver does not hold the era key (a run's first eras): key rows AND the repairs that
        #     could rebuild them destroyed until the alarm (dropping the key rows alone starves nothing)
        sim = Sim(mode, seed=29, clock=clock); enc, ext = sim.enclave, sim.external
        alarms = []
        enc.on_alarm = lambda kind, detail: alarms.append(kind)
        sim.run(20)                                                     # adopted; era 0 is under K0, no era key yet
        fwd = ext.scfg
        stall_ticks = int(fwd.stall_eras * fwd.era_blocks * m * fwd.interval / (4 * fwd.interval))
        killed.clear()

        def kill_rows_and_repairs(p):
            era, blk, idx = pos(ext.scfg, p)
            if idx < rows or idx >= fwd.k:
                killed.add(blk); return []
            return [p]
        sim.run(stall_ticks * 3 // 4, hook_fwd=kill_rows_and_repairs)
        msg = os.urandom(60_000); ext.feed(msg)                         # data sent while the receiver has no key
        sim.run(stall_ticks, hook_fwd=kill_rows_and_repairs)
        n_killed_b, not_ready = len(killed), enc.rx["not_ready"]
        starved = (enc.rx["eras_keyed"] == 0 and not_ready > 0 and len(sim.got_e) == 0
                   and alarms.count("stall") >= 1 and enc.rx["gen_stall_alarms"] == alarms.count("stall"))
        n_alarms = alarms.count("stall")
        sim.run(300)                                                    # drops stop
        recovered_keys = enc.rx["eras_keyed"] >= 1 and enc.rx["max_used_gen"] >= 0
        msg2 = os.urandom(20_000); ext.feed(msg2)
        sim.run(100); sim.finish()
        recovered = recovered_keys and bytes(sim.got_e).endswith(msg2)
    rec("Key rows at public positions", "PASS" if held_ok and starved and recovered else "FAIL",
        f"key held: {n_killed_a} blocks' key rows destroyed, FEC repaired them all, data intact, eras keyed on (two "
        f"more eras of drops included), no alarm; key not held: key rows and repairs of {n_killed_b} blocks destroyed, "
        f"0 era keys, {not_ready} packets unreadable, nothing delivered, stall alarm x{n_alarms}; drops stopped: "
        f"keyed again, data intact")

    # 19. Time-based loss: a half-delivered block is given up on schedule, not never ---
    GRACE_BLOCKS = 2.0
    with VirtualClock() as clock:
        sim = Sim(mode, seed=30, clock=clock, fwd_kw=dict(loss_timeout_blocks=GRACE_BLOCKS))
        enc, ext = sim.enclave, sim.external
        cfg = ext.scfg; m = cfg.m
        grace_s = GRACE_BLOCKS * m * cfg.interval
        ext.feed(os.urandom(30_000)); sim.run(60)
        while ext._counter % m:                     # finish the block in flight
            sim.fwd(1)
        victim = ext._counter // m                  # this block will be half delivered...
        sim.fwd(cfg.k // 2)
        sess, lost0 = enc._sess, enc.rx["lost_by_timeout"]   # ...and then the sender falls silent
        clock.sleep(0.9 * grace_s); enc.tick()
        premature = enc.rx["lost_by_timeout"] != lost0 or sess.next_block != victim
        clock.sleep(0.2 * grace_s); enc.tick()
        timed_out = enc.rx["lost_by_timeout"] == lost0 + 1 and sess.next_block == victim + 1
        clock.sleep(10 * grace_s); enc.tick()
        phantom = enc.rx["lost_by_timeout"] != lost0 + 1
    ok = timed_out and not premature and not phantom
    if ok:
        ev = (f"half-delivered block kept until its deadline ({GRACE_BLOCKS:g} block-times of silence), then given up on "
              f"schedule; a long silence gives up nothing further: delivery does not wait indefinitely")
    elif premature:
        ev = "the half-delivered block was given up BEFORE its deadline"
    elif phantom:
        ev = "blocks that were never sent were reported lost"
    else:
        ev = "the half-delivered block was still awaited after its deadline passed"
    rec("Time-based loss detection", "PASS" if ok else "FAIL", ev)

    # 20. Delaying the stream: late packets are still delivered, and the delay is flagged ---
    with VirtualClock() as clock:
        sim = Sim(mode, seed=31, clock=clock, fwd_kw=dict(loss_timeout_blocks=1.0, delay_alarm_s=0.02))
        enc, ext = sim.enclave, sim.external
        cfg = ext.scfg; m = cfg.m
        delays = []
        enc.on_alarm = lambda kind, detail: delays.append(kind) if kind == "delay" else None
        sim.key_up()
        msg = os.urandom(15_000); ext.feed(msg)
        sim.fwd(3 * m)                              # on time at first
        for _ in range(12):                         # then the adversary holds each block back
            sim.fwd(m)
            clock.sleep(2 * m * cfg.interval); enc.tick()
        enc.flush()
        ok = bytes(sim.got_e) == msg and enc.rx["lost_blocks"] == 0 and len(delays) > 0
        worst = enc.rx["worst_delay_s"]
    rec("Delaying the stream", "PASS" if ok else "FAIL",
        f"every block held back to arrive 3x slower than scheduled: data intact, {enc.rx['lost_blocks']} blocks lost, "
        f"delay alarm raised {len(delays)} times (worst {worst*1e3:.0f} ms behind the fastest path)")

    # 21. Quantum adversary who also has the pre-shared key ---------------------------
    sim = Sim(mode, seed=32); enc, ext = sim.enclave, sim.external
    ext.feed(os.urandom(1_000_000))
    sim.run_until(lambda: ext._ct_cur is not None and ext._era in enc._rx_keys, 600)
    g, ct = ext._era, ext._ct_cur[1]
    j = int.from_bytes(ct[:8], "big"); dk = enc._dks[j]
    p = None
    while p is None:
        q = sim.fwd(1)[0]
        if pos(ext.scfg, q)[0] == g and pos(ext.scfg, q)[2] >= ext.key_rows:
            p = q
    # PSK leaked; the static X25519 secret solved from the public keys.  In quantum-safe mode that is
    # not the static secret (the pair secret is mixed in): the attacker's root is wrong from the start.
    x_static = L.x25519(L._x_part(enc._static_sk), L._x_part(enc._peer_static_pk))
    root = L.derive_root(sim.psk, ext.run_id, x_static)
    real_root = L.derive_root(sim.psk, ext.run_id, enc.static_ss)
    ee = L.x25519(dk[0], ct[8:40])                             # every X25519 term solved: the era's fresh x EK ...
    es = L.x25519(L._x_part(enc._static_sk), ct[8:40])         # ... fresh x the receiver's identity ...
    se = L.x25519(dk[0], L._x_part(enc._peer_static_pk))       # ... and the sender's identity x EK
    broken = open_packet(L.packet_key(root, L.era_secret(ee, es, se)), p) is not None
    if mode == "classical":
        rec("Quantum adversary + leaked pre-shared key", "GAP" if broken else "FAIL",
            "with every X25519 secret solvable, root and the era secret follow from the CT: a classical-mode data packet "
            "decrypts (expected: needs the quantum-safe mode)")
    else:
        kem_ee = L.kem().decaps(dk[1], ct[40:40 + 1088])
        kem_es = L.kem().decaps(enc._static_sk[1], ct[40 + 1088:])
        also_kem = open_packet(L.packet_key(root, L.era_secret(ee, es, se, kem_ee, kem_es, dk[2])), p) is not None
        full = L.packet_key(real_root, L.era_secret(ee, es, se, kem_ee, kem_es, dk[2]))
        sanity = open_packet(full, p) is not None
        rec("Quantum adversary + leaked pre-shared key", "PASS" if not broken and not also_kem and sanity else "FAIL",
            "every X25519 secret handed to the attacker: the era key still needs the ML-KEM shared secrets and the root "
            "the pair secret; the packet does not decrypt even with the ML-KEM secrets (and does with both, so the "
            "attempt was otherwise right)")

    # 22. Quantum adversary + leaked pre-shared key, active: posing as either end ------
    # The attacker holds the whole PSK and every X25519 secret (a quantum computer recovers both
    # identities' from their public keys), but neither end's static ML-KEM key: it uses its own.
    sim = Sim(mode, seed=33); enc, ext = sim.enclave, sim.external
    ext.feed(os.urandom(1_000_000))
    sim.run_until(sim.both_keyed, 1200)
    X, pq = ext.exchange, mode == "pq"
    mal_sk, _ = L.Exchange.generate_identity(mode)
    stolen = (lambda real: (L._x_part(real), mal_sk[1])) if pq else (lambda real: real)
    enc_pub, ext_pub = identity_public(enc._static_sk), identity_public(ext._static_sk)
    # The attacker's root: the PSK and the X25519 static secret.  Classically that IS the root; in
    # quantum-safe mode the pair secret is missing, so its K0 is wrong and it cannot seal or open a key
    # row at all.  The scenario hands its frames straight to the reassemblers regardless, to show that
    # the era secrets' ML-KEM identity terms stop it as well.
    x_static = L.x25519(L._x_part(enc._static_sk), L._x_part(enc._peer_static_pk))
    root = L.derive_root(sim.psk, ext.run_id, x_static)
    k0_known = L.packet_key(root, L.ZERO32) == ext.K0
    real_root = L.derive_root(sim.psk, ext.run_id, enc.static_ss)
    # (a) Posing as the external to the enclave: a CT to the enclave's current EK for a later era.
    ct_a, ss_a = X.encaps(current_ek(enc), stolen(ext._static_sk), enc_pub)
    g_a = ext._era + 2
    for frag in ext._fragments(L.K_CT, g_a, enc._era.to_bytes(8, "big") + ct_a):
        enc._key_frame(frag, 0.0)
    impersonated = enc._rx_keys.get(g_a) in (L.packet_key(root, ss_a), L.packet_key(real_root, ss_a))
    # (b) Posing as the enclave to the external: a substituted EK, newer than any real one, carried in
    #     a key row (the attacker holds K0); the external encapsulates to it at its next era start.
    j_b = enc._era + 10_000
    ek_b, dk_b = X.keygen(ext_pub)
    for frag in enc._fragments(L.K_EK, j_b, ek_b):
        ext._key_frame(frag, 0.0)
    took = ext._peer_ek is not None and ext._peer_ek[0] == j_b
    made = lambda: ext._ct_cur is not None and int.from_bytes(ext._ct_cur[1][:8], "big") == j_b
    sim.run_until(made, 1200)
    read = sanity_b = False
    if made():
        g_b, ct_b = ext._ct_cur[0], ext._ct_cur[1][8:]
        p = None
        while p is None:
            q = sim.fwd(1)[0]
            if pos(ext.scfg, q)[0] == g_b and pos(ext.scfg, q)[2] >= ext.key_rows:
                p = q
        ss_b = X.decaps(dk_b, ct_b, stolen(enc._static_sk), ext_pub)
        read = ss_b is not None and (open_packet(L.packet_key(root, ss_b), p) is not None
                                     or open_packet(L.packet_key(real_root, ss_b), p) is not None)
        real = X.decaps(dk_b, ct_b, enc._static_sk, ext_pub)       # with the enclave's own ML-KEM key and root
        sanity_b = real is not None and open_packet(L.packet_key(real_root, real), p) is not None
    if mode == "classical":
        rec("Quantum adversary + leaked pre-shared key (active)", "GAP" if k0_known and impersonated and read else "FAIL",
            "with the PSK and every X25519 secret the attacker holds K0 and poses as either end: its CT keys an era of "
            "the enclave and it reads the external's data sealed to its substituted EK (expected: needs the quantum-safe mode)")
    else:
        rec("Quantum adversary + leaked pre-shared key (active)",
            "PASS" if not k0_known and took and not impersonated and not read and sanity_b else "FAIL",
            "the PSK and every X25519 secret held, but no key file: K0 needs the pair secret, so no key row can be "
            "forged; and even with its frames handed straight to the reassemblers, its CT gives the enclave a different "
            "era key and the external, which took its substituted EK, seals data it cannot read (it can with the "
            "enclave's keys, so the attempt was otherwise right): reading, injecting or altering needs an identity key")

    # 23. Replaying a packet the window waits on, to keep the stall alarm quiet --------
    name, status, ev = replay_awaited_packet(mode)
    rec(name, status, ev)
    return R


# ----------------------------------------------------------------------------- live scenarios
def live_attack(mode, seconds=6.0):
    """Sockets + real time: random drop/corrupt within the repair budget on both directions, with
    random forgeries, far-future spoofs of the real run id, unknown run ids and within-run replays
    injected.  Requires intact data and an era key in both directions."""
    rng = random.Random(7)
    got_e, got_x = bytearray(), bytearray()
    # Eras short enough for several exchanges in a few seconds, but long enough that a CT made to a
    # key reaches its owner while the key is still held (PROTOCOL-edge.md 4.1): the external's own era
    # (forward, 48 blocks = 528 ms) covers the backward carousel (pq: 18 blocks = 432 ms) plus the
    # key's age; the backward era (40 blocks) holds two pq carousel passes.
    fwd = L.forward_config(era_blocks=48)
    bwd = L.backward_config(era_blocks=40)
    enclave, external, psk = L.make_link(mode, fwd, bwd, on_enclave_data=got_e.extend, on_external_data=got_x.extend)
    atk, budget = collections.Counter(), {}
    hist = {fwd.packet_size: collections.deque(maxlen=256), bwd.packet_size: collections.deque(maxlen=256)}

    def make_hook(cfg):
        def hook(data):
            if len(data) != cfg.packet_size:
                return data
            blk = (cfg.packet_size, hdr(data)[2] // cfg.m)
            if budget.get(blk, 0) < cfg.r - 1:          # never more than the code promises to repair
                x = rng.random()
                if x < 0.04:
                    budget[blk] = budget.get(blk, 0) + 1; atk["drop"] += 1; return None
                if x < 0.06:
                    budget[blk] = budget.get(blk, 0) + 1; atk["corrupt"] += 1
                    b = bytearray(data); b[rng.randrange(len(b))] ^= 1; return bytes(b)
            hist[cfg.packet_size].append(data)
            return data
        return hook
    stop = threading.Event()
    enclave.start(stop, recv_hook=make_hook(fwd)); external.start(stop, recv_hook=make_hook(bwd))

    def injector():
        tx = L.socket.socket(L.socket.AF_INET, L.socket.SOCK_DGRAM)
        i = 0
        while not stop.is_set():
            tgt, cfg, src = (enclave.addr, fwd, external) if i % 2 else (external.addr, bwd, enclave)
            sz, kind = cfg.packet_size, i % 8 // 2
            if kind == 0:
                tx.sendto(os.urandom(sz), tgt); atk["forged"] += 1
            elif kind == 1:
                tx.sendto(L.HDR.pack(L.VERSION, src.run_id, src._counter + 10_000_000) + os.urandom(sz - L.HDR.size), tgt); atk["future"] += 1
            elif kind == 2:
                tx.sendto(L.HDR.pack(L.VERSION, os.urandom(16), src._counter + 10 * cfg.m) + os.urandom(sz - L.HDR.size), tgt); atk["unknown run"] += 1
            else:
                try:
                    tx.sendto(rng.choice(hist[sz]), tgt); atk["replay"] += 1
                except IndexError:
                    pass
            i += 1; time.sleep(0.003)
    threading.Thread(target=injector, daemon=True).start()
    msg_f, msg_b = os.urandom(300_000), os.urandom(30_000)
    external.feed(msg_f); enclave.feed(msg_b)
    time.sleep(seconds); stop.set(); enclave.join(); external.join(); enclave.flush(); external.flush()
    enclave.close(); external.close()
    intact = bytes(got_e) == msg_f and bytes(got_x) == msg_b
    keyed = enclave.rx["eras_keyed"] >= 1 and external.rx["eras_keyed"] >= 1 and \
        enclave.rx["max_used_gen"] >= 0 and external.rx["max_used_gen"] >= 0
    ev = (f"drop {atk['drop']}, corrupt {atk['corrupt']}, forged {atk['forged']}, far-future {atk['future']}, "
          f"unknown run {atk['unknown run']}, replay {atk['replay']}; lost blocks fwd {enclave.rx['lost_blocks']} "
          f"bwd {external.rx['lost_blocks']}; eras keyed fwd {enclave.rx['eras_keyed']} bwd {external.rx['eras_keyed']}; "
          f"runs adopted fwd {enclave.rx['runs']} bwd {external.rx['runs']}; "
          f"pacer slips fwd {pct(external.tx['slips'], external.tx['sent']):.1f} %")
    return ("Live attack, both directions", "PASS" if intact and keyed else "FAIL", ev)


def rate_independence(mode, seconds=1.2):
    """The forward pacer's rate must not depend on whether there is data to send.  Both ends run
    until the forward channel is under an era key: data goes out only then (PROTOCOL-edge.md 2.5),
    so before it a busy sender carries nothing and the comparison would be idle against idle.  Then
    the external sends for `seconds` with nothing to send and for `seconds` with its queue kept
    full: the two rates must agree within 3 %, and only the busy period may carry data."""
    fwd, bwd = L.forward_config(era_blocks=48), L.backward_config(era_blocks=40)   # as live_attack: keyed in about a second
    enclave, external, _ = L.make_link(mode, fwd, bwd)
    stop, busy = threading.Event(), threading.Event()
    enclave.start(stop); external.start(stop)

    def feeder():
        while not stop.is_set():
            if busy.wait(0.05):
                try:
                    external._inq.put(os.urandom(4000), timeout=0.05)
                except queue.Full:
                    pass
    threading.Thread(target=feeder, daemon=True).start()
    deadline = time.perf_counter() + 20
    while external._era_key[1] == external.K0 and time.perf_counter() < deadline:
        time.sleep(0.05)
    keyed = external._era_key[1] != external.K0
    rates, carried = [], []
    for phase in ("idle", "busy"):
        if phase == "busy":
            busy.set()
        sent0, app0, t0 = external.tx["sent"], external.tx["app_bytes"], time.perf_counter()
        time.sleep(seconds)
        rates.append((external.tx["sent"] - sent0) / (time.perf_counter() - t0))
        carried.append(external.tx["app_bytes"] - app0)
    stop.set(); enclave.join(); external.join()
    enclave.close(); external.close()
    ratio = rates[1] / rates[0] if rates[0] else 0.0
    ok = keyed and carried[0] == 0 and carried[1] > 0 and 0.97 <= ratio <= 1.03
    return ("Send rate independent of data", "PASS" if ok else "FAIL",
            f"under an era key: idle {rates[0]:,.0f} vs busy {rates[1]:,.0f} packets/s (ratio {ratio:.3f}); "
            f"data carried idle {carried[0]:,} B, busy {carried[1]:,} B" + ("" if keyed else "; the link never keyed"))


def run_threats(modes=(L.DEFAULT_MODE,)):
    for mode in modes:
        print(f"\n=== THREAT SUITE — {mode} mode ===")
        rows = scenario_results(mode) + [rate_independence(mode), live_attack(mode)]
        w = max(len(r[0]) for r in rows)
        for name, status, ev in rows:
            print(f"  {status:4s} {name:{w}s}  {ev}")
        n_fail = sum(1 for r in rows if r[1] == "FAIL")
        n_gap = sum(1 for r in rows if r[1] == "GAP")
        print(f"  -> {len(rows)} scenarios, {n_fail} unexpected failures, {n_gap} documented gaps")


# ----------------------------------------------------------------------------- scalability
def microbench(mode):
    print(f"\n=== PIPELINE MICRO-BENCHMARKS — {mode} mode ===")
    out = {}
    for name in ("forward", "backward"):
        fwd, bwd = L.forward_config(), L.backward_config()
        enclave, external, psk = L.make_link(mode, fwd, bwd)
        tx, rx = (external, enclave) if name == "forward" else (enclave, external)
        cfg = tx.scfg
        # warm up until both directions are under era keys (about two eras of the slower channel)
        for _ in range(1500):
            if enclave.rx["max_used_gen"] >= 0 and external.rx["max_used_gen"] >= 0:
                break
            for _ in range(4):
                enclave.process(external._next_packet())
            external.process(enclave._next_packet())
        keyed = rx.rx["max_used_gen"] >= 0
        N = 1200 if name == "forward" else 800
        for _ in range(200):                       # stay under the feed queue's backpressure limit
            tx._inq.put(os.urandom(cfg.app_per_symbol * 8))
        t = time.perf_counter(); pkts = [tx._next_packet() for _ in range(N)]; send_us = (time.perf_counter() - t) / N * 1e6
        t = time.perf_counter()
        for p in pkts:
            rx.process(p)
        recv_us = (time.perf_counter() - t) / N * 1e6
        # receive with 10 % loss (exercises Reed-Solomon decode with matrix inversion)
        pkts2 = [tx._next_packet() for _ in range(N)]
        rng = random.Random(3); kept = [p for p in pkts2 if rng.random() > 0.10]
        t = time.perf_counter()
        for p in kept:
            rx.process(p)
        recv_loss_us = (time.perf_counter() - t) / len(kept) * 1e6
        cap_send, cap_recv = 1e6 / send_us, 1e6 / recv_loss_us
        print(f"  {name:8s} {cfg.packet_size:4d} B{'' if keyed else ' (K0, not yet keyed)'}: send {send_us:6.1f} µs/pkt  "
              f"recv {recv_us:6.1f} µs/pkt  recv@10%loss {recv_loss_us:6.1f} µs/pkt  -> one-core ceiling ≈ "
              f"{min(cap_send, cap_recv):,.0f} pkt/s = {min(cap_send, cap_recv) * cfg.packet_size * 8 / 1e6:,.0f} Mbit/s")
        out[name] = (send_us, recv_us, recv_loss_us)
        enclave.close(); external.close()
    # per-era key exchange: one key generation, one encapsulation and one decapsulation per end per era
    X = L.Exchange(mode)
    reps = 20 if mode == "classical" else 10
    s_sk, s_pk = L.Exchange.generate_identity(mode); r_sk, r_pk = L.Exchange.generate_identity(mode)
    t = time.perf_counter(); pairs = [X.keygen(s_pk) for _ in range(reps)]; kg_us = (time.perf_counter() - t) / reps * 1e6
    t = time.perf_counter(); encs = [X.encaps(ek, s_sk, r_pk) for ek, _ in pairs]; en_us = (time.perf_counter() - t) / reps * 1e6
    t = time.perf_counter(); sss = [X.decaps(dk, ct, r_sk, s_pk) for (_, dk), (ct, _) in zip(pairs, encs)]; de_us = (time.perf_counter() - t) / reps * 1e6
    assert all(ss == enc_ss for ss, (_, enc_ss) in zip(sss, encs))
    print(f"  era exchange: keygen {kg_us:,.0f} µs  encaps {en_us:,.0f} µs  decaps {de_us:,.0f} µs  "
          f"-> about {(kg_us + en_us + de_us) / 1e3:.1f} ms per end per era, off the paced path")
    for name, cfg in (("forward", L.forward_config()), ("backward", L.backward_config())):
        frag = lambda n: -(-n // cfg.frag_per_symbol)
        rows, cycle = cfg.key_rows(mode), L.Peer.carousel_fragments(cfg, mode)
        print(f"  {name:8s} key objects: EK {X.EK} B = {frag(X.EK)} fragment(s), CT {8 + X.CT} B = {frag(8 + X.CT)}; carousel "
              f"{cycle} fragments = {cycle / rows:.1f} blocks, {cfg.era_blocks * rows / cycle:.0f} repeats per era; "
              f"{rows} key row(s) of k={cfg.k}: {cfg.describe(name, mode).split('goodput<=')[1].split()[0]} Mbit/s goodput")
    if mode == "pq":
        print(f"  lattice backend: {L.kem().backend}")
    return out


def live_sweep(mode, seconds=1.5):
    print(f"\n=== LIVE THROUGHPUT SWEEP — {mode} mode  (both peers on this host; backward fixed at 256 B @ 500/s) ===")
    print(f"  {'fwd target':>11s} {'achieved':>9s} {'slips':>6s} {'goodput':>12s} {'lost':>5s} {'not-ready':>9s} {'bwd goodput':>12s} {'bwd lost':>8s}  verdict")
    best = None
    for pps in (1000, 2000, 4000, 6000):
        got_e, got_x = [0], [0]
        fwd = L.forward_config(interval=1.0 / pps)      # eras keep the preset's 0.99 s (era_blocks_at_rate)
        bwd = L.backward_config()
        enclave, external, _ = L.make_link(mode, fwd, bwd, on_enclave_data=lambda b: got_e.__setitem__(0, got_e[0] + len(b)),
                                           on_external_data=lambda b: got_x.__setitem__(0, got_x[0] + len(b)))
        stop = threading.Event(); enclave.start(stop); external.start(stop)

        def feeder(peer, chunk):
            while not stop.is_set():
                try:
                    peer._inq.put(os.urandom(chunk), timeout=0.05)
                except Exception:
                    pass
        threading.Thread(target=feeder, args=(external, 8000), daemon=True).start()
        threading.Thread(target=feeder, args=(enclave, 1000), daemon=True).start()
        # The first eras of a run are under K0 and carry decoys only (PROTOCOL-edge.md section 2), so wait
        # until both directions are under era keys (about two eras) and measure from there.
        waited = time.perf_counter()
        while time.perf_counter() - waited < 10.0 and not (enclave.rx["max_used_gen"] >= 0 and external.rx["max_used_gen"] >= 0):
            time.sleep(0.05)
        keyed = enclave.rx["max_used_gen"] >= 0 and external.rx["max_used_gen"] >= 0
        sent0, slips0 = external.tx["sent"], external.tx["slips"]
        got_e0, got_x0 = got_e[0], got_x[0]
        lost0, blost0 = enclave.rx["lost_blocks"], external.rx["lost_blocks"]
        t0 = time.perf_counter(); time.sleep(seconds); el = time.perf_counter() - t0
        sent, slipped = external.tx["sent"] - sent0, external.tx["slips"] - slips0
        good = (got_e[0] - got_e0) * 8 / el / 1e6
        bgood = (got_x[0] - got_x0) * 8 / el / 1e6
        stop.set(); enclave.join(); external.join()
        ach = sent / el
        slips = pct(slipped, sent)
        lost, blost = enclave.rx["lost_blocks"] - lost0, external.rx["lost_blocks"] - blost0
        ok = keyed and ach >= 0.95 * pps and slips < 5 and lost == 0 and blost == 0
        verdict = "sustained" if ok else ("NOT sustained" if keyed else "NOT keyed within 10 s")
        if ok:
            best = (pps, good)
        print(f"  {pps:>9d}/s {ach:>7,.0f}/s {slips:>5.1f}% {good:>8.2f} Mb/s {lost:>5d} "
              f"{enclave.rx['not_ready']:>9d} {bgood:>8.3f} Mb/s {blost:>8d}  {verdict}")
        enclave.close(); external.close()
    if best:
        print(f"  -> highest sustained forward rate here: {best[0]:,} pkt/s of 1024 B ≈ {best[0]*1024*8/1e6:,.0f} Mbit/s wire, "
              f"{best[1]:.1f} Mbit/s goodput, with the backward direction intact")
    else:
        print("  -> no rate sustained by this pure-Python sender on this host (a report, not a protocol failure)")
    return best


def run_scale(modes=(L.DEFAULT_MODE,), what="scale"):
    for mode in modes:
        if what in ("scale", "bench"):
            microbench(mode)
        if what in ("scale", "sweep"):
            live_sweep(mode)


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    modes = tuple(dict.fromkeys(sys.argv[2:])) or (L.DEFAULT_MODE,)      # a mode named twice runs once
    if what not in ("all", "threats", "scale", "bench", "sweep") or any(m not in L.MODES for m in modes):
        sys.exit(f"usage: {sys.argv[0]} [all|threats|scale|bench|sweep] [pq|classical ...]")
    if "classical" in modes:
        L.CLASSICAL_MODE = True      # deprecated and off in secure_link: on here only because it was named
    print(f"host: {os.cpu_count()} CPU core(s) visible")
    if what in ("all", "threats"):
        run_threats(modes)
    if what in ("all", "scale", "bench", "sweep"):
        run_scale(modes, "scale" if what == "all" else what)
