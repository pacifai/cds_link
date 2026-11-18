#!/usr/bin/env python3
"""
Test harness for secure_link.py (classical and quantum-safe modes).

  python3 link_tests.py            # threat suite + scalability, both modes
  python3 link_tests.py threats    # threat suite only
  python3 link_tests.py scale      # scalability only

Part (i)  THREAT SUITE: one scenario per adversary capability, run against both
          modes.  PASS = the protocol held; GAP = a documented, expected weakness
          (printed so the gap stays visible); FAIL = unexpected.
Part (ii) SCALABILITY: micro-benchmarks of the send/receive pipeline and of the
          per-generation key exchange, then a live loopback sweep that raises
          the forward rate until the pacer or receiver can no longer sustain it.
"""
import collections
import math
import os
import random
import sys
import threading
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

import secure_link as L

# ----------------------------------------------------------------------------- helpers
def pct(a, b):
    return 100.0 * a / b if b else 0.0


def entropy(data):
    counts = collections.Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class Sim:
    """Deterministic offline simulator: drives both peers' packet generators and
    receivers directly (no sockets, no threads).  Forward:backward packet ratio
    reflects the asymmetric link.  The rate-plausibility filter is disabled here
    because packets are produced faster than real time; it has its own scenario."""

    def __init__(self, mode, seed=1, fwd_kw=None, bwd_kw=None):
        self.got_e, self.got_x = bytearray(), bytearray()
        fwd = L.forward_config(era_blocks=8, key_switch_blocks=4, key_repeat_blocks=3, future_margin_s=1e9,
                               loss_timeout_blocks=1e9, **(fwd_kw or {}))
        bwd = L.backward_config(packet_size=512, era_blocks=6, key_switch_blocks=3, key_repeat_blocks=3,
                                future_margin_s=1e9, loss_timeout_blocks=1e9, **(bwd_kw or {}))
        self.enclave, self.external, self.psk = L.make_link(mode, fwd, bwd, on_enclave_data=self.got_e.extend,
                                                              on_external_data=self.got_x.extend)
        self.rng = random.Random(seed)
        self.fwd_log, self.bwd_log = [], []

    def run(self, ticks, fwd_per_tick=4, bwd_per_tick=1, hook_fwd=None, hook_bwd=None, log=False):
        for _ in range(ticks):
            for _ in range(fwd_per_tick):
                p = self.external._next_packet()
                if log:
                    self.fwd_log.append(p)
                for q in (hook_fwd(p) if hook_fwd else [p]) or []:
                    self.enclave.process(q)
            for _ in range(bwd_per_tick):
                p = self.enclave._next_packet()
                if log:
                    self.bwd_log.append(p)
                for q in (hook_bwd(p) if hook_bwd else [p]) or []:
                    self.external.process(q)

    def finish(self):
        self.enclave.flush(); self.external.flush()


def hdr(p):
    return L.HDR.unpack(p[:L.HDR.size])


def true_gen(peer, p):
    """Unmask the generation field the way the receiver does, using the SENDER peer's root."""
    v, sid, c, wire_gen = hdr(p)
    return L._unmask_gen(peer.mask_key, c, wire_gen)


def forge_wire_gen(peer, counter, used):
    """Produce the masked generation value to put on the wire for a forged packet."""
    return L._mask_gen(peer.mask_key, counter, used)


# ----------------------------------------------------------------------------- threat scenarios
def scenario_results(mode):
    R = []

    def rec(name, status, evidence):
        R.append((name, status, evidence))

    # 1. Reading the traffic ------------------------------------------------------
    sim = Sim(mode, seed=11)
    msg = (b"WEIGHT-ENCLAVE-SECRET-" * 2000)[:60_000]
    sim.external.feed(msg)
    sim.run(300, log=True); sim.finish()
    wire = b"".join(sim.fwd_log)
    leak = any(msg[i:i + 16] in wire for i in range(0, 2000, 97))
    rec("Reading the traffic", "PASS" if (not leak and entropy(wire[:200_000]) > 7.9 and bytes(sim.got_e) == msg) else "FAIL",
        f"no plaintext on the wire; ciphertext entropy {entropy(wire[:200_000]):.2f} bits/byte; forward delivered intact")

    # 2. Fixed size and constant rate regardless of data ----------------------------
    sizes = {len(p) for p in sim.fwd_log} | {len(p) for p in sim.bwd_log}
    idle = Sim(mode, seed=12); idle.run(100, log=True)
    rec("Watching packet size and volume", "PASS" if len(sizes) == 2 and len(idle.fwd_log) == 400 else "FAIL",
        f"every forward packet {sim.external.scfg.packet_size} B, every backward {sim.enclave.scfg.packet_size} B; "
        f"idle link emits the same packet count as a busy one")

    # 3. Injecting random packets --------------------------------------------------
    ctrl = Sim(mode, seed=13); ctrl.external.feed(bytes(40_000)); ctrl.run(300); ctrl.finish()
    sim = Sim(mode, seed=13); msg = bytes(40_000); sim.external.feed(msg)
    rng = sim.rng
    n_inj = [0]

    def inject(p):
        out = [p]
        if rng.random() < 0.3:
            out.append(os.urandom(len(p))); n_inj[0] += 1
        return out
    sim.run(300, hook_fwd=inject); sim.finish()
    ok = bytes(sim.got_e) == msg and sim.enclave.rx["accepted"] == ctrl.enclave.rx["accepted"]
    rec("Injecting random packets", "PASS" if ok else "FAIL",
        f"{n_inj[0]} random forgeries: none accepted (accepted count equals an attack-free control run); data intact")

    # 4. Injecting packets with a valid-looking header -----------------------------
    ctrl = Sim(mode, seed=14); ctrl.external.feed(bytes(40_000)); ctrl.run(300); ctrl.finish()
    sim = Sim(mode, seed=14); msg = bytes(40_000); sim.external.feed(msg)
    n_inj = [0]

    def inject_hdr(p):
        v, sid, c, u = hdr(p)
        n_inj[0] += 1
        return [p, L.HDR.pack(v, sid, c + 1, u) + os.urandom(len(p) - L.HDR.size)]
    sim.run(300, hook_fwd=inject_hdr); sim.finish()
    ok = bytes(sim.got_e) == msg and sim.enclave.rx["accepted"] == ctrl.enclave.rx["accepted"]
    rec("Forging with a genuine header", "PASS" if ok else "FAIL",
        f"{n_inj[0]} forgeries carrying the real session id, a plausible counter and the current generation: none accepted")

    # 5. Corrupting packets --------------------------------------------------------
    sim = Sim(mode, seed=15); msg = os.urandom(40_000); sim.external.feed(msg)
    n_cor = [0]

    def corrupt(p):
        if rng.random() < 0.08:
            b = bytearray(p); b[rng.randrange(len(b))] ^= 1 << rng.randrange(8); n_cor[0] += 1
            return [bytes(b)]
        return [p]
    sim.run(300, hook_fwd=corrupt); sim.finish()
    ok = bytes(sim.got_e) == msg and sim.enclave.rx["lost_blocks"] == 0
    rec("Corrupting packets", "PASS" if ok else "FAIL",
        f"{n_cor[0]} single-bit corruptions (8 %), none accepted (a corrupted symbol would garble the decode); data intact, no block lost")

    # 6. Dropping packets: within budget, and beyond it ----------------------------
    sim = Sim(mode, seed=16); msg = os.urandom(40_000); sim.external.feed(msg)
    n_drop = [0]

    def drop(p):
        if rng.random() < 0.12:
            n_drop[0] += 1; return []
        return [p]
    sim.run(300, hook_fwd=drop); sim.finish()
    within = bytes(sim.got_e) == msg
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
        f"12 % random loss ({n_drop[0]} pkts): intact. Bursts of 9 > r=6: {sim2.enclave.rx['lost_blocks']} blocks "
        f"reported lost, no corrupted bytes delivered")

    # 7. Replaying packets ---------------------------------------------------------
    sim = Sim(mode, seed=18); msg = os.urandom(40_000); sim.external.feed(msg)
    early = []

    def dup(p):
        if len(early) < 40:
            early.append(p)
        return [p, p]
    sim.run(200, hook_fwd=dup)
    acc0, late0 = sim.enclave.rx["accepted"], sim.enclave.rx["late"]
    for p in early:
        sim.enclave.process(p)              # replay packets from blocks delivered long ago
    replays_ignored = sim.enclave.rx["accepted"] == acc0 and sim.enclave.rx["late"] == late0 + len(early)
    sim.run(100); sim.finish()
    ok = bytes(sim.got_e) == msg and replays_ignored
    rec("Replaying packets", "PASS" if ok else "FAIL",
        f"every packet sent twice and {len(early)} old packets replayed: delivered exactly once, replays ignored")

    # 8. Reordering ----------------------------------------------------------------
    sim = Sim(mode, seed=19); msg = os.urandom(40_000); sim.external.feed(msg)
    pending = []

    def reorder(p):
        pending.append(p)
        if len(pending) > 24:
            return [pending.pop(rng.randrange(len(pending)))]
        return []
    sim.run(300, hook_fwd=reorder)
    for q in pending:
        sim.enclave.process(q)
    sim.finish()
    rec("Reordering packets", "PASS" if bytes(sim.got_e) == msg else "FAIL", "24-deep random reordering: data intact")

    # 9. Spoofed far-future counters are rejected before any cryptography ----------
    sim = Sim(mode, seed=20); sim.run(60)
    sim.enclave.rcfg.future_margin_s = 0.25     # re-enable the filter now that an anchor exists
    sid = sim.external.session_id
    fut = L.HDR.pack(L.VERSION, sid, 1 << 40, L.GEN_NONE) + os.urandom(sim.external.scfg.packet_size - L.HDR.size)
    t = time.perf_counter()
    for _ in range(500):
        sim.enclave.process(fut)
    us = (time.perf_counter() - t) / 500 * 1e6
    ok = sim.enclave.rx["rejected_future"] == 500 and us < 50
    rec("Spoofing far-future counters", "PASS" if ok else "FAIL",
        f"500 spoofs rejected by the rate-plausibility check in {us:.1f} µs each, no cryptography")

    # 10. Flooding with fake key-exchange generations (bounded cost) ---------------
    t = time.perf_counter()
    for g in range(500):
        fake = L.HDR.pack(L.VERSION, sid, sim.external._counter + 2 * sim.external.scfg.m, 1000 + g) + os.urandom(sim.external.scfg.packet_size - L.HDR.size)
        sim.enclave.process(fake)
    us = (time.perf_counter() - t) / 500 * 1e6
    rec("Flooding with unknown generations", "PASS" if sim.enclave.rx["not_ready"] >= 500 and us < 100 else "FAIL",
        f"500 packets claiming unestablished generations: {us:.1f} µs each, no key exchange triggered")

    # 11. Recording now, decrypting later (forward secrecy) ------------------------
    sim = Sim(mode, seed=21); captured = []

    def capture(p):
        if true_gen(sim.external, p) == 0 and len(captured) < 5:
            captured.append(p)
        return [p]
    for _ in range(30):                     # advance until generation 0 is outside the retention window
        sim.run(60, hook_fwd=capture)
        if sim.enclave.rx["max_used_gen"] >= sim.enclave.scfg.keep_generations + 2:
            break
    live = sim.enclave.kx
    gone = not live.established(0) and 0 not in live.own
    decrypt_fail = True
    for p in captured:
        v, s_, c, wg = hdr(p)
        for g in list(live.own):            # try every secret the live state still holds
            if live.established(g):
                try:
                    aad = p[:L.HDR.size] + g.to_bytes(4, "big")
                    ChaCha20Poly1305(L.packet_key(sim.enclave._root_for(s_), live.secret(g))).decrypt(L._nonce(c), p[L.HDR.size:], aad)
                    decrypt_fail = False
                except InvalidTag:
                    pass
    rec("Recording now, decrypting later", "PASS" if (captured and gone and decrypt_fail) else "FAIL",
        f"{len(captured)} generation-0 packets recorded; after {sim.enclave.rx['max_used_gen']} generations the live state "
        f"has deleted generation 0 and cannot decrypt them")

    # 12. Breaking into a peer (post-compromise security) -------------------------
    sim = Sim(mode, seed=22); sim.run(120)
    snap = sim.enclave.kx.snapshot(); gen_T = sim.enclave.rx["max_used_gen"]
    for _ in range(30):
        sim.run(60)
        if sim.enclave.rx["max_used_gen"] > gen_T + sim.enclave.scfg.keep_generations:
            break
    g_new = sim.enclave.rx["max_used_gen"]
    healed = g_new > gen_T + sim.enclave.scfg.keep_generations and g_new not in snap["own"]
    rec("Breaking into a peer", "PASS" if healed else "FAIL",
        f"state copied at generation {gen_T}; link now at {g_new}, whose keys the copy never held")

    # 13. Stealing the pre-shared key: decryption ----------------------------------
    sim = Sim(mode, seed=23); boot, estab = [], []

    def cap2(p):
        (boot if true_gen(sim.external, p) == L.GEN_NONE else estab).append(p); return [p]
    sim.run(150, hook_fwd=cap2)
    psk = sim.psk; sid = sim.external.session_id
    fails = 0
    for p in (boot[:3] + estab[-3:]):
        v, s_, c, wg = hdr(p); u = true_gen(sim.external, p)
        aad = p[:L.HDR.size] + u.to_bytes(4, "big")
        for guess_ss in (L.ZERO32, os.urandom(32)):          # attacker lacks the identity secret
            try:
                ChaCha20Poly1305(L.packet_key(L.derive_root(psk, s_, guess_ss), (L.ZERO32 if u == L.GEN_NONE else os.urandom(32)))).decrypt(L._nonce(c), p[L.HDR.size:], aad)
            except InvalidTag:
                fails += 1
    rec("Stealing the pre-shared key (decrypt)", "PASS" if fails == 12 and boot and estab else "FAIL",
        "with the pre-shared key alone, neither bootstrap nor established packets can be read")

    # 14. Stealing the pre-shared key: impersonation / spoofed restart -------------
    cnt = sim.external._counter + sim.external.scfg.m        # a plausible current counter for a "restart"
    bad_root = L.derive_root(psk, sid_fake := os.urandom(16), os.urandom(32))   # attacker lacks the identity secret
    wg = L._mask_gen(L._mask_key(bad_root), cnt, L.GEN_NONE)
    fake_hdr = L.HDR.pack(L.VERSION, sid_fake, cnt, wg)
    aad = fake_hdr + L.GEN_NONE.to_bytes(4, "big")
    fake = fake_hdr + ChaCha20Poly1305(L.packet_key(bad_root, L.ZERO32)).encrypt(
        L._nonce(cnt), L.make_symbol(b"takeover", L.T_APP, sim.external.scfg.payload), aad)
    rej0 = sim.enclave.rx["rejected"] + sim.enclave.rx["not_ready"]; s0 = len(sim.enclave._rx)
    sim.enclave.process(fake)
    spoof_rejected = (sim.enclave.rx["rejected"] + sim.enclave.rx["not_ready"]) == rej0 + 1 and len(sim.enclave._rx) == s0
    good_root = L.derive_root(psk, sid_fake, sim.enclave.kx.static_ss)
    gwg = L._mask_gen(L._mask_key(good_root), cnt, L.GEN_NONE)
    good_hdr = L.HDR.pack(L.VERSION, sid_fake, cnt, gwg)
    good_aad = good_hdr + L.GEN_NONE.to_bytes(4, "big")
    good = good_hdr + ChaCha20Poly1305(L.packet_key(good_root, L.ZERO32)).encrypt(
        L._nonce(cnt), L.make_symbol(b"legit", L.T_APP, sim.external.scfg.payload), good_aad)
    acc0 = sim.enclave.rx["accepted"]; sim.enclave.process(good)
    rec("Stealing the pre-shared key (impersonate)", "PASS" if spoof_rejected and sim.enclave.rx["accepted"] == acc0 + 1 else "FAIL",
        "spoofed restart without the identity key rejected; restart by the identity holder accepted")

    # 15. Peer restart recovers -----------------------------------------------------
    sim = Sim(mode, seed=24); sim.run(150)
    try:
        enc = sim.enclave
        ext2 = L.Peer("external", sim.psk, send_cfg=sim.external.scfg, recv_cfg=sim.external.rcfg,
                      on_data=lambda b: None, static_sk=sim.external._static_sk,
                      peer_static_pk=sim.external._peer_static_pk, mode=mode)      # new session id, same identity
        ext2.dest = enc.addr
        msg = os.urandom(20_000); ext2.feed(msg)
        before = len(sim.got_e)
        for _ in range(250):
            for _ in range(4):
                enc.process(ext2._next_packet())
            ext2.process(enc._next_packet())
        enc.flush()
        ok = bytes(sim.got_e[before:]) == msg and ext2.rx["max_used_gen"] >= 0 and enc.rx["max_used_gen"] >= 0
        rec("Peer restart", "PASS" if ok else "FAIL",
            "External restarted with a new session: re-bootstrapped, re-established the ratchet, data intact")
    except Exception as e:
        rec("Peer restart", "FAIL", f"{type(e).__name__}: {e}")

    # 16. A stolen identity key (documented gap) ----------------------------------
    sim = Sim(mode, seed=25); sim.run(60)
    stolen_ss = sim.enclave.kx.static_ss               # what a thief of the enclave's identity key can compute
    sid_fake = os.urandom(16); rt = L.derive_root(sim.psk, sid_fake, stolen_ss)
    fwg = L._mask_gen(L._mask_key(rt), 0, L.GEN_NONE)
    fh = L.HDR.pack(L.VERSION, sid_fake, 0, fwg); faad = fh + L.GEN_NONE.to_bytes(4, "big")
    fake = fh + ChaCha20Poly1305(L.packet_key(rt, L.ZERO32)).encrypt(
        L._nonce(0), L.make_symbol(b"x", L.T_APP, sim.external.scfg.payload), faad)
    acc0 = sim.enclave.rx["accepted"]; sim.enclave.process(fake)
    rec("Stolen identity key + pre-shared key", "GAP" if sim.enclave.rx["accepted"] == acc0 + 1 else "FAIL",
        "a thief holding BOTH the enclave's identity key and the pre-shared key can start a session (known limit; "
        "fix: hardware-held identity keys, or signatures)")

    # 17b. Header protection: which packets carry keys is not visible on the wire ------
    sim = Sim(mode, seed=40); sim.external.feed(os.urandom(60_000)); wire = []
    def tap(p):
        wire.append(p); return [p]
    sim.run(250, hook_fwd=tap); sim.finish()
    # the cleartext generation field must look random: key frames must not stand out by it.
    import collections as _c
    genvals = _c.Counter(hdr(p)[3] for p in wire)
    top_share = max(genvals.values()) / len(wire)
    # and the true generations actually span several values (ratchet advanced)
    true_vals = {true_gen(sim.external, p) for p in wire}
    distinct_data_gens = len([g for g in true_vals if g not in (L.GEN_NONE, L.GEN_BEACON)])
    ok = top_share < 0.10 and distinct_data_gens >= 2 and bytes(sim.got_e) == os.urandom(0) + bytes(sim.got_e)
    rec("Hiding which packets carry keys", "PASS" if top_share < 0.10 and distinct_data_gens >= 2 else "FAIL",
        f"cleartext generation field spread over {len(genvals)} values (most common {top_share*100:.1f} % of packets); "
        f"key-frame and generation markers are inside the encryption, so key packets cannot be singled out")

    # 17c. Targeted key-frame loss raises a stall alarm (live, wall-clock) -------------
    # Dropping a single key packet does nothing: error-correction coding rebuilds it from the rest
    # of its block.  So the attacker here is given the strongest position -- it knows which packets
    # carry keys (the test plays an oracle; the wire alone does not reveal this) and destroys every
    # block that carries one.  The ratchet must then genuinely stop, and the receiver must say so.
    # A control run with no attack must raise NO stall alarm, so the scenario cannot pass on a
    # receiver that alarms regardless.
    import threading as _th, time as _tt

    def stall_run(attack):
        fwd = L.forward_config(interval=0.0008, era_blocks=10, key_switch_blocks=5, key_repeat_blocks=3,
                               stall_generations=2, future_margin_s=0.2)
        bwd = L.backward_config(interval=0.003, era_blocks=6, key_switch_blocks=3, key_repeat_blocks=2,
                                stall_generations=2, future_margin_s=0.2)
        enc, ext, _ = L.make_link(mode, fwd, bwd)
        alarms = []
        enc.on_alarm = lambda kind, detail: alarms.append(kind)
        state = {"on": False, "doomed": set(), "gen_at_start": None}

        def killkeys(p):
            v, sid, c, wg = L.HDR.unpack(p[:L.HDR.size])
            g = L._unmask_gen(ext.mask_key, c, wg)
            blk = c // ext.scfg.m
            if not state["on"] and enc.rx["max_used_gen"] >= 1:
                state["on"], state["gen_at_start"] = True, enc.rx["max_used_gen"]
            if state["on"] and g in (L.GEN_NONE, L.GEN_BEACON):
                state["doomed"].add(blk)            # this block carries key material
            return None if blk in state["doomed"] else p

        stop = _th.Event()
        enc.start(stop, recv_hook=killkeys if attack else None); ext.start(stop)
        ext.feed(os.urandom(200_000))
        for _ in range(30):
            _tt.sleep(0.05); enc.tick()
        stop.set(); enc.join(); ext.join()
        n_stall = alarms.count("stall")
        return n_stall, state["gen_at_start"], enc.rx["max_used_gen"], len(state["doomed"])

    ctl_alarms, _, ctl_gen, _ = stall_run(attack=False)
    atk_alarms, gen0, gen_end, n_doomed = stall_run(attack=True)
    stalled = gen0 is not None and gen_end <= gen0 + 1
    ok = ctl_alarms == 0 and stalled and atk_alarms >= 1
    rec("Stall alarm on targeted key-frame loss", "PASS" if ok else "FAIL",
        f"healthy control: generation reached {ctl_gen}, {ctl_alarms} stall alarms. Attack destroying the "
        f"{n_doomed} key-carrying blocks: generation held at {gen_end} (from {gen0}), {atk_alarms} stall alarms raised")

    # 17d. Time-based loss: a half-delivered block is given up on schedule, not never ---
    # Sim disables the wall-clock loss timer; this scenario turns it back on.
    import time as _t
    sim = Sim(mode, seed=42)
    GRACE_BLOCKS = 2.0                              # the timeout this scenario expects to see honoured
    cfg = sim.enclave.rcfg                          # the forward direction's settings
    cfg.loss_timeout_blocks = GRACE_BLOCKS
    sim.external.feed(os.urandom(30_000))
    sim.run(60)                                     # establish keys and deliver some data
    m = cfg.m
    while sim.external._counter % m:                # finish the block currently in flight
        sim.enclave.process(sim.external._next_packet())
    victim = sim.external._counter // m             # this block will be half delivered
    for _ in range(cfg.k // 2):
        sim.enclave.process(sim.external._next_packet())
    # ...and then the sender falls silent: nothing more is delivered.
    sess = sim.enclave._rx[sim.external.session_id]
    lost0 = sim.enclave.rx["lost_by_timeout"]
    deadline = sess.last_arrival + GRACE_BLOCKS * m * cfg.interval     # silence for one grace period
    premature = False
    if _t.perf_counter() < deadline - 0.005:        # only judge "too early" if the clock says it is
        sim.enclave.tick()
        premature = sim.enclave.rx["lost_by_timeout"] != lost0 or sess.next_block != victim
    _t.sleep(max(0.0, deadline - _t.perf_counter()) + 0.03)
    sim.enclave.tick()
    timed_out = sim.enclave.rx["lost_by_timeout"] == lost0 + 1 and sess.next_block == victim + 1
    ok = timed_out and not premature
    n_out = sim.enclave.rx["lost_by_timeout"] - lost0
    if ok:
        ev = (f"half-delivered block {victim} kept waiting until its deadline, then was given up on schedule "
              f"after the sender went silent ({n_out} blocks timed out); delivery does not wait indefinitely")
    elif premature:
        ev = f"block {victim} was given up BEFORE its deadline"
    else:
        ev = f"block {victim} was still awaited after its deadline passed ({n_out} blocks timed out)"
    rec("Time-based loss detection", "PASS" if ok else "FAIL", ev)

    # 17e. Delaying the stream: late packets are still delivered, and the delay is flagged ---
    import time as _t
    sim = Sim(mode, seed=43)
    cfg = sim.enclave.rcfg
    cfg.loss_timeout_blocks = 1.0                   # timer on, short grace
    cfg.delay_alarm_s = 0.02
    delays = []
    sim.enclave.on_alarm = lambda kind, detail: delays.append(kind) if kind == "delay" else None
    msg = os.urandom(15_000); sim.external.feed(msg)
    m = cfg.m
    for _ in range(3 * m):                          # on time at first
        sim.enclave.process(sim.external._next_packet())
    for _ in range(12):                             # then the adversary holds each block back
        for _ in range(m):
            sim.enclave.process(sim.external._next_packet())
        _t.sleep(2 * m * cfg.interval)
    sim.enclave.flush()
    ok = bytes(sim.got_e) == msg and sim.enclave.rx["lost_blocks"] == 0 and len(delays) > 0
    rec("Delaying the stream", "PASS" if ok else "FAIL",
        f"every block held back to arrive 3x slower than scheduled: data intact, {sim.enclave.rx['lost_blocks']} blocks lost, "
        f"delay alarm raised {len(delays)} times (worst {sim.enclave.rx['worst_delay_s']*1e3:.0f} ms behind)")

    # 17. Quantum adversary: can solve every elliptic-curve key ---------------------
    sim = Sim(mode, seed=26); cap = {}

    def capq(p):
        g = true_gen(sim.external, p)
        if g not in (L.GEN_NONE, L.GEN_BEACON) and "pkt" not in cap:
            if g in sim.external.kx.own and g in sim.enclave.kx.own:
                cap["pkt"], cap["g"] = p, g
                cap["ext_sk"], cap["enc_sk"] = sim.external.kx.own[g][0], sim.enclave.kx.own[g][0]
                cap["ext_pk"], cap["enc_pk"] = sim.external.kx.own[g][1], sim.enclave.kx.own[g][1]
        return [p]
    sim.run(200, hook_fwd=capq)
    if "pkt" in cap:
        p = cap["pkt"]; v, s_, c, wg = hdr(p); u = cap["g"]
        root = L.derive_root(sim.psk, s_, sim.enclave.kx.static_ss)       # quantum: static X25519 broken
        dh = L.x25519(cap["ext_sk"], cap["enc_pk"])                       # quantum: ephemeral X25519 broken
        aad = p[:L.HDR.size] + u.to_bytes(4, "big")
        broken = False
        for cand in (dh, L.ZERO32):
            try:
                ChaCha20Poly1305(L.packet_key(root, cand)).decrypt(L._nonce(c), p[L.HDR.size:], aad); broken = True
            except InvalidTag:
                pass
        if mode == "classical":
            rec("Quantum adversary + leaked pre-shared key", "GAP" if broken else "FAIL",
                "with every X25519 key solvable, a classical-mode packet decrypts (expected: needs the quantum-safe mode)")
        else:
            rec("Quantum adversary + leaked pre-shared key", "PASS" if not broken else "FAIL",
                "every X25519 secret handed to the attacker; packet keys still need the lattice secrets: undecryptable")
    else:
        rec("Quantum adversary + leaked pre-shared key", "FAIL", "no established packet captured")
    return R


# ----------------------------------------------------------------------------- live scenarios
def live_attack(mode, seconds=3.0):
    """Sockets + real time: random drop/corrupt/reorder on both directions, random forgeries and
    far-future spoofs injected, plus a check that the send rate is independent of the data fed."""
    rng = random.Random(7)
    got_e, got_x = bytearray(), bytearray()
    fwd = L.forward_config(era_blocks=12, key_switch_blocks=6, key_repeat_blocks=4, future_margin_s=0.1)
    bwd = L.backward_config(era_blocks=6, key_switch_blocks=4, key_repeat_blocks=3, future_margin_s=0.1)
    enclave, external, psk = L.make_link(mode, fwd, bwd, on_enclave_data=got_e.extend, on_external_data=got_x.extend)
    atk = collections.Counter()

    def hook(data):
        if rng.random() < 0.04:
            atk["drop"] += 1; return None
        if rng.random() < 0.02:
            b = bytearray(data); b[rng.randrange(len(b))] ^= 1; atk["corrupt"] += 1; return bytes(b)
        return data
    stop = threading.Event()
    enclave.start(stop, recv_hook=hook); external.start(stop, recv_hook=hook)

    def injector():
        tx = L.socket.socket(L.socket.AF_INET, L.socket.SOCK_DGRAM)
        i = 0
        while not stop.is_set():
            tgt, sz = (enclave.addr, fwd.packet_size) if i % 2 else (external.addr, bwd.packet_size)
            if i % 4 < 2:
                tx.sendto(os.urandom(sz), tgt); atk["forged"] += 1
            else:
                tx.sendto(L.HDR.pack(L.VERSION, os.urandom(16), 1 << 40, L.GEN_NONE) + os.urandom(sz - L.HDR.size), tgt); atk["future"] += 1
            i += 1; time.sleep(0.003)
    threading.Thread(target=injector, daemon=True).start()
    msg_f, msg_b = os.urandom(300_000), os.urandom(30_000)
    external.feed(msg_f); enclave.feed(msg_b)
    time.sleep(seconds); stop.set(); enclave.join(); external.join(); enclave.flush(); external.flush()
    intact = bytes(got_e) == msg_f and bytes(got_x) == msg_b
    ratchet = enclave.rx["max_used_gen"] >= 2 and external.rx["max_used_gen"] >= 2
    ev = (f"drop {atk['drop']}, corrupt {atk['corrupt']}, forged {atk['forged']}, far-future {atk['future']}; "
          f"lost blocks fwd {enclave.rx['lost_blocks']} bwd {external.rx['lost_blocks']}; "
          f"generations fwd {enclave.rx['max_used_gen']} bwd {external.rx['max_used_gen']}; "
          f"pacer slips fwd {pct(external.tx['slips'], external.tx['sent']):.1f} %")
    return ("Live attack, both directions", "PASS" if intact and ratchet else "FAIL", ev)


def rate_independence(mode, seconds=1.2):
    """The forward pacer's packet count must not depend on whether data is fed."""
    counts = []
    for feed in (False, True):
        fwd = L.forward_config(); bwd = L.backward_config()
        enclave, external, _ = L.make_link(mode, fwd, bwd)
        stop = threading.Event(); external.start(stop)
        if feed:
            def feeder():
                while not stop.is_set():
                    try:
                        external._inq.put(os.urandom(4000), timeout=0.05)
                    except Exception:
                        pass
            threading.Thread(target=feeder, daemon=True).start()
        time.sleep(seconds); stop.set(); external.join()
        counts.append(external.tx["sent"])
    ratio = counts[1] / counts[0]
    return ("Send rate independent of data", "PASS" if 0.97 <= ratio <= 1.03 else "FAIL",
            f"idle {counts[0]} packets vs busy {counts[1]} in {seconds}s (ratio {ratio:.3f})")


def run_threats():
    for mode in ("classical", "pq"):
        print(f"\n=== THREAT SUITE — {mode} mode ===")
        rows = scenario_results(mode) + [rate_independence(mode), live_attack(mode)]
        w = max(len(r[0]) for r in rows)
        for name, status, ev in rows:
            print(f"  {status:4s} {name:{w}s}  {ev}")
        n_fail = sum(1 for r in rows if r[1] == "FAIL")
        print(f"  -> {len(rows)} scenarios, {n_fail} unexpected failures")


# ----------------------------------------------------------------------------- scalability
def microbench(mode):
    print(f"\n=== PIPELINE MICRO-BENCHMARKS — {mode} mode ===")
    out = {}
    for name, cfg in (("forward", L.forward_config()), ("backward", L.backward_config())):
        cfg.future_margin_s = 1e9
        enclave, external, psk = L.make_link(mode, L.forward_config(future_margin_s=1e9), L.backward_config(future_margin_s=1e9))
        tx, rx = (external, enclave) if name == "forward" else (enclave, external)
        # warm up: let key exchange establish both ways
        for _ in range(60):
            for _ in range(4): enclave.process(external._next_packet())
            external.process(enclave._next_packet())
        N = 1200 if name == "forward" else 800
        for _ in range(200):                       # stay under the feed queue's backpressure limit
            tx._inq.put(os.urandom(cfg.app_per_symbol * 8))
        t = time.perf_counter(); pkts = [tx._next_packet() for _ in range(N)]; send_us = (time.perf_counter() - t) / N * 1e6
        t = time.perf_counter()
        for p in pkts: rx.process(p)
        recv_us = (time.perf_counter() - t) / N * 1e6
        # receive with 10 % loss (exercises Reed-Solomon decode with matrix inversion)
        pkts2 = [tx._next_packet() for _ in range(N)]
        rng = random.Random(3); kept = [p for p in pkts2 if rng.random() > 0.10]
        t = time.perf_counter()
        for p in kept: rx.process(p)
        recv_loss_us = (time.perf_counter() - t) / len(kept) * 1e6
        cap_send, cap_recv = 1e6 / send_us, 1e6 / recv_loss_us
        print(f"  {name:8s} {cfg.packet_size:4d} B: send {send_us:6.1f} µs/pkt  recv {recv_us:6.1f} µs/pkt  "
              f"recv@10%loss {recv_loss_us:6.1f} µs/pkt  -> one-core ceiling ≈ {min(cap_send, cap_recv):,.0f} pkt/s "
              f"= {min(cap_send, cap_recv) * cfg.packet_size * 8 / 1e6:,.0f} Mbit/s")
        out[name] = (send_us, recv_us, recv_loss_us)
    # per-generation key exchange
    X = L.EXCHANGES[mode]
    a_sk, a_pk = X.generate_identity(); b_sk, b_pk = X.generate_identity()
    A, B = X("enclave", a_sk, b_pk), X("external", b_sk, a_pk)
    t = time.perf_counter()
    for g in range(20):
        adv_a, adv_b = A.advert(g), B.advert(g)
        ra, rb = A.on_peer_advert(g, adv_b), B.on_peer_advert(g, adv_a)
        if ra is not None: B.on_peer_resp(g, ra); A.on_peer_resp(g, rb)
        A.secret(g); B.secret(g)
    gen_us = (time.perf_counter() - t) / 20 * 1e6
    adv_len = len(A.advert(0)); resp_len = len(ra) if ra is not None else 0
    first_resp = len(A._resp[0]) if hasattr(A, "_resp") else 0
    print(f"  key exchange: {gen_us:,.0f} µs per generation (both peers, incl. secret derivation); "
          f"wire per generation per direction ≈ {adv_len + resp_len} B (advert {adv_len} + response {resp_len}; "
          f"first response of a session {first_resp} B)")
    if mode == "pq":
        print(f"  lattice backend: {L.kem().backend}")
    return out


def live_sweep(mode, seconds=1.5):
    print(f"\n=== LIVE THROUGHPUT SWEEP — {mode} mode  (both peers on this host; backward fixed at 256 B @ 500/s) ===")
    print(f"  {'fwd target':>11s} {'achieved':>9s} {'slips':>6s} {'goodput':>12s} {'lost':>5s} {'not-ready':>9s} {'bwd goodput':>12s} {'bwd lost':>8s}  verdict")
    best = None
    for pps in (1000, 2000, 4000, 6000):
        got_e, got_x = [0], [0]
        fwd = L.forward_config(interval=1.0 / pps, era_blocks=max(8, int(pps / 22)))      # ~1 s generations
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
        t0 = time.perf_counter(); time.sleep(seconds); el = time.perf_counter() - t0
        stop.set(); enclave.join(); external.join()
        ach = external.tx["sent"] / el
        slips = pct(external.tx["slips"], external.tx["sent"])
        good = got_e[0] * 8 / el / 1e6
        bgood = got_x[0] * 8 / el / 1e6
        ok = ach >= 0.95 * pps and slips < 5 and enclave.rx["lost_blocks"] == 0 and external.rx["lost_blocks"] == 0
        verdict = "sustained" if ok else "NOT sustained"
        if ok:
            best = (pps, good)
        print(f"  {pps:>9d}/s {ach:>7,.0f}/s {slips:>5.1f}% {good:>8.2f} Mb/s {enclave.rx['lost_blocks']:>5d} "
              f"{enclave.rx['not_ready']:>9d} {bgood:>8.3f} Mb/s {external.rx['lost_blocks']:>8d}  {verdict}")
    if best:
        print(f"  -> highest sustained forward rate here: {best[0]:,} pkt/s of 1024 B ≈ {best[0]*1024*8/1e6:,.0f} Mbit/s wire, "
              f"{best[1]:.1f} Mbit/s goodput, with the backward direction intact")
    return best


def run_scale(modes=("classical", "pq"), what="scale"):
    for mode in modes:
        if what in ("scale", "bench"):
            microbench(mode)
        if what in ("scale", "sweep"):
            live_sweep(mode)


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    modes = tuple(sys.argv[2:]) or ("classical", "pq")
    print(f"host: {os.cpu_count()} CPU core(s) visible")
    if what in ("all", "threats"):
        run_threats()
    if what in ("all", "scale", "bench", "sweep"):
        run_scale(modes, "scale" if what == "all" else what)
