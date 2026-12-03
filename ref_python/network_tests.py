#!/usr/bin/env python3
"""
network_tests.py -- end-to-end tests of a secure_link channel, between two hosts or between
two processes on one host.

The EXTERNAL sends numbered, checksummed records through the link (external -> enclave, on
the forward channel).  The ENCLAVE checks each one and sends it back (enclave -> external, on
the backward channel).  The external compares what returns with what it sent, so one host can
say exactly which records were lost, in which direction, and whether anything arrived damaged,
duplicated or out of order.  --origin-role enclave swaps the two: the enclave sends the records
and the external returns them, which puts the small backward channel on the outgoing path.

Three tests
-----------
  echo     Constant load for --duration seconds.  Any lost or damaged record is a failure.
  scale    The packet rate of the channel the records go out on is raised step by step, to find
           the highest rate the hosts and the network sustain.
  attack   Like echo, with attacks from the threat model injected on the wire at a rate you
           choose (--attacks, --attack-rate).  Damaged data reaching the application is a
           failure; loss is reported and, unless you set --max-loss, expected once the attack
           exceeds what the error-correction coding can repair.

Every test runs for a period you choose (--duration) from a seed you choose (--seed).  The seed
fixes the record contents and sizes and every random decision the attacks make, so a run can
be repeated.  (Network timing is of course not reproducible.)

Running it
----------
  One host, two processes over loopback (the default):
      python3 network_tests.py echo   --duration 30 --seed 1
      python3 network_tests.py scale  --duration 60 --seed 1 --pps-list 1000,2000,4000
      python3 network_tests.py attack --duration 30 --seed 1 --attacks drop,tamper --attack-rate 0.05

  Two hosts: start the enclave first (the end that returns the records), then the external,
  with IDENTICAL test options (everything except --role, --peer, --listen, --bind):
      enclave$  python3 network_tests.py echo --duration 30 --seed 1 --secret "..." --role enclave  --peer EXTERNAL_HOST:5001 --listen 5000
      external$ python3 network_tests.py echo --duration 30 --seed 1 --secret "..." --role external --peer ENCLAVE_HOST:5000  --listen 5001
  (With --origin-role enclave, start the external first.)

Results
-------
  PASS   nothing lost (beyond --max-loss), nothing damaged.
  WARN   usable, but something needs attention (loss within tolerance, alarms, an end
         that could not hold its schedule or keep up with what it received).
  FAIL   data was damaged, duplicated or reordered on its way through the link, or more was
         lost than allowed.
  ERROR  the test itself could not run (link never came up, the two ends were started with
         different options, the other end went away).
  Exit code: 0 for PASS or WARN (1 for WARN with --strict), 1 for FAIL, 2 for ERROR.
"""
import argparse
import collections
import hashlib
import json
import os
import random
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

import secure_link as L

# ============================================================================================
# Records: the application-level framing that travels through the link's byte stream
# ============================================================================================
MAGIC = b"\xA5\x5A"
REC = struct.Struct(">2sBBIH")          # magic, type, flags, sequence number, payload length
CRC = struct.Struct(">I")
T_DATA, T_ECHO, T_REPORT, T_HELLO, T_END, T_BYE, T_MARK = 1, 2, 3, 4, 5, 6, 7
MARK_START, MARK_END = 0, 1             # T_MARK sequence numbers: the measurement period starts / ends
MARK_COPIES, MARK_GAP = 3, 0.1          # each marker is sent 3 times, 0.1 s apart (different blocks), so one lost block cannot lose it
OVERHEAD = REC.size + CRC.size          # 14 bytes per record


def frame(rtype, seq, payload=b"", flags=0):
    head = REC.pack(MAGIC, rtype, flags, seq & 0xFFFFFFFF, len(payload))
    return head + payload + CRC.pack(zlib.crc32(head[2:] + payload))


class RecordParser:
    """Cuts the byte stream back into records.  When the link loses a block the stream has a
    hole in it, so the parser re-synchronises on the next record that checks out; the bytes it
    had to discard (the damaged records either side of the hole) are counted in .skipped."""

    def __init__(self, max_payload):
        self.buf = bytearray()
        self.max_payload = max_payload
        self.skipped = 0
        self.bad_crc = 0

    def feed(self, data):
        buf = self.buf
        buf += data
        out, pos, n_buf = [], 0, len(buf)
        while True:
            i = buf.find(MAGIC, pos)
            if i < 0:
                keep = 1 if n_buf > pos and buf[-1] == MAGIC[0] else 0     # a magic split across calls
                self.skipped += n_buf - pos - keep
                pos = n_buf - keep
                break
            self.skipped += i - pos
            pos = i
            if n_buf - pos < REC.size:
                break
            _, rtype, flags, seq, n = REC.unpack_from(buf, pos)
            if not T_DATA <= rtype <= T_MARK or n > self.max_payload:
                pos += 1; self.skipped += 1
                continue
            end = pos + REC.size + n + CRC.size
            if n_buf < end:
                # Incomplete: wait for more bytes, unless a complete, valid record already starts
                # inside the span this header claims.  Genuine records never overlap, so then this
                # header is a stray magic in a damaged payload (its length field is noise, up to
                # max_payload), and waiting would hold back every good record behind it.
                if self._valid_record_within(pos + 1, end):
                    pos += 1; self.skipped += 1
                    continue
                break
            if zlib.crc32(bytes(buf[pos + 2:end - CRC.size])) != CRC.unpack_from(buf, end - CRC.size)[0]:
                self.bad_crc += 1
                pos += 1; self.skipped += 1
                continue
            out.append((rtype, flags, seq, bytes(buf[pos + REC.size:end - CRC.size])))
            pos = end
        del buf[:pos]
        return out

    def _valid_record_within(self, start, limit):
        """Whether a complete record with a good header and CRC starts in buf[start:limit]."""
        buf, n_buf = self.buf, len(self.buf)
        i = buf.find(MAGIC, start, limit)
        while i >= 0:
            if n_buf - i >= REC.size:
                _, rtype, _, _, n = REC.unpack_from(buf, i)
                end = i + REC.size + n + CRC.size
                if (T_DATA <= rtype <= T_MARK and n <= self.max_payload and end <= n_buf
                        and zlib.crc32(bytes(buf[i + 2:end - CRC.size])) == CRC.unpack_from(buf, end - CRC.size)[0]):
                    return True
            i = buf.find(MAGIC, i + 1, limit)
        return False


class Payloads:
    """The content of every record is a pure function of (seed, sequence number), so each end
    can check any record it receives against what must have been sent."""

    def __init__(self, seed, lo, hi):
        self.seed, self.lo, self.hi = seed, lo, hi
        self.pool = random.Random(f"network_tests payload {seed}").randbytes(1 << 17)

    def size(self, seq):
        if self.lo == self.hi:
            return self.lo
        return self.lo + zlib.crc32(struct.pack(">qI", self.seed, seq)) % (self.hi - self.lo + 1)

    def make(self, seq):
        n = self.size(seq)
        off = (seq * 2654435761 + self.seed * 40503) % (len(self.pool) - n)
        return struct.pack(">I", seq) + self.pool[off:off + n - 4]


# ============================================================================================
# Attacks on the wire (the threat model), applied to an end's OUTGOING packets
# ============================================================================================
class RateReorder(L._Attack):
    name = "reorder"

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.held = []

    def _apply(self, pkt, now):
        if self.rng.random() < self.rate:
            self.n_hit += 1
            self.held.append((self.n_in + self.rng.randint(1, max(1, self.window)), pkt))
        else:
            yield pkt
        if self.held and min(h[0] for h in self.held) <= self.n_in:
            due = [h for h in self.held if h[0] <= self.n_in]
            self.held = [h for h in self.held if h[0] > self.n_in]
            for _, p in due:
                yield p

    def flush(self):
        out, self.held = [p for _, p in self.held], []
        return out


class Burst(L._Attack):
    name = "burst"

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.left = 0

    def _apply(self, pkt, now):
        if self.left > 0:
            self.left -= 1; self.n_hit += 1
            return
        if self.rng.random() < self.rate / max(1, self.window):
            self.left = self.window - 1; self.n_hit += 1
            return
        yield pkt


ATTACKS = dict(L.ATTACKS)
ATTACKS["reorder"] = RateReorder
ATTACKS["burst"] = Burst
ATTACK_HELP = {
    "drop":      "delete packets at random                     (error-correction coding repairs up to r per block)",
    "burst":     "delete --attack-window consecutive packets   (bursts longer than r lose the block: tests loss reporting)",
    "tamper":    "flip one bit of a packet                     (authentication rejects it; it then counts as a dropped packet)",
    "duplicate": "send packets twice                           (the copy must be ignored)",
    "replay":    "re-send earlier packets                      (old packets must never be delivered again)",
    "forge":     "inject made-up packets under the real run id (must all be rejected)",
    "reorder":   "hold packets back by up to --attack-window   (delivery order must not change)",
    "delay":     "hold packets back by --attack-ms             (late packets are still delivered)",
}


class AttackChain:
    """Several attacks applied one after another to the same outgoing packet stream."""

    def __init__(self, attacks):
        self.attacks = attacks

    def __call__(self, pkt, now):
        pkts = [pkt]
        for a in self.attacks:
            nxt = []
            for p in pkts:
                nxt.extend(a(p, now))
            pkts = nxt
        return pkts

    def flush(self):
        out = []
        for i, a in enumerate(self.attacks):
            held = list(a.flush())
            for later in self.attacks[i + 1:]:
                nxt = []
                for p in held:
                    nxt.extend(later(p, time.perf_counter()))
                held = nxt
            out.extend(held)
        return out

    def stats(self):
        return {a.name: [a.n_in, a.n_out, a.n_hit] for a in self.attacks}


def make_chain(P, cfg, direction):
    """direction: 'outbound' (origin -> responder) or 'return' (responder -> origin)."""
    if not P.attacks or P.attack_on not in (direction, "both"):
        return None
    salt = 0 if direction == "outbound" else 7919
    return AttackChain([ATTACKS[name](cfg, rate=P.attack_rate, window=P.attack_window, ms=P.attack_ms,
                                      seed=f"network_tests attack {P.seed} {name} {direction} {salt}")
                        for name in P.attacks])


# ============================================================================================
# Parameters shared by both ends
# ============================================================================================
def pipeline_s(cfg):
    """Worst-case time for something just fed to a peer to be on the wire and decodable: the
    sender builds up to 2 blocks of packets ahead, and the receiver needs the whole block that
    carries it.  At 2,000 packets/s this is 33 ms; at 100 packets/s it is 0.66 s.  Every wait
    at the end of a step is scaled by it, so the test works at any rate."""
    return 3 * cfg.m * cfg.interval


def channel_config(direction, pps, size):
    """A forward ('fwd': external -> enclave) or backward ('bwd') configuration at the given
    packet rate and size.  The era keeps its preset DURATION, so changing the packet rate does
    not change how often keys change -- except that an era must hold two full carousel passes
    in either mode (PROTOCOL-edge.md 3.1), which puts a floor under era_blocks on slow channels.
    The rule is secure_link.era_blocks_at_rate, the same as the C peer's."""
    preset = L.forward_config if direction == "fwd" else L.backward_config
    base = preset()
    interval = 1.0 / pps if pps else base.interval
    size = size or base.packet_size
    cfg = preset(packet_size=size, interval=interval)
    cfg.era_blocks = L.era_blocks_at_rate(base, cfg)      # also when only the size changed: the floor
    cfg.validate()
    return cfg


def usable_bps(cfg, mode):
    """Goodput left for data after key traffic: key frames occupy key_rows of the k source rows
    of every block (1 in both modes on the forward channel; 1 classical / 2 quantum-safe on the
    backward channel), whether or not there is anything to announce (PROTOCOL-edge.md 5.5)."""
    good = (cfg.k - cfg.key_rows(mode)) * cfg.app_per_symbol * 8 / (cfg.m * cfg.interval)
    return 0.97 * good


class Params:
    """Everything that defines a run.  Built from the command line on each end; the two ends
    compare a hash of the shared part so that a mismatch is reported instead of producing
    confusing results."""

    SHARED = ("test", "mode", "seed", "echo", "size_lo", "size_hi", "steps", "step_time", "out_size", "ret_size",
              "ret_pps", "origin_role", "load_mbps", "load_fraction", "attacks", "attack_rate", "attack_window",
              "attack_ms", "attack_on", "fault", "fault_every")

    def __init__(self, a):
        self.test, self.mode, self.seed = a.test, a.mode, a.seed
        # Two pairs of roles.  Link ends: external and enclave (which channel each sends on).  Test roles:
        # the ORIGIN sends the numbered records and keeps the books, the other end returns them.  The
        # origin is the external unless --origin-role enclave.  Everything printed uses the end names.
        self.O = a.origin_role                                     # the end that sends the records
        self.R = "enclave" if self.O == "external" else "external"  # the end that returns them
        self.path_out, self.path_ret = f"{self.O} -> {self.R}", f"{self.R} -> {self.O}"
        self.end = None if a.role == "local" else a.role           # which end THIS host runs (two-host tests)
        self.role = "local" if a.role == "local" else ("origin" if a.role == self.O else "responder")
        self.secret = a.secret or L.DEMO_SECRET
        self.demo_secret = a.secret is None
        self.duration = a.duration
        self.origin_role = a.origin_role
        self.echo = a.echo or ("receipt" if a.test == "scale" else "full")
        lo, _, hi = str(a.record_size).partition("-")
        self.size_lo, self.size_hi = int(lo), int(hi or lo)
        self.out_dir, self.ret_dir = ("fwd", "bwd") if a.origin_role == "external" else ("bwd", "fwd")
        by_end = {"external": (a.external_pps, a.external_size), "enclave": (a.enclave_pps, a.enclave_size)}
        out_pps, self.out_size = by_end[self.O]
        self.ret_pps, self.ret_size = by_end[self.R]
        self.out_pps_given = out_pps is not None
        base_out = (L.forward_config if self.out_dir == "fwd" else L.backward_config)()
        if a.test == "scale":
            if a.pps_list:
                self.steps = [float(x) for x in a.pps_list.split(",")]
            else:
                n = max(1, a.steps)
                lo_pps, hi_pps = a.pps_start, a.pps_end
                self.steps = [round(lo_pps * (hi_pps / lo_pps) ** (i / (n - 1))) if n > 1 else lo_pps for i in range(n)]
        else:
            self.steps = [out_pps or 1.0 / base_out.interval]
        self.step_time = a.duration / len(self.steps)
        self.load_mbps, self.load_fraction = a.load_mbps, a.load_fraction
        self.attacks = [] if a.test != "attack" else \
            (sorted(ATTACKS) if a.attacks == "all" else [x.strip() for x in a.attacks.split(",") if x.strip()])
        self.attack_rate, self.attack_window, self.attack_ms = a.attack_rate, a.attack_window, a.attack_ms
        self.attack_on = {"both": "both", self.O: "outbound", self.R: "return"}[a.attack_on]   # internal: which path
        self.fault, self.fault_every = a.fault, a.fault_every
        self.max_loss = a.max_loss if a.max_loss is not None else {"echo": 0.0, "scale": 0.1, "attack": None}[a.test]
        self.max_late = a.max_late
        self.connect_timeout, self.drain, self.progress = a.connect_timeout, a.drain, a.progress
        self.strict, self.json, self.quiet = a.strict, a.json, a.quiet
        self.bind, self.listen = a.bind, a.listen
        self.peer = L.hostport(a.peer) if a.peer else None
        self.max_record = max(self.size_hi, 16384)
        self.report_interval = 0.2
        self.hash = hashlib.sha256(json.dumps({k: getattr(self, k) for k in self.SHARED}, sort_keys=True).encode()).hexdigest()[:16]
        self.run_id = random.SystemRandom().getrandbits(31)

    def check(self):
        errs = []
        if self.duration <= 0:
            errs.append("--duration must be positive")
        if self.step_time < 3:
            errs.append(f"each step would last {self.step_time:.1f} s; allow at least 3 s per step (--duration / number of steps)")
        if not 16 <= self.size_lo <= self.size_hi <= 16384:
            errs.append("--record-size must be between 16 and 16384 bytes (or a range lo-hi within that)")
        for name in self.attacks:
            if name not in ATTACKS:
                errs.append(f"unknown attack '{name}' (choose from: {', '.join(sorted(ATTACKS))}, or all)")
        if self.test == "attack" and not self.attacks:
            errs.append("the attack test needs --attacks")
        if not 0 <= self.attack_rate <= 1:
            errs.append("--attack-rate is a probability per packet, between 0 and 1")
        if any(p <= 0 for p in self.steps):
            errs.append("packet rates must be positive")
        if self.role != "local" and self.peer is None:
            errs.append(f"--role {self.end} needs --peer HOST:PORT (the {self.O if self.end == self.R else self.R}'s address)")
        if self.test == "scale" and self.out_pps_given:
            errs.append(f"in the scale test the {self.O}'s packet rate is stepped by --pps-list or --pps-start/--pps-end/--steps; "
                        f"drop --{self.O}-pps")
        sizes = {d: s or (L.forward_config if d == "fwd" else L.backward_config)().packet_size
                 for d, s in ((self.out_dir, self.out_size), (self.ret_dir, self.ret_size))}
        if sizes["fwd"] == sizes["bwd"]:
            errs.append(f"--external-size and --enclave-size give both channels {sizes['fwd']:,} B packets: the two sizes "
                        f"must differ, or a packet one end sent could be sent back to it and adopted as a run of its peer")
        return errs

    def configs(self, pps):
        """(fwd, bwd) for a step whose outbound channel runs at pps packets per second."""
        out = channel_config(self.out_dir, pps, self.out_size)
        ret = channel_config(self.ret_dir, self.ret_pps, self.ret_size)
        return (out, ret) if self.out_dir == "fwd" else (ret, out)

    def out_ret(self, pps):
        fwd, bwd = self.configs(pps)
        return (fwd, bwd) if self.out_dir == "fwd" else (bwd, fwd)

    def load_bps(self, pps):
        """Offered load for a step, in bits per second of record payload."""
        out, ret = self.out_ret(pps)
        cap_out, cap_ret = usable_bps(out, self.mode), usable_bps(ret, self.mode)
        cap = min(cap_out, cap_ret) if self.echo == "full" else cap_out
        if self.load_mbps:
            return self.load_mbps * 1e6, cap
        frac = self.load_fraction if self.load_fraction else (0.6 if self.echo == "full" else 0.8)
        return frac * cap, cap


class Keys:
    def __init__(self, P):
        self.psk = L.derive_psk(P.secret)
        self.e_sk, self.e_pk = L.derive_identity(P.secret, b"enclave", P.mode)
        self.x_sk, self.x_pk = L.derive_identity(P.secret, b"external", P.mode)


def open_peer(P, keys, is_origin, pps, on_data):
    other = {"external": "enclave", "enclave": "external"}
    role = P.origin_role if is_origin else other[P.origin_role]
    fwd, bwd = P.configs(pps)
    sk, peer_pk = (keys.e_sk, keys.x_pk) if role == "enclave" else (keys.x_sk, keys.e_pk)
    peer = L.make_peer(role, keys.psk, sk, peer_pk, P.mode, bind=(P.bind, P.listen), dest=P.peer,
                       on_data=on_data, fwd=fwd, bwd=bwd)
    out, ret = P.out_ret(pps)
    return peer, (out if is_origin else ret)


def socket_queue(sock):
    """(bytes waiting in the kernel's receive queue for this socket, the size of that queue,
    packets the kernel has DROPPED because the queue was full).  A receiver that keeps up holds
    this near zero; a queue that grows means packets arrive faster than this process handles
    them, and drops are data lost inside this host, not on the network.  Linux only: returns
    (None, None, None) where the kernel does not offer the figures."""
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, 55, 36)            # SO_MEMINFO
        v = struct.unpack(f"{len(raw) // 4}I", raw)
        if len(v) > 8:
            return v[0], v[1], v[8]
    except (OSError, struct.error, AttributeError):
        pass
    try:
        port = f"{sock.getsockname()[1]:04X}"
        with open("/proc/net/udp") as f:
            for line in f:
                c = line.split()
                if len(c) > 12 and c[1].rsplit(":", 1)[-1].upper() == port:
                    return int(c[4].split(":")[1], 16), sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF), int(c[12])
    except (OSError, ValueError, IndexError):
        pass
    return None, None, None


def link_stats(peer):
    rx, tx = peer.rx, peer.tx
    queued, size, drops = socket_queue(peer.sock)
    return {"rx_queue_bytes": queued, "rx_buffer_bytes": size, "rx_kernel_drops": drops,
            "sent": tx["sent"], "slips": tx["slips"],
            "accepted": rx["accepted"], "rejected": rx["rejected"],
            "not_ready": rx["not_ready"], "lost_blocks": rx["lost_blocks"], "lost_by_timeout": rx["lost_by_timeout"],
            "prejoin_blocks": rx.get("prejoin_blocks", 0), "recovered_blocks": rx["recovered_blocks"],
            "max_used_gen": rx["max_used_gen"], "bootstrap_pkts": rx["bootstrap_pkts"],
            "worst_delay_ms": round(rx["worst_delay_s"] * 1e3, 1)}


def stats_delta(a, b):
    """b - a for counters; the later value for levels."""
    levels = ("max_used_gen", "worst_delay_ms", "rx_queue_bytes", "rx_buffer_bytes")
    return {k: (b[k] if k in levels or b[k] is None else b[k] - (a.get(k) or 0)) for k in b}


def attack_delta(a, b):
    """b - a for AttackChain.stats() dicts ({name: [packets in, packets out, packets affected]})."""
    return {name: [x - y for x, y in zip(v, a.get(name, [0, 0, 0]))] for name, v in b.items()}


def count_delta(a, b):
    return {k: b[k] - a.get(k, 0) for k in b if b[k] - a.get(k, 0)}


def far_window(rep):
    """The far end's counters for the measurement period, from the snapshots it took when the
    start and end markers arrived.  If either marker never arrived (an attack can destroy all its
    copies), fall back to its whole-step counters and say so."""
    w = (rep or {}).get("win") or {}
    if "start" in w and "end" in w:
        s0, s1 = w["start"], w["end"]
        return stats_delta(s0["link"], s1["link"]), attack_delta(s0["atk"], s1["atk"]), \
            count_delta(s0["alarms"], s1["alarms"]), True
    if rep is None:
        return None, {}, None, False
    return rep["link"], rep["atk"], rep["alarms"], False


def pct(a, b):
    return 100.0 * a / b if b else 0.0


def percentile(values, q):
    if not values:
        return None
    s = sorted(values)
    return s[min(len(s) - 1, int(q * len(s)))]


def ms(x):
    return "-" if x is None else f"{x * 1e3:.0f} ms"


def ranges(seqs):
    """[3,4,5,9] -> [(3,5),(9,9)]"""
    out = []
    for s in seqs:
        if out and s == out[-1][1] + 1:
            out[-1][1] = s
        else:
            out.append([s, s])
    return [tuple(r) for r in out]


class Log:
    def __init__(self, tag, quiet=False):
        self.tag, self.quiet, self.lock = tag, quiet, threading.Lock()

    def __call__(self, msg="", always=False):
        if self.quiet and not always:
            return
        with self.lock:
            print(msg, flush=True)


INTERRUPTED = threading.Event()


# ============================================================================================
# The responder: checks each record and sends it (or a receipt for it) back
# ============================================================================================
class Responder:
    ECHO_BACKLOG_MAX = 4 << 20          # bytes of echoes allowed to wait for the return channel

    def __init__(self, P, payloads, step):
        self.P, self.payloads, self.step = P, payloads, step
        self.lock = threading.Lock()
        self.parser = RecordParser(P.max_record)
        self.run, self.hello_t, self.mismatch = None, None, False
        self.ended = self.bye = False
        self.expected, self.hi = 0, -1
        self.ok = self.bad = self.old = self.bytes = 0
        self.gaps = collections.deque(maxlen=64)
        self.gaps_n = self.gap_recs = 0
        self.echoq, self.echo_bytes, self.edrop = collections.deque(), 0, 0
        self.report_id = 0
        self.alarms = collections.Counter()
        self.peer = self.chain = None
        self.wake = threading.Event()                 # set when there is something to echo
        self.rxq_peak = 0
        self.win = {}                                 # counters when the start / end markers arrived

    def on_alarm(self, kind, detail):
        self.alarms[kind] += 1

    def on_data(self, data):
        recs = self.parser.feed(data)
        if not recs:
            return
        with self.lock:
            for rtype, flags, seq, payload in recs:
                if rtype == T_DATA:
                    self._data(seq, payload)
                elif rtype == T_HELLO:
                    self._hello(payload)
                elif rtype == T_END and seq == self.step and self.run is not None:
                    self.ended = True
                elif rtype == T_BYE and self.run is not None:
                    self.ended = self.bye = True
                elif rtype == T_MARK and self.run is not None:
                    which = "start" if seq == MARK_START else "end"
                    if which not in self.win:         # the first copy that arrives marks the moment
                        self.win[which] = self.snapshot(copy=flags)

    def _hello(self, payload):
        try:
            h = json.loads(payload)
        except ValueError:
            return
        if h.get("step") != self.step or self.run is not None:
            return                                   # a repeat, or left over from another step
        self.run, self.hello_t = h.get("run"), time.perf_counter()
        self.mismatch = h.get("hash") != self.P.hash

    def _data(self, seq, payload):
        if self.run is None:
            return
        if payload != self.payloads.make(seq):
            self.bad += 1
            return
        if seq < self.expected:
            self.old += 1                            # the link delivered something a second time, or out of order
            return
        if seq > self.expected:
            self.gaps.append([self.expected, seq - self.expected])
            self.gaps_n += 1; self.gap_recs += seq - self.expected
        self.expected, self.hi = seq + 1, seq
        self.ok += 1; self.bytes += len(payload)
        if self.P.echo == "full":
            if self.echo_bytes > self.ECHO_BACKLOG_MAX:
                self.edrop += 1                      # the return channel cannot keep up
            else:
                self.echoq.append((seq, payload)); self.echo_bytes += len(payload)
                self.wake.set()

    def echo_loop(self, stop):
        P, n, held = self.P, 0, None
        while not stop.is_set():
            item = None
            with self.lock:
                if self.echoq and self.peer.pending_chunks() < 8:
                    item = self.echoq.popleft(); self.echo_bytes -= len(item[1])
                waiting = bool(self.echoq)
            if item is None:
                if waiting:
                    time.sleep(0.002)                 # the return channel is busy: look again shortly
                else:
                    self.wake.wait(0.1); self.wake.clear()    # sleep until a record arrives (no polling)
                continue
            seq, payload = item
            n += 1
            hit = P.fault != "none" and n % P.fault_every == 0
            if hit and P.fault == "drop":
                continue
            if hit and P.fault == "corrupt":
                b = bytearray(payload); b[len(b) // 2] ^= 0x40; payload = bytes(b)
            if hit and P.fault == "reorder" and held is None:
                held = (seq, payload)
                continue
            self.peer.feed(frame(T_ECHO, seq, payload))
            if hit and P.fault == "duplicate":
                self.peer.feed(frame(T_ECHO, seq, payload))
            if held is not None:
                self.peer.feed(frame(T_ECHO, *held)); held = None

    def report_loop(self, stop):
        while not stop.wait(self.P.report_interval):
            if self.run is not None and self.peer.pending_chunks() < 64:
                self.peer.feed(frame(T_REPORT, self.step, json.dumps(self.report(), separators=(",", ":")).encode()))

    def snapshot(self, copy=0):
        """This end's cumulative counters now; called under self.lock when a marker arrives."""
        return {"link": link_stats(self.peer), "atk": self.chain.stats() if self.chain else {},
                "alarms": dict(self.alarms), "copy": copy}

    def report(self):
        link = link_stats(self.peer)
        with self.lock:
            self.report_id += 1
            if "start" in self.win and "end" not in self.win:      # the queue peak, too, only within the period
                self.rxq_peak = max(self.rxq_peak, link["rx_queue_bytes"] or 0)
            return {"run": self.run, "step": self.step, "id": self.report_id, "mismatch": self.mismatch,
                    "rxq_peak": self.rxq_peak,
                    "hi": self.hi, "ok": self.ok, "bad": self.bad, "old": self.old, "bytes": self.bytes,
                    "gaps": list(self.gaps), "gaps_n": self.gaps_n, "gap_recs": self.gap_recs,
                    "skip": self.parser.skipped, "crc": self.parser.bad_crc,
                    "edrop": self.edrop, "ebacklog": len(self.echoq),
                    "link": link, "alarms": dict(self.alarms),
                    "atk": self.chain.stats() if self.chain else {}, "win": dict(self.win),
                    "ended": self.ended}


def run_responder(P, keys, log):
    payloads = Payloads(P.seed, P.size_lo, P.size_hi)
    status = 0
    log(f"{P.R}: listening on {P.bind}:{P.listen}, returning records to the {P.O} at {P.peer[0]}:{P.peer[1]} "
        f"({P.test}, {P.mode}, seed {P.seed}, {len(P.steps)} step(s), echo = {P.echo})")
    for idx, pps in enumerate(P.steps):
        r = Responder(P, payloads, idx)
        try:
            peer, out_cfg = open_peer(P, keys, False, pps, r.on_data)
        except Exception as e:
            log(f"{P.R}: ERROR: cannot open the link for step {idx + 1}: {e}", always=True)
            return 2
        r.peer, r.chain = peer, make_chain(P, out_cfg, "return")
        peer.on_alarm = r.on_alarm
        stop = threading.Event()
        peer.start(stop, send_hook=r.chain)
        threads = [threading.Thread(target=f, args=(stop,), daemon=True) for f in (r.echo_loop, r.report_loop)]
        for t in threads:
            t.start()
        t0, why = time.perf_counter(), None
        wait_hello = None if idx == 0 else P.connect_timeout + 15
        try:
            while why is None:
                time.sleep(0.05)
                now = time.perf_counter()
                if INTERRUPTED.is_set():
                    why = "interrupted"
                elif r.ended:
                    why = "bye" if r.bye else "end"
                elif r.hello_t is None and wait_hello is not None and now - t0 > wait_hello:
                    why = f"the {P.O} never started this step"
                elif r.hello_t is not None and now - r.hello_t > P.step_time + P.drain + P.connect_timeout + 30:
                    why = f"the {P.O} did not finish this step in time"
            if why in ("end", "bye"):
                # stay up until a report saying so has been sent and has had time to leave: two report
                # periods, plus this end's send pipeline (which is long at low packet rates)
                time.sleep(2 * P.report_interval + pipeline_s(out_cfg) + 0.3)
        finally:
            stop.set(); peer.join(); peer.close()
        rep = r.report()
        if "start" in rep["win"] and "end" in rep["win"]:
            rep["link"] = stats_delta(rep["win"]["start"]["link"], rep["win"]["end"]["link"])   # the measurement period
        note = f" -- OPTIONS DIFFER from the {P.O}'s" if r.mismatch else ""
        log(f"{P.R}: step {idx + 1}/{len(P.steps)} ({P.path_out} at {pps:,.0f} pkt/s): {rep['ok']:,} records received intact, "
            f"{rep['gap_recs']:,} missing, {rep['bad']} damaged, {rep['old']} repeated; "
            f"lost blocks {rep['link']['lost_blocks']}, rejected packets {rep['link']['rejected']}{note}")
        if r.mismatch:
            status = 2
        if why not in ("end", "bye"):
            log(f"{P.R}: stopping: {why}", always=True)
            return 2 if why != "interrupted" else status
        if r.bye:
            break
        time.sleep(0.1)
    return status


# ============================================================================================
# The origin: sends, receives what comes back, and keeps the books
# ============================================================================================
class Origin:
    def __init__(self, P, payloads, step):
        self.P, self.payloads, self.step = P, payloads, step
        self.lock = threading.Lock()
        self.parser = RecordParser(P.max_record)
        self.t_sent, self.got = [], bytearray()       # per sequence number: send time, 1 once it is confirmed
        self.sizes_sent = 0
        self.n_got = self.bytes_got = 0
        self.rtts = []
        self.n_mismatch, self.mismatch_seqs, self.damaged = 0, [], set()
        self.dups = self.out_of_order = self.unknown = self.stale = 0
        self.last_echo = -1
        self.receipt_hi = -1
        self.report, self.n_reports = None, 0
        self.report_evt = threading.Event()
        self.alarms = collections.Counter()
        self.alarm_first = {}

    def on_alarm(self, kind, detail):
        self.alarms[kind] += 1
        self.alarm_first.setdefault(kind, detail)

    def note_sent(self, n_bytes):
        with self.lock:
            self.t_sent.append(time.perf_counter()); self.got.append(0)
            self.sizes_sent += n_bytes
            return len(self.t_sent) - 1

    def on_data(self, data):
        recs = self.parser.feed(data)
        if not recs:
            return
        now = time.perf_counter()
        with self.lock:
            for rtype, flags, seq, payload in recs:
                if rtype == T_ECHO:
                    self._echo(seq, payload, now)
                elif rtype == T_REPORT:
                    self._report(payload, now)

    def _echo(self, seq, payload, now):
        if seq >= len(self.t_sent):
            self.unknown += 1
            return
        if payload != self.payloads.make(seq):
            self.n_mismatch += 1
            self.damaged.add(seq)                    # it did come back, so it is not "lost": it is worse
            if len(self.mismatch_seqs) < 20:
                self.mismatch_seqs.append(seq)
            return
        if self.got[seq]:
            self.dups += 1
            return
        if seq < self.last_echo:
            self.out_of_order += 1
        self.last_echo = max(self.last_echo, seq)
        self.got[seq] = 1; self.n_got += 1; self.bytes_got += len(payload)
        self.rtts.append(now - self.t_sent[seq])

    def _report(self, payload, now):
        try:
            r = json.loads(payload)
        except ValueError:
            return
        if r.get("run") != self.P.run_id or r.get("step") != self.step:
            self.stale += 1
            return
        if self.report is None or r["id"] > self.report["id"]:
            self.report = r
        self.n_reports += 1
        self.report_evt.set()
        if self.P.echo == "receipt" and r["hi"] > self.receipt_hi:
            missing = set()
            for start, count in r["gaps"]:
                if start + count > self.receipt_hi:
                    missing.update(range(max(start, self.receipt_hi + 1), start + count))
            for seq in range(self.receipt_hi + 1, min(r["hi"], len(self.t_sent) - 1) + 1):
                if seq not in missing and not self.got[seq]:
                    self.got[seq] = 1; self.n_got += 1
                    self.bytes_got += self.payloads.size(seq)
                    self.rtts.append(now - self.t_sent[seq])
            self.receipt_hi = r["hi"]

    def snapshot(self):
        with self.lock:
            return len(self.t_sent), self.n_got, list(self.rtts[-400:]), self.report


def origin_step(P, keys, payloads, idx, pps, log):
    """Run one step.  Returns a result dict; result['error'] is set if the step could not run."""
    last = idx == len(P.steps) - 1
    o = Origin(P, payloads, idx)
    out_cfg, ret_cfg = P.out_ret(pps)
    load_bps, cap_bps = P.load_bps(pps)
    avg_size = (P.size_lo + P.size_hi) / 2
    rps = load_bps / 8 / avg_size
    res = {"step": idx + 1, "pps": pps, "load_mbps": load_bps / 1e6, "capacity_mbps": cap_bps / 1e6, "error": None,
           "came_up": False, "interrupted": False}
    try:
        peer, _ = open_peer(P, keys, True, pps, o.on_data)
    except Exception as e:
        res["error"] = f"cannot open the link: {e}"
        return res
    chain = make_chain(P, out_cfg, "outbound")
    peer.on_alarm = o.on_alarm
    stop = threading.Event()
    peer.start(stop, send_hook=chain)
    try:
        # ---- bring the link up: repeat HELLO until the responder's first report arrives
        hello = frame(T_HELLO, idx, json.dumps({"run": P.run_id, "step": idx, "hash": P.hash}).encode())
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < P.connect_timeout and not INTERRUPTED.is_set():
            if peer.pending_chunks() < 4:
                peer.feed(hello)
            if o.report_evt.wait(0.25):
                res["came_up"] = True
                break
        res["link_up_s"] = round(time.perf_counter() - t0, 2)
        if not res["came_up"]:
            rx = peer.rx
            arrived = rx["accepted"] + rx["rejected"] + rx["not_ready"] + rx["late"]
            if arrived == 0:
                hint = (f"no packets arrived on port {P.listen} at all: check that the {P.R} is running, "
                        f"the address and ports on both ends, and any firewall")
            elif o.stale:
                hint = (f"the {P.R} is still answering for an earlier step ({o.stale} of its reports for that step "
                        f"arrived): it did not see the previous step end")
            elif rx["accepted"] == 0:
                hint = (f"{arrived:,} packets arrived but none could be authenticated: check that both ends use the "
                        f"same --secret and --mode, the same packet sizes and rates, and the same version of "
                        f"secure_link.py (this one speaks protocol version {L.VERSION})")
            else:
                hint = (f"{rx['accepted']:,} authentic packets arrived but the {P.R} never answered: check that it "
                        f"can reach the {P.O} ({P.bind}:{P.listen}) and was started with the same test options")
            res["error"] = f"the link did not come up within {P.connect_timeout:.0f} s -- {hint}"
            return res
        if o.report.get("mismatch"):
            res["error"] = f"the {P.R} was started with different test options (they must be identical on both ends)"
            return res

        # ---- measure
        base = link_stats(peer)
        scheduled = lambda: chain.attacks[0].n_in if chain else peer.tx["sent"]     # packets before any attack
        sched0 = scheduled()
        atk0, alarms0 = (chain.stats() if chain else {}), dict(o.alarms)
        t_start = time.perf_counter()
        marks = [(t_start + i * MARK_GAP, MARK_START, i) for i in range(MARK_COPIES)]
        next_progress, throttled, last_tick = t_start + P.progress, 0.0, t_start
        rxq_peak, next_q = 0, t_start
        while not INTERRUPTED.is_set():
            now = time.perf_counter()
            if now - t_start >= P.step_time:
                break
            while marks and marks[0][0] <= now:
                _, which, copy = marks.pop(0)
                peer.feed(frame(T_MARK, which, flags=copy))
            due = int((now - t_start) * rps) + 1
            burst = 0
            while len(o.t_sent) < due and burst < 256 and peer.pending_chunks() < 32:
                payload = payloads.make(len(o.t_sent))
                seq = o.note_sent(len(payload))
                peer.feed(frame(T_DATA, seq, payload))
                burst += 1
            if due - len(o.t_sent) > max(2, rps * 0.25):
                throttled += now - last_tick            # the sender could not accept the offered load
            last_tick = now
            if now >= next_q:
                next_q = now + 0.05
                rxq_peak = max(rxq_peak, socket_queue(peer.sock)[0] or 0)
            if now >= next_progress:
                next_progress += P.progress
                n_sent, n_got, rtts, rep = o.snapshot()
                cur = stats_delta(base, link_stats(peer))
                confirmed_lost = rep["gap_recs"] if rep else 0
                log(f"  [{now - t_start:6.1f} s] sent {n_sent:>7,}  returned {n_got:>7,}  in flight {n_sent - n_got - confirmed_lost:>5,}  "
                    f"lost {confirmed_lost:>4,} | round trip p50 {ms(percentile(rtts, 0.5))} p95 {ms(percentile(rtts, 0.95))} | "
                    f"{P.O} late {pct(cur['slips'], scheduled() - sched0):4.1f} % | lost blocks at {P.O} {cur['lost_blocks']}, "
                    f"at {P.R} {rep['link']['lost_blocks'] if rep else '?'} | "
                    f"receive queue at {P.O} {queue_pct(cur)}, at {P.R} {queue_pct(rep['link'] if rep else None)}")
            # sleep until the next record is due (not a fixed short poll: the test should not load the link)
            behind = len(o.t_sent) < int((time.perf_counter() - t_start) * rps) + 1
            time.sleep(0.002 if behind else min(0.02, max(0.002, t_start + len(o.t_sent) / rps - time.perf_counter())))
        t_end = time.perf_counter()
        res["interrupted"] = INTERRUPTED.is_set()
        end_stats = stats_delta(base, link_stats(peer))
        sched_n = scheduled() - sched0
        atk_here = attack_delta(atk0, chain.stats() if chain else {})
        alarms_here = count_delta(alarms0, dict(o.alarms))
        marks = [(t_end + i * MARK_GAP, MARK_END, i) for i in range(MARK_COPIES)]
        n_sent = len(o.t_sent)

        # ---- drain: wait for everything still in flight, and for a report that covers the last record.
        # How long that can take depends on the packet rates and the round trip, so the limit scales.
        pipe = pipeline_s(out_cfg) + pipeline_s(ret_cfg)
        rtt95 = percentile(o.rtts, 0.95) or 0.0
        drain_limit = max(P.drain, 3 * rtt95 + 2 * pipe)
        t_drain = time.perf_counter()
        while time.perf_counter() - t_drain < drain_limit:
            while marks and marks[0][0] <= time.perf_counter():
                _, which, copy = marks.pop(0)
                peer.feed(frame(T_MARK, which, flags=copy))
            n_now, n_got, _, rep = o.snapshot()
            accounted = rep is not None and rep["hi"] >= n_sent - 1 and rep["ebacklog"] == 0
            windowed = rep is not None and "end" in rep.get("win", {})
            if (n_sent == 0 or (accounted and n_got + rep["gap_recs"] >= n_sent)) and (windowed or not marks and
                                                                                        time.perf_counter() - t_drain > 1.0):
                break
            time.sleep(0.02)
        time.sleep(P.report_interval * 1.5)             # one more report, so the far end's counters are final
        # ---- end the step: tell the far end, and keep this end running until it confirms (a report
        # with "ended").  Stopping at a fixed time instead can stop before the message has left.
        kind = T_BYE if last or res["interrupted"] else T_END
        t_bye, next_copy, copies = time.perf_counter(), 0.0, 0
        end_limit = max(5.0, 2 * rtt95 + 3 * pipe + 2.0)
        res["end_confirmed"] = False
        while time.perf_counter() - t_bye < end_limit:
            now = time.perf_counter()
            if now >= next_copy and copies < 5:
                peer.feed(frame(kind, idx)); copies += 1
                next_copy = now + max(0.1, pipeline_s(out_cfg) / 2)
            if (o.snapshot()[3] or {}).get("ended"):
                res["end_confirmed"] = True
                break
            time.sleep(0.02)
    finally:
        stop.set(); peer.join(); peer.close()

    # ---- the books
    with o.lock:
        rep = o.report
        got = bytes(o.got)
        there = None                                    # which records the responder holds, if its report says
        if rep is not None:
            gapset = set()
            for start, count in rep["gaps"]:
                gapset.update(range(start, start + count))
            complete = rep["gaps_n"] <= len(rep["gaps"])
            there = lambda s: (s <= rep["hi"] and s not in gapset) if (complete or s in gapset or s > rep["hi"]) else None
        lost_out, lost_ret, unknown = [], [], []
        for seq in range(n_sent):
            if got[seq] or seq in o.damaged:
                continue
            at = there(seq) if there else None
            (lost_ret if at else unknown if at is None else lost_out).append(seq)
        elapsed = t_end - t_start
        link_there, atk_there, alarms_there, windowed_there = far_window(rep)
        res.update({
            "seconds": round(elapsed, 2), "sent": n_sent, "sent_bytes": o.sizes_sent, "returned": o.n_got,
            "returned_bytes": o.bytes_got, "lost_outbound": len(lost_out), "lost_return": len(lost_ret),
            "lost_unknown": len(unknown), "damaged": o.n_mismatch, "damaged_seqs": o.mismatch_seqs,
            "duplicated": o.dups, "out_of_order": o.out_of_order, "unexpected": o.unknown,
            "responder_damaged": rep["bad"] if rep else None, "responder_repeated": rep["old"] if rep else None,
            "responder_dropped_echoes": rep["edrop"] if rep else None,
            "stream_bytes_discarded_here": o.parser.skipped, "stream_bytes_discarded_there": rep["skip"] if rep else None,
            "rtt_p50": percentile(o.rtts, 0.5), "rtt_p95": percentile(o.rtts, 0.95), "rtt_max": max(o.rtts) if o.rtts else None,
            "offered_mbps": o.sizes_sent * 8 / elapsed / 1e6 if elapsed else 0.0,
            "delivered_mbps": o.bytes_got * 8 / elapsed / 1e6 if elapsed else 0.0,
            "target_rps": rps, "throttled_s": round(throttled, 2),
            "achieved_pps": sched_n / elapsed if elapsed else 0.0,
            "late_pct": pct(end_stats["slips"], sched_n),
            "late_pct_there": (pct(link_there["slips"], next(iter(atk_there.values()))[0] if atk_there else link_there["sent"])
                               if link_there else None),
            "link_here": end_stats, "link_there": link_there,
            "alarms_here": alarms_here, "alarms_there": alarms_there,
            "attack_here": atk_here, "attack_there": atk_there,
            "far_end_windowed": windowed_there,
            "reports": o.n_reports,
            "rxq_peak_here": rxq_peak, "rxq_size_here": end_stats["rx_buffer_bytes"],
            "rxq_peak_there": rep.get("rxq_peak") if rep else None,
            "rxq_size_there": rep["link"].get("rx_buffer_bytes") if rep else None,
            "kernel_drops_here": end_stats["rx_kernel_drops"],
            "kernel_drops_there": rep["link"].get("rx_kernel_drops") if rep else None,
            "rtt_first_third": percentile(o.rtts[:len(o.rtts) // 3], 0.5) if len(o.rtts) >= 30 else None,
            "rtt_last_third": percentile(o.rtts[-(len(o.rtts) // 3):], 0.5) if len(o.rtts) >= 30 else None,
            "lost_ranges": [{"from": a, "to": b, "where": w, "sent_at_s": [round(o.t_sent[a] - t_start, 2), round(o.t_sent[b] - t_start, 2)]}
                            for w, seqs in ((P.path_out, lost_out), (P.path_ret, lost_ret), ("unknown", unknown))
                            for a, b in ranges(seqs)],
        })
    res = by_end_names(P, res)
    O, R = P.O, P.R
    res["lost"] = res[f"lost_{O}_to_{R}"] + res[f"lost_{R}_to_{O}"] + res["lost_unknown"]
    res["loss_pct"] = pct(res["lost"], n_sent)
    res["integrity"] = (res["damaged"] + res["duplicated"] + res["out_of_order"] + res["unexpected"]
                        + (res[f"damaged_at_{R}"] or 0) + (res[f"repeated_at_{R}"] or 0))
    res["problems"] = host_problems(P, res, pps)
    res["sustained"] = (res["integrity"] == 0 and res["loss_pct"] <= (P.max_loss if P.max_loss is not None else 100)
                        and res["throttled_s"] <= 0.05 * max(elapsed, 1e-9) and not res["interrupted"]
                        and not res["problems"])
    return res


def by_end_names(P, res):
    """Rename the measurements from this process's point of view ("here", "there", outbound,
    return) to the link's end names, so results and --json speak of the external and the enclave."""
    O, R = P.O, P.R
    ren = {"lost_outbound": f"lost_{O}_to_{R}", "lost_return": f"lost_{R}_to_{O}", "late_pct": f"late_pct_{O}",
           "late_pct_there": f"late_pct_{R}", "responder_damaged": f"damaged_at_{R}",
           "responder_repeated": f"repeated_at_{R}", "responder_dropped_echoes": f"echoes_dropped_by_{R}"}
    for base in ("link", "alarms", "rxq_peak", "rxq_size", "kernel_drops", "stream_bytes_discarded"):
        ren[f"{base}_here"], ren[f"{base}_there"] = f"{base}_{O}", f"{base}_{R}"
    ren["attack_here"], ren["attack_there"] = f"attacks_on_{O}_sends", f"attacks_on_{R}_sends"
    out = {ren.get(k, k): v for k, v in res.items()}
    out["origin"] = O
    return out


def queue_pct(link):
    if not link or link.get("rx_queue_bytes") is None or not link.get("rx_buffer_bytes"):
        return "?"
    return f"{pct(link['rx_queue_bytes'], link['rx_buffer_bytes']):.0f} %"


QUEUE_WARN = 0.20        # a receive queue filled beyond this fraction means that end is not keeping up


def host_problems(P, r, pps):
    """Signs that a HOST (not the network, not the protocol) cannot carry this rate.  Each is a
    sentence for the verdict; any of them means the step was not sustained."""
    out, O, late = [], P.O, r[f"late_pct_{P.O}"]
    if r["achieved_pps"] < 0.97 * pps:
        out.append(f"the {O} reached only {r['achieved_pps']:,.0f} of the {pps:,.0f} packets/s it is set to send "
                   f"({late:.1f} % of packets sent late): it cannot hold this rate, so the constant timing "
                   f"the link relies on is not being kept")
    elif late > P.max_late:
        out.append(f"the {O} sent {late:.1f} % of its packets late (it reached {pps:,.0f} packets/s only on average, "
                   f"in bursts): the constant timing the link relies on is not being kept")
    for end in (P.O, P.R):
        peak, size, drops = r[f"rxq_peak_{end}"], r[f"rxq_size_{end}"], r[f"kernel_drops_{end}"]
        if drops:
            out.append(f"the kernel at the {end} discarded {drops:,} packets because the receive queue was full: "
                       f"the {end} is not reading packets as fast as they arrive (loss inside the host, not on the network)")
        elif peak and size and peak > QUEUE_WARN * size:
            out.append(f"the receive queue at the {end} filled to {pct(peak, size):.0f} %: the {end} is not reading packets "
                       f"as fast as they arrive, and would start losing them in a longer run")
    a, b = r["rtt_first_third"], r["rtt_last_third"]
    if a is not None and b - a > max(0.15, a):
        out.append(f"the round trip grew from {ms(a)} to {ms(b)} during the run: a backlog is building because one end "
                   f"cannot keep up, and a longer run would lose data")
    return out


# ============================================================================================
# Reporting
# ============================================================================================
LBL = 19          # width of the labels in the header


def describe_channel(name, cfg, mode):
    return (f"  {name:{LBL}s}: {cfg.packet_size:>5,} B packets @ {1 / cfg.interval:>7,.0f}/s = {cfg.packet_size * 8 / cfg.interval / 1e6:6.2f} Mbit/s on the wire, "
            f"up to {usable_bps(cfg, mode) / 1e6:6.2f} Mbit/s of data")


def print_header(P, log):
    out, ret = P.out_ret(P.steps[0])
    load, cap = P.load_bps(P.steps[0])
    where = "both ends on this host" if P.end is None else f"this host is the {P.end}"
    log(f"network_tests {P.test} -- seed {P.seed}, {P.duration:g} s, {P.mode} mode, {where}")
    log(f"  the {P.O} sends numbered records and the {P.R} returns them" + (" (--origin-role enclave)" if P.O == "enclave" else ""))
    if P.demo_secret:
        log("  WARNING: no --secret given; using the built-in demo passphrase (keys are public: testing only)")
    if P.test == "scale":
        log(f"  {P.path_out:{LBL}s}: {out.packet_size:,} B packets, rate stepped through "
            f"{', '.join(f'{p:,.0f}' for p in P.steps)} packets/s, {P.step_time:g} s per step")
    else:
        log(describe_channel(P.path_out, out, P.mode))
    log(describe_channel(P.path_ret, ret, P.mode))
    size = f"{P.size_lo:,}" if P.size_lo == P.size_hi else f"{P.size_lo:,}-{P.size_hi:,}"
    what = ("each record is returned in full" if P.echo == "full" else
            f"the {P.R} returns receipts (the {P.path_ret} channel carries no record data)")
    if P.test == "scale":
        log(f"  {'load':{LBL}s}: {size} B records filling {pct(load, cap):.0f} % of the {P.path_out} channel at each step; {what}")
    else:
        limit = "the slower of the two channels" if P.echo == "full" else f"the {P.path_out} channel"
        log(f"  {'load':{LBL}s}: {load / 8 / ((P.size_lo + P.size_hi) / 2):,.0f} records/s x {size} B = {load / 1e6:.2f} Mbit/s "
            f"({pct(load, cap):.0f} % of what {limit} can carry); {what}")
    if P.attacks:
        target = {"both": "packets sent by both ends", "outbound": f"packets the {P.O} sends",
                  "return": f"packets the {P.R} sends"}[P.attack_on]
        extra = f" (window {P.attack_window}, hold {P.attack_ms:g} ms)" if set(P.attacks) & {"reorder", "burst", "delay"} else ""
        log(f"  {'attacks':{LBL}s}: {', '.join(P.attacks)} at rate {P.attack_rate:g} per packet, on {target}{extra}")
    if P.fault != "none":
        log(f"  {'SELF-CHECK':{LBL}s}: the {P.R} will deliberately '{P.fault}' every {P.fault_every}th record it returns; "
            f"this run SHOULD be flagged")
    log(f"  {'reproduce':{LBL}s}: python3 {os.path.basename(sys.argv[0])} {' '.join(a for a in sys.argv[1:])}")
    log()


def fmt_link(d, late_pct):
    if d is None:
        return "no report received"
    return (f"sent {d['sent']:,} packets ({late_pct:.1f} % late); received {d['accepted']:,} authentic, "
            f"rejected {d['rejected']:,} forged/corrupt; "
            f"blocks delivered {d['recovered_blocks']:,}, lost {d['lost_blocks']:,}; "
            f"data under era keys: {'yes' if d['max_used_gen'] >= 0 else 'no (K0 only)'}")


def print_step(P, r, log):
    O, R, n = P.O, P.R, r["sent"]
    row = lambda label, value, note="": log(f"  {label:28s}{value}{note}")
    row("records sent", f"{n:>9,}", f"   ({r['offered_mbps']:.2f} Mbit/s offered for {r['seconds']:g} s)")
    row("returned intact", f"{r['returned']:>9,}", f"   ({pct(r['returned'], n):.3f} %)")
    row(f"lost {P.path_out}", f"{r[f'lost_{O}_to_{R}']:>9,}")
    if P.echo == "full":
        dropped = r[f"echoes_dropped_by_{R}"]
        row(f"lost {P.path_ret}", f"{r[f'lost_{R}_to_{O}']:>9,}",
            f"   (of which {dropped:,} the {R} dropped: the {P.path_ret} channel was over capacity)" if dropped else "")
    if r["lost_unknown"]:
        row("lost, direction unknown", f"{r['lost_unknown']:>9,}", f"   (the {R}'s last report did not arrive or was incomplete)")
    row("damaged / duplicated / out of order / unexpected", "",
        f"  {r['damaged']} / {r['duplicated']} / {r['out_of_order']} / {r['unexpected']}"
        f"   (at the {R}: damaged {r[f'damaged_at_{R}']}, repeated {r[f'repeated_at_{R}']})")
    row("round trip", f"p50 {ms(r['rtt_p50'])}, p95 {ms(r['rtt_p95'])}, max {ms(r['rtt_max'])}",
        (f"; first third of the run {ms(r['rtt_first_third'])}, last third {ms(r['rtt_last_third'])}" if r["rtt_first_third"] is not None else "")
        + (f"   (to the {R}'s next receipt)" if P.echo == "receipt" else ""))
    row(f"{O} packet rate", f"{r['achieved_pps']:,.0f} per second achieved of {r['pps']:,.0f} set",
        f" ({r[f'late_pct_{O}']:.1f} % sent late)")
    for end in (O, R):
        peak, size, drops = r[f"rxq_peak_{end}"], r[f"rxq_size_{end}"], r[f"kernel_drops_{end}"]
        if peak is not None and size:
            row(f"receive queue, {end}", f"peak {pct(peak, size):.0f} % of {size / 1e6:.1f} MB; "
                f"the kernel discarded {drops if drops is not None else '?'} packets for lack of room")
    if r["throttled_s"] > 0.05 * r["seconds"]:
        log(f"  NOTE: for {r['throttled_s']:.1f} s the {O} could not accept the offered load (the {P.path_out} channel was full)")
    log(f"  the counters below cover the {r['seconds']:g} s measurement period at both ends"
        + ("" if r["far_end_windowed"] else
           f" -- except at the {R}, whose figures cover the whole step: it did not report the period's start or end marker "
           f"(every copy was lost, or it runs an older network_tests.py)"))
    for end in (O, R):
        row(f"link, {end}", fmt_link(r[f"link_{end}"], r[f"late_pct_{end}"]))
    for end in (O, R):
        if r[f"alarms_{end}"]:
            row(f"alarms, {end}", ", ".join(f"{k} x{v}" for k, v in sorted(r[f"alarms_{end}"].items())))
    for end, path in ((O, P.path_out), (R, P.path_ret)):
        for name, (n_in, n_out, n_hit) in sorted(r[f"attacks_on_{end}_sends"].items()):
            log(f"  attack on {path} {name:9s}: {n_hit:,} of {n_in:,} packets affected ({pct(n_hit, n_in):.1f} %), {n_out:,} sent on")
    if r["lost_ranges"]:
        log("  lost records:")
        for lr in r["lost_ranges"][:12]:
            a, b = lr["from"], lr["to"]
            t0, t1 = lr["sent_at_s"]
            which = f"#{a}" if a == b else f"#{a}-#{b} ({b - a + 1})"
            lost_where = "direction unknown" if lr["where"] == "unknown" else lr["where"]
            log(f"    {which:<22s} sent at {t0:.2f}" + (f"-{t1:.2f}" if t1 != t0 else "") + f" s, lost {lost_where}")
        if len(r["lost_ranges"]) > 12:
            log(f"    ... and {len(r['lost_ranges']) - 12} more ranges (see --json for all)")
    if r["damaged_seqs"]:
        log(f"  DAMAGED records returned: {', '.join('#' + str(s_) for s_ in r['damaged_seqs'])}")


def judge(P, results, responder_rc):
    """-> (status, [reasons]).  ERROR > FAIL > WARN > PASS."""
    errors, fails, warns, hint = [], [], [], False
    for r in results:
        tag = f"step {r['step']} ({r['pps']:,.0f} pkt/s): " if len(P.steps) > 1 else ""
        if r["error"]:
            if P.test == "scale" and r["step"] > 1 and not r["came_up"] and "did not come up" in r["error"]:
                warns.append(f"{tag}{r['error']}; scaling stopped there")
            else:
                errors.append(tag + r["error"])
            continue
        if r["integrity"]:
            parts = [f"{r[k]} {name}" for k, name in (("damaged", "damaged"), ("duplicated", "duplicated"), ("out_of_order", "out of order"),
                                                     ("unexpected", "never sent"), (f"damaged_at_{P.R}", f"damaged on arrival at the {P.R}"),
                                                     (f"repeated_at_{P.R}", f"delivered twice to the {P.R}")) if r[k]]
            fails.append(f"{tag}data integrity violated: {', '.join(parts)}")
        if r["lost"]:
            first = r["lost_ranges"][0]
            msg = (f"{tag}{r['lost']:,} of {r['sent']:,} records lost ({r['loss_pct']:.3f} %): "
                   f"{r[f'lost_{P.O}_to_{P.R}']:,} {P.path_out}, {r[f'lost_{P.R}_to_{P.O}']:,} {P.path_ret}"
                   + (f", {r['lost_unknown']:,} direction unknown" if r["lost_unknown"] else "")
                   + f"; first at {first['sent_at_s'][0]:.2f} s")
            if P.test != "scale":
                (fails if P.max_loss is not None and r["loss_pct"] > P.max_loss else warns).append(
                    msg + ("" if P.max_loss is not None else " (no --max-loss set: loss under attack is reported, not failed)"))
            elif not r["problems"]:
                # The scale test steps past what the hosts can carry, and a step where one could not keep
                # up is reported not sustained, its loss put down to that host.  At a step both hosts
                # held, records lost were lost by the link or the network: judged as in the echo test.
                over = r["loss_pct"] > P.max_loss
                (fails if over else warns).append(msg + " at a rate both hosts held"
                                                  + (f", more than --max-loss ({P.max_loss:g} %)" if over else ""))
        if P.test != "scale":
            warns.extend(tag + p_ for p_ in r["problems"])
            if r["problems"]:
                hint = True
            if r["throttled_s"] > 0.05 * r["seconds"]:
                warns.append(f"{tag}the offered load did not fit the channel for {r['throttled_s']:.1f} s")
            for end in (P.O, P.R):
                alarms = r[f"alarms_{end}"]
                if alarms and (alarms.get("stall") or alarms.get("delay")):
                    warns.append(f"{tag}the {end} raised " + ", ".join(f"{v} {k} alarm(s)" for k, v in sorted(alarms.items()) if k != "loss"))
        if r["interrupted"]:
            warns.append(f"{tag}interrupted before the full period had run")
        if r.get("end_confirmed") is False and r is not results[-1]:
            warns.append(f"{tag}the {P.R} did not confirm the end of this step, so it may still have been serving it "
                         f"when the next step began")
        if r[f"link_{P.R}"] is None:
            warns.append(f"{tag}no report from the {P.R} reached the {P.O}")
    if not results:
        errors.append("nothing was measured")
    if responder_rc not in (None, 0):
        errors.append(f"the {P.R} process this test started ended with an error (exit code {responder_rc})")
    if P.test == "scale" and results and not any(r.get("sustained") for r in results if not r["error"]):
        warns.append("no step was sustained: start lower (--pps-start / --pps-list)")
    if hint:
        warns.append("to find the rate these hosts can hold, run the scale test "
                     f"(for example: scale --duration 60 --seed 1 --pps-list 500,1000,1500,2000), then pass it as --{P.O}-pps")
    status = "ERROR" if errors else "FAIL" if fails else "WARN" if warns else "PASS"
    return status, errors + fails + warns


def print_scale_table(P, results, log):
    log(f"  {P.path_out} channel, stepped:")
    log("  target/s  achieved/s  late %   offered  delivered   lost records  round trip p95  lost blocks  result")
    best = None
    for r in results:
        if r["error"]:
            log(f"  {r['pps']:>8,.0f}  -- {r['error']}")
            continue
        lb = r[f"link_{P.O}"]["lost_blocks"] + (r[f"link_{P.R}"]["lost_blocks"] if r[f"link_{P.R}"] else 0)
        log(f"  {r['pps']:>8,.0f}  {r['achieved_pps']:>10,.0f}  {r[f'late_pct_{P.O}']:>6.1f}  {r['offered_mbps']:>6.2f} Mb  {r['delivered_mbps']:>6.2f} Mb  "
            f"{r['lost']:>6,} ({r['loss_pct']:.2f} %)  {ms(r['rtt_p95']):>14s}  {lb:>11,}  {'sustained' if r['sustained'] else 'NOT sustained'}")
        if r["sustained"]:
            best = r
    if best:
        out, _ = P.out_ret(best["pps"])
        log(f"  -> highest sustained rate {P.path_out}: {best['pps']:,.0f} packets/s of {out.packet_size:,} B = "
            f"{out.packet_size * 8 * best['pps'] / 1e6:.1f} Mbit/s on the wire, {best['delivered_mbps']:.2f} Mbit/s of data delivered")
    log(f"  (sustained = at least 97 % of the target rate, at most {P.max_late:g} % of packets late, at most {P.max_loss:g} % of records lost, "
        f"nothing damaged,\n   receive queues below {QUEUE_WARN:.0%} with nothing discarded, and a round trip that does not keep growing)")
    for r in results:
        for p_ in (r.get("problems") or []):
            log(f"  {r['pps']:>8,.0f}: {p_}")


# ============================================================================================
# Roles
# ============================================================================================
def run_origin(P, keys, log):
    payloads = Payloads(P.seed, P.size_lo, P.size_hi)
    results = []
    for idx, pps in enumerate(P.steps):
        if len(P.steps) > 1:
            log(f"--- step {idx + 1}/{len(P.steps)}: {pps:,.0f} packets/s for {P.step_time:g} s")
        r = origin_step(P, keys, payloads, idx, pps, log)
        results.append(r)
        if r["error"]:
            log(f"  ERROR: {r['error']}", always=True)
            break
        if len(P.steps) > 1:
            log(f"  -> {r['returned']:,} of {r['sent']:,} records confirmed, {r['lost']:,} lost, {P.O} late {r[f'late_pct_{P.O}']:.1f} %, "
                f"{'sustained' if r['sustained'] else 'NOT sustained'}")
        if r["interrupted"]:
            break
        time.sleep(0.5)                                 # let the responder close before the next step opens
    return results


def free_udp_ports(n):
    socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="attacks:\n" + "\n".join(f"  {k:10s}{v}" for k, v in ATTACK_HELP.items()))
    ap.add_argument("test", choices=["echo", "scale", "attack"])
    g = ap.add_argument_group("every test")
    g.add_argument("--duration", type=float, required=True, metavar="SECONDS", help="how long to measure (scale: in total, shared equally between the steps)")
    g.add_argument("--seed", type=int, required=True, help="fixes record contents and sizes and every random decision of the attacks")
    g.add_argument("--mode", choices=list(L.EXCHANGES), default=L.DEFAULT_MODE,
                   help="key exchange (default: pq; classical is deprecated and switched off)")
    g.add_argument("--secret", help="passphrase both ends derive their keys from (default: the built-in demo passphrase)")
    g.add_argument("--record-size", default="1000", metavar="BYTES|LO-HI", help="size of each record, or a range to draw sizes from (default: 1000)")
    g.add_argument("--echo", choices=["full", "receipt"], help="full: the end that returns the records sends back each record's data (default for echo and attack). "
                   "receipt: it sends back only which records arrived, so the origin's channel can be loaded beyond what the return channel carries (default for scale)")
    g.add_argument("--load-fraction", type=float, metavar="F", help="offered load as a fraction of what the channel can carry (default: 0.6 with full echo, 0.8 with receipts)")
    g.add_argument("--load-mbps", type=float, metavar="MBIT", help="offered load in Mbit/s of record data (overrides --load-fraction)")
    g.add_argument("--max-loss", type=float, metavar="PCT", help="percent of records that may be lost before the result is FAIL "
                   "(default: 0 for echo; unset for attack, where loss is reported as a warning; 0.1 per step for scale)")
    g.add_argument("--max-late", type=float, default=10.0, metavar="PCT", help="percent of packets a sender may send late before it is flagged (default: 10)")
    g.add_argument("--progress", type=float, default=2.0, metavar="SECONDS", help="interval between progress lines (default: 2)")
    g.add_argument("--json", metavar="FILE", help="also write the full results to FILE as JSON")
    g.add_argument("--strict", action="store_true", help="exit with code 1 on WARN as well as on FAIL")
    g.add_argument("--quiet", action="store_true", help="print only the result")
    c = ap.add_argument_group("the channel")
    c.add_argument("--origin-role", choices=["external", "enclave"], default="external",
                   help="which end sends the numbered records and keeps the books; the other end returns them. "
                        "Default external: records go external -> enclave (forward channel) and come back enclave -> external")
    c.add_argument("--external-pps", type=float, metavar="N", help="packets per second the external sends (forward channel; default: preset, 2,000)")
    c.add_argument("--external-size", type=int, metavar="BYTES", help="size of the packets the external sends (default: preset, 1,024)")
    c.add_argument("--enclave-pps", type=float, metavar="N", help="packets per second the enclave sends (backward channel; default: preset, 500)")
    c.add_argument("--enclave-size", type=int, metavar="BYTES", help="size of the packets the enclave sends (default: preset, 256)")
    s = ap.add_argument_group("scale")
    s.add_argument("--pps-list", metavar="A,B,C", help="packet rates to step through, for the channel the origin sends on (external -> enclave by default)")
    s.add_argument("--pps-start", type=float, default=1000, help="first rate (default: 1000)")
    s.add_argument("--pps-end", type=float, default=8000, help="last rate (default: 8000)")
    s.add_argument("--steps", type=int, default=4, help="number of steps from --pps-start to --pps-end, evenly spaced by ratio (default: 4)")
    k = ap.add_argument_group("attack")
    k.add_argument("--attacks", default="", metavar="A,B,...|all", help="which attacks to inject (see the list below)")
    k.add_argument("--attack-rate", type=float, default=0.05, metavar="P", help="probability per packet, for each attack (default: 0.05)")
    k.add_argument("--attack-window", type=int, default=8, metavar="N", help="packets: how far reorder displaces a packet, and the length of a burst (default: 8)")
    k.add_argument("--attack-ms", type=float, default=40.0, metavar="MS", help="how long delay holds a packet (default: 40)")
    k.add_argument("--attack-on", choices=["external", "enclave", "both"], default="both",
                   help="whose outgoing packets are attacked: the external's (external -> enclave), the enclave's (enclave -> external), or both (default)")
    n = ap.add_argument_group("where to run")
    n.add_argument("--role", choices=["local", "external", "enclave"], default="local",
                   help="local: both ends on this host, as two processes over loopback (default). "
                        "external / enclave: which end this host runs, in a two-host test")
    n.add_argument("--peer", metavar="HOST:PORT", help="the other end's address (two-host tests)")
    n.add_argument("--listen", type=int, metavar="PORT", help="local UDP port (default: the same number as the peer's)")
    n.add_argument("--bind", default="0.0.0.0", help="local interface (default: 0.0.0.0)")
    n.add_argument("--connect-timeout", type=float, default=15.0, metavar="SECONDS", help="how long the origin (the external by default) waits for the link to come up (default: 15)")
    n.add_argument("--drain", type=float, default=4.0, metavar="SECONDS", help="how long to wait at the end for records still in flight (default: 4)")
    t = ap.add_argument_group("checking the tester")
    t.add_argument("--fault", choices=["none", "corrupt", "duplicate", "reorder", "drop"], default="none",
                   help="make the end that returns the records (the enclave by default) deliberately damage what it returns, "
                        "to confirm that this tool reports it (full echo only)")
    t.add_argument("--fault-every", type=int, default=50, metavar="N", help="apply --fault to every Nth returned record (default: 50)")
    ap.add_argument("--child", action="store_true", help=argparse.SUPPRESS)     # the second process that --role local starts
    a = ap.parse_args(argv)
    if L.classical_mode_off(a.mode):
        ap.error("--mode classical: " + L.classical_mode_off(a.mode))

    P = Params(a)
    errs = P.check()
    if errs:
        ap.error("; ".join(errs))
    log = Log(P.role, P.quiet)
    try:
        keys = Keys(P)
        for pps in P.steps:
            P.configs(pps)
    except SystemExit as e:
        msg = str(e)
        if P.mode == "pq" and "kyber" in msg:
            msg = ("--mode pq needs the kyber-py package on BOTH hosts (pip install kyber-py): both ends derive their "
                   "quantum-safe identity keys from the passphrase (the --secret, or the built-in demo passphrase), and "
                   "only kyber-py can do that reproducibly.")
        print(f"ERROR: {msg}", flush=True)
        return 2
    except ValueError as e:
        print(f"ERROR: {e}", flush=True)
        return 2

    # Ctrl-C ends the current step cleanly, so what was measured so far is still reported.  The
    # responder that a local run starts ignores it: the origin tells it when to stop, so records
    # still in flight when Ctrl-C is pressed are returned rather than reported as lost.
    signal.signal(signal.SIGINT, signal.SIG_IGN if a.child else (lambda *_: INTERRUPTED.set()))

    child = child_log = None
    if P.role == "local":
        origin_port, responder_port = free_udp_ports(2)
        child_log = tempfile.NamedTemporaryFile("w+", prefix="network_tests_responder_", suffix=".log", delete=False)
        cmd = [sys.executable, os.path.abspath(sys.argv[0])] + (argv if argv is not None else sys.argv[1:]) + \
              ["--role", P.R, "--child", "--peer", f"127.0.0.1:{origin_port}", "--listen", str(responder_port),
               "--bind", "127.0.0.1"]
        child = subprocess.Popen(cmd, stdout=child_log, stderr=subprocess.STDOUT)
        P.peer, P.listen, P.bind = ("127.0.0.1", responder_port), origin_port, "127.0.0.1"
    elif P.listen is None:
        P.listen = P.peer[1]

    if P.role == "responder":
        return run_responder(P, keys, log)

    print_header(P, log)
    results, crashed = [], None
    try:
        results = run_origin(P, keys, log)
    except Exception as e:                              # a bug in the test itself: say so plainly
        import traceback
        crashed = f"{type(e).__name__}: {e}"
        traceback.print_exc()

    responder_rc = None
    if child is not None:
        gave_up = crashed or not results or results[-1]["error"] or results[-1]["interrupted"]
        try:
            responder_rc = child.wait(timeout=1 if gave_up else 10)
        except subprocess.TimeoutExpired:
            child.kill(); child.wait()
            responder_rc = None if gave_up else -9      # it should have ended by itself after a clean run
        child_log.seek(0)
        child_out = child_log.read().strip()
        child_log.close()
        os.unlink(child_log.name)

    status, reasons = judge(P, results, responder_rc)
    if crashed:
        status, reasons = "ERROR", [f"the test crashed: {crashed}"] + reasons
    log("", always=True)
    log(f"RESULT -- {P.test}, seed {P.seed}, {P.mode}", always=True)
    measured = [r for r in results if not r["error"]]
    if P.test == "scale":
        print_scale_table(P, results, Log(P.role))
    for r in measured if P.test != "scale" else [r for r in measured if r["integrity"] or (r["lost"] and not P.quiet)]:
        if P.test == "scale":
            log(f"  step {r['step']} ({r['pps']:,.0f} packets/s) in detail:", always=True)
        print_step(P, r, Log(P.role))
    if child is not None and (responder_rc not in (0, None) or status == "ERROR") and child_out:
        log(f"  output of the {P.R} process:", always=True)
        for line in child_out.splitlines()[-12:]:
            log("    " + line, always=True)
    log(f"VERDICT: {status}", always=True)
    for reason in reasons:
        log(f"  - {reason}", always=True)
    if P.json:
        with open(P.json, "w") as f:
            json.dump({"verdict": status, "reasons": reasons, "test": P.test, "seed": P.seed, "mode": P.mode,
                       "duration": P.duration, "steps": results, "command": sys.argv}, f, indent=1, default=str)
        log(f"  full results written to {P.json}", always=True)
    return {"PASS": 0, "WARN": 1 if P.strict else 0, "FAIL": 1, "ERROR": 2}[status]


if __name__ == "__main__":
    sys.exit(main())
