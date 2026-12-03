"""
common.py - shared utilities for side-channel capacity measurement.

Pure stdlib. Core pieces:
  * mixed-radix block coder  -> arbitrary alphabets (any M, any field widths),
    one carrier per block so symbol errors stay local (graceful BER curve).
  * capacity math            -> the measured channel's capacity (Blahut-Arimoto
    on the confusion matrix), the M-ary symmetric channel, per-bit BSCs.
  * dimension spec           -> the single source of truth for which covert
    dimensions a run uses and in what order (client and server both build it
    from the same config, so encode/decode orderings always match).
"""
from __future__ import annotations
import collections
import math
import random
import secrets
import time

# The carrier index: 2 bytes in a UDP datagram, the TCP source port in tcp mode, where 0 is the
# start marker.  A run of more carriers than this would reuse indices, so none is started.
MAX_CARRIERS = 0xFFFF


def check_carrier_count(n_carriers: int) -> None:
    """Refuse a run the carrier index cannot number, before anything is sent."""
    if n_carriers > MAX_CARRIERS:
        raise ValueError(f"this run needs {n_carriers:,} carriers, more than the {MAX_CARRIERS:,} the "
                         f"2-byte carrier index can number: use a smaller --payload-bytes, or more bits per carrier")


# --------------------------------------------------------------------------- #
# Precise timing
# --------------------------------------------------------------------------- #
def sleep_until(t_target: float) -> None:
    """Block until perf_counter() >= t_target (hybrid sleep + busy-wait)."""
    while True:
        remaining = t_target - time.perf_counter()
        if remaining <= 0:
            return
        if remaining > 0.0015:
            time.sleep(remaining - 0.0012)


def classify_ipd(ipd: float, M: int, unit: float) -> int:
    """Map an inter-packet delay to the nearest of M evenly-spaced centers.

    Symbol s in 0..M-1 is sent as a gap of (s+1)*unit, so nearest =
    round(ipd/unit) - 1, clamped.
    """
    s = int(round(ipd / unit)) - 1
    if s < 0:
        return 0
    if s > M - 1:
        return M - 1
    return s


# --------------------------------------------------------------------------- #
# Payload
# --------------------------------------------------------------------------- #
def generate_payload(n_bytes: int, path: str | None = None,
                     seed: int | None = None) -> bytes:
    if seed is None:
        data = secrets.token_bytes(n_bytes)
    else:
        rng = random.Random(seed)
        data = bytes(rng.getrandbits(8) for _ in range(n_bytes))
    if path:
        with open(path, "wb") as fh:
            fh.write(data)
    return data


def bytes_to_bits(data: bytes) -> list[int]:
    out: list[int] = []
    for byte in data:
        for i in range(7, -1, -1):
            out.append((byte >> i) & 1)
    return out


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    n = len(bits) - (len(bits) % 8)
    for i in range(0, n, 8):
        b = 0
        for j in range(8):
            b = (b << 1) | (bits[i + j] & 1)
        out.append(b)
    return bytes(out)


# --------------------------------------------------------------------------- #
# Mixed-radix block coder
# --------------------------------------------------------------------------- #
# Each carrier (packet/datagram) is one block. Its radices are the per-dimension
# alphabet sizes, e.g. [M, 2^16, 2^32] for timing + IP-ID + TCP-seq. A carrier
# holds b = floor(log2(prod(radices))) whole bits. Blocks are independent, so a
# corrupted field damages only that carrier's b bits -- keeping measured BER a
# smooth function of channel quality instead of avalanching the whole message
# (as positional whole-message radix coding would).

def bits_per_carrier(radices: list[int]) -> int:
    prod = 1
    for r in radices:
        prod *= r
    return prod.bit_length() - 1          # floor(log2(prod))


def encode_mixed_radix(bits: list[int], radices: list[int]) -> list:
    """Pack a bitstream into per-carrier digit tuples (one tuple per carrier)."""
    b = bits_per_carrier(radices)
    if b < 1:
        raise ValueError("radices yield < 1 bit per carrier")
    pad = (-len(bits)) % b
    padded = list(bits) + [0] * pad
    carriers = []
    for i in range(0, len(padded), b):
        v = 0
        for bit in padded[i:i + b]:       # MSB-first within the block
            v = (v << 1) | (bit & 1)
        digits = []
        for r in radices:                 # least-significant dimension first
            digits.append(v % r)
            v //= r
        carriers.append(tuple(digits))
    return carriers


def decode_mixed_radix(carriers: list, radices: list[int], n_bits: int) -> list[int]:
    """Inverse of encode_mixed_radix. Out-of-range / -1 (erasure) digits -> 0."""
    b = bits_per_carrier(radices)
    bits: list[int] = []
    for digits in carriers:
        v = 0
        for digit, r in zip(reversed(list(digits)), reversed(radices)):
            d = digit if (digit is not None and digit >= 0) else 0
            v = v * r + (d % r)
        for j in range(b - 1, -1, -1):
            bits.append((v >> j) & 1)
    return bits[:n_bits]


# --------------------------------------------------------------------------- #
# Capacity math
# --------------------------------------------------------------------------- #
def binary_entropy(p: float) -> float:
    if p <= 0.0 or p >= 1.0:
        return 0.0
    return -p * math.log2(p) - (1 - p) * math.log2(1 - p)


def capacity_mary(M: int, p_symbol_error: float) -> float:
    """Capacity (bits/symbol) of an M-ary symmetric channel.

    Errors assumed uniform over the other M-1 symbols:
        C = log2(M) - H2(p) - p*log2(M-1)
    Reduces to the BSC 1-H2(p) at M=2; equals log2(M) at p=0 and 0 at the
    fully-random error rate p=(M-1)/M.  Of all channels with that symbol-error
    rate under a uniform input it is the worst (Fano's inequality): a channel
    whose errors have structure (sizes rounded, gaps off by one) carries more,
    which is what capacity_measured() finds.
    """
    if M < 2:
        return 0.0
    p = min(max(p_symbol_error, 0.0), (M - 1) / M)
    if p <= 0.0:
        return math.log2(M)
    return math.log2(M) - binary_entropy(p) - p * math.log2(M - 1)


def capacity_bits(width: int, p_bit_error: float) -> float:
    """Capacity (bits/symbol) of a `width`-bit field as width parallel BSCs."""
    return width * (1.0 - binary_entropy(p_bit_error))


def blahut_arimoto(rows: dict, tol: float = 1e-3, max_iter: int = 2000) -> float:
    """Capacity in bits of the discrete memoryless channel whose input x has the output
    distribution rows[x] ({output: probability}), by the Blahut-Arimoto iteration.  Every step
    brackets the capacity: it lies between log2(sum_x p(x) 2^D(x)) and max_x D(x), D(x) the
    divergence of row x from the output distribution p induces.  The least upper end seen is
    returned, once the bracket is narrower than tol or after max_iter steps, so the figure is never
    below the capacity of `rows`."""
    xs = list(rows)
    if len(xs) < 2:
        return 0.0
    index: dict = {}
    w_rows = [[(index.setdefault(y, len(index)), w) for y, w in rows[x].items() if w > 0] for x in xs]
    neg_h = [sum(w * math.log2(w) for _, w in r) for r in w_rows]      # -H(Y | X = x)
    p = [1.0 / len(xs)] * len(xs)
    upper = math.log2(len(xs))
    for _ in range(max_iter):
        q = [0.0] * len(index)
        for px, r in zip(p, w_rows):
            for j, w in r:
                q[j] += px * w
        log_q = [math.log2(v) if v > 0 else -1074.0 for v in q]
        d = [nh - sum(w * log_q[j] for j, w in r) for nh, r in zip(neg_h, w_rows)]
        upper = min(upper, max(d))
        z = [px * 2.0 ** min(dx, 1000.0) for px, dx in zip(p, d)]
        total = sum(z)
        if upper - math.log2(total) < tol:
            break
        p = [v / total for v in z]
    return max(upper, 0.0)


def channel_rows(sent_col: list, recv_col: list) -> dict:
    """The measured channel: for each symbol sent, the frequencies of what was received for it.
    An erased carrier (-1, None) is an output of its own: an erasure carries information only if
    some symbols are erased more often than others."""
    counts: dict = collections.defaultdict(collections.Counter)
    for x, y in zip(sent_col, recv_col):
        counts[x][-1 if y is None or y < 0 else y] += 1
    return {x: {y: c / sum(ys.values()) for y, c in ys.items()} for x, ys in counts.items()}


def capacity_measured(sent_col: list, recv_col: list, seed: int = 0) -> tuple:
    """(capacity, chance) in bits per carrier of the channel a run measured: the Blahut-Arimoto
    capacity of its confusion matrix, the frequencies of what was received for each symbol sent.

    The capacity of frequencies from a finite run errs upward: a few carriers per symbol read
    chance agreement as structure, so a channel that carries nothing measures as carrying some.
    `chance` is the size of that error: the same figure for the received column shuffled against
    the sent one (fixed seed), which keeps the alphabet and the number of carriers and destroys
    whatever the channel carried.  The capacity is not reduced by it: as a leak figure it errs on
    the high side."""
    n = min(len(sent_col), len(recv_col))
    sent, recv = list(sent_col[:n]), list(recv_col[:n])
    cap = blahut_arimoto(channel_rows(sent, recv))
    shuffled = list(recv)
    random.Random(seed).shuffle(shuffled)
    chance = blahut_arimoto(channel_rows(sent, shuffled))
    return cap, chance


# A run too short for its alphabet cannot show a channel's structure: the confusion matrix of n
# carriers has at most n distinct values in it, so its capacity cannot exceed log2 of those, and a
# padded size or a jittered gap looks no different from noise.  Such a run measures nothing about
# the channel above that, and the figure for the dimension is log2(M), the most it could carry.
CARRIERS_PER_VALUE = 10           # fewer carriers than this per distinct value: the run is short
SHORT_MARGIN = 0.25               # bits: an estimate this close to log2(values) is at the ceiling


def run_too_short(sent_col: list, recv_col: list, measured: float, M: int) -> bool:
    """True when the measured capacity sits at the ceiling the run's own size puts on it: within
    SHORT_MARGIN of log2(k), k the fewer of the distinct values sent and received (k < M), with
    fewer than CARRIERS_PER_VALUE carriers per value."""
    n = min(len(sent_col), len(recv_col))
    if n == 0:
        return True
    k = min(len(set(sent_col[:n])), len({-1 if y is None or y < 0 else y for y in recv_col[:n]}))
    return k < M and n < CARRIERS_PER_VALUE * k and measured >= math.log2(k) - SHORT_MARGIN


def capacity_bitwise(width: int, sent_col: list, recv_col: list) -> float:
    """Capacity (bits/carrier) of a `width`-bit field as `width` binary symmetric channels, each
    bit position with its own measured error rate, over the carriers received and scaled by the
    fraction received (an erased carrier is an erasure, not `width` bit flips).  Bits that a path
    rewrites cost only themselves: a field whose top half survives scores half its width, where one
    error rate for the whole field would score it near zero.  The finite-run error is upward, as
    for capacity_measured (1 - H2 of a measured rate exceeds it on average)."""
    n = min(len(sent_col), len(recv_col))
    flips, received = [0] * width, 0
    for x, y in zip(sent_col[:n], recv_col[:n]):
        if y is None or y < 0:
            continue
        diff = (int(x) ^ int(y)) & ((1 << width) - 1)
        received += 1
        for b in range(width):
            flips[b] += (diff >> b) & 1
    if not received:
        return 0.0
    return (received / n) * sum(1.0 - binary_entropy(f / received) for f in flips)


# --------------------------------------------------------------------------- #
# Dimension spec -- the one place that defines dimensions, order, and models
# --------------------------------------------------------------------------- #
# model is ('mary', radix)  -> score by symbol-error rate (true symbol channels:
#                              timing, datagram length)
#          ('bits', width)  -> score by per-bit error rate (header bit-fields)

_UDP_ORDER = ["timing", "length"]
_TCP_ORDER = ["timing", "ipid", "seq", "window", "urg", "dscp", "rst", "retx", "frag"]


def build_dimensions(mode: str, M: int, length_radix: int,
                     enabled: list[str]) -> list:
    """Return the ordered list of active dimensions for a run.

    Each entry: {name, radix, model:(kind,param)}. frag is incompatible with the
    IP-ID storage channel (fragments of one carrier share an IP id used for
    grouping), so enabling frag drops ipid.
    """
    if mode == "udp":
        order = _UDP_ORDER
        radix = {"timing": M, "length": length_radix}
        model = {"timing": ("mary", M), "length": ("mary", length_radix)}
    elif mode == "tcp":
        order = _TCP_ORDER
        radix = {"timing": M, "ipid": 1 << 16, "seq": 1 << 32, "window": 1 << 16,
                 "urg": 1 << 16, "dscp": 1 << 6, "rst": 2, "retx": 2, "frag": 2}
        model = {"timing": ("mary", M), "ipid": ("bits", 16), "seq": ("bits", 32),
                 "window": ("bits", 16), "urg": ("bits", 16), "dscp": ("bits", 6),
                 "rst": ("bits", 1), "retx": ("bits", 1), "frag": ("bits", 1)}
    else:
        raise ValueError(f"unknown mode {mode!r}")

    enabled_set = set(enabled)
    if mode == "tcp" and "frag" in enabled_set:
        enabled_set.discard("ipid")

    return [{"name": n, "radix": radix[n], "model": model[n]}
            for n in order if n in enabled_set]


# --------------------------------------------------------------------------- #
# Scoring a run from sent vs received carrier digit-columns
# --------------------------------------------------------------------------- #
def score_dimension(dim: dict, sent_col: list, recv_col: list, seed: int = 0) -> dict:
    """Per-dimension error and capacity (bits/carrier) from aligned digit columns.

    cap_bits is an estimate of the capacity of the channel the run measured, made to err upward
    since it bounds a leak:
      mary  the capacity of the measured confusion matrix (capacity_measured), and never less than
            the M-ary symmetric channel at the measured symbol-error rate (capacity_mary, the least
            any channel with that error rate carries); log2(M) when the run is too short for the
            alphabet to show the channel (run_too_short).
      bits  each bit position a binary symmetric channel of its own (capacity_bitwise).
    chance_bits is the same estimate for the received column shuffled against the sent one: what
    the run would report for a channel that carries nothing, the size of the upward error.
    `short` marks a dimension scored as log2(M) because the run was too short."""
    kind, param = dim["model"]
    n = min(len(sent_col), len(recv_col))
    sent, recv = list(sent_col[:n]), list(recv_col[:n])
    if kind == "mary":
        errs = sum(1 for x, y in zip(sent, recv) if x != y)
        ser = errs / n if n else 1.0
        raw = math.log2(param)
        measured, chance = capacity_measured(sent, recv, seed) if n else (0.0, 0.0)
        cap = min(raw, max(measured, capacity_mary(param, ser)))
        short = cap < raw - 1e-9 and run_too_short(sent, recv, measured, param)
        if short:
            cap = raw
        return {"name": dim["name"], "raw_bits": raw, "err": ser, "err_label": "SER",
                "cap_bits": cap, "chance_bits": min(chance, raw), "short": short}
    else:  # 'bits'
        width = param
        bit_errs = 0              # every bit not delivered correctly, an erased carrier's included
        for x, y in zip(sent, recv):
            if y is None or y < 0:
                bit_errs += width
            else:
                bit_errs += bin((int(x) ^ int(y)) & ((1 << width) - 1)).count("1")
        ber = bit_errs / (n * width) if n else 1.0
        shuffled = list(recv)
        random.Random(seed).shuffle(shuffled)
        return {"name": dim["name"], "raw_bits": float(width), "err": ber, "err_label": "BER",
                "cap_bits": capacity_bitwise(width, sent, recv),
                "chance_bits": capacity_bitwise(width, sent, shuffled), "short": False}


# --------------------------------------------------------------------------- #
# Dimension categories -- let the CLI toggle whole groups (timing / header
# storage fields / behaviours) without hand-listing every dimension. This is
# the single source of truth for which dimension belongs to which group.
# --------------------------------------------------------------------------- #
TIMING_DIMS = ["timing"]

# "Header storage fields" = dimensions that hide data in a header/size *value*
# (as opposed to timing, a symbol channel, or behaviours, which are packet
# actions). This is exactly the set the --header-fields toggle turns on/off.
STORAGE_FIELD_DIMS = {
    "udp": ["length"],                                   # datagram-size channel
    "tcp": ["ipid", "seq", "window", "urg", "dscp"],     # IP/TCP header fields
}

BEHAVIOUR_DIMS = {
    "udp": [],                                           # need raw sockets; n/a here
    "tcp": ["rst", "retx", "frag"],
}


def _expand_group(arg, universe):
    """Resolve 'all' | 'none' | '' | comma-list against a universe of names.
    Returns (picked_in_universe_order, unknown_tokens)."""
    if arg is None:
        return [], []
    a = str(arg).strip().lower()
    if a in ("none", ""):
        return [], []
    if a == "all":
        return list(universe), []
    requested = [t.strip() for t in a.split(",") if t.strip()]
    picked = [n for n in universe if n in requested]        # keep canonical order
    unknown = [t for t in requested if t not in universe]
    return picked, unknown


def resolve_enabled(mode, use_timing, header_fields, behaviours):
    """Build the ordered 'enabled' dimension list from group toggles.

    header_fields / behaviours each accept 'all' | 'none' | comma-list | None.
    Returns (enabled, warnings). The enabled list is what build_dimensions()
    consumes, so turning header fields on/off here is all it takes.
    """
    warnings: list[str] = []
    enabled: list[str] = []
    if use_timing:
        enabled += list(TIMING_DIMS)

    hf, unknown = _expand_group(header_fields, STORAGE_FIELD_DIMS.get(mode, []))
    for u in unknown:
        warnings.append(f"header field {u!r} not available in {mode} mode; ignored")
    enabled += hf

    bh, unknown = _expand_group(behaviours, BEHAVIOUR_DIMS.get(mode, []))
    for u in unknown:
        warnings.append(f"behaviour {u!r} not available in {mode} mode; ignored")
    enabled += bh

    if not enabled:
        warnings.append("no dimensions enabled (nothing to transmit)")
    return enabled, warnings


# --------------------------------------------------------------------------- #
# Mitigation hints -- what normalizes/kills each dimension at an egress point.
# Used by the leak-contribution analysis to turn a ranking into a defense plan.
# --------------------------------------------------------------------------- #
MITIGATIONS = {
    "timing": "pace/shape egress (constant-rate pacing or added jitter) to blur inter-packet timing",
    "length": "normalize datagram sizes (pad to a fixed size or the MTU)",
    "ipid":   "rewrite/randomize the IP identification field at the boundary",
    "seq":    "terminate and re-proxy TCP so sequence numbers are reissued",
    "window": "normalize the advertised TCP window to policy values",
    "urg":    "strip the URG flag and zero the urgent pointer",
    "dscp":   "reset DSCP/TOS to a policy value at the boundary",
    "rst":    "filter/normalize anomalous RSTs with a stateful firewall",
    "retx":   "deduplicate retransmissions / enforce a real TCP state machine",
    "frag":   "reassemble IP fragments at the boundary before forwarding",
}
