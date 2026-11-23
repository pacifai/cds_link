"""
common.py - shared utilities for side-channel capacity measurement.

Pure stdlib. Core pieces:
  * mixed-radix block coder  -> arbitrary alphabets (any M, any field widths),
    one carrier per block so symbol errors stay local (graceful BER curve).
  * capacity math            -> M-ary symmetric channel + per-bit BSC.
  * dimension spec           -> the single source of truth for which covert
    dimensions a run uses and in what order (client and server both build it
    from the same config, so encode/decode orderings always match).
"""
from __future__ import annotations
import math
import random
import secrets
import time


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
    fully-random error rate p=(M-1)/M.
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
def score_dimension(dim: dict, sent_col: list, recv_col: list) -> dict:
    """Per-dimension error + capacity (bits/carrier) from aligned digit columns."""
    kind, param = dim["model"]
    n = min(len(sent_col), len(recv_col))
    if kind == "mary":
        errs = sum(1 for i in range(n) if sent_col[i] != recv_col[i])
        ser = errs / n if n else 1.0
        cap = capacity_mary(param, ser)
        raw = math.log2(param)
        return {"name": dim["name"], "raw_bits": raw, "err": ser,
                "err_label": "SER", "cap_bits": cap}
    else:  # 'bits'
        width = param
        bit_errs = 0              # every bit not delivered correctly, an erased carrier's included
        received, received_errs = 0, 0
        for i in range(n):
            if recv_col[i] >= 0:
                x = (int(sent_col[i]) ^ int(recv_col[i])) & ((1 << width) - 1)
                received += 1
                received_errs += bin(x).count("1")
                bit_errs += bin(x).count("1")
            else:
                bit_errs += width
        ber = bit_errs / (n * width) if n else 1.0
        # An erased carrier is an erasure, not a bit flip: it carries nothing.  Scoring it as
        # all bits wrong and applying the symmetric 1 - H2(p) would credit a channel that loses
        # everything with full capacity.  So: binary symmetric channel over the received carriers,
        # scaled by the fraction received.
        if received:
            cap = (received / n) * capacity_bits(width, received_errs / (received * width))
        else:
            cap = 0.0
        return {"name": dim["name"], "raw_bits": float(width), "err": ber,
                "err_label": "BER", "cap_bits": cap}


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
