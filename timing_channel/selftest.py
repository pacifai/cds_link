"""
selftest.py - offline checks for the pure (no-I/O, no-scapy) logic:
mixed-radix coder round-trip, dimension/group resolution, and per-dimension
scoring. Run: python3 selftest.py
"""
from __future__ import annotations
import random

import common


def check(name, cond):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")
    if not cond:
        raise SystemExit(f"FAILED: {name}")


def test_coder_roundtrip():
    print("mixed-radix coder round-trip (arbitrary radices):")
    rng = random.Random(1)
    radix_sets = [
        [2], [3], [5], [6], [7], [16], [17],            # single timing alphabet, any M
        [6, 1024],                                       # udp: timing + length
        [4, 1 << 16, 1 << 32, 1 << 16, 1 << 6],          # tcp: timing + 4 fields
        [3, 1 << 16, 2, 2, 2],                           # odd M + behaviours
    ]
    for radices in radix_sets:
        for _ in range(20):
            nbits = rng.randint(1, 600)
            bits = [rng.randint(0, 1) for _ in range(nbits)]
            carriers = common.encode_mixed_radix(bits, radices)
            back = common.decode_mixed_radix(carriers, radices, nbits)
            check(f"radices={radices} nbits={nbits}", back == bits)
            # every digit is in range for its radix
            ok = all(0 <= d < r for c in carriers for d, r in zip(c, radices))
            check(f"radices={radices} digits in range", ok)


def test_error_locality():
    print("error locality (one corrupted carrier damages only its own bits):")
    radices = [6, 1 << 16]            # ~18 bits/carrier
    b = common.bits_per_carrier(radices)
    rng = random.Random(2)
    bits = [rng.randint(0, 1) for _ in range(b * 10)]
    carriers = common.encode_mixed_radix(bits, radices)
    corrupt = [list(c) for c in carriers]
    corrupt[4] = [(corrupt[4][0] + 1) % 6, corrupt[4][1]]   # flip one timing digit
    back = common.decode_mixed_radix([tuple(c) for c in corrupt], radices, len(bits))
    diffs = sum(1 for i in range(len(bits)) if bits[i] != back[i])
    # a single timing-symbol error can only touch the bits of carrier #4
    check(f"<= {b} bit errors from one bad carrier (got {diffs})", 0 < diffs <= b)


def test_dimensions_and_groups():
    print("dimension building + group toggles:")
    # frag drops ipid
    d = common.build_dimensions("tcp", 4, 1, ["timing", "ipid", "frag"])
    names = [x["name"] for x in d]
    check("frag disables ipid", "ipid" not in names and "frag" in names)

    # header-field on/off via resolve_enabled
    en_off, _ = common.resolve_enabled("udp", True, "none", None)
    check("udp --no-header-fields -> timing only", en_off == ["timing"])
    en_on, _ = common.resolve_enabled("udp", True, "all", None)
    check("udp --use-header-fields -> timing+length", en_on == ["timing", "length"])
    en_tcp, _ = common.resolve_enabled("tcp", True, "all", "rst")
    check("tcp all fields + rst",
          en_tcp == ["timing", "ipid", "seq", "window", "urg", "dscp", "rst"])
    # unknown tokens warn
    _, warns = common.resolve_enabled("udp", True, "ipid", None)   # ipid is tcp-only
    check("udp ipid request warns (not available)", len(warns) >= 1)
    # no dims -> warning
    en_none, warns2 = common.resolve_enabled("udp", False, "none", "none")
    check("nothing enabled warns", en_none == [] and len(warns2) >= 1)


def test_scoring():
    print("per-dimension scoring:")
    # perfect timing column -> SER 0, capacity log2(M)
    dim = {"name": "timing", "radix": 8, "model": ("mary", 8)}
    col = [i % 8 for i in range(100)]
    s = common.score_dimension(dim, col, list(col))
    check("perfect M=8 timing -> SER 0, cap 3", s["err"] == 0.0 and abs(s["cap_bits"] - 3.0) < 1e-9)
    # fully random errors over a bit-field -> ~0 capacity
    dimf = {"name": "ipid", "radix": 1 << 16, "model": ("bits", 16)}
    rng = random.Random(3)
    sent = [rng.randint(0, 65535) for _ in range(500)]
    recv = [rng.randint(0, 65535) for _ in range(500)]   # uncorrelated
    sf = common.score_dimension(dimf, sent, recv)
    check("random 16-bit field -> BER ~0.5, cap ~0",
          0.4 < sf["err"] < 0.6 and sf["cap_bits"] < 2.0)
    # erasures (-1) count as all-bits-wrong for a field
    se = common.score_dimension(dimf, [0] * 10, [-1] * 10)
    check("erased field column -> BER 1.0", abs(se["err"] - 1.0) < 1e-9)
    # ... but an erasure carries nothing: a fully erased field has no capacity, and capacity
    # falls as loss rises (an erasure is not a bit flip, so 1 - H2 must not credit it)
    check("erased field column -> cap 0", se["cap_bits"] == 0.0)
    caps = []
    for lost in (0, 3, 5, 7, 9, 10):
        recv_l = [-1 if i < lost else 0 for i in range(10)]
        caps.append(common.score_dimension(dimf, [0] * 10, recv_l)["cap_bits"])
    check("field capacity falls with loss: 16 bits x fraction received",
          all(abs(c - 16 * (10 - l) / 10) < 1e-9 for c, l in zip(caps, (0, 3, 5, 7, 9, 10))))


if __name__ == "__main__":
    test_coder_roundtrip()
    test_error_locality()
    test_dimensions_and_groups()
    test_scoring()
    print("\nALL SELFTESTS PASSED")
