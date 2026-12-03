"""
selftest.py - offline checks for the pure (no-I/O, no-scapy) logic:
mixed-radix coder round-trip, dimension/group resolution, per-dimension
scoring and the capacity estimates, the carrier-index limit; and the server's
handling of control lines and data ports, over a socket pair and loopback.
Run: python3 selftest.py
"""
from __future__ import annotations
import json
import math
import random
import socket
import tempfile
import types

import common
import server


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


def uniform_input_information(rows):
    """I(X;Y) in bits with every input equally likely, as H(Y) - H(Y|X): independent of
    Blahut-Arimoto, and a lower bound on the capacity."""
    k = len(rows)
    q: dict = {}
    for r in rows.values():
        for y, w in r.items():
            q[y] = q.get(y, 0.0) + w / k
    h_y = -sum(v * math.log2(v) for v in q.values() if v > 0)
    h_y_x = -sum(w * math.log2(w) for r in rows.values() for w in r.values() if w > 0) / k
    return h_y - h_y_x


def off_by_one(M, ser, edge):
    """Each symbol received one too low or one too high with probability ser/2 each; at the ends
    the step that would leave the alphabet goes the other way ("reflect") or wraps round."""
    rows = {}
    for x in range(M):
        r = {x: 1.0 - ser}
        for y in (x - 1, x + 1):
            y = y % M if edge == "wrap" else (y if 0 <= y < M else 2 * x - y)
            r[y] = r.get(y, 0.0) + ser / 2
        rows[x] = r
    return rows


def columns(rows, per_symbol):
    """Sent and received columns whose frequencies are exactly those of `rows`."""
    sent, recv = [], []
    for x, r in rows.items():
        for y, w in r.items():
            c = round(w * per_symbol)
            sent += [x] * c
            recv += [y] * c
    return sent, recv


def refused(f, *a):
    try:
        f(*a)
    except ValueError:
        return True
    return False


def test_capacity_estimates():
    print("capacity estimates (Blahut-Arimoto on the measured confusion matrix):")
    H = common.binary_entropy
    for name, rows, exact in [
            ("binary symmetric, p=0.11", {0: {0: .89, 1: .11}, 1: {1: .89, 0: .11}}, 1 - H(.11)),
            ("Z channel, p=0.5 (optimum input not uniform)", {0: {0: 1.0}, 1: {0: .5, 1: .5}},
             math.log2(1.25)),
            ("M=8, off by one 30%, wrapping (symmetric)", off_by_one(8, .3, "wrap"),
             3 - (-.7 * math.log2(.7) - .3 * math.log2(.15)))]:
        c = common.blahut_arimoto(rows)
        check(f"{name}: {c:.4f} = {exact:.4f}, never below", exact - 1e-9 <= c < exact + 1e-3)

    # The reviewer's timing example: gaps read one symbol off 30% of the time.  The symmetric-channel
    # figure from the error rate alone was 1.28 b/carrier; the channel carries 1.89 with every symbol
    # equally likely, and its capacity is higher still.
    dim = {"name": "timing", "radix": 8, "model": ("mary", 8)}
    rows = off_by_one(8, .3, "reflect")
    sent, recv = columns(rows, 200)
    s = common.score_dimension(dim, sent, recv)
    floor = uniform_input_information(rows)
    old = common.capacity_mary(8, s["err"])
    check(f"timing off by one, SER {s['err']:.2f}: {s['cap_bits']:.3f} b/carrier, not {old:.2f}; "
          f">= {floor:.3f} with equal symbols",
          abs(s["err"] - .3) < 1e-9 and abs(old - 1.28) < .01 and abs(floor - 1.886) < .001
          and floor <= s["cap_bits"] <= common.blahut_arimoto(rows) + 1e-9 and not s["short"])
    check(f"  ... and chance {s['chance_bits']:.3f} is far below it", s["chance_bits"] < .1)

    # The reviewer's size example: every datagram padded to a multiple of 8 bytes, so 128 of the
    # 1024 sizes come through, 7 bits, though 7 sizes in 8 arrive "wrong".
    dim = {"name": "length", "radix": 1024, "model": ("mary", 1024)}
    sent = [i % 1024 for i in range(4096)]
    s = common.score_dimension(dim, sent, [x - x % 8 for x in sent])
    old = common.capacity_mary(1024, s["err"])
    check(f"sizes padded to 8, SER {s['err']:.3f}: {s['cap_bits']:.3f} b/carrier, not {old:.2f}",
          abs(s["cap_bits"] - 7.0) < 1e-3 and old < 1.0 and not s["short"])
    # ... but 64 carriers cannot show that structure for 1024 sizes: they are counted as all 10 bits
    rng = random.Random(4)
    sent = [rng.randrange(1024) for _ in range(64)]
    s = common.score_dimension(dim, sent, [x - x % 8 for x in sent])
    check(f"  ... 64 carriers: too short, counted as {s['cap_bits']:.0f} bits",
          s["short"] and s["cap_bits"] == 10.0)
    s = common.score_dimension(dim, sent, list(sent))
    check("  ... 64 carriers, sizes intact: 10 bits", s["cap_bits"] == 10.0)

    # The upward error, and its measure: a channel that carries nothing
    dim = {"name": "timing", "radix": 8, "model": ("mary", 8)}
    sent = [rng.randrange(8) for _ in range(64)]
    s = common.score_dimension(dim, sent, [rng.randrange(8) for _ in range(64)])
    check(f"random M=8, 64 carriers: {s['cap_bits']:.2f} b/carrier, all of it chance "
          f"({s['chance_bits']:.2f})", s["cap_bits"] > .3 and abs(s["cap_bits"] - s["chance_bits"]) < .3)
    sent = [rng.randrange(4) for _ in range(4000)]
    dim4 = {"name": "timing", "radix": 4, "model": ("mary", 4)}
    s = common.score_dimension(dim4, sent, [rng.randrange(4) for _ in range(4000)])
    check(f"random M=4, 4000 carriers: {s['cap_bits']:.3f} b/carrier",
          s["cap_bits"] < .02 and s["chance_bits"] < .02)
    s = common.score_dimension(dim4, sent, [-1] * 4000)
    check("every carrier lost: 0 b/carrier", s["cap_bits"] == 0.0 and not s["short"])

    # A field whose top half survives and whose bottom half is rewritten: half its width
    dimf = {"name": "ipid", "radix": 1 << 16, "model": ("bits", 16)}
    sent = [rng.randrange(1 << 16) for _ in range(2000)]
    recv = [(x & 0xFF00) | rng.randrange(256) for x in sent]
    s = common.score_dimension(dimf, sent, recv)
    old = 16 * (1 - H(s["err"]))
    check(f"16-bit field, low byte rewritten: {s['cap_bits']:.2f} b/carrier, not {old:.2f}",
          7.9 < s["cap_bits"] < 8.1 and s["chance_bits"] < .1)


def test_carrier_index():
    print("carrier index (2 bytes, 0 the marker):")
    check("65,535 carriers allowed",
          common.MAX_CARRIERS == 65535 and not refused(common.check_carrier_count, 65535))
    check("65,536 carriers refused", refused(common.check_carrier_count, 65536))


def test_server_control():
    print("server: bad control lines and a new data port:")
    good = {"cmd": "start_run", "run_id": 3, "mode": "udp", "M": 4, "unit": 0.002,
            "length_radix": 1024, "dims": ["timing", "length"], "n_carriers": 64,
            "payload_bits": 768, "dport": 9001, "idle_timeout": 3.0}
    run = server.parse_start_run(good, 9001)
    check("a good start_run parses", [d["name"] for d in run["dims"]] == ["timing", "length"])
    for change in ({"run_id": "../../x"}, {"run_id": -1}, {"M": "4"}, {"M": 1}, {"unit": 0},
                   {"unit": float("nan")}, {"n_carriers": 65536}, {"dport": 0}, {"dims": "timing"},
                   {"dims": ["ipid"]}, {"mode": "icmp"}, {"payload_bits": None}):
        check(f"start_run with {change} refused",
              refused(server.parse_start_run, dict(good, **change), 9001))
    check("start_run without M refused",
          refused(server.parse_start_run, {k: v for k, v in good.items() if k != "M"}, 9001))

    with tempfile.TemporaryDirectory() as out:
        args = types.SimpleNamespace(host="127.0.0.1", data_port=9001, iface=None, out_dir=out)
        data = server.DataSocket("127.0.0.1")
        a, b = socket.socketpair()
        try:
            for line in (b"{not json\n", b"[1, 2]\n", b"\xff\xfe\n",
                         json.dumps(dict(good, run_id="../x")).encode() + b"\n",
                         b'{"cmd": "bye"}\n'):
                a.sendall(line)
            server.handle_client(b, args, data)          # returns at bye instead of raising
            b.close()
            replies = [json.loads(x) for x in a.makefile("rb").read().splitlines()]
        finally:
            a.close()
            b.close()
        check(f"{len(replies)} bad lines, each answered with an error, and the server serves on",
              len(replies) == 4 and all(r.get("status") == "error" for r in replies))

        free = []
        for _ in range(2):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as t:
                t.bind(("127.0.0.1", 0))
                free.append(t.getsockname()[1])
        first = data.get(free[0])
        again = data.get(free[0])
        second = data.get(free[1])
        check("the data socket is kept for the same port, and rebound for another",
              again is first and first.fileno() == -1 and second.getsockname()[1] == free[1])
        data.close()


if __name__ == "__main__":
    test_coder_roundtrip()
    test_error_locality()
    test_dimensions_and_groups()
    test_scoring()
    test_capacity_estimates()
    test_carrier_index()
    test_server_control()
    print("\nALL SELFTESTS PASSED")
