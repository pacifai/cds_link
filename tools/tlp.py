#!/usr/bin/env python3
"""tlp.py -- makes and prints TLP streams: what softguard reads from --tlp-in and writes to
--tlp-out (PCIe transaction-layer packets back to back, each as long as its header says).

    tlp.py writes COUNT [--base ADDR] [--bytes N] [--step N] [--seed S] > out.tlp
        COUNT memory writes of N bytes (default 256) at BASE, BASE + STEP, ...; contents follow the seed
    tlp.py reads COUNT [--base ADDR] [--words N] [--step N] > out.tlp
        COUNT memory reads of N words
    tlp.py completions COUNT [--bytes N] [--seed S] > out.tlp
        COUNT completions with N bytes of data: what an accelerator answers reads with
    tlp.py dump < in.tlp
        one line per TLP: kind, address, sizes, the first payload bytes
    tlp.py unseal --secret PHRASE --window BASE < in.tlp > out.tlp
        opens the sealed records (SEAL-1) in a stream with the storage key softguard derives from
        --secret, using the Python reference (ref_python/guard_ref.py), and writes the memory writes they
        were sealed from; anything else in the stream is reported and left out

Needs nothing beyond Python 3, except `unseal`, which needs what ref_python/guard_ref.py needs.
"""
import argparse
import hashlib
import os
import sys


def pattern(length, seed):
    """Deterministic contents: SHA-256 of the seed in counter mode."""
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"{seed}/{counter}".encode()).digest()
        counter += 1
    return out[:length]


# memory_header and total_bytes mirror ref_python/guard_ref.py, copied so that this tool needs only Python.
def memory_header(with_data, requester, tag, address, words):
    wide = address > 0xFFFFFFFF
    head = bytes([((2 if with_data else 0) | (1 if wide else 0)) << 5, 0, (words >> 8) & 3, words & 0xFF])
    head += requester.to_bytes(2, "big") + bytes([tag, 0x0F if words == 1 else 0xFF])
    return head + address.to_bytes(8 if wide else 4, "big")


def mwr(requester, tag, address, payload):
    assert len(payload) % 4 == 0 and 4 <= len(payload) <= 4096 and address % 4 == 0
    return memory_header(True, requester, tag, address, len(payload) // 4) + payload


def mrd(requester, tag, address, words):
    assert 1 <= words <= 1024 and address % 4 == 0
    return memory_header(False, requester, tag, address, words)


def cpld(completer, requester, tag, payload):
    words = len(payload) // 4
    head = bytes([0x4A, 0, (words >> 8) & 3, words & 0xFF]) + completer.to_bytes(2, "big")
    head += bytes([(len(payload) >> 8) & 0x0F, len(payload) & 0xFF]) + requester.to_bytes(2, "big") + bytes([tag, 0])
    return head + payload


def total_bytes(first):
    fmt = first[0] >> 5
    if fmt > 3:
        return 0
    words = ((first[2] & 3) << 8 | first[3]) or 1024
    return (16 if fmt & 1 else 12) + (4 * words if fmt & 2 else 0) + (4 if first[2] & 0x80 else 0)


def split(stream):
    """The TLPs of a stream; raises ValueError where it stops being one."""
    at = 0
    while at < len(stream):
        n = total_bytes(stream[at:at + 4]) if at + 4 <= len(stream) else 0
        if n == 0 or at + n > len(stream):
            raise ValueError(f"not a TLP stream at byte {at}")
        yield stream[at:at + n]
        at += n


KINDS = {0x00: "MRd", 0x01: "MRdLk", 0x02: "IO", 0x04: "Cfg0", 0x05: "Cfg1", 0x0A: "Cpl", 0x0B: "CplLk",
         0x0C: "FetchAdd", 0x0D: "Swap", 0x0E: "CAS", 0x1B: "DMWr"}


def describe(tlp):
    fmt, typ = tlp[0] >> 5, tlp[0] & 0x1F
    header = 16 if fmt & 1 else 12
    data = fmt & 2
    kind = KINDS.get(typ, "Msg" if typ & 0x18 == 0x10 else f"type{typ:02x}")
    if typ in (0, 1) and data:
        kind = "MWr"
    elif typ == 0x0A and data:
        kind = "CplD"
    address = int.from_bytes(tlp[8:header], "big") & ~3 if typ in (0, 1, 2, 0x0C, 0x0D, 0x0E, 0x1B) else None
    payload = tlp[header:] if data else b""
    return kind, address, header, payload


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("writes", "reads", "completions", "dump", "unseal"))
    ap.add_argument("count", nargs="?", type=int, default=0)
    ap.add_argument("--base", type=lambda s: int(s, 0), default=0x10000)
    ap.add_argument("--step", type=lambda s: int(s, 0), default=0x1000)
    ap.add_argument("--bytes", type=int, default=256)
    ap.add_argument("--words", type=int, default=64)
    ap.add_argument("--seed", default="0")
    ap.add_argument("--requester", type=lambda s: int(s, 0), default=0x0100)
    ap.add_argument("--secret")
    ap.add_argument("--window", type=lambda s: int(s, 0), default=0)
    args = ap.parse_args()
    out = sys.stdout.buffer

    if args.command == "writes":
        for i in range(args.count):
            out.write(mwr(args.requester, 0, args.base + i * args.step, pattern(args.bytes, f"{args.seed}/{i}")))
    elif args.command == "reads":
        for i in range(args.count):
            out.write(mrd(args.requester, i & 0xFF, args.base + i * args.step, args.words))
    elif args.command == "completions":
        for i in range(args.count):
            out.write(cpld(args.requester, 0x0100, i & 0xFF, pattern(args.bytes, f"{args.seed}/{i}")))
    elif args.command == "dump":
        count = 0
        try:
            for tlp in split(sys.stdin.buffer.read()):
                kind, address, header, payload = describe(tlp)
                where = f" at 0x{address:x}" if address is not None else ""
                words = ((tlp[2] & 3) << 8 | tlp[3]) or 1024
                size = f"{len(payload)} bytes" if payload else f"{words} words" if kind.startswith("MRd") else "no data"
                print(f"{count:6d}  {kind:5s}{where}, {size}, {header}-byte header" + (f", data {payload[:8].hex()}..." if payload else ""))
                count += 1
        except ValueError as e:
            sys.exit(f"tlp.py: {e}")
        print(f"{count} TLPs", file=sys.stderr)
    else:
        if not args.secret:
            sys.exit("tlp.py unseal: --secret is needed")
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ref_python"))
        import guard_ref
        storage = guard_ref._demo(args.secret, b"v10/storage")
        opened = other = refused = 0
        for tlp in split(sys.stdin.buffer.read()):
            kind, address, header, payload = describe(tlp)
            if kind != "MWr" or len(payload) != guard_ref.SEAL_RECORD:
                other += 1
                continue
            record = guard_ref.unseal_record(storage, payload)
            if record is None:
                refused += 1
                continue
            offset, data = record
            out.write(mwr(args.requester, 0, args.window + offset, data))
            opened += 1
        print(f"{opened} records opened, {refused} refused, {other} other TLPs left out", file=sys.stderr)
        if refused:
            sys.exit(1)


if __name__ == "__main__":
    main()
