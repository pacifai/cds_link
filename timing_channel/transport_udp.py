"""
transport_udp.py - UDP carrier: timing + datagram-length side channels.

No root required. Each datagram is one carrier. Two independent dimensions:

  * timing  -- the inter-packet gap before this datagram encodes a base-M symbol
               (arbitrary M). The gap before carrier i is (s_i+1)*unit.
  * length  -- the datagram's size encodes a symbol in [0, length_radix): the
               payload is padded so size = SEQ_BYTES + length_digit. Models the
               worst case where a path inspects/blocks payload *content* but
               passes packet *sizes* untouched.

A 2-byte sequence prefix carries the carrier index so loss/reorder is handled;
it is constant overhead, so the length symbol is still (size - SEQ_BYTES). A
leading marker datagram (index 0) is the timing reference for carrier 1, so a
run has at most 65,535 carriers (common.MAX_CARRIERS).

To add IP-level fields (IP id, DSCP, TTL) to UDP you need raw sockets -- then it
becomes the TCP transport's field machinery over UDP. Kept out here so this mode
stays privilege-free and is the path that can be validated without root.
"""
from __future__ import annotations
import socket
import struct
import time

from common import sleep_until, classify_ipd, check_carrier_count

SEQ_BYTES = 2
MARKER_SEQ = 0


def _digit(d: dict, name: str, default: int = 0) -> int:
    return d.get(name, default)


def udp_send(dst_host: str, dst_port: int, dims: list, carriers: list,
             M: int, unit: float) -> tuple:
    """Transmit carriers over UDP. dims is the ordered dimension-name list that
    aligns with each carrier's digit tuple. Returns (duration_s, n_carriers)."""
    check_carrier_count(len(carriers))
    names = [d["name"] for d in dims]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    addr = (dst_host, dst_port)

    def send(seq: int, size: int):
        body = struct.pack("!H", seq & 0xFFFF)
        if size > SEQ_BYTES:
            body += b"\x00" * (size - SEQ_BYTES)
        sock.sendto(body, addr)

    t0 = time.perf_counter()
    send(MARKER_SEQ, SEQ_BYTES)           # timing reference
    scheduled = t0
    for i, digits in enumerate(carriers):
        d = dict(zip(names, digits))
        gap = (_digit(d, "timing") + 1) * unit if "timing" in d else unit
        size = SEQ_BYTES + (_digit(d, "length") if "length" in d else 0)
        scheduled += gap
        sleep_until(scheduled)
        send(i + 1, size)                 # 1..65535: check_carrier_count keeps the index from wrapping
    duration = time.perf_counter() - t0
    sock.close()
    return duration, len(carriers)


def udp_receive(sock: socket.socket, dims: list, n_carriers: int,
                M: int, unit: float, idle_timeout: float) -> list:
    """Receive carriers; return a list of digit tuples aligned to dims.
    Unrecoverable digits are -1 (erasure)."""
    names = [d["name"] for d in dims]
    n_pkts = n_carriers + 1               # marker + carriers
    sock.settimeout(idle_timeout)
    arr: dict = {}
    size: dict = {}
    got = 0
    while got < n_pkts:
        try:
            data, _ = sock.recvfrom(65535)
            t = time.perf_counter()
        except socket.timeout:
            break
        if len(data) >= SEQ_BYTES:
            seq = struct.unpack("!H", data[:SEQ_BYTES])[0]
            if seq not in arr:
                arr[seq] = t
                size[seq] = len(data)
                got += 1

    carriers = []
    for i in range(1, n_carriers + 1):
        vals = {}
        if "timing" in names:
            a, aprev = arr.get(i), arr.get(i - 1)
            vals["timing"] = classify_ipd(a - aprev, M, unit) \
                if (a is not None and aprev is not None) else -1
        if "length" in names:
            vals["length"] = (size[i] - SEQ_BYTES) if i in size else -1
        carriers.append(tuple(vals[n] for n in names))
    return carriers
