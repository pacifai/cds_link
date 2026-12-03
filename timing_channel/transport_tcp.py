"""
transport_tcp.py - crafted-TCP carrier: the maximum-throughput mode.

REFERENCE IMPLEMENTATION. Needs root/CAP_NET_RAW + scapy, and a controlled link
(two network namespaces over a veth pair, or an isolated segment). It crafts
standalone TCP/IP packets and sniffs them on the far side -- a real TCP stack
would normalize or reject them, which is itself what a defender's normalizer
does, so measure over the path you actually care about.

Carrier = one crafted packet. Independent covert dimensions stacked on it:

  dimension   field / behaviour                     bits/carrier
  ---------   -----------------------------------   ------------
  timing      inter-packet gap, base-M              log2(M)
  ipid        IP identification                     16
  seq         TCP sequence number                   32
  window      TCP window size                       16
  urg         TCP urgent pointer                    16
  dscp        IP DSCP (top 6 bits of TOS)            6
  rst         RST flag present vs not                1   (free)
  retx        carrier sent twice vs once             1   (costs a packet)
  frag        fragmented vs not                      1   (disables ipid)

With timing + the five header fields that is ~86 bits + log2(M) per packet: a
single innocuous-looking stream carrying ~11 bytes/packet in fields many
middleboxes pass through untouched. The behavioural trio (rst/retx/frag) add at
most 1 bit each and are throughput-marginal -- included because they were asked
for and because measuring their *survival* is the point.

Alignment: the TCP source port carries the carrier index (marker = port 0,
carriers = 1..N, so a run has at most 65,535 carriers), so capture can re-order
and dedupe robustly. That spends the 16-bit source port on sequencing rather
than data; on a lossless link you could reclaim it as another field, at the cost
of fragility.

frag: a fragmented carrier carries FRAG_PAD bytes of TCP payload, so that its
IP payload (28 bytes) splits into a first fragment of FRAG_SIZE bytes, which
holds the whole TCP header and has more-fragments set, and a second of 4. The
capture filter's port test sees only first fragments, so the receiver reads the
bit from that flag and every other field from the full header beside it. A path
that reassembles or drops fragments erases the bit, which is what is measured.
"""
from __future__ import annotations
import time

from common import sleep_until, classify_ipd, check_carrier_count

DPORT_DEFAULT = 9001
MARKER_SPORT = 0
FRAG_SIZE = 24                # bytes of IP payload per fragment (a multiple of 8, above the TCP header's 20)
FRAG_PAD = b"\x00" * 8        # TCP payload of a fragmented carrier: 20 + 8 bytes is two fragments


def _imports():
    from scapy.all import IP, TCP, fragment, send, AsyncSniffer  # noqa: N811
    return {"IP": IP, "TCP": TCP, "fragment": fragment,
            "send": send, "AsyncSniffer": AsyncSniffer}


def tcp_send(dst: str, dport: int, dims: list, carriers: list,
             M: int, unit: float) -> tuple:
    """Craft and send one packet per carrier. Returns (duration_s, n_carriers)."""
    check_carrier_count(len(carriers))
    S = _imports()
    names = [d["name"] for d in dims]
    IP, TCP, fragment, send = S["IP"], S["TCP"], S["fragment"], S["send"]

    def marker():
        send(IP(dst=dst) / TCP(sport=MARKER_SPORT, dport=dport, flags="A"), verbose=0)

    t0 = time.perf_counter()
    marker()
    scheduled = t0
    for i, digits in enumerate(carriers):
        d = dict(zip(names, digits))
        gap = (d.get("timing", 0) + 1) * unit if "timing" in d else unit
        scheduled += gap
        sleep_until(scheduled)

        ip = IP(dst=dst,
                id=d.get("ipid", 0),
                tos=(d.get("dscp", 0) << 2) if "dscp" in d else 0)
        tcp = TCP(sport=(i + 1) & 0xFFFF, dport=dport,
                  seq=d.get("seq", 0),
                  window=d.get("window", 8192),
                  urgptr=d.get("urg", 0),
                  flags="R" if d.get("rst", 0) else "A")
        if d.get("frag", 0):
            pkts = fragment(ip / tcp / FRAG_PAD, fragsize=FRAG_SIZE)
        else:
            pkts = [ip / tcp]
        reps = 2 if d.get("retx", 0) else 1
        for _ in range(reps):
            for p in pkts:
                send(p, verbose=0)

    return time.perf_counter() - t0, len(carriers)


def tcp_receive(dims: list, n_carriers: int, M: int, unit: float,
                iface, dport: int, idle_timeout: float) -> list:
    """Sniff carriers, align by source port, decode every field. Returns digit
    tuples aligned to dims; missing carriers -> all -1."""
    S = _imports()
    IP, TCP, AsyncSniffer = S["IP"], S["TCP"], S["AsyncSniffer"]
    names = [d["name"] for d in dims]

    by_sport: dict = {}
    first_time: dict = {}

    def cb(p):
        if IP in p and TCP in p:
            sp = p[TCP].sport
            by_sport.setdefault(sp, []).append(p)
            if sp not in first_time:
                first_time[sp] = float(p.time)

    sn = AsyncSniffer(iface=iface, filter=f"tcp and dst port {dport}",
                      prn=cb, store=False)
    sn.start()
    last_progress, seen = time.time(), 0
    while True:
        time.sleep(0.02)
        cur = len(by_sport)
        if cur != seen:
            seen, last_progress = cur, time.time()
        if cur >= n_carriers + 1:          # marker + carriers
            time.sleep(0.2)
            break
        if time.time() - last_progress > idle_timeout:
            break
    sn.stop()

    out = []
    for i in range(n_carriers):
        sp = (i + 1) & 0xFFFF
        pkts = by_sport.get(sp)
        if not pkts:
            out.append(tuple(-1 for _ in names))
            continue
        p0 = pkts[0]
        v = {}
        if "timing" in names:
            a, aprev = first_time.get(sp), first_time.get(i & 0xFFFF)  # prev = i
            v["timing"] = classify_ipd(a - aprev, M, unit) \
                if (a is not None and aprev is not None) else -1
        if "ipid" in names:
            v["ipid"] = int(p0[IP].id)
        if "seq" in names:
            v["seq"] = int(p0[TCP].seq)
        if "window" in names:
            v["window"] = int(p0[TCP].window)
        if "urg" in names:
            v["urg"] = int(p0[TCP].urgptr)
        if "dscp" in names:
            v["dscp"] = int(p0[IP].tos) >> 2
        if "rst" in names:
            v["rst"] = 1 if (int(p0[TCP].flags) & 0x04) else 0
        if "retx" in names:
            v["retx"] = 1 if len(pkts) >= 2 else 0
        if "frag" in names:
            v["frag"] = 1 if any(int(q[IP].frag) > 0 or (int(q[IP].flags) & 0x1)
                                 for q in pkts) else 0
        out.append(tuple(v[n] for n in names))
    return out
