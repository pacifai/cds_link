"""
client.py - sender + capacity measurement for side-channel throughput.

Generates a random payload (saved to sent.bin), encodes it across the enabled
covert dimensions with the mixed-radix coder, transmits over the chosen
transport, and reports per-dimension survival plus aggregate throughput -- the
number a defender wants: the greatest covert bitrate the path sustains.

Only internally-generated random data is ever sent. There is deliberately no
option to read and transmit an arbitrary file: this is a capacity benchmark, not
a data-exfiltration pipe, and random bytes are also the correct (incompressible,
max-entropy) test vector for a capacity measurement.

Transports
  udp : timing (any M) + datagram-length channel. No root. The tested path.
  tcp : crafted packets -- timing + IP/TCP header fields + behaviours.
        Root + scapy + a controlled link (veth/netns). Reference implementation.

Choosing dimensions (compose freely; you need at least one)
  --timing / --no-timing                 timing channel on/off           (default on)
  --header-fields all|none|<list>        header-storage fields on/off    (default all)
      --use-header-fields / --no-header-fields   shortcuts for all / none
      tcp fields: ipid,seq,window,urg,dscp   udp field: length
  --behaviours all|none|<list>           tcp packet behaviours           (default rst)
      tcp behaviours: rst (free), retx (costs a packet), frag (disables ipid)
  --dims <list>                          explicit override of the whole set

Examples
  # UDP, pure timing, no header fields, swept over M:
  python3 client.py --mode udp --no-header-fields --m-values 2,3,4,5,6,8,16

  # UDP, timing + length side channel (header fields on):
  python3 client.py --mode udp --use-header-fields --run sweep

  # TCP, maximum throughput: timing + all header fields + the free RST bit:
  sudo python3 client.py --mode tcp --target 10.0.0.2 --use-header-fields --run sweep

Throughput is reported per run as:
  codec   bits this tool's coder actually pushed  (floor of the combined radix)
  usable  the capacity of the channel the run measured (sum of per-dimension
          capacities; see common.score_dimension), an estimate that errs upward
The headline is the best usable bps over the sweep.
"""
from __future__ import annotations
import argparse
import json
import socket

import common


def log(*a):
    print("[client]", *a, flush=True)


def run_once(ctrl, args, bits, payload_bits, M, unit, enabled, run_id):
    r, w = ctrl

    def send(m):
        w.write(json.dumps(m) + "\n")
        w.flush()

    dims = common.build_dimensions(args.mode, M, args.length_radix, enabled)
    radices = [d["radix"] for d in dims]
    names = [d["name"] for d in dims]
    carriers = common.encode_mixed_radix(bits, radices)
    n_carriers = len(carriers)
    common.check_carrier_count(n_carriers)

    send({"cmd": "start_run", "run_id": run_id, "mode": args.mode, "M": M,
          "unit": unit, "length_radix": args.length_radix, "dims": enabled,
          "n_carriers": n_carriers, "payload_bits": payload_bits,
          "dport": args.data_port, "idle_timeout": args.idle_timeout})
    ready = json.loads(r.readline())
    assert ready.get("status") == "ready", f"server not ready: {ready}"

    if args.mode == "udp":
        from transport_udp import udp_send
        duration, _ = udp_send(args.target, args.data_port, dims, carriers, M, unit)
    else:
        from transport_tcp import tcp_send
        duration, _ = tcp_send(args.target, args.data_port, dims, carriers, M, unit)

    send({"cmd": "finish_run", "run_id": run_id})
    done = json.loads(r.readline())
    assert done.get("status") == "done", f"run did not complete: {done}"
    recv_carriers = [tuple(c) for c in done["carriers"]]

    # overall reconstruction error (matches the sent.bin vs recv file diff, in bits)
    recv_bits = common.decode_mixed_radix(recv_carriers, radices, payload_bits)
    n = min(len(bits), len(recv_bits))
    ber = sum(1 for i in range(n) if bits[i] != recv_bits[i]) / n if n else 1.0

    # per-dimension scoring from aligned digit columns
    scores = []
    for k, dim in enumerate(dims):
        sent_col = [c[k] for c in carriers]
        recv_col = [(c[k] if k < len(c) else -1) for c in recv_carriers]
        scores.append(common.score_dimension(dim, sent_col, recv_col))

    rate = n_carriers / duration if duration > 0 else 0.0
    codec_bits = common.bits_per_carrier(radices)
    channel_bits = sum(s["raw_bits"] for s in scores)
    usable_bits = sum(s["cap_bits"] for s in scores)
    return {"M": M, "unit": unit, "dims": names, "scores": scores,
            "n_carriers": n_carriers, "rate": rate, "ber": ber,
            "codec_bps": codec_bits * rate, "channel_bps": channel_bits * rate,
            "usable_bps": usable_bits * rate}


def _bps(x):
    for unit, div in (("Mbps", 1e6), ("kbps", 1e3)):
        if x >= div:
            return f"{x/div:.2f} {unit}"
    return f"{x:.1f} bps"


def report(results, args):
    print("\n================= side-channel throughput =================")
    sweep = "M" if args.m_values else "unit(ms)"
    print(f"mode={args.mode}  dims={results[0]['dims']}  payload={args.payload_bytes}B")
    print(f"{sweep:>9} {'pps':>8} {'carriers':>9} {'BER':>9} "
          f"{'usable':>12} {'codec':>12}")
    for r in results:
        var = f"{r['M']}" if args.m_values else f"{r['unit']*1e3:.3f}"
        print(f"{var:>9} {r['rate']:8.1f} {r['n_carriers']:9d} {r['ber']:9.4f} "
              f"{_bps(r['usable_bps']):>12} {_bps(r['codec_bps']):>12}")

    best = max(results, key=lambda r: r["usable_bps"])
    print("-----------------------------------------------------------")
    var = f"M={best['M']}" if args.m_values else f"unit={best['unit']*1e3:.3f}ms"
    print(f"best usable throughput: {_bps(best['usable_bps'])}  @ {var}  "
          f"({best['rate']:.0f} pkt/s, BER={best['ber']:.4f})")
    print("per-dimension breakdown at that point:")
    print(f"  {'dimension':<10} {'raw b/pkt':>9} {'err':>8} {'usable b/pkt':>13} "
          f"{'chance':>7} {'usable bps':>12}")
    for s in best["scores"]:
        print(f"  {s['name']:<10} {s['raw_bits']:9.2f} "
              f"{s['err']:8.4f} {s['cap_bits']:12.2f}{'*' if s['short'] else ' '} "
              f"{s['chance_bits']:7.2f} "
              f"{_bps(s['cap_bits']*best['rate']):>12}  ({s['err_label']})")
    print_score_notes(best["scores"])
    print("Verify a run:  cmp sent.bin recv_out/recv_run<ID>.bin")
    print("===========================================================")


def print_score_notes(scores, chance=True):
    if chance:
        print("  chance: the usable figure this run gives a channel that carries nothing, the size of")
        print("          its upward error (few carriers per symbol read chance agreement as signal)")
    if any(s["short"] for s in scores):
        print("  *       run too short for the alphabet to show this channel: counted as log2(M),")
        print("          the most it can carry (more carriers: a larger --payload-bytes)")


def carrier_counts(args, bits, enabled):
    """The carriers each run of this invocation sends, before any is sent: (M, dims, count)."""
    ms = [int(x) for x in args.m_values.split(",")] if args.m_values and args.run == "sweep" \
        else [args.alphabet]
    sets = [enabled]
    if args.run == "analyze" and len(enabled) > 1:
        sets += [[x for x in enabled if x != d] for d in enabled]
        if args.roadmap:
            sets += [[d] for d in enabled]
    for M in ms:
        for en in sets:
            radices = [d["radix"] for d in common.build_dimensions(args.mode, M, args.length_radix, en)]
            b = common.bits_per_carrier(radices)
            if b >= 1:                    # (with none, the run itself says so)
                yield M, en, -(-len(bits) // b)


def _signed_bps(x):
    return ("-" if x < 0 else "+") + _bps(abs(x))


def analyze(ctrl, args, bits, payload_bits, enabled):
    """Rank each covert dimension's contribution to the total leak, and the
    capacity reduction from blocking it, at a fixed operating point.

    Three measurements per dimension (all at the same unit/M so they compare):
      * additive share  -- its usable bits/carrier as a fraction of the total
                           (rate-independent; the full stack shares one set of
                           carriers, so these sum to the whole leak).
      * block-reduction -- leave-one-out: how much total throughput drops when
                           that one dimension is removed. Equals the additive
                           contribution for independent dimensions, but exposes
                           interactions (e.g. blocking frag re-enables the IP-ID
                           field, so its reduction can be negative).
      * roadmap (opt.)  -- greedy order: repeatedly remove whichever remaining
                           dimension costs the attacker the most.
    """
    M, unit = args.alphabet, args.unit
    rid = [0]

    def run(en):
        res = run_once(ctrl, args, bits, payload_bits, M, unit, en, rid[0])
        rid[0] += 1
        return res

    def cap_bits_of(res):
        return sum(s["cap_bits"] for s in res["scores"])

    log(f"analyze: operating point unit={unit*1e3:.3f}ms M={M}; "
        f"leave-one-out across {len(enabled)} dimension(s)"
        + (" + greedy roadmap" if args.roadmap else ""))

    full = run(enabled)
    full_rate = full["rate"]
    full_cap = cap_bits_of(full)

    # Leave-one-out delta measured in bits/CARRIER, not bps, so it is NOT
    # contaminated by the carrier-rate change when the timing dimension is
    # toggled (timing's variable gaps slow the carrier rate; removing timing
    # speeds it up). Positive => blocking removes that many bits/carrier;
    # negative => blocking frees a larger masked channel (e.g. frag masks ipid).
    loo_bpc = {}
    if len(enabled) > 1:
        for d in enabled:
            r = run([x for x in enabled if x != d])
            loo_bpc[d] = full_cap - cap_bits_of(r)

    roadmap = []
    if args.roadmap and len(enabled) > 1:
        remaining, cur_cap = list(enabled), full_cap
        while len(remaining) > 1:
            best_d, best_cap = None, None
            for d in remaining:
                c = cap_bits_of(run([x for x in remaining if x != d]))
                if best_cap is None or c < best_cap:
                    best_cap, best_d = c, d
            roadmap.append((best_d, cur_cap - best_cap, best_cap))
            remaining.remove(best_d)
            cur_cap = best_cap
        roadmap.append((remaining[0], cur_cap, 0.0))

    report_analyze(full, loo_bpc, roadmap, args, full_rate, full_cap)


def report_analyze(full, loo_bpc, roadmap, args, full_rate, full_cap):
    scores = full["scores"]
    total_cap = full_cap or 1.0
    ranked = sorted(scores, key=lambda s: s["cap_bits"], reverse=True)

    print("\n============== side-channel leak contribution ==============")
    print(f"mode={args.mode}  operating point: unit={args.unit*1e3:.3f}ms  "
          f"M={args.alphabet}  payload={args.payload_bytes}B")
    print(f"full stack: {len(scores)} active dimension(s)")
    print(f"  total usable throughput: {_bps(full_cap*full_rate)}  @ {full_rate:.0f} "
          f"pkt/s  (overall BER {full['ber']:.4f})")

    print("\nranked by share of per-packet capacity "
          "(block = leave-one-out drop, at the full-stack rate):")
    print(f"  {'dimension':<10} {'raw b/pkt':>9} {'err':>7} {'usable b/pkt':>12} "
          f"{'share':>7}   {'block this channel':>22}")
    for s in ranked:
        share = 100.0 * s["cap_bits"] / total_cap
        d = loo_bpc.get(s["name"])
        if d is None:
            red = "(only dimension)"
        else:
            red = f"{_signed_bps(-d*full_rate)} ({-100.0*d/total_cap:+.1f}%)"
        print(f"  {s['name']:<10} {s['raw_bits']:9.2f} {s['err']:7.4f} "
              f"{s['cap_bits']:11.2f}{'*' if s['short'] else ' '} {share:6.1f}%   {red:>22}")
    print_score_notes(scores, chance=False)

    flagged = [n for n, d in loo_bpc.items() if d < -1e-9]
    if flagged:
        print(f"\n  note: blocking {', '.join(flagged)} alone INCREASES capacity -- "
              "each masks a larger channel")
        print("        (classic case: fragmentation masks the IP-ID field). A net "
              "win only if the freed channel is normalized too.")

    if roadmap:
        print("\nmitigation roadmap (greedy, biggest attacker loss first):")
        for i, (d, drop_bpc, rem_cap) in enumerate(roadmap, 1):
            pct = 100.0 * drop_bpc / total_cap
            print(f"  {i}. {d:<10} -{pct:5.1f}%  (remaining {_bps(rem_cap*full_rate)})")
            print(f"       -> {common.MITIGATIONS.get(d, '(no hint)')}")

    if ranked:
        top = ranked[0]
        print(f"\ninsight: '{top['name']}' is the largest channel "
              f"({100.0*top['cap_bits']/total_cap:.0f}% of per-packet capacity). "
              f"Mitigate first:")
        print(f"  {common.MITIGATIONS.get(top['name'], '(no hint)')}")
    print("===========================================================")


def build_enabled(args):
    """Resolve the enabled-dimension list from either --dims or the group flags."""
    if args.dims:
        return [d.strip() for d in args.dims.split(",") if d.strip()], []
    header_fields = args.header_fields if args.header_fields is not None else "all"
    if args.behaviours is not None:
        behaviours = args.behaviours
    else:
        behaviours = "rst" if args.mode == "tcp" else "none"   # rst is the free bit
    return common.resolve_enabled(args.mode, args.timing, header_fields, behaviours)


def main():
    ap = argparse.ArgumentParser(
        description="Side-channel capacity: sender (random data only)")
    ap.add_argument("--mode", choices=["udp", "tcp"], default="udp",
                    help="udp = timing+length (no root); tcp = timing+fields (root+scapy)")
    ap.add_argument("--run", choices=["single", "sweep", "analyze"], default="sweep",
                    help="analyze = rank each dimension's leak contribution and "
                         "the capacity reduction from blocking it")
    ap.add_argument("--roadmap", action="store_true",
                    help="analyze: also print a greedy cumulative mitigation ordering")
    ap.add_argument("--target", default="127.0.0.1")
    ap.add_argument("--control-port", type=int, default=9000)
    ap.add_argument("--data-port", type=int, default=9001)

    # --- dimension selection -------------------------------------------------
    ap.add_argument("--timing", dest="timing", action="store_true", default=True,
                    help="use the timing channel (default on)")
    ap.add_argument("--no-timing", dest="timing", action="store_false",
                    help="disable the timing channel")
    ap.add_argument("--header-fields", default=None, metavar="all|none|LIST",
                    help="header-storage fields to use (default all). "
                         "tcp: ipid,seq,window,urg,dscp ; udp: length")
    ap.add_argument("--use-header-fields", dest="header_fields",
                    action="store_const", const="all",
                    help="shortcut for --header-fields all")
    ap.add_argument("--no-header-fields", dest="header_fields",
                    action="store_const", const="none",
                    help="shortcut for --header-fields none (pure timing)")
    ap.add_argument("--behaviours", default=None, metavar="all|none|LIST",
                    help="tcp packet behaviours (default rst). rst,retx,frag")
    ap.add_argument("--dims", default=None,
                    help="explicit override of the full dimension list")

    # --- modulation / sweep --------------------------------------------------
    ap.add_argument("-M", "--alphabet", type=int, default=4,
                    help="timing alphabet size (any integer >= 2)")
    ap.add_argument("--unit", type=float, default=0.002, help="base time unit (s)")
    ap.add_argument("--units", default="0.02,0.01,0.005,0.002,0.001,0.0005,0.0002",
                    help="sweep: base time units in seconds")
    ap.add_argument("--m-values", default=None,
                    help="if set, sweep these M values at fixed --unit instead of units")
    ap.add_argument("--length-radix", type=int, default=1024,
                    help="udp: number of distinct datagram sizes (length channel)")
    ap.add_argument("--payload-bytes", type=int, default=96)
    ap.add_argument("--idle-timeout", type=float, default=3.0)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--sent-file", default="sent.bin")
    args = ap.parse_args()

    enabled, warnings = build_enabled(args)
    for wmsg in warnings:
        log("note:", wmsg)
    if not enabled:
        log("error: no dimensions enabled; nothing to send")
        return

    payload = common.generate_payload(args.payload_bytes, path=args.sent_file,
                                      seed=args.seed)
    bits = common.bytes_to_bits(payload)
    payload_bits = len(bits)
    for M, en, n_carriers in carrier_counts(args, bits, enabled):
        try:
            common.check_carrier_count(n_carriers)
        except ValueError as e:
            ap.error(f"M={M} dims={en}: {e}")
    log(f"payload: {args.payload_bytes} bytes = {payload_bits} bits (random) -> {args.sent_file}")
    log(f"mode={args.mode}  dims={enabled}")

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((args.target, args.control_port))
    ctrl = (s.makefile("r", encoding="utf-8"), s.makefile("w", encoding="utf-8"))

    if args.run == "analyze":
        try:
            analyze(ctrl, args, bits, payload_bits, enabled)
            ctrl[1].write(json.dumps({"cmd": "bye"}) + "\n")
            ctrl[1].flush()
        finally:
            s.close()
        return

    results = []
    try:
        if args.run == "single":
            results.append(run_once(ctrl, args, bits, payload_bits,
                                    args.alphabet, args.unit, enabled, 0))
        elif args.m_values:
            for i, m in enumerate(int(x) for x in args.m_values.split(",")):
                res = run_once(ctrl, args, bits, payload_bits, m, args.unit,
                               enabled, i)
                results.append(res)
                log(f"M={m:<3d} rate={res['rate']:7.1f}pps BER={res['ber']:.4f} "
                    f"usable={_bps(res['usable_bps'])}")
        else:
            for i, u in enumerate(float(x) for x in args.units.split(",")):
                res = run_once(ctrl, args, bits, payload_bits, args.alphabet, u,
                               enabled, i)
                results.append(res)
                log(f"unit={u*1e3:8.3f}ms rate={res['rate']:7.1f}pps "
                    f"BER={res['ber']:.4f} usable={_bps(res['usable_bps'])}")
        ctrl[1].write(json.dumps({"cmd": "bye"}) + "\n")
        ctrl[1].flush()
    finally:
        s.close()

    if results:
        report(results, args)


if __name__ == "__main__":
    main()
