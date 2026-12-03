#!/usr/bin/env python3
"""link_budget.py -- what can leave an enclave through its edge links, from the numbers in
edge/include/constants.h: for each link the channel that leaves, on the wire and as application
data, what the link counts for, the sum over the links, and how long the weights would take to
leave at that rate.  It also checks each link's two rates against PROTOCOL-edge.md 3.1 and 4.1.

    python3 tools/link_budget.py                          the presets and the floors, one link each
    python3 tools/link_budget.py enclave:500:2000 enclave:250:2000 external:220:500
                                                          one enclave's three links, added up
    python3 tools/link_budget.py --hold-days 365 enclave:250:2000 enclave:250:2000
                                                          the same against a budget: the weights in a year
    python3 tools/link_budget.py --weights-gb 400 ...     another size of weights (default 1000: 1 TB)
    python3 tools/link_budget.py --rtt 0.1 ...            the timing check across a path with that round trip

A link is ROLE:PPS[:PEER_PPS][:trusted], the options this enclave's end of it is started
with (cdslink --role ROLE --pps PPS --peer-pps PEER_PPS).  The enclave sends the backward channel
and the external the forward one, so PPS is the rate of the channel that leaves this enclave
and PEER_PPS the rate of the one that enters (the preset when left out).

An enclave is a network that holds weights: a weight enclave, whose link to its agents subnet is
the main use, or a data center.  Everything is arithmetic on stated inputs.  Nothing here is
measured, and nothing here enforces anything.  It is the network designers' tool for dividing an enclave's budget among its
links: they choose each link's rates and bake them into the link's hardware (PROTOCOL-edge.md
section 8).  In this prototype the rates are start-up options that stand in for that, and nothing
enforces them.  Holding an enclave to the sum would be the work of the boundary controls of
PROTOCOL-edge.md 5.6, which are not built.  The model (PROTOCOL-edge.md, "An enclave's budget"):

  on the wire   packets a second times the packet size: every byte of the link's own packets,
                before the IP and UDP headers.  A sender on a host that may be compromised can
                fill all of it, so this is what a link counts for.
  as data       the part a correct sender gives to application data: the data rows of each
                block, less the symbol header.  A link whose sender is the trusted hardware of
                5.6 counts for this much instead: add :trusted.
  the sum       bounds add.  The enclave's limit is the sum of what its links count for.
  proved        both figures bound a link's leak, within a bit per packet, and bounds add, under
                the assumptions of formal/CdsLink/Exfil.lean (gate_bound, exfil_bound, bounds_add).
  the budget    the size of the weights divided by the time the enclave must hold out.
  the rates     two checks on each link's pair of rates, in quantum-safe mode:
                  the floor (3.1): the eras of the two ends must stay within a factor of two of
                  each other, or the key exchange does not keep up and data waits;
                  the timing (4.1): (KEEP_DK - 1) x era > era + the two carousel cycles + the
                  round trip (--rtt, default 0: a local network), for both ends.  Where it fails
                  the link still runs, down to the floor, but an outage of the other channel can
                  cost an era of data ("measured only"); the line then says from which rate of
                  either channel, the other's kept, it would hold.

The exit status is 1 when a link is below its floor or the sum is over the budget, 2 for a
command line it cannot read, and 0 otherwise.
"""
import argparse
import math
import sys
from collections import namedtuple
from fractions import Fraction

# edge/include/constants.h; the presets of ref_python/secure_link.py are the same, and ref_python/unit_tests.py
# (TestLinkBudget) holds these numbers to them.  Key rows and carousel fragments are the
# quantum-safe mode's, the only mode in use.
OVERHEAD = 32 + 16          # the packet header and the tag
SYMBOL_HEADER = 3           # a symbol's length and type
KEEP_DK = 3                 # eras an end keeps the secret half of each EK
Channel = namedtuple("Channel", "name packet block source key_rows fragments preset_pps preset_era_blocks")
FORWARD = Channel("forward", 1024, 22, 16, 1, 9, 2000, 90)
BACKWARD = Channel("backward", 256, 12, 8, 2, 36, 500, 40)

AT_THE_FLOOR = 1.9          # eras further apart than this ratio leave no margin before the factor of two

Link = namedtuple("Link", "role pps peer_pps trusted")

REFERENCE = (               # with no link named: the settings the documents name, one link each
    ("the presets", "enclave:500:2000"),
    ("backward at its lowest beside a fast forward channel, with a margin", "enclave:250:2000"),
    ("backward at its lowest of all, the forward channel at its floor", "enclave:130:220"),
    ("a data center in the external role: forward at its floor, with a margin", "external:220:500"),
)


def cycle_blocks(ch):
    """Blocks one carousel cycle takes."""
    return -(-ch.fragments // ch.key_rows)


def era_blocks(ch, pps):
    """Blocks in an era at `pps` packets a second (PROTOCOL-edge.md 3.1, "Eras at other rates"):
    the preset's length in seconds, rounded half up, and at least two carousel cycles."""
    return max((ch.preset_era_blocks * pps + ch.preset_pps // 2) // ch.preset_pps, 2 * cycle_blocks(ch))


def era_seconds(ch, pps):
    return era_blocks(ch, pps) * ch.block / pps


def carousel_seconds(ch, pps):
    return cycle_blocks(ch) * ch.block / pps


def wire(ch, pps):
    """Bytes a second the channel puts on the path: its own packets, before the IP and UDP headers."""
    return pps * ch.packet


def goodput(ch, pps):
    """Bytes a second of application data a correct sender carries."""
    return pps * (ch.source - ch.key_rows) * (ch.packet - OVERHEAD - SYMBOL_HEADER) / ch.block


def lowest_rate(ch, other, other_pps):
    """The lowest rate of `ch`, in whole packets a second, that keeps its eras within a factor of
    two of the other channel's while that one runs at `other_pps` (PROTOCOL-edge.md 3.1).  Rounded
    up, and in exact arithmetic: a rate one below would leave the eras just over a factor of two."""
    other_era = Fraction(era_blocks(other, other_pps) * other.block, other_pps)
    return math.ceil(cycle_blocks(ch) * ch.block / other_era)


def exact(seconds):
    """A time in seconds as an exact fraction: 0.1 is a tenth, not the binary float nearest it."""
    return Fraction(str(seconds)) if isinstance(seconds, float) else Fraction(seconds)


def timing_spare(fwd_pps, bwd_pps, rtt=0):
    """Seconds the timing of PROTOCOL-edge.md 4.1 has to spare, in exact arithmetic, at the end with
    the shorter era (the one it binds):  (KEEP_DK - 1) x era > era + the carousel cycle sent + the
    carousel cycle received + the round trip, so the spare is (KEEP_DK - 2) x era - both cycles - rtt.
    Across a path the EK crosses it one way and the CT the other, so the round trip comes out of the
    room to spare; on a local network it is about 0.  Negative: the timing fails by that much."""
    era = min(Fraction(era_blocks(FORWARD, fwd_pps) * FORWARD.block, fwd_pps),
              Fraction(era_blocks(BACKWARD, bwd_pps) * BACKWARD.block, bwd_pps))
    cycles = (Fraction(cycle_blocks(FORWARD) * FORWARD.block, fwd_pps)
              + Fraction(cycle_blocks(BACKWARD) * BACKWARD.block, bwd_pps))
    return (KEEP_DK - 2) * era - cycles - exact(rtt)


def timing_lowest(ch, fwd_pps, bwd_pps, rtt=0):
    """The lowest whole rate of `ch`, at or above its rate here and with the other channel's rate
    kept, at which the timing of 4.1 holds; None if none up to four times its preset rate does."""
    start = fwd_pps if ch is FORWARD else bwd_pps
    for pps in range(start, max(4 * ch.preset_pps, 2 * start) + 1):
        if timing_spare(*((pps, bwd_pps) if ch is FORWARD else (fwd_pps, pps)), rtt) > 0:
            return pps
    return None


Rates = namedtuple("Rates", "verdict at_floor ratio spare slow lowest holds_from")


def check_rates(fwd_pps, bwd_pps, rtt=0):
    """The two checks on a link's pair of rates, the timing across a path of round trip `rtt` seconds.

    verdict     "holds": both checks pass.  "measured": the eras are within a factor of two, but
                the timing of 4.1 fails.  "fails": the slower channel is below its floor.
    at_floor    the eras are within a factor of two with no margin
    ratio       the longer era over the shorter
    spare       seconds the timing of 4.1 has to spare at the end with the shorter era (negative:
                it fails by that much)
    slow        the channel with the longer era, and `lowest` its floor beside the other's rate
    holds_from  for "measured": (forward, backward), the lowest rate of each channel, the other's
                kept, at which the timing would hold (timing_lowest; None where none does)
    """
    era_f, era_b = era_seconds(FORWARD, fwd_pps), era_seconds(BACKWARD, bwd_pps)
    if era_f >= era_b:
        slow, slow_pps, lowest = FORWARD, fwd_pps, lowest_rate(FORWARD, BACKWARD, bwd_pps)
    else:
        slow, slow_pps, lowest = BACKWARD, bwd_pps, lowest_rate(BACKWARD, FORWARD, fwd_pps)
    ratio = max(era_f, era_b) / min(era_f, era_b)
    spare = timing_spare(fwd_pps, bwd_pps, rtt)
    verdict = "fails" if slow_pps < lowest else "holds" if spare > 0 else "measured"
    holds_from = None
    if verdict == "measured":
        holds_from = (timing_lowest(FORWARD, fwd_pps, bwd_pps, rtt), timing_lowest(BACKWARD, fwd_pps, bwd_pps, rtt))
    return Rates(verdict, verdict != "fails" and ratio > AT_THE_FLOOR, ratio, float(spare), slow, lowest, holds_from)


def parse_link(text):
    """ROLE:PPS[:PEER_PPS][:trusted] -> Link.  Raises ValueError with what is wrong."""
    parts = text.split(":")
    trusted = parts[-1] == "trusted"
    if trusted:
        parts = parts[:-1]
    if not 2 <= len(parts) <= 3 or parts[0] not in ("enclave", "external"):
        raise ValueError(f"{text!r} is not ROLE:PPS[:PEER_PPS][:trusted] with ROLE enclave or external")
    try:
        rates = [int(p) for p in parts[1:]]
    except ValueError:
        raise ValueError(f"{text!r}: the rates are whole packets a second") from None
    if any(r < 1 for r in rates):
        raise ValueError(f"{text!r}: a rate is at least 1 packet a second")
    entering = FORWARD if parts[0] == "enclave" else BACKWARD
    return Link(parts[0], rates[0], rates[1] if len(rates) == 2 else entering.preset_pps, trusted)


Row = namedtuple("Row", "link leaves pps wire goodput counts rates")


def assess(link, rtt=0):
    """What the tables print for one link: the channel that leaves, its two figures in bytes a
    second, what the link counts for, and the checks on its rates (the timing with round trip rtt)."""
    leaves = BACKWARD if link.role == "enclave" else FORWARD
    fwd_pps, bwd_pps = (link.peer_pps, link.pps) if link.role == "enclave" else (link.pps, link.peer_pps)
    on_wire, as_data = wire(leaves, link.pps), goodput(leaves, link.pps)
    return Row(link, leaves, link.pps, on_wire, as_data, as_data if link.trusted else on_wire,
               check_rates(fwd_pps, bwd_pps, rtt))


def how_long(seconds):
    days = seconds / 86400
    if days < 100:
        return f"{days:.0f} days"
    if days < 730:
        return f"{days:.0f} days ({days / 30.44:.1f} months)"
    return f"{days:.0f} days ({days / 365.25:.1f} years)"


def kb(bytes_per_second):
    return f"{bytes_per_second / 1e3:7.1f} kB/s"


def rates_text(r):
    if r.verdict == "fails":
        return f"BELOW THE FLOOR of {r.lowest}"
    if r.verdict == "holds":
        text = f"holds, {r.spare:.2f} s to spare"
    else:
        ways = [f"{name} at {pps}" for name, pps in zip(("forward", "backward"), r.holds_from) if pps is not None]
        text = (f"measured only (4.1 short by {abs(r.spare):.2f} s; "
                + (f"it holds with the {' or the '.join(ways)}" if ways
                   else "no rate of one channel up to four times its preset makes it hold")
                + ")")
    return text + (", at the floor" if r.at_floor else "")


def print_rows(rows, weights, labels=None):
    print("  link  this end  leaves by  packets/s  on the wire                 as data       counts for           "
          "by this link alone, the weights take  its rates")
    for i, row in enumerate(rows, 1):
        on_wire = f"{kb(row.wire)} ({row.wire * 8 / 1e6:.2f} Mbit/s)"
        print(f"  {i:4d}  {row.link.role:8s}  {row.leaves.name:9s}  {row.pps:9d}  {on_wire:26s}  {kb(row.goodput)}  "
              f"{kb(row.counts)} {'(data)' if row.link.trusted else '(wire)'}  {how_long(weights / row.counts):36s}  "
              f"{rates_text(row.rates)}")
        if labels:
            print(f"        {labels[i - 1]}")


def print_notes(rows):
    verdicts = {row.rates.verdict for row in rows}
    if "measured" in verdicts:
        print("  measured only: the eras are within a factor of two, so the link runs (3.1), but the timing of 4.1 does")
        print("    not hold: when the other channel is dark for about three seconds, an era of data can be lost.")
    if any(row.rates.at_floor for row in rows):
        print("  at the floor: the two ends' eras are almost a factor of two apart, with no margin.")
    for i, row in enumerate(rows, 1):
        r = row.rates
        if r.verdict == "fails":
            print(f"  link {i} will not hold: the {r.slow.name} channel's eras are {r.ratio:.1f} times the other end's, "
                  f"and its floor beside that rate is {r.lowest} packets a second (3.1).")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("links", nargs="*", metavar="ROLE:PPS[:PEER_PPS][:trusted]",
                    help="one enclave's links; with none, the presets and the floors")
    ap.add_argument("--weights-gb", type=float, default=1000, help="size of the weights in GB (default 1000)")
    ap.add_argument("--hold-days", type=float, help="days the enclave must hold out: sets the budget")
    ap.add_argument("--rtt", metavar="SECONDS", default="0",
                    help="round trip between the link's two ends, which the timing of 4.1 must also cover "
                         "(default 0: a local network; 0.1 to 0.3 between continents)")
    args = ap.parse_args(argv)
    if args.weights_gb <= 0 or (args.hold_days is not None and args.hold_days <= 0):
        ap.error("--weights-gb and --hold-days are greater than 0")
    try:
        rtt = exact(args.rtt)
    except (ValueError, ZeroDivisionError):
        rtt = None
    if rtt is None or rtt < 0:
        ap.error(f"--rtt {args.rtt}: a round trip is 0 or more seconds")
    weights = args.weights_gb * 1e9
    try:
        rows = [assess(parse_link(text), rtt) for text in args.links or [text for _, text in REFERENCE]]
    except ValueError as e:
        ap.error(str(e))

    print(f"What leaves an enclave by its edge links (quantum-safe mode; weights of {args.weights_gb:g} GB"
          + (f"; a round trip of {float(rtt):g} s" if rtt else "") + ")")
    if not args.links:
        print_rows(rows, weights, [f"{label}: {text}" for label, text in REFERENCE])
        print_notes(rows)
        print("  These are separate links, one a line, so no sum is printed.  Name an enclave's links to add them up.")
        return 0

    print_rows(rows, weights)
    total = sum(row.counts for row in rows)
    print(f"  the sum of what the {len(rows)} link{'s' if len(rows) != 1 else ''} count for: {total / 1e3:.1f} kB/s, "
          f"{total * 8 / 1e6:.2f} Mbit/s.  At that rate the weights take {how_long(weights / total)}.")
    print_notes(rows)
    failed = any(row.rates.verdict == "fails" for row in rows)
    if args.hold_days is not None:
        budget = weights / (args.hold_days * 86400)
        over = total > budget
        print(f"  the budget: {args.weights_gb:g} GB in {args.hold_days:g} days is {budget / 1e3:.1f} kB/s.  "
              f"The links take {100 * total / budget:.0f} % of it: {'OVER THE BUDGET' if over else 'within the budget'}.")
        failed = failed or over
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
