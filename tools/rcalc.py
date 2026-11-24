#!/usr/bin/env python3
"""rcalc.py -- the guard's budgets, from the numbers in guard/include/guard_constants.h and the
PCIe line rates: the throughput ratio R of a guarded link against a plain one, the cell time,
how much one AES-GCM key seals per era (which fixes the grace eras), and what the cap means
for a body of weights.

    python3 tools/rcalc.py                    the tables for PCIe 5.0, 6.0 and 7.0 at x16
    python3 tools/rcalc.py --lanes 8          another link width
    python3 tools/rcalc.py --cap 120000       another cap, in readable bytes per second
    python3 tools/rcalc.py --era 0.5          another era length, in seconds

Everything is arithmetic on stated inputs: nothing here is measured.  The model:

  plain hop     a TLP of P payload bytes costs P + header + 8 framing bytes below Gen6
                (start token and link CRC); in flit mode (Gen6 on) framing is per flit and
                both links pay it alike.
  tunnel hop    a cell is one TLP of 4096 payload bytes, of which 16 are the tag and 4 the
                cell header, behind a 12-byte TLP header; the other 4076 carry inner TLPs
                whole, their own headers included.
  R             inner TLP bytes carried per wire byte on the tunnel hop, over the same on
                the plain hop.  Above 1 means the cell's large payload saves more framing
                than the tag costs.
"""
import argparse
from math import log2

CELL_PAYLOAD, CELL_TAG, CELL_HEADER, CELL_TLP_HEADER = 4096, 16, 4, 12      # guard_constants.h, section 1
FRAMING = 8                                                                 # start token 4 + link CRC 4, below Gen6
INNER_HEADER = 16                                                           # a 64-bit memory write
TLS13_BLOCKS_LOG2 = 34.5                                                    # RFC 8446 5.5: 2^24.5 records of 2^10 blocks
GENERATIONS = (                                                             # name, Gbit/s per lane, coding, flit mode
    ("PCIe 5.0 (32 GT/s, 128b/130b)", 32.0, 128 / 130, False),
    ("PCIe 6.0 (64 GT/s, flit)", 64.0, 236 / 256, True),
    ("PCIe 7.0 (128 GT/s, flit)", 128.0, 236 / 256, True),
)


def ratio(max_payload, flit, cell_payload=CELL_PAYLOAD):
    """R against a plain link whose TLPs carry max_payload bytes."""
    carried = cell_payload - CELL_TAG - CELL_HEADER
    if flit:
        return carried / (cell_payload + CELL_TLP_HEADER)
    plain = (max_payload + INNER_HEADER) / (max_payload + INNER_HEADER + FRAMING)
    return carried / (cell_payload + CELL_TLP_HEADER + FRAMING) / plain


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lanes", type=int, default=16)
    ap.add_argument("--era", type=float, default=1.0, help="era length in seconds (default 1)")
    ap.add_argument("--cap", type=float, default=60000, help="readable bytes per second (default 60000)")
    ap.add_argument("--weights-gb", type=float, default=100, help="size of the weights for the cap example")
    args = ap.parse_args()

    print("Throughput ratio R, tunnel against plain")
    payloads = (256, 512, 1024, 2048, 4096)
    print("  accelerator's Max_Payload_Size " + "".join(f"{p:>8d}" for p in payloads) + "    flit mode")
    for cell in (4096, 2048, 1024):
        row = "".join(f"{ratio(p, False, cell):8.3f}" for p in payloads)
        print(f"  cell payload {cell:5d}             {row}    {ratio(0, True, cell):.3f}" + ("   <- the guard's cell" if cell == CELL_PAYLOAD else ""))

    print(f"\nPer direction at x{args.lanes}, eras of {args.era:g} s")
    print("  link                              usable Gbit/s   cell time   cells per era   AES blocks per era   "
          "under the TLS 1.3 figure   grace eras")
    for name, per_lane, coding, flit in GENERATIONS:
        usable = per_lane * args.lanes * coding
        wire = CELL_PAYLOAD + CELL_TLP_HEADER + (0 if flit else FRAMING)
        cells_per_second = usable * 1e9 / 8 / wire
        cells = cells_per_second * args.era
        blocks = cells * (CELL_PAYLOAD - CELL_TAG) / 16 + cells           # the body's blocks, and one for the tag
        margin = 2 ** TLS13_BLOCKS_LOG2 / blocks
        grace = max(0, int(margin) - 1)
        print(f"  {name:32s}  {usable:11.1f}   {1e9 / cells_per_second:6.1f} ns   {cells / 1e6:8.2f} M      "
              f"2^{log2(blocks):4.1f}              {margin:5.1f} x                    {grace}")
    print("  (grace eras: how many more eras a key may serve when the next is late and still stay under the figure)")

    print(f"\nThe cap: {args.cap:g} readable bytes per second ({args.cap * 8 / 1e6:.2f} Mbit/s) through one guarded link")
    seconds = args.weights_gb * 1e9 / args.cap
    print(f"  {args.weights_gb:g} GB of weights would take {seconds / 86400:.0f} days ({seconds / 86400 / 365:.1f} years) to leave as readable output")
    print("  a release pattern of 64 intervals per era costs 5 bytes each, 320 bytes per era, out of the cap")


if __name__ == "__main__":
    main()
