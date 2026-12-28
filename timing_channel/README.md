# Side-channel capacity measurement testbed

A sender/receiver pair for **measuring how much data a network covert channel can carry**, so you can quantify an exfiltration risk and size defenses against it.  The client encodes a known random payload across a chosen set of covert dimensions (timing, header fields, packet behaviors), raises the rate to find the breaking point, and reports how well each dimension survived and the total throughput the path sustains.  The server decodes to a file for independent verification.

In this repository it sizes the problem the edge link in [../edge](../edge) solves with fixed-size packets at a constant rate: how much a sender inside a weight enclave could leak, to its agents subnet or to the Internet, through the timing and shape of its traffic.  The link holds what leaves an enclave to a low, fixed rate; this testbed measures what an unshaped path beside it would carry.

> **Scope.**  A measurement instrument, not an exfiltration tool.  It sends **only internally generated random data** (there is deliberately no option to send a real file) between two endpoints you control, on a lab link: loopback, a veth/netns pair (a virtual Ethernet cable into a separate Linux network namespace), or an isolated segment.  Random bytes are also the right test input for a capacity measurement, since they have maximum entropy.  Run it only against hosts and networks you own or are authorized to test.

## Contents

- [Two transport modes](#two-transport-modes)
- [Covert dimensions](#covert-dimensions)
- [Turning header fields on or off](#turning-header-fields-on-or-off)
- [Methodology](#methodology)
- [Ranking which channels leak most (`--run analyze`)](#ranking-which-channels-leak-most---run-analyze)
- [Requirements](#requirements)
- [Usage](#usage)
  - [UDP mode (no root)](#udp-mode-no-root)
  - [TCP mode (root + scapy, over a veth/netns pair)](#tcp-mode-root--scapy-over-a-vethnetns-pair)
- [Tested vs reference](#tested-vs-reference)
- [Layout](#layout)

## Two transport modes

| Mode | Dimensions | Needs |
|------|-----------|-------|
| `udp` | timing (any M) + datagram **length** | nothing (plain sockets) |
| `tcp` | timing + IP/TCP **header fields** + **behaviors** | root + scapy + controlled link |

`tcp` mode crafts standalone packets with scapy; [Tested vs reference](#tested-vs-reference) says which mode has been run end to end.  A real TCP stack would normalize or reject such packets, as a defender's normalizer does, so measure over the path you actually care about.

## Covert dimensions

Each carrier packet stacks independent dimensions.  One mixed-radix block (a number whose digits each have their own base) is packed per carrier, so a corrupted field damages only that carrier's bits and the error curve degrades smoothly.

| Dimension | Where | Bits/carrier | Mode | Group |
|-----------|-------|-------------|------|-------|
| `timing`  | inter-packet gap, base-M | log2(M) | udp, tcp | timing |
| `length`  | datagram size | log2(length-radix) | udp | header field |
| `ipid`    | IP identification | 16 | tcp | header field |
| `seq`     | TCP sequence number | 32 | tcp | header field |
| `window`  | TCP window | 16 | tcp | header field |
| `urg`     | TCP urgent pointer | 16 | tcp | header field |
| `dscp`    | IP DSCP (top 6 of TOS) | 6 | tcp | header field |
| `rst`     | RST flag present vs not | 1 (free) | tcp | behavior |
| `retx`    | carrier sent twice vs once | 1 (costs a packet) | tcp | behavior |
| `frag`    | fragmented vs not | 1 (disables `ipid`) | tcp | behavior |

`timing` takes **any integer M ≥ 2**, not only powers of two, so the alphabet-size-vs-error curve can be filled in at M = 3, 5, 6, ….

## Turning header fields on or off

The toggles isolate how much capacity the header fields add on top of timing:

```
--no-header-fields            # pure timing (udp: drops length; tcp: drops ipid/seq/window/urg/dscp)
--use-header-fields           # all applicable header fields (same as --header-fields all)
--header-fields ipid,window   # just these fields
--timing / --no-timing        # timing channel on/off
--behaviors all|none|rst,retx,frag    # tcp packet behaviors (default: rst, the free bit)
--dims timing,ipid,seq,...    # set the whole list explicitly
```

Example on one random payload (loopback, M=6):

```
--no-header-fields  :  ~3.3 kbps usable   (timing only)
--use-header-fields :  ~12.6 kbps usable  (timing ~2.2k + length ~10.4k)   ~4x
```

That ratio is the risk answer: on this path the header fields multiplied sustainable covert throughput about four times.  `length` is lossless on loopback.  Over a real path it drops as sizes are rewritten (padding to a multiple of 8 bytes leaves 7 of its 10 bits), which is exactly what you are measuring.

## Methodology

Each run compares the known payload with the decoded carriers:

- **Per-dimension error**: symbol-error rate (SER) for symbol channels (timing, length), bit-error rate (BER) for header bit-fields.
- **Per-dimension usable capacity**: an estimate, in bits per carrier, of the capacity of the channel the run measured, that is, the rate an ideal code could reliably carry through it, treating carriers as independent.  Since it bounds a leak, every choice errs upward ([`common.score_dimension`](common.py)):
  - *Symbol dimensions*: the capacity of the run's confusion matrix (for each symbol sent, how often each symbol was received, a lost carrier counting as an output of its own), computed by the Blahut–Arimoto iteration and stopped at an upper bracket.  It is never taken below the M-ary symmetric channel at the measured SER, `log2(M) − H₂(p) − p·log2(M−1)`: by Fano's inequality, the least any channel with that error rate carries when every symbol is sent equally often.  Structured errors cost little.  Sizes padded to a multiple of 8 bytes arrive "wrong" 7 times in 8 and still carry 7 of `length`'s 10 bits.  Gaps read one symbol off 30% of the time still carry 1.93 of 3 bits at M=8 (1.89 with every symbol equally likely), where the symmetric figure alone gives 0.71 and 1.28.
  - *Bit-fields*: each bit position is its own binary symmetric channel, `Σᵢ (1−H₂(pᵢ))` over the carriers received, times the fraction received (a lost carrier is an erasure, not `width` bit flips).  Bits a path rewrites cost only themselves; a change that spans bits, such as an offset added to the field, counts as noise.
  - *Chance*: frequencies from a finite run read chance agreement as signal, so a channel that carries nothing still measures as carrying something.  The report's `chance` column gives that figure for the run: the same estimate with the received column shuffled against the sent one.  It is shown, not subtracted.  It is small when every symbol has tens of carriers (M=4, 64 carriers: 0.2 bit) and large for a large alphabet (`length`, 64 carriers: about 6 bits).
  - *Runs too short for the alphabet*: n carriers show at most n distinct values, so the estimate cannot exceed log2 of the values seen, and structure in a large alphabet (padding) looks like noise.  So the dimension is counted as log2(M) and marked `*`, since the run cannot bound it lower, when all three hold:
    - the estimate is within 0.25 bit of that ceiling;
    - there are fewer than 10 carriers per value seen;
    - the estimate is below log2(M).

    Through a path that pads sizes, `length` needs about 1,300 carriers (a 2 KB payload at M=4) to be measured.
- **Aggregate throughput** = (Σ per-dimension usable bits/carrier) × carriers/sec.

Sweeping the base time `unit` (or M) traces the curve; the headline is the best usable bps.  Each packet's payload carries a 2-byte carrier index, so loss and reordering in transport do not count against the channel.  The index is measurement scaffolding, not covert payload, and overall errors still show in a diff of `sent.bin` against the received file.  Index 0 is the marker, so a run carries at most 65,535 carriers; the client and the server both refuse a payload that needs more, before anything is sent.

## Ranking which channels leak most (`--run analyze`)

To prioritize mitigations, `--run analyze` measures, at one operating point, each dimension's share of the leak and how much blocking it would reduce capacity (the command is under [Usage](#udp-mode-no-root)).  It runs the full set plus a leave-one-out pass and prints:

- each dimension's usable bits/carrier and its **share** of the total per-packet capacity (independent of rate; the shares sum to the whole leak);
- a **block** column: the throughput drop if that one dimension is normalized.  It is computed in bits/carrier, because timing's variable gaps change the packet rate, and toggling `timing` would otherwise distort it;
- with `--roadmap`, a greedy order (normalize the biggest channel first), each step with a concrete mitigation from `common.MITIGATIONS`;
- interaction flags: a dimension whose removal *frees* a larger masked channel (for example, fragmentation masks the IP-ID field) is called out, since blocking it helps only if the freed channel is normalized too.

Pick `--unit` near the capacity knee found by an earlier `--run sweep`: the ranking means most where throughput peaks.  `tcp` mode gives the richest ranking (nine dimensions), over the veth/netns setup below.

## Requirements

- Python 3.9+ (udp mode: standard library only).
- tcp mode only: `pip install scapy`, root or `CAP_NET_RAW`, and ideally a veth/netns pair.

## Usage

Offline check of the coder, the dimension toggles, the scoring and the server's control-line handling, with no traffic beyond a local socket pair and a loopback bind:

```bash
python3 selftest.py
```

### UDP mode (no root)

```bash
# receiver
python3 server.py --mode udp --out-dir recv_out

# sender: sweep rate, header fields on (timing + length)
python3 client.py --mode udp --use-header-fields --run sweep

# sender: pure timing, sweep the alphabet size (non-power-of-two M included)
python3 client.py --mode udp --no-header-fields --m-values 2,3,4,5,6,8,16

# rank which channels leak most, with a mitigation roadmap
python3 client.py --mode udp --run analyze --use-header-fields --roadmap

# verify a run independently
cmp sent.bin recv_out/recv_run0.bin && echo identical
```

### TCP mode (root + scapy, over a veth/netns pair)

Measure crafted-packet channels between two namespaces, so the result reflects the channel and not loopback quirks or a NAT:

```bash
sudo ip netns add rx
sudo ip link add veth-tx type veth peer name veth-rx
sudo ip link set veth-rx netns rx
sudo ip addr add 10.0.0.1/24 dev veth-tx && sudo ip link set veth-tx up
sudo ip netns exec rx ip addr add 10.0.0.2/24 dev veth-rx
sudo ip netns exec rx ip link set veth-rx up
sudo ip netns exec rx ip link set lo up

# receiver inside the namespace, sniffing veth-rx
sudo ip netns exec rx python3 server.py --mode tcp --iface veth-rx

# sender: timing + all header fields + the free RST bit
sudo python3 client.py --mode tcp --target 10.0.0.2 --use-header-fields --run sweep
```

Add behaviors with `--behaviors rst,retx,frag`.  `retx` costs a packet and `frag` costs the `ipid` field, so both are off by default; include them to measure whether they *survive* the path, which is often the point.  A fragmented carrier holds 8 bytes of TCP payload and splits into two fragments: the first holds the whole TCP header and has more-fragments set, and the second holds 4 bytes.  The receiver reads the bit from that flag.

The server answers a control line it cannot use (not JSON, a field missing or out of range) with an error and keeps serving.  It binds each run's data port as the run names it.

## Tested vs reference

- **Tested here:** the mixed-radix coder (any M, errors staying local), the dimension and group selection and the header-field toggle, per-dimension scoring and the capacity estimates against closed forms and the two examples above, the carrier limit, the server's control-line checks and data-port rebinding ([`selftest.py`](selftest.py)), and the full UDP path end to end (timing and length, file round trip).
- **Reference (validate on your veth/netns):** the scapy TCP transport, including the `frag` behavior.  It needs raw sockets and a controlled link, so it has not been exercised where this was developed.  If the sniffer captures 0 carriers, the cause is almost always `--iface`; confirm with `sudo tcpdump -ni <iface> 'tcp and dst port 9001'` while sending.

## Layout

```
README.md          this file
common.py          coder (mixed-radix), dimension spec, capacity math, group toggles
transport_udp.py   udp carrier: timing + length (no root)        [tested]
transport_tcp.py   tcp carrier: timing + header fields + behaviors [reference]
client.py          sender: random payload, dimension toggles, sweep, report
server.py          receiver: decode to recv_run<ID>.bin, both modes
selftest.py        offline checks for the pure logic and the server's control handling
```

A run writes `sent.bin` (the client's payload; `--sent-file` renames it; ignored by git) in the directory it runs from, and the server writes `recv_run<ID>.bin` into `--out-dir` (default `recv_out`).
