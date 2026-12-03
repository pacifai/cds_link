# Side-channel capacity measurement testbed

A controlled sender/receiver pair for **measuring how much data a network covert channel can carry**, so you can quantify your own exfiltration risk and size defenses against it. The client encodes a known random payload across a configurable set of covert dimensions, scales the rate to find the breaking point, and reports per-dimension survival plus the aggregate throughput a path sustains. The server decodes to a file for independent verification.

In this repository it sizes the question the edge link in [../edge](../edge) answers with fixed-size packets at a constant rate: how much a sender inside a weight enclave can leak, to its agents subnet or to the Internet, through the timing and shape of its traffic.  That link holds what leaves an enclave to a low, fixed rate; this testbed measures what an unshaped path beside it would carry.

`python3 selftest.py` checks the coder, the dimension toggles, the scoring and the server's handling of control lines, with no traffic beyond a local socket pair and a loopback bind.

> **Scope / intended use.** Measurement instrument, not an exfiltration tool. It transmits **only internally-generated random data** — there is deliberately no option to read and send a real file — between two endpoints you control, on a lab link (loopback, a veth/netns pair, or an isolated segment). Random bytes are also the correct max-entropy test vector for a capacity measurement. Run it only against hosts/networks you own or are authorized to test.

## Two transport modes

| Mode | Dimensions | Needs | Status |
|------|-----------|-------|--------|
| `udp` | timing (any M) + datagram **length** | nothing (plain sockets) | **tested** |
| `tcp` | timing + IP/TCP **header fields** + **behaviours** | root + scapy + controlled link | reference |

The `udp` mode is the privilege-free, validated path. The `tcp` mode crafts standalone packets (a real TCP stack would normalize or reject them — which is what a defender's normalizer does, so measure over the path you actually care about) and is provided as a reference implementation to validate on your own veth/netns setup.

## Covert dimensions

Each carrier packet stacks independent dimensions; one mixed-radix block is packed per carrier, so a corrupted field damages only that carrier's bits (keeping the BER curve smooth rather than avalanching).

| Dimension | Where | Bits/carrier | Mode | Group |
|-----------|-------|-------------|------|-------|
| `timing`  | inter-packet gap, base-M | log2(M) | udp, tcp | timing |
| `length`  | datagram size | log2(length-radix) | udp | header field |
| `ipid`    | IP identification | 16 | tcp | header field |
| `seq`     | TCP sequence number | 32 | tcp | header field |
| `window`  | TCP window | 16 | tcp | header field |
| `urg`     | TCP urgent pointer | 16 | tcp | header field |
| `dscp`    | IP DSCP (top 6 of TOS) | 6 | tcp | header field |
| `rst`     | RST flag present vs not | 1 (free) | tcp | behaviour |
| `retx`    | carrier sent twice vs once | 1 (costs a packet) | tcp | behaviour |
| `frag`    | fragmented vs not | 1 (disables `ipid`) | tcp | behaviour |

`timing` supports **any integer M ≥ 2** (mixed-radix coding — no power-of-two restriction), so you can fill in the alphabet-size-vs-error curve at M = 3, 5, 6, … not just doublings.

## Turning header-storage fields on or off

The whole point of the toggle is to isolate how much capacity the header-storage fields add on top of timing:

```
--no-header-fields            # pure timing (udp: drops length; tcp: drops ipid/seq/window/urg/dscp)
--use-header-fields           # all applicable header fields on   (same as --header-fields all)
--header-fields ipid,window   # granular: just these fields
--timing / --no-timing        # timing channel on/off
--behaviours all|none|rst,retx,frag    # tcp packet behaviours (default: rst, the free bit)
--dims timing,ipid,seq,...    # explicit override of the whole set
```

Example contrast on one random payload (loopback, M=6):

```
--no-header-fields  :  ~3.3 kbps usable   (timing only)
--use-header-fields :  ~12.6 kbps usable  (timing ~2.2k + length ~10.4k)   ~4x
```

That ratio is the risk answer: header-field channels multiplied sustainable covert throughput ~4× on this path. (`length` is lossless on loopback; over a real path it drops as sizes get rewritten — padding to a multiple of 8 bytes leaves 7 of its 10 bits — which is exactly what you're measuring.)

## Methodology

Per run, from the known payload vs. the decoded carriers:

- **Per-dimension error** — symbol-error rate (SER) for symbol channels (timing, length), bit-error rate (BER) for header bit-fields.
- **Per-dimension usable capacity** — an estimate of the capacity, in bits per carrier, of the channel the run measured: the rate an ideal code could reliably carry through it, each carrier taken as independent of the others. Since it bounds a leak, every choice in it errs upward ([`common.score_dimension`](common.py)):
  - *Symbol dimensions*: the capacity of the run's confusion matrix (for each symbol sent, how often each symbol was received, a lost carrier being an output of its own), by the Blahut–Arimoto iteration, which stops at an upper bracket; and never less than the M-ary symmetric channel at the measured SER, `log2(M) − H₂(p) − p·log2(M−1)`, the least any channel with that error rate carries when every symbol is sent equally often (Fano's inequality). Errors with structure cost little: sizes padded to a multiple of 8 bytes arrive "wrong" 7 times in 8 and still carry 7 of `length`'s 10 bits, and gaps read one symbol off 30% of the time still carry 1.93 of 3 bits at M=8 (1.89 with every symbol equally likely), where the symmetric figure alone gives 0.71 and 1.28.
  - *Bit-fields*: each bit position is a binary symmetric channel of its own, `Σᵢ (1−H₂(pᵢ))` over the carriers received, times the fraction received (a lost carrier is an erasure, not `width` bit flips). Bits a path rewrites cost only themselves; a change that spans bits, such as an offset added to the field, is counted as noise.
  - *Chance*: frequencies from a finite run read chance agreement as signal, so a channel that carries nothing measures as carrying something. The report's `chance` column is that figure for the run: the same estimate with the received column shuffled against the sent one. It is shown, not subtracted. It is small when every symbol has tens of carriers (M=4, 64 carriers: 0.2 bit), and large when the alphabet is large (`length`, 64 carriers: about 6 bits).
  - *Runs too short for the alphabet*: n carriers show at most n distinct values, so the estimate cannot exceed log2 of the values seen, and structure in a large alphabet (padding) looks no different from noise. When the estimate is within 0.25 bit of that ceiling, with fewer than 10 carriers per value seen, and the figure would be below log2(M), the dimension is counted as log2(M) and marked `*`: the run cannot bound it lower. Through a path that pads sizes, `length` needs about 1,300 carriers (a 2 KB payload at M=4) to be measured.
- **Aggregate throughput** = (Σ per-dimension usable bits/carrier) × carriers/sec.

Sweeping the base time `unit` (or M) traces the curve; the headline is the best usable bps. A 2-byte carrier index in each packet's payload handles loss/reorder so the measured capacity reflects the channel, not transport loss (it is measurement scaffolding, not covert payload; aggregate error still shows up in the sent.bin vs recv-file diff). Index 0 is the marker, so a run carries at most 65,535 carriers: the client refuses a payload that needs more before it sends anything, and so does the server.

## Ranking which channels leak most (`--run analyze`)

To prioritize mitigations, measure each dimension's share of the leak and the capacity reduction from blocking it, at one operating point:

```bash
python3 client.py --mode udp --run analyze --use-header-fields --roadmap
```

It runs the full stack plus a leave-one-out pass and prints:
- each dimension's usable bits/carrier and its **share** of total per-packet capacity (rate-independent; these sum to the whole leak);
- a **block** column: the throughput drop if you normalize that one dimension (leave-one-out, computed in bits/carrier so toggling `timing` doesn't distort it via the carrier-rate change — timing's variable gaps change the packet rate);
- with `--roadmap`, a greedy order — normalize the biggest channel first — each step annotated with a concrete mitigation from `common.MITIGATIONS`;
- interaction flags: a dimension whose removal *frees* a larger masked channel (e.g. fragmentation masks the IP-ID field) is called out, since blocking it helps only if the freed channel is normalized too.

Pick `--unit` near the capacity knee from a prior `--run sweep`; the ranking is most meaningful where throughput peaks. The richest ranking is in `tcp` mode (nine dimensions), which runs over the veth/netns setup below.

## Requirements

- Python 3.9+ (udp mode: stdlib only).
- tcp mode only: `pip install scapy`, root / `CAP_NET_RAW`, and ideally a veth/netns pair.

## Usage

Offline sanity check of the coder / toggles / scoring:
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

# rank which channels leak most + a mitigation roadmap
python3 client.py --mode udp --run analyze --use-header-fields --roadmap

# verify a run independently
cmp sent.bin recv_out/recv_run0.bin && echo identical
```

### TCP mode (root + scapy, over a veth/netns pair)

Measure crafted-packet channels between two namespaces so the result reflects the channel, not loopback quirks or a NAT:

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

Add behaviours with `--behaviours rst,retx,frag` (note `retx` and `frag` cost throughput — a packet and the `ipid` field respectively — so they're off by default; include them to measure their *survival*, which is often the point). A fragmented carrier carries 8 bytes of TCP payload, so that it splits into a first fragment holding the whole TCP header, with more-fragments set, and a second of 4 bytes; the receiver reads the bit from that flag.

The server answers a control line it cannot use (not JSON, a field missing or out of range) with an error and goes on serving, and binds each run's data port as the run names it.

## Tested vs reference

- **Tested here:** the mixed-radix coder (arbitrary M, error-locality), the dimension/group resolution and header-field toggle, per-dimension scoring and the capacity estimates against closed forms and the two examples above, the carrier limit, the server's control-line checks and data-port rebinding ([`selftest.py`](selftest.py)), and the full UDP path end-to-end (timing and length, file round-trip).
- **Reference (validate on your veth/netns):** the scapy TCP transport, the `frag` behaviour included. It needs raw sockets and a controlled link, so it has not been exercised in the environment this was developed in. If the sniffer captures 0 carriers, the cause is almost always `--iface`; confirm with `sudo tcpdump -ni <iface> 'tcp and dst port 9001'` while sending.

## Layout

```
README.md          this file
common.py          coder (mixed-radix), dimension spec, capacity math, group toggles
transport_udp.py   udp carrier: timing + length (no root)        [tested]
transport_tcp.py   tcp carrier: timing + header fields + behaviours [reference]
client.py          sender: random payload, dimension toggles, sweep, report
server.py          receiver: decode to recv_run<ID>.bin, both modes
selftest.py        offline checks for the pure logic and the server's control handling
```

A run writes `sent.bin` (the client's payload, `--sent-file`; ignored by git) in the directory it runs from, and the server writes `recv_run<ID>.bin` into `--out-dir` (default `recv_out`).
