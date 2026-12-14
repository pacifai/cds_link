# ref_python
## The Python references

This directory holds the Python implementations that the C is checked against byte for byte.  [`secure_link.py`](secure_link.py) and its tools are the edge link's reference: they implement [`PROTOCOL-edge.md`](../SPEC/PROTOCOL-edge.md) (version 9), and the C peer in [`../edge`](../edge) follows them.  This README covers them.  [`guard_ref.py`](guard_ref.py), the guard's reference (version 10), has one row in the [file table](#what-is-in-the-box).  The original implementation (protocol version 7) is in the git history.

The slides, [`docs/Overview.pptx`](../docs/Overview.pptx), present the approach and the measured results of the threat suite, the micro-benchmarks and the live throughput sweep.  Those figures come from [`link_tests.py`](link_tests.py), measured on 2026-11-20 on an Apple M3 Pro; the slide notes say how.  The scenario counts and threat tables are a snapshot of that date; the C threat suites have grown since (29 scenarios for the edge link, 31 for the guard).

The edge link joins two ends: the **enclave**, inside a network that holds model weights, and the **external**, the other end.  Its main use joins a weight enclave to a subnet of agents, whose gateway is the external: the agents' requests go in on the forward channel and the model's answers come out on the backward one.  The two are usually on one local network, but may be across a wide-area one.  The same link joins two data centers, or a data center and the Internet.  It is designed for the worst case, the open Internet.  [PROTOCOL-edge.md, "Terms"](../SPEC/PROTOCOL-edge.md#terms) defines the words used below (run, block, row, era, `K0`, `EK`, `CT`, carousel).

The link is two independent one-way UDP channels (data diodes):

```
             forward: 1,024-byte packets, 2,000 per second
  external  ──────────────────────────────────────────────▶  enclave
            ◀──────────────────────────────────────────────
             backward: 256-byte packets, 500 per second            (defaults)
```

The defaults are unequal on purpose.  A channel that leaves an enclave is held to a low rate, which bounds what can be exfiltrated through it; a channel that enters one can be much faster (PROTOCOL-edge.md, "Where the link runs").

Each channel sends fixed-size packets at a constant rate, with decoys (symbol type `dummy`) when idle, so an observer learns neither timing nor volume.  Every packet is encrypted and authenticated (AEAD: authenticated encryption with associated data).  Losses are repaired by forward error correction (FEC), never by retransmission; nothing is acknowledged.  Keys are renewed about once a second, in numbered **eras**, by an independent key exchange per direction.  That gives forward secrecy (a later key theft cannot read earlier traffic) and post-compromise security (an intruder loses access once fresh keys are made without it).

Two modes differ only in the key exchange:

| Mode | Key exchange |
|---|---|
| `classical` | X25519 |
| `pq` (quantum-safe) | Hybrid X25519 + ML-KEM-768 (the NIST post-quantum key encapsulation) |

Only `pq` is in use.  **Classical mode is deprecated and switched off** (`secure_link.CLASSICAL_MODE`).  The long-term strength of classical cryptography is uncertain (a quantum computer, or new attacks such as AI-driven ones), and a recording of classical traffic can be read by anyone who later breaks X25519 and holds the pre-shared key (PSK).  `secure_link.py`, `network_tests.py` and `Peer` refuse classical mode.  Its code stays until it is removed: `unit_tests.py` switches it on and keeps checking it, and `link_tests.py` and `pipe_tool.py` (the interop test) run it only when it is named, turning the switch on for that run.

> **Status.** A complete, tested reference implementation in Python, not a hardened production library.  See [Limitations](#limitations).

---

## Contents

1. [Getting started](#getting-started)
   - [What is in the box](#what-is-in-the-box)
   - [Installation](#installation)
   - [Check that it works](#check-that-it-works)
2. [Testing](#testing)
   - [The tools at a glance](#the-tools-at-a-glance)
   - [Component tests: `unit_tests.py` and `link_tests.py`](#component-tests-unit_testspy-and-link_testspy)
   - [Testing a real link: `network_tests.py`](#testing-a-real-link-network_testspy)
   - [Two-machine demo: `secure_link.py`](#two-machine-demo-secure_linkpy)
3. [Using the link in your own program](#using-the-link-in-your-own-program)
   - [Quick start](#quick-start)
   - [Building peers yourself](#building-peers-yourself)
   - [Keys to provision](#keys-to-provision)
   - [Configuration](#configuration)
   - [Monitoring and alarms](#monitoring-and-alarms)
4. [Command-line reference](#command-line-reference)
   - [`network_tests.py`](#network_testspy)
   - [`secure_link.py`](#secure_linkpy)
   - [`unit_tests.py`](#unit_testspy)
   - [`link_tests.py`](#link_testspy)
5. [Design and security](#design-and-security)
   - [How it works](#how-it-works)
   - [Threat model](#threat-model)
   - [Performance](#performance)
   - [Limitations](#limitations)

---

## Getting started

### What is in the box

| File | Contents |
|---|---|
| [`secure_link.py`](secure_link.py) | The protocol, as a Python module.  Run directly: a smoke test, or one end of a two-machine demo. |
| [`network_tests.py`](network_tests.py) | End-to-end tests of a running link, across two hosts or two local processes. |
| [`unit_tests.py`](unit_tests.py) | 141 seeded unit tests: the components, the classical-mode switch, the key files, the verdicts of `network_tests.py`, and the link budget calculator and demo tools in [`../tools`](../tools). |
| [`link_tests.py`](link_tests.py) | The threat suite and benchmarks, both ends in one process. |
| [`pipe_tool.py`](pipe_tool.py) | One end of the link as a raw byte pipe (stdin in, stdout out), for the C interop test. |
| [`guard_ref.py`](guard_ref.py) | The reference for the *guard* (protocol version 10, [`../SPEC/PROTOCOL-guard.md`](../SPEC/PROTOCOL-guard.md)): its key derivations, the exchange with ML-KEM-1024, the cell codec, packing of PCIe packets (TLPs) into cells, sealed records, a policy's canonical bytes.  Not part of the edge link; it writes the vectors the C guard is checked against, and `python3 guard_ref.py selftest` checks it against itself. |
| [`reqs.sh`](reqs.sh) | Installs the Python packages: `numpy`, `cryptography`, `pqcrypto`, `kyber-py`. |
| `README.md` | This file. |

The C tests use this directory too: [`gen_vectors.py`](../core/primitives/tests/gen_vectors.py) generates their expected values from `secure_link.py`, [`gen_vectors_v10.py`](../core/primitives/tests/gen_vectors_v10.py) the guard's from `guard_ref.py`, and [`../edge/tests/interop.sh`](../edge/tests/interop.sh) runs `pipe_tool.py` against the C peer.  The C build and its targets are in [docs/BUILDING.md](../docs/BUILDING.md).

### Installation

Requires Python 3.8+.

```bash
pip install numpy cryptography   # required
pip install pqcrypto             # ML-KEM-768, fast (C)
pip install kyber-py             # ML-KEM-768, pure Python
```

Every link runs in quantum-safe mode, so one of the two ML-KEM libraries is needed; `pqcrypto` is used when both are installed.  Deriving identities from a passphrase needs `kyber-py`, because they include ML-KEM-768 keys made from a seed.

If `pip` refuses a system-wide install, use a virtual environment: `python3 -m venv linkenv && source linkenv/bin/activate`.

### Check that it works

```bash
python3 secure_link.py                                 # smoke test: a short transfer each way
python3 unit_tests.py                                  # unit tests
python3 network_tests.py echo --duration 10 --seed 1   # end-to-end, two local processes
```

| Command | Expected |
|---|---|
| [`secure_link.py`](secure_link.py) | One line for quantum-safe mode, with `intact=True` for each channel, and one saying that classical mode is skipped. |
| [`unit_tests.py`](unit_tests.py) | Ends with `OK`. |
| [`network_tests.py`](network_tests.py) | Ends with `VERDICT: PASS`. |

Without an ML-KEM library the smoke test has nothing to run, the unit tests skip their quantum-safe parts, and `network_tests.py` stops with an error.

---

## Testing

### The tools at a glance

| Tool | The question it answers |
|---|---|
| [`unit_tests.py`](unit_tests.py) | Is each component correct: FEC, key exchange, packet format, timers? |
| [`link_tests.py`](link_tests.py) | Does the protocol resist each attack in the [threat model](#threat-model)?  What is the per-packet cost?  Both ends run in one process. |
| [`network_tests.py`](network_tests.py) | Does a deployed link deliver data intact, at what rate, and under attack? |
| [`secure_link.py`](secure_link.py) | Does it run (smoke test)?  What does a live link look like (two-machine demo)? |

All four run quantum-safe mode.  Options are in the [Command-line reference](#command-line-reference).

### Component tests: `unit_tests.py` and `link_tests.py`

```bash
python3 unit_tests.py                    # default seed
python3 unit_tests.py --seeds 999 -j 0   # seeds 0..999, in parallel
python3 link_tests.py threats            # threat suite (a few minutes)
python3 link_tests.py bench              # per-packet CPU cost
python3 link_tests.py sweep              # live throughput sweep
python3 link_tests.py threats classical  # the same suite in the deprecated classical mode
```

- **Unit tests** are seeded.  A failure report names the seed and the test, so it can be reproduced.  Quantum-safe tests are skipped without an ML-KEM library.
- **The threat suite** runs 25 scenarios and reports each as **PASS**, **FAIL** or **GAP** (a known limitation, shown on every run).  It needs an ML-KEM library.  Expect no FAIL and no GAP in quantum-safe mode.  A classical run shows two GAPs (a quantum adversary with the PSK, passive and active); see [Limitations](#limitations).
- **`bench` and `sweep`** measure one host, with both ends in one process.  For a real link, use `network_tests.py scale`.

### Testing a real link: `network_tests.py`

`network_tests.py` tests a deployed link, across two hosts or two local processes.

The **origin** sends numbered, checksummed **records** (1,000 bytes by default).  The other end checks each record and echoes it, and the origin compares.  So one host can report which records were lost, in which direction, and any that came back corrupted, duplicated or reordered.

The origin is the external by default: records go out on the forward channel and come back on the backward channel.  `--origin-role enclave` swaps the ends.

#### The three tests

| Test | What it does |
|---|---|
| `echo` | Constant load for `--duration` seconds.  Any lost or corrupted record is a failure. |
| `scale` | Steps up the packet rate of the origin's channel and reports the highest rate sustained.  A step where a host could not hold the rate is reported as not sustained.  Loss above `--max-loss` at a step both hosts held is a failure, since the link or the network lost it. |
| `attack` | `echo` under injected attacks (`--attacks`, `--attack-rate`).  A corrupted record delivered is a failure; loss is a warning unless `--max-loss` is set. |

Every test requires `--duration` and `--seed`.  The seed fixes the record contents and every attack decision, so a run is reproducible.

#### Running it

One host, two processes (the default):

```bash
python3 network_tests.py echo   --duration 30 --seed 1
python3 network_tests.py scale  --duration 60 --seed 1 --pps-list 1000,2000,4000
python3 network_tests.py attack --duration 30 --seed 1 --attacks drop,tamper --attack-rate 0.05
```

Two hosts: give both the same options apart from `--role`, `--peer` and `--listen`, and start the echoing end first (the enclave, by default).

```bash
enclave$  python3 network_tests.py echo --duration 30 --seed 1 --secret "..." --role enclave  --peer EXTERNAL_HOST:5001 --listen 5000
external$ python3 network_tests.py echo --duration 30 --seed 1 --secret "..." --role external --peer ENCLAVE_HOST:5000  --listen 5001
```

#### Reading the result

| Verdict | Meaning |
|---|---|
| **PASS** | No loss, no corruption, and both hosts held the rate. |
| **WARN** | Usable, but with loss within `--max-loss`, an alarm, or a host that could not hold the rate. |
| **FAIL** | A record came back corrupted, duplicated or reordered, or loss exceeded `--max-loss`. |
| **ERROR** | The test could not run: no link, or mismatched options. |

The report also lists each lost record (time sent, direction), both ends' link counters over the same window, and host health: achieved against configured packet rate, receive-queue depth, kernel drops, and round-trip trend.

A host that cannot hold the configured rate looks healthy at first, then drops data.  If one is flagged, find the sustainable rate with `scale` and set `--external-pps` or `--enclave-pps`.

#### The mode

Quantum-safe key objects are large enough that the backward channel reserves two key rows per block, which lowers its goodput (see [Performance](#performance)).  The tests size their load to match.

### Two-machine demo: `secure_link.py`

Run with a role, [`secure_link.py`](secure_link.py) is one end of a live link.  Each end sends a numbered line twice a second and prints lines sent (`TX`), lines received (`RX`) and alarms.  Start order does not matter.

```bash
external$ python3 secure_link.py --external ENCLAVE_HOST:5000  --listen 5001 --secret "..."
enclave$  python3 secure_link.py --enclave  EXTERNAL_HOST:5001 --listen 5000 --secret "..."
```

For verdicts, loss accounting and reproducible runs, use [`network_tests.py`](network_tests.py).

---

## Using the link in your own program

### Quick start

`make_link` builds both ends in one process, over loopback, with fresh keys:

```python
import os, threading, time
import secure_link as L

received = bytearray()
enclave, external, psk = L.make_link(
    mode="pq",                            # quantum-safe; classical is switched off
    on_enclave_data=received.extend,      # callback for bytes arriving at the enclave
)

stop = threading.Event()
enclave.start(stop)                       # background send and receive threads
external.start(stop)

external.feed(os.urandom(1_000_000))      # external -> enclave
time.sleep(2.0)

stop.set(); enclave.join(); external.join()
enclave.flush()                           # deliver anything still buffered
print("delivered", len(received), "bytes")
```

`feed()` queues bytes and blocks while the queue is full.  Received bytes arrive in order through the callback, in arbitrary chunks.  For the other direction, use `enclave.feed()` and `on_external_data`.

### Building peers yourself

In a deployment, each end is a `Peer` on its own host:

```python
fwd = L.forward_config()      # forward channel  (external -> enclave)
bwd = L.backward_config()     # backward channel (enclave -> external)

# on the external
external = L.Peer("external", psk, send_cfg=fwd, recv_cfg=bwd, on_data=handle_bytes_from_enclave,
                  static_sk=external_sk, peer_static_pk=enclave_pk, mode="pq",
                  bind=("0.0.0.0", 5001), dest=("ENCLAVE_HOST", 5000))

# on the enclave: channels and keys reversed
enclave = L.Peer("enclave", psk, send_cfg=bwd, recv_cfg=fwd, on_data=handle_bytes_from_external,
                 static_sk=enclave_sk, peer_static_pk=external_pk, mode="pq",
                 bind=("0.0.0.0", 5000), dest=("EXTERNAL_HOST", 5001),
                 counter_file="enclave.counter", high_water_file="enclave.high")
```

Both ends need identical channel settings, the same mode, and the same version of `secure_link.py`; otherwise each rejects the other's packets.  `close()` releases the UDP port.

`counter_file` keeps this end's packet counter across restarts, and `high_water_file` the highest counter accepted from the peer (PROTOCOL-edge.md 5.1).  Each holds one 8-byte value, written to a temporary name and renamed into place.  Without them the counter starts from the wall clock and no high-water mark is kept, so packets of an earlier run are not recognized as old.  That is a testing mode: replay protection does not survive a restart.

### Keys to provision

- **Pre-shared key (PSK).** 32 bytes held by both ends and mixed into every derived key.  It is stored as **two 32-byte shares in two places** (`psk_from_shares(a, b)`), so a leak from one place does not reveal it.  Even whole, the PSK alone can neither decrypt nor impersonate.
- **Identity keys.** A long-term X25519 key pair per end, in both modes.  Each end holds its own private key and the peer's public key.  A run cannot be adopted without them, and every era key is bound to both ends' identities, so the holder of one end's keys cannot pose as the other end.
- **Quantum-safe mode adds** a long-term ML-KEM-768 key pair per end (`kem-secret-key`, `peer-kem-public-key`) and a 32-byte **pair secret** (`pair-secret`), the same in both key files.  The pair secret is mixed into `K0` and every era key, and the ML-KEM keys add two encapsulations to each era secret.  So even a quantum attacker holding the whole PSK needs one end's key file to break the link.

```sh
python3 secure_link.py --keygen keys/     # enclave.key, external.key, psk-share-b.key
```

Install `enclave.key` on the enclave and `external.key` on the external (mode 0600).  Install `psk-share-b.key` on both, somewhere apart from the key file: another disk, a token, a separately provisioned secret store.  Then run with `--key-file` and `--psk-share-file`, or in code:

```python
psk, sk, peer_pk = L.load_keys("enclave", "keys/enclave.key", "/secure/psk-share-b.key", "pq")
```

`load_keys` checks the keys as the C does, and refuses a bad one with an error naming its file (the command-line tools then stop).  It requires that:

- a key or share file is its owner's alone (no permission bit for group or others: `chmod 600`);
- the peer's X25519 key is not a low-order point;
- this end's ML-KEM key passes FIPS 203's checks and decapsulates what is encapsulated to it;
- the peer's ML-KEM key passes the modulus check.

`Peer` applies FIPS 203's checks to identity keys given in code, so no ML-KEM call on them can fail in a running thread.

Deriving everything from one passphrase (`--secret`, `derive_psk`, `derive_identity`) is for tests only: one phrase gives the PSK and both identity keys, and can be guessed offline from a single recorded packet.

**Era keys** are ephemeral.  Each era the receiver of a channel publishes a fresh public key, the sender encapsulates to it, and both delete the old secrets.  That is the source of forward secrecy and post-compromise security.

### Configuration

Each channel is a `ProtocolConfig`.  `forward_config()` and `backward_config()` return the defaults, and keywords override them: `forward_config(interval=0.001, r=8)`.

| Setting | Meaning | Default (forward / backward) |
|---|---|---|
| `packet_size` | Packet size on the wire, in bytes.  The two channels' sizes must differ (`Peer` refuses equal sizes): an end drops unread any packet not of the size it receives, so its own packets reflected back are never taken as the peer's (PROTOCOL-edge.md 4.2). | 1024 / 256 |
| `interval` | Seconds between packets. | 0.0005 / 0.002 |
| `k`, `r` | Source and repair packets per FEC block; any `r` may be lost. | 16, 6 / 8, 4 |
| `era_blocks` | Era length, in blocks: keys change this often. | 90 / 40 (about 1 s) |
| `key_rows_classical` | Rows of every block that carry key frames, in classical mode. | 1 / 1 |
| `key_rows_pq` | The same in quantum-safe mode, where the key objects are larger. | 1 / 2 |
| `keep_dk` | Own eras whose decapsulation keys are kept, so a ciphertext made for a recent key can still be opened.  At least 2. | 3 |
| `keep_eras` | Peer eras whose keys are kept, for late packets.  At least 2. | 4 |
| `stall_eras` | Eras without a new era key before a stall alarm. | 3 |
| `trial_interval_packets` | A packet with an unknown run id is tried at most once per this many received packets, per kind of row.  A random extra (less than this many again) is added each time, from a generator seeded by `os.urandom`, so junk cannot be timed to take every trial.  0 means `m` (`k + r`). | 0 |
| `rejoin_blocks` | A counter jump beyond this many blocks restarts the reorder window instead of counting the gap as lost blocks. | 1000 |
| `reorder_window` | Blocks the stream may run ahead of an incomplete block before that block is declared lost. | 8 |
| `loss_timeout_blocks` | Block-durations after which an incomplete block is declared lost, once a later block is arriving or the channel is silent. | 2 |
| `delay_alarm_s` | Lag beyond the fastest path, in seconds, that raises a delay alarm.  0 disables it. | 0 |
| `clock_tolerance` | How fast the delay baseline may creep, in seconds per second, to allow for two drifting clocks. | 0.0001 |
| `socket_buffer_s` | Seconds of traffic the socket buffers are sized for. | 1 |

An era must have room for two full carousel passes, `era_blocks × key_rows ≥ 2 × cycle` (PROTOCOL-edge.md 3.1); `Peer` checks this at start-up.

**The rate of a channel that leaves an enclave is an exfiltration bound:** it caps what can leak out through this link.  In a deployment the network designers fix both rates in the link's hardware.  Here each channel's `interval` stands in for that.  Two rules say how to set them (PROTOCOL-edge.md, "Where the link runs"):

- **One end holds weights.** It is the enclave, and the backward channel is the limit.  Set it to the leak rate you accept, down to 250 packets a second (`backward_config(interval=1/250)`), or 130 if the forward channel is at its floor.  The forward channel runs at 220 packets a second or more (1.2 Mbit/s of goodput, 1.8 Mbit/s on the wire), and as fast above that as the two hosts sustain (`network_tests.py scale`).
- **Both ends hold weights.** The forward channel leaves an enclave too, so it runs at its floor (`forward_config(interval=1/220)`).  The backward channel runs at 1 Mbit/s on the wire or lower (488 packets a second, 0.40 Mbit/s of goodput), down to its floor.

Bounds add over an enclave's links, so its limit is a budget for their sum (PROTOCOL-edge.md, "An enclave's budget").  Each link counts at the rate its leaving channel puts on the wire: 128 kB a second at the backward preset.  Only behind a trusted hardware sender may it count at its application-data rate instead (51 kB a second).  Both are proved under stated assumptions in [`../formal/CdsLink/Exfil.lean`](../formal/CdsLink/Exfil.lean).  [`../tools/link_budget.py`](../tools/link_budget.py) totals an enclave's links and checks their rates.  Nothing in this prototype enforces a rate yet: you are trusted to set the right ones (PROTOCOL-edge.md section 8).

The floors keep the two ends' eras within a factor of two of each other.  Below 400 forward or 250 backward packets a second they are measured, not proved (PROTOCOL-edge.md 3.1, "Setting the rates").  They also assume a local network, because the timing condition behind them includes the round trip (PROTOCOL-edge.md 4.1: `(keep_dk − 1) × era > era + the two carousel cycles + the round trip`, for both ends).  At 250 backward beside 2,000 forward it leaves 0.027 s of slack; at 400 forward beside 500 backward, 0.033 s.  Across a path with a 0.1 s round trip it holds from 274 backward packets a second beside 2,000 forward, or 463 forward beside 500 backward.  `link_budget.py --rtt SECONDS` checks a link's rates for a given round trip and reports the lowest rate of either channel at which they hold.

Every channel setting is per direction, so the forward channel can even be given the backward preset (`send_cfg` and `recv_cfg` both from `backward_config()`).  The C peer cannot do this, and no test here runs it.

### Monitoring and alarms

Set `peer.on_alarm = callback`; it is called as `callback(kind, detail)`:

| Kind | Meaning |
|---|---|
| `"loss"` | A block lost more packets than FEC can repair.  Its bytes are missing from the delivered stream. |
| `"stall"` | No new packet has opened under an era key for `stall_eras` of the peer's eras, whatever arrived meanwhile (nothing, data under `K0`, junk, a replayed or locked-out run).  Keys are not being renewed: the key rows are being dropped, the peer holds no key of ours, a rolled-back counter file has locked the peer out, or the peer has gone silent. |
| `"delay"` | A packet arrived more than `delay_alarm_s` behind the fastest path seen.  Disabled by default. |

If, over those `stall_eras` eras, nothing new from the peer's current run has authenticated under any key (`K0` included), the alarm also wipes the era keys held (PROTOCOL-edge.md 4.2 step 6).  It wipes those of every era up to the newest the peer's counter has reached, and keeps a key that came ahead of its era; while new packets arrive, the counter ages the keys out instead.  This silence is timed on the monotonic clock from the last such packet, and checked on every received datagram as well as when idle.  A replay of a packet already held does not restart it, and junk arriving faster than the receive timeout cannot put it off.  When traffic resumes, the carousel's repeats bring the current keys back.

`peer.health()` returns `max_used_gen` (the newest peer era opened under an era key), `gen_stalled`, `worst_delay_s`, `lost_blocks`, `lost_by_timeout`, `gen_stall_alarms` and `delay_alarms`.

`peer.rx` and `peer.tx` hold running counters, among them:

| Counter | Counts |
|---|---|
| `old_run` | Packets of another run at or below the high-water mark. |
| `untried` | Unknown run ids over the trial budget. |
| `runs` | Peer runs adopted. |
| `rejoin` | Counter jumps that restarted the reorder window. |
| `not_ready` | Data of an era whose key is not yet held. |
| `bootstrap_pkts` | Rows opened under `K0`. |
| `k0_data_dropped` | Application symbols refused because they arrived under `K0` or in a key row. |
| `eras_keyed`, `key_objects` | Eras for which an exchange gave an era key; key objects reassembled. |
| `tx["stale_peer_eks"]` | Peer keys dropped as not heard for `keep_dk − 1` eras. |
| `rx["errors"]`, `tx["errors"]` | A thread that stopped on an exception (also reported as an `"error"` alarm). |
| `rx["prejoin_blocks"]` | Blocks sent before a receiver joined; they are not counted as loss. |

A peer started with `start()` runs its own timers.  If you call `process()` yourself, also call `peer.tick()` periodically.  `peer.pending_chunks()` reports how many `feed()` chunks are still queued.

---

## Command-line reference

Each tool prints its options with `--help`, except [`link_tests.py`](link_tests.py), which takes positional arguments only.

### `network_tests.py`

```
python3 network_tests.py {echo|scale|attack} --duration SECONDS --seed N [options]
```

The **origin** is the end that sends the records and checks the echoes: the external, unless `--origin-role enclave`.

#### Every test

| Option | Meaning |
|---|---|
| `--duration SECONDS` | Measurement time.  **Required.**  In `scale`, the total, split equally between steps (at least 3 s each). |
| `--seed N` | Integer.  **Required.**  Fixes record contents and attack decisions. |
| `--mode pq` | Quantum-safe mode, the default; needs `pqcrypto` or `kyber-py` on both hosts.  `classical` is refused. |
| `--secret TEXT` | Passphrase the keys are derived from; the same on both ends.  Default: a built-in one, for testing only. |
| `--record-size BYTES\|LO-HI` | Record size, or a range to draw sizes from.  Default 1000; allowed 16 to 16384. |
| `--echo full\|receipt` | `full`: records are echoed whole (default for `echo` and `attack`).  `receipt`: only which records arrived is returned (default for `scale`), so the origin's channel can be loaded beyond the return channel's capacity. |
| `--load-fraction F` | Offered load as a fraction of channel capacity.  Default 0.6 with `--echo full`, 0.8 with `receipt`. |
| `--load-mbps MBIT` | Offered load in Mbit/s.  Overrides `--load-fraction`. |
| `--max-loss PCT` | Record loss, in percent, above which the verdict is FAIL.  Default 0 for `echo`, 0.1 per step for `scale`; unset for `attack`, where loss gives WARN. |
| `--max-late PCT` | Late packets, in percent, above which the verdict is WARN.  Default 10. |
| `--progress SECONDS` | Interval between progress lines.  Default 2. |
| `--json FILE` | Also write the full results to `FILE`. |
| `--strict` | Exit with code 1 on WARN. |
| `--quiet` | Print only the result. |

#### The channel

| Option | Meaning |
|---|---|
| `--origin-role external\|enclave` | Which end is the origin.  Default `external`. |
| `--external-pps N` | Packet rate of the forward channel.  Default 2,000.  Not allowed in `scale` when the external is the origin. |
| `--external-size BYTES` | Packet size of the forward channel.  Default 1,024. |
| `--enclave-pps N` | Packet rate of the backward channel.  Default 500.  Not allowed in `scale` when the enclave is the origin. |
| `--enclave-size BYTES` | Packet size of the backward channel.  Default 256. |

#### `scale`

| Option | Meaning |
|---|---|
| `--pps-list A,B,C` | Packet rates to step through, on the origin's channel. |
| `--pps-start N` | First rate, when `--pps-list` is not given.  Default 1,000. |
| `--pps-end N` | Last rate.  Default 8,000. |
| `--steps N` | Number of steps, geometrically spaced.  Default 4. |

#### `attack`

| Option | Meaning |
|---|---|
| `--attacks A,B,...\|all` | Attacks to inject, from the table below.  **Required** for `attack`. |
| `--attack-rate P` | Per-packet probability, for each attack.  Default 0.05. |
| `--attack-window N` | Packets: displacement for `reorder`, run length for `burst`.  Default 8. |
| `--attack-ms MS` | Hold time for `delay`, in milliseconds.  Default 40. |
| `--attack-on external\|enclave\|both` | Whose outgoing packets are attacked.  Default `both`. |

| Attack | Effect on the wire, and the expected outcome |
|---|---|
| `drop` | Deletes packets at random.  FEC repairs up to `r` per block. |
| `burst` | Deletes `--attack-window` consecutive packets.  A burst longer than `r` loses the block, which is reported. |
| `tamper` | Flips one bit.  The packet fails authentication and becomes an erasure. |
| `duplicate` | Sends packets twice.  The copy is ignored. |
| `replay` | Re-sends earlier packets.  They are never delivered again. |
| `forge` | Injects fabricated packets under the real run id.  All are rejected. |
| `reorder` | Holds packets back by up to `--attack-window` packets.  Delivery order is unchanged. |
| `delay` | Holds packets back by `--attack-ms`.  They are still delivered. |

#### Where to run

| Option | Meaning |
|---|---|
| `--role local\|external\|enclave` | `local` (default): both ends on this host, as two processes.  `external` or `enclave`: that end only, for a two-host test. |
| `--peer HOST:PORT` | The other end's address.  Required unless `--role local`. |
| `--listen PORT` | Local UDP port.  Default: the port in `--peer`. |
| `--bind ADDRESS` | Local interface.  Default `0.0.0.0`. |
| `--connect-timeout SECONDS` | How long the origin waits for the link at each step.  Default 15. |
| `--drain SECONDS` | Wait for records still in flight after sending stops.  Default 4; longer at low packet rates. |

#### Checking the tester

| Option | Meaning |
|---|---|
| `--fault none\|corrupt\|duplicate\|reorder\|drop` | Makes the echoing end damage records on purpose, to confirm the test reports it.  Needs `--echo full`.  Default `none`. |
| `--fault-every N` | Apply `--fault` to every Nth echoed record.  Default 50. |

Exit code: 0 for PASS or WARN, 1 for FAIL (and for WARN with `--strict`), 2 for ERROR.

### `secure_link.py`

With no arguments, runs the smoke test.  With a role, runs one end of the two-machine demo.

| Option | Meaning |
|---|---|
| `--enclave HOST:PORT` | Run as the enclave; `HOST:PORT` is the external's address. |
| `--external HOST:PORT` | Run as the external; `HOST:PORT` is the enclave's address. |
| `--mode pq` | Quantum-safe mode, the default.  `classical` is refused. |
| `--key-file FILE` | This end's key file (from `--keygen`).  Production keys. |
| `--psk-share-file FILE` | The PSK's second share, kept apart from the key file.  Required with `--key-file`. |
| `--keygen DIR` | Write `enclave.key`, `external.key` and `psk-share-b.key` into `DIR`, then exit. |
| `--secret TEXT` | Testing only, instead of the two files: a passphrase every key is derived from; the same on both hosts.  Default: a built-in one. |
| `--counter-file FILE` | File holding this end's packet counter across restarts.  Without it the counter starts from the clock: testing only. |
| `--high-water-file FILE` | File holding the highest counter accepted from the peer, so a restart still rejects an earlier run. |
| `--listen PORT` | Local UDP port.  Default: the peer's port. |
| `--bind ADDRESS` | Local interface.  Default `0.0.0.0`. |
| `--attack NAME` | Attack this end's outgoing packets: `tamper`, `drop`, `duplicate`, `forge`, `replay`, `reorder` or `delay`.  Default `none`. |
| `--attack-rate P` | Per-packet probability.  Defaults: `tamper` 0.05, `drop` 0.10, `duplicate` 0.20, `forge` 0.10, `replay` 0.10, `delay` 0.15. |
| `--attack-window N` | Shuffle window for `reorder`, in packets.  Default 8. |
| `--attack-ms MS` | Hold time for `delay`, in milliseconds.  Default 40. |
| `--msg-rate N` | Lines sent per second.  Default 2. |
| `--seconds N` | Run time.  Default 0: until Ctrl-C. |

### `unit_tests.py`

| Option | Meaning |
|---|---|
| `--seed N` | Seed for the tests' random inputs.  Default: the `SEED` environment variable, or 1234. |
| `--seeds NN` | Run the suite for each seed from 0 to NN and report failures. |
| `-j N`, `--jobs N` | With `--seeds`: worker processes.  0 means one per CPU core.  Default 1. |
| `-k TEXT`, `--pattern TEXT` | Run only tests whose name contains `TEXT`. |
| `-v`, `--verbose` | Print each test as it runs. |

### `link_tests.py`

```
python3 link_tests.py [WHAT] [MODE ...]
```

| Argument | Meaning |
|---|---|
| `WHAT` | `threats` (threat suite), `bench` (per-packet CPU cost), `sweep` (live throughput sweep), `scale` (`bench` and `sweep`), or `all` (default). |
| `MODE ...` | `pq` (default), `classical`, or both.  Naming `classical` turns its switch on for that run. |

---

## Design and security

### How it works

**FEC.** The byte stream is cut into fixed-size symbols, one per packet.  Each block is `k` source symbols plus `r` repair symbols from a systematic Reed–Solomon erasure code over GF(2⁸) (systematic: the source symbols are sent as they are).  Any `k` of the `k + r` packets recover the block.

**Constant-rate traffic.** A pacer sends one packet per `interval`, substituting encrypted decoys when idle.  Size and rate never vary, so an observer learns neither timing nor volume.

**The protocol.** The wire format, the keys and the key schedule are written out only in [PROTOCOL-edge.md](../SPEC/PROTOCOL-edge.md), sections 1 to 5; the C port follows the same spec byte for byte.  Where each part lives in this module:

- **Packets and the counter** (PROTOCOL-edge.md 1, 5.1): a 32-byte header with version 9, the run's `run_id` and an 8-byte counter, then one sealed symbol.  The counter never repeats across restarts (`counter_file`) and orders everything: `block = counter // m`, `era = block // era_blocks`, key rows first in every block.  Replay protection is a comparison with the receiver's high-water mark (`high_water_file`).
- **Keys** (PROTOCOL-edge.md 2): `K0`, one per sender run, seals the key rows.  The era key `K_g`, from one exchange per era and direction (`Exchange`: X25519, plus ML-KEM-768 in quantum-safe mode), seals the data rows and repairs.  A packet that fails authentication is an erasure.  No application data travels under `K0`: such eras carry decoys, and a receiver refuses data from any block with a data row or repair under `K0` (`k0_data_dropped`).  The derivations are `psk_from_shares`, `pq_static_secret`, `derive_root`, `packet_key` and `era_secret`.
- **Key rows and the carousel** (PROTOCOL-edge.md 3, 4.1): fixed rows of every block cycle through `EK(g)`, `CT(g)` and `CT(g+1)`.  Decapsulation keys are kept for `keep_dk` own eras; a peer key not heard for `keep_dk − 1` eras is dropped (`stale_peer_eks`).  At a rate other than the preset, `forward_config` and `backward_config` size the eras with `era_blocks_at_rate`, so they keep the preset's length in seconds (PROTOCOL-edge.md 3.1).
- **A new run of the peer** (PROTOCOL-edge.md 5.3): a packet at or below the high-water mark is dropped without key work (`old_run`).  Otherwise it is tried at most once per `m` to `2m − 1` packets per kind of row, the gap drawn at random for each trial (`untried`, `runs`).  An end's own run id, reflected back, is dropped first (`own_run`); so is a packet of one of its own earlier runs, by its size, since the two channels' sizes differ.

### Threat model

The adversary controls the network.  It may observe, inject, modify, drop, reorder, delay and replay packets in both directions, and may obtain one of the PSK's two shares.  The network is assumed to be the open Internet, so the adversary is every network on the path, and any host at all can at least send packets to an end's address.  Quantum-safe mode also assumes "harvest now, decrypt later": traffic recorded today, a quantum computer later, and a leaked PSK.  Which secret protects against what:

| Job | Provided by | If the PSK leaks (both shares) |
|---|---|---|
| Secrecy of era-keyed data, forward secrecy | the per-era exchange: fresh X25519 and ML-KEM keys, deleted after `keep_dk` eras | nothing: a passive attacker, even with a quantum computer, reads nothing |
| Authentication: packets come from the real peer, nobody swaps in their own key | `K0` = f(PSK, identity keys), and the era secret's identity terms | nothing by itself: `K0` also needs an identity key and, in quantum-safe mode, the pair secret, so an attacker with the whole PSK and no key file can neither read nor forge.  With one end's key file as well, an active attacker can do what that end could (PROTOCOL-edge.md 5.6); replacing the PSK and that end's keys repairs it |
| Posing as one end after stealing the other's keys | the era secret's identity terms: `es` and `se`, with `kem_es` and `kem_se` in quantum-safe mode | — |

The PSK never encrypts data and only needs to stay secret while the link runs.

| Attack | Defense |
|---|---|
| Eavesdropping | AEAD on every packet. |
| Traffic analysis | Fixed-size packets at a constant rate, with decoys when idle. |
| Injection, forgery | The AEAD tag; forgeries are discarded. |
| Modification | Authentication fails, and the packet becomes an erasure that FEC repairs. |
| Packet loss | FEC recovers a block from any `k` of `k + r` packets. |
| Replay within a run | Packets of delivered blocks are discarded by the reorder window. |
| Replay of a recorded earlier run | Counters never repeat across restarts, and a packet of another run id at or below the high-water mark is dropped before any key work. |
| Spoofed run ids | A packet of an unknown run id above the high-water mark costs at most one trial (two HKDFs and one AEAD check) per `m` received packets, per kind of row; the rest are dropped untried. |
| Harvest now, decrypt later | Forward secrecy: `K_g` needs the receiver's decapsulation key, deleted after `keep_dk` eras, and the sender's fresh encapsulation secret, deleted at once. |
| State compromise | Post-compromise security: every era after the compromise uses a fresh key pair and fresh encapsulation randomness.  The data is out of the intruder's reach within three eras (`keep_dk`), from the first era whose key answers an `EK` made after the compromise. |
| PSK theft | The PSK is two shares in two places: one leaked place gives nothing.  With the whole PSK, a packet key still needs the era secret, and adopting a run still needs an identity key. |
| Stolen keys of one end | The thief can compute `K0` and start a run the victim adopts (a denial of service: the window resets).  It cannot pose as the other end to the end it robbed, because the era key for traffic to the robbed end binds the other end's identity (`se`); so the robbed end accepts nothing forged.  In the other direction it can: by replacing the robbed end's `EK` on the path it reads what the other end sends to the robbed end (that key's `es` binds the robbed end's identity, which the thief holds), and it can pose as the robbed end to the other end.  It can also forge a key row to alter data in a block rebuilt from repairs, or, on an idle link, inject data of its choosing (PROTOCOL-edge.md 5.6).  This holds in both modes. |
| Data before the first era key | None is sent: the data rows carry decoys until the first era key is in place, and a receiver never delivers data from a block with a row that opened under `K0`, even if the era key arrives before the block is delivered. |
| Targeting key packets | The key rows are at public positions but always present and encrypted, so they reveal nothing.  While the receiver holds the era key, FEC repairs them like any row.  If it does not, the carousel's repeats recover the key, and a stall alarm reports a receiver kept without one. |
| Silencing or delaying a channel | A truncated block is declared lost after a timeout; late packets are still delivered, with an optional delay alarm. |
| Hiding a stall by replay | Only a new packet under an era key restarts the stall clock, and only a new authenticated packet of the run restarts the silence clock.  A replay of a packet the window already holds restarts neither, so it cannot keep the stall alarm quiet or the era keys alive. |
| Quantum computer (quantum-safe mode) | Every era secret includes an ML-KEM-768 encapsulation to an ephemeral key and one to each end's static ML-KEM key, and `K0` and every era key include the pair secret.  An active quantum attacker who also holds the whole PSK still needs one end's key file: without it, it can neither forge key rows nor substitute an `EK`. |

`link_tests.py threats` exercises every row.  One gap remains, in classical mode, which `link_tests.py threats classical` shows: the first entry under [Limitations](#limitations).

### Performance

Rates depend on the host.  Measure with `python3 link_tests.py bench` (per-packet CPU cost and the per-era exchange, both ends in one process), `python3 link_tests.py sweep` (a live loopback throughput sweep) and `network_tests.py scale` (a real link).

- **Per-packet cost is the same in both modes.** The modes differ in the size of the key objects: 32 bytes in classical mode, against 2,304 (`EK`) and 2,208 (`CT`) in quantum-safe mode.  That is why the backward channel reserves two key rows per block instead of one.  Each quantum-safe era costs each end about four more ML-KEM operations than the ephemeral exchange alone.
- **Goodput** (application data delivered, after key rows and FEC repairs).  The key rows are reserved in every block, so goodput is below the wire rate by `key_rows / k` for good.  At the default rates (PROTOCOL-edge.md 5.5):

  | Channel | Mode | `key_rows` | Goodput |
  |---|---|---|---|
  | forward | either | 1 of 16 | 10.6 Mbit/s |
  | backward | classical | 1 of 8 | 0.48 Mbit/s |
  | backward | quantum-safe | 2 of 8 | 0.41 Mbit/s |

  The backward channel leaves an enclave and its rate is the exfiltration bound, so lower goodput there costs no security.  `ProtocolConfig.describe()` prints both figures for any configuration: the constant wire rate, which is what counts against the enclave's budget (1.02 Mbit/s at the backward preset), and the goodput, which counts instead only behind a trusted hardware sender.
- **Timing degrades before throughput.** Packets start leaving late well below the per-packet processing ceiling, because each peer's threads share Python's global interpreter lock (GIL).  The C port, with a dedicated transmit core, holds timing much closer to that ceiling.

### Limitations

#### Known security gaps

Reported as GAP by the threat suite.

1. **Classical mode against a quantum computer.** Recorded classical-mode traffic can be decrypted by an attacker who later has a quantum computer and the PSK.  Across the open Internet that is in scope, since any network on the path can record.  Classical mode is switched off for a broader reason that holds on any path (see the introduction and PROTOCOL-edge.md section 8).

The scenario "Stolen identity key + pre-shared key" passes: the holder of one end's identity key and the PSK can start a run the other end adopts (a denial of service), but cannot key an era or deliver data, because every era key is bound to both ends' identities and nothing travels under `K0`.

#### Documented and accepted

2. **Bootstrap window.** The first era of a run, and any era prepared without a peer key, is under `K0`: long-term secrets only, no forward secrecy.  At a restart that is about two seconds.  No data travels in it: `feed()` buffers until the first era key is in place, and the data rows carry decoys meanwhile.  The receiver raises a stall alarm after `stall_eras` eras without a key, checked on every received datagram and when idle, so neither silence nor a stream of rejected packets (a rolled-back counter file, junk at line rate) hides it.
3. **Classical mode has no pair secret.** In classical mode an attacker with the whole PSK and a quantum computer recovers the X25519 static secret, and so `K0`.  Quantum-safe mode closes this with the pair secret and the ML-KEM identities: both PSK shares and one end's key file are then needed (PROTOCOL-edge.md 5.6 and 8).
4. **Targeted loss of key rows while the receiver lacks the era key.** A receiver that holds the era key repairs lost key rows by FEC.  One that does not cannot (the repairs are under that key), and depends on the carousel's repeats.  An on-path attacker who drops exactly the key rows can hold such a receiver out, at a cost of one or two packets per block.  That is a denial of service, not a disclosure, and the stall alarm reports it.  The "Key rows at public positions" scenario shows both cases.

#### Not yet addressed

5. **No attestation binding.** Nothing proves an identity key lives in genuine enclave hardware.  Establish that at provisioning.
6. **No key rotation.** Replacing the PSK or an identity key requires a restart.
7. **Metadata is visible.** Endpoints, packet rate and size, the run id and the packet counter can be observed.  On the Internet every network on the path sees which sites are linked and when an end restarts; on a local network, every host that can watch the path does.  Tunnel the link to hide them.
8. **Loss beyond the FEC budget is permanent.** A block that loses more than `r` packets is gone; nothing is retransmitted.  For bursty loss, raise `r`.  Interleaving would also help, but is left until a real path (a local network, the Internet, or a link between data centers) has been measured.  Internet paths tend to lose packets in bursts, and a faster channel's blocks are shorter in time, so the same outage costs more of them (PROTOCOL-edge.md 5.2).
9. **A lost block leaves a hole.** Delivery is in order, so a lost block's bytes are missing from the stream and a `"loss"` alarm is raised.  The application must resynchronize; the record framing in [`network_tests.py`](network_tests.py) is one way.
10. **Pairwise only.** One external and one enclave.  More ends need a link each, with its own keys.  Many agents share one link through a gateway at each end, which the application supplies.  An enclave joined to several peers runs one link per peer, and their exfiltration bounds add up to the enclave's budget (PROTOCOL-edge.md, "An enclave's budget").
11. **Packet size and buffers.** The sockets are IPv4.  Keep `packet_size` at or below about 1,200 bytes to avoid IP fragmentation.  The kernel may grant smaller socket buffers than requested (Linux: `net.core.rmem_max`); `peer.socket_buffers` shows what was granted.  Filtering by source address in front of the receiver sheds floods.
12. **The counter file can be rolled back.** A restored older counter file makes the sender reuse counters.  The keys are fresh (as is the run id), so no nonce is reused, but the receiver rejects the reused counters until they pass its high-water mark.  That lock-out is reported by the stall alarm and cleared by raising the sender's counter file above the receiver's mark.  Resetting the receiver's high-water file also clears it, but then one replayed packet of an earlier run locks the link out again (PROTOCOL-edge.md 5.1).  A hardware monotonic counter would remove the case.

#### Implementation caveats

13. **Not hardened.** Pure Python: keys cannot be reliably zeroized, and the hot path is not constant-time.  A production version belongs in a native runtime that provides both; the C port in [`edge`](../edge) is one.
14. **One host understates the rate.** Both ends share its processors.  Two hosts sustain higher rates.
15. **The limits are not enforced.** A channel's rate is the `interval` it is configured with.  Nothing here holds a sender to that rate, or stops other traffic leaving an enclave beside the link ([PROTOCOL-edge.md section 8](../SPEC/PROTOCOL-edge.md#8-decisions)).
