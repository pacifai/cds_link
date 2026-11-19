# Secure Two-Way Link

> **The Python reference.** This directory is the Python reference for the C port in
> [`fixed_rate_sender`](../fixed_rate_sender); `primitives/tests/gen_vectors.py` and the
> interop test read it.  It implements the protocol written up in
> [`PROTOCOL.md`](../PROTOCOL.md), and descends from the original implementation in
> `secure_cds/src`.  `pipe_tool.py` runs one end of the link as a raw byte pipe for the
> interop test.

A secure link across a hostile network between two hosts: the **external**, on the
outside, and the **enclave**, a protected host (for example, one holding model
weights).

The link is two independent one-way UDP channels (data diodes):

```
             forward: 1,024-byte packets, 2,000 per second
  external  ──────────────────────────────────────────────▶  enclave
            ◀──────────────────────────────────────────────
             backward: 256-byte packets, 500 per second            (defaults)
```

Each channel sends fixed-size packets at a constant rate, with decoys (symbol type
`dummy`) when idle, so traffic analysis reveals neither timing nor volume. Every packet is sealed with AEAD.
Losses are repaired by forward error correction (FEC), never retransmission; nothing
is acknowledged. Keys are renewed about once a second, in numbered **eras**, by an
independent key exchange per direction, which gives forward secrecy and
post-compromise security.

Two modes differ only in the key exchange:

| Mode | Key exchange |
|---|---|
| `classical` | X25519 |
| `pq` (quantum-safe) | Hybrid X25519 + ML-KEM-768 |

> **Status.** A complete, tested reference implementation in Python, not a hardened
> production library. See [Limitations](#limitations).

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
   - [Key derivation](#key-derivation)
   - [Threat model](#threat-model)
   - [Performance](#performance)
   - [Limitations](#limitations)

---

## Getting started

### What is in the box

| File | Contents |
|---|---|
| `secure_link.py` | The protocol, as a Python module. Run directly: a smoke test, or one end of a two-machine demo. |
| `network_tests.py` | End-to-end tests of a running link, across two hosts or two local processes. |
| `unit_tests.py` | 96 seeded unit tests of the components. |
| `link_tests.py` | The threat suite and benchmarks, run in one process. |
| `pipe_tool.py` | One end of the link as a raw byte pipe (stdin in, stdout out), for the C interop test. |

### Installation

Requires Python 3.8+.

```bash
pip install numpy cryptography   # required
pip install pqcrypto             # quantum-safe mode: ML-KEM-768, fast
pip install kyber-py             # quantum-safe mode: ML-KEM-768, pure Python
```

Quantum-safe mode needs either ML-KEM library; `pqcrypto` is used when both are
installed. Identities are X25519 in both modes, so key files and the passphrase
derivation need no ML-KEM library.

If `pip` refuses a system-wide install, use a virtual environment:
`python3 -m venv linkenv && source linkenv/bin/activate`.

### Check that it works

```bash
python3 secure_link.py                                 # smoke test: a short transfer in each mode
python3 unit_tests.py                                  # unit tests
python3 network_tests.py echo --duration 10 --seed 1   # end-to-end, two local processes
```

| Command | Expected |
|---|---|
| `secure_link.py` | One line per mode, with `intact=True` for each channel. |
| `unit_tests.py` | Ends with `OK`. |
| `network_tests.py` | Ends with `VERDICT: PASS`. |

Without an ML-KEM library, the first two skip their quantum-safe parts and still pass.

---

## Testing

### The tools at a glance

| Tool | The question it answers |
|---|---|
| `unit_tests.py` | Is each component correct: FEC, key exchange, packet format, timers? |
| `link_tests.py` | Does the protocol resist each attack in the [threat model](#threat-model)? What is the per-packet cost? Both ends run in one process. |
| `network_tests.py` | Does a deployed link deliver data intact, at what rate, and under attack? |
| `secure_link.py` | Does it run (smoke test)? What does a live link look like (two-machine demo)? |

All four cover both modes. Options are listed in the
[Command-line reference](#command-line-reference).

### Component tests: `unit_tests.py` and `link_tests.py`

```bash
python3 unit_tests.py                    # default seed
python3 unit_tests.py --seeds 999 -j 0   # seeds 0..999, in parallel
python3 link_tests.py threats            # threat suite (a few minutes)
python3 link_tests.py bench              # per-packet CPU cost
python3 link_tests.py sweep              # live throughput sweep
```

- **Unit tests** are seeded. A failure report names the seed and test, so it can be
  reproduced. Quantum-safe tests are skipped without an ML-KEM library.
- **The threat suite** runs 23 scenarios per mode and reports each as **PASS**,
  **FAIL** or **GAP** (a known limitation, shown on every run). Expect no FAIL, one
  GAP in classical mode (a quantum adversary) and none in quantum-safe mode; see
  [Limitations](#limitations). It requires an ML-KEM library.
- **`bench` and `sweep`** measure one host, with both ends in one process. For a real
  link, use `network_tests.py scale`.

### Testing a real link: `network_tests.py`

Tests a deployed link, across two hosts or two local processes.

The **origin** sends numbered, checksummed **records** (1,000 bytes by default). The
other end verifies each record and echoes it, and the origin compares. One host can
therefore report which records were lost, in which direction, and any that returned
corrupted, duplicated or reordered.

The origin is the External by default: records go out on the forward channel to the Weight Enclave and back
on the backward. `--origin-role enclave` swaps the ends.

#### The three tests

| Test | What it does |
|---|---|
| `echo` | Constant load for `--duration` seconds. Any lost or corrupted record is a failure. |
| `scale` | Steps up the packet rate of the origin's channel and reports the highest rate sustained. |
| `attack` | `echo` under injected attacks (`--attacks`, `--attack-rate`). A corrupted record delivered is a failure; loss is a warning unless `--max-loss` is set. |

Every test requires `--duration` and `--seed`. The seed determines the record
contents and every attack decision, so a run is reproducible.

#### Running it

One host, two processes (the default):

```bash
python3 network_tests.py echo   --duration 30 --seed 1
python3 network_tests.py scale  --duration 60 --seed 1 --pps-list 1000,2000,4000
python3 network_tests.py attack --duration 30 --seed 1 --attacks drop,tamper --attack-rate 0.05
```

Two hosts: use identical options apart from `--role`, `--peer` and `--listen`, and
start the echoing end first (the enclave, by default).

```bash
enclave$  python3 network_tests.py echo --duration 30 --seed 1 --secret "..." --role enclave  --peer EXTERNAL_HOST:5001 --listen 5000
external$ python3 network_tests.py echo --duration 30 --seed 1 --secret "..." --role external --peer ENCLAVE_HOST:5000  --listen 5001
```

#### Reading the result

| Verdict | Meaning |
|---|---|
| **PASS** | No loss, no corruption, and both hosts held the rate. |
| **WARN** | Usable, but with loss within `--max-loss`, an alarm, or a host that could not hold the rate. |
| **FAIL** | A record returned corrupted, duplicated or reordered, or loss exceeded `--max-loss`. |
| **ERROR** | The test could not run: no link, or mismatched options. |

The report also lists each lost record (time sent, direction), both ends' link
counters over the same measurement window, and host health: achieved versus
configured packet rate, receive-queue depth, kernel drops, and round-trip trend.

A host that cannot hold the configured rate looks healthy at first, then drops data.
If one is flagged, find the sustainable rate with `scale` and set `--external-pps` or
`--enclave-pps`.

#### Quantum-safe mode

Add `--mode pq` on both ends. The key objects grow from 32 bytes to 1,216 (`EK`) and
1,120 (`CT`) bytes, so the backward channel reserves two key rows per block instead of
one: its goodput at the defaults is 0.41 Mbit/s instead of 0.48 (the forward channel
keeps one row either way, 10.6 Mbit/s). The tests size their load accordingly. Compare
the modes by sustained packet rate, not Mbit/s.

### Two-machine demo: `secure_link.py`

Run with a role, `secure_link.py` is one end of a live link. Each end sends a numbered
line twice a second and prints lines sent (`TX`), lines received (`RX`) and alarms.
Start order does not matter.

```bash
external$ python3 secure_link.py --external ENCLAVE_HOST:5000  --listen 5001 --secret "..."
enclave$  python3 secure_link.py --enclave  EXTERNAL_HOST:5001 --listen 5000 --secret "..."
```

For verdicts, loss accounting and reproducible runs, use `network_tests.py`.

---

## Using the link in your own program

### Quick start

`make_link` builds both ends in one process, over loopback, with fresh keys:

```python
import os, threading, time
import secure_link as L

received = bytearray()
enclave, external, psk = L.make_link(
    mode="classical",                     # or "pq"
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

`feed()` queues bytes and blocks while the queue is full. Received bytes arrive in
order through the callback, in arbitrary chunks. For the other direction, use
`enclave.feed()` and `on_external_data`.

### Building peers yourself

In a deployment, each end is a `Peer` on its own host:

```python
fwd = L.forward_config()      # forward channel  (external -> enclave)
bwd = L.backward_config()     # backward channel (enclave -> external)

# on the external
external = L.Peer("external", psk, send_cfg=fwd, recv_cfg=bwd, on_data=handle_bytes_from_enclave,
                  static_sk=external_sk, peer_static_pk=enclave_pk, mode="classical",
                  bind=("0.0.0.0", 5001), dest=("ENCLAVE_HOST", 5000))

# on the enclave: channels and keys reversed
enclave = L.Peer("enclave", psk, send_cfg=bwd, recv_cfg=fwd, on_data=handle_bytes_from_external,
                 static_sk=enclave_sk, peer_static_pk=external_pk, mode="classical",
                 bind=("0.0.0.0", 5000), dest=("EXTERNAL_HOST", 5001),
                 counter_file="enclave.counter", high_water_file="enclave.high")
```

Both ends need identical channel settings, the same mode, and the same version of
`secure_link.py`; otherwise each rejects the other's packets. `close()` releases the
UDP port.

`counter_file` persists this end's packet counter across restarts and `high_water_file`
the highest counter accepted from the peer (PROTOCOL.md 5.1). Both are one 8-byte
value, written to a temporary name and renamed into place. Without them the counter
starts from the wall clock and no high-water mark is held, so packets of an earlier run
are not recognised as old: a testing mode, in which replay protection does not survive a
restart.

### Keys to provision

- **Pre-shared key (PSK).** 32 bytes held by both ends and mixed into every derived
  key, as **two 32-byte shares kept in two places** (`psk_from_shares(a, b)`): a leak of
  one location gives no PSK. Alone, even whole, it can neither decrypt nor impersonate.
- **Identity keys.** A long-term X25519 key pair per end, in both modes. Each end holds
  its own private key and the peer's public key; a run cannot be adopted without them,
  and every era key is bound to both (the sender's secret and the receiver's), so the
  holder of one end's keys cannot pose as the other end.

```sh
python3 secure_link.py --keygen keys/     # enclave.key, external.key, psk-share-b.key
```

Install `enclave.key` on the enclave and `external.key` on the external (mode 0600),
and `psk-share-b.key` on both, somewhere apart from the key file: another disk, a token,
a separately provisioned secret store. Then run with `--key-file` and `--psk-share-file`,
or in code:

```python
psk, sk, peer_pk = L.load_keys("enclave", "keys/enclave.key", "/secure/psk-share-b.key")
```

Deriving everything from one passphrase (`--secret`, `derive_psk`, `derive_identity`)
remains for tests: one phrase then gives the PSK and both identity keys, and can be
guessed offline from a single recorded packet.

**Era keys** are ephemeral: each era the receiver of a channel publishes a fresh public
key, the sender encapsulates to it, and both delete the old secrets. That is the source
of forward secrecy and post-compromise security.

### Configuration

Each channel is a `ProtocolConfig`. `forward_config()` and `backward_config()` return
the defaults, and keywords override them: `forward_config(interval=0.001, r=8)`.

| Setting | Meaning | Default (forward / backward) |
|---|---|---|
| `packet_size` | Packet size on the wire, in bytes. | 1024 / 256 |
| `interval` | Seconds between packets. | 0.0005 / 0.002 |
| `k`, `r` | Source and repair packets per FEC block; any `r` may be lost. | 16, 6 / 8, 4 |
| `era_blocks` | Era length, in blocks: keys change this often. | 90 / 40 (about 1 s) |
| `key_rows_classical` | Rows of every block that carry key frames, in classical mode. | 1 / 1 |
| `key_rows_pq` | The same in quantum-safe mode, where the key objects are larger. | 1 / 2 |
| `keep_dk` | Own eras whose decapsulation keys are kept, so a ciphertext made for a recent key can still be opened. At least 2. | 3 |
| `keep_eras` | Peer eras whose keys are retained, for late packets. At least 2. | 4 |
| `stall_eras` | Eras without a new era key before a stall alarm. | 3 |
| `trial_interval_packets` | A packet of an unknown run id is tried at most once per this many received packets, per kind of row. 0 means `m`. | 0 |
| `rejoin_blocks` | A counter jump beyond this many blocks restarts the reorder window instead of counting the gap as lost blocks. | 1000 |
| `reorder_window` | Blocks the stream may run ahead of an incomplete block before it is declared lost. | 8 |
| `loss_timeout_blocks` | Block-durations after which an incomplete block is declared lost, once a later block is arriving or the channel is silent. | 2 |
| `delay_alarm_s` | Lag beyond the fastest path, in seconds, that raises a delay alarm. 0 disables it. | 0 |
| `clock_tolerance` | How fast the delay baseline may creep, in seconds per second, to allow for two drifting clocks. | 0.0001 |
| `socket_buffer_s` | Seconds of traffic the socket buffers are sized for. | 1 |

An era must have room for two full carousel passes, `era_blocks × key_rows ≥ 2 × cycle`
(PROTOCOL.md 3.1); `Peer` checks this at start-up.

**The backward rate is an exfiltration bound.** It caps what can leak out of the
enclave through this link, so set the backward `interval` and `packet_size` to the
leak rate you accept.

### Monitoring and alarms

Set `peer.on_alarm = callback`; it is called as `callback(kind, detail)`:

| Kind | Meaning |
|---|---|
| `"loss"` | A block exceeded its FEC budget. Its bytes are missing from the delivered stream. |
| `"stall"` | No new era key has been derived for `stall_eras` of the peer's eras. Keys are not being renewed: the key rows are being dropped, the peer holds no key of ours, or a rolled-back counter file has locked the peer out. |
| `"delay"` | A packet arrived more than `delay_alarm_s` behind the fastest path seen. Disabled by default. |

`peer.health()` returns `max_used_gen` (the newest peer era opened under an era key),
`gen_stalled`, `worst_delay_s`, `lost_blocks`, `lost_by_timeout`, `gen_stall_alarms` and
`delay_alarms`. `peer.rx` and `peer.tx` hold running counters: among them `old_run`
(packets of another run at or below the high-water mark), `untried` (unknown run ids
over the trial budget), `runs` (peer runs adopted), `rejoin`, `not_ready` (data of an
era whose key is not yet held), `bootstrap_pkts` (rows opened under `K0`),
`k0_data_dropped` (application symbols refused because they arrived under `K0` or in a
key row), `eras_keyed` and `key_objects`; `tx["stale_peer_eks"]` counts peer keys
dropped as not heard for `keep_dk − 1` eras, and `rx["errors"]` / `tx["errors"]` a
thread that stopped on an exception (also reported as an `"error"` alarm); blocks sent
before a receiver joined are counted in `rx["prejoin_blocks"]`, not as loss.

A peer run with `start()` services its own timers. If you call `process()` yourself,
also call `peer.tick()` periodically. `peer.pending_chunks()` reports how many
`feed()` chunks are still queued.

---

## Command-line reference

Each tool also prints its options with `--help`, except `link_tests.py`, which takes
positional arguments only.

### `network_tests.py`

```
python3 network_tests.py {echo|scale|attack} --duration SECONDS --seed N [options]
```

The **origin** is the end that sends the records and checks the echoes: the external,
unless `--origin-role enclave`.

#### Every test

| Option | Meaning |
|---|---|
| `--duration SECONDS` | Measurement time. **Required.** In `scale`, the total, split equally between steps (at least 3 s each). |
| `--seed N` | Integer. **Required.** Determines record contents and attack decisions. |
| `--mode classical\|pq` | Key exchange; the same on both ends. Default `classical`. `pq` needs `pqcrypto` or `kyber-py` on both hosts. |
| `--secret TEXT` | Passphrase the keys are derived from; the same on both ends. Default: a built-in one, for testing only. |
| `--record-size BYTES\|LO-HI` | Record size, or a range to draw sizes from. Default 1000; allowed 16 to 16384. |
| `--echo full\|receipt` | `full`: records are echoed whole (default for `echo` and `attack`). `receipt`: only which records arrived is returned (default for `scale`), so the origin's channel can be loaded beyond the return channel's capacity. |
| `--load-fraction F` | Offered load as a fraction of channel capacity. Default 0.6 with `--echo full`, 0.8 with `receipt`. |
| `--load-mbps MBIT` | Offered load in Mbit/s. Overrides `--load-fraction`. |
| `--max-loss PCT` | Record loss, in percent, above which the verdict is FAIL. Default 0 for `echo`, 0.1 per step for `scale`; unset for `attack`, where loss gives WARN. |
| `--max-late PCT` | Late packets, in percent, above which the verdict is WARN. Default 10. |
| `--progress SECONDS` | Interval between progress lines. Default 2. |
| `--json FILE` | Also write the full results to `FILE`. |
| `--strict` | Exit with code 1 on WARN. |
| `--quiet` | Print only the result. |

#### The channel

| Option | Meaning |
|---|---|
| `--origin-role external\|enclave` | Which end is the origin. Default `external`. |
| `--external-pps N` | Packet rate of the forward channel. Default 2,000. Not allowed in `scale` when the external is the origin. |
| `--external-size BYTES` | Packet size of the forward channel. Default 1,024. |
| `--enclave-pps N` | Packet rate of the backward channel. Default 500. Not allowed in `scale` when the enclave is the origin. |
| `--enclave-size BYTES` | Packet size of the backward channel. Default 256. |

#### `scale`

| Option | Meaning |
|---|---|
| `--pps-list A,B,C` | Packet rates to step through, on the origin's channel. |
| `--pps-start N` | First rate, when `--pps-list` is not given. Default 1,000. |
| `--pps-end N` | Last rate. Default 8,000. |
| `--steps N` | Number of steps, geometrically spaced. Default 4. |

#### `attack`

| Option | Meaning |
|---|---|
| `--attacks A,B,...\|all` | Attacks to inject, from the table below. **Required** for `attack`. |
| `--attack-rate P` | Per-packet probability, for each attack. Default 0.05. |
| `--attack-window N` | Packets: displacement for `reorder`, run length for `burst`. Default 8. |
| `--attack-ms MS` | Hold time for `delay`, in milliseconds. Default 40. |
| `--attack-on external\|enclave\|both` | Whose outgoing packets are attacked. Default `both`. |

| Attack | Effect on the wire, and the expected outcome |
|---|---|
| `drop` | Deletes packets at random. FEC repairs up to `r` per block. |
| `burst` | Deletes `--attack-window` consecutive packets. A burst longer than `r` loses the block, which is reported. |
| `tamper` | Flips one bit. The packet fails authentication and becomes an erasure. |
| `duplicate` | Sends packets twice. The copy is ignored. |
| `replay` | Re-sends earlier packets. They are never delivered again. |
| `forge` | Injects fabricated packets under the real run id. All are rejected. |
| `reorder` | Holds packets back by up to `--attack-window` packets. Delivery order is unchanged. |
| `delay` | Holds packets back by `--attack-ms`. They are still delivered. |

#### Where to run

| Option | Meaning |
|---|---|
| `--role local\|external\|enclave` | `local` (default): both ends on this host, as two processes. `external` or `enclave`: that end only, for a two-host test. |
| `--peer HOST:PORT` | The other end's address. Required unless `--role local`. |
| `--listen PORT` | Local UDP port. Default: the port in `--peer`. |
| `--bind ADDRESS` | Local interface. Default `0.0.0.0`. |
| `--connect-timeout SECONDS` | How long the origin waits for the link at each step. Default 15. |
| `--drain SECONDS` | Wait for records still in flight after sending stops. Default 4; longer at low packet rates. |

#### Checking the tester

| Option | Meaning |
|---|---|
| `--fault none\|corrupt\|duplicate\|reorder\|drop` | Makes the echoing end damage records deliberately, to confirm the test reports it. Needs `--echo full`. Default `none`. |
| `--fault-every N` | Apply `--fault` to every Nth echoed record. Default 50. |

Exit code: 0 for PASS or WARN, 1 for FAIL (and for WARN with `--strict`), 2 for
ERROR.

### `secure_link.py`

With no arguments, runs the smoke test. With a role, runs one end of the two-machine
demo.

| Option | Meaning |
|---|---|
| `--enclave HOST:PORT` | Run as the enclave; `HOST:PORT` is the external's address. |
| `--external HOST:PORT` | Run as the external; `HOST:PORT` is the enclave's address. |
| `--mode classical\|pq` | Key exchange; the same on both hosts. Default `classical`. |
| `--key-file FILE` | This end's key file (from `--keygen`). Production keys. |
| `--psk-share-file FILE` | The PSK's second share, kept apart from the key file. Required with `--key-file`. |
| `--keygen DIR` | Write `enclave.key`, `external.key` and `psk-share-b.key` into `DIR`, then exit. |
| `--secret TEXT` | Testing only, instead of the two files: a passphrase every key is derived from; the same on both hosts. Default: a built-in one. |
| `--counter-file FILE` | File holding this end's packet counter across restarts. Without it the counter starts from the clock: testing only. |
| `--high-water-file FILE` | File holding the highest counter accepted from the peer, so a restart still rejects an earlier run. |
| `--listen PORT` | Local UDP port. Default: the peer's port. |
| `--bind ADDRESS` | Local interface. Default `0.0.0.0`. |
| `--attack NAME` | Attack this end's outgoing packets: `tamper`, `drop`, `duplicate`, `forge`, `replay`, `reorder` or `delay`. Default `none`. |
| `--attack-rate P` | Per-packet probability. Defaults: `tamper` 0.05, `drop` 0.10, `duplicate` 0.20, `forge` 0.10, `replay` 0.10, `delay` 0.15. |
| `--attack-window N` | Shuffle window for `reorder`, in packets. Default 8. |
| `--attack-ms MS` | Hold time for `delay`, in milliseconds. Default 40. |
| `--msg-rate N` | Lines sent per second. Default 2. |
| `--seconds N` | Run time. Default 0: until Ctrl-C. |

### `unit_tests.py`

| Option | Meaning |
|---|---|
| `--seed N` | Seed for the tests' random inputs. Default: the `SEED` environment variable, or 1234. |
| `--seeds NN` | Run the suite for each seed from 0 to NN and report failures. |
| `-j N`, `--jobs N` | With `--seeds`: worker processes. 0 means one per CPU core. Default 1. |
| `-k TEXT`, `--pattern TEXT` | Run only tests whose name contains `TEXT`. |
| `-v`, `--verbose` | Print each test as it runs. |

### `link_tests.py`

```
python3 link_tests.py [WHAT] [MODE ...]
```

| Argument | Meaning |
|---|---|
| `WHAT` | `threats` (threat suite), `bench` (per-packet CPU cost), `sweep` (live throughput sweep), `scale` (`bench` and `sweep`), or `all` (default). |
| `MODE ...` | For `bench`, `sweep` and `scale`: `classical`, `pq`, or both (default). The threat suite always runs both. |

---

## Design and security

### How it works

**FEC.** The byte stream is cut into fixed-size symbols, one per packet. Each block is
`k` source symbols plus `r` repair symbols from a systematic Reed–Solomon erasure code
over GF(2⁸). Any `k` of the `k + r` packets recover the block.

**Constant-rate traffic.** A pacer emits one packet per `interval`, substituting
encrypted decoys when idle. Size and rate never vary, so an observer learns neither
timing nor volume.

**AEAD.** Each packet is sealed with ChaCha20-Poly1305, with the 32-byte header as
associated data and the packet counter as nonce. Key rows are under the run's key `K0`;
data rows and repairs are under the current era's key. A packet that fails
authentication is treated as an erasure. No application data ever travels under `K0`:
an era without an era key carries decoys in its data rows, and a receiver delivers
application data only from an era whose key it holds (`k0_data_dropped` counts what
it refused).

**The counter.** Every sender run has a random 16-byte `run_id` and a packet counter
that never repeats across restarts (`counter_file`). The counter alone orders
everything: `block = counter // m`, `index = counter % m`, `era = block // era_blocks`;
rows `0 .. key_rows − 1` of a block are key rows, the rest data rows and then repairs.
Replay protection is a comparison against the receiver's high-water mark, which it
persists in `high_water_file`.

**One exchange per direction.** Each direction has its own key exchange, driven by its
receiver. At the first block of each of its own eras an end generates a fresh key pair
for the channel it receives and publishes the public key `EK(j)` on the channel it
sends; for the channel it sends, it encapsulates to the newest peer `EK` it holds
(X25519, plus ML-KEM-768 in quantum-safe mode), announces the ciphertext `CT(g+1)`
during era `g`, and seals era `g+1` under the resulting key. Decapsulation keys are
kept for `keep_dk` own eras and then deleted. Nothing has to be agreed between the two
ends: an end that holds no peer key seals its rows under `K0` (decoys only) until one
arrives, and drops a peer key it has not heard repeated for `keep_dk − 1` eras
(`stale_peer_eks`), since the peer has likely deleted it.

**Key frames in fixed rows.** The key rows of every block cycle through the fragments
of `EK(g)`, `CT(g)` and `CT(g+1)` (the carousel), so a receiver that joins or recovers
mid-era picks up the current era's key and the next era's is announced a whole era
ahead. Because the rows are reserved rather than borrowed when needed, received
traffic changes only the encrypted contents of fixed positions, never the shape of a
block or the timing of the sender.

**A new run of the peer.** A packet with a different `run_id` is dropped without any
key work if its counter is at or below the high-water mark (that is every replay of a
recorded earlier run). Otherwise it is tried at most once per `m` received packets, per
kind of row, by deriving the new run's `root` and `K0` and opening it; if it
authenticates, the run is adopted within a block, the reorder window reset and the
high-water mark set and persisted. Own decapsulation keys are kept, since they belong
to this end's receive direction.

**Packet format.** A 32-byte header (version 9, three reserved zero bytes, run id,
8-byte counter, four reserved zero bytes), ciphertext, and a 16-byte tag; a 1,024-byte
packet carries 976 bytes of payload (a 256-byte packet 208), so the ciphertext starts
on a 16-byte boundary. Other versions, and non-zero reserved bytes,
are rejected before any key work.

### Key derivation

All derivations are HKDF-SHA256 with a 32-byte output, written `HKDF(salt, ikm, info)`,
or plain SHA-256 (PROTOCOL.md section 2):

```
psk        = HKDF(salt = none,   ikm = share_a ‖ share_b, "udp-link/v9 psk")      long-term, from two shares kept apart
static_ss  = X25519(my identity secret, peer identity public)                      long-term
root       = HKDF(salt = run_id, ikm = psk ‖ static_ss, "udp-link/v9 root")        one per sender run
K0         = HKDF(salt = ZERO32, ikm = root, "udp-link/v9 packet key")             key rows, and decoys before a peer key is known
K_g        = HKDF(salt = ss_g,   ikm = root, "udp-link/v9 packet key")             data rows and repairs of era g
ss_g       = SHA-256("udp-link/v9 era secret" ‖ ee ‖ es ‖ se)                      classical
ss_g       = SHA-256("udp-link/v9 era secret" ‖ ee ‖ es ‖ se ‖ kem_ss)             quantum-safe
nonce      = 0⁴ ‖ counter
```

`run_id` is random per start of the sender; the receiver derives the peer's `root` and
`K0` from it once per run. In classical mode `EK` is an X25519 public key and `CT` the
sender's fresh X25519 public key. The three X25519 terms of the era secret are `ee`, the
fresh secret with `EK` (forward secrecy); `es`, the fresh secret with the receiver's
identity (only the real receiver can open the era); and `se`, the sender's identity with
`EK` (only the real sender can make it). In quantum-safe mode `EK` also carries an
ML-KEM-768 encapsulation key (1,216 bytes in all) and `CT` an ML-KEM ciphertext (1,120
bytes), with `kem_ss` the ML-KEM shared secret, so an attacker must break both.
Identities are X25519 in both modes; the quantum property comes from the era secrets.

### Threat model

The adversary controls the network and may observe, inject, modify, drop, reorder,
delay and replay packets in both directions, and may obtain one of the PSK's two shares.
Quantum-safe mode also assumes harvest-now-decrypt-later: recorded traffic, a future
quantum computer, and a leaked PSK. Which secret protects against what:

| Job | Provided by | If the PSK leaks (both shares) |
|---|---|---|
| Secrecy of era-keyed data, forward secrecy | the per-era exchange: fresh X25519 and ML-KEM keys, deleted after `keep_dk` eras | nothing: a passive attacker, even with a quantum computer, reads nothing |
| Authentication: packets come from the real peer, nobody swaps in their own key | `K0` = f(PSK, identity keys), and the era secret's identity terms | an *active* attacker on the path can intercept from then on; replacing the PSK repairs it completely |
| Posing as one end after stealing the other's keys | the era secret's identity binding (classical) | — |

The PSK never encrypts data and only needs to stay secret while the link runs.

| Attack | Defence |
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
| State compromise | Post-compromise security: the era after the compromise ends uses a fresh key pair and fresh encapsulation randomness. |
| PSK theft | The PSK is two shares in two places: one leaked location gives nothing. With the whole PSK, a packet key still needs the era secret and adopting a run still needs an identity key. |
| Stolen keys of one end, used against the other | The holder can compute `K0` and start a run the victim adopts (a denial of service: the window resets), but every era key also needs the *other* end's identity secret (`es`/`se` in the era secret), and no data travels under `K0`, so nothing is read or injected. Classical only. |
| Data before the first era key | None is sent: the data rows carry decoys until the first era key is in place, and a receiver never delivers data from a `K0` row. |
| Targeting key packets | The key rows are at public positions but always present and encrypted, so they reveal nothing; while the receiver holds the era key, FEC repairs them like any row. If it does not, the carousel's repeats recover the key, and a stall alarm reports a receiver kept without one. |
| Silencing or delaying a channel | A truncated block is declared lost after a timeout; late packets are still delivered, with an optional delay alarm. |
| Quantum computer (quantum-safe mode) | Every era secret includes an ML-KEM-768 encapsulation to an ephemeral key; the PSK and X25519 contribute nothing a passive attacker needs to lack. An active quantum attacker who also holds the whole PSK is not covered (see [Limitations](#limitations)). |

`link_tests.py threats` exercises every row. One gap remains, in classical mode: the
first entry under [Limitations](#limitations).

### Performance

Rates depend on the host; measure with `python3 link_tests.py bench` (per-packet
CPU cost and the per-era exchange, both ends in one process), `python3 link_tests.py
sweep` (a live loopback throughput sweep) and `network_tests.py scale` (a real link).

- **Per-packet cost is the same in both modes.** They differ in the size of the key
  objects: 32 bytes against 1,216 (`EK`) and 1,120 (`CT`) in quantum-safe mode, which
  is why the backward channel reserves two key rows per block instead of one.
- **Goodput.** The key rows are reserved in every block, so throughput is below the
  wire rate by `key_rows / k` for good. At the default rates (PROTOCOL.md 5.5):

  | Channel | Mode | `key_rows` | Goodput |
  |---|---|---|---|
  | forward | either | 1 of 16 | 10.6 Mbit/s |
  | backward | classical | 1 of 8 | 0.48 Mbit/s |
  | backward | quantum-safe | 2 of 8 | 0.41 Mbit/s |

  The backward channel is the exfiltration bound, so less goodput there is no loss to
  security. `ProtocolConfig.describe()` prints the bound for any configuration.
- **Timing degrades before throughput.** Packets start leaving late well below the
  per-packet processing ceiling, because each peer's threads share Python's GIL. The C
  port, with a dedicated transmit core, holds timing much closer to that ceiling.

### Limitations

#### Known security gaps

Reported as GAP by the threat suite.

1. **Classical mode against a quantum computer.** Recorded classical-mode traffic can
   be decrypted by an attacker who later has a quantum computer and the PSK. Use
   quantum-safe mode where that is in scope.

The scenario "Stolen identity key + pre-shared key" passes: the holder of one end's
identity key and the PSK can start a run the other end adopts (a denial of service),
but cannot key an era or deliver data, because every era key is bound to both ends'
identities and nothing travels under `K0`.

#### Documented and accepted

2. **Bootstrap window.** The first era of a run, and any era prepared without a peer
   key, is under `K0`: PSK and identity keys only, no forward secrecy, and classical
   protection only, even in quantum-safe mode. At a restart that is about two seconds.
   No data travels in it: `feed()` buffers until the first era key is in place and the
   data rows carry decoys meanwhile. The receiver raises a stall alarm after
   `stall_eras` eras without a key, checked on every received datagram (whatever becomes
   of it) and when idle, so neither silence nor a stream of rejected packets (a rolled-back
   counter file, junk at line rate) hides it.
3. **Active quantum attacker with the whole PSK.** A quantum computer recovers every
   X25519 value, including the static secret from the identity public keys, so with
   both PSK shares the attacker has `K0`, can rewrite the key rows, substitute an `EK`
   and read later eras, or pose as either end. The split PSK is the defence: one leaked
   share is not enough. Covering a total PSK loss would need static ML-KEM identities in
   every era secret (about 1,100 bytes more per key object per era), judged too costly
   (PROTOCOL.md 5.6 and 8).
4. **Targeted loss of key rows while the receiver lacks the era key.** A receiver that
   holds the era key repairs lost key rows by FEC; one that does not cannot (repairs are
   under that key) and depends on the carousel's repeats. An on-path attacker who drops
   exactly the key rows can hold such a receiver out, at a cost of one or two packets per
   block; a denial of service, not a disclosure, reported by the stall alarm. The
   "Key rows at public positions" scenario shows both cases.

#### Not yet addressed

5. **No attestation binding.** Nothing proves an identity key lives in genuine enclave
   hardware. Establish that at provisioning.
6. **No key rotation.** Replacing the PSK or an identity key requires a restart.
7. **Metadata is visible.** Endpoints, packet rate and size, the run id and the packet
   counter can be observed. Tunnel the link to hide them.
8. **Loss beyond the FEC budget is permanent.** A block that loses more than `r`
   packets is gone; nothing is retransmitted. For bursty loss, raise `r`. Interleaving
   would also help but is not implemented.
9. **A lost block leaves a hole.** Delivery is in order, so a lost block's bytes are
   missing from the stream and a `"loss"` alarm is raised. The application must
   resynchronise; the record framing in `network_tests.py` is one way.
10. **Pairwise only.** One external and one enclave. More ends need a link each, with
    its own keys.
11. **MTU and buffers.** Keep `packet_size` at or below about 1,200 bytes to avoid
    fragmentation. The kernel may grant smaller socket buffers than requested (Linux:
    `net.core.rmem_max`); `peer.socket_buffers` shows what was granted. Filtering by
    source address in front of the receiver sheds floods.
12. **The counter file can be rolled back.** A restored older counter file makes the
    sender reuse counters; the keys are fresh (the run id is), so no nonce is reused,
    but the receiver rejects the reused counters until they pass its high-water mark: a
    lock-out, reported by the stall alarm, cleared by resetting the receiver's
    high-water file. A hardware monotonic counter would remove the case.

#### Implementation caveats

13. **Not hardened.** Pure Python: keys cannot be reliably zeroized, and the hot path
    is not constant-time. A production version belongs in a native runtime that
    provides both; the C port in [`fixed_rate_sender`](../fixed_rate_sender) is one.
14. **One host understates the rate.** Both ends share its processors. Two hosts
    sustain higher rates.

---

*This is a research reference. It is not ready for production use.*
