# Secure Two-Way Link

> **v8 vs v7.** This directory is the Python reference for the C port in
> [`fixed_rate_sender`](../fixed_rate_sender); `primitives/tests/gen_vectors.py` and the
> interop test read it.  It differs from `secure_cds/src` only in the wire format: a
> 32-byte header (three reserved zero bytes after the version), a generation mask from
> one ChaCha20 block under a per-session HKDF key, and decoys carrying their own symbol
> type (`T_DUMMY`).  Key labels and the key schedule are unchanged.  `pipe_tool.py` runs
> one end of the link as a raw byte pipe for the interop test.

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
is acknowledged. Keys are renewed about once a second, in numbered **generations**,
which gives forward secrecy and post-compromise security.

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
| `unit_tests.py` | 84 seeded unit tests of the components. |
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
installed. The command-line tools derive keys from a passphrase, which in
quantum-safe mode requires `kyber-py` on both hosts.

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

Without an ML-KEM library, the first two skip their quantum-safe parts and still
pass.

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
  **FAIL** or **GAP** (a known limitation, shown on every run). Expect no FAIL, two
  GAPs in classical mode and one in quantum-safe mode; see
  [Limitations](#limitations). It requires an ML-KEM library.
- **`bench` and `sweep`** measure one host, with both ends in one process. For a real
  link, use `network_tests.py scale`.

### Testing a real link: `network_tests.py`

Tests a deployed link, across two hosts or two local processes.

The **origin** sends numbered, checksummed **records** (1,000 bytes by default). The
other end verifies each record and echoes it, and the origin compares. One host can
therefore report which records were lost, in which direction, and any that returned
corrupted, duplicated or reordered.

The origin is the external by default: records go out on the forward channel and back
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

Add `--mode pq` on both ends. Key material grows from 32 bytes to about 3.4 KB per
generation: about 2 % of the forward channel, but about half of the backward (0.26
instead of 0.54 Mbit/s of goodput at the defaults). The tests size their load
accordingly. Compare the modes by sustained packet rate, not Mbit/s.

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
                 bind=("0.0.0.0", 5000), dest=("EXTERNAL_HOST", 5001))
```

Both ends need identical channel settings, the same mode, and the same version of
`secure_link.py`; otherwise each rejects the other's packets. `close()` releases the
UDP port.

### Keys to provision

- **Pre-shared key (PSK).** 32 random bytes held by both ends and mixed into every
  derived key. Alone, it can neither decrypt nor impersonate.
- **Identity keys.** A long-term key pair per end. Each end holds its own private key
  and the peer's public key; a session cannot be opened without them.

```python
psk = os.urandom(32)
sk, pk = L.ClassicalExchange.generate_identity()   # classical
sk, pk = L.PQHybridExchange.generate_identity()    # quantum-safe
```

**Generation keys** are ephemeral: negotiated each generation and then deleted. That
is the source of forward secrecy and post-compromise security.

### Configuration

Each channel is a `ProtocolConfig`. `forward_config()` and `backward_config()` return
the defaults, and keywords override them: `forward_config(interval=0.001, r=8)`.

| Setting | Meaning | Default (forward / backward) |
|---|---|---|
| `packet_size` | Packet size on the wire, in bytes. | 1024 / 256 |
| `interval` | Seconds between packets. | 0.0005 / 0.002 |
| `k`, `r` | Source and repair packets per FEC block; any `r` may be lost. | 16, 6 / 8, 4 |
| `era_blocks` | Generation length, in blocks. | 90 / 40 (about 1 s) |
| `key_switch_blocks` | Blocks between announcing a generation's keys and using them. At most `era_blocks`. | 12 |
| `key_repeat_blocks` | Interval, in blocks, at which key material is re-sent. | 6 |
| `keep_generations` | Past generations whose keys are retained, for late packets. | 4 |
| `key_share` | Largest fraction of a block given to key material while data is queued. | 0.5 |
| `reorder_window` | Blocks the stream may run ahead of an incomplete block before it is declared lost. | 8 |
| `loss_timeout_blocks` | Block-durations after which an incomplete block is declared lost, once a later block is arriving or the channel is silent. | 2 |
| `stall_generations` | Generations without progress before a stall alarm. | 3 |
| `delay_alarm_s` | Lateness, in seconds, that raises a delay alarm. 0 disables it. | 0 |
| `clock_tolerance`, `future_margin_s` | Drift and jitter allowances when rejecting packets with implausibly high counters. | 0.0001, 0.25 |
| `socket_buffer_s` | Seconds of traffic the socket buffers are sized for. | 1 |
| `max_sessions` | Sessions cached at most, which bounds memory under spoofing. | 1024 |

**The backward rate is an exfiltration bound.** It caps what can leak out of the
enclave through this link, so set the backward `interval` and `packet_size` to the
leak rate you accept.

### Monitoring and alarms

Set `peer.on_alarm = callback`; it is called as `callback(kind, detail)`:

| Kind | Meaning |
|---|---|
| `"loss"` | A block exceeded its FEC budget. Its bytes are missing from the delivered stream. |
| `"stall"` | The peer's generation has not advanced for `stall_generations` generations. Keys are not being renewed, possibly because key-carrying packets are being dropped. |
| `"delay"` | A packet arrived more than `delay_alarm_s` late. Disabled by default. |

`peer.health()` returns the current generation, stall state, loss and alarm counts,
and worst delay. `peer.rx` and `peer.tx` hold running counters; blocks sent before a
receiver joined are counted in `rx["prejoin_blocks"]`, not as loss.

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
| `--mode classical\|pq` | Key exchange; the same on both ends. Default `classical`. `pq` needs `kyber-py` on both hosts. |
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
| `forge` | Injects fabricated packets under the real session ID. All are rejected. |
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
| `--secret TEXT` | Passphrase the keys are derived from; the same on both hosts. Default: a built-in one, for testing only. |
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

**AEAD.** Each packet is sealed with ChaCha20-Poly1305 under the current generation's
key. A packet that fails authentication is treated as an erasure.

**Key ratchet.** Each generation, the ends exchange ephemeral public keys (X25519,
plus ML-KEM-768 in quantum-safe mode), derive a new packet key, and delete the old
private keys. Key material travels in-band, fragmented into ordinary FEC-protected
packets, so nothing distinguishable appears on the wire.

**Generation agreement.** Both ends must use the same generation number, although
they may start at different times, run at different rates and restart independently.
Each end advances on its own schedule, adopts any higher number its peer announces,
and re-announces its keys when a peer session appears. Keys are agreed within a
fraction of a second of first contact. In quantum-safe mode each KEM response carries
a fingerprint of the announcement it answers, so a restarted peer discards responses
meant for its previous session.

**Packet format.** A 32-byte header (version 8, three reserved zero bytes, session ID,
counter, masked generation), ciphertext, and a 16-byte tag; a 1,024-byte packet carries
976 bytes of payload (a 256-byte packet 208), so every field and the ciphertext start on
a 16-byte boundary. The generation field is XORed with 4 ChaCha20 keystream bytes under
a per-session mask key, so key-carrying packets cannot be singled out, at the cost of
one cipher block rather than an HKDF per packet. The protocol version is 8; other
versions, and non-zero reserved bytes, are rejected before any key work.

### Key derivation

```
session_root = HKDF(pre_shared_key ‖ DH(my_identity_key, peer_identity_key), session_id)
packet_key   = HKDF(session_root, generation_secret)
mask_key     = HKDF(session_root, info = "udp-link/v8 mask key")
gen_mask     = ChaCha20(mask_key, block 0, nonce = 0⁴ ‖ counter)[0:4]
```

`session_id` is random per start. `generation_secret` comes from that generation's
ephemeral exchange. In quantum-safe mode the identity term and the generation secret
each combine X25519 with ML-KEM-768, so an attacker must break both.

### Threat model

The adversary controls the network and may observe, inject, modify, drop, reorder,
delay and replay packets in both directions. Quantum-safe mode also assumes
harvest-now-decrypt-later: recorded traffic, a future quantum computer, and a leaked
PSK.

| Attack | Defence |
|---|---|
| Eavesdropping | AEAD on every packet. |
| Traffic analysis | Fixed-size packets at a constant rate, with decoys when idle. |
| Injection, forgery | The AEAD tag; forgeries are discarded. |
| Modification | Authentication fails, and the packet becomes an erasure that FEC repairs. |
| Packet loss | FEC recovers a block from any `k` of `k + r` packets. |
| Replay | Packets of delivered blocks are discarded. |
| Harvest now, decrypt later | Forward secrecy: generation keys are deleted. |
| State compromise | Post-compromise security: access ends once both ends move to a new generation. |
| PSK theft | A packet key also needs the generation secret; a session also needs an identity key. |
| Targeting key packets | The generation field is masked, and a stall alarm fires if keys stop advancing. |
| Silencing or delaying a channel | A truncated block is declared lost after a timeout; late packets are still delivered, with an optional delay alarm. |
| Quantum computer (quantum-safe mode) | Packet keys also depend on ML-KEM secrets. |

`link_tests.py threats` exercises every row. Two gaps remain: the first two entries
under [Limitations](#limitations).

### Performance

Rates depend on the host; measure with `link_tests.py bench` and
`network_tests.py scale`.

- **Per-packet cost is the same in both modes.** They differ in key material per
  generation: about 3.4 KB per channel in quantum-safe mode, against 32 bytes. That
  is negligible forward and about half of the default backward channel.
- **Timing degrades before throughput.** Packets start leaving late well below the
  per-packet processing ceiling, because each peer's threads share Python's GIL. A
  native implementation with a dedicated sender core should hold timing much closer
  to that ceiling.

### Limitations

#### Known security gaps

Reported as GAP by the threat suite.

1. **Identity key and PSK stolen together.** The holder can open a session as that
   end. Mitigations: keep identity keys in an HSM, bind them to hardware attestation,
   or sign each generation's key.
2. **Classical mode against a quantum computer.** Recorded classical-mode traffic can
   be decrypted by an attacker who later has a quantum computer and the PSK. Use
   quantum-safe mode where that is in scope.

#### Documented and accepted

3. **Bootstrap window.** Until the first generation's keys are in use (about a third
   of a second at the defaults), packets are protected by the PSK and identity keys
   only: no forward secrecy, and classical protection only, even in quantum-safe
   mode. No call reports when the window closes, so hold real data back for the first
   second of a session.

#### Not yet addressed

4. **No attestation binding.** Nothing proves an identity key lives in genuine enclave
   hardware. Establish that at provisioning.
5. **No key rotation.** Replacing the PSK or an identity key requires a restart.
6. **Metadata is visible.** Endpoints, packet rate and size, and the packet counter
   can be observed. Tunnel the link to hide them.
7. **Loss beyond the FEC budget is permanent.** A block that loses more than `r`
   packets is gone; nothing is retransmitted. For bursty loss, raise `r`. Interleaving
   would also help but is not implemented.
8. **A lost block leaves a hole.** Delivery is in order, so a lost block's bytes are
   missing from the stream and a `"loss"` alarm is raised. The application must
   resynchronise; the record framing in `network_tests.py` is one way.
9. **Pairwise only.** One external and one enclave. More ends need a link each, with
   its own keys.
10. **MTU and buffers.** Keep `packet_size` at or below about 1,200 bytes to avoid
    fragmentation. The kernel may grant smaller socket buffers than requested (Linux:
    `net.core.rmem_max`); `peer.socket_buffers` shows what was granted. Filtering by
    source address in front of the receiver sheds floods.

#### Implementation caveats

11. **Not hardened.** Pure Python: keys cannot be reliably zeroized, and the hot path
    is not constant-time. A production version belongs in a native runtime that
    provides both.
12. **One host understates the rate.** Both ends share its processors. Two hosts
    sustain higher rates.

---

*This is a research reference. It is not ready for production use.*
