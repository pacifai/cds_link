# Secure Two-Way Link

A one-way-per-direction UDP transport for moving data between a **Weight Enclave**
(a protected host holding model weights) and an **External** peer, when the network
in between is assumed to be fully hostile.

Each direction is an independent **data diode**: fixed-size packets sent at a
constant rate, every packet authenticated and encrypted, losses repaired by
forward error correction rather than retransmission. Nothing is ever
acknowledged, so no information flows back along a direction to trigger a resend.

- **Forward** — External → Weight Enclave — high throughput (the data being loaded in).
- **Backward** — Weight Enclave → External — low throughput (status, control, or a
  deliberately rate-limited return channel).

Two interchangeable modes share the entire data path and differ only in the key
exchange:

| Mode | Key exchange | Resists a quantum computer? |
|---|---|---|
| `classical` | X25519 | No |
| `pq` | hybrid X25519 + ML-KEM-768 | Yes |

> **Status.** This is a complete, tested reference implementation in Python, not a
> hardened production library. See [Limitations](#limitations) before relying on it.

---

## Contents

- [How it works](#how-it-works)
- [Threat model](#threat-model)
- [Capabilities](#capabilities)
- [Keys and identities](#keys-and-identities)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Monitoring and alarms](#monitoring-and-alarms)
- [Testing](#testing)
- [Command-line reference](#command-line-reference)
- [Performance](#performance)
- [Limitations](#limitations)
- [Files](#files)

---

## How it works

Application bytes are split into fixed-size **symbols**. Each block is `k` source
symbols plus `r` repair symbols computed with a systematic Reed–Solomon erasure
code over GF(2⁸); **any `k` of the `k + r` packets rebuild the block**, so up to
`r` lost or corrupted packets per block cost nothing. Every packet is sealed with
ChaCha20-Poly1305.

A **pacer** emits exactly one packet every `interval` seconds whether or not there
is data to send; when the application is idle the stream is filled with encrypted
**decoy** packets. On the wire every packet in a direction is the same size, so an
observer learns neither the timing nor the volume of real traffic.

Keys roll forward in **generations** (roughly once a second by default). The two
peers exchange fresh key material each generation; the new public keys travel
**in-band**, as fragments carried inside the error-corrected stream, so there are
no side packets and the fixed-size guarantee holds even for the ~1.2 KB lattice
keys. Old generations' private keys are deleted, which is what gives forward
secrecy.

Both ends must use the same **generation number** for a key to be agreed, yet they
may start at different times, run at different rates, and restart independently.
So the numbering is shared rather than counted separately: each end advances on
its own schedule, but adopts any higher number the peer announces, and after a
peer (re)appears it re-announces its current keys before using them. Two ends
therefore agree on fresh keys within a fraction of a second of first contact,
whatever their start order, and stay on the same number indefinitely. Generations
advance at the faster end's rate.

In quantum-safe mode each key response carries an 8-byte fingerprint of the
announcement it answers and of its own content. A peer that restarts can be sent a
response written for its previous instance (still in its partner's send pipeline,
or delayed in the network), or a mix of fragments from two responses; the
fingerprint lets it recognise and ignore these, and wait for a clean copy.
Accepting one would leave the two ends with different keys, for one key period or,
through the static secret, for the whole session.

**Both ends must run the same version of `secure_link.py`.** Every packet carries a
protocol version (currently 7), and a peer rejects packets of any other version.

The per-packet header is 29 bytes (version, session id, counter, masked
generation); the authentication tag is 16 bytes; the rest is payload (979 bytes
of a 1024-byte forward packet). The generation field in the clear header is
**masked** with a per-packet keystream, so an observer cannot tell which packets
carry keys and cannot single them out to attack the ratchet.

```
 External  ──────────  forward: 1024-byte packets, high rate  ─────────▶  Weight
 (outside)  ◀─────────  backward: 256-byte packets, low rate  ──────────  Enclave
             each direction: fixed size · constant rate · FEC · AEAD · no acks
```

---

## Threat model

The adversary is assumed to sit on the wire and may **observe, inject, corrupt,
drop, reorder, and replay** packets at will, in both directions. The protocol is
designed so that none of these breaks confidentiality, integrity, or (within a
loss budget) availability. The `pq` mode additionally assumes a future adversary
with a quantum computer who has recorded all traffic and later obtains the
pre-shared key.

What each capability meets:

| Adversary can… | …and is stopped by |
|---|---|
| Read the traffic | Authenticated encryption on every packet |
| Watch timing or volume | Fixed-size packets at a constant rate; decoys when idle |
| Inject or forge packets | Per-packet authentication tag; forgeries discarded |
| Corrupt packets | A bad tag → the packet is treated as lost and repaired by FEC |
| Drop packets | FEC rebuilds a block from any `k` of `k + r` packets |
| Replay old packets | Packets from finished blocks are dropped before processing |
| Record now, decrypt later | Keys change each generation; old keys are deleted |
| Break into a running peer | Fresh keys each generation heal the link once both peers move on |
| Steal the pre-shared key | Packets still need a generation key; sessions still need an identity key |
| Target the key-carrying packets | The generation marker is masked, so key packets are not distinguishable |
| Silently stall the ratchet | A stall alarm fires if the peer's generation stops advancing |
| Silence or delay the stream | A silenced block is given up after a grace period; delayed packets are still delivered, and a delay alarm fires |
| Use a quantum computer (`pq` mode) | Packet keys also require lattice secrets the quantum attacker never had |

Every row above is exercised by a scenario in the test harness (23 scenarios per
mode). Two **documented gaps** remain — see [Limitations](#limitations).

---

## Capabilities

- **Confidentiality and integrity** of every packet (ChaCha20-Poly1305).
- **Traffic-flow secrecy**: constant-rate, fixed-size packets hide timing and volume.
- **No back channel required**: forward error correction, not retransmission, so a
  direction is a true one-way diode.
- **Forward secrecy**: once a generation's ephemeral keys are deleted, its recorded
  traffic is sealed permanently.
- **Post-compromise security**: after a state compromise, the link recovers once
  both peers roll to a generation the attacker never saw.
- **Pre-shared-key compromise alone is harmless**: reading or impersonating also
  requires a per-generation key and a long-term identity key.
- **Mutual authentication** via long-term identity keys bound into the session root.
- **Optional quantum resistance** (`pq` mode) with no change to the per-packet path.
- **Independently tunable directions**: forward and backward have separate packet
  size, rate, coding strength, and generation length.
- **Operational alarms**: stall, loss (time-based), and delay, via a callback.

---

## Keys and identities

Three kinds of secret, provisioned out of band:

- **Pre-shared key** — one shared secret per peer pair. Bound into every session
  root. On its own it cannot decrypt or impersonate.
- **Identity keys** — one long-term key pair per peer; each peer is provisioned with
  the other's public key. Required to start or restart a session. In `pq` mode this
  is a hybrid X25519 + ML-KEM-768 key.
- **Generation keys** — ephemeral, created fresh each generation and deleted after.
  They provide forward secrecy and post-compromise security.

Key derivation (both modes):

```
session_root = HKDF(pre_shared_key ‖ static_DH(identity_me, identity_peer), session_id)
packet_key   = HKDF(session_root, generation_secret)
```

In `pq` mode the `generation_secret` and the identity contribution each combine an
X25519 value with an ML-KEM-768 value, so an attacker must break **both** to
recover a key. A quantum computer breaks only the X25519 halves.

---

## Installation

Requires Python 3.8+.

```bash
# both modes
pip install numpy cryptography

# quantum-safe mode additionally needs one ML-KEM-768 backend:
pip install pqcrypto          # fast, C-backed (preferred)
# or, if no wheel is available for your platform:
pip install kyber-py          # pure-Python fallback
```

A virtual environment avoids the "externally managed environment" error on some
systems:

```bash
python3 -m venv linkenv && source linkenv/bin/activate
pip install numpy cryptography pqcrypto
```

`classical` mode needs neither lattice library; it is imported only when a peer is
created with `mode="pq"`.

**Quantum-safe mode with a passphrase needs `kyber-py`.** The two-machine command
line (`python3 secure_link.py --enclave ... / --external ...`) and `network_tests.py`
derive both ends' identity keys from a shared passphrase (`--secret`, or a built-in
demo passphrase when none is given). In quantum-safe mode only `kyber-py` can do that
reproducibly, so install it on **both** hosts, even where `pqcrypto` is present
(`pqcrypto` is still preferred for the per-generation key exchange, which is where
speed matters). Without it, `--mode pq` stops at once with an error saying so.
Programs that build peers from key files (`generate_identity()`) do not need it.

---

## Quick start

A self-contained loopback example (both peers in one process):

```python
import os, threading, time
import secure_link as L

received = bytearray()
enclave, external, psk = L.make_link(
    mode="pq",                                  # or "classical"
    on_enclave_data=received.extend,            # forward data arrives here
)

stop = threading.Event()
enclave.start(stop)
external.start(stop)

external.feed(os.urandom(1_000_000))            # send forward: External -> Enclave
time.sleep(2.0)

stop.set(); enclave.join(); external.join()
enclave.flush()
print("delivered", len(received), "bytes")
```

Running the module directly runs a smoke test of both modes:

```bash
python3 secure_link.py
```

### Building peers yourself

`make_link` is a convenience wrapper. In a real deployment the two peers run on
different hosts, each constructed with its own identity private key and the peer's
identity public key:

```python
cfg_fwd = L.forward_config()      # External -> Enclave
cfg_bwd = L.backward_config()     # Enclave -> External

external = L.Peer("external", psk, send_cfg=cfg_fwd, recv_cfg=cfg_bwd,
                  on_data=handle_backward, static_sk=ext_id_sk,
                  peer_static_pk=enclave_id_pk, mode="pq",
                  bind=("0.0.0.0", 5000))
external.dest = (enclave_host, 5001)
```

The `send_cfg` of one peer must match the `recv_cfg` of the other for a direction.

---

## Configuration

Each direction is a `ProtocolConfig`. Presets: `forward_config()` is 1024-byte
packets at 2000/s; `backward_config()` is 256-byte packets at 500/s. Override any
field with a keyword, e.g. `forward_config(interval=0.001, r=8)`.

| Setting | Meaning |
|---|---|
| `packet_size` | Fixed on-the-wire size of every packet in this direction |
| `interval` | Seconds between packets → the constant wire rate |
| `k`, `r` | Source and repair symbols per block; survives `r` lost packets per block |
| `reorder_window` | How many blocks of lateness are tolerated before a block is given up |
| `era_blocks` | Generation length in blocks → how often keys change |
| `keep_generations` | How many old generations of keys are retained for slow exchanges |
| `key_repeat_blocks` | How often current key material is re-sent (loss tolerance for keys) |
| `key_switch_blocks` | How long after announcing a generation before it is used (must not exceed `era_blocks`) |
| `key_share` | Largest fraction of a block that key material may occupy while data is waiting (default 0.5), so large quantum-safe keys cannot starve data on a small channel |
| `loss_timeout_blocks` | Give up on an incomplete block this many block-times after the stream has moved past it or gone silent (lateness alone never counts as loss) |
| `socket_buffer_s` | Kernel socket buffers are sized to hold this many seconds of traffic (receive at least 4 MiB, send at least 1 MiB; `Peer(..., rcvbuf=...)` overrides the receive size) |
| `stall_generations` | Alarm if the peer's generation has not advanced this many eras |
| `delay_alarm_s` | Alarm if a packet arrives this far behind the fastest path (0 = off) |
| `clock_tolerance`, `future_margin_s` | Slack for the rate-plausibility filter vs. jitter |
| `max_sessions` | Cap on cached peer sessions (bounds memory under spoofing) |

**Choosing the backward rate deliberately.** The backward channel's constant rate
is also a hard ceiling on how fast anything inside the enclave could exfiltrate
data. Set `interval` and `packet_size` on the backward direction to the leak rate
you are willing to tolerate, not just to carry status messages.

---

## Monitoring and alarms

Set `peer.on_alarm = callback` where `callback(kind, detail)` receives:

- `"stall"` — the peer's generation has not advanced for `stall_generations` eras
  (someone may be dropping key frames to freeze the ratchet).
- `"loss"` — a block was declared unrecoverable.
- `"delay"` — a packet arrived more than `delay_alarm_s` behind the fastest path.

Call `peer.tick()` periodically (e.g. once per `interval`) so time-based alarms
fire even when no packets are arriving. `peer.health()` returns a snapshot
(current generation, whether stalled, worst delay, loss counts, alarm counts);
`peer.gen_stalled()` is a direct boolean.

A receiver that joins a stream already in progress does not report the blocks sent
before it was listening as losses; they are counted in `peer.rx["prejoin_blocks"]`.
`peer.tx["gen_jumps"]` counts how often this end adopted the peer's generation number.

Deciding what to do on an alarm — re-key, tear down, or warn an operator — is left
to the caller.

Two helpers for programs that manage a link: `peer.pending_chunks()` reports how much
fed data is still queued (`feed()` blocks when the queue is full), and `peer.close()`
releases the UDP port after `stop` is set and `join()` has returned.

---

## Testing

Every test tool covers both key-exchange modes:

| Tool | How the mode is chosen |
|---|---|
| `unit_tests.py` | Both, always. Quantum-safe tests are reported as *skipped*, with the reason, if no ML-KEM backend is installed; one cross-check needs both `pqcrypto` and `kyber-py`. |
| `link_tests.py threats` | Both, always (needs an ML-KEM backend). |
| `link_tests.py bench` / `sweep` | Both by default; name one to run only that: `python3 link_tests.py sweep pq` |
| `network_tests.py` `echo` / `scale` / `attack` | `--mode classical` (default) or `--mode pq`; needs `kyber-py` on both hosts for `pq` (see Installation). |
| `secure_link.py` (no arguments) | Smoke test of both, always. |
| `secure_link.py --enclave/--external` | `--mode classical` (default) or `--mode pq`, the same on both hosts. |

```bash
python3 link_tests.py threats   # 23 attack scenarios per mode (a few minutes)
python3 link_tests.py bench     # per-packet CPU cost and one-core ceilings
python3 link_tests.py sweep     # live throughput sweep
python3 link_tests.py           # all of the above
python3 link_tests.py sweep pq  # bench, sweep or all for one mode only
```

The threat suite's quantum-safe run also checks the property classical mode lacks:
with every elliptic-curve secret handed to the attacker, packets stay undecryptable.
In classical mode the same scenario is reported as a **GAP**, by design.

The threat suite reports each scenario as **PASS**, **GAP** (a known, documented
limitation, printed so it stays visible), or **FAIL** (unexpected). A clean run
shows 23 scenarios, 0 unexpected failures, and the two documented gaps.

```bash
python3 unit_tests.py                  # 80 unit tests of every component
python3 unit_tests.py --seeds 999 -j 0 # the same for seeds 0..999, one worker per CPU core
```

### Testing a real link: `network_tests.py`

`link_tests.py` and `unit_tests.py` run inside one process. `network_tests.py`
tests the link as it is deployed: across two hosts, or two processes on one host.
The **external** sends numbered, checksummed records (external → enclave, on the
forward channel); the **enclave** checks each and sends it back (enclave → external,
on the backward channel); the external compares what returns with what it sent. One
host can therefore say exactly which records were lost, in which direction, and
whether anything arrived damaged, duplicated or out of order.

`--origin-role enclave` swaps the two: the enclave sends the records and the
external returns them, which puts the small backward channel on the outgoing path.

| Test | What it does |
|---|---|
| `echo` | Constant load for `--duration` seconds. Any lost or damaged record is a failure. |
| `scale` | Raises the packet rate of the channel the records go out on (external → enclave by default) step by step, and reports the highest rate sustained. |
| `attack` | Like `echo`, with attacks from the threat model injected on the wire (`--attacks`, `--attack-rate`). Damaged data reaching the application is a failure; loss is reported. |

Every test takes `--duration` and `--seed`. The seed fixes the record contents and
sizes and every random decision the attacks make, so a run can be repeated.

```bash
# one host, two processes over loopback (the default)
python3 network_tests.py echo   --duration 30 --seed 1
python3 network_tests.py scale  --duration 60 --seed 1 --pps-list 1000,2000,4000
python3 network_tests.py attack --duration 30 --seed 1 --attacks drop,tamper --attack-rate 0.05

# two hosts: start the enclave first (the end that returns the records), then the
# external; all test options must be identical on both (with --origin-role enclave,
# start the external first)
enclave$  python3 network_tests.py echo --duration 30 --seed 1 --secret "..." --role enclave  --peer EXTERNAL_HOST:5001 --listen 5000
external$ python3 network_tests.py echo --duration 30 --seed 1 --secret "..." --role external --peer ENCLAVE_HOST:5000  --listen 5001
```

Results are **PASS**, **WARN** (usable, but something needs attention: tolerated
loss, alarms, an end that could not hold its schedule), **FAIL** (data damaged,
duplicated or reordered, or more lost than `--max-loss` allows), or **ERROR** (the
test could not run: link never came up, the two ends were given different options).
The exit code is 0 for PASS or WARN (1 for WARN with `--strict`), 1 for FAIL, 2 for
ERROR. Lost records are listed with the time they were sent and the direction in
which they were lost; `--json FILE` writes everything.

All per-end figures (link counters, attack counts, alarms, receive-queue peaks) cover
the same measurement period, at both ends, so they can be compared line for line:
for each end, the packets scheduled, minus those the attack removed, equal the
packets its link sent. Link-up before the period and the drain after it are
excluded. The far end learns when the period starts and ends from marker records
sent in the data stream; if it never reports them, its figures cover the whole step
and the result says so.

Every result also shows whether the **hosts** kept up, because a host that cannot
carry the configured rate looks, at first, like a healthy link: the packet rate the
sending end achieved against the rate it was set to; how full each end's kernel receive
queue became, and whether the kernel discarded packets for lack of room; and whether
the round trip grew during the run. Any of these is a WARN that names the end at
fault. A growing queue or round trip means one end is handling packets more slowly
than they arrive: nothing is lost yet, but a longer run would lose data inside that
host. Use `scale` to find the rate the hosts sustain, then pass it as `--external-pps`
(or `--enclave-pps` with `--origin-role enclave`).

Useful options: `--mode pq`; `--echo receipt` (the returning end sends back only
which records arrived, so the outgoing channel can be loaded beyond what the small
return channel carries; the default for `scale`); `--external-pps`,
`--external-size`, `--enclave-pps`, `--enclave-size` (each end's packet rate and
size); `--max-loss PCT`; `--attack-on external|enclave|both` (whose outgoing
packets are attacked). Attacks: `drop`, `burst`, `tamper`, `duplicate`, `replay`,
`forge`, `reorder`, `delay`, or `all`. `--fault corrupt|duplicate|reorder|drop`
makes the returning end (the enclave by default) deliberately misbehave, to confirm
the tool reports it. `python3 network_tests.py --help` lists everything.

**Quantum-safe mode.** All three tests run in either mode; add `--mode pq`, on
both hosts in a two-host test:

```bash
python3 network_tests.py echo   --duration 30 --seed 1 --mode pq
python3 network_tests.py scale  --duration 60 --seed 1 --mode pq --pps-list 1000,2000,4000
python3 network_tests.py attack --duration 30 --seed 1 --mode pq --attacks all --attack-rate 0.03
```

Both ends must use the same mode. If they do not, the link never comes up and the
test ends with an ERROR saying packets arrived but none could be authenticated.

The difference that shows in the results is key traffic. Classical keys are 32 bytes
per key period per direction; quantum-safe keys are about 3.4 KB, re-sent so they
survive loss. On the 1,024-byte forward channel that costs about 2 % of the data
capacity. On the small 256-byte backward channel key material may take up to half of
each block, which roughly halves its data capacity: about 0.26 Mbit/s instead of 0.54
at the presets. The tests allow for this: the header's "up to ... Mbit/s of data"
figure and the default offered load are computed for the chosen mode. Compare the two
modes by the highest sustained **packet** rate, which reflects host capacity; the
delivered Mbit/s differ by design, most visibly with `--origin-role enclave`.

`scale` keeps the key period at about one second at every step (it rescales the key
settings with the packet rate), so each step exercises a comparable number of key
changes in either mode. A step's detail in `--json` includes the key generation each
end reached, which confirms the step ran on fresh keys rather than the bootstrap key.

### Two-machine demo: `secure_link.py --enclave / --external`

Running the module with a role starts one end of a real link that sends numbered
lines both ways and prints each line it sends (TX) and receives (RX), with any alarms:

```bash
hostB$ python3 secure_link.py --external hostA:5000 --listen 5001 --secret "..."   # waits
hostA$ python3 secure_link.py --enclave  hostB:5001 --listen 5000 --secret "..."   # initiates
```

Options: `--mode classical|pq` (the same on both hosts), `--msg-rate` (lines per
second, default 2), `--seconds` (default: until Ctrl-C), and `--attack` with
`--attack-rate`, `--attack-window` or `--attack-ms` to inject one attack on this
end's outgoing packets. Start order does not matter: the two ends agree on keys
within about a second of first contact. Each end prints its link statistics on exit.
For pass/fail results, loss accounting and reproducible runs, use `network_tests.py`.

---

## Command-line reference

Every option of every tool. Each tool also prints its own list with `--help`
(`link_tests.py` takes positional arguments only).

### `network_tests.py`

```
python3 network_tests.py {echo|scale|attack} --duration SECONDS --seed N [options]
```

The first argument picks the test: `echo` (constant load), `scale` (rising packet
rate) or `attack` (constant load under attack).

**Every test**

| Option | Meaning |
|---|---|
| `--duration SECONDS` | How long to measure. **Required.** For `scale`, the total, shared equally between the steps (at least 3 s per step). |
| `--seed N` | Fixes record contents and sizes and every random decision the attacks make, so a run can be repeated. **Required.** |
| `--mode classical\|pq` | Key exchange (default `classical`). The same on both ends; `pq` needs `kyber-py` on both hosts. |
| `--secret TEXT` | Passphrase both ends derive their keys from (default: a built-in demo passphrase, for testing only). |
| `--record-size BYTES\|LO-HI` | Size of each record, or a range to draw sizes from (default 1000; 16 to 16384). |
| `--echo full\|receipt` | `full`: the returning end sends back each record's data (default for `echo` and `attack`). `receipt`: it sends back only which records arrived, so the outgoing channel can be loaded beyond what the return channel carries (default for `scale`). |
| `--load-fraction F` | Offered load as a fraction of what the channel can carry (default 0.6 with full echo, 0.8 with receipts). |
| `--load-mbps MBIT` | Offered load in Mbit/s of record data; overrides `--load-fraction`. |
| `--max-loss PCT` | Percent of records that may be lost before the result is FAIL (default 0 for `echo`, 0.1 per step for `scale`; unset for `attack`, where loss is a warning). |
| `--max-late PCT` | Percent of packets an end may send late before it is flagged (default 10). |
| `--progress SECONDS` | Interval between progress lines (default 2). |
| `--json FILE` | Also write the full results to `FILE` as JSON. |
| `--strict` | Exit with code 1 on WARN as well as on FAIL. |
| `--quiet` | Print only the result. |

**The channel**

| Option | Meaning |
|---|---|
| `--origin-role external\|enclave` | Which end sends the numbered records and keeps the books; the other end returns them (default `external`: records go external → enclave and come back enclave → external). |
| `--external-pps N` | Packets per second the external sends: the forward channel (default 2,000). Not allowed in `scale` when the external is the origin; the steps set it. |
| `--external-size BYTES` | Size of the packets the external sends (default 1,024). |
| `--enclave-pps N` | Packets per second the enclave sends: the backward channel (default 500). Not allowed in `scale` with `--origin-role enclave`. |
| `--enclave-size BYTES` | Size of the packets the enclave sends (default 256). |

**`scale`**

| Option | Meaning |
|---|---|
| `--pps-list A,B,C` | Packet rates to step through, for the channel the origin sends on. |
| `--pps-start N` | First rate, when no `--pps-list` is given (default 1,000). |
| `--pps-end N` | Last rate (default 8,000). |
| `--steps N` | Number of steps from `--pps-start` to `--pps-end`, evenly spaced by ratio (default 4). |

**`attack`**

| Option | Meaning |
|---|---|
| `--attacks A,B,...\|all` | Which attacks to inject. **Required** for `attack`. One or more of: `drop` (delete packets at random), `burst` (delete runs of `--attack-window` packets), `tamper` (flip one bit), `duplicate` (send packets twice), `replay` (re-send earlier packets), `forge` (inject made-up packets under the real session), `reorder` (hold packets back by up to `--attack-window` packets), `delay` (hold packets back by `--attack-ms`). |
| `--attack-rate P` | Probability per packet, for each attack (default 0.05). |
| `--attack-window N` | How far `reorder` displaces a packet, and the length of a `burst`, in packets (default 8). |
| `--attack-ms MS` | How long `delay` holds a packet (default 40). |
| `--attack-on external\|enclave\|both` | Whose outgoing packets are attacked (default `both`). |

**Where to run**

| Option | Meaning |
|---|---|
| `--role local\|external\|enclave` | `local` (default): both ends on this host, as two processes. `external` / `enclave`: which end this host runs in a two-host test. |
| `--peer HOST:PORT` | The other end's address (two-host tests). |
| `--listen PORT` | Local UDP port (default: the same number as the peer's). |
| `--bind ADDRESS` | Local interface (default `0.0.0.0`). |
| `--connect-timeout SECONDS` | How long the origin waits for the link to come up at each step (default 15). |
| `--drain SECONDS` | Minimum wait at the end of a step for records still in flight (default 4); lengthened automatically at low packet rates. |

**Checking the tester**

| Option | Meaning |
|---|---|
| `--fault none\|corrupt\|duplicate\|reorder\|drop` | Make the returning end deliberately damage what it returns, so you can confirm the tool reports it (full echo only; default `none`). |
| `--fault-every N` | Apply `--fault` to every Nth returned record (default 50). |

Exit codes: 0 PASS or WARN (1 for WARN with `--strict`), 1 FAIL, 2 ERROR.

### `secure_link.py`

With no arguments it runs a smoke test of both modes over loopback. With a role it
runs one end of the two-machine demo.

| Option | Meaning |
|---|---|
| `--enclave EXTERNAL_HOST:PORT` | Run as the enclave and initiate the link to the external at that address. |
| `--external ENCLAVE_HOST:PORT` | Run as the external and wait for the enclave at that address. |
| `--mode classical\|pq` | Key exchange (default `classical`); the same on both hosts. |
| `--secret TEXT` | Passphrase both ends derive their keys from (default: a built-in demo passphrase, for testing only). |
| `--listen PORT` | Local UDP port (default: the same port as the peer's address). |
| `--bind ADDRESS` | Local interface (default `0.0.0.0`). |
| `--attack NAME` | Inject one attack on this end's outgoing packets: `tamper`, `drop`, `duplicate`, `forge`, `replay`, `reorder` or `delay` (default `none`). |
| `--attack-rate P` | Probability per packet (defaults: `tamper` 0.05, `drop` 0.10, `duplicate` 0.20, `forge` 0.10, `replay` 0.10, `delay` 0.15). |
| `--attack-window N` | Shuffle window for `reorder`, in packets (default 8). |
| `--attack-ms MS` | Hold time for `delay` (default 40). |
| `--msg-rate N` | Plaintext lines generated per second (default 2). |
| `--seconds N` | Run for this long, then stop (default 0: until Ctrl-C). |

### `unit_tests.py`

| Option | Meaning |
|---|---|
| `--seed N` | Random seed for every test (default: the `SEED` environment variable, or 1234). |
| `--seeds NN` | Run the whole suite once per seed for seeds 0..NN and report any that fail. |
| `-j N`, `--jobs N` | With `--seeds`: run seeds in N worker processes (0 = one per CPU core; default 1). |
| `-k TEXT`, `--pattern TEXT` | Only run tests whose name contains `TEXT`. |
| `-v`, `--verbose` | List each test as it runs. |

### `link_tests.py`

```
python3 link_tests.py [WHAT] [MODE ...]
```

| Argument | Meaning |
|---|---|
| `WHAT` | `threats` (the threat suite, always both modes), `bench` (per-packet CPU cost), `sweep` (live throughput sweep), `scale` (`bench` and `sweep`), or `all` (default: everything). |
| `MODE ...` | For `bench`, `sweep` and `scale`: `classical`, `pq`, or both (default both). |

---

## Performance

Measured figures depend heavily on the host and are reported by `link_tests.py`.
General shape:

- The **per-packet path is identical** in both modes; `classical` and `pq` differ
  only in key traffic, which is per-generation (about once a second), not per
  packet.
- The quantum-safe key material is ~2.3 KB per generation per direction versus
  32 bytes classically. This is negligible on the forward direction and
  significant on a small-packet backward direction; larger backward packets and a
  longer `key_repeat_blocks` recover most of it.
- In this Python reference both peers share one interpreter lock, so the live
  **constant-timing guarantee** (every packet on schedule) is the first thing to
  give out under load, well below the raw packet-processing ceiling. A real
  deployment runs each peer on its own host; a dedicated core or network-card
  transmit scheduling restores timing up to the packet-path ceiling.

---

## Limitations

**Known security gaps (reported as GAP by the test suite):**

1. **Identity key + pre-shared key stolen together.** An attacker holding *both* an
   endpoint's identity key and the pre-shared key can start a session (impersonate
   that endpoint). Mitigation: keep identity keys in a hardware security module or
   enclave, bind them to a hardware attestation, and/or sign each generation's key.
2. **Classical mode vs. a quantum computer.** A future quantum adversary who
   recorded the traffic and later obtains the pre-shared key can decrypt
   `classical`-mode traffic. Use `pq` mode where this is in scope.

**Documented, accepted:**

3. **Bootstrap window.** The first packets of a session, before a generation is
   established, are protected by the pre-shared key and identity only; in `pq` mode
   that protection is classical during this brief window. Do not send real
   application data until a generation is established (send decoys), and treat the
   bootstrap as out of scope for quantum resistance.

**Not yet addressed (design or deployment work):**

4. **No attestation binding.** Nothing proves an identity key actually lives inside
   genuine enclave hardware; that binding must be added at provisioning.
5. **No key rotation.** Rotating the pre-shared key or identity keys currently
   requires a restart.
6. **Metadata is visible.** Endpoints, the constant rate, and the packet counter
   are observable; only contents, timing of real data, and volume are hidden. Wrap
   the link in an outer tunnel to hide the rest.
7. **Loss beyond the FEC budget is unrecoverable**, especially bursts longer than
   `r`. There is no retransmission by design. Raise `r`, interleave blocks, or add
   an outer code for bursty links.
8. **In-order delivery.** One unrecoverable block delays everything behind it; the
   gap is reported via the `loss` alarm, and the application must supply its own
   framing and integrity across gaps.
9. **Pairwise only.** The design is one External to one Enclave. Multiple peers
   each need their own identity key and pre-shared key.
10. **Network realities.** Keep `packet_size` at or below the path MTU (≈1200 bytes
    for IPv4) to avoid fragmentation. Socket buffers are sized automatically
    (`socket_buffer_s`), but the kernel may cap them (Linux: `net.core.rmem_max`);
    `peer.socket_buffers` shows what was granted. A source-address filter in front
    of the receiver sheds floods cheaply.

**Implementation caveats:**

11. **Reference implementation, not hardened.** Pure Python; CPython cannot zeroize
    key material from memory, and the hot path is not constant-time at the
    instruction level. A production version belongs in a native, memory-zeroizing
    runtime with the pacer on its own core.
12. **Throughput numbers are a lower bound**, measured with both peers sharing one
    core; separate hosts do much better.

---

## Files

| File | Contents |
|---|---|
| `secure_link.py` | The protocol: Reed–Solomon FEC, X25519 / ML-KEM key exchange, the `Peer` class, `ProtocolConfig`, and `make_link` |
| `link_tests.py` | Test harness: the threat suite, micro-benchmarks, and the live throughput sweep |
| `unit_tests.py` | 80 seeded unit tests of every component, with external reference vectors |
| `network_tests.py` | End-to-end echo, scaling and attack tests of a deployed link, across two hosts or two local processes |

---

*This protocol and its documentation describe a research reference. Have it
reviewed by a cryptography engineer before using it to protect anything real.*
