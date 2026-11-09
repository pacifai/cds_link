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
- [Running on two machines](#running-on-two-machines)
- [Configuration](#configuration)
- [Monitoring and alarms](#monitoring-and-alarms)
- [Testing](#testing)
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

Running the module with no arguments runs a smoke test of both modes, as before.
With `--enclave` or `--external` it runs one end of a link instead; see
[Running on two machines](#running-on-two-machines).

```bash
python3 secure_link.py
```

### Building peers yourself

`make_link` is a convenience wrapper that puts both peers in one process on
loopback. In a real deployment the two peers run on different hosts, each
constructed with its own identity private key and the peer's identity public key.
`make_peer` builds one end and assigns the send and receive configurations from
the role, so both hosts can use identical code:

```python
# on the External host
external = L.make_peer("external", psk,
                       static_sk=ext_id_sk, peer_static_pk=enclave_id_pk, mode="pq",
                       bind=("0.0.0.0", 5000),          # where this peer receives
                       dest=(enclave_host, 5000),       # where it sends
                       on_data=handle_backward)
stop = threading.Event()
external.start(stop)
external.feed(payload)
```

The Enclave host does the same with `"enclave"`, its own identity private key, the
External's identity public key, and `dest` pointing at the External.

Both hosts must build the two directions from the same presets with the same
overrides (`make_peer(..., fwd=..., bwd=...)`): the forward configuration is the
External's send side and the Enclave's receive side, and the backward
configuration is the reverse. Packet size, `k`, `r`, `interval`, and `era_blocks`
all go into the wire format or the receiver's timing, so a mismatch causes every
packet to be rejected.

`Peer(...)` itself now also accepts `dest=`; `start()` raises an error if `dest`
has not been set, rather than failing later inside the sending thread.

---

## Running on two machines

`secure_link.py` doubles as a command-line program that runs **one end** of the
link, so the Enclave and the External can run on separate hosts and talk over the
network. Each end generates a stream of labelled test messages, sends them over
the link, and logs everything it sends and receives so the two terminals can be
compared.

### Starting the two ends

On the **External** host, giving the Enclave's address:

```bash
python3 secure_link.py --external 10.0.0.2:5000 --secret "correct horse battery staple"
```

On the **Enclave** host, giving the External's address:

```bash
python3 secure_link.py --enclave 10.0.0.1:5000 --secret "correct horse battery staple"
```

Each side receives on the port given in the other side's address unless `--listen`
says otherwise, so in the example both hosts use UDP port 5000. When both ends run
on **one** host for testing, give them different ports:

```bash
python3 secure_link.py --external 127.0.0.1:5000 --listen 5001 --secret s3cret
python3 secure_link.py --enclave  127.0.0.1:5001 --listen 5000 --secret s3cret
```

Start the External first, so it is listening when the Enclave begins. Each
direction is a one-way diode with no handshake, so "the External waits and the
Enclave initiates" describes the start order rather than a connection setup: both
ends begin their constant-rate stream (decoys) as soon as they start, and each
holds back its test messages until it has received an authenticated packet from
the other side. Anything the application sends before the other end is listening
is simply lost.

| Flag | Meaning |
|---|---|
| *(none)* | Run the loopback smoke test of both modes, as before |
| `--external ENCLAVE_ADDR` | Run as the External; `host:port` is where the Enclave receives |
| `--enclave EXTERNAL_ADDR` | Run as the Enclave; `host:port` is where the External receives |
| `--mode classical\|pq` | Key exchange (default `classical`); both ends must match |
| `--secret PASSPHRASE` | Shared passphrase both ends derive their keys from (see below) |
| `--listen PORT` | Local UDP port to receive on (default: the port in the peer's address) |
| `--bind ADDR` | Local interface to bind (default `0.0.0.0`) |
| `--attack NAME` | Inject a threat model on this end's outgoing channel (see below) |
| `--attack-rate P`, `--attack-window N`, `--attack-ms MS` | Tune the attack |
| `--msg-rate N` | Test messages generated per second (default 2) |
| `--seconds S` | Stop after `S` seconds (default: run until Ctrl-C) |

`--enclave` and `--external` cannot be given together.

### Keys on the command line

To avoid copying key files between hosts, `--secret` derives the pre-shared key
and **both** identity key pairs deterministically from one passphrase (HKDF-SHA256;
in `pq` mode the ML-KEM-768 identity keys come from seeded key generation, which
requires `kyber-py` even if `pqcrypto` is installed). Both ends compute the same
keys, and each uses its own private key and the other's public key.

**This is a testing convenience, not a key-management scheme.** Anyone who knows
the passphrase knows every key, including the Enclave's identity key, which
undoes the protections described in [Keys and identities](#keys-and-identities).
If `--secret` is omitted, a passphrase built into the source is used and a warning
is printed; those keys are public. For a real deployment, provision a random
pre-shared key and separately generated identity keys out of band, keep each
identity private key on its own host, and construct the peers with `make_peer`
as shown in [Building peers yourself](#building-peers-yourself).
`derive_psk(secret)` and `derive_identity(secret, label, mode)` are available from
Python for tests that need matching keys in separate processes.

### Comparing what was sent and received

Each test message is a line such as `enclave#000042 9f3c01ab` (sender, sequence
number, random token). Standard output carries one line per message sent and one
per message received:

```
[enclave] TX  enclave#000042 9f3c01ab        on the Enclave's terminal
[external] RX  enclave#000042 9f3c01ab       on the External's terminal
```

Startup notes, warnings, alarms, the attack report, and the final `tx=` / `rx=`
statistics go to standard error, so redirecting standard output captures only the
messages. To check one direction, run both ends with `--seconds` and output
redirected to `enclave.log` and `external.log`, then compare:

```bash
diff <(grep -o 'enclave#.*' enclave.log) <(grep -o 'enclave#.*' external.log)    # Enclave -> External
diff <(grep -o 'external#.*' external.log) <(grep -o 'external#.*' enclave.log)  # External -> Enclave
```

A correct run shows received lines identical to sent lines and in the same order.
The last few sent lines may be missing from the receiver's log because they were
still in flight when the run stopped; a line missing from the middle means a
block was lost, and a received line that does not match any sent line would mean
the link delivered altered data.

### Injecting a threat model

`--attack NAME` interposes an attacker on the packets **this end sends**, after
encryption, which is what an adversary on the wire would see. Run it on the
Enclave to attack the backward channel (Enclave → External) or on the External to
attack the forward channel (External → Enclave). The receiving end needs no flag;
it simply sees a hostile network.

| Attack | What it does | Protection it exercises | Default |
|---|---|---|---|
| `tamper` | Flips one bit in the ciphertext or tag | Per-packet authentication; the damaged packet is repaired by FEC | 5% of packets |
| `drop` | Deletes packets | FEC rebuilds a block from any `k` of `k + r` packets | 10% of packets |
| `duplicate` | Sends packets twice | A repeated packet fills the same slot; a block is delivered once | 20% of packets |
| `forge` | Injects random packets with a valid-looking header under the real session id | Forgeries are discarded before or at authentication | 10% extra packets |
| `replay` | Re-sends an earlier packet (from the last 512) | Packets from finished blocks are dropped as late | 10% extra packets |
| `reorder` | Shuffles packets within a window | Reorder window and FEC | window of 8 |
| `delay` | Holds packets back, then releases them | Jitter tolerance and the delay alarm | 15% of packets, 40 ms |

`--attack-rate` sets the per-packet probability, `--attack-window` the reorder
window, and `--attack-ms` the delay. When the run ends the attacker reports how
many packets it saw, emitted, and affected, and the receiver's `rx=` statistics
show the matching effect (for example `rejected` for `tamper`, `rejected_future`
for `forge`, `late` for `replay`).

At the default rates every attack is absorbed and every message arrives intact.
Raising a rate beyond the link's budget, for example `--attack drop
--attack-rate 0.45`, shows the failure mode: blocks are declared lost and
messages go missing, but the receiver never delivers a message that was not sent
or that was altered.

From Python, the same attacks are available as `make_attack(name, cfg, rate=...,
window=..., ms=..., seed=...)`, passed as `peer.start(stop, send_hook=attack)`.
Any callable `hook(packet, now)` that returns an iterable of packets to send can
serve as a send hook (return nothing to drop, several packets to inject); an
optional `flush()` method releases packets still held when the peer stops.

### Network setup

- **Open the ports.** Each host must accept inbound UDP on its receive port. If
  one side is behind NAT, put both on a VPN or route a fixed port to it; the link
  sends to a fixed address and does not follow address changes.
- **Packet size.** The default 1024-byte forward packets stay under typical
  Ethernet and VPN MTUs; see [Limitations](#limitations) item 10.
- **Separate hosts help timing.** With each peer on its own machine, the two no
  longer share one Python interpreter lock, so the constant-rate pacing holds up
  far better than in the loopback test (see [Performance](#performance)).
- **Windows.** If the other end is not running yet, Windows reports the ICMP
  "port unreachable" as an error on the receiving socket; the receiver ignores
  it and keeps running.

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
| `key_switch_blocks` | How long after announcing a generation before it is used |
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

Deciding what to do on an alarm — re-key, tear down, or warn an operator — is left
to the caller.

---

## Testing

```bash
python3 link_tests.py threats   # 23 attack scenarios per mode (a few minutes)
python3 link_tests.py bench     # per-packet CPU cost and one-core ceilings
python3 link_tests.py sweep     # live throughput sweep
python3 link_tests.py           # all of the above
```

The threat suite reports each scenario as **PASS**, **GAP** (a known, documented
limitation, printed so it stays visible), or **FAIL** (unexpected). A clean run
shows 23 scenarios, 0 unexpected failures, and the two documented gaps.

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
13. **Command-line keys are for testing only.** `--secret` derives every key,
    both identities included, from one passphrase, and the built-in default
    passphrase is public. Use provisioned keys and `make_peer` for anything real
    (see [Keys on the command line](#keys-on-the-command-line)).

---

## Files

| File | Contents |
|---|---|
| `secure_link.py` | The protocol: Reed–Solomon FEC, X25519 / ML-KEM key exchange, the `Peer` class, `ProtocolConfig`, `make_link` and `make_peer`; also the command-line runner for one end of a two-machine link, with test-message logging and threat-model injection |
| `link_tests.py` | Test harness: the threat suite, micro-benchmarks, and the live throughput sweep |

---

*This protocol and its documentation describe a research reference. Have it
reviewed by a cryptography engineer before using it to protect anything real.*
