# The edge link protocol (version 9): the cross-domain solution (CDS) link

A cross-domain solution (CDS) is a controlled connection between networks of different trust.  This is the protocol of the edge link, the CDS between a network that holds model weights and the outside.  It is implemented in [Python](../ref_python) and in [C](../edge), and the tests of [section 7] check the two against each other byte for byte.

The link joins two ends, the *external* and the *enclave*, with one channel in each direction.  On each channel, packets of a fixed size leave at a fixed rate, every one encrypted and authenticated.  When there is no application data, or none that may be sent yet, decoys take its place.  A channel that leaves an enclave is held to a low rate, which bounds what can be exfiltrated through it; a channel that enters one can be much faster ([Where the link runs](#where-the-link-runs)).

The design rests on two decisions:

- **Each direction has its own key exchange, driven by its receiver.**  Nothing has to be agreed between the two ends; an end with no key from its peer sends decoys until one arrives.
- **The sender's packet counter survives restarts.**  The counter alone orders everything: replay protection, the current era, and each packet's role.  There are no sessions to negotiate.

---

## Contents

Sections 1 to 5 apply to both implementations; section 6 to the C one only.  Of the two modes described, only the quantum-safe one is in use.  **Classical mode is deprecated** and switched off in both implementations ([section 8]); it is still described because its code and tests remain until it is removed.

- [Terms](#terms)
- [Where the link runs](#where-the-link-runs)
  - [An enclave's budget](#an-enclaves-budget)
- [1. Wire format](#1-wire-format)
- [2. Keys](#2-keys)
  - [2.1 Long-term secrets](#21-long-term-secrets)
  - [2.2 Per-run keys](#22-per-run-keys)
  - [2.3 Era keys](#23-era-keys)
  - [2.4 Which key opens which packet](#24-which-key-opens-which-packet)
  - [2.5 No application data under `K0`](#25-no-application-data-under-k0)
- [3. Key frames](#3-key-frames)
  - [3.1 Fixed key rows](#31-fixed-key-rows)
  - [3.2 Two frame kinds](#32-two-frame-kinds)
  - [3.3 The carousel](#33-the-carousel)
- [4. The two ends](#4-the-two-ends)
  - [4.1 Once per era](#41-once-per-era)
  - [4.2 On every received packet](#42-on-every-received-packet)
  - [4.3 State per end](#43-state-per-end)
- [5. Restarts, loss and recovery](#5-restarts-loss-and-recovery)
  - [5.1 The persisted counter](#51-the-persisted-counter)
  - [5.2 Loss](#52-loss)
  - [5.3 A new run of the peer](#53-a-new-run-of-the-peer)
  - [5.4 Worked cases](#54-worked-cases)
  - [5.5 Why the key rows are reserved](#55-why-the-key-rows-are-reserved)
  - [5.6 Security properties](#56-security-properties)
- [6. The C peer](#6-the-c-peer)
  - [6.1 Three parts, no shared lock](#61-three-parts-no-shared-lock)
  - [6.2 Mailboxes](#62-mailboxes)
  - [6.3 Rules](#63-rules)
- [7. Tests](#7-tests)
- [8. Decisions](#8-decisions)
  - [Decided](#decided)
  - [Open](#open)

---

## Terms

- **Enclave**, **external**: the two ends.  The *enclave* end is inside a network that holds model weights: a *weight enclave* (a subnet that holds and serves weights), or a whole data center.  Both are called *enclaves* below.  The *external* end is the other: the gateway of an *agents subnet* (whose agents send the enclave requests and read its answers), a second data center, or a gateway that faces the Internet.
- **Channel**: one direction of the link.  *Forward* is external → enclave (1,024-byte packets, 2,000 a second); *backward* is the reverse (256 bytes, 500 a second).  Each end sends one channel and receives the other.
- **Run**: one start of a sender, until it stops, named by a random `run_id`.
- **Block**: `block_size` consecutive packets protected together by an erasure code: `source_rows` packets carry content and `repair_rows` carry Reed–Solomon repairs, so any `source_rows` packets of the block are enough to rebuild it.  In the code, `block_size`, `source_rows` and `repair_rows` are named `m`, `k` and `r`.
- **Row**: a packet's position in its block.  The first `key_rows` rows are *key rows* (key material); the other source rows are *data rows* (application data, or *decoys* when there is none or it may not be sent); then come the *repairs*.
- **Era**: `era_blocks` blocks, about a second.  Data keys change every era.
- **Seal**, **open**: to seal a packet under a key is to encrypt its payload and authenticate the packet, header included, with that key; to open it is to check the tag and decrypt the payload ([section 1]).
- **`K0`**, **era key**: `K0` seals the key rows for a whole run; an era key seals one era's data rows and repairs.
- **`EK`**, **`CT`**: the receiver's public key for one era, and the sender's reply to it.  Together they give both ends the next era key ([2.3]).
- **Carousel**: the key rows' endless cycle through the current `EK` and `CT`s ([3.3]).
- **Stall alarm**: raised by a receiver that goes `STALL_ERAS` = 3 eras without a usable era key ([5.6]).  The *silence alarm* is the same alarm, raised when `STALL_ERAS` eras of time pass with no *new* packet of the peer's current run (one that authenticates and that the reorder window takes as new), whatever else arrives.
- **Goodput**, **wire rate**: the application data a channel carries per second, and every byte of its packets per second.

This is what each channel carries, with the repairs left out.  The `EK` for a channel is made by that channel's receiver, so it travels on the other channel ([2.3]):

```
             forward channel: 1,024-byte packets, 2,000 a second
               data rows:  application data, or decoys
               key rows:   the CTs of the forward channel
                           the external's EK, for the backward channel
           ─────────────────────────────────────────────────────────────>
external                                                                    enclave
           <─────────────────────────────────────────────────────────────
               key rows:   the CTs of the backward channel
                           the enclave's EK, for the forward channel
               data rows:  application data, or decoys
             backward channel: 256-byte packets, 500 a second
```

---

## Where the link runs

The link crosses a network it does not trust, and is designed against the open Internet.  Nothing in it changes with the path, or relies on the path being better than the Internet.

- **Enclave ↔ agents** (the main use).  The weight enclave takes the enclave role; the agents subnet, which holds no weights, takes the external role through its gateway.  The two are usually on one local network, sometimes a wide-area one.  The forward channel carries what the agents send in: prompts, context and tool results.  The backward channel carries the model's outputs back.
- **Data center ↔ data center, or data center ↔ Internet.**  The enclave is an end inside a data center that holds weights; the external is a second data center, or a gateway that faces the Internet.  The path may be the Internet or another network, such as a leased line.

The two channels are unequal on purpose:

- **A channel that leaves an enclave is limited.**  Its packet size and rate are fixed and low, and together they bound what that enclave can leak through the link ([5.5]).  The rate is set by the leak that is acceptable, never by the traffic on offer.
- **A channel that enters one need not be.**  Nothing leaves by it, so its rate is a matter of capacity, and it can be much higher ([3.1]).

In the main use, the backward channel is the output capacity that every agent shares.  At its preset it carries 51 kB of application data a second, roughly 12,800 tokens a second of text at about four bytes a token; at 250 packets a second, 26 kB a second, roughly 6,400.  Raising it serves more agents and raises the bound with it: the two are the same number.  The forward channel sets how fast a large context gets in, and on a local network it can run far above its preset.

In a deployment neither rate is a setting: the network designers choose both and fix them in the link's hardware ([3.1], "Setting the rates").  Two rules say where:

| The two ends | Forward channel (external → enclave) | Backward channel (enclave → external) |
|---|---|---|
| **One end holds weights.**  It takes the enclave role; the external is the agents subnet's gateway, the Internet, or a site that holds none | at least its floor of 220 packets a second (1.2 Mbit/s of goodput, 1.8 Mbit/s on the wire), and as much more as wanted | the limit: as low as wanted, down to its floor |
| **Both ends hold weights** (two data centers) | at its floor of 220 packets a second, since it leaves an enclave too | 1 Mbit/s on the wire or lower (488 packets a second, 0.40 Mbit/s of goodput), down to its floor |

The floors are derived in [3.1]; the backward floor is 130 to 250 packets a second (0.11 to 0.20 Mbit/s of goodput), depending on the forward rate.  The forward channel can go below its floor only if the backward channel is turned down with it.  The presets, and every enclave ↔ agents link, are of the first kind.  In a link of the second kind the data center in the external role can leak at the forward floor: 1.8 times the backward preset on the wire, and nearly three times as application data.

A channel's rate bounds a leak only if the channel runs at that rate and nothing else leaves the enclave beside it.  The protocol can guarantee neither.  In a deployment the hardware guarantees the first: nothing inside the enclave can change the rate, so the wire rate of a channel that leaves is a hard ceiling.  The second needs the boundary controls of [5.6], which are not built.  Where both hold, the bound is proved under assumptions stated in [`formal/`](../formal) (`Exfil.lean`): goodput plus one bit per data row behind a trusted hardware sender, the wire rate plus one bit per packet behind a gate.  **In this prototype a rate is only a start-up option standing in for the hardware's: nothing enforces it, and whoever runs it is trusted to set the right one.**

### An enclave's budget

The limit that matters belongs to the enclave, not to any one of its links.  In the main use that is the weight enclave; where the link joins data centers, it is the data center.

- **The budget** is the size of the weights divided by the time the enclave must hold out.  For 1 TB that must take a year to leave, it is 31.7 kB a second; for six months, 63.4.
- **Bounds add.**  What can leave an enclave is the sum over every channel that leaves it.  Each link takes a share of the budget, fixed when the link is built (its rates are fixed in hardware, [3.1]); nothing moves from one link to another while they run.
- **A link counts for its wire rate**: packets a second times the packet size.  The sender in this repository is software on a host, and once that host is compromised every byte of every packet is open to it.  Where the sender is the trusted hardware of [5.6], software in the enclave reaches only the application data, and the link counts for its goodput instead.  Both are proved, each within a bit per packet (`Exfil.rate_table`, `gate_rate`).  They differ by a factor of 2.5 on the backward channel and 1.5 on the forward, so both are given:

| A channel that leaves an enclave | Packets a second | On the wire | As application data | 1 TB takes, on the wire | 1 TB takes, as application data |
|---|---|---|---|---|---|
| backward, at its preset | 500 | 128 kB/s (1.02 Mbit/s) | 51 kB/s (0.41 Mbit/s) | 90 days | 226 days, seven and a half months |
| backward, at its lowest beside a fast forward channel | 250 | 64 kB/s | 26 kB/s | 181 days | 452 days |
| backward, at its lowest of all, the forward channel at its floor | 130 | 33 kB/s (0.27 Mbit/s) | 13 kB/s (0.11 Mbit/s) | 348 days | 2.4 years |
| forward, at its floor: a data center in the external role | 220 | 225 kB/s (1.80 Mbit/s) | 146 kB/s (1.17 Mbit/s) | 51 days | 79 days |

- **The count is of the link's own packets.**  The IP and UDP headers add 28 bytes to each, and a compromised host can vary a few of those bytes too, unless the gate of [5.6] holds them fixed.
- **The floors cap the number of links.**  No share is smaller than its channel's floor ([3.1]).  A budget of 1 TB a year, counted on the wire, has no room for even one link at 130 backward packets a second, which is 33 kB a second; counted as application data, behind trusted senders, it has room for two.  Four links at 250 count for 256 kB a second on the wire: 1 TB in 45 days.
- **Nothing enforces the sum, for now.**  Hardware-fixed rates hold each link to its share, but not the enclave to the sum, and do not stop other traffic leaving beside the links; that would be the work of the boundary controls of [5.6], which are not built.  In this prototype even a link's rate is unenforced, so both figures above hold only while every sender keeps to its rate.  That bounds add is proved for links that do not depend on each other (`Exfil.bounds_add`); that an enclave is held to the sum is not.
- **The calculator.**  [`tools/link_budget.py`](../tools/link_budget.py) (`make budget`) is the network designers' tool for dividing the budget: it totals an enclave's links, compares the sum with a budget, and checks each link's pair of rates against [3.1] and [4.1].  It is arithmetic on the numbers it is given.

---

## 1. Wire format

```
packet  = header (32) ‖ encrypted payload ‖ tag (16)        1,024 bytes forward, 256 backward
header  = version (1) = 9 ‖ reserved (3) = 0 ‖ run_id (16) ‖ counter (8) ‖ reserved (4) = 0
payload = length (2) ‖ type (1) ‖ body ‖ zero padding       type: 0 application, 1 key, 2 decoy
```

A number in parentheses is a field's size in bytes, and `‖` joins fields end to end.  Integers are big-endian.  The payload is encrypted with ChaCha20-Poly1305; the header is authenticated with it but sent in the clear.

The header fields:

- `version`: 9.  It is also part of every key-derivation label, so keys of different versions never coincide.
- `run_id`: random, one per run.  It is mixed into every key, so a rolled-back counter file ([5.1]) can cause a lock-out but never nonce reuse.  It reveals nothing, so it travels in the clear.
- `counter`: one per packet, never reused by a sender, even across restarts ([5.1]).  It is the nonce (`0^4 ‖ counter`: four zero bytes, then the counter) and fixes the packet's place:

  ```
  block = counter / block_size        row = counter mod block_size        era = block / era_blocks
  key row:  row < key_rows        data row:  key_rows ≤ row < source_rows        repair:  row ≥ source_rows
  ```

  The block and era sizes are per-channel presets known to both ends ([3.1]).

A receiver rejects a wrong size, version or non-zero reserved byte before any key work.  The header is 32 bytes so that the ciphertext starts on a 16-byte boundary.

---

## 2. Keys

Keys are derived with HKDF-SHA256 (RFC 5869), each 32 bytes.

### 2.1 Long-term secrets

Each end loads from files (`--key-file`, `--psk-share-file`; `secure_link.py --keygen` makes a set):

- its own X25519 identity key and the peer's identity public key;
- the pre-shared key (PSK), as **two 32-byte shares kept in different places** (a key file and a share file, or a file and a hardware token), so a leak from one location does not reveal it;
- in quantum-safe mode, also its own static ML-KEM-768 key (FIPS 203 post-quantum key exchange) and the peer's public one, and a 32-byte **pair secret** held in both ends' key files.

`--secret` instead derives every key from one passphrase.  That is for tests only: the phrase can be guessed offline from one recorded packet.  It is reported at start-up.

### 2.2 Per-run keys

```
psk           = HKDF(ikm = share_a ‖ share_b, info = "udp-link/v9 psk")
static_secret = X25519(own identity, peer identity)                          classical
static_secret = HKDF(ikm = X25519(own identity, peer identity) ‖ pair_secret,
                     info = "udp-link/v9 pq static")                          quantum-safe
root          = HKDF(salt = run_id, ikm = psk ‖ static_secret, info = "udp-link/v9 root")
K0            = HKDF(salt = 32 zero bytes, ikm = root, info = "udp-link/v9 packet key")
era key       = HKDF(salt = era_secret, ikm = root, info = "udp-link/v9 packet key")
```

`root` and `K0` are new for every run.  The receiver derives the sender's from the `run_id` in the header, once per run ([5.3]).

### 2.3 Era keys

Every era, each channel gets a fresh era key from an exchange driven by its receiver:

1. **The receiver publishes `EK`.**  At the start of each of its own eras it makes a one-time key pair, keeps the secret half, and sends the public half, `EK`, numbered with that era, in the key rows of the channel it sends.
2. **The sender replies with `CT`.**  During each of its own eras it prepares the *next* era's key ([4.1]): it takes the newest `EK` it has, makes a one-time key pair of its own, computes `era_secret` (below), derives the era key, and wipes its one-time secret.  It sends `CT`, which carries its one-time public key and the number of the `EK` it answers, in its key rows for the rest of the era, so the receiver has it before the next era starts.
3. **The receiver recomputes** the same `era_secret` and era key from `CT`, the matching `EK` secret and its own identity key.

| | `EK` (receiver → sender) | `CT` (sender → receiver) |
|---|---|---|
| classical | X25519 public key: 32 bytes | the sender's one-time X25519 public key: 32 bytes |
| quantum-safe | X25519 public key, ML-KEM-768 public key, and an ML-KEM ciphertext to the sender's static key: 2,304 bytes | one-time X25519 public key, and ML-KEM ciphertexts to `EK` and to the receiver's static key: 2,208 bytes |

`era_secret` is a hash of several *terms*.  Each term is a secret both ends can compute but no one else can, and each combines a different pair of keys, so each adds a different guarantee:

| Term (code name) | Combines | Guarantees |
|---|---|---|
| `ee` | the sender's one-time key and `EK` | forward secrecy: both secrets are wiped after use |
| `es` | the sender's one-time key and the receiver's identity key | only the real receiver can read the era, even if an attacker replaced `EK` |
| `se` | the sender's identity key and `EK` | only the real sender can make the era, even if an attacker holds the receiver's keys (and so `K0`) |
| `kem_ee` | ML-KEM to the key in `EK` | the `ee` guarantee against a quantum attacker |
| `kem_es` | ML-KEM to the receiver's static key | the `es` guarantee against a quantum attacker |
| `kem_se` | ML-KEM from the receiver to the sender's static key, sent inside `EK` | the `se` guarantee against a quantum attacker |

```
era_secret = SHA-256("udp-link/v9 era secret" ‖ ee ‖ es ‖ se)                               classical
era_secret = SHA-256("udp-link/v9 era secret" ‖ ee ‖ es ‖ se ‖ kem_ee ‖ kem_es ‖ kem_se)     quantum-safe
```

For an X25519 term, each end combines its own secret half with the other's public half and both get the same value.  For an ML-KEM term, one end encapsulates to the other's public key and the other decapsulates; for `kem_se` the receiver keeps its share with the `EK` secret until the `CT` arrives.

A public key that would force an X25519 term to zero (a low-order point) is rejected: no `CT` or key is made from it.  A corrupted ML-KEM ciphertext just gives the two ends different keys: a denial of service, nothing more.

**Against a quantum attacker** X25519 protects nothing ([5.6]): a quantum computer can derive X25519 secrets from public keys.  The ML-KEM terms protect the era keys, and the pair secret, which nothing public reveals, protects `root` and `K0`.  So in quantum-safe mode, as classically, reading, injecting or altering traffic needs the PSK and at least one end's key file.

### 2.4 Which key opens which packet

The key that opens a packet depends only on the packet's position and era:

| Row | Key |
|---|---|
| key row | `K0` |
| data row or repair | that era's key if the receiver holds it, else `K0` |

A sender with no peer `EK` when it prepares an era seals that era under `K0` ([4.1]), so this rule is exact.

### 2.5 No application data under `K0`

`K0` comes from long-term secrets alone: it has no forward secrecy, and a thief of one end's keys has everything needed for it.  So in an era under `K0` the data rows carry only decoys, and a receiver delivers application data only from data rows sealed under an era key, never from key rows.  Data written at the start of a run waits until the first era key is ready (about two seconds, [5.4]).

---

## 3. Key frames

### 3.1 Fixed key rows

The first `key_rows` rows of every block always carry key frames, sealed under `K0`.  Why the rows are reserved rather than borrowed when needed, and what that costs: [5.5].

| Channel | `block_size` | `source_rows` | `era_blocks` | `key_rows`, classical | `key_rows`, quantum-safe |
|---|---|---|---|---|---|
| forward, 1,024-byte packets, 2,000 a second | 22 | 16 | 90 (0.99 s) | 1 | 1 |
| backward, 256-byte packets, 500 a second | 12 | 8 | 40 (0.96 s) | 1 | 2 |

An era must have room for two full carousel cycles; both implementations check this at start-up.

**Eras at other rates.**  At any other packet rate, a channel's eras keep the preset's length in seconds:

```
era_blocks = max( preset_era_blocks × rate / preset_rate, rounded half up,
                  two quantum-safe carousel cycles: 18 blocks forward, 36 backward )
```

- The minimum is the quantum-safe one in both modes, so both modes derive the same value.  At the preset rates the rule gives the table's values.
- Without the rule, eras would shrink as a channel sped up while the other end's stayed the same: above about 4,000 forward packets a second the external dropped the enclave's `EK` as stale ([4.1]) and half its eras went out under `K0`, their data held back (measured by `make scale`).
- Both ends must use the sender's rate, which the receiver is told (`--peer-pps` in the C, the channel's `interval` in the Python).  A receiver given the wrong rate disagrees about every era number, opens no data and raises the stall alarm.
- The C (`era_channel_at_rate`) and the Python (`era_blocks_at_rate`) are tested against the same values.

**Setting the rates.**  In this prototype a start-up option stands in for the hardware's fixed rate: `--pps` at the end that sends the channel, and the same number as `--peer-pps` at the end that receives it (in the Python, the channel's `interval`).  The two rules of [Where the link runs](#where-the-link-runs) say where to set them; this is how far each can go.

*How low.*  One condition decides it: **the two ends' eras must stay within a factor of two of each other.**  Each end publishes one `EK` per era of its own, and the other drops an `EK` it has held for more than two of *its* eras ([4.1] step 3).  So an end whose eras are more than twice its peer's leaves the peer without a key part of the time, and the peer's channel spends those eras under `K0`, its data waiting.  An era keeps its preset length (0.99 s forward, 0.96 s backward) as a rate rises, but cannot be shorter than 18 forward or 36 backward blocks (the minimum above).  So it lengthens below 400 forward or 450 backward packets a second, to 396 / rate seconds forward and 432 / rate backward.  The floors follow:

| Channel | While the other runs at | Lowest rate, in packets a second | Goodput there, and on the wire |
|---|---|---|---|
| forward | 450 backward or more | 207; 220 leaves a margin | 1.2 Mbit/s at 220, which is 1.8 Mbit/s on the wire |
| backward | 400 forward or more | 219; 250 leaves a margin | 0.20 Mbit/s at 250 in quantum-safe mode, 0.24 classical; 0.51 Mbit/s on the wire |
| backward | the forward floor, 220 | 120; 130 leaves a margin | 0.11 Mbit/s at 130; 0.27 Mbit/s on the wire |
| both, turned down together | | eras within a factor of two: forward 189 with backward 400, 150 with 250, 90 with 130 | forward 1.0, 0.80 and 0.48 Mbit/s of goodput |

Two real C peers ran each of these rates cleanly for 60 to 100 seconds in quantum-safe mode (219 and 120 are computed, not run; beside the forward floor, the backward channel ran at 125, between the two).  Just outside these rates they stalled, as the condition predicts: with the backward channel at 500, the enclave dropped three `EK`s as stale in 100 seconds at 200 forward packets a second and nine at 189, and backward records waited up to a second; at 2,000 forward against 150 backward the external dropped twenty.

*What is proved, and what is only measured.*  The timing of [4.1] is proved down to 400 forward packets a second with the backward channel at its preset, and down to 250 backward with the forward channel at its preset (`Params.keep_dk_forward_rates`, `keep_dk_backward_rates`).  Below those, in quantum-safe mode, the inequality of [4.1] fails for one end or the other, since the carousels lengthen with the eras.  Measured with the Python, the link still runs cleanly, but when the reverse channel goes dark for about three seconds the slower end seals one more era to an `EK` whose secret its peer has already wiped, and that era of data is lost: about two seconds of forward data per backward outage at the forward floor, none at 400 forward packets a second or more.  [Section 8][section 8] has what would close the gap.

*How high.*  A channel that enters an enclave is the one to raise, and the forward preset of 2,000 packets a second is only where it starts.  What is known above the preset:

- The timing of [4.1] is checked up to 50,000 forward packets a second, 410 Mbit/s on the wire (`Params.keep_dk_forward_rates`).
- The C's own work per packet allows about 166,000 forward packets a second on one core, 1.36 Gbit/s on the wire (`make bench-link`, which leaves out the network).
- Live, on one host over loopback, the Python has sustained 6,000 packets a second in classical mode, the highest it tried (`link_tests.py sweep`), and the C's `make scale` has gone to 16,000, 75 Mbit/s delivered (the run kept under [`data/`](../data)).  There the rate and its timing held, but the receiving end lost blocks from 4,000 packets a second in classical mode and from 2,000 in quantum-safe mode, so the C has yet to sustain a rate above the preset ([section 8]).

*What the host allows* is set aside for now ([section 8]).  An operating system can put a ceiling of its own on the rate: macOS gives the transmit thread no real-time priority above 2,000 packets a second, and the C peer then runs without it, with a warning.  Linux has no such limit.  The figures above are for the code, on a host that gives the transmit thread what it asks for.

### 3.2 Two frame kinds

`EK` and `CT` are split into fragments, one per key row:

```
fragment = kind (1) ‖ era number (8) ‖ index (1) ‖ count (1) ‖ slice
```

A slice is the payload size less 14 bytes: 962 forward, 194 backward.

| Kind | Era number | Carries | Sent by | Means |
|---|---|---|---|---|
| `K_EK` = 1 | the receiver's era when it made the key | `EK` | a channel's receiver, on the channel it sends | "reply to this key" |
| `K_CT` = 2 | the era the key is for | the answered `EK`'s era number (8) ‖ `CT` | a channel's sender | "that era's data is under the secret this carries, made for your key of that number" |

Fragments per object, classical / quantum-safe: 1 / 3 forward and 1 / 12 backward, for both `EK` and `CT`.

### 3.3 The carousel

During each era, the key rows cycle without end through the fragments of up to three objects:

- this end's current `EK`, for the channel it receives;
- the `CT` of the current era, so a receiver that joins mid-era can read the rest of it;
- the `CT` of the next era, announced a whole era ahead.

The set is fixed at the era's first block, where the cycle restarts.

| | Fragments per cycle | Blocks per cycle | Cycles per era |
|---|---|---|---|
| forward, classical, 1 key row | 3 | 3 | 30 |
| forward, quantum-safe, 1 key row | 9 | 9 | 10 |
| backward, classical, 1 key row | 3 | 3 | 13 |
| backward, quantum-safe, 2 key rows | 36 | 18 | 2.2 |

A receiver missing a fragment needs only that fragment from the next cycle.  A receiver that holds the era key also rebuilds lost key rows from the block's repairs ([5.2]).

---

## 4. The two ends

Each end sends one channel and receives the other.  Its clock is its own packet counter, and its era number is that of the channel it sends.  All key work happens once per era ([4.1]); in between, an end only processes what it receives ([4.2]).

### 4.1 Once per era

The Python runs these steps at the era's first block.  The C runs them `PREPARE_AHEAD_BLOCKS` = 2 blocks earlier and publishes the result as a snapshot that the transmit thread picks up at the first block ([6.2], [6.3]); preparing just ahead, rather than a whole era ahead, keeps the peer `EK` it uses as recent as the Python's.

1. **A new key pair for the channel it receives.**  Make a new `EK` and its secret half.  Each secret half is kept for `KEEP_DK` = 3 eras, then wiped.  The C briefly holds four, one being for the era prepared ahead.
2. **This era's data key.**  Seal this era's data rows and repairs under the era key prepared one era ago (step 4); if there is none, under `K0`, with decoys only ([2.5]).  Put that key's `CT` on the carousel.  The transmit thread wipes the previous era key as the era starts.
3. **Drop a stale peer `EK`.**  If the peer `EK` held arrived more than `KEEP_DK` − 1 eras ago, drop it: the peer has probably wiped its secret half (as after an outage of the reverse channel), so the next era stays under `K0` and its data waits, rather than going out under a key the peer cannot open.
   - Only a newly completed `EK` counts as arriving; carousel repeats do not, since the reassembler ignores repeats of a completed object ([4.2] step 5).  An `EK` the reassembler has since dropped (evicted, pruned or forgotten) that completes again counts as arriving anew.
   - The eras are this end's, counted by its transmit counter, which keeps running whatever else happens.  An `EK` is dated by the counter when its last fragment arrived; its age is the era being prepared less the era it arrived in.  The C reads both `PREPARE_AHEAD_BLOCKS` blocks ahead of the counter, so while the engine keeps up, age is counted in eras prepared, as in the Python.  An engine held up for a while ([6.3]) therefore neither keeps an old `EK` alive nor takes it for a fresh one: catching up, it first takes every key object that arrived meanwhile, then replies to the newest `EK`.
   - Both ends' eras last about the same time ([3.1]) and each publishes a new `EK` every era, so this fires only when the reverse channel stops delivering.
   - A held `EK` is also dropped when the peer starts a new run ([5.3]), and replaced by any `EK` of a newer run.
4. **The next era's key, for the channel it sends.**  If a peer `EK` is held, reply to it ([2.3]), making the next era's key and its `CT`.  If not, the next era will be under `K0`.
5. **The carousel** for this era is fixed ([3.3]).

**A late snapshot (C).**  The transmit thread uses the next-era key the previous snapshot already carried (subject to the rule below), keeps repeating the previous carousel, and counts the era `snapshot_late` ([6.3]).  When the snapshot arrives later in the era, its carousel starts there, so the era holds fewer passes of it: two still fit if it is at most 4 backward blocks late (96 ms) in quantum-safe mode ([`formal/`](../formal), `Params.late_snapshot_two_passes`, `Params.late_snapshot_slack`).

The C changes the data key only at an era's first block, and only to a key the receiver can hold: one whose `CT` has gone out in full.  So an era is sealed under its era key only if the carousel carrying that key's `CT` (the previous snapshot's) has gone out in full since the transmit thread took it.  The receiver may then hold the key, and once it does it opens the era's data rows under that key alone ([2.4]).  Otherwise the era is sealed under `K0`, with decoys, and its `CT` is left out of the carousel.  A snapshot that arrives during its own era gives that era its carousel and the next era's key, never its own key, whose `CT` has not been on the wire.  At the engine's pace every era has room for two passes ([3.1]), so only a held-up engine sends an era under `K0` this way, and its data waits for the next era.

Cost per end per era, never on the paced thread ([section 6]): classically two X25519 key pairs and six X25519 operations (three to reply, three to recompute the peer's); quantum-safe mode adds one ML-KEM key generation, three encapsulations and three decapsulations.

**Era lengths and `KEEP_DK`.**  A receiver can use a `CT` only while it still holds the `EK` secret it answers: within `KEEP_DK` − 1 of its eras after publishing that `EK`.  When the sender replies, the `EK` is at most one era plus one carousel cycle old, and the `CT` needs one more cycle to arrive.  So, for each end, with room for jitter:

```
(KEEP_DK − 1) × era length  >  era length + carousel cycle (sent) + carousel cycle (received)
```

- The default eras of about a second leave at least 0.4 s to spare: carousel cycles take 33 / 72 ms (forward / backward) in classical mode and 99 / 432 ms in quantum-safe mode ([`formal/`](../formal), `Params.keep_dk_margin`, `carousel_lengths`).
- Raising a rate only shortens its carousel, since eras keep their length ([3.1]): the inequality holds in both modes from 400 to 50,000 forward and 250 to 4,000 backward packets a second (`Params.keep_dk_forward_rates`, `keep_dk_backward_rates`).
- Lowering a rate can break it: at 250 forward or 200 backward packets a second the quantum-safe carousel is too slow (`keep_dk_slow_fails`), and such a channel needs longer eras.  The link still runs at such rates, down to the floors of [3.1], which also says what running below this inequality costs.
- The inequality counts no time on the path, which a local network does not need.  Across the Internet the `EK` crosses the path one way and the `CT` the other, so the round-trip time, 0.1 to 0.3 s between continents, adds to the right side and comes out of the room to spare.  Both ends then keep to the schedule when

  ```
  spare = (KEEP_DK − 2) × min(era (forward), era (backward)) − cycle (forward) − cycle (backward) − round-trip time  >  0
  ```

  so the end with the shorter era binds.  An era lasts `era_blocks × block_size / rate`: its preset length (0.99 s forward, 0.96 s backward), or 396 / rate forward and 432 / rate backward below 400 and 450 packets a second ([3.1]).  A quantum-safe cycle takes 198 / rate s forward and 216 / rate s backward (9 blocks of 22 packets, 18 of 12; classically 66 / rate and 36 / rate).  The proved rates above count no round trip, and the lowest of them leave little for one: 0.027 s at 250 backward, 0.033 s at 400 forward.  The lowest rates by round trip:
  - backward, the forward channel at 2,000: the external binds, 0.99 > 0.099 + 216 / rate + round trip, so rate > 216 / (0.891 − round trip): 243 at 0, 274 at 0.1 s (273 leaves 0.0998 s), 366 at 0.3 s;
  - forward, the backward channel at 500: the enclave binds, 0.96 > 198 / rate + 0.432 + round trip, so rate > 198 / (0.528 − round trip): 376 at 0, 463 at 0.1 s, 869 at 0.3 s.

  `tools/link_budget.py` computes this spare for a link's pair of rates, with the round trip given by `--rtt`.

### 4.2 On every received packet

1. Check size, version and reserved bytes.
2. Check the `run_id`:
   - If it is the current peer run's, drop the packet if its block is older than the reorder window.
   - If it is this end's own `run_id`, drop it (counted `own_run`): both ends derive the same `K0` from a run id, so one of its own packets reflected back would otherwise open and be adopted as a new peer run.  A packet of an *earlier* run of this end is kept out by its size instead, since each end receives only the other channel's packets.  So both implementations refuse two channels of one size at start-up; allowing that would first need a direction label in `K0`'s derivation or in the associated data (AD, the authenticated header) ([section 8]).
   - If it is any other `run_id`, see [5.3].
3. Choose the key by position and era ([2.4]) and decrypt; on failure, count and drop.
4. Raise `high_counter`, the high-water mark, to this counter.  When a block is delivered (step 5), raise it to the block's last counter: delivery uses up all of a block's counters, including late repairs that are never authenticated, so none can be replayed into a restarted receiver.
5. Place the payload in the reorder window, noting which key opened it, and deliver blocks in order.
   - **A packet far enough ahead to push the window forward** pushes out only incomplete blocks: a block that already holds `source_rows` packets is delivered first ([`formal/`](../formal), `Window.insert_never_evicts_complete`).
   - **A restart of the window** (a counter jump or a new peer run, [5.3]) likewise delivers every complete block it holds, in order, before it starts again; the incomplete ones are given up, not counted lost, since the restart is counted.  In the C; the Python reference still restarts without delivering them.
   - **Application data** is delivered only from a block whose data rows and repairs all opened under the era key ([2.5]).  This is decided per packet as it arrives, not when the block is delivered: a holder of `K0` who forges a block's rows under `K0`, then lets the era key arrive before delivery, gains nothing.
   - **Key rows** go to reassembly:
     - A completed `EK`, newer than the one held or from a new peer run (whose numbers may be lower): keep it for the sending side (the only thing that crosses between the two directions, [6.2]), noting the era it arrived in ([4.1] step 3).  Repeats of a completed object are ignored, so they do not refresh it.
     - A completed `CT` whose `EK` secret is still held: recompute `era_secret` and store the era key in a table of four eras (indexed by era mod 4).  Otherwise drop it.
6. Every authenticated packet of the current run, whatever key opened it, also wipes the stored era keys at least `KEEP_ERAS` = 4 eras older than its own.  Era keys thus age by the peer's counter, so neither an outage of the reverse channel nor a fall-back to `K0` keeps them alive.  While the peer's packets do not arrive, its counter cannot age them, so the stall alarm ([5.6]) wipes them:
   - **the silence alarm** (no new packet of the current run for `STALL_ERAS` eras of time, checked whenever the receiver wakes, for a datagram or a poll timeout) wipes them all.  Junk, packets of other runs and replays do not restart its clock (`Replay.junk_cannot_silence`, `Replay.stale_traffic_wipes_keys`);
   - **the alarm by count**, which a flood fires sooner, wipes them only if none of the datagrams it counted was a new packet of the run.  It wipes the keys of every era up to the newest the peer's counter has reached, and keeps a key whose `CT` came ahead of its era.  That exception matters: while new packets arrive, even key rows under `K0`, the counter ages the keys itself, and the key of the era just entered may be about to open its data.  (In the C, a flood of made-up runs during the first keyed era once had the alarm wipe that key just after the era's first key row, and the era's data was lost.)

   When traffic resumes, the carousel brings the current era's `CT` again.  The receiver forgets the `CT`s of wiped eras it had already reassembled, so a later copy completes again; otherwise it would be ignored as done, and a peer still in that era (as after an alarm by count) could not key it again before the era ended.

### 4.3 State per end

| | For the channel it sends | For the channel it receives |
|---|---|---|
| long-term | PSK (two shares), identity key, peer identity public key (X25519, and ML-KEM in quantum-safe mode), pair secret (quantum-safe), counter file | the same, and the high-water file |
| per run | `run_id`, `root`, `K0`, counter | the peer's `run_id`, `root` and `K0`; `high_counter` |
| per era | this era's and the next era's keys and `CT`s; the newest peer `EK` | `EK` secrets of 3 own eras (with the `kem_se` share in quantum-safe mode); era keys of 4 peer eras; reassembly slots |

That is the whole key schedule.

---

## 5. Restarts, loss and recovery

### 5.1 The persisted counter

A sender must never reuse a counter, even across restarts.  It keeps a file, `--counter-file`, holding one 8-byte value: the lowest counter it has **not** yet reserved.

- At start: read the value (0 if there is no file, with a warning that names the file, since a mistyped or deleted path looks the same as a first start), move the counter to the first era boundary at or above it (so every era of a run is whole and starts with a key row), store the value plus `RESERVE`, and only then send.
- During the run, when the counter comes within `RESERVE` / 2 of the stored value, the main thread stores the stored value plus `RESERVE`.
- `RESERVE` = 2^22 counters, about 35 minutes at 2,000 packets a second.  A restart therefore skips at most that many; the receiver sees a jump ([5.3]).
- Each write goes to a temporary file that is flushed (`fsync`) and renamed into place, so a crash leaves the old value or the new one.  The directory is then flushed so the rename survives a power loss.  A filesystem that cannot flush a directory is not an error, but on one a power loss soon after a write can bring back the old value: a rollback (below).
- An unreadable or malformed file stops start-up.
- Without `--counter-file` the counter starts from the wall clock in nanoseconds since 1970, which outruns any packet rate, so a restart still starts above the previous run.  That is for tests only, like `--secret`, and is reported.

**Rollback.**  If the file is restored to an older value, the sender reuses counters, but under a new `run_id` and so new keys: no nonce repeats under any key.  The receiver rejects those counters ([5.3]) until they pass its high-water mark: a lock-out, reported by the stall alarm.  The fix is to raise the sender's counter file above the receiver's mark (both files hold one 8-byte value in the same form), which opens nothing.  Resetting the receiver's high-water file instead also clears the lock-out, but lets back in every recorded packet of an earlier run whose counter lies above the new run's.  Those still authenticate under `K0`, so replaying one makes the receiver adopt the old run again and puts the mark back, locking the genuine run out once more (no data is delivered from such a replay).  The receiver's mark cannot fully make good a rollback: with the counter file rolled back, a block's data can be delivered twice ([`formal/`](../formal), `Replay.rollback_redelivers`).  A hardware counter that cannot be rolled back, such as a TPM (Trusted Platform Module) non-volatile counter, could replace the file; this document does not assume one.

**The high-water mark** (`high_counter`) moves only on authenticated packets, so only a holder of the peer's `K0` (the PSK and an identity key, [5.6]) can move it wrongly.  One forged key row can set it arbitrarily high, and since the mark is saved, the lock-out survives restarts of the receiver.  That is a denial of service by someone who already holds one end's long-term keys; the remedy is to replace the keys and reset the high-water file.

The receiver saves `high_counter` to `--high-water-file` the same way, at three moments: on each new peer run ([5.3]), once per era, and at a clean stop.  A crash can lose up to one era of it.  A restarted receiver could then accept that era of the old run's packets again (they authenticate, and the old run would be adopted again) until the current run's next genuine packet passes them.

Of those packets, only the key rows can be read: the keys that opened their data rows were lost with the old process, and a restarted receiver gets era keys only for later eras.  So no application data is delivered twice, whatever the mark holds ([`formal/`](../formal), `Replay.data_nodup`); at most one era of key objects is repeated, and superseded as soon as current ones arrive.

### 5.2 Loss

- **A lost key row** is rebuilt from the block's repairs like any row, while the receiver holds that era's key (repairs are sealed under it).
- **A lost carousel cycle** costs one cycle of delay; the next era's `CT` is repeated 2 to 30 times per era ([3.3]).
- **Loss in bursts**, which is how Internet paths tend to lose packets, is repaired only up to `repair_rows` packets in a row: an outage of 3 ms on the forward channel at its preset, 8 ms on the backward.  A longer one loses whole blocks, reported as holes in the stream.  A block is counted in packets, so on a faster channel it is shorter in time and the same outage costs more blocks: at 20,000 packets a second a forward block lasts 1.1 ms.  Interleaving would spread a burst over several blocks; it is not implemented, and is left until a real path has been measured ([section 8]).  How a path loses packets depends on the path: a local network between an enclave and its agents subnet may lose almost none, and between data centers the path may not be the Internet.
- **An outage longer than an era** leaves the receiver without the new era's key.  That era's carousel still carries its `CT`, so the first complete copy after the outage unlocks the rest of the era.  Until then the era's data and repairs are dropped, counted `not_ready`.
- **A receiver without the era key cannot rebuild key rows**, since the repairs are under that key; it relies on carousel repeats.  An on-path attacker who drops exactly the key rows (their positions are public) can keep such a receiver out indefinitely, at one or two packets per block; a receiver that holds the key is unaffected.  This is a denial of service, not a disclosure, and the stall alarm ([5.6]) reports it.
  - Possible hardening: choose the key-row positions per block from `K0` and the block number, so an attacker without `K0` cannot find them.  A few lines on each side; nothing else here changes.

### 5.3 A new run of the peer

For a packet whose `run_id` differs from the current peer run's:

1. If `counter` ≤ `high_counter`: drop it, with no key work.  This catches every replay of an earlier run, since counters only grow.
2. Otherwise, if the trial budget allows, derive the new run's `root` and `K0` and try to open the packet with that `K0`.  Key rows are always under `K0`, as are the data rows of a run's first era ([4.1]), so both kinds are worth trying.  Each kind has its own budget of **at most one trial per `block_size` packets received**, at points an injector cannot foresee: after a trial, the next trial of that kind waits `block_size` + r packets, with r drawn uniformly from 0 to `block_size` − 1 by a generator seeded from the operating system's random source at start-up.  The first packet of the kind to arrive after the wait is tried.  So a lost key row cannot delay adoption, and a run already past its first era (as a restarted receiver sees it) is adopted at the first key row that arrives once a trial is open.  Over budget or failed: drop, counted `untried` or `rejected`.
3. If it opens, adopt the run: replace the peer's `run_id`, `root` and `K0`; clear the era-key table; restart the reorder window at this block, once the old run's complete blocks still in it are delivered under the old run's keys ([4.2] step 5) (the C starts it `REORDER_WINDOW` blocks earlier, so reordered packets of the blocks just before are not counted late); set and save `high_counter`.  **Keep this end's own `EK` secrets**: they belong to its receiving side and do not depend on the peer's run.

A made-up `run_id` with a high counter costs at most two trials per `block_size` packets, no more than a flood of bad tags (`Replay.trials_le`, which needs only that the wait is at least `block_size`).  A genuine new run sends a packet every tick.  With nothing else arriving it is adopted at its first packet of a kind worth trying once a trial is open: at once if no trial was made for `2 × block_size` − 1 packets before it, and otherwise at most that many packets after the last trial, so within one to three blocks.

The random wait defeats an injector who cannot drop packets.  With a fixed wait, the next trial's packet was known in advance, and an injector that put one made-up run of each kind just ahead of it took every trial: a restarted receiver never tried the peer's new run while the injection lasted (ten eras measured).  With the random wait, an injector putting made-up runs ahead of every genuine packet still takes most trials, but a trial falls on a genuine key row about once every 1.5 × `block_size` / `key_rows` genuine blocks on average, however much it injects: 33 forward blocks (0.36 s) in quantum-safe mode, and 9 backward (0.21 s).  Measured over 100 starts with such an injector on the forward channel: adopted after 34 blocks on average, at most 214 (2.4 s).

Within a run, a counter jump (a reserve skip, [5.1], or a long outage) that lands more than `REJOIN_BLOCKS` beyond the window restarts the window at the new block, after delivering the complete blocks it holds ([4.2] step 5).  It is counted `rejoin`, not as that many lost blocks.

### 5.4 Worked cases

Eras are about a second on both channels.

**The external restarts** (new `run_id`, counter jumps ahead).
- *Forward*: the enclave adopts the new run within a block.  The run's first era, era 0 here, is under its new `K0`.  The external gets the enclave's `EK` from the backward carousel within a cycle and replies at the start of its era 1, so forward data is under an era key from era 2, about 2 s after the restart.
- *Backward*: the enclave's current `CT` answers an external `EK` whose secret was lost with the old process, so the external cannot open backward data.  It publishes a new `EK` at once; the enclave receives it within a cycle and uses it at its next era; the external can read backward data from the era after that.  Backward loss: one to two eras.  Backward key rows stay readable, since the enclave's run did not change.

**The enclave restarts.**  The mirror image: forward loses one to two eras while the external picks up the enclave's new `EK`; backward is under the new `K0` for two eras, then under era keys.  The enclave re-derives the external's `root` from the unchanged `run_id` on the first packet (one trial).

**Both restart.**  Both of the above; everything is fresh within two eras.

**An outage of a few seconds, no restart.**  Each side missed some `EK`s and `CT`s, but the carousels still repeat them: each side regains the current era key within a cycle and the next within an era.  Nothing is reset.

**A rolled-back counter file.**  A lock-out until the counter passes the receiver's high-water mark ([5.1]).

### 5.5 Why the key rows are reserved

Only `source_rows` of every block's `block_size` packets carry the stream, and the key rows are among them.  They are reserved in every block, whether or not there is key material to send, so throughput is always `key_rows / source_rows` lower.

The reservation keeps the two directions independent.  If rows were borrowed only when needed, the number of data rows in a block would depend on when the peer's `EK` arrived on the other channel.  With fixed rows, what an end receives changes only the encrypted contents of fixed rows, never its work per tick, the shape of a block, or when a packet leaves.

Goodput at the default rates, beside what each channel puts on the wire whether or not it has traffic (its packets alone, before the IP and UDP headers):

| Channel | Mode | Key rows | Goodput | On the wire |
|---|---|---|---|---|
| forward | either | 1 of 16 | 10.6 Mbit/s | 16.4 Mbit/s |
| backward | classical | 1 of 8 | 0.48 Mbit/s | 1.02 Mbit/s |
| backward | quantum-safe | 2 of 8 | 0.41 Mbit/s | 1.02 Mbit/s |

The backward channel leaves an enclave, so its rate is the bound and lower goodput there costs no security.  The bound is the wire rate, 128 kB a second at the preset: that is what a gate at the boundary can hold the channel to ([5.6], `Exfil.gate_bound`), and all of it is open to a sender on a compromised host.  The goodput, 51 kB a second in quantum-safe mode and 60 in classical, is the bound only where the sender is trusted hardware ([An enclave's budget](#an-enclaves-budget)).  The forward figures are for the preset rate, which a channel entering an enclave can far exceed ([3.1]).  Where the external holds weights too, the forward channel's lowest bound, at its floor beside the backward preset, is 1.8 Mbit/s on the wire (225 kB a second, 146 kB of it application data).

### 5.6 Security properties

| Property | How the protocol provides it |
|---|---|
| Confidentiality, integrity | ChaCha20-Poly1305 on every packet, header authenticated |
| Traffic analysis | fixed size and rate, decoys.  Key-row positions are public, but key rows are always present and encrypted, so they reveal nothing |
| Metadata | **not hidden**: the two addresses, the packet size and rate, the `run_id` and the counter travel in the clear.  On the Internet any network on the path learns which sites are linked and when an end restarts; on a local network, any host that can watch the path does.  A tunnel around the link would hide them |
| Loss repair | the erasure code ([5.2]) |
| Forward secrecy | an era key needs the receiver's `EK` secret (wiped after three eras) and the sender's one-time secret (wiped at once); the receiver's copy of the era key is wiped four eras later by the peer's counter ([4.2]), whatever key later packets open under, or by the stall alarm when no new packet of the peer's run has arrived for three eras, whatever else has.  Compromising an end exposes at most about four seconds of the traffic it received |
| Recovery after compromise | once the compromise ends, every era makes fresh key pairs, and data is out of the intruder's reach within three eras (`KEEP_DK`): from the first era whose key answers an `EK` made after the compromise |
| Replay within a run | the reorder window |
| Replay across runs | counters never repeat ([5.1]), and the receiver drops `counter` ≤ `high_counter` before any key work ([5.3]) |
| A replayed packet resetting the exchange | impossible: there is no reset; adopting a run needs a higher counter and authentication |
| Receiver CPU under junk | one comparison and one decryption check per packet; for unknown run ids, at most one trial per `block_size` packets per kind of row ([5.3]).  The receive loop also reads the clock once per packet, for the silence alarm.  On the Internet the junk can come from any host, not only from the path; a flood that fills the receiver's queue or its access line is a denial of service, to be shed before it reaches the receiver |
| Recording now, decrypting later with a quantum computer and a leaked PSK | quantum-safe mode: each era secret includes an ML-KEM exchange with a one-time key, and `root` needs the pair secret.  Even with one end's key file as well, recorded traffic stays sealed once the one-time keys are wiped |
| A leaked PSK | it is two shares in two places, and a leak from one location does not reveal it.  With the whole PSK an attacker still needs one end's key file for `K0`: classically its X25519 identity key; in quantum-safe mode the pair secret, which a quantum computer cannot derive from public values |
| Stolen long-term keys of one end, used to pose as the other | the `es` and `se` terms need the other end's identity key, so the thief cannot; what it can do is below |
| Application data under `K0` | none: decoys only, and a receiver delivers no data from a block in which any data row or repair opened under `K0`, decided per packet as it arrives ([4.2]) |
| Key rows singled out | attackable, but rebuilt from the repairs while the era key is held; see [5.2] for the rest |
| Coupling between the two directions | one object, the peer's newest `EK`, read by the sending side once per era ([section 6]) |
| A channel run faster than its limit, or other traffic leaving the enclave | **not prevented by the protocol**, which governs only what a peer sends and accepts at the rates it is given ([Where the link runs](#where-the-link-runs)).  Other traffic, and the sum over an enclave's links, are for the boundary controls below |

**Stolen long-term keys of one end.**  The thief holds `K0`.

- **It can** start a run the victim adopts, and lock the victim out by moving its high-water mark ([5.1]), until the mark is reset.
- **It cannot** pose as the other end to the end it robbed: era keys for traffic to the robbed end carry `se`, which binds the sender's identity ([2.3]), here the other end's.  So the robbed end accepts no era key the thief makes.
- **But toward the other end it can do what the robbed end can.**  Era keys for traffic to the robbed end also carry `es`, which binds the receiver's identity: the robbed end's, which the thief holds.  So by replacing the robbed end's `EK` with its own on the path, it has the other end seal to a key it computes, and reads from then on, while the robbed end, unable to open it, raises the stall alarm.  It can also pose as the robbed end to the other end, since that direction's `se` binds the robbed end's identity.  (The forward-secrecy row's "about four seconds" is the passive case, before any `EK` is replaced.)
- **It can alter data in a block rebuilt from repairs**, and on an idle link inject data of its choosing.  Key rows are under `K0` and the decoder uses them, so replacing a key row and dropping a data row shifts the rebuilt data by an amount it chooses ([`formal/`](../formal), `Delivery.current_rule_unsound`).  When the dropped row is a decoy, whose contents are public, the shift can turn it into any application data, and the receiver delivers it.
- **It can have the last few blocks of a run delivered a second time**, with a recording and no further keys.  It gets the victim to adopt a made-up run just above the mark; the victim's next genuine packet is then adopted in turn, which resets the reorder window `REORDER_WINDOW` blocks back.  The recorded packets of those blocks belong to the current run, so they are checked against the window, not the mark; replaying them (key rows first, to rebuild the era key) delivers their data again.  It is old data, not new (`edge/tests/test_threats.c`, "Replaying the window-reset blocks").

This is accepted: the protocol does not defend against a holder of the PSK and an identity key.  In quantum-safe mode the same holds against a quantum attacker, with `kem_es` and `kem_se` in place of `es` and `se`.

**The quantum attacker, precisely.**  A quantum computer breaks every X25519 value: the static secret from the identity public keys (once, offline), and the `ee`, `es` and `se` terms from the public keys in the key rows.  What remains is the symmetric material (the PSK shares, the pair secret, the encryption) and the ML-KEM terms.  So in quantum-safe mode, as classically, **reading, injecting or altering traffic needs the PSK and at least one end's key file**:

- **Passive recording, with or without the PSK, and with or without a key file stolen later:** protected.  Era keys need `kem_ee`, which needs the receiver's one-time secret, wiped within three eras.
- **Active, with the whole PSK but no key file:** protected.  `root` and `K0` need the pair secret, so the attacker can neither open nor forge a key row: no replaced `EK`, no forged `CT`, no run adoption, no lock-out, no altering of rebuilt data.  Even given the key rows' contents, its `EK`s and `CT`s fail on `kem_es` and `kem_se`, which need the ends' static ML-KEM keys.
- **Active, with the PSK and one end's key file:** it can do what that end could.  It holds `K0`, so it can deny service and alter or, on an idle link, inject rebuilt data as above, but `kem_es` and `kem_se` stop it from posing as the *other* end to read or inject.

A stalled or rolled-back link, an attacker dropping packets, and targeted loss of key rows ([5.2]) remain denials of service in both modes; no key protects against an attacker who drops everything.

**The physical channel.**  The protocol limits what the link itself carries: fixed-size packets at a fixed rate, all sealed.  It does not stop other traffic between an enclave and the networks outside it:

- Inbound, an outside attacker's packets fail authentication and are never delivered, but their presence, or a pattern of drops, is visible to software in the enclave that watches the interface or the link's counters, and could serve it as a command channel.
- Outbound, malware in the enclave needs no key to leak data: an accomplice anywhere on the path only has to watch.  The malware can send packets of its own beside the link's, or vary what a compromised host still controls about the link's packets: which ticks are missed, when the sender restarts, the cleartext `run_id`, and the counter file's jumps and pauses ([5.1]).  These channels are slow, but real (`timing_channel/` measures channels of this kind).

Three *boundary controls* at each enclave would turn the limit on a channel into a limit on the enclave.  **None is implemented or tested here, and for now none is to be** ([section 8]); [`formal/`](../formal) takes the single exit and the gate as assumptions (`Exfil.lean`).  They stay here as the design to come back to:

1. **A single exit through trusted hardware.**  The enclave has no other route out: not to the agents subnet, not to the Internet.  Its only ways out are the CDS senders of its links (the FPGA target of [section 6]), each behind a physical one-way diode, so nothing else inside can put a packet on the path.
2. **A gate that re-times and filters at the boundary.**  It admits only packets of the channel's exact size, addresses and rate, releases them on its own clock, and drops and counts anything else.  Host timing, including missed ticks, then no longer reaches the wire.
3. **An outer authentication tag the gate checks.**  The trusted sender adds a MAC (message authentication code) under a key only it and the gate hold, and the gate forwards only packets with a valid one.  A parallel stream shaped exactly like the link's is then refused, which size and rate checks alone cannot do.

With these, software in the enclave can still influence only the link's own content, up to its goodput ([5.5]), and the few fields the sender takes at start-up.  Drawing `run_id` from the trusted hardware's random source, and alarming on restarts and counter jumps, would close the latter.  A sender whose clock, `run_id`, counter and restarts are its own leaks at most its goodput, proved ([`formal/`](../formal), `Exfil.exfil_bound`).

**The open Internet.**  The protocol has always assumed an attacker who owns the path, so its properties stand as they are.  What the Internet changes is how much of that attacker is real:

- **Every network on the path can record everything.**  Recording now, to decrypt later with a quantum computer and a leaked PSK, is then an ordinary threat, and only quantum-safe mode answers it.  (Classical mode is switched off for a broader reason that holds on any path, [section 8].)
- **Any host can send to an end's address.**  Its packets fail the checks at the cost given above for junk, but neither implementation turns away a source address, so nothing in a peer sheds a flood.  A filter in front of the receiver has to: by source address, which can be forged, or by the outer tag of control 3, which cannot.
- **Loss comes in bursts** ([5.2]), and outages of seconds happen with no one attacking.  The link rides them out ([5.4]) and the stall alarm reports the longer ones; on such a path an alarm is no longer evidence of an attack by itself.
- **The addresses are public**, with the rest of the metadata in the table above.

Where two data centers are joined by another network, less of this may be real: fewer networks on the path, fewer hosts that can reach an end, another pattern of loss.  The protocol does not count on that.

**Enclave and agents on one local network.**  The main use moves some of this attacker closer, and some further away:

- **The agents subnet is the likely foothold.**  Its agents act on untrusted inputs, documents and tools, so the attacker of most concern may already run code at the external end, behind its keys.  That gives the external's powers: it can send the enclave anything on the forward channel and read what the backward channel delivers, no faster than that channel's rate.
- **An observer there sees the link's timing almost exactly.**  A local network adds little jitter, so the timing channels of "The physical channel" (missed ticks, restarts, the `run_id`, the counter's jumps) are less noisy than across the Internet, and carry more.  The re-timing gate of control 2 is the answer, and a subnet's edge is a natural place for it; it is not built.
- **The forward channel is the enclave's input surface.**  The software that serves the weights must treat whatever the link delivers as hostile.  That is outside the link, which authenticates the external end, not what it says.
- **Less of the open Internet is real**: fewer hosts that can reach an end, little loss, and metadata seen only on the local network.  As between data centers, the protocol does not count on that.

**Bootstrap window and the stall alarm.**  A run's first era, and any era prepared without a peer `EK`, is under `K0`: long-term secrets only, no forward secrecy.  At a restart that is about two seconds ([5.4]).  No application data travels in it: the sender holds its stream back and sends decoys until the first era key is ready ([2.5]).  The receiver counts consecutive eras under `K0` or without a key, and raises a stall alarm past `STALL_ERAS` = 3.

The alarm is hard to silence or to fake:

- It is checked on **every received packet**, whatever becomes of it (wrong size or version, authenticated, under `K0`, rejected, another run), **and when nothing arrives**.  So neither a flood that never authenticates (a rolled-back counter file locking the peer out, [5.1], or junk at line rate) nor a silent peer escapes it.
- Its clock in packets restarts only when a new packet opens under an era key or a run is adopted, never when a key object arrives, so a holder of `K0` sending `CT`s that yield useless keys cannot keep it quiet.  A packet the receive window already holds is not new, so an on-path attacker replaying a recorded packet, which the window drops as a repeat, cannot keep it quiet either (`Replay.replays_cannot_silence`).
- Its clock in time, the silence alarm's, restarts only on a new packet of the peer's current run: one that authenticates, under any key, and that the receive window takes as new.  Junk, packets of other runs and replays never touch it, however often they come.  Under the earlier rule, which restarted it on any datagram, one junk datagram every 2.4 s kept the C's silence alarm, and with it the wipe of the era keys, from ever firing (`Replay.junk_cannot_silence`, `Replay.old_rule_junk_keeps_keys`).  Both halves of the rule are needed: a clock restarted by any packet that authenticates is kept quiet by replays (`Replay.auth_rule_replays_silence`), and one that counts poll timeouts, as the C's did, is frozen by junk at one datagram per timeout (`Replay.timeout_rule_junk_stuck`).
- A packet's era number is checked only after the packet authenticates, so a made-up counter can neither raise the alarm nor move its bookkeeping.
- The Python measures eras in time.  The C receiver handles packets without a clock, and measures them:
  - in packets received (`era_blocks` × `block_size` per era at the peer's fixed rate);
  - in era numbers for authenticated data still under `K0`;
  - for silence, in time against the peer's packet rate (`--peer-pps`, defaulting to the preset): its receive loop reads the clock after every datagram and every poll timeout (`RECEIVE_POLL_US`), so junk arriving faster than the poll cannot hold the alarm off, and with nothing arriving it fires at most `RECEIVE_POLL_US` late.
- The Python can also raise a delay alarm when a packet arrives more than `delay_alarm_s` behind the fastest path it has seen (off by default).  The C receiver has none, for the same reason: a delayed stream is delivered, and only silence for `STALL_ERAS` eras is alarmed.  So one attack goes unreported: an on-path attacker who withholds the genuine packets and releases them one at a time, each new, restarts both clocks with every packet it lets through, and neither the alarm nor the wipe of the era keys comes ([`formal/`](../formal)).  Only a delay alarm would catch it.
- One alarm is raised per `STALL_ERAS` eras while the stall lasts, in every build; it says nothing about the traffic's content.
- The alarms by silence and by count also wipe the receiver's era keys ([4.2] step 6).

---

## 6. The C peer

This section applies to the C implementation only.  One `cdslink` process is one end of the link and handles both directions (`--role`, `--listen`, `--dest`, `--pps`).

### 6.1 Three parts, no shared lock

| Part | Runs on | Does |
|---|---|---|
| transmit | its own core, real-time priority | builds blocks, fills key rows from the era snapshot, seals and sends one packet per tick |
| receive | another core | header checks, key choice, decryption, reorder window, delivery, reassembly of key frames |
| engine | the main thread | key-pair generation, ML-KEM, HKDF; the counter and high-water files.  It owns every secret except `K0`, the era keys and the receive thread's copy of the PSK and static secret, which that thread needs to try new runs ([5.3]) |

### 6.2 Mailboxes

Each mailbox has one writer and one reader, needs no lock, and has fixed-size slots (`ring.h`, built like the byte stream of `stream.c`).

| From → to | Content | Read when |
|---|---|---|
| receive → engine | a completed `EK` or `CT` (up to 2,304 bytes), tagged with the peer run it arrived under, that run's `root`, the count of runs adopted so far, and this end's transmit counter when it completed, which dates an `EK` ([4.1] step 3).  An object from a run since replaced is dropped; one from a newer run makes the engine forget the old run's `EK` ([4.1]).  An object that finds the mailbox full is dropped and its reassembly forgotten, so the carousel's next copy completes it again | the engine polls |
| engine → transmit | the era snapshot: this era's and the next era's keys, the carousel set ([3.3]), and the era it is for | once, at an era's first block |
| engine → receive | one era key at a time (peer run, era, key).  The receive thread keeps the four-era table and derives the peer's `K0` itself ([5.3]).  A key that finds the mailbox full, which takes a receive thread held up for eras, is lost, and that era's packets do not open | between packets |

The transmit snapshot has three buffers: the engine fills one that is neither published nor being read, then publishes its index atomically; transmit takes the latest index at an era start and keeps it for the era, or, if none is ready for the era, at the first block one is, for its carousel and the next era's key but not its own ([4.1]).  Neither side ever waits, and every slot is its maximum size.

### 6.3 Rules

- Transmit never takes a lock, never waits, calls the operating system only for the clock and `send()`, and never runs X25519, ML-KEM or HKDF.
- Receive never writes anything transmit reads; only the engine does.
- All randomness and key generation live in the engine, so no software outside the trusted process chooses one-time keys.
- The engine prepares the next era `PREPARE_AHEAD_BLOCKS` blocks before the current one ends: late enough that it replies to a recent peer `EK` ([4.1]), early enough that the snapshot is ready in time.  If it is not, transmit uses the next-era key the previous snapshot already carried (`next_key`) if that snapshot's carousel has gone out in full, and `K0` otherwise; it keeps repeating the previous carousel, and counts the era `snapshot_late` ([4.1]).  An engine that has fallen behind catches up in order, and first takes every key object that arrived meanwhile.
- An engine held up for a few eras (by a slow `fsync` of the counter or high-water file, or by lack of CPU, since it has no real-time priority) loses none of the data its end sends.  The missed eras go out under `K0` with decoys while the data waits, and its first reply goes to the peer's newest `EK` (C threat scenario "Holding up the sending engine": 1.8 to 4 eras with 6 MB queued, nothing lost).  Data its end receives can be lost: the receive thread gets era keys only from the engine, so packets of an era whose key the engine has not delivered do not open (`not_ready`).  Measured: an enclave whose engine was held up for 1.8 eras lost 1.05 MB of forward data, for 2.5 eras 1.97 MB (see [Open](#open)).
- In the FPGA target the three parts are hardware blocks: a transmit diode, a receive diode and the engine.  The FPGA is also where the boundary controls of [5.6] ("The physical channel") belong: the single exit, the re-timing gate and the outer tag.  The engine is joined to each diode by one-way links that run at a fixed rate, in place of the mailboxes of [6.2].  (A mailbox is not one-way: a ring's writer reads the reader's count to see whether the ring is full, and the snapshot box's reader marks the buffer it is copying.)  The links follow these rules, proved of a model in [`formal/`](../formal) (`Links.lean`):
  - **Fixed rate.**  Time is cut into slots of 1 ms, the engine's step (`ENGINE_STEP_NS`).  In every slot a link carries one message, or a decoy if there is none to send.
  - **One way.**  Each side of a link has a queue of its own.  A slot moves the oldest message in the sending queue to the receiving queue.  Nothing goes back: the sending side never learns whether the receiving side took a message (`takes_invisible`).
  - **A full queue drops its oldest message**, because the newest is the most useful: the engine wants the peer's newest `EK`, and the receive diode the era key of the current packets.  Messages are otherwise delivered once and in order, and nothing is lost except at a full queue (`in_order`, `lost_only_when_full`).  A message crosses after at most one slot, plus one slot for each message ahead of it (`waits_at_most`).  The engine's queue holds 4 key objects and the receive diode's 4 era keys: with fewer than 3 key objects a held-up engine loses more than `cdslink` does, and with 3 or more it loses the same (`make links-holdup`).
  - **Four links.**  Snapshots go from the engine to the transmit diode, each sent whole in pieces of 4 KB, one piece per slot.  Era keys go from the engine to the receive diode.  Key objects go from the receive diode to the engine.  The transmit counter and era go from the transmit diode to the engine.  These, and the receive diode's high-water mark, adoption count and slot count, are status values, sampled once per slot.
  - **The counter limit only rises, one reserve at a time.**  The engine's write that raises it ([5.1]) carries no value.  It takes effect at the next slot, and at most one takes effect per slot.
  - **Each diode counts its own slots, and a key object is dated by slot count.**  The receive diode cannot read the transmit counter, so it stamps each key object with its own slot count.  The engine subtracts the stamp from that diode's current slot count to get the object's age, and counts the age back from the transmit counter it reads in the same step.  It never compares one diode's count with the other's, so the two need no common start or clock.  The date is less than two slots before, and less than one slot after, the counter `cdslink` reads (`dated_within_two_slots`), which the room in the `KEEP_DK` inequality of [4.1] covers 200 times over (`keep_dk_margin_with_links`).

  While the engine keeps up, no queue fills and the FPGA sends the packets `cdslink` would.  It differs in two cases.  A key object that finds the engine's queue full is lost, where `cdslink`'s receive thread sees the full mailbox, forgets the reassembly and completes the object again from the carousel's next copy ([6.2]).  And an `EK` that arrives within two slots of the engine preparing an era may be answered one era later.

---

## 7. Tests

The end-to-end tests, the threat suites and the interop test run in quantum-safe mode.  Their classical runs remain, and run only when asked for: `make CLASSICAL=1 link` (likewise `interop` and `threats`) for the C, with programs built with the switch on, and `link_tests.py threats classical` for the Python.  The unit tests check both modes on every run.

| Test | Checks |
|---|---|
| unit `exchange` (C), `TestExchange` (Python) | both modes: `EK`, `CT` and era secret against shared vectors made with fixed identities; a low-order point (as `EK`, `CT` or identity) gives nothing; a corrupted `CT` gives another secret; identity binding: a `CT` made without the sender's identity key, or an `EK` replaced without the receiver's, gives the victim a different secret; the quantum attacker: with every X25519 secret but neither end's static ML-KEM key, both attempts fail in quantum-safe mode (and succeed in classical mode, so the test means something) |
| unit `session`, `kdf` (C), `TestKeyDerivation`, `TestProtocolConfig` (Python) | key files and the PSK from two shares against shared vectors; quantum-safe key files need the ML-KEM keys and the pair secret, and the ML-KEM keys are checked on loading as FIPS 203 asks: the peer's encapsulation key must be well formed (every coefficient below q) and this end's decapsulation key must hold the hash of its encapsulation key (the C also has it decapsulate what is encapsulated to it); the quantum-safe static secret against the Python and OpenSSL, and a `root` from the PSK and X25519 static secret alone is not the real one; a wrong role, a short share, a low-order peer key or a missing file is refused and leaves nothing behind; the C also refuses a key or share file that other users can read or write, or one too long (a key file of 16,383 bytes, the most, loads) |
| unit `era` (C), `TestEraSchedule` (Python) | the schedule of [4.1] with two engines: a run with no peer `EK` stays under `K0`; the two ends agree on era keys; `KEEP_DK`; the carousel sets; a skipped era falls back to `K0`; a peer `EK` not heard for `KEEP_DK` − 1 eras is dropped; a new peer run's `EK` is taken whatever its number; (C) a peer `EK` ages by the transmit counter, so an engine that prepared nothing for eras still drops one that is stale, and one dated when it arrived is not made younger by being taken late |
| unit `keyframe`, `wire`, `block`, `receiver`, `stream`, `ring`, `persist` (C) | fragments and a sealed packet byte for byte against the Python; a block holding `source_rows` packets is delivered, never pushed out of the window, nor dropped when a rejoin or a new run restarts the window; the mailboxes and the snapshot buffers under two threads; the counter files, written through a fresh temporary file even when a stale one or a planted symbolic link holds its name |
| `TestPeerReceiving`, `TestPeerLossAndAlarms`, `TestCounterFiles` (Python) | [5.3] step by step: lower counter dropped without key work, the two trial budgets, adoption, `EK` secrets kept, `rejoin`; key rows rebuilt from repairs reach reassembly; the stall alarm; the high-water mark advances over delivered blocks and is saved; an end's own packet reflected back is dropped; era keys age under `K0` and are wiped after silence |
| `TestPeerReceiving` (Python) | a block forged under `K0` by a holder of `K0`, with the era key arriving before the block is delivered, delivers nothing ([4.2] step 5) |
| end-to-end `test_end_to_end_both_channels` (C) | two real peers, both channels, five eras: the relay opens every data row under `K0` and sees them all leave it from era 2 on |
| end-to-end `test_old_run_is_not_replayed`, `test_persisted_counters_survive_restarts` (C) | a restarted sender's old run, replayed into the new one, is dropped below the high-water mark, with and without a receiver restart and the counter files |
| end-to-end `test_unknown_run_costs_no_more_than_a_bad_tag` (C) | the receiving peer's CPU time per made-up run id against per bad tag |
| end-to-end adversary, loss, timing (C) | an adversarial relay (drop, tamper, duplicate, reorder, replay, forge, junk, made-up run ids), its random loss kept to `repair_rows` packets a block; losses of `repair_rows` and `repair_rows` + 1 per block; a Welch test of departure times |
| end-to-end `test_wrong_passphrase_delivers_nothing` (C) | with no era key possible, the sender never puts its data on the wire and the receiver writes nothing; the receiver, flooded with packets it can never authenticate, raises the stall alarm by packet count |
| end-to-end `test_silence_raises_stall_alarm` (C) | a sending peer frozen for more than `STALL_ERAS` eras: the receiver raises the silence alarm at a poll timeout, with no packet to prompt it |
| threat suite `link_tests.py` (Python) | one scenario per adversary capability, including key rows destroyed with and without the era key, recording now and decrypting later, a peer break-in, a peer restart, the holder of one end's identity key and the PSK failing to pose as the other end to the end it robbed (toward the other end it can do what the robbed end can), a quantum attacker with the PSK (passive and active), and a live attack on both directions |
| threat suite `make threats` (C) | 29 scenarios: 27 drive both ends in one process from the C sources (`test_threats.c` includes `peer.c`, `sender.c` and `receiver.c`), 2 run real peers over loopback.  They are the Python's, and four of the C's own: junk, replays and true silence against the silence alarm, each wiping the era keys within `RECEIVE_POLL_US` of `STALL_ERAS` eras, and a flood that fires the alarm by count in the middle of an era, whose key the carousel's next `CT` brings back ([4.2] step 6); the sending engine held up for 1.8 to 4 eras with data queued, nothing lost ([6.3]); an injector putting made-up runs ahead of every genuine packet, which delays a restarted receiver's adoption of the peer's run but cannot stop it ([5.3]); and a holder of one end's keys replaying the blocks that a re-adoption resets the window back to, which are delivered a second time: a documented weakness, reported GAP ([5.6]).  Where the C receiver differs, it tests the C: a half-delivered block in the reorder window ([4.2]) is given up after `LOSS_TIMEOUT_BLOCKS` blocks' worth of new later packets (a repeat of one already held does not count) rather than after a time, and a delayed stream is checked for delivery only, with no delay alarm |
| interop | C peer against Python peer, both directions, both channels |
| unit `modes` (C), `TestClassicalSwitch` (Python) | the switch for classical mode: quantum-safe mode is the default; classical mode is refused as each implementation is shipped, with the switch off, and accepted with it on, as the programs for the classical runs are built |
| `TestLinkBudget` (Python) | the calculator of [An enclave's budget](#an-enclaves-budget), `tools/link_budget.py`: its numbers against the reference's presets; the two figures of each rate in that table; the floors of [3.1]; the timing of [4.1] at thirteen forward and six backward rates inside the ranges `Params.keep_dk_forward_rates` and `keep_dk_backward_rates` prove, and its failure at the two of `keep_dk_slow_fails`; the sum, the budget and the exit status |

---

## 8. Decisions

### Decided

- The link's main use is between a weight enclave and an agents subnet; it also joins data centers to each other or to the Internet.  Whatever the path, it is designed against the open Internet.  A channel that leaves an enclave is limited, and its rate is that enclave's exfiltration bound on the link; a channel that enters one can be much faster ([Where the link runs](#where-the-link-runs)).
- In a deployment a link's two rates are not settings.  The network designers choose them, as the link's share of its enclave's budget, within the two rules of [Where the link runs](#where-the-link-runs) and the floors of [3.1], and fix them in the link's hardware.
- Counters are persisted in a file ([5.1]); a hardware counter is a possible later hardening.
- Quantum-safe mode is the only mode in use, since the long-term strength of classical cryptography is uncertain: a quantum computer, or new attacks such as AI-driven ones, could break X25519 and read a recording made today ([5.6]).  Classical mode is deprecated and switched off: both implementations refuse it unless a switch is on (`CLASSICAL_MODE`, in `edge/include/constants.h` section 8 and in `secure_link.py`).  The unit tests keep checking the classical code until it is removed; its end-to-end tests run only when asked ([section 7]).
- An enclave's limit is a budget for the sum of its links, each counted at its wire rate, or at its goodput where its sender is trusted hardware ([An enclave's budget](#an-enclaves-budget)).
- Loss in bursts is left as it is, for now ([5.2]): a block repairs an outage of 3 ms forward and 8 ms backward at the presets, and a longer one is a hole in the stream, reported.  Interleaving is not designed.  What it should cover depends on how the real path loses packets, which has not been measured and may not be the Internet's way (see [Open](#open)).
- Limits that an operating system imposes on the rate are set aside, for now.  The link is to run on Linux hosts as well as on the Mac it was developed on, and a ceiling one of them imposes (macOS gives the transmit thread no real-time priority above 2,000 packets a second) is that host's concern, not the link's.  How fast a channel can go is asked of the code alone (see [Open](#open)).
- The limits are not enforced in this repository, for now.  A rate is a start-up option standing in for the hardware's, and whoever runs the prototype is trusted to give every link its share of the enclave's budget ([3.1], "Setting the rates").  Nothing here stops a compromised or misconfigured host from sending faster or by another route.  Even in a deployment, the hardware fixes each link's rate but not other traffic or the sum over links; the boundary controls of [5.6] are the design for that, set aside until wanted (see [Open](#open)).
- In quantum-safe mode, breaking the link needs the PSK and at least one end's key file, as classically ([5.6]).  Two mechanisms provide this: the pair secret in the static secret, which keeps `root` and `K0` from an attacker with only the PSK and a quantum computer, at no cost on the wire; and static ML-KEM identities in each era secret (`kem_es`, `kem_se`), which stop the holder of one end's keys from posing as the other, at 1,088 bytes more per key object.  The backward channel keeps two key rows: its carousel is 36 fragments, 2.2 cycles per era, and goodput is unchanged.
- The era secret binds both identities through the `es` and `se` terms ([2.3]), so one end's stolen long-term keys do not let the thief pose as the other end, classically.  No application data travels under `K0`.
- Production keys come from files, with the PSK split into two shares kept apart; the passphrase mode is for tests.
- Eras keep their preset length in seconds at every packet rate ([3.1]), so the two ends' eras stay alike and the timing of [4.1] holds when a rate is raised.  The cost: a receiver must be told its peer's rate.

### Open

- Key rows on the backward channel in quantum-safe mode: 2 (now; 0.41 Mbit/s, 2.2 carousel cycles per era) or 3 (0.34 Mbit/s, 3.3 cycles).
- Removing classical mode, now that it is switched off: how much goes with it.  The programs' `--mode` option and both suites' classical runs certainly; whether also the classical vectors, the classical theorems of [`formal/`](../formal), and the demo's classical lane, which are the record of why it was not enough.  The earlier question, whether classical mode should also use the pair secret, lapses with it.
- Whether to adopt the key-row position hardening of [5.2].
- Enforcing the limits, set aside by the decision above: the boundary controls of [5.6], "The physical channel".  None is designed in detail, implemented or tested; the outer tag would also need its key provisioned to the sender and the gate.  Holding an enclave to the sum of its links' shares is part of the same work and not designed either: the calculator only totals them.  What the controls must provide is stated as the assumptions of [`formal/`](../formal) `Exfil.lean`.
- Making the low rates sound.  Below 400 forward or 250 backward packets a second the rates rest on measurement, and an outage of the reverse channel can cost an era of data ([3.1]).  An era's minimum of two carousel cycles is what leaves [4.1] no room at those rates; by the same arithmetic a minimum of three would restore it for two ends whose eras are alike, at the price of eras half as long again there.  The rates of [3.1] are also not in any test: `make scale` holds the backward channel at its preset.
- A forward channel below its floor without turning the backward channel down.  It keeps its 1,024-byte packets, so its floor is 1.8 times the backward preset on the wire.  The backward channel's smaller packets and blocks would lower it; they are per-channel settings in the Python and fixed per role in the C (`channel_for`).  Two backward-shaped channels would give both directions one packet size, which first needs a direction label in `K0`'s derivation or in the AD: each end's own earlier runs, sent back to it, are now kept out only by their size ([4.2] step 2), and both implementations refuse two channels of one size until then.  With two backward-shaped channels the two backward carousels leave [4.1] 0.10 s to spare where the presets leave 0.43 s, less than a long path's round trip; longer eras, or the third key row above (0.38 s), would give it back.
- An engine held up loses the data its end receives in eras whose key it has not delivered ([6.3]).  Writing the counter files from a thread of their own, and giving the engine real-time priority, would make such stalls rarer; letting the receive thread hold the packets of an era whose key is on its way would end the loss, at the cost of memory.
- How fast a channel that enters an enclave can go, as far as the code decides it; what an operating system allows is set aside by the decision above.  The C has yet to sustain a rate above the forward preset live ([3.1]), and the blocks lost in that sweep have not been traced to the host or to the code.  What is the code's own: several sizes are counted in packets, blocks or bytes and were chosen for the presets, so they cover less time as the rate rises: the reorder window (8 blocks), the C's receive queue (4 MiB) and input stream (256 KiB), and the counter reserve (2^22 counters: 35 minutes at the preset, 84 seconds at 50,000 packets a second).
- Whether to interleave blocks against loss in bursts ([5.2]), left for now by the decision above.  To be taken up once a real path, a local network between an enclave and its agents subnet, the Internet, or another network between data centers, has been measured: an interleaver's depth has to be sized from how long that path's outages are.
- The gateways that let many agents share one link, none of which is built.  The link carries one byte stream each way and adds no framing ([section 6]), so everything above it is the application's: framing that finds its place again after a hole in the stream ([5.2]), a request identifier to match each answer to its agent, a fair share of the backward channel among agents, and admission control decided at the enclave, since no acknowledgment ever crosses back.
- How much a timing channel carries when its observer is on the same local network as the link (`timing_channel/` measures such channels), and so how much the re-timing gate of [5.6] is wanted in the main use.
- Binding the exchange transcript into `era_secret`.  It hashes the six shared secrets and a label, and the era key adds `root`; neither takes in the `EK` and `CT` bytes, the two era numbers, or the receiver's run, and the X25519 terms (unlike the ML-KEM ones) do not bind their own public keys.  The objects travel under `K0`, so only a holder of one end's long-term keys could alter them, and nothing it gains that way goes beyond [5.6]; hashing `EK`, `CT` and the era numbers in would cost one line each side and remove the question.
- Wiping an era key once the reorder window has left its era.  The receiver keeps four eras of keys but can use only those the window still covers (a packet before `next_block` is dropped before any key is chosen, the window never moves back, and adoption clears the table), so a key is dead once the window passes its era.  Wiping it then, rather than four eras on, would cut the "about four seconds" a break-in exposes ([5.6]) to one or two, at no cost.

[section 1]: #1-wire-format
[2.3]: #23-era-keys
[2.4]: #24-which-key-opens-which-packet
[2.5]: #25-no-application-data-under-k0
[3.1]: #31-fixed-key-rows
[3.3]: #33-the-carousel
[4.1]: #41-once-per-era
[4.2]: #42-on-every-received-packet
[5.1]: #51-the-persisted-counter
[5.2]: #52-loss
[5.3]: #53-a-new-run-of-the-peer
[5.4]: #54-worked-cases
[5.5]: #55-why-the-key-rows-are-reserved
[5.6]: #56-security-properties
[section 6]: #6-the-c-peer
[6.2]: #62-mailboxes
[6.3]: #63-rules
[section 7]: #7-tests
[section 8]: #8-decisions
