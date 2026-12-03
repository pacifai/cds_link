# The guard protocol (version 10): the host–accelerator link

This is the protocol of the *guard*: a pair of devices placed in a PCIe link between a host and an accelerator.  The *host guard* faces the host's root port, the *accelerator guard* faces the accelerator, and everything between the two guards is sealed.  It is implemented as a C model of the hardware with the control plane as firmware ([guard/](../guard)), and in [Python](../ref_python/guard_ref.py) for the parts both must agree on byte for byte.

It is the second protocol in this repository.  The first, [version 9](PROTOCOL-edge.md), joins a weight enclave to the subnet of agents that use it, and data centers to one another, and stays as it is.  The two share their key schedule and most of their code ([core/](../core)); they share no key, even when given the same passphrase.

What carries over from version 9, and what does not:

| Version 9, the edge link | Version 10, the guard |
|---|---|
| Fixed-size packets at a fixed rate; decoys when idle | Fixed-size *cells*, one per cell time; filler when idle.  Always on: there is no switch |
| Each direction keyed by its receiver, once per era | The same exchange, the same schedule code |
| `K0` from long-term secrets, then era keys; no application data under `K0` | The same |
| Symbol types application, key, decoy | Cell types DATA, CTRL, FILL |
| ChaCha20-Poly1305 | AES-256-GCM, which the hardware this is for provides |
| Classical and quantum-safe modes | One mode: X25519 with ML-KEM-1024 |
| Loss, reordering and duplication are repaired (erasure code, reorder window) | They cannot happen on PCIe without interference: they are detected, and end the run |
| A packet counter on the wire, persisted across restarts | No counter on the wire, nothing persisted: each run is keyed from two fresh nonces |
| Key objects spread over a carousel of key rows | One control message per cell |
| The rate of a channel that leaves an enclave is the exfiltration bound | A governor at the accelerator guard meters what the host can read ([section 6](#6-policy-at-the-accelerator-guard)) |

---

## Contents

- [Terms](#terms)
- [1. Wire format](#1-wire-format)
- [2. Keys](#2-keys)
- [3. The era exchange](#3-the-era-exchange)
- [4. The control plane](#4-the-control-plane)
- [5. The datapath](#5-the-datapath)
- [6. Policy at the accelerator guard](#6-policy-at-the-accelerator-guard)
- [7. Alarms](#7-alarms)
- [8. Security properties](#8-security-properties)
- [9. Tests](#9-tests)
- [10. Status and limits](#10-status-and-limits)

Every number below is defined once, with its range and reason, in [guard_constants.h](../guard/include/guard_constants.h).

## Terms

| Term | Meaning |
|---|---|
| TLP | A PCIe transaction-layer packet: header, payload, optional digest.  What hosts and accelerators exchange |
| inner TLP | A TLP of the host or the accelerator, carried inside cells |
| hop | One PCIe link.  A guarded link has three: host to host guard, the *tunnel hop* between the guards, accelerator guard to accelerator |
| cell | The unit on the tunnel hop: one TLP whose 4,096-byte payload is sealed as a whole |
| cell time | The time one cell takes on the tunnel hop (65 ns at PCIe 5.0 x16).  The datapath's only clock |
| run | Everything between two bring-ups: one run id, one pair of roots, a sequence of keys |
| era | The period of one key: one second's worth of cell times, counted by each guard for the direction it sends |
| `K0` | The bootstrap key of a run and direction, from long-term secrets and the run id alone |
| era key | A key that also depends on a fresh exchange.  Only era keys seal data |
| lane | One direction's keys inside a datapath: the key in use, the next key, the cell counter (cells of the run so far) and the key's own cell count |
| datapath, control plane | The part of a guard that is hardware (cells, keys in use, policy) and the part that is firmware (exchanges, long-term secrets) |
| sealed, readable | The two classes of what leaves an accelerator ([section 6.1](#61-two-classes)) |

Sizes are in bytes unless marked.  Multi-byte fields are big-endian.

## 1. Wire format

```
cell TLP    = TLP header (12) || sealed cell (4096)
sealed cell = AES-256-GCM [ cell header (4) || body (4076) ] || tag (16)
cell header = type (4 bits) | first-TLP offset (10 bits) | used length (10 bits) | credit return (8 bits)
nonce       = salt (4, derived with the key) || cell counter (8, never sent): the cell's position in the run
associated data = the TLP header
```

**The TLP header** is an ordinary three-word memory-write header for 1,024 words, so the tunnel hop carries nothing a PCIe link would not:

| Bytes | Value | Meaning |
|---|---|---|
| 0–3 | `40 00 00 00` | Memory write, three-word header; Length 0, which is how PCIe writes 1,024 words |
| 4–7 | `00 00 00 FF` | Requester 0, tag 0, every byte enabled |
| 8–10 | `CD 51 0A` | The address's upper bytes: a fixed mark, then the protocol version, 10 |
| 11 | flags × 4 | Bit 0 *epoch*: which of two keys sealed the cell.  Bit 1 *direction*: 0 host to accelerator, 1 the reverse.  Bit 2 *hello*: the cell is a HELLO and is not sealed.  The address's two low bits stay zero |

It is sent in the clear and authenticated with the cell.  A receiver takes nothing else from an unauthenticated cell.

**The cell header** is inside the ciphertext, so an observer cannot tell a cell that carries data from one that does not.  Offsets and lengths count 4-byte words, which is how PCIe aligns TLPs.

| Type | Body | First-TLP offset | Used length |
|---|---|---|---|
| 0 DATA | Inner TLP bytes, then zeros | The word at which the first TLP *beginning* in this cell begins; 1023 if none does | 1 to 1,019 |
| 1 CTRL | One control message ([section 4.2](#42-control-messages)), then zeros | 1023 | The message's length, rounded up |
| 2 FILL | Zeros | 1023 | 0 |

A cell that opens but breaks these rules is malformed, which ends the run ([section 5.4](#54-receiving)).

**Credit return.**  Every cell, of any type, tells the far guard how much of its receive buffer the local side has emptied since the last cell, in units of 64 bytes ([section 5.3](#53-flow-control)).

**The counter is never sent.**  The PCIe link layer under the cells delivers in order and exactly once, so both ends count: the first sealed cell of a run, in each direction, is cell 0, and the count goes on across key changes.  A cell that is dropped, repeated, reordered or altered fails its tag, and so does the next cell after one that was dropped, *including when the next cell is the first under a new key*.  An earlier draft restarted the counter at each key; that let the last cells before a key change be deleted without an alarm ([section 8](#8-security-properties), finding 8 in [formal/README.md](../formal/README.md)).

**HELLO** is the one cell that is not sealed.  Its 4,096 bytes are

```
"CDSLv10\0" (8) || version (1) = 10 || role (1) || have-peer (1) || 0 (1) || own nonce (16) || peer's nonce (16) || zeros
```

with role 1 for the host guard and 2 for the accelerator guard, and the direction flag matching the role.  The peer's nonce is zeros until have-peer is 1.  A HELLO with anything after its 44 bytes is refused: nothing rides along.

What is deliberately absent: repair cells, acknowledgements, sequence numbers on the wire, a per-TLP tag, and any field that software on the host or the accelerator can set.

## 2. Keys

### 2.1 Long-term secrets

Each guard holds, in a key file made by [tools/guard_keygen](../tools/guard_keygen.c) ([keygen.h](../guard/softguard/keygen.h) has the format):

| Secret | Size | Shared with |
|---|---|---|
| X25519 identity secret, and the peer's public key | 32 | — |
| ML-KEM-1024 identity decapsulation key, and the peer's encapsulation key | 3,168 and 1,568 | — |
| Pair secret | 32 | The other guard of the pair |
| First share of the pre-shared key | 32 | The other guard of the pair |
| Second share of the pre-shared key, in a second file kept elsewhere | 32 | The other guard of the pair |
| Storage key | 32 | Accelerator guards only; never a host guard ([section 6.2](#62-sealed-records)) |

From these, once:

```
psk    = HKDF(salt = none, ikm = share_a || share_b,                       "cds-link/v10 psk")
static = HKDF(salt = none, ikm = X25519(own secret, peer public) || pair,  "cds-link/v10 static")
```

HKDF is HKDF-SHA-256 with one block of output.  The pair secret is in `static` for the reason it is in version 9's quantum-safe mode: a quantum computer derives the X25519 term from the two public keys, and nothing public determines the pair secret.

### 2.2 Per-run keys

A run is opened by two fresh 16-byte nonces, one from each guard ([section 4.1](#41-hello-opening-a-run)).  Then, for each direction `d` = `h2a` (host to accelerator) or `a2h`:

```
run_id  = host nonce || accelerator nonce
root_d  = HKDF(salt = run_id, ikm = psk || static, "cds-link/v10 root " || d)
K0_d    = cell_key(root_d, ZERO32)
```

where a cell key is a 32-byte AES-256-GCM key and a 4-byte nonce salt:

```
cell_key(root, S):   key  = HKDF(salt = S, ikm = root, "cds-link/v10 cell key")
                     salt = HKDF(salt = S, ikm = root, "cds-link/v10 cell salt"), its first 4 bytes
```

Nothing is persisted between runs.  Version 9 persists a packet counter so that a restarted sender never reuses a nonce; here a restarted guard draws a new nonce, so every key of the new run is new.  A guard draws a fresh nonce for *every* run it offers, including one it starts because the peer did: that is what makes a replayed HELLO harmless ([section 8](#8-security-properties)).

### 2.3 Era keys

```
K_d,n = cell_key(root_d, S_n)       S_n: the era secret of the exchange made for era n (section 3)
```

### 2.4 Which key seals what

| Cell | Under `K0` | Under an era key |
|---|---|---|
| FILL | yes | yes |
| CTRL | yes | yes |
| DATA | **never** | yes |

`K0` depends on long-term secrets only, so it has no forward secrecy: whoever later steals both key files can read what was sealed under it.  Hence the rule carried over from version 9, *no application data under `K0`*.  Both datapaths enforce it: a transmit lane under `K0` takes no TLP, and a DATA cell arriving under `K0` ends the run.  The datapath knows which kind a key is because firmware says so when it writes the key slot.

### 2.5 How much one key may seal

One AES-GCM key should not protect more than about 2^34.5 blocks, the figure TLS 1.3 uses (RFC 8446, 5.5).  A cell is 256 blocks, so:

| Link | Cells per one-second era | Blocks per era | Under the figure | Grace eras |
|---|---|---|---|---|
| PCIe 5.0 x16 | 15.3 million | 2^31.9 | 6.2× | 5 |
| PCIe 6.0 x16 | 28.7 million | 2^32.8 | 3.3× | 2 |
| PCIe 7.0 x16 | 57.5 million | 2^33.8 | 1.7× | 0 |

([tools/rcalc.py](../tools/rcalc.py) prints this table for any width and era.)  The *grace* is how many further eras a key may serve when its successor is late.  The datapath holds the limit itself: a lane wipes its key once it has sealed or opened (1 + grace) eras of cells since that key was armed, however late firmware acts.  Firmware arms each key only once, since every new key is numbered above the earlier ones, so this bounds the cells under any one key ([`formal/`](../formal), `KeySwitch.handover_cells_per_key_le`, for the sending lane).  `K0` is held to a tighter one: eras are short while a guard still sends under `K0` ([section 4.3](#43-eras-and-the-hand-over-of-keys)), and a run that has no era key after one full era's worth of cells is abandoned.

## 3. The era exchange

The exchange is version 9's quantum-safe exchange with ML-KEM-1024 in place of ML-KEM-768 and its own label; the code is the same ([exchange.c](../core/src/exchange.c), mode `pq1024`).  For one direction, the receiver publishes a key, the sender answers it:

```
EK = X25519 public (32) || ML-KEM-1024 ek (1568) || ML-KEM ciphertext to the sender's static key (1568)      3168 bytes
CT = fresh X25519 public (32) || ML-KEM ciphertext to the EK (1568) || ML-KEM ciphertext to the receiver's static key (1568)      3168 bytes

S  = SHA-256("cds-link/v10 era secret" || ee || es || se || kem_ee || kem_es || kem_se)
```

`ee`, `es` and `se` are the three X25519 terms (fresh with ephemeral, fresh with the receiver's identity, the sender's identity with ephemeral); `kem_ee`, `kem_es` and `kem_se` are the ML-KEM shared secrets in the same three roles.  So an era key needs a fresh secret of each side *and* an identity secret of each side, against classical and quantum attackers alike.  An EK and a CT each fit one cell body, so nothing is fragmented.

## 4. The control plane

The control plane is firmware ([fw.c](../guard/fw/fw.c)).  It holds the long-term secrets and does everything slow.  It reaches the datapath only through the register map ([REGISTERS.md](REGISTERS.md)).

### 4.1 HELLO: opening a run

A guard is in one of two states.

**HELLO.**  The transmit lane has no key and sends this guard's HELLO every cell time.

1. The guard draws a fresh nonce and sends HELLO with it.
2. When a HELLO of the peer arrives with a nonce it has not recorded, it records the nonce, derives `run_id`, both roots and `K0` of the direction it receives, gives that key to its receive lane, and from then on echoes the peer's nonce in its own HELLO.  (A different nonce later replaces the record: the peer has started over.)
3. When the peer shows that it holds this guard's nonce, the guard gives its transmit lane `K0` of the direction it sends and is **KEYED**.  The peer shows it in one of two ways: its HELLO echoes this guard's nonce, or a cell of its opens under the `K0` just derived.

Step 3 cannot happen before the peer's receive lane holds the matching `K0`, because the peer echoes only after step 2.

**KEYED.**  HELLOs of the peer are still read.  One that carries the nonce of this run is a late one and is ignored.  One that carries another nonce means the peer has started over: the run ends ([section 4.5](#45-what-ends-a-run)) and its nonce is taken as the next run's.

HELLOs are not authenticated.  Anyone on the hop can end a run by sending one; anyone on the hop can also end a run by altering one cell.  What a HELLO cannot do is make a key recur or a cell open ([section 8](#8-security-properties)).

### 4.2 Control messages

Firmware talks to the peer's firmware in control messages, one per CTRL cell:

```
message = type (1) || 0 (1) || length (2) || payload
```

| Type | Payload | Sent by | Meaning |
|---|---|---|---|
| 1 EK | own era (8) ‖ EK (3168) | The receiver of a direction, once per era | "Encapsulate to this for my direction" |
| 2 CT | key number (8) ‖ number of the EK answered (8) ‖ CT (3168) | The sender of a direction, at most once per era | "The next key of my direction is the one this gives you" |
| 3 READY | key number (8) | The receiver, on installing that key | "My receive lane holds it" |
| 4 POLICY | SHA-256 of the policy in force (32) | The accelerator guard, once per run | [Section 6.5](#65-the-policy-and-its-hash) |

A control message of the wrong size or kind is counted and dropped.  That is three control cells per era in each direction, out of 15 million.

### 4.3 Eras and the hand-over of keys

Each guard counts eras for the direction it *sends*, on its datapath's clock.  An era is `era_cells` cell times, one second's worth; while the guard still sends under `K0` its eras are short, `bringup_era_cells`, by default a sixty-fourth of that.  Era 0 begins when the guard is KEYED.

At the start of each of its eras `g` a guard:

1. wipes the receive key pairs it made more than two eras ago ([schedule.c](../core/src/schedule.c), `KEEP_DK`);
2. makes a fresh key pair for the direction it receives and sends `EK(g)`;
3. if it holds an EK of the peer, encapsulates to the newest: the result is the next key of the direction it sends.  It writes that key into its transmit lane's *next* slot and sends the CT, numbered `g + 1`.

On a CT, a guard decapsulates, writes the key into its receive lane's next slot, then sends READY with the CT's number.

At the end of each era a guard moves its transmit lane to the next key **if READY for it has arrived**: from the next cell on the epoch bit is flipped, the key's own cell count restarts at 0 (the cell counter does not), and the old key is overwritten.  The receive lane follows the epoch bit: the first cell with the other epoch is opened under the next key at the next counter value, and the old key is overwritten then.  With in-order delivery there is no window of late cells to keep an old key for.

Only one key is in flight per direction.  A next key that has been confirmed waits for its boundary.  One that has not been confirmed by the next era, because its CT arrived after the key pair it answers was wiped or is still on its way, is replaced by that era's.

The first era key therefore takes effect two eras after KEYED: `EK(0)` crosses in era 0, the CT in era 1, the hand-over at the start of era 2.  With short eras under `K0` that is about 31 ms at one-second eras.  From then on every era has its own key in each direction.

**Requirement on the firmware's speed.**  Let *X* be the time a guard's firmware takes for one era's exchange: a key pair made, a CT made and a CT opened, X25519 and ML-KEM-1024 together.  While the datapath keeps sending a cell every cell time, the firmware is busy for that long, and what it sends the peer (EK, CT, READY) leaves only when it is done.  A key is confirmed only if the CT and its READY make the round trip before the sender's next era boundary, so:

- *X* must be **less than one short era**, `bringup_era_cells` cell times: 15.6 ms at the defaults (one-second eras, `BRINGUP_ERA_DIVISOR` 64).  At or past that limit every CT answers a key pair already wiped, no era key is ever confirmed, and each run fails closed after `K0_ERAS_MAX` short eras.  Such a firmware also counts its eras late, so `K0` seals more than the one full era of cells it is meant to (the datapath's key limit still holds).
- *X* **should be at most a quarter of a short era**, 3.9 ms at the defaults, to leave room for polling, the control queue and the peer's own work.

The test harness runs every guard pair with a firmware of exactly 3.9 ms, and `test_firmware_delay` (in `guard/tests/test_pair.c`) checks the limit: three times slower comes up, five times slower does not.  For comparison, this repository's C takes 6.1 to 6.6 ms on an Apple M3 Pro and took 15 to 19 ms on a 2.1 GHz Xeon, which is past the limit.  A guard's firmware core therefore needs optimised code or an ML-KEM engine, or else longer short eras: `bringup_era_cells` is a configuration value so that it can be set from the measured *X*, at the cost of a slower bring-up and more cells under `K0`.

### 4.4 When a key is late

If the era ends and the next key has not been confirmed, the sender keeps the key in use and raises the **stall alarm**, once.  It may go on for the grace of [section 2.5](#25-how-much-one-key-may-seal).  At the era boundary after that it **fails closed**: the run ends, and the guard goes back to HELLO, where no TLP is taken or delivered.  Under `K0` the same happens when `K0_ERAS_MAX` short eras, or one full era's worth of cells if that is fewer, have passed without an era key.

### 4.5 What ends a run

| Cause | Detected by |
|---|---|
| A cell fails to open once the run is established ([section 5.4](#54-receiving)) | datapath: tag alarm |
| An authentic cell breaks a rule: malformed, DATA under `K0`, bad framing, credit never granted | datapath: protocol alarm |
| A key reaches its cell limit | datapath: key-limit alarm |
| Control messages arrive faster than firmware reads them | datapath |
| The peer's HELLO carries a new nonce | control plane |
| No era key in time, or an era key outlives its grace ([section 4.4](#44-when-a-key-is-late)) | control plane |

Ending a run is one register write, RESTART: every key slot, the seal keys, every queued TLP and control message and the flow-control state are wiped.  The control plane wipes the run's roots, its key pairs and the peer's nonce, draws a new nonce, and is in HELLO.  TLPs in flight are lost with the run; to the host and the accelerator that is a link that went down and came back, which PCIe error handling already covers.

## 5. The datapath

The datapath is hardware; [guard/model/](../guard/model) is its bit-exact model.  It has four operations and no others: a cell out and a cell in on the tunnel hop, a TLP in and a TLP out on the local side.

### 5.1 One cell per cell time

Every cell time the transmit lane sends exactly one cell: the HELLO if it has no key; else a control message if firmware queued one; else a DATA cell if TLPs are waiting, the link is up and the far guard has room; else FILL.  The link never idles, and the choice is invisible from outside.

The *link is up*, and TLPs flow, when a policy is loaded for this run, firmware has enabled data, and both lanes are on era keys.

### 5.2 Packing

Inner TLPs are packed end to end, each with its own header and without its per-hop framing (start token, sequence number, link CRC), which the receiving guard regenerates.  A cell carries whatever is waiting, up to 4,076 bytes: several small TLPs, or part of a large one.  A TLP may straddle cells.  The first-TLP offset tells the receiver where a TLP boundary is in every cell; the receiver knows where it expects one, and a disagreement ends the run.

This version carries TLPs with three- or four-word headers, with or without data and digest.  TLP prefixes and the flit-mode header forms of PCIe 6 are not carried yet.

### 5.3 Flow control

The two plain hops use ordinary PCIe credits.  Across the tunnel each guard grants the other a window of `RX_WINDOW_BYTES` of inner TLP bytes.  A sender spends the window as it fills DATA cells; a receiver returns it, in every cell it sends, as its local side takes TLPs.  A receiver that is sent more than it granted, or a sender that is returned more than it spent, ends the run.

### 5.4 Receiving

A cell is opened with the next counter value: under the key in use, or, if its epoch bit is the other one and a next key is held, under that key.  Nothing is released before its tag verifies.

- **Before a run is established**, that is before the first cell of the run has opened, a cell that does not open is dropped and costs nothing.  The far guard may still be sending cells of its previous run.
- **Once established**, a cell that does not open means a cell was lost, repeated, moved or altered.  The tag alarm is raised, the receive lane wipes its keys and accepts nothing more, and no TLP is delivered again until a new run is up.

### 5.5 The separation rules

These replace version 9's rules for its three threads.

1. **Key slots are write-only.**  Firmware can fill a lane's next slot and arm it; it cannot read a slot.  A slot is overwritten when its key is retired.
2. **Firmware never sees data.**  It can send and receive HELLOs and control messages, and read counters and alarms.  It cannot send, read or redirect a DATA cell or an inner TLP.
3. **The datapath holds no long-term secret**, no one-time key and no ML-KEM state: only cell keys and the run's seal key.
4. **The key limit and the rule against data under `K0` are the datapath's own**: they hold when firmware hangs or errs.
5. **All randomness is firmware's**, from the guard's hardware source.
6. **The register map is the whole interface.**  In the code, [fw.c](../guard/fw/fw.c) includes [csr.h](../guard/fw/csr.h) and nothing else of the datapath.

## 6. Policy at the accelerator guard

Version 9 bounds exfiltration physically: a channel that leaves an enclave is held to a fixed rate, 1.02 Mbit/s on the wire at its preset (0.41 Mbit/s of application data), and the boundary controls of its 5.6, not yet built, would keep anything else from leaving.  PCIe cannot work that way, so the bound comes from sorting and metering what leaves the accelerator, in hardware the host cannot reach.

A policy has one of two profiles.  **Wire** seals the hop and nothing more: every TLP passes.  **Guarded** applies the rest of this section.

### 6.1 Two classes

Under the guarded profile every TLP the accelerator sends is in exactly one class.

| Class | What is in it | Rate | Can the host read it? |
|---|---|---|---|
| Sealed | A memory write that lies wholly inside the policy's *sealed window* of host addresses.  The guard re-encrypts it under a key the host does not hold | As fast as the tunnel carries it | No |
| Readable | Everything else: completions, interrupts, read requests, writes outside the window | Metered | Yes |

The default class is readable, so a mistake in classification costs throughput and never secrecy: a byte the guard did not encrypt itself is a byte it counts.  A guard without a storage key seals nothing; everything is then readable.

### 6.2 Sealed records

The format here is provisional, SEAL-0.  What the sealed window means to an accelerator's software has to be defined with an accelerator vendor, and this is the simplest thing that makes the property testable.

Whatever the accelerator wrote, the host sees a sequence of *records*, each one memory write of 4,096 bytes:

```
record = run id (32) || sequence number (8) || AES-256-GCM [ offset (8) || length (4) || data || zeros ] (4040) || tag (16)

seal key  = HKDF(salt = run id, ikm = storage key, "cds-link/v10 seal key"), and a 4-byte salt likewise under "... seal salt"
nonce     = salt || sequence number;      associated data = run id || sequence number
```

- **One size.**  A write of up to 4,028 bytes becomes one record; a larger one, two.  The offset is where in the window the accelerator wrote, and is inside the ciphertext.
- **Addresses the guard chooses.**  Records go to the window's places in turn, 4,096 bytes apart, wrapping at its end, whatever address the accelerator used.
- **A header the guard chooses.**  The requester id is the policy's and the tag is 0.
- **A sequence number that counts.**  It starts at 0 with each run.

So the sizes, addresses, headers and order of an accelerator's writes say nothing to the host.  What remains visible is how many records leave in each release interval, which the cap is charged for ([section 6.3](#63-the-cap)).

**Restore.**  The host gives records back by writing them into the policy's *unseal window* of accelerator addresses.  The accelerator guard opens each and delivers a write of the data to the policy's restore base plus the record's offset.  A record of another run needs that run's seal key: the datapath asks firmware for it by run id, and waits.  Any accelerator guard holding the storage key can restore any guard's records; a record that does not open is dropped and counted.

### 6.3 The cap

Outbound TLPs are held in one queue, in the order they came, and released only at *release intervals* on the datapath's clock: `release_intervals_per_era` times an era.  At each interval the bucket gains

```
readable_bytes_per_era / release_intervals_per_era - 5
```

bytes, up to `burst_bytes`, and the queue is released from its head: a sealed record passes; a readable TLP passes if the bucket covers its whole length, header included, plus 3 bytes, and otherwise waits, with everything behind it.  Order is never changed.

**The bound.**  What the host sees of an interval is fixed by: how many sealed records it released (at most 2^24 − 1: three bytes name the count), how many readable TLPs (at most 2^16 − 1: two bytes), and for each readable TLP its bytes and its place among the sealed records (three bytes).  The 5 bytes per interval and 3 bytes per TLP pay for exactly that.  So over any `T` intervals, what the host can learn from the accelerator through one guard is at most

```
burst_bytes + T × readable_bytes_per_era / release_intervals_per_era        bytes
```

The bucket and the release clock belong to the guard, not to the run: a restart does not refill them.  The default cap is 60,000 bytes per era, 0.48 Mbit/s: the application data version 9's backward channel carried in its classical mode, kept as the starting figure.  In quantum-safe mode that channel carries 0.41 Mbit/s.  It is a ceiling per link; the edge links still bound the total for the enclave, at what they put on the wire: 1.02 Mbit/s for a link at the backward preset.

Release at intervals is also the re-timing gate that version 9 asks of whatever stands at an enclave's edge: the moment readable output appears is the governor's, not the workload's.

### 6.4 Inbound

Under the guarded profile a TLP from the host reaches the accelerator only if a row of the policy's allow-list names its kind (read, write, completion, configuration, message, I/O) and, for requests that carry an address, a range that contains every byte it touches.  A refused write or message is dropped.  A refused request that expects an answer is answered by the guard, *Unsupported Request*, so that the host does not wait; that answer is the guard's own, fixed by the request and the policy, and bypasses the governor.  Each refusal raises the filter alarm.

Writes into the unseal window are restore ([section 6.2](#62-sealed-records)), not subject to the allow-list.

### 6.5 The policy and its hash

A policy is: the profile; the sealed window and the requester id of its records; the unseal window and the restore base; the cap, the burst and the number of release intervals; and up to eight allow-list rows.  It has a canonical encoding of 224 bytes ([policy.c](../guard/model/policy.c)), and its hash is SHA-256 of that.

One policy is loaded per run, by firmware, before data is enabled.  The datapath refuses a policy whose numbers the accounting above cannot cover, and without a policy loaded for the run no TLP flows.  The accelerator guard reports the hash to the host guard in a POLICY message.  A host guard configured with the hash it expects enables data only if that is the hash reported; otherwise it raises the policy alarm and passes nothing either way.  The host can read the policy; it cannot change it.

The policy belongs to the enclave's authority and would arrive signed.  This version does not check a signature: softguard takes the policy from its command line.

## 7. Alarms

| Alarm | Raised when | The run |
|---|---|---|
| Tag | A cell fails to open in an established run | ends |
| Protocol | An authentic cell breaks a rule; control messages overflow | ends |
| Key limit | A lane wiped a key at its cell limit | ends |
| Stall | A next key is late (once, at the first era missed; under `K0`, at the second short era, since two are the normal bring-up); no peer answers HELLO | goes on |
| Peer restart | The peer's HELLO carries a new nonce | ends |
| Late key | An era key outlived its grace, or `K0` its time: failed closed | ends |
| Cap | Readable output is waiting for the bucket | goes on |
| Filter | An inbound TLP outside the allow-list was refused | goes on |
| Unseal | A record offered for restore did not open | goes on |
| Policy | The accelerator guard reported a policy other than the one expected | goes on, without data |

Every alarm is counted.  A guard that restarts in a loop is under attack or broken, and the count is how an operator sees which.

## 8. Security properties

Each is tested by a threat scenario ([section 9](#9-tests)).  Where a theorem proves it in a model ([formal/CdsLink/Guard](../formal/CdsLink/Guard)), the theorem is named.

**Against an interposer on the tunnel hop.**

- It reads nothing: every cell is sealed, type included.  It cannot tell a busy link from an idle one: one cell per cell time, one size, one header; the only bit that varies, the epoch, flips once per era whatever the load.
- Whatever it injects, alters, drops, repeats or reorders is detected by the next cell at the latest, cells dropped just before a key change included; no TLP it touched is delivered; the run ends and a new one begins.  What a receiver delivers is always a prefix of what was sent (`Tunnel.delivered_prefix`, `Tunnel.deviation_ends_run`).  The attacker can therefore deny service, as it could by cutting the link.  It cannot do anything else.
- A recorded run played back is refused: the receiving guard answers the old HELLO with a nonce it has never used, so the old run's keys cannot recur and not one old cell opens (`Nonce.replayed_hello_new_keys`).  No key ever seals two cells under one counter, across runs, directions and restarts, with nothing persisted (`Nonce.seals_nodup`).
- A guard's own cells reflected at it are refused: each direction has its own root, key and header flag.

**Against stolen keys.**

- *Keys change only when both ends hold the new one.*  The sender switches only to the key in the receiver's next slot (`KeySwitch.switch_only_to_held_key`, `KeySwitch.first_cell_finds_its_key`).
- *Forward secrecy.*  Both key files stolen later open the bootstrap cells of a recorded run, which hold public keys and filler, and nothing sealed under an era key: an era key needs a key pair that was wiped at the start of the third era after it was made.
- *After a break-in.*  A copy of a guard's whole state stops opening traffic within an era: the next key comes from key pairs made after the copy.  (A thief who stays on the hop and keeps the copy's long-term secrets is the next case.)
- *One key file.*  A thief holding the host guard's key file and posing as the accelerator guard to it can open a run under `K0`, which that file determines, and can key no era: every era secret needs the accelerator guard's identity secrets as well.  No TLP is read or injected.
- *The pre-shared key alone* opens nothing and forges nothing.
- *A quantum computer*, holding the pre-shared key and every X25519 secret, reads nothing and forges nothing: `K0` needs the pair secret, and every era key needs three ML-KEM secrets.

**Against the host and the accelerator.**

- A host that reads or writes accelerator memory outside the allow-list does not reach the accelerator.
- An accelerator that sends all the readable output it can gets the cap and no more, at every moment, restarts included (`Governor.window_bound`; `Governor.views_le` counts the shape of the output too).
- An accelerator that varies the sizes, addresses, headers and order of its sealed writes shows the host the same thing as one that does not.
- A host that alters, splices or invents sealed records gets none of them restored.

**Against a guard's own firmware failing.**  A key is not used past its limit (`KeySwitch.handover_cells_per_key_le`, `Params.grace_fits_usage_limit`) and no data is sealed under `K0`, with the control plane hung.

**What this does not cover.**  A guard whose firmware is malicious holds the long-term secrets and is outside the model.  Side channels of the accelerator that do not pass through PCIe (power, timing of sealed traffic within the count per interval, sideband pins) are outside this protocol; the sidebands are a hardware matter.  And the guarded profile bounds readable output only if the accelerator's software sends bulk data through the sealed window: defining that with a vendor is the largest open item.

## 9. Tests

| Layer | What is checked | Where |
|---|---|---|
| Primitives | AES-256-GCM against OpenSSL; ML-KEM-1024 against NIST's vectors, kyber-py and the vendored reference; the version-10 derivations against the Python reference | `core/primitives`, `make test` |
| Shared core in this mode | The exchange and the passphrase identities against the Python reference; key files; the schedule | `guard/tests/test_keys.c` |
| Wire format | Sealed cells, the HELLO, packing of TLPs into cells, a sealed record and a policy's hash, byte for byte against the Python reference | `test_cell.c`, `test_datapath.c`, `test_governor.c` |
| Datapath model | Lanes and hand-over, flow control, what ends a run, the governor's bound, restore, the allow-list | `test_datapath.c`, `test_governor.c` |
| A guard pair | Bring-up, data, a key every era, restarts, late keys, a hung control plane, the policy report, restore across runs; the firmware's speed requirement of [section 4.3](#43-eras-and-the-hand-over-of-keys).  The firmware takes the time a conforming one would, its messages to the peer leaving when its work is done | `test_pair.c` |
| Threats | 30 scenarios, one per adversary capability, each with a stated outcome | `test_threats.c`, `make guard-threats` |
| Proofs | The tunnel delivers a prefix of what was sent; keys change only to a key held; no key and counter twice; the governor's bound and what the view costs; the numbers of this document | `formal/CdsLink/Guard`, `make proofs` |
| Speed | The cipher per cell (and the engines a guard needs), one era's exchange, the datapath's work per cell, R measured on the model and the payload throughput it gives at PCIe 5.0 and 6.0, latency in cell times by load | `tests/bench_guard.c`, `make guard-bench` |
| Two processes | Two `softguard` programs over TCP carry TLPs both ways; the Python reference opens the records the C guard sealed | `tests/demo.sh`, `make guard-demo` |

Of version 9's 24 threat scenarios, 20 carry over.  Seven of them have a new expected result, because damage is now detected rather than repaired or ignored: injecting, forging, corrupting, dropping, replaying, reordering and delaying.  Four have no counterpart (far-future counters, unknown run ids, key rows at public positions, loss detection).  Ten are new.

Not yet done: everything that needs hardware.

## 10. Status and limits

- **This is a model and its control plane, not a guard.**  There is no RTL here.  `softguard` exists to fix the protocol, test the firmware, and give the RTL something to be checked against.
- **The model's AES-GCM is a readable reference**: table lookups, not constant time, a few megabytes per second.  `softguard` must not carry production traffic.
- **PCIe 6 flit mode and TLP prefixes** are not carried ([section 5.2](#52-packing)).
- **The firmware's speed is a requirement, not yet met on a target core** ([section 4.3](#43-eras-and-the-hand-over-of-keys)): one era's exchange in under a short era, 15.6 ms at the defaults, and better in a quarter of one.  The tests model a firmware that meets it; the target core's figure has to be measured.
- **SEAL-0 is provisional** ([section 6.2](#62-sealed-records)), and byte enables of sealed writes are taken as "every byte".
- **Policies are not signed** ([section 6.5](#65-the-policy-and-its-hash)).
- **HELLOs are not authenticated** ([section 4.1](#41-hello-opening-a-run)).  Authenticating them would not remove the denial of service, which altering a cell also gives; it would need a challenge round to resist replay, and was left out.
- **Platforms that join CPU and accelerator by something other than PCIe** (NVLink-C2C trays) are out of scope.
