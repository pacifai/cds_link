# The link protocol

This note is the protocol both implementations follow: the Python reference
in [compare_py](compare_py) and the C port in
[fixed_rate_sender](fixed_rate_sender).  The tests in section 7 check the two
against each other, byte for byte.

The design rests on two decisions:

- **Each direction has its own key exchange, driven by that direction's
  receiver.**  Nothing has to be agreed between the two ends; an end that
  holds no key from its peer simply sends decoys until one arrives.
- **The sender's packet counter is persisted across restarts.**  The
  counter alone orders everything: replay protection, the current era, and
  the position of every row.  There are no sessions and no negotiated
  epochs.

Sections 1 to 5 bind both implementations.  Section 6 binds the C port only.

Contents: 1 Wire format · 2 Keys · 3 Key frames · 4 The two ends ·
5 Restarts, loss and recovery · 6 The C peer · 7 Tests · 8 Decisions

---

## 1. Wire format

```
packet = HEADER(32) || ChaCha20-Poly1305(symbol) || tag(16)       fixed size: 1024 forward, 256 backward
HEADER = version(1) = 9 || reserved(3) = 0 || run_id(16) || counter(8 BE) || reserved(4) = 0
symbol = length(2 BE) || type(1) || body || zero pad               type 0 app, 1 key, 2 dummy
```

- `version`: the wire version, 9.  A receiver rejects any other value before
  any key work.  The key-derivation labels (section 2) carry the same number,
  so a key of one wire version can never equal a key of another.
- `run_id`: 16 random bytes drawn once per start of the sender.  It is mixed
  into every key (section 2) so that a rolled-back counter file (5.1) can
  only cause a lock-out, never nonce reuse.  It carries no order and hides
  nothing, so it travels in the clear.
- `counter`: one per packet, never repeated by this sender across restarts
  (5.1).  It is the AEAD nonce, `0^4 || counter`, and everything else is a
  function of it:

```
block  b = counter / m          index i = counter mod m          era g = b / era_blocks
key row:   i <  key_rows        data row:  key_rows <= i < k      repair: i >= k
```

- The reserved bytes must be zero.  A receiver rejects a wrong version or a
  non-zero reserved byte before any key work.
- Associated data: the 32-byte header.  The header is 32 bytes so that the
  ciphertext starts on a 16-byte boundary.

`m`, `k`, `r`, `era_blocks` and `key_rows` are per-channel presets known to
both ends (3.1).

---

## 2. Keys

All derivations are HKDF-SHA256 with one 32-byte output, written
`HKDF(salt, ikm, info)`, or plain SHA-256.

```
psk       = HKDF(salt = none,    ikm = share_a || share_b, "udp-link/v9 psk")  long-term, from two shares
static_ss = X25519(own identity secret, peer identity public)                 long-term
root      = HKDF(salt = run_id,  ikm = psk || static_ss, "udp-link/v9 root")  one per sender run
K0        = HKDF(salt = ZERO32,  ikm = root,             "udp-link/v9 packet key")   the run's key-row key
K_g       = HKDF(salt = ss_g,    ikm = root,             "udp-link/v9 packet key")   the era key for era g
```

The receiver of a channel derives `root` and `K0` from the sender's
`run_id` once per run (5.3).

**Long-term secrets.**  Each end holds its own X25519 identity secret, the
peer's identity public key, and the PSK as **two 32-byte shares kept in two
places** (a key file and a share file, or a file and a hardware token):
`psk` is derived from both, so one leaked location gives nothing.  Both
implementations load these from files (`--key-file`, `--psk-share-file`;
`secure_link.py --keygen` makes a set).  Deriving every key from one
passphrase (`--secret`) is a testing mode: one phrase then gives the PSK and
both identities, and can be guessed offline from one recorded packet, so it
is reported at start-up and must not be used in production.

**Era secret.**  The receiver of a channel publishes, every era of its own,
an ephemeral public key `EK(j)`; the sender encapsulates to the newest one
it holds:

| Mode | `EK(j)` | `CT` | `ss` |
|---|---|---|---|
| classical | X25519 public key, 32 bytes | sender's fresh X25519 public key, 32 bytes | `SHA-256("udp-link/v9 era secret" ‖ ee ‖ es ‖ se)` |
| quantum-safe (hybrid) | X25519 public key ‖ ML-KEM-768 ek, 32 + 1184 = 1216 bytes | fresh X25519 public key ‖ ML-KEM ciphertext, 32 + 1088 = 1120 bytes | `SHA-256("udp-link/v9 era secret" ‖ ee ‖ es ‖ se ‖ kem_ss)` |

The three X25519 terms, written as the sender computes them (the receiver
computes the same values from its own secrets), bind the era to both ends'
identities:

| Term | Sender | Receiver | What it provides |
|---|---|---|---|
| `ee` | X25519(fresh secret, `EK`) | X25519(`dk_j`, fresh public) | forward secrecy: both halves are wiped |
| `es` | X25519(fresh secret, receiver identity public) | X25519(own identity secret, fresh public) | only the real receiver can open the era: an attacker who substitutes an `EK` of their own still lacks the receiver's identity secret |
| `se` | X25519(sender identity secret, `EK`) | X25519(`dk_j`, sender identity public) | only the real sender can make the era: an attacker holding the receiver's long-term keys (and so `K0`) still cannot forge a `CT` the receiver derives the same key from |

A zero result in any term (a low-order point as `EK`, as the fresh key, or
as an identity) is rejected and no `CT` or key is produced from it.
`kem_ss` is the ML-KEM shared secret.  The sender wipes its fresh secret as
soon as `ss` is computed.  Against a quantum attacker the `es` and `se`
terms add nothing (5.6); the ML-KEM term carries the quantum property.

**Which key opens which packet** is decided by position and era alone:

| Row | Key |
|---|---|
| key row | `K0` |
| data row or repair, era `g` | `K_g` if the receiver holds it, else `K0` |

A sender that holds no peer `EK` when it prepares an era seals that era's
rows under `K0` (section 4); so the receiver's rule above is exact.

**No application data under `K0`.**  `K0` follows from the PSK and the
identity keys alone, with no forward secrecy and no contribution the
holder of one end's long-term keys could lack.  So a sender puts only
decoys (`T_DUMMY`) in the data rows of an era sealed under `K0`, and a
receiver delivers application data only from data rows of an era whose
`K_g` it holds, never from a key row.  Data fed during a run's first eras
waits in the stream until the first era key is in place (about two seconds
at a start, 5.4).

**Identities are X25519 in both modes.**  No static ML-KEM key is needed:
the hybrid era secret alone gives the stated quantum property (5.6).

---

## 3. Key frames

### 3.1 Fixed key rows

Rows `0 .. key_rows - 1` of every block carry key frames, always, sealed
under `K0`.  Data rows and repairs follow.

| Channel | k | era_blocks | `key_rows`, classical | `key_rows`, quantum-safe |
|---|---|---|---|---|
| forward, 1,024-byte packets, 2,000 pps | 16 | 90 (0.99 s) | 1 | 1 |
| backward, 256-byte packets, 500 pps | 8 | 40 (0.96 s) | 1 | 2 |

An era must have room for two full carousel passes: `era_blocks × key_rows
≥ 2 × cycle` (3.3), which both implementations check at start-up.

Why the rows are reserved rather than borrowed when needed, and what it
costs, is in 5.5.

### 3.2 Two frame kinds

Fragment format (`KF`): `kind(1) || num(8 BE) || idx(1) || total(1) || slice`, an
11-byte header, with `frag_per_symbol` = payload − 14: 962 forward, 194
backward.  `num` is 64-bit like the counter, since it names an era.

| kind | num | body | sent by | meaning |
|---|---|---|---|---|
| `K_EK = 1` | `j` | `EK(j)` | the receiver of a channel, on the channel it sends | "encapsulate to this key"; `j` is the sender's own era number at the time it made the key |
| `K_CT = 2` | `g` | `j(8 BE) || CT` | the sender of a channel | "era `g` of my data is under the secret this ciphertext carries, made for your key `j`" |

Fragments per object:

| | forward (fps 962) | backward (fps 194) |
|---|---|---|
| `EK`, classical / quantum-safe | 1 / 2 | 1 / 7 |
| `CT`, classical / quantum-safe | 1 / 2 | 1 / 6 |

### 3.3 The carousel

During era `g` the key rows cycle, without end, through the fragments of

```
EK(g),  CT(g),  CT(g+1)          (each only if it exists)
```

`EK(g)` is this end's current key for the channel it receives.  `CT(g)` is
the key the current era's data is under, so a receiver that joins or
recovers mid-era can read the rest of it.  `CT(g+1)` is the next era's,
announced a whole era ahead.  The set is fixed at the first block of the
era and the cycle restarts there.

Cycle lengths and repeats per era:

| | cycle, fragments | blocks per cycle | repeats per era |
|---|---|---|---|
| forward, classical, 1 key row | 3 | 3 | 30 |
| forward, quantum-safe, 1 key row | 6 | 6 | 15 |
| backward, classical, 1 key row | 3 | 3 | 13 |
| backward, quantum-safe, 2 key rows | 19 | 9.5 | 4 |

---

## 4. The two ends

Each end sends one channel and receives the other.  Its clock is its own
packet counter; its era number `g` is that of the channel it sends.  All
scheduled work happens at the first block of an era, and nothing else is
scheduled.

### 4.1 At the first block of each own era `g`

1. **For the channel it receives:** generate a fresh key pair `(EK(g), dk_g)`
   and keep `dk` for the last `KEEP_DK = 3` own eras; older ones are wiped.
2. **For the channel it sends:** if a peer `EK(j)` is held, encapsulate to
   the newest one: `(CT, ss)`; set `K_{g+1} = HKDF(ss, root, ...)` and
   `CT(g+1) = j(8 BE) || CT`.  If none is held, era `g+1` will be under `K0`.
3. Data rows and repairs of era `g` are sealed under `K_g`, prepared one
   era ago, or `K0` if it was not; under `K0` the data rows carry decoys
   only (section 2).  `K_{g-1}` is wiped.  A peer `EK` that has not been
   heard again (the carousel repeats it) for `KEEP_DK - 1` own eras is
   dropped before step 2, because the peer has likely wiped its `dk`: the
   era then stays under `K0` and its data waits, rather than being sealed
   under a key the peer cannot open (an outage of the reverse channel).
4. The carousel set for era `g` is fixed (3.3).

The cost is one key generation and one encapsulation per era, about a
second, never on the paced thread (section 6).

**Era lengths and `KEEP_DK`.**  A `CT` names a `dk_j` its receiver still
holds only if it arrives within `KEEP_DK - 1` of the receiver's own eras
after `EK(j)` was published.  The encapsulating end uses the newest `EK` it
holds at its era start, so the age of `j` at that moment is at most one of
the receiver's eras plus the carousel latency of the `EK`, and the `CT`
then needs one carousel cycle of the other channel to arrive.  A
configuration must therefore satisfy, for each end,
`(KEEP_DK - 1) × own_era_s > own_era_s + carousel_s(send) + carousel_s(receive)`,
with room for jitter; the default eras of about a second against carousels
of at most a quarter of a second satisfy it several times over.  The C
engine also prepares an era only `PREPARE_AHEAD_BLOCKS` before its
boundary (6.3), so the `EK` it encapsulates to is as fresh as the Python's.

### 4.2 On every received packet

1. Size, version, reserved bytes.
2. `run_id` equal to the current peer run: a packet whose block is below
   the reorder window's next block is late and dropped; otherwise proceed.
   `run_id` different: see 5.3.
3. Choose the key by position and era (section 2); open; a failure is
   counted and the packet dropped.
4. `high_counter = max(high_counter, counter)`; and when a block is
   delivered (step 5), `high_counter = max(high_counter, last counter of
   that block)`: a delivered block spends all of its counters, including
   repairs that arrive after delivery and are never authenticated, so none
   of them can be replayed into a restarted receiver.
5. Place the symbol in the reorder window; deliver blocks in order,
   delivering application data only from data rows of an era whose `K_g`
   is held (section 2).  A delivered or opened key row is fed to the
   reassembler:
   - `EK(j)` complete, `j` above the newest held, or from a new run of the
     peer (whose numbers may be lower), or a repeat of the one held (which
     marks it as still current): hold it for the sending side (the one
     object that crosses between the two directions, 6.2).
   - `CT(g', j)` complete: if `dk_j` is held, `ss = decaps`, `K_{g'}` is
     stored in a table of four eras (`g'` mod 4); otherwise dropped.

### 4.3 State per end

| | For the channel it sends | For the channel it receives |
|---|---|---|
| long-term | `psk` (two shares), identity secret, peer identity public, counter file | `psk` (two shares), identity secret, peer identity public, high-water file |
| per run | `run_id`, `root`, `K0`, counter | peer `run_id`, peer `root`, peer `K0`, `high_counter` |
| per era | `K_g`, `K_{g+1}`, `CT(g)`, `CT(g+1)`, newest peer `EK(j)` | `dk` for 3 own eras, `K` for 4 peer eras, reassembly slots |

That is the whole key schedule.

---

## 5. Restarts, loss and recovery

### 5.1 The persisted counter

The sender's counter must never repeat across restarts.  The sender keeps a
file, `--counter-file`, holding one 8-byte big-endian value: the first
counter it has **not** yet promised not to use.

- At start: read `N` (0 if the file is absent), set the counter to the
  first era boundary at or above `N` (a multiple of `m × era_blocks`, so
  every era of a run is whole and its first packet is a key row), write
  `N + RESERVE`, `fsync`, rename over the old file.  Only then send.
- During the run, on the main thread, when the counter passes the written
  value minus `RESERVE / 2`, write the written value plus `RESERVE` the same
  way.
- `RESERVE = 2^22` (about 35 minutes at 2,000 pps).  A restart therefore
  skips at most that many counters; the receiver sees a jump (5.3).

The write is a temporary file renamed into place, so a crash leaves the old
value or the new one.  An unreadable or malformed file is a start-up error.
Without `--counter-file` the sender starts from the wall clock in
nanoseconds since 1970, which outruns any packet rate, so a restart always
starts above the previous run's counters; that is a testing mode, like
`--secret`, and is reported.

**Rollback.**  If the file is restored to an older value, the sender reuses
counters.  Because `run_id` is fresh, the keys are fresh too, so no nonce
is reused under any key.  The receiver rejects the reused counters (5.3)
until they pass its high-water mark: a lock-out, reported by the stall
alarm, cleared by resetting the receiver's high-water file.  A hardware
monotonic counter, such as a TPM NV counter, cannot be rolled back and could
supply `N` instead of the file; this note does not assume one.

The receiver persists `high_counter` to `--high-water-file` on each adoption
(5.3), once per era, and at a clean stop, the same way.  A crash can
therefore lose up to one era of the mark; the packets of that era of the
old peer run could then be accepted once more by a restarted receiver (they
authenticate, and the run would be re-adopted) until the current run's
counters pass them, which the next genuine packet does.  The window is one
era of already-delivered data, repeated, never anything new.

### 5.2 Loss

- **A lost key row** is repaired by the block's FEC like any source symbol,
  while the receiver holds that era's key (repairs are under `K_g`).
- **A lost carousel cycle** costs one cycle of delay; `CT(g+1)` is repeated
  4 to 30 times per era (3.3).
- **An outage longer than an era**: the receiver lacks `K_{g+1}`.  During
  era `g+1` the carousel still carries `CT(g+1)`, so the first complete copy
  after the outage unlocks the rest of the era.  Until then, data and
  repairs of that era are dropped, counted `not_ready`.
- **A receiver lacking the era key cannot repair key rows**, because the
  repairs are under that key.  It then depends on the carousel's repeats.
  An on-path attacker who drops exactly the key rows, at public positions,
  can therefore hold a receiver that lacks the era key out indefinitely at
  a cost of one or two packets per block; a receiver that holds the key is
  unaffected, since FEC repairs the rows.  This is a denial of service, not
  a disclosure, and the stall alarm (5.6) reports it.  Hardening, if
  wanted later: draw the key-row positions per block from `K0` and the block
  number, so an attacker without `K0` cannot tell them apart.  It is a few
  lines on each side and does not change this note otherwise.

### 5.3 A new run of the peer

A packet whose `run_id` differs from the current peer run:

1. `counter <= high_counter`: dropped, no key work.  This is every replay of
   a recorded earlier run, since counters only grow.
2. Otherwise, within the trial budget: derive `root'` and `K0'` from the
   new `run_id` and open the packet under `K0'`.  Key rows are always under
   `K0`, and so are the data rows of a run's first era (4.1), so both kinds
   are worth a trial; each kind has its own budget of **one trial per `m`
   received packets of any kind**.  A lost key row therefore cannot delay a
   new run's adoption, and a run already past its first era (a receiver
   that restarted) is adopted at the next key row that gets through.  Over
   budget or failed: dropped, counted `untried` or `rejected`.
3. Authenticated: adopt.  Replace peer `run_id`, `root`, `K0`; clear the
   `K` table; reset the reorder window at this block; set and persist
   `high_counter`.  **Own `dk`s are kept**: they belong to this end's
   receive direction and are independent of the peer's run.

A made-up `run_id` with a high counter costs the receiver at most two
trials per `m` received packets, so a flood of them costs no more than a
flood of bad tags.  A genuine new run sends a packet every tick and is
adopted within one block.

A counter jump within the same run (a reserve skip, 5.1, or a long outage)
that lands more than `REJOIN_BLOCKS` beyond the window resets the window at
the new block and is counted `rejoin`, not as that many lost blocks.

### 5.4 Worked cases

Eras are about a second on both channels.  "Forward" is external to
enclave.

**The external restarts.**  New `run_id`, counter skipped ahead.
- Forward: the enclave adopts the new run within a block.  Era 0 of the run
  is under `K0'`.  The external receives the enclave's `EK` from the
  backward carousel within a cycle, so at its era 1 start it prepares
  `CT(2)`; forward data is under a fresh era key from era 2, about 2 s.
- Backward: the enclave's current `CT(g, j)` names an external `dk_j` that
  no longer exists, so the external cannot open backward data.  The
  external publishes `EK(0')` at once; the enclave receives it within a
  cycle and uses it at its next era start; the external opens backward data
  from the era after that.  Backward loss: one to two eras.  Backward key
  rows are readable throughout, because the enclave's run did not change.

**The enclave restarts.**  Symmetric: forward loses one to two eras while
the external picks up the enclave's new `EK`; backward is under `K0'` for
two eras, then ratchets.  The enclave re-derives the external's `root`
from the unchanged `run_id` on the first packet (one trial).

**Both restart.**  Both of the above; everything is fresh within two eras.

**An outage of a few seconds, no restart.**  Each side missed some `CT`s
and `EK`s.  The carousel is still repeating them, so each side regains the
current era key within a cycle and the next era within an era.  Nothing is
reset.

**A rolled-back counter file.**  Lock-out until the counter passes the
receiver's high-water mark; see 5.1.

### 5.5 Why the key rows are reserved

A channel sends a fixed number of packets a second and only `k` of every
`m` carry the stream.  A key row is one of those `k` that carries no data.
The rows are reserved in every block, whether or not a key object is
waiting, so throughput drops by `key_rows / k` for good.

The reservation is what keeps the two directions apart.  If rows were
borrowed only when a key object was waiting, the number of data rows in a
block would depend on when the peer's `EK` arrived on the other channel.
With the rows fixed, received traffic changes only the encrypted contents of
fixed-size rows at fixed positions, never the sender's work per tick, the
shape of a block, or when a packet leaves.

Goodput at the default rates:

| Channel | Mode | `key_rows` | Goodput |
|---|---|---|---|
| forward | either | 1 of 16 | 10.6 Mbit/s |
| backward | classical | 1 of 8 | 0.48 Mbit/s |
| backward | quantum-safe | 2 of 8 | 0.41 Mbit/s |

The backward channel is the exfiltration bound, so less goodput there is no
loss to security.

### 5.6 Security properties

| Property | How the protocol provides it |
|---|---|
| Confidentiality, integrity | ChaCha20-Poly1305 on every packet, header authenticated |
| Traffic analysis | fixed size and rate, decoys.  Key rows are at public positions, but they are always present and encrypted, so their positions reveal nothing |
| Loss repair | FEC |
| Forward secrecy | `K_g` needs the receiver's `dk_j`, wiped after three eras, and the sender's fresh encapsulation secret, wiped at once.  Compromising an end exposes at most about three seconds of its received traffic |
| Post-compromise security | the era after the compromise ends uses a fresh key pair and fresh encapsulation randomness |
| Replay within a run | the reorder window |
| Replay across runs | counters never repeat (5.1) and the receiver drops `counter <= high_counter` before any key work (5.3) |
| A replayed packet resetting the exchange | impossible: there is no reset to trigger; adoption needs a higher counter and authentication |
| Receiver CPU under junk | a compare and one AEAD check per packet; one trial per `m` packets per kind of row for new run ids |
| Harvest now, decrypt later with a quantum computer and a leaked PSK | each era's secret includes an ML-KEM-768 encapsulation to an ephemeral key; the PSK and X25519 contribute nothing the attacker needs to lack |
| A leaked PSK | the PSK is two shares in two places; one leaked location gives no PSK.  With the whole PSK, an attacker still needs an identity secret for `K0` (classical), and every era key needs the ML-KEM secret |
| Stolen long-term keys of one end, used to pose as the other | the era secret's `se` term needs the sender's identity secret and its `es` term the receiver's: the thief can start a run the victim adopts (a denial of service) but cannot make an era key the victim derives, and no data is carried under `K0`, so nothing is read or injected.  Classical only: a quantum attacker recovers the X25519 terms |
| Application data under `K0` | none: decoys only, and a receiver never delivers data from a `K0` row |
| Key frames singled out | targetable but FEC-protected while the era key is held; see 5.2 for the recovery case |
| Coupling between the two directions | one object, the peer's newest `EK`, read by the sending side once per era (section 6) |

**The quantum attacker, precisely.**  Against a quantum computer the
X25519 terms of every derivation fall: `static_ss` from the identity public
keys (once, offline), `ee`, `es` and `se` from the public values in the
key rows.  What stands is the symmetric material (the PSK's shares, `K0` as
long as the PSK is whole, the AEAD) and the ML-KEM term of each era secret.
So in quantum-safe mode:

- **Passive recording, with or without the PSK:** covered.  Era keys need
  the ML-KEM shared secret, which needs the receiver's ephemeral `dk`.
- **Active rewriting with a leaked PSK (the whole PSK, both shares):** not
  covered.  `K0` then follows, and an attacker on the path can substitute an
  `EK` in the key rows and read later eras, or forge `CT`s.  The split PSK
  is the defence: one leaked location is not enough.  If both shares are
  assumed lost, only static ML-KEM identities mixed into each era secret
  would restore the property, at about 1,100 bytes more per key object per
  era; this is a decided trade-off (section 8), not an oversight.
- **Stolen long-term keys of one end:** the `se`/`es` binding is X25519
  and falls to a quantum attacker; posing as the other end is then possible.
  Post-quantum authentication (ML-DSA signatures or static ML-KEM) is the
  only remedy and is outside this protocol.

**Bootstrap window and the stall alarm.**  The first era of a run, and any
era prepared without a peer `EK`, is under `K0`: PSK and X25519 identities
only, no forward secrecy.  At a restart that is about two seconds (5.4).
No application data travels in it: the sender holds its stream back and
sends decoys until the first era key is in place (section 2).  The receiver
counts consecutive eras under `K0` or without a key and raises a stall
alarm past `stall_eras = 3`.

The condition is evaluated on **every received datagram**, whatever becomes
of it (authenticated, under `K0`, rejected, of another run), and when the
socket is idle, so a flood of packets that never authenticate, such as a
rolled-back counter file locking the peer out (5.1) or junk at line rate,
cannot suppress it.  The Python measures the eras in time; the C receiver,
which has no clock in its data path, measures them in packets received
(`era_blocks × m` per era at the peer's fixed rate) and, for data of the
current run that is not under an era key, in era numbers.  One alarm is
raised per `stall_eras` while the stall lasts, in every build: it says
nothing about the traffic's content.  A peer that falls completely silent
is reported by the Python's idle check; the C receiver reports it only once
packets arrive again (silence is a link failure, visible elsewhere).

---

## 6. The C peer

Normative for the C port.  One `cdslink` process is one end of the link
and owns both directions (`--role`, `--listen`, `--dest`, `--pps`).

### 6.1 Three parts, no shared lock

| Part | Runs on | Does |
|---|---|---|
| transmit | its own core, real-time priority | builds blocks, fills key rows from the era snapshot, seals and sends one packet per tick |
| receive | another core | header checks, key choice by position and era, open, reorder window, delivery, reassembly of key frames |
| engine | the main thread | key-pair generation, encapsulation, decapsulation, HKDF; the counter and high-water files; the only owner of secrets other than packet keys |

### 6.2 Mailboxes

Single-producer, single-consumer, lock-free, fixed-size slots (`ring.h`,
built like the byte stream of `stream.c`).

| From, to | Content | Read when |
|---|---|---|
| receive, engine | a completed `EK` or `CT` (kind, num, up to 1,216 bytes), tagged with the peer run it arrived under and that run's `root` | the engine polls |
| engine, transmit | the era snapshot: `K_g`, `K_{g+1}`, the carousel set (`EK(g)`, `CT(g)`, `CT(g+1)`), the era it is for | once, at the first block of an era |
| engine, receive | one era key at a time (the peer run, the era, `K_g`); the receive thread keeps the table of four eras itself and derives the peer's `K0` itself (5.3) | between packets, lock-free |

The transmit snapshot is triple-buffered: the engine fills a buffer that
is neither published nor being read and publishes its index atomically;
transmit takes the latest index at an era start and keeps it for the era.
Neither side ever waits.  Every slot is its maximum size.

### 6.3 Rules

- Transmit never takes a lock, never waits, never calls the operating
  system except the clock and `send()`, and never runs X25519, ML-KEM or
  HKDF.
- Receive never writes anything transmit reads; only the engine does.
- All randomness and key generation live in the engine, so no software
  outside the trusted process chooses ephemeral keys.
- The engine prepares era `g+1` a few blocks (`PREPARE_AHEAD_BLOCKS`)
  before era `g` ends: late enough that the encapsulation is made to a fresh
  peer `EK` (4.1, "Era lengths and `KEEP_DK`"), early enough that the
  snapshot is published before transmit needs it.  If it is not, transmit
  uses the key the previous snapshot already prepared for this era (`K_{g+1}`
  is in snapshot `g` as `next_key`) and keeps repeating the previous
  carousel; the era is counted `snapshot_late`.  If the engine has fallen
  behind, it catches up in order.
- In the FPGA target the three parts are blocks joined by one-way internal
  links that run at a fixed rate with dummy messages.

---

## 7. Tests

| Test | Checks |
|---|---|
| unit `exchange` (C), `TestExchange` (Python) | both modes: `EK`/`CT`/`ss` against shared vectors made with fixed identities; a low-order point (as `EK`, `CT` or identity) gives nothing; a corrupted `CT` gives another secret; the identity binding: a `CT` made without the sender's identity, or an `EK` substituted without the receiver's, yields the victim a different secret |
| unit `session` (C), `TestKeyDerivation` (Python) | key files and the PSK from two shares against shared vectors; a wrong role, a short share, a low-order peer key or a missing file is refused and leaves nothing behind |
| unit `era` (C), `TestEraSchedule` (Python) | the schedule of 4.1 from two engines: a run with no peer `EK` stays under `K0`; the two ends agree on `K_g`; `KEEP_DK`; the carousel sets; a skipped era falls back to `K0`; a peer `EK` not heard for `KEEP_DK - 1` eras is dropped; a new peer run's `EK` is taken whatever its number |
| unit `keyframe`, `wire`, `block`, `stream`, `ring`, `persist` (C) | fragments and a sealed packet byte for byte against the Python; the SPSC mailboxes and the snapshot box under two threads; the counter files |
| `TestPeerReceiving`, `TestPeerLossAndAlarms`, `TestCounterFiles` (Python) | 5.3 step by step: lower counter dropped without key work, the two trial budgets, adoption, `dk`s kept, `rejoin`; FEC-rebuilt key rows reach the reassembler; stall alarm; the high-water mark advances over delivered blocks and persists |
| end-to-end `test_end_to_end_both_channels` (C) | two real peers, both channels, both modes, five eras: the relay opens every data row under `K0` and sees them all leave it from era 2 on |
| end-to-end `test_old_run_is_not_replayed`, `test_persisted_counters_survive_restarts` (C) | a restarted sender's old run replayed into the new one is dropped below the high-water mark, with and without a restart of the receiver and the counter files |
| end-to-end `test_unknown_run_costs_no_more_than_a_bad_tag` (C) | the receiving peer's CPU time per made-up run id against per bad tag |
| end-to-end adversary, loss, timing (C) | an adversarial relay (drop, tamper, duplicate, reorder, replay, forge, junk, made-up run ids); `r` and `r + 1` losses; the Welch test of departure times |
| end-to-end `test_wrong_passphrase_delivers_nothing` (C) | with no era key possible, the sender never puts its data on the wire and the receiver writes nothing |
| threat suite `link_tests.py` (Python) | 23 scenarios per mode, including key rows destroyed with and without the era key, recording now and decrypting later, a peer break-in, a peer restart, the holder of one end's identity key and the PSK failing to key or inject into the other end, and a live attack on both directions |
| interop | C peer against Python peer, both modes, both directions |

## 8. Decisions

Decided:

- Counters are persisted in a file (5.1); a hardware counter is a possible
  later hardening.
- Classical mode is kept alongside quantum-safe mode.
- Identities are X25519 only; there are no static ML-KEM identities (5.6).
  The active quantum attacker who also holds the whole PSK is out of scope;
  the defence against a PSK leak is the split into two shares (section 2),
  not static keys, whose cost on the backward channel (about 1,100 bytes
  more per key object per era, a third key row) was judged too high.
- The era secret binds both identities with the `es` and `se` terms
  (section 2), so stolen long-term keys of one end do not let their holder
  pose as the other end, classically.  No application data travels under
  `K0`.
- Production keys come from files, with the PSK split into two shares kept
  apart; the passphrase mode is for tests.

Open:

- `key_rows` on the backward channel in quantum-safe mode: 2 (present,
  0.41 Mbit/s, 4 repeats of each object per era) or 3 (0.34 Mbit/s, 6
  repeats).
- Whether to include the key-row position hardening of 5.2.
