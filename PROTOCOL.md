# The CDS (cross-domain solution) link protocol

This is the protocol of the link, implemented in [Python](secure_cds_py) and in [C](secure_cds_C/fixed_rate_sender).  The tests in [section 7] check the two against each other, byte for byte.

The link joins two ends, the *external* and the *enclave*, with one channel in each direction.  On each channel, packets of a fixed size leave at a fixed rate, every one encrypted and authenticated.  When there is no application data, or none that may be sent yet, decoys take its place.

The design rests on two decisions:

- **Each direction has its own key exchange, driven by its receiver.**  Nothing has to be agreed between the two ends; an end with no key from its peer sends decoys until one arrives.
- **The sender's packet counter survives restarts.**  The counter alone orders everything: replay protection, the current era, and each packet's role.  There are no sessions to negotiate.

---

## Contents

Sections 1 to 5 apply to both implementations; section 6 to the C one only.

- [Terms](#terms)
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

---

## Terms

- **Channel**: one direction of the link.  *Forward* is external → enclave (1,024-byte packets, 2,000 a second); *backward* is the reverse (256 bytes, 500 a second).  Each end sends one channel and receives the other.
- **Run**: one start of a sender, until it stops, named by a random `run_id`.
- **Block**: `block_size` consecutive packets protected together by an erasure code: `source_rows` packets carry content and `repair_rows` carry Reed–Solomon repairs, so any `source_rows` packets of the block are enough to rebuild it.  In the code, `block_size`, `source_rows` and `repair_rows` are named `m`, `k` and `r`.
- **Row**: a packet's position in its block.  The first `key_rows` rows are *key rows* (key material); the other source rows are *data rows* (application data, or *decoys* when there is none or it may not be sent); then come the *repairs*.
- **Era**: `era_blocks` blocks, about a second.  Data keys change every era.
- **Seal**, **open**: to seal a packet under a key is to encrypt its payload and authenticate the packet, header included, with that key; to open it is to check the tag and decrypt the payload ([section 1]).
- **`K0`**, **era key**: `K0` seals the key rows for a whole run; an era key seals one era's data rows and repairs.
- **`EK`**, **`CT`**: the receiver's public key for one era, and the sender's reply to it.  Together they give both ends the next era key ([2.3]).
- **Carousel**: the key rows' endless cycle through the current `EK` and `CT`s ([3.3]).
- **Stall alarm**: raised by a receiver that goes `STALL_ERAS` = 3 eras without a usable era key ([5.6]).  The *silence alarm* is the same alarm, raised when nothing arrives at all.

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
- the pre-shared key (PSK), as **two 32-byte shares kept in different places** (a key file and a share file, or a file and a hardware token), so one leaked location gives nothing;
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
   - Only a newly completed `EK` counts as arriving; carousel repeats do not.
   - Both ends' eras last about the same time ([3.1]) and each publishes a new `EK` every era, so this fires only when the reverse channel stops delivering.
   - A held `EK` is also dropped when the peer starts a new run ([5.3]), and replaced by any `EK` of a newer run.
4. **The next era's key, for the channel it sends.**  If a peer `EK` is held, reply to it ([2.3]), making the next era's key and its `CT`.  If not, the next era will be under `K0`.
5. **The carousel** for this era is fixed ([3.3]).

If the C snapshot is late, the transmit thread uses the next-era key the previous snapshot already carried, keeps repeating the previous carousel, and counts the era `snapshot_late` ([6.3]).

Cost per end per era, never on the paced thread ([section 6]): classically two X25519 key pairs and six X25519 operations (three to reply, three to recompute the peer's); quantum-safe mode adds one ML-KEM key generation, three encapsulations and three decapsulations.

**Era lengths and `KEEP_DK`.**  A receiver can use a `CT` only while it still holds the `EK` secret it answers: within `KEEP_DK` − 1 of its eras after publishing that `EK`.  When the sender replies, the `EK` is at most one era plus one carousel cycle old, and the `CT` needs one more cycle to arrive.  So, for each end, with room for jitter:

```
(KEEP_DK − 1) × era length  >  era length + carousel cycle (sent) + carousel cycle (received)
```

- The default eras of about a second leave at least 0.4 s to spare: carousel cycles take 33 / 72 ms (forward / backward) in classical mode and 99 / 432 ms in quantum-safe mode ([`formal/`](secure_cds_C/formal), `Params.keep_dk_margin`, `carousel_lengths`).
- Raising a rate only shortens its carousel, since eras keep their length ([3.1]): the inequality holds in both modes from 400 to 50,000 forward and 250 to 4,000 backward packets a second (`Params.keep_dk_forward_rates`, `keep_dk_backward_rates`).
- Lowering a rate can break it: at 250 forward or 200 backward packets a second the quantum-safe carousel is too slow (`keep_dk_slow_fails`), and such a channel needs longer eras.

### 4.2 On every received packet

1. Check size, version and reserved bytes.
2. Check the `run_id`:
   - If it is the current peer run's, drop the packet if its block is older than the reorder window.
   - If it is this end's own `run_id`, drop it (counted `own_run`): both ends derive the same `K0` from a run id, so one of its own packets reflected back would otherwise open and be adopted as a new peer run.
   - If it is any other `run_id`, see [5.3].
3. Choose the key by position and era ([2.4]) and decrypt; on failure, count and drop.
4. Raise `high_counter`, the high-water mark, to this counter.  When a block is delivered (step 5), raise it to the block's last counter: delivery uses up all of a block's counters, including late repairs that are never authenticated, so none can be replayed into a restarted receiver.
5. Place the payload in the reorder window, noting which key opened it, and deliver blocks in order.
   - **A packet far enough ahead to push the window forward** pushes out only incomplete blocks: a block that already holds `source_rows` packets is delivered first ([`formal/`](secure_cds_C/formal), `Window.insert_never_evicts_complete`).
   - **Application data** is delivered only from a block whose data rows and repairs all opened under the era key ([2.5]).  This is decided per packet as it arrives, not when the block is delivered: a holder of `K0` who forges a block's rows under `K0`, then lets the era key arrive before delivery, gains nothing.
   - **Key rows** go to reassembly:
     - A completed `EK`, newer than the one held or from a new peer run (whose numbers may be lower): keep it for the sending side (the only thing that crosses between the two directions, [6.2]), noting the era it arrived in ([4.1] step 3).  Repeats of a completed object are ignored, so they do not refresh it.
     - A completed `CT` whose `EK` secret is still held: recompute `era_secret` and store the era key in a table of four eras (indexed by era mod 4).  Otherwise drop it.
6. Every authenticated packet of the current run, whatever key opened it, also wipes the stored era keys at least `KEEP_ERAS` = 4 eras older than its own.  Era keys thus age by the peer's counter, so neither an outage of the reverse channel nor a fall back to `K0` keeps them alive.  If nothing arrives at all for `STALL_ERAS` eras, the silence alarm ([5.6]) wipes them all; the carousel brings the current era's `CT` again when traffic resumes.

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

- At start: read the value (0 if there is no file), move the counter to the first era boundary at or above it (so every era of a run is whole and starts with a key row), store the value plus `RESERVE`, and only then send.
- During the run, when the counter comes within `RESERVE` / 2 of the stored value, the main thread stores the stored value plus `RESERVE`.
- `RESERVE` = 2^22 counters, about 35 minutes at 2,000 packets a second.  A restart therefore skips at most that many; the receiver sees a jump ([5.3]).
- Each write goes to a temporary file that is flushed (`fsync`) and renamed into place, so a crash leaves the old value or the new one.  The directory is then flushed so the rename survives a power loss.  A filesystem that cannot flush a directory is not an error, but on one a power loss soon after a write can bring back the old value: a rollback (below).
- An unreadable or malformed file stops start-up.
- Without `--counter-file` the counter starts from the wall clock in nanoseconds since 1970, which outruns any packet rate, so a restart still starts above the previous run.  That is for tests only, like `--secret`, and is reported.

**Rollback.**  If the file is restored to an older value, the sender reuses counters, but under a new `run_id` and so new keys: no nonce repeats under any key.  The receiver rejects those counters ([5.3]) until they pass its high-water mark: a lock-out, reported by the stall alarm and cleared by resetting the receiver's high-water file.  A hardware counter that cannot be rolled back, such as a TPM (Trusted Platform Module) non-volatile counter, could replace the file; this note does not assume one.

**The high-water mark** (`high_counter`) moves only on authenticated packets, so only a holder of the peer's `K0` (the PSK and an identity key, [5.6]) can move it wrongly.  One forged key row can set it arbitrarily high, and since the mark is saved, the lock-out survives restarts of the receiver.  That is a denial of service by someone who already holds one end's long-term keys; the remedy is to replace the keys and reset the high-water file.

The receiver saves `high_counter` to `--high-water-file` the same way, at three moments: on each new peer run ([5.3]), once per era, and at a clean stop.  A crash can lose up to one era of it.  A restarted receiver could then accept that era of the old run's packets again (they authenticate, and the old run would be adopted again) until the current run's next genuine packet passes them.

Of those packets, only the key rows can be read: the keys that opened their data rows were lost with the old process, and a restarted receiver gets era keys only for later eras.  So no application data is delivered twice, whatever the mark holds ([`formal/`](secure_cds_C/formal), `Replay.data_nodup`); at most one era of key objects is repeated, and superseded as soon as current ones arrive.

### 5.2 Loss

- **A lost key row** is rebuilt from the block's repairs like any row, while the receiver holds that era's key (repairs are sealed under it).
- **A lost carousel cycle** costs one cycle of delay; the next era's `CT` is repeated 2 to 30 times per era ([3.3]).
- **An outage longer than an era** leaves the receiver without the new era's key.  That era's carousel still carries its `CT`, so the first complete copy after the outage unlocks the rest of the era.  Until then the era's data and repairs are dropped, counted `not_ready`.
- **A receiver without the era key cannot rebuild key rows**, since the repairs are under that key; it relies on carousel repeats.  An on-path attacker who drops exactly the key rows (their positions are public) can keep such a receiver out indefinitely, at one or two packets per block; a receiver that holds the key is unaffected.  This is a denial of service, not a disclosure, and the stall alarm ([5.6]) reports it.
  - Possible hardening: choose the key-row positions per block from `K0` and the block number, so an attacker without `K0` cannot find them.  A few lines on each side; nothing else here changes.

### 5.3 A new run of the peer

For a packet whose `run_id` differs from the current peer run's:

1. If `counter` ≤ `high_counter`: drop it, with no key work.  This catches every replay of an earlier run, since counters only grow.
2. Otherwise, if the trial budget allows, derive the new run's `root` and `K0` and try to open the packet with that `K0`.  Key rows are always under `K0`, as are the data rows of a run's first era ([4.1]), so both are worth trying; each kind has its own budget of **one trial per `block_size` packets received**.  So a lost key row cannot delay adoption, and a run already past its first era (as seen by a restarted receiver) is adopted at the next key row that arrives.  Over budget or failed: drop, counted `untried` or `rejected`.
3. If it opens, adopt the run: replace the peer's `run_id`, `root` and `K0`; clear the era-key table; restart the reorder window at this block; set and save `high_counter`.  **Keep this end's own `EK` secrets**: they belong to its receiving side and do not depend on the peer's run.

A made-up `run_id` with a high counter costs at most two trials per `block_size` packets, no more than a flood of bad tags.  A genuine new run sends a packet every tick and is adopted within one block.

Within a run, a counter jump (a reserve skip, [5.1], or a long outage) that lands more than `REJOIN_BLOCKS` beyond the window restarts the window at the new block.  It is counted `rejoin`, not as that many lost blocks.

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

Goodput at the default rates:

| Channel | Mode | Key rows | Goodput |
|---|---|---|---|
| forward | either | 1 of 16 | 10.6 Mbit/s |
| backward | classical | 1 of 8 | 0.48 Mbit/s |
| backward | quantum-safe | 2 of 8 | 0.41 Mbit/s |

The backward channel is the exfiltration bound, so less goodput there costs no security.

### 5.6 Security properties

| Property | How the protocol provides it |
|---|---|
| Confidentiality, integrity | ChaCha20-Poly1305 on every packet, header authenticated |
| Traffic analysis | fixed size and rate, decoys.  Key-row positions are public, but key rows are always present and encrypted, so they reveal nothing |
| Loss repair | the erasure code ([5.2]) |
| Forward secrecy | an era key needs the receiver's `EK` secret (wiped after three eras) and the sender's one-time secret (wiped at once); the receiver's copy of the era key is wiped four eras later by the peer's counter ([4.2]), whatever key later packets open under, or after three eras of silence.  Compromising an end exposes at most about four seconds of the traffic it received |
| Recovery after compromise | once the compromise ends, the next era uses fresh key pairs |
| Replay within a run | the reorder window |
| Replay across runs | counters never repeat ([5.1]), and the receiver drops `counter` ≤ `high_counter` before any key work ([5.3]) |
| A replayed packet resetting the exchange | impossible: there is no reset; adopting a run needs a higher counter and authentication |
| Receiver CPU under junk | one comparison and one decryption check per packet; for unknown run ids, one trial per `block_size` packets per kind of row |
| Recording now, decrypting later with a quantum computer and a leaked PSK | quantum-safe mode: each era secret includes an ML-KEM exchange with a one-time key, and `root` needs the pair secret.  Even with one end's key file as well, recorded traffic stays sealed once the one-time keys are wiped |
| A leaked PSK | it is two shares in two places, and one leaked location gives nothing.  With the whole PSK an attacker still needs one end's key file for `K0`: classically its X25519 identity key; in quantum-safe mode the pair secret, which a quantum computer cannot derive from public values |
| Stolen long-term keys of one end, used to pose as the other | the `es` and `se` terms need the other end's identity key, so the thief cannot; what it can do is below |
| Application data under `K0` | none: decoys only, and a receiver delivers no data from a block in which any data row or repair opened under `K0`, decided per packet as it arrives ([4.2]) |
| Key rows singled out | attackable, but rebuilt from the repairs while the era key is held; see [5.2] for the rest |
| Coupling between the two directions | one object, the peer's newest `EK`, read by the sending side once per era ([section 6]) |
| Other traffic on the same physical link | **not provided by the protocol**, which governs only what a peer sends and accepts.  The deployment must add the three boundary controls below |

**Stolen long-term keys of one end.**  The thief holds `K0`.

- **It can** start a run the victim adopts, and lock the victim out by moving its high-water mark ([5.1]), until the mark is reset.
- **It cannot** make an era key the victim would use, so it reads nothing.
- **It can, however,** alter data in a block rebuilt from repairs, and on an idle link inject data of its choosing: key rows are under `K0` and the decoder uses them, so replacing a key row and dropping a data row shifts the rebuilt data by an amount it chooses ([`formal/`](secure_cds_C/formal), `Delivery.current_rule_unsound`).  When the dropped row is a decoy, whose contents are public, the shift can turn the rebuilt row into any application data it likes, and the receiver delivers it.

This is accepted: the protocol does not defend against a holder of the PSK and an identity key.  In quantum-safe mode the same holds against a quantum attacker, with `kem_es` and `kem_se` in place of `es` and `se`.

**The quantum attacker, precisely.**  A quantum computer breaks every X25519 value: the static secret from the identity public keys (once, offline), and the `ee`, `es` and `se` terms from the public keys in the key rows.  What remains is the symmetric material (the PSK shares, the pair secret, the encryption) and the ML-KEM terms.  So in quantum-safe mode, as classically, **reading, injecting or altering traffic needs the PSK and at least one end's key file**:

- **Passive recording, with or without the PSK, and with or without a key file stolen later:** protected.  Era keys need `kem_ee`, which needs the receiver's one-time secret, wiped within three eras.
- **Active, with the whole PSK but no key file:** protected.  `root` and `K0` need the pair secret, so the attacker can neither open nor forge a key row: no replaced `EK`, no forged `CT`, no run adoption, no lock-out, no altering of rebuilt data.  Even given the key rows' contents, its `EK`s and `CT`s fail on `kem_es` and `kem_se`, which need the ends' static ML-KEM keys.
- **Active, with the PSK and one end's key file:** it can do what that end could.  It holds `K0`, so it can deny service and alter or, on an idle link, inject rebuilt data as above, but `kem_es` and `kem_se` stop it from posing as the *other* end to read or inject.

A stalled or rolled-back link, an attacker dropping packets, and targeted loss of key rows ([5.2]) remain denials of service in both modes; no key protects against an attacker who drops everything.

**The physical channel.**  The protocol limits what the link itself carries: fixed-size packets at a fixed rate, all sealed.  It does not stop other traffic on the same wire:

- Inbound, an outside attacker's packets fail authentication and are never delivered, but their presence, or a pattern of drops, is visible to software in the enclave that watches the interface or the link's counters, and could serve it as a command channel.
- Outbound, malware in the enclave needs no key to leak data: an accomplice on the wire only has to watch.  The malware can send packets of its own beside the link's, or vary what a compromised host still controls about the link's packets: which ticks are missed, when the sender restarts, the cleartext `run_id`, and the counter file's jumps and pauses ([5.1]).  These channels are slow, but real (`timing_channel/` measures channels of this kind).

So the deployment must provide three boundary controls.  **None is implemented, tested or modelled in this repository** ([section 8]):

1. **A single exit through trusted hardware.**  The enclave host has no network interface of its own.  Its only way out is the CDS sender (the FPGA target of [section 6]), behind a physical one-way diode, so nothing else on the host can put a packet on the wire.
2. **A gate that re-times and filters at the boundary.**  It admits only packets of the channel's exact size, addresses and rate, releases them on its own clock, and drops and counts anything else.  Host timing, including missed ticks, then no longer reaches the wire.
3. **An outer authentication tag the gate checks.**  The trusted sender adds a MAC (message authentication code) under a key only it and the gate hold, and the gate forwards only packets with a valid one.  A parallel stream shaped exactly like the link's is then refused, which size and rate checks alone cannot do.

With these, software in the enclave can still influence only the link's own content, up to its goodput ([5.5]), and the few fields the sender takes at start-up.  Drawing `run_id` from the trusted hardware's random source, and alarming on restarts and counter jumps, would close the latter.

**Bootstrap window and the stall alarm.**  A run's first era, and any era prepared without a peer `EK`, is under `K0`: long-term secrets only, no forward secrecy.  At a restart that is about two seconds ([5.4]).  No application data travels in it: the sender holds its stream back and sends decoys until the first era key is ready ([2.5]).  The receiver counts consecutive eras under `K0` or without a key, and raises a stall alarm past `STALL_ERAS` = 3.

The alarm is hard to silence or to fake:

- It is checked on **every received packet**, whatever becomes of it (wrong size or version, authenticated, under `K0`, rejected, another run), **and when nothing arrives**.  So neither a flood that never authenticates (a rolled-back counter file locking the peer out, [5.1], or junk at line rate) nor a silent peer escapes it.
- Its clock restarts only when a packet opens under an era key or a run is adopted, never when a key object arrives, so a holder of `K0` sending `CT`s that yield useless keys cannot keep it quiet.
- A packet's era number is checked only after the packet authenticates, so a made-up counter can neither raise the alarm nor move its bookkeeping.
- The Python measures eras in time.  The C receiver, which has no clock in its data path, measures them:
  - in packets received (`era_blocks` × `block_size` per era at the peer's fixed rate);
  - in era numbers for authenticated data still under `K0`;
  - for silence, in receive-poll timeouts (`RECEIVE_POLL_US` each) against the peer's packet rate (`--peer-pps`, defaulting to the preset).
- The Python can also raise a delay alarm when a packet arrives more than `delay_alarm_s` behind the fastest path it has seen (off by default).  The C receiver has none, for the same reason: a delayed stream is delivered, and only silence for `STALL_ERAS` eras is alarmed.
- One alarm is raised per `STALL_ERAS` eras while the stall lasts, in every build; it says nothing about the traffic's content.
- The silence alarm also wipes the receiver's era keys, which the peer's counter cannot age while nothing arrives ([4.2] step 6).

---

## 6. The C peer

This section applies to the C implementation only.  One `cdslink` process is one end of the link and handles both directions (`--role`, `--listen`, `--dest`, `--pps`).

### 6.1 Three parts, no shared lock

| Part | Runs on | Does |
|---|---|---|
| transmit | its own core, real-time priority | builds blocks, fills key rows from the era snapshot, seals and sends one packet per tick |
| receive | another core | header checks, key choice, decryption, reorder window, delivery, reassembly of key frames |
| engine | the main thread | key-pair generation, ML-KEM, HKDF; the counter and high-water files.  It owns every secret except the packet keys and the receive thread's copy of the PSK and static secret, which that thread needs to try new runs ([5.3]) |

### 6.2 Mailboxes

Each mailbox has one writer and one reader, needs no lock, and has fixed-size slots (`ring.h`, built like the byte stream of `stream.c`).

| From → to | Content | Read when |
|---|---|---|
| receive → engine | a completed `EK` or `CT` (up to 2,304 bytes), tagged with the peer run it arrived under, that run's `root`, and the count of runs adopted so far.  An object from a run since replaced is dropped; one from a newer run makes the engine forget the old run's `EK` ([4.1]) | the engine polls |
| engine → transmit | the era snapshot: this era's and the next era's keys, the carousel set ([3.3]), and the era it is for | once, at an era's first block |
| engine → receive | one era key at a time (peer run, era, key).  The receive thread keeps the four-era table and derives the peer's `K0` itself ([5.3]) | between packets |

The transmit snapshot has three buffers: the engine fills one that is neither published nor being read, then publishes its index atomically; transmit takes the latest index at an era start and keeps it for the era.  Neither side ever waits, and every slot is its maximum size.

### 6.3 Rules

- Transmit never takes a lock, never waits, calls the operating system only for the clock and `send()`, and never runs X25519, ML-KEM or HKDF.
- Receive never writes anything transmit reads; only the engine does.
- All randomness and key generation live in the engine, so no software outside the trusted process chooses one-time keys.
- The engine prepares the next era `PREPARE_AHEAD_BLOCKS` blocks before the current one ends: late enough that it replies to a recent peer `EK` ([4.1]), early enough that the snapshot is ready in time.  If it is not, transmit uses the next-era key the previous snapshot already carried (`next_key`), keeps repeating the previous carousel, and counts the era `snapshot_late`.  An engine that has fallen behind catches up in order.
- In the FPGA target the three parts are hardware blocks joined by one-way internal links that run at a fixed rate with dummy messages.  The FPGA is also where the boundary controls of [5.6] ("The physical channel") belong: the single exit, the re-timing gate and the outer tag.

---

## 7. Tests

| Test | Checks |
|---|---|
| unit `exchange` (C), `TestExchange` (Python) | both modes: `EK`, `CT` and era secret against shared vectors made with fixed identities; a low-order point (as `EK`, `CT` or identity) gives nothing; a corrupted `CT` gives another secret; identity binding: a `CT` made without the sender's identity key, or an `EK` replaced without the receiver's, gives the victim a different secret; the quantum attacker: with every X25519 secret but neither end's static ML-KEM key, both attempts fail in quantum-safe mode (and succeed in classical mode, so the test means something) |
| unit `session`, `kdf` (C), `TestKeyDerivation`, `TestProtocolConfig` (Python) | key files and the PSK from two shares against shared vectors; quantum-safe key files need the ML-KEM keys and the pair secret, and the ML-KEM keys are checked; the quantum-safe static secret against the Python and OpenSSL, and a `root` from the PSK and X25519 static secret alone is not the real one; a wrong role, a short share, a low-order peer key or a missing file is refused and leaves nothing behind |
| unit `era` (C), `TestEraSchedule` (Python) | the schedule of [4.1] with two engines: a run with no peer `EK` stays under `K0`; the two ends agree on era keys; `KEEP_DK`; the carousel sets; a skipped era falls back to `K0`; a peer `EK` not heard for `KEEP_DK` − 1 eras is dropped; a new peer run's `EK` is taken whatever its number |
| unit `keyframe`, `wire`, `block`, `stream`, `ring`, `persist` (C) | fragments and a sealed packet byte for byte against the Python; a block holding `source_rows` packets is delivered, never pushed out of the window; the mailboxes and the snapshot buffers under two threads; the counter files |
| `TestPeerReceiving`, `TestPeerLossAndAlarms`, `TestCounterFiles` (Python) | [5.3] step by step: lower counter dropped without key work, the two trial budgets, adoption, `EK` secrets kept, `rejoin`; key rows rebuilt from repairs reach reassembly; the stall alarm; the high-water mark advances over delivered blocks and is saved; an end's own packet reflected back is dropped; era keys age under `K0` and are wiped after silence |
| `TestPeerReceiving` (Python) | a block forged under `K0` by a holder of `K0`, with the era key arriving before the block is delivered, delivers nothing ([4.2] step 5) |
| end-to-end `test_end_to_end_both_channels` (C) | two real peers, both channels, both modes, five eras: the relay opens every data row under `K0` and sees them all leave it from era 2 on |
| end-to-end `test_old_run_is_not_replayed`, `test_persisted_counters_survive_restarts` (C) | a restarted sender's old run, replayed into the new one, is dropped below the high-water mark, with and without a receiver restart and the counter files |
| end-to-end `test_unknown_run_costs_no_more_than_a_bad_tag` (C) | the receiving peer's CPU time per made-up run id against per bad tag |
| end-to-end adversary, loss, timing (C) | an adversarial relay (drop, tamper, duplicate, reorder, replay, forge, junk, made-up run ids); losses of `repair_rows` and `repair_rows` + 1 per block; a Welch test of departure times |
| end-to-end `test_wrong_passphrase_delivers_nothing` (C) | with no era key possible, the sender never puts its data on the wire and the receiver writes nothing; the receiver, flooded with packets it can never authenticate, raises the stall alarm by packet count |
| end-to-end `test_silence_raises_stall_alarm` (C) | a sending peer frozen for more than `STALL_ERAS` eras: the receiver raises the stall alarm from its poll timeouts, with no packet to prompt it |
| threat suite `link_tests.py` (Python) | 24 scenarios per mode, including key rows destroyed with and without the era key, recording now and decrypting later, a peer break-in, a peer restart, the holder of one end's identity key and the PSK failing to key or inject into the other end, a quantum attacker with the PSK (passive and active), and a live attack on both directions |
| threat suite `make threats` (C) | the same 24 scenarios per mode: 22 drive both ends in one process from the C sources (`test_threats.c` includes `peer.c`, `sender.c` and `receiver.c`), 2 run real peers over loopback.  Where the C receiver differs, it tests the C: a half-delivered block in the reorder window ([4.2]) is given up after `LOSS_TIMEOUT_BLOCKS` blocks of later packets rather than after a time, and a delayed stream is checked for delivery only, with no delay alarm |
| interop | C peer against Python peer, both modes, both directions |

---

## 8. Decisions

Decided:

- Counters are persisted in a file ([5.1]); a hardware counter is a possible later hardening.
- Classical mode is kept alongside quantum-safe mode.
- In quantum-safe mode, breaking the link needs the PSK and at least one end's key file, as classically ([5.6]).  Two mechanisms provide this: the pair secret in the static secret, which keeps `root` and `K0` from an attacker with only the PSK and a quantum computer, at no cost on the wire; and static ML-KEM identities in each era secret (`kem_es`, `kem_se`), which stop the holder of one end's keys from posing as the other, at 1,088 bytes more per key object.  The backward channel keeps two key rows: its carousel is 36 fragments, 2.2 cycles per era, and goodput is unchanged.
- The era secret binds both identities through the `es` and `se` terms ([2.3]), so one end's stolen long-term keys do not let the thief pose as the other end, classically.  No application data travels under `K0`.
- Production keys come from files, with the PSK split into two shares kept apart; the passphrase mode is for tests.
- Eras keep their preset length in seconds at every packet rate ([3.1]), so the two ends' eras stay alike and the timing of [4.1] holds when a rate is raised.  The cost: a receiver must be told its peer's rate.

Open:

- Key rows on the backward channel in quantum-safe mode: 2 (now; 0.41 Mbit/s, 2.2 carousel cycles per era) or 3 (0.34 Mbit/s, 3.3 cycles).
- Whether classical mode should also use the pair secret: it costs nothing on the wire and would keep `K0` from an attacker with the PSK and a quantum computer, though classical era keys stay breakable by one.
- Whether to adopt the key-row position hardening of [5.2].
- The boundary controls of [5.6], "The physical channel": a single exit through trusted hardware, a re-timing and filtering gate, and an outer authentication tag the gate checks.  Required of a deployment, but not yet designed in detail, implemented or tested; the outer tag also needs its key provisioned to the sender and the gate.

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
