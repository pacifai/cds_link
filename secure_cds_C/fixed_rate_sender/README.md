# Secure link (fixed-rate, encrypted, erasure-coded)

This folder is one end of the link as one program, `cdslink`.  Each end sends
one channel and receives the other: the **external** sends the forward channel
and receives the backward one, the **enclave** the reverse.  It implements the
protocol in [`../PROTOCOL.md`](../PROTOCOL.md), shared byte for byte with the
Python reference in [`../compare_py`](../compare_py).

```
stdin ─▶ feeder ─▶ stream ─▶ transmit thread ─▶ UDP      (the channel this role sends)
                             block build, key rows, seal, one packet per tick

UDP ─▶ receive thread ─▶ stdout                           (the channel this role receives)
       header checks, key by position and era, open, reorder window, deliver in order

engine (the main thread): era keys, key pairs, encapsulation and decapsulation,
                          the counter and high-water files
```

The three parts never share a lock.  The engine publishes one *era snapshot*
per era for the transmit thread (a triple-buffered box), the receive thread
hands completed key objects to the engine and takes era keys back from it (two
single-producer, single-consumer rings), and nothing else crosses between them
([`include/ring.h`](include/ring.h), PROTOCOL.md section 6).

- **Byte stream, not messages.** Whatever is written on standard input is
  sent, in order, cut into fixed-size symbols wherever the ticks fall.  The
  receiving end writes the recovered bytes to standard output with no framing
  added.  An application that needs record boundaries frames them itself.
- **Constant rate.** One packet leaves at every tick.  When the stream has
  nothing to send, or the era is still under `K0` (no era key agreed yet),
  the data rows are decoys (`T_DUMMY`); encryption makes them
  indistinguishable from data on the wire.
- **Erasure coding.** Every `m` consecutive packets form a block: `k` carry the
  stream, `r = m − k` carry Reed–Solomon repairs, so any `k` of the `m` rebuild
  the block.  The forward channel is `(m, k) = (22, 16)`, the backward `(12, 8)`.
  The repairs are built incrementally, one source's contribution per tick, so
  every tick does the same small amount of work.
- **Two data diodes.** Nothing is acknowledged on either channel; loss up to
  `r` per block is repaired, and a larger loss is a hole in the stream.  The
  only thing one direction learns from the other is the peer's newest public
  key, read by the engine once per era.

## Wire format

```
packet = HEADER(32) || ChaCha20-Poly1305(symbol) || tag(16)     fixed size: 1024 forward, 256 backward
HEADER = version(1)=9 || reserved(3)=0 || run_id(16) || counter(8 BE) || reserved(4)=0
symbol = length(2 BE) || type(1) || body || zero pad            type 0 app, 1 key, 2 dummy
```

The 32-byte header puts the ciphertext on a 16-byte boundary.
The header is the AEAD's associated data; the nonce is `0^4 || counter`.
`run_id` is 16 random bytes drawn once per start of the sender; `counter` is
one per packet and is never repeated by this sender, across restarts (see
[Counter files](#counter-files)).  Everything about a packet's place follows
from the counter:

```
block b = counter / m      index i = counter mod m      era g = b / era_blocks
key row: i < key_rows      data row: key_rows <= i < k   repair: i >= k
```

A receiver rejects, before any key work, a packet of the wrong size, a wrong
version, or non-zero reserved bytes.  Nothing in the header needs hiding: the
key a packet is under is decided by its position and era alone.

## Key rows and the carousel

The first `key_rows` rows of every block carry key frames (`T_KEY`), always,
sealed under the run's key `K0`.  Data rows and repairs follow, sealed under
the era key; an era that has no era key (a run's first eras, or no peer key
held) is sealed under `K0` and its data rows carry only decoys, and a
receiver never delivers application data from a `K0` row or a key row
(PROTOCOL.md section 2).  A key frame is a fragment of one of two objects:

| kind | sent by | body | meaning |
|---|---|---|---|
| `EK(j)` | the receiver of a channel, on the channel it sends | an ephemeral public key: X25519 (32 bytes), or X25519 ‖ ML-KEM-768 (1,216 bytes) in `pq` mode | "encapsulate to this key"; `j` is the publisher's own era number |
| `CT(g)` | the sender of a channel | `j(8 BE) ‖ CT`: a fresh X25519 public key (32 bytes), or X25519 ‖ ML-KEM ciphertext (1,120 bytes) | "era `g` of my data is under the secret this carries, made for your key `j`" |

Fragment format: `kind(1) ‖ num(8 BE) ‖ idx(1) ‖ total(1) ‖ slice`, with a
slice of up to 962 bytes forward and 194 backward.  During era `g` the key rows
cycle through the fragments of `EK(g)`, `CT(g)`, `CT(g+1)` (each only if it
exists): the *carousel*.  A receiver that joins or recovers mid-era picks up
the current era's key from `CT(g)`; the next era's is announced a whole era
ahead in `CT(g+1)`.

| Channel | `k` | `era_blocks` | era | `key_rows` classical | `key_rows` pq | carousel cycle (fragments), classical / pq |
|---|---|---|---|---|---|---|
| forward, 2,000 pps | 16 | 90 | 0.99 s | 1 | 1 | 3 / 6 |
| backward, 500 pps | 8 | 40 | 0.96 s | 1 | 2 | 3 / 19 |

The presets are in [`include/constants.h`](include/constants.h) section 4.

## Keys

```
psk       = HKDF(salt = none,   ikm = share_a || share_b, "udp-link/v9 psk")   long-term, from two shares kept apart
static_ss = X25519(own identity secret, peer identity public)                  long-term
root      = HKDF(salt = run_id, ikm = psk || static_ss, "udp-link/v9 root")    one per sender run
K0        = HKDF(salt = ZERO32, ikm = root, "udp-link/v9 packet key")          key rows, and decoys before a peer key is known
K_g       = HKDF(salt = ss_g,   ikm = root, "udp-link/v9 packet key")          data rows and repairs of era g
ss_g      = SHA-256("udp-link/v9 era secret" || ee || es || se [|| kem_ss])    the era secret
```

`ee` is X25519 of the sender's fresh secret with the receiver's `EK`
(forward secrecy); `es` the fresh secret with the receiver's identity (only
the real receiver can open the era); `se` the sender's identity with `EK`
(only the real sender can make it).  A thief of one end's long-term keys can
compute `K0`, and so start a run the other end adopts, but not an era key
the other end derives, and nothing travels under `K0`.

Each direction has its own exchange, driven by its receiver: at the first
block of each of its own eras an end generates a fresh key pair for the channel
it receives and publishes `EK`, and, for the channel it sends, encapsulates to
the newest peer `EK` it holds to make `CT(g+1)` and `K_{g+1}`.  An era prepared
with no peer key is under `K0`.  Decapsulation keys are kept for `KEEP_DK = 3`
own eras, peer era keys for `KEEP_ERAS = 4` peer eras; everything older is
wiped.  Sections 2 and 4 of [`../PROTOCOL.md`](../PROTOCOL.md) give the
schedule in full.

**Keys to provision.**  In production each end loads its secrets from two
files, in the format `python3 ../compare_py/secure_link.py --keygen DIR`
writes: a key file (`role`, `secret-key`, `peer-public-key`, `psk-share-a`)
and, kept somewhere else (another disk, a token, a separately provisioned
secret store), a share file (`psk-share-b`).  The PSK is derived from both
shares, so a leak of one location gives no PSK.  Identities are X25519 in
both modes.

`--secret PHRASE` instead derives every key from one passphrase and the
role, exactly as the Python reference's `--secret` mode.  That is a testing
convenience, reported at start-up: one phrase gives the PSK and both
identities, it can be guessed offline from one recorded packet, and it is
briefly visible in `ps` (the argument is blanked once read).

## Modules

| File | Role in the link |
|---|---|
| [`main.c`](main.c) | the command line, the feeder thread from standard input, the engine loop, the `DEBUG` statistics |
| [`src/peer.c`](src/peer.c) | one end of the link: starts the two threads, runs the engine, owns the mailboxes and the counter files |
| [`src/sender.c`](src/sender.c) | the transmit thread: one sealed packet per tick, key rows from the era snapshot, missed ticks dropped |
| [`src/receiver.c`](src/receiver.c) | the receive thread: header checks, key by position and era, run adoption and the trial budgets, open, reorder window, delivery, key-frame reassembly |
| [`src/era.c`](src/era.c) | the engine's schedule: era snapshots, the carousel, key pairs and decapsulation keys, peer `EK`/`CT` into era keys |
| [`src/exchange.c`](src/exchange.c) | the era exchange: `keygen`, `encaps`, `decaps` in classical and quantum-safe mode, seeded |
| [`src/keyframe.c`](src/keyframe.c) | key objects cut into `T_KEY` fragments and put back together |
| [`src/persist.c`](src/persist.c) | the counter and high-water files: one 8-byte value, written atomically |
| [`src/stream.c`](src/stream.c) | the lock-free byte ring from the feeder to the transmit thread |
| [`src/block.c`](src/block.c) | erasure-coded blocks: incremental repairs on the way out, the reorder window on the way in |
| [`src/wire.c`](src/wire.c) | the wire format: header, seal/open, symbols |
| [`src/session.c`](src/session.c) | the long-term secrets from the key files (or a passphrase, for tests), the keys of one run (`run_id`, `root`, `K0`), role to channel, key rows per channel and mode |
| [`include/ring.h`](include/ring.h) | the mailboxes: the SPSC ring and the triple-buffered snapshot box |
| [`src/platform/`](src/platform) | what differs between Linux and macOS (clock, sleep, real-time priority, locked memory, core pinning, don't-fragment), plus the shared entropy call |
| [`include/constants.h`](include/constants.h) | every number the link depends on, with its range and reason |

## Building and running

```sh
make            # production build: no packet statistics compiled in
make DEBUG=1    # debug build: prints statistics on standard error at exit
make test       # the tests in tests/ (see the README there)
make clean
```

`make` builds the crypto primitives in [`../primitives`](../primitives) first,
then links `libcrypto.a`.  The repository root's Makefile runs every suite
together (`make help` there).

```sh
./cdslink --role enclave|external --key-file F --psk-share-file F --listen PORT --dest IP:PORT --pps N
          [--mode classical|pq] [--cpu N] [--counter-file F] [--high-water-file F]
          [--exit-after-eof] < input > output
```

| Option | Meaning |
|---|---|
| `--role enclave\|external` | which end this is; fixes which channel is sent and which received |
| `--key-file F` | this end's key file: its identity secret, the peer's public key, the PSK's first share |
| `--psk-share-file F` | the PSK's second share, kept apart from the key file |
| `--secret PHRASE` | testing only, in place of the two files: every key from one passphrase |
| `--insecure-k0-data` | testing only: send data under `K0`, for a peer with no partner (the single-peer timing tests) |
| `--listen PORT` | the UDP port to receive on |
| `--dest IP:PORT` | where the other end receives |
| `--pps N` | packets per second on the channel this end sends (2,000 forward and 500 backward are the presets the eras are sized for) |
| `--mode classical\|pq` | the exchange: X25519, or X25519 + ML-KEM-768.  Default `classical`; both ends must agree |
| `--cpu N` | the core for the transmit thread (Linux; chosen automatically if absent) |
| `--counter-file F` | persists this end's packet counter across restarts |
| `--high-water-file F` | persists the highest counter accepted from the peer |
| `--exit-after-eof` | exit once standard input has ended and everything fed has been sent |

Standard input goes out on the channel this role sends; what is recovered from
the channel it receives comes out on standard output.  Ctrl-C or `kill` ends
the run cleanly.  On Linux the transmit thread's real-time priority and locked
memory usually need root, `CAP_SYS_NICE` and `CAP_IPC_LOCK`, or matching
`ulimit`s; on macOS an ordinary user can have both.

### Counter files

The sender's counter must never repeat across restarts, because it is the
AEAD nonce and the receiver's replay check.  With `--counter-file`, the file
holds the first counter this end has not yet promised not to use: at start the
program reads it, moves to the next era boundary, writes the value plus
`2^22` (`COUNTER_RESERVE_LOG2`; about 35 minutes at 2,000 pps), syncs the
file and its directory and renames it into place, and only then sends; during
the run the engine writes the next reserve when the counter is within half a
reserve of the written value.  The transmit thread never sends a counter the
file has not reserved: if the file cannot be written, it sends nothing until
it can (`unreserved_ticks`), so a crash can never lead to a counter being
reused.  A crash leaves the old value or the new one, never a partial file.
With `--high-water-file`, the receiving side persists the highest peer counter
it has spent, so a restarted receiver still rejects a recorded earlier run.
An unreadable or malformed file is a start-up error for both files; only a
file that does not exist yet means "nothing known".

Without `--counter-file` the counter starts from the wall clock in nanoseconds,
which outruns any packet rate, and the program prints

```
WARNING: no --counter-file: the counter starts from the clock, so replay protection does not survive a restart (testing only)
```

PROTOCOL.md 5.1 and 5.3 give the rules, including what a rolled-back counter
file does (a lock-out reported by the stall alarm, never nonce reuse, because
`run_id` is fresh and so are the keys).

### The `DEBUG` statistics

The production build prints only errors, warnings and the one-time start-up
report (role, mode, ports, the core and priority the transmit thread got).
Everything that depends on the traffic is compiled in only with `DEBUG=1`,
because output that depends on what was sent is a side channel.  The
statistics are always *counted* (`sender_stats_t`, `receiver_stats_t`,
`peer_stats_t`); only the printing is gated.  At exit a debug build prints on
standard error:

- **sent**: packets and their size; data, dummy, key and repair symbols; application bytes; eras passed and how many began before the engine's snapshot was ready (`snapshot_late`); missed ticks, late packets, the worst lateness, send errors, ticks not sent because the counter file was not ahead (`unreserved_ticks`).
- **received**: packets accepted; data, dummy and key symbols; application bytes delivered; how many data packets were opened under `K0` and how many under era keys; blocks delivered, recovered from repairs and lost; peer runs adopted, counter jumps that restarted the window (`rejoin`), key objects completed, era keys received from the engine, stall alarms.
- **dropped**: late, repeated, not ready (data of an era whose key is not held), old run (another run id at or below the high-water mark), untried (another run id over the trial budget), data symbols refused because they arrived under `K0` or in a key row; **rejected**: wrong size, bad version, bad reserved bytes, did not authenticate.
- **engine**: eras prepared (and retried after an ML-KEM sampling failure or a failure of the randomness source), key objects taken from the receive thread, era keys delivered to it and dropped for lack of room, counter reservations, high-water writes, file errors; peer `EK`s seen and dropped as stale, `CT`s seen, for a key no longer held, or rejected, own eras whose data key came from an exchange.

## Design notes

- **Uniform per-tick work.** The packet for tick `t+1` is sealed during tick
  `t`, and the block's repairs are accumulated one source at a time, so the time
  a packet leaves does not depend on whether it carries data, a decoy, a key
  frame or a repair.  Received traffic changes only the encrypted contents of
  fixed-size rows at fixed positions, never the sender's work per tick or the
  shape of a block, which is why the key rows are reserved in every block
  rather than borrowed when needed (PROTOCOL.md 5.5).  The link tests check
  the timing with a statistical comparison of data and decoy departures.
- **Skipped ticks are losses, not catch-up.** If the transmit thread is held
  up and misses ticks, it drops them (the counter still advances); the missing
  symbols are a loss the erasure code absorbs, up to `r` per block.
- **The transmit thread never waits.** It takes no lock, calls nothing in the
  operating system but the clock (to read it and to sleep until the next
  tick) and `send()`, and runs no X25519, ML-KEM or HKDF.  It reads
  the era snapshot once at each era boundary; if the engine is late, it uses
  the key the previous snapshot already prepared for this era and keeps
  repeating the previous carousel (`snapshot_late`).  The engine prepares an
  era `PREPARE_AHEAD_BLOCKS = 2` blocks before its boundary: late enough that
  the encapsulation is made to a fresh peer key, early enough that the
  snapshot is there when needed.
- **Fixed memory.** The transmit side holds a 256 KiB stream and one block;
  the receive side a reorder window of nine blocks, four era keys and six
  reassembly slots; the mailboxes have eight slots each.  Nothing is allocated
  at run time.
- **Entropy only in the engine.** The only randomness is `getentropy` for the
  run id and the seeds of each era's key pair and encapsulation, drawn on the
  main thread, never in the data path.  No software outside this process
  chooses ephemeral keys.
- **Secrets are wiped** (`secure_zero`) when done: the transmit thread's keys,
  snapshot, block and stream on stop, and the previous era's key when a new
  era begins; the receive thread's keys, each opened symbol, each delivered
  slot and the window on stop; the engine's decapsulation keys as the
  transmit thread passes each era boundary and everything else on stop; every
  ring slot as it is taken, and every snapshot buffer that is neither
  published nor being read as soon as a newer snapshot is published.
- **Era length and `KEEP_DK`.** A `CT` names a decapsulation key its receiver
  still holds only if it arrives within `KEEP_DK − 1` of the receiver's own
  eras after the `EK` was published, so a configuration must satisfy
  `(KEEP_DK − 1) × own_era_s > own_era_s + carousel_s(send) + carousel_s(receive)`
  with room for jitter (PROTOCOL.md 4.1).  The default eras of about a
  second against carousels of at most a quarter of a second satisfy it several
  times over.  Both implementations also check at start-up that an era has
  room for two full carousel passes (`era_blocks × key_rows ≥ 2 × cycle`).
- **Bootstrap window.** The first era of a run, and any era prepared without
  a peer key, is under `K0`: pre-shared key and identities only, no forward
  secrecy.  No data travels in it: the stream waits and the data rows carry
  decoys until the first era key is in place, about two seconds at a start.
  A peer `EK` not heard for `KEEP_DK - 1` own eras is dropped (the peer has
  likely wiped its key, as after an outage of the reverse channel), so the
  era stays under `K0` and its data waits rather than going out under a key
  the peer cannot open (`stale_peer_eks`).
- **The stall alarm** (`ALARM stall ...` on standard error, in every build;
  counted in `stall_alarms`) is checked on every received datagram: by era
  number for data of the current run that is still under `K0`, and by packet
  count for everything else, so more than `STALL_ERAS` eras' worth of packets
  (at the peer's fixed rate) without a new era key raise it whatever those
  packets were: data under `K0`, junk, an earlier run replayed, or a peer
  locked out by a rolled-back counter file.  One alarm per `STALL_ERAS` eras
  while the stall lasts.  A peer that stops sending altogether is not a
  stall but a dead link, and is noticed when packets arrive again.

See [`tests/README.md`](tests/README.md) for what the tests check.
