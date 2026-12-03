# edge
## The edge link's C peer: fixed-rate, encrypted, erasure-coded

This folder is one end of the edge link as one program, `cdslink`.  Each end sends one channel and receives the other: the **external** sends the forward channel and receives the backward one, the **enclave** the reverse.  It implements the protocol in [`../SPEC/PROTOCOL-edge.md`](../SPEC/PROTOCOL-edge.md), shared byte for byte with the Python reference in [`../ref_python`](../ref_python).

Its main use joins a weight enclave, a subnet that holds model weights, to an agents subnet whose agents send it requests: the enclave runs the enclave role, the agents subnet's gateway the external role.  The two are usually on one local network and may be across a wide-area one; the link is made to cross the open Internet, and the same link joins data centers over the Internet or some other networking infrastructure.  The backward channel, which leaves the enclave, is held to a low rate that bounds what can leak out through the link; it carries the model's answers, shared by every agent.  The forward channel enters the enclave and can be much faster, or, when the external holds weights too (another data center), is turned down to its floor of 220 packets a second, 1.2 Mbit/s of goodput and 1.8 Mbit/s on the wire (PROTOCOL-edge.md, "Where the link runs").

```
stdin ─▶ feeder ─▶ stream ─▶ transmit thread ─▶ UDP      (the channel this role sends)
                             block build, key rows, seal, one packet per tick

UDP ─▶ receive thread ─▶ stdout                           (the channel this role receives)
       header checks, key by position and era, open, reorder window, deliver in order

engine (the main thread): era keys, key pairs, encapsulation and decapsulation,
                          the counter and high-water files
```

The three parts never share a lock.  The engine publishes one *era snapshot* per era for the transmit thread (a triple-buffered box), the receive thread hands completed key objects to the engine and takes era keys back from it (two single-producer, single-consumer rings), and nothing else crosses between them ([`include/ring.h`](include/ring.h), PROTOCOL-edge.md section 6).

- **Byte stream, not messages.** Whatever is written on standard input is sent, in order, cut into fixed-size symbols wherever the ticks fall.  The receiving end writes the recovered bytes to standard output with no framing added.  An application that needs record boundaries frames them itself.  Where many agents share the link, a gateway at each end does that, matches answers to requests and shares the backward channel among the agents; none is in this repository (PROTOCOL-edge.md section 8, Open).
- **Constant rate.** One packet leaves at every tick.  When the stream has nothing to send, or the era is still under `K0` (no era key agreed yet), the data rows are decoys (`T_DUMMY`); encryption makes them indistinguishable from data on the wire.
- **Erasure coding.** Every `m` consecutive packets form a block: `k` carry the stream, `r = m − k` carry Reed–Solomon repairs, so any `k` of the `m` rebuild the block.  The forward channel is `(m, k) = (22, 16)`, the backward `(12, 8)`. The repairs are built incrementally, one source's contribution per tick, so every tick does the same small amount of work.
- **Two data diodes.** Nothing is acknowledged on either channel; loss up to `r` per block is repaired, and a larger loss is a hole in the stream.  The only thing one direction learns from the other is the peer's newest public key, read by the engine once per era.

## The protocol, in brief

The wire format, the keys and the key schedule are those of [`../SPEC/PROTOCOL-edge.md`](../SPEC/PROTOCOL-edge.md), byte for byte the same as the Python reference; that note is the one place they are written out.  In short:

- **Packets** (PROTOCOL-edge.md 1): a 32-byte header (version 9, `run_id`, the 8-byte counter), then one sealed symbol and its tag.  The counter is the nonce, and everything about a packet's place is a function of it: block, index, era, and whether the row is a key row, a data row or a repair.  A wrong size, version or reserved byte is rejected before any key work.
- **Keys** (PROTOCOL-edge.md 2): `K0` per sender run, from the PSK and the identity keys, seals the key rows; an era key `K_g`, from a fresh exchange per era and direction, seals the data rows and repairs.  An era without an era key is under `K0` and carries decoys only, and a receiver delivers no data from a block in which any data row or repair opened under `K0`.
- **Key rows and the carousel** (PROTOCOL-edge.md 3): the first `key_rows` rows of every block cycle through the fragments of `EK(g)`, `CT(g)` and `CT(g+1)`.  The presets are in [`include/constants.h`](include/constants.h) section 4; at other packet rates, eras keep the preset's length in seconds (PROTOCOL-edge.md 3.1, `era_channel_at_rate`), which is why `--peer-pps` must match the other end's `--pps`.

## Keys to provision

In production each end loads its secrets from two files, in the format `python3 ../ref_python/secure_link.py --keygen DIR` writes: a key file (`role`, `secret-key`, `peer-public-key`, `psk-share-a`, and for `pq` mode `kem-secret-key`, `peer-kem-public-key` and `pair-secret`) and, kept somewhere else (another disk, a token, a separately provisioned secret store), a share file (`psk-share-b`).  The PSK is derived from both shares, so a leak of one location gives no PSK.  In `pq` mode the ML-KEM keys are checked at start-up: this end's must decapsulate what is encapsulated to it, and the peer's must be a valid encapsulation key.  Both files must be their owner's alone (mode 0600, as `--keygen` makes them): a file that other users can read or write is refused, with the `chmod` that fixes it.

`--secret PHRASE` instead derives every key from one passphrase and the role, exactly as the Python reference's `--secret` mode.  That is a testing convenience, reported at start-up: one phrase gives the PSK and both identities, it can be guessed offline from one recorded packet, and it is briefly visible in `ps` (the argument is blanked once read).

## Layout

```
edge/
├── README.md        this file
├── Makefile         builds cdslink (DEBUG=1 adds the statistics); `make test` runs tests/
├── main.c           the program
├── include/         one header per module, plus constants.h, ring.h, platform.h, util.h
├── src/             one source per module
│   └── platform/    common.c, sender_linux.c, sender_mac.c
└── tests/           unit and end-to-end tests, interop with the Python, the threat suite, the sweep,
                     the per-packet benchmark and the demo recorder; see tests/README.md
```

| File | Role in the link |
|---|---|
| [`main.c`](main.c) | the command line, the feeder thread from standard input, the engine loop, the `DEBUG` statistics |
| [`src/peer.c`](src/peer.c) | one end of the link: starts the two threads, runs the engine, owns the mailboxes and the counter files |
| [`src/sender.c`](src/sender.c) | the transmit thread: one sealed packet per tick, key rows from the era snapshot, missed ticks dropped |
| [`src/receiver.c`](src/receiver.c) | the receive thread: header checks, key by position and era, run adoption and the trial budgets, open, reorder window, delivery, key-frame reassembly |
| [`src/era.c`](src/era.c) | the engine: era snapshots and the carousel, around the once-per-era schedule the guard shares ([`../core/src/schedule.c`](../core/src/schedule.c): key pairs and decapsulation keys, peer `EK`/`CT` into era secrets); the era length at a given packet rate (`era_channel_at_rate`) |
| [`../core/src/exchange.c`](../core/src/exchange.c) | the era exchange: `keygen`, `encaps`, `decaps` in classical and quantum-safe mode, seeded (shared with the guard, which adds a third mode) |
| [`src/keyframe.c`](src/keyframe.c) | key objects cut into `T_KEY` fragments and put back together |
| [`src/persist.c`](src/persist.c) | the counter and high-water files: one 8-byte value, written atomically |
| [`src/stream.c`](src/stream.c) | the lock-free byte ring from the feeder to the transmit thread |
| [`src/block.c`](src/block.c) | erasure-coded blocks: incremental repairs on the way out, the reorder window on the way in |
| [`src/wire.c`](src/wire.c) | the wire format: header, seal/open, symbols |
| [`../core/src/session.c`](../core/src/session.c) | the long-term secrets from the key files (or a passphrase, for tests), the keys of one run (`run_id`, `root`, `K0`) (shared with the guard) |
| [`src/channel.c`](src/channel.c) | role to channel, key rows per channel and mode |
| [`include/ring.h`](include/ring.h) | the mailboxes: the SPSC ring and the triple-buffered snapshot box (a seqlock over atomic words) |
| [`src/platform/`](src/platform), [`include/platform.h`](include/platform.h) | what differs between Linux and macOS (clock, sleep, real-time priority, locked memory, core pinning, don't-fragment), plus the shared entropy call |
| [`include/constants.h`](include/constants.h) | every number the link depends on, with its range and reason; the switch that keeps the deprecated classical mode off (section 8) |
| [`include/util.h`](include/util.h) | command-line parsing shared by [`main.c`](main.c) and the tests |

## Building and running

```sh
make            # production build: no packet statistics compiled in
make DEBUG=1    # debug build: prints statistics on standard error at exit
make test       # the tests in tests/ (see the README there)
make clean
```

`make` builds the crypto primitives in [`../core/primitives`](../core/primitives) first, then links `libcdscrypto.a`.  The repository root's Makefile runs every suite together (`make help` there).

```sh
./cdslink --role enclave|external (--key-file F --psk-share-file F | --secret PHRASE)
          --listen PORT --dest IP:PORT --pps N
          [--mode pq] [--cpu N] [--counter-file F] [--high-water-file F] [--exit-after-eof]
          [--peer-pps N] [--insecure-k0-data] < input > output
```

| Option | Meaning |
|---|---|
| `--role enclave\|external` | which end this is; fixes which channel is sent and which received.  The enclave sends the limited one |
| `--key-file F` | this end's key file: its identity secret, the peer's public key, the PSK's first share |
| `--psk-share-file F` | the PSK's second share, kept apart from the key file |
| `--secret PHRASE` | testing only, in place of the two files: every key from one passphrase |
| `--insecure-k0-data` | testing only: send data under `K0`, for a peer with no partner (the single-peer timing tests) |
| `--listen PORT` | the UDP port to receive on |
| `--dest IP:PORT` | where the other end receives |
| `--pps N` | packets per second on the channel this end sends (presets: 2,000 forward, 500 backward).  On a channel that leaves an enclave this is the exfiltration bound, set by the leak that is acceptable; on one that enters, by what the hosts sustain.  The floors are 220 forward and 130 to 250 backward, depending on the forward rate (see "Across the network").  Eras are sized from the rate (the preset's length in seconds, longer at low rates), so the other end must be given the same number as `--peer-pps` |
| `--peer-pps N` | the other end's packet rate, which must equal that end's `--pps`: it sets the era length of the channel this end receives and times the silence alarm; default: the preset of the channel it receives (2,000 forward, 500 backward).  A rate at which an era would need more than 65,535 blocks (above about 1.46 million packets a second forward, 819,000 backward) is refused, for `--pps` too |
| `--mode pq` | the exchange: X25519 with ML-KEM-768, the quantum-safe mode.  It is the default, so the option can be left out.  `classical` (X25519 alone) is deprecated and switched off: the program refuses it unless it was built with `CLASSICAL_MODE` on ([`include/constants.h`](include/constants.h) section 8), as the tests build it |
| `--cpu N` | the core for the transmit thread (Linux; chosen automatically if absent).  The engine, receive and feeder threads are kept off it: the main thread leaves that core before it starts them, and they inherit its placement |
| `--counter-file F` | persists this end's packet counter across restarts |
| `--high-water-file F` | persists the highest counter accepted from the peer |
| `--exit-after-eof` | exit once standard input has ended and everything fed has been sent |

Standard input goes out on the channel this role sends; what is recovered from the channel it receives comes out on standard output.  Ctrl-C or `kill` ends the run cleanly.  On Linux the transmit thread's real-time priority and locked memory usually need root, `CAP_SYS_NICE` and `CAP_IPC_LOCK`, or matching `ulimit`s; on macOS an ordinary user can have both.

### Across the network

Between a weight enclave and its agents subnet the path is usually one local network, and may be a wide-area one; between two data centers it may be the open Internet or some other networking infrastructure, such as a private line.  What follows is written for the Internet, the hardest case, and holds for each.

- **Addresses.**  Each end sends UDP over IPv4 to the fixed `--dest` and receives on `--listen`, so each needs an address and a port the other can reach.  There is no IPv6, no name lookup and nothing to cross a NAT.
- **Packet size.**  Packets leave with don't-fragment set.  The largest is 1,024 bytes, 1,052 with the IP and UDP headers, which ordinary paths carry whole; a path that cannot drops them, and the far end raises the stall alarm.
- **Mode.**  The program runs the quantum-safe exchange, with or without `--mode pq`.  The long-term strength of classical cryptography is uncertain (a quantum computer, or new attacks such as AI-driven ones), and classical mode does not protect a recording from someone who later breaks X25519 and holds the PSK (PROTOCOL-edge.md 5.6), so classical mode is deprecated and switched off: `--mode classical` is refused.
- **Rates.**  Both are given at start-up: `--pps` for the channel this end sends and `--peer-pps` for the one it receives.  In a deployment the network designers fix both rates in the link's hardware, and these options stand in for that.  Each end must be given the other's number; a receiver told another opens no data and raises the stall alarm.  Two rules say where to set them (PROTOCOL-edge.md, "Where the link runs"):
  - **One end holds weights** (the main use, and data center ↔ Internet).  It is the enclave, and the backward channel it sends is the limit: the preset of 500 packets a second, or lower, down to 250 (down to 130 if the forward channel is at its floor).  The forward channel runs at 220 packets a second or more, which is 1.2 Mbit/s of goodput and 1.8 Mbit/s on the wire, and can be raised well above its preset of 2,000; how far is not settled.  A ceiling that a host's operating system imposes is that host's matter and set aside for now: macOS gives the transmit thread no real-time priority above 2,000 packets a second, and Linux has no such limit.
  - **Both ends hold weights** (two data centers).  The forward channel runs at its floor of 220, since it leaves an enclave too, and the backward channel at 488 packets a second or lower, which is 1 Mbit/s on the wire (0.40 Mbit/s of goodput), down to 130.  The budget counts the wire rate: 1 Mbit/s of goodput would be 1,220 packets a second, 2.5 Mbit/s on the wire.

  ```sh
  # both ends hold weights: forward at its floor, backward at 1 Mbit/s on the wire
  ./cdslink --role external --pps 220 --peer-pps 488 ...
  ./cdslink --role enclave  --pps 488 --peer-pps 220 ...
  ```

  The floors keep the two ends' eras within a factor of two of each other, and both rates can go lower if they go down together: forward 90 with backward 130, for one.  Below 400 forward or 250 backward packets a second the rates are measured, not proved, and an outage of the reverse channel can cost an era of data (PROTOCOL-edge.md 3.1, "Setting the rates").
- **An enclave's budget.**  The limit belongs to the enclave, or the data center, not to a link: bounds add over its links.  Each link counts for what its leaving channel puts on the wire, 128 kB a second at the backward preset, or for its application data, 51 kB a second, where its sender is trusted hardware (PROTOCOL-edge.md, "An enclave's budget"; both proved under stated assumptions, [`../formal/`](../formal) `Exfil.lean`).  [`../tools/link_budget.py`](../tools/link_budget.py) adds an enclave's links up, sets the sum against a budget, and checks each link's pair of rates:

  ```sh
  # a data center on three links (the enclave on two, the external on one) whose 1 TB of weights must hold out a year
  python3 ../tools/link_budget.py --hold-days 365 enclave:250:2000 enclave:250:2000 external:220:500
  ```

  A link is written as the options its end here is started with, `ROLE:PPS:PEER_PPS`, with `:trusted` added where the sender is trusted hardware.  With no link named it prints the presets and the floors.  `make budget BUDGET_ARGS="..."` at the repository root runs the same.
- **Floods.**  The receiver takes datagrams from any source address and cheaply rejects what does not authenticate.  Shedding a flood is left to a filter in front of it.
- **Nothing enforces the limits, for now.**  `--pps` is a number this program is given, and the calculator above only adds such numbers up.  In a deployment the rate is baked into the link's hardware and nothing inside the enclave can change it; here nothing holds this program to it, and whoever runs it is assumed to give the right ones (PROTOCOL-edge.md section 8).  Nothing here stops a host that is compromised, or set up wrongly, from sending faster or by another route.  Even fixed in hardware, a link's rate does not stop other traffic leaving the enclave beside it, or hold the enclave to the sum over its links.  The boundary controls of PROTOCOL-edge.md 5.6 are the design for that; they are set aside, and not in this repository.

### Counter files

The sender's counter must never repeat across restarts, because it is the AEAD nonce and the receiver's replay check.  With `--counter-file`, the file holds the first counter this end has not yet promised not to use: at start the program reads it, moves to the next era boundary, writes the value plus `2^22` (`COUNTER_RESERVE_LOG2`; about 35 minutes at 2,000 pps), syncs the file and its directory and renames it into place, and only then sends; during the run the engine writes the next reserve when the counter is within half a reserve of the written value.  The transmit thread never sends a counter the file has not reserved: if the file cannot be written, it sends nothing until it can (`unreserved_ticks`), so a crash can never lead to a counter being reused.  A crash leaves the old value or the new one, never a partial file. With `--high-water-file`, the receiving side persists the highest peer counter it has spent, so a restarted receiver still rejects a recorded earlier run. An unreadable or malformed file is a start-up error for both files; only a file that does not exist yet means "nothing known".

Without `--counter-file` the counter starts from the wall clock in nanoseconds, which outruns any packet rate, and the program prints

```
WARNING: no --counter-file: the counter starts from the clock, so replay protection does not survive a restart (testing only)
```

PROTOCOL-edge.md 5.1 and 5.3 give the rules, including what a rolled-back counter file does (a lock-out reported by the stall alarm, never nonce reuse, because `run_id` is fresh and so are the keys).

### The `DEBUG` statistics

The production build prints only errors, warnings and the one-time start-up report (role, mode, ports, the core and priority the transmit thread got). Everything that depends on the traffic is compiled in only with `DEBUG=1`, because output that depends on what was sent is a side channel.  The statistics are always *counted* (`sender_stats_t`, `receiver_stats_t`, `peer_stats_t`); only the printing is gated.  At exit a debug build prints on standard error:

- **sent**: packets and their size; data, dummy, key and repair symbols; application bytes; eras passed and how many began before the engine's snapshot was ready (`snapshot_late`); missed ticks, late packets, the worst lateness, send errors, ticks not sent because the counter file was not ahead (`unreserved_ticks`).
- **received**: packets accepted; data, dummy and key symbols; application bytes delivered; how many data packets were opened under `K0` and how many under era keys; blocks delivered, recovered from repairs and lost; peer runs adopted, counter jumps that restarted the window (`rejoin`), key objects completed and dropped because the engine's mailbox was full, era keys received from the engine and retired (as too old, or by a stall alarm), stall alarms and how many of them were for silence.
- **dropped**: late, repeated, not ready (data of an era whose key is not held), old run (another run id at or below the high-water mark), untried (another run id over the trial budget), own run (this end's own run id, reflected back), data symbols refused because their block had a row under `K0` or they were in a key row; **rejected**: wrong size, bad version, bad reserved bytes, did not authenticate.
- **engine**: eras prepared (and retried after an ML-KEM sampling failure or a failure of the randomness source), key objects taken from the receive thread, era keys delivered to it and dropped for lack of room, counter reservations, high-water writes, file errors; peer `EK`s seen and dropped as stale, `CT`s seen, for a key no longer held, or rejected, own eras whose data key came from an exchange.

## Design notes

- **Uniform per-tick work.** The packet for tick `t+1` is sealed during tick `t`, and the block's repairs are accumulated one source at a time, so the time a packet leaves does not depend on whether it carries data, a decoy, a key frame or a repair.  Received traffic changes only the encrypted contents of fixed-size rows at fixed positions, never the sender's work per tick or the shape of a block, which is why the key rows are reserved in every block rather than borrowed when needed (PROTOCOL-edge.md 5.5).  The link tests check the timing with a statistical comparison of data and decoy departures.
- **Skipped ticks are losses, not catch-up.** If the transmit thread is held up and misses ticks, it drops them (the counter still advances); the missing symbols are a loss the erasure code absorbs, up to `r` per block.
- **The transmit thread never waits.** It takes no lock, calls nothing in the operating system but the clock (to read it and to sleep until the next tick) and `send()`, and runs no X25519, ML-KEM or HKDF.  It reads the era snapshot once at each era boundary; if the engine is late, it uses the key the previous snapshot already prepared for this era, provided that snapshot's carousel has gone out in full (otherwise `K0`, with decoys, as the receiver cannot have the key), and keeps repeating the previous carousel (`snapshot_late`).  The data key changes only at an era boundary: a snapshot that comes during its era gives the era its carousel and the next era's key, not its own.  The engine prepares an era `PREPARE_AHEAD_BLOCKS = 2` blocks before its boundary: late enough that the encapsulation is made to a fresh peer key, early enough that the snapshot is there when needed.
- **Fixed memory.** The transmit side holds a 256 KiB stream and one block; the receive side a reorder window of nine blocks, four era keys and six reassembly slots; the mailboxes have eight slots each.  Nothing is allocated at run time.
- **Entropy only in the engine.** The only randomness is `getentropy` for the run id, the seeds of each era's key pair and encapsulation, and at start the key from which the receive thread draws the spacing of its trials of new runs (PROTOCOL-edge.md 5.3), all on the main thread, never in the data path.  No software outside this process chooses ephemeral keys.
- **Secrets are wiped** (`secure_zero`) when done: the transmit thread's keys, snapshot, block and stream on stop, and the previous era's key when a new era begins; the receive thread's era keys as the peer's counter passes `KEEP_ERAS` eras beyond them (whether or not new keys arrive) and at a stall alarm by count or by silence, each opened symbol, each delivered slot, and the keys, trial key and window on stop; the engine's decapsulation keys as the transmit thread passes each era boundary, the peer's public key when the receive thread adopts a new run of the peer, and everything else on stop; every ring slot as it is taken, and every snapshot buffer that is neither published nor being read as soon as a newer snapshot is published.
- **Era length and `KEEP_DK`.** A `CT` names a decapsulation key its receiver still holds only if it arrives within `KEEP_DK − 1` of the receiver's own eras after the `EK` was published, so a configuration must satisfy `(KEEP_DK − 1) × own_era_s > own_era_s + carousel_s(send) + carousel_s(receive)` with room for jitter (PROTOCOL-edge.md 4.1).  The default eras of about a second satisfy it with at least 0.4 s to spare; the slowest carousel, the quantum-safe backward one, takes 0.43 s.  Both implementations also check at start-up that an era has room for two full carousel passes (`era_blocks × key_rows ≥ 2 × cycle`).
- **Bootstrap window.** The first era of a run, and any era prepared without a peer key, is under `K0`: pre-shared key and identities only, no forward secrecy.  No data travels in it: the stream waits and the data rows carry decoys until the first era key is in place, about two seconds at a start. A peer `EK` not heard for `KEEP_DK - 1` own eras is dropped (the peer has likely wiped its key, as after an outage of the reverse channel), so the era stays under `K0` and its data waits rather than going out under a key the peer cannot open (`stale_peer_eks`).  Those eras are counted on the transmit counter from when the `EK` arrived, not when the engine took it, and the engine takes what has arrived before it prepares an era, so an engine that was held up neither keeps an old `EK` nor answers one.
- **The stall alarm** (`ALARM stall ...` on standard error, in every build; counted in `stall_alarms`) is measured three ways.  By packet count, on every received datagram, whatever it turns out to be (the wrong size, junk, an earlier run replayed, a peer locked out by a rolled-back counter file): more than `STALL_ERAS` eras' worth of packets at the peer's fixed rate with no new packet under an era key raise it, and the count restarts only when one opens or a run is adopted, never when a key object arrives.  By era number, for authenticated data of the current run that is still under `K0`, checked only after authentication.  And by silence, in time (`silence_alarms`): no *new* packet of the peer's current run, one that authenticates under any key and that the reorder window takes as new, for `STALL_ERAS` eras of the peer's channel at its rate (`--peer-pps`), 2.97 s forward and 2.88 s backward at the presets.  Junk, other runs and replays never restart that clock, and the receive loop reads the clock after every datagram and at every poll timeout (`RECEIVE_POLL_US`), so neither a trickle of junk nor a flood faster than the poll holds the alarm off.  The alarms by count and by silence also wipe era keys that the peer's counter cannot age while its packets do not arrive: by silence, all; by count, those up to the peer's newest era, and only if none of the datagrams it counted was a new packet of the run, since while those come the counter ages the keys itself.  Nothing catches an attacker who withholds the peer's packets and lets them through one at a time: each is new and restarts both clocks (PROTOCOL-edge.md 5.6).  One alarm per `STALL_ERAS` eras while the stall lasts.

See [`tests/README.md`](tests/README.md) for what the tests check.
