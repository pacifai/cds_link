# edge
## The edge link's C peer: fixed-rate, encrypted, erasure-coded

This folder holds one end of the edge link as one program, `cdslink`.  Each end sends one channel and receives the other: the **external** sends the forward channel and receives the backward one, the **enclave** the reverse.  The program implements the protocol in [`../SPEC/PROTOCOL-edge.md`](../SPEC/PROTOCOL-edge.md), shared byte for byte with the Python reference in [`../ref_python`](../ref_python).

Its main use joins a weight enclave (a subnet that holds model weights) to a subnet of agents that send it requests: the enclave runs the enclave role, the agents subnet's gateway the external role.  The two are usually on one local network, sometimes a wide-area one.  The link is built to cross the open Internet, so it can also join data centers.

The backward channel leaves the enclave and carries the model's answers, shared by every agent.  It is held to a low rate, which bounds what can leak out through the link.  The forward channel enters the enclave and can be much faster, or slowed to its floor when the external end holds weights too ([Across the network](#across-the-network)).

```
stdin ─▶ feeder ─▶ stream ─▶ transmit thread ─▶ UDP      (the channel this role sends)
                             block build, key rows, seal, one packet per tick

UDP ─▶ receive thread ─▶ stdout                           (the channel this role receives)
       header checks, key by position and era, open, reorder window, deliver in order

engine (the main thread): era keys, key pairs, encapsulation and decapsulation,
                          the counter and high-water files
```

The four threads (feeder, transmit, receive, engine) never share a lock.  The feeder hands bytes to the transmit thread through the lock-free stream.  The engine publishes one *era snapshot* per era for the transmit thread (a triple-buffered box).  The receive thread hands completed key objects to the engine and takes era keys back from it (two single-producer, single-consumer rings, "SPSC").  Nothing else crosses between them ([`include/ring.h`](include/ring.h), PROTOCOL-edge.md section 6).  One unintended exception comes from vendored code: the RFC 6234 SHA-256 of the default backend has a file-scope scratch variable, and both the engine and the receive thread hash.  At the Makefile's `-O2` the compiler removes it, and the primitives' `make test` checks that; built without optimization, the program could compute a wrong key ([details](../core/primitives/third_party/README.md#a-shared-variable-in-the-rfcs-sha-code)).

- **Byte stream, not messages.** Whatever is written on standard input is sent, in order, cut into fixed-size symbols wherever the ticks fall.  The receiving end writes the recovered bytes to standard output with no framing added.  An application that needs record boundaries frames them itself.  Where many agents share the link, a gateway at each end does that, matches answers to requests and shares the backward channel among the agents; none is in this repository (PROTOCOL-edge.md section 8, "Open").
- **Constant rate.** One packet leaves at every tick.  When the stream has nothing to send, or the era is still under `K0` (no era key agreed yet), the data rows are decoys (`T_DUMMY`); encryption makes them indistinguishable from data on the wire.
- **Erasure coding.** Every `m` consecutive packets form a block: `k` carry the stream, `r = m − k` carry Reed–Solomon repairs, so any `k` of the `m` rebuild the block.  The forward channel is `(m, k) = (22, 16)`, the backward `(12, 8)`.  The repairs are built incrementally, one source's contribution per tick, so every tick does the same small amount of work.
- **Two data diodes.** Nothing is acknowledged on either channel; loss up to `r` per block is repaired, and a larger loss is a hole in the stream.  The only thing one direction learns from the other is the peer's newest public key, read by the engine once per era.

## Contents

- [The protocol, in brief](#the-protocol-in-brief)
- [Keys to provision](#keys-to-provision)
- [Layout](#layout)
- [Building and running](#building-and-running)
  - [Across the network](#across-the-network)
  - [Counter files](#counter-files)
  - [The `DEBUG` statistics](#the-debug-statistics)
- [Design notes](#design-notes)

## The protocol, in brief

The wire format, the keys and the key schedule are those of [`../SPEC/PROTOCOL-edge.md`](../SPEC/PROTOCOL-edge.md), byte for byte the same as the Python reference; the spec is the only place they are written out.  In short:

- **Packets** (PROTOCOL-edge.md 1): a 32-byte header (version 9, `run_id`, the 8-byte counter), then one sealed symbol and its tag.  The counter is the nonce, and everything about a packet's place is a function of it: block, index, era, and whether the row is a key row, a data row or a repair.  A wrong size, version or reserved byte is rejected before any key work.
- **Keys** (PROTOCOL-edge.md 2): `K0` per sender run, from the PSK and the identity keys, seals the key rows; an era key `K_g`, from a fresh exchange per era and direction, seals the data rows and repairs.  An era without an era key is under `K0` and carries decoys only, and a receiver delivers no data from a block in which any data row or repair opened under `K0`.
- **Key rows and the carousel** (PROTOCOL-edge.md 3): the first `key_rows` rows of every block cycle through the fragments of `EK(g)`, `CT(g)` and `CT(g+1)`, the public key and ciphertexts of the era exchange.  The presets are in [`include/constants.h`](include/constants.h) section 4.  At other packet rates, eras keep the preset's length in seconds (PROTOCOL-edge.md 3.1, `era_channel_at_rate`), which is why `--peer-pps` must match the other end's `--pps`.

## Keys to provision

In production each end loads its secrets from two files, in the format `python3 ../ref_python/secure_link.py --keygen DIR` writes:

- a key file: `role`, `secret-key`, `peer-public-key`, `psk-share-a`, and for `pq` mode `kem-secret-key`, `peer-kem-public-key` and `pair-secret`;
- a share file, `psk-share-b`, kept somewhere else (another disk, a token, a separately provisioned secret store).

The pre-shared key (PSK) is derived from both shares, so a leak from one location does not reveal it.  In `pq` mode the ML-KEM keys are checked at start-up: this end's must decapsulate what is encapsulated to it, and the peer's must be a valid encapsulation key.  Both files must be readable and writable by their owner alone (mode 0600, as `--keygen` makes them); otherwise the program refuses them and prints the `chmod` that fixes it.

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
├── tests/           unit and end-to-end tests, interop with the Python, the threat suite, the sweep,
│                    the per-packet benchmark and the demo recorder; see tests/README.md
└── fpga/            the edge link on an FPGA: the RTL package generated from this C
```

| File | Role in the link |
|---|---|
| [`main.c`](main.c) | the command line, the feeder thread from standard input, the engine loop, the `DEBUG` statistics |
| [`src/peer.c`](src/peer.c) | one end of the link: starts the two threads, runs the engine, owns the mailboxes and the counter files |
| [`include/engine_io.h`](include/engine_io.h), [`src/engine_io_threads.c`](src/engine_io_threads.c) | the engine's only access to the transmit and receive sides: eight functions, one group per side, implemented with the mailboxes and atomic variables |
| [`src/sender.c`](src/sender.c) | the transmit side's per-packet code: one sealed packet per counter, key rows from the era snapshot. No operating-system code |
| [`src/sender_thread.c`](src/sender_thread.c) | the transmit thread: the socket and the clock, one packet sent per tick, missed ticks dropped |
| [`src/receiver.c`](src/receiver.c) | the receive side's per-packet code: header checks, key by position and era, run adoption and the trial budgets, open, reorder window, delivery, key-frame reassembly, the stall alarms. No operating-system code |
| [`src/receiver_thread.c`](src/receiver_thread.c) | the receive thread: the socket, the receive loop, delivered bytes to standard output and alarms to standard error |
| [`src/era.c`](src/era.c) | the engine: era snapshots and the carousel, around the once-per-era schedule the guard shares ([`../core/src/schedule.c`](../core/src/schedule.c): key pairs and decapsulation keys, peer `EK`/`CT` into era secrets); the era length at a given packet rate (`era_channel_at_rate`) |
| [`../core/src/exchange.c`](../core/src/exchange.c) | the era exchange: `keygen`, `encaps`, `decaps` in classical and quantum-safe mode, seeded (shared with the guard, which adds a third mode) |
| [`src/keyframe.c`](src/keyframe.c) | key objects cut into `T_KEY` fragments and put back together |
| [`src/persist.c`](src/persist.c) | the counter and high-water files: one 8-byte value, written atomically |
| [`src/stream.c`](src/stream.c) | the lock-free byte ring from the feeder to the transmit thread |
| [`src/block.c`](src/block.c) | erasure-coded blocks: incremental repairs on the way out, the reorder window on the way in |
| [`src/wire.c`](src/wire.c) | the wire format: header, seal/open, symbols |
| [`../core/src/session.c`](../core/src/session.c) | the long-term secrets from the text of the key files (or a passphrase, for tests), the keys of one run (`run_id`, `root`, `K0`) (shared with the guard) |
| [`../core/src/session_file.c`](../core/src/session_file.c) | reads the key files and hands their text to `session.c` (shared with the guard) |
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
```

`make` builds the crypto library in [`../core/primitives`](../core/primitives) first.  The repository-wide targets are in [docs/BUILDING.md](../docs/BUILDING.md).

```sh
./cdslink --role enclave|external (--key-file F --psk-share-file F | --secret PHRASE)
          --listen PORT --dest IP:PORT --pps N
          [--mode pq] [--cpu N] [--counter-file F] [--high-water-file F] [--exit-after-eof]
          [--peer-pps N] [--insecure-k0-data] < input > output
```

| Option | Meaning |
|---|---|
| `--role {enclave,external}` | which end this is; fixes which channel is sent and which received.  The enclave sends the limited one |
| `--key-file F` | this end's key file: its identity secret, the peer's public key, the PSK's first share |
| `--psk-share-file F` | the PSK's second share, kept apart from the key file |
| `--secret PHRASE` | testing only, in place of the two files: every key from one passphrase |
| `--insecure-k0-data` | testing only: send data under `K0`, for a peer with no partner (the single-peer timing tests) |
| `--listen PORT` | the UDP port to receive on |
| `--dest IP:PORT` | where the other end receives |
| `--pps N` | packets per second on the channel this end sends (presets: 2,000 forward, 500 backward).  On a channel that leaves an enclave this is the exfiltration bound; on one that enters, it is what the hosts sustain.  Floors and examples are under [Across the network](#across-the-network) |
| `--peer-pps N` | the other end's packet rate, which must equal that end's `--pps`.  It sets the era length of the channel this end receives and times the silence alarm.  Default: the preset of the channel it receives.  A rate at which an era would need more than 65,535 blocks (above about 1.46 million packets a second forward, 819,000 backward) is refused, for `--pps` too |
| `--mode pq` | the exchange: X25519 with ML-KEM-768, the quantum-safe mode, and the default.  `classical` (X25519 alone) is deprecated and refused unless the program was built with `CLASSICAL_MODE` on ([`include/constants.h`](include/constants.h) section 8), as the classical test runs build it.  Classical mode does not protect a recording from someone who later breaks X25519 and holds the PSK (PROTOCOL-edge.md 5.6) |
| `--cpu N` | the core for the transmit thread (Linux; chosen automatically if absent).  The engine, receive and feeder threads are kept off it: the main thread leaves that core before it starts them, and they inherit its placement |
| `--counter-file F` | persists this end's packet counter across restarts |
| `--high-water-file F` | persists the highest counter accepted from the peer |
| `--exit-after-eof` | exit once standard input has ended and everything fed has been sent |

Ctrl-C or `kill` ends the run cleanly, and so does a reader of standard output that goes away: the write fails (SIGPIPE is ignored), the failure is reported once, and the program exits with status 1 after its usual shutdown.  On Linux the transmit thread's real-time priority and locked memory usually need root, `CAP_SYS_NICE` and `CAP_IPC_LOCK`, or matching `ulimit`s; on macOS an ordinary user can have both.

### Across the network

Between two data centers the path may be the open Internet or a private line.  What follows is written for the Internet, the hardest case, and holds for local and wide-area networks too.

- **Addresses.**  Each end sends UDP over IPv4 to the fixed `--dest` and receives on `--listen`, so each needs an address and a port the other can reach.  There is no IPv6, no name lookup and nothing to cross a NAT.
- **Packet size.**  Packets leave with don't-fragment set.  The largest is 1,024 bytes, 1,052 with the IP and UDP headers, which ordinary paths carry whole.  A path that cannot carry them drops them, and the far end raises the stall alarm.
- **Rates.**  `--pps` sets the channel this end sends and `--peer-pps` the one it receives.  In a deployment the network designers would fix both rates in the link's hardware; these options stand in for that.  A receiver given the wrong `--peer-pps` opens no data and raises the stall alarm.  Two rules say where to set the rates (PROTOCOL-edge.md, "Where the link runs"):
  - **One end holds weights** (the main use, and data center ↔ Internet).  That end is the enclave, and the backward channel it sends is the limit: the preset of 500 packets a second or lower, down to 250 (down to 130 if the forward channel is at its floor).  The forward channel runs at 220 packets a second or more: 1.2 Mbit/s of goodput (application data), 1.8 Mbit/s on the wire (PROTOCOL-edge.md 3.1, "How high").  These rules ignore operating-system ceilings: macOS gives the transmit thread no real-time priority above 2,000 packets a second; Linux has no such limit.
  - **Both ends hold weights** (two data centers).  The forward channel runs at its floor of 220, since it leaves an enclave too, and the backward channel at 488 packets a second or lower, which is 1 Mbit/s on the wire (0.40 Mbit/s of goodput), down to 130.  The budget counts the wire rate: 1 Mbit/s of goodput would be 1,220 packets a second, 2.5 Mbit/s on the wire.

  ```sh
  # both ends hold weights: forward at its floor, backward at 1 Mbit/s on the wire
  ./cdslink --role external --pps 220 --peer-pps 488 ...
  ./cdslink --role enclave  --pps 488 --peer-pps 220 ...
  ```

  The floors keep the two ends' eras within a factor of two of each other, and both rates can go lower if they go down together: for example, forward 90 with backward 130.  Below 400 forward or 250 backward packets a second the rates are measured, not proved, and an outage of the reverse channel can cost an era of data (PROTOCOL-edge.md 3.1, "Setting the rates").
- **An enclave's budget.**  The limit belongs to the enclave, or the data center, not to a link: bounds add over its links.  Each link counts at the rate its leaving channel puts on the wire (128 kB a second at the backward preset), or at its application-data rate (51 kB a second) when its sender is trusted hardware (PROTOCOL-edge.md, "An enclave's budget"; both proved under stated assumptions in [`../formal/CdsLink/Exfil.lean`](../formal/CdsLink/Exfil.lean)).  [`../tools/link_budget.py`](../tools/link_budget.py) totals an enclave's links, compares the sum with a budget, and checks each link's pair of rates:

  ```sh
  # a data center on three links (the enclave on two, the external on one) whose 1 TB of weights must hold out a year
  python3 ../tools/link_budget.py --hold-days 365 enclave:250:2000 enclave:250:2000 external:220:500
  ```

  Each link is written `ROLE:PPS:PEER_PPS`, the options its end in this enclave is started with, plus `:trusted` where the sender is trusted hardware.  With no link named it prints the presets and the floors.  `make budget BUDGET_ARGS="..."` at the repository root runs the same.
- **Floods.**  The receiver takes datagrams from any source address and cheaply rejects what does not authenticate.  Shedding a flood is left to a filter in front of it.
- **Nothing here enforces the limits.**  `--pps` is a number this program is given, and the calculator above only adds such numbers.  Nothing here holds the program to its rate, or stops other traffic leaving the enclave beside the link ([PROTOCOL-edge.md section 8](../SPEC/PROTOCOL-edge.md#8-decisions)).

### Counter files

The sender's counter must never repeat across restarts, because it is the AEAD nonce and the receiver's replay check.  With `--counter-file`, the file holds a ceiling: this end has used no counter at or above it.  At start the program reads it and moves to the next era boundary.  It then writes the value plus `2^22` (`COUNTER_RESERVE_LOG2`; about 35 minutes at 2,000 pps) to a temporary file, syncs it, renames it into place and syncs the directory, and only then sends.  During the run the engine writes the next reserve when the counter comes within half a reserve of the written value.  The transmit thread never sends a counter the file has not reserved: if the file cannot be written, it sends nothing until it can (`unreserved_ticks`), so a crash can never lead to a counter being reused.  A crash leaves the old value or the new one, never a partial file.

With `--high-water-file`, the receiving side persists the highest peer counter it has spent, so a restarted receiver still rejects a recorded earlier run.

For both files, an unreadable or malformed file is a start-up error; only a missing file means "nothing known".  A missing counter file starts the counter at 0, and the program prints a warning naming it, since a mistyped or deleted path looks the same as a first start.

Without `--counter-file` the counter starts from the wall clock in nanoseconds, which outruns any packet rate, and the program prints

```
WARNING: no --counter-file: the counter starts from the clock, so replay protection does not survive a restart (testing only)
```

PROTOCOL-edge.md 5.1 and 5.3 give the rules, including what a rolled-back counter file does (a lock-out reported by the stall alarm, never nonce reuse, because `run_id` is fresh and so are the keys).

### The `DEBUG` statistics

The production build prints only errors, warnings and the one-time start-up report (role, mode, ports, the core and priority the transmit thread got).  Everything that depends on the traffic is compiled in only with `DEBUG=1`, because output that depends on what was sent is a side channel.  The statistics are always *counted* (`sender_stats_t`, `receiver_stats_t`, `peer_stats_t`); only the printing is gated.  At exit a debug build prints on standard error:

- **sent**: packets and their size; data, decoy, key and repair symbols; application bytes; eras passed and how many began before the engine's snapshot was ready (`snapshot_late`); missed ticks, late packets, the worst lateness, send errors, ticks not sent because the counter file was not ahead (`unreserved_ticks`).
- **received**: packets accepted; data, decoy and key symbols; application bytes delivered; how many data packets were opened under `K0` and how many under era keys; blocks delivered, recovered from repairs and lost; peer runs adopted, counter jumps that restarted the window (`rejoin`), key objects completed and dropped because the engine's mailbox was full, era keys received from the engine and retired (as too old, or by a stall alarm), stall alarms and how many of them were for silence.
- **dropped**: late, repeated, not ready (data of an era whose key is not held), old run (another run id at or below the high-water mark), untried (another run id over the trial budget), own run (this end's own run id, reflected back), data symbols refused because their block had a row under `K0` or they were in a key row; **rejected**: wrong size, bad version, bad reserved bytes, did not authenticate.
- **engine**: eras prepared (and retried after an ML-KEM sampling failure or a failure of the randomness source), key objects taken from the receive thread, era keys delivered to it and dropped for lack of room, counter reservations, high-water writes, file errors; peer `EK`s seen and dropped as stale, `CT`s seen, for a key no longer held, or rejected, own eras whose data key came from an exchange.

## Design notes

- **Uniform per-tick work.** The packet for tick `t+1` is sealed during tick `t`, and the block's repairs are accumulated one source at a time, so the time a packet leaves does not depend on whether it carries data, a decoy, a key frame or a repair.  Received traffic changes only the encrypted contents of fixed-size rows at fixed positions, never the sender's work per tick or the shape of a block, which is why the key rows are reserved in every block rather than borrowed when needed (PROTOCOL-edge.md 5.5).  The link tests check the timing with a statistical comparison of data and decoy departures.
- **Skipped ticks are losses, not catch-up.** If the transmit thread is held up and misses ticks, it drops them (the counter still advances); the missing symbols are a loss the erasure code absorbs, up to `r` per block.
- **The transmit thread never waits.** It takes no lock, calls nothing in the operating system but the clock (to read it and to sleep until the next tick) and `send()`, and runs no X25519, ML-KEM or HKDF.  It reads the era snapshot once at each era boundary.  If the engine is late (`snapshot_late`), the thread keeps repeating the previous carousel and uses the key the previous snapshot prepared for this era, but only if that carousel has gone out in full; otherwise the receiver cannot have the key, so the era runs under `K0` with decoys.  The data key changes only at an era boundary: a snapshot that arrives during its era gives the era its carousel and the next era's key, not its own.  The engine prepares an era `PREPARE_AHEAD_BLOCKS = 2` blocks before its boundary: late enough that the encapsulation is made to a fresh peer key, early enough that the snapshot is there when needed.
- **Fixed memory.** The transmit side holds a 256 KiB stream and one block; the receive side a reorder window of nine blocks, four era keys and six reassembly slots; the mailboxes have eight slots each.  Nothing is allocated at run time.
- **Entropy only in the engine.** The only randomness is `getentropy` for the run id, the seeds of each era's key pair and encapsulation, and at start the key from which the receive thread draws the spacing of its trials of new runs (PROTOCOL-edge.md 5.3), all on the main thread, never in the data path.  No software outside this process chooses ephemeral keys.
- **Secrets are wiped** (`secure_zero`) when done:
  - *the transmit thread's*: the previous era's key when a new era begins; its keys, snapshot, block and stream on stop;
  - *the receive thread's*: era keys as the peer's counter passes `KEEP_ERAS` eras beyond them (whether or not new keys arrive) and at a stall alarm by count or by silence; each opened symbol and each delivered slot; the keys, trial key and window on stop;
  - *the engine's*: decapsulation keys as the transmit thread passes each era boundary; the peer's public key when the receive thread adopts a new run of the peer; everything else on stop;
  - *the mailboxes'*: every ring slot as it is taken, and every snapshot buffer that is neither published nor being read as soon as a newer snapshot is published.
- **Era length and `KEEP_DK`.** A `CT` names a decapsulation key its receiver still holds only if it arrives within `KEEP_DK − 1` of the receiver's own eras after the `EK` was published, so a configuration must satisfy `(KEEP_DK − 1) × own_era_s > own_era_s + carousel_s(send) + carousel_s(receive)` with room for jitter (PROTOCOL-edge.md 4.1).  The default eras of about a second satisfy it with at least 0.4 s to spare; the slowest carousel, the quantum-safe backward one, takes 0.43 s.  Both implementations also check at start-up that an era has room for two full carousel passes (`era_blocks × key_rows ≥ 2 × cycle`).
- **Bootstrap window.** The first era of a run, and any era prepared without a peer key, is under `K0`: pre-shared key and identities only, no forward secrecy.  No data travels in it: the stream waits and the data rows carry decoys until the first era key is in place, about two seconds after start.
- **Stale peer keys.** A peer `EK` not heard for `KEEP_DK - 1` own eras is dropped (`stale_peer_eks`): the peer has likely wiped its key, as after an outage of the reverse channel.  The era then stays under `K0` and its data waits, rather than going out under a key the peer cannot open.  The age is counted on the transmit counter from when the `EK` arrived, not from when the engine took it, and the engine takes what has arrived before it prepares an era.  So an engine that was held up neither keeps an old `EK` nor answers one.
- **The stall alarm** (`ALARM stall ...` on standard error, in every build; counted in `stall_alarms`) is measured three ways:
  - *By packet count*, on every received datagram, whatever it turns out to be (the wrong size, junk, an earlier run replayed, a peer locked out by a rolled-back counter file).  More than `STALL_ERAS` eras' worth of packets at the peer's fixed rate with no new packet under an era key raise it, and the count restarts only when one opens or a run is adopted, never when a key object arrives.
  - *By era number*, for authenticated data of the current run that is still under `K0`, checked only after authentication.
  - *By silence*, in time (`silence_alarms`): for `STALL_ERAS` eras of the peer's channel at its rate (`--peer-pps`), 2.97 s forward and 2.88 s backward at the presets, no *new* packet of the peer's current run (one that authenticates under any key and that the reorder window takes as new).  Junk, other runs and replays never restart that clock.  The receive loop reads the clock after every datagram and at every poll timeout (`RECEIVE_POLL_US`), so neither a trickle of junk nor a flood faster than the poll holds the alarm off.

  The alarms by count and by silence also wipe era keys that the peer's counter cannot age while its packets do not arrive: by silence, all; by count, those up to the peer's newest era, and only if none of the datagrams it counted was a new packet of the run, since while those come the counter ages the keys itself.  One alarm is raised per `STALL_ERAS` eras while the stall lasts.

  Nothing catches an attacker who withholds the peer's packets and lets them through one at a time: each is new and restarts both clocks (PROTOCOL-edge.md 5.6).

See [`tests/README.md`](tests/README.md) for what the tests check.
