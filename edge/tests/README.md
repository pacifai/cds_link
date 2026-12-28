# Tests for the edge link

This directory holds thirteen unit-test programs from twelve sources (`test_modes.c` is built twice), one end-to-end program of twelve tests, an interop script, a throughput and latency sweep, a per-packet benchmark, a threat suite and the recorder of the edge replay demo.

From this directory:

```sh
make            # unit tests, then the end-to-end tests (same as `make test`)
make unit       # the thirteen unit-test programs
make link       # the end-to-end tests
make interop    # against the Python reference
make asan       # unit tests under AddressSanitizer + UndefinedBehaviorSanitizer
make tsan       # stream and ring under ThreadSanitizer
make scale      # the throughput and latency sweep (a measurement)
make threats    # the threat suite
make bench-link # the per-packet benchmark (a measurement)
make demo-data  # record the edge replay demo
make clean
```

`make` builds the crypto library in [`../../core/primitives`](../../core/primitives) first.  The same targets run from the repository root ([docs/BUILDING.md](../../docs/BUILDING.md)).

## Contents

- [Layout](#layout)
- [Unit tests (`make unit`)](#unit-tests-make-unit)
- [End-to-end tests (`make link`)](#end-to-end-tests-make-link)
- [Interop with the Python reference (`make interop`)](#interop-with-the-python-reference-make-interop)
- [Throughput and latency sweep (`make scale`)](#throughput-and-latency-sweep-make-scale)
- [Threat suite (`make threats`)](#threat-suite-make-threats)
- [Per-packet benchmark (`make bench-link`)](#per-packet-benchmark-make-bench-link)
- [Replay demo recordings (`make demo-data`)](#replay-demo-recordings-make-demo-data)

## Layout

```
tests/
├── README.md       this file
├── Makefile        builds and runs everything below; its targets are listed at its top
├── test_stream.c, test_ring.c, test_wire.c, test_block.c, test_session.c,
│   test_keyframe.c, test_exchange.c, test_era.c, test_persist.c, test_receiver.c,
│   test_golden.c, test_modes.c
│                   the unit tests, one program per module
├── test_link.c     the end-to-end tests: real cdslink peers over loopback
├── test_scale.c    the throughput and latency sweep (a measurement)
├── test_threats.c  the threat suite: one scenario per adversary capability
├── bench_link.c    processor time per packet and per era's key exchange (a measurement)
├── demo_record.c   records the scenarios of the edge replay demo (demos/edge/data)
├── link_sim.h      both ends of the link in one process, for test_threats, bench_link and demo_record
├── engine_io_links.h, engine_io_links.c
│                   the model of the FPGA's fixed-rate links: engine_io.h implemented with a queue on
│                   each side of each link and one message per 1 ms slot (PROTOCOL-edge.md 6.3)
├── links_holdup.c  what a held-up engine costs for each length of the links' queues (a measurement)
└── interop.sh      the C peer against the Python reference in ../../ref_python
```

`make` puts its programs here too (`test_*` without `.c`, `*_asan`, `*_tsan`, `cdslink`, and `cdslink_dbg`, the build with statistics that the sweep reads; for a classical run, also `cdslink_classical` and `cdslink_classical_dbg`); git ignores them and `make clean` removes them.  The unit tests also use the harness and vectors of [`../../core/primitives/tests`](../../core/primitives/tests) (`test_main.h`, `vectors/*.h`).

## Unit tests (`make unit`)

One program per module.  Each is a table of `static void test_...(void)` functions run by the shared harness in [`../../core/primitives/tests/test_main.h`](../../core/primitives/tests/test_main.h) (`test_stream` uses only [`check.h`](../../core/primitives/tests/check.h), which lives there too); a failed `CHECK` records the failure and carries on, so one run reports every problem.  Where the Python reference produces a value, the test compares against vectors the reference generated (`../../core/primitives/tests/vectors/*.h`, from `make vectors` in `primitives`).

The random inputs of the unit tests, the threat suites and the end-to-end test's adversary come from the run's seed ([`test_seed.h`](../../core/primitives/tests/test_seed.h)): `TEST_SEED` from the environment, else a fresh one, printed as `seed: TEST_SEED=n` after a failure and at the end.  `TEST_SEED=n make unit` repeats a run's inputs.  Tests that compare with recorded answers, `test_golden`, the benchmark, the hold-up measurement and the demo recorder keep fixed inputs.

| Program | Module | What it checks |
|---|---|---|
| `test_stream` | [`stream.c`](../src/stream.c) | the lock-free byte ring from the feeder to the transmit thread: order, partial takes, full ring, wrap of the ring and of the 32-bit counters, zero lengths, mismatched chunk sizes across wraps, a producer/consumer stress run |
| `test_ring` | [`ring.h`](../include/ring.h) | the mailboxes between the peer's threads: the SPSC ring keeps order and refuses when full, wipes taken slots, survives counter wrap; the triple-buffered snapshot box always yields the latest complete snapshot, uses all three buffers when a reader holds an older one, never writes the buffer being read, and wipes every buffer that is neither published nor being read; both under one producer and one consumer thread |
| `test_wire` | [`wire.c`](../src/wire.c) | header pack/unpack and the three cheap rejections (size, version, reserved bytes); symbol make/parse and capacity; seal/open round trips on both channels; a complete packet the Python sealed opens and re-seals byte for byte; every byte of a packet is bound by the tag; one run's packets cannot be opened under another run's keys; the counter is the nonce; the layout constants |
| `test_block` | [`block.c`](../src/block.c) | the repairs equal an independent one-shot encode; decoys for an empty stream; the stream is cut where the ticks fall; key rows; both channels; in-order delivery with reordering, recovery from exactly `r` losses, loss after the timeout, the window bound, late and repeated packets, a joined stream's prejoin blocks, wiped slots; a block holding `k` symbols is delivered, never pushed out, when a packet far ahead moves the window; copies of one later packet do not time out a block that is still awaited, while as many new later packets do; closing the window before a restart delivers its complete blocks and gives up the rest as prejoin |
| `test_receiver` | [`receiver.c`](../src/receiver.c), through [`link_sim.h`](link_sim.h) | the receive path around restarts of the reorder window: a complete block waiting behind an incomplete one is delivered, its data exact and nothing counted lost, when a counter jump of the run (a rejoin) or the adoption of the peer's new run restarts the window |
| `test_golden` | [`peer.c`](../src/peer.c), [`sender.c`](../src/sender.c), [`receiver.c`](../src/receiver.c), through [`link_sim.h`](link_sim.h) | a recorded trace: every packet two simulated ends send in one fixed run (keying up, data both ways, 5 % loss, a restart of the external end) has the SHA-256 digest recorded in the test (from the tagged commit `fpga-phase0-base`), and so do both ends' receive and engine totals. The era seeds come from a fixed generator in place of the operating system's, so the run repeats byte for byte. A change to the C that alters any packet fails it; the FPGA port is checked against these packets ([`docs/FPGA-PLAN-edge.md`](../../docs/FPGA-PLAN-edge.md)) |
| `test_session` | [`session.c`](../../core/src/session.c), [`channel.c`](../src/channel.c) | the passphrase identities and the keys of a run (`root`, `K0`) equal the Python's; both roles derive the same static secret; key files in the Python's format load the Python's PSK from its two shares and the identities as written, and are refused, leaving nothing behind, for the wrong role, a short share, a low-order peer key or a missing file; in pq mode the ML-KEM keys and the pair secret load, a missing one or a mismatched ML-KEM key pair is refused, and the static secret depends on the pair secret; a key or share file that other users can read or write is refused (mode 0400 or 0600 loads), and so is one longer than 16,383 bytes (one of exactly 16,383 bytes still loads); different passphrases and run ids give different keys; role to channel; the channel presets; key rows per channel and mode; every preset era holds two carousel cycles |
| `test_keyframe` | [`keyframe.c`](../src/keyframe.c) | fragment counts and bytes equal the Python's `Peer._fragments`; the 11-byte header; reassembly in order and shuffled, duplicates, rejections, drop-and-retry, forgetting the finished `CT`s of wiped eras (and nothing else), pruning, table capacity, `EK` and `CT` kept apart |
| `test_exchange` | [`exchange.c`](../../core/src/exchange.c) | both modes driven with the Python's seeds and identities: `EK`, `dk`, `CT` and the era secret equal the Python's; every term of the era secret matters; the identity binding (a `CT` made without the sender's identity, or an `EK` substituted without the receiver's, yields the victim a different secret); fresh seeds give fresh secrets; a low-order point as `EK`, `CT` or identity is refused and produces nothing; a corrupted `CT` gives another secret; in pq mode a quantum attacker who knows every X25519 secret but holds neither ML-KEM identity key still derives a different era secret |
| `test_era` | [`era.c`](../src/era.c), [`schedule.c`](../../core/src/schedule.c) | the engine's schedule (PROTOCOL-edge.md 4.1) from two engines standing for the two ends, in both modes, with key objects crossing as carousel fragments: the carousel sizes; a run with no peer key stays under `K0`; the two ends agree on every era key; the newest peer `EK` wins, a new peer run's `EK` is taken whatever its number, and an `EK` not heard for `KEEP_DK - 1` eras is dropped so the era stays under `K0`; that age runs on the transmit thread's era, from the `EK`'s arrival, so an engine held up and catching up drops an `EK` heard before the stall and uses one that arrived during it; a `CT` for a key not held (including one retired at an era boundary) is dropped; an era key is bound to the peer's run; a skipped era falls back to `K0`; wipe and bounds |
| `test_persist` | [`persist.c`](../src/persist.c) | the counter files: a missing file is reported as `ENOENT` (not as 0: the caller decides), a value is read back, a rewrite replaces it; exactly eight big-endian bytes as the Python's `write_u64_file`; a file of the wrong size is an error; an unwritable path is reported; no temporary file (`<path>.tmp.<pid>`) is left behind; one left by an earlier writer is replaced, and a symbolic link planted at its name is removed, not followed |
| `test_modes`, `test_modes_on` | [`main.c`](../main.c), [`constants.h`](../include/constants.h) section 8 | the mode the program runs in: quantum-safe by default; `--mode pq` accepted; `--mode classical`, which is deprecated, refused with the switch off and accepted with it on; any other word refused.  The file includes `main.c` to reach its command-line parser and is built twice: `test_modes` as the program is shipped, with no switch given, so that the setting in `constants.h` is what is tested, and `test_modes_on` with the switch on, as the programs for the classical runs are built (the refusals they print are expected) |

**Classical mode runs only when asked.**  It is deprecated and switched off (`CLASSICAL_MODE`, [`constants.h`](../include/constants.h) section 8).  Everything here is built with the switch off, as the program ships, and every end-to-end test, the interop runs, the threat suite, the sweep and the benchmark run in quantum-safe mode.  Their classical runs run only with `CLASSICAL=1`:

```sh
make CLASSICAL=1 link        # the end-to-end tests in classical mode
make CLASSICAL=1 interop     # likewise threats, scale and bench-link
```

`CLASSICAL=1` builds its own programs with the switch on, named apart (`cdslink_classical`, `cdslink_classical_dbg`), so a program built one way is never run the other way.  They print a warning at start-up.  The unit tests call the classical code directly, so they need no switch and still check it on every run (`test_exchange` and `test_era` drive both modes).

`make NAME` (for example `make block`) builds and runs one program.  `make asan` runs every unit program under AddressSanitizer and UndefinedBehaviorSanitizer; `make tsan` runs the two lock-free mailboxes (`stream`, `ring`) under ThreadSanitizer.

## End-to-end tests (`make link`)

`test_link` runs the real program, `cdslink`, built here from its sources, as child processes over UDP on loopback (`test_link PATH_TO_CDSLINK [pq|classical]`).

The first three tests run one peer alone.  The test itself receives the channel the peer sends: it holds the other role's keys, so it authenticates, decrypts and reassembles exactly as a receiving peer would.  A peer that never hears from its counterpart stays under `K0`, so the test can open everything with the run's `K0`.  Since a peer normally sends no data under `K0`, these three tests give it the test-only flag `--insecure-k0-data`, which the two-peer tests never use:

- **steady rate** (`test_steady_rate`): the whole stream arrives intact, the counter advances at the requested rate, no gap is a burst, and the first `key_rows` rows of every block carry key frames;
- **data and decoy timing match** (`test_data_and_dummy_timing_match`): data packets and decoys leave at the same offset from their tick (a Welch t-test on the kernel receive timestamps), so timing does not reveal which packets carry data;
- **a stall drops missed ticks** (`test_stall_drops_missed_ticks`): a peer frozen with `SIGSTOP` skips the ticks it missed rather than sending them late in a burst.

The remaining nine run two peers, one in each role, and compare the receiving peer's standard output with the bytes fed to the sending one.  A relay in the test process can sit between them, play the network adversary, and watch which packets still open under `K0`.  A sender holds its data until the first era key is agreed, so a sending peer that has not drained its stream within `E2E_SENDER_MAX_S` (90 s) is stopped and the fact recorded:

- **both channels** (`test_end_to_end_both_channels`): forward and backward deliver the stream intact, and over a run of more than three eras the relay sees the data rows leave `K0` from era 2 on: the exchange ran over the reverse channel;
- **wrong passphrase** (`test_wrong_passphrase_delivers_nothing`): a receiving peer with a different passphrase authenticates nothing and writes nothing.  No era key can be agreed, so the sending peer never puts its data on the wire and the test stops it after its deadline.  The receiving peer, flooded with packets it can never authenticate, raises the stall alarm by packet count, which the test reads from its standard error.  (The both-channels test checks that a healthy link raises none.)
- **silence raises the stall alarm** (`test_silence_raises_stall_alarm`): the sending peer is frozen with `SIGSTOP` for longer than `STALL_ERAS` eras of its channel.  With no packet to prompt it, the receiving peer checks the time at a poll timeout of its receive loop and raises the alarm (`ALARM stall: no new packet of the peer's run ...` on standard error);
- **adversary within budget** (`test_adversary_within_budget`): the relay drops, tampers with, duplicates, reorders, replays and forges packets and injects junk (wrong sizes, versions and reserved bytes) and made-up run ids, from a generator seeded from the run's seed (`TEST_SEED` repeats a run's attacks); the stream still arrives intact and nothing injected is delivered.  The relay erases (drops or tampers with) at most `r` packets of any one block, so the loss stays within the budget.  (Left to the seed alone, a run could lose more than `r` packets of a block; at these rates that is rare.)
- **loss beyond the budget** (`test_loss_beyond_budget_is_one_hole`): dropping `r + 1` packets of one block loses exactly that block, as one hole in the stream, with everything around it intact and in order;
- **loss at the budget** (`test_loss_at_budget_is_repaired`): dropping exactly `r` packets of one block is repaired in full;
- **an old run is not replayed** (`test_old_run_is_not_replayed`): the relay records run A, the sending peer restarts (new run id, higher counter), and every packet of A is replayed into run B; the receiver adopts B within a block and delivers A's bytes once, then B's once, and nothing else: the replays are below its high-water mark;
- **an unknown run costs no more than a bad tag** (`test_unknown_run_costs_no_more_than_a_bad_tag`): per genuine packet the relay injects copies with a never-seen run id, and in a second run copies with a bad tag; the receiving peer's CPU time per injected packet (from `wait4`, over a run with nothing injected) is no higher for the made-up run ids than for the bad tags: the trial budget of PROTOCOL-edge.md 5.3;
- **persisted counters survive restarts** (`test_persisted_counters_survive_restarts`): with `--counter-file` and `--high-water-file`, both ends restart and run A's recorded packets are replayed into run B; the restarted receiver still rejects them, because its high-water mark survived, and B's counters start above the reserve A had written.

**Permissions.** The transmit thread asks for real-time priority and locked memory.  Without them it still runs, with a warning, but other work can then delay it and it skips ticks, each one a lost packet; more than `r` in one block lose that block.  `test_link` checks for both at start-up.  If either is denied it prints a notice and skips (`[SKIP]`, not a failure) the ten tests that would then fail by chance: the three timing tests and every test that wants the stream delivered exactly.  Only `test_wrong_passphrase_delivers_nothing` and `test_silence_raises_stall_alarm`, which want nothing delivered, still run.  On macOS an ordinary user usually has both, though the grant is occasionally denied under load; on Linux they usually need root or raised limits:

```sh
sudo make link
# or, as an ordinary user, if the limits allow it:
ulimit -r 50; ulimit -l unlimited; make link
```

`make DEBUG=1 link` builds the program with its statistics report (see the [link README](../README.md)), which then appears on standard error at the end of each run.

## Interop with the Python reference (`make interop`)

[`interop.sh`](interop.sh) pairs one C peer with one Python peer ([`../../ref_python/pipe_tool.py`](../../ref_python/pipe_tool.py), one end of the link as a raw byte pipe), pipes a file through the link, and compares what comes out: in both directions (C to Python and Python to C), on both channels, four runs in all.  Both peers send all the time, so every run also exercises the key exchange over the reverse channel; the forward runs last several eras.  Each sending peer gets `DEADLINE` seconds (120 by default) to drain, after which the run is failed rather than hanging.  The Python peer takes the opposite role to the C peer.  It needs a Python with `numpy`, `cryptography` and `kyber-py`; set `PY` to that interpreter, as in `PY=/path/to/venv/bin/python3 make interop`.  Without `PY` it is `python3` if that can load the reference, else `~/.venvs/cds-vectors/bin/python3`; if neither can, the run fails at once and says so.

## Throughput and latency sweep (`make scale`)

[`test_scale.c`](test_scale.c) is the C counterpart of `ref_python/link_tests.py sweep`, with latency added.  It is a measurement, not part of `make test`, and takes about two minutes.

It sweeps the forward rate because that is the rate a deployment moves: up where the forward channel enters an enclave, and down to a limit where the external is a data center that holds weights too, while the backward channel always leaves an enclave and stays at its limit (PROTOCOL-edge.md, "Where the link runs").  Low rates in `--pps-list` show how far down it can go (PROTOCOL-edge.md 3.1).

For each forward packet rate (default 1,000 to 16,000; the backward channel stays at its preset of 500 a second) it starts two real peers, a `DEBUG` build (`cdslink_dbg`) so that each prints its own counters at exit, with a relay on each channel that forwards and timestamps every packet.  Once a probe record has crossed each channel, both senders are offered 1,000-byte records at 90 % of their channel's goodput bound for 5 seconds, written in batches every millisecond.  The offer is open loop: each record carries the time it was due, so falling behind shows up as latency.

| Column | Meaning |
|---|---|
| achieved, late (wire) | the relay's view: packets a second, and the share more than half an interval (and 0.2 ms) behind the sender's schedule |
| late (tx), worst late | the transmit thread's own count and its worst lateness |
| fwd goodput / bound | whole records delivered in the window, against `(k − key_rows) / m` of the rate |
| keyed eras | the share of the forward sender's eras sealed under an era key, over the whole run (the first two are under `K0` by design); an era under `K0` carries decoys while its data waits |
| lost, not ready, miss | lost blocks and packets dropped for want of an era key (from the receiving peer), and records never delivered |
| late snaps | eras begun before the engine's snapshot was ready, both ends |
| latency p50 … max | from a record being due to its arrival at the far end, in ms and in block times (`m` intervals) |

A rate is **sustained** when the wire rate is within 5 % of the target, under 5 % of packets are late, no block is lost and no record is missing in either direction, and both channels are keyed.  Otherwise the verdict names what failed, and a peer that will not start is reported with its reason.

```sh
make scale
make scale SCALE_ARGS="--pps-list 1000,2000 --seconds 10 --load 0.5 --batch-ms 0"
```

**On macOS the transmit thread has no real-time priority above 2,000 packets a second.**  It asks the scheduler for a tenth of its interval as computation time, and macOS rejects a real-time reservation under 50 µs (`src/platform/sender_mac.c`).  From 2,400 pps up the peer prints a warning and runs at ordinary priority, so its timing is unprotected: on an idle machine a 10-second sweep still sustained 2,400 pps with no late packets, but at 4,000 pps it lost a block, and other load on the host would show on the wire.

**Eras keep their length in seconds at every rate** (PROTOCOL-edge.md 3.1, "Eras at other rates"), so the sweep starts the enclave with `--peer-pps` set to the forward rate.  If the keyed-eras column falls well below 90 %, the sweep says so; the usual cause is two ends given different rates for one channel.

## Threat suite (`make threats`)

[`test_threats.c`](test_threats.c) is the C counterpart of `ref_python/link_tests.py threats`: the same 25 scenarios and four of its own, 29 in all, one per capability of the adversary in the [threat model](../../ref_python/README.md#threat-model).  Each is reported **PASS** (the protocol held), **GAP** (a documented weakness, shown on every run) or **FAIL** (unexpected), with the evidence on the same line; the exit status is non-zero only for a FAIL.  Expect no FAIL and one GAP in quantum-safe mode: replaying the window-reset blocks, one of the C's own scenarios (PROTOCOL-edge.md 5.6).  A classical run shows two more (a quantum adversary with the PSK, passive and active), as in the Python.  It takes about 15 seconds and is not part of `make test`.

**Offline scenarios (27).**  Both ends of the link run in the test process, built from the program's own sources: [`link_sim.h`](link_sim.h), shared with the per-packet benchmark, `#include`s `peer.c`, `sender.c` and `receiver.c` (with `sender_thread.c` and `receiver_thread.c`), so it can call their per-packet functions (`prepare`, `receive_turn`, `process_packet`, `publish_era`, `drain_keys`) with no sockets and no threads.  A simulator plays the network, and its time is the clock the receive path reads for the silence alarm; a poll timeout of the receive loop happens only where a scenario makes one.  It takes each packet the transmit side prepares, passes it through an adversary and on to the other end's receive path, and steps each end's engine every simulated millisecond.  Forward and backward packets go 4:1, the ratio of the presets' rates.  Channels, eras and every other constant are the presets of `constants.h`.  Inside `receiver.c`, delivered bytes go to a buffer per end and every AEAD open is counted, so a scenario can show that a packet was dropped before any cryptography.  For a given `TEST_SEED` these scenarios are deterministic apart from the key material:

| Scenario | What a pass shows |
|---|---|
| reading the traffic; packet size and volume | no plaintext on the wire, ciphertext entropy near 8 bits a byte; an idle link sends the same packets, of the same sizes and with the same key rows, as a busy one |
| random packets; forgeries with a genuine header | all rejected; the receiver accepts exactly what an attack-free control run accepts; data intact, one run |
| corrupting packets | a corrupted packet is worth exactly a lost one: the receiver's counts equal a run that dropped the same packets |
| dropping packets | loss within `r` per block is repaired; bursts beyond `r` lose whole blocks, and no wrong byte is delivered |
| replays within a run; reordering 24 deep | each packet delivered once, old replays counted late with no AEAD; reordering loses nothing |
| far-future counters of the real run | one failed AEAD each, and nothing else changes: no rejoin, window, high-water mark, run or keys |
| unknown run ids | at most one trial per `m` packets above the high-water mark, nothing adopted; below it, dropped as `old_run` with no AEAD |
| replay of a recorded earlier run | after a restart, run A's packets are all dropped as `old_run` with no AEAD; run B's data intact |
| recording now, decrypting later; breaking into a peer | once `K_g` and `dk_j` are wiped, nothing either end still holds opens the recorded packets; a copy of the receiver's state does not yield a later era key |
| a stolen PSK (decrypt, impersonate) | with the PSK alone no packet opens and a spoofed new run is not adopted, while one started by the identity holder is |
| peer restart | the new run is adopted within a block, both directions are under fresh era keys within two eras, then data is intact both ways |
| a stolen identity key and the PSK | the thief can start a run the enclave adopts (a denial of service), but its `CT` gives the enclave a different era key and its data is rejected |
| replaying the window-reset blocks | GAP: a holder of one end's keys with a recording gets the last few blocks delivered a second time -- a second run adopted above the mark re-adopts the live run and resets the window back, and the recorded blocks replay under the window check, not the mark; old data, no new (PROTOCOL-edge.md 5.6) |
| key rows at public positions | with the era key held, destroying every key row is repaired and keys keep coming; without it, destroying key rows and repairs starves the receiver and raises the stall alarm, and it recovers once the drops stop |
| loss detection | a half-delivered block is given up after `LOSS_TIMEOUT_BLOCKS` blocks' worth of later packets, not before, and nothing else is reported lost |
| delaying the stream | blocks held back and released in bursts are all delivered |
| replaying a packet the window waits on | one recorded data row of an incomplete block, replayed for two and a half stall intervals, is counted as a repeat each time and does not keep the stall alarm quiet: it fires twice |
| junk and replays against the silence alarm | with the forward channel cut, the silence alarm fires after `STALL_ERAS` eras of the channel (2.97 s) and wipes the enclave's era keys, even though a recorded packet of the run is replayed every 2.9 s, or junk of three kinds (wrong size, made-up runs, forged packets of the run) arrives every 20 ms with no poll timeout between.  A flood of more than `STALL_ERAS` eras' worth of packets raises the alarm by count, which wipes the keys up to the peer's newest era; when the flood comes a few blocks into an era with genuine traffic still flowing, the carousel's next copy of that era's `CT` brings its key back within two carousel passes.  Twenty made-up runs ahead of every genuine packet from the start (as in `test_link`'s cost test) fire the alarm by count again and again while the link keys up, but wipe no key, since the run's key rows keep coming, and the data arrives intact.  Genuine traffic with junk raises none |
| holding up the sending engine | the external's engine held up for 1.8 to 4 eras with 6 MB queued, then let go: no block lost, no data packet sealed under a key the enclave could not have, the stream intact |
| starving the trials of a new run | the enclave restarts; ahead of every genuine forward packet an injector puts a packet of a made-up run at a data-row and at a key-row position, so as to take every trial: the trials' random spacing still lands on a genuine key row, and the run is adopted within three eras |
| a quantum adversary with the PSK (passive, active) | classical mode: GAP, the attacker reads and poses as either end.  Quantum-safe mode: without an ML-KEM identity key or the pair secret it can neither read nor key an era, though the same attempt with the real keys succeeds |

Two scenarios test what the C does where it differs from the Python.  The C receiver reads no clock in handling a packet (its receive loop reads one only for the silence alarm).  So the Python's "time-based loss detection" is **loss detection** by new later packets here (repeats do not count), and the Python's "delaying the stream" also requires a delay alarm, which the C receiver does not have; here it checks delivery only.

**Live scenarios (2).**  These run real peers over loopback, so they need real-time priority and locked memory as `make link` does.  They use `cdslink_dbg`, the build that reports its statistics at exit:

- **send rate independent of data**: a lone external peer (with `--insecure-k0-data`, so that its data goes out under `K0` with no partner) sends the same number of packets in 1.5 s idle as busy, within 3 %, and only the busy run carries data.  It also reports the peer's missed ticks and the test's longest wait for a packet, so a short count can be blamed on the sender or on the test;
- **live attack, both directions**: two peers, each fed data, with a relay on each channel that drops and corrupts packets (never more than `r - 1` of a block) and injects random packets, far-future counters of the real run, unknown run ids and replays, for 8 s.  Both streams must arrive intact; since data travels only under era keys, that shows both directions keyed, and the peers' reports give the eras keyed and the blocks lost.

```sh
make threats
make threats THREATS_ARGS="--offline"        # without the live scenarios
THREATS_VERBOSE=1 make threats               # also the receivers' alarms and the peers' reports
make CLASSICAL=1 threats                     # classical mode: two more documented gaps
make threats-links                           # the offline scenarios on the model of the fixed-rate links
make links-holdup                            # what a held-up engine costs, by queue length
```

**On the link model.**  `make threats-links` builds the same `test_threats.c` with `-DENGINE_IO_LINKS`, so the engine reaches the two diodes through [`engine_io_links.c`](engine_io_links.c) in place of the mailboxes: one message per 1 ms slot on each link, a queue on each side, the oldest message dropped when a queue is full, status values sampled once per slot, and key objects dated by the receive diode's slot count.  `LINKS_OBJECT_QUEUE` and `LINKS_KEY_QUEUE` in the environment set the two queue lengths.  The verdicts are the same as on the mailboxes.  Where a scenario steps an engine by hand while the simulated time stands still, the simulator lets a slot of that end's links pass around the step, so that what the step is meant to pick up or hand on can cross.

## Per-packet benchmark (`make bench-link`)

[`bench_link.c`](bench_link.c) is the C counterpart of `ref_python/link_tests.py bench`, and prints Table 3 (quantum-safe) of [`Overview.pptx`](../../docs/Overview.pptx) in the slides' rows; `make CLASSICAL=1 bench-link` prints Table 1 (classical).  It uses the threat suite's in-process link ([`link_sim.h`](link_sim.h)): once both directions are under era keys, it times, per packet and per direction, the transmit thread's work for one tick (`count_sent_symbol` and `prepare`: coding and sealing the next packet, without the `send()` call), the receive path (`drain_keys` and `process_packet`) with nothing lost, and the receive path with 10 % of packets dropped at random, so that Reed–Solomon decoding rebuilds them.  The other direction keeps running between timed packets and the engines step every simulated millisecond, outside the timed regions.  Each figure is the median of 7 rounds of 1,200 (forward) or 800 (backward) packets.  The maximum packet rate is one million divided by the slower of sending and receiving with loss, as in the Python; the raw rate is that times the packet size.

Two differences from the Python's table:

- The C does the era's key exchange on the main thread, so it is not part of the per-packet figures.  It is timed on its own: one key generation, encapsulation and decapsulation, both ends together.
- The key exchange's time depends on the build.  The in-house X25519 (`BACKEND=src`) takes about 0.5 ms an operation, against tens of microseconds for OpenSSL, which the Python uses.  The default build takes X25519 from the vendored library and is close to the Python: about 0.45 ms an era in classical mode and 0.7 ms in quantum-safe mode, against 6.5 and 8.4 ms with the in-house code (2026-12-13, on an Apple-silicon MacBook Air in a Linux VM with gcc).  The Python's classical exchange takes about 360 µs.

The notes under each table give the range over the rounds and the blocks the random loss cost against the number expected by chance (more than `r` of a block's `m` packets lost).  It takes a few seconds and needs no privileges; run it on an otherwise idle machine.

```sh
make bench-link
make CLASSICAL=1 bench-link          # classical mode (Table 1)
```

## Replay demo recordings (`make demo-data`)

[`demo_record.c`](demo_record.c) records the scenarios of the edge link replay demo ([`../../demos/edge`](../../demos/edge), trace format in [`../../demos/README.md`](../../demos/README.md#recording-format)) and writes `../../demos/edge/data/index.js` and one `<id>.js` per scenario.  It uses the threat suite's in-process link ([`link_sim.h`](link_sim.h)) and its adversaries: drops within and beyond the repair budget, bit flips, injected and forged packets, replays, reordering, a replayed earlier run, an idle link beside a busy one, and the passive quantum attacker in both modes.  Each scenario is two runs with the same mode, seed and input, recorded over a window of 48 forward blocks once era keys are in use.  What each packet carried comes from the sender's counters, what the receiver did with it from the receiver's counters and AEAD count before and after it, and what became of each block from the return values of the reorder window (`rx_window_next` and `rx_window_insert`, routed through two thin wrappers in `demo_record.c`).  The counters in a trace are the receiver's own totals over the window; `tools/demo_check.py` recounts them from the events.  Every check under a verdict is tested in the run; if one fails the scenario is not written and the program exits 1.  The output is deterministic: recording twice gives the same bytes, apart from `--source` and `--date`.

```sh
make demo-data                                         # record every scenario
./demo_record --list                                   # the scenario ids
./demo_record --out /tmp/edge-data --only corrupt --source test --date 2026-11-25
python3 ../../tools/demo_check.py ../../demos/edge     # validate the traces
```
