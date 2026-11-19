# Tests for the secure link

Nine unit-test programs, one end-to-end program, and an interop script.  All
of them can also be run from the repository root (`make test`, `make unit`,
`make link`, `make interop`, `make asan`, `make tsan`; see `make help` there).

## Unit tests (`make unit`)

One program per module.  Each is a table of `static void test_...(void)`
functions run by the shared harness in [`../../primitives/tests/test_main.h`](../../primitives/tests/test_main.h)
(`test_stream` uses only [`check.h`](check.h)); a failed `CHECK` records the
failure and carries on, so one run reports every problem.  Where the Python
reference produces a value, the test compares against vectors the reference
generated (`../../primitives/tests/vectors/*.h`, from `make vectors` in
`primitives`).

| Program | Module | What it checks |
|---|---|---|
| `test_stream` | [`stream.c`](../src/stream.c) | the lock-free byte ring from the feeder to the transmit thread: order, partial takes, full ring, wrap of the ring and of the 32-bit counters, zero lengths, mismatched chunk sizes across wraps, a producer/consumer stress run |
| `test_ring` | [`ring.h`](../include/ring.h) | the mailboxes between the peer's threads: the SPSC ring keeps order and refuses when full, wipes taken slots, survives counter wrap; the triple-buffered snapshot box always yields the latest complete snapshot, uses all three buffers when a reader holds an older one, never writes the buffer being read, and wipes every buffer that is neither published nor being read; both under one producer and one consumer thread |
| `test_wire` | [`wire.c`](../src/wire.c) | header pack/unpack and the three cheap rejections (size, version, reserved bytes); symbol make/parse and capacity; seal/open round trips on both channels; a complete packet the Python sealed opens and re-seals byte for byte; every byte of a packet is bound by the tag; one run's packets cannot be opened under another run's keys; the counter is the nonce; the layout constants |
| `test_block` | [`block.c`](../src/block.c) | the repairs equal an independent one-shot encode; dummies for an empty stream; the stream is cut where the ticks fall; key rows; both channels; in-order delivery with reordering, recovery from exactly `r` losses, loss after the timeout, the window bound, late and repeated packets, a joined stream's prejoin blocks, wiped slots |
| `test_session` | [`session.c`](../src/session.c) | the passphrase identities and the keys of a run (`root`, `K0`) equal the Python's; both roles derive the same static secret; key files in the Python's format load the Python's PSK from its two shares and the identities as written, and are refused, leaving nothing behind, for the wrong role, a short share, a low-order peer key or a missing file; different passphrases and run ids give different keys; role to channel; the channel presets; key rows per channel and mode; every preset era holds two carousel cycles |
| `test_keyframe` | [`keyframe.c`](../src/keyframe.c) | fragment counts and bytes equal the Python's `Peer._fragments`; the 11-byte header; reassembly in order and shuffled, duplicates, rejections, drop-and-retry, pruning, table capacity, `EK` and `CT` kept apart |
| `test_exchange` | [`exchange.c`](../src/exchange.c) | both modes driven with the Python's seeds and identities: `EK`, `dk`, `CT` and the era secret equal the Python's; every term of the era secret matters; the identity binding (a `CT` made without the sender's identity, or an `EK` substituted without the receiver's, yields the victim a different secret); fresh seeds give fresh secrets; a low-order point as `EK`, `CT` or identity is refused and produces nothing; a corrupted `CT` gives another secret |
| `test_era` | [`era.c`](../src/era.c) | the engine's schedule (PROTOCOL.md 4.1) from two engines standing for the two ends, in both modes, with key objects crossing as carousel fragments: the carousel sizes; a run with no peer key stays under `K0`; the two ends agree on every era key; the newest peer `EK` wins, a new peer run's `EK` is taken whatever its number, and an `EK` not heard for `KEEP_DK - 1` eras is dropped so the era stays under `K0`; a `CT` for a key not held (including one retired at an era boundary) is dropped; an era key is bound to the peer's run; a skipped era falls back to `K0`; wipe and bounds |
| `test_persist` | [`persist.c`](../src/persist.c) | the counter files: a missing file reads as 0, a value is read back, a rewrite replaces it; exactly eight big-endian bytes as the Python's `write_u64_file`; a file of the wrong size is an error; an unwritable path is reported; no temporary file (`<path>.tmp.<pid>`) is left behind |

`make NAME` (for example `make block`) builds and runs one program.  `make asan`
runs every unit program under AddressSanitizer and UndefinedBehaviorSanitizer;
`make tsan` runs the two lock-free mailboxes (`stream`, `ring`) under
ThreadSanitizer.

## End-to-end tests (`make link`)

`test_link` runs the real program, `cdslink`, built here from its sources, as
child processes over UDP on loopback.

The first three tests run one peer alone and receive the channel it sends in
the test, which holds the other role's keys and so authenticates, decrypts and
reassembles exactly as the receiving peer would.  A peer that never hears from
its counterpart stays under `K0`, so the test can open everything with the
run's `K0`; since a peer sends no data under `K0`, these three run it with the
test-only flag `--insecure-k0-data`, which the two-peer tests never use:

- **steady rate** (`test_steady_rate`): the whole stream arrives intact, the counter advances at the requested rate, no gap is a burst, and the first `key_rows` rows of every block carry key frames;
- **data and decoy timing match** (`test_data_and_dummy_timing_match`): data packets and decoys leave at the same offset from their tick (a Welch t-test on the kernel receive timestamps), so timing does not reveal which packets carry data;
- **a stall drops missed ticks** (`test_stall_drops_missed_ticks`): a peer frozen with `SIGSTOP` skips the ticks it missed rather than sending them late in a burst.

The remaining eight run two peers, one in each role, and compare the receiving
peer's standard output with the bytes fed to the sending one.  A relay in the
test process can sit between them, play the network adversary, and watch which
packets still open under `K0`.  A sending peer that has not drained its stream
within `E2E_SENDER_MAX_S` (90 s) is stopped and the fact recorded, since a
sender holds its data until the first era key is agreed:

- **both channels** (`test_end_to_end_both_channels`): forward and backward, in both modes, deliver the stream intact, and over a run of more than three eras the relay sees the data rows leave `K0` from era 2 on: the exchange ran over the reverse channel;
- **wrong passphrase** (`test_wrong_passphrase_delivers_nothing`): a receiving peer with a different passphrase authenticates nothing and writes nothing; since no era key can be agreed, the sending peer never puts its data on the wire (it holds the stream under `K0`) and has to be stopped by the test after its deadline; and the receiving peer, flooded with packets it can never authenticate, raises the stall alarm (checked on every datagram, by packet count), which the test reads from its standard error.  The both-channels test checks that a healthy link raises none;
- **adversary within budget** (`test_adversary_within_budget`): the relay drops, tampers with, duplicates, reorders, replays and forges packets and injects junk (wrong sizes, versions and reserved bytes) and made-up run ids, from a fixed-seed generator; the stream still arrives intact and nothing injected is delivered;
- **loss beyond the budget** (`test_loss_beyond_budget_is_one_hole`): dropping `r + 1` packets of one block loses exactly that block, as one hole in the stream, with everything around it intact and in order;
- **loss at the budget** (`test_loss_at_budget_is_repaired`): dropping exactly `r` packets of one block is repaired in full;
- **an old run is not replayed** (`test_old_run_is_not_replayed`): the relay records run A, the sending peer restarts (new run id, higher counter), and every packet of A is replayed into run B; the receiver adopts B within a block and delivers A's bytes once, then B's once, and nothing else: the replays are below its high-water mark;
- **an unknown run costs no more than a bad tag** (`test_unknown_run_costs_no_more_than_a_bad_tag`): per genuine packet the relay injects copies with a never-seen run id, and in a second run copies with a bad tag; the receiving peer's CPU time (from `wait4`) per injected packet, each above a run with nothing injected, is no higher for the made-up run ids: the trial budget of PROTOCOL.md 5.3;
- **persisted counters survive restarts** (`test_persisted_counters_survive_restarts`): with `--counter-file` and `--high-water-file`, both ends restart and run A's recorded packets are replayed into run B; the restarted receiver still rejects them, because its high-water mark survived, and B's counters start above the reserve A had written.

Three properties of the protocol have tests of their own that must pass: a
replayed earlier run is never adopted (`test_old_run_is_not_replayed`), an
unknown run id costs the receiver no more than a bad tag
(`test_unknown_run_costs_no_more_than_a_bad_tag`), and the key exchange runs
in the data path (the key-rows check in `test_steady_rate`, and the move of
the data rows onto era keys in `test_end_to_end_both_channels`).

**Permissions.** The transmit thread refuses to run without real-time
priority and locked memory.  On macOS an ordinary user usually has both,
though the grant is occasionally denied under load; on Linux they usually need
root or raised limits:

```sh
sudo make link
# or, as an ordinary user, if the limits allow it:
ulimit -r 50; ulimit -l unlimited; make link
```

`make DEBUG=1 link` builds the program with its statistics report (see the
[link README](../README.md)), which then appears on standard error at the end
of each run.

## Interop with the Python reference (`make interop`)

[`interop.sh`](interop.sh) pairs one C peer with one Python peer
([`../../compare_py/pipe_tool.py`](../../compare_py/pipe_tool.py), one end of
the link as a raw byte pipe), pipes a file through the link, and compares what
comes out: in both directions (C to Python and Python to C), on both channels,
in both modes.  Both peers send all the time, so every run also exercises the
key exchange over the reverse channel; the forward runs last several eras.
Each sending peer gets `DEADLINE` seconds (120 by default) to drain, after
which the run is failed rather than hanging.  It
needs a Python with `numpy`, `cryptography` and `kyber-py`; set `PY` to that
interpreter (it defaults to the venv the vectors were generated with,
`~/.venvs/cds-vectors`).  The Python role is the opposite of the C role so
their channels agree.

## Running

From this directory:

```sh
make            # unit tests, then the end-to-end tests (same as `make test`)
make unit       # the nine unit-test programs
make link       # the end-to-end tests
make interop    # against the Python reference
make asan       # unit tests under AddressSanitizer + UndefinedBehaviorSanitizer
make tsan       # stream and ring under ThreadSanitizer
make clean
```

`make` builds the crypto library in [`../../primitives`](../../primitives) first.
