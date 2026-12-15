# FPGA plan for the cds_link edge link

December 15, 2026

## Summary

Put the edge link's per-packet work in hand-written RTL that mirrors the C function by function, and run its key engine as firmware compiled from the unchanged C on a CPU inside the same FPGA.

The split is the C's own. PROTOCOL-edge.md section 6 divides one end into transmit, receive and engine. In the FPGA target it wants the three as hardware blocks, joined by one-way links at a fixed rate. Here transmit and receive (sealing, the erasure code, the reorder window, run adoption, the alarms) are RTL. The engine block (X25519, ML-KEM-768, the era schedule, the persisted counters) is a processor running the C, as the guard splits its datapath model from its firmware. Phase 0 gives the C those one-way links before any RTL is written.

Three mechanisms keep the RTL in step with the C:

- every constant is generated from `constants.h`
- a sync manifest flags each RTL module whose C counterpart has changed
- the testbenches link the current C and use it as the expected result

Compatibility is checked against both references at every level: vectors written by the Python, packets byte-identical to the C sender's in co-simulation, and live interop with `cdslink` and `pipe_tool.py`.

The rules the Lean theorems in `formal/` are about are then proved on the RTL itself, for every input: the receive window, the alarm clocks, the trial budget, the era keys, the counters, one packet a tick, and no secret read back by the firmware. The Lean models grow to cover what this plan adds, the fixed-rate links and the counter store (Formal verification).

Readability costs nothing at the preset rates. A plain 32-bit datapath doing one step at a time at 100 MHz needs an estimated 57 µs per forward packet, against 500 µs between packets at 2,000 a second.

Decided on 2026-12-14: SystemVerilog simulated with Verilator, an FPGA with a hard Arm core, and the enclave end first. Proposed on 2026-12-15: the formal step, with SymbiYosys. The exact part and four smaller points are still open (Decisions and risks).

## Scope

The FPGA is one end of the edge link, protocol version 9, in quantum-safe mode, with its role and both packet rates fixed when it is built. The first target is the enclave end, since that is the trusted hardware sender that `formal/` assumption A1 (`Exfil.lean`) describes; the same design builds the external end.

|  | What | Why |
| --- | --- | --- |
| In | `edge/`: wire format, blocks, key frames, sender, receiver, era engine, persisted counters | The edge link itself |
| In | From `core/`: `exchange`, `schedule`, `session`; ChaCha20-Poly1305, Reed-Solomon over GF(2^8), SHA-256, HMAC, HKDF, the `kdf_` derivations, X25519, ML-KEM-768, Keccak | What the edge link calls |
| Out | `guard/`, and what only it uses: AES-256-GCM, ML-KEM-1024, the `kdf10_` derivations | Not the edge link |
| Out | Classical mode | Deprecated and switched off in both the C and the Python |
| Out | The boundary controls of PROTOCOL-edge.md 5.6: single exit, re-timing gate, outer tag | The spec sets them aside for now; Phase 7 leaves room for them |
| Out | The gateways that let many agents share one link | Not built in the C either |
| Simulation only | Passphrase keys (`--secret`), `--insecure-k0-data` | `link_sim.h` and the single-peer tests use them; the board build leaves them out and is tested with key files |

## Architecture

![Packets are handled in RTL; keys come from the unchanged C on a CPU](FPGA-PLAN-edge-architecture.svg)

Application bytes and packets pass only through the two RTL lanes; the engine handles key material alone. The four arrows at the engine are the fixed-rate links. One thing crosses from the receiving direction to the sending one, as PROTOCOL-edge.md 6.2 requires: the peer's newest `EK`, through the engine. The receive lane also reads the transmit counter, as a clock, to date each key object.

## How the plan meets the three conditions

Each condition gets its own mechanism, so none depends on discipline alone.

### Readable first, optimized later

- **One RTL module per C function or file**, with the C's names for modules, states and signals: `rx_window.sv` holds `next_block`, `high_block`, `later_packets`, `present`, `k0_rows`, as `rx_window_t` does.
- **A header in every module** names the C function it mirrors, the spec section, and anything it does differently.
- **Each state of a state machine is one step of the C function**, in the C's order, with a comment quoting the C line it implements.
- **One operation at a time.** 32-bit datapaths, no pipelining, no unrolled rounds, and no hardware shared between modules: each lane has its own AEAD. Memories are laid out as the C arrays are: block `b` in slot `b % WINDOW_BLOCKS`, symbol `i`, byte `n`.
- **One clock.** Every module runs on one clock with one synchronous reset. The only clock crossing is inside the vendor's Ethernet MAC.
- **No literal numbers.** Every constant comes from the generated package.
- **Checked style.** `make fpga-sim` runs Verilator's lint at `-Wall` and one formatter (Verible) before any test.
- **Each Lean theorem about a module is an assertion in that module**, named after the theorem, as `insert_never_evicts_complete` is in `rx_window.sv`. Assertions are immediate ones inside clocked blocks, the form Verilator and the open-source Yosys front ends all read. The simulation checks them on every test, and Phase 4 proves them.
- **Storage apart from control.** Every data memory is an instance of one plain module, `prim/ram.sv`, and every call into the AEAD or a hash goes through that primitive's ports. A proof can then leave the stored bytes and the cryptography out and keep the registers that decide what happens: `present`, the counts, the block numbers, the clocks.
- **A wipe for every `secure_zero`.** Where the C wipes a key, a symbol or a slot, the RTL clears the same register or memory, and the co-simulation compares the two.
- **Optimization only after Phase 6**, as a second module behind the same ports, with the readable one kept as its reference and checked equivalent to it where the checker can (Formal verification). The primitives already do this: `gf_mul_bitwise` is the readable reference `gf_mul` is checked against.

The repository's rules for code headed to hardware (`docs/BUILDING.md`: no allocation, fixed loops, bit-level operations) are why the C maps onto RTL one to one.

### Easy to update when the C changes

1. **The likeliest changes need no RTL.** The key exchange and the era schedule run as firmware compiled from the unchanged C, so a change there is a firmware rebuild.
2. **Constants are generated.** A small C program, `gen_pkg.c`, includes `constants.h`, `exchange.h`, `schedule.h`, `rs.h` and `kdf.h` and prints `cds_edge_pkg.sv`. It calls `channel_for()`, `channel_key_rows()` and `era_channel_at_rate()` for the build's role and rates, refuses what `peer_start` would refuse, and prints the HKDF labels. Compiling it checks every `_Static_assert` in those headers. `make fpga-pkg` regenerates the package, and `make fpga-sim` fails if the committed copy differs.
3. **A sync manifest.** Each RTL module lists the C files and functions it mirrors, and the Lean files whose theorems it asserts, with the git blob hash of each when last checked. `make fpga-sync` names every module whose C or Lean has changed since.
4. **The C is the expected result.** Verilator testbenches link the current C, so a C change not yet mirrored fails at once, at the module that differs.
5. **The C changes first**, with its tests and the Python; the RTL follows and never leads.

What the changes the spec already lists as open would touch:

| C change (PROTOCOL-edge.md) | What changes on the FPGA |
| --- | --- |
| Bind the transcript into `era_secret` (8, Open) | Firmware rebuild only |
| 2 or 3 backward key rows (8, Open) | Regenerate the package; rebuild the firmware |
| Any constant: `KEEP_DK`, `STALL_ERAS`, `REORDER_WINDOW`, `LOSS_TIMEOUT_BLOCKS`, packet sizes | Regenerate the package; rebuild the firmware |
| Wipe an era key once the window leaves its era (8, Open) | `rx_era_keys.sv`, the retire rule |
| A direction label in `K0` (4.2, 8) | Labels in the package; firmware rebuild |
| Key-row positions drawn from `K0` (5.2 hardening) | The carousel placement in `tx_build.sv` and the key-row test in `receiver.sv` |

### Compatible with the C and the Python

- **The wire is the contract.** Header, symbol, AEAD, Reed-Solomon code, key frames, carousel and era schedule come from the same constants and algorithms; PROTOCOL-edge.md stays the only place they are written out.
- **The same key files.** The firmware reads the format `secure_link.py --keygen` writes, so one provisioning tool serves all three implementations.
- **The same counter rules.** An 8-byte big-endian value, a reserve of 2^22 counters, written before use (5.1), kept in non-volatile memory instead of a file.
- **Where the C and the Python differ inside**, the FPGA follows the C: loss detection by packets rather than time, and no delay alarm. Neither difference shows on the wire, which is where compatibility with the Python is tested.
- **Checked at six levels**, from Python-written vectors to live interop on the board (Verification, below).

## Where each part of the C goes

Every C function of the edge link lands in exactly one place: an RTL module, the firmware unchanged, or the firmware through a small adapter. This table becomes the sync manifest's first draft.

| C (file: functions) | Spec | Becomes | Checked by |
| --- | --- | --- | --- |
| `wire.c`: `wire_pack_header`, `wire_unpack_header`, `symbol_make`, `symbol_parse` | 1 | RTL `wire_header.sv`, `symbol.sv` | `test_wire` cases; diff against the C |
| `wire.c`: `wire_seal`, `wire_open`; `chacha20.c`, `poly1305.c`, `chacha20poly1305.c`; `kdf.c`: `nonce_from_counter` | 1 | RTL `wire_seal.sv`, `wire_open.sv`, `prim/chacha20_block.sv`, `prim/poly1305.sv`, `prim/aead_chacha20poly1305.sv` | RFC 8439; `aead_vectors.h` (Python); diff |
| `gf256.c`: `gf_mul_bitwise`, `gf_mul_add_row`; `rs.c`: `rs_init`, `rs_encode_add`, `rs_decode`, `invert` | 1, 5.2 | RTL `prim/gf256_mul.sv`, `prim/rs_encode_add.sv`, `prim/rs_decode.sv` (Gauss-Jordan, step for step) | `gf256_vectors.h`, `rs_vectors.h` (Python); diff |
| `block.c`: `tx_block_begin`, `tx_block_set_source`, `tx_block_add_source` | 3.1, 5.5 | RTL `tx_block.sv`; `tx_block_build`, which only the tests call, is not ported | `test_block` cases; diff |
| `block.c`: `rx_window_reset`, `rx_window_insert`, `rx_window_mark_k0`, `rx_window_next`, `deliver` | 4.2 step 5 | RTL `rx_window.sv` | `test_block` cases; `Window.lean` and `Replay.lean` proved on the RTL (level 4) |
| `keyframe.c`: `kf_parse`, `kf_reasm_clear`, `kf_reasm_feed`, `kf_reasm_drop`, `kf_reasm_forget_done`, `kf_reasm_prune` | 3.2, 4.2 | RTL `kf_reasm.sv` | `test_keyframe` cases; diff |
| `keyframe.c`: `kf_pack_header`, `kf_fragment` | 3.2, 3.3 | Firmware, unchanged | `test_keyframe` on the target CPU |
| `sender.c`: `prepare`, `build_block`, `begin_era`, `take_snapshot`, `leave_out_ct`, `count_sent_symbol` | 4.1, 6.3 | RTL `sender.sv`, `tx_build.sv`, `tx_era.sv` | Co-simulation: every packet byte-identical |
| `sender.c`: `next_interval_ns`, `wait_for_tick`, `skip_tick` | 6.3 | RTL `tick_timer.sv`, the same carry rule in clock cycles | Rate and timing tests from `test_link` |
| `sender.c`, `receiver.c`: the sockets |  | RTL `net/udp_tx.sv`, `net/udp_rx.sv` with fixed IPv4 and UDP headers, beside a vendor Ethernet MAC | Interop |
| `receiver.c`: `receive_turn`, `process_packet`, `drain`, `deliver_block`, `key_frame`, `adopt_run`, `raise_high` | 4.2, 5.3 | RTL `receiver.sv` | Co-simulation: the offline threat scenarios |
| `receiver.c`: `drain_keys`, `era_key`, `retire_era_keys`, `forget_era_keys` | 4.2 step 6 | RTL `rx_era_keys.sv` | Co-simulation |
| `receiver.c`: `check_stall_by_count`, `check_stall_by_era`, `check_silence`, `stall_alarm` | 5.6 | RTL `rx_stall.sv` | Threat scenarios on junk, replays and silence |
| `receiver.c`: `trial_draw`; `session.c`: `run_keys_derive`; `kdf.c`: `kdf_root`, `kdf_packet_key`; `sha256.c`, `hmac_sha256.c`, `hkdf_sha256.c` | 2.2, 5.3 | RTL `rx_trial.sv`, `prim/sha256.sv`, `prim/hkdf_sha256.sv`, and a ChaCha20 block of its own for the draws | `kdf_vectors.h`; the unknown-run cost test |
| `ring.h`: `ring_put`, `ring_take`, the snapshot box; `stream.c` | 6.2 | RTL `mbox/fixed_rate_link.sv`, `mbox/snapshot_link.sv`, `mbox/app_fifo.sv` | `test_ring`, `test_stream` cases |
| `channel.c`: `channel_for`, `channel_key_rows`; `era.c`: `era_channel_at_rate`, `era_carousel_fragments`; the checks in `peer_start` | 3.1, 3.3 | Both: the firmware calls them at start-up, and `gen_pkg.c` calls them at build time for the RTL's package | `test_session`, `test_era` cases; the committed package |
| `peer.c`: `peer_step`, `prepare_ahead`, `publish_era`, `take_objects`, `follow_peer_run`, `keep_counter_reserved`, `persist_high_water`, `choose_first_counter` | 4.1, 5.1, 6.2 | Firmware: the same code over `engine_io.h` (Phase 0) | `test_era` on the target CPU; system simulation |
| `peer.c`: `peer_start`, `peer_stop`; `sender_start`, `sender_stop`; `receiver_start`, `receiver_stop` | 5.1, 6 | Firmware start-up over `engine_io.h`: load the keys, draw the run id, reserve counters, publish the first snapshot, then `GO`. A reset wipes what the stops wipe | Whole-peer simulation; power-cycle tests on the board |
| `era.c`; `core/src/schedule.c`, `exchange.c`; `x25519`, `mlkem768`, `keccak`, `sha256`, `hkdf`, `kdf` | 2.3, 4.1 | Firmware, unchanged, built with the default backend (the vendored libraries); the vendored `randombytes.c`, which nothing calls, gets a stub | `test_exchange`, `test_era`, primitives tests on the target CPU |
| `session.c`: `session_load_keys`, `session_identity` | 2.1 | Firmware; the file reading split from the parsing (Phase 0) | `test_session` on the target CPU |
| `persist.c` | 5.1 | Firmware, with a FRAM back end in place of files | `test_persist` cases on the target |
| `platform/*.c` |  | Firmware shim: hardware TRNG, timer | Health tests of the TRNG |
| `main.c`: command line, feeder thread, `DEBUG` printing |  | Not ported: build parameters, the app FIFO, debug counters |  |

## The interface between firmware and datapath

The engine reaches the datapath only through one header, `edge/include/engine_io.h`, built three ways: threads and atomics in `cdslink`, a bridge in the Verilator co-simulation, and memory-mapped registers on the FPGA. This copies the guard, whose `fw/csr.h` is implemented by its C model now and by registers later (`SPEC/REGISTERS.md`). A new `SPEC/REGISTERS-edge.md` would hold the map; offsets wait for the RTL.

| Register | Firmware | Carries | In the C today |
| --- | --- | --- | --- |
| `ID` | read | "CDSL", version 9, role, both packet rates, build flags | `--role`, `--pps`, `--peer-pps` |
| `TX_RUN_KEYS` | write once, never read | `run_id`, `K0` | `sender_config_t.keys` |
| `RX_SECRETS` | write once, never read | PSK, static secret, own `run_id`, trial key, persisted high-water mark | `receiver_config_t` |
| `GO` | write | Starts both lanes once the first snapshot is published | `sender_start`, the receive thread |
| `SNAPSHOT`, `SNAPSHOT_PUBLISH` | write | Era, data key, next key and carousel, sent whole to the transmit lane over a fixed-rate link | `snapshot_box_write` |
| `ERA_KEY_PUT` | write port; a flag when the engine's own queue is full | Peer run, era, key | `ring_put(keys_ring)` |
| `KEY_OBJECT` | read port, valid flag | Completed `EK` or `CT`, its peer run, that run's root, adoption count, the transmit counter when it completed | `ring_take(objects)` |
| `TX_COUNTER`, `TX_ERA` | read | Where the transmit lane is | `sender.tx_counter`, `tx_era` |
| `COUNTER_LIMIT` | write, can only rise | The counter the persisted reserve reaches | `sender.counter_limit` |
| `RX_HIGH`, `RX_ADOPTIONS` | read | High-water mark, peer runs adopted | `receiver.high`, `adoptions` |
| `ALARMS` | read clears | Stall alarm, and whether by silence | `ALARM stall` on standard error |
| `COUNTERS` | read, debug builds only | `sender_stats_t`, `receiver_stats_t` | The `DEBUG` statistics |

What the map leaves out matters as much:

- No register reads back `K0`, a data key, an era key, the PSK or the static secret. One secret does come back, as in the C: the root of the peer's run, inside each key object. The firmware holds the PSK and the static secret, so it could derive that root itself.
- Firmware never sees application bytes, and cannot send a packet of its own making.
- Traffic counters are readable only in debug builds, as the C prints them only with `DEBUG=1`: they are a side channel.

Section 6.3 of the spec asks for one-way links between the three parts, running at a fixed rate with decoy messages. Today's mailboxes are not one-way: a ring's consumer updates a count its producer reads to see whether the ring is full, and the snapshot box's reader marks the buffer it is copying. Phase 0 designs the fixed-rate links into the spec and the C, and Phase 2 builds the RTL mailboxes the same way, so the co-simulation stays byte-exact.

### The fixed-rate links

- **One message or one decoy per slot** on every link, whatever the traffic.
- **No flow backwards.** Each side keeps its own queue, and the sending side never learns whether the far side took a slot.
- **What that changes.** Today the receive thread sees when the engine's mailbox is full: it forgets the key object, and the carousel's next copy completes it again. Over a one-way link it sees only its own queue. What overflows at the engine's side is lost with no retry, as an era key that finds its mailbox full is today (6.2).
- **Proposed slots:** 1 ms, the engine's step (`ENGINE_STEP_NS`), for key objects and era keys. A message then waits at most 1 ms, against eras of about a second.
- **Snapshots** go whole every era, in fixed-size pieces, and must arrive well inside the time the engine prepares ahead: 22 ms forward, 48 ms backward. A real snapshot is about 7 KB: one `EK`, two `CT`s and two keys. The C's box sizes each buffer for 35 KB, the worst case of any channel.
- **Status values** travel the same way, sampled once per slot: the transmit counter and era, the high-water mark, the count of runs adopted, and the counter limit.
- **To settle in Phase 0:** the slot periods and piece sizes; how deep the far-side queues are, and so what a held-up engine costs (the threat scenario "Holding up the sending engine" measures it); and how the C keeps to its slots, when its receive thread wakes only for a datagram or every 50 ms. `link_sim.h` counts slots in simulated time, so the threat suite stays repeatable.

## Sizing

The readable design fits on-chip memory of a mid-size part and leaves the datapath idle most of the time at the preset rates. The figures below are estimates from the C's buffer sizes and a cycle count of the planned modules; Phase 1 replaces them with measurements.

### Memory, from the maxima in `constants.h`

| Buffer | In the C | Bytes |
| --- | --- | --- |
| Input stream | `STREAM_BYTES` | 262,144 |
| Reorder window | `rx_window_t.slots`: 9 blocks × 22 symbols × 976 | 193,248 |
| Era snapshots: the one in use and the one arriving | 2 × (36 fragments × 973 + keys), the C's worst case | \~70,400 |
| Receive queue, in place of the 4 MiB socket buffer | 64 forward packets (to choose) | 65,536 |
| Transmit block | `tx_block_t`: 22 × 976 | 21,472 |
| Key objects waiting for the engine | 8 × `key_object_t` | \~19,100 |
| Key-frame reassembly | 6 slots × 3,072 | 18,432 |
| Delivered block | 16 × 976 | 15,616 |
| Era keys waiting for the receive lane | 8 × 56 | 448 |
| **Total** |  | **\~665 KB, 5.3 Mbit** |

These are the C's maxima, which cover both channels. A build sized for its own role needs less: the enclave's transmit block and snapshots are several times smaller than the forward channel's. The receive queue holds 32 ms of forward packets at the preset, against about 0.9 s in the C's socket buffer, so it is the size to revisit first. The firmware's memory is separate; ML-KEM-768 decapsulation, its deepest call, uses about 8 KB of stack.

### Time per packet, one step at a time at 100 MHz

| Work per forward packet (1,024 bytes) | Cycles |
| --- | --- |
| ChaCha20: 17 blocks, one quarter round a cycle, \~100 cycles each | \~1,700 |
| Poly1305: 64 blocks of 16 bytes, one 32-bit multiply a cycle, \~35 cycles each | \~2,200 |
| Reed-Solomon: one source folded into 6 repairs, 4 bytes a cycle | \~1,500 |
| Symbol, header, framing | \~300 |
| **Total** | **\~5,700, about 57 µs** |

- **Forward, 2,000 a second:** 57 µs of work in a 500 µs interval. Without widening, the transmit lane tops out near 17,000 packets a second.
- **Backward, 500 a second:** about 1,400 cycles (14 µs) in a 2 ms interval.
- **Receive:** opening a packet costs about the same as sealing it. Trying an unknown run adds two HKDFs, about 1,200 cycles, within the trial budget of 5.3. Rebuilding a forward block that lost 6 sources costs about 32,000 cycles (0.3 ms), against 11 ms per block.
- **The engine** must publish each era's snapshot `PREPARE_AHEAD_BLOCKS` = 2 blocks ahead: 22 ms forward and 48 ms backward at the presets, and less as a rate rises (2.2 ms at 20,000 forward packets a second). One end's key work for an era took 0.7 ms on an Apple-silicon MacBook Air with the default backend, the vendored libraries, and 8.4 ms with the in-house code (`make bench-link`). So the firmware uses the default backend: on an Arm core ten times slower than that laptop it would take 7 ms, and the in-house code 84 ms. Phase 0 measures the real figure.

## Where the FPGA differs from the C, on purpose

The FPGA drops what exists only because the C runs on an operating system, and changes nothing a peer can see. Each difference goes into the FPGA's README, as `edge/tests/README.md` lists where the C differs from the Python.

| Topic | The C | The FPGA | Why the wire is unchanged |
| --- | --- | --- | --- |
| Role and rates | `--role`, `--pps`, `--peer-pps` at start-up | Build parameters | PROTOCOL-edge.md 8 already says a deployment bakes the rates into hardware |
| Ticks | Sleep, then spin; real-time priority; missed ticks skipped | A cycle counter with `next_interval_ns`'s carry rule; each packet prepared ahead and released on its tick | Same rate, same counters; a tick is missed only if preparing overruns, which an assertion catches |
| IP and UDP headers | Written by the kernel | Fixed bytes: no options, don't-fragment set, identification 0; the UDP checksum zero or computed (open) | The link's own packet is untouched, and the peer's socket accepts either |
| Receive queue | 4 MiB socket buffer, about 0.9 s of forward packets | A queue in block RAM, 32 ms as first sized; overflow dropped and counted | A dropped packet is a loss, as when the OS drops one |
| Poll timeout | `recv` returns every 50 ms | A pulse every `RECEIVE_POLL_US` | The silence alarm fires within `RECEIVE_POLL_US` of its time, as the C's does |
| Output | `fwrite` to standard output, which can block | A FIFO to the application; when full, receive waits as `fwrite` does | Same, until the receive queue overflows (decision 6) |
| Counter files | Files, `fsync`, rename | FRAM: two copies written in turn, each with a check word, so a power loss leaves the old value or the new | Same values, same reserve of 2^22 |
| Key files | Files, refused if others can read them | The same text format in protected storage; where the PSK's two shares are kept apart is open | Same keys |
| Randomness | `getentropy` | A hardware TRNG with start-up and running health tests | Random either way |
| Start and stop | Options at start-up; a signal stops the program and wipes its secrets | Power-on or reset starts a new run; a reset wipes every key register and memory | A restart is a new run either way (5.3) |
| Messages | Warnings and alarms on standard error | Status and alarm bits; a UART log in debug builds | Nothing sent changes |
| No counter file | Counter from the wall clock, for tests | Not offered |  |
| Classical mode | Refused unless built with `CLASSICAL_MODE` | Not built | Both references refuse it by default |
| Statistics | Printed with `DEBUG=1` | Always counted; read only through a debug port in debug builds | Nothing sent changes |

## Verification

Every level reuses tests the repository already has, so the FPGA is held to the same bar as the C. The expected values come from the Python at the bottom and from the C itself above that.

| Level | What is checked | Expected values from | Runs in |
| --- | --- | --- | --- |
| 1. Primitives | ChaCha20-Poly1305 seal and open, GF(2^8) multiply, Reed-Solomon encode and decode, SHA-256, HKDF | RFC 8439; Python vectors, written as `.hex` files by `gen_vectors.py` beside its C headers; random inputs against the C | Verilator |
| 2. Modules | Header checks, symbols, transmit block, reorder window, key-frame reassembly, the fixed-rate links | The cases of `test_wire`, `test_block`, `test_keyframe`, `test_ring`, `test_stream`; every call compared with the C function | Verilator |
| 3. Datapaths | Whole transmit and receive lanes | `link_sim.h` with RTL swapped in for `prepare()` and `receive_turn()`, in three pairings: RTL to C, C to RTL, RTL to RTL | Verilator with the C link simulator |
| 4. Proofs | The rules of `formal/` on the RTL, for every input and a run of any length; the new Lean models | The Lean theorems, restated as assertions (Formal verification, below) | SymbiYosys; Lean |
| 5. Firmware | Engine, key exchange, key files, counter store | `test_exchange`, `test_era`, `test_session`, `test_keyframe`, `test_persist` and the primitives tests, cross-compiled | The target CPU |
| 6. Board | Whole peer on a network | The four runs of `interop.sh` against `cdslink` and `pipe_tool.py`, with key files from `--keygen` in place of the passphrase; the `test_link` checks; the two live threat scenarios through a relay host | The board and a Linux host |

Pass conditions at level 3:

- each packet the RTL sends is byte-identical to the one the C sender makes from the same snapshot, stream and counter
- the RTL receiver's counters equal the C receiver's after every packet
- every offline threat scenario ends with the verdict the C gets: no FAIL, and a GAP only where the C reports one (today, replaying the window-reset blocks)

Pass conditions at level 6, for both roles at the preset rates:

- the four interop runs: FPGA to C, C to FPGA, FPGA to Python, Python to FPGA, both channels
- a steady rate, and the same packet timing on an idle link as on a busy one: the Welch test of `test_link`, run between an idle and a busy stretch, so the board needs no `--insecure-k0-data`
- loss at the repair budget repaired, loss one beyond it a single hole
- an old run not replayed, and the counters surviving a power cycle
- an unknown run costing no more than a bad tag, in cycles from the debug counters
- 24 hours on a clean path with no block lost and no stall alarm

## Formal verification

The tests show that the RTL agrees with the C on the inputs tried. This step proves, for every input, that the RTL keeps the rules the Lean theorems are about, and adds Lean models for what this plan adds to the protocol. It is Phase 4 and verification level 4.

It has four parts:

1. **Proofs on the control modules.** Each Lean theorem about a state machine is proved on the RTL module that holds that state.
2. **Two-copy proofs.** Two copies of a module get the same inputs except one, and their outputs are proved equal. This shows what an input cannot affect: the application's bytes cannot move a tick, and a key cannot reach a register the firmware reads.
3. **New Lean models** of the fixed-rate links and the counter store, which the present models do not cover.
4. **Checks that tie the Lean, the C and the RTL together**, since no tool proves that an RTL assertion says what a Lean theorem says.

### How a proof on the RTL parallels a Lean proof

- **The same state.** A Lean model keeps the few variables its rule reads; `Window.lean` keeps `next`, `high` and a symbol count per block. The RTL module holds them under the C's names, and the theorem becomes an assertion over those registers.
- **The same method.** The Lean proofs find an invariant and show each step keeps it. SymbiYosys does the same on the RTL: a bounded search for a counterexample, then induction, so the result holds for a run of any length. Where induction needs a helper invariant, the Lean file's `Inv` structure is the one to restate.
- **The same assumptions.** The Lean models take the cryptography as ideal: a symbol opens or it does not. The proofs cut the AEAD, the hashes and the data memories out, and leave their outputs free. What is proved holds whatever those outputs are.
- **What the RTL proof adds.** Lean counts in unbounded numbers and gives every block its own slot. The RTL has 64-bit counters and `WINDOW_BLOCKS` slots indexed by `b % WINDOW_BLOCKS`. The proof on the RTL covers wrap-around and two blocks sharing a slot, which no Lean model sees.
- **What it gives up.** Lean proves a rule for every parameter. A proof on the RTL holds for the constants in the committed package, so `make fpga-formal` runs once per build: each role, at its rates.
- **The firmware is left free.** The proofs hold for any sequence of register writes, unless the table below says otherwise. A property that needs the firmware to behave says so, and the firmware's side is listed in `SPEC/REGISTERS-edge.md`.
- **Assumptions are paid for.** Whatever one module's proof assumes about its inputs is an assertion proved in the module that drives them. `make fpga-formal` fails on an assumption with no such assertion.
- **The old rules must fail.** `formal/` proves that each rule it replaced was wrong (`old_insert_can_drop_complete`, `old_rule_replay_silences_alarm`, `old_rule_junk_keeps_keys`). The proof harness keeps a copy of the module with the old rule, and the checker must find the counterexample. A proof that passes on both proves nothing.

### What is proved on the RTL

| Lean (`formal/CdsLink/`) | RTL | As proved on the RTL |
| --- | --- | --- |
| `Position`: `counter_of_position`, `index_lt`, `rowKind_spec`, `era_of_block` | `tx_build.sv`, `wire_header.sv` | The block, index and era registers always equal what the counter gives by division; every index is exactly one of key row, data row and repair |
| `Carousel`: `slot_lt`, `fragAt`, `fragment_repeats_from` | `tx_era.sv`, `tx_build.sv` | Key-row slot `s` of an era carries fragment `(s − s0) mod cycle` of the snapshot in use, and the fragment index stays inside that snapshot |
| `KeySchedule`: `no_app_under_K0`, the sender's half of `key_choice_exact` | `sender.sv`, `tx_build.sv` | A symbol holding application bytes is never in a key row and never sealed under `K0` |
| `KeySchedule`: `eraKey_sound`, `eraKey_retired`, `eraKey_evicts` | `rx_era_keys.sv` | A lookup returns a key only from a slot whose stored era is the era asked for; after a retire at era `e` no slot holds an era `KEEP_ERAS` or more behind; a retired slot is zero |
| `Counter`: `counters_nodup`, within one run | `sender.sv`, `mbox/engine_regs.sv` | The transmit counter rises with every packet; no packet leaves with a counter at or above `COUNTER_LIMIT`; `COUNTER_LIMIT` never falls |
| `Window`: `next_gives_up_only_incomplete`, `insert_never_evicts_complete`, `drain_first_head_delivered` | `rx_window.sv` | As stated, on the real slots: a slot's `present` bits belong to one block, and no two blocks in the window share a slot |
| `Replay`: `window_nodup`, `high_mono` | `rx_window.sv`, `receiver.sv` | `next_block` and the high-water mark never fall while a run lasts, so no block number is delivered twice |
| `Replay`: `adopt_only_newer`, `below_mark_not_adopted` | `receiver.sv` | A run is adopted only on a packet that opened with a counter above the mark, with `wire_open`'s verdict left free |
| `Replay`: `trials_le`, `first_trial_allowed` | `rx_trial.sv` | At least `m` datagrams pass between two trials of one kind, whatever the random draw |
| `Replay`: `lockout_alarms`, `replays_cannot_silence`, `junk_cannot_silence`, `stale_traffic_wipes_keys` | `rx_stall.sv`, `receiver.sv` | The stall and silence clocks restart only on `RX_INSERTED` or an adoption; without one, an alarm is raised within `T + 1` datagrams and within `S` poll pulses, and the era keys are zero within `2 (T + 1)` datagrams |
| `Exfil`, assumption A1: one packet every tick, the sender fixed before the run | `tick_timer.sv`, `sender.sv`, `net/udp_tx.sv` | Two copies that differ only in the application's bytes and when it writes them: every packet starts on the same cycle, has the same length and the same IP, UDP and link headers, uses the same key and row kind, and differs only in the plaintext of data rows and repairs. For any firmware, once `GO` is written |
| `Exfil`: `isDataRow` | `tx_build.sv` | Application bytes enter only the symbol of a data row, at most `appPerSymbol` of them |
| `Guard/Inbound.takes_invisible`, as the pattern; `Links.lean` (new) | `mbox/fixed_rate_link.sv`, `mbox/snapshot_link.sv` | Two copies that differ only in when the far side takes: the sending side sees the same thing. One message or one decoy leaves in every slot, in order, none twice |
| The register map's rules; no Lean model | `mbox/engine_regs.sv` with both lanes | Two copies that differ only in `K0`, the PSK, the static secret, the data keys, the era keys or the application's bytes: the firmware reads the same values, with the cut primitives answering alike. Write-once registers take one write |
| `secure_zero`; no Lean model | Every module that holds a key | After a reset, and after each wipe the C makes, the key registers are zero; for a memory, the word at any one address the checker picks is zero when the wipe ends |
| The constant-time rule of `docs/BUILDING.md`; no Lean model | `prim/aead_chacha20poly1305.sv`, `prim/gf256_mul.sv`, `prim/rs_encode_add.sv`, `wire_seal.sv`, `wire_open.sv` | Two copies that differ only in key and data finish on the same cycle; `wire_open` takes the same time wherever a tag first differs |
| `sender.c` `next_interval_ns`; no Lean model | `tick_timer.sv` | The carry stays below one interval, so `n` ticks take `n` intervals to within one clock cycle |
| `gf_mul_bitwise` | `prim/gf256_mul.sv` | Equal to the bitwise reference on all 65,536 input pairs |

After Phase 6, an optimized module is checked equivalent to the readable one it replaces, with the same tools. That will close for the small ones and may not for a wide multiplier; where it does not, the co-simulation is the check, and the README says so.

### New Lean models

`formal/` follows the spec, and this plan changes the spec in two places. Both get a Lean file, with its main theorems added to `scripts/axioms.lean`, so `make proofs` covers them.

- **`Links.lean`, in Phase 0 with the spec change** (PROTOCOL-edge.md 6.2, 6.3). A fixed-rate link with a queue on each side. Messages arrive in order and none twice. A message is lost only when the far side's queue is full. A message waits at most one slot plus the queue ahead of it. What the sending side sees does not depend on when the far side takes, which is the one-way property, proved as `Guard/Inbound.takes_invisible` is. Writing the model before the C settles the queue rules that Phase 0 leaves open.
- **`Store.lean`, in Phase 4** (5.1; the FRAM in "Where the FPGA differs"). Two copies written in turn, each with a check word. A power loss at any point of a write leaves a read returning the old value or the new one, never a third. That is the durable write `Counter.counters_nodup` assumes, which finding 2 shows the C's files do not always give. It assumes a half-written copy fails its check word.

### Tying the Lean, the C and the RTL together

- **A table of theorems.** `edge/fpga/formal/README.md` lists each Lean theorem beside the assertion that restates it. `make fpga-formal` fails if a theorem in the table is missing from `scripts/axioms.lean`, or an assertion in it was not proved.
- **The constants.** `Params.lean` evaluates the presets of `constants.h`; the package is generated from the same header. `make fpga-formal` compares the two: fragments per object, cycle lengths, eras in blocks, `KEEP_DK` and `KEEP_ERAS`.
- **The Lean model as a second reference.** Where the Lean model is a function (`Window.insertLoop` and `next`, `Replay.stallStep` and `Budget.step`, `KeySchedule.store` and `retireKeys`), Lean compiles it, and the module's testbench runs it beside the C on random traces. This is a test of the restatement, not a proof.
- **The sync manifest** names the Lean file behind each assertion, so a changed theorem flags its module.

### Not proved

- **That an assertion says what its theorem says.** The restatement is by hand, reviewed against the table, and tested as above.
- **The primitives' arithmetic.** That ChaCha20-Poly1305, SHA-256, HKDF and the Reed-Solomon decoder compute the right values rests on the RFC's and the Python's vectors and on the C, as it does today. A model checker does not get through Poly1305's multiplier. `formal/README.md` already lists `rs_decode` as not proved to be a correct decoder.
- **`Symbolic`, `Delivery`, the counting argument of `Exfil`, and `Params`.** They are about the protocol and its numbers, not about a circuit, and stay as they are. The RTL proofs discharge parts of A1; A2, the single exit, is still an assumption about the deployment.
- **The firmware.** It is the C, unchanged, and is tested, not proved, as `formal/README.md` says of the C. The rules across runs and crashes (`runs_ordered`, `choose_first_counter`) are the firmware's.
- **Real time.** The proofs count clock cycles and datagrams. That a cycle is 10 ns rests on the oscillator.
- **Below the RTL.** Synthesis, place and route, the vendor's MAC and its clock crossing.
- **Liveness**, beyond the bounded waits above: that a faithful wire delivers everything is tested in co-simulation.

## Phases

Phase 0 changes only the C, its spec and its Lean models, and nothing on the wire; each later phase ends at one verification level. Phases 1 to 3 and Phase 5 can run side by side once Phase 0 is done. Phase 4 can start on a module as soon as it passes level 2.

| Phase | Work | Done when |
| --- | --- | --- |
| 0. Prepare the C | Eight steps, listed under this table: split the per-packet code from the operating system's, add `engine_io.h`, build the fixed-rate links, and measure the engine on an Arm core | The C's suites pass, no packet has changed, and the FPGA part is chosen |
| 1. Primitives | ChaCha20, Poly1305, the AEAD, GF(2^8), Reed-Solomon encode and decode, SHA-256, HKDF | Level 1 passes; cycle counts measured and this plan's estimates updated |
| 2. Wire, blocks, key frames | Header and symbol, seal and open, transmit block, reorder window, reassembly, the fixed-rate links, app FIFO | Level 2 passes |
| 3. The two lanes | `tick_timer`, `sender`, `receiver`, `rx_era_keys`, `rx_stall`, `rx_trial` | Level 3 passes in all three pairings |
| 4. Formal proofs | The assertions of Phases 1 to 3 proved with SymbiYosys; the two-copy proofs; `Store.lean`; the table of theorems and the checks that tie it to the Lean (Formal verification) | Level 4 passes: `make fpga-formal` proves every property in the table for a run of any length, or the README names the bound it reached; each old rule yields its counterexample; `make proofs` passes with the new files |
| 5. Engine firmware | The unchanged C, bare-metal on one Arm core, built with the default backend; `engine_io` over registers; TRNG, timer and FRAM; key provisioning, with the PSK's two shares in separate places; then a whole-peer simulation | Level 5 passes on the target; each era's snapshot published inside its deadline with at least half of it to spare |
| 6. Board | A vendor Ethernet MAC on the fabric side, fixed IPv4 and UDP framing, the application port, bring-up | Level 6 passes for both roles at the presets |
| 7. Later | The boundary controls (5.6); wider datapaths for faster forward channels, each checked equivalent to its readable module; secure boot, key storage and JTAG locked off; TRNG assessment | Each item its own plan |

### Phase 0, step by step

1. **Tag a starting commit.** The sync manifest records its hashes.
2. **Split `sender.c` and `receiver.c`.** The per-packet code moves apart from the sockets, threads and printing, so each RTL lane mirrors a file with no operating-system code in it.
3. **Add `engine_io.h`**, the engine's only way to the two lanes, with its threads implementation, and move `peer_step` onto it.
4. **Build the fixed-rate links.** PROTOCOL-edge.md 6.2 and 6.3 first, then their Lean model, `formal/CdsLink/Links.lean`, then `ring.h`, `peer.c`, `receiver.c`, `link_sim.h` and `test_ring.c`.
5. **Name the HKDF labels** in `kdf.h`. Today they are string literals inside `kdf.c`, where `gen_pkg.c` cannot reach them.
6. **Split key-file reading from parsing** in `session.c`, the only file access in `core/`.
7. **Write `gen_pkg.c` and `SPEC/REGISTERS-edge.md`.**
8. **Measure the engine on an Arm core** with `make bench-link`. Zynq UltraScale+ has Cortex-A53 cores, so any Cortex-A53 board, such as a Raspberry Pi 3, gives a first figure before an FPGA board is bought. Then choose the part.

Phase 0 is done when:

- `make short-tests`, `make tsan`, `make asan`, `make threats`, `make interop` and `make proofs` pass, the last with `Links.lean`. Only `test_ring`, and whatever else the links change, is rewritten, and the spec says why first.
- `make vectors` regenerates with no difference, so no packet has changed.
- the engine's time per era on an Arm core is known, and the FPGA part is chosen.

## Layout in the repository

The FPGA sits under `edge/fpga/`, beside the C it mirrors, with the same folder names where it can. The top-level `Makefile` gains `fpga-pkg`, `fpga-sync`, `fpga-sim`, `fpga-formal` and `fpga-fw`.

```
edge/fpga/
├── README.md          the C-to-RTL map, the differences from the C, how to build and test
├── SYNC               per RTL module: the C files and functions it mirrors, the Lean files it asserts, and their git blob hashes
├── gen/
│   └── gen_pkg.c      includes the C headers, prints rtl/pkg/cds_edge_pkg.sv
├── rtl/
│   ├── pkg/           cds_edge_pkg.sv (generated, committed)
│   ├── prim/          chacha20_block, poly1305, aead_chacha20poly1305, gf256_mul,
│   │                  rs_encode_add, rs_decode, sha256, hkdf_sha256, ram
│   ├── wire/          wire_header, symbol, wire_seal, wire_open
│   ├── tx/            tick_timer, tx_block, tx_build, tx_era, sender
│   ├── rx/            rx_window, kf_reasm, rx_era_keys, rx_stall, rx_trial, receiver
│   ├── mbox/          fixed_rate_link, snapshot_link, app_fifo, engine_regs
│   ├── net/           udp_tx, udp_rx
│   └── top/           cds_edge_peer (board-independent), one top per board
├── fw/
│   ├── Makefile       builds core/ and edge/src/{era,keyframe}.c unchanged for the Arm core (BACKEND=lib)
│   ├── engine_main.c  the engine loop: peer_step over engine_io
│   ├── engine_io_fpga.c
│   └── platform_fpga.c  TRNG, timer, FRAM, key provisioning
├── sim/
│   ├── tb_*.cpp       per-module Verilator testbenches, linking the C as the reference
│   ├── engine_io_sim.c  the engine run on the host against the RTL
│   └── link_sim_rtl.h   link_sim.h with RTL lanes swapped in
├── formal/
│   ├── README.md      each Lean theorem beside the assertion that restates it; what is cut; bounds reached
│   ├── *.sby          one SymbiYosys task per module: bounded search, then induction
│   ├── two_copy_*.sv  the two-copy harnesses: ticks, registers, links, cycle counts
│   └── old_rules/     each module's replaced rule, which the checker must refute
└── board/<name>/      constraints, vendor IP (MAC, PHY, CPU), build scripts
```

New outside `edge/fpga/`: `edge/include/engine_io.h` and `edge/src/engine_io_threads.c`; the fixed-rate links in `edge/include/ring.h` and PROTOCOL-edge.md 6.2; `SPEC/REGISTERS-edge.md`; `.hex` output from `core/primitives/tests/gen_vectors.py`; and `formal/CdsLink/Links.lean` and `Store.lean`, with their sections in `formal/README.md`.

## Decisions and risks

Decisions 1 to 7 were taken as recommended on 2026-12-14. Decision 8 was added on 2026-12-15 and is proposed, not yet taken. Five points are still open; they follow the table.

| # | Decision | Decided | Why |
| --- | --- | --- | --- |
| 1 | Board and CPU | An FPGA with a hard Arm core: AMD Zynq UltraScale+ or Intel Agilex SoC, the exact part still to pick | The engine's C then runs unchanged at CPU speed; a soft core would likely need X25519 and Keccak accelerators, which is more RTL to keep in step |
| 2 | Language and simulator | SystemVerilog, simulated with Verilator | Its C++ testbenches link the C directly, which is the core of the sync mechanism; VHDL-2008 with GHDL and cocotb also works, with more glue |
| 3 | The enclave-side application port | A byte FIFO inside; for bring-up a UART or a second Ethernet port with fixed framing; PCIe later if needed | A1 lets enclave software write application bytes and nothing else |
| 4 | First role | Enclave | The trusted sender the proofs assume, and the easier snapshot deadline (48 ms against 22 ms); the external end can stay `cdslink` meanwhile |
| 5 | Non-volatile store | FRAM | The high-water mark is written once per era, about 32 million times a year, beyond the erase endurance of NOR flash (typically about 100,000 cycles a sector) |
| 6 | When the application cannot keep up | Receive waits, as `fwrite` does, and the receive queue absorbs the rest | The same as the C; dropping at the output instead would lose data the C keeps |
| 7 | Network addressing | Fixed MAC, IP addresses and ports set at build time; no ARP on the enclave side, so the next hop holds a static entry for the FPGA | The IP and UDP headers belong to the trusted hardware under A1 |
| 8 | Formal tools (proposed) | SymbiYosys over Yosys for the RTL, with its bounded and induction engines; Lean 4 for the new models, as `formal/` uses now | Open source, as Verilator is, and reads the assertions the simulation already checks; a commercial checker would read more of SystemVerilog and is not needed for immediate assertions |

### Still open

- **The FPGA part and board.** It needs an Ethernet port wired to the fabric, since packets must not pass through the processor; on many Arm-SoC boards the built-in port belongs to the processor. It also needs about 5.3 Mbit of block RAM as sized here, and a place for an FRAM.
- **Where the PSK's two shares live.** PROTOCOL-edge.md 2.1 keeps them in two places, so the board needs two stores.
- **The fixed-rate links' slots and queues**, and what a held-up engine then costs (Phase 0).
- **The UDP checksum:** zero, which IPv4 allows and which keeps every header byte fixed, or computed (Phase 6).
- **How Yosys reads the RTL.** Its own reader takes a small part of SystemVerilog; the `yosys-slang` plug-in takes packages, structures and enumerations; `sv2v` translates to Verilog first. Phase 1 settles it on the first primitive, `gf256_mul`, before the style of the other modules is fixed.

### Risks

| Risk | Effect | Mitigation |
| --- | --- | --- |
| The engine is too slow on the chosen CPU | Snapshots late every era: eras sealed under `K0`, data held back | Build the firmware with the default backend; measure on an Arm core in Phase 0, before buying a board; accelerators as a fallback; or a C change that builds each era's key pair earlier, made in the C first |
| The receiver is the largest and most order-sensitive module (650 lines of C) | Slow progress, subtle mismatches | Split it by C function; compare after every packet in co-simulation; fallback: a small second CPU runs the receive control while RTL keeps the AEAD, the code and the window |
| The C keeps changing while the RTL is written | Drift | Start from a tagged commit; the sync manifest and C-linked testbenches catch drift the same day |
| The fixed-rate links change when messages arrive, and drop what overflows with no retry | A snapshot or an era key arrives up to a slot later; a held-up engine can lose key objects that are retried today | Slots of 1 ms against deadlines of 22 and 48 ms; queue depths settled in Phase 0 with the threat suite; on the FPGA the engine is bare-metal, with nothing else to run |
| Faults only hardware has: clock crossings, resets, memory timing | Failures no C test can show | One clock and one reset; the vendor MAC holds the only crossing; a whole-peer simulation before the board |
| Timing that depends on secrets | A side channel in hardware | Keep the C's constant-time rules: the bitwise GF multiply on plaintext, fixed cycle counts in the AEAD; packets leave on the tick whatever was prepared; both proved with two copies in Phase 4 |
| A proof does not close: induction wants an invariant nobody has found, or the receiver's state is too large | A property stays tested, not proved | Cut the memories and the cryptography; prove module by module, each assumption an assertion next door; take the invariant from the Lean file; failing that, report the bound reached, as a bound |
| An assertion drifts from the theorem it restates | A proof of the wrong thing | The table of theorems; the Lean model run as a second reference; the old rules, which must fail; the sync manifest |
