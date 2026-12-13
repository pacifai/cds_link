# Review of cds_link: findings and resume notes

Reviewer: Claude, at the request of Ari Trachtenberg.  Started 2026-12-05 22:11 EST, on commit `9900983`
(branch `main`, clean tree).  This file is untracked and is the only thing the review has added to the
repository; nothing else was changed.  It is rewritten as the review goes, so the latest copy is complete.

**Status line (update each time):** see [Progress log](#progress-log) at the end.

**Review complete** (2026-12-06).  Everything that can be read has been read; every suite, benchmark and
proof that this machine can run has been run; both protocols have been reviewed as designs.  With the
user's go-ahead the Lean toolchain (elan + Lean 4.36.0) and the Python packages (`numpy`, `cryptography`,
`kyber-py`) were installed (the Python ones in a venv outside the repo, `~/.venvs/cds-vectors`):
**`make proofs` compiles all 152 theorems and the axiom audit passes (F3 closed)**, **`make interop`
passes** in both directions on both channels, the **141 Python unit tests pass**, and **`make guard-demo`
passes** (the Python reference re-opens the C guard's sealed records).  Every build target this machine can
run has now been run.  The build artifacts those runs produced were cleaned afterward; the working tree is
back to only this file untracked.  No **High**-severity finding was found.

## How to resume

1. Read "Findings" and "Open questions" below; each item says where the evidence is.
2. "Coverage" lists what has been read in full and what has not.
3. "Checklist: models against the C" lists the comparisons still to make, by file.
4. Test logs are in the session scratchpad (may be cleared by a reboot); the commands to reproduce
   them are under "Tests run".

## Findings

Severity: **High** (a claim that is false in a way that matters for security), **Medium** (a real error or
a claim that overstates), **Low** (imprecise, cosmetic, or of small effect).  "Confirmed" means checked
against the source by reading; nothing here was confirmed by an exploit unless it says so.

### F1. `stale_traffic_wipes_keys` states a bound the C does not meet (Low/Medium; confirmed by reading)

- **Claim.**  `formal/README.md` line 131 and finding 11 (line 294), and `Replay.lean` lines 1080-1081:
  "while no packet is fresh, every `T + 1` datagrams wipe the keys at least once".  The header of the
  section (`Replay.lean` 1055-1056) says the model "wipes on every count alarm; its theorems hold while
  no packet is fresh, where the two agree".
- **The C.**  `edge/src/receiver.c`, `check_stall_by_count`: the count alarm wipes only when
  `fresh_seen <= stall_seen`.  `fresh_seen` is set by **any** new packet of the run (`RX_INSERTED`), under
  K0 or an era key.  `stall_seen` restarts only on a new packet **under an era key**, on adoption, or on
  an alarm.
- **The gap.**  Let the last fresh packet be one that opened under K0 (a key row: index 0 of every block,
  so this is the ordinary case if the cut falls just after a key row) at `seen = stall_seen + j`,
  `1 <= j <= T`.  Then only stale datagrams arrive.  The first count alarm comes at `stall_seen + T + 1`
  with `fresh_seen > stall_seen`, so it does **not** wipe; the second, `T + 1` datagrams later, does.
  The first wipe by count therefore comes up to `2T + 1` datagrams after the last fresh packet, not
  `T + 1`.  The model (`Clocks.dgram`) resets `count` on every fresh datagram and wipes on every count
  alarm, and the theorem starts from any state with `count <= T`, so the model and the C do not agree
  in this case even though no packet is fresh during the stretch.
- **Effect.**  Small: the silence alarm (time) still wipes within `S` ticks (`junk_cannot_silence`), and
  the count bound is off by a factor of at most two (forward: 11,881 datagrams instead of 5,941).  But
  the README's sentence and the theorem's reading are not true of the C as written.
- **Fix options.**  Say "within `2(T + 1)` datagrams" and model `fresh_seen`; or make the count alarm
  compare against the datagram count of the last fresh packet.

### F2. "`scripts/axioms.lean` checks all of this" overstates (Low; confirmed)

- `formal/README.md` says the script checks that no theorem uses `sorry` or an axiom beyond the standard
  ones.  `formal/scripts/axioms.lean` is 152 `#print axioms` lines: it **prints**; nothing fails if
  `sorryAx` or a new axiom appears.  `make proofs` (`lake build && lake env lean scripts/axioms.lean`)
  exits 0 either way; a person must read the output.  A `sorry` would only be a build warning.
- Static check done here instead: no `sorry`, `axiom`, `native_decide`, `unsafe`, `partial`,
  `implemented_by`, `opaque` or `set_option` anywhere in `formal/` (grep).
- Now run (2026-12-06): `make proofs` produced the 152-line axiom report, and it was checked by hand and
  by `grep` — every theorem depends only on `propext`, `Classical.choice`, `Quot.sound`, with no `sorryAx`
  and no custom axiom.  So nothing bad is present today; F2 remains only that the script would not *fail*
  if something bad were added later.  Full result in F3.
- Fix option: a small Lean script that collects the axioms of each listed theorem and fails on anything
  outside `propext`, `Classical.choice`, `Quot.sound`.

### F3. RESOLVED (2026-12-06): the proofs compile and the axiom audit passes

- Was a limit of the review (no Lean toolchain here).  The user approved the download; elan and Lean
  4.36.0 (`leanprover/lean4:v4.36.0`, the version pinned in `formal/lean-toolchain`) were installed and
  `make proofs` was run.
- **`lake build`: "Build completed successfully (36 jobs)."**  All 16 files built, no error, no `sorry`
  warning.
- **`lake env lean scripts/axioms.lean`** printed exactly **152** `#print axioms` lines — **107 edge + 45
  guard**, counted from the output (`grep -c "^'CdsLink"` = 152, `grep -c "^'CdsLink\.Guard"` = 45) — and
  every one depends on **nothing outside `propext`, `Classical.choice`, `Quot.sound`**: a
  `grep -vE 'propext|Classical.choice|Quot.sound'` over the "depends on axioms" lines returns nothing, and
  no `sorryAx` or custom axiom appears.  The kernel checked every proof, so the whole Lean section below is
  now backed by a build, not only by reading.
- The two README claims I had flagged as unverifiable both **hold**: "Parameter tables use no standard
  axioms" is true — the `*_values` / `*_table` / `*_figures` / `cell_layout` / `r_table` lemmas report
  "does not depend on any axioms" (my earlier worry that `omega`/`decide` would pull in `propext` was
  wrong for those pure-computation lemmas); and the clean build ran in the tens of seconds (per-file
  1–5 s, in parallel), consistent with "about ten seconds".
- Log: `/private/tmp/claude-504/s/745037817712/scratchpad/make_proofs.log`.

### F4. Replayed packets count towards the loss timeout of the block being waited for (Low; confirmed by reading and by a test)

- `edge/src/block.c` `rx_window_insert` lines 144-146: `later_packets++` for any packet of a block past
  `next_block`, **before** the check that returns `RX_REPEATED`.  `rx_window_next` gives the head block up
  once `later_packets >= LOSS_TIMEOUT_BLOCKS * m`.
- So `2m` copies of one already-received packet of a later block (24 or 44 datagrams) make the receiver
  give up on an incomplete head block whose own packets are only late.  The comment in `constants.h`
  ("the arrival of later blocks is the same evidence" as the Python's clock) does not hold for repeats;
  the Python reference times the give-up on a clock (`secure_link.py` line 1173) and is not affected.
- Effect: a party that can copy and re-send packets but not drop them can cause loss.  An on-path
  attacker can drop anyway, so this adds little; it is a difference from the reference that the
  comment denies.  Fix: count only `RX_INSERTED` packets.

- **Confirmed by running** (22:57; a 60-line program against the scratch copy's `edge/src/block.c`;
  source kept at `/private/tmp/claude-504/s/745037817712/scratchpad/f4/f4_test.c`, which a reboot may
  clear).  Forward preset (m = 22, k = 16).  Block 0 holds k - 1 symbols; then one symbol of block 1
  is inserted again and again; then block 0's k-th symbol arrives:

  | copies of the one later packet | inserted / repeated | `rx_window_next` | block 0's k-th symbol |
  |---|---|---|---|
  | 1 | 1 / 0 | `RX_NOTHING` | `RX_INSERTED` |
  | 43 | 1 / 42 | `RX_NOTHING` | `RX_INSERTED` |
  | 44 (= `LOSS_TIMEOUT_BLOCKS` x m) | 1 / 43 | `RX_LOST` | `RX_LATE` (dropped) |

  `receiver.c` hands every opened packet to `rx_window_insert` (line 528) and learns that it was a
  repeat only from the return value (line 539), so nothing upstream filters the copies.

### F5. The firmware-speed figures describe a build that is no longer the default (Low/Medium; confirmed by running)

- **Claims.**  `SPEC/PROTOCOL-guard.md` 4.3: "this repository's C takes 6.1 to 6.6 ms on an Apple M3 Pro
  and took 15 to 19 ms on a 2.1 GHz Xeon, which is past the limit.  A guard's firmware core therefore
  needs optimised code or an ML-KEM engine".  `guard/README.md`: the same 6.1 to 6.6 ms under "What is
  not covered", and "6.1 ms (5.5 ms with ML-KEM-768): 0.6 % of a one-second era" in the table dated
  2026-11-24.  `guard/tests/bench_guard.c` line 215 prints on every run: "Most of the time is X25519
  (the in-house code is slow: about 0.5 ms an operation)".  `edge/tests/README.md` (bench-link): "the
  in-house X25519 is slow, about 0.5 ms an operation ... so the classical key exchange takes
  milliseconds in C".
- **What is true now.**  Since commit `f848618` (2026-12-03) the default build (`BACKEND=lib`) takes X25519
  from Monocypher, not from the in-house code.  Run here in the scratch copy (Apple M4, `--quick`):

  | `make guard-bench BENCH_ARGS=--quick` | key pair | encaps | decaps | one era's exchange |
  |---|---|---|---|---|
  | default backend (what `make` builds) | 0.33 ms | 0.66 ms | 0.49 ms | **1.49 ms** |
  | `BACKEND=src` (in-house) | 1.79 ms | 4.88 ms | 3.59 ms | **10.26 ms** |

  The benchmark prints its "in-house code is slow" sentence in both, including under the line
  "Backend: third-party libraries".  `data/.../guard-bench.txt` (6.53 ms) was also made with the
  in-house code (its build line says `in-house code (primitives/libcrypto.a)`).
- **Effect.**  The requirement itself (one exchange in under a short era, 15.6 ms; better 3.9 ms) is
  unchanged and still has to be measured on the target core.  But the stated evidence that the
  repository's own code misses or nearly misses it is about seven times off for the code a reader
  now builds, and the conclusion drawn from it ("therefore needs optimised code or an ML-KEM
  engine") no longer follows from the figures.  Fix: re-measure with the default backend and say
  which backend each figure is for; make the benchmark's sentence depend on the backend.

### F6. `ref_python/README.md` says a leaked PSK lets an active attacker intercept; it does not (Low/Medium; confirmed against the SPEC, the code and the threat suite)

- **Claim.**  `ref_python/README.md`, "Threat model", first table, row "Authentication", column "If the
  PSK leaks (both shares)": "an *active* attacker on the path can intercept from then on; replacing
  the PSK repairs it completely".
- **Contradicted by** the same README ("Keys to provision": the PSK "alone, even whole, ... can neither
  decrypt nor impersonate"; the attack table's row "PSK theft": "adopting a run still needs an identity
  key"), by `SPEC/PROTOCOL-edge.md` 5.6 ("A leaked PSK ... With the whole PSK an attacker still needs
  one end's key file for `K0`"; "Active, with the whole PSK but no key file: protected"), by the
  derivation itself (`root` = HKDF over `psk ‖ static_secret`, and the static secret needs an identity
  key, or the pair secret in quantum-safe mode), and by the threat suites' scenario "Stealing the
  pre-shared key (impersonate)", which passes in both implementations.
- **Reading.**  The cell looks like a leftover of an earlier version in which the PSK alone
  authenticated the exchange.  It understates the protocol, so it is on the safe side, but it is the
  opposite of what the rest of the documentation says.  The row below it ("the era secret's identity
  binding (classical)") is also dated: in the mode in use the binding is `es`/`se` with
  `kem_es`/`kem_se`.

### F7. The default backend's SHA-256 keeps a file-scope scratch variable that two threads of `cdslink` use at once (Low; by reading; the binary built here is not affected)

- **Where.**  `core/primitives/third_party/rfc6234/sha224-256.c` line 67: `static uint32_t addTemp;`,
  written and then read by the macro `SHA224_256AddLength` for every byte hashed (line 242).  It is
  the RFC's own code, vendored unmodified.
- **Two threads reach it.**  The engine (the main thread) derives every era's keys with HKDF.  The
  receive thread calls `run_keys_derive` (`kdf_root`, `kdf_packet_key`: HKDF twice) at
  `edge/src/receiver.c` line 468 each time it tries a new run id.  Both go through `hkdf_sha256` ->
  `lib_hkdf_sha256` -> `hmacInput` -> `SHA256Input`.  Whoever can inject datagrams can cause a trial
  at will (one per `m` datagrams of each kind).
- **Consequence.**  By the C standard this is a data race, so undefined.  In effect: if one thread's
  `addTemp` is overwritten by the other between its store and its compare, it can add a carry to
  `Length_High` that did not happen; the padding then encodes a wrong length and the digest is wrong.
  That gives a trial that fails for the genuine run, or an era key the two ends do not share (the
  stall alarm recovers).  It exposes no secret.  With the Makefile's `-O2`, Apple clang removes the
  variable altogether: none of the three `sha224-256.o` built here (default, `lib`, `asan`) has an
  `addTemp` symbol, so the programs as built here cannot show it.  That rests on the compiler
  forwarding the stored value, not on the source.
- **What the documents say.**  `edge/README.md`: "The three parts never share a lock.  ... and
  nothing else crosses between them."  Under the default backend this variable does.  `make tsan`
  builds only `test_stream` and `test_ring`, so no test would see it.  `BACKEND=src` has no such
  variable (`src/sha256.c` has only `const` tables), and the guard is single-threaded.
- **Fix.**  Make the scratch value a local of the two functions that use the macro (a change to
  vendored code, to be recorded in the third-party README, which says "Nothing is modified"), or have
  the engine derive the trial keys.

## Open questions (not yet settled; do not report as findings without checking)

- **Q1 (settled, no finding).**  `receiver.c` `drain_keys` stores a key the engine hands over into slot
  `era % KEEP_ERAS` with no check of its age.  The engine hands over a key only for a CT completed from
  key rows of blocks the window delivered, so an old era's key can arrive only after the engine was
  held up for eras; the next authenticated packet retires it.  `eraKey_retired` is stated for the
  moment after a retirement, which is what the C gives.  A late old key can overwrite a newer one in
  the same slot (that era then counts `not_ready`): robustness only.
- **Q2 (settled, no finding; one caveat).**  A sealed record's nonce is salt ‖ sequence under the epoch
  key of a per-run seal root.  `seal_sequence` restarts only in `csr_seal_key_write` (called once a run,
  from `become_keyed` in `fw.c`) and in `gov_restart`, which also wipes the root.  A lane's `position`
  (the nonce counter of cells) restarts only in `lane_reset`, that is on a new run or after a key was
  wiped at its limit, and both are followed by a new nonce and so new keys.  Matches
  `Guard.Nonce.records_nodup` and `SenderNoncesFresh`.  Caveat: the register interface itself would let
  firmware write SEAL_KEY twice in one run, which restarts the sequence under the same root; `fw.c`
  never does.  (To check: does `SPEC/REGISTERS.md` say "once per run"?)
- **Q3 (settled, no finding).**  `fw.c` `prepare_era` makes a new CT only when
  `!(pending.valid && pending.ready)`, so a confirmed pending key is never replaced; READY is matched by
  key number.  Matches `KeySwitch.Step.offer`.
- **Q4 (settled, no finding).**  No path found by which the accelerator's own TLPs end a run, in
  `guard/model/`, `guard/fw/` or the main loop of `guard/softguard/main.c`: `tlp_parse` and `unpack` use the
  same `tlp_total_bytes`, so nothing one guard accepts from its local side is refused by the other as
  bad framing; a stream that is not TLPs stops softguard reading its input and does not restart the
  run; a full governor queue is back-pressure on the accelerator, not a restart.  So the moment of a
  restart is not the accelerator's to choose, and `Governor.Step.restart` charging nothing is sound on
  that reading.  (By reading only.)
- **Q5 (settled, no finding).**  The guard uses the shared `core/src/exchange.c` in mode `pq1024` with the
  version-10 labels; same six terms in the same order as `Symbolic.lean`.

## Verified so far

### Tests run (the C suites in a scratch copy made with `git archive HEAD`; the Lean and Python runs in the real tree, artifacts cleaned afterward; macOS arm64, Apple clang 21)

| Command | Result |
|---|---|
| `make unit` | exit 0 |
| `make asan` | exit 0, no sanitizer report |
| `make srctest` | exit 0 |
| `make crosscheck` | exit 0 |
| `make tsan` | exit 0, no report |
| `make guard-threats` | "31 scenarios, 0 unexpected failures, 0 documented gaps" |
| `make threats` (edge; both live scenarios ran) | "28 scenarios, 0 unexpected failures, 0 documented gaps"; its PSK scenario reports "with the pre-shared key alone, 24 attempts on bootstrap (K0) and era-keyed packets all fail" (F6) |
| `make guard-bench BENCH_ARGS=--quick`, default backend and `BACKEND=src` | exit 0; figures in F5 |
| `python3 timing_channel/selftest.py` | "ALL SELFTESTS PASSED" |
| the F4 program (table in F4) | `RX_LOST` after 44 copies |
| `make demo-check` | "demo_check: all traces valid" |
| `make demo-data DEMO_SOURCE=f848618-dirty DEMO_DATE=2026-12-03` (re-record both demos at HEAD) | all 23 trace files byte for byte equal to the committed ones |
| `make longtest` (primitives over far more inputs) | 14 of 14 programs "tests passed", exit 0 |
| `p4_test` (scratch; built on `link_sim.h`) | "P4 SHOWN": after a counter rollback and a high-water-file reset, one replayed packet of the earlier run re-locks the current run (figures in P4) |
| `python3 demos/gallery/make_gallery.py --no-shots` (on the committed traces) | differs from the committed pages in five label lines and one sentence (D12) |
| `make link`, run 1 | 10 of 12 passed; failed: `test_loss_at_budget_is_repaired` (291,900 of 300,000 bytes), `test_unknown_run_costs_no_more_than_a_bad_tag` ("wrote 0 bytes (want: 100000)", twice) |
| `make link`, run 2 (alone, `CDSLINK_VERBOSE=1`) | 11 of 12 passed; failed again: `test_unknown_run_costs_no_more_than_a_bad_tag`, the same way |
| `make proofs` (Lean 4.36.0 via elan; 2026-12-06) | `lake build` "Build completed successfully (36 jobs)"; `axioms.lean` printed 152 theorems (107 edge + 45 guard), only `propext` / `Classical.choice` / `Quot.sound`, no `sorry`, no custom axiom (F3) |
| `make interop` (venv `~/.venvs/cds-vectors`) | exit 0; 4 of 4 runs "ok" — C↔Python, both directions, both channels, pq mode |
| `python3 ref_python/unit_tests.py` (venv) | "Ran 141 tests in 22.7s ... OK (skipped=1)"; the one skip is the deprecated classical mode |
| `python3 ref_python/secure_link.py` (venv, smoke) | "[pq] forward intact=True eras keyed=9  backward intact=True eras keyed=4"; classical skipped |
| `make guard-demo` (venv Python; 2026-12-06) | exit 0; wire profile: 300 TLPs both ways byte for byte; guarded profile: 40 sealed 4096-byte records, none holding the data written, and the Python reference re-opened all 40 with the storage key to recover the 40 writes |

**The two `make link` failures are the test harness in this environment, not the link** (so they are
not findings, but the second is worth knowing about):
- `test_unknown_run_costs_no_more_than_a_bad_tag` puts `FLOOD_COPIES` = 20 injected packets ahead of
  every genuine one, all sent by one relay thread in the test process.  Here one loopback `sendto` of
  1,024 bytes takes 42 us (measured: 100,000 in 4.2 s; this is a sandboxed shell), so the relay needs
  886 us per genuine packet against a 500 us packet interval.  It falls behind, its socket queue
  overflows, and a third or more of the genuine packets never reach the receiver (the relay counted
  54,740 injected = 2,737 genuine packets in a run of two eras or more, about 4,000).  With more than
  `r` = 6 of 22 lost, no block is rebuilt: "wrote 0 bytes".  The CPU-cost checks of the same test pass.
  The message reads as if a flood had silenced the link; on a slow host it is the relay that did.
  A check that the relay forwarded every packet it was given would tell the two apart.
- `test_loss_at_budget_is_repaired` passed on the second run; the first delivered a correct prefix
  8,100 bytes short, i.e. the tail had not landed when the receiver was stopped (the harness waits a
  fixed 400 ms).

Logs: `/private/tmp/claude-504/s/745037817712/scratchpad/make_*.log` and
`/private/tmp/claude-504/s/745037817712/scratchpad/timing_selftest.log` (a reboot may clear them).

Now run (2026-12-06, after the user approved the install): `make proofs` (F3), `make interop`, the Python
unit tests and the `secure_link.py` smoke test, in a venv outside the repo (`~/.venvs/cds-vectors`:
`numpy` 2.0.2, `cryptography` 51.0.1, `kyber-py` 1.2.0 — the version the committed vectors were made with).
`make guard-demo` was then run too (both profiles pass; the Python reference re-opens the C guard's 40
sealed records).  Nothing is left unrun.

### Lean, by reading (now also compiled — see F3)

*Compiled and axiom-audited on 2026-12-06 (F3): the build matched the reading below in every respect.*

- `formal/scripts/axioms.lean` has exactly 107 + 45 = 152 `#print axioms` lines, all different, and each
  names a `theorem` that exists.  279 theorems in all.
- Every Lean name cited in `formal/README.md` exists.
- No forbidden construct (see F2).
- Recomputed by hand and correct: every number in `Params.lean` (payloads 976/208, fragments 962/194,
  objects 2304/2208/2216, carousel cycles, repeats, `lateSlack`, KEEP_DK margins, `eraBlocksAt`, goodput
  10,614,545 / 478,333 / 410,000 bit/s, the reserve of about 35 minutes), `keep_dk_slow_fails`, the
  tightest case of `keep_dk_forward_rates`; `Exfil.rate_table` and `gate_rate`; `Guard/Params.lean` (cell
  4076/1019/4108, EK/CT 3168, the R table, 15,309,861 cells/s at gen 5, the grace cases, 254 blocks per
  record, refill 932, 59,968, 19 days, 239,219, "48 cells short").
- No logical error found in a statement or proof.  The statements say what the README says of them in
  every case compared, except F1.

### README figures checked

- 152 main theorems, 107 + 45: correct.
- 51 kB/s of application data (410,000 bit/s), 128 kB/s on the wire (256 B x 500 pps), forward floor
  1.8 Mbit/s (220 pps x 1024 B x 8): correct.
- "31 guard scenarios": correct (run).

### Test-program counts in `docs/BUILDING.md`, checked against the Makefiles

- 14 primitives programs (`core/primitives/Makefile` `TESTS`), 11 edge unit programs (`edge/tests/Makefile`
  `UNIT_TESTS` plus `test_modes_on`), 6 guard programs (`guard/Makefile` `TESTS`): all correct.

### Model against C, confirmed consistent elsewhere in the edge link and `core/`

- **Counter** (`peer.c` `choose_first_counter`, `keep_counter_reserved`; `sender.c` send loop): the file is
  written before anything is sent; a failed write stops the start; `counter_limit` is published only
  after a successful write; a counter at or past the limit is never sent; the first counter is the
  file's value rounded up to an era boundary, which stays below the new reserve because an era is at
  most 65,535 x 22 < 2^22 counters.  Matches `Counter.Step`.
- **Window** (`block.c`): `rx_window_insert` and `rx_window_next` match `Window.insertLoop` and
  `Window.next` line for line (apart from F4, which the model leaves out by design: `waited` is free).
- **Own decapsulation keys** (`schedule.c`, `peer.c` `prepare_ahead`): slot `era % 4`, prepare only while
  `prepared <= tx`, retire `j + 2 < tx`: matches `KeySchedule.DkStep`.  A failed key generation wipes
  only a slot already due for retirement.
- **Sender's key choice** (`sender.c` `begin_era`): the era key is used only when the CT that carries it
  went out in full in the era before; otherwise K0, decoys, and that CT is left out of the carousel.
  This is stricter than the docstring of `KeySchedule.senderKey` says ("if a peer EK was held when
  the era was prepared"), but `senderKey` takes `prepared` as an abstract predicate, so the theorems
  still apply.  The docstring is slightly out of date.
- **No application data under K0** (`sender.c` `build_block`): matches `rowContent`.
- **Exchange and derivations** (`core/src/exchange.c`, `core/primitives/src/kdf.c`): the six terms of the
  era secret, their order, and the inputs of root, K0, K_g, the static secret and the PSK match
  `Symbolic.senderSS` / `receiverSS` / `root` / `K0` / `Kg` exactly.  `dh_or_fail` rejects an all-zero
  X25519 result in constant time.  The guard's mode uses the same exchange with ML-KEM-1024 and
  version-10 labels.
- **Memory safety by reading**: `keyframe.c` reassembly bounds, `wire.c`, `stream.c`, `ring.h` and the
  snapshot box (a seqlock over three buffers): no fault found.

### Model against C, confirmed consistent in `edge/src/receiver.c`

- Stall clock restarts only on a new packet under an era key or on adoption (`Rule.restartOnInsert`).
- `retire_era_keys` wipes `slot->era + KEEP_ERAS <= era` (`KeySchedule.retireKeys`).
- Key choice: K0 for key rows, else the era key if held, else K0 (`receiverKey`).
- Delivery: a block with any data row or repair opened under K0 carries no application data
  (`Delivery.currentRule`).
- `high` is raised on every authenticated packet of the current run and at delivery (`LifeStep`).
- Trial budget: spacing `m + r`, `r` in `[0, m)` (`Budget`).
- Silence clock is in time and restarts only on a fresh packet (`SilenceRule.freshTime`).

### Model against C, confirmed consistent in the guard (`guard/model/`, `guard/fw/`)

- **Runs and nonces** (`fw.c` `begin_hello`, `derive_run`, `become_keyed`, `on_hello`): every run offered
  draws a fresh 16-byte nonce; run id = host nonce ‖ accelerator nonce; `become_keyed` runs once a run.
  A HELLO with another nonce in a keyed run ends the run (`FW_END_PEER_RESTART`).  Matches
  `Nonce.SenderNoncesFresh` and PROTOCOL-guard.md 4.1.
- **Cells** (`datapath.c`, `cell.c`): the nonce counter is `lane->position`, which `lane_switch` does not
  reset (only the per-key count `counter`); the 12-byte TLP header, epoch bit included, is the
  associated data; a cell with the other epoch bit is tried under the next key at the same position; a
  failure once the run is established ends it.  Matches `Tunnel` (which states that it models the
  epoch-bit rule as try-both).
- **Key slots** (`csr.c` `csr_slot_write`): every key is written to the lane's *next* slot with the
  epoch bit flipped, then armed; the last argument says whether it is an era key (the datapath's rule
  against data under K0 uses it).
- **Key hand-over** (`fw.c` `prepare_era`, `on_ctrl`): see Q3.
- **Governor** (`governor.c`, `csr.c` `csr_policy_load`): interval = ceil(era_cells / k); refill =
  R / k - 5; bucket capped at burst; a readable TLP costs its length + 3; order never changed; a restart
  clears what is held and the seal keys and keeps bucket and clock.  Matches `Governor` and
  PROTOCOL-guard.md 6.3.
- **Inbound** (`governor.c` `gov_inbound`, `datapath.c` `take_credit`): credit returned on arrival under a
  guarded policy at the accelerator guard; min(owed / 64, 255) units a cell.  Matches `Inbound`.
- **Figures in `guard/include/guard_constants.h` comments**, recomputed: 15.6 ms / 3.9 ms, 2^31.9 blocks an
  era, grace 5 within 2^34.5, 60,000 B = 0.48 Mbit/s, 320 pattern bytes, refill 932, 390 GB of records
  about 6 s, 2^32.0 blocks a seal epoch, 254 blocks a record, 16,320 credit bytes a cell: all correct.

### Observations in the guard (all Low; none contradicts a sentence of the SPEC unless it says so)

- **G-a.  Restore does not bound the offset by the present policy** (confirmed by reading; the SPEC is
  silent).  `governor.c` `restore()` accepts a record whose tag verifies and writes its data to
  `restore_base + offset`, checking only word alignment, length and that the sum does not wrap.  The
  offset was bounded by the sealed window of the policy in force **when the record was sealed**.  A
  genuine record of another run or another guard (same storage key), sealed under a policy with a
  larger window, is therefore written beyond `restore_base + sealed_bytes` of the present policy, and
  writes into the unseal window bypass the allow-list (PROTOCOL-guard.md 6.4).  The data and offset are
  authentic, so the host cannot choose them; it can choose which old record lands.  PROTOCOL-guard.md
  6.2 and section 10 say restore checks that a record is genuine and not that it is current; neither
  says the target can lie outside the present window.  Fix options: refuse `offset + length >
  sealed_bytes`, or say so in section 10.
- **G-e.  SEAL_KEY can be written twice in one run** (confirmed by reading).  `csr.c`
  `csr_seal_key_write` always sets `seal_sequence = 0`; nothing refuses a second write in the same run
  (POLICY, by contrast, is refused a second time).  A second write of the same root would restart the
  record sequence under the same key and salt: the same AES-GCM nonce twice.  `fw.c` writes it once a
  run (`become_keyed`), so this needs a firmware fault.  `SPEC/REGISTERS.md` says only "Restarts the
  record sequence number", and separation rule 4 of PROTOCOL-guard.md 5.5 lists the key limit and the
  K0 rule as the datapath's own, not this; `Nonce.records_nodup` assumes one sequence per run id.
  Hardening: refuse SEAL_KEY while a seal root is held, as POLICY is refused.
- **G-b (trivial).**  `gov_tick` adds `tokens + refill` in 32 bits and `policy_check` puts no upper limit
  on `readable_bytes_per_era`; a cap near 2^32 bytes per interval wraps the sum.  It fails safe: the
  bucket never passes the burst (which `policy_check` holds to 786,420).
- **G-c (dropped: documented).**  HELLOs are unauthenticated, so a forged one ends a run.
  PROTOCOL-guard.md 4.1 and section 10 say so in terms.
- **G-d (trivial).**  `dp_pop_tlp` leaves its local TLP buffer unwiped on the drop and wait paths.
- **G-f (trivial, softguard only).**  The main loop offers a buffered TLP to `dp_push_tlp` on every pass;
  while the link is down each offer counts in `tlps_refused_in`, so that counter runs up with loop
  passes, not TLPs.

### The primitives (`core/primitives/src/`, `include/bytes.h`, `third_party/libprims.c`, `third_party/shims.c`; read in full)

Each was checked line by line against the standard its header names.  No functional error found.
(They also pass their known-answer tests and the cross-check of the two backends, run above.)
- `aes256gcm.c` (FIPS 197, SP 800-38D): key expansion for Nk = 8, the ShiftRows and MixColumns
  indices, GHASH's bit order and `R`, `J0` and `inc32`, the lengths block, the limits 2^36 - 32 and
  2^61 - 1; the tag is checked before anything is decrypted.  The S-box is a table indexed by secret
  bytes, so it is not constant time, which the README says in so many words.
- `mlkem768.c` against FIPS 203 Algorithms 5 to 18: the Barrett constant 1290167 = floor(2^32/q);
  `compress` with 1290168 = ceil(2^32/q) is exact for every x < q and d in {1, 4, 5, 10, 11}
  (recomputed exhaustively here; by hand, the first numerator that could fail is 2,173,567 with
  residue q - 1, and the only x with that residue gives 1,281,664); SampleNTT's index order (j, i) in
  key generation and (i, j) in encryption; the CBD bit pairing; the zeta table equals Appendix A;
  gamma = +/-ZETAS[64 + j]; G(d || k); implicit rejection by mask; the 7.2 and 7.3 input checks.
  `mlkem1024.c` differs from it only in K, DU, DV, the sizes and the names (diffed); eta is 2 for both.
- `x25519.c`: TweetNaCl's ladder, `car25519`, `pack25519` and inversion, statement for statement.
- `poly1305.c`: poly1305-donna-32, statement for statement.  `chacha20.c`, `chacha20poly1305.c`
  (RFC 8439 2.3, 2.4, 2.6, 2.8); `sha256.c`; `hmac_sha256.c`; `hkdf_sha256.c` (one block of output
  only, by design); `keccak.c` (round constants, rho offsets, the pi index, the padding).
- `rs.c`, `gf256.c`: the points k+i and j of `C[i][j] = 1/((k+i) XOR j)` are distinct and disjoint,
  so `C` is a Cauchy matrix and any k rows of `[I; C]` are independent; the decoder's Gauss-Jordan
  inverse; `gf_mul_add_row` uses no index or branch that depends on the data.
- The adapters: inputs over 2^31 bytes go to the RFC 6234 code in pieces; the SHA-256 context
  conversion (bit length split as `<< 3` and `>> 29`); the HKDF expand loop; Monocypher's `ietf`
  AEAD is RFC 8439 for its first message; the shim adds the P_MAX refusal, the one-block HKDF limit
  and the FIPS 203 7.2 and 7.3 checks, as its header says.  F7 comes from here.

Trivial (comments, and one sentence of the README):
- `poly1305.c` line 51: "the top two bits of bytes 3, 7, 11, 15" should be the top four (RFC 8439
  2.5).  The masks are right, and so is the file header's "22 fixed bits".
- `x25519.c`, `carry()`: the comment says the limbs are made non-negative by adding 2^16.  After a
  product of negative limbs they are not, and the code relies on `>>` of a negative `int64_t` being
  an arithmetic shift (implementation-defined; true of every compiler in use; TweetNaCl does the same).
- `core/primitives/README.md`: "Secrets are zeroed ... before a buffer that held them goes out of
  scope, including the field-arithmetic temporaries of X25519".  `pack()` in `x25519.c` leaves `t`
  and `m`, the limbs of the shared secret, on the stack; `sha256.c`'s eight working variables and
  `key_expansion`'s `temp` in `aes256gcm.c` are not wiped either.  (In-house backend only, except AES.)

### The remaining C headers, the platform files and the guard's key generator (read in full)

`edge/include/{channel,persist,util,stream,wire,keyframe,era,peer,sender,platform}.h`,
`edge/src/platform/{common,sender_linux,sender_mac}.c`, `core/include/session.h`,
`guard/softguard/{guard,keygen}.h`, `guard/model/{byteq,cell,policy,tlp}.h`, `tools/guard_keygen.c`.
No functional error found.  Two things they confirm: `sender.h`'s `unreserved_ticks` ("ticks not
sent: the counter file was not ahead") shows that no counter is used before it is reserved on disk;
`sender_mac.c` reserves a tenth of the interval and macOS refuses a reservation under 50 µs, which
is the SPEC's note about 2,000 packets a second on a Mac.

Trivial:
- `core/src/schedule.c`, `schedule_on_peer_ek_at`: a repeat of the `EK` already held, heard in a
  later era, moves its `heard_era` forward (`else if (j == s->peer_ek.j && heard_era >
  s->peer_ek.heard_era)`), and `era.h` and `schedule.h` say so ("a repeat of the one held marks it
  as still current").  SPEC 4.1 step 3 says the opposite: "Only a newly completed `EK` counts as
  arriving; carousel repeats do not", and 4.2: "Repeats of a completed object are ignored, so they
  do not refresh it".  In the edge C the reassembler's completed slots keep a repeat from reaching
  this branch unless the slot was dropped, evicted or forgotten in between, so what runs is the
  SPEC's rule nearly always; the branch and its two comments are what disagree with it.
- `core/include/session.h`, header comment: "Keys come from a passphrase, exactly as the Python's
  --secret mode" (the same file declares `session_load_keys` for key files), and "`K0` ... key rows,
  and data before a peer key" (the data rows it means carry decoys: no application data goes under `K0`).
- `guard/softguard/keygen.h`, `keygen_create`: the `snprintf` that builds each output path is not
  checked for truncation, so a directory name near the path limit would give a cut-off file name.

## Documents checked

### `SPEC/PROTOCOL-guard.md` and `SPEC/REGISTERS.md` (read in full)

Checked against the code and found correct: the twelve header bytes and the flags; the cell header's
fields; the HELLO layout and its 44 bytes; every key-derivation label (`kdf.c`); EK and CT of 3,168
bytes and the six terms of the era secret; the four control messages and their lengths (`fw.c`
`on_ctrl`); KEEP_DK and "more than two eras ago"; the stall, grace and K0 limits of 4.4 (`era_boundary`,
`k0_eras_max`); the table of 2.5 (2^31.9 / 2^32.8 / 2^33.8 blocks, 6.2x / 3.3x / 1.7x, grace 5 / 2 / 0);
390 GB and 2^32.0 blocks a seal epoch; the record layout (32 + 8 + 4040 + 16), 4,028 bytes of data, 254
blocks; the interval rounded up and the 64-in-33 example; refill 932, the 4,116 + 3 byte TLP waiting
five intervals, 78 ms; the two per-interval limits (2^24 - 1 sealed, 2^16 - 1 readable); the policy's
224 canonical bytes and the kind bits; the seven datapath alarm bits and the firmware's three; the
counters in the order REGISTERS.md gives; 0.48 / 0.41 / 1.02 Mbit/s; "20 carry over, 11 new" = 31; the
threat suite's 2.64 and 1.64 eras (in this review's run of `make guard-threats`); `test_firmware_delay`.
Every Lean name cited exists.

Nits:
- **D1.**  Section 5.3 gives the old rule's probe as "1,924 of 1,999" bits off the refusals, which is
  96 %; section 8 says the same experiment "read 97 %".  (1,880 of 2,000 is the 94 % of both.)  Neither
  figure can be reproduced now: the present scenario uses 1,000 bits against the new rule.
- **D2.**  REGISTERS.md: "None of [the counters] counts anything about the contents of a DATA cell
  beyond its length."  `filter_refused`, `tlps_out`, `unsealed_records`, `unseal_failures` and
  `inbound_dropped` count TLPs that came out of DATA cells by what became of them (kind and address
  against the allow-list, whether a record opened).  "Numbers only" is true; the second sentence is
  a little too strong.
- **D3.**  The firmware timings quoted ("6.1 to 6.6 ms on an Apple M3 Pro", "15 to 19 ms on a 2.1 GHz
  Xeon") are not in `data/`, which holds one EPYC machine's output; they cannot be checked from the
  repository.

### `SPEC/PROTOCOL-edge.md` (read in full)

Every figure recomputed and correct: the rate tables of "Where the link runs" and "An enclave's
budget" (51 / 26 / 13 / 146 kB/s, 128 / 64 / 33 / 225 kB/s, 90 / 181 / 348 / 51 days, 226 / 452 days / 2.4
years / 79 days, 31.7 and 63.4 kB/s, 45 days, the factors 2.5 and 1.5); header 32 bytes; EK 2,304 and
CT 2,208 bytes; slices 962 / 194; fragments 3 and 12; the carousel table; era lengths 0.99 / 0.96 s and
396 / rate, 432 / rate; the floors 207 / 219 / 120 and the pairs 189-400, 150-250, 90-130; cycles 33 / 72
/ 99 / 432 ms; the spare 0.027 s and 0.033 s; the round-trip table (243 / 274 / 366 and 376 / 463 / 869);
RESERVE 35 minutes and 84 s; 3 ms / 8 ms / 1.1 ms; 1.5 x block / key rows = 33 and 9 blocks; the goodput
table of 5.5; 0.10 s / 0.38 s / 0.34 Mbit/s in "Open".  The cost per era (two X25519 key pairs, six
X25519 operations, one ML-KEM key generation, three encapsulations, three decapsulations) matches
`exchange.c`.  Every test, class, counter and option it names exists.
- Section 4.2 step 6 and 5.6 describe the alarm by count as the C has it ("if none of the datagrams
  it counted was a new packet of the run"), so **the SPEC is right and F1 is a fault of
  `formal/README.md` and the docstring in `Replay.lean` only**.
- Section 7 says of the C that a half-delivered block "is given up after `LOSS_TIMEOUT_BLOCKS` blocks
  of later packets"; with F4 those may be copies of one packet.

### `guard/README.md` (read in full)

Correct: the test counts (7, 4, 13, 16, 5, 11 `TEST()` entries; 31 scenarios, and the table lists 31);
the file tree; softguard's options and defaults (200 cells a second, a short era an eighth of an era);
the arithmetic of the benchmark table (16 and 29 cores from 0.5 µs; 116 Mbit/s from 3,600 cells; 461 /
497 / 882 / 933 Gbit/s; R = 1.0194 and 0.9922; break-even near 800 bytes; 4,076 / 4,108).  The measured
figures themselves are a past run on another machine and were not reproduced.

### `core/primitives/README.md`, `edge/README.md`, `edge/tests/README.md`, `ref_python/README.md` (read in full)

Correct: 14 programs and 152 tests, 7 programs and 72 tests in the second pass (sum of the per-program
counts in the README, and what `make unit` ran here); the per-program counts of the edge unit tests
(10, 7, 10, 16, 13, 13, 9, 11, 7, 5 + 5); twelve end-to-end tests, ten skipped without privileges;
26 offline + 2 live = 28 scenarios, 25 of them the Python's (25 `rec(` calls in `link_tests.py`); 141
Python unit tests; the configuration defaults in the Python README's table; C(12,8) = 495, C(22,16) =
74,613, C(6,4) = 15; the sampler's failure probability of about 2^-261 (recomputed: 2^-261.2); the
AEAD length limits (2^38 - 64, 2^36 - 32, 2^61); 1.46 million and 819,000 packets a second for 65,535
blocks; 1,220 packets a second for 1 Mbit/s of goodput; 2.97 s and 2.88 s; the macOS rule (a tenth of
the interval, 50 µs, so nothing above 2,000 packets a second); six reassembly slots, nine window
blocks; "about four more ML-KEM operations" (7 against 3).  The statement that the code is a
Reed-Solomon code with the repairs scaled by one constant holds for the presets (k a power of two, the
repair points in one coset), which is where it is used.
- F5 and F6 come from these files.
- Trivial: `edge/README.md` "syncs the file and its directory and renames it into place" gives the
  order as sync, sync, rename; the code and the SPEC do file sync, rename, directory sync.  The
  comment `# 17. A stolen identity key (documented gap)` in `link_tests.py` is out of date (the
  scenario passes, as the README says).
- **D4.**  The top README says `data/` was saved "before classical mode was switched off"; it was also
  saved before the default backend changed (its build lines say `in-house code (primitives/libcrypto.a)`),
  which is what makes its timings differ from a build made today (F5).

### `core/README.md`, `core/primitives/third_party/README.md`, `timing_channel/README.md` (read in full)

- `core/README.md`: the module table, the labels, the four test files it names: correct.
- `third_party/README.md`: what each library provides, what is and is not built, and every "Notes on
  the adapters" item match `libprims.c` and `shims.c` (pieces of 2^30 bytes, the streaming HMAC built
  over SHA-256, HKDF written over the RFC's HMAC, the P_MAX refusal, the two FIPS 203 checks, the
  explicit lane conversion, every copy of secret state wiped).  Not verifiable offline: that the
  vendored files equal their upstream versions ("Nothing is modified") and the commit ids.  F7 is the
  one consequence of "unmodified" that matters.
- `timing_channel/README.md`: options and defaults match `client.py` and `server.py` (ports 9000 and
  9001, `recv_out`, `sent.bin`, length radix 1024, the 65,535-carrier limit); recomputed: the
  symmetric-channel figures 0.71 (M = 1024, p = 7/8) and 1.28 (M = 8, p = 0.3); 1.89 bits for M = 8
  with a uniform input when 30 % of gaps are read as a neighbour; 2 KB at 12 bits a carrier = 1,365
  carriers ("about 1,300"); nine TCP dimensions.  The measured throughputs are past runs.  Its
  self-test passes here.

### `demos/README.md` and `docs/Overview.pptx` (28 slides, text read in full)

- `demos/README.md`: ten edge and eleven guard scenarios, their ids and verdicts equal
  `demos/*/data/index.js`; 48 blocks = 528 ms; the validator's limits (6,000 rows, 2,000 points, 60 log
  entries, 700 kB, 6 MB, the id pattern and the reserved ids) equal `tools/demo_check.py`.  The
  committed recordings are labelled `f848618-dirty`, 2026-12-03: made from an uncommitted tree three
  commits before HEAD.  Checked since: `make demo-data` at HEAD, given the same label and date,
  writes the same 23 files byte for byte, so the committed recordings are what HEAD produces.
- Slides, recomputed and right: key material 72 B and 4,520 B (2,304 + 2,216); goodput 10.6, 0.48 and
  0.41 Mbit/s (-15 %); cell time 65.3 / 34.8 ns; R = 4,076 / 4,108 = 0.9922 and the six ratios of
  Table G2; 58.8 Mbit/s for 1,807 cells a second; ten "New" guard scenarios; the cloud host and date
  agree with `data/`.
- **D5.**  The slides' threat tables are the 2026-11-24 runs in `data/`: "24 scenarios per mode" (edge)
  and "30 scenarios" (guard).  The suites now have 28 and 31.  Slide 10 gives the date, so this is a
  dated snapshot, not an error; but the deck is the README's first "Where to start".
- **D6.**  `edge/README.md`: the forward channel "can be raised well above its preset of 2,000; how far
  is not settled".  The only saved C sweep (`data/.../edge-scale.txt`, and slide 22) shows the mode now
  in use losing blocks from the preset upward: 2,000 pps "blocks lost; records missing" (2 blocks, 13
  records in 5 s), then 4, 15 and 25 blocks at 4,000, 8,000 and 16,000.  The slides report this
  honestly ("Highest sustained forward rate: 1,000"); the README sentence is ahead of that evidence.
  (The host was a shared cloud container, which may be the cause; nothing in the repository shows it.)
- F5 also applies to slides 19 and 21 (C Tables 1 and 3: key exchange "about 6.0" and "about 8.2
  milliseconds", in-house code, not labelled as such).  Slide 26 is labelled "in-house C".
- Trivial: slide 10 names the Python reference's folder `ref/` (it is `ref_python/`); slides 3 and 6
  give the forward floor as "about 1 Mbit/s" where the READMEs say 1.2 Mbit/s of goodput, 1.8 on the wire.
- The conference talk has its own section, next.

### `docs/SL5 conference talk - A Link that Won't Leak.pptx` (37 slides, text read in full)

The talk shows the repository as it stood on about 2026-12-02: its "93 theorems" for the edge link is
the count at commit `457a911` of that day (100 at `90c5380`, 107 now).  Commit `9900983` (2026-12-04)
changed its wording only.  So the review round of 2026-12-03 is missing from it (D9).

- **D7.  "MEASURED: Live, on two hosts"** (slide 37; Low/Medium, because it is a public claim).
  Nothing in the repository records a run on two hosts.  SPEC 3.1: "Live, on one host over
  loopback"; `data/.../edge-scale.txt`: "two cdslink peers and a relay per channel on this host";
  `Overview.pptx`: "both peers on this one host" and "Two C peers and a relay per channel on one
  host"; `README.md`: `data/` was "saved from one cloud machine"; `ref_python/README.md` limit 14:
  "One host understates the rate."  If a two-host run exists, its output is not here.
- **D8.  "12 % of packets lost at random in tests: no block lost"** (slide 36; Low).  In both
  suites the 12 % loss is capped so that no block *can* be lost.  `hook_drop_within` in
  `edge/tests/test_threats.c` drops a packet only while fewer than `r` of its block are gone
  (`c->in_block < c->ch->r && rng_unit(c->rng) < 0.12`), and `drop` in `ref_python/link_tests.py`
  is commented "never more than r of one block".  With independent 12 % loss, 1.2 % of forward
  blocks (more than 6 of 22 lost) and 1.0 % of backward blocks (more than 4 of 12) would lose more
  than their repairs (binomial tails, computed here).  SPEC section 7 and `demos/README.md` state
  the cap ("its random loss kept to `repair_rows` packets a block"); the slide leaves it out.
- **D9.  Counts and lists that are behind the repository** (Low; the first four understate the
  work, the last three understate what was found):
  - slides 15 and B10, "93 theorems" for the edge link: 107 now.
  - slides 12 and 37, "24 attack scenarios": that is the saved run of 2026-11-24; the suites now
    have 28 (C) and 25 (Python).  "12,875 forgeries" is that run's 2,975 + 9,900.
  - slides 17 and B8, "30 of 30 ... 10 new": 31 and eleven now.
  - B10, "about 290 C unit tests, plus 116 in Python": the run here counts 314 (152 primitives, 106
    edge, 56 guard; 386 with the 72 run a second time against the in-house code), and
    `unit_tests.py` has 141 test functions.
  - B7, "Every finding so far ... 2 accepted, 5 fixed, 1 corrected": its eight rows are findings 1
    to 9 of `formal/README.md`.  Findings 10, 11 and 12, all fixed on 2026-12-03, are missing: an
    attacker with no key could keep the stall alarm quiet; junk and replays kept the silence alarm
    quiet and the era keys in memory; the accelerator could signal the host outside the governor.
  - slide 17, the guard: "1 flaw found by its proofs, fixed".  Finding 12 is a second, found by review.
  - slide 15, "one real attack found": finding 10 is a second that the proofs found.
- **D10.  A backward floor of "125"** (B2; Low).  The table's third row gives 125 packets a second
  (0.10 and 0.26 Mbit/s) as the backward floor beside a forward channel at 220.  SPEC 3.1 gives 120
  as the computed edge and 130 as the floor with a margin (0.11 and 0.27 Mbit/s), and says of 125
  only that it is the rate that was run, "between the two".  The slide's footnote lists the computed
  edges 207 and 219, and not 120.
- **D11.  Two timing claims worded past their evidence** (Low).
  - Slide 9, "< 2 µs between a data and a decoy departure".  2.0 µs is `MEAN_SHIFT_MAX_US` in
    `edge/tests/test_link.c`, and the test fails only when the shift is over that *and* over 4.5
    times the noise (`row(!(clear && large), ...)`).  A larger shift passes when it is inside the
    noise: the run here measured data 2.27 µs later than decoys, with 1.59 µs of jitter, and
    passed.  No measured figure is saved in the repository.
  - Slide 13, "Timing held: no packet late".  In the saved sweep the sender's own count of packets
    sent over half an interval late is 0.1 % at 16,000 packets a second (0.0 % below that), and 8
    eras began with a late snapshot there.  The relay's column does show 0.0 % at every rate.
- F5 applies to B6 and B12 ("8.2 ms of key exchange per era") and to B9 ("0.65 %" of an era): they
  are the in-house code's figures, not those of the build a reader now gets.
- On P2 the talk is the careful one: slide 10 says the link "heals after an attack within three
  eras", which is what `KEEP_DK` = 3 gives.  SPEC 5.6 says "the next era".
- P7 applies to slide 12, "Breaking into one end ... stolen state can't read new eras": true of a
  thief who only listens.
- Recomputed or matched, and right: slide 6 (386 kB/s for 1 TB in 30 days; 1.65 MB/s, 129 and
  32 kB/s for a week, 90 days and a year; 51 + 43 + 21 + 13 = 128 kB/s at the backward preset;
  three such links take 30.1 days on the wire, and 75.6 days, 2.5 months, counted as data); slide 8
  (2.05 and 1.3 MB/s forward, 128 and 51 kB/s backward); slide 13's five rates and block losses
  (the quantum-safe table of `edge-scale.txt`; under 1 % of blocks at every rate); slides 19 and 36
  (3 ms and 8 ms: 6 packets at 2,000 a second, 4 at 500); B1 (the key schedule and its three pairs
  of terms, as SPEC 4.1); B2's other two rows and "proved to 400 in, 250 out"; B4 (11 ms and 24 ms
  a block); B6 (0.41 against 0.48 Mbit/s); B9 (0.9922 to 1.0194; 65 ns; 3.9, 11.7, 19.5 and
  15.6 ms, as SPEC-guard 4.3); B11 (ten recordings: 8 held, 1 contained, 1 gap, as
  `demos/README.md`); B12 (4.91 µs, 166,400 packets a second, 1,363 Mbit/s: Table 1 of
  `Overview.pptx`); B13 (384,519 of 384,780 bytes is 99.9 %, though at the test's cap of 6,400
  bytes an era, not the default 60,000 that the slide names beside it).
- Not checkable here: the two web addresses on slide 20.  ("builds in about ten seconds" is now checked
  and consistent — F3.)

### The demo gallery (`demos/gallery/README.md`, `edge-link.md`, `guard.md`; read, and regenerated in the scratch copy)

- **D12.  The gallery is one recording behind the traces** (Low).  The three pages say "recorded
  2026-12-02 from source `457a911`".  The traces committed beside them were recorded on 2026-12-03
  from `f848618-dirty`: commit `b71bab3` replaced the traces and left the gallery as it was.
  Running `python3 demos/gallery/make_gallery.py --no-shots` on the committed traces changes five
  label lines and one sentence: scenario 9 of the edge page becomes "refused all 76 of its forgeries
  on the authentication tag or the trial budget", where the committed page has "on the
  authentication tag".  The screenshots under `img/` were not retaken here (that needs Chrome), so
  they are presumably of the earlier recording too.  Each page's first line says "Do not edit;
  re-run the script".
- Otherwise the pages agree with the code and the suites.  The verdict counts (8 held, 1 contained,
  1 known gap; 3 held, 8 contained) equal `index.js`.  The edge page states the cap on its 12 %
  loss ("never more than six of any one block"; compare D8).  "Set aside unopened", for a packet of
  a block already delivered, is `receiver.c`'s `late` path, which comes before any key is chosen.
  The guard page's account of HELLO, of positions running on across a key change, of the bucket and
  of the allow-list is what the firmware and the model do.
- G-h applies to the guard page's "the host sees a link that went down and came back" (scenario 1).
- Trivial: the edge page's "Nothing changes the receiver's state until a packet authenticates"
  (scenario 4) leaves out the trial counters, which every packet of an unknown run moves (`seen`,
  `next_trial`); the SPEC describes that effect under run adoption.
- Not read: the demo pages' JavaScript (`demos/shared/demo.js`, `demos/edge/edge.js`,
  `demos/guard/guard.js`) and its reference, `demos/shared/KIT.md`.
  `tools/demo_check.py demos/shared/fixture` passes.

## Protocol design review (asked for by the user at 23:02 on 2026-12-05)

This asks a different question from the sections above: not whether documents, proofs and code
agree, but whether the protocols themselves have weaknesses.

### Edge link, version 9 (`SPEC/PROTOCOL-edge.md`, read again in full for this)

**Result.**  I found no way for an attacker who lacks the PSK or lacks both key files to read, alter,
inject or replay application data.  What such an attacker can do is deny service, and the
specification says where.  The weaknesses are on the side the specification already declares
accepted (a holder of one end's long-term keys), plus one remedy that undoes a protection (P4), one
retention period longer than it needs to be (P5) and some wording (P2, P7).

Checked, and sound as far as reading goes:
- **Nonces.**  The nonce is the sender's 64-bit counter under keys that depend on the sender's random
  `run_id` (through `root`), so a rolled-back counter file gives a lock-out, not nonce reuse.  `K0` and
  the era keys share the counter space but are different keys.
- **The era exchange.**  Worked through who can compute `ee`, `es`, `se` (and the three ML-KEM terms)
  for a thief of either end's long-term keys, passive and on the path: the thief of one end's keys can
  do what that end could (pose as it), and cannot pose as the other end or read passively.  That is
  what 5.6 claims.
- **Reflection.**  `K0` has no direction label, so an end's own packets would open at that end.  The
  specification knows (4.2 step 2): the current run is refused by `own_run`, an earlier run by the
  packet size, and both implementations refuse two channels of one size.  The guard's suite tests
  reflection; the edge suite has no such scenario (the `own_run` counter exists in both implementations).
- **Run adoption under a flood.**  Recomputed the claim of 5.3: with c injected packets ahead of every
  genuine one, trials come (c+1)/1.5 times per genuine block and each hits the genuine key row with
  probability 1/((c+1) m), so a genuine key row is tried once in 1.5 m blocks whatever c is: 33 forward
  blocks, 0.36 s.  Right.
- **Replays of earlier runs**, the high-water mark, and what a lost high-water file costs: as 5.1 says.
- **Positions.**  The counter is the nonce, part of the authenticated header and the packet's role at
  once, so a packet cannot be moved to another row, block, era or run.  The two sizes separate the
  channels; the labels separate versions and modes (a classical end and a quantum-safe one share no
  key, and the mode is configured, not negotiated, so there is nothing to downgrade).
- **No oracle and nothing to amplify.**  What an end receives changes only the sealed contents of
  fixed rows, never when, how often or how much it sends (5.5), so a receiver gives an outsider no
  answer to probe.
- **The forward-secrecy figure.**  "At most about four seconds of the traffic it received" follows
  from `KEEP_ERAS` = 4 and `KEEP_DK` = 3: an `EK` secret never outlives the era keys it gave.  An
  attacker who delays the stream cannot stretch it, because a `CT` that arrives after its `EK` secret
  is wiped gives no key.  (P5 says the figure could be smaller.)
- **The arithmetic of 4.1** with a round trip (243, 274 and 366 backward packets a second; 376, 463
  and 869 forward; the spares 0.027 s and 0.033 s): recomputed, right.

Notes (none is a break; all Low):
- **P1.  The era secret does not bind the exchange's transcript.**  `era_secret` hashes the six shared
  secrets and a label, and the era key adds `root`; neither takes in the `EK` and `CT` bytes, the two
  era numbers, or the receiver's run.  The ML-KEM secrets bind their own ciphertexts, the X25519 ones
  do not (a public key with a low-order component added gives the same secret).  The objects travel
  under `K0`, so only a holder of one end's long-term keys can alter them, and I found nothing such a
  holder gains beyond what 5.6 already grants it (a relabelled `CT` gives a key the sender does not
  use: a denial of service).  Hashing `EK`, `CT` and the era numbers into `era_secret` would cost one
  line each side and remove the question.
- **P2.  "Recovery after compromise: once the compromise ends, the next era uses fresh key pairs"**
  (5.6) is true of the key pairs and optimistic about the data.  When the intrusion ends the receiver
  holds, and the intruder has copied, the `EK` secret the sender is about to answer; the next era's
  data key descends from it, and with the copied identity key and `K0` the intruder computes it
  passively.  The first era out of reach is the one after.  ("About four seconds of the traffic it
  received" is right for what is exposed backwards.)
  The conference talk's slide 10 has the careful figure: "within three eras" (`KEEP_DK`).
  The threat suites measure exactly this.  `s_break_in` in `edge/tests/test_threats.c` copies the
  receiver's state and then waits (`healed`) for the first era whose `CT` answers an `EK` newer than
  any in the copy; the run at HEAD prints "receiver state copied at era 2 of the run; 3 eras later
  the data key is not in the copy" (2 eras in the saved classical run).  The guard's suite prints
  the cells the copy still opens, era by era: "64, 64, 42, 0, 0, 0, 0, 0 opened, the last 2.64 eras
  after the copy".  So the documents' own evidence is two to three eras, not "the next era"
  (5.6's table, and `ref_python/README.md` line 530: "the era after the compromise ends").
- **P3.  The loss timeout is counted in packets in the C** (F4): at the level of the protocol this
  means an attacker who can inject but not drop can still make the C receiver give up a block that a
  slow path is still delivering.  Section 7 says the two implementations differ here; 5.6's rows on
  replay do not.
- **P4.  Resetting the high-water file after a rollback lets every recorded run back in** (Low; a
  denial of service by someone with a recording and no key; shown by a run, below).  5.1 and
  `ref_python/README.md` (limit 12) say the lock-out after a rolled-back counter file is "cleared by
  resetting the receiver's high-water file".  Once the mark is lowered, every recorded packet of an
  earlier run whose counter lies above the rolled-back run's present counter is above the mark again,
  and it still authenticates: `K0` depends only on the run id and the long-term secrets
  (`receiver.c` line 454 is the only check, line 468 derives the key).  Replaying one such packet, best
  the last one recorded before the rollback, makes the receiver adopt the old run and puts the mark
  back where it was.  The genuine run is locked out again until its counter passes that packet's, or
  until the next reset, after which the packet is replayed again.  `formal/README.md` finding 2
  describes this re-adoption for one held-back packet; the reset turns every recorded packet into one.
  No data is delivered from the replay (the old run's era keys need `EK` secrets long wiped).
  Shown in the scratch copy (`p4_test.c`, built on `link_sim.h`): run A ran 20 eras and was
  recorded; its counter file was rolled back so run B began at A's first counter, and the receiver
  refused all 5,940 of B's packets in three eras (the lock-out).  With the mark standing, A's last
  recorded key row replayed 100 times drew no AEAD open (refused as `old_run`).  After the
  high-water file was reset and the receiver restarted (adopting B, era keys in use, 59,350 bytes
  of B delivered, mark 13,903 above B's first counter), that one recorded packet, replayed once,
  made the receiver adopt run A again (one AEAD open) and set the mark 43,582 above B's first
  counter; in the next five eras the receiver refused all 9,900 of B's packets, delivering none:
  B is locked out for about 15 s more, or until the next reset, which would let the same packet in
  again.  No application data was delivered twice.
  A remedy that opens nothing: leave the mark alone and raise the *sender's* counter file above it
  (write the mark plus one into it); or replace the keys as well, as 5.1 already advises against a
  thief of `K0`.
- **P5.  Era keys are kept longer than they can be used** (hardening; the figure in 5.6 is right for
  the code as it is).  The receiver keeps four eras of keys, but it can use only those of the eras its
  window still covers: a packet of a block before `next_block` is dropped before any key is chosen
  (`receiver.c` line 478), the window is 8 blocks and an era at least 18, the window never moves back,
  and adoption clears the table.  So a key is dead once the window has left its era.  Wiping it then
  would cut "about four seconds of the traffic it received" to between one and two, at no cost.
- **P6.  One more thing a holder of one end's keys can do, not in 5.6's list** (accepted class; C
  only; by reading, not run): have the last 8 blocks delivered a second time.  It has the robbed end
  adopt a made-up run just above the mark; the genuine run's next packet is adopted again; the C
  restarts the window `REORDER_WINDOW` blocks back (`block.c` line 93) and delivers any complete block
  there (`rx_window_next`); packets of the current run are checked against the window only, never the
  mark; and the era key comes back from the carousel's `CT`, because adoption keeps this end's `EK`
  secrets (5.3 step 3) and clears the reassembler.  Replaying those blocks' packets then delivers
  their data again.  `Replay.data_nodup` does not exclude it: its attacker holds no key.
- **P7.  Which end a key thief can fool** (wording, in three documents).  What is true, proved and
  tested: a thief of end A's long-term keys cannot pose as B *to A*: it cannot read what A sends, nor
  key an era A accepts.  Toward B it can do all that A can.  On the path it replaces A's `EK` with its
  own; B's next era is sealed to a key the thief computes (`es` needs the receiver's identity key,
  which is A's, stolen), so it reads everything B sends to A from then on, while A, which cannot open
  it, raises the stall alarm; and it can send to B as A.  That is what stolen credentials always give,
  and 5.6 says it once, in the quantum paragraph: "it can do what that end could".  But:
  - Section 7 describes the suites' scenario as "the holder of one end's identity key and the PSK
    failing to key or inject into the other end".  In both suites the thief of the *enclave's* key
    fails against the *enclave* (`test_threats.c` lines 1147 to 1161, `link_tests.py` lines 625 to
    636).  Against the other end it would succeed.
  - `ref_python/README.md` line 532 heads the same row "Stolen keys of one end, used against the
    other".
  - 5.6, "Stolen long-term keys of one end": "It cannot make an era key the victim would use, so it
    reads nothing."  True of what the robbed end sends.  An active thief does read what is sent *to*
    the robbed end, and the forward-secrecy row's "at most about four seconds of the traffic it
    received" is the passive case.
  - `docs/Overview.pptx` slide 20 gives the thief's alteration of rebuilt data ("shift data it cannot
    read") and leaves out the stronger half that 5.6 and `formal/README.md` finding 1 give: chosen
    data injected on an idle link.

### Guard, version 10 (`SPEC/PROTOCOL-guard.md` read again in full; `fw.c` and `dp_rx_cell` re-read with it)

**Result.**  The tunnel's cryptography and the governor's accounting hold up as designed.  One claim
rests on something the specification does not require (G-h); the policy report is vouched for by
less than everything else (G-g); G-a and G-e above are protocol matters too.

Checked, and sound as far as reading goes:
- **HELLO.**  No sequence of forged or replayed HELLOs makes a sending key recur or an old cell open.
  Each guard's own fresh nonce is half of every run id (`fw.c` lines 99, 110 to 111); a guard that is
  KEYED and sees another nonce restarts and draws a new one before it derives anything (lines 208 to
  218); before it is KEYED it has sealed nothing, so re-deriving for a changed peer nonce reuses
  nothing.  A reflected HELLO is refused by its role (`dp_rx_cell`), a reflected cell by its
  direction's root and flag.  What forged HELLOs give is the denial of service 4.1 admits.
- **The hand-over.**  Followed the interleavings of `CT`, READY and the era boundary through
  `prepare_era`, `era_boundary`, `on_ctrl` and `dp_rx_cell`: READY in time; READY late; READY for a key
  since replaced (ignored by its number); the next `CT` sent after the switch (in-order delivery puts
  the switch cell first).  The sender never arms a key the receiver's next slot does not hold.
- **AES-GCM limits.**  The table of 2.5 recomputed (2^31.9, 2^32.8 and 2^33.8 blocks an era; graces
  5, 2 and 0 keep one key under 2^34.5).  The nonce is the salt and the cell's position, and the
  position never restarts within a run.  Once a run is established one failed tag ends it, so a
  forger gets one try a run; before that, failures cost nothing but are only ever against `K0`.
- **The governor.**  932 bytes an interval, five intervals and 78 ms for the largest TLP: right.  The
  5 bytes an interval and 3 a TLP cover the counts and places the host can see.  I went through what
  else an accelerator controls (when it takes TLPs, whether it answers, TLPs that do not parse,
  flooding) and found nothing that reaches the host outside the bucket: `dp_push_tlp` refuses a bad
  TLP without ending the run, every cause of `rx_end_run` is the far guard's or the hop's doing, and
  a request that was dropped looks to the host like one that was never answered, which the charge
  per interval pays for.
- **Stolen key files.**  A thief of the host guard's file can act as the host guard, which gets it
  the host's view and no more: the governor and the storage key are at the accelerator guard.  The
  specification's bullet covers the other direction (posing as the accelerator guard: no era keyed).

Notes:
- **G-h.  How a run's end shows on the two plain hops is not specified, and a claim rests on it**
  (Low to Medium for a hardware design; nothing to fix in the model).  4.5: "TLPs in flight are lost
  with the run; to the host and the accelerator that is a link that went down and came back, which
  PCIe error handling already covers."  Section 8: the interposer "can therefore deny service, as it
  could by cutting the link.  It cannot do anything else."  In the model the end of a run is
  `dp_restart`: the queues both ways, the TLP being assembled and the governor's held output are
  discarded (counted `flushed_bytes`), TLPs are refused for about two short eras, and the next run
  carries on.  Nothing in the model, the register map or `softguard` tells the local side.  If
  hardware does the same, holding back credit and then resuming, neither endpoint learns that a
  posted write, an interrupt or a completion has vanished.  An interposer can then remove a chosen
  stretch of TLPs, in both directions, for one altered cell or one forged HELLO and one counted
  alarm.  That is more than cutting a link gives, because both ends see a cut link.  For the claim
  to hold, a guard must take its local hop down, or raise an error its endpoint has to handle,
  whenever a run ends.  The mirror rule is also unsaid: what the accelerator does to its own hop
  (link down, retraining, power states) must not show on the host's side except through the governor.
- **G-g.  The policy report travels under `K0`** (Low).  `become_keyed` queues POLICY as the run's
  first control message (`fw.c` lines 185 to 189), before any era key, and the host guard acts on it
  whenever it comes (lines 259 to 271).  So the report is vouched for by the long-term secrets alone:
  a holder of `K0` on the hop (the PSK and either key file) can rewrite it during bring-up without
  breaking the run, since it can seal a `K0` cell again at the same position.  That matters only when
  the accelerator guard runs a policy other than the expected one, which is the case the report is
  there to catch.  Sending it again once both lanes are on era keys, and enabling data on that copy,
  would tie it to the accelerator guard's identity key like everything else after bring-up.
  Section 8's "One key file" ("can key no era ... No TLP is read or injected") stays true.
- **G-i (wording, 5.5 rule 4).**  "The key limit and the rule against data under `K0` are the
  datapath's own: they hold when firmware hangs or errs."  The datapath knows a key is `K0` only
  because firmware says so when it writes the slot (2.4; `csr_slot_write`'s `era_key`), so a firmware
  that errs by labelling `K0` as an era key gets data sealed under it.  Section 8 words it rightly:
  "with the control plane hung".
- Like P1, the era secret binds no transcript and no key number.  After bring-up the control
  messages travel under era keys, so here only a `K0` holder during bring-up could alter them, and
  it gains a failed run.

## Coverage

Read in full: `README.md`, `SECURITY.md`, `Makefile`, `.gitignore`, `docs/BUILDING.md`, `formal/README.md`,
`formal/CdsLink.lean`, `formal/scripts/*`, all 16 files under `formal/CdsLink/`;
edge: `edge/main.c`, all of `edge/src/*.c` and `edge/src/platform/*.c`, all of `edge/include/*.h`;
core: `core/src/{schedule,exchange,session}.c`, `core/include/{schedule,exchange,session}.h`,
all of `core/primitives/src/*.c`, `core/primitives/include/bytes.h`,
`core/primitives/third_party/{libprims,shims}.c`;
guard: `guard/fw/{fw.c,fw.h,csr.h}`, `guard/model/{datapath,governor,csr,policy,cell,tlp}.c`,
`guard/model/{datapath,byteq,cell,policy,tlp}.h`, `guard/include/guard_constants.h`,
`guard/softguard/{main.c,guard.h,keygen.h}`, `tools/guard_keygen.c`;
documents: `SPEC/PROTOCOL-guard.md`, `SPEC/REGISTERS.md`, `SPEC/PROTOCOL-edge.md` (each twice: against
the code, then as a design), `guard/README.md`, `core/primitives/README.md`, `edge/README.md`,
`edge/tests/README.md`, `ref_python/README.md`, `core/README.md`,
`core/primitives/third_party/README.md`, `timing_channel/README.md`, `demos/README.md`, the three
generated pages of `demos/gallery/`, and the text of both slide decks under `docs/`.

Read in part: `data/` (the four saved outputs, where a document cites them); `edge/tests/test_threats.c`,
`test_link.c` and `ref_python/link_tests.py` (the scenarios a finding rests on).

Not read: the vendored libraries themselves (`third_party/{monocypher,rfc6234,kyber,xkcp}`, apart from
the lines F7 cites); the other test sources; the Python (`ref_python/`, `tools/`, `timing_channel/`)
apart from the lines cited; the demo pages' JavaScript, its reference `demos/shared/KIT.md`, and the
recordings themselves (validated and re-made, not read).

## Checklist: models against the C

Edge:
- [x] `choose_first_counter`, `keep_counter_reserved`, `persist_write_u64` against `Counter.Step`
- [x] `rx_window_insert` / `rx_window_next` / `rx_window_reset` against `Window.lean` (F4)
- [x] `prepare_ahead` / `schedule_retire` against `KeySchedule.DkStep`
- [x] `build_block`, key rows and `--insecure-k0-data` against `rowContent`
- [x] `era_channel_at_rate` against `eraBlocksAt`
- [x] `exchange_encaps` / `exchange_decaps` and the `kdf_*` inputs against `Symbolic`
- [x] every code name cited in `formal/README.md` exists (153 snake_case names: 46 found in the C or Python, 106 are Lean names, the last is the tactic `native_decide`)
- [x] a test that shows F4 (k - 1 packets of block 0, then 2m copies of one packet of block 1): `RX_LOST`

Guard:
- [x] `fw.c` HELLO handling against `Nonce.SenderNoncesFresh`
- [x] `seal_record` sequence and `gov_restart` (Q2)
- [x] `prepare_era` / `schedule_on_peer_ct` against `KeySwitch` (Q3)
- [x] `dp_rx_cell`, the epoch bit, `key_cells_max` against `Tunnel` and `Params`
- [x] `csr_policy_load`, `gov_tick`, `gov_submit` against `Governor`
- [x] `take_credit`, `gov_inbound` against `Inbound`
- [x] `softguard/main.c` main loop (Q4)

Documents:
- [x] counts of test programs and scenarios in `docs/BUILDING.md`
- [x] `SPEC/PROTOCOL-guard.md`, `SPEC/REGISTERS.md`, `SPEC/PROTOCOL-edge.md`, `guard/README.md`
- [x] `core/primitives/README.md`, `edge/README.md`, `edge/tests/README.md`, `ref_python/README.md`
- [x] `core/README.md`, `core/primitives/third_party/README.md`, `timing_channel/README.md`
- [x] `demos/README.md`, `docs/Overview.pptx`
- [x] the demo gallery (D12), the conference talk's slides (D7 to D11), re-recording the demos at HEAD (identical)

Protocol design (asked for by the user at 23:02: "Please make sure to review the protocol as well."):
- [x] edge link v9: key exchange and its authentication, key rows under `K0`, nonces and counters,
      replay and run adoption, reflection (notes P1 to P3 above)
- [x] guard v10: HELLO and run keys, the epoch-bit hand-over, cell counters and GCM limits, the
      governor's cap, sealed records, the allow-list (notes G-g to G-i above)

## Progress log

- 22:11 start.  22:22 this file first written: Lean read in full, six test targets run, receiver and
  block code read, F1-F3 recorded.
- 22:31 report 1 sent.  22:40 edge C (all of `edge/src`, `edge/main.c`) and `core/src` read: F4 added, the
  edge checklist closed.  Guard model and firmware read and compared with the Guard proofs: Q2, Q3, Q5
  settled, Q4 narrowed, G-a to G-d noted.  `SPEC/PROTOCOL-guard.md` read.
- 22:44 the three SPEC files and `guard/README.md` read and checked against the code: no error of
  substance; nits D1-D3; G-a and G-e written up; Q4 settled; F1 narrowed to `formal/` (the SPEC is right).
- 22:50 report 2 sent.  `core/primitives/README.md` and `edge/tests/README.md` read: test counts right
  (152 = sum of the 14 programs, 72 for the second pass; 12 end-to-end tests; 26 + 2 = 28 scenarios).
  `make guard-bench --quick` run with both backends: F5 added.
- 22:49 `edge/README.md` and `ref_python/README.md` read: F6 added, D4 noted.  Next: the in-house
  primitives (AES-GCM, ML-KEM, Reed-Solomon, X25519 and the adapters), then a test for F4.
- 22:56 all of `core/primitives/src`, `bytes.h` and the two adapter files read against their standards:
  no functional error; F7 added (shared static in the vendored SHA-256, reached by two threads);
  three trivial notes.  Next: a test for F4, `make threats`, the remaining READMEs, the 41 names.
- 22:58 F4 confirmed by a test (table in F4).
- 23:00 `make threats` run (28 scenarios, 0 failures, 0 gaps); the names cited in `formal/README.md`
  all exist; `core/README.md`, the third-party README and `timing_channel/README.md` read and checked;
  the timing testbed's self-test passes.  Next: report 3, then `demos/README.md`, `make link`,
  `make demo-check`, the Python tests, a look at the Python references and the tools.
- 23:02 report 3 sent.  `demos/README.md` and the 28 slides of `Overview.pptx` read: D5, D6.  The user
  asked for the protocols themselves to be reviewed as designs; that is next (checklist above).
- 05:24 (2026-12-06; the session was suspended for hours between steps) `make link` run twice and
  its two failures traced to the test harness in this environment; `make demo-check` passes; edge
  protocol design reviewed (P1 to P3); report 4 sent.  Next: the guard protocol's design.
- 05:52 the edge specification read again in full as a design (P4 to P7 added to P1 to P3); the
  guard specification and its firmware state machine likewise (G-g, G-h, G-i); report 5 sent.
  Next: what is left of the checklist (demo gallery, the conference talk, the C headers and tools
  not yet read), then the final summary.
- 06:04 the remaining C headers, the platform files and the guard's key generator read (no error;
  three trivial notes); the conference talk checked figure by figure against the repository
  (D7 to D11).  Next: the demo gallery, report 6, then the final summary.
- 06:07 the demo gallery read and regenerated (D12); both demos re-recorded at HEAD in the scratch
  copy: identical to the committed traces.  Every item of the checklist is now ticked.  Report 6
  sent.  Next: the final summary; optional extras if usage allows (a test for P4 or P6,
  `make guard-demo`, `make longtest`, the Python sources).
- 06:16 `make longtest` passed (14 of 14).  P4 shown by a run in the scratch copy (`p4_test.c`,
  figures folded into the P4 note), not only by reading.  A write of a P6 demonstration was halted
  twice by the environment's safety check, so P6 stays documented by reading as before.  Report 6
  sent.  Next: the final summary.  Not attempted: `make guard-demo` and `make interop` (the first
  starts two processes over a TCP port, the second needs the Python packages).
- (2026-12-06) The user approved the two downloads.  Installed elan + Lean 4.36.0 and a venv
  (`~/.venvs/cds-vectors`: numpy 2.0.2, cryptography 51.0.1, kyber-py 1.2.0).  **`make proofs`**: clean
  build (36 jobs), 152 theorems audited, only the three standard axioms, no `sorry` / custom axiom —
  **F3 closed**.  **`make interop`**: 4 of 4 ok (both directions, both channels).  **`unit_tests.py`**:
  141 OK (1 skipped, the deprecated classical mode).  Smoke test: both channels `intact=True`.  Build
  artifacts cleaned; tree back to only this file untracked.  Then **`make guard-demo`** run too: both
  profiles pass (300 TLPs byte for byte; 40 sealed records the host cannot read, all re-opened by the
  Python reference); artifacts cleaned again.  Nothing is left unrun; the review is complete.
