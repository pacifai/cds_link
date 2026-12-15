# Review of cds_link: findings and resume notes

Reviewer: Claude, at the request of Ari Trachtenberg.  Started 2026-12-05 22:11 EST, on commit `9900983`
(branch `main`, clean tree).  This file is the only thing the review added to the repository, and nothing
else was changed; it was untracked while the review ran and was committed afterward.  It is rewritten as the review goes, so the latest copy is complete.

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

## Status on 2026-12-13

Every item below was checked again by Claude, at Ari Trachtenberg's request, against commit `8f14141` plus the
uncommitted language edits of that day.

- **Nothing a finding rests on has changed.**  Between `9900983` (the commit reviewed) and this tree the C,
  the Lean and the Python differ only in comments and user-facing strings (`git diff 9900983`, filtered),
  plus one command-line alias added in `timing_channel/client.py`.  Every line number cited below was looked
  up again and still points at the line described.
- **What did change.**  Two language passes: commit `8f14141`, then American spelling throughout.  The
  quotations in this file follow the documents' new spelling.  The demo traces' field `defence` became
  `defense` in the recorders, the page code, the validator and the traces together, and both recorders,
  rebuilt, still write all 23 committed trace files byte for byte.  `--behaviours` became `--behaviors`
  (the old spelling is still accepted).  The saved outputs under `data/` were left as they were printed.
- **Run again that day** (in a Linux VM with gcc, not the Mac of the earlier runs): `tools/demo_check.py` on
  both demos and the fixture ("all traces valid"); `ref_python/unit_tests.py` (141 tests OK, 20 skipped for
  want of an ML-KEM library there); `timing_channel/selftest.py` (passes); and the two steps of `make proofs`,
  on a copy of `formal/` with Lean 4.36.0 from its GitHub release: "Build completed successfully (36 jobs)",
  no warning, and `scripts/axioms.lean` printed 152 theorems (107 edge, 45 guard), 39 with no axiom and the
  rest with nothing outside `propext`, `Classical.choice` and `Quot.sound`.  (That was before F1 and F2
  were fixed later that day; with those fixes the build is as clean and the audit passes on 153 theorems,
  108 edge and 45 guard.)  The C suites and the benchmarks were not run again: their sources are unchanged.

The trivial notes had no names; they are numbered T1 to T11 here so that they can be referred to.

| Item | In one line | Status | Suggested correction |
|---|---|---|---|
| F1 | `formal/README.md` and a docstring in `Replay.lean` said the count alarm wipes the keys within `T + 1` datagrams; the C can take `2T + 1` | Resolved 2026-12-13 (uncommitted): the Lean model now keeps `fresh_seen`, `stale_traffic_wipes_keys` proves `2 (T + 1)`, and `fresh_k0_spares_one_alarm` shows that `T + 1` is not met | None |
| F2 | `scripts/axioms.lean` printed the axioms; nothing failed if a bad one appeared | Resolved 2026-12-13 (uncommitted): each theorem is now audited by `#audit`, which fails, and `make proofs` with it, on any axiom outside the three | None |
| F3 | The proofs compile and the axiom audit passes | Resolved 2026-12-06 | None |
| F4 | In the C, repeats of one later packet counted toward the loss timeout | Resolved 2026-12-13 (uncommitted): `rx_window_insert` counts only newly inserted packets; `test_repeats_do_not_time_out` added | None |
| F5 | The firmware-speed figures were the in-house build's, which is no longer the default | Resolved 2026-12-13 (uncommitted): each figure now names its build, the default build's figure is beside it, and `bench_guard.c` words its remark by the build | None (the slides still carry the old figures: see D9 and the notes on F5 under the two decks) |
| F6 | `ref_python/README.md` said a leaked PSK lets an active attacker intercept | Resolved 2026-12-13 (uncommitted): the two cells of the threat table now say what PROTOCOL-edge.md 5.6 says | None |
| F7 | Under the default backend two threads share the RFC code's `addTemp` | Documented 2026-12-13, and `make test` now fails if the variable is in an object built for the library (`check-shared`); both uncommitted.  The vendored code is unchanged, at the user's choice ("documentation only for now") | Still available: make it a local of the functions that use it and record the change in the third-party README |
| F8 | New on 2026-12-13: `edge/tests/test_modes.c` crashed on Linux (`strdup` is not declared there under `-std=c11`), so `make unit` and `make test` reported failure there; with gcc 14 or later it would not have compiled | Resolved 2026-12-13 (uncommitted): the test now includes `main.c` before its other headers | None |
| F9 | New on 2026-12-13: on Linux the default build called `syscall` undeclared in the vendored Kyber `randombytes.c` (never reached): a warning with gcc 11.4, an error from gcc 14 | Resolved 2026-12-13 (uncommitted): `-D_DEFAULT_SOURCE` on the two compile lines for the vendored code | None |
| Q1 to Q5 | Settled questions | No finding | None |
| G-a | Restore did not bound the offset by the present policy | Resolved 2026-12-13 (uncommitted): `restore()` refuses a record that does not fit in the present sealed window; `test_restore_stays_in_window`; PROTOCOL-guard.md 6.2 and 7 say so | None.  A policy with an unseal window and no sealed window now restores nothing |
| G-e | SEAL_KEY could be written twice in one run | Resolved 2026-12-13 (uncommitted): `csr_seal_key_write` returns false and changes nothing while a seal root is held; `test_seal_key_once`; REGISTERS.md and PROTOCOL-guard.md 6.2 say so | None |
| G-b | `gov_tick`'s 32-bit sum could wrap for a cap near 2^32 | Resolved 2026-12-13 (uncommitted): the sum is taken in 64 bits; `test_refill_does_not_wrap` | None |
| G-c | HELLOs are unauthenticated | Dropped: documented | None |
| G-d | `dp_pop_tlp` left its buffer unwiped on two paths | Resolved 2026-12-13 (uncommitted): wiped on the wait path and after the loop (by reading; no test can see a stack buffer) | None |
| G-f | softguard counted a refused TLP once per loop pass | Resolved 2026-12-13 (uncommitted): a TLP refused while the link is down is offered once and then waits for the link (by reading; softguard has no test of it and does not print the counter) | None |
| G-g | The policy report travels under `K0` | Documented 2026-12-13 (uncommitted): a bullet in PROTOCOL-guard.md 8 ("The policy report") and one in 10; the protocol is unchanged, at the user's choice | Later: send POLICY again under era keys and enable data on that copy |
| G-h | How a run's end shows on the plain hops was not specified | Resolved 2026-12-13 (uncommitted): PROTOCOL-guard.md 4.5 states the requirement and its mirror, 8 refers to it, 10 says the model does neither | Later, if wanted: a "run ended" output in the register map, with tests |
| G-i | 5.5 rule 4 said the key limit and the `K0` rule hold "when firmware hangs or errs" | Resolved 2026-12-13 (uncommitted): "when firmware hangs", and a sentence saying they do not cover firmware that errs, and why | Later, if wanted: the datapath refuses a slot write equal to the key in use, and takes only a run's first key as `K0` |
| D1 | 96 % in section 5.3 against 97 % in section 8 of PROTOCOL-guard.md | Resolved 2026-12-13 (uncommitted): section 8 gives no percentages and points to the counts in 5.3 | None |
| D2 | REGISTERS.md: no counter "counts anything about the contents of a DATA cell beyond its length" | Resolved 2026-12-13 (uncommitted): the sentence now says what the counters count, and that some follow from TLP headers | None |
| D3 | The firmware timings quoted are not among the saved outputs | Resolved 2026-12-14 (uncommitted): covered by F5: every figure now names its build, machine and date | None |
| D4 | The README's line on `data/` left out the change of backend | Resolved 2026-12-14 (uncommitted): the tree's `data/` line says it was saved before the vendored libraries became the default, so its timings are the in-house code's | None |
| D5 | The overview slides' threat tables are a dated snapshot (24 and 30 scenarios) | Resolved 2026-12-14 (uncommitted): `ref_python/README.md` now says the counts are a snapshot of 2026-11-20 and the suites have grown (edge 29, guard 31).  The talk deck is left untouched, as the user asked | None |
| D6 | `edge/README.md`: the forward rate "can be raised well above its preset" | Resolved 2026-12-13 (uncommitted): the clause now reads "can be set higher" and points to PROTOCOL-edge.md 3.1 ("How high") | None |
| D7 | Talk, slide 37: "Live, on two hosts" | Left as is (2026-12-14): the talk is kept unchanged as the record of what was presented, at the user's request | "on one host, over loopback", unless a two-host run exists |
| D8 | Talk, slide 36: 12 % random loss, "no block lost" | Left as is (2026-12-14): the talk is kept unchanged as the record of what was presented, at the user's request | Add that the loss is kept within the repair budget |
| D9 | Talk: counts and lists behind the repository | Left as is (2026-12-14): the talk is kept unchanged as the record of what was presented, at the user's request | Bring them up to date (the edge link has 108 main theorems since F1 was fixed) |
| D10 | Talk, B2: a backward floor of 125 | Left as is (2026-12-14): the talk is kept unchanged as the record of what was presented, at the user's request | 130, with 120 among the computed edges |
| D11 | Talk, slides 9 and 13: two timing claims past their evidence | Left as is (2026-12-14): the talk is kept unchanged as the record of what was presented, at the user's request | Word them to what the test and the sweep show |
| D12 | The gallery was one recording behind the traces | Resolved 2026-12-14 (uncommitted): text regenerated with `make_gallery.py --no-shots` (six label lines, T10's sentence, and one more sentence brought up to date); the screenshots are still those of the 2026-12-02 recording (no Chrome here) | Retake the screenshots with Chrome when convenient |
| P1 | The era secret binds no transcript (both links) | Resolved 2026-12-13 (uncommitted): listed under "Open" in PROTOCOL-edge.md 8, with the one-line fix | None |
| P2 | "Recovery after compromise: ... the next era" was optimistic | Resolved 2026-12-13 (uncommitted): "within three eras", with the reason, in PROTOCOL-edge.md 5.6 and the row of `ref_python/README.md` | None |
| P3 | The loss timeout was counted in packets, repeats included, in the C | Resolved 2026-12-13 with F4 (uncommitted): only packets not held before count, and an attacker without keys can inject only repeats | None |
| P4 | Resetting the high-water file after a rollback lets recorded runs back in | Resolved 2026-12-13 (uncommitted): PROTOCOL-edge.md 5.1 and `ref_python/README.md` limit 12 give the remedy that opens nothing (raise the sender's counter file above the mark) and say what the reset lets in | Later, if wanted: an option in both programs that does it |
| P5 | Era keys are kept longer than they can be used | Resolved 2026-12-13 (uncommitted): listed under "Open" in PROTOCOL-edge.md 8 | None |
| P6 | A holder of one end's keys can have the last blocks delivered again (C) | Resolved 2026-12-13 (uncommitted): confirmed end to end, added to PROTOCOL-edge.md 5.6, and two tests added -- `test_reset_redelivers_complete_block` (block.c) and the "Replaying the window-reset blocks" scenario (now a documented GAP) | None |
| P7 | Three documents said a key thief "reads nothing" / fails against the other end | Resolved 2026-12-13 (uncommitted): PROTOCOL-edge.md 5.6 and 7 and the `ref_python/README.md` row now state the asymmetry (cannot fool the robbed end; reads what is sent to it and poses as it to the other end) | Slide 20 still to do, with the slides (D-group) |
| T1 | `poly1305.c` line 51: "the top two bits" | Resolved 2026-12-14 (uncommitted): "the top four bits" | None |
| T2 | `x25519.c`, `carry()`: the comment on non-negative limbs | Resolved 2026-12-14 (uncommitted): the comment now says the code relies on an arithmetic right shift of a negative `int64_t` | None |
| T3 | `core/primitives/README.md`: "Secrets are zeroed" named temporaries that were not | Resolved 2026-12-14 (uncommitted): `pack()` in `x25519.c` now wipes `t` and `m`; the README says scalar locals (SHA-256's working variables, AES key expansion's `temp`) are not wiped | None |
| T4 | `schedule.c`'s comment said a repeat of the held `EK` refreshes it; PROTOCOL-edge.md says repeats do not | Resolved 2026-12-14 (uncommitted): the SPEC was right for what runs (the reassembler ignores repeats of a completed object); 4.1 now also says an `EK` that completes again after being dropped counts anew, and the comments in `schedule.h` and `era.h` say when a repeat reaches that branch | None |
| T5 | `session.h`, header comment | Resolved 2026-12-14 (uncommitted): "decoys before a peer key" (the other half was fixed in `8f14141`) | None |
| T6 | `keygen.h`: `snprintf` not checked for truncation | Resolved 2026-12-14 (uncommitted): `keygen_create` refuses a path that would be truncated ("path too long") and writes nothing | None |
| T7 | `edge/README.md` gave the order sync, sync, rename | Resolved 2026-12-13 (uncommitted): now file sync, rename, directory sync | None |
| T8 | `link_tests.py` line 625: "(documented gap)" on a scenario that passes | Resolved 2026-12-14 (uncommitted): words dropped | None |
| T9 | Overview slides: `ref/` on slide 10; "about 1 Mbit/s" on slides 3 and 6 | Resolved 2026-12-14 (uncommitted): Overview.pptx now says `ref_python/`, and the forward floor reads 1.2 Mbit/s of goodput (1.8 on the wire) | None |
| T10 | Gallery, edge scenario 4: "Nothing changes the receiver's state until a packet authenticates" | Resolved 2026-12-14 (uncommitted): the recorder, `demos/edge/data/inject.js` and the gallery now say it changes nothing but counters (the statistics, and those that pace trials of a new run) | None |
| T11 | `KeySchedule.senderKey`'s docstring was behind `begin_era` | Resolved 2026-12-14 (uncommitted): the docstring now gives `begin_era`'s second condition (the era's `CT` has gone out in full) | None |
| T12 | New on 2026-12-13: gcc 11.4 warned three times in `third_party/libprims.c` that `hmacResult` accesses 64 bytes in a region of 32; the RFC's prototype says `digest[USHAMaxHashSize]`, and with SHA-256 it writes 32, so nothing overflowed | Resolved 2026-12-13 (uncommitted): a helper, `hmac_finish`, hands `hmacResult` a 64-byte buffer, copies 32 bytes out and wipes it | None |
| T13 | New on 2026-12-13: gcc 11.4 warned in `guard/model/policy.c` line 30 (`-Wenum-compare`: the assertion compared constants of two unnamed enums), once for each of the six guard programs | Resolved 2026-12-13 (uncommitted): both sides cast to `int` | None |

The two `make link` failures under "Tests run" are still not findings.  A check that the relay forwarded
every packet it was given would let `test_unknown_run_costs_no_more_than_a_bad_tag` tell a slow host
from a silenced link.

## Status on 2026-12-15: vulnerability review

Ari Trachtenberg asked Claude for a vulnerability review of the code: memory safety, state changed before
authentication, nonce reuse, secret handling, and the handling of files, signals and sockets.  Three
review agents read the code in parallel: the edge link and `core/src`; the guard (model, firmware,
softguard, `tools/guard_keygen.c`); and the primitives, the adapters and the Python.  Claude then read the
code behind each candidate again.  At the user's request every item was then checked by running it, and
the ones found real were patched.  Details are under "Vulnerability review (2026-12-15)" below.

**No High or Medium issue was found.**  Every length, offset and index taken from the wire is bounded
before use.  Tags are compared in constant time before any decryption.  A forged packet changes only
counters, and nothing is allocated per packet.  ML-KEM decapsulation checks the key as FIPS 203 requires
and rejects implicitly, in constant time.  The items below are Low: local files, signals, and one ordering
bug that only an end of the link can reach.

| Item | In one line | Status | Suggested correction |
|---|---|---|---|
| V1 | `adopt_run` could lower the receiver's high-water mark below counters the flush had just spent | Resolved 2026-12-15 (uncommitted): the mark is only ever raised; `test_adoption_keeps_high_water` (failed before the fix) | None |
| V2 | The counter and high-water files were read through symbolic links, and accepted if others could write them | Resolved 2026-12-15 (uncommitted): `O_NOFOLLOW`, then `fstat`: a regular file of this user that group and others cannot write, or `EPERM`; two tests in `test_persist.c` (both failed before) | None.  The edge program now refuses to start with such a file |
| V3 | A directory flush that failed after the rename was ignored, so a power loss could bring back the old counter reserve | Resolved 2026-12-15 (uncommitted): an `EIO` from the flush is now a write failure; other errors (filesystems that cannot flush a directory) are still ignored | None.  Not tested: no I/O error could be produced here |
| V4 | softguard `--tlp-out`: an existing file kept its mode (0666 stayed 0666), and a hard link sent the plaintext into another file | Resolved 2026-12-15 (uncommitted): `open_tlp_out` takes an existing regular file only if it is this user's with one link, then sets 0600 and empties it; pipes and devices as before | None |
| V5 | softguard went on taking TLPs off the queue after a write to `--tlp-out` failed (4 "Broken pipe" errors for one failure) | Resolved 2026-12-15 (uncommitted): it leaves both loops at the first failure, and waits out `EAGAIN` with `poll` (1 error) | None |
| V6 | `cdslink`: SIGHUP and SIGQUIT killed it without `peer_stop` (no final high-water write, no wiping), as did any stop signal before the handlers were set | Resolved 2026-12-15 (uncommitted): the four stop signals are blocked while the threads start and handled after; SIGHUP, SIGQUIT and SIGTERM now all write the final mark | None |
| V7 | `cdslink` could leave a core file holding the PSK and the identity keys | Resolved 2026-12-15 (uncommitted): `RLIMIT_CORE` 0, and `PR_SET_DUMPABLE` 0 on Linux | Later, if wanted: `mlock` the whole peer on macOS (only the sender and the snapshot box are locked) |
| V8 | `ref_python` `write_hex(secret=True)` kept an existing file's mode (0644 stayed 0644) | Resolved 2026-12-15 (uncommitted): `O_NOFOLLOW`, owner and link check, `fchmod`.  Nothing calls the helper | Or delete `write_hex` and `read_hex` |
| V9 | `ref_python` drew the trial gaps from `random.Random` (Mersenne Twister, predictable from its output); the C uses a private ChaCha20 keystream | Resolved 2026-12-15 (uncommitted): `random.SystemRandom()`; the unit tests still put a seeded generator in its place | None |
| V10 | `timing_channel/server.py` read control lines of any length (20 MB buffered with no newline) | Resolved 2026-12-15 (uncommitted): a line is limited to 64 Ki characters; a longer one is refused once and the connection closed.  The default `--host 0.0.0.0` is kept: the README's network-namespace runs need it | None |
| V11 | ChaCha20's 32-bit block counter wraps unchecked, and the two backends differ when it does | Not changed: the one exposed caller (`receiver.c` `trial_draw`) would need about 2^37 draws | Document the limit in `chacha20.h` |
| V12 | softguard accepts the first TCP connection and closes the listener, so whoever connects first keeps the pair from coming up | Not changed: a denial of service only, like G-c | Document next to G-c, or keep accepting |
| V13 | softguard's `sscanf("%2x")` and `strtoull` accept a sign or leading space | Not changed: only the operator's own arguments, and later checks catch dangerous values | Accept hex digits and decimal digits only |

**Tests run on 2026-12-15, after the fixes** (macOS arm64, Apple clang, the default backend; the tree
included the other writer's changes noted below):

| Target | Result | Tests | Threat scenarios | Checks | Time |
|---|---|---|---|---|---|
| short-tests | ok | 414 passed | - | - | 1m28s |
| long-tests | ok | 157 passed | - | - | 3m13s |
| crosscheck | ok | 9 passed | - | - | 0s |
| srctest | ok | 154 passed | - | - | 1s |
| asan | ok | 397 passed | 31 passed | - | 35s |
| tsan | ok | 17 passed | - | - | 1s |
| interop | ok | - | - | 4 passed | 31s |
| threats | ok | - | 28 passed, 1 documented gap | - | 19s |
| scale | ok (exit status only) | - | - | - | 45s |
| bench | ok (exit status only) | - | - | - | 35s |
| bench-link | ok (exit status only) | - | - | - | 2s |
| guard-threats | ok | - | 31 passed | - | 18s |
| guard-demo | ok | - | - | 3 passed | 8s |
| guard-bench | ok (exit status only) | - | - | - | 1m01s |
| demo-check | ok (exit status only) | - | - | - | 0s |
| **Total** | **15/15 targets ok** | **1148 passed** | **90 passed, 1 documented gap** | **7 passed** | **8m57s** |

The gap is P6's "Replaying the window-reset blocks", as before.  Outside `make tests`:
`ref_python/unit_tests.py` (141 tests, OK) and `timing_channel/selftest.py` (all self-tests passed), both
with the venv's Python.  An earlier full run that day had 9 end-to-end tests fail with exit status 127
(command not found): the `cdslink` binary disappeared partway through, while the other writer was working in
the tree.  `short-tests` alone, run again straight after, passed all 414 tests, and so did the full run
above.

**`make tests` now ends with a summary report** (added 2026-12-15 at the user's request).  Each target's
output is kept in `test-logs/` (`TARGET.log`, with its exit status and time), and `tools/test_summary.py`
prints a table: per target, ok or failed, and the tests, threat scenarios and checks it ran, passed,
failed, skipped or reported as documented gaps; then the failures and gaps by name.  `RUN_TESTS="..."`
runs some targets only, and `make test-summary` prints the last report again.  The variable is not named
`TESTS` because a variable given on the command line reaches every sub-make, and `guard/Makefile` and
`core/primitives/Makefile` have a `TESTS` of their own (found by running: it broke `make unit`).

## How to resume

1. Read "Status on 2026-12-15" and "Status on 2026-12-13" above for where each item stands, then "Findings" and "Open questions"
   below; each item says where the evidence is.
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
- **Resolved (2026-12-13, uncommitted; the user chose the first option).**  The clock model in
  `Replay.lean` now tells a new packet under an era key (`Kind.fresh`, which restarts both clocks) from
  one under `K0` (`Kind.freshK0`, which restarts the silence clock only), and keeps `fresh_seen` as
  `Clocks.fresh`; its count alarm wipes only when no fresh packet is among the datagrams counted, as
  `check_stall_by_count` does.  `stale_traffic_wipes_keys` now states what holds of the C: while no
  packet is fresh, `n` datagrams wipe the keys at least `n / (T + 1) - 1` times, so `2 (T + 1)` always
  do, and `n / (T + 1)` times if no fresh packet is among those counted at the start.  A new theorem,
  `fresh_k0_spares_one_alarm`, shows the gap above: a new packet under `K0` and then `2T` junk
  datagrams leave the keys, and the next one wipes them.  `formal/README.md` (the `Replay` section and
  finding 11) says `2 (T + 1)` and why.  The new theorem is in the audit, so the main theorems are now
  153, 108 of them the edge link's; `formal/README.md` and `docs/BUILDING.md` say so.  Built and
  audited with Lean 4.36.0 in a Linux VM: no warning, and the three new or changed theorems rest on
  the standard axioms only.  The alarm by era, which also restarts the stall clock, is still left out
  of the model; a note in the section says why it should not fire while no packet is fresh (argued,
  not proved).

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
- **Resolved (2026-12-13, uncommitted).**  `scripts/axioms.lean` now defines `#audit t`, which prints
  the axioms of `t` as `#print axioms` did and is an error if any is outside those three; every line
  of the list uses it, so `lake env lean scripts/axioms.lean` exits 1, and `make proofs` with it.
  Tried on a scratch file: a `sorry` (`sorryAx`), a declared axiom and a `native_decide` (which in Lean
  4.36 adds an axiom of its own) each fail it, and a theorem on `propext` passes.  On the real list
  the output is line for line what it was.  The README, the Makefile's help and `docs/BUILDING.md` now
  say that it fails, and the README no longer says it checks "all of this": the claim that the
  parameter tables use no axiom at all is still checked only by reading the report.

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

### F4. Replayed packets count toward the loss timeout of the block being waited for (Low; confirmed by reading and by a test)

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
- **Resolved (2026-12-13, uncommitted; the user chose the fix).**  `rx_window_insert` now counts a
  packet of a later block only once it is inserted, after the check that returns `RX_REPEATED`; the
  comments in `block.c`, `block.h` and `constants.h` say that repeats do not count, and so do
  PROTOCOL-edge.md section 7 and `edge/tests/README.md`.  A new unit test,
  `test_repeats_do_not_time_out` in `test_block.c`, is the table above turned round: with block 0 one
  symbol short, 132 copies of one symbol of block 1 leave it awaited and its own late symbol then
  completes it, while 44 new later packets still give a short block up.  Run in a Linux VM (gcc):
  `test_block` 17 of 17; the other edge unit programs pass (but see F8); `test_threats` "28
  scenarios, 0 unexpected failures, 0 documented gaps", both live scenarios included; and the edge
  recorder, rebuilt, writes the 11 committed trace files byte for byte.  `make link` was not run (it
  wants the Mac's real-time priority).  The Lean model leaves the timeout free, so no proof changes.
  P3 closes with this.

### F5. The firmware-speed figures describe a build that is no longer the default (Low/Medium; confirmed by running)

- **Claims.**  `SPEC/PROTOCOL-guard.md` 4.3: "this repository's C takes 6.1 to 6.6 ms on an Apple M3 Pro
  and took 15 to 19 ms on a 2.1 GHz Xeon, which is past the limit.  A guard's firmware core therefore
  needs optimized code or an ML-KEM engine".  `guard/README.md`: the same 6.1 to 6.6 ms under "What is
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
  now builds, and the conclusion drawn from it ("therefore needs optimized code or an ML-KEM
  engine") no longer follows from the figures.  Fix: re-measure with the default backend and say
  which backend each figure is for; make the benchmark's sentence depend on the backend.
- **Resolved (2026-12-13, uncommitted; the user chose to label the figures and asked for the runs).**
  Full runs of `make guard-bench` and `make guard-bench BACKEND=src`, and of `make bench-link` in both
  modes and both builds, on the user's Apple-silicon MacBook Air, in a Linux VM with gcc 11.4 (not a
  native macOS build, and OpenSSL's headers were absent, so no hardware-AES column):
  | one era's key exchange | default build | `BACKEND=src` |
  |---|---|---|
  | guard, X25519 + ML-KEM-1024 (`bench_guard`) | 1.10 ms (0.22 + 0.50 + 0.38) | 9.41 ms (1.58 + 4.48 + 3.35) |
  | edge link, X25519 + ML-KEM-768 (`bench_guard`) | 0.69 ms | 8.40 ms |
  | edge link, quantum-safe (`bench_link`) | about 686 µs | about 8.4 ms |
  | edge link, classical (`bench_link`, `CLASSICAL=1`) | about 445 µs | about 6.5 ms |
  PROTOCOL-guard.md 4.3, `guard/README.md` (the note under "What is not covered", the table of
  2026-11-24 and the Xeon line), `edge/tests/README.md` and a comment in `guard/tests/guard_test.h` now
  say that the 6.1 to 6.6 ms and the Xeon's 15 to 19 ms are the in-house code's, give the default
  build's figure with its date and machine, and say that a target core's time has to be measured
  rather than that it "therefore needs" optimized code.  `bench_guard.c` prints "the in-house code is
  slow" only when it is built from that code, and for either build prints what a core ten times
  slower would take against the short era (11.0 ms and 94 ms here, against 15.6).  Both builds of
  the benchmark run, and `make guard` passes (6 programs).  The slides were not touched.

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
- **Resolved (2026-12-13, uncommitted; the user chose to rewrite both cells).**  The first now reads
  "nothing by itself: `K0` also needs an identity key and, in quantum-safe mode, the pair secret in the
  key files, so an attacker with the whole PSK and no key file can neither read nor forge.  With one
  end's key file as well, an active attacker can do what that end could (PROTOCOL-edge.md 5.6);
  replacing the PSK and that end's keys repairs it", and the second "the era secret's identity terms:
  `es` and `se`, with `kem_es` and `kem_se` in quantum-safe mode".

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
- **Documented, code unchanged (2026-12-13, uncommitted; the user chose documentation only for now).**
  `edge/README.md` (after "nothing else crosses between them") and a new last section of
  `core/primitives/third_party/README.md`, "A shared variable in the RFC's SHA code", now state the
  variable, who shares it, and that its absence from the builds rests on optimization.  Checked that
  day: the Mac's `sha224-256.o` for `make` and `make asan` have no `addTemp` symbol (read from the
  Mach-O symbol tables; the `asan` object has the name only as a debug string); gcc 11.4 (Linux,
  aarch64) leaves none at `-O1`, `-O2`, the exact `make asan` flags, or `-O2` with the address, thread
  or undefined-behavior sanitizer, and one at `-O0` and `-Og`.  The in-house `sha256.c`,
  `hmac_sha256.c` and `hkdf_sha256.c` at `-O0` have no writable file-scope data.
- **Alternatives looked at and not taken.**  The local-variable fix (Qt's copy of this file comments
  the declaration out, "static variables are not thread-safe"); `_Thread_local`; the in-house SHA-256,
  HMAC and HKDF in the default build (a Makefile change and the removal of the shim's wrappers; the
  hash under every key derivation would then be in-house in both builds); another vendored library
  (BearSSL, MIT; HACL*, generated C under MIT, in CPython's source tree), neither inspected.
- **A test added (2026-12-13, uncommitted; asked for by the user: "a unit test that fails if the
  variable is shared").**  `core/primitives/Makefile` has a new target, `check-shared`, a prerequisite
  of `test` beside `check-generated`.  Under the default backend it runs `nm` on the three RFC SHA
  objects built for the library (`sha224-256.o` first) and fails if one has a symbol `addTemp`
  (`_addTemp` on macOS), or if `nm` cannot be run or shows no `SHA...Input` in the object, so that it
  cannot pass without seeing.  Under `BACKEND=src` there is nothing to check and it prints nothing.
  Checked in the Linux scratch copy (gcc 11.4): it passes and prints one line in the default build
  and with `SANITIZE=1`; `make test` then runs its 21 program runs and exits 0; with `VENDOR_CFLAGS`
  changed to `-O0` or `-Og` it fails, names `sha224-256.o`, and `make test` stops with exit 2 before
  any program runs; with `NM=false` and `NM=true` it fails.  Not run on the Mac: there the same
  objects, read from their Mach-O symbol tables, have no such symbol.  The three READMEs say so in a
  sentence each (`third_party/README.md`, `core/primitives/README.md`, `edge/README.md`).
- **The wrong digest confirmed by running (2026-12-13, scratch only).**  With `sha224-256.c` built by
  gcc 11.4 at `-O0`, one thread hashed the same 64 bytes repeatedly while another hashed 4 MiB
  messages: 5,449, 8,106 and 5,053 digests wrong of about 2 million in three runs of three seconds
  (4 cores).  At `-O2`: none wrong in three runs of about 5 million each.  A test of this kind was
  not added: it can pass by chance with the variable present, and the symbol check cannot.

### F8. `test_modes` crashes on Linux (Low; found and confirmed by running, 2026-12-13)

- **What happens.**  In a Linux VM (Ubuntu, gcc 11.4, glibc), `make -C edge/tests unit` stops at
  `== test_modes` with "Segmentation fault", and `test_modes_on` does the same.  It is so on the
  commit as it stands (`git archive HEAD`), so it has nothing to do with the changes of that day.
- **Why.**  `edge/tests/test_modes.c` includes `<stdlib.h>` and `<string.h>` and only then `main.c`,
  whose `#define _GNU_SOURCE` therefore comes too late: under `-std=c11` glibc does not declare
  `strdup`, the compiler warns ("implicit declaration of function 'strdup'" and "makes pointer from
  integer without a cast") and takes it to return `int`, and the 64-bit pointer it returns is cut to
  32 bits.  macOS declares `strdup` whatever the standard asked for, so the Mac build is not affected.
  The other tests that need POSIX declarations define `_DEFAULT_SOURCE` or `_GNU_SOURCE` first.
- **Effect.**  On Linux `make unit` and `make test` report these two programs as failed; the other nine
  edge unit programs run and pass.  The program under test is not involved: `cdslink` itself
  builds and its end-to-end threat scenarios pass in the same VM.  PROTOCOL-edge.md section 8 says the
  link "is to run on Linux hosts as well as on the Mac it was developed on".
- **Fix.**  `#define _GNU_SOURCE` before the first `#include` of `test_modes.c` (the same definition as
  `main.c`'s, so nothing is redefined).  Tried in a scratch copy: `test_modes` then passes 5 of 5.
- **Checked further (2026-12-13).**  With that line in a scratch copy, `test_modes` and `test_modes_on`
  both pass 5 of 5, the compile of the test gives no warning, and `make -C edge/tests unit` runs all
  eleven programs and exits 0.  The top-level `make test` and `make unit` do not stop at the crash:
  they run the other parts and exit 1.  GCC 14 makes an implicit function declaration an error
  (gcc.gnu.org/gcc-14/porting_to.html), so with gcc 14 or later the test would fail to compile instead
  of crashing; not tried, the VM has gcc 11.4.
- **More exactly, and two other fixes tried (2026-12-13, scratch only).**  The test is compiled with
  `-pthread`, which defines `_REENTRANT`, and glibc takes that as `_POSIX_C_SOURCE=199506L`: the
  translation unit gets the POSIX of 1995, which has `sigaction` (so `main.c` compiles) and not
  `strdup` (glibc declares it for XSI or POSIX 2008).  So `main.c` inside the test is compiled under
  a narrower set of declarations than in the program, where its `_GNU_SOURCE` comes first.  Two
  other fixes also give 5 of 5 in both programs with no warning: (a) a declaration in the test,
  `char *strdup(const char *);`, which also compiles with `-Werror=implicit-function-declaration`
  and beside glibc's own declaration; it repairs this one call and leaves the narrower set; (b)
  including `main.c` before the test's other headers, so that its own macro comes first and nothing
  is repeated.  Neither was run on the Mac.
- **Resolved (2026-12-13, uncommitted; the user chose (b)).**  `edge/tests/test_modes.c` now has the
  three lines that include `main.c` first, with a comment saying why the order matters, and its own
  `<stdlib.h>`, `<string.h>` and `test_main.h` after them.  In the Linux scratch copy: no warning;
  `test_modes`, `test_modes_on` and `test_modes_asan` pass 5 of 5; `make -C edge/tests unit` runs all
  eleven programs and exits 0; the file also compiles with `-Werror=implicit-function-declaration`
  and `-Werror=int-conversion` (gcc 14's rule).  Not run on the Mac.

### F9. On Linux the default build calls `syscall` undeclared in the vendored Kyber `randombytes.c`: a warning with gcc 11.4, an error from gcc 14 (Low; found by building, 2026-12-13; not built with gcc 14)

- **What happens.**  `core/primitives/Makefile` compiles the vendored code with `-std=c11`
  (`VENDOR_CFLAGS`, line 76; line 210 for the ML-KEM-1024 comparison build).
  `third_party/kyber/randombytes.c` includes `<stddef.h>`, `<stdint.h>` and `<stdlib.h>` and only then
  defines `_GNU_SOURCE` (line 13), too late for glibc, so `<unistd.h>` does not declare `syscall`, and
  line 46 calls it undeclared: "implicit declaration of function 'syscall'".  It is F8's mistake, in
  upstream's file; upstream builds without `-std`, where glibc declares the function anyway.
- **Effect.**  With gcc 11.4, one warning in every default build of the library.  The function is not
  reached: `libprims.c` calls only the `_derand` entry points (lines 380 and 386), and `randombytes`
  is called only from `kem.c` lines 54 and 118, in the entry points that draw their own randomness.
  GCC 14 makes the implicit declaration an error, so the default build would not compile there: shown
  with gcc 11.4 and `-Werror=implicit-function-declaration` (the file then fails), not with gcc 14
  itself.  macOS is not affected (the branch is under `__linux__`).
- **Fix.**  Add `-D_DEFAULT_SOURCE` to the two compile lines for the vendored code.  Tried on line 76
  in a scratch copy: the warning goes and the library builds; no vendored file changes.
  (`-D_GNU_SOURCE` instead draws a "redefined" warning from the file's own line 13; `-std=gnu11` also
  works.)
- **Resolved (2026-12-13, uncommitted; the user chose the flag).**  `core/primitives/Makefile` now has
  `-D_DEFAULT_SOURCE` in `VENDOR_CFLAGS` (with a comment giving the reason) and on the compile line
  of the ML-KEM-1024 comparison objects; the third-party README's note on `randombytes.c` says so.
  No vendored file changed.  In the Linux scratch copy (gcc 11.4): `make -B test` in the primitives
  exits 0 with 224 of 224 tests in 21 program runs and `check-shared` passing; the `syscall` warning
  is gone (T12's three remain); every vendored `.c` compiles for k = 3 and k = 4 with gcc 14's
  errors switched on (`-Werror=implicit-function-declaration`, `implicit-int`, `int-conversion`,
  `incompatible-pointer-types`); `cdslink` builds; the eleven edge unit programs and the six guard
  programs pass.  Not run on the Mac (where `_DEFAULT_SOURCE` means nothing to the headers, and
  `persist.c` and `receiver.c` already define it) or with gcc 14 itself.

## Vulnerability review (2026-12-15)

Severity as for the findings above.  "Shown" means the failure was produced by running the code before
the fix, and the same run checked again after it.  The tree also held another writer's uncommitted
changes during this work: renamed constants (`EX_` prefixes), new option comments in `edge/main.c`, and
`docs/C_walkthrough/`.  These are not part of this review, and the test runs below include them.

### V1. A new run could lower the high-water mark (Low; shown by a test)

- **Where.**  `edge/src/receiver.c`, `adopt_run`.  Adoption requires `header.counter > high`.  Before the
  keys are replaced, `flush_window` delivers the old run's complete blocks, and `drain` raises `high` to the
  last counter of each one (`(block + 1) * m - 1`).  `adopt_run` then stored `high = counter` without a
  comparison.
- **Effect.**  Say a block of the old run was complete with its last packets unseen (k of m arrived), and
  the new run's first counter lies among those unseen counters.  Then the mark fell by up to m - 1, so
  counters the receiver had already spent became eligible for a new-run trial again.  This can only
  happen without `--counter-file`, where counters come from the clock and two runs' counters can overlap.
  An old packet in that gap would also have to authenticate under its run's `K0`, so the practical reach
  is very small.  But the mark must never go down.
- **Shown.**  `test_adoption_keeps_high_water` (`edge/tests/test_receiver.c`) holds block B incomplete and
  block B + 1 with k of its m packets, then has a new run adopted at counter `(B + 1) m + k`.  Before the
  fix the check `high >= (B + 2) m - 1` failed.
- **Fix.**  `high` is stored only if the new counter is above it.

### V2. The counter files were read through links and accepted if others could write them (Low; shown by two tests)

- **Where.**  `edge/src/persist.c`, `persist_read_u64`: a plain `open(path, O_RDONLY)`.  The writes were
  already sound (`O_EXCL | O_NOFOLLOW`, mode 0600, fsync, rename).  The key files are refused if group or
  others can reach them (`session.c` `read_text`), but these files were not checked at all.
- **Effect.**  A local user who can write the file or its directory can choose the value: lower the
  high-water mark, which lets recorded runs back in (the P4 class, a lock-out of the current run), or push
  the counter near 2^64, which stops the program from starting.  This is not nonce reuse: every run has
  fresh keys.
- **Shown.**  `test_read_refuses_link` (a symbolic link at the file's name was followed) and
  `test_read_refuses_writable_by_others` (a 0622 file was accepted) both failed before the fix.
- **Fix.**  `O_NOFOLLOW`, then `fstat`: the file must be a regular file owned by the effective user, with
  no group or other write bit, or the read returns `EPERM`.  Readable by others is allowed, since the value
  is no secret.  `persist.h` says so.

### V3. A failed directory flush was ignored (Low; by reading, not shown)

- **Where.**  `persist_write_u64` ended with `(void)sync_directory(path)`.  The caller in `peer.c`
  publishes `counter_limit` once the write returns 0.
- **Effect.**  If the flush failed with an I/O error, a power loss could undo the rename, and the next run
  would start from the previous reserve.  Those counters are not reused under the same keys, but the next
  run waits behind the peer's mark (about 35 minutes at 2,000 packets a second).
- **Fix.**  `EIO` from the flush is returned as a write failure.  Every other error is still ignored, as
  the comment there explains: some network and overlay filesystems cannot flush a directory, and calling
  that a failure would stop the transmit thread for good.  No I/O error could be produced here, so this
  was not run.

### V4. softguard's `--tlp-out` could leave plaintext readable by others, or write it into another file (Low; shown)

- **Where.**  `guard/softguard/main.c`, which opened the file with
  `open(o.tlp_out, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600)`.  The mode applies only to a new
  file, and `O_NOFOLLOW` does not stop a hard link.  The usage text promised "mode 0600".
- **Shown.**  Softguard was run with no peer (it opens the file before the hop).  A file made beforehand
  with mode 0666 was still 0666 afterward.  With a hard link to another file at the path, that other file
  was emptied.
- **Fix.**  `open_tlp_out` opens without `O_TRUNC`.  An existing regular file must belong to the
  effective user and have one link (otherwise `EPERM`); it is then given mode 0600 and emptied.  A pipe or
  a character device (`/dev/null`, a terminal) is taken as it is.  Checked after: 0600, the hard link
  refused with the other file intact, `/dev/null` accepted.  The usage text says so.

### V5. softguard kept draining after a failed write (Low; shown)

- **Where.**  The local-output loop in `guard/softguard/main.c`: on a write error, `break` left only the
  inner `for`, so the outer `while (dp_pop_tlp(...))` took more TLPs off the queue, returned their credit
  and failed again.  `EAGAIN` from an output left non-blocking by the parent was treated as fatal.
- **Shown.**  A guard pair whose accelerator writes to a FIFO, with a reader that takes 100 bytes and
  exits: 4 "Broken pipe" errors before the fix, 1 after.
- **Fix.**  A flag leaves the outer loop too.  `EAGAIN` and `EWOULDBLOCK` wait with `poll(POLLOUT)`.

### V6. Some signals ended `cdslink` without `peer_stop` (Low; shown)

- **Where.**  `edge/main.c`: handlers for SIGINT and SIGTERM only, installed after `peer_start` had
  started the threads.  SIGHUP (a closed terminal or SSH session) and SIGQUIT killed the process.
- **Effect.**  No final high-water write (the mark can lag up to one era of the peer) and no wiping of the
  keys.
- **Shown.**  Two live peers on loopback, with the enclave's high-water file removed after adoption, so
  only the final write could bring it back.  It came back after SIGTERM, but not after SIGHUP.  After the
  fix it comes back after SIGHUP, SIGQUIT and SIGTERM alike.
- **Fix.**  SIGINT, SIGTERM, SIGHUP and SIGQUIT are blocked with `pthread_sigmask` before `peer_start`, so
  every worker thread inherits the mask and the signals reach only the main thread.  The handlers are then
  installed, and the signals unblocked once the input thread has started.  A signal sent during start-up
  waits for the handler, instead of killing the process or being cleared by `peer_start`'s `memset`.

### V7. Keys could reach a core file (Low; hardening, not shown)

- `edge/main.c` now sets `RLIMIT_CORE` to 0 and, on Linux, `PR_SET_DUMPABLE` to 0 (which also keeps
  other processes of the same user from `ptrace` and `/proc/PID/mem`).  Not shown, since that would need
  a crash.  On macOS only the transmit side and the snapshot box are `mlock`ed; the rest of the peer,
  keys included, can still be swapped.

### V8 to V10. The Python (Low; V8 and V10 shown, V9 by reading)

- **V8.**  `ref_python/secure_link.py` `write_hex(..., secret=True)` used `os.open(..., O_CREAT | O_TRUNC,
  0o600)`, which leaves an existing file's mode.  A file made beforehand with 0644 was still 0644 after a
  secret was written into it.  Now: `O_NOFOLLOW`, then for a secret the file must be this user's with one
  link, then `fchmod` and `ftruncate`.  Checked after: 0600.  Nothing in the repository calls `write_hex`.
- **V9.**  The reference drew its trial gaps (PROTOCOL-edge.md 5.3, which rests on their being
  unforeseeable) from `random.Random(os.urandom(32))`, whose state follows from 624 outputs.  Now
  `random.SystemRandom()`, which keeps `randrange`, so the unit tests that put a seeded generator in its
  place still work (141 tests pass).
- **V10.**  `timing_channel/server.py` called `readline()` with no limit.  20 MB with no newline were
  buffered in full.  Now `readline(MAX_CONTROL_LINE)` (65,536): a line that reaches the limit with no
  newline is refused once and the connection closed.  Checked after: one refusal, and the handler
  returned.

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
  *Confirmed by running, 2026-12-13 (scratch only).*  A test sealed a 64-byte write at offset 0xC000
  under the 16-page window of the tests' policy, restarted under the same policy with an 8-page
  window, and wrote the record back: the guard delivered the write at the restore base + 0xC000,
  with no failure counted and no alarm.  With one more condition in `restore()` (`offset <=
  sealed_bytes && length <= sealed_bytes - offset`) the record is refused and counted, the six guard
  programs pass (17 of 17 in `test_governor` with the new test), the 31 threat scenarios pass, and
  the recorder reproduces the 12 committed trace files.  Not applied: the choice is the user's, since
  the bound ties what may be restored to the size of the sealed window, and a policy with an unseal
  window and no sealed window (which `policy_check` accepts, and softguard's `--unseal-window`
  without `--sealed-window` gives) would then restore nothing.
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
- **The guard's code fixed (2026-12-13, uncommitted; the user: "Fix all the guard code with your
  recommended fixes").**
  - *G-a.*  `governor.c` `restore()` has one more condition, `offset <= sealed_bytes && length <=
    sealed_bytes - offset`, with a comment; a refused record counts as an unseal failure and raises
    that alarm.  `policy.h`'s comment on `restore_base`, PROTOCOL-guard.md 6.2 ("Restore"), the
    Unseal row of section 7 and the tests row of section 9, `guard/README.md` and softguard's usage
    text say that a record is restored only if it fits in the present sealed window.  Consequence,
    accepted with the recommendation: a policy with an unseal window and no sealed window restores
    nothing.
  - *G-e.*  `csr_seal_key_write` now returns `bool`: false, changing nothing, while `seal.valid`
    (`gov_restart` clears it).  `csr.h`, `fw.c` (`(void)`, as for `csr_policy_load`), REGISTERS.md,
    the "sequence number" bullet of PROTOCOL-guard.md 6.2, and the docstring of `SealKey` in
    `formal/CdsLink/Guard/Nonce.lean` (a comment; `lake build` still completes) say one root a run.
  - *G-b.*  `gov_tick` adds in 64 bits.  *G-d.*  `dp_pop_tlp` wipes its buffer on the wait path and
    after the loop.  *G-f.*  softguard's loop keeps `head_refused`: a TLP offered while the link is
    down is not offered again until the link is up, so the datapath counts it once.  *T13.*  The
    assertion in `policy.c` casts both sides to `int`.
  - *Tests.*  Three added to `test_governor.c` (now 19): `test_restore_stays_in_window`,
    `test_seal_key_once`, `test_refill_does_not_wrap`.  Each fails with its fix taken out (18 of 19)
    and passes with it.  `guard/README.md` gives the new count and a line for each.
  - *Checked in the Linux scratch copy (gcc 11.4).*  `make guard`: six programs pass (7, 4, 13, 19, 5,
    11) with no warning; the same six under ASan and UBSan with no report; `make guard-threats`: 31
    scenarios, 0 unexpected failures; the recorder reproduces the 12 committed guard trace files byte
    for byte; softguard builds with no warning and `make -C guard demo` passes its two scenarios
    (the step that opens records with the Python reference is skipped there: no `cryptography`).
    Not run on the Mac.  G-d and G-f are by reading only.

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
- `core/include/session.h`, header comment (T5): "Keys come from a passphrase, exactly as the Python's
  --secret mode" (the same file declares `session_load_keys` for key files; since `8f14141` it reads
  "Keys can also come from a passphrase", so this half is resolved), and "`K0` ... key rows,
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
- Trivial (T7; resolved 2026-12-13): `edge/README.md` "syncs the file and its directory and renames it
  into place" gave the order as sync, sync, rename; the code and the SPEC do file sync, rename,
  directory sync, and the README now says so.  Trivial (T8): the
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
  with a uniform input when 30 % of gaps are read as a neighbor; 2 KB at 12 bits a carrier = 1,365
  carriers ("about 1,300"); nine TCP dimensions.  The measured throughputs are past runs.  Its
  self-test passes here.

### `demos/README.md` and `docs/Overview.pptx` (28 slides, text read in full)

- `demos/README.md`: ten edge and eleven guard scenarios, their ids and verdicts equal
  `demos/*/data/index.js`; 48 blocks = 528 ms; the validator's limits (6,000 rows, 2,000 points, 60 log
  entries, 700 kB, 6 MB, the id pattern and the reserved ids) equal `tools/demo_check.py`.  The
  committed recordings are labeled `f848618-dirty`, 2026-12-03: made from an uncommitted tree three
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
  milliseconds", in-house code, not labeled as such).  Slide 26 is labeled "in-house C".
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
  On 2026-12-13 the pages' spelling was brought to American by hand, to what the generator now writes
  from the traces.  Run on that tree with `--no-shots`, the generator differs from the pages in six
  label lines, by this count (the date and the source: lines 7 and 558 of the edge page, 7 and 587 of
  the guard page, 51 and 63 of the README), and in that one sentence.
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
  holder gains beyond what 5.6 already grants it (a relabeled `CT` gives a key the sender does not
  use: a denial of service).  Hashing `EK`, `CT` and the era numbers into `era_secret` would cost one
  line each side and remove the question.
- **P2.  "Recovery after compromise: once the compromise ends, the next era uses fresh key pairs"**
  (5.6) is true of the key pairs and optimistic about the data.  When the intrusion ends the receiver
  holds, and the intruder has copied, the `EK` secret the sender is about to answer; the next era's
  data key descends from it, and with the copied identity key and `K0` the intruder computes it
  passively.  The first era out of reach is the one after.  ("About four seconds of the traffic it
  received" is right for what is exposed backward.)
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
  *Confirmed end to end by a scratch test (2026-12-13, not applied).*  A reorder-window unit test
  on `src/block.c` alone first shows the mechanism: after `rx_window_reset` to an earlier block, a
  complete block behind the new first_block is delivered (`RX_DELIVERED`), not skipped as prejoin
  (`test_reset_redelivers_complete_block`, added to the scratch `test_block.c`).  Then a full
  scenario in the scratch `test_threats.c` reproduces the whole path: the link runs and its
  forward packets are recorded; a second run sealed under its K0 is adopted just above the mark;
  the live run's next packet, differing from the adopted run id, is adopted in turn, which resets
  the window REORDER_WINDOW blocks back while `adopt_run` sets the mark to that packet's counter.
  The recorded packets of the reset-back blocks are same-run, so receiver.c's line-477 branch
  checks them against the window, not the mark; replaying the region's key rows rebuilds the era
  key (the engine keeps this end's decapsulation secret across adoption), and replaying the data
  rows block by block then delivers them again.  Measured (PQ mode): the engine rebuilt the tail
  era key, 129 data rows opened, and 8 blocks -- 116,760 application bytes -- were delivered a
  second time, a chunk that also appears in the live output.  So P6 is real, not only by reading.
  The feed had to be large enough that the reset-back blocks carried data and not decoys; with a
  small feed the tail blocks are decoys and the re-delivery is 8 empty blocks (0 app bytes).
  Not run against the Mac build.  The two tests (`test_reset_redelivers_complete_block` and the
  scenario) can be added under option 2.
- **Applied (2026-12-13, uncommitted; the user chose option 2).**  A bullet in PROTOCOL-edge.md 5.6 lists the capability; `edge/tests/test_block.c` gains `test_reset_redelivers_complete_block` (18 tests now) and `edge/tests/test_threats.c` gains the scenario `s_window_reset_replay` ("Replaying the window-reset blocks"), the suite's first documented GAP.  Counts updated to 29 scenarios / 27 offline in the test header, `edge/tests/README.md`, `SPEC/PROTOCOL-edge.md` 9 and `docs/BUILDING.md`.  Linux scratch: `test_block` 18/18, the threat suite reports 27 offline scenarios, 0 unexpected failures, 1 documented gap, and the eleven edge unit programs pass.  Not run on the Mac.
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
  that errs by labeling `K0` as an era key gets data sealed under it.  Section 8 words it rightly:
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
recordings themselves (validated and re-made, not read).  (`KIT.md` was read in full for its wording on
2026-12-13; it was not checked against `demo.js`.)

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
  copy: identical to the committed traces.  Every item of the checklist is now checked off.  Report 6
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
- (2026-12-13) Every item checked again against `8f14141` plus that day's uncommitted language edits:
  no functional change to the C, the Lean or the Python since `9900983`, every cited line number still
  right.  Added "Status on 2026-12-13" with a suggested correction for each open item; numbered the
  trivial notes T1 to T11; marked T7 resolved and T5 half resolved; noted the hand-spelled gallery under
  D12 (six label lines behind, not five).  The proofs were built and audited again, in the VM: clean.  The corrections themselves are for the user to choose.
- (2026-12-13, later) F2 fixed: `#audit` in `scripts/axioms.lean` makes `make proofs` fail on a bad
  axiom.  F1 fixed in the model, at the user's choice: `Replay.lean` keeps `fresh_seen`, proves
  `2 (T + 1)` and shows that `T + 1` fails; 153 main theorems now.  Both built and audited in the VM.
- (2026-12-13, later still) F4 fixed in the C at the user's choice (and P3 with it); unit test added;
  28 threat scenarios pass and the edge traces are unchanged.  Running the unit tests on Linux for it
  turned up F8: `test_modes` crashes there for want of a declaration of `strdup`.
- (2026-12-13) F5 fixed at the user's choice: both builds benchmarked in the VM, figures labeled by
  build in the specification, two READMEs and one comment, the benchmark's remark made to follow
  the build.
- (2026-12-13) F6 fixed at the user's choice: both cells of the Python README's threat table rewritten.
- (2026-12-13) F7 documented at the user's choice, code unchanged: a sentence in `edge/README.md` and a new section in the third-party README.
- (2026-12-13) While checking F8: F9 added (implicit `syscall` in the vendored Kyber `randombytes.c` on Linux; an error from gcc 14) and T12 (three gcc warnings at `hmacResult` in `libprims.c`, no overflow).  F8's entry corrected: `make test` and `make unit` run on and exit 1; they do not stop.
- (2026-12-13) F7: `check-shared` added to `core/primitives/Makefile` at the user's request, tested both ways in the scratch copy; the race shown to give wrong digests at `-O0`.
- (2026-12-13) F8: the cause stated more exactly (`-pthread` gives POSIX 1995, which lacks `strdup`); a declaration of `strdup` in the test and including `main.c` first both tried in scratch, both pass.
- (2026-12-13) F8 fixed at the user's choice: `test_modes.c` includes `main.c` first; the eleven edge unit programs pass on Linux.
- (2026-12-13) F9 fixed at the user's choice: `-D_DEFAULT_SOURCE` for the vendored code; primitives, edge unit and guard suites pass on Linux.
- (2026-12-13) T13 added while checking F9: an `-Wenum-compare` warning from gcc at `guard/model/policy.c` line 30.
- (2026-12-13) T12 fixed at the user's choice (a cast was tried first, in five forms on the argument and two on the function: gcc still warns; only a call through a `volatile` function pointer silences it).  `libprims.c` has `hmac_finish`; the third-party README's adapter note says why.  In the Linux scratch copy: the primitives' `make -B test` exits 0 with no warning and 224 of 224 tests; `sha256`, `hkdf`, `kdf` and `crosscheck` pass under ASan and UBSan; `cdslink` builds with no warning; the eleven edge unit programs and the six guard programs pass; both demo recorders reproduce every committed trace file byte for byte (11 edge, 12 guard), so the keys derived are unchanged.  Not run on the Mac.
- (2026-12-13) G-a confirmed by running in a scratch copy, and the one-condition bound tried there with a new test; not applied, awaiting the user's choice.
- (2026-12-13) The guard's code items fixed at the user's instruction: G-a, G-e, G-b, G-d, G-f and T13, with three new tests in `test_governor.c` (19) and the sentences in the SPEC, REGISTERS.md and the guard's README that go with them.
- (2026-12-13) G-g documented at the user's choice (option 1): PROTOCOL-guard.md 8 and 10 now say the policy report is vouched for by `K0` alone, and what would close it.
- (2026-12-13) G-h: the requirement stated at the user's choice (option 1) in PROTOCOL-guard.md 4.5, 8 and 10.  The guard demo's sentence "the host sees a link that went down and came back" (recorder, trace and gallery) now describes a guard built to that requirement; it was left as it is.
- (2026-12-13) G-i: rule 4 of PROTOCOL-guard.md 5.5 corrected at the user's choice (option 1).  Checked first that the key limit too relies on firmware: `lane->counter` counts cells under the current key and `csr_slot_write` does not compare a key with the one in use.
- (2026-12-13) D1 fixed at the user's choice (option 2): section 8 of PROTOCOL-guard.md now says "most of a secret's bits" and refers to the counts in 5.3.
- (2026-12-13) D2 fixed at the user's choice (option 1): the last sentence of the Counters section of REGISTERS.md rewritten.  The guard's specification items (G-g, G-h, G-i, D1, D2) are done.
- (2026-12-13) P2 fixed at the user's choice: both sentences reworded to "within three eras".
- (2026-12-13) P4 fixed at the user's choice (option 1).  Checked first: both files are one 8-byte big-endian value in the C (`persist.c`) and the Python (`write_u64_file`), and the C starts at the first era boundary at or above the counter file's value (`peer.c` line 294).  The simulator run of the original review was not repeated.
- (2026-12-13) P6: confirmed end to end in a scratch test -- 8 blocks (116,760 app bytes) of a recorded run delivered a second time after a forced re-adoption resets the window; a unit test on block.c shows the window mechanism alone.  Both tests kept in the scratch tree, not applied; the finding stays Open pending the choice of how to record it.  Also noticed: 6 pre-existing -Wsign-compare warnings in edge/tests/test_block.c under the project's own -Wall -Wextra.
- (2026-12-13) P6 applied at the user's choice (option 2): added to PROTOCOL-edge.md 5.6, with a unit test in test_block.c and the "Replaying the window-reset blocks" scenario in test_threats.c (the suite's first GAP); scenario counts 28 -> 29.
- (2026-12-13) P7 fixed at the user's choice (option 1): the asymmetry stated in PROTOCOL-edge.md 5.6 (two bullets replacing "reads nothing") and 7, and the `ref_python/README.md` threat-table row.  Verified against 2.3: `es` binds the receiver's identity, `se` the sender's.  Overview slide 20 left for the slides group.
- (2026-12-13) D6 fixed at the user's choice (option 2): the overclaim in edge/README.md softened to "can be set higher" with a pointer to PROTOCOL-edge.md 3.1.
- (2026-12-13) T4 fixed at the user's choice (option 1): PROTOCOL-edge.md 4.2 step 3 reworded to match the C and the Python (a repeat of the held EK refreshes its heard-era); no code change.
- (2026-12-13) P1 and P5 listed under "Open" in PROTOCOL-edge.md 8 at the user's choice (option 1): bind the transcript into era_secret; wipe an era key once the window leaves its era.  No code change.  This clears the edge specification wording group (P2, P4, P6, P7, D6, T4, P1, P5).
- (2026-12-14) Overview deck (the talk left untouched, per the user): T9 fixed (`ref/`->`ref_python/`; forward floor 1.2/1.8 Mbit/s on slides 3, 6, 10), F5's slide figures labelled -- slides 19 and 21 (C processing cost) now say "in-house build" with a note that the default build's key exchange is faster -- and D5 handled as a snapshot note in ref_python/README.md.  Overview.pptx re-opens with 28 slides (backup kept outside the folder).  The SL5 conference talk deck is unchanged.
- (2026-12-14) T4 corrected.  The 2026-12-13 fix was wrong: it changed 4.1 to say a carousel repeat refreshes the held `EK`, but in both implementations the reassembler ignores repeats of a completed object (`keyframe.c` line 124, `secure_link.py` `if entry["done"]`), so the refresh branch runs only when the object was dropped and completes again, and 4.2 step 5 already said so.  4.1 restored, with that case added; comments in `core/include/schedule.h` and `edge/include/era.h` clarified.  Comments and spec only.
- (2026-12-14) Group 6 applied at the user's choice (all as recommended): T1, T2, T5, T8, T11 (comments), D4 (README), T3 (`pack()` wipes `t` and `m`; README narrowed to buffers), T6 (`keygen_create` refuses a truncated path), T10 (recorder sentence; `inject.js` regenerated, the only trace that changed), D12 (gallery text regenerated with `--no-shots`; screenshots unchanged), D3 (covered by F5).  The repository was moved by the user to `~/Documents/githubs/cds_link` before this step.  Checked in the Linux scratch copy: primitives 224/224 (default) and 152/152 (`BACKEND=src`), no warnings; the six guard programs pass; softguard and `guard_keygen` build with no warning, and `guard_keygen` refuses a 1,032-character directory with "path too long" and writes nothing while a normal one gets all three files; the eleven edge unit programs pass; `demo_check`: all traces valid; `lake build` completes; `link_tests.py` parses.  Not run on the Mac.
- (2026-12-14) D7 to D11 (the SL5 conference talk) left as is: the user asked that the talk remain unchanged as the record.  No item in the status table is now Open.
- (2026-12-15) Vulnerability review at the user's request: three review agents (edge and core; guard; primitives and Python), each candidate then read again.  No High or Medium.  V1 to V13 recorded.
- (2026-12-15) At the user's request every item was checked by running it and the real ones patched: V1, V2, V4, V5, V6, V8, V10 shown failing before the fix and passing after; V3, V7, V9 patched by reading; V11 to V13 left unchanged, with reasons.  New tests: `test_adoption_keeps_high_water` (test_receiver.c, 3 tests now), `test_read_refuses_link` and `test_read_refuses_writable_by_others` (test_persist.c, 9 now).  ASan caught a use-after-free in the first version of the new receiver test (a channel pointer kept across `sim_replace`); fixed before the runs recorded.
- (2026-12-15) `make tests` given a summary report (`tools/test_summary.py`, logs in `test-logs/`, ignored by git; `RUN_TESTS`, `TEST_LOGS`, `make test-summary`).  The first version used `TESTS`, which reached the guard's and the primitives' Makefiles and broke `make unit`; renamed.
- (2026-12-15) Full `make tests`: 15/15 targets ok, 1148 tests, 90 threat scenarios and 1 documented gap, 7 checks; Python suites pass.  Another writer's uncommitted changes (the `EX_` renames, `edge/main.c`'s option comments, `docs/C_walkthrough/`) were in the tree throughout and are not part of this review.
