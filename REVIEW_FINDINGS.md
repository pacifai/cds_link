# Review of cds_link: findings and resume notes

Reviewer: Claude, at the request of Ari Trachtenberg.  Started 2026-12-05 22:11 EST on commit `9900983`
(branch `main`, clean tree); complete 2026-12-06.  Every item checked again on 2026-12-13 against `8f14141`
plus that day's uncommitted language edits (the C, Lean and Python differ from `9900983` only in comments,
user-facing strings and one alias in `timing_channel/client.py`; every cited line number still points at the
line described).  Vulnerability review on 2026-12-15.  The review itself added only this file (untracked while
it ran, committed afterward); the fixes recorded below were made later, each at the user's choice.

**Verdict.**  Review complete (2026-12-06).  Everything that can be read has been read; every suite, benchmark
and proof this machine can run has been run; both protocols have been reviewed as designs.  With the user's
go-ahead, elan + Lean 4.36.0 and the Python packages (`numpy`, `cryptography`, `kyber-py`, in a venv outside
the repo, `~/.venvs/cds-vectors`) were installed: `make proofs` compiles all 152 theorems and the axiom audit
passes (F3); `make interop` passes in both directions on both channels; the 141 Python unit tests pass; and
`make guard-demo` passes (the Python reference re-opens the C guard's sealed records).  Build artifacts were
cleaned afterward.  **No High-severity finding.**  The vulnerability review of 2026-12-15 found no High or
Medium issue.

**Severity.**  **High**: a claim false in a way that matters for security.  **Medium**: a real error or a
claim that overstates.  **Low**: imprecise, cosmetic, or of small effect.  "Confirmed" means checked against
the source by reading; "shown" means the failure was produced by running the code before the fix, and the
same run checked again after it.  Nothing was confirmed by an exploit unless it says so.

Contents: [Current status](#current-status) · [How to resume](#how-to-resume) · [Findings](#findings) ·
[Vulnerability review](#vulnerability-review-2026-12-15) · [Guard code observations](#guard-code-observations-g-a-to-g-f) ·
[Open questions](#open-questions-not-findings) · [Protocol design review](#protocol-design-review) ·
[What was checked](#what-was-checked) · [Progress log](#progress-log)

## Current status

Merged from the status tables of 2026-12-13 and 2026-12-15; where a later entry changed a status, the later
one is given.  Every fix dated 2026-12-13 to 2026-12-15 was uncommitted when recorded.  The trivial notes had
no names in the original review; they are numbered T1 to T13 here.  No item is Open (2026-12-14).

| Item | In one line | Status | Date | Note or suggested correction |
|---|---|---|---|---|
| F1 | `formal/README.md` and a `Replay.lean` docstring said the count alarm wipes the keys within `T + 1` datagrams; the C can take `2T + 1` | Resolved | 2026-12-13 | Model keeps `fresh_seen`; `stale_traffic_wipes_keys` proves `2 (T + 1)`; `fresh_k0_spares_one_alarm` shows `T + 1` is not met |
| F2 | `scripts/axioms.lean` printed the axioms; nothing failed on a bad one | Resolved | 2026-12-13 | `#audit` fails `make proofs` on any axiom outside the three standard ones |
| F3 | The proofs compile and the axiom audit passes | Resolved | 2026-12-06 | None |
| F4 | In the C, repeats of one later packet counted toward the loss timeout | Resolved | 2026-12-13 | `rx_window_insert` counts only newly inserted packets; `test_repeats_do_not_time_out` |
| F5 | The firmware-speed figures were the in-house build's, no longer the default | Resolved | 2026-12-13 | Each figure names its build; `bench_guard.c` words its remark by the build.  Overview slides 19 and 21 labeled 2026-12-14; the talk unchanged (D9) |
| F6 | `ref_python/README.md` said a leaked PSK lets an active attacker intercept | Resolved | 2026-12-13 | Both threat-table cells now say what PROTOCOL-edge.md 5.6 says |
| F7 | Under the default backend two threads share the RFC code's `addTemp` | Documented; `check-shared` test added | 2026-12-13 | Vendored code unchanged ("documentation only for now").  Still available: make it a local and record it in the third-party README |
| F8 | `edge/tests/test_modes.c` crashed on Linux (`strdup` undeclared under `-std=c11`); gcc 14 would not compile it | Resolved | 2026-12-13 | The test includes `main.c` before its other headers |
| F9 | On Linux the default build called `syscall` undeclared in the vendored Kyber `randombytes.c`: a warning with gcc 11.4, an error from gcc 14 | Resolved | 2026-12-13 | `-D_DEFAULT_SOURCE` on the two compile lines for vendored code |
| Q1 to Q5 | Settled questions | No finding | 2026-12-06 | See [Open questions](#open-questions-not-findings) |
| G-a | Restore did not bound the offset by the present policy | Resolved | 2026-12-13 | `restore()` refuses a record outside the present sealed window; `test_restore_stays_in_window`; PROTOCOL-guard.md 6.2 and 7.  A policy with an unseal window and no sealed window now restores nothing |
| G-b | `gov_tick`'s 32-bit sum could wrap for a cap near 2^32 | Resolved | 2026-12-13 | Sum taken in 64 bits; `test_refill_does_not_wrap` |
| G-c | HELLOs are unauthenticated | Dropped: documented | 2026-12-06 | PROTOCOL-guard.md 4.1 and 10 say so |
| G-d | `dp_pop_tlp` left its buffer unwiped on two paths | Resolved | 2026-12-13 | Wiped on the wait path and after the loop (by reading) |
| G-e | SEAL_KEY could be written twice in one run | Resolved | 2026-12-13 | `csr_seal_key_write` returns false and changes nothing while a seal root is held; `test_seal_key_once`; REGISTERS.md and PROTOCOL-guard.md 6.2 |
| G-f | softguard counted a refused TLP once per loop pass | Resolved | 2026-12-13 | Offered once while the link is down, then waits (by reading; no test) |
| G-g | The policy report travels under `K0` | Documented | 2026-12-13 | PROTOCOL-guard.md 8 and 10; protocol unchanged.  Later: send POLICY again under era keys and enable data on that copy |
| G-h | How a run's end shows on the plain hops was not specified | Resolved | 2026-12-13 | PROTOCOL-guard.md 4.5 states the requirement and its mirror; 8 and 10 refer to it.  Later, if wanted: a "run ended" output in the register map |
| G-i | 5.5 rule 4 said the key limit and the `K0` rule hold "when firmware hangs or errs" | Resolved | 2026-12-13 | Now "when firmware hangs", and why not when it errs.  Later, if wanted: refuse a slot write equal to the key in use; take only a run's first key as `K0` |
| D1 | 96 % in section 5.3 against 97 % in section 8 of PROTOCOL-guard.md | Resolved | 2026-12-13 | Section 8 gives no percentage and points to 5.3 |
| D2 | REGISTERS.md: no counter "counts anything about the contents of a DATA cell beyond its length" | Resolved | 2026-12-13 | Sentence now says what the counters count |
| D3 | The firmware timings quoted are not among the saved outputs | Resolved | 2026-12-14 | Covered by F5 |
| D4 | The README's line on `data/` left out the change of backend | Resolved | 2026-12-14 | `data/` line says its timings are the in-house code's |
| D5 | Overview slides' threat tables are a dated snapshot (24 and 30 scenarios) | Resolved | 2026-12-14 | `ref_python/README.md` says the counts are a snapshot of 2026-11-20 (now edge 29, guard 31); talk untouched |
| D6 | `edge/README.md`: forward rate "can be raised well above its preset" | Resolved | 2026-12-13 | Now "can be set higher", pointing to PROTOCOL-edge.md 3.1 |
| D7 | Talk, slide 37: "Live, on two hosts" | Left as is | 2026-12-14 | Talk kept as the record of what was presented.  Suggested: "on one host, over loopback" |
| D8 | Talk, slide 36: 12 % random loss, "no block lost" | Left as is | 2026-12-14 | Suggested: add that loss is kept within the repair budget |
| D9 | Talk: counts and lists behind the repository | Left as is | 2026-12-14 | Suggested: bring up to date (108 edge theorems since F1) |
| D10 | Talk, B2: a backward floor of 125 | Left as is | 2026-12-14 | Suggested: 130, with 120 among the computed edges |
| D11 | Talk, slides 9 and 13: two timing claims past their evidence | Left as is | 2026-12-14 | Suggested: word them to what the test and the sweep show |
| D12 | The gallery was one recording behind the traces | Resolved | 2026-12-14 | Text regenerated with `make_gallery.py --no-shots`; screenshots still of 2026-12-02 (no Chrome).  Retake when convenient |
| P1 | The era secret binds no transcript (both links) | Resolved | 2026-12-13 | Listed under "Open" in PROTOCOL-edge.md 8 with the one-line fix |
| P2 | "Recovery after compromise: ... the next era" was optimistic | Resolved | 2026-12-13 | "Within three eras", in PROTOCOL-edge.md 5.6 and `ref_python/README.md` |
| P3 | Loss timeout counted in packets, repeats included, in the C | Resolved with F4 | 2026-12-13 | An attacker without keys can inject only repeats |
| P4 | Resetting the high-water file after a rollback lets recorded runs back in | Resolved | 2026-12-13 | PROTOCOL-edge.md 5.1 and `ref_python/README.md` limit 12 give the remedy that opens nothing.  Later, if wanted: an option that does it |
| P5 | Era keys are kept longer than they can be used | Resolved | 2026-12-13 | Listed under "Open" in PROTOCOL-edge.md 8 |
| P6 | A holder of one end's keys can have the last blocks delivered again (C) | Resolved | 2026-12-13 | In PROTOCOL-edge.md 5.6; `test_reset_redelivers_complete_block` and the "Replaying the window-reset blocks" scenario (a documented GAP) |
| P7 | Three documents said a key thief "reads nothing" / fails against the other end | Resolved | 2026-12-13 | PROTOCOL-edge.md 5.6 and 7 and `ref_python/README.md` state the asymmetry.  Overview slide 20 still to do (as of 2026-12-13) |
| T1 | `poly1305.c` line 51: "the top two bits" | Resolved | 2026-12-14 | "the top four bits" |
| T2 | `x25519.c`, `carry()`: comment on non-negative limbs | Resolved | 2026-12-14 | Comment says the code relies on an arithmetic right shift of a negative `int64_t` |
| T3 | `core/primitives/README.md`: "Secrets are zeroed" named temporaries that were not | Resolved | 2026-12-14 | `pack()` wipes `t` and `m`; README says scalar locals are not wiped |
| T4 | `schedule.c`'s comment said a repeat of the held `EK` refreshes it; PROTOCOL-edge.md says repeats do not | Resolved | 2026-12-14 | SPEC was right for what runs; 4.1 adds the dropped-and-completed-again case; comments in `schedule.h`, `era.h`.  (A 2026-12-13 change to 4.1 was wrong and reverted) |
| T5 | `session.h`, header comment | Resolved | 2026-12-14 | "decoys before a peer key" (other half fixed in `8f14141`) |
| T6 | `keygen.h`: `snprintf` not checked for truncation | Resolved | 2026-12-14 | `keygen_create` refuses a truncated path ("path too long") |
| T7 | `edge/README.md` gave the order sync, sync, rename | Resolved | 2026-12-13 | File sync, rename, directory sync |
| T8 | `link_tests.py` line 625: "(documented gap)" on a scenario that passes | Resolved | 2026-12-14 | Words dropped |
| T9 | Overview slides: `ref/` on slide 10; "about 1 Mbit/s" on slides 3 and 6 | Resolved | 2026-12-14 | `ref_python/`; forward floor 1.2 Mbit/s of goodput (1.8 on the wire) |
| T10 | Gallery, edge scenario 4: "Nothing changes the receiver's state until a packet authenticates" | Resolved | 2026-12-14 | Now: it changes nothing but counters |
| T11 | `KeySchedule.senderKey`'s docstring was behind `begin_era` | Resolved | 2026-12-14 | Gives `begin_era`'s second condition (the era's `CT` went out in full) |
| T12 | gcc 11.4 warned three times that `hmacResult` accesses 64 bytes in a region of 32 (no overflow) | Resolved | 2026-12-13 | Helper `hmac_finish` hands it a 64-byte buffer, copies 32 out, wipes it |
| T13 | gcc 11.4 `-Wenum-compare` in `guard/model/policy.c` line 30 | Resolved | 2026-12-13 | Both sides cast to `int` |
| V1 | `adopt_run` could lower the receiver's high-water mark | Resolved | 2026-12-15 | Mark only ever raised; `test_adoption_keeps_high_water` |
| V2 | Counter and high-water files read through links, accepted if others could write them | Resolved | 2026-12-15 | `O_NOFOLLOW` + `fstat` check, else `EPERM`; two tests in `test_persist.c`.  The edge program now refuses to start with such a file |
| V3 | A failed directory flush after the rename was ignored | Resolved | 2026-12-15 | `EIO` is a write failure; not tested |
| V4 | softguard `--tlp-out`: an existing file kept its mode; a hard link redirected the plaintext | Resolved | 2026-12-15 | `open_tlp_out`: own file, one link, 0600, emptied |
| V5 | softguard kept taking TLPs after a failed `--tlp-out` write | Resolved | 2026-12-15 | Leaves both loops at the first failure; waits out `EAGAIN` with `poll` |
| V6 | `cdslink`: SIGHUP and SIGQUIT (and early signals) skipped `peer_stop` | Resolved | 2026-12-15 | Four stop signals blocked during thread start, handled after |
| V7 | `cdslink` could leave a core file holding keys | Resolved | 2026-12-15 | `RLIMIT_CORE` 0; `PR_SET_DUMPABLE` 0 on Linux.  Later, if wanted: `mlock` the whole peer on macOS |
| V8 | `ref_python` `write_hex(secret=True)` kept an existing file's mode | Resolved | 2026-12-15 | `O_NOFOLLOW`, owner and link check, `fchmod`.  Or delete `write_hex` and `read_hex` (unused) |
| V9 | `ref_python` drew trial gaps from `random.Random` (Mersenne Twister) | Resolved | 2026-12-15 | `random.SystemRandom()` |
| V10 | `timing_channel/server.py` read control lines of any length | Resolved | 2026-12-15 | 64 Ki-character limit; default `--host 0.0.0.0` kept (needed by the README's namespace runs) |
| V11 | ChaCha20's 32-bit block counter wraps unchecked; the two backends differ when it does | Not changed | 2026-12-15 | The one exposed caller (`receiver.c` `trial_draw`) needs about 2^37 draws.  Document the limit in `chacha20.h` |
| V12 | softguard accepts the first TCP connection and closes the listener | Not changed | 2026-12-15 | Denial of service only, like G-c.  Document next to G-c, or keep accepting |
| V13 | softguard's `sscanf("%2x")` and `strtoull` accept a sign or leading space | Not changed | 2026-12-15 | Operator's own arguments; later checks catch dangerous values.  Accept digits only |

The two `make link` failures (see [What was checked](#what-was-checked)) are not findings.  A check that the
relay forwarded every packet it was given would let `test_unknown_run_costs_no_more_than_a_bad_tag` tell a
slow host from a silenced link.

## How to resume

1. [Current status](#current-status) gives where each item stands; [Findings](#findings),
   [Vulnerability review](#vulnerability-review-2026-12-15) and [Open questions](#open-questions-not-findings)
   say where the evidence is.
2. [What was checked](#what-was-checked) lists what was read in full, in part, and not at all, and the test
   runs with their commands.  Every model-against-C comparison of the original checklist was done.
3. Test logs of the original review were in the session scratchpad
   (`/private/tmp/claude-504/s/745037817712/scratchpad/`, which a reboot may clear).  Since 2026-12-15,
   `make tests` keeps each target's output in `test-logs/` and `make test-summary` prints the last report.

## Findings

### F1. `stale_traffic_wipes_keys` states a bound the C does not meet (Low/Medium; confirmed by reading)

**Resolved 2026-12-13.**
- **Where.**  `formal/README.md` line 131 and finding 11 (line 294); `Replay.lean` lines 1080-1081 ("while no
  packet is fresh, every `T + 1` datagrams wipe the keys at least once") and 1055-1056.  C:
  `edge/src/receiver.c` `check_stall_by_count`.
- **Problem.**  The C's count alarm wipes only when `fresh_seen <= stall_seen`.  `fresh_seen` is set by any
  new packet (under `K0` or an era key); `stall_seen` restarts only on a new packet under an era key, on
  adoption, or on an alarm.  If the last fresh packet opened under `K0` (a key row) at `stall_seen + j`,
  `1 <= j <= T`, the first alarm does not wipe and the second does: up to `2T + 1` datagrams (forward: 11,881
  instead of 5,941).  The silence alarm still wipes within `S` ticks (`junk_cannot_silence`).  The SPEC
  (4.2 step 6, 5.6) was right; only `formal/README.md` and the docstring were wrong.
- **Fix (the user chose to change the model).**  `Replay.lean` tells `Kind.fresh` from `Kind.freshK0` and
  keeps `fresh_seen` as `Clocks.fresh`.  `stale_traffic_wipes_keys` now proves `n` datagrams wipe at least
  `n / (T + 1) - 1` times, so `2 (T + 1)` always do; `fresh_k0_spares_one_alarm` shows the gap.  Main
  theorems now 153 (108 edge); README and `docs/BUILDING.md` say so.  Built and audited with Lean 4.36.0 in
  a Linux VM.  The alarm by era is still not modeled (argued, not proved, not to fire while nothing is fresh).

### F2. "`scripts/axioms.lean` checks all of this" overstates (Low; confirmed)

**Resolved 2026-12-13.**
- **Problem.**  `formal/README.md` said the script checks that no theorem uses `sorry` or a non-standard
  axiom.  It was 152 `#print axioms` lines: it printed, and `make proofs` exited 0 either way.  A grep found
  no `sorry`, `axiom`, `native_decide`, `unsafe`, `partial`, `implemented_by`, `opaque` or `set_option` in
  `formal/`, and the 2026-12-06 report was clean, so nothing bad was present.
- **Fix.**  `#audit t` prints the axioms of `t` and is an error for any outside `propext`,
  `Classical.choice`, `Quot.sound`; tried with a `sorry`, a declared axiom and `native_decide` (each fails).
  README, Makefile help and `docs/BUILDING.md` updated.  That parameter tables use no axiom at all is still
  checked only by reading the report.

### F3. RESOLVED (2026-12-06): the proofs compile and the axiom audit passes

- Was a limit of the review (no Lean here).  With the user's approval, elan and Lean 4.36.0 (the version in
  `formal/lean-toolchain`) were installed.  `lake build`: "Build completed successfully (36 jobs)", all 16
  files, no warning.  The audit printed 152 theorems (107 edge + 45 guard), each depending on nothing outside
  `propext`, `Classical.choice`, `Quot.sound`.  "Parameter tables use no standard axioms" and "about ten
  seconds" both hold.
- Re-run 2026-12-13 in a Linux VM: same result (39 theorems with no axiom); after the F1 and F2 fixes,
  clean on 153 theorems (108 edge, 45 guard).

### F4. Replayed packets count toward the loss timeout of the block being waited for (Low; confirmed by reading and by a test)

**Resolved 2026-12-13 (closes P3).**
- **Where.**  `edge/src/block.c` `rx_window_insert` lines 144-146: `later_packets++` for a packet of a later
  block, before the check that returns `RX_REPEATED`; `rx_window_next` gives the head block up at
  `LOSS_TIMEOUT_BLOCKS * m`.  `receiver.c` (lines 528, 539) does not filter repeats.
- **Problem.**  `2m` copies of one received packet (24 or 44 datagrams) make the receiver give up a head
  block whose own packets are only late.  The `constants.h` comment denied a difference from the Python,
  which times the give-up on a clock (`secure_link.py` line 1173).  Adds little: an on-path attacker can drop
  anyway.  Shown by a scratch program (forward preset, m = 22, k = 16): 43 copies give `RX_NOTHING`; 44 give
  `RX_LOST`, and block 0's k-th symbol then comes back `RX_LATE`.
- **Fix.**  Count a later packet only once inserted; comments in `block.c`, `block.h`, `constants.h`,
  PROTOCOL-edge.md 7 and `edge/tests/README.md`.  `test_repeats_do_not_time_out` (132 copies leave the block
  awaited; 44 new later packets still give it up).  Linux VM: `test_block` 17 of 17, 28 threat scenarios,
  edge traces byte for byte.  `make link` not run.

### F5. The firmware-speed figures describe a build that is no longer the default (Low/Medium; confirmed by running)

**Resolved 2026-12-13 (Overview slides 2026-12-14).**
- **Where.**  `SPEC/PROTOCOL-guard.md` 4.3 ("6.1 to 6.6 ms on an Apple M3 Pro ... 15 to 19 ms on a 2.1 GHz
  Xeon ... therefore needs optimized code or an ML-KEM engine"); `guard/README.md`; `guard/tests/bench_guard.c`
  line 215 ("the in-house code is slow"); `edge/tests/README.md`; the slides.
- **Problem.**  Since `f848618` (2026-12-03) the default build (`BACKEND=lib`) takes X25519 from Monocypher.
  On an Apple M4 (`--quick`) one era's exchange took 1.49 ms (default) against 10.26 ms (`BACKEND=src`), and
  `data/.../guard-bench.txt` (6.53 ms) is the in-house code's.  The figures were about seven times off for
  what a reader builds, and "therefore needs" no longer followed.
- **Fix.**  Re-measured on an Apple-silicon MacBook Air in a Linux VM (gcc 11.4): guard exchange 1.10 ms
  default vs 9.41 ms `BACKEND=src`; edge 0.69 vs 8.40 ms; `bench_link` quantum-safe about 686 µs vs 8.4 ms,
  classical about 445 µs vs 6.5 ms.  Each figure now names its build, machine and date, and the docs say a
  target core must be measured.  `bench_guard.c` prints "in-house code is slow" only for that build, and the
  time for a core ten times slower (11.0 ms and 94 ms, against 15.6).  Overview slides 19 and 21 say
  "in-house build"; the talk (B6, B9, B12) is unchanged.

### F6. `ref_python/README.md` says a leaked PSK lets an active attacker intercept; it does not (Low/Medium; confirmed against the SPEC, the code and the threat suite)

**Resolved 2026-12-13.**
- **Problem.**  The "Authentication" row, column "If the PSK leaks (both shares)", said "an *active* attacker
  on the path can intercept from then on".  Contradicted by the same README, by PROTOCOL-edge.md 5.6, by the
  derivation (`root` is HKDF over `psk ‖ static_secret`, which needs an identity key) and by the scenario
  "Stealing the pre-shared key (impersonate)", which passes in both implementations.  The row below (the
  identity binding) was also dated.
- **Fix.**  Both cells rewritten: the PSK alone gives nothing; with one end's key file as well, an active
  attacker can do what that end could; the identity terms are `es` and `se`, with `kem_es` and `kem_se` in
  quantum-safe mode.

### F7. The default backend's SHA-256 keeps a file-scope scratch variable that two threads of `cdslink` use at once (Low; by reading; the binary built here is not affected)

**Documented and guarded by a build check 2026-12-13; vendored code unchanged at the user's choice.**
- **Where.**  `core/primitives/third_party/rfc6234/sha224-256.c` line 67, `static uint32_t addTemp;`, used by
  `SHA224_256AddLength` (line 242).  The engine derives era keys with HKDF while the receive thread calls
  `run_keys_derive` (`edge/src/receiver.c` line 468) for each trial, which an injector can cause at will.
- **Problem.**  A data race: a clobbered `addTemp` can give a wrong digest, so a failed trial or an era key
  the ends do not share (the stall alarm recovers); no secret is exposed.  At `-O2` the variable is optimized
  away (no `addTemp` symbol in any build here); gcc 11.4 keeps it at `-O0` and `-Og`, and at `-O0` a two-thread
  run gave 5,449, 8,106 and 5,053 wrong digests of about 2 million.  It contradicts `edge/README.md` ("nothing
  else crosses between them").  `BACKEND=src` and the guard are not affected.
- **Done.**  `edge/README.md` and a new section of the third-party README ("A shared variable in the RFC's SHA
  code") say so.  `check-shared` in `core/primitives/Makefile`, a prerequisite of `test`, fails if the RFC SHA
  objects have an `addTemp` symbol or `nm` cannot see them; checked both ways in a Linux scratch copy.
- **Still available.**  Make the variable a local (as Qt's copy does) and record it in the third-party README.
  Also considered: `_Thread_local`, the in-house SHA-256 in the default build, another library (BearSSL, HACL*).

### F8. `test_modes` crashes on Linux (Low; found and confirmed by running, 2026-12-13)

**Resolved 2026-12-13.**
- **Problem.**  On Ubuntu (gcc 11.4, glibc) `test_modes` and `test_modes_on` segfault.  `test_modes.c`
  included system headers before `main.c`, whose `_GNU_SOURCE` came too late; `-pthread` gives
  `_POSIX_C_SOURCE=199506L`, which lacks `strdup`, so its pointer was cut to 32 bits.  macOS is not affected.
  `make unit` and `make test` ran on and exited 1; gcc 14 would refuse to compile it.
- **Fix (option b of three tried).**  `test_modes.c` includes `main.c` first, with a comment.  Linux: the
  three `test_modes` programs pass 5 of 5, all eleven edge unit programs pass, no warning.  Not run on the Mac.

### F9. On Linux the default build calls `syscall` undeclared in the vendored Kyber `randombytes.c`: a warning with gcc 11.4, an error from gcc 14 (Low; found by building, 2026-12-13; not built with gcc 14)

**Resolved 2026-12-13.**
- **Problem.**  `core/primitives/Makefile` builds vendored code with `-std=c11` (`VENDOR_CFLAGS`, line 76;
  line 210).  `third_party/kyber/randombytes.c` defines `_GNU_SOURCE` (line 13) after its includes, so line 46
  calls `syscall` undeclared.  Never reached (`libprims.c` calls only the `_derand` entry points, lines 380 and
  386), but gcc 14 would fail the default build.  macOS is not affected.
- **Fix.**  `-D_DEFAULT_SOURCE` on both vendored compile lines; no vendored file changed.  Linux: primitives
  224 of 224, every vendored `.c` compiles with gcc 14's errors switched on, edge and guard suites pass.

## Vulnerability review (2026-12-15)

Scope: memory safety, state changed before authentication, nonce reuse, secret handling, files, signals and
sockets.  Three review agents (edge link and `core/src`; the guard; primitives, adapters and Python), then each
candidate read again and checked by running.  **No High or Medium issue.**  Wire lengths, offsets and indexes
are bounded before use; tags are compared in constant time before any decryption; a forged packet changes only
counters and nothing is allocated per packet; ML-KEM decapsulation checks the key as FIPS 203 requires and
rejects implicitly in constant time.  V11 to V13 are in the status table only.

### V1. A new run could lower the high-water mark (Low; shown by a test)

**Resolved 2026-12-15.**  `edge/src/receiver.c` `adopt_run` stored `high = counter` after `flush_window` and
`drain` had raised it to `(block + 1) * m - 1`, so the mark could fall by up to m - 1 and spent counters become
eligible for a trial again.  Only without `--counter-file`, and an old packet would still need to authenticate
under its run's `K0`.  `test_adoption_keeps_high_water` (`test_receiver.c`) failed before.  Fix: store only a
higher counter.

### V2. The counter files were read through links and accepted if others could write them (Low; shown by two tests)

**Resolved 2026-12-15.**  `edge/src/persist.c` `persist_read_u64` used a plain `open` (writes were already
sound).  A local user who can write the file or its directory could lower the mark (the P4 class) or push the
counter near 2^64 (no start); not nonce reuse.  `test_read_refuses_link` and
`test_read_refuses_writable_by_others` failed before.  Fix: `O_NOFOLLOW`, then `fstat`: a regular file of the
effective user, no group or other write bit, else `EPERM` (readable by others is allowed); `persist.h` says so.

### V3. A failed directory flush was ignored (Low; by reading, not shown)

**Resolved 2026-12-15.**  `persist_write_u64` ended with `(void)sync_directory(path)`, and `peer.c` then
publishes `counter_limit`.  After a power loss the next run would wait behind the peer's mark (about 35 minutes
at 2,000 packets a second); no counter reuse.  Fix: `EIO` is a write failure; other errors stay ignored
(filesystems that cannot flush a directory).  Not run: no I/O error could be produced.

### V4. softguard's `--tlp-out` could leave plaintext readable by others, or write it into another file (Low; shown)

**Resolved 2026-12-15.**  `guard/softguard/main.c` opened with `O_TRUNC | O_NOFOLLOW, 0600`: an existing 0666
file stayed 0666, and a hard link emptied another file.  Fix: `open_tlp_out` takes an existing regular file only
if it is the user's with one link, then sets 0600 and empties it; pipes and character devices as before.

### V5. softguard kept draining after a failed write (Low; shown)

**Resolved 2026-12-15.**  In the local-output loop, `break` left only the inner `for`, so more TLPs were taken
and their credit returned (4 "Broken pipe" errors for one failure, 1 after the fix); `EAGAIN` was fatal.  Fix:
a flag leaves the outer loop; `EAGAIN`/`EWOULDBLOCK` wait with `poll(POLLOUT)`.

### V6. Some signals ended `cdslink` without `peer_stop` (Low; shown)

**Resolved 2026-12-15.**  `edge/main.c` handled only SIGINT and SIGTERM, installed after `peer_start`; SIGHUP
and SIGQUIT killed it with no final high-water write and no wiping.  Shown with two live peers (the mark came
back after SIGTERM, not SIGHUP).  Fix: the four stop signals are blocked with `pthread_sigmask` before
`peer_start`, handlers installed, then unblocked once the input thread has started.

### V7. Keys could reach a core file (Low; hardening, not shown)

**Resolved 2026-12-15.**  `edge/main.c` sets `RLIMIT_CORE` 0 and, on Linux, `PR_SET_DUMPABLE` 0.  On macOS
only the transmit side and the snapshot box are `mlock`ed; the rest of the peer can be swapped.

### V8 to V10. The Python (Low; V8 and V10 shown, V9 by reading)

**Resolved 2026-12-15.**
- **V8.**  `ref_python/secure_link.py` `write_hex(..., secret=True)` kept an existing 0644 file's mode.  Now
  `O_NOFOLLOW`, owner and link check, `fchmod`, `ftruncate`.  Nothing calls `write_hex`.
- **V9.**  Trial gaps (PROTOCOL-edge.md 5.3 relies on their being unforeseeable) came from
  `random.Random(os.urandom(32))`, whose state follows from 624 outputs.  Now `random.SystemRandom()`; the 141
  unit tests still pass.
- **V10.**  `timing_channel/server.py` buffered 20 MB with no newline.  Now `readline(MAX_CONTROL_LINE)`
  (65,536); a longer line is refused once and the connection closed.

## Guard code observations (G-a to G-f)

Found by reading the guard against its models (2026-12-05/06); fixed 2026-12-13 (see the status table), with
three new tests in `test_governor.c` (19), each failing with its fix removed.
- **G-a.**  `governor.c` `restore()` checked only alignment, length and wrap, so a genuine record sealed under a
  policy with a larger window landed beyond the present `sealed_bytes`, bypassing the allow-list (6.4).
  Confirmed by running (a record at 0xC000 restored under an 8-page window).
- **G-b (trivial).**  `gov_tick` added `tokens + refill` in 32 bits; fails safe (burst capped at 786,420).
- **G-c (dropped: documented).**  A forged HELLO ends a run; PROTOCOL-guard.md 4.1 and 10 say so.
- **G-d (trivial).**  `dp_pop_tlp` left its local TLP buffer unwiped on the drop and wait paths.
- **G-e.**  `csr.c` `csr_seal_key_write` always reset `seal_sequence`; a second write of one root would reuse
  an AES-GCM nonce.  `fw.c` writes once a run, so this needed a firmware fault.
- **G-f (trivial, softguard only).**  While the link was down `tlps_refused_in` counted loop passes, not TLPs.

## Open questions (not findings)

All settled with no finding; recorded so they are not raised again without checking.
- **Q1.**  `receiver.c` `drain_keys` stores a handed-over key in slot `era % KEEP_ERAS` without an age check.
  An old key arrives only if the engine was held up for eras, and the next authenticated packet retires it; a
  late key can overwrite a newer one in the same slot (that era counts `not_ready`): robustness only.
- **Q2.**  Sealed-record nonces (salt ‖ sequence under a per-run seal root) and lane `position` never repeat
  under one key; matches `Guard.Nonce.records_nodup` and `SenderNoncesFresh`.  The caveat (SEAL_KEY writable
  twice) became G-e, now fixed.
- **Q3.**  `fw.c` `prepare_era` never replaces a confirmed pending key; READY is matched by key number.
  Matches `KeySwitch.Step.offer`.
- **Q4.**  No path lets the accelerator's own TLPs end a run (`tlp_parse` and `unpack` share
  `tlp_total_bytes`; non-TLP input stops softguard reading; a full queue is back-pressure), so
  `Governor.Step.restart` charging nothing is sound.  By reading only.
- **Q5.**  The guard uses `core/src/exchange.c` in mode `pq1024` with version-10 labels: the same six terms in
  the same order as `Symbolic.lean`.

## Protocol design review

Asked for by the user at 23:02 on 2026-12-05: whether the protocols themselves have weaknesses, not whether
documents and code agree.

### Edge link, version 9

**Result.**  No way found for an attacker lacking the PSK, or lacking both key files, to read, alter, inject or
replay application data; such an attacker can deny service where the SPEC says.  The weaknesses are on the
accepted side (a holder of one end's long-term keys), plus P4, P5 and wording (P2, P7).

Sound as far as reading goes:
- **Nonces.**  The 64-bit counter under keys tied to the random `run_id`: a rolled-back counter file gives a
  lock-out, not nonce reuse.
- **Era exchange.**  A thief of one end's keys can pose as that end, not as the other, and cannot read passively.
- **Reflection.**  Refused by `own_run`, by packet size and by refusing two channels of one size.  The edge
  suite has no reflection scenario (the guard's does).
- **Run adoption under a flood.**  A genuine key row is tried once in 1.5 m blocks whatever the flood (33
  forward blocks, 0.36 s), as 5.3 says.
- **Replays, the high-water mark, positions, downgrade.**  As 5.1 says; the counter fixes a packet's row, block,
  era and run; the mode is configured, not negotiated.
- **No oracle.**  What an end receives never changes when, how often or how much it sends (5.5).
- **Forward secrecy.**  "About four seconds" follows from `KEEP_ERAS` = 4 and `KEEP_DK` = 3; delay cannot
  stretch it.  The arithmetic of 4.1 (243 / 274 / 366 and 376 / 463 / 869; spares 0.027 s, 0.033 s) is right.

Notes (all Low):
- **P1.  The era secret does not bind the exchange's transcript.**  `EK`, `CT`, the era numbers and the run are
  not hashed in; X25519 secrets do not bind their inputs.  Only a holder of one end's keys can alter them, for a
  denial of service.  Hashing them into `era_secret` is one line each side.
- **P2.  "The next era" after a compromise was optimistic.**  The intruder holds the `EK` secret the sender is
  about to answer, so the next era is still exposed.  The suites show two to three eras (`s_break_in`: "3 eras
  later"; the guard's "the last 2.64 eras after the copy").  The talk's slide 10 says "within three eras".
- **P3.**  F4 at the protocol level: an injector who cannot drop could make the C give up a slow block.
- **P4.  Resetting the high-water file after a rollback lets every recorded run back in.**  `K0` depends only on
  the run id and long-term secrets (`receiver.c` lines 454, 468), so one recorded packet above the lowered mark
  re-adopts the old run and locks out the genuine one.  Shown by `p4_test.c`: one replayed packet re-adopted run
  A and B's next 9,900 packets were refused; no data delivered twice.  Remedy: raise the sender's counter file
  above the mark (or replace the keys).
- **P5.  Era keys are kept longer than they can be used.**  A key is dead once the 8-block window leaves its era
  (`receiver.c` line 478); wiping it then would cut "about four seconds" to one or two.
- **P6.  A holder of one end's keys can have the last 8 blocks delivered again (C).**  Adopting a made-up run
  and then the genuine run again resets the window `REORDER_WINDOW` blocks back (`block.c` line 93); same-run
  packets are checked against the window only, and the era key is rebuilt from the carousel.  Shown end to
  end: 8 blocks (116,760 bytes) delivered a second time.  `Replay.data_nodup` does not exclude it (its attacker
  holds no key).
- **P7.  Which end a key thief can fool.**  A thief of A's keys cannot fool A, but toward B can do all A can,
  and reads what B sends to A.  Section 7, `ref_python/README.md` line 532 and 5.6 ("reads nothing") said
  otherwise; Overview slide 20 leaves out injected chosen data.

### Guard, version 10

**Result.**  The tunnel's cryptography and the governor's accounting hold up as designed; G-a and G-e are
protocol matters too.

Sound as far as reading goes:
- **HELLO.**  Each guard's fresh nonce is half of every run id (`fw.c` lines 99, 110-111, 208-218), so no forged
  or replayed HELLO makes a key recur; reflection is refused by role and direction.  Denial of service only.
- **Hand-over.**  Every interleaving of `CT`, READY and the era boundary checked: the sender never arms a key the
  receiver's next slot does not hold.
- **AES-GCM limits.**  The 2.5 table recomputed; position never restarts in a run; one failed tag ends an
  established run.
- **Governor.**  932 bytes an interval, five intervals and 78 ms for the largest TLP; nothing the accelerator
  controls reaches the host outside the bucket.
- **Stolen key files.**  The host guard's file gives the host's view only; governor and storage key are at the
  accelerator guard.

Notes:
- **G-h (Low to Medium for hardware).**  4.5 and 8 claim a run's end looks like a link that went down and came
  back, but nothing required the guard to tell its local side; an interposer could then remove chosen TLPs for
  one altered cell and one alarm.  A guard must take its hop down or raise an error when a run ends; and the
  mirror rule for the accelerator's own hop was unsaid.
- **G-g (Low).**  POLICY is the run's first control message, under `K0` (`fw.c` lines 185-189, 259-271), so a
  `K0` holder can rewrite it during bring-up.  Re-sending it under era keys would bind it to the identity key.
- **G-i (wording).**  The datapath knows a key is `K0` only from firmware's label (`csr_slot_write`'s `era_key`),
  so the rule does not hold when firmware errs; section 8 words it rightly.
- As P1, the era secret binds no transcript or key number; a `K0` holder at bring-up gains only a failed run.

## What was checked

| Area | How checked | Result |
|---|---|---|
| Lean (all 16 files under `formal/CdsLink/`) | Read in full; built and audited (F3) | No logical error; every `Params.lean` and `Guard/Params.lean` figure recomputed right; README matches the statements except F1; F2 |
| Names cited in `formal/README.md` | 153 names searched | All exist |
| Edge C against the models (`Counter`, `Window`, `KeySchedule`, `rowContent`, `eraBlocksAt`, `Symbolic`, receiver rules) | Read all of `edge/src`, `edge/main.c`, `core/src` | Consistent except F4; T11 (`senderKey` docstring); `dh_or_fail` rejects an all-zero result in constant time |
| Guard C against the models (`Nonce`, `Tunnel`, `KeySwitch`, `Governor`, `Inbound`) | Read `guard/fw`, `guard/model`, softguard | Consistent; G-a to G-f; Q2 to Q4 |
| Memory safety (`keyframe.c`, `wire.c`, `stream.c`, `ring.h`, snapshot box) | Reading | No fault |
| Primitives (`core/primitives/src`, `bytes.h`, `libprims.c`, `shims.c`) | Line by line against FIPS 197, SP 800-38D, FIPS 203, RFC 8439, TweetNaCl, poly1305-donna; KATs and crosscheck | No functional error; T1 to T3; F7 from the adapters; the AES S-box is not constant time (README says so) |
| Remaining headers, platform files, `tools/guard_keygen.c` | Read in full | No functional error; T4 to T6 |
| `SPEC/PROTOCOL-guard.md`, `SPEC/REGISTERS.md` | Every layout, label, limit and figure against the code | Correct; D1 to D3 |
| `SPEC/PROTOCOL-edge.md` | Every figure recomputed; names checked | Correct; right about F1; section 7 affected by F4 |
| `guard/README.md`, `docs/BUILDING.md`, top `README.md` figures | Counts and arithmetic against Makefiles and runs | Correct; measured benchmark figures are a past run, not reproduced |
| `core/primitives`, `edge`, `edge/tests`, `ref_python` READMEs | Counts and figures recomputed | Correct; F5, F6, D4, T7, T8 |
| `core/README.md`, third-party README, `timing_channel/README.md` | Against code | Correct; that vendored files equal upstream is not checkable offline |
| `demos/README.md`, `docs/Overview.pptx` (28 slides) | Figures recomputed | Correct; D5, D6, T9, F5 (slides 19, 21), P7 (slide 20) |
| SL5 conference talk (37 slides) | Figure by figure | Shows the repository of about 2026-12-02 ("93 theorems" at `457a911`); D7 to D11; F5 on B6, B9, B12 |
| Demo gallery | Read and regenerated | D12, T10; G-h applies to guard scenario 1 |
| Protocols as designs | Both SPECs read again in full | See [Protocol design review](#protocol-design-review) |
| Code for vulnerabilities (2026-12-15) | Three agents, then re-read and run | V1 to V13 |

Read in part: `data/` (where cited); `edge/tests/test_threats.c`, `test_link.c`, `ref_python/link_tests.py`.
Not read: the vendored libraries (apart from F7's lines); other test sources; the Python apart from cited lines;
the demo pages' JavaScript and `demos/shared/KIT.md` (read for wording on 2026-12-13, not checked against
`demo.js`); the recordings (validated and re-made, not read).

**Test runs.**
- **2026-12-05/06** (C suites in a `git archive HEAD` scratch copy; macOS arm64, Apple clang 21): `make unit`,
  `asan`, `srctest`, `crosscheck`, `tsan` exit 0 with no report; `make threats` 28 scenarios and
  `make guard-threats` 31, no failure or gap; `make guard-bench` both backends (F5); `make longtest` 14 of 14;
  `make demo-check` valid; `make demo-data` at HEAD reproduces all 23 trace files; timing self-test passes;
  the F4 and P4 scratch programs (F4, P4); `make proofs` (F3); `make interop` 4 of 4; `unit_tests.py` 141 OK
  (1 skipped, the deprecated classical mode); `secure_link.py` smoke test intact; `make guard-demo` passes
  (300 TLPs byte for byte; 40 sealed records re-opened by the Python reference).
- **`make link`** 10 of 12, then 11 of 12: harness, not link.  `test_unknown_run_costs_no_more_than_a_bad_tag`'s
  single relay thread fell behind (42 µs a `sendto` in the sandbox) and dropped genuine packets ("wrote 0
  bytes"); `test_loss_at_budget_is_repaired` stopped the receiver after a fixed 400 ms (passed on rerun).
- **2026-12-13** (Linux VM, gcc 11.4): `demo_check.py`, `unit_tests.py` (141 OK, 20 skipped for want of
  ML-KEM there), timing self-test, `make proofs`; then the runs listed under each fix.
- **2026-12-15**, after the V fixes (macOS arm64, default backend): `make tests` 15/15 targets ok, 1148 tests,
  90 threat scenarios and 1 documented gap (P6's), 7 checks, 8m57s; `unit_tests.py` and the timing self-test
  pass.  An earlier run had 9 exit-127 failures when `cdslink` vanished during another writer's work; reruns
  passed.  `make tests` now prints a summary (`tools/test_summary.py`, logs in `test-logs/`; `RUN_TESTS`
  selects targets, not `TESTS`, which sub-makes already use).
- Another writer's uncommitted changes (`EX_` renames, `edge/main.c` option comments, `docs/C_walkthrough/`)
  were in the tree on 2026-12-15; they are not part of this review.

## Progress log

| Date | Milestone |
|---|---|
| 2026-12-05 22:11-23:02 | Lean, edge C, guard, primitives and SPECs read; F1 to F7, Q1 to Q5, G-a to G-e, D1 to D6 recorded; F4 shown by a test; reports 1 to 3 |
| 2026-12-06 05:24-06:16 | `make link` failures traced to the harness; both protocols reviewed (P1 to P7, G-g to G-i); talk and gallery checked (D7 to D12); P4 shown; reports 4 to 6 |
| 2026-12-06 | Lean and Python installed with approval: proofs, interop, Python tests, guard demo pass; review complete |
| 2026-12-13 | Everything rechecked against `8f14141`; F8, F9, T12, T13 found on Linux; F1, F2, F4 to F9, G-a to G-i, D1, D2, D6, P1 to P7 resolved or documented at the user's choice |
| 2026-12-14 | Overview deck (T9, F5, D5), comments and READMEs (T1 to T8, T10, T11, D3, D4, D12) done; T4 corrected; talk left as is (D7 to D11); nothing Open |
| 2026-12-15 | Vulnerability review: V1 to V13; V1 to V10 patched with three new tests; `make tests` summary report added; full run 15/15 targets ok |
