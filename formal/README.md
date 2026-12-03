# Formal verification of the two protocols

Machine-checked proofs, in Lean 4, of the properties claimed by [SPEC/PROTOCOL-edge.md](../SPEC/PROTOCOL-edge.md) (the edge link, version 9: `CdsLink/*.lean`) and [SPEC/PROTOCOL-guard.md](../SPEC/PROTOCOL-guard.md) (the guard, version 10: `CdsLink/Guard/*.lean`), as far as they can be stated without modelling the cryptographic primitives bit by bit.

- Core Lean only (no Mathlib).
- Every theorem is checked by the kernel, Lean's small trusted core, which re-checks each proof step by step.
- There is no `sorry` placeholder for an unfinished proof.
- Nothing is checked with `native_decide`, which would otherwise add the compiler and runtime in the trusted base.
- There is no custom axiom: the model's assumptions are ordinary definitions, visible in the source.
- The theorems use at most Lean's three standard axioms, which nearly all Lean developments assume: `propext` (propositions that imply each other are equal), `Classical.choice` (the axiom of choice, from which excluded middle follows) and `Quot.sound` (quotient types, from which function extensionality follows).
- Parameter tables use no standard axioms: they are pure computation.
- [`scripts/axioms.lean`](scripts/axioms.lean) checks all of this.

```
cd formal
~/.elan/bin/lake build                          # Lean 4.36.0, pinned in lean-toolchain; about 10 s
~/.elan/bin/lake env lean scripts/axioms.lean   # prints the axioms behind each of the 152 main theorems
```

or `make proofs` from the repository's top directory.  107 of the main theorems are the edge link's, 45 the guard's.

The modelling of the guard found one flaw, now fixed in the specification, the C model and the tests: the cell counter restarted with each key, which let an attacker on the hop delete the last cells before a key change without an alarm ([finding 8](#fixed)).  The review of 2026-12-03 found a second, which `Guard/Inbound.lean` now covers: the accelerator could signal the host outside the governor, through the credit and the refusals the guard sends back ([finding 12](#fixed)).

The modelling of the edge link found one open flaw.  In PROTOCOL-edge.md 4.2 step 5, a holder of `K0` can rewrite application data in a block rebuilt by FEC, or, on an idle link, inject data of its choosing.  It is accepted, since the protocol does not defend against a holder of the PSK and an identity secret, and PROTOCOL-edge.md 5.6 says so.  A second, an on-path attacker with no key keeping the stall alarm quiet by replaying a recorded packet, is fixed ([finding 10](#fixed)), and so is a third, junk or replays keeping the silence alarm quiet and the era keys in memory ([finding 11](#fixed)).  See [Findings](#findings).

## Layout

```
formal/
├── README.md               this file
├── CdsLink.lean            the library's root: imports every file below
├── CdsLink/                the edge link: Carousel, Counter, Delivery, Exfil, KeySchedule, Params,
│   │                       Position, Replay, Symbolic, Window (one section each below)
│   └── Guard/              the guard: Governor, Inbound, KeySwitch, Nonce, Params, Tunnel
├── scripts/
│   ├── axioms.lean         prints the axioms behind every main theorem
│   └── k0_keyrow_malleability.py   finding 1, shown with the real Reed-Solomon code
├── lakefile.toml, lake-manifest.json, lean-toolchain   the Lean build and its pinned version
└── .gitignore              ignores .lake/, the build output
```

## What is proved: the edge link

### [`Carousel.lean`](CdsLink/Carousel.lean)

PROTOCOL-edge.md 3.2, 3.3.  Key-row slots are numbered from the era's first block and slot `s` carries fragment `s mod cycle`.

- **Every fragment appears in every pass**, `slots / cycle` times per era (`fragment_repeats`).
- **A late snapshot starts the carousel mid-era** (`sender.c` `begin_era`): from slot `s0`, `(slots − s0) / cycle` passes, two if `s0 + 2 · cycle ≤ slots` (`fragment_repeats_from`, `two_passes_from`).
- **Fragments reassemble across passes**:
  - an object is complete once each fragment got through in some pass (`complete_iff`);
  - a fragment missing from one pass needs only that fragment from the next (`second_pass_fills`);
  - a clean pass completes the object;
  - more passes never hurt.

### [`Counter.lean`](CdsLink/Counter.lean)

PROTOCOL-edge.md 5.1.  A state machine of the sender across runs and crashes (start, send below `counter_limit`, missed ticks, durable writes, publishing the limit, crash).

- **No counter is sent twice** (`counters_nodup`).
- **Every counter of a later run exceeds every counter of an earlier one** (`runs_ordered`).
- With **arbitrary rollbacks** of the file, `(run, counter)` still never repeats, so no `(key, nonce)` repeats if keys of different runs differ (`nonce_unique_with_rollback`).

### [`Delivery.lean`](CdsLink/Delivery.lean)

PROTOCOL-edge.md 2, 4.2, 5.6.

- **The current delivery rule is unsound against a holder of `K0`** (`current_rule_unsound`), and a corrected rule is sound for any correct erasure decoder (`fixed_rule_sound`).
- The corrected rule still delivers nothing in a `K0` era (`fixed_rule_K0_era`).

### [`Exfil.lean`](CdsLink/Exfil.lean)

PROTOCOL-edge.md, "Where the link runs" and "An enclave's budget"; 1, 5.6.  The exfiltration bound of a channel that leaves an enclave, under assumptions A1 and A2 ([Assumptions of the exfiltration bound](#assumptions-of-the-exfiltration-bound)).  The sender is modelled for one setting of everything the enclave's software does not choose: on each tick it sends a packet that is any function of that setting and of the packets already sent, and on a data row it also takes the symbol the software gave it, a decoy or up to `appPerSymbol` bytes.  The software picks each symbol from its secret and from every packet sent so far.  The view is every byte of every packet, so the bound holds against an observer who holds every key, an accomplice in the agents subnet included.

- **The bound** (`exfil_bound`): over any span of ticks, whatever the secret and however the symbols are picked, the run is one of at most `symChoices A ^ d` views, `d` the data rows in the span and `symChoices A = Σ_{l ≤ A} 256^l`.  So at most `d · log₂ symChoices A` bits leave.  Key rows and repair rows add nothing.
- **Bits per data row** (`symChoices_geom`, `bits_per_symbol`, `views_le_bits`): `255 · symChoices A + 1 = 256^(A+1)`, so a data row carries less than `8A + 0.0057` bits, at most `8A + 1` in whole bits.
- **In time** (`dataCount_blocks`, `channel_bound`): `B` whole blocks hold `B · (k − key_rows)` data rows (with `Position.rowKind`), so they leak at most `B · (k − key_rows) · (8A + 1)` bits.
- **At the presets** (`rate_table`): 410,250 bits a second on the backward channel in quantum-safe mode, against a goodput of 410,000 (51.3 kB a second); 10,615,909 on the forward channel, against 10,614,545.  The bound is the goodput plus one bit per data row.
- **Bounds add** (`bounds_add`): for two links whose senders do not depend on each other, the counts multiply and the bits add.
- **Behind a gate** (`gate_bound`, `gate_rate`): with A1 replaced by A1′, the software owns every byte of every packet, and the bound is the wire rate: `8S + 1` bits a tick, 1,024,500 bits a second at the backward preset against 1,024,000 on the wire.

### [`KeySchedule.lean`](CdsLink/KeySchedule.lean)

PROTOCOL-edge.md 2, 4.1, 4.2.

- The `dk` table (`era mod 4`, retired by `engine_retire`, prepared at most one era ahead) **holds `dk_j` from own era `j` through `j + KEEP_DK - 1`** (`dk_available`), and keeps each `dk_j` only in slot `j mod 4` (`dk_sound`).  That slot may also hold an era four or more away, which is why the lookup, `schedule_on_peer_ct`, matches the stored era.
- The era-key table returns only the asked era's key and, after a packet of era `e`, **holds nothing from an era `≤ e - 4`** (`eraKey_retired`).
- **The receiver's key choice is exact** except for the `not_ready` case (`key_choice_exact`).
- The sender puts **no application data in a key row or under `K0`** (`no_app_under_K0`).

### [`Params.lean`](CdsLink/Params.lean)

PROTOCOL-edge.md 1, 3.1–3.3, 4.1, 5.1, 5.5.

- Every number in the tables, evaluated from the presets in `constants.h`:
  - payload and fragment sizes;
  - the object sizes (`EK` 32 / 2,304, `CT` 32 / 2,208 bytes);
  - fragments per object (1 / 3 forward, 1 / 12 backward);
  - cycle lengths (3 / 9, 3 / 36) and whole passes per era (`repeats_table`: 30 / 10, 13 / 2, the "2.2");
  - two carousel passes per era for every preset (`two_passes`); a snapshot that arrives in block `L` of its era still leaves two passes of its carousel, every fragment sent twice, exactly when `L ≤ lateSlack` (`late_snapshot_two_passes`, `late_snapshot_every_fragment_twice`), which is 84 / 72 forward and 34 / 4 backward blocks, classical / quantum-safe; 4 backward blocks are 96 ms (`late_snapshot_slack`);
  - the reassembly bounds of `constants.h`;
  - the carousel lengths (33 / 99 ms forward, 72 / 432 ms backward: `carousel_lengths`);
  - the `KEEP_DK` timing inequality for both ends and modes (`keep_dk_margin`).
- Eras at other rates (3.1):
  - the rule's values (`eraBlocksAt_values`);
  - two passes at every rate (`two_passes_at`);
  - the `KEEP_DK` inequality at every forward rate from 400 to 50,000 and every backward rate from 250 to 4,000 packets a second, each with the other channel at its preset (`keep_dk_forward_rates`, `keep_dk_backward_rates`).  As a rate rises its era in blocks never shrinks and its packet interval never grows, so a few stretches of rates, each checked at its two ends, cover each range (`stretchesOk_sound`).  The slow rates where it fails are shown too (`keep_dk_slow_fails`).
- Goodput (10.6 / 0.48 / 0.41 Mbit/s), key material per era (72 / 4,520 bytes), the reserve (about 35 min).

### [`Position.lean`](CdsLink/Position.lean)

PROTOCOL-edge.md 1, 5.1.

- Counter ↔ (block, index) is a bijection.
- Row kinds partition a block.
- `choose_first_counter`'s rounding gives a counter `≥ N`, `< N + era`, on an era boundary, whose first packet is a key row (`first_packet_is_key_row`).

### [`Replay.lean`](CdsLink/Replay.lean)

PROTOCOL-edge.md 4.2, 5.1, 5.3, 5.6.  A receiver across any number of its own restarts: adoption above the mark, the window, in-order delivery, rejoin, give-up.

- **Application data is never delivered twice, whatever the high-water file holds after a restart** (`data_nodup`), as long as the sender's runs are ordered by counter (`RunsOrdered`, which `Counter.runs_ordered` proves for a sender whose counter file is never rolled back).  A rolled-back counter file breaks that, and then a block's data can be delivered twice (`rollback_redelivers`, found by the review of 2026-12-03): see [finding 2](#open).
- Within one lifetime, no block is delivered twice (`window_nodup`) and **the high-water mark never falls** (`high_mono`).
- Adoption only moves to newer runs (`adopt_only_newer`); a run whose genuine counters are all at or below the mark is never adopted for the rest of the receiver's lifetime, which is the rollback lock-out (`below_mark_not_adopted`).
- **At most one trial per `m` datagrams, plus one, per kind** (`trials_le`), two per `m` for both kinds (`two_kinds_trials_le`), and the first packet of a new run may be tried at once (`first_trial_allowed`).  This holds for any spacing of at least `m` datagrams chosen at each trial; since the review of 2026-12-03 the receiver draws it at random from `m` to `2m − 1`, so that an injector cannot time its forgeries just before each trial.
- **A lock-out raises the stall alarm** once every `STALL_ERAS` eras' worth of datagrams for as long as it lasts (`lockout_alarms`).  The stall clock is modelled inside the receiver, as `process_packet` runs it, on top of the receiver above (`dstep_life`).  The alarm keeps coming while every datagram is a forgery or a packet of another run at or below the mark (`lockout_alarms_in_receiver`), in particular a rolled-back sender's (`rollback_lockout_alarms`).
- **Replays cannot keep the alarm quiet**: it keeps coming also while some of the datagrams are replays of packets of the current run that the window already took in (`replays_cannot_silence`).  Before the fix of [finding 10](#fixed), a replayed packet of a block the window still waited on restarted the clock, and an attacker could keep the alarm quiet indefinitely (`old_rule_replay_silences_alarm`, the old rule in the same model).
- **Nothing but a fresh packet keeps the era keys in memory** ([finding 11](#fixed)).  A model of the two clocks that wipe them, apart from the receiver above: the silence clock, which counts time and restarts only on a packet the window takes in as new, and the count alarm, which counts datagrams.  While no packet is fresh, the keys are wiped at least once every `S` ticks of 50 ms (`junk_cannot_silence`) and at least once every `T + 1` datagrams (`stale_traffic_wipes_keys`), whatever else arrives (junk, replays, packets of other runs) and at any rate.  Under the old rule one junk datagram every `S − 1` timeouts kept them for good (`old_rule_junk_keeps_keys`).  Under the first fix, a clock of timeouts that any authenticated packet restarted, one replay every `S − 1` ticks (`auth_rule_replays_silence`), or junk at one datagram a tick (`timeout_rule_junk_stuck`), kept the silence alarm quiet, and only the count alarm wiped the keys, after `T + 1` datagrams.

### [`Symbolic.lean`](CdsLink/Symbolic.lean)

PROTOCOL-edge.md 2, 5.6, 8.  A Dolev–Yao model with X25519 (CDH), ML-KEM (IND-CCA, ephemeral and static), the pair secret, opaque hashes and an optional quantum attacker (discrete logarithms).

- Both ends derive the same era secret (`era_secret_agrees`).
- **Forward secrecy** against theft of both ends' key files and the whole PSK (`forward_secrecy`).
- **The receiver's key file cannot forge an era**, whatever `CT` its holder forges (`no_forged_era_from_receiver_keys`), although it gives `K0` (`receiver_keys_give_K0`).
- **The sender's key file cannot read a substituted era**, whatever `EK` its holder substitutes (`no_read_from_sender_keys`).
- **One PSK share gives nothing** (`one_share_no_psk`); **the PSK without a key file gives no `K0`** (`psk_alone_no_K0`).
- Quantum attacker:
  - **harvest-now-decrypt-later fails in quantum-safe mode** (`quantum_passive_pq`);
  - **with the whole PSK and no key file it gets neither `K0` nor an era key**, whatever `EK` or `CT` it injects (`quantum_psk_no_K0_pq`), and the pair secret is exactly what it lacks (`quantum_pair_secret_gives_K0_pq`);
  - **with the PSK and one key file it still cannot pose as the other end**, whatever it injects (`quantum_receiver_keyfile_no_forge_pq`, `quantum_sender_keyfile_no_read_pq`: the `kem_se` / `kem_es` terms).
- The impersonation theorems cover every scalar, ML-KEM key and coins the attacker may build its `CT` or `EK` from, its own or replayed honest ones (stated in that form by the review of 2026-12-03).
- Two theorems prove attacks on classical mode: the quantum attacker reads it passively (`quantum_breaks_classical`) and, with the whole PSK, actively (`quantum_active_breaks_classical`).  They are why classical mode is deprecated and switched off (PROTOCOL-edge.md section 8).

### [`Window.lean`](CdsLink/Window.lean)

PROTOCOL-edge.md 4.2 step 5.  The receive window of `block.c`: the head block, the highest block seen, and how many symbols each block holds.  `Replay` proves no block is delivered twice; this proves that the insert and the drain never lose a complete block.  A rejoin or the adoption of a run restarts the window with `rx_window_reset`, which clears it without draining it, so a complete block still waiting behind an incomplete one is lost then; that is not modelled, and it costs liveness only.

- **The drain gives up only on incomplete blocks** (`next_gives_up_only_incomplete`).
- **A packet far ahead pushes out only incomplete blocks** (`insert_never_evicts_complete`), and when a complete block is in the way the insert asks for a drain, whose next step delivers it (`drain_first_head_delivered`).
- **The previous insert lost complete blocks** (`old_insert_can_drop_complete`): finding 7.

## What is proved: the guard

The guard's files model its rules as `guard/model` and `guard/fw` implement them; each file cites the C it follows.  The cryptographic assumptions are those of the edge link's models: AEAD and hashes ideal.  The guard's exchange is the edge link's quantum-safe exchange with ML-KEM-1024 in place of ML-KEM-768 and another label; [`Symbolic.lean`](CdsLink/Symbolic.lean) does not depend on the ML-KEM parameter set, so its quantum-safe results cover the guard's exchange as they stand: the era secret agrees (`era_secret_agrees`), forward secrecy (`forward_secrecy`), neither key file lets its holder pose as the other end (`no_forged_era_from_receiver_keys`, `no_read_from_sender_keys`, `quantum_receiver_keyfile_no_forge_pq`, `quantum_sender_keyfile_no_read_pq`), and the quantum attacker (`quantum_passive_pq`, `quantum_psk_no_K0_pq`).  The guard derives its keys with its own labels from the same inputs, which the model's opaque hashes do not distinguish.

### [`Guard/Governor.lean`](CdsLink/Guard/Governor.lean)

PROTOCOL-guard.md 6.1–6.3; `governor.c` `gov_submit`, `gov_tick`, `gov_restart`.  Any interleaving of submissions, release intervals and restarts; at each interval any release the C could make (stopping early when the tunnel is backed up included).  A restart drops the held items and keeps the bucket and the release clock, as `gov_restart` does.

- **Order is kept** within a run (`released_in_order`).
- **The bound**, restarts included: charged plus bucket never exceeds the starting bucket plus one refill per interval, and the bucket never exceeds the burst (`charged_le`); between any two moments, at most `burst + k · refill` bytes are charged for `k` intervals (`window_bound`).
- **The charge pays for the view**: what the host sees of an interval (the order of sealed records and readable TLPs, and the TLPs' bytes) is recovered exactly from a string of `5 + Σ(|t| + 3)` bytes (`view_round_trip`, `view_length`, `interval_view`), so the views over `k` intervals take at most `burst + k · cap / intervals` bytes (`views_le`).  Sealed records are taken to be indistinguishable to the host (one size, the window's next address, one header, ciphertext), as the threat suite checks.  Not covered: the records' addresses.  A record takes its place in the window when it is released, so a restart that drops held records leaves no gap that would show how many there were (the review's restart leak, fixed 2026-12-03 and checked by `test_places_after_restart`, not proved here).

### [`Guard/Inbound.lean`](CdsLink/Guard/Inbound.lean)

PROTOCOL-guard.md 5.3, 6.4; `datapath.c` `unpack`, `take_credit`, `dp_pop_tlp`; `governor.c` `gov_inbound`.  The accelerator guard's inbound side under a guarded policy, by the rules of the fix of finding 12: an inbound TLP is judged by the allow-list when it is assembled from the tunnel, and a refused request that expects an answer has its refusal queued for the tunnel at once (dropped and counted if that queue is full); credit is owed for inbound bytes when they arrive, and goes back in the next cells, at most 255 units of 64 bytes a cell; a TLP that finds the local queue full is dropped and counted.  Any interleaving of arrivals, takes by the accelerator, cells and restarts.

- **The accelerator's takes show the host nothing** (`takes_invisible`): two runs with the same arrivals, room, cells and restarts show the host the same credit in every cell and the same refusals between the same cells, whenever the accelerator takes its TLPs.
- **Every byte that arrives goes back as credit, and no more** (`credit_returned`): the credit returned plus the credit still owed is what arrived, and no cell returns more than 255 units.
- **The old rule leaked** (`old_rule_takes_signal`): with credit owed when the accelerator took a TLP, and the TLP judged then, the accelerator sent the host one bit per cell through the credit, and chose the cell before which a refusal went out: finding 12.

### [`Guard/KeySwitch.lean`](CdsLink/Guard/KeySwitch.lean)

PROTOCOL-guard.md 4.3; `fw.c` (`prepare_era`, `on_ctrl`, `era_boundary`).  The sending and receiving firmware exchange CT and READY over in-order queues, interleaved arbitrarily; a pending key may be replaced until it is confirmed, and READYs for replaced keys arrive late.

- **The sender switches only to the key the receiver holds** (`switch_only_to_held_key`), and **the first cell under a new key finds that key in the receiver's next slot** (`first_cell_finds_its_key`).  This is the premise `Tunnel` takes from the environment.
- **The lanes agree** whenever no such cell is in flight (`lanes_agree`).
- **No key seals more than its limit** in any order of firmware actions.  The datapath bounds the cells sealed after each arming (`cells_since_arm_le`), hence under each key if no key is armed twice (`cells_per_key_le`; `rearm_exceeds` shows the proviso is needed).  The hand-over arms each key once (`armed_nodup`), so a lane armed with its keys keeps every key within the limit (`handover_cells_per_key_le`).  With `Params.grace_fits_usage_limit`, no key exceeds the usage limit.

### [`Guard/Nonce.lean`](CdsLink/Guard/Nonce.lean)

PROTOCOL-guard.md 2.2, 6.2; `fw.c` `begin_hello`, `governor.c` `seal_record`.

- **No key and counter twice, with nothing persisted** (`seals_nodup`): over every run either guard takes part in, both directions, any pattern of key changes; the one assumption is that each guard's own nonce differs across the runs in which it seals.  That is what `fw.c` ensures.  A guard that is not yet keyed may keep its nonce when the peer's changes, but it seals nothing until it is keyed, and it draws a fresh nonce whenever it leaves a keyed run.  Fresh nonces in every run are a special case (`seals_nodup_of_fresh`).  Era secrets need not be distinct: the run-wide counter alone separates a run's cells.
- **A replayed HELLO cannot make a key recur** (`replayed_hello_new_keys`).
- The same for sealed records (`records_nodup`).  Since the review of 2026-12-03 a run's records are sealed under a new sub-key every 2^24 records, and **no sub-key seals more than 2^24** (`records_per_key_le`).

### [`Guard/Params.lean`](CdsLink/Guard/Params.lean)

PROTOCOL-guard.md 1, 2.5, 4.3, 6.3, evaluated from `guard_constants.h`.

- The cell (`cell_layout`: 4,076-byte body, 1,019 words, 4,108 bytes on the wire); EK and CT fit one control message each (`objects_fit`); one cell's credit field covers a cell (`credit_covers_a_cell`).
- The throughput ratio R of the table `tools/rcalc.py` prints (`r_table`), R ≥ 0.99 for *every* payload size the accelerator may use and in flit mode (`r_at_least_099`, for all sizes, not only the five in the table), and why the cell is 4,096 bytes: at 2,048 R falls below 0.99 (`r_2048_falls_short`).
- Cells per one-second era at PCIe 5.0, 6.0 and 7.0 x16 (`cells_per_era_table`), and that the grace eras 5, 2 and 0 keep one key within 2^34.5 AES blocks while one more would not (`grace_fits_usage_limit`, `grace_is_largest`).
- `K0` seals at most one era's cells at any era length (`k0_within_one_era`); bring-up takes 31.25 ms (`bringup_ms`).
- A seal sub-key's 2^24 records are under 2^32 AES blocks, within the same figure (`seal_epoch_within_limit`); before, one key sealed every record of a run, with no limit.
- The governor's charges name every count they must (`charges_name_the_counts`), and the default cap's figures (`default_cap_figures`: 932 bytes a release, at most 59,968 bytes of view an era, 19 days for 100 GB).
- **An era holds at most the declared number of release intervals** (`intervals_per_era_le`), now that `csr_policy_load` rounds the interval up.  Rounded down, as before the review of 2026-12-03, 64 intervals at the defaults fell 48 cells short of an era, so an era could hold 65 releases, and up to about twice the declared number with few cells per interval.

### [`Guard/Tunnel.lean`](CdsLink/Guard/Tunnel.lean)

PROTOCOL-guard.md 1, 4.3, 5.4; `datapath.c`.  One direction of the tunnel, from a run's first sealed cell, with an attacker who delivers any sequence of genuine cells (dropped, repeated, reordered) and forgeries, and a receiver whose next key slot is filled or not at every step, as the environment chooses.

- **What is delivered was sent, in order, once** (`delivered_prefix`, `delivered_prefix_of_input`): for every wire and every timing of the next key, the receiver's output is a prefix of the sender's input.
- **Any deviation ends an established run** (`deviation_ends_run`), and a dead receiver delivers nothing more (`dead_final`).
- **A faithful wire delivers everything** (`faithful_wire_delivers_all`), the next key held at each change.
- Finding 8: under the old rule a dropped last cell before a key change goes unnoticed (`restart_rule_deletes_silently`); under the guard's rule the same wire ends the run (`position_rule_catches_it`).

### Not covered for the guard

- The C itself, as for the edge link: the models follow `datapath.c`, `fw.c` and `governor.c` rule by rule but are models.  The packing of TLPs into cells (the first-TLP offset) is tested, not proved, and so is flow control on the host guard's side and in the outbound direction; `Inbound` proves that the accelerator's side returns credit independently of the accelerator.
- The sealed records' addresses: `Governor` covers the bytes charged across restarts, not where records are written.  The restart leak (a restart showing the host how many sealed records were held) is fixed in the C, where a record takes its place in the window when it is released, and is tested, not proved.  Restore (`restore`) is not modelled.
- HELLO: unauthenticated by design; its denial of service is out of scope.  `Nonce` covers what a HELLO can do to keys.
- Timing: that a CT arrives before the key pair it answers is wiped (`KEEP_DK`) is a real-time argument, as for the edge link; `KeySwitch` assumes only in-order queues.
- The policy's signature, and side channels outside PCIe.

## Assumptions of the edge link's models

These are the model's hypotheses.  They are not proved here.

- **Cryptography is ideal.**  AEAD: a symbol that opens under a key was sealed under it. HKDF and SHA-256: opaque and collision-free.  X25519: CDH, plus the low-order-point rejection in `dh_or_fail`.  ML-KEM-768, ephemeral and static: IND-CCA.  These are symbolic results, not computational reductions.
- **Writes are durable** (`Counter.counters_nodup`).  See finding 2.  The rollback results do not need this.
- **Genuine packets come from the sender model.**  `Replay` takes the set of genuine `(run, counter)` pairs with runs ordered by counter, which is `Counter.runs_ordered`.
- **Era keys after a restart are fresh** (`Replay.LifeStep.gainKey`).  An era key obtained after a receiver restart is for an era later than every block delivered before it. The reason: its `dk` is generated after the restart, and the sender encapsulates to a new `EK` only for the era after the one it hears it in.  This step is argued in real time, so it is an assumption here.
- **Timing becomes arithmetic.**  `keep_dk_margin` checks the inequality of 4.1.  That the inequality makes a `CT` arrive within `KEEP_DK - 1` eras is a real-time argument, so it is not formalized.  The inequality has no term for the time packets spend on the path, which across the Internet is a round trip of up to a few tenths of a second and comes out of the margin (PROTOCOL-edge.md 4.1).

## Assumptions of the exfiltration bound

[`Exfil.lean`](CdsLink/Exfil.lean) rests on two assumptions about the deployment.  Neither holds in this repository, where the peer is a program on the enclave's own host and nothing stops other traffic leaving beside it.  They describe the trusted hardware of PROTOCOL-edge.md 5.6 and section 6 (the FPGA target), which is not built.

- **(A1) The peer is trusted hardware.**  The enclave's end of the link (sender, receiver and key engine) runs on hardware that software in the enclave cannot program, pause, slow or restart.  That software can only write application bytes into the channel that leaves.  The hardware's clock, its random source, the `run_id`, the counter, the packet size, the rate and the IP and UDP headers are its own.  Its output may depend on what it receives from the peer, but nothing the enclave's software does reaches its output except through the bytes written.  In the model: `Sender`'s functions are fixed before the run, and every tick sends exactly one packet.
- **(A2) A single exit.**  That hardware is the enclave's only way out.  Nothing else inside can put a packet on any path that leaves, so the link's packets are everything an observer outside sees of the enclave.  In the model: the view is the run.
- **(A1′) A gate, in place of A1.**  The sender may be software the enclave's software owns, but a gate at the single exit sends exactly one packet of `S > 0` bytes a tick on its own clock: the packet offered for the tick if it is `S` bytes, its own filler otherwise.  It holds the IP and UDP headers fixed.  `gate_bound` assumes this and A2.
- **The setting is independent of the secret.**  The count is for one setting of everything the enclave's software does not choose (keys, randomness, the path, an accomplice's replies), which may react to the packets sent.  Read as a bound in bits, it needs that setting to be independent of the secret except through those packets, which A1 or A1′, and A2, give.  An attacker on the path, dropping, delaying or injecting, is part of that setting.

With A1 and A2, the re-timing gate of 5.6 is the sender's own tick loop.  The outer tag of 5.6 is not assumed: under A1 it is one way to provide A2 where other hosts can reach the gate, and under A1′ the gate's one packet a tick already bounds a parallel stream.

## Not covered by the edge link's models

- The C code itself: memory safety, the lock-free rings and the snapshot box, and that `rs_decode` is a correct MDS decoder.  The models follow the code's rules line by line (cited in each file), but they are models.
- The era arithmetic of the stall alarm's by-era check, and real time: `Replay` models the by-count check inside the receiver and lets the by-era alarm fire or not, and models the silence clock, in ticks, beside the count alarm, apart from the receiver.  That a tick is the 50 ms poll timeout, and what a number of datagrams means in seconds, is argued, not proved.
- Traffic-analysis resistance: that an observer without the keys learns nothing of the load.  `Exfil` bounds what an observer with every key learns; that one without learns nothing needs computational assumptions.
- Other traffic leaving an enclave, and the boundary controls PROTOCOL-edge.md 5.6 requires against it (single egress path, re-clocking gate, outer tag).  They are not part of the protocol modelled here, and are set aside for now (PROTOCOL-edge.md section 8).  In a deployment the network designers fix each link's rates and bake them into its hardware; in this repository a rate is a start-up option that nothing enforces, and whoever runs it is assumed to give the right one.  That a channel's rate bounds what an enclave leaks is proved only under A1 or A1′, and A2 ([`Exfil.lean`](CdsLink/Exfil.lean)), which take the rate as kept and nothing else as leaving; that the hardware meets them is not.  The sum over an enclave's links is proved only for links that do not depend on each other (`Exfil.bounds_add`), and holding an enclave to it is not (PROTOCOL-edge.md, "An enclave's budget").  [`tools/link_budget.py`](../tools/link_budget.py) adds those bounds up and evaluates the inequality of 4.1 at whatever rates it is given, with the arithmetic of `Params.keepDkAt`; `ref_python/unit_tests.py` holds it to the rates the theorems list.  That is a calculation, not a theorem.
- The low rates that the two rate rules use (PROTOCOL-edge.md 3.1, "Setting the rates", and section 8).  `Params` proves the timing at every rate from 400 to 50,000 forward and from 250 to 4,000 backward packets a second, each with the other channel at its preset, and shows it failing below (`keep_dk_slow_fails`).  The floors under those, 220 forward and 120 backward (130 with a margin), rest on the stale-`EK` rule once the two ends' eras differ, which is measured, not modelled.  Nor is a link with both channels on the backward preset modelled: `Params` evaluates the presets as they are paired, forward with backward.
- Computational security bounds.

## Findings

### Open

Decisions of 2026-11-20: compromise of the PSK together with one identity secret is out of scope, and a lock-out is acceptable as long as an alarm reports it.  So findings 1 and 2 are documented in PROTOCOL-edge.md rather than changed in code.

1. **A holder of `K0` can alter application data in an FEC-rebuilt block, and inject chosen data on an idle link.  Accepted; documented in PROTOCOL-edge.md 5.6.**  The delivery rule (4.2 step 5) checks that no *data row or repair* opened under `K0`.  Key rows always open under `K0`, though, and the decoder uses them: `rs_decode` and `RSCode.decode` take the `k` lowest-indexed present symbols.  An on-path attacker holding `K0` drops one data row and replaces a key row.  The block passes the rule, and the rebuilt data shifts by an amount it chooses (`current_rule_unsound`).  It cannot read the data, but when the dropped row is a decoy, whose contents are public (an idle link), the shift can make the rebuilt row any application data it likes, which the receiver delivers: injection, not only alteration (pointed out by the external assessment of 2026-11-23). [`scripts/k0_keyrow_malleability.py`](scripts/k0_keyrow_malleability.py) shows it with the real code and preset:

   ```
   ~/.venvs/cds-vectors/bin/python3 -I scripts/k0_keyrow_malleability.py ../ref_python
   sender's row 5:   b'row  5: PAY 100 TO ALICE'
   delivered row 5:  b'row  5: PAY 900 TO MALLO' (type 0 )
   ```

   If this threat comes into scope later, a receiver-only fix is proved sound (`fixed_rule_sound`).  It delivers a data row only if the row opened under `K_g`, or was rebuilt from `K_g` symbols alone.  The cost is loss tolerance: with a data row lost, a block survives `r - key_rows` lost non-key rows instead of `r`.

2. **Counter-file durability on power loss.  Documented in PROTOCOL-edge.md 5.1.** `persist_write_u64` ignores a failing directory `fsync`.  On such a filesystem, a power loss soon after a write can bring back the old file, which is a rollback.  No nonce is reused (`nonce_unique_with_rollback`).  The receiver is locked out until the counter passes its mark, and the stall alarm reports it (`rollback_lockout_alarms`), replays of the current run's packets or not (`replays_cannot_silence`, finding 10).  A rollback also breaks the order of runs by counter that `Replay.data_nodup` assumes: a packet of the earlier run held back and released after the receiver adopted the rolled-back run is above the mark again, so the earlier run is adopted once more with its window restarted, and a block of it can be delivered twice (`rollback_redelivers`, an example found by the review of 2026-12-03).  That needs the attacker to replay the block's era keys and rows as well, so it is unlikely, but nothing in the receiver prevents it.

Not covered by `rollback_lockout_alarms`: a holder of `K0` can keep the alarm quiet by having the receiver adopt a fresh forged run every few eras, since adoption restarts the stall clock (5.6).  That falls under the same accepted threat as finding 1.

Not covered by `junk_cannot_silence` (finding 11): an on-path attacker who withholds genuine packets of the current run and releases them one at a time, less than a silence period (about 3 s) apart, restarts both the silence clock and the stall clock with each, since each is new to the window.  It keeps the era keys in memory for up to one silence period per withheld packet.  Only a delay alarm catches that: the Python's (`delay_alarm_s`) is off by default, and the C receiver has none (PROTOCOL-edge.md 5.6).

### Fixed

PROTOCOL-edge.md was corrected where it disagreed with what is proved, and flaws were fixed in the implementations they affected.

3. **Wording of era-key retirement.  Fixed in PROTOCOL-edge.md 4.2 step 6.**  Keys `KEEP_ERAS` *or more* behind are wiped, as `retire_era_keys` does and `eraKey_retired` proves.

4. **Replay after a receiver restart.  Corrected in PROTOCOL-edge.md 5.1.**  No application data is delivered twice whatever the high-water mark holds (`data_nodup`), because the era keys and `dk`s are lost with the process.  A stale mark lets at most one era of old key objects be re-accepted.

5. **The quantum-safe backward carousel is 0.43 s, not "a quarter of a second".  Fixed in PROTOCOL-edge.md 4.1 and edge/README.md (2026-11-21).**  With the static ML-KEM identities the backward key objects are 12 fragments each, so one cycle is 36 fragments over 2 key rows: 18 blocks of 24 ms (`carousel_lengths`).  The `KEEP_DK` inequality still holds with room (`keep_dk_margin`, `carousels_short`: every carousel is under half an era), so only the words are wrong.

6. **Eras counted in blocks broke the key schedule at other rates.  Fixed in both implementations (2026-11-23), PROTOCOL-edge.md 3.1.**  `keep_dk_margin` held only at the presets: a faster forward channel shortened the external's eras below the enclave's, and the stale-`EK` rule then dropped the enclave's key between its eras (measured by `make scale`).  Eras now keep the preset's length in seconds at every rate, and the inequality is proved at every rate from 400 to 50,000 forward and 250 to 4,000 backward (`keep_dk_forward_rates`, `keep_dk_backward_rates`).  It still fails for channels much slower than the presets (`keep_dk_slow_fails`); those need longer eras than the rule gives.

7. **The C receive window could discard a complete block.  Fixed in the C (2026-11-23), found by the external assessment.**  A packet more than `REORDER_WINDOW` blocks ahead made `rx_window_insert` push out every block it passed, including one already holding `k` symbols and waiting behind an incomplete block, so data the erasure code had fully recovered was counted lost.  The Python reference (`_drain`) never did this.  The insert now stops at a complete block and returns `RX_DRAIN_FIRST`; the receiver drains and inserts again (`Window.insert_never_evicts_complete`, `drain_first_head_delivered`; the old behaviour is `old_insert_can_drop_complete`, and `test_window_bound_keeps_complete_block` in `edge/tests/test_block.c`).  `Replay` had proved only that no block is delivered twice, which is why the models did not catch it.

8. **The cell counter restarted with each key, so the last cells before a key change could be deleted unnoticed.  Fixed in the guard's specification and C model (2026-11-24), found by these proofs.**  The first draft of version 10 began each key's cells at counter 0.  A receiver holding the next key then opened the first cell under it whatever had happened to the cells before: an attacker on the hop who dropped the last cells under the old key went undetected unless a TLP straddled the gap (`restart_rule_deletes_silently`; with one write per cell, `test_drop_before_key_change` in `guard/tests/test_datapath.c` deleted two writes without an alarm).  The counter is now the cell's position in the run and goes on across key changes; the dropped cells make the next one fail its tag (`delivered_prefix`, `position_rule_catches_it`; the threat scenario *Dropping the cells before a key change*).  The key limit still counts each key's cells on their own.

9. **Two more from the external assessment of 2026-11-23, fixed in both implementations the same day.**  Era keys were retired only by packets that opened under an era key, so during a fall-back to `K0`, or silence, the last four were kept indefinitely, against the forward-secrecy claim of PROTOCOL-edge.md 5.6; every authenticated packet now ages them, and the silence alarm wipes them (4.2 step 6; `eraKey_retired` is unchanged, since it is about the retirement itself).  And both ends derive the same `K0` from a run id, so with equal packet sizes on the two channels an end's own packet reflected back would be adopted as a new peer run, locking the real peer out; a receiver now drops its own `run_id` first (4.2 step 2).  The presets' different sizes had hidden this.  Neither is modelled: `Symbolic` covers one direction's terms.

10. **An on-path attacker with no key could keep the stall alarm quiet.  Fixed in both implementations (2026-12-03), found by these proofs.**  The receiver restarted its stall clock when a packet of the current run opened under an era key, before the window looked at the packet, so a repeat counted too (`receiver.c` set `stall_seen = seen` before `rx_window_insert`, which then dropped the packet as `RX_REPEATED`; the Python reset its stall time the same way).  The window drops a packet as late only once its block is behind `next_block`, and gives up its head block only when a later block has arrived.  So if the last block the receiver saw was incomplete, the window waited on it for good, and a recorded data row of that block opened under the era key each time it was replayed.  An attacker who dropped the link's traffic and replayed one such row every couple of seconds silenced all three alarms: the count never passed `STALL_ERAS` eras of datagrams (`old_rule_replay_silences_alarm`), no authenticated `K0` data reached the by-era check, and any datagram reset the silence clock.  It also hid a rollback lock-out (finding 2), which the decision of 2026-11-20 accepts only because the alarm reports it.  The clock now restarts only for a packet the window takes in as new (`RX_INSERTED`), so replays raise the alarm once every `STALL_ERAS` eras of datagrams like any other stale traffic (`replays_cannot_silence`, PROTOCOL-edge.md 5.6).  An attacker can now delay it only by releasing genuine packets it held back, each of them new data.  The threat scenario *Replaying a packet the window waits on* (in `edge/tests/test_threats.c` and `ref_python/link_tests.py`) and `test_stall_alarm_while_a_replayed_packet_keeps_opening` (`ref_python/unit_tests.py`) replay one data row for two and a half stall intervals and expect two alarms; before the fix there were none.  A trickle of datagrams that made no progress still held off the silence alarm: that is finding 11.

11. **Junk, and then replays, kept the silence alarm quiet and the era keys in memory.  Fixed in both implementations (2026-12-03), after a note left open with finding 10 and the review of that day.**  The receiver wipes its era keys when the peer falls silent (`check_silence`, `forget_era_keys`, 4.2 step 6), but in the C any datagram restarted the silence clock (`idle_polls = 0` at the top of `process_packet`), and the count alarm, which junk does drive, wiped nothing.  An on-path attacker with no key who dropped the link's traffic and sent one junk datagram every couple of seconds kept the last era keys in memory for good, against the forward secrecy of 5.6 (`Replay.old_rule_junk_keeps_keys`).  A first fix restarted the silence clock only on an authenticated packet of the current run, as the Python's `last_arrival` did, and had the count alarm wipe the keys too.  That left two gaps, which these proofs found.  A replay authenticates, so one recorded packet replayed every 2.9 s still kept the silence alarm quiet (`auth_rule_replays_silence`); and the C's clock counted `recv()` timeouts, so junk at just over 20 datagrams a second, which leaves none, kept it quiet too (`timeout_rule_junk_stuck`).  In both, only the count alarm wiped the keys, after 5,941 datagrams on the forward channel: almost five hours of replays, or about 5 minutes of junk (72 s on the backward channel), where silence alone takes about 3 s.  Now the silence clock counts time, restarts only on a packet of the current run that authenticates and that the window takes in as new (`RX_INSERTED`, or the adoption of a run), and is checked on every wakeup, a datagram or a timeout; the Python sets `last_arrival` only for such a packet, on the monotonic clock, and checks on every datagram and every tick.  Junk, replays, packets of other runs and packets of runs not tried never touch it.  While no packet is fresh the keys go within `S` ticks of 50 ms, whatever else arrives and at any rate (`junk_cannot_silence`), and within `T + 1` datagrams (`stale_traffic_wipes_keys`).  What is left, genuine packets held back and released one at a time, is under [Open](#open).

12. **The accelerator could signal the host outside the governor.  Fixed in the guard's specification and C model (2026-12-03), found by the review of that day.**  Credit went back to the host's side only for the bytes the accelerator had taken (`dp_pop_tlp` added them to `credit_owed`), and a refused request was judged, and its refusal built, when the accelerator took it (`gov_inbound`).  So when and whether the accelerator took its TLPs decided what each cell carried back to the host: with the host sending one 64-byte write per cell, the accelerator sent one bit per cell through the credit field, with nothing charged to the cap (`Inbound.old_rule_takes_signal`; the review measured both channels, at one bit per cell).  Now every inbound TLP is judged as it is assembled from the tunnel, a refusal is queued for the tunnel at once (or dropped and counted when that queue is full), credit is owed for bytes when they arrive, and a TLP that finds the local queue full is dropped and counted.  The host sees the same credit and the same refusals in the same cells, whenever the accelerator takes its TLPs (`takes_invisible`), and gets all its credit back (`credit_returned`).
