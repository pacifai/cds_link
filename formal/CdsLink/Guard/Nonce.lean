/-!
# No key and counter used twice, with nothing persisted (PROTOCOL-guard.md 2.2, 6.2)

The C modeled here: `fw.c` `begin_hello`, `derive_run`; `datapath.c` `dp_tx_cell`;
`governor.c` `seal_record`.

AES-GCM fails badly if one key ever seals two messages under one nonce.  Version 9 avoids that
with a counter persisted across restarts.  The guard persists nothing: each guard draws a fresh
nonce whenever it starts over (`begin_hello`), and the cell counter is the cell's position in
the run.

Keys are modeled as terms, with HKDF and SHA-256 treated as injective, as in `Symbolic`:

    root(d, run id) = HKDF(run id, psk || static, "cds-link/v10 root " || d)     kdf10_root
    key            = cell_key(root, S)        S: ZERO32 for K0, or an era secret   kdf10_cell_key
    run id         = host nonce || accelerator nonce                               derive_run

What a guard seals in one run and direction is a list of cells.  The `i`-th cell is sealed under
some key of that run and direction, with counter `i` (`dp_tx_cell` seals with `lane->position`).
The nonce is the key's 4-byte salt followed by the 64-bit counter (`kdf10_nonce`), so distinct
counters under one key give distinct nonces.  Sealed records work the same way: the key is
derived from the storage key, and the record's sequence number takes the place of the counter.
That key changes every 2^24 records: record `i` of a run is sealed under the run's sub-key for
epoch `i >> 24`.

Main results, most important first:

* `seals_nodup`: across all the runs of a host guard and an accelerator guard, in both
  directions, no (key, counter) pair occurs twice, provided that each guard's nonces differ
  across the runs in which it seals.  Era secrets need not be distinct.
  `seals_nodup_of_fresh` is the special case of a fresh nonce in every run.
* `replayed_hello_new_keys`: a HELLO replayed from an earlier run makes the answering guard seal
  under keys it has never sealed under before.
* `records_nodup`: the same as `seals_nodup`, for sealed records.
* `records_per_key_le`: no seal sub-key seals more than 2^24 records, which keeps it within
  AES-GCM's usage limit (`Params.seal_epoch_within_limit`).
-/

namespace CdsLink.Guard.Nonce

inductive Dir | h2a | a2h
  deriving DecidableEq, Repr

/-- A run, identified by its two nonces (`run_id = host nonce || accelerator nonce`). -/
structure Run where
  host : Nat
  acc  : Nat
  deriving DecidableEq, Repr

/-- A cell key as a term: its direction, its run id, and the secret it was derived from (0 for
K0). -/
structure Key where
  dir    : Dir
  run    : Run
  secret : Nat
  deriving DecidableEq, Repr

/-- The nonce of the guard that seals in direction `d`, which is that guard's own half of the run
id.  The host guard is the one that sends from host to accelerator (`h2a`). -/
def senderNonce : Dir → Run → Nat
  | .h2a, r => r.host
  | .a2h, r => r.acc

/-- The `n` cells sealed in one run and direction.  The `i`-th has counter `i` and is sealed under
the key whose secret is `keyOf i` (K0, then era keys, in any pattern). -/
def sealsIn (d : Dir) (r : Run) (keyOf : Nat → Nat) (n : Nat) : List (Key × Nat) :=
  (List.range n).map fun i => (⟨d, r, keyOf i⟩, i)

/-- What happened in one run, as far as sealing goes: its run id, the secret behind the key of
each cell (by direction and position), and how many cells were sealed in each direction. -/
structure RunLog where
  run   : Run
  keyOf : Dir → Nat → Nat
  cells : Dir → Nat

/-- Everything sealed in one run, in both directions. -/
def RunLog.seals (x : RunLog) : List (Key × Nat) :=
  sealsIn .h2a x.run (x.keyOf .h2a) (x.cells .h2a) ++ sealsIn .a2h x.run (x.keyOf .a2h) (x.cells .a2h)

/-- Everything sealed in a list of runs. -/
def allSeals (runs : List RunLog) : List (Key × Nat) := runs.flatMap RunLog.seals

/-- **The assumption of `seals_nodup`**: in each direction, the sending guard's nonce differs
across the runs in which it sealed at least one cell. -/
def SenderNoncesFresh (runs : List RunLog) : Prop :=
  ∀ d, ((runs.filter fun x => 0 < x.cells d).map fun x => senderNonce d x.run).Nodup

/-! ## Supporting lemmas -/

/-- A list `[f 0, f 1, ...]` whose entries carry their own index has no duplicates. -/
theorem nodup_map_indexed {β : Type} (f : Nat → β × Nat) (hf : ∀ i, (f i).2 = i) (n : Nat) :
    ((List.range n).map f).Nodup :=
  List.Pairwise.map f (fun a b hab h => hab (by have := congrArg Prod.snd h; rwa [hf, hf] at this))
    List.nodup_range

/-- Within one run and direction no cell repeats a (key, counter) pair, because each cell has its
own counter. -/
theorem sealsIn_nodup (d : Dir) (r : Run) (keyOf : Nat → Nat) (n : Nat) : (sealsIn d r keyOf n).Nodup :=
  nodup_map_indexed _ (fun _ => rfl) n

/-- Every cell sealed in a run and direction has a key that carries that direction and run id. -/
theorem mem_sealsIn {d : Dir} {r : Run} {keyOf : Nat → Nat} {n : Nat} {x : Key × Nat}
    (h : x ∈ sealsIn d r keyOf n) : x.1.dir = d ∧ x.1.run = r := by
  obtain ⟨i, _, rfl⟩ := List.mem_map.mp h
  exact ⟨rfl, rfl⟩

/-- A cell sealed in a run and direction shows that at least one cell was sealed there. -/
theorem mem_sealsIn_pos {d : Dir} {r : Run} {keyOf : Nat → Nat} {n : Nat} {x : Key × Nat}
    (h : x ∈ sealsIn d r keyOf n) : 0 < n := by
  obtain ⟨i, hi, _⟩ := List.mem_map.mp h
  exact Nat.zero_lt_of_lt (List.mem_range.mp hi)

/-- Every (key, counter) pair that one run seals, in either direction, has a key with that run's
id and a direction in which the run sealed at least one cell. -/
theorem mem_runSeals {x : RunLog} {k : Key × Nat} (h : k ∈ x.seals) :
    k.1.run = x.run ∧ 0 < x.cells k.1.dir := by
  rcases List.mem_append.mp h with h | h <;>
    exact (mem_sealsIn h).1 ▸ ⟨(mem_sealsIn h).2, mem_sealsIn_pos h⟩

/-- One run never seals a (key, counter) pair twice: within a direction the counters differ, and
the keys of the two directions carry different direction labels. -/
theorem RunLog.seals_nodup (x : RunLog) : x.seals.Nodup := by
  refine List.nodup_append.mpr ⟨sealsIn_nodup _ _ _ _, sealsIn_nodup _ _ _ _, ?_⟩
  intro a ha b hb hab
  have h1 := mem_sealsIn ha; have h2 := mem_sealsIn hb
  rw [hab] at h1; rw [h1.1] at h2; cases h2.1

/-! ## Results -/

/-- **No key and counter twice.**  Across all the runs in `runs`, no (key, counter) pair is
sealed twice.  The only assumption is `SenderNoncesFresh`, which leaves out runs in which a guard
sealed nothing, whatever their nonces.  Nothing is assumed about the peer's nonces, because a
guard's own nonce is enough to tell apart the runs it seals in.  Nothing is persisted.

The C ensures the assumption.  A guard draws a fresh nonce whenever it starts over
(`begin_hello`, called by `fw_init` and `fw_restart`).  It seals only once it is KEYED:
`derive_run` installs only the receive key, and the transmit lane gets K0 in `become_keyed`.
`begin_hello` is the only place that clears `keyed`, so a guard that leaves a KEYED run draws a
fresh nonce.  A guard that is not yet KEYED keeps its nonce when the peer's nonce changes
(`on_hello` records the peer's new nonce and calls `derive_run` without `begin_hello`).  So one
nonce can belong to two run ids, but then the guard sealed nothing in the earlier run. -/
theorem seals_nodup (runs : List RunLog) (fresh : SenderNoncesFresh runs) :
    (allSeals runs).Nodup := by
  induction runs with
  | nil => simp [allSeals]
  | cons x runs ih =>
    -- the assumption for the later runs
    have fresh' : SenderNoncesFresh runs := by
      intro d
      have := fresh d
      by_cases hn : 0 < x.cells d <;> simp only [List.filter_cons, hn, decide_true, decide_false,
        ite_true, Bool.false_eq_true, ite_false, List.map_cons, List.nodup_cons] at this
      · exact this.2
      · exact this
    -- in a direction this run sealed in, no later run that sealed in it has the same sender nonce
    have notLater : ∀ d, 0 < x.cells d → ∀ y ∈ runs, 0 < y.cells d →
        senderNonce d y.run ≠ senderNonce d x.run := by
      intro d hn y hy hyd heq
      have := fresh d
      simp only [List.filter_cons, hn, decide_true, ite_true, List.map_cons, List.nodup_cons] at this
      exact this.1 (List.mem_map.mpr ⟨y, List.mem_filter.mpr ⟨hy, by simpa using hyd⟩, heq⟩)
    rw [allSeals, List.flatMap_cons]
    refine List.nodup_append.mpr ⟨x.seals_nodup, ih fresh', ?_⟩
    -- this run against every later one: a shared key would mean one run id, and so one sender
    -- nonce, in a direction both runs sealed in
    intro a ha b hb hab
    subst hab
    obtain ⟨y, hmem, hb⟩ := List.mem_flatMap.mp hb
    obtain ⟨hra, hpa⟩ := mem_runSeals ha
    obtain ⟨hrb, hpb⟩ := mem_runSeals hb
    exact notLater a.1.dir hpa y hmem hpb (by rw [← hrb, hra])

/-- If each guard draws a fresh nonce in every run, whether it seals or not, no (key, counter)
pair is sealed twice.  Such nonces satisfy the assumption of `seals_nodup`. -/
theorem seals_nodup_of_fresh (runs : List RunLog)
    (fresh : (runs.map fun x => x.run.host).Nodup ∧ (runs.map fun x => x.run.acc).Nodup) :
    (allSeals runs).Nodup :=
  seals_nodup runs fun d => by
    cases d
    · exact fresh.1.sublist (List.Sublist.map _ List.filter_sublist)
    · exact fresh.2.sublist (List.Sublist.map _ List.filter_sublist)

/-- **A replayed HELLO cannot make a key recur.**  The answering guard seals under keys of a run
in which its half of the run id is its fresh nonce `freshAcc`.  None of these keys is one it
sealed under in any run `r` in which its own nonce was different, whatever the replayed half
`replayedHost` is.  The theorem is stated for the accelerator guard; the host guard's case is
the same with the two halves exchanged. -/
theorem replayed_hello_new_keys (replayedHost freshAcc : Nat) (keyOf : Nat → Nat) (n : Nat)
    (r : Run) (hfresh : r.acc ≠ freshAcc) (keyOf' : Nat → Nat) (n' : Nat) :
    ∀ k ∈ sealsIn .a2h ⟨replayedHost, freshAcc⟩ keyOf n, ∀ k' ∈ sealsIn .a2h r keyOf' n', k'.1 ≠ k.1 := by
  intro k hk k' hk' heq
  have h := (mem_sealsIn hk').2
  rw [heq, (mem_sealsIn hk).2] at h
  exact hfresh (by rw [← h])

/-! ## Sealed records (`governor.c` `seal_record`) -/

/-- A seal key as a term: its run and its epoch.  Each run has one seal root, derived from the
storage key and the run id (`become_keyed` calls `kdf10_seal_key`; `csr_seal_key_write` refuses
a second root), so a run has one sequence of records.  Record `i` is sealed under the root's sub-key
for epoch `e = i >> 24`, `AES(root, B(e,0)) || AES(root, B(e,1))`.  (The rule before the review of
2026-12-03, one key per run, is the case with all epochs equal.) -/
structure SealKey where
  run   : Run
  epoch : Nat
  deriving DecidableEq, Repr

/-- The records one seal sub-key may seal: 2^24. -/
def recordsPerKey : Nat := 16777216

/-- The limit of records per seal sub-key, 16,777,216, is 2^24. -/
theorem recordsPerKey_eq : recordsPerKey = 2 ^ 24 := rfl

/-- The key that seals record `i` of run `r` (`i >> 24` is `i / 2^24`). -/
def sealKeyOf (r : Run) (i : Nat) : SealKey := ⟨r, i / recordsPerKey⟩

/-- The `n` records sealed in run `r`, each given by its key and its sequence number.  The nonce
counter is the record's sequence number in the run (`seal_record` uses `kdf10_nonce(salt,
seal_sequence)`, and `gov_restart` restarts `seal_sequence` at 0).  Only the accelerator guard
seals records, and only while KEYED, so its runs that seal records have distinct accelerator
nonces, as argued at `seals_nodup`. -/
def recordsIn (r : Run) (n : Nat) : List (SealKey × Nat) :=
  (List.range n).map fun i => (sealKeyOf r i, i)

/-- **No (seal key, counter) pair occurs twice**, across all the runs of an accelerator guard,
provided its nonces differ across those runs. -/
theorem records_nodup (runs : List (Run × Nat)) (fresh : (runs.map fun x => x.1.acc).Nodup) :
    (runs.flatMap fun x => recordsIn x.1 x.2).Nodup := by
  induction runs with
  | nil => simp
  | cons x runs ih =>
    obtain ⟨r, n⟩ := x
    simp only [List.map_cons, List.nodup_cons] at fresh
    simp only [List.flatMap_cons, List.nodup_append]
    refine ⟨?_, ih fresh.2, ?_⟩
    · exact nodup_map_indexed _ (fun _ => rfl) n
    · intro a ha b hb hab
      subst hab
      obtain ⟨i, _, rfl⟩ := List.mem_map.mp ha
      obtain ⟨y, hmem, hb⟩ := List.mem_flatMap.mp hb
      obtain ⟨j, _, hj⟩ := List.mem_map.mp hb
      have hr : y.1 = r := congrArg (fun p => p.1.run) hj
      exact fresh.1 (List.mem_map.mpr ⟨y, hmem, by rw [hr]⟩)

/-- Among the first `n` sequence numbers, at most 2^24 fall in any one epoch `e`, and at most
`n − e · 2^24`.  The second bound is what makes the induction go through. -/
theorem epoch_count_le (e : Nat) : ∀ n : Nat,
    ((List.range n).filter (fun i => i / 16777216 = e)).length ≤ 16777216 ∧
      ((List.range n).filter (fun i => i / 16777216 = e)).length ≤ n - e * 16777216
  | 0 => by simp
  | n + 1 => by
    obtain ⟨ih1, ih2⟩ := epoch_count_le e n
    rw [List.range_succ, List.filter_append, List.length_append]
    by_cases h : n / 16777216 = e
    all_goals simp only [List.filter_cons, h, decide_true, decide_false, Bool.false_eq_true,
      ite_true, ite_false, List.filter_nil, List.length_cons, List.length_nil]
    all_goals omega

/-- **No seal sub-key seals more than 2^24 records.**  Within a run, the records under one key
are those of one epoch.  Keys of different runs are different terms, since a key names its run. -/
theorem records_per_key_le (r : Run) (n : Nat) (key : SealKey) :
    ((recordsIn r n).filter (fun x => x.1 = key)).length ≤ recordsPerKey := by
  unfold recordsIn
  rw [List.filter_map, List.length_map, ← List.countP_eq_length_filter]
  -- a record under `key` has `key`'s epoch, so `epoch_count_le` bounds their number
  refine Nat.le_trans (List.countP_mono_left fun i _ h => ?_)
    (List.countP_eq_length_filter ▸ (epoch_count_le key.epoch n).1)
  simpa [sealKeyOf, recordsPerKey] using congrArg SealKey.epoch (of_decide_eq_true h)

end CdsLink.Guard.Nonce
