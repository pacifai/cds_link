/-!
# No key and counter twice, with nothing persisted (PROTOCOL-guard.md 2.2, 6.2)

`fw.c` `begin_hello`, `derive_run`; `datapath.c` `dp_tx_cell`; `governor.c` `seal_record`.

AES-GCM fails badly if one key ever seals two messages under one nonce.  Version 9 avoids that
with a counter persisted across restarts.  The guard persists nothing; instead each guard draws
a fresh nonce whenever it starts over (`begin_hello`), and the cell counter is the cell's
position in the run.

Keys are terms (HKDF and SHA-256 are injective, as in `Symbolic`):

    root(d, run id) = HKDF(run id, psk || static, "cds-link/v10 root " || d)     kdf10_root
    key            = cell_key(root, S)        S: ZERO32 for K0, or an era secret   kdf10_cell_key
    run id         = host nonce || accelerator nonce                               derive_run

What a guard seals in one run and direction is a list of cells, the `i`-th under some key of
that run and direction with counter `i` (`dp_tx_cell` seals with `lane->position`).  The nonce
is the key's 4-byte salt followed by the 64-bit counter (`kdf10_nonce`), so distinct counters
under one key are distinct nonces.  Sealed records are the same with the storage key and the
record's sequence number.

* `seals_nodup`: over every run a host guard and an accelerator guard ever take part in, in
  both directions, no (key, counter) pair occurs twice, provided each guard's nonces differ
  across the runs in which it seals.  The C ensures that, as the theorem explains.  Era secrets
  need not be distinct, and nothing is persisted.  `seals_nodup_of_fresh` is the special case
  of a fresh nonce from each guard in every run.
* `replayed_hello_new_keys`: a HELLO replayed from an earlier run makes the answering guard
  seal under keys it has never sealed under: its own half of the run id is new.
* `records_nodup`: the same for sealed records.
-/

namespace CdsLink.Guard.Nonce

inductive Dir | h2a | a2h
  deriving DecidableEq, Repr

/-- A run, by its two nonces (`run_id = host nonce || accelerator nonce`). -/
structure Run where
  host : Nat
  acc  : Nat
  deriving DecidableEq, Repr

/-- A cell key as a term: direction, run id, and the secret it was derived from (0 for K0). -/
structure Key where
  dir    : Dir
  run    : Run
  secret : Nat
  deriving DecidableEq, Repr

/-- Who seals in a direction: the host guard sends host to accelerator. -/
def sender : Dir → Bool    -- true: the host guard
  | .h2a => true
  | .a2h => false

/-- The nonce of the guard that seals in direction `d`: its own half of the run id. -/
def senderNonce : Dir → Run → Nat
  | .h2a, r => r.host
  | .a2h, r => r.acc

/-- The cells sealed in one run and direction: the `i`-th with counter `i`, under the key whose
secret is `keyOf i` (K0, then era keys, in any pattern). -/
def sealsIn (d : Dir) (r : Run) (keyOf : Nat → Nat) (n : Nat) : List (Key × Nat) :=
  (List.range n).map fun i => (⟨d, r, keyOf i⟩, i)

/-- Everything sealed in a list of runs, each with its own key pattern and cell count per
direction. -/
def allSeals (runs : List (Run × (Dir → Nat → Nat) × (Dir → Nat))) : List (Key × Nat) :=
  runs.flatMap fun ⟨r, keyOf, n⟩ => sealsIn .h2a r (keyOf .h2a) (n .h2a) ++ sealsIn .a2h r (keyOf .a2h) (n .a2h)

/-- A list `[f 0, f 1, ...]` whose entries carry their own index has no duplicates. -/
theorem nodup_map_indexed {β : Type} (f : Nat → β × Nat) (hf : ∀ i, (f i).2 = i) (n : Nat) :
    ((List.range n).map f).Nodup :=
  List.Pairwise.map f (fun a b hab h => hab (by have := congrArg Prod.snd h; rwa [hf, hf] at this))
    List.nodup_range

theorem sealsIn_nodup (d : Dir) (r : Run) (keyOf : Nat → Nat) (n : Nat) : (sealsIn d r keyOf n).Nodup := by
  exact nodup_map_indexed _ (fun _ => rfl) n

theorem mem_sealsIn {d : Dir} {r : Run} {keyOf : Nat → Nat} {n : Nat} {x : Key × Nat}
    (h : x ∈ sealsIn d r keyOf n) : x.1.dir = d ∧ x.1.run = r := by
  unfold sealsIn at h
  simp only [List.mem_map, List.mem_range] at h
  obtain ⟨i, _, rfl⟩ := h
  exact ⟨rfl, rfl⟩

/-- A direction has something in `sealsIn` only if it sealed at least one cell. -/
theorem mem_sealsIn_pos {d : Dir} {r : Run} {keyOf : Nat → Nat} {n : Nat} {x : Key × Nat}
    (h : x ∈ sealsIn d r keyOf n) : 0 < n := by
  unfold sealsIn at h
  simp only [List.mem_map, List.mem_range] at h
  obtain ⟨i, hi, _⟩ := h
  omega

/-- What one run seals, in either direction, is under that run's id, in a direction in which it
sealed at least one cell. -/
theorem mem_runSeals {r : Run} {keyOf : Dir → Nat → Nat} {n : Dir → Nat} {x : Key × Nat}
    (h : x ∈ sealsIn .h2a r (keyOf .h2a) (n .h2a) ++ sealsIn .a2h r (keyOf .a2h) (n .a2h)) :
    x.1.run = r ∧ 0 < n x.1.dir := by
  rcases List.mem_append.mp h with h | h
  · have := mem_sealsIn h; rw [this.1]; exact ⟨this.2, mem_sealsIn_pos h⟩
  · have := mem_sealsIn h; rw [this.1]; exact ⟨this.2, mem_sealsIn_pos h⟩

/-- **No key and counter twice.**  The only assumption: each guard's nonce differs across the
runs in which it seals at least one cell, in the direction it sends (`senderNonce`).  Runs in
which a guard sealed nothing are left out, whatever their nonces.  Nothing is assumed of the
peer's nonces: each guard's own nonce keeps its direction apart.

That is what the C ensures.  A guard draws a fresh nonce whenever it starts over (`begin_hello`,
called by `fw_init` and `fw_restart`).  It seals only once KEYED: `derive_run` installs only the
receive key, and the transmit lane gets K0 in `become_keyed`.  `begin_hello` is the only place
that clears `keyed`, so a guard leaves a KEYED run only under a fresh nonce.  A guard that is not
yet KEYED keeps its nonce when the peer's changes (`on_hello` records the new one and calls
`derive_run` without `begin_hello`).  So one nonce can belong to two run ids, but the guard
sealed nothing in the earlier one. -/
theorem seals_nodup (runs : List (Run × (Dir → Nat → Nat) × (Dir → Nat)))
    (fresh : ∀ d, ((runs.filter fun x => decide (0 < x.2.2 d)).map fun x => senderNonce d x.1).Nodup) :
    (allSeals runs).Nodup := by
  induction runs with
  | nil => simp [allSeals]
  | cons x runs ih =>
    obtain ⟨r, keyOf, n⟩ := x
    -- the assumption for the later runs
    have fresh' : ∀ d, ((runs.filter fun x => decide (0 < x.2.2 d)).map fun x => senderNonce d x.1).Nodup := by
      intro d
      have := fresh d
      by_cases hn : 0 < n d
      · simp only [List.filter_cons, hn, decide_true, ite_true, List.map_cons, List.nodup_cons] at this
        exact this.2
      · simpa [List.filter_cons, hn] using this
    -- in a direction this run sealed in, no later run that sealed in it has the same sender nonce
    have notLater : ∀ d, 0 < n d → ∀ y ∈ runs, 0 < y.2.2 d → senderNonce d y.1 ≠ senderNonce d r := by
      intro d hn y hy hyd heq
      have := fresh d
      simp only [List.filter_cons, hn, decide_true, ite_true, List.map_cons, List.nodup_cons] at this
      exact this.1 (List.mem_map.mpr ⟨y, List.mem_filter.mpr ⟨hy, by simpa using hyd⟩, heq⟩)
    simp only [allSeals, List.flatMap_cons, List.nodup_append]
    refine ⟨⟨sealsIn_nodup _ _ _ _, sealsIn_nodup _ _ _ _, ?_⟩, ih fresh', ?_⟩
    · -- the two directions of one run: different direction labels
      intro a ha' b hb' hab
      have h1 := mem_sealsIn ha'; have h2 := mem_sealsIn hb'
      rw [hab] at h1; rw [h1.1] at h2; cases h2.1
    · -- this run against every later one: a shared key would mean one run id, and so one sender
      -- nonce, in a direction both runs sealed in
      intro a ha' b hb' hab
      subst hab
      simp only [List.mem_flatMap] at hb'
      obtain ⟨⟨r', keyOf', n'⟩, hmem, hb'⟩ := hb'
      obtain ⟨hra, hpa⟩ := mem_runSeals ha'
      obtain ⟨hrb, hpb⟩ := mem_runSeals hb'
      exact notLater a.1.dir hpa ⟨r', keyOf', n'⟩ hmem hpb (by rw [← hrb, hra])

/-- The special case of a fresh nonce from each guard in every run, sealing or not: that implies
the assumption of `seals_nodup`. -/
theorem seals_nodup_of_fresh (runs : List (Run × (Dir → Nat → Nat) × (Dir → Nat)))
    (fresh : (runs.map fun x => x.1.host).Nodup ∧ (runs.map fun x => x.1.acc).Nodup) :
    (allSeals runs).Nodup :=
  seals_nodup runs fun d => by
    cases d
    · exact fresh.1.sublist (List.Sublist.map _ List.filter_sublist)
    · exact fresh.2.sublist (List.Sublist.map _ List.filter_sublist)

/-- **A replayed HELLO cannot make a key recur.**  The answering guard seals, in the direction it
sends, under keys of a run whose own half is its fresh nonce: none of them is a key it sealed
under in any earlier run, whatever the replayed half is.  Stated for the accelerator guard; the
host guard's case is the same with the halves exchanged. -/
theorem replayed_hello_new_keys (earlier : List Run) (replayedHost freshAcc : Nat)
    (hfresh : ∀ r ∈ earlier, r.acc ≠ freshAcc) (keyOf : Nat → Nat) (n : Nat)
    (k : Key × Nat) (hk : k ∈ sealsIn .a2h ⟨replayedHost, freshAcc⟩ keyOf n)
    (r : Run) (hr : r ∈ earlier) (keyOf' : Nat → Nat) (n' : Nat) :
    ∀ k' ∈ sealsIn .a2h r keyOf' n', k'.1 ≠ k.1 := by
  intro k' hk' heq
  have h1 := (mem_sealsIn hk).2
  have h2 := (mem_sealsIn hk').2
  rw [heq, h1] at h2
  exact hfresh r hr (by rw [← h2])

/-! ## Sealed records (`governor.c` `seal_record`) -/

/-- A run's records: one seal key per run, from the storage key and the run id (`become_keyed`:
`kdf10_seal_key`); the nonce is the record's sequence number in the run (`seal_record`:
`kdf10_nonce(salt, seal_sequence)`, and `gov_restart` restarts `seal_sequence` at 0).  Only the
accelerator guard seals records, so only its nonces need be fresh.  It seals them only while
KEYED, so the runs in which it sealed records do have distinct accelerator nonces, even in the
case noted at `seals_nodup`. -/
def recordsIn (r : Run) (n : Nat) : List (Run × Nat) := (List.range n).map fun i => (r, i)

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
      unfold recordsIn at ha
      simp only [List.mem_map, List.mem_range] at ha
      obtain ⟨i, _, rfl⟩ := ha
      simp only [List.mem_flatMap, recordsIn, List.mem_map, List.mem_range] at hb
      obtain ⟨⟨r', n'⟩, hmem, j, _, hj⟩ := hb
      simp only [Prod.mk.injEq] at hj
      exact fresh.1 (List.mem_map.mpr ⟨⟨r', n'⟩, hmem, by rw [hj.1]⟩)

end CdsLink.Guard.Nonce
