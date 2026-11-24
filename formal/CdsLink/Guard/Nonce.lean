/-!
# No key and counter twice, with nothing persisted (PROTOCOL-guard.md 2.2, 6.2; `fw.c` `begin_hello`)

AES-GCM fails badly if one key ever seals two messages under one nonce.  Version 9 avoids that
with a counter persisted across restarts.  The guard persists nothing; instead each guard draws
a fresh nonce for every run it offers, and the cell counter is the cell's position in the run.

Keys are terms (HKDF and SHA-256 are injective, as in `Symbolic`):

    root(d, run id) = HKDF(run id, psk || static, "cds-link/v10 root " || d)
    key            = cell_key(root, S)        S: ZERO32 for K0, or an era secret
    run id         = host nonce || accelerator nonce

What a guard seals in one run and direction is a list of cells, the `i`-th under some key of
that run and direction with counter `i` (`datapath.c`: `lane->position`).  Sealed records are
the same with the storage key and the record's sequence number.

* `seals_nodup`: over every run a host guard and an accelerator guard ever take part in, in
  both directions, no (key, counter) pair occurs twice, provided only that each guard's own
  nonces differ from run to run.  Era secrets need not be distinct, and nothing is persisted.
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

/-- The cells sealed in one run and direction: the `i`-th under the key `keyOf i` gives it
(any key of that run and direction: K0, then era keys, in any pattern), with counter `i`. -/
def sealsIn (d : Dir) (r : Run) (keyOf : Nat → Nat) (n : Nat) : List (Key × Nat) :=
  (List.range n).map fun i => (⟨d, r, keyOf i⟩, i)

/-- Everything sealed in a list of runs, each with its own key pattern and cell count per direction. -/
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

/-- **No key and counter twice.**  The only assumption: a run's host nonce differs from every
other run's host nonce, and its accelerator nonce from every other run's accelerator nonce
(each guard draws a fresh nonce for every run it offers). -/
theorem seals_nodup (runs : List (Run × (Dir → Nat → Nat) × (Dir → Nat)))
    (fresh : (runs.map fun x => x.1.host).Nodup ∧ (runs.map fun x => x.1.acc).Nodup) :
    (allSeals runs).Nodup := by
  induction runs with
  | nil => simp [allSeals]
  | cons x runs ih =>
    obtain ⟨r, keyOf, n⟩ := x
    simp only [List.map_cons, List.nodup_cons] at fresh
    obtain ⟨⟨hh, hhs⟩, ⟨ha, has⟩⟩ := fresh
    simp only [allSeals, List.flatMap_cons, List.nodup_append]
    refine ⟨⟨sealsIn_nodup _ _ _ _, sealsIn_nodup _ _ _ _, ?_⟩, ih ⟨hhs, has⟩, ?_⟩
    · -- the two directions of one run: different direction labels
      intro a ha' b hb' hab
      have h1 := mem_sealsIn ha'; have h2 := mem_sealsIn hb'
      rw [hab] at h1; rw [h1.1] at h2; cases h2.1
    · -- this run against every later one: different run ids
      intro a ha' b hb' hab
      subst hab
      have hra : a.1.run = r := by
        simp only [List.mem_append] at ha'
        rcases ha' with h | h <;> exact (mem_sealsIn h).2
      simp only [List.mem_flatMap] at hb'
      obtain ⟨⟨r', keyOf', n'⟩, hmem, hb'⟩ := hb'
      have hrb : a.1.run = r' := by
        simp only [List.mem_append] at hb'
        rcases hb' with h | h <;> exact (mem_sealsIn h).2
      have : r.host = r'.host := by rw [← hra, hrb]
      exact hh (List.mem_map.mpr ⟨⟨r', keyOf', n'⟩, hmem, this.symm⟩)

/-- **A replayed HELLO cannot make a key recur.**  The answering guard seals, in the direction it
sends, under keys of a run whose own half is its fresh nonce: none of them is a key it sealed
under in any earlier run, whatever the replayed half is. -/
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

/-- A seal key: one per run, from the storage key and the run id; its nonce is the record's
sequence number in the run. -/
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
