/-!
# The carousel and key-frame reassembly (PROTOCOL-edge.md 3.2, 3.3; `sender.c`, `keyframe.c`)

The key rows of an era are numbered as *slots*, counting from the era's first block: key row `i`
of block `b` of the era is slot `b * key_rows + i`.  `sender.c` puts carousel fragment
`s mod cycle` in slot `s`, so the cycle restarts at the era's first block, or at the block in
which a late snapshot arrives.  (Strictly, slots count only the key rows of blocks that
`build_block` builds.  A block whose every tick is skipped is never built, so the carousel
resumes where it left off and the era has fewer slots.)

Main results, most important first:

* `fragment_repeats`: **every fragment of every object appears in every pass**, and an era
  of `slots` key rows holds `slots / cycle` whole passes (`Params.repeatsPerEra`, at least two
  by `Params.two_passes`).
* `complete_iff`, `second_pass_fills`, `complete_of_clean_pass`, `complete_mono`: **an object's
  fragments reassemble across passes**.  A fragment missed in one pass is needed only from some
  later pass, and a pass with no loss completes the object.  `keyframe.c` keeps a bitmask for
  each object (`kf_reasm_feed`) while the object keeps its reassembly slot.  There are
  `REASM_SLOTS` (6) such slots.  `take_slot` evicts the lowest-numbered object when all are taken,
  and `kf_reasm_prune` drops the objects of eras left behind.  The model assumes that the object
  keeps its slot.
* `fragment_repeats_from`, `two_passes_from`: `fragment_repeats` for a carousel that starts at
  slot `s0`; such a carousel has `(slots − s0) / cycle` passes.  Two passes still fit if
  `s0 + 2 · cycle ≤ slots`.  `Params.late_snapshot_two_passes` turns this condition into a bound
  on how late the snapshot may be, and `Params.late_snapshot_slack` evaluates that bound at the
  presets.
-/

namespace CdsLink.Carousel

/-- The slot of key row `i` in block `b` of the era, counting blocks from the era's first. -/
def slot (keyRows b i : Nat) : Nat := b * keyRows + i

/-- The carousel fragment carried in slot `s` of the era. -/
def fragAt (cycle s : Nat) : Nat := s % cycle

/-- The slot of the key row with counter `c` (PROTOCOL-edge.md 1), for block size `m` and eras
of `eraBlocks` blocks.  The row's block within its era is `block mod era_blocks`. -/
def slotOfCounter (m eraBlocks keyRows c : Nat) : Nat := slot keyRows (c / m % eraBlocks) (c % m)

/-! ## Supporting lemmas -/

/-- Every key row of a block inside the era has a slot number below the era's total of
`eraBlocks * keyRows` slots. -/
theorem slot_lt (keyRows eraBlocks b i : Nat) (hb : b < eraBlocks) (hi : i < keyRows) :
    slot keyRows b i < eraBlocks * keyRows := by
  unfold slot
  calc b * keyRows + i < b * keyRows + keyRows := Nat.add_lt_add_left hi _
    _ = (b + 1) * keyRows := by rw [Nat.succ_mul]
    _ ≤ eraBlocks * keyRows := Nat.mul_le_mul_right _ hb

/-- Every key row of an era lands in one of the era's `era_blocks × key_rows` slots. -/
theorem slotOfCounter_lt (m eraBlocks keyRows c : Nat) (hEraBlocks : 0 < eraBlocks)
    (hi : c % m < keyRows) :
    slotOfCounter m eraBlocks keyRows c < eraBlocks * keyRows :=
  slot_lt _ _ _ _ (Nat.mod_lt _ hEraBlocks) hi

/-- Slot `p * cycle + f` carries fragment `f`, because every pass repeats the whole cycle. -/
theorem fragment_in_pass (cycle f p : Nat) (hf : f < cycle) : fragAt cycle (p * cycle + f) = f := by
  simp [fragAt, Nat.mod_eq_of_lt hf]

/-- Slot `p * cycle + f` lies inside an era of `slots` slots for every pass
`p < slots / cycle`. -/
theorem pass_slot_in_era (cycle slots f p : Nat) (hf : f < cycle) (hp : p < slots / cycle) :
    p * cycle + f < slots := by
  have h1 : (p + 1) * cycle ≤ slots / cycle * cycle := Nat.mul_le_mul_right _ hp
  have h2 := Nat.div_mul_le_self slots cycle
  rw [Nat.succ_mul] at h1
  omega

/-! ## Results -/

/-- **Every fragment appears at least `slots / cycle` times in an era**: once in each pass,
and each time in a different slot. -/
theorem fragment_repeats (cycle slots f : Nat) (hf : f < cycle) :
    ∀ p, p < slots / cycle → ∃ s, s < slots ∧ fragAt cycle s = f ∧ s / cycle = p := by
  intro p hp
  refine ⟨p * cycle + f, pass_slot_in_era cycle slots f p hf hp, fragment_in_pass cycle f p hf, ?_⟩
  rw [Nat.add_comm, Nat.add_mul_div_right _ _ (by omega), Nat.div_eq_of_lt hf, Nat.zero_add]

/-! ## A late snapshot

If the era's snapshot is late, `begin_era` keeps the previous carousel and reads the box again at
each block.  When the snapshot arrives the sender resets `carousel_pos`, so the era's carousel
starts at the first slot `s0` of that block (3.3, 6.3). -/

/-- The fragment in slot `s ≥ s0` of a carousel that starts at slot `s0`. -/
def fragFrom (s0 cycle s : Nat) : Nat := (s - s0) % cycle

/-- A carousel that starts at the era's first slot is the case `s0 = 0` of a late carousel. -/
theorem fragAt_eq_fragFrom (cycle s : Nat) : fragAt cycle s = fragFrom 0 cycle s := by
  simp [fragAt, fragFrom]

/-- **In a carousel started at slot `s0`, every fragment appears `(slots − s0) / cycle` times**,
once in each pass, and each time in a different slot. -/
theorem fragment_repeats_from (cycle slots s0 f : Nat) (hf : f < cycle) :
    ∀ p, p < (slots - s0) / cycle →
      ∃ s, s0 ≤ s ∧ s < slots ∧ fragFrom s0 cycle s = f ∧ (s - s0) / cycle = p := by
  intro p hp
  obtain ⟨t, ht, hft, hpass⟩ := fragment_repeats cycle (slots - s0) f hf p hp
  exact ⟨s0 + t, by omega, by omega, by simpa [fragFrom, fragAt] using hft, by simpa using hpass⟩

/-- Two passes still fit if the carousel starts no later than two cycles before the era ends.
`Params.late_snapshot_two_passes` restates this as a bound on the block in which the snapshot
arrives. -/
theorem two_passes_from (cycle slots s0 : Nat) (hc : 0 < cycle) (h : s0 + 2 * cycle ≤ slots) :
    2 ≤ (slots - s0) / cycle := by
  rw [Nat.le_div_iff_mul_le hc]
  omega

/-! ## Reassembly across passes -/

/-- Whether fragment `i` got through in at least one of the first `passes` passes, where `lost p i`
says that fragment `i` was lost in pass `p`. -/
def got (lost : Nat → Nat → Bool) (passes i : Nat) : Bool :=
  (List.range passes).any (fun p => !lost p i)

/-- Whether an object of `total` fragments is complete after `passes` passes: every fragment got
through. -/
def complete (lost : Nat → Nat → Bool) (passes total : Nat) : Bool :=
  (List.range total).all (fun i => got lost passes i)

/-- A fragment got through exactly when one of the first `passes` passes did not lose it. -/
theorem got_iff (lost : Nat → Nat → Bool) (passes i : Nat) :
    got lost passes i = true ↔ ∃ p, p < passes ∧ lost p i = false := by
  simp [got]

/-- **An object is complete exactly when each of its fragments got through in some pass**,
whatever was lost in the others. -/
theorem complete_iff (lost : Nat → Nat → Bool) (passes total : Nat) :
    complete lost passes total = true ↔ ∀ i, i < total → ∃ p, p < passes ∧ lost p i = false := by
  simp [complete, got_iff]

/-- A pass with no loss completes the object. -/
theorem complete_of_clean_pass (lost : Nat → Nat → Bool) (passes total p : Nat) (hp : p < passes)
    (h : ∀ i, i < total → lost p i = false) : complete lost passes total = true :=
  (complete_iff lost passes total).mpr (fun i hi => ⟨p, hp, h i hi⟩)

/-- **A receiver that misses a fragment in one pass needs only that fragment from the next**:
if the second pass delivers every fragment that the first lost, two passes complete the
object. -/
theorem second_pass_fills (lost : Nat → Nat → Bool) (total : Nat)
    (h : ∀ i, i < total → lost 0 i = true → lost 1 i = false) : complete lost 2 total = true := by
  rw [complete_iff]
  intro i hi
  cases h0 : lost 0 i
  · exact ⟨0, by omega, h0⟩
  · exact ⟨1, by omega, h i hi h0⟩

/-- An object that is complete after `passes` passes is complete after any `passes' ≥ passes`
passes. -/
theorem complete_mono (lost : Nat → Nat → Bool) (passes passes' total : Nat) (h : passes ≤ passes')
    (hc : complete lost passes total = true) : complete lost passes' total = true := by
  rw [complete_iff] at hc ⊢
  intro i hi
  obtain ⟨p, hp, hl⟩ := hc i hi
  exact ⟨p, Nat.lt_of_lt_of_le hp h, hl⟩

end CdsLink.Carousel
