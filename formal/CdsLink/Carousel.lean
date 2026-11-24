/-!
# The carousel and key-frame reassembly (PROTOCOL-edge.md 3.2, 3.3; `sender.c`, `keyframe.c`)

The key rows of an era are numbered from its first block: block `b` of the era and key row
`i` is slot `b * key_rows + i`, and `sender.c` puts carousel fragment `s mod cycle` in slot
`s`, so the cycle restarts at the era's first block.

* `fragment_in_pass`, `pass_slot_in_era`: **every fragment of every object appears in every
  pass**, and an era of `slots` key rows holds `slots / cycle` whole passes
  (`Params.repeatsPerEra`, at least two by `Params.two_passes`).
* `complete_iff`, `second_pass_fills`: **fragments of an object reassemble across passes**: a
  receiver missing a fragment in one pass needs only that fragment from any later one
  (`keyframe.c` keeps a bitmask per object), and a pass with no loss completes the object.
-/

namespace CdsLink.Carousel

/-- Slot of key row `i` of block `b` within its era. -/
def slot (keyRows b i : Nat) : Nat := b * keyRows + i

/-- The carousel fragment carried in slot `s` of the era. -/
def fragAt (cycle s : Nat) : Nat := s % cycle

/-- The slot of a counter whose index is a key row (PROTOCOL-edge.md 1): its block within the
era is `block mod era_blocks`. -/
def slotOfCounter (m E keyRows c : Nat) : Nat := slot keyRows (c / m % E) (c % m)

theorem slot_lt (keyRows E b i : Nat) (hb : b < E) (hi : i < keyRows) :
    slot keyRows b i < E * keyRows := by
  unfold slot
  calc b * keyRows + i < b * keyRows + keyRows := Nat.add_lt_add_left hi _
    _ = (b + 1) * keyRows := by rw [Nat.succ_mul]
    _ ≤ E * keyRows := Nat.mul_le_mul_right _ hb

/-- Every key row of an era lands in one of its `era_blocks × key_rows` slots. -/
theorem slotOfCounter_lt (m E keyRows c : Nat) (hE : 0 < E) (hi : c % m < keyRows) :
    slotOfCounter m E keyRows c < E * keyRows :=
  slot_lt _ _ _ _ (Nat.mod_lt _ hE) hi

/-- Slot `p * cycle + f` carries fragment `f`: the `p`-th pass repeats the whole cycle. -/
theorem fragment_in_pass (cycle f p : Nat) (hf : f < cycle) : fragAt cycle (p * cycle + f) = f := by
  unfold fragAt
  rw [Nat.add_comm, Nat.add_mul_mod_self_right]
  exact Nat.mod_eq_of_lt hf

/-- That slot lies inside the era for every pass `p < slots / cycle`. -/
theorem pass_slot_in_era (cycle slots f p : Nat) (hf : f < cycle) (hp : p < slots / cycle) :
    p * cycle + f < slots := by
  have h1 : (p + 1) * cycle ≤ slots / cycle * cycle := Nat.mul_le_mul_right _ hp
  have h2 := Nat.div_mul_le_self slots cycle
  rw [Nat.succ_mul] at h1
  omega

/-- **Every fragment appears at least `slots / cycle` times per era**, once per pass, each
time in a different slot. -/
theorem fragment_repeats (cycle slots f : Nat) (hf : f < cycle) :
    ∀ p, p < slots / cycle → ∃ s, s < slots ∧ fragAt cycle s = f ∧ s / cycle = p := by
  intro p hp
  refine ⟨p * cycle + f, pass_slot_in_era cycle slots f p hf hp, fragment_in_pass cycle f p hf, ?_⟩
  have hc : 0 < cycle := by omega
  rw [Nat.add_comm, Nat.add_mul_div_right _ _ hc, Nat.div_eq_of_lt hf, Nat.zero_add]

/-! ## Reassembly across passes -/

/-- `lost p i`: fragment `i` of the object was lost in pass `p`. -/
def got (lost : Nat → Nat → Bool) (P i : Nat) : Bool := (List.range P).any (fun p => !lost p i)

/-- The object of `total` fragments is complete after `P` passes. -/
def complete (lost : Nat → Nat → Bool) (P total : Nat) : Bool :=
  (List.range total).all (fun i => got lost P i)

theorem got_iff (lost : Nat → Nat → Bool) (P i : Nat) :
    got lost P i = true ↔ ∃ p, p < P ∧ lost p i = false := by
  simp [got, List.any_eq_true, List.mem_range]

/-- **An object is complete once each of its fragments has got through in some pass**, whatever
was lost in the others. -/
theorem complete_iff (lost : Nat → Nat → Bool) (P total : Nat) :
    complete lost P total = true ↔ ∀ i, i < total → ∃ p, p < P ∧ lost p i = false := by
  simp [complete, List.all_eq_true, List.mem_range, got_iff]

/-- A pass with no loss completes the object. -/
theorem complete_of_clean_pass (lost : Nat → Nat → Bool) (P total p : Nat) (hp : p < P)
    (h : ∀ i, i < total → lost p i = false) : complete lost P total = true :=
  (complete_iff lost P total).mpr (fun i hi => ⟨p, hp, h i hi⟩)

/-- **A fragment missing from one pass needs only that fragment from the next**: if the second
pass delivers whatever the first lost, two passes complete the object. -/
theorem second_pass_fills (lost : Nat → Nat → Bool) (total : Nat)
    (h : ∀ i, i < total → lost 0 i = true → lost 1 i = false) : complete lost 2 total = true := by
  rw [complete_iff]
  intro i hi
  cases h0 : lost 0 i
  · exact ⟨0, by omega, h0⟩
  · exact ⟨1, by omega, h i hi h0⟩

/-- More passes never hurt. -/
theorem complete_mono (lost : Nat → Nat → Bool) (P P' total : Nat) (h : P ≤ P')
    (hc : complete lost P total = true) : complete lost P' total = true := by
  rw [complete_iff] at hc ⊢
  intro i hi
  obtain ⟨p, hp, hl⟩ := hc i hi
  exact ⟨p, by omega, hl⟩

end CdsLink.Carousel
