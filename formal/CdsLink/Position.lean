/-!
# Position: everything is a function of the counter (PROTOCOL-edge.md 1, 5.1)

`block = counter / m`, `index = counter mod m` and `era = block / E`, where `m` is the block
size and `E` is the era length in blocks (`era_blocks`).  This file proves that a counter can
be recovered from its block and index, that the row kinds partition a block, and that the
rounding in `choose_first_counter` starts every run on an era boundary whose first packet is a
key row.
-/

namespace CdsLink.Position

def block (m c : Nat) : Nat := c / m
def index (m c : Nat) : Nat := c % m
def era (m E c : Nat) : Nat := c / m / E

/-- The counter can be recovered from its block and index, so no two counters share a
position. -/
theorem counter_of_position (m c : Nat) : block m c * m + index m c = c := by
  unfold block index
  have := Nat.div_add_mod c m
  rw [Nat.mul_comm] at this
  exact this

theorem position_injective (m c c' : Nat)
    (hb : block m c = block m c') (hi : index m c = index m c') : c = c' := by
  rw [← counter_of_position m c, ← counter_of_position m c', hb, hi]

theorem index_lt (m c : Nat) (hm : 0 < m) : index m c < m := Nat.mod_lt _ hm

/-- The era is the counter divided by the number of packets per era. -/
theorem era_eq (m E c : Nat) : era m E c = c / (m * E) := by
  unfold era; exact Nat.div_div_eq_div_mul c m E

/-- The kinds of row in a block (section 1): key row, data row and repair. -/
inductive Row | key | data | repair
  deriving DecidableEq

def rowKind (keyRows k i : Nat) : Row :=
  if i < keyRows then .key else if i < k then .data else .repair

/-- The row kinds partition the indices of a block exactly as section 1 states. -/
theorem rowKind_spec (keyRows k i : Nat) :
    (rowKind keyRows k i = .key ↔ i < keyRows) ∧
    (rowKind keyRows k i = .data ↔ keyRows ≤ i ∧ i < k) ∧
    (rowKind keyRows k i = .repair ↔ keyRows ≤ i ∧ k ≤ i) := by
  unfold rowKind
  by_cases h1 : i < keyRows <;> by_cases h2 : i < k <;> simp [h1, h2] <;> omega

/-- The rounding in `choose_first_counter` (`peer.c`): the first era boundary at or above `N`,
when an era has `P` packets. -/
def roundUp (N P : Nat) : Nat := (N + P - 1) / P * P

/-- The first counter is at least the value that `choose_first_counter` read, so the run reuses
no counter of an earlier run (`Counter.counters_nodup`). -/
theorem le_roundUp (N P : Nat) (hP : 0 < P) : N ≤ roundUp N P := by
  unfold roundUp
  have := Nat.lt_div_mul_add (a := N + P - 1) hP
  omega

/-- ... and less than one era above that value.  So if the reserve is longer than an era, the
run starts inside the range it reserved (`Params.era_within_reserve`). -/
theorem roundUp_lt (N P : Nat) (hP : 0 < P) : roundUp N P < N + P := by
  unfold roundUp
  have := Nat.div_mul_le_self (N + P - 1) P
  omega

/-- ... and it lies on an era boundary. -/
theorem roundUp_mod (N P : Nat) : roundUp N P % P = 0 := by
  unfold roundUp; exact Nat.mul_mod_left _ _

/-- A run starts at index 0 of the first block of an era, and the row at that index is a key
row (section 5.1: "every era of a run is whole and starts with a key row"). -/
theorem first_packet_is_key_row (N m E keyRows k : Nat) (hm : 0 < m) (hE : 0 < E)
    (hkr : 0 < keyRows) :
    index m (roundUp N (m * E)) = 0 ∧
    block m (roundUp N (m * E)) % E = 0 ∧
    rowKind keyRows k (index m (roundUp N (m * E))) = .key := by
  have hP : 0 < m * E := Nat.mul_pos hm hE
  obtain ⟨q, hq⟩ : ∃ q, roundUp N (m * E) = q * (m * E) := ⟨_, rfl⟩
  have hidx : index m (roundUp N (m * E)) = 0 := by
    unfold index; rw [hq, Nat.mul_comm m E, ← Nat.mul_assoc, Nat.mul_mod_left]
  refine ⟨hidx, ?_, ?_⟩
  · unfold block
    rw [hq, ← Nat.mul_assoc, Nat.mul_comm q m, Nat.mul_assoc, Nat.mul_div_cancel_left _ hm,
      Nat.mul_mod_left]
  · rw [hidx]; unfold rowKind; simp [hkr]

/-- Successive counters move through eras in order: a later counter is never in an earlier
era. -/
theorem era_mono (m E c c' : Nat) (h : c ≤ c') : era m E c ≤ era m E c' := by
  unfold era
  exact Nat.div_le_div_right (Nat.div_le_div_right h)

/-- A block lies wholly inside one era: a counter's era depends only on its block, so all the
counters of a block share an era. -/
theorem era_of_block (m E c : Nat) : era m E c = block m c / E := rfl

end CdsLink.Position
