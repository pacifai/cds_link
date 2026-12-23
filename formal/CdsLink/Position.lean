/-!
# Position: everything is a function of the counter (PROTOCOL-edge.md 1, 5.1)

`block = counter / m`, `index = counter mod m` and `era = block / eraBlocks`, where `m` is the block
size and `eraBlocks` is the era length in blocks (`era_blocks`).  Proved here: a counter can be
recovered from its block and index, the row kinds partition a block, and the rounding in
`choose_first_counter` starts every run on an era boundary whose first packet is a key row.

Main results, most important first:

* `first_packet_is_key_row`: a run starts at index 0 of the first block of an era, and the row at
  that index is a key row.
* `position_injective`: two counters with the same block and index are equal.
* `rowKind_spec`: the row kinds partition the indices of a block as section 1 states.
* `era_mono`: a later counter is never in an earlier era.
-/

namespace CdsLink.Position

def block (m c : Nat) : Nat := c / m
def index (m c : Nat) : Nat := c % m
def era (m eraBlocks c : Nat) : Nat := c / m / eraBlocks

/-- The counter can be recovered from its block and index. -/
theorem counter_of_position (m c : Nat) : block m c * m + index m c = c :=
  Nat.div_add_mod' c m

/-- Two counters with the same block and index are equal, so no two packets share a position. -/
theorem position_injective (m c c' : Nat)
    (hb : block m c = block m c') (hi : index m c = index m c') : c = c' := by
  rw [← counter_of_position m c, ← counter_of_position m c', hb, hi]

/-- A packet's index within its block is below the block size `m`. -/
theorem index_lt (m c : Nat) (hm : 0 < m) : index m c < m := Nat.mod_lt _ hm

/-- The era is the counter divided by the number of packets per era. -/
theorem era_eq (m eraBlocks c : Nat) : era m eraBlocks c = c / (m * eraBlocks) :=
  Nat.div_div_eq_div_mul c m eraBlocks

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

/-- The first counter is less than one era above the value read, so if the reserve is longer
than an era, the run starts inside the range it reserved (`Params.era_within_reserve`). -/
theorem roundUp_lt (N P : Nat) (hP : 0 < P) : roundUp N P < N + P := by
  unfold roundUp
  have := Nat.div_mul_le_self (N + P - 1) P
  omega

/-- The first counter lies on an era boundary. -/
theorem roundUp_mod (N P : Nat) : roundUp N P % P = 0 :=
  Nat.mul_mod_left _ _

/-- A run starts at index 0 of the first block of an era, and the row at that index is a key
row (section 5.1: "every era of a run is whole and starts with a key row"). -/
theorem first_packet_is_key_row (N m eraBlocks keyRows k : Nat) (hm : 0 < m) (hkr : 0 < keyRows) :
    index m (roundUp N (m * eraBlocks)) = 0 ∧
    block m (roundUp N (m * eraBlocks)) % eraBlocks = 0 ∧
    rowKind keyRows k (index m (roundUp N (m * eraBlocks))) = .key := by
  obtain ⟨q, hq⟩ : ∃ q, roundUp N (m * eraBlocks) = m * (q * eraBlocks) :=
    ⟨_, Nat.mul_left_comm _ m eraBlocks⟩
  have hidx : index m (roundUp N (m * eraBlocks)) = 0 := by rw [hq]; exact Nat.mul_mod_right _ _
  refine ⟨hidx, ?_, ?_⟩
  · rw [hq, block, Nat.mul_div_cancel_left _ hm, Nat.mul_mod_left]
  · simp [hidx, rowKind, hkr]

/-- A later counter is never in an earlier era. -/
theorem era_mono (m eraBlocks c c' : Nat) (h : c ≤ c') : era m eraBlocks c ≤ era m eraBlocks c' :=
  Nat.div_le_div_right (Nat.div_le_div_right h)

/-- A counter's era depends only on its block, so all the counters of a block share an era. -/
theorem era_of_block (m eraBlocks c : Nat) : era m eraBlocks c = block m c / eraBlocks := rfl

end CdsLink.Position
