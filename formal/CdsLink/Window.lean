/-!
# The receive window: a complete block is delivered, not evicted (`block.c`, PROTOCOL-edge.md 4.2)

`Replay` proves the window's *safety* (no block delivered twice).  This file proves the
liveness property it does not: a block that already holds `k` symbols is delivered, not
discarded, when a packet far ahead pushes the window forward.

The receiver keeps `W + 1` slots, `W = REORDER_WINDOW`.  A packet of a block more than `W`
blocks past the head (`next`) makes `rx_window_insert` move the head forward, dropping blocks as
it goes.  Before the fix (R1 of the external assessment, finding 7 in `formal/README.md`) it
dropped every block it passed, complete or not: `old_insert_can_drop_complete` is the
counterexample.  Now it stops at a complete head and returns `RX_DRAIN_FIRST`; the receiver
drains (`rx_window_next`) and inserts again.

The model keeps only what the loop looks at: the head, the highest block seen, and how many
symbols each block holds.  `waited` stands for `rx_window_next`'s loss timeout
(`later_packets >= LOSS_TIMEOUT_BLOCKS * m`), which is free here: any value is allowed.

* `next_gives_up_only_incomplete`: `rx_window_next` gives up only on a block short of `k`.
* `insert_never_evicts_complete`: every block the insert pushes out held fewer than `k`.
* `drain_first_head_delivered`: when the insert asks for a drain, the next drain step
  delivers the head block.
* `old_insert_can_drop_complete`: the previous loop pushed out a block holding `k`
  symbols, and on the same state the new one asks for a drain instead.
-/

namespace CdsLink.Window

/-- The window: the block to deliver next, the highest block seen, symbols held per block. -/
structure Win where
  next  : Nat
  high  : Nat
  count : Nat → Nat

/-- Wipes block `d`'s slot (`secure_zero` of the slot). -/
def clear (c : Nat → Nat) (d : Nat) : Nat → Nat := fun x => if x = d then 0 else c x

/-- The head moves on, wiping the slot it leaves. -/
def advance (s : Win) : Win := { s with next := s.next + 1, count := clear s.count s.next }

/-- One more symbol of block `b` is held. -/
def place (s : Win) (b : Nat) : Win :=
  { s with high := max s.high b, count := fun x => if x = b then s.count x + 1 else s.count x }

inductive Ins | inserted | drainFirst
  deriving DecidableEq

inductive Drain | delivered | lost | nothing
  deriving DecidableEq

/-- `rx_window_insert` for a symbol of block `b`, as fixed: while `b` is more than `W` blocks
past the head, drop the head, unless it holds `k` symbols, in which case raise `high` and ask
for a drain.  `fuel` bounds the loop (enough fuel: `b - next`).  The symbol is neither late nor
a repeat: the C answers `RX_LATE` before the loop and `RX_REPEATED` after it, placing nothing,
where `place` here always adds one. -/
def insertLoop (k W b : Nat) : Nat → Win → Ins × Win
  | 0, s => (.inserted, place s b)
  | fuel + 1, s =>
    if s.next + W < b then
      if k ≤ s.count s.next then (.drainFirst, { s with high := max s.high b })
      else insertLoop k W b fuel (advance s)
    else (.inserted, place s b)

/-- The same loop before the fix: it dropped the head whatever it held. -/
def oldInsertLoop (W b : Nat) : Nat → Win → Win
  | 0, s => place s b
  | fuel + 1, s => if s.next + W < b then oldInsertLoop W b fuel (advance s) else place s b

/-- `rx_window_next`, one step: deliver the head if it holds `k` symbols; else give it up
if a later block exists and it is too far behind (`high - next > W`) or has waited too long.
`.delivered` stands for `RX_DELIVERED` and `RX_RECOVERED`, `.lost` for `RX_LOST` and
`RX_PREJOIN` (a give-up before the join block, not counted as a loss). -/
def next (k W : Nat) (waited : Bool) (s : Win) : Drain × Win :=
  if k ≤ s.count s.next then (.delivered, advance s)
  else if s.next < s.high ∧ (s.next + W < s.high ∨ waited = true) then (.lost, advance s)
  else (.nothing, s)

/-- **The drain gives up only on incomplete blocks**: a block holding `k` symbols at the
head is always delivered. -/
theorem next_gives_up_only_incomplete {k W : Nat} {waited : Bool} {s s' : Win}
    (h : next k W waited s = (.lost, s')) : s.count s.next < k := by
  unfold next at h
  by_cases hk : k ≤ s.count s.next
  · simp [hk] at h
  · omega

/-- **The insert never pushes out a complete block**: every block between the old head and
the new one held fewer than `k` symbols. -/
theorem insert_never_evicts_complete (k W b : Nat) :
    ∀ (fuel : Nat) (s : Win) (d : Nat), s.next ≤ d → d < (insertLoop k W b fuel s).2.next →
      s.count d < k := by
  intro fuel
  induction fuel with
  | zero =>
    intro s d hd hlt
    simp [insertLoop, place] at hlt
    omega
  | succ fuel ih =>
    intro s d hd hlt
    by_cases hfar : s.next + W < b
    · by_cases hk : k ≤ s.count s.next
      · simp [insertLoop, hfar, hk] at hlt
        omega
      · simp only [insertLoop, hfar, hk, ite_true, ite_false] at hlt
        by_cases hdn : d = s.next
        · subst hdn
          omega
        · have hd' : (advance s).next ≤ d := by
            simp only [advance]
            omega
          have := ih (advance s) d hd' hlt
          simpa [advance, clear, hdn] using this
    · simp [insertLoop, hfar, place] at hlt
      omega

/-- **A complete block in the way is handed back, then delivered**: when the insert asks
for a drain, the head holds `k` symbols, so the next drain step delivers it. -/
theorem drain_first_head_delivered (k W b : Nat) (waited : Bool) :
    ∀ (fuel : Nat) (s : Win), (insertLoop k W b fuel s).1 = .drainFirst →
      (next k W waited (insertLoop k W b fuel s).2).1 = .delivered := by
  intro fuel
  induction fuel with
  | zero =>
    intro s h
    simp [insertLoop] at h
  | succ fuel ih =>
    intro s h
    by_cases hfar : s.next + W < b
    · by_cases hk : k ≤ s.count s.next
      · simp [insertLoop, hfar, hk, next]
      · simp only [insertLoop, hfar, hk, ite_true, ite_false] at h ⊢
        exact ih (advance s) h
    · simp [insertLoop, hfar] at h

/-- The assessment's case, small: `k = 2`, `W = 1`.  Block 0 holds one symbol (short),
block 1 holds two (complete, waiting behind block 0), and a packet of block 5 arrives. -/
def example0 : Win := ⟨0, 1, fun d => if d = 0 then 1 else if d = 1 then 2 else 0⟩

/-- **The previous insert lost a complete block**: it moved the head past block 1, which
held `k = 2` symbols; the fixed one stops there and asks for a drain. -/
theorem old_insert_can_drop_complete :
    example0.next ≤ 1 ∧ 1 < (oldInsertLoop 1 5 10 example0).next ∧ 2 ≤ example0.count 1 ∧
    (insertLoop 2 1 5 10 example0).1 = .drainFirst ∧ (insertLoop 2 1 5 10 example0).2.next = 1 := by
  decide

end CdsLink.Window
