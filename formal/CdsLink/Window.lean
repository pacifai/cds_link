/-!
# The receive window: a complete block is delivered, not evicted (`block.c`, PROTOCOL-edge.md 4.2)

`Replay` proves the window's *safety*: no block is delivered twice.  This file proves a
liveness property that `Replay` does not: when a packet far ahead pushes the window forward, a
block that already holds `k` symbols is delivered rather than discarded.

The receiver keeps `W + 1` slots, where `W = REORDER_WINDOW`.  When a packet arrives for a block
more than `W` blocks past the head (`next`), `rx_window_insert` moves the head forward, dropping
blocks as it goes.  Before the fix (R1 of the external assessment, finding 7 in
`formal/README.md`), it dropped every block it passed, whether complete or not;
`old_insert_can_drop_complete` is the counterexample.  Now it stops when the head is complete
and returns `RX_DRAIN_FIRST`.  The receiver then drains the window (`rx_window_next`) and
retries the insert.

The model keeps only what the loop reads: the head, the highest block seen, and the number of
symbols each block holds.  The flag `waited` stands for the loss timeout of `rx_window_next`
(`later_packets >= LOSS_TIMEOUT_BLOCKS * m`).  It is left free here: any value is allowed.

* `next_gives_up_only_incomplete`: `rx_window_next` gives up only on a block that holds fewer
  than `k` symbols.
* `insert_never_evicts_complete`: every block that the insert pushes out held fewer than `k`
  symbols.
* `drain_first_head_delivered`: when the insert asks for a drain, the next drain step
  delivers the head block.
* `old_insert_can_drop_complete`: the previous loop pushed out a block holding `k`
  symbols, and from the same state the new loop asks for a drain instead.

Not modelled: the two other ways the window moves.  A rejoin (a packet more than
`REJOIN_BLOCKS` blocks past `high_block`) and the adoption of a run both restart the window with
`rx_window_reset`, which clears it without draining it, so a complete block still waiting there
is lost.  The theorems above are about the insert and the drain only.
-/

namespace CdsLink.Window

/-- The window: the block to deliver next, the highest block seen, and the number of symbols
held for each block. -/
structure Win where
  next  : Nat
  high  : Nat
  count : Nat → Nat

/-- The symbol counts `c` with the slot of block `d` wiped (`secure_zero` of the slot). -/
def clear (c : Nat → Nat) (d : Nat) : Nat → Nat := fun x => if x = d then 0 else c x

/-- The window after the head moves on by one block, wiping the slot it leaves. -/
def advance (s : Win) : Win := { s with next := s.next + 1, count := clear s.count s.next }

/-- The window after one more symbol of block `b` is placed in it; `high` rises to `b` if it
was lower. -/
def place (s : Win) (b : Nat) : Win :=
  { s with high := max s.high b, count := fun x => if x = b then s.count x + 1 else s.count x }

inductive Ins | inserted | drainFirst
  deriving DecidableEq

inductive Drain | delivered | lost | nothing
  deriving DecidableEq

/-- `rx_window_insert` for a symbol of block `b`, after the fix.  While `b` is more than `W`
blocks past the head, the loop drops the head, unless the head holds `k` symbols; in that case
it raises `high` and asks for a drain.  `fuel` bounds the loop, and `b - next` is enough fuel.
The model treats the symbol as neither late nor a repeat.  The C answers `RX_LATE` before the
loop and `RX_REPEATED` after it, and places nothing in either case, whereas `place` here always
adds a symbol. -/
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

/-- One step of `rx_window_next`.  If the head holds `k` symbols, it is delivered.  Otherwise
the head is given up if a later block exists and the head is either too far behind
(`high - next > W`) or has waited too long.  `.delivered` stands for both `RX_DELIVERED` and
`RX_RECOVERED`, and `.lost` for both `RX_LOST` and `RX_PREJOIN`.  `RX_PREJOIN` is a give-up
before the join block, which is not counted as a loss. -/
def next (k W : Nat) (waited : Bool) (s : Win) : Drain × Win :=
  if k ≤ s.count s.next then (.delivered, advance s)
  else if s.next < s.high ∧ (s.next + W < s.high ∨ waited = true) then (.lost, advance s)
  else (.nothing, s)

/-- **The drain gives up only on incomplete blocks**: when a drain step gives up the head, the
head held fewer than `k` symbols, so a head holding `k` symbols is always delivered. -/
theorem next_gives_up_only_incomplete {k W : Nat} {waited : Bool} {s s' : Win}
    (h : next k W waited s = (.lost, s')) : s.count s.next < k := by
  unfold next at h
  by_cases hk : k ≤ s.count s.next
  · simp [hk] at h
  · omega

/-- **The insert never pushes out a complete block**: every block from the old head up to, but
not including, the new head held fewer than `k` symbols. -/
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
for a drain, the head holds `k` symbols, so the next drain step delivers the head. -/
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

/-- A small instance of the assessment's case, with `k = 2` and `W = 1`.  Block 0 holds one
symbol and is incomplete.  Block 1 holds two, so it is complete and waits behind block 0.  Then a
packet of block 5 arrives. -/
def example0 : Win :=
  { next := 0, high := 1, count := fun d => if d = 0 then 1 else if d = 1 then 2 else 0 }

/-- **The previous insert lost a complete block**: on `example0` it moved the head past block 1,
which held `k = 2` symbols.  The fixed insert stops at block 1 and asks for a drain. -/
theorem old_insert_can_drop_complete :
    example0.next ≤ 1 ∧ 1 < (oldInsertLoop 1 5 10 example0).next ∧ 2 ≤ example0.count 1 ∧
    (insertLoop 2 1 5 10 example0).1 = .drainFirst ∧ (insertLoop 2 1 5 10 example0).2.next = 1 := by
  decide

end CdsLink.Window
