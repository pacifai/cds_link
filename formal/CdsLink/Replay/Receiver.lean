import CdsLink.Params

/-!
# Replay protection at the receiver (PROTOCOL-edge.md 4.2, 5.1; `receiver.c`, `block.c`)

The model is one receiving end of the link, through any number of its restarts:

* A packet of another run is dropped if `counter ≤ high`.  Otherwise it is tried under that run's
  `K0` and, if genuine, the run is adopted: the window restarts `REORDER_WINDOW` blocks below the
  packet's block, and the era-key table is cleared (`adopt_run`, `rx_window_reset`).
* A packet of the current run is dropped if its block is below `next_block`.
* Blocks are delivered strictly in order, and delivering a block raises `high` to the block's last
  counter.
* A jump of more than `REJOIN_BLOCKS` blocks restarts the window (`rejoin`).
* A block's application data is delivered only if the era key for the block's era is held.
* A restart loses everything in memory, and the receiver then starts from any high-water value.

The C is stricter, so whatever it delivers the model may deliver too.  `deliver_block` delivers a
block's data only if every data row and repair row of the block opened under an era key
(`delivered_k0_rows == 0`), and a row opens under `K_g` only while `K_g` is held.  The C retires
keys (`retire_era_keys`, `forget_era_keys`); the model keeps every key from the moment it is gained
until the next adoption or restart.  The C also drops packets that carry its own run id, which only
removes behaviors.

Main results, most important first:

* `data_nodup`: **no block's application data is ever delivered twice**, whatever the high-water
  file holds after a restart, even nothing.  Within one lifetime the window and the run order ensure
  this.  Across a restart it holds because the era keys and the `dk`s are erased (assumption
  `gainKey`, below).
* `window_nodup`: within one lifetime of the receiver no block is delivered twice, with or without
  its application data.
* `below_mark_not_adopted`: the rollback lock-out.  A run whose genuine counters are all at or
  below the high-water mark is never adopted for the rest of the lifetime.
* `high_mono`: within a lifetime the mark never falls (`LifeStep` is any step except a restart).
* `adopt_only_newer`: adoption moves only to newer runs.
* `rollback_redelivers`: without `RunsOrdered`, which a rolled-back counter file breaks, a block's
  data can be delivered twice.

The other parts of the receiver are in `Replay/Budget.lean` (trials of unknown runs),
`Replay/Stall.lean` (the stall alarm) and `Replay/Silence.lean` (the silence clock and the era
keys).

Assumptions (the hypotheses of the model, not proved here):

* **Genuine packets** (`Sent`, `RunsOrdered`): only the sender's packets authenticate (AEAD
  integrity), and the sender's runs are ordered by counter (`Counter.runs_ordered`).  A rolled-back
  counter file breaks `RunsOrdered` (`rollback_redelivers`).
* **Fresh era keys after a restart** (`LifeStep.gainKey`): an era key that the receiving end obtains
  after one of its restarts is for an era later than the era of every block it delivered before
  that restart.  The key's `dk` was generated after the restart, so its `EK` reaches the sender
  after every packet the sender sent before the restart.  The sender encapsulates to an `EK` only
  from the era after the one in which that `EK` arrives.  The ghost field `floor` records this:
  `floor` is above every era delivered before the last restart, and a key is gained only for an era
  at or above `floor`.
* `windowBlocks ≤ rejoinGap` (`REORDER_WINDOW ≤ REJOIN_BLOCKS`, `presets_window_le_rejoin`), so
  that a rejoin never moves the window below a block already delivered.
-/

namespace CdsLink.Replay

/-- `high` raised to at least `c` (`raise_high`). -/
def raise (o : Option Nat) (c : Nat) : Option Nat :=
  some (match o with | none => c | some h => max h c)

/-- Raising the high-water mark never lowers it. -/
theorem raise_ge (o : Option Nat) (c h : Nat) (ho : o = some h) : ∃ h', raise o c = some h' ∧ h ≤ h' := by
  subst ho; exact ⟨_, rfl, Nat.le_max_left _ _⟩

/-- The receiver's state.  The fields marked *ghost* are not in the C: they record history for
the statements below. -/
structure Rx where
  run       : Option Nat         -- the adopted peer run
  high      : Option Nat         -- the high-water mark, `high` (`high_counter` in 4.2)
  next      : Nat                -- `next_block`
  highBlock : Nat                -- `high_block`
  window    : List (Nat × Nat)   -- ghost: (run, block) pairs delivered in this lifetime
  keys      : List Nat           -- eras whose era key is held
  floor     : Nat                -- ghost: above every era delivered before the last restart
  data      : List (Nat × Nat)   -- ghost: (run, block) pairs whose app data was ever delivered

/-- A fresh receiver whose high-water file holds `savedMark` (`none` if the file holds nothing). -/
def init (savedMark : Option Nat) : Rx :=
  { run := none, high := savedMark, next := 0, highBlock := 0, window := [], keys := [], floor := 0,
    data := [] }

/-- **Assumption: genuine runs are ordered by counter** (`Counter.runs_ordered`).  `Sent (r, c)`
says that the sender's run `r` sent a genuine packet with counter `c`, where runs are numbered in
the order they started.  Every counter of a later run is assumed to be above every counter of an
earlier run. -/
def RunsOrdered (Sent : Nat × Nat → Prop) : Prop :=
  ∀ earlierRun earlierCounter laterRun laterCounter,
    Sent (earlierRun, earlierCounter) → Sent (laterRun, laterCounter) →
    earlierRun < laterRun → earlierCounter < laterCounter

section
/- The model's parameters: `m` is the block size, `windowBlocks` = `REORDER_WINDOW`,
`rejoinGap` = `REJOIN_BLOCKS`, `eraBlocks` = `era_blocks`, and `Sent` is the set of genuine packets
(by AEAD, only these authenticate). -/
variable (m windowBlocks rejoinGap eraBlocks : Nat) (Sent : Nat × Nat → Prop)

/-- One step of the receiver within one lifetime: any step except a restart. -/
inductive LifeStep : Rx → Rx → Prop
  /-- 5.3: on an authenticated packet of another run whose counter is above the mark, the receiver
  adopts that run. -/
  | adopt (s : Rx) (r c : Nat) (hs : Sent (r, c)) (hr : s.run ≠ some r)
      (hh : ∀ h, s.high = some h → h < c) :
      LifeStep s { s with run := some r, high := some c, next := c / m - windowBlocks,
                          highBlock := c / m, keys := [] }
  /-- 4.2: a packet of the current run whose block is not below the window is accepted. -/
  | accept (s : Rx) (r c : Nat) (hs : Sent (r, c)) (hr : s.run = some r) (hb : s.next ≤ c / m) :
      LifeStep s { s with high := raise s.high c, highBlock := max s.highBlock (c / m) }
  /-- 5.3: a packet of the current run whose block is more than `REJOIN_BLOCKS` blocks past
  `high_block` restarts the window at that block. -/
  | rejoin (s : Rx) (r c : Nat) (hs : Sent (r, c)) (hr : s.run = some r)
      (hj : s.highBlock + rejoinGap < c / m) :
      LifeStep s { s with high := raise s.high c, next := c / m - windowBlocks, highBlock := c / m }
  /-- Deliver the block at `next_block`, which is present and so at most `high_block`.  Its
  application data is delivered only if the era key for its era is held. -/
  | deliver (s : Rx) (r : Nat) (hr : s.run = some r) (hb : s.next ≤ s.highBlock) :
      LifeStep s { s with next := s.next + 1, high := raise s.high ((s.next + 1) * m - 1),
                          window := (r, s.next) :: s.window,
                          data := if s.next / eraBlocks ∈ s.keys then (r, s.next) :: s.data
                                  else s.data }
  /-- Give up on the block at `next_block` (`RX_LOST`), which happens only when a later block
  has been seen. -/
  | giveUp (s : Rx) (hb : s.next < s.highBlock) : LifeStep s { s with next := s.next + 1 }
  /-- An era key arrives.  **Assumption** (`gainKey` in the header): its era is at least
  `floor`, and so later than everything delivered before the last restart. -/
  | gainKey (s : Rx) (g : Nat) (hg : s.floor ≤ g) : LifeStep s { s with keys := g :: s.keys }

/-- One step of the receiver: either a step within its lifetime, or a restart. -/
inductive Step : Rx → Rx → Prop
  | life {s s' : Rx} : LifeStep m windowBlocks rejoinGap eraBlocks Sent s s' → Step s s'
  /-- The receiver stops or crashes, and restarts from any high-water value `hp`.  Everything
  in memory is lost.  The ghost `floor` moves above every era delivered so far. -/
  | restart (s : Rx) (hp : Option Nat) (fl : Nat) (hfl : s.floor ≤ fl)
      (hw : ∀ x ∈ s.window, x.2 / eraBlocks < fl) :
      Step s { run := none, high := hp, next := 0, highBlock := 0, window := [], keys := [],
               floor := fl, data := s.data }

/-- Any number of steps, restarts included. -/
inductive Reach (s0 : Rx) : Rx → Prop
  | refl : Reach s0 s0
  | step : Reach s0 s → Step m windowBlocks rejoinGap eraBlocks Sent s s' → Reach s0 s'

/-- Any number of steps within one lifetime. -/
inductive LifeReach (s0 : Rx) : Rx → Prop
  | refl : LifeReach s0 s0
  | step : LifeReach s0 s → LifeStep m windowBlocks rejoinGap eraBlocks Sent s s' →
      LifeReach s0 s'

/-- The invariant that every reachable state satisfies (`inv_reach`). -/
structure Inv (s : Rx) : Prop where
  /-- The adopted run sent a genuine packet at or below the mark. -/
  run_seen  : ∀ cur, s.run = some cur → ∃ c0 h, Sent (cur, c0) ∧ s.high = some h ∧ c0 ≤ h
  /-- Every block delivered in this lifetime belongs to the current run or an older one, and
  those of the current run are below `next`. -/
  window_ok : ∀ x ∈ s.window, ∃ cur, s.run = some cur ∧ x.1 ≤ cur ∧ (x.1 = cur → x.2 < s.next)
  /-- No block is delivered twice in this lifetime (`window_nodup`). -/
  window_nd : s.window.Nodup
  next_le   : s.next ≤ s.highBlock + 1
  /-- Every era key held is for an era at or above `floor`. -/
  keys_new  : ∀ g ∈ s.keys, s.floor ≤ g
  /-- Every block whose data was delivered was delivered in this lifetime, or is of an era
  below `floor`. -/
  data_old  : ∀ x ∈ s.data, x ∈ s.window ∨ x.2 / eraBlocks < s.floor
  /-- No block's data is ever delivered twice (`data_nodup`). -/
  data_nd   : s.data.Nodup

end

variable {m windowBlocks rejoinGap eraBlocks : Nat} {Sent : Nat × Nat → Prop}

/-! ## Supporting lemmas -/

/-- No step within one lifetime of the receiver (adopting a run, accepting a packet, rejoining,
delivering or giving up a block, gaining a key) breaks the invariant. -/
theorem inv_lifeStep (hWindowLeRejoin : windowBlocks ≤ rejoinGap)
    (hRunsOrdered : RunsOrdered Sent) {s s' : Rx} (hs : Inv eraBlocks Sent s)
    (h : LifeStep m windowBlocks rejoinGap eraBlocks Sent s s') : Inv eraBlocks Sent s' := by
  -- raising the mark keeps the current run's genuine packet at or below it
  have hraise : ∀ c cur, s.run = some cur →
      ∃ c0 h, Sent (cur, c0) ∧ raise s.high c = some h ∧ c0 ≤ h := by
    intro c cur hcur
    obtain ⟨c0, h, hc0, hhigh, hle⟩ := hs.run_seen cur hcur
    obtain ⟨h', he, hhh⟩ := raise_ge s.high c h hhigh
    exact ⟨c0, h', hc0, he, by omega⟩
  -- moving `next` up keeps the delivered blocks of the current run below it
  have hwin : ∀ n, s.next ≤ n → ∀ x ∈ s.window,
      ∃ cur, s.run = some cur ∧ x.1 ≤ cur ∧ (x.1 = cur → x.2 < n) := by
    intro n hn x hx
    obtain ⟨cur, hcur, hle, hlt⟩ := hs.window_ok x hx
    exact ⟨cur, hcur, hle, fun h => Nat.lt_of_lt_of_le (hlt h) hn⟩
  have hnext := hs.next_le
  cases h with
  | adopt r c hsent hr hh =>
    -- the new run is newer than the current one
    have hnew : ∀ cur, s.run = some cur → cur < r := by
      intro cur hcur
      obtain ⟨c0, h, hc0, hhigh, hle⟩ := hs.run_seen cur hcur
      have := hh h hhigh
      have := hRunsOrdered r c cur c0 hsent hc0
      have : cur ≠ r := fun heq => hr (heq ▸ hcur)
      omega
    refine ⟨?_, ?_, hs.window_nd, ?_, ?_, hs.data_old, hs.data_nd⟩
    · intro cur hcur; simp at hcur; subst hcur; exact ⟨c, c, hsent, rfl, Nat.le_refl _⟩
    · intro x hx
      obtain ⟨cur, hcur, hle, _⟩ := hs.window_ok x hx
      have := hnew cur hcur
      exact ⟨r, rfl, by omega, fun h => by omega⟩
    · simp; omega
    · simp
  | accept r c hsent hr hb =>
    refine ⟨hraise c, hs.window_ok, hs.window_nd, ?_, hs.keys_new, hs.data_old, hs.data_nd⟩
    simp; omega
  | rejoin r c hsent hr hj =>
    -- `windowBlocks ≤ rejoinGap`: the window restarts above every block delivered
    have hmono : s.next ≤ c / m - windowBlocks := by omega
    refine ⟨hraise c, hwin _ hmono, hs.window_nd, ?_, hs.keys_new, hs.data_old, hs.data_nd⟩
    simp; omega
  | deliver r hr hb =>
    have hnot : (r, s.next) ∉ s.window := by
      intro hmem
      obtain ⟨cur, hcur, _, hlt⟩ := hs.window_ok _ hmem
      rw [hr] at hcur; cases hcur
      exact Nat.lt_irrefl _ (hlt rfl)
    refine ⟨hraise _, ?_, List.nodup_cons.mpr ⟨hnot, hs.window_nd⟩, ?_, hs.keys_new, ?_, ?_⟩
    · intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · exact ⟨r, hr, Nat.le_refl _, fun _ => Nat.lt_succ_self _⟩
      · exact hwin _ (Nat.le_succ _) x hx
    · simp; omega
    · intro x hx
      have hx' : x ∈ (r, s.next) :: s.data := by
        split at hx
        · exact hx
        · exact List.mem_cons_of_mem _ hx
      rcases List.mem_cons.mp hx' with rfl | hx'
      · exact Or.inl (List.mem_cons_self ..)
      · exact (hs.data_old x hx').imp (List.mem_cons_of_mem _) id
    · -- the block is new in this lifetime, and its era key is not older than `floor`
      show (if s.next / eraBlocks ∈ s.keys then (r, s.next) :: s.data else s.data).Nodup
      split
      next hk =>
        refine List.nodup_cons.mpr ⟨fun hmem => ?_, hs.data_nd⟩
        rcases hs.data_old _ hmem with h | h
        · exact hnot h
        · have := hs.keys_new _ hk; simp at h; omega
      next => exact hs.data_nd
  | giveUp hb =>
    refine ⟨hs.run_seen, hwin _ (Nat.le_succ _), hs.window_nd, ?_, hs.keys_new, hs.data_old,
      hs.data_nd⟩
    simp; omega
  | gainKey g hg =>
    exact ⟨hs.run_seen, hs.window_ok, hs.window_nd, hs.next_le,
      List.forall_mem_cons.mpr ⟨hg, hs.keys_new⟩, hs.data_old, hs.data_nd⟩

/-- A restart does not break the invariant either, so no step of the receiver does. -/
theorem inv_step (hWindowLeRejoin : windowBlocks ≤ rejoinGap) (hRunsOrdered : RunsOrdered Sent)
    {s s' : Rx} (hs : Inv eraBlocks Sent s)
    (h : Step m windowBlocks rejoinGap eraBlocks Sent s s') : Inv eraBlocks Sent s' := by
  cases h with
  | life h => exact inv_lifeStep hWindowLeRejoin hRunsOrdered hs h
  | restart hp fl hfl hw =>
    -- the memory is wiped; data delivered so far is now all below the new `floor`
    refine ⟨by simp, by simp, by simp, by simp, by simp, fun x hx => Or.inr ?_, hs.data_nd⟩
    rcases hs.data_old x hx with h | h
    · exact hw x h
    · exact Nat.lt_of_lt_of_le h hfl

/-- So the invariant holds in every state the receiver can reach, through any number of restarts and
whatever its high-water file held at the start. -/
theorem inv_reach (hWindowLeRejoin : windowBlocks ≤ rejoinGap) (hRunsOrdered : RunsOrdered Sent)
    {savedMark : Option Nat} {s : Rx}
    (hReach : Reach m windowBlocks rejoinGap eraBlocks Sent (init savedMark) s) :
    Inv eraBlocks Sent s := by
  induction hReach with
  | refl => constructor <;> simp [init]
  | step _ hst ih => exact inv_step hWindowLeRejoin hRunsOrdered ih hst

/-! ## Results -/

/-- **Application data is never delivered twice**, across any number of restarts of the
receiver and whatever its high-water file holds after each. -/
theorem data_nodup (hWindowLeRejoin : windowBlocks ≤ rejoinGap) (hRunsOrdered : RunsOrdered Sent)
    {savedMark : Option Nat} {s : Rx}
    (hReach : Reach m windowBlocks rejoinGap eraBlocks Sent (init savedMark) s) : s.data.Nodup :=
  (inv_reach hWindowLeRejoin hRunsOrdered hReach).data_nd

/-- **Within one lifetime of the receiver no block is delivered twice.** -/
theorem window_nodup (hWindowLeRejoin : windowBlocks ≤ rejoinGap)
    (hRunsOrdered : RunsOrdered Sent)
    {savedMark : Option Nat} {s : Rx}
    (hReach : Reach m windowBlocks rejoinGap eraBlocks Sent (init savedMark) s) : s.window.Nodup :=
  (inv_reach hWindowLeRejoin hRunsOrdered hReach).window_nd

/-- `REORDER_WINDOW`, `REJOIN_BLOCKS` and `STALL_ERAS` (`edge/include/constants.h`). -/
def reorderWindow : Nat := 8
def rejoinBlocks : Nat := 1000
def stallEras : Nat := 3

/-- The C presets satisfy the hypothesis `windowBlocks ≤ rejoinGap` of the results above. -/
theorem presets_window_le_rejoin : reorderWindow ≤ rejoinBlocks := by decide

/-- **The high-water mark never falls within one lifetime of the receiver** (5.1: it moves
only on authenticated packets, and only upward).  Only a restart (`Step.restart`) can lower
it. -/
theorem high_mono {s s' : Rx} (h : LifeStep m windowBlocks rejoinGap eraBlocks Sent s s') :
    ∀ mark, s.high = some mark → ∃ mark', s'.high = some mark' ∧ mark ≤ mark' := by
  intro mark hhv
  cases h with
  | adopt _ c _ _ hh => exact ⟨c, rfl, Nat.le_of_lt (hh mark hhv)⟩
  | accept | rejoin | deliver => exact raise_ge _ _ _ hhv
  | giveUp | gainKey => exact ⟨mark, hhv, Nat.le_refl _⟩

/-- **A rolled-back counter file locks the sender out for the rest of the receiver's lifetime**
(5.1).  Suppose the mark is `mark` and every genuine counter of run `r` is at or below it, as when
the sender has restarted from a rolled-back file and not yet passed the mark.  Then the receiver
never moves to run `r` before its own next restart: adoption needs a counter above the mark
(`process_packet` drops the others as `old_run`), and the mark only rises.  By
`rollback_lockout_alarms`, such a lock-out raises the stall alarm. -/
theorem below_mark_not_adopted {s0 s : Rx} {r mark : Nat}
    (hReach : LifeReach m windowBlocks rejoinGap eraBlocks Sent s0 s)
    (hMark : s0.high = some mark) (hBelowMark : ∀ c, Sent (r, c) → c ≤ mark)
    (hRun : s.run = some r) : s0.run = some r := by
  -- along the way the mark stays at or above `mark`, and the run is `r` only if it was at `s0`
  suffices H : (∃ mark', s.high = some mark' ∧ mark ≤ mark') ∧
      (s.run = some r → s0.run = some r) from H.2 hRun
  clear hRun
  induction hReach with
  | refl => exact ⟨⟨mark, hMark, Nat.le_refl _⟩, id⟩
  | step _ hst ih =>
    obtain ⟨⟨mark', hs, hle⟩, hrun⟩ := ih
    obtain ⟨mark'', hs', hle'⟩ := high_mono hst mark' hs
    refine ⟨⟨mark'', hs', Nat.le_trans hle hle'⟩, fun hr' => ?_⟩
    cases hst with
    | adopt r' c hsent _ hlt =>
      simp only [Option.some.injEq] at hr'; subst hr'
      -- `adopt` needs `mark' < c`, but `c ≤ mark ≤ mark'`
      have := hlt mark' hs; have := hBelowMark c hsent; omega
    | accept | rejoin | deliver | giveUp | gainKey => exact hrun hr'

/-- **Adoption only ever moves to a newer run**: from any reachable state, a step from run `cur` to
run `r` has `cur ≤ r`.  Every counter of an older run is below a counter of the current run that
is at or below the mark, so none passes the check `high < counter`. -/
theorem adopt_only_newer (hWindowLeRejoin : windowBlocks ≤ rejoinGap)
    (hRunsOrdered : RunsOrdered Sent) {savedMark : Option Nat} {s s' : Rx}
    (hReach : Reach m windowBlocks rejoinGap eraBlocks Sent (init savedMark) s)
    (hStep : LifeStep m windowBlocks rejoinGap eraBlocks Sent s s') {cur r : Nat}
    (hRunBefore : s.run = some cur) (hRunAfter : s'.run = some r) : cur ≤ r := by
  cases hStep
  case adopt r' c hsent _ hh =>
    simp only [Option.some.injEq] at hRunAfter; subst hRunAfter
    obtain ⟨c0, h, hc0, hhigh, hle⟩ :=
      (inv_reach hWindowLeRejoin hRunsOrdered hReach).run_seen cur hRunBefore
    -- an older run's counter `c` would be below `c0 ≤ h < c`
    have := hh h hhigh
    have := hRunsOrdered r' c cur c0 hsent hc0
    omega
  -- every other step keeps the run
  all_goals exact Nat.le_of_eq (Option.some.inj (hRunBefore.symm.trans hRunAfter))

/-! ## Without `RunsOrdered`: a rolled-back counter file

`data_nodup` and `window_nodup` assume `RunsOrdered`, which a rolled-back counter file breaks (5.1):
the sender's later run then sends counters below some that an earlier run already sent.  Without
`RunsOrdered` a block's data can be delivered twice.  The example uses the forward preset's sizes
(`m = 22`, `REORDER_WINDOW = 8`, `REJOIN_BLOCKS = 1000`, eras of 90 blocks), so the other
hypothesis, `windowBlocks ≤ rejoinGap`, holds.  Run 1 sends counters 110 and 154 (blocks 5 and 7).
Run 2, started from a rolled-back counter file, sends 132 (block 6).  The receiver adopts run 1 and
delivers its block 0, then adopts run 2, since 132 is above the mark.  A held-back packet of run 1,
counter 154, is then above the mark again: run 1 is adopted once more, its window starts again at
block 0, and block 0 is delivered a second time, with its data.  The data needs the era key of era 0
to be gained again, which the model allows (`gainKey`).  A real attacker would have to replay that
era's key rows and every row of the block, so this is unlikely in practice.  But nothing above
excludes it once the counter file is rolled back.
-/

/-- The genuine packets of the example: run 1's counters 110 and 154, and run 2's counter 132. -/
def SentRollback : Nat × Nat → Prop := fun p => p = (1, 110) ∨ p = (1, 154) ∨ p = (2, 132)

/-- **A rolled-back counter file can make the receiver deliver a block's data twice** (part of
finding 2 in `formal/README.md`): the runs of `SentRollback` are not ordered,
and from a fresh receiver a state is reachable whose delivered data has a duplicate. -/
theorem rollback_redelivers :
    ¬ RunsOrdered SentRollback ∧
      ∃ s, Reach 22 8 1000 90 SentRollback (init none) s ∧ ¬ s.data.Nodup := by
  refine ⟨fun h => ?_, ?_⟩
  · have := h 1 154 2 132 (by simp [SentRollback]) (by simp [SentRollback]) (by decide)
    omega
  -- 1. adopt run 1 at 110 (block 5): `next = 5 - 8 = 0`, `highBlock = 5`
  let s1 : Rx :=
    { init none with run := some 1, high := some 110, next := 0, highBlock := 5, keys := [] }
  have r1 : Reach 22 8 1000 90 SentRollback (init none) s1 :=
    .step .refl (.life (.adopt (init none) 1 110 (by simp [SentRollback]) (by simp [init])
      (by simp [init])))
  -- 2. gain the era-0 key (the floor is 0)
  let s2 : Rx := { s1 with keys := 0 :: s1.keys }
  have r2 : Reach 22 8 1000 90 SentRollback (init none) s2 :=
    .step r1 (.life (.gainKey s1 0 (by simp [s1, init])))
  -- 3. deliver block 0 of run 1, with its data
  let s3 : Rx :=
    { s2 with next := s2.next + 1, high := raise s2.high ((s2.next + 1) * 22 - 1),
              window := (1, s2.next) :: s2.window,
              data := if s2.next / 90 ∈ s2.keys then (1, s2.next) :: s2.data else s2.data }
  have r3 : Reach 22 8 1000 90 SentRollback (init none) s3 :=
    .step r2 (.life (.deliver s2 1 (by simp [s2, s1]) (by simp [s2, s1])))
  -- 4. adopt run 2 at 132, above the mark 110
  let s4 : Rx :=
    { s3 with run := some 2, high := some 132, next := 132 / 22 - 8, highBlock := 132 / 22,
              keys := [] }
  have r4 : Reach 22 8 1000 90 SentRollback (init none) s4 :=
    .step r3 (.life (.adopt s3 2 132 (by simp [SentRollback]) (by simp [s3, s2, s1])
      (by intro h hh; simp [s3, s2, s1, raise] at hh; omega)))
  -- 5. a held-back packet of run 1 at 154, above the mark 132: run 1 is adopted again
  let s5 : Rx :=
    { s4 with run := some 1, high := some 154, next := 154 / 22 - 8, highBlock := 154 / 22,
              keys := [] }
  have r5 : Reach 22 8 1000 90 SentRollback (init none) s5 :=
    .step r4 (.life (.adopt s4 1 154 (by simp [SentRollback]) (by simp [s4])
      (by intro h hh; simp [s4] at hh; omega)))
  -- 6. the era-0 key again
  let s6 : Rx := { s5 with keys := 0 :: s5.keys }
  have r6 : Reach 22 8 1000 90 SentRollback (init none) s6 :=
    .step r5 (.life (.gainKey s5 0 (by simp [s5, s4, s3, s2, s1, init])))
  -- 7. block 0 of run 1 is delivered a second time, with its data
  let s7 : Rx :=
    { s6 with next := s6.next + 1, high := raise s6.high ((s6.next + 1) * 22 - 1),
              window := (1, s6.next) :: s6.window,
              data := if s6.next / 90 ∈ s6.keys then (1, s6.next) :: s6.data else s6.data }
  have r7 : Reach 22 8 1000 90 SentRollback (init none) s7 :=
    .step r6 (.life (.deliver s6 1 (by simp [s6, s5]) (by simp [s6, s5])))
  refine ⟨s7, r7, ?_⟩
  simp [s7, s6, s5, s4, s3, s2, s1, init]

end CdsLink.Replay
