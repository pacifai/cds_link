import CdsLink.Params

/-!
# Replay protection at the receiver (PROTOCOL-edge.md 4.2, 5.1, 5.3; `receiver.c`, `block.c`)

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

Results:

* `data_nodup`: **no block's application data is ever delivered twice**, whatever the high-water
  file holds after a restart, even nothing.  Within one lifetime the window and the run order ensure
  this; across a restart, the erasure of the era keys and of the `dk`s does (assumption `gainKey`,
  below).
* `window_nodup`: within one lifetime of the receiver no block is delivered twice, with or without
  its application data.
* `high_mono`: within a lifetime the mark never falls (`LifeStep` is any step except a restart).
* `below_mark_not_adopted`: the rollback lock-out: a run whose genuine counters are all at or below
  the mark is never adopted for the rest of the lifetime.
* `adopt_only_newer`: adoption moves only to newer runs.
* `trials_le`, `two_kinds_trials_le`, `first_trial_allowed`: for each kind, at most one trial of an
  unknown run per `m` datagrams, plus one, whatever spacing of at least `m` is chosen at each trial
  (the C draws it from `[m, 2m)`); and a fresh receiver may try the very first datagram.
* `lockout_alarms`, `stall_threshold`: datagrams that never restart the stall clock raise the alarm
  once every `T + 1` datagrams, where `T` is the number of packets in three eras.
* `lockout_alarms_in_receiver`, `rollback_lockout_alarms`: with the clock modeled inside the
  receiver, the datagrams of a lock-out never restart it, as long as each is a forgery or a packet
  of another run at or below the mark.
* `replays_cannot_silence`: nor can replays of packets of the current run that the window has
  already taken in keep the alarm quiet.
* `old_rule_replay_silences_alarm`: before the fix of finding 10 (`formal/README.md`), such a replay
  kept the alarm quiet indefinitely when its block was one the window was still waiting on.
* `rollback_redelivers`: without `RunsOrdered`, which a rolled-back counter file breaks, a block's
  data can be delivered twice.
* `junk_cannot_silence`, `stale_traffic_wipes_keys`: with the silence clock in time, restarted only
  by a fresh packet (one the window takes in as new), the era keys are wiped at least once every `S`
  ticks of 50 ms and at least once every `2 (T + 1)` datagrams while no packet is fresh, whatever
  else arrives and at any rate.
* `fresh_k0_spares_one_alarm`: why `2 (T + 1)` and not `T + 1`: the first count alarm after a new
  packet under `K0` spares the keys.
* `old_rule_junk_keeps_keys`: before the fix of finding 11, junk kept the silence alarm quiet and
  the era keys in memory indefinitely.
* `auth_rule_replays_silence`, `timeout_rule_junk_stuck`: the first fix, which restarted the silence
  clock on any authenticated packet and counted `recv()` timeouts, still let replays, and junk at
  one datagram per timeout or faster, keep the silence alarm quiet.

Assumptions (the hypotheses of the model, not proved here):

* **Genuine packets** (`Sent`, `RunsOrdered`): only the sender's packets authenticate (AEAD
  integrity), and the sender's runs are ordered by counter (`Counter.runs_ordered`).  A rolled-back
  counter file breaks `RunsOrdered` (`rollback_redelivers`).
* **Fresh era keys after a restart** (`LifeStep.gainKey`): an era key that the receiving end obtains
  after one of its restarts is for an era later than every block it delivered before that restart.
  The key's `dk` was generated after the restart, so its `EK` reaches the sender after every packet
  the sender sent before the restart, and the sender encapsulates to an `EK` only from the era after
  the one in which it arrives.  The ghost field `floor` records this: it is above every era
  delivered before the last restart, and a key is gained only for an era at or above `floor`.
* `W ≤ J` (`REORDER_WINDOW ≤ REJOIN_BLOCKS`, `presets_window_le_rejoin`), so that a rejoin never
  moves the window below a block already delivered.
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

/-- A fresh receiver whose high-water file holds `h0` (`none` if the file holds nothing). -/
def init (h0 : Option Nat) : Rx :=
  { run := none, high := h0, next := 0, highBlock := 0, window := [], keys := [], floor := 0,
    data := [] }

/-- **Assumption: genuine runs are ordered by counter** (`Counter.runs_ordered`).  `Sent (r, c)`
says that the sender's run `r` sent a genuine packet with counter `c`, where runs are numbered in
the order they started.  Every counter of a later run is assumed to be above every counter of an
earlier run. -/
def RunsOrdered (Sent : Nat × Nat → Prop) : Prop :=
  ∀ r c r' c', Sent (r, c) → Sent (r', c') → r < r' → c < c'

section
/- The model's parameters: `m` is the block size, `W` = `REORDER_WINDOW`, `J` = `REJOIN_BLOCKS`,
`E` = `era_blocks`, and `Sent` is the set of genuine packets (by AEAD, only these
authenticate). -/
variable (m W J E : Nat) (Sent : Nat × Nat → Prop)

/-- One step of the receiver within one lifetime: any step except a restart. -/
inductive LifeStep : Rx → Rx → Prop
  /-- 5.3: an authenticated packet of another run, with its counter above the mark: the receiver
  adopts that run. -/
  | adopt (s : Rx) (r c : Nat) (hs : Sent (r, c)) (hr : s.run ≠ some r)
      (hh : ∀ h, s.high = some h → h < c) :
      LifeStep s { s with run := some r, high := some c, next := c / m - W, highBlock := c / m,
                          keys := [] }
  /-- 4.2: a packet of the current run whose block is not below the window is accepted. -/
  | accept (s : Rx) (r c : Nat) (hs : Sent (r, c)) (hr : s.run = some r) (hb : s.next ≤ c / m) :
      LifeStep s { s with high := raise s.high c, highBlock := max s.highBlock (c / m) }
  /-- 5.3: a packet of the current run whose block is more than `REJOIN_BLOCKS` blocks past
  `high_block` restarts the window at that block. -/
  | rejoin (s : Rx) (r c : Nat) (hs : Sent (r, c)) (hr : s.run = some r)
      (hj : s.highBlock + J < c / m) :
      LifeStep s { s with high := raise s.high c, next := c / m - W, highBlock := c / m }
  /-- Deliver the block at `next_block`, which is present and so at most `high_block`.  Its
  application data is delivered only if the era key for its era is held. -/
  | deliver (s : Rx) (r : Nat) (hr : s.run = some r) (hb : s.next ≤ s.highBlock) :
      LifeStep s { s with next := s.next + 1, high := raise s.high ((s.next + 1) * m - 1),
                          window := (r, s.next) :: s.window,
                          data := if s.next / E ∈ s.keys then (r, s.next) :: s.data else s.data }
  /-- Give up on the block at `next_block` (`RX_LOST`), which happens only when a later block
  has been seen. -/
  | giveUp (s : Rx) (hb : s.next < s.highBlock) : LifeStep s { s with next := s.next + 1 }
  /-- An era key arrives.  **Assumption** (`gainKey` in the header): its era is at least
  `floor`, and so later than everything delivered before the last restart. -/
  | gainKey (s : Rx) (g : Nat) (hg : s.floor ≤ g) : LifeStep s { s with keys := g :: s.keys }

/-- One step of the receiver: either a step within its lifetime, or a restart. -/
inductive Step : Rx → Rx → Prop
  | life {s s' : Rx} : LifeStep m W J E Sent s s' → Step s s'
  /-- The receiver stops or crashes, and restarts from any high-water value `hp`.  Everything
  in memory is lost.  The ghost `floor` moves above every era delivered so far. -/
  | restart (s : Rx) (hp : Option Nat) (fl : Nat) (hfl : s.floor ≤ fl)
      (hw : ∀ x ∈ s.window, x.2 / E < fl) :
      Step s { run := none, high := hp, next := 0, highBlock := 0, window := [], keys := [],
               floor := fl, data := s.data }

/-- Any number of steps, restarts included. -/
inductive Reach (s0 : Rx) : Rx → Prop
  | refl : Reach s0 s0
  | step : Reach s0 s → Step m W J E Sent s s' → Reach s0 s'

/-- Any number of steps within one lifetime. -/
inductive LifeReach (s0 : Rx) : Rx → Prop
  | refl : LifeReach s0 s0
  | step : LifeReach s0 s → LifeStep m W J E Sent s s' → LifeReach s0 s'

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
  data_old  : ∀ x ∈ s.data, x ∈ s.window ∨ x.2 / E < s.floor
  /-- No block's data is ever delivered twice (`data_nodup`). -/
  data_nd   : s.data.Nodup

end

variable {m W J E : Nat} {Sent : Nat × Nat → Prop}

/-- No step within one lifetime of the receiver (adopting a run, accepting a packet, rejoining,
delivering or giving up a block, gaining a key) breaks the invariant. -/
theorem inv_lifeStep (hWJ : W ≤ J) (hord : RunsOrdered Sent)
    {s s' : Rx} (hs : Inv E Sent s) (h : LifeStep m W J E Sent s s') : Inv E Sent s' := by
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
      have := hord r c cur c0 hsent hc0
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
    -- `W ≤ J`: the window restarts above every block delivered
    have hmono : s.next ≤ c / m - W := by omega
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
      show (if s.next / E ∈ s.keys then (r, s.next) :: s.data else s.data).Nodup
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
theorem inv_step (hWJ : W ≤ J) (hord : RunsOrdered Sent)
    {s s' : Rx} (hs : Inv E Sent s) (h : Step m W J E Sent s s') : Inv E Sent s' := by
  cases h with
  | life h => exact inv_lifeStep hWJ hord hs h
  | restart hp fl hfl hw =>
    -- the memory is wiped; data delivered so far is now all below the new `floor`
    refine ⟨by simp, by simp, by simp, by simp, by simp, fun x hx => Or.inr ?_, hs.data_nd⟩
    rcases hs.data_old x hx with h | h
    · exact hw x h
    · exact Nat.lt_of_lt_of_le h hfl

/-- So the invariant holds in every state the receiver can reach, through any number of restarts and
whatever its high-water file held at the start. -/
theorem inv_reach (hWJ : W ≤ J) (hord : RunsOrdered Sent)
    {h0 : Option Nat} {s : Rx} (h : Reach m W J E Sent (init h0) s) : Inv E Sent s := by
  induction h with
  | refl => constructor <;> simp [init]
  | step _ hst ih => exact inv_step hWJ hord ih hst

/-- **Application data is never delivered twice**, across any number of restarts of the
receiver and whatever its high-water file holds after each. -/
theorem data_nodup (hWJ : W ≤ J) (hord : RunsOrdered Sent)
    {h0 : Option Nat} {s : Rx} (h : Reach m W J E Sent (init h0) s) : s.data.Nodup :=
  (inv_reach hWJ hord h).data_nd

/-- **Within one lifetime of the receiver no block is delivered twice.** -/
theorem window_nodup (hWJ : W ≤ J) (hord : RunsOrdered Sent)
    {h0 : Option Nat} {s : Rx} (h : Reach m W J E Sent (init h0) s) : s.window.Nodup :=
  (inv_reach hWJ hord h).window_nd

/-- `REORDER_WINDOW`, `REJOIN_BLOCKS` and `STALL_ERAS` (`edge/include/constants.h`). -/
def reorderWindow : Nat := 8
def rejoinBlocks : Nat := 1000
def stallEras : Nat := 3

/-- The C presets satisfy the hypothesis `W ≤ J` of the results above. -/
theorem presets_window_le_rejoin : reorderWindow ≤ rejoinBlocks := by decide

/-- **The high-water mark never falls within one lifetime of the receiver** (5.1: it moves
only on authenticated packets, and only upward).  Only a restart (`Step.restart`) can lower
it. -/
theorem high_mono {s s' : Rx} (h : LifeStep m W J E Sent s s') :
    ∀ hv, s.high = some hv → ∃ hv', s'.high = some hv' ∧ hv ≤ hv' := by
  intro hv hhv
  cases h with
  | adopt _ c _ _ hh => exact ⟨c, rfl, Nat.le_of_lt (hh hv hhv)⟩
  | accept | rejoin | deliver => exact raise_ge _ _ _ hhv
  | giveUp | gainKey => exact ⟨hv, hhv, Nat.le_refl _⟩

/-- **A rolled-back counter file locks the sender out for the rest of the receiver's lifetime**
(5.1).  If the mark is `hv` and every genuine counter of run `r` is at or below it, as when the
sender has restarted from a rolled-back file and not yet passed the mark, the receiver never moves
to run `r` before its own next restart: adoption needs a counter above the mark (`process_packet`
drops the others as `old_run`), and the mark only rises.  By `rollback_lockout_alarms`, such a
lock-out raises the stall alarm. -/
theorem below_mark_not_adopted {s0 s : Rx} {r hv : Nat} (h : LifeReach m W J E Sent s0 s)
    (hh : s0.high = some hv) (hlow : ∀ c, Sent (r, c) → c ≤ hv) (hr : s.run = some r) :
    s0.run = some r := by
  -- along the way the mark stays at or above `hv`, and the run is `r` only if it was at `s0`
  suffices H : (∃ hv', s.high = some hv' ∧ hv ≤ hv') ∧ (s.run = some r → s0.run = some r) from
    H.2 hr
  clear hr
  induction h with
  | refl => exact ⟨⟨hv, hh, Nat.le_refl _⟩, id⟩
  | step _ hst ih =>
    obtain ⟨⟨hv', hs, hle⟩, hrun⟩ := ih
    obtain ⟨hv'', hs', hle'⟩ := high_mono hst hv' hs
    refine ⟨⟨hv'', hs', Nat.le_trans hle hle'⟩, fun hr' => ?_⟩
    cases hst with
    | adopt r' c hsent _ hlt =>
      simp only [Option.some.injEq] at hr'; subst hr'
      -- `adopt` needs `hv' < c`, but `c ≤ hv ≤ hv'`
      have := hlt hv' hs; have := hlow c hsent; omega
    | accept | rejoin | deliver | giveUp | gainKey => exact hrun hr'

/-- **Adoption only ever moves to a newer run**: from any reachable state, a step from run `cur` to
run `r` has `cur ≤ r`.  Every counter of an older run is below some counter of the current run,
which is at or below the mark, so none passes the check `high < counter`. -/
theorem adopt_only_newer (hWJ : W ≤ J) (hord : RunsOrdered Sent)
    {h0 : Option Nat} {s s' : Rx} (hs : Reach m W J E Sent (init h0) s)
    (h : LifeStep m W J E Sent s s') {cur r : Nat} (hcur : s.run = some cur)
    (hr : s'.run = some r) : cur ≤ r := by
  cases h
  case adopt r' c hsent _ hh =>
    simp only [Option.some.injEq] at hr; subst hr
    obtain ⟨c0, h, hc0, hhigh, hle⟩ := (inv_reach hWJ hord hs).run_seen cur hcur
    -- an older run's counter `c` would be below `c0 ≤ h < c`
    have := hh h hhigh
    have := hord r' c cur c0 hsent hc0
    omega
  -- every other step keeps the run
  all_goals exact Nat.le_of_eq (Option.some.inj (hcur.symm.trans hr))

/-! ## Without `RunsOrdered`: a rolled-back counter file

`data_nodup` and `window_nodup` assume `RunsOrdered`, which a rolled-back counter file breaks (5.1):
the sender's later run then sends counters below some that an earlier run already sent.  Without it
a block's data can be delivered twice.  The example uses the forward preset's sizes (`m = 22`,
`REORDER_WINDOW = 8`, `REJOIN_BLOCKS = 1000`, eras of 90 blocks), so the other hypothesis, `W ≤ J`,
holds.  Run 1 sends counters 110 and 154 (blocks 5 and 7).  Run 2, started from a rolled-back
counter file, sends 132 (block 6).  The receiver adopts run 1 and delivers its block 0, then adopts
run 2, since 132 is above the mark.  A held-back packet of run 1, counter 154, is then above the
mark again: run 1 is adopted once more, its window starts again at block 0, and block 0 is delivered
a second time, with its data.  The data needs the era key of era 0 again, which the model allows
(`gainKey`).  A real attacker would have to replay that era's key rows and every row of the block,
so this is unlikely in practice, but nothing above excludes it once the counter file is rolled back.
-/

/-- The genuine packets of the example: run 1's counters 110 and 154, and run 2's counter 132. -/
def SentRollback : Nat × Nat → Prop := fun p => p = (1, 110) ∨ p = (1, 154) ∨ p = (2, 132)

/-- **A rolled-back counter file can make the receiver deliver a block's data twice** (a
finding, beside finding 2 in `formal/README.md`): the runs of `SentRollback` are not ordered,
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

/-! ## The trial budget (5.3)

`seen` counts every datagram.  A trial of a given kind happens only when `seen` has moved past
that kind's last trial (`receiver.c`, `last_trial`) by at least the spacing chosen at that trial.
The C draws the spacing as `m + r`, with `r` uniform in `[0, m)`, so that an injector cannot time
a forgery just before every trial (it used to be exactly `m`).  The model allows any spacing of
at least `m`, so it covers both rules.  The count starts at `seen = m`, with a spacing of `m`, so
that the first packet may be tried. -/

structure Budget where
  seen   : Nat
  last   : Nat
  gap    : Nat   -- the spacing chosen at the last trial
  trials : Nat

/-- A fresh receiver's budget (`receiver_start`). -/
def Budget.init (m : Nat) : Budget := ⟨m, 0, m, 0⟩

/-- The budget after one datagram `(wants, g)`.  `wants` says whether the datagram is a packet of
an unknown run, of this kind, above the mark.  Such a packet is tried only if the budget allows
it, and then `g` is the spacing chosen for the next trial. -/
def Budget.step (b : Budget) (x : Bool × Nat) : Budget :=
  if x.1 = true ∧ b.gap ≤ b.seen + 1 - b.last then ⟨b.seen + 1, b.seen + 1, x.2, b.trials + 1⟩
  else { b with seen := b.seen + 1 }

def Budget.run : Budget → List (Bool × Nat) → Budget
  | b, [] => b
  | b, x :: xs => Budget.run (b.step x) xs

/-- The bookkeeping behind the trial budget: after any datagrams, the trials so far fit, `m`
datagrams apart, before the last trial; the last trial is not after the present; and every datagram
has been counted once. -/
theorem budget_inv (m : Nat) :
    ∀ (xs : List (Bool × Nat)) (b : Budget), (∀ x ∈ xs, m ≤ x.2) →
      b.trials * m ≤ b.last → b.last ≤ b.seen → m ≤ b.gap →
      (b.run xs).trials * m ≤ (b.run xs).last ∧ (b.run xs).last ≤ (b.run xs).seen ∧
      (b.run xs).seen = b.seen + xs.length
  | [], b, _, h1, h2, _ => by simp [Budget.run]; exact ⟨h1, h2⟩
  | x :: xs, b, hg, h1, h2, h3 => by
    have hx : m ≤ x.2 := hg x (List.mem_cons_self ..)
    have hxs : ∀ y ∈ xs, m ≤ y.2 := fun y hy => hg y (List.mem_cons_of_mem _ hy)
    simp only [Budget.run, Budget.step, List.length_cons]
    split
    · have := budget_inv m xs ⟨b.seen + 1, b.seen + 1, x.2, b.trials + 1⟩ hxs
        (by simp only [Nat.add_mul, Nat.one_mul]; omega) (Nat.le_refl _) hx
      simp only at this; omega
    · have := budget_inv m xs { b with seen := b.seen + 1 } hxs h1 (by simp only; omega) h3
      simp only at this; omega

/-- **At most one trial per `m` datagrams, plus one**, for each kind, whatever arrives and
whatever spacings of at least `m` are chosen. -/
theorem trials_le (m : Nat) (xs : List (Bool × Nat)) (hg : ∀ x ∈ xs, m ≤ x.2) :
    ((Budget.init m).run xs).trials * m ≤ m + xs.length := by
  have := budget_inv m xs (Budget.init m) hg (by simp [Budget.init]) (Nat.zero_le _)
    (Nat.le_refl _)
  simp only [Budget.init] at this ⊢
  omega

/-- The two kinds, key rows and data rows, have a budget each, which gives **at most two trials
per `m` datagrams, plus two**.  Hence a made-up run id costs "no more than a flood of bad tags"
(5.3). -/
theorem two_kinds_trials_le (m : Nat) (xs xs' : List (Bool × Nat)) (hg : ∀ x ∈ xs, m ≤ x.2)
    (hg' : ∀ x ∈ xs', m ≤ x.2) (h : xs'.length = xs.length) :
    (((Budget.init m).run xs).trials + ((Budget.init m).run xs').trials) * m
      ≤ 2 * (m + xs.length) := by
  have h1 := trials_le m xs hg
  have h2 := trials_le m xs' hg'
  rw [Nat.add_mul]
  omega

/-- **The first datagram may be tried**: a fresh receiver's budget starts at `seen = m`
(`receiver_start`), so a first datagram that is a packet of a new run is tried at once, whatever
spacing is then chosen. -/
theorem first_trial_allowed (m g : Nat) : ((Budget.init m).step (true, g)).trials = 1 := by
  simp [Budget.step, Budget.init]

/-! ## The stall alarm under a lock-out (5.1, 5.6)

`check_stall_by_count` (`receiver.c`): every datagram increments `seen`, and if
`seen - stall_seen > T`, where `T = STALL_ERAS × m × era_blocks`, an alarm is raised and
`stall_seen := seen`.  Apart from the alarms themselves (`stall_alarm`, also raised by era and
by silence), only two events move `stall_seen`: a new (not repeated) packet that opens under an
era key, and the adoption of a run.  The pair below is (`seen - stall_seen`, alarms raised so
far), over datagrams that move `stall_seen` only through the alarm itself.  The next section
shows which datagrams those are: during a lock-out (a rolled-back counter file, or a forged
high-water mark) every packet of the locked-out run is dropped as below the mark, and a replayed
packet of the current run no longer counts either (`replays_cannot_silence`).

During a lock-out the alarm by era does not fire, since it needs an authenticated packet of the
current run.  The alarm by silence does, once per silence period whatever the traffic
(`junk_cannot_silence`, the last section).  It also restarts the stall clock, so it can only add
to the alarms counted here. -/

def stallStep (T : Nat) (p : Nat × Nat) : Nat × Nat :=
  if T < p.1 + 1 then (0, p.2 + 1) else (p.1 + 1, p.2)

def stallRun (T : Nat) : Nat → Nat × Nat → Nat × Nat
  | 0, p => p
  | n + 1, p => stallRun T n (stallStep T p)

/-- Every datagram is accounted for by the stall clock: the alarms so far, at `T + 1` datagrams
each, plus the count since the last alarm, grow by exactly one per datagram, and that count never
exceeds `T`. -/
theorem stallRun_inv (T : Nat) :
    ∀ (n : Nat) (p : Nat × Nat), p.1 ≤ T →
      (stallRun T n p).2 * (T + 1) + (stallRun T n p).1 = p.2 * (T + 1) + p.1 + n ∧
      (stallRun T n p).1 ≤ T
  | 0, p, h => by simp [stallRun]; exact h
  | n + 1, p, h => by
    simp only [stallRun, stallStep]
    split
    · have := stallRun_inv T n (0, p.2 + 1) (Nat.zero_le _)
      simp only [Nat.succ_mul] at this
      omega
    · have := stallRun_inv T n (p.1 + 1, p.2) (by simp only; omega)
      simp only at this
      omega

/-- From a measure to a count: if `w * D + n ≤ w' * D + c` with `c < D`, then `w'` is at least
`w + n / D`. -/
theorem measure_div {w w' c n D : Nat} (hc : c < D) (h : w * D + n ≤ w' * D + c) :
    w + n / D ≤ w' := by
  have h3 := Nat.div_mul_le_self n D
  have hlt : (w + n / D) * D < (w' + 1) * D := by
    rw [Nat.add_mul, Nat.add_mul, Nat.one_mul]
    omega
  exact Nat.le_of_lt_succ (Nat.lt_of_mul_lt_mul_right hlt)

/-- Starting from a restarted clock (`seen = stall_seen`) with `a` alarms already raised, `n`
datagrams that never restart the clock raise `n / (T + 1)` more alarms. -/
theorem stallRun_alarms (T n a : Nat) : (stallRun T n (0, a)).2 = a + n / (T + 1) := by
  obtain ⟨h1, h2⟩ := stallRun_inv T n (0, a) (Nat.zero_le _)
  simp only [Nat.add_zero] at h1
  refine Nat.le_antisymm ?_ (measure_div (Nat.lt_succ_of_le h2) (by omega))
  have hT : 0 < T + 1 := by omega
  rw [← Nat.mul_add_div hT, Nat.le_div_iff_mul_le hT, Nat.mul_comm (T + 1) a]
  omega

/-- **Datagrams that never restart the clock raise the alarm**: starting from a restarted clock,
exactly `n / (T + 1)` of `n` such datagrams raise an alarm, so an alarm is raised at least once
every `T + 1` datagrams.  `lockout_alarms_in_receiver` shows that the datagrams of a lock-out
are of this kind. -/
theorem lockout_alarms (T n : Nat) : (stallRun T n (0, 0)).2 = n / (T + 1) := by
  simpa using stallRun_alarms T n 0

/-- With the presets, `T` is `STALL_ERAS` = 3 eras: 5,940 packets forward (2.97 s at
2,000 pps) and 1,440 backward (2.88 s at 500 pps). -/
theorem stall_threshold :
    stallEras * forward.eraPackets = 5940 ∧ stallEras * backward.eraPackets = 1440 := by
  decide

/-! ## The stall clock inside the receiver (5.1, 5.6)

`lockout_alarms` assumes that no datagram restarts the clock.  Here the clock is part of the
receiver, and every datagram goes through `process_packet` as in `receiver.c`: first `seen++` and
`check_stall_by_count` (`Clock.tick`), then the handling of the packet itself (`DStep`).  Between
datagrams the receiver may deliver blocks, give up blocks and gain era keys (`Inner`); these steps
leave the clock alone.  By `dstep_life`, the results above hold for this model too.

The results are `lockout_alarms_in_receiver`, `rollback_lockout_alarms`, `replays_cannot_silence`
and `old_rule_replay_silences_alarm`.  The last is the reason for the fix of finding 10
(`formal/README.md`).  Before the fix, a packet of the current run restarted the clock whenever it
opened under an era key, before the window looked at it, so a replay, which the window then dropped
as `RX_REPEATED`, restarted the clock too.  If the last block the receiver saw is incomplete, the
window waits on that block indefinitely, because `rx_window_next` gives a block up only once a later
block exists.  An on-path attacker with no key could then replay one recorded data row of that block
every `T` datagrams, and so keep the alarm quiet for as long as it liked.  `receiver.c` now restarts
the clock only once the window has taken the packet in (`RX_INSERTED`).

The two rules are `Rule.restartOnRepeat` (before the fix) and `Rule.restartOnInsert` (now).  This
model has no time, so it leaves out the silence alarm (raised after `STALL_ERAS` eras without a
fresh packet), which the last section models separately.  The silence alarm restarts the stall clock
too, which can delay the next alarm by count but not lower the total: each alarm of either kind
raises the measure `alarms × (T + 1) + count` by at least one (`count_measure` shows this for the
wipes, bar the one alarm that a fresh packet under `K0` spares them). -/

/-- The stall clock: `seen`, `stall_seen` (here `since`), the number of stall alarms raised so far
(`stats.stall_alarms`), and, as ghost state, the counters of the current run that the window has
taken in since the run was adopted.  The ghost field records what the window's per-block bitmask
records, but keeps it for good. -/
structure Clock where
  seen   : Nat
  since  : Nat
  alarms : Nat
  taken  : List Nat

/-- `seen++` and `check_stall_by_count`, done first for every datagram.  If `seen` is then more
than `T` past `stall_seen`, an alarm is raised, and the alarm restarts the clock. -/
def Clock.tick (T : Nat) (k : Clock) : Clock :=
  if T < k.seen + 1 - k.since then { k with seen := k.seen + 1, since := k.seen + 1, alarms := k.alarms + 1 }
  else { k with seen := k.seen + 1 }

/-- `stall_seen = seen`: the clock restarts, as on `adopt_run` or a packet under an era key. -/
def Clock.restart (k : Clock) : Clock := { k with since := k.seen }

/-- `check_stall_by_era` raising its alarm (`stall_alarm`). -/
def Clock.alarm (k : Clock) : Clock := { k with since := k.seen, alarms := k.alarms + 1 }

/-- Records that the window has taken in counter `c` (`RX_INSERTED`) or already held it
(`RX_REPEATED`). -/
def Clock.take (c : Nat) (k : Clock) : Clock := { k with taken := c :: k.taken }

/-- The rule for when a packet of the current run that opens under an era key restarts the stall
clock: under `restartOnRepeat` (before the fix of finding 10) as soon as it opens, so a repeat does
too; under `restartOnInsert` (what `receiver.c` does now) only once the window has taken it in as
new. -/
inductive Rule
  | restartOnRepeat
  | restartOnInsert

/-- A datagram: a forgery (malformed, or failing authentication under every key it is tried
with), or a genuine packet `(run, counter)` of the sender, fresh or replayed. -/
inductive Dgram
  | forged
  | genuine (r c : Nat)

/-- The receiver after an authenticated packet of the current run: a `rejoin`
(`rx_window_reset`) if the packet's block is more than `J` blocks past `high_block`, and an
`accept` otherwise. -/
def openCurrent (m W J : Nat) (s : Rx) (c : Nat) : Rx :=
  if s.highBlock + J < c / m then { s with high := raise s.high c, next := c / m - W, highBlock := c / m }
  else { s with high := raise s.high c, highBlock := max s.highBlock (c / m) }

/-- `process_packet` on one datagram, clock included, under clock rule `rule`.  `K` is the number
of key rows per block, and `T` is the stall threshold in datagrams
(`STALL_ERAS × m × era_blocks`). -/
inductive DStep (m W J E K T : Nat) (Sent : Nat × Nat → Prop) (rule : Rule) :
    Dgram → Rx × Clock → Rx × Clock → Prop
  /-- The datagram is dropped, for any reason (malformed, `auth_failed`, `own_run`, `old_run`,
  `untried`, `late`, `not_ready`): only the clock moves. -/
  | drop (d : Dgram) (s : Rx) (k : Clock) : DStep m W J E K T Sent rule d (s, k) (s, k.tick T)
  /-- An authenticated packet of another run, above the mark: the run is adopted
  (`LifeStep.adopt`), the clock restarts, and the window starts over with this packet. -/
  | adopt (s : Rx) (k : Clock) (r c : Nat) (hs : Sent (r, c)) (hr : s.run ≠ some r)
      (hh : ∀ h, s.high = some h → h < c) :
      DStep m W J E K T Sent rule (.genuine r c) (s, k)
        ({ s with run := some r, high := some c, next := c / m - W, highBlock := c / m, keys := [] },
         { (k.tick T).restart with taken := [c] })
  /-- A data row or repair row of the current run, not behind the window, whose era key is held.
  It opens under that key, and the clock restarts.  Under the fixed rule this happens only if the
  window takes the packet in as new; before the fix it happened whether the packet was new or a
  repeat. -/
  | openEra (s : Rx) (k : Clock) (r c : Nat) (hs : Sent (r, c)) (hr : s.run = some r)
      (hb : s.next ≤ c / m) (hrow : K ≤ c % m) (hkey : c / m / E ∈ s.keys)
      (hnew : rule = .restartOnInsert → c ∉ k.taken) :
      DStep m W J E K T Sent rule (.genuine r c) (s, k)
        (openCurrent m W J s c, ((k.tick T).restart).take c)
  /-- Under the fixed rule, a packet of the current run, not behind the window, that the window
  already holds (`RX_REPEATED`): the clock runs on. -/
  | openRepeat (s : Rx) (k : Clock) (r c : Nat) (hs : Sent (r, c)) (hr : s.run = some r)
      (hb : s.next ≤ c / m) (hrule : rule = .restartOnInsert) (hrep : c ∈ k.taken) :
      DStep m W J E K T Sent rule (.genuine r c) (s, k) (openCurrent m W J s c, k.tick T)
  /-- A packet of the current run that opens under `K0` (a key row, or a data row of an era with
  no era key held): the clock runs on, and a data row may raise the alarm by era. -/
  | openK0 (s : Rx) (k : Clock) (r c : Nat) (hs : Sent (r, c)) (hr : s.run = some r)
      (hb : s.next ≤ c / m) (byEra : Bool) :
      DStep m W J E K T Sent rule (.genuine r c) (s, k)
        (openCurrent m W J s c, (if byEra then (k.tick T).alarm else k.tick T).take c)

/-- The receiver steps that no datagram drives directly (`drain`, `key_frame`):
`LifeStep.deliver`, `giveUp` and `gainKey`. -/
inductive Inner (m E : Nat) : Rx → Rx → Prop
  | deliver (s : Rx) (r : Nat) (hr : s.run = some r) (hb : s.next ≤ s.highBlock) :
      Inner m E s { s with next := s.next + 1, high := raise s.high ((s.next + 1) * m - 1),
                           window := (r, s.next) :: s.window,
                           data := if s.next / E ∈ s.keys then (r, s.next) :: s.data else s.data }
  | giveUp (s : Rx) (hb : s.next < s.highBlock) : Inner m E s { s with next := s.next + 1 }
  | gainKey (s : Rx) (g : Nat) (hg : s.floor ≤ g) : Inner m E s { s with keys := g :: s.keys }

/-- The receiver processing the datagrams `ds` in order, with any inner steps between them. -/
inductive DRun (m W J E K T : Nat) (Sent : Nat × Nat → Prop) (rule : Rule) :
    Rx × Clock → List Dgram → Rx × Clock → Prop
  | done (p : Rx × Clock) : DRun m W J E K T Sent rule p [] p
  | inner {s s' : Rx} {k : Clock} {ds : List Dgram} {q : Rx × Clock} (h : Inner m E s s')
      (rest : DRun m W J E K T Sent rule (s', k) ds q) : DRun m W J E K T Sent rule (s, k) ds q
  | dgram {d : Dgram} {p p' q : Rx × Clock} {ds : List Dgram}
      (h : DStep m W J E K T Sent rule d p p') (rest : DRun m W J E K T Sent rule p' ds q) :
      DRun m W J E K T Sent rule p (d :: ds) q

/-- The steps the receiver takes between datagrams (delivering a block, giving one up, gaining a
key) are steps of the receiver model above. -/
theorem inner_life {s s' : Rx} (h : Inner m E s s') : LifeStep m W J E Sent s s' := by
  cases h with
  | deliver r hr hb => exact LifeStep.deliver s r hr hb
  | giveUp hb => exact LifeStep.giveUp s hb
  | gainKey g hg => exact LifeStep.gainKey s g hg

/-- Taking in a packet of the current run that is not behind the window is a step of the receiver
model above: an accept, or a rejoin if the packet is far ahead. -/
theorem openCurrent_life {s : Rx} {r c : Nat} (hs : Sent (r, c)) (hr : s.run = some r)
    (hb : s.next ≤ c / m) : LifeStep m W J E Sent s (openCurrent m W J s c) := by
  unfold openCurrent
  split
  next hj => exact LifeStep.rejoin s r c hs hr hj
  next => exact LifeStep.accept s r c hs hr hb

/-- **The clock model sits on top of the receiver model above**: a datagram moves the receiver
by one `LifeStep` or leaves it unchanged. -/
theorem dstep_life {K T : Nat} {rule : Rule} {d : Dgram} {p q : Rx × Clock}
    (h : DStep m W J E K T Sent rule d p q) : q.1 = p.1 ∨ LifeStep m W J E Sent p.1 q.1 := by
  cases h with
  | drop => exact Or.inl rfl
  | adopt _ _ r c hs hr hh => exact Or.inr (LifeStep.adopt _ r c hs hr hh)
  | openEra _ _ _ _ hs hr hb | openRepeat _ _ _ _ hs hr hb | openK0 _ _ _ _ hs hr hb =>
    exact Or.inr (openCurrent_life hs hr hb)

/-- A datagram that cannot restart the clock when the mark is `hv` and the current run is `run`:
a forgery, or a genuine packet of another run at or below the mark (`old_run`). -/
def BelowMark (run : Option Nat) (hv : Nat) : Dgram → Prop
  | .forged => True
  | .genuine r c => run ≠ some r ∧ c ≤ hv

/-- Counting one datagram on the receiver's clock is one step of the simple stall counter above. -/
theorem tick_stallStep (T : Nat) (k : Clock) (hk : k.since ≤ k.seen) :
    ((k.tick T).seen - (k.tick T).since, (k.tick T).alarms) = stallStep T (k.seen - k.since, k.alarms) := by
  unfold Clock.tick stallStep
  have e : k.seen + 1 - k.since = k.seen - k.since + 1 := by omega
  rw [e]
  split <;> simp [e]

/-- Counting one datagram never puts the clock's last restart after the present. -/
theorem tick_since_le (T : Nat) (k : Clock) (hk : k.since ≤ k.seen) :
    (k.tick T).since ≤ (k.tick T).seen := by
  unfold Clock.tick
  split <;> (dsimp only; omega)

/-- During a lock-out the receiver's clock is the simple stall counter: while every datagram is a
forgery or a packet of another run at or below the mark, none restarts the clock, so the count and
the alarms are those of `stallRun`. -/
theorem lockout_clock {K T hv : Nat} {rule : Rule} {p q : Rx × Clock} {ds : List Dgram}
    (h : DRun m W J E K T Sent rule p ds q) :
    (∃ h, p.1.high = some h ∧ hv ≤ h) → (∀ d ∈ ds, BelowMark p.1.run hv d) →
    p.2.since ≤ p.2.seen →
    (q.2.seen - q.2.since, q.2.alarms) = stallRun T ds.length (p.2.seen - p.2.since, p.2.alarms) := by
  induction h with
  | done => intro _ _ _; rfl
  | inner hi _ ih =>
    intro ⟨h, hh, hle⟩ hds hk
    obtain ⟨h', hh', hle'⟩ := high_mono (inner_life (W := W) (J := J) (Sent := Sent) hi) h hh
    refine ih ⟨h', hh', Nat.le_trans hle hle'⟩ ?_ hk
    -- an inner step keeps the run
    cases hi <;> exact hds
  | dgram hst _ ih =>
    intro ⟨h, hh, hle⟩ hds hk
    have hd := hds _ (List.mem_cons_self ..)
    cases hst with
    | drop d s k =>
      have := ih ⟨h, hh, hle⟩ (fun d hd' => hds d (List.mem_cons_of_mem _ hd'))
        (tick_since_le T k hk)
      rw [this, List.length_cons, stallRun]
      exact congrArg _ (tick_stallStep T k hk)
    | adopt s k r c hs hr hlt =>
      have := hlt h hh
      have := hd.2
      omega
    | openEra _ _ _ _ _ hr | openRepeat _ _ _ _ _ hr | openK0 _ _ _ _ _ hr =>
      exact absurd hr hd.1

/-- **A lock-out raises the alarm, in the receiver**: starting from a restarted clock, while every
datagram is a forgery or a packet of another run at or below the mark, `n` datagrams raise
`n / (T + 1)` alarms, at least one every `T + 1` datagrams for as long as the lock-out lasts. -/
theorem lockout_alarms_in_receiver {K T hv : Nat} {rule : Rule} {p q : Rx × Clock}
    {ds : List Dgram} (h : DRun m W J E K T Sent rule p ds q) (hh : p.1.high = some hv)
    (hds : ∀ d ∈ ds, BelowMark p.1.run hv d) (hk : p.2.since = p.2.seen) :
    q.2.alarms = p.2.alarms + ds.length / (T + 1) := by
  have := lockout_clock h ⟨hv, hh, Nat.le_refl _⟩ hds (Nat.le_of_eq hk)
  rw [hk, Nat.sub_self] at this
  rw [← stallRun_alarms, ← this]

/-- **The rolled-back sender's lock-out (5.1) raises the alarm.**  If every genuine counter of run
`r` is at or below the mark and `r` is not the current run, as in `below_mark_not_adopted`, and
every datagram is a forgery or a genuine packet of `r`, then, starting from a restarted clock, `n`
datagrams raise `n / (T + 1)` alarms. -/
theorem rollback_lockout_alarms {K T hv r : Nat} {rule : Rule} {p q : Rx × Clock}
    {ds : List Dgram} (h : DRun m W J E K T Sent rule p ds q) (hh : p.1.high = some hv) (hr : p.1.run ≠ some r)
    (hlow : ∀ c, Sent (r, c) → c ≤ hv)
    (hds : ∀ d ∈ ds, d = .forged ∨ ∃ c, d = .genuine r c ∧ Sent (r, c))
    (hk : p.2.since = p.2.seen) :
    q.2.alarms = p.2.alarms + ds.length / (T + 1) := by
  refine lockout_alarms_in_receiver h hh (fun d hd => ?_) hk
  rcases hds d hd with rfl | ⟨c, rfl, hs⟩
  · trivial
  · exact ⟨hr, hlow c hs⟩

/-! ### Replays of the current run's packets -/

/-- A datagram that the fixed receiver does not count as progress, when the mark is `hv`, the
current run is `run` and the window has taken in the counters `taken`: a forgery, a packet of
another run at or below the mark, or a packet of the current run that the window has already taken
in, which is what an attacker replays.  The definition leaves out a recorded packet of the current
run that the window never took in.  If its block is below `next_block`, the receiver drops it as
late, which does not restart the clock either; otherwise it is new to the window and restarts the
clock once, as it should. -/
def Stale (run : Option Nat) (hv : Nat) (taken : List Nat) : Dgram → Prop
  | .forged => True
  | .genuine r c => (run ≠ some r ∧ c ≤ hv) ∨ (run = some r ∧ c ∈ taken)

/-! The measure behind `replays_cannot_silence` is `alarms × (T + 1) + (seen − since)`.  It rises by
at least one with every datagram that does not restart the clock, and `seen − since` never exceeds
`T`, so `n` such datagrams raise at least `n / (T + 1)` alarms. -/

/-- Counting one datagram raises the measure `alarms × (T + 1) + (seen − since)` by at least one,
and keeps the count since the last restart at most `T`. -/
theorem tick_progress (T : Nat) (k : Clock) (hk : k.since ≤ k.seen) (hg : k.seen - k.since ≤ T) :
    k.alarms * (T + 1) + (k.seen - k.since) + 1 ≤
        (k.tick T).alarms * (T + 1) + ((k.tick T).seen - (k.tick T).since) ∧
      (k.tick T).seen - (k.tick T).since ≤ T ∧ (k.tick T).since ≤ (k.tick T).seen := by
  unfold Clock.tick
  split
  · dsimp only; rw [Nat.add_mul, Nat.one_mul]; omega
  · dsimp only; omega

/-- An alarm by era never lowers that measure, and keeps the count since the last restart at most
`T`. -/
theorem alarm_progress (T : Nat) (k : Clock) (hg : k.seen - k.since ≤ T) :
    k.alarms * (T + 1) + (k.seen - k.since) ≤ k.alarm.alarms * (T + 1) + (k.alarm.seen - k.alarm.since) ∧
      k.alarm.seen - k.alarm.since ≤ T ∧ k.alarm.since ≤ k.alarm.seen := by
  unfold Clock.alarm
  dsimp only
  rw [Nat.add_mul, Nat.one_mul]
  omega

/-- `seen++` leaves the ghost record alone. -/
theorem tick_taken (T : Nat) (k : Clock) : (k.tick T).taken = k.taken := by
  unfold Clock.tick; split <;> rfl

/-- Over a sequence of stale datagrams the measure rises by at least their number, and
`seen − since` stays at most `T`.  The datagrams are `Stale` for the run `run0`, a mark at or above
`hv` and counters `taken0` already taken in, all fixed at the start.  The hypotheses come after the
colon so that the induction carries them. -/
theorem stale_clock {K T hv : Nat} {run0 : Option Nat} {taken0 : List Nat} {p q : Rx × Clock}
    {ds : List Dgram} (h : DRun m W J E K T Sent .restartOnInsert p ds q) :
    p.1.run = run0 → (∃ h, p.1.high = some h ∧ hv ≤ h) → (∀ x ∈ taken0, x ∈ p.2.taken) →
    (∀ d ∈ ds, Stale run0 hv taken0 d) → p.2.since ≤ p.2.seen → p.2.seen - p.2.since ≤ T →
    p.2.alarms * (T + 1) + (p.2.seen - p.2.since) + ds.length ≤
        q.2.alarms * (T + 1) + (q.2.seen - q.2.since) ∧
      q.2.seen - q.2.since ≤ T := by
  induction h with
  | done => intro _ _ _ _ _ hg; exact ⟨Nat.le_refl _, hg⟩
  | inner hi _ ih =>
    intro hrun ⟨h, hh, hle⟩ htk hds hk hg
    obtain ⟨h', hh', hle'⟩ := high_mono (inner_life (W := W) (J := J) (Sent := Sent) hi) h hh
    refine ih ?_ ⟨h', hh', Nat.le_trans hle hle'⟩ htk hds hk hg
    -- an inner step keeps the run
    cases hi <;> exact hrun
  | dgram hst _ ih =>
    intro hrun ⟨h, hh, hle⟩ htk hds hk hg
    have hd := hds _ (List.mem_cons_self ..)
    have hds' : ∀ d ∈ _, Stale run0 hv taken0 d :=
      fun d hd' => hds d (List.mem_cons_of_mem _ hd')
    -- taking in a packet of the current run keeps the run
    have hopen : ∀ (s : Rx) (c : Nat), (openCurrent m W J s c).run = s.run := by
      intro s c; unfold openCurrent; split <;> rfl
    rw [List.length_cons]
    cases hst with
    | drop d s k =>
      obtain ⟨p1, p2, p3⟩ := tick_progress T k hk hg
      obtain ⟨q1, q2⟩ := ih hrun ⟨h, hh, hle⟩ (by dsimp only; rw [tick_taken]; exact htk) hds'
        p3 p2
      dsimp only at q1 hk hg ⊢
      exact ⟨by omega, q2⟩
    | adopt s k r c hs hr hlt =>
      rcases hd with ⟨_, hc⟩ | ⟨hr', _⟩
      · have := hlt h hh; omega
      · exact absurd (hrun.trans hr') hr
    | openEra s k r c hs hr _ _ _ hnew =>
      rcases hd with ⟨hr', _⟩ | ⟨_, hc⟩
      · exact absurd (hrun ▸ hr) hr'
      · exact absurd (htk c hc) (hnew rfl)
    | openRepeat s k r c hs hr hb =>
      obtain ⟨h', hh', hle'⟩ := high_mono (openCurrent_life (E := E) hs hr hb) h hh
      obtain ⟨p1, p2, p3⟩ := tick_progress T k hk hg
      obtain ⟨q1, q2⟩ := ih ((hopen s c).trans hrun) ⟨h', hh', Nat.le_trans hle hle'⟩
        (by dsimp only; rw [tick_taken]; exact htk) hds' p3 p2
      dsimp only at q1 hk hg ⊢
      exact ⟨by omega, q2⟩
    | openK0 s k r c hs hr hb byEra =>
      obtain ⟨h', hh', hle'⟩ := high_mono (openCurrent_life (E := E) hs hr hb) h hh
      obtain ⟨p1, p2, p3⟩ := tick_progress T k hk hg
      have htk' : ∀ x ∈ taken0, x ∈ c :: (k.tick T).taken := by
        rw [tick_taken]; exact fun x hx => List.mem_cons_of_mem _ (htk x hx)
      cases byEra
      · obtain ⟨q1, q2⟩ := ih ((hopen s c).trans hrun) ⟨h', hh', Nat.le_trans hle hle'⟩ htk' hds'
          p3 p2
        exact ⟨by simp only [Clock.take, Bool.false_eq_true, ite_false] at q1 ⊢; omega, q2⟩
      · obtain ⟨a1, a2, a3⟩ := alarm_progress T (k.tick T) p2
        obtain ⟨q1, q2⟩ := ih ((hopen s c).trans hrun) ⟨h', hh', Nat.le_trans hle hle'⟩ htk' hds'
          a3 a2
        exact ⟨by simp only [Clock.take, ite_true] at q1 ⊢; omega, q2⟩

/-- **Replays cannot silence the fixed receiver's alarm.**  Starting from a restarted clock,
while every datagram is a forgery, a packet of another run at or below the mark, or a replay of
a packet of the current run that the window has already taken in, `n` datagrams raise at least
`n / (T + 1)` alarms (more if the alarm by era fires too). -/
theorem replays_cannot_silence {K T hv : Nat} {p q : Rx × Clock} {ds : List Dgram}
    (h : DRun m W J E K T Sent .restartOnInsert p ds q) (hh : p.1.high = some hv)
    (hds : ∀ d ∈ ds, Stale p.1.run hv p.2.taken d) (hk : p.2.since = p.2.seen) :
    p.2.alarms + ds.length / (T + 1) ≤ q.2.alarms := by
  obtain ⟨h1, h2⟩ := stale_clock h rfl ⟨hv, hh, Nat.le_refl _⟩ (fun _ hx => hx) hds
    (Nat.le_of_eq hk) (by omega)
  rw [hk, Nat.sub_self, Nat.add_zero] at h1
  exact measure_div (Nat.lt_succ_of_le h2) h1

/-- `n` rounds of the replay.  Each round is the recorded packet `d` followed by `T - 1`
forgeries, which could equally be any other datagrams that are dropped. -/
def replayRounds (T : Nat) (d : Dgram) : Nat → List Dgram
  | 0 => []
  | n + 1 => d :: (List.replicate (T - 1) .forged ++ replayRounds T d n)

/-- Dropped datagrams that do not take the stall clock past `T` raise no alarm: `j` forgeries have
the same effect as moving the datagram count on by `j`. -/
theorem drops_quiet {K T : Nat} {rule : Rule} (s : Rx) (rest : List Dgram) (q : Rx × Clock) :
    ∀ (j : Nat) (k : Clock), k.since ≤ k.seen → k.seen - k.since + j ≤ T →
      DRun m W J E K T Sent rule (s, { k with seen := k.seen + j }) rest q →
      DRun m W J E K T Sent rule (s, k) (List.replicate j .forged ++ rest) q := by
  intro j
  induction j with
  | zero => intro k _ _ h; simpa using h
  | succ j ih =>
    intro k hk hj h
    have ht : k.tick T = { k with seen := k.seen + 1 } := by
      unfold Clock.tick
      have : ¬ T < k.seen + 1 - k.since := by omega
      simp only [this, ite_false]
    refine DRun.dgram (DStep.drop .forged s k) ?_
    rw [ht]
    refine ih { k with seen := k.seen + 1 } (by dsimp only; omega) (by dsimp only; omega) ?_
    have e : k.seen + 1 + j = k.seen + (j + 1) := by omega
    simpa only [e] using h

/-- **Before the fix, a replayed packet kept the alarm quiet (finding 10 in
`formal/README.md`).**  Under the old rule, suppose the receiver's current run is `r`, it holds
the era key for block `c / m`, and that block is at or past `next_block` but not past
`high_block`, so the window is waiting on it.  Start from any clock less than `T` past its last
restart, and replay the same genuine data row `(r, c)` once every `T` datagrams, with forgeries
for the rest.  Then no alarm is raised in any number of rounds, because each replay opens under
the era key and restarts the clock.  `replays_cannot_silence` treats the same stream under the
fixed rule. -/
theorem old_rule_replay_silences_alarm {K T : Nat} (hT : 0 < T) {r c : Nat} (hs : Sent (r, c))
    (hrow : K ≤ c % m) :
    ∀ (n : Nat) (s : Rx) (k : Clock), s.run = some r → s.next ≤ c / m → c / m ≤ s.highBlock →
      c / m / E ∈ s.keys → k.since ≤ k.seen → k.seen - k.since < T →
      ∃ q, DRun m W J E K T Sent .restartOnRepeat (s, k) (replayRounds T (.genuine r c) n) q ∧
        q.2.alarms = k.alarms := by
  intro n
  induction n with
  | zero => intro s k _ _ _ _ _ _; exact ⟨(s, k), DRun.done _, rfl⟩
  | succ n ih =>
    intro s k hr hb hhb hkey hk hkT
    -- the replay: no alarm, since the clock is less than `T` past its restart; then it restarts
    have ht : ((k.tick T).restart).take c =
        { seen := k.seen + 1, since := k.seen + 1, alarms := k.alarms, taken := c :: k.taken } := by
      unfold Clock.tick Clock.restart Clock.take
      have : ¬ T < k.seen + 1 - k.since := by omega
      simp only [this, ite_false]
    -- the window does not move: no rejoin, `next` and the keys stay
    have hs' : openCurrent m W J s c =
        { s with high := raise s.high c, highBlock := max s.highBlock (c / m) } := by
      unfold openCurrent
      have : ¬ s.highBlock + J < c / m := by omega
      simp only [this, ite_false]
    obtain ⟨q, hq, ha⟩ := ih (openCurrent m W J s c)
      { seen := k.seen + 1 + (T - 1), since := k.seen + 1, alarms := k.alarms,
        taken := c :: k.taken }
      (by rw [hs']; exact hr) (by rw [hs']; exact hb) (by rw [hs']; dsimp only; omega)
      (by rw [hs']; exact hkey) (by dsimp only; omega) (by dsimp only; omega)
    refine ⟨q, DRun.dgram (DStep.openEra s k r c hs hr hb hrow hkey (fun h => nomatch h)) ?_,
      ha⟩
    rw [ht]
    exact drops_quiet _ _ _ (T - 1) _ (by dsimp only; omega) (by dsimp only; omega) hq

/-! ## The silence clock and the era keys (5.6; finding 11)

When the peer falls silent its counter can no longer age the era keys, so the receiver wipes them
(`check_silence`, `forget_era_keys`).  The silence clock counts time.  It restarts only on a
packet of the current run that authenticates and that the window takes in as new
(`RX_INSERTED`, or the adoption of a run), and it is checked on every wakeup (a datagram or a
50 ms `recv()` timeout, `RECEIVE_POLL_US`), so it advances whatever arrives.  When `S` ticks of
50 ms (`STALL_ERAS` eras of the peer's channel: 59 forward, 57 backward) pass without such a
packet, the alarm fires, restarts the silence and stall clocks (`stall_alarm`), and wipes the
keys: one alarm per silence period while the silence lasts.

The count alarm (`check_stall_by_count`, above) also wipes the keys of eras up to the mark's, but
only when none of the datagrams it counted was fresh (`fresh_seen` in the C; wiping while fresh
packets still arrived lost the first keyed era's key during bring-up, which the threat suite now
checks).  The model keeps this condition (`Clocks.fresh`).  It matters when the last fresh packet
opened under `K0`, as a key row does: that packet restarts the silence clock but not the stall
clock, so the next count alarm has counted it and spares the keys, and only the alarm after that
wipes them.  Junk, replays, packets of other runs and packets of runs not tried never touch the
silence clock.

That is the third rule.  The first (`anyDatagram`) counted `recv()` timeouts, every datagram
restarted the count (`idle_polls = 0` at the top of `process_packet`), and only the silence alarm
wiped the keys, so one junk datagram every `S - 1` timeouts kept them in memory for good.  The
second (`authenticated`, the Python reference's rule) restarted the count only on an
authenticated packet of the current run, and let the count alarm wipe too.  It left two gaps: a
replay authenticates, so one every `S - 1` timeouts kept the silence alarm quiet; and a clock of
timeouts stands still while datagrams arrive faster than one per timeout, so junk at just over 20
a second kept it quiet too.  In both, only the count alarm wiped the keys, after `T + 1`
datagrams: almost five hours forward for the replays (5,941 × 2.9 s), and about 297 s forward and
72 s backward for the junk, against about 3 s for silence alone.  The rule now (`freshTime`, in
both the C and the Python) closes both.

The model keeps only the two clocks: adding time to `DRun` above would cost
`lockout_alarms_in_receiver` its exact count.  An event is a tick (one 50 ms poll timeout; the
receiver wakes at least once a tick) or a datagram of some `Kind`.  Under the two rules that
count timeouts, a tick with a datagram since the last tick is not a timeout (`heard`).  The alarm
by era is left out: a replayed `K0` data row can raise it at most once per era (`alarmed_era`),
and it never touches the silence clock, though it restarts the stall clock.  While no packet is
fresh it should not fire, since a `K0` data row that authenticates then is a repeat, already
checked against a mark that has not moved back; that is argued here, not modeled.

The results are `junk_cannot_silence`, `stale_traffic_wipes_keys`, `fresh_k0_spares_one_alarm`,
`old_rule_junk_keeps_keys`, `auth_rule_replays_silence` and `timeout_rule_junk_stuck`.

What is left: an on-path attacker that withholds genuine packets of the current run and then
releases them one at a time, less than a silence period apart, restarts both clocks with each,
since each is new to the window and so `fresh`.  It keeps the era keys in memory for up to one
silence period per withheld packet.  Only a delay alarm catches that: the Python's
(`delay_alarm_s`) is off by default, and PROTOCOL-edge.md 5.6 gives the C receiver none. -/

/-- What a datagram is to the receiver.  `fresh`: a packet of the current run that authenticates
under an era key and that the window takes in as new (`RX_INSERTED`), or one that makes the
receiver adopt its run; it restarts both clocks.  `freshK0`: a packet of the current run that
authenticates under `K0`, as every key row does, and that the window takes in as new; it
restarts the silence clock and not the stall clock (`fresh_seen = seen` without
`stall_seen = seen`).  `replay`: a packet of the current run that authenticates but that the
window has already taken in (`RX_REPEATED`).  `junk`: a datagram that fails to authenticate.
`other`: a packet of another run at or below the mark, of a run not tried, or too late for the
window, dropped before it is authenticated as a packet of the current run. -/
inductive Kind where
  | fresh
  | freshK0
  | replay
  | junk
  | other
  deriving DecidableEq

/-- Whether a datagram is a new packet of the current run, under whatever key. -/
def Kind.isFresh : Kind → Bool
  | .fresh => true
  | .freshK0 => true
  | _ => false

/-- An event at the receiver: one unit of time, or a datagram. -/
inductive SEv where
  | tick
  | dgram (d : Kind)

/-- The number of ticks among `es`. -/
def ticks : List SEv → Nat
  | [] => 0
  | .tick :: es => ticks es + 1
  | .dgram _ :: es => ticks es

/-- The number of datagrams among `es`. -/
def dgrams : List SEv → Nat
  | [] => 0
  | .tick :: es => dgrams es
  | .dgram _ :: es => dgrams es + 1

/-- No packet among `es` is fresh. -/
def NoFresh (es : List SEv) : Prop := ∀ d, .dgram d ∈ es → d.isFresh = false

/-- If no packet in a list of events is fresh, none is fresh after the first event is removed. -/
theorem NoFresh.tail {e : SEv} {es : List SEv} (h : NoFresh (e :: es)) : NoFresh es :=
  fun d hd => h d (List.mem_cons_of_mem _ hd)

/-- If no packet in a list of events is fresh, a datagram at the front of the list is not fresh. -/
theorem NoFresh.head {d : Kind} {es : List SEv} (h : NoFresh (.dgram d :: es)) : d.isFresh = false :=
  h d (List.mem_cons_self ..)

/-- The three rules of the silence clock (see the section header).  `anyDatagram`: the clock
counts timeouts, any datagram restarts it, and the count alarm wipes nothing.  `authenticated`:
it counts timeouts and an authenticated packet of the current run restarts it.  `freshTime`
(now): it counts time and only a fresh packet restarts it. -/
inductive SilenceRule
  | anyDatagram
  | authenticated
  | freshTime

/-- Whether a datagram of kind `d` restarts the silence clock. -/
def SilenceRule.restarts : SilenceRule → Kind → Bool
  | .anyDatagram, _ => true
  | .authenticated, .fresh => true
  | .authenticated, .freshK0 => true
  | .authenticated, .replay => true
  | .authenticated, _ => false
  | .freshTime, .fresh => true
  | .freshTime, .freshK0 => true
  | .freshTime, _ => false

/-- Whether the count alarm wipes the era keys. -/
def SilenceRule.countWipes : SilenceRule → Bool
  | .anyDatagram => false
  | _ => true

/-- Whether the silence clock counts time rather than `recv()` timeouts. -/
def SilenceRule.countsTime : SilenceRule → Bool
  | .freshTime => true
  | _ => false

/-- The two clocks: the silence clock in ticks, `seen - stall_seen`, whether a fresh packet is
among the datagrams the stall clock has counted (`fresh_seen > stall_seen`), whether a datagram
arrived since the last tick, the silence alarms raised, and the number of times the era keys
were wiped (`forget_era_keys`). -/
structure Clocks where
  idle     : Nat
  count    : Nat
  fresh    : Bool
  heard    : Bool
  silences : Nat
  wipes    : Nat

/-- One tick on the silence clock.  The `S`th raises the alarm, which restarts both clocks
(`stall_alarm` sets `stall_seen = seen`) and wipes the keys. -/
def Clocks.elapse (S : Nat) (k : Clocks) : Clocks :=
  if S ≤ k.idle + 1 then
    { idle := 0, count := 0, fresh := false, heard := false, silences := k.silences + 1,
      wipes := k.wipes + 1 }
  else { k with idle := k.idle + 1, heard := false }

/-- A unit of time.  Under a rule that counts timeouts, it is not a timeout if a datagram arrived
since the last one. -/
def Clocks.tick (S : Nat) (rule : SilenceRule) (k : Clocks) : Clocks :=
  if rule.countsTime = false ∧ k.heard = true then { k with heard := false } else k.elapse S

/-- A datagram (`process_packet`).  First `seen++` and the count alarm, which restarts the stall
clock and, except under `anyDatagram`, wipes the keys if no fresh packet was among the datagrams
it counted (`none_new`).  Then the packet: one under an era key, or one that adopts a run,
restarts the stall clock (`stall_seen = seen`); one under `K0` is counted as fresh
(`fresh_seen = seen`), unless the alarm has just restarted the stall clock at this very
datagram; and the silence clock restarts as the rule says.  (The wipe condition is applied
under `authenticated` too; nothing proved of that rule depends on it.) -/
def Clocks.dgram (T : Nat) (rule : SilenceRule) (d : Kind) (k : Clocks) : Clocks where
  idle     := if rule.restarts d then 0 else k.idle
  count    := if d = .fresh then 0 else if T < k.count + 1 then 0 else k.count + 1
  fresh    := if d = .fresh then false else if T < k.count + 1 then false
              else if d = .freshK0 then true else k.fresh
  heard    := true
  silences := k.silences
  wipes    := if T < k.count + 1 ∧ rule.countWipes = true ∧ k.fresh = false then k.wipes + 1
              else k.wipes

def Clocks.step (S T : Nat) (rule : SilenceRule) (k : Clocks) : SEv → Clocks
  | .tick => k.tick S rule
  | .dgram d => k.dgram T rule d

def Clocks.run (S T : Nat) (rule : SilenceRule) : Clocks → List SEv → Clocks
  | k, [] => k
  | k, e :: es => Clocks.run S T rule (k.step S T rule e) es

/-- Running the clocks over two lists of events one after the other is the same as running them over
the joined list. -/
theorem Clocks.run_append (S T : Nat) (rule : SilenceRule) :
    ∀ (k : Clocks) (a b : List SEv),
      Clocks.run S T rule k (a ++ b) = Clocks.run S T rule (Clocks.run S T rule k a) b
  | _, [], _ => rfl
  | k, e :: a, b => Clocks.run_append S T rule (k.step S T rule e) a b

/-- Under the rule now a tick is always one on the silence clock. -/
theorem tick_freshTime (S : Nat) (k : Clocks) : k.tick S .freshTime = k.elapse S := by
  simp [Clocks.tick, SilenceRule.countsTime]

/-- The measure `silences × S + idle` under the rule now: every tick raises it by one, and a
datagram that is not fresh leaves it as it is. -/
theorem silence_measure (S T : Nat) :
    ∀ (es : List SEv) (k : Clocks), k.idle < S → NoFresh es →
      k.silences * S + k.idle + ticks es ≤
          (Clocks.run S T .freshTime k es).silences * S + (Clocks.run S T .freshTime k es).idle ∧
        (Clocks.run S T .freshTime k es).idle < S
  | [], k, hk, _ => by simp only [Clocks.run, ticks, Nat.add_zero]; exact ⟨Nat.le_refl _, hk⟩
  | e :: es, k, hk, hes => by
    have hes' : NoFresh es := hes.tail
    cases e with
    | tick =>
      have hp : k.silences * S + k.idle + 1 ≤
            (k.tick S .freshTime).silences * S + (k.tick S .freshTime).idle ∧
          (k.tick S .freshTime).idle < S := by
        rw [tick_freshTime]
        unfold Clocks.elapse
        split
        · simp only [Nat.add_mul, Nat.one_mul]; omega
        · simp only; omega
      obtain ⟨h1, h2⟩ := silence_measure S T es (k.tick S .freshTime) hp.2 hes'
      simp only [Clocks.run, Clocks.step, ticks]
      exact ⟨by omega, h2⟩
    | dgram d =>
      have hd : d.isFresh = false := hes.head
      have hi : (k.dgram T .freshTime d).idle = k.idle := by
        cases d <;> simp_all [Clocks.dgram, SilenceRule.restarts, Kind.isFresh]
      have hs : (k.dgram T .freshTime d).silences = k.silences := rfl
      obtain ⟨h1, h2⟩ := silence_measure S T es (k.dgram T .freshTime d) (by omega) hes'
      rw [hs, hi] at h1
      simp only [Clocks.run, Clocks.step, ticks]
      exact ⟨by omega, h2⟩

/-- Every silence alarm wipes the keys: over one event, under any rule. -/
theorem step_wipes (S T : Nat) (rule : SilenceRule) (k : Clocks) (e : SEv) :
    k.wipes + (k.step S T rule e).silences ≤ (k.step S T rule e).wipes + k.silences := by
  cases e with
  | tick =>
    simp only [Clocks.step, Clocks.tick, Clocks.elapse]
    split
    · simp only; omega
    · split <;> simp only <;> omega
  | dgram d =>
    simp only [Clocks.step, Clocks.dgram]
    split <;> omega

/-- Every silence alarm wipes the keys: over a run, under any rule. -/
theorem wipes_ge (S T : Nat) (rule : SilenceRule) :
    ∀ (es : List SEv) (k : Clocks),
      k.wipes + (Clocks.run S T rule k es).silences ≤ (Clocks.run S T rule k es).wipes + k.silences
  | [], k => by simp only [Clocks.run]; omega
  | e :: es, k => by
    have h1 := step_wipes S T rule k e
    have h2 := wipes_ge S T rule es (k.step S T rule e)
    simp only [Clocks.run]
    omega

/-- **Nothing but a fresh packet keeps the keys**: under the rule now, starting from a silence
clock below `S`, while no packet is fresh, `t` ticks raise the silence alarm and wipe the era keys
at least `t / S` times each, whatever datagrams arrive between them and at whatever rate: junk,
replays, packets of other runs, or packets of runs not tried. -/
theorem junk_cannot_silence {S T : Nat} (k : Clocks) (es : List SEv) (hk : k.idle < S)
    (hes : NoFresh es) :
    k.silences + ticks es / S ≤ (Clocks.run S T .freshTime k es).silences ∧
      k.wipes + ticks es / S ≤ (Clocks.run S T .freshTime k es).wipes := by
  obtain ⟨h1, h2⟩ := silence_measure S T es k hk hes
  have h3 : k.silences + ticks es / S ≤ (Clocks.run S T .freshTime k es).silences :=
    measure_div h2 (by omega)
  have h4 := wipes_ge S T .freshTime es k
  exact ⟨h3, by omega⟩

/-- What the stall clock holds toward a wipe besides its count: `T + 1` when no fresh packet is
among the datagrams counted, so that the next count alarm wipes the keys, and nothing when one
is, so that the next alarm spares them. -/
def Clocks.due (T : Nat) (k : Clocks) : Nat := if k.fresh then 0 else T + 1

/-- What the stall clock holds toward a wipe is never more than `T + 1`. -/
theorem Clocks.due_le (T : Nat) (k : Clocks) : k.due T ≤ T + 1 := by
  unfold Clocks.due; split <;> omega

/-- The measure `wipes × (T + 1) + count + due` under the rule now: every datagram that is not
fresh raises it by one, and a tick never lowers it.  A count alarm that spares the keys, because
a fresh packet was among the datagrams it counted, moves `T + 1` from `count` to `due`. -/
theorem count_measure (S T : Nat) :
    ∀ (es : List SEv) (k : Clocks), k.count ≤ T → NoFresh es →
      k.wipes * (T + 1) + k.count + k.due T + dgrams es ≤
          (Clocks.run S T .freshTime k es).wipes * (T + 1) +
            (Clocks.run S T .freshTime k es).count + (Clocks.run S T .freshTime k es).due T ∧
        (Clocks.run S T .freshTime k es).count ≤ T
  | [], k, hk, _ => by simp only [Clocks.run, dgrams, Nat.add_zero]; exact ⟨Nat.le_refl _, hk⟩
  | e :: es, k, hk, hes => by
    have hes' : NoFresh es := hes.tail
    cases e with
    | tick =>
      have hp : k.wipes * (T + 1) + k.count + k.due T ≤
            (k.tick S .freshTime).wipes * (T + 1) + (k.tick S .freshTime).count +
              (k.tick S .freshTime).due T ∧
          (k.tick S .freshTime).count ≤ T := by
        have hdue := k.due_le T
        simp only [Clocks.due] at hdue
        rw [tick_freshTime]
        unfold Clocks.elapse
        split
        · simp only [Clocks.due, Nat.add_mul, Nat.one_mul, Bool.false_eq_true, ↓reduceIte]; omega
        · simp only [Clocks.due]; omega
      obtain ⟨h1, h2⟩ := count_measure S T es (k.tick S .freshTime) hp.2 hes'
      simp only [Clocks.run, Clocks.step, dgrams]
      exact ⟨by omega, h2⟩
    | dgram d =>
      have hd : d.isFresh = false := hes.head
      have hp : k.wipes * (T + 1) + k.count + k.due T + 1 ≤
            (k.dgram T .freshTime d).wipes * (T + 1) + (k.dgram T .freshTime d).count +
              (k.dgram T .freshTime d).due T ∧
          (k.dgram T .freshTime d).count ≤ T := by
        cases d <;> simp only [Kind.isFresh, Bool.true_eq_false] at hd <;>
          by_cases h : T < k.count + 1 <;> cases hf : k.fresh <;>
          simp only [Clocks.dgram, Clocks.due, h, hf, SilenceRule.countWipes, reduceCtorEq,
            ↓reduceIte, and_self, and_true, and_false, Bool.false_eq_true, Nat.add_mul,
            Nat.one_mul] <;> omega
      obtain ⟨h1, h2⟩ := count_measure S T es (k.dgram T .freshTime d) hp.2 hes'
      simp only [Clocks.run, Clocks.step, dgrams]
      exact ⟨by omega, h2⟩

/-- **Stale traffic wipes the keys**: under the rule now, starting from a stall clock at most
`T`, while no packet is fresh, `n` datagrams wipe the era keys at least `n / (T + 1) - 1` times,
however little time passes.  The one alarm short is the first: the C's count alarm spares the
keys when a fresh packet, one under `K0`, was among the datagrams it counted
(`fresh_k0_spares_one_alarm`), and every alarm after it wipes them.  So `2 (T + 1)` datagrams
always wipe the keys, and if no fresh packet is among those counted at the start, `n` datagrams
wipe them at least `n / (T + 1)` times. -/
theorem stale_traffic_wipes_keys {S T : Nat} (k : Clocks) (es : List SEv) (hk : k.count ≤ T)
    (hes : NoFresh es) :
    k.wipes + dgrams es / (T + 1) ≤ (Clocks.run S T .freshTime k es).wipes + 1 ∧
      (k.fresh = false →
        k.wipes + dgrams es / (T + 1) ≤ (Clocks.run S T .freshTime k es).wipes) := by
  obtain ⟨h1, h2⟩ := count_measure S T es k hk hes
  have hdue := (Clocks.run S T .freshTime k es).due_le T
  refine ⟨measure_div (Nat.lt_succ_of_le h2) (by rw [Nat.add_mul, Nat.one_mul]; omega),
    fun hf => ?_⟩
  have h0 : k.due T = T + 1 := by simp [Clocks.due, hf]
  exact measure_div (Nat.lt_succ_of_le h2) (by omega)

/-- Junk that leaves the stall clock at or below `T` raises no count alarm: the count moves on,
and the keys and the mark of a fresh packet stay as they are. -/
theorem junk_counts (S T : Nat) :
    ∀ (j : Nat) (k : Clocks), k.count + j ≤ T →
      (Clocks.run S T .freshTime k (List.replicate j (.dgram .junk))).count = k.count + j ∧
        (Clocks.run S T .freshTime k (List.replicate j (.dgram .junk))).fresh = k.fresh ∧
        (Clocks.run S T .freshTime k (List.replicate j (.dgram .junk))).wipes = k.wipes
  | 0, _, _ => ⟨rfl, rfl, rfl⟩
  | j + 1, k, hj => by
    have hn : ¬ T < k.count + 1 := by omega
    have hc : (k.dgram T .freshTime .junk).count = k.count + 1 := by simp [Clocks.dgram, hn]
    have hf : (k.dgram T .freshTime .junk).fresh = k.fresh := by simp [Clocks.dgram, hn]
    have hw : (k.dgram T .freshTime .junk).wipes = k.wipes := by simp [Clocks.dgram, hn]
    obtain ⟨h1, h2, h3⟩ := junk_counts S T j (k.dgram T .freshTime .junk) (by omega)
    simp only [List.replicate_succ, Clocks.run, Clocks.step]
    exact ⟨by omega, by rw [h2, hf], by rw [h3, hw]⟩

/-- **A packet under `K0` spares the keys one count alarm.**  From a stall clock at zero: a new
packet under `K0`, then junk with no time passing.  The count alarm fires at the `T`th junk
datagram and wipes nothing, since the packet under `K0` was among the datagrams it counted.
`2 T` junk datagrams leave the keys in place, and the next one wipes them.  So one wipe per
`T + 1` stale datagrams is not a bound the C meets. -/
theorem fresh_k0_spares_one_alarm {S T : Nat} (hT : 0 < T) (k : Clocks) (hk : k.count = 0) :
    (Clocks.run S T .freshTime k
        (.dgram .freshK0 :: List.replicate (2 * T) (.dgram .junk))).wipes = k.wipes ∧
      (Clocks.run S T .freshTime k
        (.dgram .freshK0 :: List.replicate (2 * T + 1) (.dgram .junk))).wipes = k.wipes + 1 := by
  have run_add : ∀ (i j : Nat) (c : Clocks),
      Clocks.run S T .freshTime c (List.replicate (i + j) (.dgram .junk)) =
        Clocks.run S T .freshTime (Clocks.run S T .freshTime c (List.replicate i (.dgram .junk)))
          (List.replicate j (.dgram .junk)) := by
    intro i j c; rw [← List.replicate_append_replicate, Clocks.run_append]
  have run_one : ∀ c : Clocks,
      Clocks.run S T .freshTime c (List.replicate 1 (.dgram .junk)) = c.dgram T .freshTime .junk :=
    fun _ => rfl
  have hn : ¬ T < 1 := by omega
  -- the packet under `K0`: counted, and marked fresh
  have a_count : (k.dgram T .freshTime .freshK0).count = 1 := by simp [Clocks.dgram, hk, hn]
  have a_fresh : (k.dgram T .freshTime .freshK0).fresh = true := by simp [Clocks.dgram, hk, hn]
  have a_wipes : (k.dgram T .freshTime .freshK0).wipes = k.wipes := by simp [Clocks.dgram, hk, hn]
  simp only [Clocks.run, Clocks.step]
  generalize k.dgram T .freshTime .freshK0 = a at a_count a_fresh a_wipes ⊢
  -- `T - 1` junk datagrams bring the count to `T`
  obtain ⟨b_count, b_fresh, b_wipes⟩ := junk_counts S T (T - 1) a (by omega)
  generalize hb : Clocks.run S T .freshTime a (List.replicate (T - 1) (.dgram .junk)) = b
    at b_count b_fresh b_wipes
  -- the next raises the alarm, which spares the keys and restarts the stall clock
  have hb1 : T < b.count + 1 := by omega
  have c_count : (b.dgram T .freshTime .junk).count = 0 := by simp [Clocks.dgram, hb1]
  have c_fresh : (b.dgram T .freshTime .junk).fresh = false := by simp [Clocks.dgram, hb1]
  have c_wipes : (b.dgram T .freshTime .junk).wipes = k.wipes := by
    simp [Clocks.dgram, b_fresh, a_fresh, b_wipes, a_wipes]
  generalize hc : b.dgram T .freshTime .junk = c at c_count c_fresh c_wipes
  -- `T` more bring the count to `T` again, and the one after them wipes the keys
  obtain ⟨d_count, d_fresh, d_wipes⟩ := junk_counts S T T c (by omega)
  generalize hd : Clocks.run S T .freshTime c (List.replicate T (.dgram .junk)) = d
    at d_count d_fresh d_wipes
  have e2 : 2 * T = (T - 1) + 1 + T := by omega
  have e3 : 2 * T + 1 = (T - 1) + 1 + T + 1 := by omega
  refine ⟨?_, ?_⟩
  · rw [e2, run_add, run_add, hb, run_one, hc, hd, d_wipes, c_wipes]
  · rw [e3, run_add, run_add, run_add, hb, run_one, run_one, hc, hd]
    have hd1 : T < d.count + 1 := by omega
    simp [Clocks.dgram, SilenceRule.countWipes, hd1, d_fresh, c_fresh, d_wipes, c_wipes]

/-- `n` rounds of one datagram of kind `d`, then `j` ticks. -/
def rounds (d : Kind) (j : Nat) : Nat → List SEv
  | 0 => []
  | n + 1 => (.dgram d :: List.replicate j .tick) ++ rounds d j n

/-- The ticks in two lists of events add up when the lists are joined. -/
theorem ticks_append : ∀ (a b : List SEv), ticks (a ++ b) = ticks a + ticks b
  | [], b => by simp [ticks]
  | .tick :: a, b => by simp only [List.cons_append, ticks, ticks_append a b]; omega
  | .dgram _ :: a, b => by simp only [List.cons_append, ticks, ticks_append a b]

/-- A list of `j` ticks contains `j` ticks. -/
theorem ticks_replicate : ∀ j : Nat, ticks (List.replicate j .tick) = j
  | 0 => rfl
  | j + 1 => by simp only [List.replicate_succ, ticks, ticks_replicate j]

/-- `n` rounds of one datagram and `j` ticks contain `n × j` ticks. -/
theorem ticks_rounds (d : Kind) (j : Nat) : ∀ n, ticks (rounds d j n) = n * j
  | 0 => by simp [rounds, ticks]
  | n + 1 => by
    simp only [rounds, ticks_append, ticks, ticks_replicate, ticks_rounds d j n, Nat.succ_mul]
    omega

/-- If the repeated datagram is not a fresh packet, no number of rounds contains a fresh packet. -/
theorem rounds_stale (d : Kind) (j : Nat) (hd : d.isFresh = false) : ∀ n, NoFresh (rounds d j n)
  | 0 => by intro x hx; simp [rounds] at hx
  | n + 1 => by
    intro x hx
    simp only [rounds, List.cons_append, List.mem_cons, List.mem_append, List.mem_replicate] at hx
    rcases hx with h | ⟨_, h⟩ | hx
    · injection h with h; rw [h]; exact hd
    · cases h
    · exact rounds_stale d j hd n x hx

/-- Under a rule that counts timeouts, ticks that stay below `S` timeouts in a row raise no
alarm.  A tick just after a datagram is not a timeout. -/
theorem ticks_quiet (S T : Nat) (rule : SilenceRule) (hr : rule.countsTime = false) :
    ∀ (j : Nat) (k : Clocks), k.idle + j < S + (if k.heard then 1 else 0) →
      (Clocks.run S T rule k (List.replicate j .tick)).silences = k.silences ∧
        (Clocks.run S T rule k (List.replicate j .tick)).wipes = k.wipes
  | 0, _, _ => ⟨rfl, rfl⟩
  | j + 1, k, hj => by
    simp only [List.replicate_succ, Clocks.run, Clocks.step]
    cases hh : k.heard with
    | true =>
      have ht : k.tick S rule = { k with heard := false } := by
        simp [Clocks.tick, hr, hh]
      simp only [hh, ↓reduceIte] at hj
      rw [ht]
      exact ticks_quiet S T rule hr j _ (by simp only [Bool.false_eq_true, ↓reduceIte]; omega)
    | false =>
      simp only [hh, Bool.false_eq_true, ↓reduceIte] at hj
      have hn : ¬ S ≤ k.idle + 1 := by omega
      have ht : k.tick S rule = { k with idle := k.idle + 1, heard := false } := by
        simp [Clocks.tick, Clocks.elapse, hr, hh, hn]
      rw [ht]
      exact ticks_quiet S T rule hr j _ (by simp only [Bool.false_eq_true, ↓reduceIte]; omega)

/-- Under a rule that counts timeouts, a datagram that restarts the silence clock every `S - 1`
ticks keeps the silence alarm quiet, and the keys too if the count alarm wipes nothing. -/
theorem rounds_quiet (S T : Nat) (rule : SilenceRule) (d : Kind) (hr : rule.countsTime = false)
    (hd : rule.restarts d = true) :
    ∀ (n : Nat) (k : Clocks),
      (Clocks.run S T rule k (rounds d (S - 1) n)).silences = k.silences ∧
        (rule.countWipes = false → (Clocks.run S T rule k (rounds d (S - 1) n)).wipes = k.wipes)
  | 0, _ => ⟨rfl, fun _ => rfl⟩
  | n + 1, k => by
    have e : Clocks.run S T rule k (.dgram d :: List.replicate (S - 1) .tick) =
        Clocks.run S T rule (k.dgram T rule d) (List.replicate (S - 1) .tick) := rfl
    obtain ⟨h1, h2⟩ := ticks_quiet S T rule hr (S - 1) (k.dgram T rule d)
      (by simp only [Clocks.dgram, hd, ↓reduceIte]; omega)
    obtain ⟨h3, h4⟩ := rounds_quiet S T rule d hr hd n
      (Clocks.run S T rule (k.dgram T rule d) (List.replicate (S - 1) .tick))
    simp only [rounds, Clocks.run_append, e]
    refine ⟨by rw [h3, h1]; rfl, fun hw => ?_⟩
    rw [h4 hw, h2]
    simp [Clocks.dgram, hw]

/-- **Under the first rule, junk kept the era keys in memory (finding 11 in `formal/README.md`).**
One junk datagram every `S - 1` ticks kept the silence alarm quiet for any number of rounds, and
the count alarm, which fires every `T + 1` of them, wiped nothing: the keys were never wiped.
Under the rule now the same stream wipes them at least `n × (S - 1) / S` times in `n`
rounds. -/
theorem old_rule_junk_keeps_keys {S T : Nat} (n : Nat) (k : Clocks) (hk : k.idle < S) :
    (Clocks.run S T .anyDatagram k (rounds .junk (S - 1) n)).wipes = k.wipes ∧
      k.wipes + n * (S - 1) / S ≤ (Clocks.run S T .freshTime k (rounds .junk (S - 1) n)).wipes := by
  refine ⟨(rounds_quiet S T .anyDatagram .junk rfl rfl n k).2 rfl, ?_⟩
  have := (junk_cannot_silence (T := T) k (rounds .junk (S - 1) n) hk
    (rounds_stale .junk (S - 1) rfl n)).2
  rwa [ticks_rounds] at this

/-- **Under the second rule, replays kept the silence alarm quiet** (finding 11).  A replayed packet
of the current run authenticates, so one every `S - 1` ticks restarted a clock that only an
authenticated packet restarts, for any number of rounds; only the count alarm wiped the keys, after
`T + 1` replays.  Under the rule now the same stream wipes them at least `n × (S - 1) / S` times in
`n` rounds. -/
theorem auth_rule_replays_silence {S T : Nat} (n : Nat) (k : Clocks) (hk : k.idle < S) :
    (Clocks.run S T .authenticated k (rounds .replay (S - 1) n)).silences = k.silences ∧
      k.wipes + n * (S - 1) / S ≤
        (Clocks.run S T .freshTime k (rounds .replay (S - 1) n)).wipes := by
  refine ⟨(rounds_quiet S T .authenticated .replay rfl rfl n k).1, ?_⟩
  have := (junk_cannot_silence (T := T) k (rounds .replay (S - 1) n) hk
    (rounds_stale .replay (S - 1) rfl n)).2
  rwa [ticks_rounds] at this

/-- **Under the second rule, junk faster than the timeout kept the silence alarm quiet** (finding
11).  A clock of `recv()` timeouts stands still while a datagram arrives every tick, so one junk
datagram a tick kept the silence alarm quiet for any number of ticks, wherever the clock stood;
only the count alarm wiped the keys, after `T + 1` datagrams.  Under the rule now the same
stream wipes them at least `n / S` times in `n` ticks. -/
theorem timeout_rule_junk_stuck {S T : Nat} (n : Nat) (k : Clocks) (hk : k.idle < S) :
    (Clocks.run S T .authenticated k (rounds .junk 1 n)).silences = k.silences ∧
      k.wipes + n / S ≤ (Clocks.run S T .freshTime k (rounds .junk 1 n)).wipes := by
  refine ⟨?_, ?_⟩
  · clear hk
    induction n generalizing k with
    | zero => rfl
    | succ n ih =>
      have e : Clocks.run S T .authenticated k (rounds .junk 1 (n + 1)) =
          Clocks.run S T .authenticated
            { k.dgram T .authenticated .junk with heard := false } (rounds .junk 1 n) := by
        simp only [rounds, Clocks.run_append]
        rfl
      rw [e]
      exact ih _
  · have := (junk_cannot_silence (T := T) k (rounds .junk 1 n) hk
      (rounds_stale .junk 1 rfl n)).2
    rwa [ticks_rounds, Nat.mul_one] at this

end CdsLink.Replay