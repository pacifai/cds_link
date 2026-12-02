/-!
# Replay protection at the receiver (PROTOCOL-edge.md 4.2, 5.1, 5.3; `receiver.c`, `block.c`)

A model of one receiving end across any number of its own restarts:

* a packet of another run is dropped if `counter ≤ high`, else tried under that run's
  `K0` and, if genuine, adopted: the window restarts `REORDER_WINDOW` blocks below it
  and the era-key table is cleared (`adopt_run`, `rx_window_reset`);
* a packet of the current run is dropped if its block is below `next_block`;
* blocks are delivered strictly in order and raise `high` to their last counter;
* a long jump beyond `REJOIN_BLOCKS` restarts the window (`rejoin`);
* application data is delivered from a block only if the era key of its era is held;
* a restart loses everything in memory and starts from any high-water value at all.

The C's delivery rule is stricter: `deliver_block` delivers a block's data only if every data
row and repair of it opened under an era key (`delivered_k0_rows == 0`), and keys are retired
(`retire_era_keys`, `forget_era_keys`), which the model never does.  A row opens under `K_g`
only while `K_g` is held, and the model keeps every key from the moment it is gained until the
next adoption or restart, so whatever the C delivers the model may deliver too.  The C also
drops packets that carry its own run id, which only removes behaviours.

Results:

* `data_nodup`: **no block's application data is ever delivered twice**, whatever
  the high-water file holds after a restart (even nothing).  Within one lifetime the
  window and the run order do it; across a restart, the erasure of the era keys and
  of the `dk`s does it (assumption `gainKey`, below).
* `window_nodup`: within one lifetime of the receiver no block is delivered twice,
  application data or not.
* `high_mono`, `below_mark_not_adopted`, `adopt_only_newer`: the mark only rises within a
  lifetime, a run at or below it is not adopted, and adoption moves only to newer runs.
* `trials_le`, `two_kinds_trials_le`, `first_trial_allowed`: unknown-run trials of each kind
  are at most one per `m` datagrams, plus one, and a fresh receiver may try the first.
* `lockout_alarms`, `stall_threshold`: a lock-out raises the stall alarm at least every
  `T + 1` datagrams, `T` being three eras' packets.

Assumptions (the hypotheses of the model, not proved here):

* `Sent` is the set of genuine packets, and its runs are ordered by counter: this is
  `Counter.runs_ordered`.  Only genuine packets authenticate (AEAD integrity).
* `gainKey`: an era key the receiving end obtains after one of its restarts is for an era
  later than every block it delivered before that restart.  The key's `dk` was generated
  after the restart, and the sender encapsulates to a new `EK` only for the era after the one
  in which that `EK` reaches it, which comes after every packet it sent before the restart.
-/

namespace CdsLink.Replay

/-- `high` raised to at least `c` (`raise_high`). -/
def raise (o : Option Nat) (c : Nat) : Option Nat :=
  some (match o with | none => c | some h => max h c)

theorem raise_ge (o : Option Nat) (c h : Nat) (ho : o = some h) : ∃ h', raise o c = some h' ∧ h ≤ h' := by
  subst ho; exact ⟨_, rfl, Nat.le_max_left _ _⟩

structure Rx where
  run       : Option Nat         -- the adopted peer run
  high      : Option Nat         -- the high-water mark, `high` (`high_counter` in 4.2)
  next      : Nat                -- `next_block`
  highBlock : Nat                -- `high_block`
  window    : List (Nat × Nat)   -- ghost: (run, block) delivered in this lifetime
  keys      : List Nat           -- eras whose era key is held
  floor     : Nat                -- ghost: ≥ the era of all delivered before the last restart
  data      : List (Nat × Nat)   -- ghost: (run, block) whose application data was delivered, ever

section
variable (m W J E : Nat) (Sent : Nat × Nat → Prop)

inductive Step : Rx → Rx → Prop
  /-- 5.3: another run, above the mark, authenticated: adopt it. -/
  | adopt (s : Rx) (r c : Nat) (hs : Sent (r, c)) (hr : s.run ≠ some r)
      (hh : ∀ h, s.high = some h → h < c) :
      Step s { s with run := some r, high := some c, next := c / m - W, highBlock := c / m,
                      keys := [] }
  /-- 4.2: the current run, not below the window: accepted. -/
  | accept (s : Rx) (r c : Nat) (hs : Sent (r, c)) (hr : s.run = some r) (hb : s.next ≤ c / m) :
      Step s { s with high := raise s.high c, highBlock := max s.highBlock (c / m) }
  /-- 5.3: a jump of more than `REJOIN_BLOCKS` restarts the window there. -/
  | rejoin (s : Rx) (r c : Nat) (hs : Sent (r, c)) (hr : s.run = some r)
      (hj : s.highBlock + J < c / m) :
      Step s { s with high := raise s.high c, next := c / m - W, highBlock := c / m }
  /-- Deliver the block at `next_block` (it is present, so at most `high_block`). -/
  | deliver (s : Rx) (r : Nat) (hr : s.run = some r) (hb : s.next ≤ s.highBlock) :
      Step s { s with next := s.next + 1, high := raise s.high ((s.next + 1) * m - 1),
                      window := (r, s.next) :: s.window,
                      data := if s.next / E ∈ s.keys then (r, s.next) :: s.data else s.data }
  /-- Give up on the block at `next_block` (`RX_LOST`): only when later blocks were seen. -/
  | giveUp (s : Rx) (hb : s.next < s.highBlock) : Step s { s with next := s.next + 1 }
  /-- An era key arrives (assumption: later than everything delivered before a restart). -/
  | gainKey (s : Rx) (g : Nat) (hg : s.floor < g) : Step s { s with keys := g :: s.keys }
  /-- The receiver stops or crashes, and restarts from any high-water value. -/
  | restart (s : Rx) (hp : Option Nat) (fl : Nat) (hfl : s.floor ≤ fl)
      (hw : ∀ x ∈ s.window, x.2 / E ≤ fl) :
      Step s { run := none, high := hp, next := 0, highBlock := 0, window := [], keys := [],
               floor := fl, data := s.data }

inductive Reach (s0 : Rx) : Rx → Prop
  | refl : Reach s0 s0
  | step : Reach s0 s → Step m W J E Sent s s' → Reach s0 s'

structure Inv (s : Rx) : Prop where
  run_seen  : ∀ cur, s.run = some cur → ∃ c0 h, Sent (cur, c0) ∧ s.high = some h ∧ c0 ≤ h
  window_ok : ∀ x ∈ s.window, ∃ cur, s.run = some cur ∧ x.1 ≤ cur ∧ (x.1 = cur → x.2 < s.next)
  window_nd : s.window.Nodup
  next_le   : s.next ≤ s.highBlock + 1
  keys_new  : ∀ g ∈ s.keys, s.floor < g
  data_old  : ∀ x ∈ s.data, x ∈ s.window ∨ x.2 / E ≤ s.floor
  data_nd   : s.data.Nodup

end

def init (h0 : Option Nat) : Rx := ⟨none, h0, 0, 0, [], [], 0, []⟩

variable {m W J E : Nat} {Sent : Nat × Nat → Prop}

theorem inv_step (hWJ : W ≤ J)
    (hord : ∀ r c r' c', Sent (r, c) → Sent (r', c') → r < r' → c < c')
    {s s' : Rx} (hs : Inv E Sent s) (h : Step m W J E Sent s s') : Inv E Sent s' := by
  cases h with
  | adopt r c hsent hr hh =>
    -- the new run is newer than the current one
    have hnew : ∀ cur, s.run = some cur → cur < r := by
      intro cur hcur
      obtain ⟨c0, h, hc0, hhigh, hle⟩ := hs.run_seen cur hcur
      have hlt := hh h hhigh
      rcases Nat.lt_trichotomy cur r with hl | heq | hg
      · exact hl
      · exact absurd (heq ▸ hcur) hr
      · have := hord r c cur c0 hsent hc0 hg; omega
    refine ⟨?_, ?_, hs.window_nd, ?_, ?_, hs.data_old, hs.data_nd⟩
    · intro cur hcur; simp at hcur; subst hcur; exact ⟨c, c, hsent, rfl, Nat.le_refl _⟩
    · intro x hx
      obtain ⟨cur, hcur, hle, _⟩ := hs.window_ok x hx
      have := hnew cur hcur
      refine ⟨r, rfl, by omega, fun h => by omega⟩
    · simp; omega
    · simp
  | accept r c hsent hr hb =>
    refine ⟨?_, hs.window_ok, hs.window_nd, ?_, hs.keys_new, hs.data_old, hs.data_nd⟩
    · intro cur hcur
      obtain ⟨c0, h, hc0, hhigh, hle⟩ := hs.run_seen cur hcur
      obtain ⟨h', he, hhh⟩ := raise_ge s.high c h hhigh
      exact ⟨c0, h', hc0, he, by omega⟩
    · have := hs.next_le; simp; omega
  | rejoin r c hsent hr hj =>
    have hmono : s.next ≤ c / m - W := by have := hs.next_le; omega
    refine ⟨?_, ?_, hs.window_nd, ?_, hs.keys_new, hs.data_old, hs.data_nd⟩
    · intro cur hcur
      obtain ⟨c0, h, hc0, hhigh, hle⟩ := hs.run_seen cur hcur
      obtain ⟨h', he, hhh⟩ := raise_ge s.high c h hhigh
      exact ⟨c0, h', hc0, he, by omega⟩
    · intro x hx
      obtain ⟨cur, hcur, hle, hlt⟩ := hs.window_ok x hx
      exact ⟨cur, hcur, hle, fun h => by have := hlt h; simp; omega⟩
    · simp; omega
  | deliver r hr hb =>
    have hnot : (r, s.next) ∉ s.window := by
      intro hmem
      obtain ⟨cur, hcur, _, hlt⟩ := hs.window_ok _ hmem
      rw [hr] at hcur; cases hcur
      have := hlt rfl; simp at this
    refine ⟨?_, ?_, ?_, ?_, hs.keys_new, ?_, ?_⟩
    · intro cur hcur
      obtain ⟨c0, h, hc0, hhigh, hle⟩ := hs.run_seen cur hcur
      obtain ⟨h', he, hhh⟩ := raise_ge s.high ((s.next + 1) * m - 1) h hhigh
      exact ⟨c0, h', hc0, he, by omega⟩
    · intro x hx
      simp only [List.mem_cons] at hx
      rcases hx with rfl | hx
      · exact ⟨r, hr, Nat.le_refl _, fun _ => by simp⟩
      · obtain ⟨cur, hcur, hle, hlt⟩ := hs.window_ok x hx
        exact ⟨cur, hcur, hle, fun h => by have := hlt h; simp; omega⟩
    · exact List.nodup_cons.mpr ⟨hnot, hs.window_nd⟩
    · simp; omega
    · intro x hx
      by_cases hk : s.next / E ∈ s.keys
      · rw [ite_eq_left hk, List.mem_cons] at hx
        rcases hx with rfl | hx
        · exact Or.inl (by simp)
        · rcases hs.data_old x hx with h | h
          · exact Or.inl (by simp [h])
          · exact Or.inr h
      · rw [ite_eq_right hk] at hx
        rcases hs.data_old x hx with h | h
        · exact Or.inl (by simp [h])
        · exact Or.inr h
    · by_cases hk : s.next / E ∈ s.keys
      · rw [ite_eq_left hk]
        refine List.nodup_cons.mpr ⟨?_, hs.data_nd⟩
        intro hmem
        rcases hs.data_old _ hmem with h | h
        · exact hnot h
        · have := hs.keys_new _ hk; simp at h; omega
      · rw [ite_eq_right hk]; exact hs.data_nd
  | giveUp hb =>
    refine ⟨hs.run_seen, ?_, hs.window_nd, ?_, hs.keys_new, hs.data_old, hs.data_nd⟩
    · intro x hx
      obtain ⟨cur, hcur, hle, hlt⟩ := hs.window_ok x hx
      exact ⟨cur, hcur, hle, fun h => by have := hlt h; simp; omega⟩
    · simp; omega
  | gainKey g hg =>
    refine ⟨hs.run_seen, hs.window_ok, hs.window_nd, hs.next_le, ?_, hs.data_old, hs.data_nd⟩
    intro g' hg'
    simp only [List.mem_cons] at hg'
    rcases hg' with rfl | hg'
    · exact hg
    · exact hs.keys_new g' hg'
  | restart hp fl hfl hw =>
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, hs.data_nd⟩
    · intro cur hcur; simp at hcur
    · intro x hx; simp at hx
    · simp
    · simp
    · intro g hg; simp at hg
    · intro x hx
      rcases hs.data_old x hx with h | h
      · exact Or.inr (hw x h)
      · exact Or.inr (by simp; omega)

theorem inv_reach (hWJ : W ≤ J)
    (hord : ∀ r c r' c', Sent (r, c) → Sent (r', c') → r < r' → c < c')
    {h0 : Option Nat} {s : Rx} (h : Reach m W J E Sent (init h0) s) : Inv E Sent s := by
  induction h with
  | refl =>
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp [init]
  | step _ hst ih => exact inv_step hWJ hord ih hst

/-- **Application data is never delivered twice**, across any number of restarts of the
receiver and whatever its high-water file holds after each. -/
theorem data_nodup (hWJ : W ≤ J)
    (hord : ∀ r c r' c', Sent (r, c) → Sent (r', c') → r < r' → c < c')
    {h0 : Option Nat} {s : Rx} (h : Reach m W J E Sent (init h0) s) : s.data.Nodup :=
  (inv_reach hWJ hord h).data_nd

/-- **Within one lifetime of the receiver no block is delivered twice.** -/
theorem window_nodup (hWJ : W ≤ J)
    (hord : ∀ r c r' c', Sent (r, c) → Sent (r', c') → r < r' → c < c')
    {h0 : Option Nat} {s : Rx} (h : Reach m W J E Sent (init h0) s) : s.window.Nodup :=
  (inv_reach hWJ hord h).window_nd

/-- The C presets satisfy `W ≤ J`: `REORDER_WINDOW = 8 ≤ REJOIN_BLOCKS = 1000`. -/
theorem presets_window_le_rejoin : (8 : Nat) ≤ 1000 := by decide

/-- **The high-water mark never falls within one lifetime of the receiver** (5.1: it moves
only on authenticated packets, and only upwards). -/
theorem high_mono {s s' : Rx} (h : Step m W J E Sent s s') (hr : s'.run ≠ none) :
    ∀ hv, s.high = some hv → ∃ hv', s'.high = some hv' ∧ hv ≤ hv' := by
  cases h with
  | adopt _ c _ _ hh => intro hv hhv; exact ⟨c, rfl, Nat.le_of_lt (hh hv hhv)⟩
  | accept _ _ _ _ _ => intro hv hhv; exact raise_ge _ _ _ hhv
  | rejoin _ _ _ _ _ => intro hv hhv; exact raise_ge _ _ _ hhv
  | deliver _ _ _ => intro hv hhv; exact raise_ge _ _ _ hhv
  | giveUp _ => intro hv hhv; exact ⟨hv, hhv, Nat.le_refl _⟩
  | gainKey g _ => intro hv hhv; exact ⟨hv, hhv, Nat.le_refl _⟩
  | restart hp fl _ _ => exact absurd rfl hr

/-- **A rolled-back counter file locks the sender out** (5.1): a packet of another run at or
below the mark fails the adoption premise `high < counter` (`process_packet` drops it as
`old_run`), so the sender's new run is adopted only once its counter passes the mark.  Stated
on that premise of `Step.adopt`. -/
theorem below_mark_not_adopted {s : Rx} {c hv : Nat} (hh : s.high = some hv) (hc : c ≤ hv) :
    ¬ (∀ h, s.high = some h → h < c) := by
  intro hall
  have := hall hv hh
  omega

/-- Adoption only ever moves to a newer run: every counter of an older run is below one of the
current run's, which is at or below the mark, so none passes `high < counter`. -/
theorem adopt_only_newer
    (hord : ∀ r c r' c', Sent (r, c) → Sent (r', c') → r < r' → c < c')
    {s : Rx} (hs : Inv E Sent s) {cur r c : Nat} (hcur : s.run = some cur) (hsent : Sent (r, c))
    (hh : ∀ h, s.high = some h → h < c) (hr : r ≠ cur) : cur < r := by
  obtain ⟨c0, h, hc0, hhigh, hle⟩ := hs.run_seen cur hcur
  have hlt := hh h hhigh
  rcases Nat.lt_trichotomy cur r with hl | heq | hg
  · exact hl
  · exact absurd heq.symm hr
  · have := hord r c cur c0 hsent hc0 hg; omega

/-! ## The trial budget (5.3)

`seen` counts every datagram; a trial of one kind happens only when `seen` has moved
`m` past that kind's last trial (`receiver.c`, `last_trial`).  It starts at `seen = m`
so the first packet may be tried. -/

structure Budget where
  seen   : Nat
  last   : Nat
  trials : Nat

/-- One datagram.  `wants` says whether it is an unknown-run packet of this kind above
the mark; the trial happens only if the budget allows it. -/
def Budget.step (m : Nat) (b : Budget) (wants : Bool) : Budget :=
  if wants = true ∧ m ≤ b.seen + 1 - b.last then ⟨b.seen + 1, b.seen + 1, b.trials + 1⟩
  else ⟨b.seen + 1, b.last, b.trials⟩

def Budget.run (m : Nat) : Budget → List Bool → Budget
  | b, [] => b
  | b, w :: ws => Budget.run m (b.step m w) ws

theorem budget_inv (m : Nat) :
    ∀ (ws : List Bool) (b : Budget), b.trials * m ≤ b.last → b.last ≤ b.seen →
      (b.run m ws).trials * m ≤ (b.run m ws).last ∧ (b.run m ws).last ≤ (b.run m ws).seen ∧
      (b.run m ws).seen = b.seen + ws.length
  | [], b, h1, h2 => by simp [Budget.run]; exact ⟨h1, h2⟩
  | w :: ws, b, h1, h2 => by
    simp only [Budget.run, List.length_cons]
    by_cases hc : w = true ∧ m ≤ b.seen + 1 - b.last
    · have := budget_inv m ws ⟨b.seen + 1, b.seen + 1, b.trials + 1⟩
        (by simp only [Nat.succ_mul]; omega) (Nat.le_refl _)
      simp only [Budget.step, ite_eq_left hc]
      simp only at this; omega
    · have := budget_inv m ws ⟨b.seen + 1, b.last, b.trials⟩ h1 (by simp only; omega)
      simp only [Budget.step, ite_eq_right hc]
      simp only at this; omega

/-- **At most one trial per `m` datagrams, plus one**, for each kind, whatever arrives. -/
theorem trials_le (m : Nat) (ws : List Bool) :
    (Budget.run m ⟨m, 0, 0⟩ ws).trials * m ≤ m + ws.length := by
  have := budget_inv m ws ⟨m, 0, 0⟩ (by simp) (by simp)
  simp only at this
  omega

/-- The two kinds (key rows, data rows) have a budget each: **at most two trials per `m`
datagrams, plus two**: a made-up run id costs "no more than a flood of bad tags" (5.3). -/
theorem two_kinds_trials_le (m : Nat) (ws ws' : List Bool) (h : ws'.length = ws.length) :
    ((Budget.run m ⟨m, 0, 0⟩ ws).trials + (Budget.run m ⟨m, 0, 0⟩ ws').trials) * m
      ≤ 2 * (m + ws.length) := by
  have h1 := trials_le m ws
  have h2 := trials_le m ws'
  rw [h] at h2
  rw [Nat.add_mul]
  omega

/-- **The first datagram may be tried**: a fresh receiver's budget starts at `seen = m`
(`receiver_start`), so if the first datagram it gets is a packet of a new run, that packet is
tried at once.  After a trial, the next one of the same kind waits until `m` more datagrams
have arrived, hence 5.3's "adopted within one block". -/
theorem first_trial_allowed (m : Nat) : (Budget.step m ⟨m, 0, 0⟩ true).trials = 1 := by
  simp [Budget.step]

/-! ## The stall alarm under a lock-out (5.1, 5.6)

`check_stall_by_count` (`receiver.c`): every datagram increments `seen`; if
`seen - stall_seen > T` (`T = STALL_ERAS × m × era_blocks`) an alarm is raised and
`stall_seen := seen`.  Besides the alarms themselves (`stall_alarm`, also raised by era and
by silence), only a packet that opens under an era key or the adoption of a run moves
`stall_seen`.  A lock-out (a rolled-back counter file, or a forged high-water mark) allows
neither, since every packet is dropped below the mark.  Nor can the other two alarms fire
while packets keep arriving: the alarm by era needs an authenticated packet of the current
run, and the one by silence needs a poll with nothing received.  The pair below is
(`seen - stall_seen`, alarms raised so far). -/

def stallStep (T : Nat) (p : Nat × Nat) : Nat × Nat :=
  if T < p.1 + 1 then (0, p.2 + 1) else (p.1 + 1, p.2)

def stallRun (T : Nat) : Nat → Nat × Nat → Nat × Nat
  | 0, p => p
  | n + 1, p => stallRun T n (stallStep T p)

theorem stallRun_inv (T : Nat) :
    ∀ (n : Nat) (p : Nat × Nat), p.1 ≤ T →
      (stallRun T n p).2 * (T + 1) + (stallRun T n p).1 = p.2 * (T + 1) + p.1 + n ∧
      (stallRun T n p).1 ≤ T
  | 0, p, h => by simp [stallRun]; exact h
  | n + 1, p, h => by
    simp only [stallRun]
    by_cases hc : T < p.1 + 1
    · have := stallRun_inv T n (0, p.2 + 1) (Nat.zero_le _)
      simp only [stallStep, hc, ite_true] at this ⊢
      rw [Nat.succ_mul] at this
      omega
    · have := stallRun_inv T n (p.1 + 1, p.2) (by simp only; omega)
      simp only [stallStep, hc, ite_false] at this ⊢
      omega

/-- **A lock-out raises the alarm**: of `n` datagrams that all fail to authenticate (or
are dropped below the mark), exactly `n / (T + 1)` raise an alarm, so one is raised at
least every `T + 1` datagrams for as long as the lock-out lasts. -/
theorem lockout_alarms (T n : Nat) :
    (stallRun T n (0, 0)).2 * (T + 1) ≤ n ∧ n < ((stallRun T n (0, 0)).2 + 1) * (T + 1) := by
  have := stallRun_inv T n (0, 0) (Nat.zero_le _)
  simp only [Nat.zero_mul, Nat.zero_add] at this
  rw [Nat.succ_mul]
  omega

/-- With the presets, `T` is three eras: 5,940 packets forward (2.97 s at 2,000 pps) and
1,440 backward (2.88 s at 500 pps). -/
theorem stall_threshold : 3 * (22 * 90) = 5940 ∧ 3 * (12 * 40) = 1440 := by decide

end CdsLink.Replay
