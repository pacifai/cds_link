import CdsLink.Replay.Receiver

/-! # The stall alarm (PROTOCOL-edge.md 5.1, 5.6; `receiver.c`)

Main results, most important first:

* `replays_cannot_silence`: replays of packets of the current run that the window has already
  taken in cannot keep the alarm quiet.
* `lockout_alarms_in_receiver`, `rollback_lockout_alarms`: with the clock modeled inside the
  receiver, the datagrams of a lock-out never restart the clock, as long as each is a forgery or a
  packet of another run at or below the mark.
* `lockout_alarms`, `stall_threshold`: datagrams that never restart the stall clock raise the
  alarm once every `T + 1` datagrams, where `T` is the number of packets in three eras.
* `old_rule_replay_silences_alarm`: under a rule that restarts the clock on every packet that
  opens (`Rule.restartOnRepeat`), a replay keeps the alarm quiet indefinitely when its block is one
  the window is still waiting on (finding 10 in `formal/README.md`).

## The alarm under a lock-out

`check_stall_by_count` (`receiver.c`): every datagram increments `seen`, and if
`seen - stall_seen > T`, where `T = STALL_ERAS × m × era_blocks`, an alarm is raised and
`stall_seen := seen`.  Apart from the alarms themselves (`stall_alarm`, also raised by era and
by silence), only two events move `stall_seen`: a new (not repeated) packet that opens under an
era key, and the adoption of a run.  `stallRun` below tracks the pair (`seen - stall_seen`, alarms
raised so far) over datagrams that move `stall_seen` only through the alarm itself.  The second
section shows which datagrams those are.  During a lock-out every packet of the locked-out run is
dropped as below the mark, and a replayed packet of the current run does not count either
(`replays_cannot_silence`).  A lock-out follows a rolled-back counter file, or a mark that a
holder of `K0` forged high with one key row (5.1).

During a lock-out the alarm by era does not fire, since it needs an authenticated packet of the
current run.  The alarm by silence does fire, once per silence period whatever the traffic
(`junk_cannot_silence`, in `Replay/Silence.lean`).  It also restarts the stall clock, so it can
only add to the alarms counted here. -/

namespace CdsLink.Replay

variable {m W J E : Nat} {Sent : Nat × Nat → Prop}

def stallStep (T : Nat) (p : Nat × Nat) : Nat × Nat :=
  if T < p.1 + 1 then (0, p.2 + 1) else (p.1 + 1, p.2)

def stallRun (T : Nat) : Nat → Nat × Nat → Nat × Nat
  | 0, p => p
  | n + 1, p => stallRun T n (stallStep T p)

/-! ### Supporting lemmas -/

/-- Every datagram is accounted for by the stall clock: the alarms so far, at `T + 1` datagrams
each, plus the count since the last alarm, grow by exactly one per datagram.  That count never
exceeds `T` if it starts at or below `T`. -/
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

/-! ### Results -/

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

/-! ## The stall clock inside the receiver

`lockout_alarms` assumes that no datagram restarts the clock.  Here the clock is part of the
receiver, and every datagram goes through `process_packet` as in `receiver.c`: first `seen++` and
`check_stall_by_count` (`Clock.tick`), then the handling of the packet itself (`DStep`).  Between
datagrams the receiver may deliver blocks, give up blocks and gain era keys (`Inner`); these steps
leave the clock alone.  By `dstep_life`, the results of `Replay/Receiver.lean` hold for this model
too.

The results are `lockout_alarms_in_receiver`, `rollback_lockout_alarms`, `replays_cannot_silence`
and `old_rule_replay_silences_alarm`.  The last shows why the clock waits for the window
(finding 10 in `formal/README.md`).  Under `Rule.restartOnRepeat`, a packet of the current run
restarts the clock as soon as it opens under an era key, before the window looks at it.  A replay
therefore restarts the clock too, although the window then drops it as `RX_REPEATED`.  If the last
block the receiver saw is incomplete, the window waits on that block indefinitely, because
`rx_window_next` gives a block up only once a later block exists.  An on-path attacker with no key
can then replay one recorded data row of that block every `T` datagrams, and so keep the alarm
quiet for as long as it likes.  Under `Rule.restartOnInsert`, the rule of `receiver.c`, the clock
restarts only once the window has taken the packet in (`RX_INSERTED`).

The model takes the rule as a parameter, so that both are stated of the same receiver.  This
model has no time, so it leaves out the silence alarm (raised after `STALL_ERAS` eras without a
fresh packet), which `Replay/Silence.lean` models separately.  The silence alarm restarts the stall
clock too.  That can delay the next alarm by count but not lower the total: each alarm of either
kind raises the measure `alarms × (T + 1) + count` by at least one.  `count_measure` in
`Replay/Silence.lean` shows this for the key wipes, except the one count alarm that spares the
keys after a fresh packet under `K0`. -/

/-- The stall clock: `seen`, `stall_seen` (here `since`), the number of stall alarms raised so far
(`stats.stall_alarms`), and, as ghost state, the counters of the current run that the window has
taken in since the run was adopted.  The ghost field `taken` records what the window's per-block
bitmask records, but never forgets it. -/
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
clock.  Under `restartOnRepeat` it does so as soon as it opens, so a repeat does too (finding 10
in `formal/README.md`).  Under `restartOnInsert`, the rule of `receiver.c`, it does so only once
the window has taken it in as new. -/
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
  It opens under that key, and the clock restarts.  Under `restartOnInsert` this step applies only
  if the window takes the packet in as new; under `restartOnRepeat` it applies whether the packet
  is new or a repeat. -/
  | openEra (s : Rx) (k : Clock) (r c : Nat) (hs : Sent (r, c)) (hr : s.run = some r)
      (hb : s.next ≤ c / m) (hrow : K ≤ c % m) (hkey : c / m / E ∈ s.keys)
      (hnew : rule = .restartOnInsert → c ∉ k.taken) :
      DStep m W J E K T Sent rule (.genuine r c) (s, k)
        (openCurrent m W J s c, ((k.tick T).restart).take c)
  /-- Under `restartOnInsert`, a packet of the current run, not behind the window, that the window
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
key) are steps of the receiver model (`LifeStep`). -/
theorem inner_life {s s' : Rx} (h : Inner m E s s') : LifeStep m W J E Sent s s' := by
  cases h with
  | deliver r hr hb => exact LifeStep.deliver s r hr hb
  | giveUp hb => exact LifeStep.giveUp s hb
  | gainKey g hg => exact LifeStep.gainKey s g hg

/-- Taking in a packet of the current run that is not behind the window is a step of the receiver
model (`LifeStep`): an accept, or a rejoin if the packet is far ahead. -/
theorem openCurrent_life {s : Rx} {r c : Nat} (hs : Sent (r, c)) (hr : s.run = some r)
    (hb : s.next ≤ c / m) : LifeStep m W J E Sent s (openCurrent m W J s c) := by
  unfold openCurrent
  split
  next hj => exact LifeStep.rejoin s r c hs hr hj
  next => exact LifeStep.accept s r c hs hr hb

/-- **The clock model sits on top of the receiver model of `Replay/Receiver.lean`**: a datagram
moves the receiver by one `LifeStep` or leaves it unchanged. -/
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

/-! ### Supporting lemmas -/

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

/-! ### Results -/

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

/-- **The rolled-back sender's lock-out (5.1) raises the alarm.**  Suppose every genuine counter of
run `r` is at or below the mark and `r` is not the current run, as in `below_mark_not_adopted`.  If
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

/-- A datagram that the receiver does not count as progress, when the mark is `hv`, the
current run is `run` and the window has taken in the counters `taken`: a forgery, a packet of
another run at or below the mark, or a packet of the current run that the window has already taken
in, which is what an attacker replays.  The definition leaves out a recorded packet of the current
run that the window never took in.  If that packet's block is below `next_block`, the receiver drops
it as late, which does not restart the clock either.  Otherwise the packet is new to the window and
restarts the clock once, as it should. -/
def Stale (run : Option Nat) (hv : Nat) (taken : List Nat) : Dgram → Prop
  | .forged => True
  | .genuine r c => (run ≠ some r ∧ c ≤ hv) ∨ (run = some r ∧ c ∈ taken)

/-! The measure behind `replays_cannot_silence` is `alarms × (T + 1) + (seen − since)`.  It rises by
at least one with every datagram that does not restart the clock, and `seen − since` never exceeds
`T`, so `n` such datagrams raise at least `n / (T + 1)` alarms. -/

/-! ### Supporting lemmas -/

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

/-- `seen++` leaves the ghost field `taken` alone. -/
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

/-! ### Results -/

/-- **Replays cannot silence the alarm.**  Under `restartOnInsert`, starting from a restarted clock,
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

/-- **Under `restartOnRepeat`, a replayed packet keeps the alarm quiet (finding 10 in
`formal/README.md`).**  Suppose the receiver's current run is `r`, it holds
the era key for block `c / m`, and that block is at or past `next_block` but not past
`high_block`, so the window is waiting on it.  Start from any clock less than `T` past its last
restart, and replay the same genuine data row `(r, c)` once every `T` datagrams, with forgeries
for the rest.  Then no alarm is raised in any number of rounds, because each replay opens under
the era key and restarts the clock.  `replays_cannot_silence` treats the same stream under
`restartOnInsert`. -/
theorem old_rule_replay_silences_alarm {K T : Nat} {r c : Nat} (hs : Sent (r, c))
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

end CdsLink.Replay
