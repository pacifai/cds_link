import CdsLink.Replay.Stall

/-! # The silence clock and the era keys (PROTOCOL-edge.md 5.6; finding 11; `receiver.c`)

Main results, most important first:

* `junk_cannot_silence`, `stale_traffic_wipes_keys`: the silence clock counts time, and only a
  fresh packet (one the window takes in as new) restarts it.  So while no packet is fresh, the era
  keys are wiped at least once every `S` ticks of 50 ms and at least once every `2 (T + 1)`
  datagrams, whatever else arrives and at any rate.
* `fresh_k0_spares_one_alarm`: why `2 (T + 1)` and not `T + 1`: the first count alarm after a new
  packet under `K0` spares the keys.
* `old_rule_junk_keeps_keys`: under a rule where any datagram restarts the clock (`anyDatagram`),
  junk keeps the silence alarm quiet and the era keys in memory indefinitely.
* `auth_rule_replays_silence`, `timeout_rule_junk_stuck`: under a rule where any authenticated
  packet restarts a clock of `recv()` timeouts (`authenticated`), replays, and junk at one
  datagram per timeout or faster, keep the silence alarm quiet.

## The model

When the peer falls silent its counter can no longer age the era keys, so the receiver wipes them
(`check_silence`, `forget_era_keys`).  The silence clock counts time.  It restarts only on a
packet of the current run that authenticates and that the window takes in as new
(`RX_INSERTED`, or the adoption of a run).  It is checked on every wakeup, a datagram or a
50 ms `recv()` timeout (`RECEIVE_POLL_US`), so it advances whatever arrives.  When `S` ticks of
50 ms (`STALL_ERAS` eras of the peer's channel: `S` is 59 forward, 57 backward) pass without such a
packet, the alarm fires, restarts the silence and stall clocks (`stall_alarm`), and wipes the
keys: one alarm per silence period while the silence lasts.

The count alarm (`check_stall_by_count`, `Replay/Stall.lean`) also wipes the keys of eras up to the
mark's, but only when none of the datagrams it counted was fresh (`fresh_seen` in the C).  Wiping
while fresh packets still arrive would lose the first keyed era's key during bring-up, which the
threat suite checks.  The model keeps this condition (`Clocks.fresh`).  The condition matters when the
last fresh packet opened under `K0`, as a key row does: that packet restarts the silence clock but
not the stall clock, so the next count alarm has counted it and spares the keys.  Only the alarm
after that wipes them.  Junk, replays, packets of other runs and packets of runs not tried never
touch the silence clock.

The rule above is `freshTime`, the rule of both the C and the Python.  The model has two weaker
rules beside it, which show what each of its conditions is for (finding 11 in
`formal/README.md`).  Under `anyDatagram`, the clock counts `recv()` timeouts, every datagram
restarts the count, and only the silence alarm wipes the keys.  So one junk datagram every
`S - 1` timeouts keeps the keys in memory for good.  Under `authenticated`, only an authenticated
packet of the current run restarts the count, and the count alarm wipes too.  That rule leaves two
gaps.  A replay authenticates, so one replay every `S - 1` timeouts keeps the silence alarm quiet.
And a clock of timeouts stands still while datagrams arrive faster than one per timeout, so junk
at just over 20 a second keeps the alarm quiet too.  In both gaps, only the count alarm wipes the
keys, after `T + 1` datagrams: almost five hours forward for the replays (5,941 × 2.9 s), and
about 297 s forward and 72 s backward for the junk, against about 3 s for silence alone.
`freshTime` closes both.

The model keeps only the two clocks: adding time to `DRun` (`Replay/Stall.lean`) would cost
`lockout_alarms_in_receiver` its exact count.  An event is a tick (one 50 ms poll timeout; the
receiver wakes at least once a tick) or a datagram of some `Kind`.  Under the two rules that
count timeouts, a tick with a datagram since the last tick is not a timeout (`heard`).  The alarm
by era is left out.  A replayed `K0` data row can raise that alarm at most once per era
(`alarmed_era`); the alarm never touches the silence clock, though it restarts the stall clock.
While no packet is fresh the alarm should not fire: a `K0` data row that authenticates then is a
repeat, already checked against a mark that has not moved back.  This is argued here, not modeled.

What is left: an on-path attacker can withhold genuine packets of the current run and then
release them one at a time, less than a silence period apart.  Each restarts both clocks, since
each is new to the window and so `fresh`.  This keeps the era keys in memory for up to one
silence period per withheld packet.  Only a delay alarm catches that: the Python's
(`delay_alarm_s`) is off by default, and PROTOCOL-edge.md 5.6 gives the C receiver none. -/

namespace CdsLink.Replay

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

/-- The three rules of the silence clock (see the file header).  `anyDatagram`: the clock
counts timeouts, any datagram restarts it, and the count alarm wipes nothing.  `authenticated`:
it counts timeouts and an authenticated packet of the current run restarts it.  `freshTime`,
the receiver's rule: it counts time and only a fresh packet restarts it. -/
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

/-- The two clocks: the silence clock in ticks, the stall clock `seen - stall_seen`, whether a
fresh packet is among the datagrams the stall clock has counted (`fresh_seen > stall_seen`),
whether a datagram arrived since the last tick, the silence alarms raised, and the number of
times the era keys were wiped (`forget_era_keys`). -/
structure Clocks where
  idle     : Nat
  count    : Nat
  fresh    : Bool
  heard    : Bool
  silences : Nat
  wipes    : Nat

/-- One tick on the silence clock.  The `S`th tick raises the alarm, which restarts both clocks
(`stall_alarm` sets `stall_seen = seen`) and wipes the keys. -/
def Clocks.elapse (S : Nat) (k : Clocks) : Clocks :=
  if S ≤ k.idle + 1 then
    { idle := 0, count := 0, fresh := false, heard := false, silences := k.silences + 1,
      wipes := k.wipes + 1 }
  else { k with idle := k.idle + 1, heard := false }

/-- A unit of time.  Under a rule that counts timeouts, a tick is not a timeout if a datagram
arrived since the last tick. -/
def Clocks.tick (S : Nat) (rule : SilenceRule) (k : Clocks) : Clocks :=
  if rule.countsTime = false ∧ k.heard = true then { k with heard := false } else k.elapse S

/-- A datagram (`process_packet`).  First come `seen++` and the count alarm.  The alarm restarts
the stall clock and, except under `anyDatagram`, wipes the keys if no fresh packet was among the
datagrams it counted (`none_new` in the C).  Then the packet: one under an era key, or one that
adopts a run, restarts the stall clock (`stall_seen = seen`); one under `K0` is counted as fresh
(`fresh_seen = seen`), unless the alarm has just restarted the stall clock at this very datagram;
and the silence clock restarts as the rule says.  (The wipe condition is applied under
`authenticated` too; nothing proved of that rule depends on it.) -/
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

/-! ## Supporting lemmas -/

/-- Running the clocks over two lists of events one after the other is the same as running them over
the joined list. -/
theorem Clocks.run_append (S T : Nat) (rule : SilenceRule) :
    ∀ (k : Clocks) (a b : List SEv),
      Clocks.run S T rule k (a ++ b) = Clocks.run S T rule (Clocks.run S T rule k a) b
  | _, [], _ => rfl
  | k, e :: a, b => Clocks.run_append S T rule (k.step S T rule e) a b

/-- Under `freshTime`, every tick counts on the silence clock. -/
theorem tick_freshTime (S : Nat) (k : Clocks) : k.tick S .freshTime = k.elapse S := by
  simp [Clocks.tick, SilenceRule.countsTime]

/-- The measure `silences × S + idle` under `freshTime`: every tick raises it by one, and a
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

/-! ## Results -/

/-- **Nothing but a fresh packet keeps the keys**: under `freshTime`, starting from a silence
clock below `S`, while no packet is fresh, `t` ticks raise the silence alarm and wipe the era keys
at least `t / S` times each.  This holds whatever datagrams arrive between the ticks and at
whatever rate: junk, replays, packets of other runs, or packets of runs not tried. -/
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
among the datagrams counted, so that the next count alarm wipes the keys, and nothing when a
fresh packet is among them, so that the next alarm spares the keys. -/
def Clocks.due (T : Nat) (k : Clocks) : Nat := if k.fresh then 0 else T + 1

/-- What the stall clock holds toward a wipe is never more than `T + 1`. -/
theorem Clocks.due_le (T : Nat) (k : Clocks) : k.due T ≤ T + 1 := by
  unfold Clocks.due; split <;> omega

/-- The measure `wipes × (T + 1) + count + due` under `freshTime`: every datagram that is not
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

/-- **Stale traffic wipes the keys**: under `freshTime`, starting from a stall clock at most
`T`, while no packet is fresh, `n` datagrams wipe the era keys at least `n / (T + 1) - 1` times,
however little time passes.  The `- 1` is for the first alarm: the C's count alarm spares the
keys when a fresh packet, one under `K0`, was among the datagrams it counted
(`fresh_k0_spares_one_alarm`).  Every later alarm wipes them.  So `2 (T + 1)` datagrams always
wipe the keys, and if no fresh packet is among those counted at the start, `n` datagrams wipe
them at least `n / (T + 1)` times. -/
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
and the keys and the `fresh` flag stay as they are. -/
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

/-! ## Supporting lemmas -/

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

/-- Under a rule that counts timeouts, a datagram that restarts the silence clock, sent every
`S - 1` ticks, keeps the silence alarm quiet.  If the count alarm wipes nothing, the keys are
never wiped either. -/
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

/-! ## Results -/

/-- **Under `anyDatagram`, junk keeps the era keys in memory (finding 11 in `formal/README.md`).**
One junk datagram every `S - 1` ticks keeps the silence alarm quiet for any number of rounds, and
the count alarm, which fires every `T + 1` datagrams, wipes nothing: the keys are never wiped.
Under `freshTime` the same stream wipes them at least `n × (S - 1) / S` times in `n`
rounds. -/
theorem old_rule_junk_keeps_keys {S T : Nat} (n : Nat) (k : Clocks) (hk : k.idle < S) :
    (Clocks.run S T .anyDatagram k (rounds .junk (S - 1) n)).wipes = k.wipes ∧
      k.wipes + n * (S - 1) / S ≤ (Clocks.run S T .freshTime k (rounds .junk (S - 1) n)).wipes := by
  refine ⟨(rounds_quiet S T .anyDatagram .junk rfl rfl n k).2 rfl, ?_⟩
  have := (junk_cannot_silence (T := T) k (rounds .junk (S - 1) n) hk
    (rounds_stale .junk (S - 1) rfl n)).2
  rwa [ticks_rounds] at this

/-- **Under `authenticated`, replays keep the silence alarm quiet** (finding 11).  A replayed packet
of the current run authenticates, so one replay every `S - 1` ticks restarts a clock that only
an authenticated packet restarts, for any number of rounds.  (Only the count alarm wipes the keys,
after `T + 1` replays; the statement leaves that out.)  Under `freshTime` the same stream wipes
them at least `n × (S - 1) / S` times in `n` rounds. -/
theorem auth_rule_replays_silence {S T : Nat} (n : Nat) (k : Clocks) (hk : k.idle < S) :
    (Clocks.run S T .authenticated k (rounds .replay (S - 1) n)).silences = k.silences ∧
      k.wipes + n * (S - 1) / S ≤
        (Clocks.run S T .freshTime k (rounds .replay (S - 1) n)).wipes := by
  refine ⟨(rounds_quiet S T .authenticated .replay rfl rfl n k).1, ?_⟩
  have := (junk_cannot_silence (T := T) k (rounds .replay (S - 1) n) hk
    (rounds_stale .replay (S - 1) rfl n)).2
  rwa [ticks_rounds] at this

/-- **Under `authenticated`, junk faster than the timeout keeps the silence alarm quiet** (finding
11).  A clock of `recv()` timeouts stands still while a datagram arrives every tick, so one junk
datagram a tick keeps the silence alarm quiet for any number of ticks, wherever the clock stands.
(Only the count alarm wipes the keys, after `T + 1` datagrams; the statement leaves that out.)
Under `freshTime` the same stream wipes them at least `n / S` times in `n` ticks. -/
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
