import CdsLink.Params

/-!
# The fixed-rate links of the FPGA (PROTOCOL-edge.md 6.3; docs/FPGA-PLAN-edge.md, "The fixed-rate links")

On the FPGA the engine is joined to each diode by one-way links.  A link has a queue on its
sending side and one on its receiving side.  In every *slot* (1 ms) it carries one message from
the head of the sending queue to the tail of the receiving queue, or a decoy if the sending
queue is empty.  A queue that is full when a message arrives drops its oldest message.  Nothing
goes back from the receiving side to the sending side.

The model takes any interleaving of three events: the sending side puts a message in its queue,
a slot passes, and the receiving side takes the message at the head of its queue.

Main results, most important first:

* `in_order`: **messages arrive in order, and none arrives twice.**
* `accounted`, `lost_only_when_full`: **a message is lost only at a full queue, and the one lost
  is the oldest waiting there.**  Every message put is taken, waiting or lost, exactly once.
* `paced_loses_only_at_receiver`: at one message per slot the sending queue never fills, so the
  only losses are at the receiving queue.
* `waits_at_most`: **a message waits at most one slot, plus one slot for each message ahead of
  it**, before it leaves the sending queue.
* `takes_invisible`: **the sending side sees nothing of the receiving side.**  This is the
  one-way property, as `Guard.Inbound.takes_invisible` is for the guard.
* `dated_within_two_slots`: **a key object dated by slot count is dated to within two slots.**
  The engine's date is less than two slots before the moment `cdslink` would read the transmit
  counter, and less than one slot after it.
* `keep_dk_margin_with_links`: the `KEEP_DK` inequality of 4.1 (`Params.keep_dk_margin`) still
  holds at both ends and in both modes with 400 slots (0.4 s) added to its right side, so the
  links fit in the room the presets leave.
-/

namespace CdsLink.Links

open List

/-- The events at one link. -/
inductive Ev (α : Type) where
  /-- The sending side puts a message in its queue. -/
  | put (m : α)
  /-- One slot passes: the link carries the head of the sending queue, or a decoy. -/
  | slot
  /-- The receiving side takes the message at the head of its queue. -/
  | take

/-- A link's state.  The queues are oldest first. -/
structure St (α : Type) where
  outq  : List α            -- the sending side's queue
  inq   : List α            -- the receiving side's queue
  wire  : List (Option α)   -- what each slot carried: a message, or `none` for a decoy
  lostS : List α            -- dropped at the sending queue
  lostR : List α            -- dropped at the receiving queue
  taken : List α            -- taken by the receiving side

/-- An idle link: both queues empty. -/
def St.init {α : Type} : St α := ⟨[], [], [], [], [], []⟩

/-- A queue of at most `cap` messages after `m` arrives: if it was full, its oldest is gone. -/
def push {α : Type} (cap : Nat) (q : List α) (m : α) : List α :=
  if q.length < cap then q ++ [m] else q.tail ++ [m]

/-- What `push` dropped: the oldest message, if the queue was full. -/
def dropped {α : Type} (cap : Nat) (q : List α) : List α :=
  if q.length < cap then [] else q.head?.toList

/-- One event, on a link whose queues hold `capS` and `capR` messages. -/
def step {α : Type} (capS capR : Nat) (s : St α) : Ev α → St α
  | .put m => { s with outq := push capS s.outq m, lostS := s.lostS ++ dropped capS s.outq }
  | .slot =>
    match s.outq with
    | [] => { s with wire := s.wire ++ [none] }
    | m :: q => { s with outq := q, inq := push capR s.inq m, wire := s.wire ++ [some m],
                         lostR := s.lostR ++ dropped capR s.inq }
  | .take =>
    match s.inq with
    | [] => s
    | m :: r => { s with inq := r, taken := s.taken ++ [m] }

/-- A sequence of events. -/
def run {α : Type} (capS capR : Nat) : St α → List (Ev α) → St α
  | s, [] => s
  | s, e :: es => run capS capR (step capS capR s e) es

/-- The messages put, in order. -/
def puts {α : Type} : List (Ev α) → List α
  | [] => []
  | .put m :: es => m :: puts es
  | .slot :: es => puts es
  | .take :: es => puts es

/-- The number of slots. -/
def slots {α : Type} : List (Ev α) → Nat
  | [] => 0
  | .put _ :: es => slots es
  | .slot :: es => slots es + 1
  | .take :: es => slots es

/-! ## Order -/

/-- Everything still in the link or taken from it, oldest first. -/
def St.kept {α : Type} (s : St α) : List α := s.taken ++ s.inq ++ s.outq

/-! ### Supporting lemmas -/

/-- Adding a message to a queue keeps the old messages in order with the new one last; at most
the oldest is gone. -/
theorem push_sublist {α : Type} (cap : Nat) (q : List α) (m : α) : push cap q m <+ q ++ [m] := by
  unfold push
  split
  · exact .refl _
  · exact (List.tail_sublist q).append (.refl _)

/-- One event never reorders or duplicates messages.  Afterwards, what the link holds or has
delivered is what it had before plus any message just put, in the same order, less anything
dropped. -/
theorem step_kept {α : Type} (capS capR : Nat) (s : St α) (e : Ev α) :
    (step capS capR s e).kept <+ s.kept ++ puts [e] := by
  cases e with
  | put m => simpa [step, St.kept, puts] using push_sublist capS s.outq m
  | slot =>
    cases h : s.outq with
    | nil => simp [step, St.kept, puts, h]
    | cons m q =>
      simpa [step, St.kept, puts, h] using (push_sublist capR s.inq m).append (.refl q)
  | take => cases h : s.inq <;> simp [step, St.kept, puts, h]

/-- The messages put by a sequence of events are those put by its first event, then those put by
the rest. -/
theorem puts_cons {α : Type} (e : Ev α) (es : List (Ev α)) : puts (e :: es) = puts [e] ++ puts es := by
  cases e <;> simp [puts]

/-- Over any sequence of events, what the link holds or has delivered is what it started with
plus the messages put, in the same order, less anything dropped. -/
theorem run_kept {α : Type} (capS capR : Nat) (s : St α) (es : List (Ev α)) :
    (run capS capR s es).kept <+ s.kept ++ puts es := by
  induction es generalizing s with
  | nil => simp [run, puts]
  | cons e es ih =>
    rw [run, puts_cons, ← List.append_assoc]
    exact (ih _).trans ((step_kept capS capR s e).append (.refl _))

/-! ### Results -/

/-- **Messages arrive in order, and none arrives twice.**  What the receiving side has taken
from a link that started idle is a sublist of what the sending side put: the same messages in
order, less those lost or still waiting. -/
theorem in_order {α : Type} (capS capR : Nat) (es : List (Ev α)) :
    (run capS capR St.init es).taken <+ puts es := by
  have h := run_kept capS capR St.init es
  simp only [St.kept, St.init, List.append_nil, List.nil_append] at h
  exact ((List.sublist_append_left _ _).trans (List.sublist_append_left _ _)).trans h

/-! ## Loss -/

/-- When a message is added to a queue, the queue's new length plus the number dropped (0 or 1)
is its old length plus one. -/
theorem push_length {α : Type} (cap : Nat) (q : List α) (m : α) :
    (push cap q m).length + (dropped cap q).length = q.length + 1 := by
  unfold push dropped
  split
  · simp
  · cases q <;> simp

/-- The number of messages in the link, taken from it or lost. -/
def St.count {α : Type} (s : St α) : Nat :=
  s.taken.length + s.inq.length + s.outq.length + s.lostS.length + s.lostR.length

/-- The total of messages taken, waiting and lost grows by exactly one on a put, and not at all
on any other event. -/
theorem step_count {α : Type} (capS capR : Nat) (s : St α) (e : Ev α) :
    (step capS capR s e).count = s.count + (puts [e]).length := by
  cases e with
  | put m =>
    have := push_length capS s.outq m
    simp only [step, St.count, puts, List.length_append, List.length_cons, List.length_nil]
    omega
  | slot =>
    cases h : s.outq with
    | nil => simp [step, St.count, puts, h]
    | cons m q =>
      have := push_length capR s.inq m
      simp only [step, St.count, puts, h, List.length_append, List.length_cons, List.length_nil]
      omega
  | take => cases h : s.inq <;> simp [step, St.count, puts, h] <;> omega

/-- **Every message put is taken, waiting or lost, exactly once.** -/
theorem accounted {α : Type} (capS capR : Nat) (s : St α) (es : List (Ev α)) :
    (run capS capR s es).count = s.count + (puts es).length := by
  induction es generalizing s with
  | nil => simp [run, puts]
  | cons e es ih =>
    rw [run, ih, step_count, puts_cons e es, List.length_append]
    omega

/-- **A message is lost only at a full queue, and the one lost is the oldest waiting there.**
A put drops only the head of a full sending queue.  A slot drops only the head of a full
receiving queue, and only when it carries a message.  A take drops nothing. -/
theorem lost_only_when_full {α : Type} (capS capR : Nat) (s : St α) (e : Ev α) :
    ((step capS capR s e).lostS = s.lostS ∨
      ∃ x, (step capS capR s e).lostS = s.lostS ++ [x] ∧ capS ≤ s.outq.length ∧ s.outq.head? = some x) ∧
    ((step capS capR s e).lostR = s.lostR ∨
      ∃ x, (step capS capR s e).lostR = s.lostR ++ [x] ∧ capR ≤ s.inq.length ∧ s.inq.head? = some x) := by
  cases e with
  | put m =>
    refine ⟨?_, Or.inl rfl⟩
    by_cases hlt : s.outq.length < capS
    · simp [step, dropped, hlt]
    · simp only [step, dropped, hlt, ↓reduceIte]
      cases h : s.outq with
      | nil => simp
      | cons x q => exact Or.inr ⟨x, by simp, by rw [h] at hlt; omega, rfl⟩
  | slot =>
    simp only [step]
    cases h : s.outq with
    | nil => exact ⟨Or.inl rfl, Or.inl rfl⟩
    | cons m q =>
      refine ⟨Or.inl rfl, ?_⟩
      by_cases hlt : s.inq.length < capR
      · simp [dropped, hlt]
      · simp only [dropped, hlt, ↓reduceIte]
        cases hi : s.inq with
        | nil => simp
        | cons x r => exact Or.inr ⟨x, by simp, by rw [hi] at hlt; omega, rfl⟩
  | take =>
    simp only [step]
    cases s.inq <;> exact ⟨Or.inl rfl, Or.inl rfl⟩

/-- Whether the sending side puts at most one message per slot.  `pending` says whether it has
put one since the last slot. -/
def paced {α : Type} : Bool → List (Ev α) → Bool
  | _, [] => true
  | pending, .put _ :: es => !pending && paced true es
  | _, .slot :: es => paced false es
  | pending, .take :: es => paced pending es

/-- If the sending side puts at most one message per slot, and its queue starts with at most the
one message just put, then nothing more is dropped at the sending queue. -/
theorem paced_lostS {α : Type} (capS capR : Nat) (hc : 0 < capS) (es : List (Ev α)) :
    ∀ (s : St α) (pending : Bool), paced pending es = true →
      s.outq.length ≤ (if pending then 1 else 0) → (run capS capR s es).lostS = s.lostS := by
  induction es with
  | nil => intro s _ _ _; rfl
  | cons e es ih =>
    intro s pending hp hq
    cases e with
    | put m =>
      simp only [paced, Bool.and_eq_true, Bool.not_eq_true'] at hp
      obtain ⟨hpen, hp⟩ := hp
      subst hpen
      have hnil : s.outq = [] := List.eq_nil_of_length_eq_zero (by simpa using hq)
      have hstep : (step capS capR s (.put m)).outq = [m] ∧
          (step capS capR s (.put m)).lostS = s.lostS := by
        simp [step, push, dropped, hnil, hc]
      rw [run, ih _ true hp (by simp [hstep.1]), hstep.2]
    | slot =>
      simp only [paced] at hp
      have hstep : (step capS capR s .slot).outq.length = 0 ∧
          (step capS capR s .slot).lostS = s.lostS := by
        simp only [step]
        cases h : s.outq with
        | nil => simp
        | cons x q =>
          rw [h] at hq
          cases pending <;> simp at hq
          simp [hq]
      rw [run, ih _ false hp (by simp [hstep.1]), hstep.2]
    | take =>
      simp only [paced] at hp
      have hstep : (step capS capR s .take).outq = s.outq ∧
          (step capS capR s .take).lostS = s.lostS := by
        simp only [step]
        cases s.inq <;> simp
      rw [run, ih _ pending hp (hstep.1 ▸ hq), hstep.2]

/-- **At one message per slot, the only losses are at the receiving queue.**  If the sending
side puts at most one message between slots, nothing is dropped at its queue, provided that
queue has room for at least one message. -/
theorem paced_loses_only_at_receiver {α : Type} (capS capR : Nat) (hc : 0 < capS) (es : List (Ev α))
    (hp : paced false es = true) : (run capS capR St.init es).lostS = [] :=
  paced_lostS capS capR hc es St.init false hp (by simp [St.init])

/-! ## Waiting -/

/-! ### Supporting lemmas -/

/-- Adding a message to a queue gives the old queue with the new message at the end, less at
most one message from the front. -/
theorem push_drop {α : Type} (cap : Nat) (q : List α) (m : α) :
    ∃ j, push cap q m = (q ++ [m]).drop j ∧ j ≤ 1 ∧ (push cap q m).length + j = q.length + 1 := by
  unfold push
  split
  · exact ⟨0, by simp⟩
  · cases q with
    | nil => exact ⟨0, by simp⟩
    | cons x q => exact ⟨1, by simp⟩

/-- After the events `es`, the sending queue is what it held followed by the new puts, less `d`
messages from the front.  `d` is at least the number of slots in `es`, or at least the number of
messages held at the start if that is smaller. -/
theorem outq_after {α : Type} (capS capR : Nat) (es : List (Ev α)) :
    ∀ s : St α, ∃ d, (run capS capR s es).outq = (s.outq ++ puts es).drop d ∧
      min (slots es) s.outq.length ≤ d := by
  induction es with
  | nil => intro s; exact ⟨0, by simp [run, puts], by simp [slots]⟩
  | cons e es ih =>
    intro s
    obtain ⟨d, hd, hmin⟩ := ih (step capS capR s e)
    cases e with
    | put m =>
      obtain ⟨j, hj, hj1, hlen⟩ := push_drop capS s.outq m
      have ho : (step capS capR s (.put m)).outq = (s.outq ++ [m]).drop j := by simp [step, hj]
      refine ⟨j + d, ?_, ?_⟩
      · rw [run, hd, ho, puts]
        have hjl : j ≤ (s.outq ++ [m]).length := by simp; omega
        rw [← List.drop_append_of_le_length hjl, List.drop_drop]
        simp [List.append_assoc]
      · rw [ho] at hmin
        simp only [slots, List.length_drop, List.length_append, List.length_cons, List.length_nil] at hmin ⊢
        omega
    | slot =>
      cases h : s.outq with
      | nil =>
        have ho : (step capS capR s .slot).outq = [] := by simp [step, h]
        exact ⟨d, by rw [run, hd, ho, puts], by simp⟩
      | cons x q =>
        have ho : (step capS capR s .slot).outq = q := by simp [step, h]
        refine ⟨d + 1, ?_, ?_⟩
        · rw [run, hd, ho, puts]
          simp
        · rw [ho] at hmin
          simp only [slots, List.length_cons] at hmin ⊢
          omega
    | take =>
      have ho : (step capS capR s .take).outq = s.outq := by
        simp only [step]
        cases s.inq <;> rfl
      exact ⟨d, by rw [run, hd, ho, puts], by rw [ho] at hmin; simpa [slots] using hmin⟩

/-- Removing a message, everything ahead of it and `k` more from the front of a queue leaves
what was behind the message, less its first `k`. -/
theorem drop_past {α : Type} (ahead : List α) (m : α) (rest : List α) (k : Nat) :
    (ahead ++ m :: rest).drop (ahead.length + 1 + k) = rest.drop k := by
  rw [Nat.add_assoc, ← List.drop_drop, List.drop_left, Nat.add_comm, List.drop_succ_cons]

/-! ### Results -/

/-- **A message waits at most one slot, plus one slot for each message ahead of it.**  Let `m`
be in the sending queue with the messages `ahead` in front of it.  After any events that include
`ahead.length + 1` slots, `m` and everything ahead of it have left the sending queue: what
remains comes from the messages behind `m` and the new puts.  (A message leaves the sending
queue by being carried in a slot or, if that queue overflows first, by being dropped.) -/
theorem waits_at_most {α : Type} (capS capR : Nat) (s : St α) (ahead behind : List α) (m : α)
    (hq : s.outq = ahead ++ m :: behind) (es : List (Ev α)) (hs : ahead.length + 1 ≤ slots es) :
    ∃ d, (run capS capR s es).outq = (behind ++ puts es).drop d := by
  obtain ⟨d, hd, hmin⟩ := outq_after capS capR es s
  have hlen : ahead.length + 1 ≤ d := by
    rw [hq] at hmin
    simp only [List.length_append, List.length_cons] at hmin
    omega
  obtain ⟨k, rfl⟩ : ∃ k, d = ahead.length + 1 + k := ⟨d - (ahead.length + 1), by omega⟩
  refine ⟨k, ?_⟩
  rw [hd, hq, List.append_assoc, List.cons_append, drop_past]

/-! ## One way -/

/-- What the sending side can see of the link: its own queue, what each slot carried, and what
it dropped. -/
structure Snd (α : Type) where
  outq  : List α
  wire  : List (Option α)
  lostS : List α

def St.snd {α : Type} (s : St α) : Snd α := ⟨s.outq, s.wire, s.lostS⟩

/-- One event as the sending side sees it.  A take changes nothing. -/
def stepSnd {α : Type} (capS : Nat) (v : Snd α) : Ev α → Snd α
  | .put m => { v with outq := push capS v.outq m, lostS := v.lostS ++ dropped capS v.outq }
  | .slot =>
    match v.outq with
    | [] => { v with wire := v.wire ++ [none] }
    | m :: q => { v with outq := q, wire := v.wire ++ [some m] }
  | .take => v

def runSnd {α : Type} (capS : Nat) : Snd α → List (Ev α) → Snd α
  | v, [] => v
  | v, e :: es => runSnd capS (stepSnd capS v e) es

/-! ### Supporting lemmas -/

/-- What the sending side sees after one event depends only on what it saw before and on the
event, not on the receiving queue. -/
theorem step_snd {α : Type} (capS capR : Nat) (s : St α) (e : Ev α) :
    (step capS capR s e).snd = stepSnd capS s.snd e := by
  cases e with
  | put m => rfl
  | slot => simp only [step, stepSnd, St.snd]; cases s.outq <;> rfl
  | take => simp only [step, stepSnd, St.snd]; cases s.inq <;> rfl

/-- Over any sequence of events, the sending side's view is determined by its own earlier view
and the events. -/
theorem run_snd {α : Type} (capS capR : Nat) (s : St α) (es : List (Ev α)) :
    (run capS capR s es).snd = runSnd capS s.snd es := by
  induction es generalizing s with
  | nil => rfl
  | cons e es ih => rw [run, ih, step_snd, runSnd]

def Ev.isTake {α : Type} : Ev α → Bool
  | .take => true
  | _ => false

/-- Removing every take from the events leaves the sending side's view unchanged. -/
theorem runSnd_takes {α : Type} (capS : Nat) (v : Snd α) (es : List (Ev α)) :
    runSnd capS v es = runSnd capS v (es.filter fun e => !e.isTake) := by
  induction es generalizing v with
  | nil => rfl
  | cons e es ih => cases e <;> simp [runSnd, stepSnd, Ev.isTake, ih]

/-! ### Results -/

/-- **The sending side sees nothing of the receiving side.**  Take two sequences of events
that differ only in where the receiving side's takes fall, and two states whose sending sides
agree.  Whatever the receiving queues hold or their capacities, the sending side ends the same:
the same queue, the same message or decoy in every slot, and the same messages dropped. -/
theorem takes_invisible {α : Type} (capS capR capR' : Nat) (s s' : St α) (hs : s.snd = s'.snd)
    (es es' : List (Ev α)) (h : es.filter (fun e => !e.isTake) = es'.filter (fun e => !e.isTake)) :
    (run capS capR s es).snd = (run capS capR' s' es').snd := by
  rw [run_snd, run_snd, runSnd_takes, h, hs, ← runSnd_takes]

/-! ## Dating a key object by slot count

Times are in any one unit.  `S` is the length of a slot.  The receive diode's slot count at time
`t` is `(t + φ) / S`, where `φ` is the phase of its own slot clock, which the engine does not
know.  A key object completes at `tc`, and the diode stamps it with its slot count then.  The
engine takes the object at `te`.  It then reads the diode's current slot count, and the transmit
counter as sampled at the transmit diode's last slot boundary `tx`, so `tx ≤ te < tx + S`.  The
object's `age` is the difference of the two slot counts, and the engine dates the object at
`tx` less `age × S`.  `cdslink` dates it at `tc` exactly. -/

/-- **A key object dated by slot count is dated to within two slots.**  The engine's date
`tx − age × S` is less than two slots before `tc` and less than one slot after it, whatever the
phase `φ`.  (Written without subtraction: the date is `d` where `d + age × S = tx`.) -/
theorem dated_within_two_slots (S : Nat) (hS : 0 < S) (φ tc te tx : Nat) (hc : tc ≤ te)
    (h1 : tx ≤ te) (h2 : te < tx + S) :
    tc + ((te + φ) / S - (tc + φ) / S) * S < tx + 2 * S ∧
    tx < tc + ((te + φ) / S - (tc + φ) / S) * S + S := by
  have ha1 := Nat.div_mul_le_self (te + φ) S
  have ha2 := Nat.lt_div_mul_add (a := te + φ) hS
  have hb1 := Nat.div_mul_le_self (tc + φ) S
  have hb2 := Nat.lt_div_mul_add (a := tc + φ) hS
  have hmul : (tc + φ) / S * S ≤ (te + φ) / S * S :=
    Nat.mul_le_mul_right S (Nat.div_le_div_right (by omega))
  rw [Nat.sub_mul]
  omega

/-- A slot in microseconds: `ENGINE_STEP_NS`, 1 ms. -/
def slotUs : Nat := 1000

/-- **The links fit in the room `KEEP_DK` leaves.**  The inequality of 4.1 holds at both ends,
in both modes, with 400 slots (0.4 s) added to its right side.  The links add far less: a date
up to two slots off (`dated_within_two_slots`) and, for a key object, an era key or a status
value, a wait of one slot plus one for each message ahead of it (`waits_at_most`). -/
theorem keep_dk_margin_with_links (mode : Mode) :
    -- the external
    (keepDk - 1) * forward.eraUs >
      forward.eraUs + carouselUs forward mode + carouselUs backward mode + 400 * slotUs ∧
    -- the enclave
    (keepDk - 1) * backward.eraUs >
      backward.eraUs + carouselUs backward mode + carouselUs forward mode + 400 * slotUs := by
  cases mode <;> decide

end CdsLink.Links
