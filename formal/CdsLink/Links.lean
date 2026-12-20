import CdsLink.Params

/-!
# The fixed-rate links of the FPGA (PROTOCOL-edge.md 6.3; docs/FPGA-PLAN-edge.md, "The fixed-rate links")

On the FPGA the engine is joined to each diode by one-way links.  A link has a queue on its
sending side and a queue on its receiving side.  In every *slot* (1 ms) it carries one message
from the head of the sending queue to the tail of the receiving queue, or a decoy if the sending
queue is empty.  A queue that is full when a message arrives drops its oldest message.  Nothing
goes back from the receiving side to the sending side.

The model takes any interleaving of three events: the sending side puts a message in its queue,
a slot passes, and the receiving side takes the message at the head of its queue.

* `in_order`: **messages arrive in order, and none arrives twice.**  The messages taken are a
  sublist of the messages put.
* `accounted`, `lost_only_when_full`: **a message is lost only at a full queue, and the one lost
  is the oldest waiting there.**  Every message put is taken, waiting or lost, exactly once.
* `paced_loses_only_at_receiver`: when the sending side puts at most one message per slot, its
  own queue never fills, so the only losses are at the receiving queue.
* `waits_at_most`: **a message waits at most one slot, plus one slot for each message ahead of
  it**, before it leaves the sending queue.
* `takes_invisible`: **the sending side sees nothing of the receiving side.**  Its queue, what
  each slot carried and what it dropped are the same wherever the takes fall.  This is the
  one-way property, as `Guard.Inbound.takes_invisible` is for the guard.
* `dated_within_two_slots`: **a key object dated by slot count is dated to within two slots.**
  The receive diode stamps the object with its slot count, and the engine subtracts the stamp
  from the diode's current slot count and counts that age back from the time of the transmit
  counter it reads, which is at most one slot old.  The date it gets is less than two slots
  before, and less than one slot after, the moment `cdslink` would read the transmit counter.
* `keep_dk_margin_with_links`: the `KEEP_DK` inequality of 4.1 (`Params.keep_dk_margin`) still
  holds at both presets with 400 slots (0.4 s) added to its right side.  Dating costs two slots
  and each wait in a queue one slot per message, so the links fit in the room the presets leave.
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

theorem push_sublist {α : Type} (cap : Nat) (q : List α) (m : α) : push cap q m <+ q ++ [m] := by
  unfold push
  split
  · exact List.Sublist.refl _
  · exact List.Sublist.append (List.tail_sublist q) (List.Sublist.refl _)

theorem step_kept {α : Type} (capS capR : Nat) (s : St α) (e : Ev α) :
    (step capS capR s e).kept <+ s.kept ++ puts [e] := by
  cases e with
  | put m =>
    simp only [step, St.kept, puts, List.append_assoc]
    exact List.Sublist.append (List.Sublist.refl _)
      (List.Sublist.append (List.Sublist.refl _) (push_sublist capS s.outq m))
  | slot =>
    simp only [step, puts, List.append_nil]
    cases h : s.outq with
    | nil => simp [St.kept, h]
    | cons m q =>
      simp only [St.kept, h, List.append_assoc]
      refine List.Sublist.append (List.Sublist.refl _) ?_
      have := List.Sublist.append (push_sublist capR s.inq m) (List.Sublist.refl q)
      simpa [List.append_assoc] using this
  | take =>
    simp only [step, puts, List.append_nil]
    cases h : s.inq with
    | nil => simp [St.kept, h]
    | cons m r => simp [St.kept, h]

theorem puts_cons {α : Type} (e : Ev α) (es : List (Ev α)) : puts (e :: es) = puts [e] ++ puts es := by
  cases e <;> simp [puts]

theorem run_kept {α : Type} (capS capR : Nat) (s : St α) (es : List (Ev α)) :
    (run capS capR s es).kept <+ s.kept ++ puts es := by
  induction es generalizing s with
  | nil => simp [run, puts]
  | cons e es ih =>
    rw [run, puts_cons, ← List.append_assoc]
    exact (ih _).trans (List.Sublist.append (step_kept capS capR s e) (List.Sublist.refl _))

/-- **Messages arrive in order, and none arrives twice.**  What the receiving side has taken
from a link that started idle is a sublist of what the sending side put: the same messages in
the same order, less those lost or still waiting. -/
theorem in_order {α : Type} (capS capR : Nat) (es : List (Ev α)) :
    (run capS capR St.init es).taken <+ puts es := by
  have h := run_kept capS capR St.init es
  simp only [St.kept, St.init, List.append_nil, List.nil_append] at h
  exact ((List.sublist_append_left _ _).trans (List.sublist_append_left _ _)).trans h

/-! ## Loss -/

theorem push_length {α : Type} (cap : Nat) (q : List α) (m : α) :
    (push cap q m).length + (dropped cap q).length = q.length + 1 := by
  unfold push dropped
  split
  · simp
  · cases q <;> simp

/-- The number of messages in the link, taken from it or lost. -/
def St.count {α : Type} (s : St α) : Nat :=
  s.taken.length + s.inq.length + s.outq.length + s.lostS.length + s.lostR.length

theorem step_count {α : Type} (capS capR : Nat) (s : St α) (e : Ev α) :
    (step capS capR s e).count = s.count + (puts [e]).length := by
  cases e with
  | put m =>
    have := push_length capS s.outq m
    simp only [step, St.count, puts, List.length_append, List.length_cons, List.length_nil]
    omega
  | slot =>
    simp only [step, puts, List.length_nil]
    cases h : s.outq with
    | nil => simp [St.count, h]
    | cons m q =>
      have := push_length capR s.inq m
      simp only [St.count, h, List.length_append, List.length_cons]
      omega
  | take =>
    simp only [step, puts, List.length_nil]
    cases h : s.inq with
    | nil => simp
    | cons m r => simp only [St.count, h, List.length_append, List.length_cons, List.length_nil]; omega

/-- **Every message put is taken, waiting or lost, exactly once.** -/
theorem accounted {α : Type} (capS capR : Nat) (s : St α) (es : List (Ev α)) :
    (run capS capR s es).count = s.count + (puts es).length := by
  induction es generalizing s with
  | nil => simp [run, puts]
  | cons e es ih =>
    have h := congrArg List.length (puts_cons e es)
    rw [List.length_append] at h
    rw [run, ih, step_count]
    omega

/-- **A message is lost only at a full queue, and the one lost is the oldest waiting there.**
A put drops nothing unless the sending queue is full, and then drops its head.  A slot drops
nothing unless it carries a message to a full receiving queue, and then drops that queue's
head.  A take drops nothing. -/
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
    cases h : s.inq with
    | nil => exact ⟨Or.inl rfl, Or.inl rfl⟩
    | cons m r => exact ⟨Or.inl rfl, Or.inl rfl⟩

/-- Whether the sending side puts at most one message per slot.  `pending` says whether it has
put one since the last slot. -/
def paced {α : Type} : Bool → List (Ev α) → Bool
  | _, [] => true
  | pending, .put _ :: es => !pending && paced true es
  | _, .slot :: es => paced false es
  | pending, .take :: es => paced pending es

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
      have hstep : (step capS capR s (.put m)).outq = [m] ∧ (step capS capR s (.put m)).lostS = s.lostS := by
        simp [step, push, dropped, hnil, hc]
      rw [run, ih _ true hp (by simp [hstep.1]), hstep.2]
    | slot =>
      simp only [paced] at hp
      have hstep : (step capS capR s .slot).outq.length = 0 ∧ (step capS capR s .slot).lostS = s.lostS := by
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
      have hstep : (step capS capR s .take).outq = s.outq ∧ (step capS capR s .take).lostS = s.lostS := by
        simp only [step]
        cases h : s.inq <;> simp
      rw [run, ih _ pending hp (by rw [hstep.1]; exact hq), hstep.2]

/-- **At one message per slot, the only losses are at the receiving queue.**  If the sending
side puts at most one message between slots, its queue (of at least one message) never fills,
and nothing is dropped there. -/
theorem paced_loses_only_at_receiver {α : Type} (capS capR : Nat) (hc : 0 < capS) (es : List (Ev α))
    (hp : paced false es = true) : (run capS capR St.init es).lostS = [] :=
  paced_lostS capS capR hc es St.init false hp (by simp [St.init])

/-! ## Waiting -/

theorem push_drop {α : Type} (cap : Nat) (q : List α) (m : α) :
    ∃ j, push cap q m = (q ++ [m]).drop j ∧ j ≤ 1 ∧ (push cap q m).length + j = q.length + 1 := by
  unfold push
  split
  · exact ⟨0, by simp⟩
  · cases q with
    | nil => exact ⟨0, by simp⟩
    | cons x q => exact ⟨1, by simp⟩

/-- After `slots es` slots, at least that many of the messages that were in the sending queue
have left it (or all of them): the queue is what was there followed by the new puts, less a
front part at least that long. -/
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
        cases h : s.inq <;> simp
      exact ⟨d, by rw [run, hd, ho, puts], by rw [ho] at hmin; simpa [slots] using hmin⟩

theorem drop_past {α : Type} (ahead : List α) (m : α) (rest : List α) (k : Nat) :
    (ahead ++ m :: rest).drop (ahead.length + 1 + k) = rest.drop k := by
  induction ahead with
  | nil =>
    have h : ([] : List α).length + 1 + k = k + 1 := by simp; omega
    rw [h]; rfl
  | cons a as ih =>
    have h : (a :: as).length + 1 + k = (as.length + 1 + k) + 1 := by simp; omega
    rw [h]; exact ih

/-- **A message waits at most one slot, plus one slot for each message ahead of it.**  Take a
message `m` in the sending queue with the messages `ahead` in front of it.  After any events
that include `ahead.length + 1` slots, `m` and everything ahead of it have left the sending
queue: what remains comes from the messages behind `m` and the new puts.  (A message leaves the
sending queue by being carried in a slot, or, if that queue overflows first, by being
dropped.) -/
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

theorem step_snd {α : Type} (capS capR : Nat) (s : St α) (e : Ev α) :
    (step capS capR s e).snd = stepSnd capS s.snd e := by
  cases e with
  | put m => rfl
  | slot =>
    simp only [step, stepSnd, St.snd]
    cases h : s.outq <;> rfl
  | take =>
    simp only [step, stepSnd, St.snd]
    cases h : s.inq <;> rfl

theorem run_snd {α : Type} (capS capR : Nat) (s : St α) (es : List (Ev α)) :
    (run capS capR s es).snd = runSnd capS s.snd es := by
  induction es generalizing s with
  | nil => rfl
  | cons e es ih => rw [run, ih, step_snd, runSnd]

def Ev.isTake {α : Type} : Ev α → Bool
  | .take => true
  | _ => false

theorem runSnd_takes {α : Type} (capS : Nat) (v : Snd α) (es : List (Ev α)) :
    runSnd capS v es = runSnd capS v (es.filter fun e => !e.isTake) := by
  induction es generalizing v with
  | nil => rfl
  | cons e es ih =>
    cases e <;> simp [runSnd, stepSnd, Ev.isTake, ih]

/-- **The sending side sees nothing of the receiving side.**  Take two sequences of events with
the same puts and slots in the same order, which differ only in where the receiving side's
takes fall.  From two states whose sending sides agree, whatever the receiving queues hold, the
sending side ends the same: the same queue, the same message or decoy in every slot, and the
same messages dropped.  The receiving queue's capacity plays no part either. -/
theorem takes_invisible {α : Type} (capS capR capR' : Nat) (s s' : St α) (hs : s.snd = s'.snd)
    (es es' : List (Ev α)) (h : es.filter (fun e => !e.isTake) = es'.filter (fun e => !e.isTake)) :
    (run capS capR s es).snd = (run capS capR' s' es').snd := by
  rw [run_snd, run_snd, runSnd_takes, h, hs, ← runSnd_takes]

/-! ## Dating a key object by slot count

Times are in any one unit.  `S` is the length of a slot.  The receive diode's slot count at time
`t` is `(t + φ) / S`, where `φ` is the phase of its own slot clock, which the engine does not
know.  A key object completes at `tc`, and the diode stamps it with its slot count then.  The
engine takes the object at `te` and reads the diode's current slot count, and the transmit
counter as sampled at the transmit diode's last slot boundary, `tx` (so `tx ≤ te < tx + S`).
It dates the object at `tx` less its age, `age × S`.  `cdslink` dates it at `tc` exactly. -/

/-- **A key object dated by slot count is dated to within two slots.**  The engine's date
`tx − age × S` is less than two slots before `tc` and less than one slot after it, whatever the
phase of the receive diode's slots.  (Written without subtraction: the date is `d` where
`d + age × S = tx`.) -/
theorem dated_within_two_slots (S : Nat) (hS : 0 < S) (φ tc te tx : Nat) (hc : tc ≤ te)
    (h1 : tx ≤ te) (h2 : te < tx + S) :
    tc + ((te + φ) / S - (tc + φ) / S) * S < tx + 2 * S ∧
    tx < tc + ((te + φ) / S - (tc + φ) / S) * S + S := by
  have hle : (tc + φ) / S ≤ (te + φ) / S := Nat.div_le_div_right (by omega)
  have ha1 := Nat.div_mul_le_self (te + φ) S
  have ha2 := Nat.lt_div_mul_add (a := te + φ) hS
  have hb1 := Nat.div_mul_le_self (tc + φ) S
  have hb2 := Nat.lt_div_mul_add (a := tc + φ) hS
  have hmul : (tc + φ) / S * S ≤ (te + φ) / S * S := Nat.mul_le_mul_right S hle
  rw [Nat.sub_mul]
  omega

/-- A slot in microseconds: `ENGINE_STEP_NS`, 1 ms. -/
def slotUs : Nat := 1000

/-- **The links fit in the room `KEEP_DK` leaves.**  The inequality of 4.1 holds at both ends,
in both modes, with 400 slots (0.4 s) added to its right side.  The links add far less: a date
up to two slots off (`dated_within_two_slots`), and one slot of waiting for a key object, an era
key or a status value, plus one for each message ahead of it (`waits_at_most`). -/
theorem keep_dk_margin_with_links (mode : Mode) :
    -- the external
    (keepDk - 1) * forward.eraUs >
      forward.eraUs + carouselUs forward mode + carouselUs backward mode + 400 * slotUs ∧
    -- the enclave
    (keepDk - 1) * backward.eraUs >
      backward.eraUs + carouselUs backward mode + carouselUs forward mode + 400 * slotUs := by
  cases mode <;> decide

end CdsLink.Links
