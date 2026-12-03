/-!
# The inbound side: the accelerator's takes show the host nothing (PROTOCOL-guard.md 5.3, 6.4; `datapath.c` `unpack`, `take_credit`, `dp_pop_tlp`; `governor.c` `gov_inbound`)

At the accelerator guard under a guarded policy, a TLP from the host arrives through the tunnel
(`unpack` assembles it from DATA cells), waits in the local queue (`from_tunnel`,
`TLP_QUEUE_BYTES`, 1 MiB) and leaves when the accelerator takes it (`dp_pop_tlp`).  Two things of
this side reach the host without passing through the governor (`Governor`): the credit that each
sealed cell returns to the host guard (`take_credit`), which decides when the host's writes may
move, and the refusals (*Unsupported Request*, `tlp_build_refusal`) that the guard sends in the
accelerator's place.  Neither may depend on what the accelerator does.

Before the fix of finding 12 (`formal/README.md`), both did.  Credit for a TLP's bytes was owed
only once the accelerator took the TLP (`dp_pop_tlp` added its length to `credit_owed`), and the
TLP was judged by the allow-list in the same step (`gov_inbound`), so a refusal left only when the
accelerator took the request.  The rules now:

* An inbound TLP is judged by the allow-list when it is assembled from the tunnel.  A refused
  request that expects an answer has its refusal queued for the tunnel at once.  If the queue
  towards the tunnel has no room, the refusal is dropped and counted.  That room depends on the
  governor's releases, which the cap already pays for, and on the credit the host guard returns,
  never on the accelerator's takes; here it is an input.  A write into the unseal window is never
  refused and counts here as allowed: what restore makes of it on the local side sends the host
  nothing.
* Credit is owed for inbound bytes when they arrive, and goes back in the next sealed cells, in
  units of `CREDIT_UNIT_BYTES` (64), at most 255 units a cell (`take_credit`).
* An allowed TLP that finds the local queue full is dropped and counted, with no refusal.  To the
  host that is the same as an accelerator that never answers, which it may be anyway.

The model takes any interleaving of four events: an arrival (the inner bytes a DATA cell brings,
and the TLPs it completes, each with whether the queue towards the tunnel has room for a
refusal), a take by the accelerator, a sealed cell going out, and a restart (`dp_restart`).
What the host sees is the list of outputs: the credit of each cell, and the refusals queued
between cells.  Left out: HELLO cells, which return no credit and do not depend on the takes, and
the check in `unpack` that ends the run when the host guard sends more than its window, which
reads only the credit returned.  `bytes` in an arrival is what it adds to the credit owed, so the
results hold whether credit is counted as cells are unpacked or as TLPs are completed.

* `takes_invisible`: **the accelerator's takes show the host nothing.**  Two runs with the same
  arrivals, room, cells and restarts, in the same order, show the host the same credit in every
  cell and the same refusals between the same cells, wherever the accelerator's takes fall among
  them, and whatever its earlier takes left in the local queue.
* `credit_returned`: every byte that arrives is given back as credit, and no more: the credit
  returned plus the credit still owed is what arrived, and no cell returns more than 255 units.
  So the host guard's window comes back whether or not the accelerator takes anything, and the
  host guard never sees more credit than it spent, which would end the run (5.3).
* `old_rule_takes_signal`: the finding.  Under the old rule, with the host sending one 64-byte
  write per cell, the accelerator chooses for each cell whether it returns a unit of credit, so
  it sends the host any string of bits, one bit per cell, and not a byte of it passes the
  governor.  A refusal likewise came before or after a cell as the accelerator chose.  Under the
  rule now, the same schedules return one unit in every cell.
-/

namespace CdsLink.Guard.Inbound

/-- `CREDIT_UNIT_BYTES`: the bytes one unit of the credit field stands for. -/
def creditUnit : Nat := 64
/-- The most units one cell's 8-bit credit field returns. -/
def creditMax : Nat := 255
/-- `TLP_QUEUE_BYTES`: the size of the local queue, `from_tunnel`. -/
def queueBytes : Nat := 1048576

/-- An inbound TLP once assembled: its length in bytes, whether the allow-list lets it through
(a write into the unseal window counts as let through), and whether it is a request that expects
an answer (`tlp_info_t.non_posted`). -/
structure Tlp where
  bytes     : Nat
  allowed   : Bool
  nonPosted : Bool
  deriving DecidableEq, Repr

/-- The events at the accelerator guard's inbound side. -/
inductive Ev where
  /-- A DATA cell from the host guard (`unpack`): `bytes` inner TLP bytes, which complete the
  TLPs `tlps`, in order, each paired with whether the queue towards the tunnel has room for a
  refusal at that moment. -/
  | arrive (bytes : Nat) (tlps : List (Tlp × Bool))
  /-- The accelerator takes the TLP at the head of the local queue (`dp_pop_tlp`). -/
  | take
  /-- A sealed cell goes out (`dp_tx_cell`), returning credit (`take_credit`). -/
  | cell
  /-- The run ends (`dp_restart`): the queues are emptied and no credit is owed. -/
  | restart

def Ev.isTake : Ev → Bool
  | .take => true
  | _ => false

/-- What the host sees: the credit units a cell returns, or a refusal queued for the tunnel. -/
inductive Out where
  | credit (units : Nat)
  | refusal (t : Tlp)
  deriving DecidableEq, Repr

/-- The inbound side's state. -/
structure St where
  owed       : Nat         -- `credit_owed`
  queue      : List Tlp    -- `from_tunnel`, oldest first
  lost       : Nat         -- TLPs dropped at a full local queue
  unanswered : Nat         -- refusals dropped at a full queue towards the tunnel
  taken      : List Tlp    -- ghost: what the accelerator took, oldest first

/-- After power-on or a restart: nothing queued, nothing owed. -/
def St.init : St := ⟨0, [], 0, 0, []⟩

/-- The bytes in a queue. -/
def used (q : List Tlp) : Nat := (q.map Tlp.bytes).sum

/-- When a TLP is judged, and when its bytes are owed as credit. -/
inductive Rule
  /-- Before the fix of finding 12: when the accelerator takes it. -/
  | onTake
  /-- Now: when it arrives. -/
  | onArrival

/-- The units a cell returns when `o` bytes are owed (`take_credit`): whole units, at most 255. -/
def units (o : Nat) : Nat := min (o / creditUnit) creditMax

/-- One TLP as it is assembled, under the rule now: an allowed one joins the local queue if it
fits and is dropped and counted if not; a refused request that expects an answer has its refusal
queued for the tunnel if there is room, and dropped and counted if not; any other refused TLP is
dropped. -/
def admit (s : St) : Tlp × Bool → St × List Out
  | (t, room) =>
    if t.allowed then
      if used s.queue + t.bytes ≤ queueBytes then ({ s with queue := s.queue ++ [t] }, [])
      else ({ s with lost := s.lost + 1 }, [])
    else if t.nonPosted then
      if room then (s, [.refusal t]) else ({ s with unanswered := s.unanswered + 1 }, [])
    else (s, [])

/-- The TLPs one arrival completes, in order. -/
def admitAll : St → List (Tlp × Bool) → St × List Out
  | s, [] => (s, [])
  | s, x :: xs =>
    let p := admit s x
    let q := admitAll p.1 xs
    (q.1, p.2 ++ q.2)

/-- One event.  Under the old rule an arrival only queues its TLPs (the window kept the local
queue from filling), and a take owes the TLP's bytes and judges it: a refused request that
expects an answer is refused then.  (The C waited, leaving the request queued, while the queue
towards the tunnel had no room; the old rule here leaves that out.) -/
def step : Rule → St → Ev → St × List Out
  | .onArrival, s, .arrive b tlps => admitAll { s with owed := s.owed + b } tlps
  | .onTake, s, .arrive _ tlps => ({ s with queue := s.queue ++ tlps.map Prod.fst }, [])
  | .onArrival, s, .take =>
    match s.queue with
    | [] => (s, [])
    | t :: q => ({ s with queue := q, taken := s.taken ++ [t] }, [])
  | .onTake, s, .take =>
    match s.queue with
    | [] => (s, [])
    | t :: q =>
      if t.allowed then ({ s with queue := q, owed := s.owed + t.bytes, taken := s.taken ++ [t] }, [])
      else if t.nonPosted then ({ s with queue := q, owed := s.owed + t.bytes }, [.refusal t])
      else ({ s with queue := q, owed := s.owed + t.bytes }, [])
  | _, s, .cell => ({ s with owed := s.owed - units s.owed * creditUnit }, [.credit (units s.owed)])
  | _, s, .restart => ({ s with owed := 0, queue := [] }, [])

/-- A sequence of events: the final state and everything the host saw, in order. -/
def run (rule : Rule) : St → List Ev → St × List Out
  | s, [] => (s, [])
  | s, e :: es =>
    let p := step rule s e
    let q := run rule p.1 es
    (q.1, p.2 ++ q.2)

theorem run_append (rule : Rule) (s : St) (xs ys : List Ev) :
    run rule s (xs ++ ys) = ((run rule (run rule s xs).1 ys).1, (run rule s xs).2 ++ (run rule (run rule s xs).1 ys).2) := by
  induction xs generalizing s with
  | nil => simp [run]
  | cons x xs ih => simp only [List.cons_append, run, ih, List.append_assoc]

/-! ## The rule now: what the host sees depends on the credit owed alone -/

/-- The refusals that the TLPs of one arrival queue, under the rule now. -/
def refusals : List (Tlp × Bool) → List Out
  | [] => []
  | (t, room) :: xs => (if !t.allowed && t.nonPosted && room then [.refusal t] else []) ++ refusals xs

/-- What the host sees of a sequence of events, computed from the credit owed alone.  Takes play
no part in it. -/
def view : Nat → List Ev → List Out
  | _, [] => []
  | o, .arrive b tlps :: es => refusals tlps ++ view (o + b) es
  | o, .take :: es => view o es
  | o, .cell :: es => .credit (units o) :: view (o - units o * creditUnit) es
  | _, .restart :: es => view 0 es

theorem admitAll_spec (s : St) (tlps : List (Tlp × Bool)) :
    (admitAll s tlps).1.owed = s.owed ∧ (admitAll s tlps).2 = refusals tlps := by
  induction tlps generalizing s with
  | nil => exact ⟨rfl, rfl⟩
  | cons x xs ih =>
    obtain ⟨t, room⟩ := x
    have h1 : (admit s (t, room)).1.owed = s.owed ∧
        (admit s (t, room)).2 = (if !t.allowed && t.nonPosted && room then [.refusal t] else []) := by
      unfold admit
      by_cases ha : t.allowed = true
      · by_cases hu : used s.queue + t.bytes ≤ queueBytes <;> simp [ha, hu]
      · by_cases hn : t.nonPosted = true
        · cases room <;> simp [ha, hn]
        · simp [ha, hn]
    obtain ⟨ih1, ih2⟩ := ih (admit s (t, room)).1
    exact ⟨ih1.trans h1.1, by simp only [admitAll, refusals, ih2, h1.2]⟩

theorem run_view (s : St) (es : List Ev) : (run .onArrival s es).2 = view s.owed es := by
  induction es generalizing s with
  | nil => rfl
  | cons e es ih =>
    cases e with
    | arrive b tlps =>
      obtain ⟨h1, h2⟩ := admitAll_spec { s with owed := s.owed + b } tlps
      simp only [run, step, view, ih, h1, h2]
    | take =>
      simp only [run, step, view]
      split <;> simp [ih]
    | cell => simp [run, step, view, ih]
    | restart => simp [run, step, view, ih]

theorem view_takes (o : Nat) (es : List Ev) : view o es = view o (es.filter fun e => !e.isTake) := by
  induction es generalizing o with
  | nil => rfl
  | cons e es ih =>
    cases e <;> simp [view, Ev.isTake, ih]

/-- **The accelerator's takes show the host nothing.**  Take two sequences of events whose
arrivals, room, cells and restarts are the same and in the same order, and which differ only in
where the accelerator's takes fall.  From two states that owe the same credit, whatever their
local queues hold, the host sees the same thing: the same credit in every cell and the same
refusals between the same cells. -/
theorem takes_invisible (s s' : St) (hs : s.owed = s'.owed) (es es' : List Ev)
    (h : es.filter (fun e => !e.isTake) = es'.filter (fun e => !e.isTake)) :
    (run .onArrival s es).2 = (run .onArrival s' es').2 := by
  rw [run_view, run_view, view_takes, h, hs, ← view_takes]

/-- The credit units in what the host saw. -/
def creditOut : List Out → Nat
  | [] => 0
  | .credit u :: os => u + creditOut os
  | .refusal _ :: os => creditOut os

/-- The inner bytes that arrived. -/
def arrived : List Ev → Nat
  | [] => 0
  | .arrive b _ :: es => b + arrived es
  | _ :: es => arrived es

theorem creditOut_append (a b : List Out) : creditOut (a ++ b) = creditOut a + creditOut b := by
  induction a with
  | nil => simp [creditOut]
  | cons o os ih => cases o <;> simp [creditOut, ih] <;> omega

theorem creditOut_refusals (tlps : List (Tlp × Bool)) : creditOut (refusals tlps) = 0 := by
  induction tlps with
  | nil => rfl
  | cons x xs ih =>
    obtain ⟨t, room⟩ := x
    simp only [refusals, creditOut_append, ih]
    split <;> rfl

theorem units_le (o : Nat) : units o * 64 ≤ o ∧ units o ≤ 255 := by
  unfold units creditUnit creditMax
  constructor <;> omega

theorem credit_not_mem_refusals (u : Nat) (tlps : List (Tlp × Bool)) : Out.credit u ∉ refusals tlps := by
  induction tlps with
  | nil => intro h; cases h
  | cons x xs ih =>
    obtain ⟨t, room⟩ := x
    intro h
    simp only [refusals] at h
    rcases List.mem_append.mp h with h | h
    · split at h <;> simp at h
    · exact ih h

/-- **Every byte that arrives is given back as credit, and no more.**  Over a stretch with no
restart, `64 ×` the units returned plus the bytes still owed are the bytes owed at the start plus
the bytes that arrived, whatever the accelerator takes; and no cell returns more than 255
units. -/
theorem credit_returned (s : St) (es : List Ev) (hr : Ev.restart ∉ es) :
    creditUnit * creditOut (run .onArrival s es).2 + (run .onArrival s es).1.owed = s.owed + arrived es ∧
    ∀ u, Out.credit u ∈ (run .onArrival s es).2 → u ≤ creditMax := by
  induction es generalizing s with
  | nil => simp [run, creditOut, arrived]
  | cons e es ih =>
    have hr' : Ev.restart ∉ es := fun h => hr (List.mem_cons_of_mem _ h)
    cases e with
    | arrive b tlps =>
      obtain ⟨h1, h2⟩ := admitAll_spec { s with owed := s.owed + b } tlps
      obtain ⟨ih1, ih2⟩ := ih (admitAll { s with owed := s.owed + b } tlps).1 hr'
      simp only [run, step, h2, creditOut_append, creditOut_refusals, arrived, Nat.zero_add,
        creditUnit, creditMax] at ih1 ih2 ⊢
      rw [h1] at ih1
      dsimp only at ih1
      refine ⟨by omega, fun u hu => ?_⟩
      rcases List.mem_append.mp hu with hu | hu
      · exact absurd hu (credit_not_mem_refusals u tlps)
      · exact ih2 u hu
    | take =>
      obtain ⟨ih1, ih2⟩ := ih (step .onArrival s .take).1 hr'
      have ho : (step .onArrival s .take).1.owed = s.owed ∧ (step .onArrival s .take).2 = [] := by
        simp only [step]; split <;> simp
      simp only [run, ho.2, List.nil_append, arrived] at ih1 ih2 ⊢
      rw [ho.1] at ih1
      exact ⟨ih1, ih2⟩
    | cell =>
      obtain ⟨ih1, ih2⟩ := ih { s with owed := s.owed - units s.owed * creditUnit } hr'
      have hu := units_le s.owed
      simp only [run, step, creditOut, arrived, List.cons_append, List.nil_append,
        List.mem_cons, Out.credit.injEq, creditUnit, creditMax] at ih1 ih2 ⊢
      refine ⟨by rw [Nat.mul_add]; omega, fun u hu' => ?_⟩
      rcases hu' with rfl | hu'
      · exact hu.2
      · exact ih2 u hu'
    | restart => exact absurd (List.mem_cons_self ..) hr

/-! ## The finding: under the old rule the takes signal the host -/

/-- A memory write of 64 bytes (a four-word header and 48 bytes of data) that the allow-list
lets through. -/
def write : Tlp := ⟨64, true, false⟩
/-- A read request of 16 bytes (a four-word header) that the allow-list refuses. -/
def read : Tlp := ⟨16, false, true⟩

/-- One cell's worth of the signal: the host's write arrives, and the accelerator takes the write
at the head of its queue before the cell if the bit is 1, and takes nothing if it is 0. -/
def round (b : Bool) : List Ev := .arrive 64 [(write, true)] :: (if b then [.take, .cell] else [.cell])

/-- The whole signal, one round per bit. -/
def signal (bits : List Bool) : List Ev := bits.flatMap round

theorem round_old (b : Bool) (s : St) (ho : s.owed = 0) (hq : ∀ t ∈ s.queue, t = write) :
    (run .onTake s (round b)).2 = [.credit (if b then 1 else 0)] ∧ (run .onTake s (round b)).1.owed = 0 ∧
      ∀ t ∈ (run .onTake s (round b)).1.queue, t = write := by
  have hw : write.allowed = true ∧ write.bytes = 64 := ⟨rfl, rfl⟩
  cases b with
  | false =>
    simp only [round, run, step, units, ho, creditUnit, creditMax, Bool.false_eq_true, ite_false]
    refine ⟨rfl, rfl, fun t ht => ?_⟩
    simp only [List.map_cons, List.map_nil, List.mem_append, List.mem_singleton] at ht
    rcases ht with ht | ht
    · exact hq t ht
    · exact ht
  | true =>
    -- the take finds a write at the head of the queue
    cases hsq : s.queue with
    | nil =>
      simp only [round, run, step, hsq, List.map_cons, List.map_nil, List.nil_append, hw.1, hw.2,
        ite_true, units, ho, creditUnit, creditMax]
      exact ⟨rfl, rfl, fun t ht => by cases ht⟩
    | cons t q =>
      have ht : t = write := hq t (by rw [hsq]; exact List.mem_cons_self ..)
      subst ht
      simp only [round, run, step, hsq, List.map_cons, List.map_nil, List.cons_append, hw.1, hw.2,
        ite_true, units, ho, creditUnit, creditMax]
      refine ⟨rfl, rfl, fun t ht => ?_⟩
      simp only [List.mem_append, List.mem_singleton] at ht
      rcases ht with ht | ht
      · exact hq t (by rw [hsq]; exact List.mem_cons_of_mem _ ht)
      · exact ht

theorem signal_old (bits : List Bool) :
    ∀ s : St, s.owed = 0 → (∀ t ∈ s.queue, t = write) →
      (run .onTake s (signal bits)).2 = bits.map fun b => .credit (if b then 1 else 0) := by
  induction bits with
  | nil => intro s _ _; rfl
  | cons b bits ih =>
    intro s ho hq
    obtain ⟨h1, h2, h3⟩ := round_old b s ho hq
    have hs : signal (b :: bits) = round b ++ signal bits := by simp [signal]
    rw [hs, run_append, h1, ih _ h2 h3]
    rfl

theorem signal_now (bits : List Bool) :
    (run .onArrival St.init (signal bits)).2 = bits.map fun _ => .credit 1 := by
  rw [run_view]
  suffices h : ∀ o, o = 0 → view o (signal bits) = bits.map fun _ => .credit 1 from h _ rfl
  induction bits with
  | nil => intro _ _; rfl
  | cons b bits ih =>
    intro o ho
    subst ho
    have hs : signal (b :: bits) = round b ++ signal bits := by simp [signal]
    rw [hs]
    cases b <;> simp [round, view, refusals, write, units, creditUnit, creditMax] <;> exact ih 0 rfl

/-- **Finding 12: under the old rule the accelerator's takes signal the host.**  With the host
sending one 64-byte write per cell, the arrivals and cells are the same whatever the
accelerator does.  Under the old rule each cell returns one unit of credit if the accelerator
took the write before it, and none if not, so the accelerator spells out any string of bits to
the host, one bit per cell; under the rule now every cell returns one unit.  Refusals followed
the takes too: a refused read was refused before the cell or after it, as the accelerator
chose. -/
theorem old_rule_takes_signal (bits : List Bool) :
    (signal bits).filter (fun e => !e.isTake) = signal (bits.map fun _ => false) ∧
    (run .onTake St.init (signal bits)).2 = bits.map (fun b => .credit (if b then 1 else 0)) ∧
    (run .onArrival St.init (signal bits)).2 = bits.map (fun _ => .credit 1) ∧
    (run .onTake St.init [.arrive 16 [(read, true)], .take, .cell]).2 = [.refusal read, .credit 0] ∧
    (run .onTake St.init [.arrive 16 [(read, true)], .cell, .take]).2 = [.credit 0, .refusal read] := by
  refine ⟨?_, signal_old bits St.init rfl (by simp [St.init]), signal_now bits, by decide, by decide⟩
  induction bits with
  | nil => rfl
  | cons b bits ih => cases b <;> simp [signal, round, Ev.isTake] at ih ⊢ <;> exact ih

end CdsLink.Guard.Inbound
