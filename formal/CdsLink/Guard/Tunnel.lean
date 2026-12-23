/-!
# The tunnel: what a receiving guard delivers (PROTOCOL-guard.md 1, 4.3, 5.4; `datapath.c`)

The model covers one direction of the tunnel hop, starting from the first sealed cell of a run.

* The **sender** emits one cell per step (`dp_tx_cell`).  Before a step it may move to its next
  key (`SLOT_ARM`: `csr_slot_arm`, then `dp_tx_switch` and `lane_switch`).  A cell is sealed
  under a key and a nonce counter.  Keys are numbered by index: 0 is `K0`, and each key change
  adds one.  On the wire a cell carries only the key's epoch bit (`CELL_FLAG_EPOCH`); the
  counter is never sent.
* The **wire** belongs to the attacker.  It delivers any sequence of items, each a genuine cell
  or a forgery.  A genuine cell is given by its index among the cells sent, so drops, repeats
  and reordering are all allowed.  Cryptography is ideal: a cell opens under a key slot and a
  counter only if it was sealed under that key with that counter, and a forgery opens under
  nothing.
* The **receiver** (`dp_rx_cell`) holds the key in use.  At every step, the environment chooses
  whether the receiver also holds the next key.  (Firmware fills the next-key slot when it
  decapsulates a CT, and `KeySwitch` proves that the slot is filled whenever the sender changes
  key.)  The receiver opens a cell under the key in use at the counter it expects, or under the
  next key at that same counter, and delivers the contents of a cell that opens.  (The C picks
  the slot by the epoch bit.  With ideal cryptography, that is the same as trying both.)  Once
  a cell has opened, the run is *established*.  From then on, a cell that does not open ends the
  run (`dead`; `rx_end_run`), and nothing is delivered afterward (`dp_pop_tlp` delivers only
  while `dp_link_up`).

Left out: the C also ends a run on a malformed cell, a flow-control breach, a full control queue
or a key past `key_cells_max`.  Each of these only cuts delivery short.  HELLO cells are also
left out: they are not sealed and do not touch the lane.

The results hold for the guard's counter rule: the counter is the cell's position in the run,
`lane->position`.  `lane_switch` does not reset the position; it resets only the key's own cell
count, `lane->counter`.

Main results, most important first:

* `delivered_prefix`: whatever the wire does and whenever the next key is held, the receiver
  delivers a prefix of what was sent: in order, each cell once, and nothing else.
* `deviation_ends_run`: once the run is established, any item other than exactly the next cell
  sent ends it.
* `faithful_wire_delivers_all`: if the wire passes on what was sent, in order, and the next key
  is held at each change, the receiver delivers everything.
* `restart_rule_deletes_silently` (finding 8 in `formal/README.md`): if the counter restarts at
  0 for each key, as in an earlier draft, the wire can drop the last cell before a key change
  unnoticed, and then what the receiver delivers is not a prefix of what was sent.
-/

namespace CdsLink.Guard.Tunnel

/-- A sealed cell: the key that sealed it, its counter and its contents. -/
structure Cell (α : Type) where
  key  : Nat
  ctr  : Nat
  body : α
  deriving DecidableEq, Repr

/-- The cells the sender sends, starting from key `k` and counter `c`.  Each event says whether
to change key first, and what to send (`dp_tx_cell` seals with
`cell_seal(&lane->cur, lane->position, …)`).  `restart` selects the old rule, under which the
counter restarts at 0 with each key. -/
def sendFrom {α : Type} (restart : Bool) (k c : Nat) : List (Bool × α) → List (Cell α)
  | [] => []
  | (switched, b) :: events =>
    let k' := if switched then k + 1 else k
    let c' := if switched && restart then 0 else c
    ⟨k', c', b⟩ :: sendFrom restart k' (c' + 1) events

/-- Everything a sender sends in one run and direction, starting from `K0` and counter 0. -/
def send {α : Type} (restart : Bool) (events : List (Bool × α)) : List (Cell α) :=
  sendFrom restart 0 0 events

/-- The receiver's lane. -/
structure Rx (α : Type) where
  key         : Nat          -- the key in use
  ctr         : Nat          -- the counter it expects next
  pos         : Nat          -- cells opened so far
  established : Bool
  dead        : Bool
  out         : List α       -- what it has delivered
  deriving Repr

/-- The receiver at the start of a run: on `K0`, expecting counter 0, with nothing delivered. -/
def Rx.init {α : Type} : Rx α :=
  { key := 0, ctr := 0, pos := 0, established := false, dead := false, out := [] }

/-- Open one wire item: `cell_open` under `lane->cur` or `lane->next`, at the expected counter.
The item `none` is a forgery, and `nextHeld` says whether the next key is held.  Returns whether the
next key was used and the cell's contents, or `none` if the item does not open. -/
def openItem {α : Type} (restart : Bool) (sent : List (Cell α)) (r : Rx α) (nextHeld : Bool) :
    Option Nat → Option (Bool × α)
  | none => none
  | some i =>
    match sent[i]? with
    | none => none
    | some cell =>
      if cell.key = r.key ∧ cell.ctr = r.ctr then some (false, cell.body)
      else if nextHeld = true ∧ cell.key = r.key + 1 ∧
          cell.ctr = (if restart then 0 else r.ctr) then some (true, cell.body)
      else none

/-- One step of the receiver (`dp_rx_cell`).  A cell that opens is delivered, and if it was sealed
under the next key, that key comes into use (`lane_switch`).  A cell that does not open ends the
run if the run is established (`rx_end_run`), and is ignored before then. -/
def step {α : Type} (restart : Bool) (sent : List (Cell α)) (r : Rx α) (nextHeld : Bool)
    (w : Option Nat) : Rx α :=
  if r.dead then r else
  match openItem restart sent r nextHeld w with
  | some (switched, b) =>
    { key := if switched then r.key + 1 else r.key
      ctr := (if switched && restart then 0 else r.ctr) + 1
      pos := r.pos + 1
      established := true
      dead := false
      out := r.out ++ [b] }
  | none => if r.established then { r with dead := true } else r

/-- The receiver after a whole wire.  The wire is a list of items, each paired with whether the
next key is held when the item arrives. -/
def run {α : Type} (restart : Bool) (sent : List (Cell α)) (r : Rx α) : List (Bool × Option Nat) → Rx α
  | [] => r
  | (nextHeld, w) :: wire => run restart sent (step restart sent r nextHeld w) wire

/-! ## The guard's rule

The definitions above take `restart` so that the old counter rule can be stated and refuted
(finding 8, at the end of the file).  The guard itself never restarts the counter, and the three
names below fix that choice; the results are stated with them. -/

/-- The cells a guard sends for `events`: the counter is the cell's position in the run. -/
abbrev guardSend {α : Type} (events : List (Bool × α)) : List (Cell α) := send false events

/-- One step of a receiving guard, when the sending guard was given `events`. -/
abbrev guardStep {α : Type} (events : List (Bool × α)) (r : Rx α) (nextHeld : Bool)
    (w : Option Nat) : Rx α :=
  step false (send false events) r nextHeld w

/-- A receiving guard after a whole wire, when the sending guard was given `events`. -/
abbrev guardRun {α : Type} (events : List (Bool × α)) (r : Rx α)
    (wire : List (Bool × Option Nat)) : Rx α :=
  run false (send false events) r wire

/-- The key of the cell just before position `n` in `sent`, or `k0` if `n` is 0.  This is the key
the receiver should hold after `n` cells. -/
def keyBefore {α : Type} (k0 : Nat) (sent : List (Cell α)) (n : Nat) : Nat :=
  match n with
  | 0 => k0
  | n + 1 => match sent[n]? with
    | some cell => cell.key
    | none => 0

/-- The sender sends exactly one cell for each event. -/
theorem sendFrom_length {α : Type} (restart : Bool) (k c : Nat) (events : List (Bool × α)) :
    (sendFrom restart k c events).length = events.length := by
  induction events generalizing k c with
  | nil => rfl
  | cons e events ih => obtain ⟨switched, b⟩ := e; simp [sendFrom, ih]

/-- Under the guard's rule, cell `n` has counter `c + n`. -/
theorem sendFrom_ctr {α : Type} (k c : Nat) (events : List (Bool × α)) :
    ∀ n (cell : Cell α), (sendFrom false k c events)[n]? = some cell → cell.ctr = c + n := by
  induction events generalizing k c with
  | nil => intro n cell h; simp [sendFrom] at h
  | cons e events ih =>
    obtain ⟨switched, b⟩ := e
    intro n cell h
    cases n with
    | zero => simp [sendFrom] at h; subst h; simp
    | succ n =>
      simp only [sendFrom, Bool.and_false, Bool.false_eq_true, ite_false, List.getElem?_cons_succ] at h
      have := ih _ _ n cell h; omega

/-- The key before position `n + 1` of `x :: l` is the key before position `n` of `l`, with
`x.key` in place of `k0`. -/
theorem keyBefore_cons_succ {α : Type} (k0 : Nat) (x : Cell α) (l : List (Cell α)) (n : Nat) :
    keyBefore k0 (x :: l) (n + 1) = keyBefore x.key l n := by
  cases n <;> rfl

/-- Under either rule, each cell's key is the previous cell's key or one more than it, where the
key before the first cell is `k`. -/
theorem sendFrom_key {α : Type} (restart : Bool) (k c : Nat) (events : List (Bool × α)) :
    ∀ n (cell : Cell α), (sendFrom restart k c events)[n]? = some cell →
      let prev := keyBefore k (sendFrom restart k c events) n
      cell.key = prev ∨ cell.key = prev + 1 := by
  induction events generalizing k c with
  | nil => intro n cell h; simp [sendFrom] at h
  | cons e events ih =>
    obtain ⟨switched, b⟩ := e
    intro n cell h
    cases n with
    | zero =>
      simp [sendFrom] at h; subst h
      cases switched <;> simp [keyBefore]
    | succ n =>
      simp only [sendFrom, List.getElem?_cons_succ] at h
      simp only [sendFrom, keyBefore_cons_succ]
      exact ih _ _ n cell h

/-! ## The invariant -/

/-- What the receiver's state says about the run: the receiver has opened the first `pos` cells
sent, in order, and expects the next one. -/
structure Inv {α : Type} (sent : List (Cell α)) (r : Rx α) : Prop where
  /-- The counter expected next is the position of the next cell. -/
  ctr_eq : r.ctr = r.pos
  /-- The key in use is the key of the last cell opened (`K0` before the first). -/
  key_eq : r.key = keyBefore 0 sent r.pos
  /-- What was delivered is the contents of the first `pos` cells sent. -/
  out_eq : r.out = (sent.take r.pos).map Cell.body
  pos_le : r.pos ≤ sent.length
  /-- The run is established exactly when at least one cell has opened. -/
  est    : r.established = true ↔ 0 < r.pos

/-! ### Supporting lemmas -/

/-- The invariant holds at the start of a run. -/
theorem inv_init {α : Type} (sent : List (Cell α)) : Inv sent (Rx.init : Rx α) :=
  ⟨rfl, rfl, by simp [Rx.init], by simp [Rx.init], by simp [Rx.init]⟩

/-- Under the guard's rule, an item that opens is exactly the next cell sent: it is cell `pos`,
its contents are `b`, and its key is the next key if `switched` and the key in use otherwise. -/
theorem open_is_next {α : Type} (events : List (Bool × α)) (r : Rx α)
    (hInv : Inv (send false events) r)
    (nextHeld : Bool) (w : Option Nat) (switched : Bool) (b : α)
    (h : openItem false (send false events) r nextHeld w = some (switched, b)) :
    w = some r.pos ∧ ∃ cell, (send false events)[r.pos]? = some cell ∧ cell.body = b ∧
      cell.key = (if switched then r.key + 1 else r.key) := by
  cases w with
  | none => simp [openItem] at h
  | some i =>
    simp only [openItem] at h
    cases hi : (send false events)[i]? with
    | none => simp [hi] at h
    | some cell =>
      have hctr := sendFrom_ctr 0 0 events i cell hi
      have hpos := hInv.ctr_eq
      simp only [hi, Bool.false_eq_true, ite_false] at h
      split at h
      · next h1 =>
        cases h
        obtain rfl : i = r.pos := by omega
        exact ⟨rfl, cell, hi, rfl, by simp [h1.1]⟩
      · split at h
        · next h2 =>
          cases h
          obtain rfl : i = r.pos := by omega
          exact ⟨rfl, cell, hi, rfl, by simp [h2.2.1]⟩
        · cases h

/-- The contents of the first `n + 1` cells are those of the first `n`, then those of cell `n`. -/
theorem take_succ_map {α : Type} (l : List (Cell α)) (n : Nat) (cell : Cell α)
    (h : l[n]? = some cell) :
    (l.take (n + 1)).map Cell.body = (l.take n).map Cell.body ++ [cell.body] := by
  rw [List.take_add_one, h]; simp

/-- No wire item breaks the invariant under the guard's rule, whether it opens, fails to open, or
arrives after the run has ended. -/
theorem inv_step {α : Type} (events : List (Bool × α)) (r : Rx α) (hInv : Inv (send false events) r)
    (nextHeld : Bool) (w : Option Nat) :
    Inv (send false events) (step false (send false events) r nextHeld w) := by
  unfold step
  by_cases hd : r.dead = true
  · simp only [hd, ite_true]; exact hInv
  · simp only [hd, Bool.false_eq_true, ite_false]
    cases ho : openItem false (send false events) r nextHeld w with
    | none =>
      simp only
      split
      · exact ⟨hInv.ctr_eq, hInv.key_eq, hInv.out_eq, hInv.pos_le, hInv.est⟩
      · exact hInv
    | some p =>
      obtain ⟨switched, b⟩ := p
      obtain ⟨-, cell, hcl, hb, hk⟩ := open_is_next events r hInv nextHeld w switched b ho
      have hlt := (List.getElem?_eq_some_iff.mp hcl).1
      refine ⟨?_, ?_, ?_, ?_, ?_⟩
      · simp [hInv.ctr_eq]
      · simp only [keyBefore, hcl]; rw [hk]
      · simp only; rw [hInv.out_eq, take_succ_map _ _ _ hcl, hb]
      · simp only; omega
      · simp

/-- Any wire and any timing of the next key keep the invariant.  The wire may be any mix of
genuine cells, replays, reorderings and forgeries. -/
theorem inv_run {α : Type} (events : List (Bool × α)) (r : Rx α) (hInv : Inv (send false events) r)
    (wire : List (Bool × Option Nat)) :
    Inv (send false events) (run false (send false events) r wire) := by
  induction wire generalizing r with
  | nil => exact hInv
  | cons x wire ih => obtain ⟨nextHeld, w⟩ := x; exact ih _ (inv_step events r hInv nextHeld w)

/-! ### Results -/

/-- **What is delivered was sent, in order, and once.**  For any sender, any wire and any timing
of the next key, the receiver's output is the contents of the first `n` cells sent, for some `n`
no larger than the number of cells sent. -/
theorem delivered_prefix {α : Type} (events : List (Bool × α)) (wire : List (Bool × Option Nat)) :
    ∃ n, n ≤ events.length ∧
      (guardRun events Rx.init wire).out = ((guardSend events).take n).map Cell.body := by
  have h := inv_run events Rx.init (inv_init _) wire
  exact ⟨_, by simpa [send, sendFrom_length] using h.pos_le, h.out_eq⟩

/-- The cells carry the events' contents, in order. -/
theorem sendFrom_bodies {α : Type} (restart : Bool) (k c : Nat) (events : List (Bool × α)) :
    (sendFrom restart k c events).map Cell.body = events.map Prod.snd := by
  induction events generalizing k c with
  | nil => rfl
  | cons e events ih => obtain ⟨switched, b⟩ := e; simp [sendFrom, ih]

/-- `delivered_prefix` restated in terms of the sender's events: the receiver's output is a
prefix of what the sender was given to send. -/
theorem delivered_prefix_of_input {α : Type} (events : List (Bool × α))
    (wire : List (Bool × Option Nat)) :
    ∃ n, (guardRun events Rx.init wire).out = (events.map Prod.snd).take n := by
  obtain ⟨n, _, h⟩ := delivered_prefix events wire
  exact ⟨n, by rw [h, List.map_take, guardSend, send, sendFrom_bodies]⟩

/-- A dead receiver stays dead and delivers nothing more. -/
theorem dead_final {α : Type} (restart : Bool) (sent : List (Cell α)) (r : Rx α) (hd : r.dead = true)
    (wire : List (Bool × Option Nat)) : run restart sent r wire = r := by
  induction wire with
  | nil => rfl
  | cons x wire ih =>
    obtain ⟨nextHeld, w⟩ := x
    simp only [run, step, hd, ite_true]; exact ih

/-- **Any deviation ends an established run.**  Once a cell has opened, any item other than
exactly the next cell sent ends the run: a drop, a repeat, a reordering, a forgery, or a cell
under a key the receiver has not been given. -/
theorem deviation_ends_run {α : Type} (events : List (Bool × α)) (r : Rx α)
    (hInv : Inv (guardSend events) r)
    (hest : r.established = true) (hd : r.dead = false) (nextHeld : Bool) (w : Option Nat)
    (hw : w ≠ some r.pos) : (guardStep events r nextHeld w).dead = true := by
  unfold guardStep step
  simp only [hd, Bool.false_eq_true, ite_false]
  cases ho : openItem false (send false events) r nextHeld w with
  | none => simp [hest]
  -- an item that opens is the next cell sent
  | some p => exact absurd (open_is_next events r hInv nextHeld w p.1 p.2 ho).1 hw

/-- Running two wires one after the other is running their concatenation. -/
theorem run_append {α : Type} (restart : Bool) (sent : List (Cell α)) (r : Rx α)
    (xs ys : List (Bool × Option Nat)) :
    run restart sent r (xs ++ ys) = run restart sent (run restart sent r xs) ys := by
  induction xs generalizing r with
  | nil => rfl
  | cons x xs ih => obtain ⟨a, b⟩ := x; exact ih _

/-- The wire that delivers the first `n` cells sent, in order, with the next key held at every
item. -/
def faithful (n : Nat) : List (Bool × Option Nat) := (List.range n).map fun i => (true, some i)

/-- **Liveness**: over the faithful wire, with the next key held, the receiver delivers
everything sent. -/
theorem faithful_wire_delivers_all {α : Type} (events : List (Bool × α)) :
    (guardRun events Rx.init (faithful events.length)).out = events.map Prod.snd := by
  show (run false (send false events) Rx.init (faithful events.length)).out = _
  -- by induction on how many cells have been delivered, through the invariant
  suffices h : ∀ m, m ≤ events.length →
      (run false (send false events) Rx.init ((List.range m).map fun i => (true, some i))).pos = m ∧
      (run false (send false events) Rx.init ((List.range m).map fun i => (true, some i))).dead =
        false by
    have hi := inv_run events Rx.init (inv_init _) (faithful events.length)
    rw [hi.out_eq, faithful, (h events.length (Nat.le_refl _)).1,
      List.take_of_length_le (by simp [send, sendFrom_length]), send, sendFrom_bodies]
  intro m
  induction m with
  | zero => intro _; exact ⟨rfl, rfl⟩
  | succ m ih =>
    intro hm
    obtain ⟨hp, hd⟩ := ih (by omega)
    rw [List.range_succ, List.map_append, run_append]
    generalize hr : run false (send false events) Rx.init
      ((List.range m).map fun i => (true, some i)) = r at hp hd
    have hinv : Inv (send false events) r := by
      rw [← hr]; exact inv_run events Rx.init (inv_init _) _
    have hlt : m < (send false events).length := by rw [send, sendFrom_length]; omega
    obtain ⟨cell, hcl⟩ : ∃ cell, (send false events)[m]? = some cell :=
      ⟨_, List.getElem?_eq_getElem hlt⟩
    have hc : cell.ctr = r.ctr := by
      rw [sendFrom_ctr 0 0 events m cell hcl, hinv.ctr_eq, hp, Nat.zero_add]
    have hkey : cell.key = r.key ∨ cell.key = r.key + 1 := by
      rw [hinv.key_eq, hp]; exact sendFrom_key false 0 0 events m cell hcl
    have hopen : openItem false (send false events) r true (some m) =
        some (decide (cell.key ≠ r.key), cell.body) := by
      rcases hkey with hk | hk <;> simp [openItem, hcl, hk, hc]
    simp only [List.map_cons, List.map_nil, run, step, hd, Bool.false_eq_true, ite_false, hopen]
    refine ⟨?_, ?_⟩ <;> simp <;> omega

/-! ## Finding 8: a counter that restarts with each key

This is the only place where `restart` is `true`. -/

/-- Three cells: two under `K0`, then one sent after a key change.  The wire drops the second
cell, which is the last one before the change. -/
def droppedTailEvents : List (Bool × Nat) := [(false, 10), (false, 20), (true, 30)]
def droppedTailWire : List (Bool × Option Nat) := [(true, some 0), (true, some 2)]

/-- **Under the old rule the gap goes unnoticed** (finding 8): the receiver delivers 10 and 30
without ending the run, and 10, 30 is not a prefix of 10, 20, 30. -/
theorem restart_rule_deletes_silently :
    let r := run true (send true droppedTailEvents) Rx.init droppedTailWire
    r.out = [10, 30] ∧ r.dead = false ∧
    ∀ n, r.out ≠ (droppedTailEvents.map Prod.snd).take n := by
  refine ⟨by decide, by decide, fun n h => ?_⟩
  rw [show (run true (send true droppedTailEvents) Rx.init droppedTailWire).out = [10, 30] by
    decide] at h
  rcases n with _ | _ | _ | n <;> simp [droppedTailEvents] at h

/-- **Under the guard's rule the same wire ends the run**, after only 10 has been delivered. -/
theorem position_rule_catches_it :
    let r := guardRun droppedTailEvents Rx.init droppedTailWire
    r.out = [10] ∧ r.dead = true := by decide

end CdsLink.Guard.Tunnel
