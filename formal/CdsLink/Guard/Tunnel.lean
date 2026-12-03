/-!
# The tunnel: what a receiving guard delivers (PROTOCOL-guard.md 1, 4.3, 5.4; `datapath.c`)

The model covers one direction of the tunnel hop, starting from the first sealed cell of a run.

* The **sender** emits one cell per step (`dp_tx_cell`).  Before a step it may move to its next
  key (`SLOT_ARM`: `csr_slot_arm`, then `dp_tx_switch` and `lane_switch`).  A cell is sealed
  under a key and a nonce counter.  Keys are numbered here by index: 0 is `K0`, and each key
  change adds one.  On the wire a cell carries only the key's epoch bit (`CELL_FLAG_EPOCH`); the
  counter is never sent.
* The **wire** belongs to the attacker.  It delivers any sequence of items, each of which is
  either a genuine cell or a forgery.  A genuine cell is given by its index among the cells
  sent, so drops, repeats and reordering are all allowed.  Cryptography is ideal: a cell opens
  under a key slot and a counter only if it was sealed under that key with that counter, and a
  forgery opens under nothing.
* The **receiver** (`dp_rx_cell`) holds the key in use.  At every step, the environment chooses
  whether it also holds the next key.  (Firmware fills that slot when it decapsulates a CT, and
  `KeySwitch` proves that the slot is filled whenever the sender changes key.)  The receiver
  opens a cell under the key in use at the counter it expects, or under the next key at that
  same counter.  If the cell opens, the receiver delivers its contents.  (The C picks which slot
  to try by the epoch bit.  With ideal cryptography, that is the same as trying both.)  Once a
  cell has opened, the run is *established*.  From then on, a cell that does not open ends the
  run (`dead`; `rx_end_run`), and nothing is delivered afterwards (`dp_pop_tlp` delivers only
  while `dp_link_up`).

The C also ends a run on a malformed cell, a flow-control breach, a full control queue or a key
past `key_cells_max`.  Each of these only cuts delivery short, and the model leaves them out.
The model also leaves out HELLO cells, which are not sealed and do not touch the lane.

The results below hold for the counter rule that the guard now uses.  Under that rule the
counter is the cell's position in the run, `lane->position`, which `lane_switch` does not reset.
`lane_switch` resets only the key's own cell count, `lane->counter`.

* `delivered_prefix`: whatever the wire does and whenever the next key is held, the receiver
  delivers a prefix of what was sent: in order, each cell once, and nothing else.
* `deviation_ends_run`: once the run is established, any item other than exactly the next cell
  sent ends it.
* `faithful_wire_delivers_all`: if the wire passes on what was sent, in order, and the next key
  is held at each change, the receiver delivers everything.

The file also records a finding (finding 8 in `formal/README.md`).  If the counter restarts at 0
for each key, as it did in an earlier draft, `restart_rule_deletes_silently` exhibits a wire
that drops the last cell before a key change.  The receiver delivers the cells on either side of
the gap and raises nothing, and what it delivers is not a prefix of what was sent.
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
  | (sw, b) :: es =>
    let k' := if sw then k + 1 else k
    let c' := if sw && restart then 0 else c
    ⟨k', c', b⟩ :: sendFrom restart k' (c' + 1) es

/-- Everything a sender sends in one run and direction, starting from `K0` and counter 0. -/
def send {α : Type} (restart : Bool) (es : List (Bool × α)) : List (Cell α) := sendFrom restart 0 0 es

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

/-- The result of opening one wire item, where `none` is a forgery and `nx` says whether the next
key is held.  This is `cell_open` under `lane->cur` or `lane->next`, at the expected counter.  It
returns whether the next key was used, together with the cell's contents, or `none` if the item
does not open. -/
def openItem {α : Type} (restart : Bool) (sent : List (Cell α)) (r : Rx α) (nx : Bool) :
    Option Nat → Option (Bool × α)
  | none => none
  | some i =>
    match sent[i]? with
    | none => none
    | some cl =>
      if cl.key = r.key ∧ cl.ctr = r.ctr then some (false, cl.body)
      else if nx = true ∧ cl.key = r.key + 1 ∧ cl.ctr = (if restart then 0 else r.ctr) then some (true, cl.body)
      else none

/-- One step of the receiver (`dp_rx_cell`).  A cell that opens is delivered, and if it was sealed
under the next key, that key comes into use (`lane_switch`).  A cell that does not open ends the
run if the run is established (`rx_end_run`), and is ignored before then. -/
def step {α : Type} (restart : Bool) (sent : List (Cell α)) (r : Rx α) (nx : Bool) (w : Option Nat) : Rx α :=
  if r.dead then r else
  match openItem restart sent r nx w with
  | some (sw, b) =>
    { key := if sw then r.key + 1 else r.key
      ctr := (if sw && restart then 0 else r.ctr) + 1
      pos := r.pos + 1
      established := true
      dead := false
      out := r.out ++ [b] }
  | none => if r.established then { r with dead := true } else r

/-- The receiver after a whole wire, given as a list of items, each paired with whether the next
key is held when it arrives. -/
def run {α : Type} (restart : Bool) (sent : List (Cell α)) (r : Rx α) : List (Bool × Option Nat) → Rx α
  | [] => r
  | (nx, w) :: ws => run restart sent (step restart sent r nx w) ws

/-! ## The sender under the guard's rule -/

/-- The key of the cell just before position `n` in `sent`, or `k0` if `n` is 0.  This is the key
the receiver should hold after `n` cells. -/
def keyBefore {α : Type} (k0 : Nat) (sent : List (Cell α)) (n : Nat) : Nat :=
  match n with
  | 0 => k0
  | n + 1 => match sent[n]? with
    | some cl => cl.key
    | none => 0

theorem sendFrom_length {α : Type} (restart : Bool) (k c : Nat) (es : List (Bool × α)) :
    (sendFrom restart k c es).length = es.length := by
  induction es generalizing k c with
  | nil => rfl
  | cons e es ih => obtain ⟨sw, b⟩ := e; simp [sendFrom, ih]

/-- Under the guard's rule, cell `n` has counter `c + n`. -/
theorem sendFrom_ctr {α : Type} (k c : Nat) (es : List (Bool × α)) :
    ∀ n (cl : Cell α), (sendFrom false k c es)[n]? = some cl → cl.ctr = c + n := by
  induction es generalizing k c with
  | nil => intro n cl h; simp [sendFrom] at h
  | cons e es ih =>
    obtain ⟨sw, b⟩ := e
    intro n cl h
    cases n with
    | zero => simp [sendFrom] at h; subst h; simp
    | succ n =>
      simp only [sendFrom, Bool.and_false, Bool.false_eq_true, ite_false, List.getElem?_cons_succ] at h
      have := ih _ _ n cl h; omega

/-- The key before position `n + 1` of `x :: l` is the key before position `n` of `l`, with the
first cell's key `x.key` in place of `k0`. -/
theorem keyBefore_cons_succ {α : Type} (k0 : Nat) (x : Cell α) (l : List (Cell α)) (n : Nat) :
    keyBefore k0 (x :: l) (n + 1) = keyBefore x.key l n := by
  cases n <;> rfl

/-- Under either rule, each cell's key is either the previous cell's key or one more than it,
where the key before the first cell is `k`. -/
theorem sendFrom_key {α : Type} (restart : Bool) (k c : Nat) (es : List (Bool × α)) :
    ∀ n (cl : Cell α), (sendFrom restart k c es)[n]? = some cl →
      let prev := keyBefore k (sendFrom restart k c es) n
      cl.key = prev ∨ cl.key = prev + 1 := by
  induction es generalizing k c with
  | nil => intro n cl h; simp [sendFrom] at h
  | cons e es ih =>
    obtain ⟨sw, b⟩ := e
    intro n cl h
    cases n with
    | zero =>
      simp [sendFrom] at h; subst h
      cases sw <;> simp [keyBefore]
    | succ n =>
      simp only [sendFrom, List.getElem?_cons_succ] at h
      simp only [sendFrom, keyBefore_cons_succ]
      exact ih _ _ n cl h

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

theorem inv_init {α : Type} (sent : List (Cell α)) : Inv sent (Rx.init : Rx α) :=
  ⟨rfl, rfl, by simp [Rx.init], by simp [Rx.init], by simp [Rx.init]⟩

/-- If a genuine item opens, it is exactly the next cell sent, and the receiver moves past it:
the cell's contents are `b`, and its key is the next key if `sw` and the key in use otherwise. -/
theorem open_is_next {α : Type} (es : List (Bool × α)) (r : Rx α) (hr : Inv (send false es) r)
    (nx : Bool) (w : Option Nat) (sw : Bool) (b : α)
    (h : openItem false (send false es) r nx w = some (sw, b)) :
    ∃ cl, (send false es)[r.pos]? = some cl ∧ cl.body = b ∧
      cl.key = (if sw then r.key + 1 else r.key) := by
  cases w with
  | none => simp [openItem] at h
  | some i =>
    simp only [openItem] at h
    cases hi : (send false es)[i]? with
    | none => rw [hi] at h; simp at h
    | some cl =>
      rw [hi] at h
      have hctr := sendFrom_ctr 0 0 es i cl hi
      simp only [Nat.zero_add] at hctr
      by_cases h1 : cl.key = r.key ∧ cl.ctr = r.ctr
      · simp only [h1, and_self, ite_true, Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        have : i = r.pos := by rw [← hctr, h1.2, hr.ctr_eq]
        subst this
        exact ⟨cl, hi, rfl, by simp [h1.1]⟩
      · simp only [h1, ite_false] at h
        by_cases h2 : nx = true ∧ cl.key = r.key + 1 ∧ cl.ctr = r.ctr
        · simp only [h2, and_self, Bool.false_eq_true, ite_false, ite_true, Option.some.injEq,
            Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          have : i = r.pos := by rw [← hctr, h2.2.2, hr.ctr_eq]
          subst this
          exact ⟨cl, hi, rfl, by simp [h2.2.1]⟩
        · simp only [Bool.false_eq_true, ite_false] at h
          rw [ite_eq_right_of_eq_false _ _ (eq_false h2)] at h
          simp at h

theorem take_succ_map {α : Type} (l : List (Cell α)) (n : Nat) (cl : Cell α) (h : l[n]? = some cl) :
    (l.take (n + 1)).map Cell.body = (l.take n).map Cell.body ++ [cl.body] := by
  rw [List.take_add_one, h]; simp

theorem inv_step {α : Type} (es : List (Bool × α)) (r : Rx α) (hr : Inv (send false es) r)
    (nx : Bool) (w : Option Nat) : Inv (send false es) (step false (send false es) r nx w) := by
  unfold step
  by_cases hd : r.dead = true
  · simp only [hd, ite_true]; exact hr
  · simp only [hd, Bool.false_eq_true, ite_false]
    cases ho : openItem false (send false es) r nx w with
    | none =>
      simp only
      split
      · exact ⟨hr.ctr_eq, hr.key_eq, hr.out_eq, hr.pos_le, hr.est⟩
      · exact hr
    | some p =>
      obtain ⟨sw, b⟩ := p
      obtain ⟨cl, hcl, hb, hk⟩ := open_is_next es r hr nx w sw b ho
      have hlt : r.pos < (send false es).length := by
        rcases Nat.lt_or_ge r.pos (send false es).length with h | h
        · exact h
        · rw [List.getElem?_eq_none h] at hcl; cases hcl
      refine ⟨?_, ?_, ?_, ?_, ?_⟩
      · simp [hr.ctr_eq]
      · simp only [keyBefore, hcl]; rw [hk]
      · simp only; rw [hr.out_eq, take_succ_map _ _ _ hcl, hb]
      · simp only; omega
      · simp

theorem inv_run {α : Type} (es : List (Bool × α)) (r : Rx α) (hr : Inv (send false es) r)
    (ws : List (Bool × Option Nat)) : Inv (send false es) (run false (send false es) r ws) := by
  induction ws generalizing r with
  | nil => exact hr
  | cons x ws ih => obtain ⟨nx, w⟩ := x; exact ih _ (inv_step es r hr nx w)

/-- **What is delivered was sent, in order, and once.**  For any sender, any wire and any timing
of the next key, the receiver's output is the contents of the first `n` cells sent, for some `n`
no larger than the number of cells sent. -/
theorem delivered_prefix {α : Type} (es : List (Bool × α)) (ws : List (Bool × Option Nat)) :
    ∃ n, n ≤ es.length ∧
      (run false (send false es) Rx.init ws).out = ((send false es).take n).map Cell.body := by
  have h := inv_run es Rx.init (inv_init _) ws
  refine ⟨_, ?_, h.out_eq⟩
  have := h.pos_le; rw [send, sendFrom_length] at this; exact this

/-- The cells carry the events' contents, in order. -/
theorem sendFrom_bodies {α : Type} (restart : Bool) (k c : Nat) (es : List (Bool × α)) :
    (sendFrom restart k c es).map Cell.body = es.map Prod.snd := by
  induction es generalizing k c with
  | nil => rfl
  | cons e es ih => obtain ⟨sw, b⟩ := e; simp [sendFrom, ih]

/-- `delivered_prefix` restated in terms of the sender's events: the receiver's output is a
prefix of what the sender was given to send. -/
theorem delivered_prefix_of_input {α : Type} (es : List (Bool × α)) (ws : List (Bool × Option Nat)) :
    ∃ n, (run false (send false es) Rx.init ws).out = (es.map Prod.snd).take n := by
  obtain ⟨n, _, h⟩ := delivered_prefix es ws
  refine ⟨n, ?_⟩
  rw [h, List.map_take, send, sendFrom_bodies]

/-- A dead receiver stays dead and delivers nothing more. -/
theorem dead_final {α : Type} (restart : Bool) (sent : List (Cell α)) (r : Rx α) (hd : r.dead = true)
    (ws : List (Bool × Option Nat)) : run restart sent r ws = r := by
  induction ws with
  | nil => rfl
  | cons x ws ih =>
    obtain ⟨nx, w⟩ := x
    simp only [run, step, hd, ite_true]; exact ih

/-- **Any deviation ends an established run.**  Once a cell has opened, any item other than
exactly the next cell sent kills the receiver.  Such an item may come from a drop, a repeat, a
reordering or a forgery, or be a cell under a key the receiver has not been given. -/
theorem deviation_ends_run {α : Type} (es : List (Bool × α)) (r : Rx α) (hr : Inv (send false es) r)
    (hest : r.established = true) (hd : r.dead = false) (nx : Bool) (w : Option Nat)
    (hw : w ≠ some r.pos) : (step false (send false es) r nx w).dead = true := by
  unfold step
  simp only [hd, Bool.false_eq_true, ite_false]
  cases ho : openItem false (send false es) r nx w with
  | none => simp [hest]
  | some p =>
    exfalso
    obtain ⟨sw, b⟩ := p
    cases w with
    | none => simp [openItem] at ho
    | some i =>
      apply hw
      simp only [openItem] at ho
      cases hi : (send false es)[i]? with
      | none => rw [hi] at ho; simp at ho
      | some cl =>
        rw [hi] at ho
        have hctr := sendFrom_ctr 0 0 es i cl hi
        simp only [Nat.zero_add] at hctr
        by_cases h1 : cl.key = r.key ∧ cl.ctr = r.ctr
        · rw [← hctr, h1.2, hr.ctr_eq]
        · simp only [h1, ite_false] at ho
          by_cases h2 : nx = true ∧ cl.key = r.key + 1 ∧ cl.ctr = r.ctr
          · rw [← hctr, h2.2.2, hr.ctr_eq]
          · simp only [Bool.false_eq_true, ite_false] at ho
            rw [ite_eq_right_of_eq_false _ _ (eq_false h2)] at ho; simp at ho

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
theorem faithful_wire_delivers_all {α : Type} (es : List (Bool × α)) :
    (run false (send false es) Rx.init (faithful es.length)).out = es.map Prod.snd := by
  -- by induction on how many cells have been delivered, through the invariant
  suffices h : ∀ m, m ≤ es.length →
      (run false (send false es) Rx.init ((List.range m).map fun i => (true, some i))).pos = m ∧
      (run false (send false es) Rx.init ((List.range m).map fun i => (true, some i))).dead = false by
    have hm := h es.length (Nat.le_refl _)
    have hi := inv_run es Rx.init (inv_init _) (faithful es.length)
    rw [hi.out_eq]
    unfold faithful at hm ⊢
    rw [hm.1]
    have hl : (send false es).length = es.length := by rw [send, sendFrom_length]
    rw [← hl, List.take_length, send, sendFrom_bodies]
  intro m
  induction m with
  | zero => intro _; exact ⟨rfl, rfl⟩
  | succ m ih =>
    intro hm
    obtain ⟨hp, hd⟩ := ih (by omega)
    rw [List.range_succ, List.map_append, run_append]
    generalize hr : run false (send false es) Rx.init ((List.range m).map fun i => (true, some i)) = r at hp hd
    have hinv : Inv (send false es) r := by rw [← hr]; exact inv_run es Rx.init (inv_init _) _
    have hlt : m < (send false es).length := by rw [send, sendFrom_length]; omega
    obtain ⟨cl, hcl⟩ : ∃ cl, (send false es)[m]? = some cl :=
      ⟨_, List.getElem?_eq_getElem hlt⟩
    have hctr := sendFrom_ctr 0 0 es m cl hcl
    simp only [Nat.zero_add] at hctr
    have hkey := sendFrom_key false 0 0 es m cl hcl
    have hkb : r.key = keyBefore 0 (send false es) m := by rw [← hp]; exact hinv.key_eq
    have hopen : openItem false (send false es) r true (some m) = some (decide (cl.key ≠ r.key), cl.body) := by
      simp only [openItem, hcl]
      have hc : cl.ctr = r.ctr := by rw [hctr, hinv.ctr_eq, hp]
      rcases hkey with hk | hk
      · have : cl.key = r.key := by rw [hkb]; exact hk
        simp [this, hc]
      · have : cl.key = r.key + 1 := by rw [hkb]; exact hk
        simp [this, hc]
    simp only [List.map_cons, List.map_nil, run, step, hd, Bool.false_eq_true, ite_false, hopen]
    refine ⟨?_, ?_⟩ <;> simp <;> omega

/-! ## Finding 8: a counter that restarts with each key -/

/-- Three cells: two under `K0`, then one sent after a key change.  The wire drops the second
cell, which is the last one before the change. -/
def droppedTailEvents : List (Bool × Nat) := [(false, 10), (false, 20), (true, 30)]
def droppedTailWire : List (Bool × Option Nat) := [(true, some 0), (true, some 2)]

/-- **Under the old rule the gap goes unnoticed**: the receiver delivers 10 and 30 without ending
the run, and 10, 30 is not a prefix of 10, 20, 30. -/
theorem restart_rule_deletes_silently :
    let r := run true (send true droppedTailEvents) Rx.init droppedTailWire
    r.out = [10, 30] ∧ r.dead = false ∧
    ∀ n, r.out ≠ (droppedTailEvents.map Prod.snd).take n := by
  refine ⟨by decide, by decide, ?_⟩
  intro n h
  have h1 : (run true (send true droppedTailEvents) Rx.init droppedTailWire).out = [10, 30] := by decide
  rw [h1] at h
  simp only [droppedTailEvents, List.map_cons, List.map_nil] at h
  match n, h with
  | 0, h => simp at h
  | 1, h => simp at h
  | 2, h => simp at h
  | n + 3, h => simp at h

/-- **Under the guard's rule the same wire ends the run**, after only 10 has been delivered. -/
theorem position_rule_catches_it :
    let r := run false (send false droppedTailEvents) Rx.init droppedTailWire
    r.out = [10] ∧ r.dead = true := by decide

end CdsLink.Guard.Tunnel
