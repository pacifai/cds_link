/-!
# The key hand-over (PROTOCOL-guard.md 4.3, 5.4; `fw.c` `prepare_era`, `on_ctrl`, `era_boundary`)

The model covers one direction, between the firmware `S` of the sending guard and the firmware
`R` of the receiving guard.  Each key is named by its number: the 8 bytes (`era + 1`) that
`prepare_era` puts before the CT, and that `READY` echoes back.  There are two queues.  Both
deliver in order and lose nothing within a run, since a lost cell ends the run (`Tunnel`):

* the queue towards `R`, in the cell stream, carries `ct id` (a CT carrying key `id`) and
  `sw id` (the first cell under key `id`, which tells the receive lane to move to its next key);
* the queue towards `S` carries `READY id`.

The steps follow `fw.c` and `datapath.c`:

* `offer` (`prepare_era`, when a run becomes keyed and at each era boundary): `S` makes a new
  key, numbered above every earlier one, puts it in its transmit lane's next slot, and sends its
  CT.  The new key may replace a pending key that is not yet confirmed, but never a confirmed
  one.  The C offers only when it holds the peer's EK and the control queue accepts the CT; the
  model may offer at any time.
* `recvCt` (`on_ctrl`, `CTRL_CT`): `R` decapsulates the CT, writes the key into its receive
  lane's next slot (overwriting any key there), and sends `READY`.
* `recvReady` (`on_ctrl`, `CTRL_READY`): a `READY` for the pending key confirms it, and a
  `READY` for any other key is ignored.
* `switch` (`era_boundary`): at an era boundary, a confirmed key becomes the transmit key
  (`SLOT_ARM`: `csr_slot_arm`, `dp_tx_switch`).
* `recvSw` (`dp_rx_cell`, `lane_switch`): the first cell under the new key reaches `R`, and
  `R`'s receive lane moves to its next key.

Left out: a CT that `schedule_on_peer_ct` refuses, and a `READY` that the control queue cannot
accept.  Either one leaves its key unconfirmed, since only a `READY` confirms a key.

Results:

* `switch_only_to_held_key`: when `S` switches to a key, `R`'s next slot holds exactly that key.
* `first_cell_finds_its_key`: when the first cell under a new key reaches `R`, `R`'s next slot
  holds that key, so the receive lane starts using the key the cell was sealed under.
* `lanes_agree`: whenever no such cell is in flight, both lanes use the same key.
* `armed_nodup`: `K0` and the keys `S` switches to are pairwise distinct, so no key is armed
  twice.

Results about the datapath (`dp_tx_cell`, `key_cells_max`):

* `cells_since_arm_le`: in whatever order firmware acts, a lane seals at most `key_cells_max`
  cells after each arming.
* `cells_per_key_le`: so a lane seals at most that many cells under any one key, provided no key
  is armed twice.  `rearm_exceeds` shows that this proviso is needed.
* `handover_cells_per_key_le`: the hand-over and the datapath together.  A lane armed with the
  hand-over's keys seals at most `key_cells_max` cells under each of them.

`fw_datapath_config` sets `key_cells_max` to `(1 + grace_eras) · era_cells`, the figure that
`Params.grace_fits_usage_limit` checks.  With no grace eras (`GRACE_ERAS_GEN7`) that is exactly
one era of cells.  `era_boundary` counts each era from the firmware pass that notices the
boundary.  So if firmware notices a boundary late, the datapath wipes the key and the run ends
(`ALARM_KEY_EXHAUSTED`).  The bound still holds, at the cost of the run.
-/

namespace CdsLink.Guard.KeySwitch

inductive Msg where
  | ct : Nat → Msg
  | sw : Nat → Msg
  deriving DecidableEq, Repr

def Msg.id : Msg → Nat
  | .ct i => i
  | .sw i => i

def Msg.isCt : Msg → Bool
  | .ct _ => true
  | .sw _ => false

structure St where
  nextId : Nat                    -- every key number given out so far is below this
  pend   : Option (Nat × Bool)    -- `S`'s next key and whether it is confirmed
  sCur   : Nat                    -- the key `S`'s transmit lane uses
  rCur   : Nat                    -- the key `R`'s receive lane uses
  rNext  : Option Nat             -- the next slot of `R`'s receive lane
  toR    : List Msg               -- messages in flight to `R`, oldest first
  toS    : List Nat               -- `READY`s in flight to `S`, oldest first
  armed  : List Nat               -- ghost: keys `S`'s transmit lane has armed, oldest first

/-- The state at the start of a run: both lanes use `K0` (number 0), and nothing is pending.
`derive_run` gives the receive lane its `K0`, and `become_keyed` arms the transmit lane's. -/
def init : St :=
  { nextId := 1, pend := none, sCur := 0, rCur := 0, rNext := none, toR := [], toS := [],
    armed := [0] }

inductive Step : St → St → Prop
  | offer (s : St) (h : ∀ id, s.pend ≠ some (id, true)) :
      Step s { s with nextId := s.nextId + 1, pend := some (s.nextId, false), toR := s.toR ++ [.ct s.nextId] }
  | recvCt (s : St) (id : Nat) (rest : List Msg) (h : s.toR = .ct id :: rest) :
      Step s { s with rNext := some id, toS := s.toS ++ [id], toR := rest }
  | recvReady (s : St) (r : Nat) (rest : List Nat) (h : s.toS = r :: rest) :
      Step s { s with toS := rest,
                      pend := match s.pend with
                        | some (id, b) => if id = r then some (id, true) else some (id, b)
                        | none => none }
  | switch (s : St) (id : Nat) (h : s.pend = some (id, true)) :
      Step s { s with sCur := id, pend := none, toR := s.toR ++ [.sw id], armed := s.armed ++ [id] }
  | recvSw (s : St) (id : Nat) (rest : List Msg) (h : s.toR = .sw id :: rest) :
      Step s { s with rCur := id, rNext := none, toR := rest }

inductive Reach : St → Prop
  | init : Reach init
  | step {s s'} : Reach s → Step s s' → Reach s'

/-- The invariant. -/
structure Inv (s : St) : Prop where
  /-- Every key number in flight or pending has been given out. -/
  fresh_toR  : ∀ m ∈ s.toR, m.id < s.nextId
  fresh_toS  : ∀ r ∈ s.toS, r < s.nextId
  fresh_pend : ∀ id b, s.pend = some (id, b) → id < s.nextId
  /-- Only the head of the queue to `R` can be a switch: everything behind it is a CT. -/
  shape      : ∀ m ∈ s.toR.drop 1, m.isCt = true
  /-- If the head of the queue to `R` is a switch to key `id`, then `R`'s next slot holds `id`,
  and `id` is the key `S` now uses. -/
  sw_head    : ∀ id rest, s.toR = .sw id :: rest → s.rNext = some id ∧ s.sCur = id
  /-- With no switch at the head, the two lanes use the same key. -/
  no_sw      : (∀ id rest, s.toR ≠ .sw id :: rest) → s.sCur = s.rCur
  /-- An unconfirmed pending key is in one of two places.  Either its CT is still last in the
  queue to `R`, behind messages for older keys only, and no `READY` for it is in flight; or the
  key has reached `R`'s next slot and nothing is in flight to `R`. -/
  pend_false : ∀ id, s.pend = some (id, false) →
                 (∃ pre, s.toR = pre ++ [.ct id] ∧ (∀ m ∈ pre, m.id < id) ∧ id ∉ s.toS) ∨
                 (s.toR = [] ∧ s.rNext = some id)
  /-- A confirmed key is in `R`'s next slot, and nothing is in flight to `R`. -/
  pend_true  : ∀ id, s.pend = some (id, true) → s.toR = [] ∧ s.rNext = some id
  /-- Every key armed so far has been given out, and is older than any pending key. -/
  armed_lt   : ∀ a ∈ s.armed, a < s.nextId
  armed_pend : ∀ id b, s.pend = some (id, b) → ∀ a ∈ s.armed, a < id
  /-- No key has been armed twice. -/
  armed_nd   : s.armed.Nodup

theorem inv_init : Inv init := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp [init]

theorem mem_drop_one_of_tail {m : Msg} {x : Msg} {rest : List Msg} (h : m ∈ rest.drop 1) :
    m ∈ (x :: rest).drop 1 := by
  simp only [List.drop_one, List.tail_cons]
  exact List.mem_of_mem_tail (by simpa [List.drop_one] using h)

theorem inv_step {s s' : St} (hs : Inv s) (h : Step s s') : Inv s' := by
  cases h with
  | offer h =>
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, hs.armed_nd⟩ <;> dsimp only
    · intro m hm
      simp only [List.mem_append, List.mem_singleton] at hm
      rcases hm with hm | rfl
      · have := hs.fresh_toR m hm; omega
      · simp [Msg.id]
    · intro r hr; have := hs.fresh_toS r hr; omega
    · intro id b hp; simp at hp; omega
    · intro m hm
      cases ht : s.toR with
      | nil => rw [ht] at hm; simp at hm
      | cons x xs =>
        rw [ht] at hm
        simp only [List.cons_append, List.drop_one, List.tail_cons, List.mem_append,
          List.mem_singleton] at hm
        rcases hm with hm | rfl
        · exact hs.shape m (by rw [ht]; simpa [List.drop_one] using hm)
        · rfl
    · intro id rest hr
      cases ht : s.toR with
      | nil => rw [ht] at hr; simp at hr
      | cons x xs =>
        rw [ht] at hr
        simp only [List.cons_append, List.cons.injEq] at hr
        exact hs.sw_head id xs (by rw [ht, hr.1])
    · intro hn
      apply hs.no_sw
      intro id rest hr
      apply hn id (rest ++ [.ct s.nextId])
      simp [hr]
    · intro id hp
      simp only [Option.some.injEq, Prod.mk.injEq, and_true] at hp
      subst hp
      left
      refine ⟨s.toR, rfl, fun m hm => hs.fresh_toR m hm, fun hm => ?_⟩
      have := hs.fresh_toS _ hm; omega
    · intro id hp; simp at hp
    · intro a ha; have := hs.armed_lt a ha; omega
    · intro id b hp a ha
      simp only [Option.some.injEq, Prod.mk.injEq] at hp
      rw [← hp.1]
      exact hs.armed_lt a ha
  | recvCt c rest h =>
    have hshape_rest : ∀ m ∈ rest, m.isCt = true := by
      intro m hm; apply hs.shape; rw [h]; simpa [List.drop_one] using hm
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, hs.armed_lt, hs.armed_pend, hs.armed_nd⟩ <;> dsimp only
    · intro m hm; exact hs.fresh_toR m (by rw [h]; exact List.mem_cons_of_mem _ hm)
    · intro r hr
      simp only [List.mem_append, List.mem_singleton] at hr
      rcases hr with hr | rfl
      · exact hs.fresh_toS r hr
      · have := hs.fresh_toR (.ct r) (by rw [h]; simp); simpa [Msg.id] using this
    · exact hs.fresh_pend
    · intro m hm
      apply hshape_rest
      simp only [List.drop_one] at hm
      exact List.mem_of_mem_tail hm
    · intro id rest' hr
      have := hshape_rest (.sw id) (by rw [hr]; simp)
      simp [Msg.isCt] at this
    · intro _
      exact hs.no_sw (fun id rest' hr => by rw [h] at hr; simp at hr)
    · intro id hp
      rcases hs.pend_false id hp with ⟨pre, hpre, hlt, hnot⟩ | ⟨hnil, _⟩
      · cases pre with
        | nil =>
          simp only [List.nil_append] at hpre
          rw [h] at hpre
          simp only [List.cons.injEq, Msg.ct.injEq] at hpre
          obtain ⟨rfl, rfl⟩ := hpre
          right; exact ⟨rfl, rfl⟩
        | cons p0 pre' =>
          rw [h] at hpre
          simp only [List.cons_append, List.cons.injEq] at hpre
          obtain ⟨hp0, hrest⟩ := hpre
          have hc : c < id := by have := hlt p0 (by simp); rw [← hp0] at this; simpa [Msg.id] using this
          left
          refine ⟨pre', hrest, fun m hm => hlt m (List.mem_cons_of_mem _ hm), ?_⟩
          simp only [List.mem_append, List.mem_singleton, not_or]
          exact ⟨hnot, by omega⟩
      · rw [h] at hnil; simp at hnil
    · intro id hp
      have := (hs.pend_true id hp).1; rw [h] at this; simp at this
  | recvReady r rest h =>
    refine ⟨hs.fresh_toR, ?_, ?_, hs.shape, hs.sw_head, hs.no_sw, ?_, ?_, hs.armed_lt, ?_,
      hs.armed_nd⟩ <;> dsimp only
    · intro x hx; exact hs.fresh_toS x (by rw [h]; exact List.mem_cons_of_mem _ hx)
    · intro id b hp
      cases hq : s.pend with
      | none => rw [hq] at hp; simp at hp
      | some q =>
        obtain ⟨i, bb⟩ := q
        rw [hq] at hp
        simp only at hp
        have := hs.fresh_pend i bb hq
        split at hp <;> (simp at hp; omega)
    · intro id hp
      cases hq : s.pend with
      | none => rw [hq] at hp; simp at hp
      | some q =>
        obtain ⟨i, bb⟩ := q
        rw [hq] at hp
        simp only at hp
        split at hp
        · simp at hp
        · simp only [Option.some.injEq, Prod.mk.injEq] at hp
          obtain ⟨rfl, rfl⟩ := hp
          rcases hs.pend_false i hq with ⟨pre, hpre, hlt, hnot⟩ | hc
          · left
            exact ⟨pre, hpre, hlt, fun hm => hnot (by rw [h]; exact List.mem_cons_of_mem _ hm)⟩
          · right; exact hc
    · intro id hp
      cases hq : s.pend with
      | none => rw [hq] at hp; simp at hp
      | some q =>
        obtain ⟨i, bb⟩ := q
        rw [hq] at hp
        simp only at hp
        split at hp
        · rename_i hir
          simp only [Option.some.injEq, Prod.mk.injEq, and_true] at hp
          subst hp
          cases bb with
          | true => exact hs.pend_true i hq
          | false =>
            rcases hs.pend_false i hq with ⟨_, _, _, hnot⟩ | hc
            · exact absurd (by rw [h, hir]; simp) hnot
            · exact hc
        · simp only [Option.some.injEq, Prod.mk.injEq] at hp
          obtain ⟨rfl, rfl⟩ := hp
          exact hs.pend_true i hq
    · intro id b hp a ha
      cases hq : s.pend with
      | none => rw [hq] at hp; simp at hp
      | some q =>
        obtain ⟨i, bb⟩ := q
        rw [hq] at hp
        simp only at hp
        have := hs.armed_pend i bb hq a ha
        split at hp <;> (simp at hp; omega)
  | switch id h =>
    obtain ⟨hnil, hnext⟩ := hs.pend_true id h
    have hid := hs.fresh_pend id true h
    refine ⟨?_, hs.fresh_toS, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> dsimp only
    · intro m hm; rw [hnil] at hm; simp at hm; subst hm; simpa [Msg.id] using hid
    · intro i b hp; simp at hp
    · intro m hm; rw [hnil] at hm; simp at hm
    · intro i rest hr; rw [hnil] at hr; simp at hr; obtain ⟨rfl, -⟩ := hr; exact ⟨hnext, rfl⟩
    · intro hn; exfalso; exact hn id [] (by rw [hnil]; rfl)
    · intro i hp; simp at hp
    · intro i hp; simp at hp
    · intro a ha
      simp only [List.mem_append, List.mem_singleton] at ha
      rcases ha with ha | rfl
      · exact hs.armed_lt a ha
      · exact hid
    · intro i b hp; simp at hp
    · refine List.nodup_append.mpr ⟨hs.armed_nd, by simp, ?_⟩
      intro a ha b hb
      simp only [List.mem_singleton] at hb
      have := hs.armed_pend id true h a ha
      omega
  | recvSw id rest h =>
    have hshape_rest : ∀ m ∈ rest, m.isCt = true := by
      intro m hm; apply hs.shape; rw [h]; simpa [List.drop_one] using hm
    obtain ⟨_, hscur⟩ := hs.sw_head id rest h
    refine ⟨?_, hs.fresh_toS, hs.fresh_pend, ?_, ?_, ?_, ?_, ?_, hs.armed_lt, hs.armed_pend,
      hs.armed_nd⟩ <;> dsimp only
    · intro m hm; exact hs.fresh_toR m (by rw [h]; exact List.mem_cons_of_mem _ hm)
    · intro m hm
      apply hshape_rest
      simp only [List.drop_one] at hm
      exact List.mem_of_mem_tail hm
    · intro i rest' hr
      have := hshape_rest (.sw i) (by rw [hr]; simp)
      simp [Msg.isCt] at this
    · intro _; exact hscur
    · intro i hp
      rcases hs.pend_false i hp with ⟨pre, hpre, hlt, hnot⟩ | ⟨hnil, _⟩
      · cases pre with
        | nil => rw [h] at hpre; simp at hpre
        | cons p0 pre' =>
          rw [h] at hpre
          simp only [List.cons_append, List.cons.injEq] at hpre
          left
          exact ⟨pre', hpre.2, fun m hm => hlt m (List.mem_cons_of_mem _ hm), hnot⟩
      · rw [h] at hnil; simp at hnil
    · intro i hp
      have := (hs.pend_true i hp).1; rw [h] at this; simp at this

theorem inv_reach {s : St} (h : Reach s) : Inv s := by
  induction h with
  | init => exact inv_init
  | step _ hst ih => exact inv_step ih hst

/-- **The sender switches only to a key the receiver holds**: a confirmed key is in the
receiver's next slot, and nothing is in flight that could replace it. -/
theorem switch_only_to_held_key {s : St} (h : Reach s) (id : Nat) (hp : s.pend = some (id, true)) :
    s.rNext = some id ∧ s.toR = [] :=
  let ⟨h1, h2⟩ := (inv_reach h).pend_true id hp
  ⟨h2, h1⟩

/-- **The first cell under a new key finds that key waiting**: when that cell is the next to
reach the receiver, the receiver's next slot holds its key, which is the key the sender is
sealing under. -/
theorem first_cell_finds_its_key {s : St} (h : Reach s) (id : Nat) (rest : List Msg)
    (hr : s.toR = .sw id :: rest) : s.rNext = some id ∧ s.sCur = id :=
  (inv_reach h).sw_head id rest hr

/-- **The two lanes agree** whenever no first cell under a new key is in flight. -/
theorem lanes_agree {s : St} (h : Reach s) (hn : ∀ id rest, s.toR ≠ .sw id :: rest) : s.sCur = s.rCur :=
  (inv_reach h).no_sw hn

/-- **No key is armed twice**: `K0` and each key that `S` then switches to are all distinct.
This is because each new key is numbered above every earlier one, and a key is armed only once
it is confirmed, after which it is cleared from `pend`. -/
theorem armed_nodup {s : St} (h : Reach s) : s.armed.Nodup :=
  (inv_reach h).armed_nd

/-! ## The datapath's own limit on one key (`dp_tx_cell`, `key_cells_max`)

The transmit lane counts the cells it has sealed since its key was armed, and wipes the key once
the count reaches `key_cells_max`.  That bounds the cells *per arming*.  It bounds the cells
*per key* only if no key is armed twice, because a key armed again starts a fresh count
(`rearm_exceeds`).  The lane below records, as ghost state, which key each arming installed and
which key sealed each cell.  That lets the per-key bound be stated and proved
(`cells_per_key_le`), and `armed_nodup` above shows that the hand-over arms each key only once. -/

/-- A transmit lane, over one run.  `key` and `count` are the datapath's state; `armed` and
`cells` are ghost history. -/
structure Lane where
  key   : Option Nat   -- the armed key, if any
  count : Nat          -- cells sealed since that key was armed (`lane->counter`)
  armed : List Nat     -- every key armed so far, oldest first
  cells : List Nat     -- the key of every cell sealed so far, oldest first

/-- The lane at the start of a run, before `become_keyed`: no key, and nothing sealed. -/
def Lane.init : Lane := { key := none, count := 0, armed := [], cells := [] }

inductive LaneStep (max : Nat) : Lane → Lane → Prop
  /-- Firmware arms key `k` (`SLOT_ARM`), at any time, and the count restarts (`lane_switch`
  zeroes `lane->counter`). -/
  | arm (l : Lane) (k : Nat) :
      LaneStep max l { l with key := some k, count := 0, armed := l.armed ++ [k] }
  /-- A key at its limit is wiped before the next cell, regardless of when, or whether, firmware
  next acts (`dp_tx_cell`: `lane_reset`, `ALARM_KEY_EXHAUSTED`). -/
  | wipe (l : Lane) (h : max ≤ l.count) : LaneStep max l { l with key := none }
  /-- A cell is sealed only under an armed key whose count is below the limit. -/
  | sealCell (l : Lane) (k : Nat) (hk : l.key = some k) (h : l.count < max) :
      LaneStep max l { l with count := l.count + 1, cells := l.cells ++ [k] }

inductive LaneReach (max : Nat) : Lane → Prop
  | init : LaneReach max Lane.init
  | step {l l'} : LaneReach max l → LaneStep max l l' → LaneReach max l'

/-- The lane's invariant.  The last two fields need the keys armed so far to be distinct. -/
structure LaneInv (max : Nat) (l : Lane) : Prop where
  /-- The count since arming never exceeds the limit. -/
  count_le  : l.count ≤ max
  /-- The key in use was armed. -/
  key_armed : ∀ k, l.key = some k → k ∈ l.armed
  /-- A key that was never armed has sealed no cells. -/
  unarmed   : ∀ j, j ∉ l.armed → l.cells.count j = 0
  /-- With distinct keys, the count since arming equals the number of cells the current key has
  sealed. -/
  current   : l.armed.Nodup → ∀ k, l.key = some k → l.cells.count k = l.count
  /-- With distinct keys, no key has sealed more than `max` cells. -/
  bounded   : l.armed.Nodup → ∀ j, l.cells.count j ≤ max

theorem laneInv_init (max : Nat) : LaneInv max Lane.init := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> simp [Lane.init]

theorem laneInv_step {max : Nat} {l l' : Lane} (hl : LaneInv max l) (h : LaneStep max l l') :
    LaneInv max l' := by
  cases h with
  | arm k =>
    refine ⟨Nat.zero_le _, ?_, ?_, ?_, ?_⟩ <;> dsimp only
    · intro k' hk'
      simp only [Option.some.injEq] at hk'
      subst hk'
      simp
    · intro j hj
      exact hl.unarmed j (fun hm => hj (List.mem_append_left _ hm))
    · intro hnd k' hk'
      simp only [Option.some.injEq] at hk'
      subst hk'
      have hnew : k ∉ l.armed := by
        intro hm
        have := (List.nodup_append.mp hnd).2.2 k hm k (by simp)
        exact this rfl
      exact hl.unarmed k hnew
    · intro hnd
      exact hl.bounded (List.nodup_append.mp hnd).1
  | wipe hmax =>
    refine ⟨hl.count_le, ?_, hl.unarmed, ?_, hl.bounded⟩ <;> dsimp only
    · intro k hk; simp at hk
    · intro _ k hk; simp at hk
  | sealCell k hk hlt =>
    have hka := hl.key_armed k hk
    refine ⟨show l.count + 1 ≤ max by omega, hl.key_armed, ?_, ?_, ?_⟩ <;> dsimp only
    · intro j hj
      have hjk : j ≠ k := fun he => hj (he ▸ hka)
      simp [List.count_append, hl.unarmed j hj, Ne.symm hjk]
    · intro hnd k' hk'
      rw [hk'] at hk
      simp only [Option.some.injEq] at hk
      subst hk
      simp [List.count_append, hl.current hnd k' hk']
    · intro hnd j
      by_cases hjk : j = k
      · subst hjk
        have := hl.current hnd j hk
        simp [List.count_append]
        omega
      · simp [List.count_append, Ne.symm hjk, hl.bounded hnd j]

theorem laneInv_reach {max : Nat} {l : Lane} (h : LaneReach max l) : LaneInv max l := by
  induction h with
  | init => exact laneInv_init max
  | step _ hst ih => exact laneInv_step ih hst

/-- **At most `max` cells per arming**, in any order of firmware actions: the number of cells
sealed since the last `arm` never exceeds `max`.  This is all the datapath guarantees on its
own. -/
theorem cells_since_arm_le {max : Nat} {l : Lane} (h : LaneReach max l) : l.count ≤ max :=
  (laneInv_reach h).count_le

/-- **No key seals more than `max` cells**, in any order of firmware actions, provided the keys
armed are pairwise distinct. -/
theorem cells_per_key_le {max : Nat} {l : Lane} (h : LaneReach max l) (hfresh : l.armed.Nodup)
    (k : Nat) : l.cells.count k ≤ max :=
  (laneInv_reach h).bounded hfresh k

/-- **The distinctness is needed**: with `max = 2`, arming key 0 twice lets it seal four
cells, two after each arming. -/
theorem rearm_exceeds : ∃ l, LaneReach 2 l ∧ l.armed = [0, 0] ∧ l.cells.count 0 = 4 := by
  have h1 := LaneReach.step (LaneReach.init (max := 2)) (LaneStep.arm _ 0)
  have h2 := LaneReach.step h1 (LaneStep.sealCell _ 0 rfl (by decide))
  have h3 := LaneReach.step h2 (LaneStep.sealCell _ 0 rfl (by decide))
  have h4 := LaneReach.step h3 (LaneStep.arm _ 0)
  have h5 := LaneReach.step h4 (LaneStep.sealCell _ 0 rfl (by decide))
  have h6 := LaneReach.step h5 (LaneStep.sealCell _ 0 rfl (by decide))
  exact ⟨_, h6, rfl, rfl⟩

/-- **The hand-over's keys stay within the limit**: if the transmit lane is armed with exactly
the keys `S` switches to in a reachable hand-over state (`K0`, then each `switch`), no key seals
more than `max` cells. -/
theorem handover_cells_per_key_le {s : St} (hs : Reach s) {max : Nat} {l : Lane}
    (hl : LaneReach max l) (harm : l.armed = s.armed) (k : Nat) : l.cells.count k ≤ max :=
  cells_per_key_le hl (harm ▸ armed_nodup hs) k

end CdsLink.Guard.KeySwitch
