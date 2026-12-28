/-!
# The key hand-over (PROTOCOL-guard.md 4.3, 5.4; `fw.c` `prepare_era`, `on_ctrl`, `era_boundary`)

The model covers one direction, between the firmware `S` of the sending guard and the firmware
`R` of the receiving guard.  A key is named by its number: the 8 bytes (`era + 1`) that
`prepare_era` puts before the CT and `READY` echoes back.  Two queues deliver in order and lose
nothing within a run, since a lost cell ends the run (`Tunnel`):

* toward `R`, in the cell stream: `ct id` (a CT carrying key `id`) and `sw id` (the first cell
  under key `id`, which tells the receive lane to move to its next key);
* toward `S`: `READY id`.

The steps follow `fw.c` and `datapath.c`:

* `offer` (`prepare_era`, when a run becomes keyed and at each era boundary): `S` makes a new
  key, numbered above every earlier one, puts it in its transmit lane's next slot, and sends the
  key's CT.  The new key may replace an unconfirmed pending key, but never a confirmed one.  The
  C offers only when it holds the peer's EK and the control queue accepts the CT; the model may
  offer whenever no confirmed key is pending.
* `recvCt` (`on_ctrl`, `CTRL_CT`): `R` decapsulates the CT, writes the key into its receive
  lane's next slot (overwriting any key there), and sends `READY`.
* `recvReady` (`on_ctrl`, `CTRL_READY`): a `READY` for the pending key confirms it; any other
  `READY` is ignored.
* `switch` (`era_boundary`): at an era boundary, a confirmed key becomes the transmit key
  (`SLOT_ARM`: `csr_slot_arm`, `dp_tx_switch`).
* `recvSw` (`dp_rx_cell`, `lane_switch`): the first cell under the new key reaches `R`, and
  `R`'s receive lane moves to its next key.

Left out: a CT that `schedule_on_peer_ct` refuses, and a `READY` that the control queue cannot
accept.  Either one leaves its key unconfirmed, since only a `READY` confirms a key.

Main results on the hand-over, most important first:

* `switch_only_to_held_key`: when `S` switches to a key, `R`'s next slot holds that key.
* `first_cell_finds_its_key`: the first cell under a new key finds that key in `R`'s next slot.
* `lanes_agree`: whenever no such cell is in flight, both lanes use the same key.
* `armed_nodup`: no key is armed twice.

Results on the datapath (`dp_tx_cell`, `key_cells_max`):

* `cells_since_arm_le`: a lane seals at most `key_cells_max` cells after each arming.
* `cells_per_key_le`: so it seals at most that many under any one key, provided no key is armed
  twice; `rearm_exceeds` shows that the proviso is needed.
* `handover_cells_per_key_le`: a lane armed with the hand-over's keys seals at most
  `key_cells_max` cells under each of them.

`fw_datapath_config` sets `key_cells_max` to `(1 + grace_eras) · era_cells`, the figure that
`Params.grace_fits_usage_limit` checks.  With no grace eras (`GRACE_ERAS_GEN7`) that is exactly
one era of cells.  `era_boundary` starts each era when firmware notices the boundary.  So if a
firmware pass is late, the datapath wipes the key and ends the run (`ALARM_KEY_EXHAUSTED`): the
bound still holds, at the cost of the run.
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
  armed  : List Nat               -- ghost (proof only): keys `S`'s lane has armed, oldest first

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

/-! ## Supporting lemmas -/

/-- The invariant holds at the start of a run. -/
theorem inv_init : Inv init := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp [init]

/-- No step of the hand-over breaks the invariant. -/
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
      | nil => simp [ht] at hm
      | cons x xs =>
        simp only [ht, List.cons_append, List.drop_one, List.tail_cons, List.mem_append,
          List.mem_singleton] at hm
        rcases hm with hm | rfl
        · exact hs.shape m (by simpa [ht] using hm)
        · rfl
    · intro id rest hr
      cases ht : s.toR with
      | nil => simp [ht] at hr
      | cons x xs =>
        simp only [ht, List.cons_append, List.cons.injEq] at hr
        exact hs.sw_head id xs (by rw [ht, hr.1])
    · exact fun hn => hs.no_sw fun id rest hr => hn id (rest ++ [.ct s.nextId]) (by simp [hr])
    · intro id hp
      simp only [Option.some.injEq, Prod.mk.injEq, and_true] at hp
      subst hp
      exact .inl ⟨s.toR, rfl, hs.fresh_toR, fun hm => Nat.lt_irrefl _ (hs.fresh_toS _ hm)⟩
    · intro id hp; simp at hp
    · intro a ha; have := hs.armed_lt a ha; omega
    · intro id b hp a ha
      simp only [Option.some.injEq, Prod.mk.injEq] at hp
      exact hp.1 ▸ hs.armed_lt a ha
  | recvCt c rest h =>
    have hshape_rest : ∀ m ∈ rest, m.isCt = true := fun m hm =>
      hs.shape m (by simpa [h] using hm)
    refine ⟨?_, ?_, hs.fresh_pend, ?_, ?_, ?_, ?_, ?_, hs.armed_lt, hs.armed_pend, hs.armed_nd⟩
      <;> dsimp only
    · exact fun m hm => hs.fresh_toR m (by simp [h, hm])
    · intro r hr
      simp only [List.mem_append, List.mem_singleton] at hr
      rcases hr with hr | rfl
      · exact hs.fresh_toS r hr
      · exact hs.fresh_toR (.ct r) (by simp [h])
    · exact fun m hm => hshape_rest m (List.mem_of_mem_drop hm)
    · intro id rest' hr
      simpa [Msg.isCt] using hshape_rest (.sw id) (by simp [hr])
    · exact fun _ => hs.no_sw fun id rest' hr => by simp [h] at hr
    · intro id hp
      rcases hs.pend_false id hp with ⟨pre, hpre, hlt, hnot⟩ | ⟨hnil, _⟩
      · cases pre with
        | nil =>
          simp only [h, List.nil_append, List.cons.injEq, Msg.ct.injEq] at hpre
          obtain ⟨rfl, rfl⟩ := hpre
          exact .inr ⟨rfl, rfl⟩
        | cons p0 pre' =>
          simp only [h, List.cons_append, List.cons.injEq] at hpre
          have hc : c < id := by simpa [← hpre.1, Msg.id] using hlt p0 (by simp)
          refine .inl ⟨pre', hpre.2, fun m hm => hlt m (List.mem_cons_of_mem _ hm), ?_⟩
          simp only [List.mem_append, List.mem_singleton, not_or]
          exact ⟨hnot, by omega⟩
      · simp [h] at hnil
    · intro id hp
      have := (hs.pend_true id hp).1; simp [h] at this
  | recvReady r rest h =>
    refine ⟨hs.fresh_toR, ?_, ?_, hs.shape, hs.sw_head, hs.no_sw, ?_, ?_, hs.armed_lt, ?_,
      hs.armed_nd⟩ <;> dsimp only
    · exact fun x hx => hs.fresh_toS x (by simp [h, hx])
    · intro id b hp
      cases hq : s.pend with
      | none => simp [hq] at hp
      | some q =>
        have := hs.fresh_pend q.1 q.2 hq
        simp only [hq] at hp
        split at hp <;> (simp only [Option.some.injEq, Prod.mk.injEq, Bool.true_eq] at hp; omega)
    · intro id hp
      cases hq : s.pend with
      | none => simp [hq] at hp
      | some q =>
        obtain ⟨i, bb⟩ := q
        simp only [hq] at hp
        split at hp
        · simp at hp
        · simp only [Option.some.injEq, Prod.mk.injEq] at hp
          obtain ⟨rfl, rfl⟩ := hp
          rcases hs.pend_false i hq with ⟨pre, hpre, hlt, hnot⟩ | hc
          · exact .inl ⟨pre, hpre, hlt, fun hm => hnot (by simp [h, hm])⟩
          · exact .inr hc
    · intro id hp
      cases hq : s.pend with
      | none => simp [hq] at hp
      | some q =>
        obtain ⟨i, bb⟩ := q
        simp only [hq] at hp
        split at hp
        · rename_i hir
          simp only [Option.some.injEq, Prod.mk.injEq, and_true] at hp
          subst hp
          cases bb with
          | true => exact hs.pend_true i hq
          | false =>
            rcases hs.pend_false i hq with ⟨_, _, _, hnot⟩ | hc
            · exact absurd (by simp [h, hir]) hnot
            · exact hc
        · simp only [Option.some.injEq, Prod.mk.injEq] at hp
          obtain ⟨rfl, rfl⟩ := hp
          exact hs.pend_true i hq
    · intro id b hp a ha
      cases hq : s.pend with
      | none => simp [hq] at hp
      | some q =>
        have := hs.armed_pend q.1 q.2 hq a ha
        simp only [hq] at hp
        split at hp <;> (simp only [Option.some.injEq, Prod.mk.injEq, Bool.true_eq] at hp; omega)
  | switch id h =>
    obtain ⟨hnil, hnext⟩ := hs.pend_true id h
    have hid := hs.fresh_pend id true h
    refine ⟨?_, hs.fresh_toS, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> dsimp only
    · simpa [hnil, Msg.id] using hid
    · simp
    · simp [hnil]
    · intro i rest hr; simp [hnil] at hr; obtain ⟨rfl, -⟩ := hr; exact ⟨hnext, rfl⟩
    · exact fun hn => absurd (by simp [hnil]) (hn id [])
    · simp
    · simp
    · simp only [List.mem_append, List.mem_singleton]
      rintro a (ha | rfl)
      · exact hs.armed_lt a ha
      · exact hid
    · simp
    · refine List.nodup_append.mpr ⟨hs.armed_nd, by simp, ?_⟩
      intro a ha b hb
      simp only [List.mem_singleton] at hb
      have := hs.armed_pend id true h a ha
      omega
  | recvSw id rest h =>
    have hshape_rest : ∀ m ∈ rest, m.isCt = true := fun m hm =>
      hs.shape m (by simpa [h] using hm)
    refine ⟨?_, hs.fresh_toS, hs.fresh_pend, ?_, ?_, ?_, ?_, ?_, hs.armed_lt, hs.armed_pend,
      hs.armed_nd⟩ <;> dsimp only
    · exact fun m hm => hs.fresh_toR m (by simp [h, hm])
    · exact fun m hm => hshape_rest m (List.mem_of_mem_drop hm)
    · intro i rest' hr
      simpa [Msg.isCt] using hshape_rest (.sw i) (by simp [hr])
    · exact fun _ => (hs.sw_head id rest h).2
    · intro i hp
      rcases hs.pend_false i hp with ⟨pre, hpre, hlt, hnot⟩ | ⟨hnil, _⟩
      · cases pre with
        | nil => simp [h] at hpre
        | cons p0 pre' =>
          simp only [h, List.cons_append, List.cons.injEq] at hpre
          exact .inl ⟨pre', hpre.2, fun m hm => hlt m (List.mem_cons_of_mem _ hm), hnot⟩
      · simp [h] at hnil
    · intro i hp
      have := (hs.pend_true i hp).1; simp [h] at this

/-- The invariant holds in every state the hand-over can reach. -/
theorem inv_reach {s : St} (h : Reach s) : Inv s := by
  induction h with
  | init => exact inv_init
  | step _ hst ih => exact inv_step ih hst

/-! ## Results -/

/-- **The sender switches only to a key the receiver holds**: a confirmed key is in the
receiver's next slot, and nothing is in flight that could replace it. -/
theorem switch_only_to_held_key {s : St} (h : Reach s) (id : Nat) (hp : s.pend = some (id, true)) :
    s.rNext = some id ∧ s.toR = [] :=
  ((inv_reach h).pend_true id hp).symm

/-- **The first cell under a new key finds that key waiting**: when that cell is the next to
reach the receiver, the receiver's next slot holds the cell's key, and the sender is sealing
under that key. -/
theorem first_cell_finds_its_key {s : St} (h : Reach s) (id : Nat) (rest : List Msg)
    (hr : s.toR = .sw id :: rest) : s.rNext = some id ∧ s.sCur = id :=
  (inv_reach h).sw_head id rest hr

/-- **The two lanes agree** whenever no first cell under a new key is in flight. -/
theorem lanes_agree {s : St} (h : Reach s) (hn : ∀ id rest, s.toR ≠ .sw id :: rest) : s.sCur = s.rCur :=
  (inv_reach h).no_sw hn

/-- **No key is armed twice**: `K0` and the keys that `S` then switches to are all distinct.
This holds because each new key is numbered above every earlier one, and a confirmed key is
cleared from `pend` when it is armed. -/
theorem armed_nodup {s : St} (h : Reach s) : s.armed.Nodup :=
  (inv_reach h).armed_nd

/-! ## The datapath's own limit on one key (`dp_tx_cell`, `key_cells_max`)

The transmit lane counts the cells sealed since its key was armed, and wipes the key once the
count reaches `key_cells_max`.  That bounds the cells *per arming*.  It bounds the cells *per
key* only if no key is armed twice, since a key armed again starts a fresh count
(`rearm_exceeds`).  The lane's ghost state records which key each arming installed and which key
sealed each cell, so that the per-key bound can be stated (`cells_per_key_le`). -/

/-- A transmit lane, over one run.  `key` and `count` are the datapath's state; `armed` and
`cells` are ghost history, kept only for the proofs. -/
structure Lane where
  key   : Option Nat   -- the armed key, if any
  count : Nat          -- cells sealed since that key was armed (`lane->counter`)
  armed : List Nat     -- every key armed so far, oldest first
  cells : List Nat     -- the key of every cell sealed so far, oldest first

/-- The lane at the start of a run, before `become_keyed`: no key, and nothing sealed. -/
def Lane.init : Lane := { key := none, count := 0, armed := [], cells := [] }

inductive LaneStep (max : Nat) : Lane → Lane → Prop
  /-- Firmware may arm key `k` at any time (`SLOT_ARM`).  The count then restarts (`lane_switch`
  zeroes `lane->counter`). -/
  | arm (l : Lane) (k : Nat) :
      LaneStep max l { l with key := some k, count := 0, armed := l.armed ++ [k] }
  /-- A key at its limit is wiped before the next cell, no matter when firmware next acts, or
  whether it acts at all (`dp_tx_cell`: `lane_reset`, `ALARM_KEY_EXHAUSTED`). -/
  | wipe (l : Lane) (h : max ≤ l.count) : LaneStep max l { l with key := none }
  /-- A cell is sealed only under an armed key whose count is below the limit. -/
  | sealCell (l : Lane) (k : Nat) (hk : l.key = some k) (h : l.count < max) :
      LaneStep max l { l with count := l.count + 1, cells := l.cells ++ [k] }

inductive LaneReach (max : Nat) : Lane → Prop
  | init : LaneReach max Lane.init
  | step {l l'} : LaneReach max l → LaneStep max l l' → LaneReach max l'

/-- The lane's invariant.  The last two fields assume that the keys armed so far are distinct. -/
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

/-! ### Supporting lemmas -/

/-- The lane's invariant holds at the start of a run. -/
theorem laneInv_init (max : Nat) : LaneInv max Lane.init := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> simp [Lane.init]

/-- No step of the lane breaks its invariant. -/
theorem laneInv_step {max : Nat} {l l' : Lane} (hl : LaneInv max l) (h : LaneStep max l l') :
    LaneInv max l' := by
  cases h with
  | arm k =>
    refine ⟨Nat.zero_le _, ?_, ?_, ?_, ?_⟩ <;> dsimp only
    · simp
    · exact fun j hj => hl.unarmed j fun hm => hj (List.mem_append_left _ hm)
    · intro hnd k' hk'
      cases hk'
      exact hl.unarmed k fun hm => (List.nodup_append.mp hnd).2.2 k hm k (by simp) rfl
    · exact fun hnd => hl.bounded (List.nodup_append.mp hnd).1
  | wipe hmax => exact ⟨hl.count_le, by simp, hl.unarmed, by simp, hl.bounded⟩
  | sealCell k hk hlt =>
    refine ⟨show l.count + 1 ≤ max by omega, hl.key_armed, ?_, ?_, ?_⟩ <;> dsimp only
    · intro j hj
      have hjk : k ≠ j := fun he => hj (he ▸ hl.key_armed k hk)
      simp [List.count_append, hl.unarmed j hj, hjk]
    · intro hnd k' hk'
      cases hk.symm.trans hk'
      simp [List.count_append, hl.current hnd k hk]
    · intro hnd j
      by_cases hjk : j = k
      · subst hjk
        have := hl.current hnd j hk
        simp [List.count_append]
        omega
      · simp [List.count_append, Ne.symm hjk, hl.bounded hnd j]

/-- The lane's invariant holds in every state the lane can reach, whatever firmware does and
when. -/
theorem laneInv_reach {max : Nat} {l : Lane} (h : LaneReach max l) : LaneInv max l := by
  induction h with
  | init => exact laneInv_init max
  | step _ hst ih => exact laneInv_step ih hst

/-! ### Results -/

/-- **At most `max` cells per arming**, in any order of firmware actions.  This is all the
datapath guarantees on its own. -/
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
the keys of a reachable hand-over state (`K0`, then each `switch`), no key seals more than `max`
cells. -/
theorem handover_cells_per_key_le {s : St} (hs : Reach s) {max : Nat} {l : Lane}
    (hl : LaneReach max l) (harm : l.armed = s.armed) (k : Nat) : l.cells.count k ≤ max :=
  cells_per_key_le hl (harm ▸ armed_nodup hs) k

end CdsLink.Guard.KeySwitch
