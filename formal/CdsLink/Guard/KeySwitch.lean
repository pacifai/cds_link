/-!
# The key hand-over (PROTOCOL-guard.md 4.3, 5.4; `fw.c` `prepare_era`, `on_ctrl`, `era_boundary`)

One direction, between the sending guard's firmware `S` and the receiving guard's firmware `R`.
Keys are named by their number: the 8 bytes (`era + 1`) that `prepare_era` puts before the CT,
which `READY` echoes.  Two queues, both in order and lossless within a run (a lost cell ends the
run: `Tunnel`):

* towards `R`, in the cell stream: `ct id` (a CT carrying key `id`) and `sw id` (the first cell
  under key `id`, which tells the receive lane to move to its next key);
* towards `S`: `READY id`.

Steps, as in `fw.c` and `datapath.c`:

* `offer` (`prepare_era`, when a run becomes keyed and at each era boundary): `S` makes a new
  key, numbered above every earlier one, puts it in its transmit lane's next slot and sends its
  CT; it may replace a pending key that is not yet confirmed, never one that is.  (The C offers
  only when the peer's EK is held and the control queue takes the CT; the model may offer at
  any time.)
* `recvCt` (`on_ctrl`, `CTRL_CT`): `R` decapsulates, writes the key into its receive lane's next
  slot (overwriting any key there) and sends `READY`.
* `recvReady` (`on_ctrl`, `CTRL_READY`): a `READY` for the pending key confirms it; one for any
  other key is ignored.
* `switch` (`era_boundary`): at an era boundary, a confirmed key becomes the transmit key
  (`SLOT_ARM`: `csr_slot_arm`, `dp_tx_switch`).
* `recvSw` (`dp_rx_cell`, `lane_switch`): the first cell under the new key reaches `R`; its
  receive lane takes its next key.

Left out: a CT that `schedule_on_peer_ct` refuses, and a `READY` the control queue cannot take.
Either leaves its key unconfirmed, since only `READY` confirms a key.

Results:

* `switch_only_to_held_key`: when `S` switches, `R`'s next slot holds exactly that key.
* `first_cell_finds_its_key`: when the first cell under a new key reaches `R`, `R`'s next slot
  holds that key, so the receive lane takes into use the key the cell was sealed under.
* `lanes_agree`: whenever no such cell is in flight, both lanes use the same key.

And from the datapath, `cells_per_key_le`: whatever firmware does, a lane seals at most
`key_cells_max` cells under one key.  `fw_datapath_config` sets that to
`(1 + grace_eras) · era_cells`, the figure `Params.grace_fits_usage_limit` checks.  With no grace
eras (`GRACE_ERAS_GEN7`) that is exactly one era of cells.  `era_boundary` counts each era from
the pass that notices the boundary, so if firmware notices it late, the datapath wipes the key
and the run ends (`ALARM_KEY_EXHAUSTED`).  The bound holds, at the cost of the run.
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
  nextId : Nat                    -- numbers given so far are below this
  pend   : Option (Nat × Bool)    -- `S`'s next key and whether it is confirmed
  sCur   : Nat                    -- the key `S`'s transmit lane uses
  rCur   : Nat                    -- the key `R`'s receive lane uses
  rNext  : Option Nat             -- `R`'s receive lane's next slot
  toR    : List Msg
  toS    : List Nat

/-- A run's first moment: both lanes on `K0` (number 0), nothing pending.  `derive_run` gives
the receive lane its `K0`, `become_keyed` arms the transmit lane's. -/
def init : St := ⟨1, none, 0, 0, none, [], []⟩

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
      Step s { s with sCur := id, pend := none, toR := s.toR ++ [.sw id] }
  | recvSw (s : St) (id : Nat) (rest : List Msg) (h : s.toR = .sw id :: rest) :
      Step s { s with rCur := id, rNext := none, toR := rest }

inductive Reach : St → Prop
  | init : Reach init
  | step {s s'} : Reach s → Step s s' → Reach s'

structure Inv (s : St) : Prop where
  fresh_toR  : ∀ m ∈ s.toR, m.id < s.nextId
  fresh_toS  : ∀ r ∈ s.toS, r < s.nextId
  fresh_pend : ∀ id b, s.pend = some (id, b) → id < s.nextId
  shape      : ∀ m ∈ s.toR.drop 1, m.isCt = true
  sw_head    : ∀ id rest, s.toR = .sw id :: rest → s.rNext = some id ∧ s.sCur = id
  no_sw      : (∀ id rest, s.toR ≠ .sw id :: rest) → s.sCur = s.rCur
  pend_false : ∀ id, s.pend = some (id, false) →
                 (∃ pre, s.toR = pre ++ [.ct id] ∧ (∀ m ∈ pre, m.id < id) ∧ id ∉ s.toS) ∨
                 (s.toR = [] ∧ s.rNext = some id)
  pend_true  : ∀ id, s.pend = some (id, true) → s.toR = [] ∧ s.rNext = some id

theorem inv_init : Inv init := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp [init]

theorem mem_drop_one_of_tail {m : Msg} {x : Msg} {rest : List Msg} (h : m ∈ rest.drop 1) :
    m ∈ (x :: rest).drop 1 := by
  simp only [List.drop_one, List.tail_cons]
  exact List.mem_of_mem_tail (by simpa [List.drop_one] using h)

theorem inv_step {s s' : St} (hs : Inv s) (h : Step s s') : Inv s' := by
  cases h with
  | offer h =>
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> dsimp only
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
  | recvCt c rest h =>
    have hshape_rest : ∀ m ∈ rest, m.isCt = true := by
      intro m hm; apply hs.shape; rw [h]; simpa [List.drop_one] using hm
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> dsimp only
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
    refine ⟨hs.fresh_toR, ?_, ?_, hs.shape, hs.sw_head, hs.no_sw, ?_, ?_⟩ <;> dsimp only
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
  | switch id h =>
    obtain ⟨hnil, hnext⟩ := hs.pend_true id h
    have hid := hs.fresh_pend id true h
    refine ⟨?_, hs.fresh_toS, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> dsimp only
    · intro m hm; rw [hnil] at hm; simp at hm; subst hm; simpa [Msg.id] using hid
    · intro i b hp; simp at hp
    · intro m hm; rw [hnil] at hm; simp at hm
    · intro i rest hr; rw [hnil] at hr; simp at hr; obtain ⟨rfl, -⟩ := hr; exact ⟨hnext, rfl⟩
    · intro hn; exfalso; exact hn id [] (by rw [hnil]; rfl)
    · intro i hp; simp at hp
    · intro i hp; simp at hp
  | recvSw id rest h =>
    have hshape_rest : ∀ m ∈ rest, m.isCt = true := by
      intro m hm; apply hs.shape; rw [h]; simpa [List.drop_one] using hm
    obtain ⟨_, hscur⟩ := hs.sw_head id rest h
    refine ⟨?_, hs.fresh_toS, hs.fresh_pend, ?_, ?_, ?_, ?_, ?_⟩ <;> dsimp only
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

/-- **The first cell under a new key finds that key waiting**: when it is next to reach the
receiver, the receiver's next slot holds the key the sender is sealing under. -/
theorem first_cell_finds_its_key {s : St} (h : Reach s) (id : Nat) (rest : List Msg)
    (hr : s.toR = .sw id :: rest) : s.rNext = some id ∧ s.sCur = id :=
  (inv_reach h).sw_head id rest hr

/-- **The two lanes agree** whenever no first cell under a new key is in flight. -/
theorem lanes_agree {s : St} (h : Reach s) (hn : ∀ id rest, s.toR ≠ .sw id :: rest) : s.sCur = s.rCur :=
  (inv_reach h).no_sw hn

/-! ## The datapath's own limit on one key (`dp_tx_cell`, `key_cells_max`) -/

/-- A transmit lane: whether it has a key, and the cells sealed under it. -/
structure Lane where
  keyed : Bool
  count : Nat

inductive LaneStep (max : Nat) : Lane → Lane → Prop
  /-- Firmware arms a key (`SLOT_ARM`): the count restarts (`lane_switch` zeroes `lane->counter`). -/
  | arm (l : Lane) : LaneStep max l ⟨true, 0⟩
  /-- A key at its limit is wiped before the next cell, whatever firmware does (`dp_tx_cell`:
  `lane_reset`, `ALARM_KEY_EXHAUSTED`). -/
  | wipe (l : Lane) (h : max ≤ l.count) : LaneStep max l ⟨false, l.count⟩
  /-- A cell is sealed only under a key below its limit. -/
  | sealCell (l : Lane) (hk : l.keyed = true) (h : l.count < max) : LaneStep max l ⟨true, l.count + 1⟩

inductive LaneReach (max : Nat) : Lane → Prop
  | init : LaneReach max ⟨false, 0⟩
  | step {l l'} : LaneReach max l → LaneStep max l l' → LaneReach max l'

/-- **No key seals more than `max` cells**, in any order of firmware actions. -/
theorem cells_per_key_le {max : Nat} {l : Lane} (h : LaneReach max l) (hk : l.keyed = true) :
    l.count ≤ max := by
  induction h with
  | init => simp at hk
  | step _ hst ih =>
    cases hst with
    | arm => simp
    | wipe => simp at hk
    | sealCell _ hlt => simp only; omega

end CdsLink.Guard.KeySwitch
