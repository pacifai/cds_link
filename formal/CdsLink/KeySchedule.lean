import CdsLink.Params

/-!
# The key schedule (PROTOCOL-edge.md 2, 4.1, 4.2; `schedule.c`, `era.c`, `receiver.c`, `sender.c`)

Main results, most important first:

* `key_choice_exact`: the receiver chooses the key the sender sealed with, for every row except
  one whose era key the receiver lacks (such a row is counted as `not_ready`).
* `no_app_under_K0`: unless `--insecure-k0-data` is set, the sender never puts application data
  in a key row or in a row sealed under `K0`.
* `dk_available`: the `dk` table has `KEEP_DK + 1 = 4` slots, indexed by `era mod 4`.  It is
  filled ahead of the transmit era and retired by `engine_retire`.  The table holds `dk_j` at
  every own era from `j` to `j + KEEP_DK - 1`.  `dk_sound`: the key pair of era `j` only ever
  sits in slot `j mod 4`.  That slot can also hold another era, a multiple of four away, so a
  lookup must check the era tag.
* `eraKey_sound`, `eraKey_retired`: the receiver's table of `KEEP_ERAS = 4` era keys returns
  only the key of the era asked for, and after an authenticated packet of era `e` it holds no
  key of an era `≤ e - 4`.

Assumptions:

* A key pair's contents are a function of its era (one pair is generated per era), so a table
  slot is modeled by the era whose key it holds.
* The `dk` table is modeled from the run's first era onward.  The transmit thread may enter
  its next era at any time (`tick`), and preparation runs at most one era ahead of it.
* `key_choice_exact` assumes that the receiver holds an era key only for eras the sender
  prepared.  A `CT(g)` exists only for a prepared era.  The AEAD on the key rows lets the receiver
  take only the genuine `CT`, and with it both sides derive the same `K_g`
  (`Symbolic.era_secret_agrees`).
-/

namespace CdsLink.KeySchedule

/-! ## Own decapsulation keys (`schedule_t.dks`, `core/src/schedule.c`) -/

/-- The `dk` table: slot `i` holds the era whose key pair sits there, if any (see the first
assumption above). -/
structure Dk where
  slot     : Nat → Option Nat    -- slots 0..3
  prepared : Nat                 -- `prepared_era`
  tx       : Nat                 -- `tx_era`
  base     : Nat                 -- the first era of this run

-- `keepDk` is `KEEP_DK = 3`, defined once in `CdsLink.Params`.

inductive DkStep : Dk → Dk → Prop
  /-- `prepare_ahead` prepares the next era with `engine_prepare(prepared + 1)`, and does so
  only while `prepared ≤ tx`. -/
  | prepare (d : Dk) (h : d.prepared ≤ d.tx) :
      DkStep d { d with prepared := d.prepared + 1,
                        slot := fun i => if i = (d.prepared + 1) % (keepDk + 1) then some (d.prepared + 1)
                                         else d.slot i }
  /-- The transmit thread enters its next era. -/
  | tick (d : Dk) : DkStep d { d with tx := d.tx + 1 }
  /-- `engine_retire(tx)`: wipe every `dk_j` with `j + (KEEP_DK - 1) < tx`. -/
  | retire (d : Dk) :
      DkStep d { d with slot := fun i => match d.slot i with
                                        | some j => if j + (keepDk - 1) < d.tx then none else some j
                                        | none => none }

def lookupDk (d : Dk) (j : Nat) : Prop := ∃ i, i < keepDk + 1 ∧ d.slot i = some j

/-- The invariant of the `dk` table. -/
structure DkInv (d : Dk) : Prop where
  /-- A slot holds only an era that is congruent to the slot's index mod 4 and was prepared in
  this run. -/
  tag    : ∀ i j, d.slot i = some j → j % (keepDk + 1) = i ∧ d.base ≤ j ∧ j ≤ d.prepared
  /-- Every prepared era not yet due for retirement is in its slot. -/
  avail  : ∀ j, d.base ≤ j → j ≤ d.prepared → d.tx ≤ j + (keepDk - 1) → d.slot (j % (keepDk + 1)) = some j
  /-- Preparing is at most one era ahead of transmitting. -/
  ahead  : d.prepared ≤ d.tx + 1
  base_le : d.base ≤ d.prepared

/-- The table at the start of a run (`peer_start`): the run's first era `firstEra` is prepared, and
the transmit thread is in it. -/
def dkInit (firstEra : Nat) : Dk :=
  { slot := fun i => if i = firstEra % (keepDk + 1) then some firstEra else none,
    prepared := firstEra, tx := firstEra, base := firstEra }

/-! ### Supporting lemmas -/

/-- The invariant holds at the start of a run, when the table holds only the first era's key
pair. -/
theorem dkInv_init (firstEra : Nat) : DkInv (dkInit firstEra) := by
  refine ⟨?_, ?_, by simp [dkInit], by simp [dkInit]⟩
  · intro i j h
    simp only [dkInit] at h ⊢
    split at h <;> simp_all
  · intro j h1 h2 _
    have : j = firstEra := Nat.le_antisymm h2 h1
    simp [dkInit, this]

/-- Every step keeps the invariant of the `dk` table: preparing the next era, entering the next
era, and retiring old key pairs. -/
theorem dkInv_step {d d' : Dk} (hd : DkInv d) (h : DkStep d d') : DkInv d' := by
  cases h with
  | prepare hp =>
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro i j hs
      simp only at hs
      split at hs
      · cases hs; rename_i hi; subst hi; have := hd.base_le; simp; omega
      · obtain ⟨h1, h2, h3⟩ := hd.tag i j hs; exact ⟨h1, h2, by simp; omega⟩
    · intro j h1 h2 h3
      simp only at h2 ⊢
      by_cases hj : j = d.prepared + 1
      · subst hj; simp
      · have hjle : j ≤ d.prepared := by omega
        -- the overwritten slot belonged to an era at least 4 back, already out of range
        have hne : j % (keepDk + 1) ≠ (d.prepared + 1) % (keepDk + 1) := by
          intro heq
          simp only [keepDk] at heq h3 hp
          omega
        simp only [hne, ite_false]
        exact hd.avail j h1 hjle h3
    · simp only; omega
    · have := hd.base_le; simp only; omega
  | tick =>
    refine ⟨hd.tag, ?_, ?_, hd.base_le⟩
    · intro j h1 h2 h3; exact hd.avail j h1 h2 (by simp only at h3; omega)
    · have := hd.ahead; simp only; omega
  | retire =>
    refine ⟨?_, ?_, hd.ahead, hd.base_le⟩
    · intro i j hs
      simp only at hs
      split at hs
      next hsl => split at hs <;> cases hs; exact hd.tag i _ hsl
      next => cases hs
    · intro j h1 h2 h3
      simp [hd.avail j h1 h2 h3, Nat.not_lt.mpr h3]

inductive DkReach (d0 : Dk) : Dk → Prop
  | refl : DkReach d0 d0
  | step : DkReach d0 d → DkStep d d' → DkReach d0 d'

/-- So the invariant holds in every state the `dk` table can reach during a run. -/
theorem dkInv_reach {firstEra : Nat} {d : Dk} (hReach : DkReach (dkInit firstEra) d) :
    DkInv d := by
  induction hReach with
  | refl => exact dkInv_init firstEra
  | step _ hs ih => exact dkInv_step ih hs

/-- No step changes the run's first era. -/
theorem base_eq {firstEra : Nat} {d : Dk} (hReach : DkReach (dkInit firstEra) d) :
    d.base = firstEra := by
  induction hReach with
  | refl => rfl
  | step _ hs ih => cases hs <;> exact ih

/-! ### Results -/

/-- **Once prepared, `dk_j` is held from own era `j` through own era `j + KEEP_DK - 1`**, so a
`CT` that arrives within `KEEP_DK - 1` own eras of `EK(j)` can be opened (PROTOCOL-edge.md 4.1,
"Era lengths and `KEEP_DK`").  The timing side is `Params.keep_dk_margin`. -/
theorem dk_available {firstEra : Nat} {d : Dk} (hReach : DkReach (dkInit firstEra) d) (j : Nat)
    (hb : firstEra ≤ j) (hp : j ≤ d.prepared) (ht : d.tx ≤ j + (keepDk - 1)) : lookupDk d j :=
  ⟨j % (keepDk + 1), Nat.mod_lt _ (by decide),
    (dkInv_reach hReach).avail j (base_eq hReach ▸ hb) hp ht⟩

/-- **Each key pair sits in the slot of its era**: slot `i` holds only eras `j` with
`j mod 4 = i` (`schedule_prepare` writes era `j` to slot `j mod 4`).  Before era `j` is
prepared, its slot may still hold era `j - 4`, so a lookup by slot index alone is not sound.
The C lookup, `schedule_on_peer_ct`, also matches the stored era (`dks[i].j == j`). -/
theorem dk_sound {firstEra : Nat} {d : Dk} (hReach : DkReach (dkInit firstEra) d) (i j : Nat)
    (hs : d.slot i = some j) : j % (keepDk + 1) = i :=
  ((dkInv_reach hReach).tag i j hs).1

/-! ## Peer era keys at the receiver (`receiver_t.era_keys`)

`store` models `drain_keys` in `receiver.c`, which puts each key that the engine derived from a
`CT` into slot `era mod 4`.  `retireKeys` models `retire_era_keys`, and `eraKey` models
`era_key`.  Two alarms also wipe keys; they are not modeled, since they only remove keys.  The
silence alarm wipes every key (`forget_era_keys`).  The count alarm wipes the keys of eras up to
the high-water mark's era when none of the datagrams it counted was a fresh packet of the run
(`Replay.junk_cannot_silence` and `Replay.stale_traffic_wipes_keys` show how often). -/

def keepEras : Nat := 4

/-- Slot `i` holds the era of the key in it, if any. -/
abbrev EraKeys := Nat → Option Nat

def store (t : EraKeys) (g : Nat) : EraKeys :=
  fun i => if i = g % keepEras then some g else t i

/-- `retire_era_keys(era)`: wipe every key with `slot.era + KEEP_ERAS ≤ era`. -/
def retireKeys (t : EraKeys) (e : Nat) : EraKeys :=
  fun i => match t i with
    | some g => if g + keepEras ≤ e then none else some g
    | none => none

/-- `era_key(era)` returns the key in the era's slot only if the slot's tag is that era; `eraKey`
returns whether there is such a key. -/
def eraKey (t : EraKeys) (g : Nat) : Bool := t (g % keepEras) == some g

/-- If the lookup finds a key for era `g`, the slot holds the key of era `g`, not that of another
era sharing the slot. -/
theorem eraKey_sound (t : EraKeys) (g : Nat) (h : eraKey t g = true) : t (g % keepEras) = some g := by
  simpa [eraKey] using h

/-- A key that was just stored for era `g` is found by the lookup for era `g`. -/
theorem eraKey_store (t : EraKeys) (g : Nat) : eraKey (store t g) g = true := by
  simp [eraKey, store]

/-- **Forward secrecy by the peer's counter**: after an authenticated packet of era `e`, no key
of an era `g` with `g + 4 ≤ e` remains.  The packet may be sealed under an era key or under
`K0`: the receiver retires keys on every authenticated packet of the current run. -/
theorem eraKey_retired (t : EraKeys) (e i g : Nat) (h : retireKeys t e i = some g) :
    e < g + keepEras := by
  simp only [retireKeys] at h
  split at h
  · split at h <;> cases h; omega
  · cases h

/-- Storing the key of era `g + 4` evicts the key of era `g`: the table holds at most one key
for each residue of the era mod 4. -/
theorem eraKey_evicts (t : EraKeys) (g : Nat) : eraKey (store t (g + keepEras)) g = false := by
  simp [eraKey, store, keepEras]

/-! ## Which key opens which packet (section 2.4) -/

inductive Key | k0 | era (g : Nat)
  deriving DecidableEq

/-- The key under which the sender seals a row (`sender.c` `prepare`, `begin_era`).  Key rows
are sealed under `K0`.  Data rows and repairs are sealed under the era key when `prepared g`
holds, and under `K0` otherwise.  `prepared` stands for two conditions: a peer `EK` was held
when the era was prepared (`era.c` `engine_prepare`: `have_next && next_era == era`), and the
previous era's carousel, which carries that era's `CT`, went out in full (`begin_era`'s
`ct_out`). -/
def senderKey (keyRows i g : Nat) (prepared : Nat → Bool) : Key :=
  if i < keyRows then .k0 else if prepared g then .era g else .k0

/-- The key the receiver chooses to open a row (`receiver.c` `process_packet`): `K0` for a key
row; otherwise the era key if it holds one, and `K0` if not. -/
def receiverKey (keyRows i g : Nat) (holds : Nat → Bool) : Key :=
  if i < keyRows then .k0 else if holds g then .era g else .k0

/-- **The receiver's rule is exact.**  Assume the receiver holds an era key only for eras the
sender prepared (the third assumption in the header).  Then the receiver chooses the sender's key
for every row except a data row or repair of a prepared era whose key it lacks. -/
theorem key_choice_exact (keyRows i g : Nat) (prepared holds : Nat → Bool)
    (hsound : ∀ g, holds g = true → prepared g = true) :
    receiverKey keyRows i g holds = senderKey keyRows i g prepared ↔
      (i < keyRows ∨ holds g = true ∨ prepared g = false) := by
  unfold receiverKey senderKey
  by_cases hi : i < keyRows <;> cases hh : holds g <;> cases hp : prepared g <;> simp_all

/-! ## What the sender puts in a row (section 2.5; `sender.c` `build_block`) -/

inductive Content | key | app | dummy
  deriving DecidableEq

/-- What the sender puts in a source row.  A key row carries key frames.  Any other row carries
stream data when the stream has some and the row is sealed under an era key, and a decoy
otherwise.  With `insecureK0` (`--insecure-k0-data`), the row may be sealed under any key. -/
def rowContent (keyRows i : Nat) (key : Key) (streamHasData insecureK0 : Bool) : Content :=
  if i < keyRows then .key
  else if (insecureK0 || key != .k0) && streamHasData then .app else .dummy

/-- **No application data under `K0`, and none in a key row.**  With `insecureK0` false, a row
that carries application data is not a key row and is sealed under its era key `K_g`. -/
theorem no_app_under_K0 (keyRows i g : Nat) (prepared : Nat → Bool) (streamHasData : Bool) :
    rowContent keyRows i (senderKey keyRows i g prepared) streamHasData false = .app →
      keyRows ≤ i ∧ senderKey keyRows i g prepared = .era g := by
  unfold rowContent senderKey
  by_cases hi : i < keyRows <;> cases prepared g <;> cases streamHasData <;> simp [hi] <;> omega

end CdsLink.KeySchedule
