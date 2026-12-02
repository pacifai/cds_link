/-!
# The key schedule (PROTOCOL-edge.md 2, 4.1, 4.2; `schedule.c`, `era.c`, `receiver.c`, `sender.c`)

* `dk_available`: the `dk` table of `KEEP_DK + 1 = 4` slots indexed by `era mod 4`,
  filled ahead of the transmit era and retired by `engine_retire`, still holds `dk_j`
  at every own era from `j` to `j + KEEP_DK - 1`.  `dk_sound`: era `j`'s key pair only
  ever sits in slot `j mod 4`.  That slot can also hold an era four or more away, so a
  lookup must check the era tag, as `schedule_on_peer_ct` does (`dks[i].j == j`).
* `eraKey_sound`, `eraKey_retired`: the receive side's table of `KEEP_ERAS = 4` era
  keys returns only the key of the era asked for, and after an authenticated packet of
  era `e` holds no key of an era `≤ e - 4` (forward secrecy by the peer's counter).
* `key_choice_exact`: the receiver's rule "key row: `K0`; else `K_g` if held, else
  `K0`" opens exactly what the sender sealed, except a row whose era key the receiver
  lacks (counted `not_ready`).
* `no_app_under_K0`: the sender never puts application data in a key row or in a row
  sealed under `K0` (without `--insecure-k0-data`).
-/

namespace CdsLink.KeySchedule

/-! ## Own decapsulation keys (`schedule_t.dks`, `core/src/schedule.c`) -/

/-- The `dk` table: slot `i` holds the era whose key pair sits there, if any.  A key's
contents are a function of its era (it is generated once per era), so the tag is all
that matters. -/
structure Dk where
  slot     : Nat → Option Nat    -- slots 0..3
  prepared : Nat                 -- `prepared_era`
  tx       : Nat                 -- `tx_era`
  base     : Nat                 -- the first era of this run

/-- `KEEP_DK = 3` (`core/include/schedule.h`). -/
def keepDk : Nat := 3

inductive DkStep : Dk → Dk → Prop
  /-- `prepare_ahead` → `engine_prepare(prepared + 1)`, only while `prepared ≤ tx`. -/
  | prepare (d : Dk) (h : d.prepared ≤ d.tx) :
      DkStep d { d with prepared := d.prepared + 1,
                        slot := fun i => if i = (d.prepared + 1) % (keepDk + 1) then some (d.prepared + 1)
                                         else d.slot i }
  /-- The transmit thread enters its next era. -/
  | tick (d : Dk) : DkStep d { d with tx := d.tx + 1 }
  /-- `engine_retire(tx)`: wipe `dk_j` with `j + (KEEP_DK - 1) < tx`. -/
  | retire (d : Dk) :
      DkStep d { d with slot := fun i => match d.slot i with
                                        | some j => if j + (keepDk - 1) < d.tx then none else some j
                                        | none => none }

def lookupDk (d : Dk) (j : Nat) : Prop := ∃ i, i < keepDk + 1 ∧ d.slot i = some j

structure DkInv (d : Dk) : Prop where
  tag    : ∀ i j, d.slot i = some j → j % (keepDk + 1) = i ∧ d.base ≤ j ∧ j ≤ d.prepared
  avail  : ∀ j, d.base ≤ j → j ≤ d.prepared → d.tx ≤ j + (keepDk - 1) → d.slot (j % (keepDk + 1)) = some j
  ahead  : d.prepared ≤ d.tx + 1
  base_le : d.base ≤ d.prepared

/-- The run's first era prepared, transmit in it (`peer_start`). -/
def dkInit (e0 : Nat) : Dk :=
  ⟨fun i => if i = e0 % (keepDk + 1) then some e0 else none, e0, e0, e0⟩

theorem dkInv_init (e0 : Nat) : DkInv (dkInit e0) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro i j h
    simp only [dkInit] at h
    split at h
    · cases h; simp_all [dkInit]
    · cases h
  · intro j h1 h2 _
    simp only [dkInit] at h1 h2 ⊢
    have : j = e0 := by omega
    subst this; simp
  · simp [dkInit]
  · simp [dkInit]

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
      cases hsl : d.slot i with
      | none => rw [hsl] at hs; cases hs
      | some j' =>
        rw [hsl] at hs
        by_cases hc : j' + (keepDk - 1) < d.tx
        · simp [hc] at hs
        · simp [hc] at hs; subst hs; exact hd.tag i j' hsl
    · intro j h1 h2 h3
      simp only at h1 h2 h3 ⊢
      rw [hd.avail j h1 h2 h3]
      have : ¬ (j + (keepDk - 1) < d.tx) := by omega
      simp [this]

inductive DkReach (d0 : Dk) : Dk → Prop
  | refl : DkReach d0 d0
  | step : DkReach d0 d → DkStep d d' → DkReach d0 d'

theorem dkInv_reach {e0 : Nat} {d : Dk} (h : DkReach (dkInit e0) d) : DkInv d := by
  induction h with
  | refl => exact dkInv_init e0
  | step _ hs ih => exact dkInv_step ih hs

/-- **`dk_j` is held from own era `j` through `j + KEEP_DK - 1`** (once prepared),
so a `CT` that arrives within `KEEP_DK - 1` own eras of `EK(j)` can be opened
(PROTOCOL-edge.md 4.1, "Era lengths and `KEEP_DK`"; the timing side is
`Params.keep_dk_margin`). -/
theorem dk_available {e0 : Nat} {d : Dk} (h : DkReach (dkInit e0) d) (j : Nat)
    (hb : e0 ≤ j) (hp : j ≤ d.prepared) (ht : d.tx ≤ j + (keepDk - 1)) : lookupDk d j := by
  have hd := dkInv_reach h
  have hbase : d.base = e0 := by
    clear hd hb hp ht
    induction h with
    | refl => rfl
    | step _ hs ih => cases hs <;> exact ih
  exact ⟨j % (keepDk + 1), Nat.mod_lt _ (by decide), hd.avail j (hbase ▸ hb) hp ht⟩

/-- **Each key pair sits in the slot of its era**: slot `i` holds only eras `j` with
`j mod 4 = i` (`schedule_prepare` writes era `j` to slot `j mod 4`).  The slot of era `j`
may still hold `j - 4` before `j` is prepared, so this is not by itself a sound lookup by
slot index; the C's lookup, `schedule_on_peer_ct`, matches the stored era (`dks[i].j == j`). -/
theorem dk_sound {e0 : Nat} {d : Dk} (h : DkReach (dkInit e0) d) (i j : Nat)
    (hs : d.slot i = some j) : j % (keepDk + 1) = i :=
  ((dkInv_reach h).tag i j hs).1

/-! ## Peer era keys at the receiver (`receiver_t.era_keys`)

`store` is `receiver.c` `drain_keys`, which takes each key the engine derived from a `CT` into
slot `era mod 4`; `retireKeys` is `retire_era_keys`, and `eraKey` is `era_key`.  The silence
alarm also wipes every key (`forget_era_keys`); that is not modeled, and it only removes keys. -/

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

/-- `era_key(era)`: the slot's key only if its tag is that era. -/
def eraKey (t : EraKeys) (g : Nat) : Bool := t (g % keepEras) == some g

theorem eraKey_sound (t : EraKeys) (g : Nat) (h : eraKey t g = true) : t (g % keepEras) = some g := by
  simpa [eraKey] using h

theorem eraKey_store (t : EraKeys) (g : Nat) : eraKey (store t g) g = true := by
  simp [eraKey, store]

/-- **Forward secrecy by the peer's counter**: after an authenticated packet of era `e`
(under an era key or `K0`: the receiver retires on every authenticated packet of the
current run), no key of an era `g` with `g + 4 ≤ e` remains. -/
theorem eraKey_retired (t : EraKeys) (e i g : Nat) (h : retireKeys t e i = some g) :
    e < g + keepEras := by
  simp only [retireKeys] at h
  split at h
  · split at h
    · cases h
    · cases h; omega
  · cases h

/-- Storing the key of era `g + 4` evicts the key of era `g`: the table holds at most one
key per residue of the era mod 4. -/
theorem eraKey_evicts (t : EraKeys) (g : Nat) : eraKey (store t (g + keepEras)) g = false := by
  simp [eraKey, store, keepEras]

/-! ## Which key opens which packet (section 2.4) -/

inductive Key | k0 | era (g : Nat)
  deriving DecidableEq

/-- The sender's key for a row (`sender.c` `prepare`, `begin_era`): key rows under `K0`;
data rows and repairs under the era key if one was made for the era, that is, if a peer `EK`
was held when the era was prepared (`era.c` `engine_prepare`: `have_next && next_era == era`);
otherwise under `K0`. -/
def senderKey (keyRows i g : Nat) (prepared : Nat → Bool) : Key :=
  if i < keyRows then .k0 else if prepared g then .era g else .k0

/-- The receiver's choice (`receiver.c` `process_packet`). -/
def receiverKey (keyRows i g : Nat) (holds : Nat → Bool) : Key :=
  if i < keyRows then .k0 else if holds g then .era g else .k0

/-- **The receiver's rule is exact.**  If the receiver holds an era key only for eras the
sender prepared (a `CT(g)` exists only for a prepared era, and with the genuine `CT` both
sides derive the same `K_g`, `Symbolic.era_secret_agrees`), it chooses the sender's key
for every row except a data row or repair of a prepared era whose key it lacks. -/
theorem key_choice_exact (keyRows i g : Nat) (prepared holds : Nat → Bool)
    (hsound : ∀ g, holds g = true → prepared g = true) :
    receiverKey keyRows i g holds = senderKey keyRows i g prepared ↔
      (i < keyRows ∨ holds g = true ∨ prepared g = false) := by
  unfold receiverKey senderKey
  by_cases hi : i < keyRows
  · simp [hi]
  · simp only [hi, false_or]
    cases hh : holds g <;> cases hp : prepared g <;> simp_all

/-! ## What the sender puts in a row (section 2.5; `sender.c` `build_block`) -/

inductive Content | key | app | dummy
  deriving DecidableEq

/-- A source row's content: key frames in key rows; stream data only in a keyed era,
when the stream has some; otherwise a decoy. -/
def rowContent (keyRows i : Nat) (key : Key) (streamHasData insecureK0 : Bool) : Content :=
  if i < keyRows then .key
  else if (insecureK0 || key != .k0) && streamHasData then .app else .dummy

/-- **No application data under `K0`, and none in a key row.** -/
theorem no_app_under_K0 (keyRows i g : Nat) (prepared : Nat → Bool) (streamHasData : Bool) :
    rowContent keyRows i (senderKey keyRows i g prepared) streamHasData false = .app →
      keyRows ≤ i ∧ senderKey keyRows i g prepared = .era g := by
  unfold rowContent senderKey
  by_cases hi : i < keyRows
  · simp [hi]
  · cases hp : prepared g <;> cases streamHasData <;> simp [hi] <;> omega

end CdsLink.KeySchedule
