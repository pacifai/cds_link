/-!
# Delivery and erasure decoding against a holder of `K0` (PROTOCOL-edge.md 2, 4.2 step 5, 5.6)

A receiver delivers application data only from a block whose data rows and repairs all
opened under `K_g` (4.2 step 5).  The aim was that a holder of `K0` (the PSK and one
identity secret) could neither read nor inject application data.

That rule looks at data rows and repairs only.  **Key rows are always under `K0`, and the
erasure decoder uses them** (`rs_decode` takes the `k` lowest-indexed present symbols,
key rows first).  When a data row is missing, every rebuilt data row is a linear
combination that includes the key rows, so a `K0` holder on the path who replaces a key
row (and drops a data row) shifts the rebuilt data by an amount it chooses.  The flaw is
accepted and documented in 5.6 (`formal/README.md`, finding 1); the rule is unchanged
(`receiver.c` `deliver_block`, `block.c` `deliver`).

* `current_rule_unsound`: a counterexample with a genuine MDS code (one XOR parity,
  the `r = 1` Reed–Solomon code).  Every `K_g` symbol is genuine, the block passes the
  current rule, and the delivered data row is not the sender's.
  `scripts/k0_keyrow_malleability.py` does the same with the real code and presets:
  "PAY 100 TO ALICE" becomes "PAY 900 TO MALLO".
* `fixed_rule_sound`: a rule that delivers a data row only if it opened under `K_g`, or
  was rebuilt **from `K_g` symbols alone**, delivers only the sender's data, for any
  decoder that is correct on genuine symbols.
-/

namespace CdsLink.Delivery

/-- An erasure code: which words are codewords, when enough symbols are present to
decode, and the decoder, correct on any enough-present subset of a codeword. -/
structure Code (Sym : Type) (k : Nat) where
  isCodeword : (Nat → Sym) → Prop
  enough     : (Nat → Option Sym) → Bool
  dec        : (Nat → Option Sym) → Nat → Sym
  correct    : ∀ cw, isCodeword cw → ∀ x, enough x = true →
                 (∀ i s, x i = some s → s = cw i) → ∀ j, j < k → dec x j = cw j

/-- The key a received symbol opened under. -/
inductive Label | k0 | era
  deriving DecidableEq

/-- A received block: row index ↦ the symbol and the key it opened under. -/
abbrev Block (Sym : Type) := Nat → Option (Sym × Label)

variable {Sym : Type}

def syms (b : Block Sym) : Nat → Option Sym := fun i => (b i).map Prod.fst

def eraOnly (b : Block Sym) : Nat → Option Sym := fun i =>
  match b i with
  | some (s, .era) => some s
  | _ => none

/-- The threat: the attacker holds `K0` but not `K_g`, so it can put any symbol at any
row under `K0`, while every symbol that opened under `K_g` is the sender's (AEAD). -/
def EraGenuine (cw : Nat → Sym) (b : Block Sym) : Prop := ∀ i s, b i = some (s, .era) → s = cw i

/-- The current rule (`receiver.c` `deliver_block`, `secure_link.py` `_emit`): no data
row or repair (`keyRows ≤ i < m`) opened under `K0`. -/
def currentRule (keyRows m : Nat) (b : Block Sym) : Prop :=
  ∀ i s, keyRows ≤ i → i < m → b i ≠ some (s, .k0)

/-! ## The counterexample -/

set_option linter.unusedSimpArgs false in
/-- `k = 2`, `m = 3`: row 0 the key row, row 1 the data row, row 2 the parity. -/
def xorCode : Code Bool 2 where
  isCodeword cw := cw 2 = (cw 0 ^^ cw 1)
  enough x := ((x 0).isSome && (x 1).isSome) || ((x 0).isSome && (x 2).isSome) ||
              ((x 1).isSome && (x 2).isSome)
  dec x j :=
    if j = 0 then (match x 0 with | some a => a | none => ((x 1).getD false ^^ (x 2).getD false))
    else (match x 1 with | some b => b | none => ((x 0).getD false ^^ (x 2).getD false))
  correct := by
    intro cw hcw x hen hx j hj
    have e0 := hx 0; have e1 := hx 1; have e2 := hx 2
    cases h0 : x 0 <;> cases h1 : x 1 <;> cases h2 : x 2 <;>
      simp only [h0, h1, h2, Option.isSome_none, Option.isSome_some, Bool.and_false,
        Bool.false_and, Bool.or_false, Bool.and_self, Bool.or_true, Bool.true_or,
        reduceCtorEq] at hen <;>
      simp only [h0, h1, h2, Option.some.injEq, forall_eq', reduceCtorEq] at e0 e1 e2 <;>
      (have : j = 0 ∨ j = 1 := by omega) <;>
      rcases this with rfl | rfl <;> simp [h0, h1, h2, e0, e1, e2, hcw] <;>
      cases cw 0 <;> cases cw 1 <;> decide

/-- The sender's block: key row `false`, data row `false`, parity `false`. -/
def honest : Nat → Bool := fun _ => false

/-- What the receiver gets: a key row replaced under `K0`, the data row dropped, the
genuine parity under `K_g`. -/
def attacked : Block Bool := fun i =>
  if i = 0 then some (true, .k0) else if i = 2 then some (false, .era) else none

/-- **The current rule does not protect rebuilt data against a holder of `K0`.** -/
theorem current_rule_unsound :
    xorCode.isCodeword honest ∧ EraGenuine honest attacked ∧ currentRule 1 3 attacked ∧
      xorCode.enough (syms attacked) = true ∧ xorCode.dec (syms attacked) 1 ≠ honest 1 := by
  refine ⟨rfl, ?_, ?_, rfl, by decide⟩
  · intro i s h
    unfold attacked at h
    by_cases h0 : i = 0
    · simp [h0] at h
    · by_cases h2 : i = 2
      · simp [h2] at h; simp [honest, h]
      · simp [h0, h2] at h
  · intro i s h1 h2 h
    unfold attacked at h
    by_cases h0 : i = 0
    · omega
    · by_cases h2' : i = 2
      · simp [h2'] at h
      · simp [h0, h2'] at h

/-! ## A sound rule -/

/-- Deliver data row `j` if it opened under `K_g`; otherwise rebuild it from the
symbols that opened under `K_g` alone, if there are enough; otherwise not at all. -/
def deliverFixed {k : Nat} (C : Code Sym k) (b : Block Sym) (j : Nat) : Option Sym :=
  match b j with
  | some (s, .era) => some s
  | _ => if C.enough (eraOnly b) then some (C.dec (eraOnly b) j) else none

/-- A row rebuilt from `K_g` symbols alone is the sender's. -/
theorem rebuilt_sound {k : Nat} (C : Code Sym k) (cw : Nat → Sym) (hcw : C.isCodeword cw)
    (b : Block Sym) (hg : EraGenuine cw b) (j : Nat) (hj : j < k)
    (hen : C.enough (eraOnly b) = true) : C.dec (eraOnly b) j = cw j := by
  apply C.correct cw hcw (eraOnly b) hen _ j hj
  intro i s hi
  unfold eraOnly at hi
  cases hb : b i with
  | none => rw [hb] at hi; cases hi
  | some p =>
    rcases p with ⟨s', _ | _⟩
    · rw [hb] at hi; cases hi
    · rw [hb] at hi; cases hi; exact hg i _ hb

/-- **Every row the fixed rule delivers is the sender's**, for any correct decoder and
whatever the holder of `K0` puts in key rows or anywhere else. -/
theorem fixed_rule_sound {k : Nat} (C : Code Sym k) (cw : Nat → Sym) (hcw : C.isCodeword cw)
    (b : Block Sym) (hg : EraGenuine cw b) (j : Nat) (hj : j < k) (s : Sym)
    (h : deliverFixed C b j = some s) : s = cw j := by
  have rest : (if C.enough (eraOnly b) then some (C.dec (eraOnly b) j) else none) = some s →
      s = cw j := by
    intro h'
    cases hen : C.enough (eraOnly b)
    · rw [hen] at h'; cases h'
    · rw [hen] at h'; cases h'; exact rebuilt_sound C cw hcw b hg j hj hen
  unfold deliverFixed at h
  cases hb : b j with
  | none => rw [hb] at h; exact rest h
  | some p =>
    rcases p with ⟨s', _ | _⟩
    · rw [hb] at h; exact rest h
    · rw [hb] at h; cases h; exact hg j _ hb

/-- In an era sealed under `K0` nothing opens under `K_g`, so the fixed rule delivers
nothing there, whatever arrives: the bootstrap property of section 2 is kept. -/
theorem fixed_rule_K0_era {k : Nat} (C : Code Sym k) (b : Block Sym)
    (hk0 : ∀ i s, b i ≠ some (s, .era)) (hne : C.enough (fun _ => none) = false) (j : Nat) :
    deliverFixed C b j = none := by
  have : eraOnly b = fun _ => none := by
    funext i; unfold eraOnly
    cases hb : b i with
    | none => rfl
    | some p =>
      rcases p with ⟨s', _ | _⟩
      · rfl
      · exact absurd hb (hk0 i s')
  unfold deliverFixed
  cases hb : b j with
  | none => simp only [this, hne]; rfl
  | some p =>
    rcases p with ⟨s', _ | _⟩
    · simp only [this, hne]; rfl
    · exact absurd hb (hk0 j s')

end CdsLink.Delivery
