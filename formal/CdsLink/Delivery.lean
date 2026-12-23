/-!
# Delivery and erasure decoding against a holder of `K0` (PROTOCOL-edge.md 2, 4.2 step 5, 5.6)

A receiver delivers application data only from a block in which every data row and every
repair opened under `K_g` (4.2 step 5).  The aim was that a holder of `K0` (the PSK and one
identity secret) could neither read nor inject application data.

**Key rows are always under `K0`, and the erasure decoder uses them**: `rs_decode` takes the `k`
present symbols with the lowest indices, key rows first.  When a data row is missing, every
rebuilt data row is a linear combination that includes the key rows.  So a holder of `K0` on the
path who replaces a key row and drops a data row shifts the rebuilt data by an amount of its
choosing.  The flaw is accepted and documented in 5.6 (`formal/README.md`, finding 1), and the
rule is unchanged (`receiver.c` `deliver_block`, `block.c` `deliver`).

Main results, most important first:

* `current_rule_unsound`: a counterexample with a genuine MDS code, a single XOR parity (the
  Reed–Solomon code with `r = 1`).  The block passes the current rule, yet the delivered data
  row is not the sender's.  `scripts/k0_keyrow_malleability.py` does the same with the real
  code and presets, turning "PAY 100 TO ALICE" into "PAY 900 TO MALLO".
* `fixed_rule_sound`: a rule that delivers a data row only if it opened under `K_g` or was
  rebuilt **from `K_g` symbols alone** delivers only the sender's data, for any decoder that is
  correct on genuine symbols.

Assumptions:

* The attacker holds `K0` but not `K_g`, and a symbol that opens under `K_g` at row `i` is
  the sender's symbol `i` (`EraGenuine`).  This rests on AEAD integrity and on the nonce,
  which binds the symbol to its row.
* The decoder is correct: given enough present symbols, all from one codeword, it returns
  that codeword's rows `0` to `k − 1` (`Code.correct`).  Nothing more is assumed about it.
-/

namespace CdsLink.Delivery

/-- An erasure code: which words are codewords, when enough symbols are present to decode,
and a decoder that is then correct (`correct`). -/
structure Code (Sym : Type) (k : Nat) where
  isCodeword : (Nat → Sym) → Prop
  enough     : (Nat → Option Sym) → Bool
  dec        : (Nat → Option Sym) → Nat → Sym
  correct    : ∀ cw, isCodeword cw → ∀ x, enough x = true →
                 (∀ i s, x i = some s → s = cw i) → ∀ j, j < k → dec x j = cw j

/-- The key a received symbol opened under. -/
inductive Label | k0 | era
  deriving DecidableEq

/-- A received block: for each row index, the symbol received there, if any, and the key it
opened under. -/
abbrev Block (Sym : Type) := Nat → Option (Sym × Label)

variable {Sym : Type}

def syms (b : Block Sym) : Nat → Option Sym := fun i => (b i).map Prod.fst

def eraOnly (b : Block Sym) : Nat → Option Sym := fun i =>
  match b i with
  | some (s, .era) => some s
  | _ => none

/-- The threat: the attacker can put any symbol at any row under `K0`, but every symbol that
opened under `K_g` at row `i` is the sender's symbol `cw i` (by AEAD). -/
def EraGenuine (cw : Nat → Sym) (b : Block Sym) : Prop := ∀ i s, b i = some (s, .era) → s = cw i

/-- The current rule (`receiver.c` `deliver_block`, `secure_link.py` `_emit`): no data row or
repair, that is no row `i` with `keyRows ≤ i < m`, opened under `K0`. -/
def currentRule (keyRows m : Nat) (b : Block Sym) : Prop :=
  ∀ i s, keyRows ≤ i → i < m → b i ≠ some (s, .k0)

/-! ## The counterexample -/

/-- The code with `k = 2` and `m = 3`: row 0 is the key row, row 1 the data row and row 2 the
parity (`row 2 = row 0 xor row 1`).  Any two rows determine the third. -/
def xorCode : Code Bool 2 where
  isCodeword cw := cw 2 = (cw 0 ^^ cw 1)
  enough x := ((x 0).isSome && (x 1).isSome) || ((x 0).isSome && (x 2).isSome) ||
              ((x 1).isSome && (x 2).isSome)
  dec x j :=
    if j = 0 then (match x 0 with | some a => a | none => ((x 1).getD false ^^ (x 2).getD false))
    else (match x 1 with | some b => b | none => ((x 0).getD false ^^ (x 2).getD false))
  correct := by
    intro cw hcw x hen hx j hj
    -- a present symbol is the codeword's: `x i = some (cw i)`
    have hx' : ∀ i, x i = none ∨ x i = some (cw i) := by
      intro i; cases h : x i with
      | none => exact Or.inl rfl
      | some s => exact Or.inr (by rw [hx i s h])
    -- `j` is row 0 or row 1; split on which of the three rows are present, then on the bits
    have hj' : j = 0 ∨ j = 1 := by omega
    rcases hj' with rfl | rfl <;>
      rcases hx' 0 with h0 | h0 <;> rcases hx' 1 with h1 | h1 <;> rcases hx' 2 with h2 | h2 <;>
      simp [h0, h1, h2] at hen ⊢ <;> rw [hcw] <;> cases cw 0 <;> cases cw 1 <;> rfl

/-- The sender's block: the key row, the data row and the parity are all `false`. -/
def honest : Nat → Bool := fun _ => false

/-- What the receiver gets: the key row replaced by the attacker under `K0`, the data row
dropped, and the genuine parity under `K_g`. -/
def attacked : Block Bool := fun i =>
  if i = 0 then some (true, .k0) else if i = 2 then some (false, .era) else none

/-- **The current rule does not protect rebuilt data against a holder of `K0`.**  The sender's
block is a codeword, every symbol that opened under `K_g` is genuine, and the attacked block
passes the current rule and can be decoded; yet the decoded data row differs from the
sender's. -/
theorem current_rule_unsound :
    xorCode.isCodeword honest ∧ EraGenuine honest attacked ∧ currentRule 1 3 attacked ∧
      xorCode.enough (syms attacked) = true ∧ xorCode.dec (syms attacked) 1 ≠ honest 1 := by
  refine ⟨rfl, ?_, ?_, rfl, by decide⟩
  · intro i s h
    by_cases h0 : i = 0 <;> by_cases h2 : i = 2 <;> simp_all [attacked, honest]
  · intro i s h1 h2 h
    by_cases h0 : i = 0 <;> by_cases h2' : i = 2 <;> simp_all [attacked]

/-! ## A sound rule -/

/-- The fixed rule for data row `j`: deliver the row as received if it opened under `K_g`;
otherwise rebuild it from the `K_g` symbols alone, or deliver nothing if they are too few. -/
def deliverFixed {k : Nat} (C : Code Sym k) (b : Block Sym) (j : Nat) : Option Sym :=
  match b j with
  | some (s, .era) => some s
  | _ => if C.enough (eraOnly b) then some (C.dec (eraOnly b) j) else none

/-- A row rebuilt from `K_g` symbols alone, when there are enough of them, is the sender's. -/
theorem rebuilt_sound {k : Nat} (C : Code Sym k) (cw : Nat → Sym) (hCodeword : C.isCodeword cw)
    (b : Block Sym) (hGenuine : EraGenuine cw b) (j : Nat) (hj : j < k)
    (hEnough : C.enough (eraOnly b) = true) : C.dec (eraOnly b) j = cw j := by
  apply C.correct cw hCodeword (eraOnly b) hEnough _ j hj
  intro i s hi
  unfold eraOnly at hi
  split at hi
  · cases hi; exact hGenuine i _ ‹_›
  · cases hi

/-- **Every row the fixed rule delivers is the sender's**, for any correct decoder and whatever
the holder of `K0` puts in key rows or anywhere else. -/
theorem fixed_rule_sound {k : Nat} (C : Code Sym k) (cw : Nat → Sym) (hCodeword : C.isCodeword cw)
    (b : Block Sym) (hGenuine : EraGenuine cw b) (j : Nat) (hj : j < k) (s : Sym)
    (hDelivered : deliverFixed C b j = some s) : s = cw j := by
  unfold deliverFixed at hDelivered
  split at hDelivered
  · -- the row opened under `K_g`
    cases hDelivered; exact hGenuine j _ ‹_›
  · -- the row was rebuilt, or nothing was delivered
    split at hDelivered
    · cases hDelivered; exact rebuilt_sound C cw hCodeword b hGenuine j hj ‹_›
    · cases hDelivered

/-- In an era sealed under `K0` nothing opens under `K_g`, so the fixed rule delivers nothing,
whatever arrives, provided the code cannot decode from no symbols at all (`hne`).  This keeps
the bootstrap property of section 2. -/
theorem fixed_rule_K0_era {k : Nat} (C : Code Sym k) (b : Block Sym)
    (hk0 : ∀ i s, b i ≠ some (s, .era)) (hne : C.enough (fun _ => none) = false) (j : Nat) :
    deliverFixed C b j = none := by
  have : eraOnly b = fun _ => none := by
    funext i; unfold eraOnly
    split
    · exact absurd ‹_› (hk0 i _)
    · rfl
  unfold deliverFixed
  split
  · exact absurd ‹_› (hk0 j _)
  · simp [this, hne]

end CdsLink.Delivery
