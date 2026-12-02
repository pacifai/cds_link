/-!
# The key derivations in a symbolic (Dolev–Yao) model (PROTOCOL-edge.md 2, 5.6, 8)

Messages are terms; the attacker derives new terms only by the rules of `Derives`:

* X25519: from a scalar `a` and a public key `g^b`, the shared value `g^(ab)`.  Nothing
  else: no discrete logarithm and no Diffie–Hellman shortcut (the CDH assumption), and a
  shared value is the same term from either side.
* ML-KEM: encapsulating needs the public key and the coins; decapsulating needs the
  decapsulation key.  The shared secret is learnt in no other way (IND-CCA).
* SHA-256 and HKDF: a hash of known terms; no inversion or collision (a random oracle).
* A *quantum* attacker additionally takes discrete logarithms: `g^a` gives `a`.
  ML-KEM, the hashes and the symmetric secrets (PSK shares, the pair secret) are unaffected.

`good S q` is a set of terms closed under every rule, given known atoms `S`
(`derives_good`); a term outside it cannot be derived.  Each negative theorem below is then
a computation (`not_derives rfl`); each positive one is an explicit derivation.

Atoms in the scenarios:

| atom | what it is |
|---|---|
| 0 | the sender's X25519 identity secret `s_S` |
| 1 | the receiver's X25519 identity secret `s_R` |
| 2 | the receiver's ephemeral X25519 secret `dk_j` (its public half begins `EK(j)`) |
| 3 | the sender's fresh X25519 secret (its public half begins `CT`) |
| 4 | the receiver's ephemeral ML-KEM decapsulation key (its public half is in `EK`) |
| 5 | the sender's ML-KEM coins for `kem_ee` |
| 6, 7 | PSK shares `a` and `b` |
| 8 | the attacker's own X25519 secret |
| 9 | the attacker's own ML-KEM decapsulation key |
| 10 | the pair secret, in both ends' quantum-safe key files |
| 11 | the sender's static ML-KEM decapsulation key (quantum-safe key file) |
| 12 | the receiver's static ML-KEM decapsulation key (quantum-safe key file) |
| 13 | the sender's coins for `kem_es`, encapsulated to the receiver's static key (in `CT`) |
| 14 | the receiver's coins for `kem_se`, encapsulated to the sender's static key (in `EK`) |
| 15 | the attacker's own coins |

A quantum-safe key file holds atoms 0 (or 1), 10 and 11 (or 12), plus PSK share `a`.  Every
theorem below except `one_share_no_psk` hands the attacker the *whole* PSK, which is more than
a key file gives.

The terms follow `core/primitives/src/kdf.c`: `psk` is `kdf_psk_from_shares`, `staticSS` is
`kdf_pq_static_secret` (or the X25519 static secret alone), `root` is `kdf_root`, `K0` and `Kg`
are `kdf_packet_key` (with an all-zero secret for `K0`), and `ssC` and `ssQ` are
`kdf_era_secret`.
-/

namespace CdsLink.Symbolic

inductive Msg where
  | const : Nat → Msg              -- public constants: labels, run ids, ZERO32
  | sec   : Nat → Msg              -- a secret scalar, seed, coins or key
  | pub   : Nat → Msg              -- the X25519 public key of a scalar
  | dh    : Nat → Nat → Msg        -- an X25519 shared value, kept with the smaller atom first
  | kpk   : Nat → Msg              -- an ML-KEM encapsulation key
  | kct   : Nat → Nat → Msg        -- an ML-KEM ciphertext: to key `a`, with coins `r`
  | kss   : Nat → Nat → Msg        -- its shared secret
  | hash  : List Msg → Msg         -- SHA-256 / HKDF of the listed inputs

/-- `X25519(a, g^b)`, the same term from either side. -/
def mkDH (a b : Nat) : Msg := if a ≤ b then .dh a b else .dh b a

theorem mkDH_comm (a b : Nat) : mkDH a b = mkDH b a := by
  unfold mkDH
  by_cases h1 : a ≤ b <;> by_cases h2 : b ≤ a <;> simp [h1, h2]
  · omega
  · exfalso; omega

inductive Derives (q : Bool) (K : Msg → Prop) : Msg → Prop
  | know  {m}   : K m → Derives q K m
  | const (n)   : Derives q K (.const n)
  | pub   {a}   : Derives q K (.sec a) → Derives q K (.pub a)
  | dh    {a b} : Derives q K (.sec a) → Derives q K (.pub b) → Derives q K (mkDH a b)
  | kpk   {a}   : Derives q K (.sec a) → Derives q K (.kpk a)
  | encCt {a r} : Derives q K (.kpk a) → Derives q K (.sec r) → Derives q K (.kct a r)
  | encSs {a r} : Derives q K (.kpk a) → Derives q K (.sec r) → Derives q K (.kss a r)
  | dec   {a r} : Derives q K (.sec a) → Derives q K (.kct a r) → Derives q K (.kss a r)
  | hash  (l : List Msg) : (∀ x ∈ l, Derives q K x) → Derives q K (.hash l)
  /-- A quantum computer: the discrete logarithm. -/
  | dlog  {a}   : q = true → Derives q K (.pub a) → Derives q K (.sec a)

/-- X25519 scalars (the quantum attacker's discrete logarithm applies to these). -/
def isDH (a : Nat) : Bool := a == 0 || a == 1 || a == 2 || a == 3 || a == 8

mutual
/-- Terms the attacker may hold when it knows exactly the atoms `S`. -/
def good (S : Nat → Bool) (q : Bool) : Msg → Bool
  | .const _ => true
  | .sec a   => S a || (q && isDH a)
  | .pub a   => isDH a || S a
  | .dh a b  => S a || S b || q
  | .kpk _   => true
  | .kct _ _ => true
  | .kss a r => S a || S r || (q && (isDH a || isDH r))
  | .hash l  => goodList S q l
def goodList (S : Nat → Bool) (q : Bool) : List Msg → Bool
  | []      => true
  | x :: xs => good S q x && goodList S q xs
end

theorem goodList_iff (S : Nat → Bool) (q : Bool) (l : List Msg) :
    goodList S q l = true ↔ ∀ x ∈ l, good S q x = true := by
  induction l with
  | nil => simp [goodList]
  | cons x xs ih => simp [goodList, ih]

theorem good_mkDH (S : Nat → Bool) (q : Bool) (a b : Nat) :
    good S q (mkDH a b) = (S a || S b || q) := by
  unfold mkDH
  split <;> simp [good] <;> cases S a <;> cases S b <;> simp

/-- **The closure lemma**: everything derivable from good knowledge is good. -/
theorem derives_good {S : Nat → Bool} {q : Bool} {K : Msg → Prop}
    (hK : ∀ m, K m → good S q m = true) {m : Msg} (h : Derives q K m) : good S q m = true := by
  induction h with
  | know hk => exact hK _ hk
  | const => simp [good]
  | pub _ ih =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih ⊢
    rcases ih with h | ⟨_, h⟩
    · exact Or.inr h
    · exact Or.inl h
  | dh h1 _ ih1 _ =>
    rw [good_mkDH]
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih1 ⊢
    rcases ih1 with h | ⟨h, _⟩
    · exact Or.inl (Or.inl h)
    · exact Or.inr h
  | kpk => simp [good]
  | encCt => simp [good]
  | encSs _ _ _ ih2 =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih2 ⊢
    rcases ih2 with h | ⟨hq, h⟩
    · exact Or.inl (Or.inr h)
    · exact Or.inr ⟨hq, Or.inr h⟩
  | dec _ _ ih1 _ =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih1 ⊢
    rcases ih1 with h | ⟨hq, h⟩
    · exact Or.inl (Or.inl h)
    · exact Or.inr ⟨hq, Or.inl h⟩
  | hash l _ ih =>
    simp only [good]
    exact (goodList_iff S q l).mpr ih
  | dlog hq _ ih =>
    simp only [good, Bool.or_eq_true, Bool.and_eq_true] at ih ⊢
    subst hq
    rcases ih with h | h
    · exact Or.inr ⟨rfl, h⟩
    · exact Or.inl h

/-! ## The protocol's terms (section 2) -/

def L_ERA : Nat := 100   -- "udp-link/v9 era secret"
def L_PSK : Nat := 101   -- "udp-link/v9 psk"
def L_ROOT : Nat := 102  -- "udp-link/v9 root"
def L_PK : Nat := 103    -- "udp-link/v9 packet key"
def ZERO32 : Nat := 104
def L_PQS : Nat := 105   -- "udp-link/v9 pq static"
def RUN : Nat := 200     -- the sender's run_id (public)

/-- The PSK from its two shares (`kdf_psk_from_shares`). -/
def psk : Msg := .hash [.const L_PSK, .sec 6, .sec 7]

/-- The X25519 static secret between the two identities. -/
def staticX : Msg := mkDH 0 1

/-- `static_ss`: classically the X25519 static secret; in quantum-safe mode that mixed
with the pair secret (`kdf_pq_static_secret`). -/
def staticSS : Bool → Msg
  | false => staticX
  | true  => .hash [.const L_PQS, staticX, .sec 10]

/-- `kdf_root`: HKDF with the run id as salt, over the PSK and `static_ss`. -/
def root (pq : Bool) : Msg := .hash [.const L_ROOT, .const RUN, psk, staticSS pq]
/-- `kdf_packet_key` with an all-zero secret. -/
def K0 (pq : Bool) : Msg := .hash [.const L_PK, .const ZERO32, root pq]
/-- `kdf_packet_key` with the era secret `ss`. -/
def Kg (pq : Bool) (ss : Msg) : Msg := .hash [.const L_PK, ss, root pq]

/-- The era secret, classical, from its three X25519 terms (`kdf_era_secret`). -/
def ssC (ee es se : Msg) : Msg := .hash [.const L_ERA, ee, es, se]
/-- The era secret, hybrid: the three X25519 terms and the three ML-KEM terms
(`kdf_era_secret`). -/
def ssQ (ee es se kee kes kse : Msg) : Msg := .hash [.const L_ERA, ee, es, se, kee, kes, kse]

/-- The honest exchange as the sender computes it (`exchange_encaps`):
`ee = X25519(fresh, EK)`, `es = X25519(fresh, receiver identity)`, `se = X25519(sender
identity, EK)`; in quantum-safe mode also `kem_ee` encapsulated to the ephemeral key in `EK`,
`kem_es` encapsulated to the receiver's static key, and `kem_se` decapsulated from the
ciphertext in `EK` with the sender's static key. -/
def senderSS : Bool → Msg
  | false => ssC (mkDH 3 2) (mkDH 3 1) (mkDH 0 2)
  | true  => ssQ (mkDH 3 2) (mkDH 3 1) (mkDH 0 2) (.kss 4 5) (.kss 12 13) (.kss 11 14)

/-- The same as the receiver computes it (`exchange_decaps`): `X25519(dk, fresh)`,
`X25519(own identity, fresh)`, `X25519(dk, sender identity)`, and the decapsulations with
the ephemeral and static ML-KEM keys plus the `kem_se` kept with `dk`. -/
def receiverSS : Bool → Msg
  | false => ssC (mkDH 2 3) (mkDH 1 3) (mkDH 2 0)
  | true  => ssQ (mkDH 2 3) (mkDH 1 3) (mkDH 2 0) (.kss 4 5) (.kss 12 13) (.kss 11 14)

/-- **Correctness**: both ends derive the same era secret, hence the same `K_g`. -/
theorem era_secret_agrees (pq : Bool) : senderSS pq = receiverSS pq := by
  cases pq <;> simp [senderSS, receiverSS, mkDH_comm 3 2, mkDH_comm 3 1, mkDH_comm 0 2]

/-- An attacker posing as the sender: it sends `CT` from its own fresh scalar 8 and coins 15.
The receiver's era secret for it has `se = X25519(dk_j, sender identity)` and
`kem_se` from its own `EK`, encapsulated to the real sender's static key. -/
def forgedCTSS : Bool → Msg
  | false => ssC (mkDH 2 8) (mkDH 1 8) (mkDH 2 0)
  | true  => ssQ (mkDH 2 8) (mkDH 1 8) (mkDH 2 0) (.kss 4 15) (.kss 12 15) (.kss 11 14)

/-- An attacker posing as the receiver: it substitutes its own `EK` (scalar 8, ML-KEM key 9,
and an encapsulation to the sender's static key with its coins 15).  The sender's era secret
then has `es = X25519(fresh, receiver identity)` and `kem_es` encapsulated to the real
receiver's static key. -/
def substEKSS : Bool → Msg
  | false => ssC (mkDH 3 8) (mkDH 3 1) (mkDH 0 8)
  | true  => ssQ (mkDH 3 8) (mkDH 3 1) (mkDH 0 8) (.kss 9 5) (.kss 12 13) (.kss 11 15)

/-- Everything on the wire, and the long-term public keys.  It includes public values an
attacker may inject (its own `EK`, its encapsulations) and what the honest ends send in
reply, so every negative result below holds even against an attacker that has seen them. -/
def wire : List Msg :=
  [.pub 0, .pub 1, .pub 2, .pub 3, .kpk 4, .kct 4 5, .kpk 11, .kpk 12, .kct 11 14, .kct 12 13,
   .const RUN, .const L_ERA, .const L_PSK, .const L_ROOT, .const L_PK, .const L_PQS, .const ZERO32,
   -- the attacker's substituted EK and forged CT, and the sender's encapsulation to the former
   .pub 8, .kpk 9, .kct 9 5, .kct 11 15, .kct 12 15, .kct 4 15]

/-- The attacker's knowledge: the wire, plus the secret atoms in `stolen`. -/
def know (stolen : List Nat) (m : Msg) : Prop := m ∈ wire ∨ ∃ a ∈ stolen, m = .sec a

def S (stolen : List Nat) (a : Nat) : Bool := stolen.contains a

theorem know_good (stolen : List Nat) (q : Bool) :
    ∀ m, know stolen m → good (S stolen) q m = true := by
  have hw : ∀ m ∈ wire, good (S stolen) q m = true := by
    simp [wire, good, isDH]
  intro m hm
  rcases hm with h | ⟨a, ha, rfl⟩
  · exact hw m h
  · simp [good, S, ha]

/-- To show a term underivable, it suffices that it is not `good`. -/
theorem not_derives {stolen : List Nat} {q : Bool} {m : Msg}
    (h : good (S stolen) q m = false) : ¬ Derives q (know stolen) m := by
  intro hd
  have := derives_good (know_good stolen q) hd
  rw [h] at this
  cases this

/-! ### Building blocks for the positive results -/

theorem derives_wire {stolen : List Nat} {q : Bool} {m : Msg} (h : m ∈ wire) :
    Derives q (know stolen) m := .know (Or.inl h)

theorem derives_stolen {stolen : List Nat} {q : Bool} {a : Nat} (h : a ∈ stolen) :
    Derives q (know stolen) (.sec a) := .know (Or.inr ⟨a, h, rfl⟩)

theorem derives_psk {q : Bool} {K : Msg → Prop} (h6 : Derives q K (.sec 6)) (h7 : Derives q K (.sec 7)) :
    Derives q K psk := by
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl
  · exact .const _
  · exact h6
  · exact h7

theorem derives_root {q : Bool} {K : Msg → Prop} (pq : Bool) (hpsk : Derives q K psk)
    (hsx : Derives q K staticX) (hpair : pq = true → Derives q K (.sec 10)) :
    Derives q K (root pq) := by
  have hss : Derives q K (staticSS pq) := by
    cases pq
    · exact hsx
    · apply Derives.hash; intro x hx; simp at hx
      rcases hx with rfl | rfl | rfl
      · exact .const _
      · exact hsx
      · exact hpair rfl
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl | rfl
  · exact .const _
  · exact .const _
  · exact hpsk
  · exact hss

theorem derives_K0 {q : Bool} {K : Msg → Prop} {pq : Bool} (hroot : Derives q K (root pq)) :
    Derives q K (K0 pq) := by
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl
  · exact .const _
  · exact .const _
  · exact hroot

theorem derives_Kg {q : Bool} {K : Msg → Prop} {pq : Bool} {ss : Msg} (hss : Derives q K ss)
    (hroot : Derives q K (root pq)) : Derives q K (Kg pq ss) := by
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl
  · exact .const _
  · exact hss
  · exact hroot

/-- The quantum attacker computes any X25519 shared value between public keys on the wire. -/
theorem quantum_dh {stolen : List Nat} (a b : Nat) (ha : Msg.pub a ∈ wire) (hb : Msg.pub b ∈ wire) :
    Derives true (know stolen) (mkDH a b) :=
  .dh (.dlog rfl (derives_wire ha)) (derives_wire hb)

/-! ## Results: classical attacker -/

/-- **Forward secrecy.**  After the era, with its ephemeral secrets wiped, an attacker who
learns *both* ends' complete key files and *both* PSK shares still cannot derive `K_g`, in
either mode: `ee` needs the fresh secret or `dk_j`, and `kem_ee` the ephemeral ML-KEM key or
the sender's coins. -/
theorem forward_secrecy (pq : Bool) :
    ¬ Derives false (know [0, 1, 6, 7, 10, 11, 12]) (Kg pq (senderSS pq)) := by
  apply not_derives; cases pq <;> rfl

/-- **The receiver's key file does not let its holder pose as the sender.**  An attacker with
the receiver's identity secrets (X25519, static ML-KEM, the pair secret), the whole PSK and
its own fresh keys sends a forged `CT`; the receiver's era secret for it has
`se = X25519(dk_j, sender identity)`, which needs `s_S` or `dk_j`, and in quantum-safe mode
`kem_se`, which needs the sender's static ML-KEM key. -/
theorem no_forged_era_from_receiver_keys (pq : Bool) :
    ¬ Derives false (know [1, 6, 7, 8, 9, 10, 12, 15]) (Kg pq (forgedCTSS pq)) := by
  apply not_derives; cases pq <;> rfl

/-- ... although that attacker does hold `K0` (so a key row, or a `K0`-era row, is readable
and forgeable by it: hence "no application data under `K0`"). -/
theorem receiver_keys_give_K0 (pq : Bool) : Derives false (know [1, 6, 7, 10]) (K0 pq) := by
  apply derives_K0
  apply derives_root pq (derives_psk (derives_stolen (by simp)) (derives_stolen (by simp)))
  · have := Derives.dh (q := false) (K := know [1, 6, 7, 10]) (derives_stolen (a := 1) (by simp))
      (derives_wire (m := .pub 0) (by simp [wire]))
    rw [mkDH_comm] at this; exact this
  · intro _; exact derives_stolen (by simp)

/-- **The sender's key file does not let its holder pose as the receiver.**  An attacker with
the sender's identity secrets and the whole PSK substitutes its own `EK`; the sender's era
secret then has `es = X25519(fresh, receiver identity)`, which needs the fresh secret or
`s_R`, and in quantum-safe mode `kem_es`, which needs the receiver's static ML-KEM key. -/
theorem no_read_from_sender_keys (pq : Bool) :
    ¬ Derives false (know [0, 6, 7, 8, 9, 10, 11, 15]) (Kg pq (substEKSS pq)) := by
  apply not_derives; cases pq <;> rfl

/-- **One PSK share gives nothing**: with one share and both ends' key files, the PSK, and so
`K0`, stay out of reach. -/
theorem one_share_no_psk (pq : Bool) :
    ¬ Derives false (know [0, 1, 6, 10, 11, 12]) psk ∧ ¬ Derives false (know [0, 1, 6, 10, 11, 12]) (K0 pq) := by
  refine ⟨not_derives rfl, not_derives ?_⟩; cases pq <;> rfl

/-- **The whole PSK without a key file does not give `K0`**, in either mode. -/
theorem psk_alone_no_K0 (pq : Bool) : ¬ Derives false (know [6, 7]) (K0 pq) := by
  apply not_derives; cases pq <;> rfl

/-! ## Results: quantum attacker -/

/-- **Harvest now, decrypt later.**  A quantum attacker who records everything and later
holds both key files and the whole PSK cannot derive a hybrid era key: `kem_ee` needs the
ephemeral decapsulation key or the sender's coins, both wiped. -/
theorem quantum_passive_pq : ¬ Derives true (know [0, 1, 6, 7, 10, 11, 12]) (Kg true (senderSS true)) :=
  not_derives rfl

/-- ... while in classical mode that attacker recovers the era key from the PSK and public
values, with no key file: classical mode gives no quantum protection. -/
theorem quantum_breaks_classical : Derives true (know [6, 7]) (Kg false (senderSS false)) := by
  have hroot : Derives true (know [6, 7]) (root false) :=
    derives_root false (derives_psk (derives_stolen (by simp)) (derives_stolen (by simp)))
      (quantum_dh 0 1 (by simp [wire]) (by simp [wire])) (fun h => by cases h)
  apply derives_Kg _ hroot
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl | rfl
  · exact .const _
  · exact quantum_dh 3 2 (by simp [wire]) (by simp [wire])
  · exact quantum_dh 3 1 (by simp [wire]) (by simp [wire])
  · exact quantum_dh 0 2 (by simp [wire]) (by simp [wire])

/-- **The classical-mode gap: an active quantum attacker with the whole PSK** (one reason
section 8 switches classical mode off).  It takes both identity secrets from their public
keys, so it holds `K0`; it substitutes its own `EK` in the key rows, and then derives the era
key the sender uses.
Classical mode has no pair secret and no ML-KEM identities to stop it. -/
theorem quantum_active_breaks_classical :
    Derives true (know [6, 7, 8, 9, 15]) (K0 false) ∧
    Derives true (know [6, 7, 8, 9, 15]) (Kg false (substEKSS false)) := by
  have hroot : Derives true (know [6, 7, 8, 9, 15]) (root false) :=
    derives_root false (derives_psk (derives_stolen (by simp)) (derives_stolen (by simp)))
      (quantum_dh 0 1 (by simp [wire]) (by simp [wire])) (fun h => by cases h)
  refine ⟨derives_K0 hroot, derives_Kg ?_ hroot⟩
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl | rfl
  · exact .const _
  · exact quantum_dh 3 8 (by simp [wire]) (by simp [wire])
  · exact quantum_dh 3 1 (by simp [wire]) (by simp [wire])
  · exact quantum_dh 0 8 (by simp [wire]) (by simp [wire])

/-- **Quantum-safe mode closes that gap (5.6, "Active, with the whole PSK but no key file").**
The same attacker, with the whole PSK, a quantum computer and its own keys, derives neither
`K0` nor the era key of a substituted `EK` nor that of a forged `CT`: `root` needs the pair
secret, which is in no public value. -/
theorem quantum_psk_no_K0_pq :
    ¬ Derives true (know [6, 7, 8, 9, 15]) (K0 true) ∧
    ¬ Derives true (know [6, 7, 8, 9, 15]) (Kg true (substEKSS true)) ∧
    ¬ Derives true (know [6, 7, 8, 9, 15]) (Kg true (forgedCTSS true)) :=
  ⟨not_derives rfl, not_derives rfl, not_derives rfl⟩

/-- The pair secret is exactly what is missing: with it (one key file's worth beyond the
PSK), the quantum attacker holds `K0`, as 5.6 says of an attacker with the PSK and one end's
key file ("it can do what that end could"). -/
theorem quantum_pair_secret_gives_K0_pq : Derives true (know [6, 7, 10]) (K0 true) :=
  derives_K0 (derives_root true (derives_psk (derives_stolen (by simp)) (derives_stolen (by simp)))
    (quantum_dh 0 1 (by simp [wire]) (by simp [wire])) (fun _ => derives_stolen (by simp)))

/-- **5.6, "Active, with the PSK and one end's key file": the receiver's key file does not let
a quantum attacker pose as the sender.**  Every X25519 term falls to it, but `kem_se` needs
the sender's static ML-KEM key or the receiver's ephemeral coins. -/
theorem quantum_receiver_keyfile_no_forge_pq :
    ¬ Derives true (know [1, 6, 7, 8, 9, 10, 12, 15]) (Kg true (forgedCTSS true)) :=
  not_derives rfl

/-- **... and the sender's key file does not let a quantum attacker pose as the receiver**:
`kem_es` needs the receiver's static ML-KEM key or the sender's fresh coins. -/
theorem quantum_sender_keyfile_no_read_pq :
    ¬ Derives true (know [0, 6, 7, 8, 9, 10, 11, 15]) (Kg true (substEKSS true)) :=
  not_derives rfl

/-- Why the ephemeral secrets are wiped: with the sender's `kem_ee` coins added to what
`quantum_passive_pq` gives, the hybrid era key falls.  The sender wipes its one-time secrets
at once; the receiver its `EK` secret after `KEEP_DK` eras (2.3, 4.1). -/
theorem ephemeral_secrets_matter :
    Derives true (know [0, 1, 6, 7, 10, 11, 12, 5]) (Kg true (senderSS true)) := by
  have s : ∀ a, a ∈ [0, 1, 6, 7, 10, 11, 12, 5] → Derives true (know [0, 1, 6, 7, 10, 11, 12, 5]) (.sec a) :=
    fun a ha => derives_stolen ha
  have hroot : Derives true (know [0, 1, 6, 7, 10, 11, 12, 5]) (root true) :=
    derives_root true (derives_psk (s 6 (by simp)) (s 7 (by simp)))
      (quantum_dh 0 1 (by simp [wire]) (by simp [wire])) (fun _ => s 10 (by simp))
  apply derives_Kg _ hroot
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact .const _
  · exact quantum_dh 3 2 (by simp [wire]) (by simp [wire])
  · exact quantum_dh 3 1 (by simp [wire]) (by simp [wire])
  · exact quantum_dh 0 2 (by simp [wire]) (by simp [wire])
  · exact .encSs (derives_wire (by simp [wire])) (s 5 (by simp))
  · exact .dec (s 12 (by simp)) (derives_wire (by simp [wire]))
  · exact .dec (s 11 (by simp)) (derives_wire (by simp [wire]))

end CdsLink.Symbolic
