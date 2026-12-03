/-!
# The key derivations in a symbolic (Dolev–Yao) model (PROTOCOL-edge.md 2, 5.6, 8)

Messages are terms, and the attacker can derive new terms only by the rules of `Derives`:

* X25519: from a scalar `a` and a public key `g^b`, the attacker gets the shared value
  `g^(ab)`, and nothing else.  It cannot take discrete logarithms and has no other way to
  compute a Diffie–Hellman value (the CDH assumption).  A shared value is the same term
  whichever side computes it.
* ML-KEM: encapsulating needs the public key and the coins, and decapsulating needs the
  decapsulation key.  The shared secret cannot be learnt in any other way (IND-CCA).
* SHA-256 and HKDF: the attacker can hash known terms, but cannot invert a hash or find a
  collision (a random oracle).
* A *quantum* attacker can also take discrete logarithms: from `g^a` it gets `a`.  ML-KEM,
  the hashes and the symmetric secrets (the PSK shares and the pair secret) are unaffected.

Given the set `S` of atoms the attacker knows, `good S q` is a set of terms closed under
every rule (`derives_good`), so a term outside it cannot be derived.  Each negative theorem
below is then a computation (`not_derives`), and each positive one is an explicit derivation.
The impersonation theorems hold whatever `CT` or `EK` the attacker builds: one input of the
era secret is out of its reach whatever it chose, and a hash of it is too (`hash_not_good`).

The atoms used in the scenarios (their names are defined in `Atom` below):

| atom | name | what it is |
|---|---|---|
| 0 | `senderIdX` | the sender's X25519 identity secret `s_S` |
| 1 | `receiverIdX` | the receiver's X25519 identity secret `s_R` |
| 2 | `receiverEphX` | the receiver's ephemeral X25519 secret `dk_j` (its public half is the start of `EK(j)`) |
| 3 | `senderFreshX` | the sender's fresh X25519 secret (its public half is the start of `CT`) |
| 4 | `receiverEphKem` | the receiver's ephemeral ML-KEM decapsulation key (its public half is in `EK`) |
| 5 | `senderCoinsEE` | the sender's ML-KEM coins for `kem_ee` |
| 6, 7 | `pskA`, `pskB` | PSK shares `a` and `b` |
| 8 | `attackerX` | the attacker's own X25519 secret |
| 9 | `attackerKem` | the attacker's own ML-KEM decapsulation key |
| 10 | `pairSecret` | the pair secret, in both ends' quantum-safe key files |
| 11 | `senderStaticKem` | the sender's static ML-KEM decapsulation key (quantum-safe key file) |
| 12 | `receiverStaticKem` | the receiver's static ML-KEM decapsulation key (quantum-safe key file) |
| 13 | `senderCoinsES` | the sender's coins for `kem_es`, encapsulated to the receiver's static key (in `CT`) |
| 14 | `receiverCoinsSE` | the receiver's coins for `kem_se`, encapsulated to the sender's static key (in `EK`) |
| 15 | `attackerCoins` | the attacker's own coins |

An end's quantum-safe key file holds that end's X25519 identity secret, the pair secret, its
static ML-KEM key and PSK share `a` (`senderKeyFile`, `receiverKeyFile`).  Every theorem below
except `one_share_no_psk` hands the attacker the *whole* PSK (`wholePsk`), which is more than
a key file gives.

Assumptions: those of the symbolic model listed above (CDH for X25519, IND-CCA for ML-KEM,
hashes as random oracles).  Also, the attacker's knowledge is `know`: everything on the wire
(`wire`) plus the secret atoms it is handed.  A secret it is not handed, such as an ephemeral
key, is taken to have been wiped or never to have left its end.

The terms follow `core/primitives/src/kdf.c`: `psk` is `kdf_psk_from_shares`, `staticSS` is
`kdf_pq_static_secret` (or, in classical mode, the X25519 static secret alone), `root` is
`kdf_root`, `K0` and `Kg` are `kdf_packet_key` (with an all-zero secret for `K0`), and `ssC`
and `ssQ` are `kdf_era_secret`.
-/

namespace CdsLink.Symbolic

inductive Msg where
  | const : Nat → Msg              -- public constants: labels, run ids, ZERO32
  | sec   : Nat → Msg              -- a secret scalar, seed, coins or key
  | pub   : Nat → Msg              -- the X25519 public key of a scalar
  | dh    : Nat → Nat → Msg        -- an X25519 shared value, kept with the smaller atom first
  | kpk   : Nat → Msg              -- an ML-KEM encapsulation key
  | kct   : Nat → Nat → Msg        -- an ML-KEM ciphertext to key `a` with coins `r`
  | kss   : Nat → Nat → Msg        -- the shared secret of that ciphertext
  | hash  : List Msg → Msg         -- SHA-256 / HKDF of the listed inputs

/-- `X25519(a, g^b)`, built so that it is the same term from either side (`mkDH_comm`). -/
def mkDH (a b : Nat) : Msg := if a ≤ b then .dh a b else .dh b a

theorem mkDH_comm (a b : Nat) : mkDH a b = mkDH b a := by
  unfold mkDH
  by_cases h1 : a ≤ b <;> by_cases h2 : b ≤ a <;> simp [h1, h2]
  · omega
  · exfalso; omega

/-! ## The atoms -/

namespace Atom
abbrev senderIdX         : Nat := 0
abbrev receiverIdX       : Nat := 1
abbrev receiverEphX      : Nat := 2
abbrev senderFreshX      : Nat := 3
abbrev receiverEphKem    : Nat := 4
abbrev senderCoinsEE     : Nat := 5
abbrev pskA              : Nat := 6
abbrev pskB              : Nat := 7
abbrev attackerX         : Nat := 8
abbrev attackerKem       : Nat := 9
abbrev pairSecret        : Nat := 10
abbrev senderStaticKem   : Nat := 11
abbrev receiverStaticKem : Nat := 12
abbrev senderCoinsES     : Nat := 13
abbrev receiverCoinsSE   : Nat := 14
abbrev attackerCoins     : Nat := 15
end Atom

open Atom

/-- The secrets in the sender's quantum-safe key file. -/
abbrev senderKeyFile : List Nat := [senderIdX, pairSecret, senderStaticKem, pskA]
/-- The secrets in the receiver's quantum-safe key file. -/
abbrev receiverKeyFile : List Nat := [receiverIdX, pairSecret, receiverStaticKem, pskA]
/-- Both PSK shares. -/
abbrev wholePsk : List Nat := [pskA, pskB]
/-- The attacker's own secrets, used for the keys and ciphertexts it substitutes. -/
abbrev attackerOwn : List Nat := [attackerX, attackerKem, attackerCoins]

/-- What the attacker can do: `Derives q K m` says that from the terms `K` it can compute `m`,
using a quantum computer if `q` is true. -/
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
  /-- With a quantum computer: the discrete logarithm. -/
  | dlog  {a}   : q = true → Derives q K (.pub a) → Derives q K (.sec a)

/-- Whether atom `a` is an X25519 scalar.  The quantum attacker's discrete logarithm applies to
these. -/
def isDH (a : Nat) : Bool :=
  a == senderIdX || a == receiverIdX || a == receiverEphX || a == senderFreshX || a == attackerX

mutual
/-- The terms the attacker may hold when the atoms it knows are exactly those in `S`, with a
quantum computer if `q` is true. -/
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

/-- **The closure lemma**: if every term in `K` is good, then every term derivable from `K` is
good. -/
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
def psk : Msg := .hash [.const L_PSK, .sec pskA, .sec pskB]

/-- The X25519 static secret between the two identities. -/
def staticX : Msg := mkDH senderIdX receiverIdX

/-- `static_ss`: in classical mode, the X25519 static secret; in quantum-safe mode, the X25519
static secret mixed with the pair secret (`kdf_pq_static_secret`). -/
def staticSS : Bool → Msg
  | false => staticX
  | true  => .hash [.const L_PQS, staticX, .sec pairSecret]

/-- `kdf_root`: HKDF with the run id as salt, over the PSK and `static_ss`. -/
def root (pq : Bool) : Msg := .hash [.const L_ROOT, .const RUN, psk, staticSS pq]
/-- `kdf_packet_key` with an all-zero secret. -/
def K0 (pq : Bool) : Msg := .hash [.const L_PK, .const ZERO32, root pq]
/-- `kdf_packet_key` with the era secret `ss`. -/
def Kg (pq : Bool) (ss : Msg) : Msg := .hash [.const L_PK, ss, root pq]

/-- The classical era secret, from its three X25519 terms (`kdf_era_secret`). -/
def ssC (ee es se : Msg) : Msg := .hash [.const L_ERA, ee, es, se]
/-- The hybrid era secret, from the three X25519 terms and the three ML-KEM terms
(`kdf_era_secret`). -/
def ssQ (ee es se kee kes kse : Msg) : Msg := .hash [.const L_ERA, ee, es, se, kee, kes, kse]

/-- The era secret of the honest exchange, as the sender computes it (`exchange_encaps`).  It
uses `ee = X25519(fresh, EK)`, `es = X25519(fresh, receiver identity)` and
`se = X25519(sender identity, EK)`.  In quantum-safe mode it also uses three ML-KEM secrets:
`kem_ee`, encapsulated to the ephemeral key in `EK`; `kem_es`, encapsulated to the receiver's
static key; and `kem_se`, decapsulated from the ciphertext in `EK` with the sender's static
key. -/
def senderSS : Bool → Msg
  | false => ssC (mkDH senderFreshX receiverEphX) (mkDH senderFreshX receiverIdX)
                 (mkDH senderIdX receiverEphX)
  | true  => ssQ (mkDH senderFreshX receiverEphX) (mkDH senderFreshX receiverIdX)
                 (mkDH senderIdX receiverEphX) (.kss receiverEphKem senderCoinsEE)
                 (.kss receiverStaticKem senderCoinsES) (.kss senderStaticKem receiverCoinsSE)

/-- The same era secret as the receiver computes it (`exchange_decaps`), from
`X25519(dk, fresh)`, `X25519(own identity, fresh)` and `X25519(dk, sender identity)`.  In
quantum-safe mode it adds the secrets it decapsulates with its ephemeral and static ML-KEM
keys, and the `kem_se` it kept with `dk`. -/
def receiverSS : Bool → Msg
  | false => ssC (mkDH receiverEphX senderFreshX) (mkDH receiverIdX senderFreshX)
                 (mkDH receiverEphX senderIdX)
  | true  => ssQ (mkDH receiverEphX senderFreshX) (mkDH receiverIdX senderFreshX)
                 (mkDH receiverEphX senderIdX) (.kss receiverEphKem senderCoinsEE)
                 (.kss receiverStaticKem senderCoinsES) (.kss senderStaticKem receiverCoinsSE)

/-- **Correctness**: both ends derive the same era secret, hence the same `K_g`. -/
theorem era_secret_agrees (pq : Bool) : senderSS pq = receiverSS pq := by
  cases pq <;> simp [senderSS, receiverSS, mkDH_comm senderFreshX receiverEphX,
    mkDH_comm senderFreshX receiverIdX, mkDH_comm senderIdX receiverEphX]

/-- The era secret the receiver derives when an attacker poses as the sender.  The attacker
sends a `CT` built from a fresh scalar `x` and coins `r1` (for `kem_ee`) and `r2` (for
`kem_es`), which may be any atoms: its own (atoms 8 and 15, say) or honest ones it replays.
The receiver's era secret for that `CT` has `se = X25519(dk_j, sender identity)`, and `kem_se`
from the receiver's own `EK`, encapsulated to the real sender's static key; the attacker
chooses neither. -/
def forgedCTSS (x r1 r2 : Nat) : Bool → Msg
  | false => ssC (mkDH receiverEphX x) (mkDH receiverIdX x) (mkDH receiverEphX senderIdX)
  | true  => ssQ (mkDH receiverEphX x) (mkDH receiverIdX x) (mkDH receiverEphX senderIdX)
                 (.kss receiverEphKem r1) (.kss receiverStaticKem r2)
                 (.kss senderStaticKem receiverCoinsSE)

/-- The era secret the sender derives when an attacker poses as the receiver.  The attacker
substitutes an `EK` made from a scalar `x`, an ML-KEM key `k` and an encapsulation to the
sender's static key with coins `r`, which may again be any atoms (its own are atoms 8, 9 and
15).  The sender's era secret then has `es = X25519(fresh, receiver identity)`, and `kem_es`
encapsulated to the real receiver's static key; the attacker chooses neither. -/
def substEKSS (x k r : Nat) : Bool → Msg
  | false => ssC (mkDH senderFreshX x) (mkDH senderFreshX receiverIdX) (mkDH senderIdX x)
  | true  => ssQ (mkDH senderFreshX x) (mkDH senderFreshX receiverIdX) (mkDH senderIdX x)
                 (.kss k senderCoinsEE) (.kss receiverStaticKem senderCoinsES)
                 (.kss senderStaticKem r)

/-- Everything on the wire, plus the long-term public keys.  The list includes the public
values an attacker may inject (its own `EK` and its encapsulations) and what the honest ends
send in reply.  So every negative result below holds even against an attacker that has seen
all of these.  When the attacker's choices in `forgedCTSS` and `substEKSS` are other atoms, the
list need not grow: every ML-KEM key and ciphertext is public in `good` below, and the public
key of a scalar is either on the list or one the attacker could not have made. -/
def wire : List Msg :=
  [-- the honest exchange: public keys, and the ML-KEM keys and ciphertexts in `EK` and `CT`
   .pub senderIdX, .pub receiverIdX, .pub receiverEphX, .pub senderFreshX,
   .kpk receiverEphKem, .kct receiverEphKem senderCoinsEE, .kpk senderStaticKem,
   .kpk receiverStaticKem, .kct senderStaticKem receiverCoinsSE,
   .kct receiverStaticKem senderCoinsES,
   -- public constants
   .const RUN, .const L_ERA, .const L_PSK, .const L_ROOT, .const L_PK, .const L_PQS, .const ZERO32,
   -- the attacker's substituted EK and forged CT, and the sender's encapsulation to that EK
   .pub attackerX, .kpk attackerKem, .kct attackerKem senderCoinsEE,
   .kct senderStaticKem attackerCoins, .kct receiverStaticKem attackerCoins,
   .kct receiverEphKem attackerCoins]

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

/-- A term that is not `good` for the stolen atoms cannot be derived from `know stolen`. -/
theorem not_derives {stolen : List Nat} {q : Bool} {m : Msg}
    (h : good (S stolen) q m = false) : ¬ Derives q (know stolen) m := by
  intro hd
  have := derives_good (know_good stolen q) hd
  rw [h] at this
  cases this

/-- A hash with an input that is not good is not good. -/
theorem hash_not_good {S : Nat → Bool} {q : Bool} {l : List Msg} (m : Msg) (hm : m ∈ l)
    (h : good S q m = false) : good S q (.hash l) = false := by
  cases hg : good S q (.hash l)
  · rfl
  · simp only [good] at hg
    have := (goodList_iff S q l).mp hg m hm
    rw [h] at this; cases this

/-! ### Building blocks for the positive results -/

theorem derives_wire {stolen : List Nat} {q : Bool} {m : Msg} (h : m ∈ wire) :
    Derives q (know stolen) m := .know (Or.inl h)

theorem derives_stolen {stolen : List Nat} {q : Bool} {a : Nat} (h : a ∈ stolen) :
    Derives q (know stolen) (.sec a) := .know (Or.inr ⟨a, h, rfl⟩)

theorem derives_psk {q : Bool} {K : Msg → Prop} (h6 : Derives q K (.sec pskA)) (h7 : Derives q K (.sec pskB)) :
    Derives q K psk := by
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl
  · exact .const _
  · exact h6
  · exact h7

theorem derives_root {q : Bool} {K : Msg → Prop} (pq : Bool) (hpsk : Derives q K psk)
    (hsx : Derives q K staticX) (hpair : pq = true → Derives q K (.sec pairSecret)) :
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

/-- The quantum attacker can compute the X25519 shared value of any two public keys on the
wire. -/
theorem quantum_dh {stolen : List Nat} (a b : Nat) (ha : Msg.pub a ∈ wire) (hb : Msg.pub b ∈ wire) :
    Derives true (know stolen) (mkDH a b) :=
  .dh (.dlog rfl (derives_wire ha)) (derives_wire hb)

/-! ## Results: classical attacker -/

/-- **Forward secrecy.**  Once the era is over and its ephemeral secrets are wiped, an
attacker who learns *both* ends' complete key files and *both* PSK shares still cannot derive
`K_g`, in either mode.  This is because `ee` needs the fresh secret or `dk_j`, and `kem_ee`
needs the ephemeral ML-KEM key or the sender's coins. -/
theorem forward_secrecy (pq : Bool) :
    ¬ Derives false (know (senderKeyFile ++ receiverKeyFile ++ wholePsk)) (Kg pq (senderSS pq)) := by
  apply not_derives; cases pq <;> rfl

/-- **The receiver's key file does not let its holder pose as the sender.**  Suppose an
attacker with the receiver's key file (X25519 identity, static ML-KEM key and pair secret),
the whole PSK and its own fresh keys sends a forged `CT`, whatever scalar and coins it builds
it from.  The receiver's era secret for that `CT` has `se = X25519(dk_j, sender identity)`,
which needs `s_S` or `dk_j`.  (In quantum-safe mode it also has `kem_se`, which needs the
sender's static ML-KEM key or the receiver's ephemeral coins.)  The review of 2026-12-03
proved this form, over every choice, in place of one fixed forgery. -/
theorem no_forged_era_from_receiver_keys (pq : Bool) (x r1 r2 : Nat) :
    ¬ Derives false (know (receiverKeyFile ++ wholePsk ++ attackerOwn))
      (Kg pq (forgedCTSS x r1 r2 pq)) := by
  apply not_derives
  -- `se = X25519(dk_j, sender identity)` is not good, whatever the attacker chose
  have hse : good (S (receiverKeyFile ++ wholePsk ++ attackerOwn)) false
      (mkDH receiverEphX senderIdX) = false := by
    rw [good_mkDH]; rfl
  cases pq <;> simp only [forgedCTSS, Kg, ssQ, ssC, good, goodList, hse, Bool.and_false,
    Bool.false_and, Bool.and_true]

/-- ... although that attacker does hold `K0`, so it can read and forge a key row or a row of
a `K0` era.  Hence the rule "no application data under `K0`".  For `K0` it needs only the
receiver's X25519 identity, the pair secret and the PSK. -/
theorem receiver_keys_give_K0 (pq : Bool) :
    Derives false (know [receiverIdX, pairSecret, pskA, pskB]) (K0 pq) := by
  apply derives_K0
  apply derives_root pq (derives_psk (derives_stolen (by simp)) (derives_stolen (by simp)))
  · -- `X25519(s_R, g^s_S)` is the static secret
    have := Derives.dh (q := false) (K := know [receiverIdX, pairSecret, pskA, pskB])
      (derives_stolen (a := receiverIdX) (by simp)) (derives_wire (m := .pub senderIdX) (by simp [wire]))
    rw [mkDH_comm] at this; exact this
  · intro _; exact derives_stolen (by simp)

/-- **The sender's key file does not let its holder pose as the receiver.**  Suppose an
attacker with the sender's key file, the whole PSK and its own keys substitutes an `EK`,
whatever scalar, ML-KEM key and coins it builds it from.  The sender's era secret then has
`es = X25519(fresh, receiver identity)`, which needs the fresh secret or `s_R`.  (In
quantum-safe mode it also has `kem_es`, which needs the receiver's static ML-KEM key.) -/
theorem no_read_from_sender_keys (pq : Bool) (x k r : Nat) :
    ¬ Derives false (know (senderKeyFile ++ wholePsk ++ attackerOwn))
      (Kg pq (substEKSS x k r pq)) := by
  apply not_derives
  -- `es = X25519(fresh, receiver identity)` is not good, whatever `EK` was substituted
  have hes : good (S (senderKeyFile ++ wholePsk ++ attackerOwn)) false
      (mkDH senderFreshX receiverIdX) = false := by
    rw [good_mkDH]; rfl
  cases pq <;> simp only [substEKSS, Kg, ssQ, ssC, good, goodList, hes, Bool.and_false,
    Bool.false_and, Bool.and_true]

/-- **One PSK share gives nothing**: an attacker with share `a` and both ends' key files can
derive neither the PSK nor, therefore, `K0`. -/
theorem one_share_no_psk (pq : Bool) :
    ¬ Derives false (know (senderKeyFile ++ receiverKeyFile)) psk ∧
    ¬ Derives false (know (senderKeyFile ++ receiverKeyFile)) (K0 pq) := by
  refine ⟨not_derives rfl, not_derives ?_⟩; cases pq <;> rfl

/-- **The whole PSK without a key file does not give `K0`**, in either mode. -/
theorem psk_alone_no_K0 (pq : Bool) : ¬ Derives false (know wholePsk) (K0 pq) := by
  apply not_derives; cases pq <;> rfl

/-! ## Results: quantum attacker -/

/-- **Harvest now, decrypt later.**  A quantum attacker who records everything and later
obtains both key files and the whole PSK cannot derive a hybrid era key.  This is because
`kem_ee` needs the ephemeral decapsulation key or the sender's coins, and both have been
wiped. -/
theorem quantum_passive_pq :
    ¬ Derives true (know (senderKeyFile ++ receiverKeyFile ++ wholePsk)) (Kg true (senderSS true)) :=
  not_derives rfl

/-- ... whereas in classical mode that attacker recovers the era key from the PSK and public
values alone, without any key file.  Classical mode gives no protection against a quantum
attacker. -/
theorem quantum_breaks_classical : Derives true (know wholePsk) (Kg false (senderSS false)) := by
  have hroot : Derives true (know wholePsk) (root false) :=
    derives_root false (derives_psk (derives_stolen (by simp)) (derives_stolen (by simp)))
      (quantum_dh senderIdX receiverIdX (by simp [wire]) (by simp [wire])) (fun h => by cases h)
  apply derives_Kg _ hroot
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl | rfl
  · exact .const _
  · exact quantum_dh senderFreshX receiverEphX (by simp [wire]) (by simp [wire])
  · exact quantum_dh senderFreshX receiverIdX (by simp [wire]) (by simp [wire])
  · exact quantum_dh senderIdX receiverEphX (by simp [wire]) (by simp [wire])

/-- **The classical-mode gap: an active quantum attacker with the whole PSK.**  This is one
reason section 8 switches classical mode off.  The attacker recovers both identity secrets
from their public keys, so it holds `K0`.  It then substitutes its own `EK` in the key rows
and derives the era key the sender uses.  Classical mode has no pair secret and no ML-KEM
identities to stop it. -/
theorem quantum_active_breaks_classical :
    Derives true (know (wholePsk ++ attackerOwn)) (K0 false) ∧
    Derives true (know (wholePsk ++ attackerOwn))
      (Kg false (substEKSS attackerX attackerKem attackerCoins false)) := by
  have hroot : Derives true (know (wholePsk ++ attackerOwn)) (root false) :=
    derives_root false (derives_psk (derives_stolen (by simp)) (derives_stolen (by simp)))
      (quantum_dh senderIdX receiverIdX (by simp [wire]) (by simp [wire])) (fun h => by cases h)
  refine ⟨derives_K0 hroot, derives_Kg ?_ hroot⟩
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl | rfl
  · exact .const _
  · exact quantum_dh senderFreshX attackerX (by simp [wire]) (by simp [wire])
  · exact quantum_dh senderFreshX receiverIdX (by simp [wire]) (by simp [wire])
  · exact quantum_dh senderIdX attackerX (by simp [wire]) (by simp [wire])

/-- **Quantum-safe mode closes that gap (5.6, "Active, with the whole PSK but no key file").**
The same attacker, with the whole PSK, a quantum computer and its own keys, can derive
neither `K0`, nor the era key from any `EK` it substitutes, nor the era key from any `CT` it
forges.  This is because `root` needs the pair secret, which no public value contains. -/
theorem quantum_psk_no_K0_pq :
    ¬ Derives true (know (wholePsk ++ attackerOwn)) (K0 true) ∧
    (∀ x k r, ¬ Derives true (know (wholePsk ++ attackerOwn)) (Kg true (substEKSS x k r true))) ∧
    (∀ x r1 r2,
      ¬ Derives true (know (wholePsk ++ attackerOwn)) (Kg true (forgedCTSS x r1 r2 true))) := by
  have hroot : good (S (wholePsk ++ attackerOwn)) true (root true) = false := rfl
  refine ⟨not_derives rfl, fun x k r => not_derives ?_, fun x r1 r2 => not_derives ?_⟩
  · unfold Kg; exact hash_not_good (root true) (by simp) hroot
  · unfold Kg; exact hash_not_good (root true) (by simp) hroot

/-- The pair secret is exactly what is missing.  With it, and nothing else beyond the PSK,
the quantum attacker holds `K0`.  Either end's key file contains the pair secret, so this
matches what 5.6 says of an attacker with the PSK and one end's key file: "it can do what that
end could". -/
theorem quantum_pair_secret_gives_K0_pq : Derives true (know (pairSecret :: wholePsk)) (K0 true) :=
  derives_K0 (derives_root true (derives_psk (derives_stolen (by simp)) (derives_stolen (by simp)))
    (quantum_dh senderIdX receiverIdX (by simp [wire]) (by simp [wire]))
    (fun _ => derives_stolen (by simp)))

/-- **5.6, "Active, with the PSK and one end's key file": the receiver's key file does not let
a quantum attacker pose as the sender**, whatever `CT` it forges.  The attacker can compute
every X25519 term, but `kem_se` needs the sender's static ML-KEM key or the receiver's
ephemeral coins. -/
theorem quantum_receiver_keyfile_no_forge_pq (x r1 r2 : Nat) :
    ¬ Derives true (know (receiverKeyFile ++ wholePsk ++ attackerOwn))
      (Kg true (forgedCTSS x r1 r2 true)) := by
  apply not_derives
  -- `kem_se`: the sender's static ML-KEM key or the receiver's coins, neither held
  have hkse : good (S (receiverKeyFile ++ wholePsk ++ attackerOwn)) true
      (.kss senderStaticKem receiverCoinsSE) = false := rfl
  unfold Kg
  refine hash_not_good (forgedCTSS x r1 r2 true) (by simp) ?_
  simp only [forgedCTSS, ssQ]
  exact hash_not_good _ (by simp) hkse

/-- **... and the sender's key file does not let a quantum attacker pose as the receiver**,
whatever `EK` it substitutes: `kem_es` needs the receiver's static ML-KEM key or the sender's
fresh coins. -/
theorem quantum_sender_keyfile_no_read_pq (x k r : Nat) :
    ¬ Derives true (know (senderKeyFile ++ wholePsk ++ attackerOwn))
      (Kg true (substEKSS x k r true)) := by
  apply not_derives
  have hkes : good (S (senderKeyFile ++ wholePsk ++ attackerOwn)) true
      (.kss receiverStaticKem senderCoinsES) = false := rfl
  unfold Kg
  refine hash_not_good (substEKSS x k r true) (by simp) ?_
  simp only [substEKSS, ssQ]
  exact hash_not_good _ (by simp) hkes

/-- Why the ephemeral secrets are wiped: if the sender's `kem_ee` coins are added to what
`quantum_passive_pq` gives the attacker, the quantum attacker can derive the hybrid era key.
The sender wipes its one-time secrets at once, and the receiver wipes its `EK` secret after
`KEEP_DK` eras (2.3, 4.1). -/
theorem ephemeral_secrets_matter :
    Derives true (know (senderKeyFile ++ receiverKeyFile ++ wholePsk ++ [senderCoinsEE]))
      (Kg true (senderSS true)) := by
  let K := know (senderKeyFile ++ receiverKeyFile ++ wholePsk ++ [senderCoinsEE])
  have s : ∀ a, a ∈ senderKeyFile ++ receiverKeyFile ++ wholePsk ++ [senderCoinsEE] →
      Derives true K (.sec a) :=
    fun a ha => derives_stolen ha
  have hroot : Derives true K (root true) :=
    derives_root true (derives_psk (s pskA (by simp)) (s pskB (by simp)))
      (quantum_dh senderIdX receiverIdX (by simp [wire]) (by simp [wire]))
      (fun _ => s pairSecret (by simp))
  apply derives_Kg _ hroot
  apply Derives.hash; intro x hx; simp at hx
  rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact .const _
  · exact quantum_dh senderFreshX receiverEphX (by simp [wire]) (by simp [wire])
  · exact quantum_dh senderFreshX receiverIdX (by simp [wire]) (by simp [wire])
  · exact quantum_dh senderIdX receiverEphX (by simp [wire]) (by simp [wire])
  · -- `kem_ee`: encapsulate again, with the stolen coins
    exact .encSs (derives_wire (by simp [wire])) (s senderCoinsEE (by simp))
  · -- `kem_es`, `kem_se`: decapsulate with the static keys from the key files
    exact .dec (s receiverStaticKem (by simp)) (derives_wire (by simp [wire]))
  · exact .dec (s senderStaticKem (by simp)) (derives_wire (by simp [wire]))

end CdsLink.Symbolic
