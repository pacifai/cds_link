/-! # The trial budget (PROTOCOL-edge.md 5.3; `receiver.c`)

`seen` counts every datagram.  A packet of an unknown run is tried only when `seen` has moved past
the last trial of its kind (key row or data row; `receiver.c`, `last_trial`) by at least the
spacing chosen at that trial.  The C draws the spacing as `m + r`, with `r` uniform in `[0, m)`, so
that an injector cannot time a forgery just before every trial (the spacing used to be exactly
`m`).  The model allows any spacing of at least `m`, so it covers both rules.  The count starts at
`seen = m`, with a spacing of `m`, so that the first packet may be tried.

Main results, most important first:

* `trials_le`: at most one trial of an unknown run per `m` datagrams, plus one, whatever spacing
  of at least `m` is chosen at each trial.
* `two_kinds_trials_le`: the same for the two kinds of trial together.
* `first_trial_allowed`: a fresh receiver may try the very first datagram. -/

namespace CdsLink.Replay

structure Budget where
  seen   : Nat
  last   : Nat
  gap    : Nat   -- the spacing chosen at the last trial
  trials : Nat

/-- A fresh receiver's budget (`receiver_start`). -/
def Budget.init (m : Nat) : Budget := ⟨m, 0, m, 0⟩

/-- The budget after one datagram `(wants, g)`.  `wants` says whether the datagram is a packet of
an unknown run, of this kind, above the mark.  Such a packet is tried only if the budget allows
it, and then `g` is the spacing chosen for the next trial. -/
def Budget.step (b : Budget) (x : Bool × Nat) : Budget :=
  if x.1 = true ∧ b.gap ≤ b.seen + 1 - b.last then ⟨b.seen + 1, b.seen + 1, x.2, b.trials + 1⟩
  else { b with seen := b.seen + 1 }

def Budget.run : Budget → List (Bool × Nat) → Budget
  | b, [] => b
  | b, x :: xs => Budget.run (b.step x) xs

/-- The bookkeeping behind the trial budget, kept by any datagrams whose spacings are at least `m`:
the trials so far fit, `m` datagrams apart, before the last trial, and the last trial is not after
the present.  Every datagram is counted once. -/
theorem budget_inv (m : Nat) :
    ∀ (xs : List (Bool × Nat)) (b : Budget), (∀ x ∈ xs, m ≤ x.2) →
      b.trials * m ≤ b.last → b.last ≤ b.seen → m ≤ b.gap →
      (b.run xs).trials * m ≤ (b.run xs).last ∧ (b.run xs).last ≤ (b.run xs).seen ∧
      (b.run xs).seen = b.seen + xs.length
  | [], b, _, h1, h2, _ => by simp [Budget.run]; exact ⟨h1, h2⟩
  | x :: xs, b, hg, h1, h2, h3 => by
    have hx : m ≤ x.2 := hg x (List.mem_cons_self ..)
    have hxs : ∀ y ∈ xs, m ≤ y.2 := fun y hy => hg y (List.mem_cons_of_mem _ hy)
    simp only [Budget.run, Budget.step, List.length_cons]
    split
    · have := budget_inv m xs ⟨b.seen + 1, b.seen + 1, x.2, b.trials + 1⟩ hxs
        (by simp only [Nat.add_mul, Nat.one_mul]; omega) (Nat.le_refl _) hx
      simp only at this; omega
    · have := budget_inv m xs { b with seen := b.seen + 1 } hxs h1 (by simp only; omega) h3
      simp only at this; omega

/-- **At most one trial per `m` datagrams, plus one**, for each kind, whatever arrives and
whatever spacings of at least `m` are chosen. -/
theorem trials_le (m : Nat) (xs : List (Bool × Nat)) (hSpacing : ∀ x ∈ xs, m ≤ x.2) :
    ((Budget.init m).run xs).trials * m ≤ m + xs.length := by
  have := budget_inv m xs (Budget.init m) hSpacing (by simp [Budget.init]) (Nat.zero_le _)
    (Nat.le_refl _)
  simp only [Budget.init] at this ⊢
  omega

/-- **At most two trials per `m` datagrams, plus two**, for the two kinds together: key rows and
data rows have a budget each.  Hence a made-up run id costs "no more than a flood of bad tags"
(5.3). -/
theorem two_kinds_trials_le (m : Nat) (xs xs' : List (Bool × Nat)) (hSpacing : ∀ x ∈ xs, m ≤ x.2)
    (hSpacing' : ∀ x ∈ xs', m ≤ x.2) (hSameLength : xs'.length = xs.length) :
    (((Budget.init m).run xs).trials + ((Budget.init m).run xs').trials) * m
      ≤ 2 * (m + xs.length) := by
  have h1 := trials_le m xs hSpacing
  have h2 := trials_le m xs' hSpacing'
  rw [Nat.add_mul]
  omega

/-- **The first datagram may be tried**: a fresh receiver's budget starts at `seen = m`
(`receiver_start`), so a first datagram that is a packet of a new run is tried at once, whatever
spacing is then chosen. -/
theorem first_trial_allowed (m g : Nat) : ((Budget.init m).step (true, g)).trials = 1 := by
  simp [Budget.step, Budget.init]

end CdsLink.Replay
