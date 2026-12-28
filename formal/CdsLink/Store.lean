import CdsLink.Counter

/-!
# The FRAM counter store (PROTOCOL-edge.md 5.1; docs/FPGA-PLAN-edge.md, "New Lean models")

On the FPGA the engine keeps the transmit counter's reservation, and the high-water mark, in an
FRAM instead of a file.  The store holds two copies of one record.  A copy is a sequence number,
the value and a check word over the two.  A write goes to the copy that a read would not return,
with the next sequence number, and writes the check word last.  A read takes the valid copy with
the higher sequence number.

The FRAM writes one word at a time, and a power loss can stop a write anywhere.  So the model
writes a copy as three word writes (`steps`), and a power loss leaves the first `k` of them done
and the next one *torn*: holding any value at all (`tornCopy`).  A field wider than the FRAM's own
unit, written in several pieces, is one word here: a partly written field is a torn word.

Main results, most important first:

* `power_loss_old_or_new`: **after a power loss at any point in a write, the next read returns
  the old value or the new one.**
* `write_reads_new`: after a completed write, a read returns the new value.
* `never_below_done`: across any writes and power losses, with each value written no lower than
  the value read before it, **the value read never falls below the last value whose write
  completed.**  This is the durable write that `Counter.counters_nodup` assumes.  Step by step,
  the value read never falls (`read_never_falls`).
* `counters_nodup_with_store`, `runs_ordered_with_store`: `Counter`'s sender with its counter
  file replaced by this store, power losses in the middle of writes included.  **No counter is
  sent twice**, and later runs have larger counters.  So the store discharges that file's
  assumption that a write is durable.
* `writes_spare_read_copy`: **a write never touches the copy that a read returns now**, at any
  point of the write.
* `torn_fails_from_check_word`: the assumption below restricts only power losses before the
  check word's write.
* `half_written_can_go_back`: why the assumption is needed.  With a check word that fails to
  catch a half-written copy, a read after a power loss can return a value older than the old
  one.

The assumption (`TornFails`): **a half-written copy fails its check word.**  Exactly: after a
power loss, the copy being written is valid only if it holds, in full, the record being written
or the record last written in full into that copy.  The power loss is otherwise as bad as it can
be: the torn word holds any value, and torn words left by earlier power losses stay.

The check word is written last, so a power loss during or after its write needs no assumption.
The copy then holds the new sequence number and value, and it is valid only if the check word is
the right one for them (`torn_fails_from_check_word`).  A power loss before that leaves the old
check word beside a changed sequence number or value.  Only the check function can make that copy
fail.  It cannot always: a check word of `b` bits matches a given wrong content with chance about
`2^-b`.  The model takes that chance as zero.  A fresh device holds arbitrary contents.  A copy
there that passes its check by chance counts as one written on purpose: reads return its value
until the first write completes.  Of the contents at power-on the model asks only `NoTie`: no two
valid copies with the same sequence number and different values.

Also assumed: a word write the FRAM has finished stays written, writes finish in the order the
procedure gives, and no word changes except the one being written.  Not modeled: bit rot and
other damage to a stored copy, wear, a read that fails, and the widths of the fields (the model's
numbers are unbounded; with a 64-bit sequence number it never wraps).
-/

namespace CdsLink.Store

/-! ## The store -/

/-- The fields of a copy, in the order they lie in the FRAM and are written. -/
inductive Field where
  | seq
  | value
  | check
  deriving DecidableEq, Repr

/-- One copy of the stored record. -/
structure Copy where
  seq   : Nat   -- the sequence number: one more than that of the copy read before the write
  value : Nat   -- the value: the counter reserved up to, or the high-water mark
  check : Nat   -- the check word over `seq` and `value`
  deriving DecidableEq, Repr

/-- The word in a field. -/
def Copy.get (c : Copy) : Field → Nat
  | .seq   => c.seq
  | .value => c.value
  | .check => c.check

/-- The copy with one field's word replaced. -/
def Copy.set (c : Copy) : Field → Nat → Copy
  | .seq,   w => { c with seq := w }
  | .value, w => { c with value := w }
  | .check, w => { c with check := w }

/-- The two places a copy is kept. -/
inductive Slot where
  | s0
  | s1
  deriving DecidableEq, Repr

/-- The other place. -/
def Slot.other : Slot → Slot
  | .s0 => .s1
  | .s1 => .s0

/-- What the FRAM holds: two copies. -/
structure Fram where
  c0 : Copy
  c1 : Copy
  deriving DecidableEq, Repr

/-- The copy in a slot. -/
def Fram.get (f : Fram) : Slot → Copy
  | .s0 => f.c0
  | .s1 => f.c1

/-- The FRAM with one slot's copy replaced. -/
def Fram.set (f : Fram) : Slot → Copy → Fram
  | .s0, c => { f with c0 := c }
  | .s1, c => { f with c1 := c }

section
/- `chk seq value` is the check word.  Every result holds for any check function: what it must
catch is the assumption `TornFails`, stated per power loss. -/
variable (chk : Nat → Nat → Nat)

/-- A copy is valid when its check word is the one for its sequence number and value. -/
def valid (c : Copy) : Bool := c.check == chk c.seq c.value

/-- The copy a read takes: the valid one, or of two valid ones the one with the higher sequence
number, the first on a tie.  `none` when neither is valid, as on a fresh device. -/
def chosen (f : Fram) : Option Slot :=
  if valid chk f.c0 then
    if valid chk f.c1 && decide (f.c0.seq < f.c1.seq) then some .s1 else some .s0
  else if valid chk f.c1 then some .s1
  else none

/-- The copy a read returns. -/
def top (f : Fram) : Option Copy := (chosen chk f).map f.get

/-- **Read**: the value of the copy chosen, or `none` when neither copy is valid. -/
def read (f : Fram) : Option Nat := (top chk f).map Copy.value

/-- A write goes to the slot a read does not take.  With neither copy valid, the first. -/
def target (f : Fram) : Slot :=
  match chosen chk f with
  | some x => x.other
  | none   => .s0

/-- The next sequence number: one more than the copy read, or 0 with neither copy valid. -/
def nextSeq (f : Fram) : Nat :=
  match top chk f with
  | some c => c.seq + 1
  | none   => 0

/-- The copy a write of `v` puts in the target slot. -/
def newCopy (f : Fram) (v : Nat) : Copy :=
  { seq := nextSeq chk f, value := v, check := chk (nextSeq chk f) v }

end

/-- **The device steps of a write**, in order: the sequence number, the value, then the check
word, each one word write to the target slot. -/
def steps (n : Copy) : List (Field × Nat) :=
  [(.seq, n.seq), (.value, n.value), (.check, n.check)]

/-- A copy after some word writes. -/
def Copy.apply (c : Copy) (ws : List (Field × Nat)) : Copy :=
  ws.foldl (fun c w => c.set w.1 w.2) c

/-- **A power loss during a write.**  The target slot held `old`, and the write was putting `n`
there.  The first `k` steps are done, and step `k`'s word holds `t`, any value at all: torn, or
still old (`t` the old word), or already new.  With `k` of 3 or more the write was complete. -/
def tornCopy (old n : Copy) (k t : Nat) : Copy :=
  match (steps n)[k]? with
  | some w => (old.apply ((steps n).take k)).set w.1 t
  | none   => old.apply (steps n)

section
variable (chk : Nat → Nat → Nat)

/-- **Write** `v`: all the steps, in the slot a read does not take. -/
def write (f : Fram) (v : Nat) : Fram :=
  f.set (target chk f) ((f.get (target chk f)).apply (steps (newCopy chk f v)))

/-- The FRAM after a power loss during a write of `v` (`tornCopy`). -/
def torn (f : Fram) (v k t : Nat) : Fram :=
  f.set (target chk f) (tornCopy (f.get (target chk f)) (newCopy chk f v) k t)

end

/-! ### Examples

A check word that is easy to compute by hand, for these examples only.  It is not a good check. -/

private def exChk (s v : Nat) : Nat := 7 * s + 3 * v + 1

private def exBlank : Fram := ⟨⟨0, 0, 0⟩, ⟨0, 0, 0⟩⟩

/-- A fresh device: neither copy is valid. -/
example : read exChk exBlank = none := by decide
/-- The first write goes to the first slot, with sequence number 0. -/
example : write exChk exBlank 5 = ⟨⟨0, 5, 16⟩, ⟨0, 0, 0⟩⟩ := by decide
/-- The next goes to the second slot, and the two alternate from then on. -/
example : write exChk (write exChk exBlank 5) 9 = ⟨⟨0, 5, 16⟩, ⟨1, 9, 35⟩⟩ := by decide
example : read exChk (write exChk (write exChk (write exChk exBlank 5) 9) 12) = some 12 := by decide
/-- A power loss after the sequence number, with the value torn: the old value is read. -/
example : read exChk (torn exChk (write exChk (write exChk exBlank 5) 9) 12 1 4) = some 9 := by
  decide

/-! ## The model with its ghost state

To state the assumption the model remembers, for each slot, the copy last written there in full
(`sealed`), and the last value whose write completed (`done`).  Neither is stored on the device. -/

/-- The store with its ghost state. -/
structure St where
  fram   : Fram
  sealed : Slot → Option Copy  -- ghost: the copy last written in full into each slot
  done   : Option Nat          -- ghost: the last value whose write completed

section
variable (chk : Nat → Nat → Nat)

/-- The state after the target slot gets `c`: a new copy, or one left by a power loss.  If `c`
is valid, it counts as written in full. -/
def St.replace (st : St) (c : Copy) : St :=
  { fram   := st.fram.set (target chk st.fram) c,
    sealed := fun z => if z = target chk st.fram ∧ valid chk c = true then some c else st.sealed z,
    done   := st.done }

/-- **The assumption: a half-written copy fails its check word.**  After a power loss during a
write of `v`, the copy in the target slot is valid only if it is the new copy or the copy last
written in full into that slot.  This restricts the torn word `t` only when the power fails
before the check word is written (`torn_fails_from_check_word`). -/
def TornFails (st : St) (v k t : Nat) : Prop :=
  valid chk (tornCopy (st.fram.get (target chk st.fram)) (newCopy chk st.fram v) k t) = true →
    tornCopy (st.fram.get (target chk st.fram)) (newCopy chk st.fram v) k t = newCopy chk st.fram v ∨
    st.sealed (target chk st.fram) =
      some (tornCopy (st.fram.get (target chk st.fram)) (newCopy chk st.fram v) k t)

/-- One step of the store.  The firmware writes no value below the one it reads (`hv`): the
counter's reservation and the high-water mark only rise. -/
inductive Step : St → St → Prop
  /-- A write that completes. -/
  | write (st : St) (v : Nat) (hv : ∀ w, read chk st.fram = some w → w ≤ v) :
      Step st { st.replace chk (newCopy chk st.fram v) with done := some v }
  /-- A power loss during a write, with the first `k` steps done and step `k`'s word holding `t`. -/
  | powerLoss (st : St) (v k t : Nat) (hv : ∀ w, read chk st.fram = some w → w ≤ v)
      (hOk : TornFails chk st v k t) :
      Step st (st.replace chk (tornCopy (st.fram.get (target chk st.fram)) (newCopy chk st.fram v) k t))

inductive Reach (s0 : St) : St → Prop
  | refl : Reach s0 s0
  | step : Reach s0 s → Step chk s s' → Reach s0 s'

/-- What the model asks of the device at power-on: no two valid copies with the same sequence
number and different contents.  A fresh device with no valid copy meets it. -/
def NoTie (f : Fram) : Prop :=
  valid chk f.c0 = true → valid chk f.c1 = true → f.c0.seq = f.c1.seq → f.c0 = f.c1

/-- The state at power-on: every valid copy counts as written in full; no write has completed. -/
def init (f : Fram) : St :=
  { fram := f, sealed := fun z => if valid chk (f.get z) = true then some (f.get z) else none,
    done := none }

end

/-- The invariant. -/
structure Inv (chk : Nat → Nat → Nat) (st : St) : Prop where
  /-- A valid copy is the one last written in full into its slot. -/
  sealed_valid : ∀ x, valid chk (st.fram.get x) = true → st.sealed x = some (st.fram.get x)
  /-- Every copy written in full into either slot is the copy read now, or older.  So if the
  power fails and brings one back, the read does not go back. -/
  sealed_le    : ∀ x d, st.sealed x = some d →
                   ∃ a, top chk st.fram = some a ∧ (d = a ∨ d.seq < a.seq)
  /-- The value read is at least the last value whose write completed: the third result. -/
  done_le      : ∀ v, st.done = some v → ∃ w, read chk st.fram = some w ∧ v ≤ w

/-! ## Supporting lemmas -/

@[simp] theorem Slot.other_other (x : Slot) : x.other.other = x := by cases x <;> rfl

theorem Slot.ne_other (x : Slot) : x ≠ x.other := by cases x <;> decide

@[simp] theorem Fram.get_set_same (f : Fram) (x : Slot) (c : Copy) : (f.set x c).get x = c := by
  cases x <;> rfl

@[simp] theorem Fram.get_set_other (f : Fram) (x : Slot) (c : Copy) :
    (f.set x c).get x.other = f.get x.other := by
  cases x <;> rfl

/-- All the steps of a write leave exactly the new copy, whatever the slot held. -/
@[simp] theorem apply_steps (old n : Copy) : old.apply (steps n) = n := by
  cases old; cases n; rfl

/-- The copy a write puts in its slot is valid. -/
theorem valid_newCopy (chk : Nat → Nat → Nat) (f : Fram) (v : Nat) :
    valid chk (newCopy chk f v) = true := by
  simp [valid, newCopy]

/-- A completed write is a power loss after the last step. -/
theorem write_eq_torn (chk : Nat → Nat → Nat) (f : Fram) (v t : Nat) :
    write chk f v = torn chk f v 3 t := by
  simp [write, torn, tornCopy, steps]

theorem write_eq (chk : Nat → Nat → Nat) (f : Fram) (v : Nat) :
    write chk f v = f.set (target chk f) (newCopy chk f v) := by
  simp [write]

/-- What a read takes when neither copy is valid. -/
theorem valid_of_chosen_none {chk : Nat → Nat → Nat} {f : Fram} (h : chosen chk f = none) :
    valid chk f.c0 = false ∧ valid chk f.c1 = false := by
  unfold chosen at h
  cases h0 : valid chk f.c0 <;> cases h1 : valid chk f.c1 <;> simp [h0, h1] at h ⊢
  split at h <;> simp at h

/-- The copy a read takes is valid. -/
theorem chosen_valid {chk : Nat → Nat → Nat} {f : Fram} {x : Slot} (h : chosen chk f = some x) :
    valid chk (f.get x) = true := by
  unfold chosen at h
  cases x <;> simp only [Fram.get]
  · cases h0 : valid chk f.c0
    · cases h1 : valid chk f.c1 <;> simp [h0, h1] at h
    · rfl
  · cases h1 : valid chk f.c1
    · cases h0 : valid chk f.c0 <;> simp [h0, h1] at h
    · rfl

/-- A read returns the copy in slot `x` if it is valid and the other copy is invalid, older, or
the same. -/
theorem top_eq (chk : Nat → Nat → Nat) (f : Fram) (x : Slot) (hx : valid chk (f.get x) = true)
    (ho : valid chk (f.get x.other) = true →
      (f.get x.other).seq < (f.get x).seq ∨ f.get x.other = f.get x) :
    top chk f = some (f.get x) := by
  cases x <;> simp only [Fram.get, Slot.other] at hx ho
  · simp only [top, chosen, hx, ite_true]
    split
    · next hs =>
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hs
      rcases ho hs.1 with h | h
      · omega
      · simp [Fram.get, h]
    · simp [Fram.get]
  · simp only [top, chosen]
    split
    · next h0 =>
      split
      · simp [Fram.get]
      · next hs =>
        simp only [Bool.and_eq_true, decide_eq_true_eq, hx, true_and] at hs
        rcases ho h0 with h | h
        · exact absurd h hs
        · simp [Fram.get, h]
    · simp [Fram.get]

/-- With neither copy valid, a read returns nothing. -/
theorem top_none_of (chk : Nat → Nat → Nat) (f : Fram) (h0 : valid chk f.c0 = false)
    (h1 : valid chk f.c1 = false) : top chk f = none := by
  simp [top, chosen, h0, h1]

/-- After a completed write, a read returns the new copy, whatever the FRAM held before. -/
theorem top_write (chk : Nat → Nat → Nat) (f : Fram) (v : Nat) :
    top chk (write chk f v) = some (newCopy chk f v) := by
  rw [write_eq]
  cases hch : chosen chk f with
  | none =>
    have ⟨_, h1⟩ := valid_of_chosen_none hch
    have hT : target chk f = .s0 := by simp [target, hch]
    rw [hT]
    have := top_eq chk (f.set .s0 (newCopy chk f v)) .s0
      (by simpa [Fram.set, Fram.get] using valid_newCopy chk f v)
      (by intro h; simp [Fram.set, Fram.get, Slot.other, h1] at h)
    simpa [Fram.set, Fram.get] using this
  | some x =>
    have hT : target chk f = x.other := by simp [target, hch]
    have htop : top chk f = some (f.get x) := by simp [top, hch]
    have hgx : (f.set x.other (newCopy chk f v)).get x = f.get x := by
      simpa using Fram.get_set_other f x.other (newCopy chk f v)
    rw [hT]
    have := top_eq chk (f.set x.other (newCopy chk f v)) x.other
      (by simpa using valid_newCopy chk f v)
      (by intro _; left; simp only [Slot.other_other]; rw [hgx]; simp [newCopy, nextSeq, htop])
    simpa using this

/-- **The key lemma.**  Put a copy `c` in the target slot, where `c` is valid only if it is the
new copy or the copy last written in full there.  Then either `c` is the new copy and a read
returns it, or a read returns what it did before. -/
theorem top_replace {chk : Nat → Nat → Nat} {st : St} (hs : Inv chk st) {v : Nat} {c : Copy}
    (hc : valid chk c = true →
      c = newCopy chk st.fram v ∨ st.sealed (target chk st.fram) = some c) :
    (valid chk c = true ∧ c = newCopy chk st.fram v ∧
        top chk (st.fram.set (target chk st.fram) c) = some c) ∨
    (top chk (st.fram.set (target chk st.fram) c) = top chk st.fram ∧
        (valid chk c = true → st.sealed (target chk st.fram) = some c)) := by
  cases hch : chosen chk st.fram with
  | none =>
    have ⟨h0, h1⟩ := valid_of_chosen_none hch
    have hT : target chk st.fram = .s0 := by simp [target, hch]
    have hsn : ∀ z, st.sealed z = none := by
      intro z
      cases hz : st.sealed z with
      | none => rfl
      | some d =>
        obtain ⟨a, ha, _⟩ := hs.sealed_le z d hz
        simp [top, hch] at ha
    rw [hT] at hc ⊢
    by_cases hv : valid chk c = true
    · left
      have hcn : c = newCopy chk st.fram v := by
        rcases hc hv with h | h
        · exact h
        · rw [hsn] at h; cases h
      refine ⟨hv, hcn, ?_⟩
      have := top_eq chk (st.fram.set .s0 c) .s0 (by simpa [Fram.set, Fram.get] using hv)
        (by intro h; simp [Fram.set, Fram.get, Slot.other, h1] at h)
      simpa [Fram.set, Fram.get] using this
    · right
      refine ⟨?_, fun h => absurd h hv⟩
      rw [top_none_of chk _ (by simpa [Fram.set] using hv) (by simpa [Fram.set] using h1)]
      simp [top, hch]
  | some x =>
    have hxv := chosen_valid hch
    have hT : target chk st.fram = x.other := by simp [target, hch]
    have htop : top chk st.fram = some (st.fram.get x) := by simp [top, hch]
    have hseq : (newCopy chk st.fram v).seq = (st.fram.get x).seq + 1 := by
      simp [newCopy, nextSeq, htop]
    rw [hT] at hc ⊢
    have hgx : (st.fram.set x.other c).get x = st.fram.get x := by
      simpa using Fram.get_set_other st.fram x.other c
    by_cases hv : valid chk c = true
    · rcases hc hv with hcn | hcs
      · left
        refine ⟨hv, hcn, ?_⟩
        have := top_eq chk (st.fram.set x.other c) x.other (by simpa using hv)
          (by intro _; left; subst hcn; simp only [Slot.other_other]; rw [hgx]; simp [hseq])
        simpa using this
      · right
        refine ⟨?_, fun _ => hcs⟩
        obtain ⟨a, ha, hle⟩ := hs.sealed_le _ _ hcs
        rw [htop] at ha
        cases ha
        rw [htop, ← hgx]
        refine top_eq chk _ x (by rw [hgx]; exact hxv) ?_
        intro _
        rw [Fram.get_set_same, hgx]
        rcases hle with h | h
        · right; exact h
        · left; exact h
    · right
      refine ⟨?_, fun h => absurd h hv⟩
      rw [htop, ← hgx]
      exact top_eq chk _ x (by rw [hgx]; exact hxv) (by intro h; simp_all)

/-- After the target slot gets a copy allowed by the assumption, a read returns the old value
or the new one. -/
theorem read_replace {chk : Nat → Nat → Nat} {st : St} (hs : Inv chk st) {v : Nat} {c : Copy}
    (hc : valid chk c = true →
      c = newCopy chk st.fram v ∨ st.sealed (target chk st.fram) = some c) :
    read chk (st.fram.set (target chk st.fram) c) = read chk st.fram ∨
      read chk (st.fram.set (target chk st.fram) c) = some v := by
  rcases top_replace hs hc with ⟨_, hcn, ht⟩ | ⟨ht, _⟩
  · right; subst hcn; simp only [read]; rw [ht]; simp [newCopy]
  · left; simp [read, ht]

/-- Putting a copy allowed by the assumption in the target slot keeps the invariant, if the value
written is no lower than the one read. -/
theorem inv_replace {chk : Nat → Nat → Nat} {st : St} (hs : Inv chk st) {v : Nat} {c : Copy}
    (hc : valid chk c = true →
      c = newCopy chk st.fram v ∨ st.sealed (target chk st.fram) = some c)
    (hv : ∀ w, read chk st.fram = some w → w ≤ v) :
    Inv chk (st.replace chk c) := by
  have hseqLt : ∀ a, top chk st.fram = some a → a.seq < (newCopy chk st.fram v).seq := by
    intro a ha; simp [newCopy, nextSeq, ha]
  refine ⟨?_, ?_, ?_⟩
  · -- sealed_valid
    intro z hz
    simp only [St.replace] at hz ⊢
    by_cases hzt : z = target chk st.fram
    · subst hzt
      simp at hz
      simp [hz]
    · have hget : (st.fram.set (target chk st.fram) c).get z = st.fram.get z := by
        have : z = (target chk st.fram).other := by
          cases z <;> cases h : target chk st.fram <;> simp_all [Slot.other]
        rw [this]; simp
      rw [hget] at hz ⊢
      simp [hzt, hs.sealed_valid z hz]
  · -- sealed_le
    intro z d hz
    simp only [St.replace] at hz ⊢
    rcases top_replace hs hc with ⟨hcv, hcn, ht⟩ | ⟨ht, hsc⟩
    · refine ⟨c, ht, ?_⟩
      by_cases hzc : z = target chk st.fram ∧ valid chk c = true
      · simp [hzc] at hz; left; exact hz.symm
      · simp [hzc] at hz
        obtain ⟨a, ha, hle⟩ := hs.sealed_le z d hz
        have := hseqLt a ha
        rw [← hcn] at this
        right; rcases hle with h | h
        · subst h; exact this
        · omega
    · rw [ht]
      by_cases hzc : z = target chk st.fram ∧ valid chk c = true
      · simp [hzc] at hz
        subst hz
        exact hs.sealed_le _ _ (hsc hzc.2)
      · simp [hzc] at hz
        exact hs.sealed_le z d hz
  · -- done_le
    intro d hd
    obtain ⟨w, hw, hle⟩ := hs.done_le d hd
    rcases read_replace hs hc with h | h
    · exact ⟨w, by simp only [St.replace]; rw [h]; exact hw, hle⟩
    · exact ⟨v, by simp only [St.replace]; rw [h], Nat.le_trans hle (hv w hw)⟩

/-- The invariant holds at power-on, if the device has no tie. -/
theorem inv_init (chk : Nat → Nat → Nat) (f : Fram) (h : NoTie chk f) : Inv chk (init chk f) := by
  refine ⟨?_, ?_, ?_⟩
  · intro x hx; simp only [init] at hx ⊢; simp [hx]
  · intro x d hd
    simp only [init] at hd ⊢
    by_cases hx : valid chk (f.get x) = true
    · simp [hx] at hd
      subst hd
      by_cases ho : valid chk (f.get x.other) = true
      · by_cases hlt : (f.get x.other).seq ≤ (f.get x).seq
        · refine ⟨f.get x, top_eq chk f x hx ?_, Or.inl rfl⟩
          intro _
          by_cases heq : (f.get x.other).seq = (f.get x).seq
          · right
            cases x <;> simp [Fram.get, Slot.other] at hx ho heq ⊢
            · exact (h hx ho heq.symm).symm
            · exact h ho hx heq
          · left; omega
        · refine ⟨f.get x.other, top_eq chk f x.other ho ?_, Or.inr (by omega)⟩
          intro _; left; simp; omega
      · exact ⟨f.get x, top_eq chk f x hx (fun h' => absurd h' ho), Or.inl rfl⟩
    · simp [hx] at hd
  · intro v hv; simp [init] at hv

/-- No step breaks the invariant. -/
theorem inv_step {chk : Nat → Nat → Nat} {st st' : St} (hs : Inv chk st) (h : Step chk st st') :
    Inv chk st' := by
  cases h with
  | write v hv =>
    have hi := inv_replace hs (c := newCopy chk st.fram v) (fun _ => Or.inl rfl) hv
    refine ⟨hi.sealed_valid, hi.sealed_le, ?_⟩
    intro d hd
    have hd' : d = v := by simp at hd; omega
    subst hd'
    refine ⟨d, ?_, Nat.le_refl _⟩
    simp only [St.replace]
    rw [← write_eq]
    simp [read, top_write, newCopy]
  | powerLoss v k t hv hOk => exact inv_replace hs hOk hv

/-- So the invariant holds in every state reached from a device with no tie. -/
theorem inv_reach {chk : Nat → Nat → Nat} {f0 : Fram} (h0 : NoTie chk f0) {st : St}
    (hReach : Reach chk (init chk f0) st) : Inv chk st := by
  induction hReach with
  | refl => exact inv_init chk f0 h0
  | step _ hst ih => exact inv_step ih hst

/-! ## Results -/

/-- **After a power loss at any point in a write, the next read returns the old value or the new
one.**  `k` is the number of device steps done, and `t` is what the next step's word holds: any
value the assumption allows.  This holds in every state reached, so also after earlier power
losses whose torn words are still there. -/
theorem power_loss_old_or_new {chk : Nat → Nat → Nat} {f0 : Fram} (h0 : NoTie chk f0) {st : St}
    (hReach : Reach chk (init chk f0) st) (v k t : Nat) (hOk : TornFails chk st v k t) :
    read chk (torn chk st.fram v k t) = read chk st.fram ∨
      read chk (torn chk st.fram v k t) = some v :=
  read_replace (inv_reach h0 hReach) hOk

/-- **After a completed write, a read returns the new value**, whatever the FRAM held before:
torn words, a fresh device, or two valid copies.  No assumption is needed. -/
theorem write_reads_new (chk : Nat → Nat → Nat) (f : Fram) (v : Nat) :
    read chk (write chk f v) = some v := by
  simp [read, top_write, newCopy]

/-- **The value read never falls below the last value whose write completed**, across any
sequence of writes and power losses, as long as no value written is below the value read before
it.  This is the durable write that `Counter.counters_nodup` assumes. -/
theorem never_below_done {chk : Nat → Nat → Nat} {f0 : Fram} (h0 : NoTie chk f0) {st : St}
    (hReach : Reach chk (init chk f0) st) (v : Nat) (hDone : st.done = some v) :
    ∃ w, read chk st.fram = some w ∧ v ≤ w :=
  (inv_reach h0 hReach).done_le v hDone

/-- The value read never falls from one step to the next, and once there is one there always is. -/
theorem read_never_falls {chk : Nat → Nat → Nat} {f0 : Fram} (h0 : NoTie chk f0) {st st' : St}
    (hReach : Reach chk (init chk f0) st) (hStep : Step chk st st') (w : Nat)
    (hw : read chk st.fram = some w) : ∃ w', read chk st'.fram = some w' ∧ w ≤ w' := by
  cases hStep with
  | write v hv =>
    refine ⟨v, ?_, hv w hw⟩
    show read chk (st.fram.set (target chk st.fram) (newCopy chk st.fram v)) = some v
    rw [← write_eq]; exact write_reads_new chk st.fram v
  | powerLoss v k t hv hOk =>
    rcases read_replace (inv_reach h0 hReach) hOk with h | h
    · exact ⟨w, by show read chk (st.fram.set _ _) = _; rw [h]; exact hw, Nat.le_refl _⟩
    · exact ⟨v, by show read chk (st.fram.set _ _) = _; rw [h], hv w hw⟩

/-- **A write never touches the copy that a read returns now**: it goes to the other slot, and
every device step of it, done or torn, leaves that copy as it was.  A completed write is the case
`k = 3` (`write_eq_torn`).  So the old value survives any power loss. -/
theorem writes_spare_read_copy (chk : Nat → Nat → Nat) (f : Fram) (x : Slot)
    (h : chosen chk f = some x) :
    target chk f ≠ x ∧ ∀ v k t, (torn chk f v k t).get x = f.get x := by
  have hT : target chk f = x.other := by simp [target, h]
  refine ⟨hT ▸ (Slot.ne_other x).symm, fun v k t => ?_⟩
  simp only [torn, hT]
  simpa using Fram.get_set_other f x.other (tornCopy (f.get x.other) (newCopy chk f v) k t)

/-- **The assumption restricts only power losses before the check word's write.**  When the power
fails during the check word's write or after it, the copy holds the new sequence number and
value, so it is valid only if it is the new copy, whatever the torn word holds and whatever the
check function. -/
theorem torn_fails_from_check_word (chk : Nat → Nat → Nat) (st : St) (v t : Nat) {k : Nat}
    (hk : 2 ≤ k) : TornFails chk st v k t := by
  unfold TornFails
  generalize st.fram.get (target chk st.fram) = old
  generalize hn : newCopy chk st.fram v = n
  have hnv : n.check = chk n.seq n.value := by subst hn; simp [newCopy]
  intro hv
  left
  rcases Nat.lt_or_ge k 3 with hk3 | hk3
  · obtain rfl : k = 2 := by omega
    cases n
    simp [tornCopy, steps, Copy.apply, Copy.set, valid] at hv hnv ⊢
    omega
  · have : (steps n)[k]? = none := by simp [steps]; omega
    simp [tornCopy, this]

/-- **Why the assumption is needed.**  With a check word that misses a half-written copy (here
one that is always 0), the power fails after the sequence number of a write of 30 is written and
before its value is.  No word is even torn.  The copy then holds the new sequence number with the
old value 10, passes its check, and is newer than the copy holding 20.  So the read returns 10:
neither the old value nor the new one, and lower than both. -/
theorem half_written_can_go_back :
    read (fun _ _ => 0) ⟨⟨0, 10, 0⟩, ⟨1, 20, 0⟩⟩ = some 20 ∧
    read (fun _ _ => 0) (torn (fun _ _ => 0) ⟨⟨0, 10, 0⟩, ⟨1, 20, 0⟩⟩ 30 1 10) = some 10 := by
  decide

/-! ## The counter file replaced by the store

`Counter` assumes that a write that reports success is durable, and lets nothing else change the
file.  Here its sender keeps the counter in the store instead.  Each step of `Counter`'s sender
either leaves the store alone, or writes the new file value to it in full.  Or the power fails in
the middle of a write of any value no lower than the one stored, which also ends the run.  As in
`choose_first_counter`, a store with no valid copy counts as 0, like a missing file.  No counter
is sent twice, and later runs have larger counters, as in `Counter`, under the assumption
`TornFails` in place of durable writes. -/

section
variable (chk : Nat → Nat → Nat) (reserve eraPackets : Nat)

/-- The counter the sender starts from: the value read, or 0 with no valid copy. -/
def counterValue (f : Fram) : Nat := (read chk f).getD 0

/-- `Counter`'s sender together with the store. -/
structure Sys where
  ctr : Counter.St
  st  : St

/-- One step of the sender with its store. -/
inductive SysStep : Sys → Sys → Prop
  /-- A step of `Counter`'s sender that leaves the file as it is: send, skip, publish, crash. -/
  | quiet (s : Sys) (c : Counter.St) (h : Counter.Step reserve eraPackets s.ctr c)
      (hFile : c.file = s.ctr.file) : SysStep s { s with ctr := c }
  /-- A step of `Counter`'s sender, with its file value written to the store in full: start, or a
  write. -/
  | write (s : Sys) (c : Counter.St) (h : Counter.Step reserve eraPackets s.ctr c) :
      SysStep s ⟨c, { s.st.replace chk (newCopy chk s.st.fram c.file) with done := some c.file }⟩
  /-- A power loss during a write of `v`: the run ends, and the file is what the store reads. -/
  | powerLoss (s : Sys) (v k t : Nat) (hv : s.ctr.file ≤ v) (hOk : TornFails chk s.st v k t) :
      SysStep s
        ⟨{ s.ctr with
             running := false
             file := counterValue chk (s.st.fram.set (target chk s.st.fram)
               (tornCopy (s.st.fram.get (target chk s.st.fram)) (newCopy chk s.st.fram v) k t)) },
         s.st.replace chk
           (tornCopy (s.st.fram.get (target chk s.st.fram)) (newCopy chk s.st.fram v) k t)⟩

inductive SysReach (s0 : Sys) : Sys → Prop
  | refl : SysReach s0 s0
  | step : SysReach s0 s → SysStep chk reserve eraPackets s s' → SysReach s0 s'

/-- Power-on: `Counter`'s sender stopped, starting from what the store reads. -/
def sysInit (f : Fram) : Sys := ⟨Counter.init (counterValue chk f), init chk f⟩

end

/-- The invariant of the sender with its store: `Counter`'s invariant, the store's, and the file
is what the store reads. -/
structure SysInv (chk : Nat → Nat → Nat) (s : Sys) : Prop where
  ctr  : Counter.Inv s.ctr
  st   : Inv chk s.st
  file : s.ctr.file = counterValue chk s.st.fram

/-- No step of `Counter`'s sender lowers the file. -/
theorem counter_step_file_le {reserve eraPackets : Nat} {s c : Counter.St}
    (h : Counter.Step reserve eraPackets s c) : s.file ≤ c.file := by
  cases h with
  | write v _ hv => exact hv
  | start => simp
  | _ => exact Nat.le_refl _

/-- No step breaks the invariant. -/
theorem sysInv_step {chk : Nat → Nat → Nat} {reserve eraPackets : Nat} (hEra : 0 < eraPackets)
    {s s' : Sys} (hs : SysInv chk s) (h : SysStep chk reserve eraPackets s s') : SysInv chk s' := by
  have hread : ∀ w, read chk s.st.fram = some w → w = s.ctr.file := by
    intro w hw; rw [hs.file, counterValue, hw]; rfl
  cases h with
  | quiet c hc hFile => exact ⟨Counter.inv_step hEra hs.ctr hc, hs.st, hFile.trans hs.file⟩
  | write c hc =>
    have hle := counter_step_file_le hc
    refine ⟨Counter.inv_step hEra hs.ctr hc,
      inv_step hs.st (Step.write _ c.file fun w hw => (hread w hw) ▸ hle), ?_⟩
    show c.file = (read chk (s.st.fram.set _ (newCopy chk s.st.fram c.file))).getD 0
    rw [← write_eq, write_reads_new]; rfl
  | powerLoss v k t hv hOk =>
    have hst := inv_step hs.st (Step.powerLoss _ v k t (fun w hw => (hread w hw) ▸ hv) hOk)
    have hle : s.ctr.file ≤ counterValue chk (s.st.fram.set (target chk s.st.fram)
        (tornCopy (s.st.fram.get (target chk s.st.fram)) (newCopy chk s.st.fram v) k t)) := by
      rcases read_replace hs.st hOk with h | h
      · rw [counterValue, h, ← counterValue]; exact Nat.le_of_eq hs.file
      · rw [counterValue, h]; exact hv
    exact ⟨⟨fun p hp => Nat.lt_of_lt_of_le (hs.ctr.below_file p hp) hle, nofun, nofun,
      hs.ctr.run_le, nofun, nofun, nofun, hs.ctr.nodup, hs.ctr.ordered⟩, hst, rfl⟩

/-- So the invariant holds in every state reached from power-on. -/
theorem sysInv_reach {chk : Nat → Nat → Nat} {reserve eraPackets : Nat} (hEra : 0 < eraPackets)
    {f0 : Fram} (h0 : NoTie chk f0) {s : Sys}
    (hReach : SysReach chk reserve eraPackets (sysInit chk f0) s) : SysInv chk s := by
  induction hReach with
  | refl => exact ⟨Counter.inv_init _, inv_init chk f0 h0, rfl⟩
  | step _ hst ih => exact sysInv_step hEra ih hst

/-- **No counter is sent twice** by a sender that keeps its counter in the store, whatever the
interleaving of sends, missed ticks, writes, crashes and power losses in the middle of writes.
`Counter.counters_nodup` with its durable file replaced by the store and the assumption
`TornFails`. -/
theorem counters_nodup_with_store {chk : Nat → Nat → Nat} {reserve eraPackets : Nat}
    (hEra : 0 < eraPackets) {f0 : Fram} (h0 : NoTie chk f0) {s : Sys}
    (hReach : SysReach chk reserve eraPackets (sysInit chk f0) s) :
    (s.ctr.sent.map Prod.snd).Nodup :=
  (sysInv_reach hEra h0 hReach).ctr.nodup

/-- **Runs are ordered by counter** with the store, as `Counter.runs_ordered` is with a durable
file. -/
theorem runs_ordered_with_store {chk : Nat → Nat → Nat} {reserve eraPackets : Nat}
    (hEra : 0 < eraPackets) {f0 : Fram} (h0 : NoTie chk f0) {s : Sys}
    (hReach : SysReach chk reserve eraPackets (sysInit chk f0) s) :
    ∀ p ∈ s.ctr.sent, ∀ q ∈ s.ctr.sent, p.1 < q.1 → p.2 < q.2 :=
  (sysInv_reach hEra h0 hReach).ctr.ordered

end CdsLink.Store
