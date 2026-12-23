/-!
# The governor's bound (PROTOCOL-guard.md 6.1–6.3; `governor.c` `gov_submit`, `gov_tick`)

The accelerator guard holds every outbound TLP in one queue (`gov_submit` appends it to `held`)
and releases TLPs only at release intervals (`gov_tick`, once every `interval_cells` cell times).
At each interval the bucket gains `refill` bytes, up to `burst`, and then the queue is released
from its head.  A sealed record passes, up to `maxS` per interval (`SEALED_PER_INTERVAL_MAX`).
A readable TLP `t` passes if the bucket covers `|t| + 3` bytes (the 3 is
`READABLE_TLP_CHARGE_BYTES`), up to `maxR` per interval (`READABLE_PER_INTERVAL_MAX`).  The
release may stop at any point: the C stops when the tunnel is backed up, a limit is reached, or
the next readable TLP does not fit.  In the C, `refill` is
`readable_bytes_per_era / release_intervals_per_era − RELEASE_PATTERN_CHARGE_BYTES` (`csr.c`
`csr_policy_load`).  `interval_cells` is rounded up so that an era holds at most
`release_intervals_per_era` intervals (`Params.intervals_per_era_le`).  The bounds here count
intervals, not eras.

Main results, most important first:

* `window_bound`: between any two moments, restarts included, at most `burst + k · refill` bytes
  are charged, where `k` is the number of intervals between them.
* `charged_le`: the total charged since power-on, plus the bucket, is at most the bucket at
  power-on plus `refill` for each interval, restarts included.  A bucket that starts at or below
  `burst` never exceeds it.
* `view_round_trip`, `view_length`: the host's view of one interval's release is the order of
  the sealed records and readable TLPs, and the bytes of the readable TLPs.  The view can be
  recovered exactly from a string of `5 + Σ (|t| + 3)` bytes: two bytes for the number of
  readable TLPs; for each readable TLP, three bytes for its place among the sealed records, then
  the TLP itself; and three bytes for the number of sealed records after the last TLP.  That
  length is the pattern charge (the 5, taken off the refill) plus the per-TLP charge, so the
  bucket pays for every byte of the view.  `views_le` bounds the view bytes over any span of
  intervals by the cap.
* `released_in_order`: within a run, the items released, followed by the items still waiting,
  are exactly the items submitted, in order.

All sealed records have the same length and header, and each is written to the window's next
address (see `seal_record`, and the threat `Signaling through sealed traffic` in the threat suite
`test_threats.c`).  Their contents are ciphertext.  So the model assumes that sealed records are
indistinguishable: they are all the same item, `Item.sealed`.  A readable TLP is self-delimiting:
its length follows from its first four bytes (`tlp_total_bytes`).

Restarts.  `gov_restart` (called by `dp_restart` when a run ends) and `Step.restart` empty the
queue but keep the bucket and the release clock.  `fw.c` loads the same policy in every run, and
reloading it changes neither the bucket nor the clock.  A restart charges and releases nothing,
and `dp_restart` also empties `to_tunnel`, so what leaves for the tunnel is at most what was
released.  So `charged_le`, `window_bound` and `views_le` hold with restarts at any point: their
invariant (`Rel2`) concerns only the bucket, the clock and the view.  `released_in_order` is
about one run: a restart drops the queued items and starts the run's record again.

Not modeled: sealed records are alike only if their addresses are.  A record takes its place in
the window when it is released (`gov_tick`), so a record dropped by a restart takes none.
(Before the review of 2026-12-03 the place was fixed at sealing, so the next run's records
showed the host how many had been dropped: up to about 8 bits per forced restart.)  The model
has no addresses; the C test `test_places_after_restart` in `guard/tests/test_governor.c` checks
the places.

The inbound side (`gov_inbound`: the allow-list, the refusals that the guard sends in place of
the accelerator, and the credit returned to the far guard) is modeled in `Inbound.lean`.  Not
modeled: `restore`, and a second, different policy loaded within a run.  `csr_policy_load`
accepts such a policy: it replaces `refill`, `burst` and the interval, and only ever lowers the
bucket.  Here `Cfg` is fixed, so the bounds hold for a stretch of time under one policy.
-/

namespace CdsLink.Guard.Governor

inductive Item where
  | sealed : Item
  | readable : List Nat → Item
  deriving DecidableEq, Repr

/-- What a released item costs the bucket (`gov_tick`): a readable TLP costs its length plus
`READABLE_TLP_CHARGE_BYTES` (3), a sealed record nothing. -/
def cost : Item → Nat
  | .sealed => 0
  | .readable t => t.length + 3

def charge (l : List Item) : Nat := (l.map cost).sum

/-- The cost of two lists of items released one after the other is the sum of their costs. -/
theorem charge_append (a b : List Item) : charge (a ++ b) = charge a + charge b := by
  simp [charge]

/-- One release from the head of the queue (the loop in `gov_tick`).  `Rel tok s r q out rest tok'`
says that, with `tok` in the bucket and `s` sealed records and `r` readable TLPs already passed
this interval, releasing from the queue `q` can pass `out`, leaving `rest` queued and `tok'` in
the bucket. -/
inductive Rel (maxS maxR : Nat) : Nat → Nat → Nat → List Item → List Item → List Item → Nat → Prop
  | stop {tok s r q} : Rel maxS maxR tok s r q [] q tok
  | sealed {tok s r q out rest tok'} (h : s < maxS) :
      Rel maxS maxR tok (s + 1) r q out rest tok' →
      Rel maxS maxR tok s r (.sealed :: q) (.sealed :: out) rest tok'
  | readable {tok s r q out rest tok'} {t : List Nat} (h : t.length + 3 ≤ tok) (hr : r < maxR) :
      Rel maxS maxR (tok - (t.length + 3)) s (r + 1) q out rest tok' →
      Rel maxS maxR tok s r (.readable t :: q) (.readable t :: out) rest tok'

/-- A release takes items from the front of the queue in order: the queue is what was released
followed by what stays. -/
theorem Rel.split {maxS maxR tok s r q out rest tok'} (h : Rel maxS maxR tok s r q out rest tok') :
    q = out ++ rest := by
  induction h <;> simp [*]

/-- A release pays for itself: the cost of what was released, plus what is left in the bucket, is
what the bucket held before. -/
theorem Rel.pays {maxS maxR tok s r q out rest tok'} (h : Rel maxS maxR tok s r q out rest tok') :
    charge out + tok' = tok := by
  induction h <;>
    simp only [charge, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, cost] at * <;> omega

/-! ## What the host sees of one interval, and what it costs -/

/-- An interval's release in canonical form: for each readable TLP, the number of sealed records
just before it, paired with the TLP itself; then the number of sealed records after the last
readable TLP. -/
structure View where
  segs     : List (Nat × List Nat)
  trailing : Nat
  deriving DecidableEq, Repr

def toItems (v : View) : List Item :=
  v.segs.flatMap (fun p => List.replicate p.1 .sealed ++ [.readable p.2]) ++ List.replicate v.trailing .sealed

def ofItems : List Item → View
  | [] => ⟨[], 0⟩
  | .readable t :: q => let v := ofItems q; ⟨(0, t) :: v.segs, v.trailing⟩
  | .sealed :: q =>
    let v := ofItems q
    match v.segs with
    | [] => ⟨[], v.trailing + 1⟩
    | (g, t) :: ss => ⟨(g + 1, t) :: ss, v.trailing⟩

/-- The canonical form loses nothing: turning an interval's release into a view and back gives
the same items in the same order. -/
theorem toItems_ofItems (l : List Item) : toItems (ofItems l) = l := by
  induction l with
  | nil => rfl
  | cons x q ih =>
    cases x with
    | readable t => simpa [ofItems, toItems] using ih
    | sealed =>
      simp only [ofItems]
      generalize ofItems q = v at ih
      subst ih
      obtain ⟨_ | ⟨⟨g, t⟩, ss⟩, tr⟩ := v <;> simp [toItems, List.replicate_succ]

/-- A number as 2 big-endian bytes (and, in `be3`, as 3). -/
def be2 (n : Nat) : List Nat := [n / 256 % 256, n % 256]
def be3 (n : Nat) : List Nat := [n / 65536 % 256, n / 256 % 256, n % 256]

def unbe2 : List Nat → Nat × List Nat
  | a :: b :: rest => (a * 256 + b, rest)
  | l => (0, l)
def unbe3 : List Nat → Nat × List Nat
  | a :: b :: c :: rest => (a * 65536 + b * 256 + c, rest)
  | l => (0, l)

/-- A number below 2^16 written as 2 bytes is read back unchanged, leaving the bytes after it. -/
theorem unbe2_be2 (n : Nat) (rest : List Nat) (h : n < 65536) : unbe2 (be2 n ++ rest) = (n, rest) := by
  simp only [be2, unbe2, List.cons_append, List.nil_append, Prod.mk.injEq, and_true]; omega

/-- A number below 2^24 written as 3 bytes is read back unchanged, leaving the bytes after it. -/
theorem unbe3_be3 (n : Nat) (rest : List Nat) (h : n < 16777216) : unbe3 (be3 n ++ rest) = (n, rest) := by
  simp only [be3, unbe3, List.cons_append, List.nil_append, Prod.mk.injEq, and_true]; omega

/-- A rule that gives a TLP's length from its first four bytes (`tlp_total_bytes`).  The
results hold whatever the rule is. -/
abbrev LenFn := List Nat → Nat

/-- A TLP is well formed if it has at least four bytes and is as long as its header says. -/
def WellFormed (len : LenFn) (t : List Nat) : Prop := 4 ≤ t.length ∧ len (t.take 4) = t.length

def encSegs : List (Nat × List Nat) → List Nat
  | [] => []
  | (g, t) :: ss => be3 g ++ t ++ encSegs ss

def encode (v : View) : List Nat := be2 v.segs.length ++ encSegs v.segs ++ be3 v.trailing

def decSegs (len : LenFn) : Nat → List Nat → List (Nat × List Nat) × List Nat
  | 0, l => ([], l)
  | k + 1, l =>
    let (g, l1) := unbe3 l
    let n := len (l1.take 4)
    let (ss, l2) := decSegs len k (l1.drop n)
    ((g, l1.take n) :: ss, l2)

def decode (len : LenFn) (bytes : List Nat) : View :=
  let (k, l1) := unbe2 bytes
  let (segs, l2) := decSegs len k l1
  ⟨segs, (unbe3 l2).1⟩

/-- A view that the governor can produce: it has fewer than 2^16 readable TLPs, every count of
sealed records (before a TLP, or after the last one) is below 2^24, and every TLP is well
formed. -/
def Valid (len : LenFn) (v : View) : Prop :=
  v.segs.length < 65536 ∧ v.trailing < 16777216 ∧ ∀ p ∈ v.segs, p.1 < 16777216 ∧ WellFormed len p.2

/-- The readable TLPs of a view, each with its count of sealed records, are read back unchanged
from their encoding, if every count is below 2^24 and every TLP is well formed. -/
theorem decSegs_encSegs (len : LenFn) (segs : List (Nat × List Nat)) (rest : List Nat)
    (h : ∀ p ∈ segs, p.1 < 16777216 ∧ WellFormed len p.2) :
    decSegs len segs.length (encSegs segs ++ rest) = (segs, rest) := by
  induction segs with
  | nil => rfl
  | cons p ss ih =>
    obtain ⟨g, t⟩ := p
    obtain ⟨hg, h4, hlen⟩ := h (g, t) (by simp)
    simp only [List.length_cons, decSegs, encSegs, List.append_assoc]
    rw [unbe3_be3 g _ hg]
    simp only
    rw [List.take_append_of_le_length h4, hlen, List.take_left' rfl, List.drop_left' rfl,
      ih fun q hq => h q (by simp [hq])]

/-- **The view is recovered from its encoding**: decoding the encoding of a valid view gives back
the view. -/
theorem view_round_trip (len : LenFn) (v : View) (h : Valid len v) : decode len (encode v) = v := by
  obtain ⟨segs, tr⟩ := v
  obtain ⟨hn, htr, hsegs⟩ := h
  simp only [decode, encode, List.append_assoc, unbe2_be2 _ _ hn, decSegs_encSegs len segs _ hsegs,
    unbe3, be3, View.mk.injEq, true_and] at htr ⊢
  omega

/-! ### Supporting lemmas -/

/-- The encoding of the readable TLPs takes each TLP's length plus 3 bytes. -/
theorem encSegs_length (segs : List (Nat × List Nat)) :
    (encSegs segs).length = (segs.map fun p => p.2.length + 3).sum := by
  induction segs with
  | nil => rfl
  | cons p ss ih => obtain ⟨g, t⟩ := p; simp [encSegs, be3, ih]; omega

/-- Sealed records cost the bucket nothing, however many there are. -/
theorem charge_replicate_sealed (n : Nat) : charge (List.replicate n Item.sealed) = 0 := by
  simp [charge, cost]

/-- The bucket is charged for the readable TLPs only, each TLP's length plus 3, whatever sealed
records come between them. -/
theorem charge_segs (segs : List (Nat × List Nat)) :
    charge (segs.flatMap (fun p => List.replicate p.1 Item.sealed ++ [Item.readable p.2])) =
      (segs.map fun p => p.2.length + 3).sum := by
  induction segs with
  | nil => rfl
  | cons p ss ih =>
    rw [List.flatMap_cons, charge_append, charge_append, ih, charge_replicate_sealed]
    simp [charge, cost]

/-- A whole interval's release costs the sum, over its readable TLPs, of each TLP's length
plus 3. -/
theorem charge_toItems (v : View) : charge (toItems v) = (v.segs.map fun p => p.2.length + 3).sum := by
  rw [toItems, charge_append, charge_segs, charge_replicate_sealed, Nat.add_zero]

/-! ### Results -/

/-- **The view costs what the bucket is charged**: the view's encoding takes 5 bytes for the
interval plus, for each readable TLP, the TLP's length plus 3. -/
theorem view_length (v : View) : (encode v).length = 5 + charge (toItems v) := by
  rw [charge_toItems]
  simp only [encode, List.length_append, be2, be3, encSegs_length, List.length_cons, List.length_nil]
  omega

/-! ## The governor over time -/

/-- The governor's state. -/
structure Gov where
  tok       : Nat          -- the bucket (`tokens`)
  queue     : List Item    -- the held items, oldest first (`held`)
  submitted : List Item    -- ghost: everything submitted in this run, in order
  released  : List Item    -- ghost: everything released in this run, in order
  charged   : Nat          -- ghost: total bytes charged to the bucket since power-on
  intervals : Nat          -- ghost: the number of release intervals since power-on
  viewed    : Nat          -- ghost: total bytes of view shown to the host since power-on, summing
                           -- the length of `encode` of each interval's view

/-- The policy: `burst_bytes`, the refill per interval, and the per-interval limits. -/
structure Cfg where
  burst  : Nat
  refill : Nat
  maxS   : Nat   -- `SEALED_PER_INTERVAL_MAX`
  maxR   : Nat   -- `READABLE_PER_INTERVAL_MAX`

inductive Step (c : Cfg) : Gov → Gov → Prop
  /-- The accelerator offers TLPs (`gov_submit`).  By this point a write into the sealed window
  has already been turned into records (`seal_record`), and anything else is held as it came. -/
  | submit (g : Gov) (items : List Item) :
      Step c g { g with queue := g.queue ++ items, submitted := g.submitted ++ items }
  /-- A release interval (`gov_tick`): the bucket is refilled, then the queue is released. -/
  | interval (g : Gov) (out rest : List Item) (tok' : Nat)
      (h : Rel c.maxS c.maxR (min c.burst (g.tok + c.refill)) 0 0 g.queue out rest tok') :
      Step c g { g with tok := tok', queue := rest, released := g.released ++ out,
                        charged := g.charged + charge out, intervals := g.intervals + 1,
                        viewed := g.viewed + (encode (ofItems out)).length }
  /-- A restart (`gov_restart`, which `dp_restart` calls when a run ends): the held items are
  dropped, and the bucket and the release clock are kept.  A new run begins, so the ghost record
  of what was submitted and released starts again. -/
  | restart (g : Gov) : Step c g { g with queue := [], submitted := [], released := [] }

inductive Reach (c : Cfg) (g0 : Gov) : Gov → Prop
  | init : Reach c g0 g0
  | step {g g'} : Reach c g0 g → Step c g g' → Reach c g0 g'

/-- The state at power-on: nothing is queued, and the bucket holds `tok0`.  The C starts the
bucket at 0 (`dp_init` zeroes the datapath, and `gov_restart` leaves the bucket alone). -/
def start (tok0 : Nat) : Gov :=
  { tok := tok0, queue := [], submitted := [], released := [], charged := 0, intervals := 0,
    viewed := 0 }

/-- What holds between any state `g0` and every later state `g` reached from it, restarts
included: the accounting of the bucket, the clock and the view. -/
structure Rel2 (c : Cfg) (g0 g : Gov) : Prop where
  paid   : g.charged + g.tok ≤ g0.charged + g0.tok + (g.intervals - g0.intervals) * c.refill
  ints   : g0.intervals ≤ g.intervals
  chg    : g0.charged ≤ g.charged
  bucket : g0.tok ≤ c.burst → g.tok ≤ c.burst
  /-- The view bytes shown since `g0` equal the bytes charged since `g0` plus 5 per interval,
  since each interval's view is 5 bytes plus its charge (`view_length`). -/
  views  : g.viewed + g0.charged + 5 * g0.intervals = g0.viewed + g.charged + 5 * g.intervals

/-! ### Supporting lemmas -/

/-- The accounting holds trivially between a state and itself. -/
theorem rel2_refl (c : Cfg) (g : Gov) : Rel2 c g g :=
  ⟨by simp, Nat.le_refl _, Nat.le_refl _, id, by omega⟩

/-- No step (a submission, a release interval or a restart) breaks the accounting of the bucket,
the clock and the view. -/
theorem rel2_step {c : Cfg} {g0 g g' : Gov} (h : Rel2 c g0 g) (hs : Step c g g') : Rel2 c g0 g' := by
  obtain ⟨hp, hi, hc, hb, hv⟩ := h
  cases hs with
  | submit _ | restart => exact ⟨hp, hi, hc, hb, hv⟩
  | interval out rest tok' hr =>
    have hpay := hr.pays
    have hview : (encode (ofItems out)).length = 5 + charge out := by
      rw [view_length, toItems_ofItems]
    have hmul : (g.intervals + 1 - g0.intervals) * c.refill =
        (g.intervals - g0.intervals) * c.refill + c.refill := by
      rw [show g.intervals + 1 - g0.intervals = (g.intervals - g0.intervals) + 1 by omega, Nat.succ_mul]
    refine ⟨?_, ?_, ?_, fun _ => ?_, ?_⟩ <;> simp only <;> omega

/-- The accounting holds between a starting state and every state reached from it, restarts
included. -/
theorem rel2_reach {c : Cfg} {g0 g : Gov} (h : Reach c g0 g) : Rel2 c g0 g := by
  induction h with
  | init => exact rel2_refl c g0
  | step _ hs ih => exact rel2_step ih hs

/-- Within a run, what was released followed by what is queued is what was submitted. -/
theorem order_step {c : Cfg} {g g' : Gov} (h : g.released ++ g.queue = g.submitted)
    (hs : Step c g g') : g'.released ++ g'.queue = g'.submitted := by
  cases hs with
  | submit items => simp only; rw [← List.append_assoc, h]
  | interval out rest tok' hr => simp only; rw [List.append_assoc, ← hr.split, h]
  | restart => rfl

/-! ### Results -/

/-- **Order is kept**: the items released in this run, followed by those still queued, are
exactly the items submitted in this run, in order.  A restart drops what is queued and starts a
new run. -/
theorem released_in_order {c : Cfg} {tok0 : Nat} {g : Gov} (h : Reach c (start tok0) g) :
    g.released ++ g.queue = g.submitted := by
  induction h with
  | init => rfl
  | step _ hs ih => exact order_step ih hs

/-- **The bound since power-on**, restarts included: the bytes charged so far, plus the bucket,
are at most `tok0` plus `refill` for each interval.  A bucket that started at or below `burst` is
still at or below it. -/
theorem charged_le {c : Cfg} {tok0 : Nat} {g : Gov} (h : Reach c (start tok0) g) :
    g.charged + g.tok ≤ tok0 + g.intervals * c.refill ∧ (tok0 ≤ c.burst → g.tok ≤ c.burst) := by
  have h2 := rel2_reach h
  exact ⟨by simpa [start] using h2.paid, h2.bucket⟩

/-- **The bound over any window**: if the bucket started at or below `burst`, then between a
reachable state `g1` and any later `g2`, restarts included, at most `burst + k · refill` bytes
are charged, where `k` is the number of intervals between them. -/
theorem window_bound {c : Cfg} {tok0 : Nat} (hb : tok0 ≤ c.burst) {g1 g2 : Gov}
    (h1 : Reach c (start tok0) g1) (h12 : Reach c g1 g2) :
    g2.charged - g1.charged ≤ c.burst + (g2.intervals - g1.intervals) * c.refill := by
  have hb1 := (charged_le h1).2 hb
  have h := (rel2_reach h12).paid
  omega

/-- One release (a `Rel` from the start of an interval) shows the host a valid view, provided
the per-interval limits are at most those of `guard_constants.h` (`SEALED_PER_INTERVAL_MAX`,
`READABLE_PER_INTERVAL_MAX`) and the readable TLPs it releases are well formed. -/
theorem release_view_valid (len : LenFn) {maxS maxR tok q out rest tok'}
    (hS : maxS ≤ 16777215) (hR : maxR ≤ 65535)
    (h : Rel maxS maxR tok 0 0 q out rest tok') (hwf : ∀ t, Item.readable t ∈ out → WellFormed len t) :
    Valid len (ofItems out) := by
  -- the counts of each kind released never exceed the limits
  have key : ∀ {tok s r q out rest tok'}, Rel maxS maxR tok s r q out rest tok' →
      s ≤ maxS → r ≤ maxR → (∀ t, Item.readable t ∈ out → WellFormed len t) →
      (ofItems out).segs.length + r ≤ maxR ∧ (ofItems out).trailing + s ≤ maxS ∧
      ∀ p ∈ (ofItems out).segs, p.1 + s ≤ maxS ∧ WellFormed len p.2 := by
    intro tok s r q out rest tok' h
    induction h with
    | stop =>
      intro hs0 hr0 _
      simp only [ofItems, List.length_nil, Nat.zero_add, List.not_mem_nil, false_implies, implies_true, and_true]
      exact ⟨hr0, hs0⟩
    | @sealed tok s r q out rest tok' hs _ ih =>
      intro _ hr0 hwf
      have ih := ih (by omega) hr0 (fun t ht => hwf t (List.mem_cons_of_mem _ ht))
      simp only [ofItems]
      generalize ofItems out = v at ih ⊢
      obtain ⟨_ | ⟨⟨g, t⟩, ss⟩, tr⟩ := v
      · simp only [List.length_nil, List.not_mem_nil, false_implies, implies_true, and_true] at ih ⊢
        omega
      · simp only [List.length_cons, List.forall_mem_cons] at ih ⊢
        obtain ⟨h1, h2, ⟨h3, h4⟩, h5⟩ := ih
        exact ⟨by omega, by omega, ⟨by omega, h4⟩,
          fun p hp => ⟨by have := (h5 p hp).1; omega, (h5 p hp).2⟩⟩
    | @readable tok s r q out rest tok' t ht hr _ ih =>
      intro hs0 _ hwf
      have ih := ih hs0 (by omega) (fun t' ht' => hwf t' (List.mem_cons_of_mem _ ht'))
      simp only [ofItems, List.length_cons, List.forall_mem_cons] at ih ⊢
      exact ⟨by omega, by omega, ⟨by omega, hwf t (by simp)⟩, ih.2.2⟩
  obtain ⟨h1, h2, h3⟩ := key h (Nat.zero_le _) (Nat.zero_le _) hwf
  refine ⟨by omega, by omega, fun p hp => ?_⟩
  have := h3 p hp
  exact ⟨by omega, this.2⟩

/-- **Every interval's view is recovered from `5 + charge` bytes**: under the assumptions of
`release_view_valid`, decoding the encoding of a release gives back the items released, and the
encoding is `5 + charge out` bytes long.  The bucket pays for each of those bytes, the pattern
charge of 5 included. -/
theorem interval_view (len : LenFn) {maxS maxR tok q out rest tok'}
    (hS : maxS ≤ 16777215) (hR : maxR ≤ 65535)
    (h : Rel maxS maxR tok 0 0 q out rest tok') (hwf : ∀ t, Item.readable t ∈ out → WellFormed len t) :
    toItems (decode len (encode (ofItems out))) = out ∧
    (encode (ofItems out)).length = 5 + charge out := by
  constructor
  · rw [view_round_trip len _ (release_view_valid len hS hR h hwf), toItems_ofItems]
  · rw [view_length, toItems_ofItems]

/-- **The cap, in view bytes**: if the bucket started at or below `burst`, then over any `k`
intervals the views shown to the host take at most `burst + k · (refill + 5)` bytes.  Here
`viewed` counts each interval's view as encoded in `interval_view`.  The C sets
`refill = cap / intervals - 5`, rounding the division down, and `policy_check` refuses a cap
below 5 bytes per interval.  So `refill + 5` is `cap / intervals` rounded down, and the bound is
at most the `burst + k · cap / intervals` stated in the header comment of `governor.c`. -/
theorem views_le {c : Cfg} {tok0 : Nat} (hb : tok0 ≤ c.burst) {g1 g2 : Gov}
    (h1 : Reach c (start tok0) g1) (h12 : Reach c g1 g2) :
    g2.viewed - g1.viewed ≤ c.burst + (g2.intervals - g1.intervals) * (c.refill + 5) := by
  have := window_bound hb h1 h12
  obtain ⟨-, _, _, -, _⟩ := rel2_reach h12
  rw [Nat.mul_add]; omega

end CdsLink.Guard.Governor
