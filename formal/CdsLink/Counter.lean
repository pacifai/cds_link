import CdsLink.Position

/-!
# The persisted counter (PROTOCOL-edge.md 5.1; `peer.c` `choose_first_counter`,
`keep_counter_reserved`; `sender_thread.c` `sender_thread`, which sends only below `counter_limit`)

The model is a state machine of one sender across any number of runs and crashes.  The
counter file holds the first counter not yet reserved.  The transmit thread sends only below
`limit`, and the engine raises `limit` only to a value already durably written.

Main results, most important first:

* `counters_nodup`: with a durable counter file, no counter is ever sent twice.
* `runs_ordered`: every counter of a later run exceeds every counter of an earlier run.  The
  receiver's high-water rule relies on this (5.3).
* `pairs_nodup_with_rollback`: even if the file is set to an arbitrary value between runs,
  no `(run, counter)` pair repeats.  So with per-run keys, no `(key, nonce)` pair repeats
  either (`nonce_unique_with_rollback`).

Model assumption: a write that reports success is durable.  `persist_write_u64` ignores a
failing directory `fsync`, so where that `fsync` can fail, a power loss can undo a write
reported as successful.  That is a rollback, and only the rollback results cover it.

Counters in the model are unbounded, whereas `choose_first_counter` refuses to start when the
counter in the file is within one reserve plus one era of 2^64.  Without `--counter-file`, the
first counter comes from the wall clock (`wall_clock_ns`) and nothing is reserved; that mode
is not modeled.
-/

namespace CdsLink.Counter

open CdsLink.Position

structure St where
  file    : Nat               -- the durable counter file
  limit   : Nat               -- `counter_limit`: the transmit thread sends only below it
  next    : Nat               -- the transmit thread's next counter
  running : Bool
  run     : Nat               -- the current run's number; runs are numbered in start order
  first   : Nat               -- ghost: the first counter of the current run
  sent    : List (Nat × Nat)  -- ghost: (run, counter) of every packet sent, newest first

/-- One step of the sender, where `R` is the reserve and `P` the number of packets per era. -/
inductive Step (R P : Nat) : St → St → Prop
  /-- Start: read `N` from the file and write `N + R`, sending nothing before that write.  Then
  begin at the first era boundary at or above `N` (`choose_first_counter`).  `peer_start`
  hands `N + R` to the sender as `counter_limit`. -/
  | start (s : St) (h : s.running = false) :
      Step R P s { s with running := true, run := s.run + 1, file := s.file + R,
                          limit := s.file + R, next := roundUp s.file P,
                          first := roundUp s.file P }
  /-- Send the packet with counter `next`, allowed only if `next` is below `limit`
  (`sender_thread` sends nothing at or above `counter_limit`). -/
  | send (s : St) (h : s.running = true) (hl : s.next < s.limit) :
      Step R P s { s with sent := (s.run, s.next) :: s.sent, next := s.next + 1 }
  /-- A missed or unreserved tick: the counter moves on and nothing is sent (`skip_tick`). -/
  | skip (s : St) (h : s.running = true) : Step R P s { s with next := s.next + 1 }
  /-- A successful durable write: the file gets a value no smaller than the one it holds
  (`persist_write_u64`).  `keep_counter_reserved` writes a value one reserve further on. -/
  | write (s : St) (v : Nat) (h : s.running = true) (hv : s.file ≤ v) :
      Step R P s { s with file := v }
  /-- After a successful write, `counter_limit` is raised to what was written
  (`keep_counter_reserved`). -/
  | publish (s : St) (h : s.running = true) : Step R P s { s with limit := s.file }
  /-- A crash or stop: everything in memory is lost. -/
  | crash (s : St) : Step R P s { s with running := false }

inductive Reach (R P : Nat) (s0 : St) : St → Prop
  | refl : Reach R P s0 s0
  | step : Reach R P s0 s → Step R P s s' → Reach R P s0 s'

/-- The state at power-on, with the file holding `N`: stopped, with nothing sent and no run
yet. -/
def init (N : Nat) : St :=
  { file := N, limit := 0, next := 0, running := false, run := 0, first := 0, sent := [] }

/-- The invariant.  Each entry `p` of `sent` is a pair `(run, counter)`. -/
structure Inv (s : St) : Prop where
  /-- Every counter sent is below the value in the file, so no later run reuses it. -/
  below_file : ∀ p ∈ s.sent, p.2 < s.file
  /-- While running, the send limit is at most the value in the file, because only durable
  values are published. -/
  limit_le   : s.running = true → s.limit ≤ s.file
  /-- While running, every counter sent is below `next`. -/
  below_next : s.running = true → ∀ p ∈ s.sent, p.2 < s.next
  /-- Every packet belongs to the current run or an earlier one. -/
  run_le     : ∀ p ∈ s.sent, p.1 ≤ s.run
  /-- While running, the current run's counters start at `first` ... -/
  first_le   : s.running = true → ∀ p ∈ s.sent, p.1 = s.run → s.first ≤ p.2
  /-- ... and every earlier run's counters are below `first`. -/
  older_lt   : s.running = true → ∀ p ∈ s.sent, p.1 < s.run → p.2 < s.first
  first_le_next : s.running = true → s.first ≤ s.next
  /-- No counter is sent twice: the first result (`counters_nodup`). -/
  nodup      : (s.sent.map Prod.snd).Nodup
  /-- Later runs have larger counters: the second result (`runs_ordered`). -/
  ordered    : ∀ p ∈ s.sent, ∀ q ∈ s.sent, p.1 < q.1 → p.2 < q.2

/-! ## Supporting lemmas -/

/-- The invariant holds at power-on, when nothing has been sent yet. -/
theorem inv_init (N : Nat) : Inv (init N) := by
  constructor <;> simp [init]

/-- No step of the sender (start, send, missed tick, file write, raising the limit, or crash)
breaks the invariant. -/
theorem inv_step {R P : Nat} (hP : 0 < P) {s s' : St} (hs : Inv s) (h : Step R P s s') :
    Inv s' := by
  cases h with
  | start hr =>
    have hge := le_roundUp s.file P hP
    refine ⟨?_, fun _ => Nat.le_refl _, ?_, ?_, ?_, ?_, fun _ => Nat.le_refl _, hs.nodup,
      hs.ordered⟩
    · intro p hp; have := hs.below_file p hp; simp; omega
    · intro _ p hp; have := hs.below_file p hp; simp; omega
    · intro p hp; have := hs.run_le p hp; simp; omega
    · intro _ p hp heq; have := hs.run_le p hp; simp at heq; omega
    · intro _ p hp _; have := hs.below_file p hp; simp; omega
  | send hr hl =>
    have hlim := hs.limit_le hr
    have hfn := hs.first_le_next hr
    refine ⟨?_, fun _ => hlim, ?_, ?_, ?_, ?_, fun _ => Nat.le_succ_of_le hfn, ?_, ?_⟩
    · intro p hp
      rcases List.mem_cons.mp hp with rfl | hp
      · exact Nat.lt_of_lt_of_le hl hlim
      · exact hs.below_file p hp
    · intro _ p hp
      rcases List.mem_cons.mp hp with rfl | hp
      · exact Nat.lt_succ_self _
      · exact Nat.lt_succ_of_lt (hs.below_next hr p hp)
    · intro p hp
      rcases List.mem_cons.mp hp with rfl | hp
      · exact Nat.le_refl _
      · exact hs.run_le p hp
    · intro _ p hp heq
      rcases List.mem_cons.mp hp with rfl | hp
      · exact hfn
      · exact hs.first_le hr p hp heq
    · intro _ p hp hlt
      rcases List.mem_cons.mp hp with rfl | hp
      · exact absurd hlt (Nat.lt_irrefl _)
      · exact hs.older_lt hr p hp hlt
    · refine List.nodup_cons.mpr ⟨fun hmem => ?_, hs.nodup⟩
      obtain ⟨p, hp, hpe⟩ := List.mem_map.mp hmem
      have := hs.below_next hr p hp
      omega
    · intro p hp q hq hlt
      rcases List.mem_cons.mp hp with rfl | hp <;> rcases List.mem_cons.mp hq with rfl | hq
      · exact absurd hlt (Nat.lt_irrefl _)
      · exact absurd hlt (Nat.not_lt.mpr (hs.run_le q hq))
      · exact Nat.lt_of_lt_of_le (hs.older_lt hr p hp hlt) hfn
      · exact hs.ordered p hp q hq hlt
  | skip hr =>
    exact ⟨hs.below_file, hs.limit_le, fun _ p hp => Nat.lt_succ_of_lt (hs.below_next hr p hp),
      hs.run_le, hs.first_le, hs.older_lt, fun _ => Nat.le_succ_of_le (hs.first_le_next hr),
      hs.nodup, hs.ordered⟩
  | write v hr hv =>
    exact ⟨fun p hp => Nat.lt_of_lt_of_le (hs.below_file p hp) hv,
      fun _ => Nat.le_trans (hs.limit_le hr) hv, hs.below_next, hs.run_le, hs.first_le,
      hs.older_lt, hs.first_le_next, hs.nodup, hs.ordered⟩
  | publish hr =>
    exact ⟨hs.below_file, fun _ => Nat.le_refl _, hs.below_next, hs.run_le, hs.first_le,
      hs.older_lt, hs.first_le_next, hs.nodup, hs.ordered⟩
  | crash =>
    exact ⟨hs.below_file, nofun, nofun, hs.run_le, nofun, nofun, nofun, hs.nodup, hs.ordered⟩

/-- So the invariant holds in every state the sender can reach from power-on. -/
theorem inv_reach {R P N : Nat} (hP : 0 < P) {s : St} (h : Reach R P (init N) s) : Inv s := by
  induction h with
  | refl => exact inv_init N
  | step _ hst ih => exact inv_step hP ih hst

/-! ## Results -/

/-- **No counter is sent twice**, whatever the interleaving of sends, missed ticks,
reservations and crashes, as long as the counter file is never rolled back. -/
theorem counters_nodup {R P N : Nat} (hP : 0 < P) {s : St} (h : Reach R P (init N) s) :
    (s.sent.map Prod.snd).Nodup :=
  (inv_reach hP h).nodup

/-- **Runs are ordered by counter**: every counter of a later run is above every counter of an
earlier one. -/
theorem runs_ordered {R P N : Nat} (hP : 0 < P) {s : St} (h : Reach R P (init N) s) :
    ∀ p ∈ s.sent, ∀ q ∈ s.sent, p.1 < q.1 → p.2 < q.2 :=
  (inv_reach hP h).ordered

/-! ## Rollback of the counter file

While the sender is stopped, an administrator (or a lost directory `fsync`) may put any value
in the file.  Counters may then repeat.  But each start uses a fresh `run_id`, and every key
depends on it (section 2.2), so `(key, nonce)` pairs stay unique. -/

inductive StepR (R P : Nat) : St → St → Prop
  | ok (s s' : St) : Step R P s s' → StepR R P s s'
  | rollback (s : St) (v : Nat) (h : s.running = false) : StepR R P s { s with file := v }

inductive ReachR (R P : Nat) (s0 : St) : St → Prop
  | refl : ReachR R P s0 s0
  | step : ReachR R P s0 s → StepR R P s s' → ReachR R P s0 s'

/-- The invariant with rollbacks: weaker than `Inv`, since counters may now repeat across runs. -/
structure InvR (s : St) : Prop where
  /-- Every packet belongs to the current run or an earlier one. -/
  run_le     : ∀ p ∈ s.sent, p.1 ≤ s.run
  /-- While running, the current run's counters are below `next`. -/
  below_next : s.running = true → ∀ p ∈ s.sent, p.1 = s.run → p.2 < s.next
  /-- No `(run, counter)` pair occurs twice: the result (`pairs_nodup_with_rollback`). -/
  nodup      : s.sent.Nodup

/-- No step breaks the weaker invariant, not even a rollback of the counter file to an arbitrary
value. -/
theorem invR_step {R P : Nat} {s s' : St} (hs : InvR s) (h : StepR R P s s') : InvR s' := by
  cases h with
  | rollback v hr => exact ⟨hs.run_le, hs.below_next, hs.nodup⟩
  | ok _ hst =>
    cases hst with
    | start hr =>
      refine ⟨?_, ?_, hs.nodup⟩
      · intro p hp; have := hs.run_le p hp; simp; omega
      · intro _ p hp heq; have := hs.run_le p hp; simp at heq; omega
    | send hr hl =>
      refine ⟨?_, ?_, List.nodup_cons.mpr ⟨?_, hs.nodup⟩⟩
      · intro p hp
        rcases List.mem_cons.mp hp with rfl | hp
        · exact Nat.le_refl _
        · exact hs.run_le p hp
      · intro _ p hp heq
        rcases List.mem_cons.mp hp with rfl | hp
        · exact Nat.lt_succ_self _
        · exact Nat.lt_succ_of_lt (hs.below_next hr p hp heq)
      · exact fun hmem => Nat.lt_irrefl _ (hs.below_next hr _ hmem rfl)
    | skip hr =>
      exact ⟨hs.run_le, fun _ p hp heq => Nat.lt_succ_of_lt (hs.below_next hr p hp heq),
        hs.nodup⟩
    | write v hr _ => exact ⟨hs.run_le, hs.below_next, hs.nodup⟩
    | publish hr => exact ⟨hs.run_le, hs.below_next, hs.nodup⟩
    | crash => exact ⟨hs.run_le, nofun, hs.nodup⟩

/-- **No `(run, counter)` pair is sent twice**, even with arbitrary rollbacks of the file. -/
theorem pairs_nodup_with_rollback {R P N : Nat} {s : St} (h : ReachR R P (init N) s) :
    s.sent.Nodup := by
  have : InvR s := by
    induction h with
    | refl => constructor <;> simp [init]
    | step _ hst ih => exact invR_step ih hst
  exact this.nodup

/-- A list stays duplicate-free under a map that is injective on its elements. -/
theorem nodup_map_of_inj {α β : Type} (f : α → β) :
    ∀ (l : List α), l.Nodup → (∀ x ∈ l, ∀ y ∈ l, f x = f y → x = y) → (l.map f).Nodup
  | [], _, _ => by simp
  | a :: l, hnd, hinj => by
    rw [List.nodup_cons] at hnd
    refine List.nodup_cons.mpr ⟨fun hmem => ?_,
      nodup_map_of_inj f l hnd.2 (fun x hx y hy => hinj x (by simp [hx]) y (by simp [hy]))⟩
    obtain ⟨b, hb, hfb⟩ := List.mem_map.mp hmem
    exact hnd.1 (hinj b (by simp [hb]) a (by simp) hfb ▸ hb)

/-- **Nonce uniqueness under rollback.**  `key r c` is the key that seals counter `c` in run
`r`.  Assume that keys of different runs differ (`hkey`).  The assumption is justified because
each key is derived from `root`, salted with its run's fresh `run_id`, and HKDF is collision
resistant.  Then no `(key, nonce)` pair is ever used twice. -/
theorem nonce_unique_with_rollback {Key : Type} (key : Nat → Nat → Key)
    (hkey : ∀ r r' c c', r ≠ r' → key r c ≠ key r' c')
    {R P N : Nat} {s : St} (h : ReachR R P (init N) s) :
    (s.sent.map (fun p => (key p.1 p.2, p.2))).Nodup := by
  apply nodup_map_of_inj _ _ (pairs_nodup_with_rollback h)
  intro x _ y _ hxy
  obtain ⟨hk, hc⟩ := Prod.mk.inj hxy
  by_cases hr : x.1 = y.1
  · exact Prod.ext hr hc
  · exact absurd hk (hkey _ _ _ _ hr)

end CdsLink.Counter
