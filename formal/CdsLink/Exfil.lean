import CdsLink.Params
import CdsLink.Position

/-!
# The exfiltration bound (PROTOCOL-edge.md, "Where the link runs", "An enclave's budget", 5.6)

**The claim.**  Whatever malware inside an enclave does, it can leak through an outgoing channel
at most about that channel's goodput.  If the channel is held only by a gate (A1′), it can leak
at most the channel's wire rate.

**Assumptions** about the deployment, not proved (`formal/README.md`, "Assumptions of the
exfiltration bound"):

* **(A1) The peer is trusted hardware.**  The enclave's end of the link (sender, receiver and key
  engine) runs on hardware that software in the enclave cannot program, pause, slow down or
  restart.  That software can only write application bytes into the outgoing channel.  The
  hardware alone controls its clock, its random source, the `run_id`, the counter, the packet
  size, the rate, and the IP and UDP headers.
* **(A2) A single exit.**  Nothing else inside the enclave can put a packet on a path that
  leaves it.
* **(A1′) A gate, in place of A1**: see the last section.

**The model.**  The sender sends one packet per *tick* (`sender_thread.c` `sender_thread`).  A
*symbol* is what the malware puts into one data row: nothing (the row then carries a decoy) or
up to `A = appPerSymbol` bytes.  Under A1, choosing symbols is the malware's only way to
influence the sender.  So each packet is a function of:

* the *environment*: everything the malware does not choose, fixed for the run (keys, the
  hardware's randomness, the peer's input, an accomplice's or a path attacker's replies);
* the packets already sent, so the environment may react to them;
* on a data row only, the malware's symbol.

The C fills a whole block's data rows at once, in `build_block`, and seals each row at its tick.
The model lets every symbol depend on every packet sent before it, which gives the malware more
choice than the C does, not less.

Key rows carry key frames from the key engine, and repair rows are computed from the earlier
rows of their block, so neither takes a symbol.  The *view* is every byte of every packet, in
order: what an observer holding every key would see.  An observer who sees less sees some
function of the view, and so learns no more.

**The argument.**  Fix the environment.  The view is then determined by the symbols, so it is one
of at most `symChoices A ^ d` possible views, where `d` is the number of data rows.  So the
observer learns at most `log₂` of that count, in bits, about the malware's secret.  Reading the
count as bits requires the environment to depend on the secret only through the packets sent;
A1 (or A1′) and A2 guarantee this.

Main results, most important first:

* `exfil_bound`: over `n` ticks with `d` data rows, whatever the secret and however the malware
  picks its symbols, the view is one of at most `symChoices A ^ d` views.
* `dataCount_blocks`, `channel_bound`: `B` whole blocks hold `B · (k − key_rows)` data rows, so
  they leak at most `B · (k − key_rows) · (8A + 1)` bits.
* `gate_bound`, `gate_rate`: under A1′ the bound is the wire rate: `8S + 1` bits per tick for
  packets of `S` bytes.
* `bounds_add`: for two links that do not depend on each other, the bounds in bits add up.
* `symChoices_geom`, `bits_per_symbol`, `views_le_bits`: a symbol takes one of
  `symChoices A = 256⁰ + 256¹ + … + 256^A` values.  That is under `8A + 0.0057` bits, or `8A + 1`
  in whole bits.
* `rate_table`: the bound of `channel_bound` in bits per second at the presets.  For the backward
  channel in quantum-safe mode it is 410,250, against a goodput of 410,000.
-/

namespace CdsLink.Exfil

/-- A packet as it leaves: its bytes, header included. -/
abbrev Packet := List Nat
/-- What the malware puts into one data row: no bytes (a decoy), or up to `A` of them. -/
abbrev Symbol := List Nat

/-- A symbol of at most `A` bytes. -/
def Valid (A : Nat) (c : Symbol) : Prop := c.length ≤ A ∧ ∀ b ∈ c, b < 256

/-! ## Counting symbols -/

/-- Every byte string of length exactly `l`. -/
def strings : Nat → List Symbol
  | 0 => [[]]
  | l + 1 => (List.range 256).flatMap fun b => (strings l).map (b :: ·)

/-- Every byte string of length at most `A`. -/
def upTo : Nat → List Symbol
  | 0 => [[]]
  | A + 1 => upTo A ++ strings (A + 1)

/-- How many symbols a data row can carry: `256⁰ + 256¹ + … + 256^A`. -/
def symChoices : Nat → Nat
  | 0 => 1
  | A + 1 => symChoices A + 256 ^ (A + 1)

/-- If each item of a list is replaced by `n` items, the result has `n` times as many items. -/
theorem length_flatMap_const {α β : Type} (l : List α) (f : α → List β) (n : Nat)
    (h : ∀ a, (f a).length = n) : (l.flatMap f).length = l.length * n := by
  induction l with
  | nil => simp
  | cons a l ih => simp [List.flatMap_cons, h, ih, Nat.succ_mul]; omega

/-- There are exactly `256 ^ l` byte strings of length `l`. -/
theorem length_strings (l : Nat) : (strings l).length = 256 ^ l := by
  induction l with
  | zero => rfl
  | succ l ih =>
    rw [strings, length_flatMap_const _ _ (256 ^ l) (by simp [ih]), List.length_range,
      Nat.pow_succ, Nat.mul_comm]

/-- There are exactly `symChoices A` byte strings of length at most `A`. -/
theorem length_upTo (A : Nat) : (upTo A).length = symChoices A := by
  induction A with
  | zero => rfl
  | succ A ih => simp [upTo, symChoices, ih, length_strings]

/-- Every byte string appears in the list of all strings of its length. -/
theorem mem_strings (c : Symbol) (hb : ∀ b ∈ c, b < 256) : c ∈ strings c.length := by
  induction c with
  | nil => simp [strings]
  | cons b c ih =>
    simp only [strings, List.length_cons, List.mem_flatMap, List.mem_range, List.mem_map]
    exact ⟨b, hb b (by simp), c, ih (fun x hx => hb x (by simp [hx])), rfl⟩

/-- Every symbol the malware may choose (at most `A` bytes) appears in the list of all strings of
at most `A` bytes. -/
theorem mem_upTo {A : Nat} {c : Symbol} (h : Valid A c) : c ∈ upTo A := by
  induction A with
  | zero => simpa [upTo] using h.1
  | succ A ih =>
    simp only [upTo, List.mem_append]
    by_cases hl : c.length = A + 1
    · exact Or.inr (hl ▸ mem_strings c h.2)
    · exact Or.inl (ih ⟨by have := h.1; omega, h.2⟩)

/-- The geometric sum: `symChoices A = (256 ^ (A + 1) − 1) / 255`. -/
theorem symChoices_geom (A : Nat) : 255 * symChoices A + 1 = 256 ^ (A + 1) := by
  induction A with
  | zero => rfl
  | succ A ih =>
    rw [symChoices, Nat.mul_add, Nat.pow_succ 256 (A + 1)]
    omega

/-- A symbol carries at most `8A + 1` bits (in fact under `8A + 0.0057`). -/
theorem bits_per_symbol (A : Nat) : symChoices A ≤ 2 ^ (8 * A + 1) := by
  have hg := symChoices_geom A
  have hp : 2 ^ (8 * A + 1) = 2 * 256 ^ A := by
    rw [Nat.pow_succ, Nat.pow_mul, Nat.mul_comm]
  rw [Nat.pow_succ] at hg
  omega

/-! ## Sequences of symbols -/

/-- Every sequence of `n` symbols of at most `A` bytes. -/
def seqs (A : Nat) : Nat → List (List Symbol)
  | 0 => [[]]
  | n + 1 => (upTo A).flatMap fun c => (seqs A n).map (c :: ·)

/-- There are exactly `symChoices A ^ n` ways to choose `n` symbols in a row. -/
theorem length_seqs (A n : Nat) : (seqs A n).length = symChoices A ^ n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [seqs, length_flatMap_const _ _ (symChoices A ^ n) (by simp [ih]), length_upTo,
      Nat.pow_succ, Nat.mul_comm]

/-- Every sequence of allowed symbols appears in the list of all sequences of its length. -/
theorem mem_seqs {A : Nat} (cs : List Symbol) (hValid : ∀ c ∈ cs, Valid A c) :
    cs ∈ seqs A cs.length := by
  induction cs with
  | nil => simp [seqs]
  | cons c cs ih =>
    simp only [seqs, List.length_cons, List.mem_flatMap, List.mem_map]
    exact ⟨c, mem_upTo (hValid c (by simp)), cs, ih (fun x hx => hValid x (by simp [hx])), rfl⟩

/-! ## The sender -/

/-- The trusted sender of one channel, with the environment fixed.  On tick `t`, with `sent` the
packets sent so far (oldest first), it sends `dataRow t sent c` on a data row, where `c` is the
malware's symbol, and `other t sent` on any other row.  The functions are arbitrary: they contain
the environment, and since they read `sent`, the environment can react to what has been sent. -/
structure Sender where
  isData  : Nat → Bool
  dataRow : Nat → List Packet → Symbol → Packet
  other   : Nat → List Packet → Packet

/-- The packets after `n` ticks starting at tick `t`, following the packets `sent`.  The malware's
strategy `σ` picks each symbol from the tick number and the packets sent so far, which is more
than the malware can actually see and so only helps it. -/
def runA (s : Sender) (σ : Nat → List Packet → Symbol) : Nat → List Packet → Nat → List Packet
  | _, sent, 0 => sent
  | t, sent, n + 1 =>
    if s.isData t then runA s σ (t + 1) (sent ++ [s.dataRow t sent (σ t sent)]) n
    else runA s σ (t + 1) (sent ++ [s.other t sent]) n

/-- The same run with the symbols fixed in advance: one symbol per data row, in order. -/
def run (s : Sender) : Nat → List Packet → Nat → List Symbol → List Packet
  | _, sent, 0, _ => sent
  | t, sent, n + 1, cs =>
    if s.isData t then run s (t + 1) (sent ++ [s.dataRow t sent (cs.headD [])]) n cs.tail
    else run s (t + 1) (sent ++ [s.other t sent]) n cs

/-- The number of data rows among the `n` ticks starting at tick `t`. -/
def dataCount (s : Sender) : Nat → Nat → Nat
  | _, 0 => 0
  | t, n + 1 => (if s.isData t then 1 else 0) + dataCount s (t + 1) n

/-- Whatever the strategy, its run equals the run on some fixed list of valid symbols, so
counting the lists bounds the number of runs. -/
theorem realize (s : Sender) {A : Nat} (σ : Nat → List Packet → Symbol)
    (hValid : ∀ t sent, Valid A (σ t sent)) (n : Nat) :
    ∀ t sent, ∃ cs : List Symbol, cs.length = dataCount s t n ∧ (∀ c ∈ cs, Valid A c) ∧
      run s t sent n cs = runA s σ t sent n := by
  induction n with
  | zero => intro t sent; exact ⟨[], rfl, by simp, rfl⟩
  | succ n ih =>
    intro t sent
    by_cases hd : s.isData t
    · obtain ⟨cs, hl, hcs, hr⟩ := ih (t + 1) (sent ++ [s.dataRow t sent (σ t sent)])
      exact ⟨σ t sent :: cs, by simp [dataCount, hd, hl]; omega,
        List.forall_mem_cons.mpr ⟨hValid t sent, hcs⟩, by simp [run, runA, hd, hr]⟩
    · obtain ⟨cs, hl, hcs, hr⟩ := ih (t + 1) (sent ++ [s.other t sent])
      exact ⟨cs, by simp [dataCount, hd, hl], hcs, by simp [run, runA, hd, hr]⟩

/-- **The bound.**  Fix the environment `s`.  Whatever the secret `x`, and whatever strategy
`σ x` picks the symbols, the `n` ticks starting at `t` produce one of the views in a single list
`views` of `symChoices A ^ d` views, where `d` is the number of data rows among those ticks. -/
theorem exfil_bound (s : Sender) (A t n : Nat) {Secret : Type}
    (σ : Secret → Nat → List Packet → Symbol) (hValid : ∀ x t sent, Valid A (σ x t sent)) :
    ∃ views : List (List Packet), views.length = symChoices A ^ dataCount s t n ∧
      ∀ x, runA s (σ x) t [] n ∈ views := by
  refine ⟨(seqs A (dataCount s t n)).map (run s t [] n), by simp [length_seqs], ?_⟩
  intro x
  obtain ⟨cs, hl, hcs, hr⟩ := realize s (σ x) (hValid x) n t []
  rw [← hr, ← hl]
  exact List.mem_map.mpr ⟨cs, mem_seqs cs hcs, rfl⟩

/-- In bits: at most `8A + 1` per data row. -/
theorem views_le_bits (A d : Nat) : symChoices A ^ d ≤ 2 ^ ((8 * A + 1) * d) := by
  rw [Nat.pow_mul]
  exact Nat.pow_le_pow_left (bits_per_symbol A) d

/-- **Bounds add.**  For two links whose senders do not depend on each other, the pair of views
is one of at most (first count) × (second count) pairs, so their bounds in bits add up.
Because the links are independent, each link's list of possible views (`hL`, `hM`) can be found
without looking at the other link. -/
theorem bounds_add {Secret : Type} {V W : Type} (v : Secret → V) (w : Secret → W)
    (L : List V) (M : List W) (hL : ∀ x, v x ∈ L) (hM : ∀ x, w x ∈ M) :
    ∃ P : List (V × W), P.length = L.length * M.length ∧ ∀ x, (v x, w x) ∈ P := by
  refine ⟨L.flatMap fun a => M.map (a, ·), ?_, ?_⟩
  · exact length_flatMap_const _ _ M.length (by simp)
  · intro x
    exact List.mem_flatMap.mpr ⟨v x, hL x, List.mem_map.mpr ⟨w x, hM x, rfl⟩⟩

/-! ## The protocol's rows (section 1) -/

/-- Whether the packet with counter `t` is a data row, by the row layout of section 1
(`Position.rowKind`). -/
def isDataRow (m kr k t : Nat) : Bool := Position.rowKind kr k (t % m) == .data

/-! ### Supporting lemmas -/

/-- The data rows in a stretch of ticks are those in its first part plus those in its second. -/
theorem dataCount_split (s : Sender) (a : Nat) : ∀ t b,
    dataCount s t (a + b) = dataCount s t a + dataCount s (t + a) b := by
  induction a with
  | zero => intro t b; simp [dataCount]
  | succ a ih =>
    intro t b
    rw [Nat.add_right_comm, dataCount, ih, dataCount]
    rw [show t + 1 + a = t + (a + 1) by omega]
    omega

/-- The number of data rows among `n` rows of one block, starting at row `i`: the rows that fall
in `[kr, k)`. -/
theorem dataCount_in_block (s : Sender) (m kr k b : Nat)
    (hLayout : s.isData = isDataRow m kr k) (n : Nat) :
    ∀ i, i + n ≤ m →
      dataCount s (m * b + i) n =
        (min (i + n) k - min (i + n) kr) - (min i k - min i kr) := by
  induction n with
  | zero => intro i _; simp [dataCount]
  | succ n ih =>
    intro i hi
    have hmod : (m * b + i) % m = i := by
      rw [Nat.mul_add_mod]; exact Nat.mod_eq_of_lt (by omega)
    have hrow := (Position.rowKind_spec kr k i).2.1
    rw [dataCount, show m * b + i + 1 = m * b + (i + 1) by omega, ih (i + 1) (by omega), hLayout]
    simp only [isDataRow, hmod]
    by_cases hd : Position.rowKind kr k i = .data <;> simp [hd] at hrow ⊢ <;> omega

/-- `B` whole blocks hold `B · (k − key_rows)` data rows. -/
theorem dataCount_blocks (s : Sender) (m kr k : Nat) (hm : k ≤ m)
    (hLayout : s.isData = isDataRow m kr k) (B : Nat) :
    ∀ b, dataCount s (m * b) (m * B) = B * (k - kr) := by
  induction B with
  | zero => intro b; simp [dataCount]
  | succ B ih =>
    intro b
    rw [Nat.mul_succ, Nat.add_comm, dataCount_split, ← Nat.mul_succ, ih (b + 1)]
    have := dataCount_in_block s m kr k b hLayout m 0 (by omega)
    simp only [Nat.add_zero, Nat.zero_add] at this
    rw [this, Nat.succ_mul]
    omega

/-! ### Results -/

/-- **The bound over time**: over `B` whole blocks of a channel, at most
`B · (k − key_rows) · (8A + 1)` bits leak, where `A = appPerSymbol`. -/
theorem channel_bound (c : Channel) (mode : Mode) (s : Sender)
    (hLayout : s.isData = isDataRow c.m (keyRows c mode) c.k)
    (B b : Nat) {Secret : Type} (σ : Secret → Nat → List Packet → Symbol)
    (hValid : ∀ x t sent, Valid c.appPerSymbol (σ x t sent)) :
    ∃ views : List (List Packet),
      views.length ≤ 2 ^ ((8 * c.appPerSymbol + 1) * (B * (c.k - keyRows c mode))) ∧
      ∀ x, runA s (σ x) (c.m * b) [] (c.m * B) ∈ views := by
  obtain ⟨views, hl, hViews⟩ := exfil_bound s c.appPerSymbol (c.m * b) (c.m * B) σ hValid
  refine ⟨views, ?_, hViews⟩
  rw [hl, dataCount_blocks s c.m (keyRows c mode) c.k (by simp [Channel.m]) hLayout B b]
  exact views_le_bits _ _

/-- The bound in bits per second: `(k − key_rows) · (8A + 1) · pps / m`.  In quantum-safe mode it
is 250 above the goodput at the backward preset and 1,364 above it at the forward preset. -/
def boundBps (c : Channel) (mode : Mode) : Nat :=
  (c.k - keyRows c mode) * (8 * c.appPerSymbol + 1) * c.pps / c.m

/-- At the presets, in quantum-safe mode, the leak bound is 410,250 bits per second on the
backward channel (goodput 410,000) and 10,615,909 on the forward channel (goodput 10,614,545).
Both are barely above what the channel carries anyway. -/
theorem rate_table :
    backward.appPerSymbol = 205 ∧ forward.appPerSymbol = 973 ∧
    boundBps backward .pq = 410250 ∧ goodputBps backward .pq = 410000 ∧
    boundBps forward .pq = 10615909 ∧ goodputBps forward .pq = 10614545 := by decide

/-! ## A compromised sender behind a gate (A1′)

A1 is replaced by a weaker assumption.  The malware may control the sender, but a gate at the
single exit sends exactly one packet of `S` bytes each tick, on its own clock: the packet it is
offered if that packet has `S` bytes, and its own filler otherwise.  The malware then chooses
every byte of every packet, so the bound is the wire rate. -/

/-- The gate as a `Sender`: every tick is a data row, and the symbol is the whole packet. -/
def gate (S : Nat) (filler : Nat → List Packet → Packet) : Sender where
  isData  := fun _ => true
  dataRow := fun t sent c => if c.length = S then c else filler t sent
  other   := filler

/-- If every tick is a data row, as at the gate, then `n` ticks hold `n` data rows. -/
theorem dataCount_all (s : Sender) (hAllData : ∀ t, s.isData t = true) (n : Nat) :
    ∀ t, dataCount s t n = n := by
  induction n with
  | zero => intro t; rfl
  | succ n ih => intro t; simp [dataCount, hAllData, ih]; omega

/-- Two strategies that produce the same packet on every data row give the same run. -/
theorem runA_congr (s : Sender) (σ τ : Nat → List Packet → Symbol)
    (he : ∀ t sent, s.dataRow t sent (σ t sent) = s.dataRow t sent (τ t sent)) (n : Nat) :
    ∀ t sent, runA s σ t sent n = runA s τ t sent n := by
  induction n with
  | zero => intro t sent; rfl
  | succ n ih => intro t sent; simp only [runA, he, ih]

/-- **The wire bound.**  Behind the gate, the `n` ticks starting at `t` produce one of at most
`2 ^ ((8S + 1) · n)` views, whatever bytes the malware offers the gate. -/
theorem gate_bound (S : Nat) (hS : 0 < S) (filler : Nat → List Packet → Packet) (t n : Nat)
    {Secret : Type} (σ : Secret → Nat → List Packet → Symbol)
    (hb : ∀ x t sent, ∀ b ∈ σ x t sent, b < 256) :
    ∃ views : List (List Packet), views.length ≤ 2 ^ ((8 * S + 1) * n) ∧
      ∀ x, runA (gate S filler) (σ x) t [] n ∈ views := by
  -- Offering a packet the gate refuses is the same as offering nothing.
  let τ : Secret → Nat → List Packet → Symbol :=
    fun x t sent => if (σ x t sent).length = S then σ x t sent else []
  have hValid : ∀ x t sent, Valid S (τ x t sent) := by
    intro x t sent
    by_cases hl : (σ x t sent).length = S
    · simpa [τ, hl, Valid] using hb x t sent
    · simp [τ, hl, Valid]
  obtain ⟨views, hl, hViews⟩ := exfil_bound (gate S filler) S t n τ hValid
  refine ⟨views, ?_, ?_⟩
  · rw [hl, dataCount_all _ (fun _ => rfl)]; exact views_le_bits S n
  · intro x
    have he : ∀ t sent,
        (gate S filler).dataRow t sent (σ x t sent) =
          (gate S filler).dataRow t sent (τ x t sent) := by
      intro t sent
      by_cases hl : (σ x t sent).length = S <;> simp [gate, τ, hl]
      omega
    rw [runA_congr _ _ _ he]; exact hViews x

/-- At the backward preset the bound is 1,024,500 bits per second, against a wire rate of
1,024,000 (128 kB/s). -/
theorem gate_rate :
    8 * backward.packetBytes * backward.pps = 1024000 ∧
    (8 * backward.packetBytes + 1) * backward.pps = 1024500 := by decide

end CdsLink.Exfil
