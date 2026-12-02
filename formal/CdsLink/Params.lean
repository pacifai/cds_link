/-!
# Channel presets and the numbers of PROTOCOL-edge.md sections 1, 2.3, 3, 4.1 and 5

Every figure the protocol note states about the two presets, checked by
evaluation in the kernel (`decide`).  The `KEEP_DK` inequality over whole ranges of rates
(section 3.1 below) adds a monotonicity argument (`stretchesOk_sound`).  The presets are copied
from `edge/include/constants.h` (`CHANNEL_FORWARD`, `CHANNEL_BACKWARD`).
-/

namespace CdsLink

/-- One channel's parameters (`channel_t`). -/
structure Channel where
  packetBytes      : Nat
  k                : Nat
  r                : Nat
  eraBlocks        : Nat
  keyRowsClassical : Nat
  keyRowsPq        : Nat
  intervalUs       : Nat

namespace Channel

def headerBytes : Nat := 32
def tagBytes : Nat := 16
def symbolHeaderBytes : Nat := 3
def kfHeaderBytes : Nat := 11

def m (c : Channel) : Nat := c.k + c.r
def payload (c : Channel) : Nat := c.packetBytes - headerBytes - tagBytes
def appPerSymbol (c : Channel) : Nat := c.payload - symbolHeaderBytes
def fragPerSymbol (c : Channel) : Nat := c.payload - symbolHeaderBytes - kfHeaderBytes
/-- Packets per era: `m * era_blocks`. -/
def eraPackets (c : Channel) : Nat := c.m * c.eraBlocks
/-- Era length in microseconds at the preset rate. -/
def eraUs (c : Channel) : Nat := c.eraPackets * c.intervalUs
def pps (c : Channel) : Nat := 1000000 / c.intervalUs

end Channel

def forward  : Channel := ⟨1024, 16, 6, 90, 1, 1, 500⟩
def backward : Channel := ⟨256, 8, 4, 40, 1, 2, 2000⟩

inductive Mode | classical | pq
  deriving DecidableEq

def keyRows (c : Channel) : Mode → Nat
  | .classical => c.keyRowsClassical
  | .pq        => c.keyRowsPq

/-- `EK`: an X25519 public key; in quantum-safe mode also an ML-KEM-768 encapsulation key
and an ML-KEM ciphertext to the sender's static key (`EK_PQ_BYTES`). -/
def ekBytes : Mode → Nat
  | .classical => 32
  | .pq        => 32 + 1184 + 1088
/-- `CT`: a fresh X25519 public key; in quantum-safe mode also an ML-KEM ciphertext to the
`EK` and one to the receiver's static key (`CT_PQ_BYTES`). -/
def ctBytes : Mode → Nat
  | .classical => 32
  | .pq        => 32 + 1088 + 1088
/-- A `CT` key object: `j (8 BE) || CT`. -/
def ctObjBytes (mode : Mode) : Nat := 8 + ctBytes mode

def ceilDiv (a b : Nat) : Nat := (a + b - 1) / b

/-- Fragments one key object needs on a channel (`frags_for` in era.c). -/
def frags (c : Channel) (bytes : Nat) : Nat := ceilDiv bytes c.fragPerSymbol

/-- Fragments in one carousel cycle: `EK(g), CT(g), CT(g+1)` (`era_carousel_fragments`). -/
def cycle (c : Channel) (mode : Mode) : Nat :=
  frags c (ekBytes mode) + 2 * frags c (ctObjBytes mode)

/-- Whole carousel cycles in one era. -/
def repeatsPerEra (c : Channel) (mode : Mode) : Nat :=
  c.eraBlocks * keyRows c mode / cycle c mode

/-- Blocks one carousel cycle takes, rounded up. -/
def cycleBlocks (c : Channel) (mode : Mode) : Nat := ceilDiv (cycle c mode) (keyRows c mode)

/-- Microseconds one carousel cycle takes. -/
def carouselUs (c : Channel) (mode : Mode) : Nat := cycleBlocks c mode * c.m * c.intervalUs

/-- Application bits per second: `(k - key_rows)` data rows of every `m` packets. -/
def goodputBps (c : Channel) (mode : Mode) : Nat :=
  (c.k - keyRows c mode) * c.appPerSymbol * 8 * c.pps / c.m

/-! ## Section 1 and constants.h: sizes -/

theorem m_values : forward.m = 22 ∧ backward.m = 12 := by decide

theorem payload_values :
    forward.payload = 976 ∧ backward.payload = 208 ∧
    forward.payload % 16 = 0 ∧ backward.payload % 16 = 0 := by decide

theorem fragPerSymbol_values : forward.fragPerSymbol = 962 ∧ backward.fragPerSymbol = 194 := by decide

/-- PROTOCOL-edge.md 3.1: eras of 0.99 s forward and 0.96 s backward at 2,000 and 500 pps. -/
theorem era_lengths :
    forward.pps = 2000 ∧ backward.pps = 500 ∧
    forward.eraUs = 990000 ∧ backward.eraUs = 960000 := by decide

/-! ## Section 3.2: fragments per object -/

/-- Section 2.3 and constants.h: the object sizes, 32 / 2,304 (`EK`) and 32 / 2,208 (`CT`). -/
theorem object_sizes :
    ekBytes .classical = 32 ∧ ekBytes .pq = 2304 ∧ ctBytes .classical = 32 ∧ ctBytes .pq = 2208 ∧
    ctObjBytes .pq = 2216 := by decide

theorem fragments_per_object :
    frags forward (ekBytes .classical) = 1 ∧ frags forward (ekBytes .pq) = 3 ∧
    frags backward (ekBytes .classical) = 1 ∧ frags backward (ekBytes .pq) = 12 ∧
    frags forward (ctObjBytes .classical) = 1 ∧ frags forward (ctObjBytes .pq) = 3 ∧
    frags backward (ctObjBytes .classical) = 1 ∧ frags backward (ctObjBytes .pq) = 12 := by decide

/-- constants.h: `CAROUSEL_FRAGS_MAX = 36` is the largest cycle on either channel in either
mode, `REASM_PARTS_MAX = 16` holds the largest object (12 fragments, and the bitmask is 16
bits), `REASM_BYTES = 3072` holds it on either channel. -/
theorem reassembly_bounds :
    cycle backward .pq = 36 ∧ cycle forward .pq ≤ 36 ∧
    frags backward (ekBytes .pq) ≤ 16 ∧ frags backward (ctObjBytes .pq) ≤ 16 ∧
    12 * backward.fragPerSymbol ≤ 3072 ∧ 3 * forward.fragPerSymbol ≤ 3072 := by decide

/-- Key material per era and direction (`EK` plus the `CT` object): 72 bytes classical,
4,520 quantum-safe. -/
theorem key_material_per_era :
    ekBytes .classical + ctObjBytes .classical = 72 ∧ ekBytes .pq + ctObjBytes .pq = 4520 := by decide

/-! ## Section 3.3: the carousel table -/

theorem cycle_table :
    cycle forward .classical = 3 ∧ cycle forward .pq = 9 ∧
    cycle backward .classical = 3 ∧ cycle backward .pq = 36 := by decide

/-- Blocks per cycle: 3 / 9 forward, 3 / 18 backward. -/
theorem cycle_blocks_table :
    cycleBlocks forward .classical = 3 ∧ cycleBlocks forward .pq = 9 ∧
    cycleBlocks backward .classical = 3 ∧ cycleBlocks backward .pq = 18 := by decide

/-- Whole passes per era, rounded down: 30 / 10 forward, 13 / 2 backward.  The note's
"2.2" for backward quantum-safe is the same count unrounded: 80 key-row slots over a
36-fragment cycle, checked here as `80 * 10 / 36 = 22` tenths. -/
theorem repeats_table :
    repeatsPerEra forward .classical = 30 ∧ repeatsPerEra forward .pq = 10 ∧
    repeatsPerEra backward .classical = 13 ∧ repeatsPerEra backward .pq = 2 ∧
    backward.eraBlocks * keyRows backward .pq * 10 / cycle backward .pq = 22 := by decide

/-- PROTOCOL-edge.md 3.1: every preset leaves room for two full carousel passes per era
(the start-up check in `peer_start`). -/
theorem two_passes (c : Channel) (hc : c = forward ∨ c = backward) (mode : Mode) :
    2 * cycle c mode ≤ c.eraBlocks * keyRows c mode := by
  rcases hc with rfl | rfl <;> cases mode <;> decide

/-- How many blocks late an era's snapshot can be and still leave two passes of its carousel
(`Carousel.two_passes_from`): 84 / 72 forward, 34 / 4 backward (classical / quantum-safe).
Four backward blocks are 96 ms; a snapshot later than that leaves fewer than two passes of its
own carousel in the era. -/
theorem late_snapshot_slack :
    (forward.eraBlocks * keyRows forward .classical - 2 * cycle forward .classical) /
      keyRows forward .classical = 84 ∧
    (forward.eraBlocks * keyRows forward .pq - 2 * cycle forward .pq) / keyRows forward .pq = 72 ∧
    (backward.eraBlocks * keyRows backward .classical - 2 * cycle backward .classical) /
      keyRows backward .classical = 34 ∧
    (backward.eraBlocks * keyRows backward .pq - 2 * cycle backward .pq) / keyRows backward .pq = 4 ∧
    4 * backward.m * backward.intervalUs = 96000 := by decide

/-! ## Section 4.1: `KEEP_DK` against the era lengths

`(KEEP_DK - 1) × own_era > own_era + carousel(send) + carousel(receive)`, for each
end, in both modes.  The external sends forward and receives backward; the enclave
the reverse. -/

def keepDk : Nat := 3

theorem keep_dk_margin (mode : Mode) :
    -- the external
    (keepDk - 1) * forward.eraUs > forward.eraUs + carouselUs forward mode + carouselUs backward mode ∧
    -- the enclave
    (keepDk - 1) * backward.eraUs > backward.eraUs + carouselUs backward mode + carouselUs forward mode := by
  cases mode <;> decide

/-- How long one carousel cycle takes: 33 / 99 ms forward, 72 / 432 ms backward.  The
quantum-safe backward carousel is the slow one, at 18 blocks of 24 ms. -/
theorem carousel_lengths :
    carouselUs forward .classical = 33000 ∧ carouselUs forward .pq = 99000 ∧
    carouselUs backward .classical = 72000 ∧ carouselUs backward .pq = 432000 := by decide

/-- Every carousel is under half an era of either channel, so `keep_dk_margin` holds with
room: the right side is under an era plus two half eras, the left side two eras.  (Checked
against the backward era, 0.96 s, the shorter of the two; the forward era is 0.99 s.) -/
theorem carousels_short (mode : Mode) :
    2 * carouselUs forward mode < backward.eraUs ∧ 2 * carouselUs backward mode < backward.eraUs := by
  cases mode <;> decide

/-! ## Section 3.1: eras at other rates

`era_channel_at_rate` (C) and `era_blocks_at_rate` (Python): the preset's era length in
seconds, rounded half up, and at least two carousel passes in the more demanding mode.
Times here are in nanoseconds, so that every rate that divides 10^9 is exact. -/

/-- Blocks for two carousel passes in mode `mode`. -/
def passFloor (c : Channel) (mode : Mode) : Nat := ceilDiv (2 * cycle c mode) (keyRows c mode)

/-- `era_blocks` at `pps` packets a second. -/
def eraBlocksAt (c : Channel) (pps : Nat) : Nat :=
  max ((c.eraBlocks * pps + c.pps / 2) / c.pps) (max (passFloor c .classical) (passFloor c .pq))

def intervalNs (pps : Nat) : Nat := 1000000000 / pps
def eraNsAt (c : Channel) (pps : Nat) : Nat := eraBlocksAt c pps * c.m * intervalNs pps
def carouselNsAt (c : Channel) (mode : Mode) (pps : Nat) : Nat := cycleBlocks c mode * c.m * intervalNs pps

/-- The rule gives the presets at the preset rates, and the values both implementations'
tests check (`test_eras_at_other_rates`). -/
theorem eraBlocksAt_values :
    eraBlocksAt forward 2000 = 90 ∧ eraBlocksAt backward 500 = 40 ∧
    eraBlocksAt forward 8000 = 360 ∧ eraBlocksAt forward 16000 = 720 ∧ eraBlocksAt forward 3333 = 150 ∧
    eraBlocksAt forward 500 = 23 ∧ eraBlocksAt forward 100 = 18 ∧
    eraBlocksAt backward 1000 = 80 ∧ eraBlocksAt backward 449 = 36 ∧ eraBlocksAt backward 250 = 36 := by
  decide

/-- **Every era has room for two carousel passes, in both modes, at every rate** (for any
channel with key rows, as both presets have). -/
theorem two_passes_at (c : Channel) (pps : Nat) (mode : Mode) (hk : 0 < keyRows c mode) :
    2 * cycle c mode ≤ eraBlocksAt c pps * keyRows c mode := by
  have hfl : passFloor c mode ≤ eraBlocksAt c pps := by
    unfold eraBlocksAt
    cases mode
    · exact Nat.le_trans (Nat.le_max_left _ _) (Nat.le_max_right _ _)
    · exact Nat.le_trans (Nat.le_max_right _ _) (Nat.le_max_right _ _)
  unfold passFloor ceilDiv at hfl
  have := Nat.lt_div_mul_add (a := 2 * cycle c mode + keyRows c mode - 1) hk
  have h2 : (2 * cycle c mode + keyRows c mode - 1) / keyRows c mode * keyRows c mode
      ≤ eraBlocksAt c pps * keyRows c mode := Nat.mul_le_mul_right _ hfl
  omega

theorem presets_have_key_rows (mode : Mode) : 0 < keyRows forward mode ∧ 0 < keyRows backward mode := by
  cases mode <;> decide

/-- The `KEEP_DK` inequality of 4.1 at the forward rate `f` and backward rate `b`, both ends. -/
def keepDkAt (mode : Mode) (f b : Nat) : Prop :=
  (keepDk - 1) * eraNsAt forward f > eraNsAt forward f + carouselNsAt forward mode f + carouselNsAt backward mode b ∧
  (keepDk - 1) * eraNsAt backward b > eraNsAt backward b + carouselNsAt backward mode b + carouselNsAt forward mode f

instance (mode : Mode) (f b : Nat) : Decidable (keepDkAt mode f b) := by unfold keepDkAt; infer_instance

/-! ### Every rate in a range

As a rate rises, a channel's era in blocks (`eraBlocksAt`) never shrinks and its packet interval
(`intervalNs`) never grows.  So across a stretch of rates `[lo, hi]` the era is at least
`eraBlocksAt lo` blocks of `intervalNs hi` each, and the carousel at most its length at `lo`.
A check at the two ends of a stretch (`stretchOk`) therefore covers every rate inside it, and a
list of breakpoints (`stretchesOk`) covers a whole range. -/

theorem intervalNs_anti {a b : Nat} (ha : 0 < a) (h : a ≤ b) : intervalNs b ≤ intervalNs a :=
  Nat.div_le_div_left h ha

theorem eraBlocksAt_mono (c : Channel) {a b : Nat} (h : a ≤ b) :
    eraBlocksAt c a ≤ eraBlocksAt c b := by
  unfold eraBlocksAt
  have : (c.eraBlocks * a + c.pps / 2) / c.pps ≤ (c.eraBlocks * b + c.pps / 2) / c.pps :=
    Nat.div_le_div_right (Nat.add_le_add_right (Nat.mul_le_mul_left _ h) _)
  exact Nat.max_le.mpr ⟨Nat.le_trans this (Nat.le_max_left _ _), Nat.le_max_right _ _⟩

theorem carouselNsAt_anti (c : Channel) (mode : Mode) {a b : Nat} (ha : 0 < a) (h : a ≤ b) :
    carouselNsAt c mode b ≤ carouselNsAt c mode a :=
  Nat.mul_le_mul_left _ (intervalNs_anti ha h)

/-- One stretch's arithmetic: if an era of `e` blocks of `k` packets, at the interval `Q`,
outlasts a carousel of `cf` packets by more than `C`, then so does an era of `E ≥ e` blocks at
any interval `q ≥ Q`. -/
theorem gap_le {E q e Q cf C k : Nat} (hE : e ≤ E) (hq : Q ≤ q) (hc : cf ≤ e * k)
    (hgap : C < (e * k - cf) * Q) : cf * q + C < E * k * q :=
  calc cf * q + C < cf * q + (e * k - cf) * Q := Nat.add_lt_add_left hgap _
    _ ≤ cf * q + (e * k - cf) * q := Nat.add_le_add_left (Nat.mul_le_mul_left _ hq) _
    _ = e * k * q := by rw [← Nat.add_mul, Nat.add_sub_of_le hc]
    _ ≤ E * k * q := Nat.mul_le_mul_right _ (Nat.mul_le_mul_right _ hE)

/-- The check for the stretch of rates `[lo, hi]`: channel `c`'s era in blocks at `lo`, timed
at the interval of `hi`, outlasts its own carousel by more than `C`. -/
def stretchOk (c : Channel) (mode : Mode) (C lo hi : Nat) : Bool :=
  decide (0 < lo ∧ cycleBlocks c mode * c.m ≤ eraBlocksAt c lo * c.m ∧
    C < (eraBlocksAt c lo * c.m - cycleBlocks c mode * c.m) * intervalNs hi)

/-- A stretch that passes the check: at every rate in it, the era outlasts the channel's own
carousel and `C` more. -/
theorem stretchOk_sound {c : Channel} {mode : Mode} {C lo hi x : Nat}
    (h : stretchOk c mode C lo hi = true) (h1 : lo ≤ x) (h2 : x ≤ hi) :
    carouselNsAt c mode x + C < eraNsAt c x := by
  simp only [stretchOk, decide_eq_true_eq] at h
  exact gap_le (eraBlocksAt_mono c h1) (intervalNs_anti (Nat.lt_of_lt_of_le h.1 h1) h2) h.2.1 h.2.2

/-- The last breakpoint, or `lo` if there are none. -/
def lastOf : Nat → List Nat → Nat
  | lo, [] => lo
  | _, hi :: rest => lastOf hi rest

/-- Every stretch between consecutive breakpoints, starting from `lo`, passes `stretchOk`. -/
def stretchesOk (c : Channel) (mode : Mode) (C : Nat) : Nat → List Nat → Bool
  | _, [] => true
  | lo, hi :: rest => stretchOk c mode C lo hi && stretchesOk c mode C hi rest

/-- Breakpoints that pass cover every rate from the first to the last. -/
theorem stretchesOk_sound (c : Channel) (mode : Mode) (C : Nat) :
    ∀ (rest : List Nat) (lo hi x : Nat), stretchesOk c mode C lo (hi :: rest) = true →
      lo ≤ x → x ≤ lastOf hi rest → carouselNsAt c mode x + C < eraNsAt c x
  | [], lo, hi, x, h, h1, h2 => by
    change (stretchOk c mode C lo hi && true) = true at h
    rw [Bool.and_true] at h
    exact stretchOk_sound h h1 h2
  | hi' :: rest, lo, hi, x, h, h1, h2 => by
    change (stretchOk c mode C lo hi && stretchesOk c mode C hi (hi' :: rest)) = true at h
    simp only [Bool.and_eq_true] at h
    by_cases hx : x ≤ hi
    · exact stretchOk_sound h.1 h1 hx
    · exact stretchesOk_sound c mode C rest hi hi' x h.2 (by omega) h2

/-- **With eras sized by the rule, the inequality holds at every forward rate from 400 to
50,000 packets a second**, the backward channel at its preset, in both modes.  The external's
side is checked over nine stretches of forward rates.  On the enclave's side the forward
carousel is longest at the slowest rate, 400. -/
theorem keep_dk_forward_rates (mode : Mode) (f : Nat) (h1 : 400 ≤ f) (h2 : f ≤ 50000) :
    keepDkAt mode f 500 := by
  have hown : carouselNsAt forward mode f + carouselNsAt backward mode 500 < eraNsAt forward f :=
    stretchesOk_sound forward mode _ [560, 810, 1300, 2500, 5200, 11000, 24000, 50000] 400 450 f
      (by cases mode <;> decide) h1 h2
  have hcar := carouselNsAt_anti forward mode (by decide) h1
  have hpeer : carouselNsAt backward mode 500 + carouselNsAt forward mode 400 < eraNsAt backward 500 := by
    cases mode <;> decide
  unfold keepDkAt keepDk
  omega

/-- **... and at every backward rate from 250 to 4,000**, the forward channel at its preset.
The enclave's side is checked over two stretches of backward rates.  On the external's side the
backward carousel is longest at the slowest rate, 250. -/
theorem keep_dk_backward_rates (mode : Mode) (b : Nat) (h1 : 250 ≤ b) (h2 : b ≤ 4000) :
    keepDkAt mode 2000 b := by
  have hown : carouselNsAt backward mode b + carouselNsAt forward mode 2000 < eraNsAt backward b :=
    stretchesOk_sound backward mode _ [4000] 250 2100 b (by cases mode <;> decide) h1 h2
  have hcar := carouselNsAt_anti backward mode (by decide) h1
  have hpeer : carouselNsAt forward mode 2000 + carouselNsAt backward mode 250 < eraNsAt forward 2000 := by
    cases mode <;> decide
  unfold keepDkAt keepDk
  omega

/-- **Lowering a rate is what can break it**: slower channels have longer carousels.  At
200 backward packets a second, or 250 forward, the quantum-safe inequality fails, and such a
configuration needs longer eras (more `era_blocks`) than the rule gives. -/
theorem keep_dk_slow_fails : ¬ keepDkAt .pq 2000 200 ∧ ¬ keepDkAt .pq 250 500 := by decide

/-! ## Section 5.5: goodput -/

theorem goodput_table :
    10600000 ≤ goodputBps forward .classical ∧ goodputBps forward .classical < 10700000 ∧
    goodputBps forward .pq = goodputBps forward .classical ∧
    475000 ≤ goodputBps backward .classical ∧ goodputBps backward .classical < 485000 ∧
    405000 ≤ goodputBps backward .pq ∧ goodputBps backward .pq < 415000 := by decide

/-! ## Section 5.1: the counter reserve -/

def reserve : Nat := 2 ^ 22

/-- "About 35 minutes at 2,000 pps." -/
theorem reserve_minutes : 34 * 60 ≤ reserve / 2000 ∧ reserve / 2000 < 36 * 60 := by decide

/-- The reserve dwarfs an era, so rounding the first counter up to an era boundary
never leaves the reserved range (`choose_first_counter`). -/
theorem era_within_reserve : forward.eraPackets < reserve ∧ backward.eraPackets < reserve := by decide

end CdsLink
