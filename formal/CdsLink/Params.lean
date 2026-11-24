/-!
# Channel presets and the numbers of PROTOCOL-edge.md sections 1, 3, 4.1 and 5

Every figure the protocol note states about the two presets, checked by
evaluation in the kernel (`decide`).  The presets are copied from
`edge/include/constants.h` (`CHANNEL_FORWARD`, `CHANNEL_BACKWARD`).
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

/-- Section 1 and constants.h: the object sizes, 32 / 2,304 (`EK`) and 32 / 2,208 (`CT`). -/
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
room: the inequality's right side is at most an era plus two half eras against two eras. -/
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

/-- **With eras sized by the rule, the inequality holds from 400 to 50,000 forward packets a
second**, the backward channel at its preset, in both modes: raising the forward rate shortens
its carousel and leaves the eras' length alone, so it only adds margin. -/
theorem keep_dk_forward_rates (mode : Mode) :
    ∀ f ∈ [400, 500, 1000, 2000, 4000, 5000, 8000, 10000, 16000, 20000, 25000, 40000, 50000],
      keepDkAt mode f 500 := by
  cases mode <;> decide

/-- **... and for backward rates from 250 to 4,000**, the forward channel at its preset. -/
theorem keep_dk_backward_rates (mode : Mode) :
    ∀ b ∈ [250, 400, 500, 1000, 2000, 4000], keepDkAt mode 2000 b := by
  cases mode <;> decide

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
