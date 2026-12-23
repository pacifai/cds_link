import CdsLink.Carousel

/-!
# Channel presets and the numbers of PROTOCOL-edge.md sections 1, 2.3, 3, 4.1 and 5

Every figure that the protocol note states about the two presets is checked by evaluation in
the kernel (`decide`).  The `KEEP_DK` inequality over whole ranges of rates (section 3.1 below)
also needs a monotonicity argument (`stretchesOk_sound`).  The presets are copied from
`edge/include/constants.h` (`CHANNEL_FORWARD`, `CHANNEL_BACKWARD`).

Main results, most important first:

* `keep_dk_margin`: decapsulation keys are kept long enough.  At each end and in both modes,
  `KEEP_DK - 1` own eras last longer than one own era plus one carousel cycle in each direction.
* `keep_dk_forward_rates`, `keep_dk_backward_rates`, `keep_dk_slow_fails`: with eras sized by the
  rule of section 3.1, that inequality holds at every forward rate from 400 to 50,000 packets per
  second and every backward rate from 250 to 4,000.  In quantum-safe mode it fails with the
  backward channel at 200 or the forward channel at 250.
* `two_passes`, `two_passes_at`: every era has room for two carousel passes, at the presets and
  at every rate.
* `late_snapshot_two_passes`, `late_snapshot_every_fragment_twice`: a snapshot at most
  `lateSlack` blocks late still has every fragment sent twice.
* The tables of sections 1, 3.2, 3.3, 5.1 and 5.5 (`m_values`, `cycle_table`, `goodput_table`,
  `reserve_minutes` and the rest): each figure the protocol note states, checked at the presets.
-/

namespace CdsLink

/-- The parameters of one channel (`channel_t`).  Values the C code derives from them, such as the
payload, are functions below. -/
structure Channel where
  packetBytes      : Nat   -- bytes on the wire per packet, header and tag included
  k                : Nat   -- source rows per block (key rows and data rows)
  r                : Nat   -- repair rows per block
  eraBlocks        : Nat   -- blocks per era
  keyRowsClassical : Nat   -- key rows per block in classical mode
  keyRowsPq        : Nat   -- key rows per block in quantum-safe mode
  intervalUs       : Nat   -- microseconds between packets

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

/-- `CHANNEL_FORWARD`: from the external to the enclave, at 2,000 packets per second. -/
def forward : Channel :=
  { packetBytes := 1024, k := 16, r := 6, eraBlocks := 90,
    keyRowsClassical := 1, keyRowsPq := 1, intervalUs := 500 }

/-- `CHANNEL_BACKWARD`: from the enclave to the external, at 500 packets per second. -/
def backward : Channel :=
  { packetBytes := 256, k := 8, r := 4, eraBlocks := 40,
    keyRowsClassical := 1, keyRowsPq := 2, intervalUs := 2000 }

inductive Mode | classical | pq
  deriving DecidableEq

def keyRows (c : Channel) : Mode → Nat
  | .classical => c.keyRowsClassical
  | .pq        => c.keyRowsPq

/-- The size in bytes of `EK`: an X25519 public key, plus, in quantum-safe mode, an ML-KEM-768
encapsulation key and an ML-KEM ciphertext to the sender's static key (`EX_EK_PQ_BYTES`). -/
def ekBytes : Mode → Nat
  | .classical => 32
  | .pq        => 32 + 1184 + 1088
/-- The size in bytes of `CT`: a fresh X25519 public key, plus, in quantum-safe mode, an ML-KEM
ciphertext to the `EK` and another to the receiver's static key (`EX_CT_PQ_BYTES`). -/
def ctBytes : Mode → Nat
  | .classical => 32
  | .pq        => 32 + 1088 + 1088
/-- The size in bytes of a `CT` key object: `j` in 8 big-endian bytes, followed by the `CT`. -/
def ctObjBytes (mode : Mode) : Nat := 8 + ctBytes mode

def ceilDiv (a b : Nat) : Nat := (a + b - 1) / b

/-- The number of fragments that a key object of `bytes` bytes needs on channel `c`
(`frags_for` in era.c). -/
def frags (c : Channel) (bytes : Nat) : Nat := ceilDiv bytes c.fragPerSymbol

/-- The number of fragments in one carousel cycle, which carries `EK(g), CT(g), CT(g+1)`
(`era_carousel_fragments`). -/
def cycle (c : Channel) (mode : Mode) : Nat :=
  frags c (ekBytes mode) + 2 * frags c (ctObjBytes mode)

/-- The number of whole carousel cycles in one era. -/
def repeatsPerEra (c : Channel) (mode : Mode) : Nat :=
  c.eraBlocks * keyRows c mode / cycle c mode

/-- The number of blocks that one carousel cycle takes, rounded up. -/
def cycleBlocks (c : Channel) (mode : Mode) : Nat := ceilDiv (cycle c mode) (keyRows c mode)

/-- The time that one carousel cycle takes, in microseconds. -/
def carouselUs (c : Channel) (mode : Mode) : Nat := cycleBlocks c mode * c.m * c.intervalUs

/-- The goodput in application bits per second: `k - key_rows` of every `m` packets are data
rows. -/
def goodputBps (c : Channel) (mode : Mode) : Nat :=
  (c.k - keyRows c mode) * c.appPerSymbol * 8 * c.pps / c.m

/-! ## Section 1 and constants.h: sizes -/

/-- A block is 22 packets on the forward channel and 12 on the backward channel (source rows plus
repair rows). -/
theorem m_values : forward.m = 22 ∧ backward.m = 12 := by decide

/-- Without header and tag, a packet carries 976 bytes of payload on the forward channel and 208
on the backward channel, both multiples of 16 bytes. -/
theorem payload_values :
    forward.payload = 976 ∧ backward.payload = 208 ∧
    forward.payload % 16 = 0 ∧ backward.payload % 16 = 0 := by decide

/-- A key row carries 962 bytes of a key object on the forward channel and 194 on the backward
channel. -/
theorem fragPerSymbol_values : forward.fragPerSymbol = 962 ∧ backward.fragPerSymbol = 194 := by decide

/-- PROTOCOL-edge.md 3.1: an era lasts 0.99 s on the forward channel at 2,000 pps, and 0.96 s
on the backward channel at 500 pps. -/
theorem era_lengths :
    forward.pps = 2000 ∧ backward.pps = 500 ∧
    forward.eraUs = 990000 ∧ backward.eraUs = 960000 := by decide

/-! ## Section 3.2: fragments per object -/

/-- Section 2.3 and constants.h: the object sizes in bytes (classical / quantum-safe) are
32 / 2,304 for `EK` and 32 / 2,208 for `CT`. -/
theorem object_sizes :
    ekBytes .classical = 32 ∧ ekBytes .pq = 2304 ∧ ctBytes .classical = 32 ∧ ctBytes .pq = 2208 ∧
    ctObjBytes .pq = 2216 := by decide

/-- Each key object, `EK` or `CT`, needs one key row in classical mode on either channel; in
quantum-safe mode it needs 3 on the forward channel and 12 on the backward channel. -/
theorem fragments_per_object :
    frags forward (ekBytes .classical) = 1 ∧ frags forward (ekBytes .pq) = 3 ∧
    frags backward (ekBytes .classical) = 1 ∧ frags backward (ekBytes .pq) = 12 ∧
    frags forward (ctObjBytes .classical) = 1 ∧ frags forward (ctObjBytes .pq) = 3 ∧
    frags backward (ctObjBytes .classical) = 1 ∧ frags backward (ctObjBytes .pq) = 12 := by decide

/-- constants.h: `CAROUSEL_FRAGS_MAX = 36` is the largest cycle on either channel in either
mode.  `REASM_PARTS_MAX = 16` (the bitmask has 16 bits) covers the largest object, of 12
fragments.  `REASM_BYTES = 3072` holds the largest object on either channel. -/
theorem reassembly_bounds :
    cycle backward .pq = 36 ∧ cycle forward .pq ≤ 36 ∧
    frags backward (ekBytes .pq) ≤ 16 ∧ frags backward (ctObjBytes .pq) ≤ 16 ∧
    12 * backward.fragPerSymbol ≤ 3072 ∧ 3 * forward.fragPerSymbol ≤ 3072 := by decide

/-- The key material per era in each direction (`EK` plus the `CT` object): 72 bytes in
classical mode and 4,520 in quantum-safe mode. -/
theorem key_material_per_era :
    ekBytes .classical + ctObjBytes .classical = 72 ∧ ekBytes .pq + ctObjBytes .pq = 4520 := by decide

/-! ## Section 3.3: the carousel table -/

/-- One carousel cycle has 3 / 9 fragments forward (classical / quantum-safe) and 3 / 36
backward. -/
theorem cycle_table :
    cycle forward .classical = 3 ∧ cycle forward .pq = 9 ∧
    cycle backward .classical = 3 ∧ cycle backward .pq = 36 := by decide

/-- One carousel cycle takes 3 / 9 blocks forward (classical / quantum-safe) and 3 / 18
backward. -/
theorem cycle_blocks_table :
    cycleBlocks forward .classical = 3 ∧ cycleBlocks forward .pq = 9 ∧
    cycleBlocks backward .classical = 3 ∧ cycleBlocks backward .pq = 18 := by decide

/-- An era holds 30 / 10 whole carousel passes forward (classical / quantum-safe) and 13 / 2
backward.  The note's "2.2" for the backward channel in quantum-safe mode is that count before
rounding down: 80 key-row slots over a 36-fragment cycle, checked as `80 * 10 / 36 = 22`
tenths. -/
theorem repeats_table :
    repeatsPerEra forward .classical = 30 ∧ repeatsPerEra forward .pq = 10 ∧
    repeatsPerEra backward .classical = 13 ∧ repeatsPerEra backward .pq = 2 ∧
    backward.eraBlocks * keyRows backward .pq * 10 / cycle backward .pq = 22 := by decide

/-- PROTOCOL-edge.md 3.1: every preset leaves room for two full carousel passes per era.  This
is the start-up check in `peer_start`. -/
theorem two_passes (c : Channel) (hc : c = forward ∨ c = backward) (mode : Mode) :
    2 * cycle c mode ≤ c.eraBlocks * keyRows c mode := by
  rcases hc with rfl | rfl <;> cases mode <;> decide

/-- The latest block of an era in which a snapshot can arrive and still leave room for two whole
passes of the snapshot's carousel: `(era_blocks × key_rows − 2 × cycle) / key_rows`. -/
def lateSlack (c : Channel) (mode : Mode) : Nat :=
  (c.eraBlocks * keyRows c mode - 2 * cycle c mode) / keyRows c mode

/-- **What `lateSlack` means.**  A snapshot that arrives in block `arrivalBlock` of its era
starts the carousel at the first key-row slot of that block (`Carousel.slot`, 3.3).  The rest of
the era then holds at least two whole passes (counted as in `Carousel.two_passes_from`) exactly
when `arrivalBlock ≤ lateSlack c mode`.  This assumes at least one key row per block, a nonempty
cycle, and room for two passes in a whole era (`two_passes`, which holds at both presets). -/
theorem late_snapshot_two_passes (c : Channel) (mode : Mode) (hKeyRows : 0 < keyRows c mode)
    (hCycle : 0 < cycle c mode) (hTwoPasses : 2 * cycle c mode ≤ c.eraBlocks * keyRows c mode)
    (arrivalBlock : Nat) :
    2 ≤ (c.eraBlocks * keyRows c mode - Carousel.slot (keyRows c mode) arrivalBlock 0) /
          cycle c mode ↔
      arrivalBlock ≤ lateSlack c mode := by
  rw [Nat.le_div_iff_mul_le hCycle, lateSlack, Nat.le_div_iff_mul_le hKeyRows]
  simp only [Carousel.slot, Nat.add_zero]
  constructor <;> intro h <;> omega

/-- **A snapshot at most `lateSlack` blocks late still has every fragment sent twice**: each
fragment of its carousel appears in the era's remaining key-row slots, once in each of the
first two passes (`Carousel.fragment_repeats_from`). -/
theorem late_snapshot_every_fragment_twice (c : Channel) (mode : Mode)
    (hKeyRows : 0 < keyRows c mode) (hCycle : 0 < cycle c mode)
    (hTwoPasses : 2 * cycle c mode ≤ c.eraBlocks * keyRows c mode) (arrivalBlock : Nat)
    (hArrival : arrivalBlock ≤ lateSlack c mode) (f : Nat) (hf : f < cycle c mode) (p : Nat)
    (hp : p < 2) :
    let s0 := Carousel.slot (keyRows c mode) arrivalBlock 0
    ∃ s, s0 ≤ s ∧ s < c.eraBlocks * keyRows c mode ∧
      Carousel.fragFrom s0 (cycle c mode) s = f ∧ (s - s0) / cycle c mode = p := by
  have h := (late_snapshot_two_passes c mode hKeyRows hCycle hTwoPasses arrivalBlock).mpr hArrival
  exact Carousel.fragment_repeats_from _ _ _ f hf p (by omega)

/-- At the presets, `lateSlack` is 84 / 72 blocks forward (classical / quantum-safe) and 34 / 4
backward.  Four backward blocks last 96 ms, so on the backward channel in quantum-safe mode a
snapshot more than 96 ms late leaves fewer than two passes of its own carousel in the era
(`late_snapshot_two_passes`). -/
theorem late_snapshot_slack :
    lateSlack forward .classical = 84 ∧ lateSlack forward .pq = 72 ∧
    lateSlack backward .classical = 34 ∧ lateSlack backward .pq = 4 ∧
    4 * backward.m * backward.intervalUs = 96000 := by decide

/-! ## Section 4.1: `KEEP_DK` against the era lengths

The check is `(KEEP_DK - 1) × own_era > own_era + carousel(send) + carousel(receive)` at each
end, in both modes.  The external sends on the forward channel and receives on the backward
one; the enclave does the reverse. -/

/-- `SCH_KEEP_DK` (`core/include/schedule.h`): the number of own eras for which a decapsulation
key is kept.  `KeySchedule` also uses it. -/
def keepDk : Nat := 3

/-- **Decapsulation keys are kept long enough.**  At each end and in both modes, `KEEP_DK - 1`
own eras last longer than one own era plus one carousel cycle in each direction: the time the
`EK` may take to reach the peer and the peer's `CT` to come back. -/
theorem keep_dk_margin (mode : Mode) :
    -- the external
    (keepDk - 1) * forward.eraUs > forward.eraUs + carouselUs forward mode + carouselUs backward mode ∧
    -- the enclave
    (keepDk - 1) * backward.eraUs > backward.eraUs + carouselUs backward mode + carouselUs forward mode := by
  cases mode <;> decide

/-- One carousel cycle takes 33 / 99 ms forward (classical / quantum-safe) and 72 / 432 ms
backward.  The slowest, backward in quantum-safe mode, is 18 blocks of 24 ms each. -/
theorem carousel_lengths :
    carouselUs forward .classical = 33000 ∧ carouselUs forward .pq = 99000 ∧
    carouselUs backward .classical = 72000 ∧ carouselUs backward .pq = 432000 := by decide

/-- Every carousel takes less than half the backward era, the shorter of the two (0.96 s; the
forward era is 0.99 s).  So `keep_dk_margin` holds with room to spare: its right side is less
than an era plus two half eras, and its left side is two eras. -/
theorem carousels_short (mode : Mode) :
    2 * carouselUs forward mode < backward.eraUs ∧ 2 * carouselUs backward mode < backward.eraUs := by
  cases mode <;> decide

/-! ## Section 3.1: eras at other rates

`era_channel_at_rate` (C) and `era_blocks_at_rate` (Python) size the era at another rate.  The era
keeps the preset's length in seconds, rounded half up, but always has room for two carousel
passes in the more demanding mode.  Times here are in nanoseconds, so that the packet interval
is exact at every rate that divides 10^9. -/

/-- The number of blocks needed for two carousel passes in mode `mode`. -/
def passFloor (c : Channel) (mode : Mode) : Nat := ceilDiv (2 * cycle c mode) (keyRows c mode)

/-- `era_blocks` at a rate of `pps` packets per second. -/
def eraBlocksAt (c : Channel) (pps : Nat) : Nat :=
  max ((c.eraBlocks * pps + c.pps / 2) / c.pps) (max (passFloor c .classical) (passFloor c .pq))

def intervalNs (pps : Nat) : Nat := 1000000000 / pps
def eraNsAt (c : Channel) (pps : Nat) : Nat := eraBlocksAt c pps * c.m * intervalNs pps
def carouselNsAt (c : Channel) (mode : Mode) (pps : Nat) : Nat := cycleBlocks c mode * c.m * intervalNs pps

/-- At the preset rates the rule gives the presets' own `era_blocks`, and at other rates the
values that the tests of both implementations check (`test_eras_at_other_rates`). -/
theorem eraBlocksAt_values :
    eraBlocksAt forward 2000 = 90 ∧ eraBlocksAt backward 500 = 40 ∧
    eraBlocksAt forward 8000 = 360 ∧ eraBlocksAt forward 16000 = 720 ∧ eraBlocksAt forward 3333 = 150 ∧
    eraBlocksAt forward 500 = 23 ∧ eraBlocksAt forward 100 = 18 ∧
    eraBlocksAt backward 1000 = 80 ∧ eraBlocksAt backward 449 = 36 ∧ eraBlocksAt backward 250 = 36 := by
  decide

/-- **Every era has room for two carousel passes, in both modes, at every rate.**  This holds
for any channel that has key rows, as both presets do. -/
theorem two_passes_at (c : Channel) (pps : Nat) (mode : Mode) (hk : 0 < keyRows c mode) :
    2 * cycle c mode ≤ eraBlocksAt c pps * keyRows c mode := by
  have hfl : passFloor c mode ≤ eraBlocksAt c pps := by
    unfold eraBlocksAt
    cases mode <;> omega
  unfold passFloor ceilDiv at hfl
  have := Nat.lt_div_mul_add (a := 2 * cycle c mode + keyRows c mode - 1) hk
  have := Nat.mul_le_mul_right (keyRows c mode) hfl
  omega

/-- Both presets have at least one key row per block in both modes, as `two_passes_at` requires. -/
theorem presets_have_key_rows (mode : Mode) : 0 < keyRows forward mode ∧ 0 < keyRows backward mode := by
  cases mode <;> decide

/-- The `KEEP_DK` inequality of 4.1 at both ends, with the forward channel at rate `f` and the
backward channel at rate `b`. -/
def keepDkAt (mode : Mode) (f b : Nat) : Prop :=
  (keepDk - 1) * eraNsAt forward f > eraNsAt forward f + carouselNsAt forward mode f + carouselNsAt backward mode b ∧
  (keepDk - 1) * eraNsAt backward b > eraNsAt backward b + carouselNsAt backward mode b + carouselNsAt forward mode f

instance (mode : Mode) (f b : Nat) : Decidable (keepDkAt mode f b) := by unfold keepDkAt; infer_instance

/-! ### Every rate in a range

As the rate rises, an era's length in blocks (`eraBlocksAt`) never shrinks and the packet
interval (`intervalNs`) never grows.  So across a stretch of rates `[lo, hi]`, the era lasts at
least `eraBlocksAt lo` blocks with packets `intervalNs hi` apart, and the carousel lasts at most
as long as at `lo`.  A check at the two ends of a stretch (`stretchOk`) therefore covers every
rate inside it, and a list of breakpoints (`stretchesOk`) covers a whole range. -/

/-- A faster rate never means a longer gap between packets. -/
theorem intervalNs_anti {a b : Nat} (ha : 0 < a) (h : a ≤ b) : intervalNs b ≤ intervalNs a :=
  Nat.div_le_div_left h ha

/-- A faster rate never means fewer blocks per era. -/
theorem eraBlocksAt_mono (c : Channel) {a b : Nat} (h : a ≤ b) :
    eraBlocksAt c a ≤ eraBlocksAt c b := by
  unfold eraBlocksAt
  have : (c.eraBlocks * a + c.pps / 2) / c.pps ≤ (c.eraBlocks * b + c.pps / 2) / c.pps :=
    Nat.div_le_div_right (Nat.add_le_add_right (Nat.mul_le_mul_left _ h) _)
  omega

/-- A faster rate never makes a carousel cycle take longer. -/
theorem carouselNsAt_anti (c : Channel) (mode : Mode) {a b : Nat} (ha : 0 < a) (h : a ≤ b) :
    carouselNsAt c mode b ≤ carouselNsAt c mode a :=
  Nat.mul_le_mul_left _ (intervalNs_anti ha h)

/-- The arithmetic for one stretch.  If, with packets `Q` apart, an era of `e` blocks of `k`
packets outlasts a carousel of `cf` packets by more than `margin`, then so does an era of `E ≥ e`
blocks with packets any interval `q ≥ Q` apart. -/
theorem gap_le {E q e Q cf margin k : Nat} (hE : e ≤ E) (hq : Q ≤ q) (hc : cf ≤ e * k)
    (hgap : margin < (e * k - cf) * Q) : cf * q + margin < E * k * q :=
  calc cf * q + margin < cf * q + (e * k - cf) * Q := Nat.add_lt_add_left hgap _
    _ ≤ cf * q + (e * k - cf) * q := Nat.add_le_add_left (Nat.mul_le_mul_left _ hq) _
    _ = e * k * q := by rw [← Nat.add_mul, Nat.add_sub_of_le hc]
    _ ≤ E * k * q := Nat.mul_le_mul_right _ (Nat.mul_le_mul_right _ hE)

/-- The check for the stretch of rates `[lo, hi]`: an era of channel `c` with as many blocks as
at rate `lo`, timed at the packet interval of rate `hi`, outlasts the channel's own carousel by
more than `margin`. -/
def stretchOk (c : Channel) (mode : Mode) (margin lo hi : Nat) : Bool :=
  decide (0 < lo ∧ cycleBlocks c mode * c.m ≤ eraBlocksAt c lo * c.m ∧
    margin < (eraBlocksAt c lo * c.m - cycleBlocks c mode * c.m) * intervalNs hi)

/-- If a stretch passes the check, then at every rate in it the era outlasts the channel's own
carousel by more than `margin`. -/
theorem stretchOk_sound {c : Channel} {mode : Mode} {margin lo hi x : Nat}
    (h : stretchOk c mode margin lo hi = true) (h1 : lo ≤ x) (h2 : x ≤ hi) :
    carouselNsAt c mode x + margin < eraNsAt c x := by
  simp only [stretchOk, decide_eq_true_eq] at h
  exact gap_le (eraBlocksAt_mono c h1) (intervalNs_anti (Nat.lt_of_lt_of_le h.1 h1) h2) h.2.1 h.2.2

/-- The last breakpoint, or `lo` if there are none. -/
def lastOf : Nat → List Nat → Nat
  | lo, [] => lo
  | _, hi :: rest => lastOf hi rest

/-- Whether every stretch between consecutive breakpoints, starting from `lo`, passes
`stretchOk`. -/
def stretchesOk (c : Channel) (mode : Mode) (margin : Nat) : Nat → List Nat → Bool
  | _, [] => true
  | lo, hi :: rest => stretchOk c mode margin lo hi && stretchesOk c mode margin hi rest

/-- Breakpoints that pass `stretchesOk` cover every rate from `lo` to the last breakpoint: at
each such rate, the era outlasts the channel's own carousel by more than `margin`. -/
theorem stretchesOk_sound (c : Channel) (mode : Mode) (margin : Nat) :
    ∀ (rest : List Nat) (lo hi x : Nat), stretchesOk c mode margin lo (hi :: rest) = true →
      lo ≤ x → x ≤ lastOf hi rest → carouselNsAt c mode x + margin < eraNsAt c x
  | [], lo, hi, x, h, h1, h2 => by
    rw [stretchesOk, stretchesOk, Bool.and_true] at h
    exact stretchOk_sound h h1 h2
  | hi' :: rest, lo, hi, x, h, h1, h2 => by
    rw [stretchesOk, Bool.and_eq_true] at h
    by_cases hx : x ≤ hi
    · exact stretchOk_sound h.1 h1 hx
    · exact stretchesOk_sound c mode margin rest hi hi' x h.2 (by omega) h2

/-- **With eras sized by the rule, the inequality holds at every forward rate from 400 to
50,000 packets per second**, in both modes, with the backward channel at its preset rate.  The
external's side is checked over nine stretches of forward rates.  The enclave's side is checked
at 400, the slowest rate, where the forward carousel is longest. -/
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

/-- **... and at every backward rate from 250 to 4,000**, with the forward channel at its preset
rate.  The enclave's side is checked over two stretches of backward rates.  The external's side
is checked at 250, the slowest rate, where the backward carousel is longest. -/
theorem keep_dk_backward_rates (mode : Mode) (b : Nat) (h1 : 250 ≤ b) (h2 : b ≤ 4000) :
    keepDkAt mode 2000 b := by
  have hown : carouselNsAt backward mode b + carouselNsAt forward mode 2000 < eraNsAt backward b :=
    stretchesOk_sound backward mode _ [4000] 250 2100 b (by cases mode <;> decide) h1 h2
  have hcar := carouselNsAt_anti backward mode (by decide) h1
  have hpeer : carouselNsAt forward mode 2000 + carouselNsAt backward mode 250 < eraNsAt forward 2000 := by
    cases mode <;> decide
  unfold keepDkAt keepDk
  omega

/-- **Lowering a rate is what can break the inequality**, because slower channels have longer
carousels.  The quantum-safe inequality fails with the backward channel at 200 packets per
second, or the forward channel at 250.  Such a configuration needs more `era_blocks` than the
rule gives. -/
theorem keep_dk_slow_fails : ¬ keepDkAt .pq 2000 200 ∧ ¬ keepDkAt .pq 250 500 := by decide

/-! ## Section 5.5: goodput -/

/-- The goodput at the presets is about 10.6 Mbit/s forward in either mode.  Backward it is about
480 kbit/s in classical mode and about 410 kbit/s in quantum-safe mode, where a second key row
takes the place of a data row. -/
theorem goodput_table :
    10600000 ≤ goodputBps forward .classical ∧ goodputBps forward .classical < 10700000 ∧
    goodputBps forward .pq = goodputBps forward .classical ∧
    475000 ≤ goodputBps backward .classical ∧ goodputBps backward .classical < 485000 ∧
    405000 ≤ goodputBps backward .pq ∧ goodputBps backward .pq < 415000 := by decide

/-! ## Section 5.1: the counter reserve -/

def reserve : Nat := 2 ^ 22

/-- The note's "about 35 minutes at 2,000 pps": at that rate the reserve lasts between 34 and
36 minutes. -/
theorem reserve_minutes : 34 * 60 ≤ reserve / 2000 ∧ reserve / 2000 < 36 * 60 := by decide

/-- The reserve is far longer than an era, so rounding the first counter up to an era boundary
(`choose_first_counter`) never leaves the reserved range. -/
theorem era_within_reserve : forward.eraPackets < reserve ∧ backward.eraPackets < reserve := by decide

end CdsLink
