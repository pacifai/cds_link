/-!
# The guard's numbers (PROTOCOL-guard.md 1, 2.5, 4.3, 6.3; `guard_constants.h`, `tools/rcalc.py`)

Every figure the guard's specification and `tools/rcalc.py` state, checked by evaluation in the
kernel.  The constants are copied from `guard/include/guard_constants.h`.

* `cell_layout`, `objects_fit`, `credit_covers_a_cell`: the cell and what it must hold.
* `r_table`, `r_at_least_099`, `r_2048_falls_short`: the throughput ratio R of a guarded link
  against a plain one: the table `tools/rcalc.py` prints, R ≥ 0.99 for every payload size the
  accelerator may use, and why the cell is 4,096 bytes and not 2,048.
* `cells_per_era_table`, `grace_fits_usage_limit`, `grace_is_largest`: how many cells one key
  seals in an era at PCIe 5.0, 6.0 and 7.0 x16, and the grace eras that keep one key under
  2^34.5 AES blocks (the TLS 1.3 figure); with `KeySwitch.cells_per_key_le`, a key never exceeds it.
* `k0_within_one_era`, `bringup_ms`: the bootstrap key seals at most one era's cells; bring-up
  takes 31.25 ms at one-second eras.
* `charges_name_the_counts`, `default_cap_figures`: the governor's per-interval charges suffice
  for the counts they name, and the default cap's numbers.
-/

namespace CdsLink.Guard.Params

def sealedBytes : Nat := 4096
def tagBytes : Nat := 16
def cellHeaderBytes : Nat := 4
def tlpHeaderBytes : Nat := 12
def framingBytes : Nat := 8           -- start token and link CRC, per TLP, below PCIe 6
def innerHeaderBytes : Nat := 16      -- a 64-bit memory write

def bodyBytes : Nat := sealedBytes - tagBytes - cellHeaderBytes
def wireBytes : Nat := tlpHeaderBytes + sealedBytes

theorem cell_layout :
    bodyBytes = 4076 ∧ bodyBytes % 4 = 0 ∧ bodyBytes / 4 = 1019 ∧ bodyBytes / 4 < 1023 ∧ 1023 < 1024 ∧
    wireBytes = 4108 := by decide

/-- EK and CT of X25519 with ML-KEM-1024 (`exchange.h` `EK_PQ1024_BYTES`, `CT_PQ1024_BYTES`):
32 + `MLKEM1024_EK_BYTES` + `MLKEM1024_CT_BYTES`, and 32 + 2 · `MLKEM1024_CT_BYTES`, where both
ML-KEM-1024 sizes are 1,568 bytes. -/
def ekBytes : Nat := 32 + 1568 + 1568
def ctBytes : Nat := 32 + 1568 + 1568
/-- `CTRL_PAYLOAD_MAX`: a cell body less the control header (`CTRL_HEADER_BYTES`, 4). -/
def ctrlPayloadMax : Nat := bodyBytes - 4
/-- `HELLO_BODY_BYTES`: magic (8), version, role, have-peer and a zero byte (4), two 16-byte
nonces. -/
def helloBytes : Nat := 8 + 4 + 2 * 16

/-- Each object fits one control message, as `on_ctrl` checks them: `EK` is the era (8 bytes)
and the EK; `CT` is the key's number (8) and the CT object, itself 8 bytes and the CT
(`CT_OBJ_PQ1024_BYTES`).  HELLO is 44 bytes, inside one cell. -/
theorem objects_fit :
    ekBytes = 3168 ∧ ctBytes = 3168 ∧ 8 + ekBytes ≤ ctrlPayloadMax ∧ 16 + ctBytes ≤ ctrlPayloadMax ∧
    helloBytes = 44 ∧ helloBytes ≤ sealedBytes := by decide

/-- One cell's credit field (8 bits of 64-byte units) can return what one cell consumes. -/
theorem credit_covers_a_cell : bodyBytes ≤ 255 * 64 := by decide

/-! ## The throughput ratio -/

/-- R, below PCIe 6: inner bytes per wire byte through the tunnel, over the same on a plain link
whose TLPs carry `p` payload bytes.  As a fraction: num / den. -/
def rNum (cell p : Nat) : Nat := (cell - tagBytes - cellHeaderBytes) * (p + innerHeaderBytes + framingBytes)
def rDen (cell p : Nat) : Nat := (tlpHeaderBytes + cell + framingBytes) * (p + innerHeaderBytes)
/-- In flit mode neither link pays per-TLP framing. -/
def rFlitNum (cell : Nat) : Nat := cell - tagBytes - cellHeaderBytes
def rFlitDen (cell : Nat) : Nat := tlpHeaderBytes + cell

/-- 1000 R, rounded to the nearest. -/
def mille (num den : Nat) : Nat := (2000 * num + den) / (2 * den)

/-- `tools/rcalc.py`'s table: for 4,096-byte cells 1.019, 1.005, 0.998, 0.994, 0.992, and 0.992
in flit mode; for 2,048-byte cells 1.010 down to 0.983, and 0.984 in flit mode. -/
theorem r_table :
    [256, 512, 1024, 2048, 4096].map (fun p => mille (rNum 4096 p) (rDen 4096 p)) = [1019, 1005, 998, 994, 992] ∧
    mille (rFlitNum 4096) (rFlitDen 4096) = 992 ∧
    [256, 512, 1024, 2048, 4096].map (fun p => mille (rNum 2048 p) (rDen 2048 p)) = [1010, 996, 988, 984, 983] ∧
    mille (rFlitNum 2048) (rFlitDen 2048) = 984 := by decide

/-- **R ≥ 0.99 whatever payload size the accelerator uses**, and in flit mode. -/
theorem r_at_least_099 : (∀ p, 100 * rNum 4096 p ≥ 99 * rDen 4096 p) ∧ 100 * rFlitNum 4096 ≥ 99 * rFlitDen 4096 := by
  refine ⟨fun p => ?_, by decide⟩
  simp only [rNum, rDen, tagBytes, cellHeaderBytes, innerHeaderBytes, framingBytes, tlpHeaderBytes]
  omega

/-- With 2,048-byte cells R falls below 0.99 for accelerators using 2,048- or 4,096-byte
payloads, and in flit mode. -/
theorem r_2048_falls_short :
    100 * rNum 2048 2048 < 99 * rDen 2048 2048 ∧ 100 * rNum 2048 4096 < 99 * rDen 2048 4096 ∧
    100 * rFlitNum 2048 < 99 * rFlitDen 2048 := by decide

/-! ## How much one key seals -/

/-- Cells per one-second era, rounded up: lanes × GT/s × coding, over the cell's bytes on the
wire. -/
def cellsPerSecond (gtps lanes codeNum codeDen wire : Nat) : Nat :=
  (gtps * 1000000000 * lanes * codeNum + codeDen * 8 * wire - 1) / (codeDen * 8 * wire)

def gen5 : Nat := cellsPerSecond 32 16 128 130 (wireBytes + framingBytes)
def gen6 : Nat := cellsPerSecond 64 16 236 256 wireBytes
def gen7 : Nat := cellsPerSecond 128 16 236 256 wireBytes

/-- AES blocks per cell: 255 for the encrypted body and header, 1 for the tag. -/
def blocksPerCell : Nat := (sealedBytes - tagBytes) / 16 + 1

theorem cells_per_era_table :
    gen5 = 15309861 ∧ gen6 = 28724441 ∧ gen7 = 57448881 ∧ blocksPerCell = 256 ∧
    gen5 ≤ 15310000 := by decide       -- ERA_CELLS_GEN5_X16 in guard_constants.h

/-- `n` blocks are within 2^34.5, the TLS 1.3 figure (RFC 8446 5.5): n² ≤ 2^69. -/
def withinLimit (n : Nat) : Prop := n * n ≤ 2 ^ 69

instance (n : Nat) : Decidable (withinLimit n) := inferInstanceAs (Decidable (_ ≤ _))

/-- **The grace eras keep one key under the usage limit**: a key used for (1 + grace) eras at
PCIe 5.0, 6.0 and 7.0 x16 (`GRACE_ERAS_GEN5`, `_GEN6`, `_GEN7`: 5, 2, 0). -/
theorem grace_fits_usage_limit :
    withinLimit ((1 + 5) * gen5 * blocksPerCell) ∧ withinLimit ((1 + 2) * gen6 * blocksPerCell) ∧
    withinLimit ((1 + 0) * gen7 * blocksPerCell) := by decide

/-- **And one more grace era would not.** -/
theorem grace_is_largest :
    ¬ withinLimit ((1 + 6) * gen5 * blocksPerCell) ∧ ¬ withinLimit ((1 + 3) * gen6 * blocksPerCell) ∧
    ¬ withinLimit ((1 + 1) * gen7 * blocksPerCell) := by decide

/-! ## Bring-up -/

def bringupDivisor : Nat := 64      -- BRINGUP_ERA_DIVISOR
def k0ErasMax : Nat := 32           -- K0_ERAS_MAX

/-- **K0 seals at most one era's cells**, for any era length: at most `K0_ERAS_MAX` bring-up
eras of `era_cells / BRINGUP_ERA_DIVISOR` cells.  (`fw.c` `k0_eras_max` also stops at
`era_cells / bringup_era_cells`, which gives the same bound for any bring-up era.) -/
theorem k0_within_one_era (eraCells : Nat) : k0ErasMax * (eraCells / bringupDivisor) ≤ eraCells := by
  simp only [k0ErasMax, bringupDivisor]; omega

/-- Two short eras at one-second eras: 31.25 ms (in microseconds). -/
theorem bringup_ms : 2 * 1000000 / bringupDivisor = 31250 := by decide

/-! ## The governor -/

/-- The pattern charge (3 + 2 bytes) names every count the limits allow, and the 3 bytes per
readable TLP name every place among the sealed records. -/
theorem charges_name_the_counts :
    2 ^ 24 - 1 < 256 ^ 3 ∧ 2 ^ 16 - 1 < 256 ^ 2 ∧ 3 + 2 = 5 := by decide

def capDefault : Nat := 60000         -- READABLE_BYTES_PER_ERA_DEFAULT
def intervalsDefault : Nat := 64      -- RELEASE_INTERVALS_PER_ERA_DEFAULT
/-- The refill per interval, as `csr.c` `csr_policy_load` computes it: the cap per interval less
the pattern charge (`RELEASE_PATTERN_CHARGE_BYTES`, 5). -/
def refillDefault : Nat := capDefault / intervalsDefault - 5
/-- `policy.c` `policy_guarded_default`: twice the largest TLP (`TLP_BYTES_MAX`: a 16-byte
header, 4,096 bytes of payload and a 4-byte digest) with its charge (3). -/
def burstDefault : Nat := 2 * (16 + 4096 + 4 + 3)

/-- The default policy: 932 bytes a release, so 64 releases add at most 59,968 bytes of view to
the burst, under the 60,000 cap.  The burst admits the largest TLP.  At one-second eras that is
0.48 Mbit/s, and 19 days for 100 GB.  64 releases make an era only when 64 divides `era_cells`:
`csr_policy_load` rounds the interval down, so otherwise an era holds more of them. -/
theorem default_cap_figures :
    refillDefault = 932 ∧ intervalsDefault * (refillDefault + 5) = 59968 ∧
    intervalsDefault * (refillDefault + 5) ≤ capDefault ∧ capDefault * 8 = 480000 ∧
    16 + 4096 + 4 + 3 ≤ burstDefault ∧ 100000000000 / capDefault / 86400 = 19 := by decide

end CdsLink.Guard.Params
