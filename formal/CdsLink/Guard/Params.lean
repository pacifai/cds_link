/-!
# The guard's numbers (PROTOCOL-guard.md 1, 2.5, 4.3, 6.3; `guard_constants.h`, `tools/rcalc.py`)

Every figure in the guard's specification and `tools/rcalc.py`, checked by computation in Lean's
kernel.  The constants are copied from `guard/include/guard_constants.h`.

Main results, most important first:

* `cells_per_era_table`, `grace_fits_usage_limit`, `grace_is_largest`: the cells one key seals in
  an era at PCIe 5.0, 6.0 and 7.0 x16, and the grace eras (eras a sender may go on using a key
  when the next one is late) that keep one key under 2^34.5 AES blocks (the TLS 1.3 figure).  With
  `KeySwitch.handover_cells_per_key_le`, no key ever exceeds that figure.
* `seal_epoch_within_limit`: a seal sub-key, which seals at most 2^24 records
  (`Nonce.records_per_key_le`), stays under the same figure.
* `k0_within_one_era`, `bringup_ms`: the bootstrap key seals at most one era's worth of cells,
  and bring-up takes 31.25 ms at one-second eras.
* `r_table`, `r_at_least_099`, `r_2048_falls_short`: the throughput ratio R of a guarded link to
  a plain one: the table that `tools/rcalc.py` prints, R ≥ 0.99 for every payload size the
  accelerator may use, and why the cell is 4,096 bytes and not 2,048.
* `intervals_per_era_le`: with the release interval rounded up, an era holds at most the
  declared number of release intervals, so the bucket gains at most the cap in an era.
* `charges_name_the_counts`, `default_cap_figures`: the bytes the governor charges each interval
  can name the counts they pay for, and the figures of the default cap.
* `cell_layout`, `objects_fit`, `credit_covers_a_cell`: the cell's layout, and what a cell must
  hold.
-/

namespace CdsLink.Guard.Params

def sealedBytes : Nat := 4096
def tagBytes : Nat := 16
def cellHeaderBytes : Nat := 4
def tlpHeaderBytes : Nat := 12
def framingBytes : Nat := 8           -- each TLP's start token and link CRC, below PCIe 6
def innerHeaderBytes : Nat := 16      -- the header of a 64-bit memory write

def bodyBytes : Nat := sealedBytes - tagBytes - cellHeaderBytes
def wireBytes : Nat := tlpHeaderBytes + sealedBytes

/-- The layout of a cell: its body is 4,076 bytes, a whole number of 4-byte words, and the cell
takes 4,108 bytes on the wire with its TLP header.  The body has 1,019 words, so a word index
never reaches 1,023 (`CELL_NO_TLP`), the 10-bit value that marks a cell in which no TLP begins. -/
theorem cell_layout :
    bodyBytes = 4076 ∧ bodyBytes % 4 = 0 ∧ bodyBytes / 4 = 1019 ∧ bodyBytes / 4 < 1023 ∧ 1023 < 1024 ∧
    wireBytes = 4108 := by decide

/-- The encapsulation key (EK) and ciphertext (CT) sizes for X25519 with ML-KEM-1024 (`exchange.h`
`EX_EK_PQ1024_BYTES`, `EX_CT_PQ1024_BYTES`).  An EK is an X25519 public key (32 bytes), an ML-KEM
encapsulation key, and an ML-KEM ciphertext to the sender's static key.  A CT is an X25519 public
key and two ML-KEM ciphertexts, one to the EK and one to the receiver's static key.  An
ML-KEM-1024 encapsulation key and a ciphertext are 1,568 bytes each. -/
def ekBytes : Nat := 32 + 1568 + 1568
def ctBytes : Nat := 32 + 1568 + 1568
/-- `CTRL_PAYLOAD_MAX`: what is left of a cell body after the control header
(`CTRL_HEADER_BYTES`, 4 bytes). -/
def ctrlPayloadMax : Nat := bodyBytes - 4
/-- `HELLO_BODY_BYTES`: the magic (8 bytes); the version, role, have-peer and a zero byte
(4 bytes); and two 16-byte nonces. -/
def helloBytes : Nat := 8 + 4 + 2 * 16

/-- Each object fits in one control message, with the sizes that `on_ctrl` checks.  An `EK`
message holds the era (8 bytes) and the EK.  A `CT` message holds the key's number (8 bytes) and
the CT object: 8 bytes, then the CT (`EX_CT_OBJ_PQ1024_BYTES`).  The 44-byte HELLO fits in one
cell. -/
theorem objects_fit :
    ekBytes = 3168 ∧ ctBytes = 3168 ∧ 8 + ekBytes ≤ ctrlPayloadMax ∧ 16 + ctBytes ≤ ctrlPayloadMax ∧
    helloBytes = 44 ∧ helloBytes ≤ sealedBytes := by decide

/-- One cell's credit field (8 bits, counting units of 64 bytes) can return all the window that
one cell's body consumes. -/
theorem credit_covers_a_cell : bodyBytes ≤ 255 * 64 := by decide

/-! ## The throughput ratio -/

/-- The throughput ratio R below PCIe 6, as the fraction `rNum / rDen`: the inner bytes carried
per wire byte through the tunnel, with cells of `cell` bytes, divided by the same number on a
plain link whose TLPs carry `p` payload bytes each. -/
def rNum (cell p : Nat) : Nat := (cell - tagBytes - cellHeaderBytes) * (p + innerHeaderBytes + framingBytes)
def rDen (cell p : Nat) : Nat := (tlpHeaderBytes + cell + framingBytes) * (p + innerHeaderBytes)
/-- R in flit mode, as the fraction `rFlitNum / rFlitDen`: neither link pays framing per TLP. -/
def rFlitNum (cell : Nat) : Nat := cell - tagBytes - cellHeaderBytes
def rFlitDen (cell : Nat) : Nat := tlpHeaderBytes + cell

/-- R in thousandths: 1000 · `num / den`, rounded to the nearest whole number. -/
def mille (num den : Nat) : Nat := (2000 * num + den) / (2 * den)

/-- The table that `tools/rcalc.py` prints, for payloads of 256 to 4,096 bytes.  With 4,096-byte
cells R is 1.019, 1.005, 0.998, 0.994 and 0.992, and 0.992 in flit mode.  With 2,048-byte cells
it falls from 1.010 to 0.983, and is 0.984 in flit mode. -/
theorem r_table :
    [256, 512, 1024, 2048, 4096].map (fun p => mille (rNum 4096 p) (rDen 4096 p)) = [1019, 1005, 998, 994, 992] ∧
    mille (rFlitNum 4096) (rFlitDen 4096) = 992 ∧
    [256, 512, 1024, 2048, 4096].map (fun p => mille (rNum 2048 p) (rDen 2048 p)) = [1010, 996, 988, 984, 983] ∧
    mille (rFlitNum 2048) (rFlitDen 2048) = 984 := by decide

/-- **R ≥ 0.99 whatever payload size the accelerator uses**, and also in flit mode. -/
theorem r_at_least_099 : (∀ p, 100 * rNum 4096 p ≥ 99 * rDen 4096 p) ∧ 100 * rFlitNum 4096 ≥ 99 * rFlitDen 4096 := by
  refine ⟨fun p => ?_, by decide⟩
  simp only [rNum, rDen, tagBytes, cellHeaderBytes, innerHeaderBytes, framingBytes, tlpHeaderBytes]
  omega

/-- With 2,048-byte cells, R falls below 0.99 for accelerators that use 2,048- or 4,096-byte
payloads, and also in flit mode. -/
theorem r_2048_falls_short :
    100 * rNum 2048 2048 < 99 * rDen 2048 2048 ∧ 100 * rNum 2048 4096 < 99 * rDen 2048 4096 ∧
    100 * rFlitNum 2048 < 99 * rFlitDen 2048 := by decide

/-! ## How much one key seals -/

/-- The cells in a one-second era, rounded up: the link's bit rate (lanes × GT/s × the coding
efficiency `codeNum / codeDen`) divided by the bits of one cell on the wire (`wire` bytes). -/
def cellsPerSecond (gtps lanes codeNum codeDen wire : Nat) : Nat :=
  (gtps * 1000000000 * lanes * codeNum + codeDen * 8 * wire - 1) / (codeDen * 8 * wire)

def gen5 : Nat := cellsPerSecond 32 16 128 130 (wireBytes + framingBytes)
def gen6 : Nat := cellsPerSecond 64 16 236 256 wireBytes
def gen7 : Nat := cellsPerSecond 128 16 236 256 wireBytes

/-- The AES blocks per cell: 255 for the encrypted body and header, and 1 for the tag. -/
def blocksPerCell : Nat := (sealedBytes - tagBytes) / 16 + 1

/-- A one-second era holds about 15.3, 28.7 and 57.4 million cells at PCIe 5.0, 6.0 and 7.0 x16.
Each cell is 256 AES blocks, and the PCIe 5.0 count is within the constant
`ERA_CELLS_GEN5_X16`. -/
theorem cells_per_era_table :
    gen5 = 15309861 ∧ gen6 = 28724441 ∧ gen7 = 57448881 ∧ blocksPerCell = 256 ∧
    gen5 ≤ 15310000 := by decide       -- ERA_CELLS_GEN5_X16 in guard_constants.h

/-- `n` blocks are within the TLS 1.3 figure of 2^34.5 blocks (RFC 8446 5.5), stated as
n² ≤ 2^69. -/
def withinLimit (n : Nat) : Prop := n * n ≤ 2 ^ 69

instance (n : Nat) : Decidable (withinLimit n) := inferInstanceAs (Decidable (_ ≤ _))

/-- **The grace eras keep one key under the usage limit.**  A key used for (1 + grace) eras at
PCIe 5.0, 6.0 or 7.0 x16 stays within the limit, where the grace is 5, 2 and 0 eras respectively
(`GRACE_ERAS_GEN5`, `_GEN6`, `_GEN7`). -/
theorem grace_fits_usage_limit :
    withinLimit ((1 + 5) * gen5 * blocksPerCell) ∧ withinLimit ((1 + 2) * gen6 * blocksPerCell) ∧
    withinLimit ((1 + 0) * gen7 * blocksPerCell) := by decide

/-- **One more grace era would break the limit**: at each of the three generations, a key used
for one more era would exceed it. -/
theorem grace_is_largest :
    ¬ withinLimit ((1 + 6) * gen5 * blocksPerCell) ∧ ¬ withinLimit ((1 + 3) * gen6 * blocksPerCell) ∧
    ¬ withinLimit ((1 + 1) * gen7 * blocksPerCell) := by decide

/-- The AES blocks of one sealed record: its 4,040 encrypted bytes (`SEAL_INNER_BYTES`: the
record's 4,096 bytes less the 40 clear bytes and the tag), rounded up to whole blocks, and 1 for
the tag. -/
def blocksPerRecord : Nat := (sealedBytes - 40 - tagBytes + 15) / 16 + 1

/-- **One seal sub-key stays within the usage limit.**  A run's records take a new sub-key every
2^24 records, and 2^24 records of 254 blocks are under 2^32 blocks, about a sixth of the figure.
(Before the review of 2026-12-03 one key sealed a whole run, which need never end.) -/
theorem seal_epoch_within_limit :
    blocksPerRecord = 254 ∧ blocksPerRecord ≤ blocksPerCell ∧ 2 ^ 24 * blocksPerRecord < 2 ^ 32 ∧
    withinLimit (2 ^ 24 * blocksPerRecord) := by decide

/-! ## Bring-up -/

def bringupDivisor : Nat := 64      -- BRINGUP_ERA_DIVISOR
def k0ErasMax : Nat := 32           -- K0_ERAS_MAX

/-- **K0, the bootstrap key, seals at most one era's worth of cells**, for any era length: K0
seals for at most `K0_ERAS_MAX` bring-up eras of `era_cells / BRINGUP_ERA_DIVISOR` cells each.
(`fw.c` `k0_eras_max` also caps the number of bring-up eras at `era_cells / bringup_era_cells`,
which gives the same bound whatever the length of a bring-up era.) -/
theorem k0_within_one_era (eraCells : Nat) : k0ErasMax * (eraCells / bringupDivisor) ≤ eraCells := by
  simp only [k0ErasMax, bringupDivisor]; omega

/-- At one-second eras, two bring-up eras last 31.25 ms (stated here in microseconds). -/
theorem bringup_ms : 2 * 1000000 / bringupDivisor = 31250 := by decide

/-! ## The governor -/

/-- The pattern charge of 3 + 2 bytes can name every count that the limits allow, and the 3 bytes
charged per readable TLP can name every place among the sealed records. -/
theorem charges_name_the_counts :
    2 ^ 24 - 1 < 256 ^ 3 ∧ 2 ^ 16 - 1 < 256 ^ 2 ∧ 3 + 2 = 5 := by decide

def capDefault : Nat := 60000         -- READABLE_BYTES_PER_ERA_DEFAULT
def intervalsDefault : Nat := 64      -- RELEASE_INTERVALS_PER_ERA_DEFAULT
/-- The bucket's refill per interval, as `csr.c` `csr_policy_load` computes it: the cap per
interval minus the pattern charge (`RELEASE_PATTERN_CHARGE_BYTES`, 5 bytes). -/
def refillDefault : Nat := capDefault / intervalsDefault - 5
/-- The default burst, as `policy.c` `policy_guarded_default` sets it: twice the largest TLP
together with its charge of 3 bytes.  The largest TLP (`TLP_BYTES_MAX`) is a 16-byte header,
4,096 bytes of payload and a 4-byte digest. -/
def burstDefault : Nat := 2 * (16 + 4096 + 4 + 3)

/-- The figures of the default policy.  The bucket gains 932 bytes per release, so 64 releases
add at most 59,968 bytes of view to the burst, under the cap of 60,000 bytes.  The burst admits
the largest TLP.  At one-second eras the cap is 0.48 Mbit/s, at which 100 GB would take 19 days.
An era holds at most 64 releases (`intervals_per_era_le`). -/
theorem default_cap_figures :
    refillDefault = 932 ∧ intervalsDefault * (refillDefault + 5) = 59968 ∧
    intervalsDefault * (refillDefault + 5) ≤ capDefault ∧ capDefault * 8 = 480000 ∧
    16 + 4096 + 4 + 3 ≤ burstDefault ∧ 100000000000 / capDefault / 86400 = 19 := by decide

/-- `interval_cells`, as `csr.c` `csr_policy_load` computes it since the review of 2026-12-03:
`era_cells / release_intervals_per_era`, rounded up. -/
def intervalCells (eraCells n : Nat) : Nat := (eraCells + n - 1) / n

/-- **An era holds at most the declared number of release intervals.**  With the interval
rounded up, `n` intervals span at least an era, so any `era_cells` consecutive cell times hold
at most `n` interval boundaries, and the bucket gains at most `n` refills: at most the cap.  At
the defaults (64 intervals, `ERA_CELLS_GEN5_X16` = 15,310,000 cells) the interval is 239,219
cells.  Rounded down, as it once was, 64 intervals fall 48 cells short of an era, which could
then hold 65 releases (and, with few cells per interval, up to about twice `n`). -/
theorem intervals_per_era_le :
    (∀ eraCells n, 0 < n → eraCells ≤ n * intervalCells eraCells n) ∧
    intervalCells 15310000 64 = 239219 ∧ 64 * (15310000 / 64) + 48 = 15310000 := by
  refine ⟨fun eraCells n hn => ?_, by decide, by decide⟩
  unfold intervalCells
  have h1 := Nat.div_add_mod (eraCells + n - 1) n
  have h2 := Nat.mod_lt (eraCells + n - 1) hn
  omega

end CdsLink.Guard.Params
