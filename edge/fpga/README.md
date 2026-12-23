# edge/fpga: the edge link on an FPGA

This folder holds the hardware version of the edge link. The C in `edge/` and `core/` is the
reference. The hardware description here, called RTL and written in SystemVerilog, copies that C
one function at a time. A reader can therefore put a module beside the C function it copies and
compare the two, and a test can run both on the same inputs and require the same results.

Two other documents go with this one:

- [docs/FPGA-PLAN-edge.md](../../docs/FPGA-PLAN-edge.md) is the plan: its phases, its design
  rules, and the terms of the link (diode, engine, era).
- [SPEC/REGISTERS-edge.md](../../SPEC/REGISTERS-edge.md) describes the registers between the
  firmware and the datapath.

## What is in this folder

| Path | What it holds |
| --- | --- |
| `rtl/` | The RTL. `rtl/pkg` holds the generated package of constants, `rtl/prim` the primitives (the cipher, the hashes and the Reed-Solomon code), and `rtl/wire` the packet format. The other folders hold the rest of the design. |
| `gen/` | `gen_pkg.c`, the C program that prints the package of constants from the C headers. |
| `sim/` | The testbenches, `tb_NAME.cpp`, and `tb_common.h`, which they share. Builds go to `sim/obj/`. |
| `board/zcu106/` | The Vivado checks: the transceiver clocks (decision 19), and each primitive built on the ZCU106's part ([board/zcu106/README.md](board/zcu106/README.md)). |
| `ref/` | RTL written by others, used only in simulation as a second check ([ref/README.md](ref/README.md)). |
| `SYNC`, `sync.sh` | The record of which C each module copies, and the script that compares that record with the current C. |
| `Makefile` | The commands described below. |

A module that is not written yet is a file that holds only its header comment and the words
"Not yet written". The table under [From the C to the RTL](#from-the-c-to-the-rtl) lists the
modules written so far.

## Words used here

- **RTL**: the description of the hardware's logic, written here in SystemVerilog (the `.sv`
  files).
- **Module**: one unit of RTL, with inputs and outputs. Here a module copies one C function or
  one C file.
- **Package**: a file of named constants and functions that modules share.
- **Clock cycle**: hardware works in steps set by a clock. "One step per cycle" means that each
  pass of a C loop takes one clock cycle.
- **Testbench**: a program that drives a module's inputs in simulation and checks its outputs.
- **Verilator**: the simulator. It turns the RTL into C++ and builds each testbench. Its
  **lint** is its check for suspect code, such as an unused signal or two widths that do not
  match.
- **Verible**: a formatter for SystemVerilog, used here only to check the layout of the code.
- **Elaboration**: the step in which a tool builds the design from its modules and parameters,
  before any simulation. A table or a check "at elaboration" is settled before the design runs.

## Quick start

You need a C and C++ compiler, Python 3 and Verilator. Verible is optional. From the repository
root:

```
make fpga-sim
```

This runs every check and every testbench described below, and ends with a summary of what
passed and what failed. To run one testbench alone, for example the one for `sha256.sv`:

```
make -C edge/fpga sim-sha256
```

## Building and testing

### Commands

Run these from the repository root:

| Command | What it does |
| --- | --- |
| `make fpga-sim` | Runs every check and every testbench ([the steps](#what-make-fpga-sim-runs) are below). It is one of the targets of `make tests`. |
| `make fpga-pkg` | Regenerates `rtl/pkg/cds_edge_pkg.sv` from the C headers (`gen/gen_pkg.c`). |
| `make fpga-pkg-check` | Fails if the committed package differs from a fresh one. |
| `make fpga-sync` | Lists each module whose copied C file has changed since the module was last checked against it ([SYNC](SYNC)). |

Run these in this folder:

| Command | What it does |
| --- | --- |
| `make sim-NAME` | Builds and runs one testbench, `sim/tb_NAME.cpp`. |
| `make lint` | Runs the lint step alone. |
| `make format` | Runs the format check alone. |
| `make clean` | Removes what `make` built. |

### What `make fpga-sim` runs

1. The package check (`make fpga-pkg-check`).
2. Verilator's lint on each written module, one at a time.
3. The format check.
4. Every testbench in `sim/`.

Each step runs even when one before it failed. The logs go to `sim/obj/logs/`, and the run ends
with a summary report like the one of `make tests`. A testbench that is not written yet is
skipped with a note, and so is the lint of a module whose file still says "Not yet written".

### The package of constants

The RTL takes its sizes and constants from one generated package, `cds_edge_pkg`, so that they
stay equal to the C's: `make fpga-sim` fails when the committed package no longer matches the C
headers.

The committed package describes one end of the link, the enclave end, at the preset rates. In
it, a name that starts with `TX_` belongs to the channel this end sends, and a name that starts
with `RX_` to the channel it receives. `PKG_ARGS` chooses another end or other rates when the
package is regenerated, for example `PKG_ARGS="--role external --pps 2000 --peer-pps 500"`.

### The tools

- **Verilator** is the one on `PATH`, or else `~/homebrew/bin/verilator`. `VERILATOR=...` names
  another.
- **Verible** is the one on `PATH`, or else `~/homebrew/bin/verible-verilog-format`.
  `VERIBLE=...` names another. It checks the RTL (not the generated package) and the wrappers in
  `ref/`, one file at a time. It is optional: without it, the format check prints that it was skipped.

### What a testbench does

A testbench is one program that compares a module with the C it copies. It is built from the
module, from `sim/tb_NAME.cpp`, and from the C files it compares with, which come from
`core/primitives/src` and `edge/src` and are compiled as C. It can also include the test vectors in
`core/primitives/tests/vectors/`.

Its output has the form of the C test programs:

- `[PASS] name` or `[FAIL] name` for each test, or `[SKIP] name` for a test that does not apply
  to the build (for example, vectors of another size),
- `N/M tests passed` at the end, with the number skipped; a program that ran no test fails,
- `cycles: what = n` for each cycle count it measures.

`sim/tb_common.h` has what the testbenches share: the clock and reset, the random generator, the
byte conversions and the checks.

### A second check, against RTL by others

Some modules are also compared with an independent RTL core, written by others and published
under a permissive license. These cores are kept in `ref/` and are used only in simulation. The
test of such a module is named after the module, with `_ref` added. For example,
`make sim-sha256_ref` gives the same messages to `sha256.sv`, to the core secworks/sha256 and to
the C, and all three must give the same digest.

This second check exists because the first one has a blind spot. A module is written by copying
the C, so if the C had a mistake, the module would copy it and the two would still agree. A core
written by someone else does not share that mistake. [`ref/README.md`](ref/README.md) lists the
cores and their licenses, and explains why some modules have none.

### When the C changes

`SYNC` records, for each written module, the C files it copies and the version of each that the
module was last checked against. `make fpga-sync` lists the modules whose C file has changed
since. It only reports the change: the testbenches are what compare the RTL with the C.

After bringing a module up to date with its C, record that:

```
edge/fpga/sync.sh record <rtl-file>
```

This stores the C file's current hash in `SYNC`.

## Conventions for the RTL

Every module follows the same ten rules, so that each reads like the C it copies and all of them
look the same from outside. Comments in the code refer to a rule by its number (for example
"convention 3"), so the numbers do not change.

Every file starts with a header comment with the same fields: what the module is for (Purpose),
how a caller uses it (Use), the C functions it copies, the section of the spec, its tests, its
timing, and what it does differently from the C. Below the ports, a comment headed "How the
module works" describes the steps in plain words before the code that takes them.

1. **One clock and one reset.** Each module has one clock, `clk`, and one reset, `rst`. The
   reset is synchronous and active high. All state is in `always_ff @(posedge clk)`, and all
   combinational logic is in `always_comb` or `assign`.

2. **Starting an operation and waiting for it.**
   - `start` is a one-cycle pulse. It is ignored while `busy` is high.
   - `busy` is high from the cycle after `start` until the operation ends.
   - `done` is a one-cycle pulse on the last cycle of the operation.
   - The outputs are valid from `done` until the next `start`, or until a `wipe` (rule 8).

   For an operation that ends in cycle n:

   | Cycle | `start` | `busy` | `done` | Outputs |
   | --- | --- | --- | --- | --- |
   | 0 | 1 | 0 | 0 | not valid |
   | 1 to n - 1 | 0 | 1 | 0 | not valid |
   | n | 0 | 1 | 1 | valid |
   | after n | 0 | 0 | 0 | valid until the next `start` or a `wipe` |

   A module that takes its input in pieces, such as `sha256.sv` and `poly1305.sv`, has other
   signals on its input side. Its header comment and port list describe them.

3. **Byte order.** A C array `uint8_t x[N]` is the signal `logic [8*N-1:0] x`, with byte i in
   `x[8*i +: 8]`, that is, in bits 8i+7 down to 8i. So the first byte of the array is the lowest
   byte of the signal: the array `{0x01, 0x02, 0x03, 0x04}` is the value `32'h04030201`. A
   memory of 32-bit words follows the same rule: byte n of a buffer is byte `n % 4` of word
   `n / 4`.

4. **Memories are outside the module.** A module does not contain the buffers it works on. It
   reaches each buffer through ports whose names start with the buffer's name, shown here as
   `*`:
   - To read, it raises `*_rd_en` and gives the address. `*_rd_data` is valid in the cycle
     after `rd_en`.
   - To write, it raises `*_wr_en` and gives the address, the word in `*_wr_data`, and
     `*_wr_strb[3:0]`, which has one bit per byte of the word: a byte is written only where
     its bit is set.

   `prim/ram.sv` has exactly this timing.

5. **Names follow the C.** Modules, states and signals have the C's names. Each state of a state
   machine is one step of the C function, in the C's order, with a comment quoting the C line.
   A comment that quotes the C starts with `C:`. In the list of states at the top of a state
   machine, the comment beside each state gives the C lines that the state covers. A line that
   is a plain transcription of its C line needs no quote. The other comments say in plain words
   what a step does and why.

6. **Numbers come from the C.**
   - A size or constant that the C takes from a header comes from the package `cds_edge_pkg`.
   - A constant that a standard defines and the C writes inside its source (for example the
     ChaCha20 constant words) is a named `localparam`, with the reference.
   - A literal may otherwise appear only where the copied C line has the same literal.
   - Two widths are written as numbers: a length is 16 bits, as in the AEAD, and the address of a
     memory word is 14 bits, which reaches every word of the longest packet a 16-bit length
     allows.

7. **One operation at a time.** No pipelining (one operation overlapping the next), no unrolled
   rounds (several passes of a loop in one cycle), and 32-bit datapaths.

8. **Wiping.** Where the C calls `secure_zero`, the RTL clears the matching register. Where the
   C tells its caller to wipe an output, the module has a `wipe` input: a one-cycle pulse on it
   clears that output. A reset clears every register that holds a key or a value computed from
   one. It does not clear the words of a memory (`prim/ram.sv`): the module that owns a memory of
   secrets must clear it after a reset, or let nothing read it until it is written again, as
   `wire_open.sv` does. No module clears a memory yet; the diodes' top levels will.

9. **Language subset.** The RTL is synthesizable SystemVerilog that Verilator, Vivado and Yosys,
   through its `yosys-slang` plug-in, all read. Yosys's own reader is not enough: it refuses package
   imports in a module's header.
   - Used: `logic`, `always_ff`, `always_comb`, `typedef enum`, packed arrays, functions,
     packages, `localparam`.
   - Not used: interfaces, classes, SVA properties, unpacked-array ports, streaming operators,
     `foreach`.
   - Assertions are immediate `assert` statements inside clocked blocks.

10. **No lint warnings.** Every module must pass `verilator --lint-only -Wall` with no warnings
    and no waivers.

Two kinds of file are exempt from rule 10, both through one Verilator configuration file that
the Makefile writes in `sim/obj/`:

- **The generated package.** It holds every constant and each module uses only a few, so
  Verilator's unused-parameter warning is turned off for `cds_edge_pkg.sv` alone.
- **The cores by others in `ref/`.** They are used only in simulation and are not linted. The
  wrappers written here around them are.

## From the C to the RTL

The table lists the modules written so far. For each it gives the C functions the module copies
and the testbench that compares the two. The C files of the primitives are in
`core/primitives/src`; `wire.c` and `block.c` are in `edge/src`.

| Module | C functions it copies | Testbench | Status |
| --- | --- | --- | --- |
| `prim/gf256_pkg.sv` | `gf256.c`: `gf256_init`, `gf_mul_bitwise`, `gf_mul_add_row`, `gf_inv`; `rs.c`: the Cauchy entry of `rs_init` | through `tb_gf256_mul.cpp`, `tb_rs_encode_add.cpp`, `tb_rs_decode.cpp` | written |
| `prim/gf256_mul.sv` | `gf256.c`: `gf_mul_bitwise` (through `gf256_pkg`) | `tb_gf256_mul.cpp` | written |
| `prim/ram.sv` | none: the memory that holds what the C keeps in arrays | `tb_ram.cpp` | written |
| `prim/chacha20_block.sv` | `chacha20.c`: `chacha20_block` | `tb_chacha20_block.cpp` | written |
| `prim/poly1305.sv` | `poly1305.c`: `poly1305_init`, `absorb`, `poly1305_update`, `poly1305_final` | `tb_poly1305.cpp` | written |
| `prim/aead_chacha20poly1305.sv` | `chacha20poly1305.c`: `compute_tag`, `chacha20poly1305_seal`, `chacha20poly1305_open`; `chacha20.c`: `chacha20_xor` | `tb_aead_chacha20poly1305.cpp` | written |
| `prim/sha256.sv` | `sha256.c`: `compress`, `sha256_init`, `sha256_update`, `sha256_final` | `tb_sha256.cpp` | written |
| `prim/hkdf_sha256.sv` | `hmac_sha256.c`: `hmac_sha256_init`, `hmac_sha256_update`, `hmac_sha256_final`; `hkdf_sha256.c`: `hkdf_sha256` | `tb_hkdf_sha256.cpp` | written |
| `prim/rs_encode_add.sv` | `rs.c`: `rs_init`, `rs_encode_add`; `gf256.c`: `gf_mul_add_row` | `tb_rs_encode_add.cpp` | written |
| `prim/rs_decode.sv` | `rs.c`: `rs_init`, `rs_decode`, `invert`, `copy_source`; `gf256.c`: `gf_mul_add_row`, `gf_inv` | `tb_rs_decode.cpp` | written |
| `wire/wire_pack_header.sv` | `wire.c`: `wire_pack_header` | `tb_wire_pack_header.cpp` | written |
| `wire/wire_unpack_header.sv` | `wire.c`: `wire_unpack_header` | `tb_wire_unpack_header.cpp` | written |
| `wire/symbol_make.sv` | `wire.c`: `symbol_make` | `tb_symbol_make.cpp` | written |
| `wire/symbol_parse.sv` | `wire.c`: `symbol_parse` | `tb_symbol_parse.cpp` | written |
| `wire/wire_seal.sv` | `wire.c`: `wire_seal`; `kdf.c`: `nonce_from_counter` | `tb_wire_seal.cpp` | written |
| `wire/wire_open.sv` | `wire.c`: `wire_open`; `kdf.c`: `nonce_from_counter` | `tb_wire_open.cpp` | written |
| `tx/tx_block.sv` | `block.c`: `tx_block_begin`, `tx_block_set_source`, `tx_block_add_source` | `tb_tx_block.cpp` | written |

The two Reed-Solomon modules are each built and tested twice. The link's two channels have
different block sizes. By default `rs_encode_add.sv` is built at the block size of the channel
this end sends, and `rs_decode.sv` at that of the channel it receives. The other end of the link
uses them the other way round, so each is also built at the other channel's block size:
`rs_encode_add_rx` and `rs_decode_tx` are those second builds.

The modules of `rtl/wire` that depend on a channel's size are built and tested twice in the same
way. `symbol_make.sv` and `wire_seal.sv` are built by default at the symbol size of the channel
this end sends, and `wire_unpack_header.sv`, `symbol_parse.sv` and `wire_open.sv` at the sizes of
the channel it receives. The second builds are `symbol_make_rx`, `wire_seal_rx`,
`wire_unpack_header_tx`, `symbol_parse_tx` and `wire_open_tx`. `wire_seal.sv` and `wire_open.sv`
have a third build each, `wire_seal_py` and `wire_open_py`, at the size of the one packet that the
Python reference sealed for the tests (a symbol of 64 bytes): there the module must produce, and
open, the Python's bytes.

`tx_block.sv` is built at the sizes of the channel this end sends, and as `tx_block_rx` at those of
the channel the other end sends.

Both channels' symbols are whole 32-bit words, and the C allows any size. So the modules that move
a symbol a word at a time have one more build each, with a symbol one byte longer than the sent
channel's, whose last word holds a single byte: `symbol_make_odd`, `symbol_parse_odd`,
`wire_seal_odd`, `wire_open_odd` and `tx_block_odd`.

## Differences from the C

Each module's differences from the C it copies are listed in its header comment, and collected
here. Most are of five kinds:

- A loop of the C becomes one step per clock cycle.
- A name is changed, because the C's name is a keyword of SystemVerilog or is refused by a
  tool.
- A buffer that the C receives as an argument is a memory outside the module (rule 4) or an
  output register.
- A table or a check that the C makes when it starts is made at elaboration.
- A check or a branch that cannot happen in the RTL is left out.

**`gf256_pkg.sv`**

- `gf_inv` is a lookup in a 256-entry table. A function computes the table at elaboration with
  `gf256_init`'s loop. `GF_EXP` and `GF_LOG` are not kept.
- `gf_mul_add_row` is split into `gf_multiples` (the eight multiples of the coefficient) and
  `gf_mul_add_byte` (one byte).
- `rs_cauchy` computes an entry of `rs_init`'s matrix when it is needed.
- `gf_mul`, the multiplication by tables, is not copied.
- The loop variable `bit` is `bit_index`, because `bit` is a keyword.

**`chacha20_block.sv`**

- It runs one quarter round per cycle, counted by `i` and `quarter`.
- Adding the initial state back takes one cycle.
- `initial` is `initial_state`, because `initial` is a keyword.
- `block` is an output register. It is held until the next block is done and cleared by `wipe`.

**`poly1305.sv`**

- The caller hands over 16-byte blocks. This is the framing that `poly1305_update` does with
  `ctx->block`.
- Only the last block may be short. It is padded and absorbed when it arrives.
- It computes one 32 x 32 -> 64 product per cycle, in the C's order, and one carry line per
  cycle.
- `tag` is an output register cleared by `wipe`.
- The C's locals are cleared along with the context.

**`aead_chacha20poly1305.sv`**

- It works in place on a message memory outside the module. The associated data is in a second
  memory.
- Bytes past the two lengths are read as padding and never written.
- Lengths are 16 bits, so the `AEAD_MESSAGE_BYTES_MAX` check cannot fail.
- The module builds the 16-byte Poly1305 blocks.
- The two tags are compared all at once: `ct_equal`'s constant-time loop has no counterpart in
  hardware.
- `tag` is a register. It is 0 after an open.
- `ok` is valid from `done`. During an open it can rise before `done`, when the tags are found
  equal, so a caller reads it at `done` or after.
- The copies of the key and the received tag are cleared at the end.
- One ChaCha20 block serves as both the keystream and `block0`.

**`sha256.sv`**

- The message arrives as 32-bit words, of which only the last may be short.
- `W[t]` is computed in round `t`, and only the last 16 are kept.
- `bit_length` is formed where it is stored.
- `Sigma0`, `Sigma1`, `sigma0` and `sigma1` are `big_sigma0`, `big_sigma1`, `small_sigma0` and
  `small_sigma1`, because Verilator rejects names that differ only in case.
- `a` to `h`, which are locals on the stack in the C, are cleared with `W` after each block.

**`hkdf_sha256.sv`**

- The output is always 32 bytes, which is one Expand block.
- The input lengths are bounded: salt and info are at most `KDF_KEY_BYTES`, and ikm at most
  twice that. So an HMAC key longer than a block cannot occur.
- The inputs are copied at start, and the copies are cleared at the end.
- `inner_key` is formed word by word and not stored.
- `info` and the byte 0x01 reach the hash as one stream.
- `inner_digest` and `t1` are the digest register of the `sha256` instance.

**`rs_encode_add.sv`**

- `rs_init`'s check is made at elaboration, and its matrix is computed entry by entry.
- The caller clears the repairs. In the C, `rs_encode`'s `memset` does.
- Each step handles four bytes (a word) and takes two cycles.
- Bytes past `length` are not written.

**`rs_decode.sv`**

- It decodes in place, so `copy_source` copies nothing.
- `use` is `use_symbol`, because `use` is a keyword. `M` is `matrix`, because `M` is the
  parameter.
- The matrix is in registers, K rows of 2K bytes. It holds public coefficients and no data.
- `invert` uses `gf_mul_bitwise`.
- Each step handles a word: one cycle for the `memset` and three for `gf_mul_add_row`, because
  the symbol memory has one address.
- Bytes past `length` are not written.

**`wire_pack_header.sv`**

- It is combinational, and `out` is a signal of 32 bytes.

**`wire_unpack_header.sv`**

- It is combinational, and `packet` is a signal of the packet's first 32 bytes.
- `packet_bytes` is the parameter `PACKET_BYTES`.
- `header_run_id` and `header_counter` always hold the packet's bytes. The C leaves `header`
  untouched when it rejects a packet.

**`symbol_make.sv`**

- `payload_bytes` is the parameter `PAYLOAD_BYTES`.
- One pass writes a word of the symbol in each cycle. In the C, the header, the data and the
  padding are written one after the other.
- A word of the body that holds no data is not read. Bytes past `PAYLOAD_BYTES` are not written.
- The module keeps four bytes of the body in a register and clears it at the end. The body
  itself is the caller's to wipe, as in the C.
- `type` is `symbol_type`, because `type` is a keyword.

**`symbol_parse.sv`**

- It is combinational, and `symbol` is a signal of the symbol's first three bytes.
- `payload_bytes` is the parameter `PAYLOAD_BYTES`.
- There is no `body` output: the data starts at byte `SYMBOL_HEADER_BYTES` of the symbol.
- `symbol_type` and `length` always hold the symbol's bytes. The C leaves its outputs untouched
  when it returns false.
- `type` is `symbol_type`, because `type` is a keyword.

**`wire_seal.sv`**

- The packet is in three pieces: `header` and `tag` are output registers, and the symbol is
  encrypted in place, in its memory. In the C the packet is one buffer.
- `payload_bytes` is the parameter `PAYLOAD_BYTES`.
- The AEAD reads the associated data from `header`.

**`wire_open.sv`**

- The packet arrives in three pieces: `packet_header` and `packet_tag` are inputs, and the
  encrypted symbol is written to a memory through the module, where it is decrypted in place.
- The C writes zeros to `symbol` when a packet fails. Here the memory keeps the encrypted bytes
  but cannot be read: only this module reaches it, and its read port gives zeros unless the
  packet in the memory authenticated. So a caller sees what the C's caller sees.
- The read port also gives zeros before the first packet, while the module is busy, once a word
  of the next packet has been written, and for a word past the symbol.
- A word of a packet written while the module is busy is not stored.
- `packet_bytes` is the parameter `PACKET_BYTES`.
- The AEAD reads the associated data from a copy of `packet_header` taken at start.

**`tx_block.sv`**

- The three C functions are one module, chosen by `op`.
- The sources and the repairs are in two memories. In the C they are one array, `symbols[]`, and
  row `K + i` of the C is row `i` of the repair memory.
- The channel's `k`, `r` and `payload_bytes` are the parameters `K`, `R` and `PAYLOAD_BYTES`.
- A reset clears `sources_added` and `key_rows`.
- `tx_block_build` is not copied: only the tests call it.
- `type` is `symbol_type`, because `type` is a keyword.
