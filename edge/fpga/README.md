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

- **Verilator** is the one on `PATH`. If there is none, the Makefile falls back to a user-local
  Homebrew install in `~/homebrew/bin`. `VERILATOR=...` names another.
- **Verible** (`verible-verilog-format`) is found the same way, and `VERIBLE=...` names another. It checks the RTL (not the generated package) and the wrappers in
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
- `cycles: what = n` for each cycle count it measures,
- `seed: TEST_SEED=n` after each failed test and at the end.

The random inputs differ from run to run. Each run draws one seed, or takes `TEST_SEED` from the
environment; `make sim` and `make tests` draw one for the whole run, pass it to every testbench
and print it with the summary. To repeat a run's inputs, give its seed:
`make fpga-sim TEST_SEED=n`, or `TEST_SEED=n make -C edge/fpga sim-NAME` for one testbench.

`sim/tb_common.h` has what the testbenches share: the clock and reset, the random generator, the
byte conversions and the checks.

The Ethernet halves (`rtl/net`) copy no C: the kernel and the network card do their work for
`cdslink`. Their testbenches compare them with `sim/net_model.h`, which writes out the code
tables of IEEE 802.3 clause 36 as the standard prints them, the code groups a sender puts on the
fiber, the frame check sequence and the headers of a UDP datagram. `tb_net_pkg_check.cpp` first
checks those tables against what the standard says of the code as a whole, and `tb_udp_tx.cpp`
compares frames with ones made by the Python standard library. Two files of `sim/` are modules
for simulation only: `net_pkg_check.sv` gives the package's functions ports, and `net_loop.sv`
holds the sending half and the receiving half, which `tb_net_loop.cpp` joins by a fiber.

### A second check, against RTL by others

Some modules are also compared with an independent RTL core, written by others and published
under a permissive license. These cores are kept in `ref/` and are used only in simulation. The
test of such a module is named after the module, with `_ref` added. For example,
`make sim-sha256_ref` gives the same messages to `sha256.sv`, to the core secworks/sha256 and to
the C, and all three must give the same digest.

This check catches a mistake that a module copied from the C. [`ref/README.md`](ref/README.md)
explains how, lists the cores and their licenses, and explains why some modules have none.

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

Every module follows the same ten conventions, so that each reads like the C it copies and all of
them look the same from outside. Comments in the code refer to a convention by its number (for
example "convention 3"), so the numbers do not change.

Every file starts with a header comment with the same fields: what the module is for (Purpose),
how a caller uses it (Use), the C functions it copies, the section of the spec, its tests, its
timing, and what it does differently from the C. Below the ports, a comment headed "How the
module works" describes the steps in plain words before the code that takes them.

1. **One clock and one reset.** Each module has one clock, `clk`, and one reset, `rst`. The
   reset is synchronous and active high. All state is in `always_ff @(posedge clk)`, and all
   combinational logic is in `always_comb` or `assign`. The one exception is `net/pcs_rx.sv`,
   which also has the clock recovered from the fiber, `rec_clk`, and holds the design's only
   clock crossing.

2. **Starting an operation and waiting for it.**
   - `start` is a one-cycle pulse. It is ignored while `busy` is high.
   - `busy` is high from the cycle after `start` until the operation ends.
   - `done` is a one-cycle pulse on the last cycle of the operation.
   - The outputs are valid from `done` until the next `start`, or until a `wipe` (convention 8).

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
   rounds (several passes of a loop in one cycle), and 32-bit datapaths. The exception is the
   Ethernet halves (`rtl/net`), which carry two bytes a cycle: that is gigabit Ethernet's rate at
   62.5 MHz.

8. **Wiping.** Where the C calls `secure_zero`, the RTL clears the matching register. Where the
   C tells its caller to wipe an output, the module has a `wipe` input: a one-cycle pulse on it
   clears that output. A reset clears every register that holds a key or a value computed from
   one. It does not clear the words of a memory (`prim/ram.sv`): the module that owns a memory of
   secrets must clear it after a reset, or let nothing read it until it is written again, as
   `wire_open.sv` does. The diodes' top levels (Phase 3) clear the memories of secrets after a
   reset.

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

Two kinds of file are exempt from convention 10, both through one Verilator configuration file that
the Makefile writes in `sim/obj/`:

- **The generated package.** It holds every constant and each module uses only a few, so
  Verilator's unused-parameter warning is turned off for `cds_edge_pkg.sv` alone.
- **The cores by others in `ref/`.** They are used only in simulation and are not linted. The
  wrappers written here around them are.

## From the C to the RTL

The table lists the modules written so far. For each it gives the C functions the module copies
and the testbench that compares the two. The C files of the primitives, `kdf.c` among them, are
in `core/primitives/src`; the C model of the links is in `edge/tests`; the other C files are in
`edge/src`.

| Module | C functions it copies | Testbench |
| --- | --- | --- |
| `prim/gf256_pkg.sv` | `gf256.c`: `gf256_init`, `gf_mul_bitwise`, `gf_mul_add_row`, `gf_inv`; `rs.c`: the Cauchy entry of `rs_init` | through `tb_gf256_mul.cpp`, `tb_rs_encode_add.cpp`, `tb_rs_decode.cpp` |
| `prim/gf256_mul.sv` | `gf256.c`: `gf_mul_bitwise` (through `gf256_pkg`) | `tb_gf256_mul.cpp` |
| `prim/ram.sv` | none: the memory that holds what the C keeps in arrays | `tb_ram.cpp` |
| `prim/chacha20_block.sv` | `chacha20.c`: `chacha20_block` | `tb_chacha20_block.cpp` |
| `prim/poly1305.sv` | `poly1305.c`: `poly1305_init`, `absorb`, `poly1305_update`, `poly1305_final` | `tb_poly1305.cpp` |
| `prim/aead_chacha20poly1305.sv` | `chacha20poly1305.c`: `compute_tag`, `chacha20poly1305_seal`, `chacha20poly1305_open`; `chacha20.c`: `chacha20_xor` | `tb_aead_chacha20poly1305.cpp` |
| `prim/sha256.sv` | `sha256.c`: `compress`, `sha256_init`, `sha256_update`, `sha256_final` | `tb_sha256.cpp` |
| `prim/hkdf_sha256.sv` | `hmac_sha256.c`: `hmac_sha256_init`, `hmac_sha256_update`, `hmac_sha256_final`; `hkdf_sha256.c`: `hkdf_sha256` | `tb_hkdf_sha256.cpp` |
| `prim/rs_encode_add.sv` | `rs.c`: `rs_init`, `rs_encode_add`; `gf256.c`: `gf_mul_add_row` | `tb_rs_encode_add.cpp` |
| `prim/rs_decode.sv` | `rs.c`: `rs_init`, `rs_decode`, `invert`, `copy_source`; `gf256.c`: `gf_mul_add_row`, `gf_inv` | `tb_rs_decode.cpp` |
| `wire/wire_pack_header.sv` | `wire.c`: `wire_pack_header` | `tb_wire_pack_header.cpp` |
| `wire/wire_unpack_header.sv` | `wire.c`: `wire_unpack_header` | `tb_wire_unpack_header.cpp` |
| `wire/symbol_make.sv` | `wire.c`: `symbol_make` | `tb_symbol_make.cpp` |
| `wire/symbol_parse.sv` | `wire.c`: `symbol_parse` | `tb_symbol_parse.cpp` |
| `wire/wire_seal.sv` | `wire.c`: `wire_seal`; `kdf.c`: `nonce_from_counter` | `tb_wire_seal.cpp` |
| `wire/wire_open.sv` | `wire.c`: `wire_open`; `kdf.c`: `nonce_from_counter` | `tb_wire_open.cpp` |
| `tx/tx_block.sv` | `block.c`: `tx_block_begin`, `tx_block_set_source`, `tx_block_add_source` | `tb_tx_block.cpp` |
| `rx/rx_window.sv` | `block.c`: `rx_window_reset`, `rx_window_close`, `rx_window_insert`, `rx_window_mark_k0`, `rx_window_next`, `deliver`, `claim_slot`, `advance`, `slot_holds` | `tb_rx_window.cpp` |
| `rx/kf_reasm.sv` | `keyframe.c`: `kf_parse`, `kf_reasm_clear`, `kf_reasm_feed`, `kf_reasm_drop`, `kf_reasm_forget_done`, `kf_reasm_prune`, `find_slot`, `take_slot` | `tb_kf_reasm.cpp` |
| `mbox/app_fifo.sv` | `stream.c`: `stream_init`, `stream_write`, `stream_take`, `stream_count` | `tb_app_fifo.cpp` |
| `mbox/fixed_rate_link.sv` | the C model of the links, `edge/tests/engine_io_links.c`: `rx_slot`, `engine_io_put_era_key`, `engine_io_take_key_object`, `engine_io_links_hand_object`; `ring.h`: `ring_put`, `ring_take` | `tb_fixed_rate_link.cpp`, with `sim/link_model.c` |
| `mbox/snapshot_link.sv` | the C model of the links, `edge/tests/engine_io_links.c`: `tx_slot`, `snapshot_pieces`, `deliver_snapshot`, `engine_io_publish_snapshot`; `ring.h`: `snapshot_box_write`, `snapshot_box_read` | `tb_snapshot_link.cpp`, with `sim/link_model.c` |
| `net/net_pkg.sv` | none: the 8B/10B code and the frame check sequence, as functions | `tb_net_pkg_check.cpp`, through `sim/net_pkg_check.sv` |
| `net/udp_tx.sv` | none: the `send()` of `sender_thread.c`, whose headers the kernel writes | `tb_udp_tx.cpp` |
| `net/mac_tx.sv` | none | `tb_mac_tx.cpp` |
| `net/pcs_tx.sv` | none | `tb_pcs_tx.cpp` |
| `net/pcs_rx.sv` | none | `tb_pcs_rx.cpp` |
| `net/mac_rx.sv` | none | `tb_mac_rx.cpp` |
| `net/udp_rx.sv` | none: the `recv()` of `receiver_thread.c`, whose headers the kernel checks | `tb_udp_rx.cpp` |
| `net/rx_queue.sv` | none: the kernel's socket buffer | `tb_rx_queue.cpp` |
| the seven modules of `net/` together | none | `tb_net_loop.cpp`, through `sim/net_loop.sv` |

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
the channel the other end sends. `rx_window.sv` is built at the sizes of the channel this end
receives, and as `rx_window_tx` at those of the other channel. `kf_reasm.sv` is built and tested
in the same two ways, as `kf_reasm` and `kf_reasm_tx`.

`app_fifo.sv` is built at the C's length, `STREAM_BYTES`, and as `app_fifo_small` at 16 bytes,
where it is full, empty or at its end in most cycles. The C's stream has one length, so the
testbench compares the small build with a copy of the C functions at 16 bytes.

`fixed_rate_link.sv` is built once for each link that carries messages. `fixed_rate_link` is the
era-key link, from the engine to the receive diode: a message of 56 bytes, 16 in the sending
queue and 4 in the receiving queue. `fixed_rate_link_objects` is the key-object link, from the
receive diode to the engine: a message of 2,379 bytes, 8 in the sending queue and 4 in the
receiving queue. Both are compared with the C model of the links, which `sim/link_model.c` sets
up and gives each message to as bytes.

`snapshot_link.sv` has one build, at the C's sizes: a snapshot of up to 35,172 bytes in pieces
of 4,096. It is compared with the same C model, which `sim/link_model.c` gives each snapshot
to as bytes.

The modules of `rtl/net` that depend on the packet's length are built at both channels' lengths.
`udp_tx.sv` is built at the length this end sends and as `udp_tx_rx` at the other; `udp_rx.sv`
at the length this end receives and as `udp_rx_tx` at the other. `udp_tx_odd` and `udp_rx_odd`
have a packet of 255 bytes, whose last pair of bytes is half full. `rx_queue.sv` is built with 5
places for this end's packets, so that it is full or empty much of the time, and as `rx_queue_tx`
with 64 places for the other channel's. `net_loop` joins the two halves with 256-byte packets and
`net_loop_rx` with 1,024-byte packets.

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
- A buffer that the C receives as an argument is a memory outside the module (convention 4) or an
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

**`rx_window.sv`**

- The C's functions are one module, chosen by `op`: reset, close, insert, mark_k0 and next. A
  sixth operation, wipe, writes zeros over the delivered sources, as `receiver.c` does with
  `secure_zero(window.delivered)`.
- The window's fields are registers. `slots[].symbols` and `delivered[]` are two memories outside
  the module. The row to insert is read through a port, meant for `wire_open.sv`'s gated read
  port.
- The channel's `k`, `m` and `payload_bytes` are the parameters `K`, `R` (`m` is `K + R`) and
  `PAYLOAD_BYTES`.
- `block % WINDOW_BLOCKS` is worked out a byte at a time, eight cycles for a block number. The
  slot of `next_block` is kept in a register, `next_slot`, and stepped when `next_block` is.
- `secure_zero` of a slot clears its registers and writes zeros over its rows. Claiming a slot
  that is not in use writes nothing: it was wiped when it was released. A hardware reset clears
  the registers and no memory, so a reset operation must follow it.
- `deliver` rebuilds missing sources in place, in the slot, and then copies the `K` sources to
  the delivered memory. Row `j` of that memory is the C's `out[j]`.
- `lost_blocks` is a pulse, `lost_block`, once for each block lost. The caller counts.
- The three theorems of `formal/CdsLink/Window.lean` are assertions under their names. One
  register, `drain_first`, exists only for the assertion `drain_first_head_delivered`.

**`kf_reasm.sv`**

- The C's functions are one module, chosen by `op`: clear, feed, drop, forget_done and prune. A
  sixth operation, wipe, writes zeros over the object, as `receiver.c` does with
  `secure_zero(receiver->object)`.
- The reassembler's fields are registers. `slots[].bytes` and the caller's `object` are two
  memories outside the module.
- The key frame is read through a port, as bytes `SYMBOL_HEADER_BYTES` onward of the symbol that
  holds it. The C is given a pointer to that byte, `body`.
- `fps` is the parameter `FPS`.
- `find_slot` and `take_slot` look at one slot each cycle.
- A `memcpy` is a loop of steps of up to four bytes. A step ends at a word's end in the source or
  in the destination, whichever comes first.
- `secure_zero` of a slot clears its registers and writes zeros over its bytes. A hardware reset
  clears the registers and no memory, so a clear operation must follow it.
- `kf_parse`'s `slice` and `slen` are not outputs. `kind` and `num` are registers, written where
  the C writes `*kind` and `*num`.

**`app_fifo.sv`**

- A byte at a time on each side. Each byte stored is a `stream_write` of one byte, and each byte
  taken a `stream_take` of one. To take the C's `stream_take(max)`, a caller samples `count` and
  takes that many bytes, or `max` if fewer.
- `stream_init` is the reset. It clears the two counters and not the memory: no byte is taken
  that was not written since.
- `write_ready` is worked out from the counts of the cycle before, and `take_valid` comes one
  cycle after the memory holds the byte. In the C each side may likewise read an old value of
  the other's counter.
- The C's `STREAM_BYTES` is the parameter `BYTES`: the two diodes' FIFOs need not be the same
  length.

**`fixed_rate_link.sv`**

- It copies the C model of the links, not the mailboxes of `ring.h` that `cdslink` uses. The
  model's diode side is a ring, and the module's sending and receiving queues behave as the
  model's do.
- One module serves both links. The message length and the two queue lengths are parameters.
- A message is `MESSAGE_BYTES` bytes. The C's messages are the structures `era_key_t` and
  `key_object_t`; the modules that put and take a message lay it out.
- The queues are rings in two memories. The C model's queues in the engine are arrays that it
  shifts down. The receiving queue's memory has one message more than the queue holds, so the
  message on the link always has a place to land.
- A put, a take and a slot each take cycles, where the model's happen at one instant. They are
  handled in the order they arrive, a slot first when two arrive in one cycle, and the result is
  the model's for that order. A slot that arrives during a put waits for it. A take that arrives
  after a slot boundary waits until what the slot carried has arrived.
- The sending side's signals do not depend on the receiving side. The testbench runs the same
  puts and slots with three different takers and compares every signal of the sending side.
- What crosses in a slot is on the `wire` outputs: the words of the oldest message, or as many
  words of zeros.
- The place a message leaves is written with zeros: after it crosses, after it is taken, and when
  it is dropped at the full receiving queue. A reset clears the counts and no memory.
- `engine_io_take_key_object` also dates the object. The module does not: the firmware does,
  with the receive diode's slot count.
- The lengths of the two sending queues are not in `constants.h`. They are `LINKS_QUEUE_MAX` of
  `edge/tests/engine_io_links.h` and `OBJECT_RING_SLOTS` of `peer.h`; `gen_pkg.c` states them,
  and the testbench checks them against those headers.

**`snapshot_link.sv`**

- It copies the C model of the links, as `fixed_rate_link.sv` does, with the snapshot box of
  `ring.h` that is the diode's side of the link in the model.
- A snapshot is bytes, `publish_bytes` of them. The C's is the structure `era_snapshot_t`; the
  modules that publish and take a snapshot lay it out. The length is the count that the C's
  `snapshot_pieces` makes: the era, the two keys, and each key frame with its length.
- Each side has a memory of two snapshots and swaps the two places where the C copies. On the
  engine's side they are the snapshot waiting and the one crossing; on the diode's side the
  one arriving and the latest. The C's snapshot box has three buffers, so that its reader and
  its writer never wait; here a take waits for a piece that is on its way, and a delivery
  waits for a take in progress.
- A publish, a take and a slot each take cycles, where the model's happen at one instant. They
  are handled in the order they arrive, a slot first when two arrive in one cycle, and the
  result is the model's for that order. A slot that arrives during a publish waits for it.
- Slots must be far enough apart for a publish in progress, the slot's piece, a take in
  progress and the wipe of the snapshot replaced to finish: at the C's sizes fewer than 47,000
  cycles. The module asserts it.
- The engine's side's signals do not depend on the diode's side. The testbench runs the same
  publishes and slots with three different takers and compares every signal of the engine's
  side.
- What crosses in a slot is on the `wire` outputs: `PIECE_BYTES / 4` words of the snapshot, or
  of zeros. In the model a snapshot arrives whole in the slot of its last piece.
- A snapshot that has crossed is written with zeros on the engine's side, and the one the
  latest replaces on the diode's side. A publish that replaces a longer snapshot writes zeros
  over the rest of it. A reset clears the counts and no memory.
- The counter limit and the status values that the model's `tx_slot` also handles are not
  here: they are `tx_regs.sv`'s. `engine_io_links_tx_start` is not copied.

**The Ethernet halves (`rtl/net`)**

- They copy no C. `cdslink` calls `send()` and `recv()`, and the kernel and the network card do
  the rest. Here the transmit diode holds `udp_tx.sv`, `mac_tx.sv` and `pcs_tx.sv`, and the
  receive diode `pcs_rx.sv`, `mac_rx.sv`, `udp_rx.sv` and `rx_queue.sv`. The two halves share the
  functions of `net_pkg.sv` and no signal.
- Two bytes a cycle. The clock is 62.5 MHz and gigabit Ethernet carries 125 million bytes a
  second, so every stream between these modules carries two bytes in a cycle, the earlier in
  the low bits, and a frame of an odd number of bytes ends with a cycle of one.
- The 8B/10B code is in the RTL (`net_pkg.sv`), not in the transceiver, so the simulation covers
  it and the modules do not depend on one vendor's transceiver. A transceiver half gives or
  takes twenty bits a cycle, the first on the fiber in bit 0, and does no coding or alignment
  of its own. `pcs_rx.sv` finds where code groups begin.
- The least Ethernet allows. No autonegotiation: the line is idle or carries a frame, and the
  next hop must have autonegotiation off. No pause frames, no ARP, no padding (a packet's frame
  is always longer than the shortest frame), no VLAN tags.
- The headers are constants. The addresses and ports are parameters of `udp_tx.sv` and
  `udp_rx.sv`; the defaults are from the ranges kept for examples. The IPv4 header's checksum is
  worked out at elaboration.
- The UDP checksum that `udp_tx.sv` sends is 0, which means "none". For `cdslink`, the kernel computes one.
  `udp_rx.sv` checks a checksum that is not 0, as the kernel does, so it accepts `cdslink`'s
  packets and another FPGA's.
- `udp_rx.sv` passes on only datagrams of the channel's packet length. The kernel delivers a
  datagram of any length and `receiver.c` refuses the wrong ones (`WIRE_WRONG_SIZE`); here they
  are discarded before the queue and `wrong_size` pulses, so that the receiver can still count
  them.
- `udp_rx.sv` takes no fragments, no IPv4 options and no broadcasts; the kernel would. The
  sender's addresses and port are not checked, as the C's socket does not check them.
- `rx_queue.sv` holds a number of packets, 64 by default, where the kernel's buffer holds a
  number of bytes. A packet that finds it full is dropped whole and `dropped` pulses.
- A packet is written to the queue while its frame arrives and kept or discarded at the frame's
  end, when the check sequence and the checksums are known.
- `pcs_rx.sv` holds the one clock crossing: a queue of 16 steps of a frame, written on the
  recovered clock and read on the receive diode's, with its two counters crossing as Gray codes
  through two flip-flops each. Idle is not put in it, so the two clocks may differ a little.
