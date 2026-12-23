# FPGA plan for the cds_link edge link

Revised December 22, 2026

## Summary

This plan builds one end of the edge link on an FPGA. The link already has two software implementations, the C program `cdslink` and a Python reference, and the FPGA must exchange packets with both.

The FPGA end has three parts:

- **The transmit diode** (hand-written RTL) turns application bytes into packets and sends them. It has a network transmitter and no receiver, so nothing from the network can reach it.
- **The receive diode** (hand-written RTL) receives packets and turns them back into application bytes. It has a network receiver and no transmitter, so it cannot send anything to the network.
- **The engine** (firmware on a CPU inside the FPGA) is the existing C code, compiled without changes. It makes each era's new keys, using X25519 and ML-KEM-768, and stores the counters that must survive a restart.

The two diodes share no logic and no signal, down to the network port: each has its own half of an Ethernet MAC and its own optical fibre. Only the engine connects to both, through one-way links that send at a fixed rate. It must connect to both because the reply to a key from the peer has to go out in the other direction.

`cdslink` already has the same three parts, as threads that pass messages through mailboxes (PROTOCOL-edge.md section 6). On the FPGA, each RTL module copies one C function, and the mailboxes become the one-way links.

The plan has four goals:

| Goal | How the plan meets it |
| --- | --- |
| Sending and receiving are isolated | The two diodes are separate RTL designs with one-way network hardware. A build check fails if any signal joins them, and proofs limit what the engine can pass between them |
| The RTL is readable first, and optimized later | Each RTL module copies one C function, uses the C's names, and does one operation at a time. That is fast enough: a forward packet needs about 118 µs of work, and one is due every 500 µs. The exception is a flood of forged or replayed packets, which the receive diode reports (decisions 18 and 20) |
| The RTL is easy to update when the C changes | Constants are generated from the C headers. A manifest records which C code each module copies, and reports the modules whose C has changed. Testbenches run the current C beside the RTL and compare the results |
| The FPGA is compatible with the C and the Python | Tested at six levels, from test vectors written by the Python up to the board running against `cdslink` and the Python on a real network |

Tests cover only the inputs they try, so the plan also proves properties of the RTL for every input. These are the properties that `formal/` already proves in Lean about models of the protocol, such as "the receiver never delivers a block twice". The two parts that are new to the protocol, the fixed-rate links and the counter store, each get a new Lean model.

Nineteen of the twenty decisions are taken, including the board (an AMD ZCU106), the two diodes and their clocks. One is proposed: the formal tools (decision 8). Eight questions are open ([Decisions](#decisions)).

---

## Contents

- **[Plan and scope](#plan-and-scope)**
  - [Phases](#phases)
    - [Phase 0, step by step](#phase-0-step-by-step)
  - [Terms](#terms)
  - [Scope](#scope)
- **[Design](#design)**
  - [Architecture](#architecture)
    - [The network ports](#the-network-ports)
    - [The application ports](#the-application-ports)
    - [The links to the engine](#the-links-to-the-engine)
    - [What passes from one direction to the other](#what-passes-from-one-direction-to-the-other)
  - [Design rules](#design-rules)
    - [Sending and receiving are isolated](#sending-and-receiving-are-isolated)
    - [The RTL is readable first, and optimized later](#the-rtl-is-readable-first-and-optimized-later)
    - [The RTL is easy to update when the C changes](#the-rtl-is-easy-to-update-when-the-c-changes)
    - [The FPGA is compatible with the C and the Python](#the-fpga-is-compatible-with-the-c-and-the-python)
  - [The interface between firmware and datapath](#the-interface-between-firmware-and-datapath)
    - [The registers](#the-registers)
    - [The fixed-rate links](#the-fixed-rate-links)
  - [Where the FPGA differs from the C, on purpose](#where-the-fpga-differs-from-the-c-on-purpose)
  - [Sizing](#sizing)
    - [Memory](#memory)
    - [Time per packet](#time-per-packet)
    - [Time per era, in the engine](#time-per-era-in-the-engine)
- **[Testing and proof](#testing-and-proof)**
  - [Verification](#verification)
  - [Formal verification](#formal-verification)
    - [How an RTL proof corresponds to a Lean proof](#how-an-rtl-proof-corresponds-to-a-lean-proof)
    - [What is proved on the RTL](#what-is-proved-on-the-rtl)
    - [New Lean models](#new-lean-models)
    - [Tying the Lean, the C and the RTL together](#tying-the-lean-the-c-and-the-rtl-together)
    - [What is not proved](#what-is-not-proved)
- **[Decisions and risks](#decisions-and-risks)**
  - [Decisions](#decisions)
    - [Reasons](#reasons)
    - [Open questions](#open-questions)
  - [Risks](#risks)
- **[Reference](#reference)**
  - [Where each part of the C goes](#where-each-part-of-the-c-goes)
  - [Layout in the repository](#layout-in-the-repository)
---

## Plan and scope

### Phases

| Phase | Work | Complete when | Status |
| --- | --- | --- | --- |
| **0. Prepare the C** | Changes to the C, the spec and the Lean models that change no packet ([steps below](#phase-0-step-by-step)) | All existing tests pass and no packet has changed | Done: all 8 steps |
| **1. Primitives** | ChaCha20, Poly1305, the AEAD, GF(2^8), Reed-Solomon encode and decode, SHA-256, HKDF. A check in Vivado of the transceiver clocks (decision 19) | Level 1 passes. Cycle counts are measured and this plan's estimates updated. The clocks are confirmed or decision 19 changed | Done. Every module passes level 1 (`make fpga-sim`), and the estimates below are updated. In Vivado 2026.1 for the ZCU106's part (`edge/fpga/board/zcu106/`), each primitive placed and routed on its own meets the 62.5 MHz clock, the slowest (Poly1305) with room for 120 MHz, and the clock check confirms decision 19 |
| **2. Wire, blocks, key frames, Ethernet** | Header and symbol, seal and open, the transmit block, the reorder window, key-frame reassembly, the fixed-rate links, the application FIFOs, the two Ethernet halves, the receive queue | Level 2 passes | In progress. Written, and equal to the C in their testbenches at both channels' sizes: the header (`wire_pack_header`, `wire_unpack_header`), the symbol (`symbol_make`, `symbol_parse`), seal and open (`wire_seal`, `wire_open`, which also reproduce and open the Python's packet), and the transmit block (`tx_block`). The rest is not started |
| **3. The two diodes** | `tick_timer`, `sender`, `receiver`, `rx_era_keys`, `rx_stall`, `rx_flood`, `rx_trial`, the two register blocks, and the top-level modules `tx_diode` and `rx_diode` | Level 3 passes in all three pairings, and the isolation check passes | Not started |
| **4. Formal proofs** | The assertions of Phases 1 to 3, proved with SymbiYosys. The two-copy proofs. `Store.lean`. The checks that tie the RTL to the Lean | Level 4 passes: every property is proved for a run of any length (or the README states the bound reached), each old rule gives its counterexample, and `make proofs` passes with the new files | Not started |
| **5. Engine firmware** | The unchanged C, bare-metal on one Arm core, with the default crypto backend. `engine_io` over registers. The random source, the timer and the FRAM. Key provisioning, with the two PSK shares stored apart. Firmware in read-only memory. Then a simulation of the whole peer | Level 5 passes on the target, and each era's snapshot is published within half its deadline | Not started |
| **6. Board** | The transceiver halves and their fibres, fencing the two diodes on the chip, the application ports and their UART halves, the alarm pins, bring-up | Level 6 passes for both roles at the default rates | Not started |
| **7. Later** | See below | Each item gets its own plan | Not started |

- **Order.** Phases 1, 2, 3 and 5 can run in parallel once Phase 0 is complete. Phase 4 can start on a module as soon as it passes level 2.
- **Verification levels** are defined under [Verification](#verification). Phase `n` is complete when level `n` passes.
- **Phase 7** holds what the first build leaves out:
  - the boundary controls of PROTOCOL-edge.md 5.6
  - a faster ChaCha20 and Poly1305, so that the receive diode can turn unwanted packets away as fast as the fibre delivers them (decision 18); then wider datapaths for faster forward channels, each checked to be equivalent to its readable module
  - secure boot, key storage, a locked JTAG port, and limits on what the engine's CPU can reach (decision 1)
  - assessment of the random source, which must come before the first real key (decision 17)

#### Phase 0, step by step

Phase 0 changes the C, the spec and the Lean models, and no packet. The steps are numbered in the order they are done, as in the commit messages.

| # | Step | Status |
| --- | --- | --- |
| 1 | **Tag a starting commit**, `fpga-phase0-base`. The sync manifest records file hashes at this tag. `edge/tests/test_golden.c` records a digest of every packet two simulated ends send in a fixed run, and fails if a later change alters any packet | Done |
| 2 | **Name the HKDF labels in `kdf.h`.** They were string literals inside `kdf.c`, where `gen_pkg.c` could not use them | Done |
| 3 | **Separate reading key files from parsing them.** `session_file.c` now does all the file access, and `session.c` only parses. The firmware has no file system | Done |
| 4 | **Estimate the engine's time per era on an Arm core** ([Time per era](#time-per-era-in-the-engine)). The estimate fits the enclave end, and the FPGA part was chosen on that basis (decision 1). It must still be measured on a real Cortex-A53, such as a Raspberry Pi 3 or the board itself, before Phase 5 builds the external end | Done (estimate) |
| 5 | **Split `sender.c` and `receiver.c`.** They now hold only the per-packet code, with no operating-system code, and that is what each diode copies. `sender_thread.c` and `receiver_thread.c` hold the sockets, threads, clock and printing. The receive path hands its delivered bytes and its alarms to three functions that `receiver_thread.c` implements with standard output and standard error | Done |
| 6 | **Add `engine_io.h`**, with a threads implementation (`engine_io_threads.c`). Its eight functions are in two groups, one per diode, and each is one register or port of the register map. `peer_step` and the functions it calls now reach the transmit and receive code only through them. The counter limit can only be raised by one reserve at a time, as decision 14 requires. Start-up (`peer_start`) still sets up the two sides directly | Done |
| 7 | **Specify and model the fixed-rate links.** Add the rules to PROTOCOL-edge.md 6.3. Write the Lean model `formal/CdsLink/Links.lean`. Then write the C model that the link simulator uses behind `engine_io.h`, which also dates key objects by slot count as the FPGA does. The simulator can then run with the mailboxes (as `cdslink` does, and as `test_golden` does) or with the model. Finally, choose the queue lengths by running the hold-up scenario on the model. Done: the model is `edge/tests/engine_io_links.c`, `make threats-links` runs the simulated threat scenarios on it with the same verdicts as on the mailboxes, and the queues hold 4 key objects and 4 era keys | Done |
| 8 | **Write `gen_pkg.c` and `SPEC/REGISTERS-edge.md`.** `make fpga-pkg` prints the package `cds_edge_pkg.sv` for one end at one pair of rates (the committed copy is the enclave end at the preset rates), and `make fpga-pkg-check` fails if the committed copy differs from a fresh one. The constants of the links (the slot, the snapshot piece, the two queue lengths) and the flood alarm's factor are now in `constants.h` section 9, so the model and the package take them from one place. The register map lists each register with the `engine_io.h` function it implements, and what the firmware must do | Done |

Phase 0 is complete when:

- `make short-tests`, `make tsan`, `make asan`, `make threats`, `make interop` and `make proofs` all pass, and `make proofs` includes `Links.lean`. No existing test of `cdslink` has been rewritten.
- No packet has changed: `make vectors` regenerates the vectors with no difference, and `test_golden` passes.

### Terms

PROTOCOL-edge.md defines the protocol's terms. These are the ones needed to read this plan:

- **RTL**: the hardware description of the FPGA's logic, written here in SystemVerilog.
- **Firmware**: the program on the CPU inside the FPGA.
- **Enclave end**, **external end**: the two ends of the link. The enclave end is inside the protected network. It receives the forward channel (1,024-byte packets, 2,000 a second by default) and sends the backward channel (256-byte packets, 500 a second).
- **Transmit diode**, **receive diode**: the two RTL designs of one end. The first can only send to the network, and the second can only receive from it.
- **Engine**: the part of one end that runs the key exchange.
- **Era**: about a second of packets. The data keys change every era.
- **`K0`**, **era key**: `K0` seals the packets that carry key material, for a whole run. An era key seals the data packets of one era.
- **`EK`**, **`CT`**: the two messages of the key exchange that produces the next era key.
- **Snapshot**: what the engine gives the transmit diode for each era: the era's keys and the key material to send.
- **Key object**: an `EK` or `CT` that the receive diode has assembled from the peer's packets and passes to the engine.
- **Slot**: one 1 ms step of a fixed-rate link.
- **Two-copy proof**: a proof that one input cannot affect an output. The checker runs two copies of a module whose inputs differ in that one input only, and proves the outputs are equal.

### Scope

The FPGA is one end of the edge link, protocol version 9, in quantum-safe mode. Its role (enclave or external) and both packet rates are fixed when it is built.

The enclave end is built first, because it is the trusted hardware sender that the proofs in `formal/` assume (assumption A1, in `Exfil.lean`). Through Phase 6 that trust is claimed for the RTL only: the first board is an evaluation board, and what its CPU, JTAG port and other connectors can do is not limited until Phase 7 (decision 1). The same design can later be built as the external end.

|  | What | Why |
| --- | --- | --- |
| Included | `edge/`: the wire format, blocks, key frames, sender, receiver, era engine and persisted counters | This is the edge link |
| Included | From `core/`: `exchange`, `schedule`, `session`; ChaCha20-Poly1305, Reed-Solomon over GF(2^8), SHA-256, HMAC, HKDF, the `kdf_` derivations, X25519, ML-KEM-768, Keccak | The edge link calls these |
| Excluded | `guard/`, and what only the guard uses: AES-256-GCM, ML-KEM-1024, the `kdf10_` derivations | The guard is a separate design |
| Excluded | Classical mode | It is deprecated, and switched off in both the C and the Python |
| Excluded | The boundary controls of PROTOCOL-edge.md 5.6: the single exit, the re-timing gate and the outer tag | The spec postpones them. Phase 7 leaves room for them at the transmit diode's fibre |
| Excluded | Gateways that let many agents share one link | The C does not build them either |
| Simulation only | Keys from a passphrase (`--secret`), and `--insecure-k0-data` | `link_sim.h` and the single-peer tests need them. The board build leaves them out and is tested with key files |

---

## Design

### Architecture

![Two data diodes in RTL, joined only by the engine](FPGA-PLAN-edge-architecture.svg)

The transmit diode takes application bytes and sends one packet on every tick. The receive diode takes packets from the network and delivers application bytes. The engine makes each era's keys, and never handles application bytes or packets.

Each diode is a complete design: its own top-level module, cipher, memories, registers and network port. Nothing in a diode's RTL assumes that the other diode is on the same chip.

#### The network ports

A vendor Ethernet MAC handles both directions in one block, so the plan writes its own halves instead:

| | Transmit diode | Receive diode |
| --- | --- | --- |
| RTL | `udp_tx`, `mac_tx`, `pcs_tx` | `pcs_rx`, `mac_rx`, `udp_rx`, `rx_queue` |
| Transceiver | The transmitter of one channel; its receiver is powered down and unconnected | The receiver of another channel; its transmitter is powered down and unconnected |
| Fibre | One strand out, from the first SFP+ cage | One strand in, at the second SFP+ cage, whose laser is off |

- **The medium is gigabit Ethernet over fibre** (1000BASE-X). A fibre strand carries light one way. Gigabit Ethernet over copper uses every wire pair in both directions at once, so it cannot be split.
- **To the next hop, the two strands look like an ordinary fibre pair.** The next hop must have autonegotiation off, because neither diode can answer it.
- **Neither diode speaks any other protocol**: no ARP, no pause frames, no ICMP. Addresses are fixed at build time (decision 7).

#### The application ports

Each diode has one port to the enclave's application, and the two ports share no signal (decision 3):

| | Transmit diode | Receive diode |
| --- | --- | --- |
| Direction | Bytes in, from the application | Bytes out, to the application |
| Signals | A byte and `valid` from the application; `ready` from the diode | A byte and `valid` from the diode; `ready` from the application. An overflow flag from the diode, and a signal from the application to clear it |
| When the FIFO is full | `ready` stays low and the application waits, as the C's feeder thread waits for room | The diode discards the bytes that do not fit and sets the flag (decision 6) |
| Transport for bring-up | A UART receiver, with `ready` on its flow-control line | A UART transmitter |

- **The application can do nothing else to a diode.** A port has no reset, no pause and no register. This is the hardware's side of assumption A1: software in the enclave reaches the hardware only through the bytes it writes.
- **A delivery takes the same time whether its bytes are stored or discarded.** Otherwise the application's reading would change when the next packets are handled. (`stream_write`, which the output FIFO copies, stores only what fits, so a step-for-step copy would finish sooner when the FIFO is full.)
- **The transport comes in two one-way halves**, one attached to each diode, because a single block serving both directions would join the diodes. For bring-up it is a UART: its receiver feeds the transmit diode, and its transmitter drains the receive diode. Phase 6 decides which board pins carry the overflow flag and its clear. The transport for real use is an open question.
- **A UART is slower than the forward channel.** At 921,600 baud it carries about 92 kB a second, while the forward channel carries up to 1.33 MB of application bytes a second (the backward channel up to 51 kB). The board tests therefore limit the data they offer.

#### The links to the engine

Four fixed-rate links connect the engine to the diodes, shown as the four arrows at the engine in the figure:

| Link | From | To | Carries |
| --- | --- | --- | --- |
| Snapshot | Engine | Transmit diode | Each era's keys and the key material to send |
| Counter | Transmit diode | Engine | The transmit diode's current packet counter and era |
| Era keys | Engine | Receive diode | The keys that open the peer's packets |
| Key objects | Receive diode | Engine | Each `EK` or `CT` received from the peer |

#### What passes from one direction to the other

Nothing passes directly between the diodes. Two things pass through the engine:

- **The key exchange.** The peer's newest `EK` arrives through the receive diode, and the engine's reply goes out in a later snapshot, as PROTOCOL-edge.md 6.2 requires. The engine can change only what a snapshot holds (keys and key material), not when a packet leaves, its length or its headers. It can leave ticks without a packet only when the counter reaches its limit, which can start at most once in every 2^22 counters (decision 14).
- **The date of a key object.** The engine must know when each key object arrived, counted in transmit packets. In `cdslink` the receive thread reads the transmit counter. On the FPGA the receive diode stamps each key object with its own slot count and also reports its current slot count. The engine takes the difference as the object's age, and counts that age back from the transmit counter (decision 15).

The diodes also share the board's reset and power. Each has its own clock; the two may come from one oscillator or two (decision 19). The application is connected to both diodes, through a separate port on each, but it cannot use the receive diode to reach the engine: the receive diode handles packets at the same pace whether or not the application reads.

### Design rules

#### Sending and receiving are isolated

- **Each diode is its own top-level module.** `tx_diode.sv` and `rx_diode.sv` are simulated, proved and built separately. Neither instantiates the other, and they share no module instance.
- **A diode's ports are fixed**: its clock, reset, registers for the engine, application port and transceiver half, plus three alarm pins on the receive diode. The transmit diode has no input from the network, and the receive diode no output to it.
- **The board's top-level module only places the parts**: the two diodes, the CPU, the transceivers and the two halves of the application's transport. It has no logic of its own, and `make fpga-sim` fails if any signal in it joins the two diodes.
- **On the chip, each diode has its own fenced region.** Only the declared ports cross the fence (Phase 6).
- **The engine is the only part connected to both**, through each diode's registers, which limit what it can pass ([The registers](#the-registers)).
- **The receive diode never waits for the application.** Software in the enclave chooses when to read. If a slow reader could hold up the receive diode, key objects would reach the engine late and change the key material in outgoing packets, which assumption A1 forbids. So when the output FIFO is full, the diode discards what does not fit and sets the overflow flag. The discard is the last step of the data path: a block leaves the reorder window as usual, in the same number of cycles. The flag wipes no key, and the engine cannot read it.
- **The engine takes in only complete, authenticated key objects.** The receive diode opens every key packet under `K0` and assembles each `EK` or `CT` itself. The firmware receives an object of one fixed length, with nothing to parse, and only from a sender that holds `K0`. The alarms, which anyone on the path can raise without a key, go to pins and not to the engine (decision 16).
- **The firmware runs from read-only memory**, and no writable memory is executable (Phase 5), so a fault in the firmware cannot outlast a reset.

#### The RTL is readable first, and optimized later

- **Each RTL module copies one C function or file**, using the C's names for modules, states and signals. For example, `rx_window.sv` holds `next_block`, `high_block`, `later_packets`, `present` and `k0_rows`, the fields of `rx_window_t`.
- **Every module starts with a header comment** that names the C function it copies, the spec section and its tests, and lists anything it does differently. The files under `edge/fpga/rtl/` already hold these comments.
- **Each state of a state machine is one step of the C function**, in the C's order, with a comment quoting the C line.
- **A module does one operation at a time.** Datapaths are 32 bits wide, with no pipelining and no unrolled rounds. Modules share no hardware, so each diode has its own AEAD, hashes and memories.
- **Memories are laid out like the C arrays.** Block `b` is in slot `b % WINDOW_BLOCKS`, and within it symbol `i`, byte `n`.
- **The RTL takes its numbers from the C.** Every size and constant of a C header comes from a generated package. A literal appears only where the copied C line has the same one, and a constant that a standard defines is a named parameter (`edge/fpga/README.md`, convention 6).
- **Style is checked by tools.** `make fpga-sim` runs Verilator's lint at `-Wall` and the Verible format check before any test. The format check is skipped where Verible is not installed.
- **Each Lean theorem about a module is an assertion in that module**, under the theorem's name: `insert_never_evicts_complete` is in `rx_window.sv`. Every simulation checks the assertions, and Phase 4 proves them. They are immediate assertions inside clocked blocks, which Verilator and the open-source Yosys front ends can all read.
- **Storage is kept apart from control.** Every data memory is an instance of `prim/ram.sv`, and every use of the AEAD or a hash goes through that primitive's ports. A proof can then leave out the stored bytes and the cryptography, and keep only the registers that decide what happens: `present`, the counts, the block numbers and the clocks.
- **The RTL wipes what the C wipes.** Where the C calls `secure_zero` on a key, symbol or slot, the RTL clears the matching register or memory, and the co-simulation compares the two.
- **Optimization waits until after Phase 6.** An optimized module keeps the ports of the readable module it replaces, which stays as the reference. The two are checked to be equivalent where the checker can manage it, as the C's fast `gf_mul` is checked against the readable `gf_mul_bitwise`.

Copying one function at a time works because the C already follows the repository's rules for code headed to hardware (`docs/BUILDING.md`): no allocation, fixed-length loops, and bit-level operations.

**Clocks (decision 19).** Each diode has one clock and one synchronous reset:

- The transmit diode runs on the clock its transmitter gives out, because the transmitter takes data on that clock. It stays in reset until that clock is steady.
- The receive diode runs on a free-running clock of the same nominal rate. The clock recovered from the fibre is not dependable when no light arrives, and the silence alarm must still fire then.
- The only clock crossing is in the receive diode's `pcs_rx.sv`, from the recovered clock.
- Each diode's registers are on that diode's clock, and reach the CPU through a bus port the other diode does not use.

Phase 1 checked this arrangement against the transceiver's configuration (decision 19).

#### The RTL is easy to update when the C changes

1. **The most likely changes need no RTL.** The key exchange and the era schedule are firmware, so changing them needs only a firmware rebuild.
2. **The constants are generated.** A small C program, `gen_pkg.c`, includes `constants.h`, `exchange.h`, `schedule.h`, `kdf.h`, `wire.h` and the primitives' headers, and prints the RTL package `cds_edge_pkg.sv`. It calls `channel_for()`, `channel_key_rows()` and `era_channel_at_rate()` for the build's role and rates, refuses any configuration that `peer_start` would refuse, and prints the HKDF labels. Compiling it checks every `_Static_assert` in those headers. `make fpga-pkg` regenerates the package, and `make fpga-sim` fails if the committed copy differs from a fresh one.
3. **A sync manifest records what each module copies**: the C files and functions, each file with its git blob hash when the module was last checked. `make fpga-sync` reports every module whose C file has changed since. Phase 4 adds the Lean files whose theorems a module asserts.
4. **The testbenches run the current C.** Each Verilator testbench links the C and compares the RTL with it, so a C change the RTL has not followed fails that module's test.
5. **Changes start in the C**, with its tests and the Python. The RTL is then changed to match.

The spec lists several possible changes as open. On the FPGA, each would need:

| Possible change to the C (section of PROTOCOL-edge.md) | What changes on the FPGA |
| --- | --- |
| Bind the transcript into `era_secret` (8, Open) | Firmware rebuild only |
| Use 2 or 3 backward key rows (8, Open) | Regenerate the package, rebuild the firmware |
| Change any constant: `KEEP_DK`, `STALL_ERAS`, `REORDER_WINDOW`, `LOSS_TIMEOUT_BLOCKS`, the packet sizes | Regenerate the package, rebuild the firmware |
| Wipe an era key once the window leaves its era (8, Open) | The retire rule in `rx_era_keys.sv` |
| Add a direction label to `K0` (4.2, 8) | The labels in the package, and a firmware rebuild |
| Draw the key-row positions from `K0` (5.2, hardening) | The carousel placement in `tx_build.sv` and the key-row test in `receiver.sv` |

#### The FPGA is compatible with the C and the Python

- **The packets are the same.** The header, symbol, AEAD, Reed-Solomon code, key frames, carousel and era schedule use the C's constants and algorithms, which PROTOCOL-edge.md alone defines.
- **The key files are the same.** The firmware reads the format that `secure_link.py --keygen` writes, so one provisioning tool serves all three implementations.
- **The counter rules are the same**: an 8-byte big-endian value, reserved 2^22 counters ahead and written before use (5.1). The FPGA keeps it in non-volatile memory instead of a file.
- **Where the C and the Python differ internally, the FPGA follows the C.** The C detects loss by counting packets rather than by time, and has no delay alarm. Neither affects the packets.

### The interface between firmware and datapath

The engine reaches the two diodes only through the functions of one header, `edge/include/engine_io.h`. It has three implementations:

- in `cdslink`: threads and atomic variables
- in the Verilator co-simulation: a bridge to the simulated RTL
- on the FPGA: memory-mapped registers

The guard works the same way: its `fw/csr.h` is implemented by its C model today and by registers later (`SPEC/REGISTERS.md`). The edge link's registers are specified in `SPEC/REGISTERS-edge.md`; their offsets are assigned when the RTL is written.

#### The registers

The registers are in two blocks, one inside each diode: `tx_regs.sv` and `rx_regs.sv`. The engine has no other connection to a diode.

| Register | Diode | Firmware access | Carries | Equivalent in the C today |
| --- | --- | --- | --- | --- |
| `TX_ID`, `RX_ID` | Each | Read | "CDSL", version 9, the role, both packet rates, build flags | `--role`, `--pps`, `--peer-pps` |
| `TX_RUN_KEYS` | Transmit | Write once, never read | `run_id`, `K0` | `sender_config_t.keys` |
| `RX_SECRETS` | Receive | Write once, never read | The PSK, the static secret, this end's `run_id`, the trial key, the persisted high-water mark | `receiver_config_t` |
| `TX_GO`, `RX_GO` | Each | Write | Starts the diode. The firmware writes `TX_GO` after publishing the first snapshot | `sender_start`, the receive thread |
| `SNAPSHOT`, `SNAPSHOT_PUBLISH` | Transmit | Write | The era, data key, next key and key material, sent whole to the transmit diode over a fixed-rate link | `snapshot_box_write` |
| `TX_COUNTER`, `TX_ERA` | Transmit | Read | The transmit diode's current counter and era | `sender.tx_counter`, `tx_era` |
| `TX_FIRST` | Transmit | Write once, before `TX_GO` | The run's first counter and first limit. `TX_GO` has no effect unless the limit is at or above the counter and at most one reserve (2^22 counters) above it | `sender_config_t.first_counter`, `counter_limit` |
| `COUNTER_LIMIT` | Transmit | Write. Each write raises the limit by exactly one reserve, at most once per slot | No value. The firmware writes it once the new reserve is stored | `sender.counter_limit` |
| `ERA_KEY_PUT` | Receive | Write port, with a flag showing when the engine's own queue is full | A peer run, an era and its key | `ring_put(keys_ring)` |
| `KEY_OBJECT` | Receive | Read port, with a valid flag | A completed `EK` or `CT`, its peer run, that run's root, the adoption count, and the receive diode's slot count when it was completed | `ring_take(objects)` |
| `RX_HIGH`, `RX_ADOPTIONS` | Receive | Read | The high-water mark, and the number of peer runs adopted | `receiver.high`, `adoptions` |
| `RX_SLOT` | Receive | Read | The receive diode's current slot count, which gives a key object's age | None: the receive thread reads `sender.tx_counter` itself |
| `COUNTERS` | Each | Read, debug builds only | `sender_stats_t`, `receiver_stats_t` | The `DEBUG` statistics |

**The alarms are pins, not registers** (decision 16). The receive diode drives three pins of its own, and the engine can read none of them:

- **Stall:** pulses for each stall alarm the C would print.
- **Silence:** high during that pulse if silence raised the alarm.
- **Flood**, which the C does not have (decision 20). The peer sends at a fixed rate and the fibre is meant to carry nothing else, so the receive diode knows how many frames to expect. The pin rises when more than twice that many arrive in one era's time (about a second), whatever the frames are, or when the receive queue drops a packet. It falls after one era's time with neither. The factor of two is a package constant.

Phase 6 decides where the board takes them, such as an indicator and a connector for the operator's monitoring.

The register map limits what the firmware can do:

- **It cannot read a key back.** No register returns `K0`, a data key, an era key, the PSK or the static secret. The one exception, shared with the C, is the root secret of the peer's run inside each key object. That gives the firmware nothing new: it holds the PSK and the static secret, and could derive that root itself.
- **It never sees application bytes**, and cannot send a packet of its own making.
- **It cannot move a packet.** What it writes to the transmit diode changes keys and key material only, not a packet's timing, length or headers. It can leave ticks without a packet by not raising the counter limit, but only once the counter reaches the limit. Because the limit starts at most one reserve above the first counter and rises exactly one reserve per write, at most one silent stretch can begin in every 2^22 counters: once per 35 minutes at 2,000 packets a second, or 2.3 hours at 500. The firmware chooses only how long a stretch lasts (decision 14).
- **It cannot see whether the application is reading.** No register shows the output FIFO or its overflow flag.
- **It cannot see an alarm.**
- **It can read traffic counters only in debug builds**, just as the C prints them only with `DEBUG=1`. They are a side channel.

These are limits of the RTL. On the ZCU106 the CPU running the firmware can also reach the fabric without using the registers, and nothing limits that until Phase 7 (decision 1).

#### The fixed-rate links

PROTOCOL-edge.md 6.3 says that on an FPGA the three parts are joined by one-way links that run at a fixed rate and send decoys when they have nothing real to send.

The mailboxes in `cdslink` are not one-way, because information flows back from reader to writer: a ring's reader updates a count that the writer reads to see whether the ring is full, and the snapshot box's reader marks the buffer it is copying. `cdslink` keeps its mailboxes, since they only connect threads inside one program and do not affect packets. The fixed-rate links are built in two other places:

- in the RTL (Phase 2)
- in a C model that the link simulator uses in place of the mailboxes, behind `engine_io.h` (Phase 0)

The RTL behaves exactly like the C model, so the two produce identical bytes in co-simulation. The model counts slots in simulated time, so the threat scenarios give the same result on every run.

A link follows these rules:

- **Every slot carries one message or one decoy**, whatever the traffic.
- **Nothing flows backwards.** Each side has its own queue, and the sender never learns whether the receiver took a message.
- **A full queue drops its oldest message**, because the newest is the most useful: the engine wants the peer's newest `EK`, and the receive diode needs the newest era key for current packets.
- **A slot lasts 1 ms**, the engine's step (`ENGINE_STEP_NS`), so a message waits at most 1 ms in an era of about a second. Each diode's clock times its own slots. The firmware writes a register and never sees the slot clock.
- **Each diode counts its own slots.** The engine subtracts a key object's stamp from the receive diode's current slot count to get its age, and counts that age back from the transmit counter it reads in the same step. It never compares one diode's count with the other's, so the counts need not start together or share a clock, and no signal runs between the diodes for this.
- **Status values use the same links.** The transmit counter and era, the high-water mark, the adoption count and the receive diode's slot count are sampled once per slot. A write that raises the counter limit takes effect at the next slot, at most one per slot.

**Snapshots** are sent whole once per era, in 4 KB pieces, one per slot:

- A typical snapshot is about 7 KB (one `EK`, two `CT`s and two keys) and takes 2 slots.
- The largest any channel can need is 35 KB, the size of the C's buffers. It takes 9 slots (9 ms).
- At the default rates the engine prepares each era 22 ms ahead on the forward channel and 48 ms ahead on the backward channel, so 9 ms fits.
- A higher packet rate leaves less time. `gen_pkg.c` refuses any configuration that leaves less than 9 ms: a forward rate above about 4,900 packets a second, or a backward rate above about 2,660.

**Where the links behave differently from the mailboxes.** While the engine keeps up, no queue fills, and the FPGA sends exactly the packets `cdslink` would send. There are two exceptions, and the C model follows the FPGA in both:

- **The engine falls behind and the key-object queue fills.** In `cdslink`, the receive thread sees that the mailbox is full, discards the key object, and receives it again when the carousel next repeats it. On the FPGA, the receive diode sees only its own queue, so a key object dropped at the engine's side is lost, as an era key going the other way already can be in `cdslink` (6.2).
- **Dating a key object.** The FPGA dates it to within two slots, where `cdslink` reads the exact transmit counter, because the stamp, the current slot count and the transmit counter are each taken at a slot boundary. An `EK` that arrives within two slots of the engine preparing an era may therefore be used one era later than in `cdslink`. The timing proofs of `Params.lean` assume the exact counter, so `Links.lean` proves that two slots of error stays within the margin they leave.

The queues at the receiving sides hold 4 messages each: 4 key objects at the engine and 4 era keys at the receive diode. They set how much is lost when the engine is held up. Phase 0 chose them by running the threat scenario "Holding up the sending engine" on the model with data going both ways (`make links-holdup`), the engine held for 1.8 to 8 eras. With 1 key object the data sent was lost; with 2 it arrived, but up to 132 more received packets went unopened after the hold than with the mailboxes; with 3 or more every figure matched the mailboxes. Three is one era's set (an `EK` and two `CT`s), and 4 leaves one spare. The era-key queue made no difference at any length from 1 to 8.

### Where the FPGA differs from the C, on purpose

The FPGA replaces behaviour that exists only because the C runs on an operating system, and changes nothing the peer can observe. The FPGA's README will list each difference, as `edge/tests/README.md` lists those between the C and the Python.

| Topic | The C | The FPGA | Why the peer sees no difference |
| --- | --- | --- | --- |
| Role and rates | Set at start-up with `--role`, `--pps`, `--peer-pps` | Set at build time | PROTOCOL-edge.md 8 already says a deployment fixes the rates in hardware |
| Ticks | The thread sleeps then spins, at real-time priority. A missed tick is skipped | A cycle counter applies the carry rule of `next_interval_ns`. Each packet is prepared early and released on its tick | Same rate and counters. A packet is always prepared in time, which an assertion checks. As in the C, a tick has no packet once the counter reaches the limit |
| Network port | One interface, both directions, through the kernel | Two one-way fibres, each with its own half of an Ethernet MAC written here. No autonegotiation, ARP or pause frames | The Ethernet frames and the packets in them are the same |
| IP and UDP headers | Written by the kernel | Fixed bytes: no options, don't-fragment set, identification 0. UDP checksum zero or computed (open) | The link's own packet is unchanged, and the peer's socket accepts either checksum |
| Receive queue | A 4 MiB socket buffer, about 0.9 s of forward packets | A block-RAM queue (`net/rx_queue.sv`), first sized at 32 ms. Overflowing packets are dropped and counted | A drop is an ordinary loss, as when the OS drops a packet. A flood fills it sooner than the C's (decision 18) |
| Poll timeout | `recv` returns every 50 ms | A pulse every `RECEIVE_POLL_US` | The silence alarm fires within `RECEIVE_POLL_US` of its due time in both |
| Engine ↔ diode mailboxes | Rings whose writer can see when they are full | One-way fixed-rate links | Same packets while the engine keeps up. When it is held up, different key objects are lost, and the hold-up scenarios report different counts |
| Dating a key object | The receive thread reads the transmit counter | Slot counts, from which the engine works out the age | Same date to within two slots. An `EK` arriving within two slots of the engine preparing an era may be used one era later |
| Output | `fwrite` to standard output, which can block; the receive queue then fills and packets are lost | A FIFO to the application. When full, the receive diode discards what does not fit and sets an overflow flag (decision 6), in the same time either way | No packet is affected. A too-slow application loses data in both, at different places |
| Counter storage | Files, written with `fsync` and rename | FRAM, two copies written alternately, each with a check word. A power loss leaves either the old or the new value | Same values and the same reserve of 2^22 |
| Counter limit | A variable the engine sets, always one reserve higher than before | Written once with the first counter, then raised exactly one reserve per write (decision 14) | Same limits |
| Key storage | Files, refused if other users can read them | The same text format, in protected storage. Where the two PSK shares are kept apart is open | Same keys |
| Randomness | `getentropy` | A hardware entropy source, tested at start-up and while running, conditioned by the firmware (decision 17) | Both give random values |
| Start and stop | Start-up options. A signal stops the program and wipes its secrets | Power-on or reset starts a new run. A reset wipes every key register and memory (the registers today; the memories once the diodes' top levels are written, Phase 3) | A restart is a new run in both (5.3) |
| Messages | Warnings and alarms on standard error | Stall and silence alarms on two receive-diode pins (decision 16). Other messages are status bits, plus a UART log in debug builds | No packet is affected |
| Flood alarm | None. The stall alarm fires only when no new packet of the run gets through | A third receive-diode pin, raised when frames arrive at more than twice the peer's rate or the receive queue drops a packet (decision 20) | No packet is affected |
| Running without a counter file | Allowed for tests: the first counter comes from the wall clock | Not offered | Test option only |
| Classical mode | Refused unless built with `CLASSICAL_MODE` | Not built | Both software implementations refuse it by default |
| Statistics | Printed when built with `DEBUG=1` | Always counted, readable only through a debug port in debug builds | No packet is affected |

### Sizing

The readable design fits in the on-chip memory of a mid-size FPGA, and at the default rates the datapath is idle most of the time. The memory figures are estimates from the C's buffer sizes. The cycle counts are measured in simulation of the Phase 1 modules (`make fpga-sim` prints them), except the framing, which is still an estimate.

#### Memory

| Buffer | Size in the C | Bytes |
| --- | --- | --- |
| Input stream | `STREAM_BYTES` | 262,144 |
| Reorder window | `rx_window_t.slots`: 9 blocks × 22 symbols × 976 | 193,248 |
| Era snapshots: the one in use and the one arriving | 2 × (36 fragments × 973 + keys), the C's worst case | \~70,400 |
| Receive queue, replacing the 4 MiB socket buffer | 64 forward packets (still to be chosen) | 65,536 |
| Transmit block | `tx_block_t`: 22 × 976 | 21,472 |
| Key objects waiting for the engine | `LINK_OBJECT_QUEUE`: 4 × `key_object_t` | \~9,550 |
| Key-frame reassembly | 6 slots × 3,072 | 18,432 |
| Delivered block | 16 × 976 | 15,616 |
| Era keys waiting for the receive diode | `LINK_KEY_QUEUE`: 4 × 56 | 224 |
| **Total** |  | **\~656 KB, 5.3 Mbit** |

- These are the maxima in `constants.h`, large enough for either channel. A build for one role needs less: the enclave end sends the backward channel, whose transmit block and snapshots are several times smaller than the forward channel's.
- The receive queue is the first size to reconsider: it holds 32 ms of forward packets at the default rate, against about 0.9 s in the C's socket buffer.
- The firmware's memory is not included. Its deepest call, ML-KEM-768 decapsulation, uses about 8 KB of stack.

#### Time per packet

Clock cycles to seal one 1,024-byte forward packet, one operation at a time. Times are at the 62.5 MHz clock that Phase 1 confirmed (decision 19): 16 ns a cycle.

| Work | Cycles |
| --- | --- |
| ChaCha20: 17 blocks, one quarter round per cycle, 82 cycles each; then the XOR, one 32-bit word every 2 cycles | \~1,900 |
| Poly1305: 64 blocks of 16 bytes, one 32-bit multiply per cycle, 34 cycles each | \~2,200 |
| The two together, measured: `aead_chacha20poly1305` sealing 32 + 976 bytes | 4,126 |
| Reed-Solomon, measured: one source symbol added into 6 repairs, one 32-bit word every 2 cycles | 2,943 |
| Symbol, header and framing (estimate) | \~300 |
| **Total** | **\~7,400, about 118 µs** |

- **Sending the forward channel** at 2,000 packets a second: 118 µs of work every 500 µs. Without wider datapaths the transmit diode could reach about 8,400 packets a second.
- **Sending the backward channel** at 500 packets a second: about 1,800 cycles (29 µs) every 2 ms: 1,102 to seal, 427 for Reed-Solomon, and the framing.
- **Receiving** a forward packet costs about 4,400 cycles (70 µs): 4,127 to open it, and the framing. In addition:
  - A packet from an unknown run adds two HKDF computations, 1,398 cycles. The trial budget of 5.3 limits how often this happens.
  - Rebuilding a forward block that lost 6 source packets costs 76,754 cycles (1.2 ms): for each word it adds, the decoder reads two words and writes one, a cycle each. A forward block lasts 11 ms.
  - Refusing a forged forward packet costs about 2,600 cycles (42 µs: 2,293 measured, and the framing), and refusing a replayed one about 4,400 cycles (70 µs), described next.

**Unwanted packets (decisions 18 and 20).** Someone on the path can send two kinds of packet that the receive diode must work on before it can refuse them:

- **A forged packet** carries the current run id and a current counter, both of which travel in the clear. Its tag must be checked: one ChaCha20 block for the tag key, and Poly1305 over the whole packet. (As in the C, a packet is decrypted only if its tag is right.)
- **A replayed packet** is a copy of a genuine packet that the reorder window still holds. Its tag is right, so, as in the C, it is opened in full before the window finds it is a repeat. That costs more.

What follows from the two costs:

- Beside the genuine traffic, the receive diode can turn away about 21,000 forged forward packets a second, or about 12,000 replayed ones. A gigabit fibre can deliver about 115,000.
- Above that limit the receive queue fills and drops genuine packets along with the others: at the fibre's full rate, about four in five under forged packets and nine in ten under replayed ones. That is more than the repairs can make up, so blocks are lost while the flood lasts. The flood alarm reports it (decision 20).
- The backward channel's 256-byte packets cost less to refuse, but the fibre carries about three times as many, so the shortfall is no smaller.
- For comparison, `cdslink` on a laptop refuses a forged forward packet in about 4 µs (`test_link`) and receives a genuine one in about 5 µs (`bench-link`). A gigabit link delivers at most one every 8.7 µs, so it cannot fill the C's queue this way.

#### Time per era, in the engine

The engine must publish each era's snapshot `PREPARE_AHEAD_BLOCKS` = 2 blocks before the era starts. At the default rates that deadline is 22 ms on the forward channel and 48 ms on the backward channel. It shrinks as the packet rate rises: at 20,000 forward packets a second it is 2.2 ms.

`make bench-link` measures the key work one end does for one era:

| Machine | Backend | Time per era |
| --- | --- | --- |
| Apple M3 Pro, measured 2026-12-17 | Default (the vendored libraries) | 754 µs: key pair 116, encapsulation 356, decapsulation 283 |
| Apple-silicon MacBook Air, measured | Default | 0.7 ms |
| Apple-silicon MacBook Air, measured | The in-house code | 8.4 ms |
| Cortex-A53 at 1.2 to 1.5 GHz, estimated | Default | 8 to 15 ms |

- The FPGA's CPU is a Cortex-A53, assumed to be 10 to 20 times slower than the laptop. That is a rule of thumb, not a measurement.
- The firmware uses the default backend. The in-house code is about twelve times slower, and would miss both deadlines on a Cortex-A53.
- Phase 5 requires the engine to finish within half the deadline:
  - The enclave end sends the backward channel, so it has 24 ms. The estimate of 8 to 15 ms fits.
  - The external end sends the forward channel, so it has 11 ms. The estimate may not fit.
- The time will be measured on a real Cortex-A53 before the external end is built.

---

## Testing and proof

### Verification

Each level reuses tests the repository already has, so the FPGA must pass the same tests as the C. Expected values come from the Python and RFC 8439 at level 1, and from the C, run beside the RTL, at levels 2 and 3. Levels 5 and 6 run the C's own test programs and interop scripts on the hardware.

| Level | What is tested | Expected values from | Runs on |
| --- | --- | --- | --- |
| 1. Primitives | ChaCha20-Poly1305 seal and open, GF(2^8) multiply, Reed-Solomon encode and decode, SHA-256, HKDF | RFC 8439. Vectors from the Python (the C headers `gen_vectors.py` writes, which the testbenches include). Random inputs, compared with the C | Verilator |
| 2. Modules | Header checks, symbols, seal and open, the transmit block, the reorder window, key-frame reassembly, the fixed-rate links, the application FIFOs, the Ethernet halves, the receive queue | The cases of `test_wire`, `test_block`, `test_keyframe`, `test_stream` and the link model, with every call compared with the C function. Ethernet halves: frames with known check sequences, and the code tables of IEEE 802.3 clause 36. Receive queue: the packets put in, in order, less those it counts as dropped | Verilator |
| 3. Diodes | Each whole diode, simulated alone as its own top-level module | The link simulator `link_sim.h`, with the RTL replacing `prepare()` and `receive_turn()`, in three pairings: RTL to C, C to RTL, RTL to RTL | Verilator with the C link simulator |
| 4. Proofs | The properties from `formal/`, on the RTL, for every input and any run length. The new Lean models | The Lean theorems, rewritten as RTL assertions ([Formal verification](#formal-verification)) | SymbiYosys; Lean |
| 5. Firmware | The engine, the key exchange, the key files, the counter store | `test_exchange`, `test_era`, `test_session`, `test_keyframe`, `test_persist` and the primitives tests, compiled for the target | The target CPU |
| 6. Board | A whole peer on a network, over its two fibres | The four runs of `interop.sh` against `cdslink` and `pipe_tool.py`, with key files from `--keygen` instead of a passphrase. The checks of `test_link`. The two live threat scenarios, through a relay host | The board and a Linux host |

**Level 3 passes when:**

- Each packet the RTL sends is byte-identical to the packet the C sender makes from the same snapshot, stream and counter.
- The RTL receiver's counters equal the C receiver's after every packet.
- The isolation check passes: no signal in the board's top-level module joins the two diodes.
- Every offline threat scenario ends with the same verdict as in the C: no FAIL, and a GAP only where the C reports one (today, replaying the window-reset blocks).
- In timed runs under a steady flood of forged packets, and under one of replayed packets, the receive diode loses no genuine packet up to its limit for that kind ([Time per packet](#time-per-packet)). Above the limit, packets are lost only at the receive queue, and its drop count equals the number lost.
- The flood alarm rises within two eras' time once frames arrive at more than twice the peer's rate, whether they are forged packets, replayed packets or frames of another kind, and at the first packet the receive queue drops. It falls one era's time after the flood ends, and never rises on the peer's packets alone.

**Level 6 passes when**, for each role at the default rates:

- The four interop runs pass on both channels: FPGA to C, C to FPGA, FPGA to Python, Python to FPGA.
- The packet rate is steady, and packet timing is the same on an idle link as on a busy one (the Welch test of `test_link`). The board compares an idle period with a busy one, so it does not need `--insecure-k0-data`.
- A block that loses as many packets as it has repairs is rebuilt. A block that loses one more is reported as a single hole in the stream.
- Packets recorded from an earlier run are refused when replayed, and the counters survive a power cycle.
- A packet from an unknown run costs the receiver no more cycles than a packet with a bad tag, measured with the debug counters. `test_link` injects 20 such packets per genuine one (40,000 a second at the default forward rate), more than the readable receive diode can refuse, so the board injects fewer (decision 18).
- Each diode works without the other's fibre. With the incoming fibre unplugged, the transmit diode keeps sending at its rate; with the outgoing fibre unplugged, the receive diode keeps receiving. In both cases the key exchange stops, as the protocol expects.
- The link runs for 24 hours on a clean path with no lost block, no stall alarm and no flood alarm.
- Under the level-3 floods, sent beside the genuine packets by a traffic generator, the flood alarm's pin rises and falls as at level 3, and no block is lost up to the limit. Above it, blocks are lost, and delivery recovers when the flood ends.
- Over the bring-up UART, each sender is fed no more than the UART carries (about 92 kB a second). The output FIFO then discards nothing, and its overflow flag stays clear.

Level 6 runs with test keys only. No real key is loaded until the random source has been assessed (decision 17).

### Formal verification

Tests show that the RTL agrees with the C on the inputs tried. Formal verification proves, for every input, that the RTL has the properties stated by the Lean theorems in `formal/`. It is Phase 4 and verification level 4, in four parts:

1. **Proofs on the control modules.** Each Lean theorem about a state machine is proved on the RTL module that contains it.
2. **Two-copy proofs**, showing that an input cannot affect an output: for example, that the application's bytes cannot change when a tick happens, and that a key cannot reach a register the firmware can read.
3. **New Lean models** of the fixed-rate links and the counter store, which the existing models do not cover.
4. **Checks that tie the Lean, the C and the RTL together**, because no tool can prove that an RTL assertion states the same thing as a Lean theorem.

#### How an RTL proof corresponds to a Lean proof

- **Same state.** A Lean model keeps only the variables its property depends on: `Window.lean` keeps `next`, `high` and a symbol count per block. The RTL module has registers with the same meaning under the C's names, and the theorem becomes an assertion about them.
- **Same method.** A Lean proof finds an invariant and shows that every step preserves it. SymbiYosys first searches for a counterexample up to a bounded number of steps, then proves by induction that the property holds for a run of any length. If the induction needs a helper invariant, the `Inv` structure in the Lean file shows what it should be.
- **Same assumptions about cryptography.** The Lean models treat it as ideal: a symbol either opens or does not. The RTL proofs remove the AEAD, the hashes and the data memories, and let the checker choose any values for their outputs, so a property proved this way holds whatever those outputs are.
- **The RTL proof covers more.** Lean counts with unbounded numbers and gives every block its own slot. The RTL has 64-bit counters and reuses `WINDOW_BLOCKS` slots indexed by `b % WINDOW_BLOCKS`, so only the RTL proof covers counter wrap-around and two blocks mapping to the same slot.
- **The RTL proof covers less.** Lean proves a property for every value of the parameters; an RTL proof holds only for the constants in the committed package. So `make fpga-formal` runs once per build: each role at its rates.

Three rules make the proofs trustworthy:

- **The proofs assume nothing about the firmware.** They hold for any sequence of register writes. Where a property does depend on the firmware, the table below says so, and `SPEC/REGISTERS-edge.md` lists what the firmware must do.
- **Every assumption is proved elsewhere.** Whatever one module's proof assumes about its inputs is proved as an assertion in the module that drives them. `make fpga-formal` fails if an assumption has no matching assertion.
- **The checker must reject the old rules.** `formal/` proves that each rule it replaced was wrong (`old_insert_can_drop_complete`, `old_rule_replay_silences_alarm`, `old_rule_junk_keeps_keys`). The proof setup keeps a copy of each RTL module with its old rule, and the checker must find the counterexample. A proof that passed with both rules would show nothing.

#### What is proved on the RTL

**Properties from existing Lean theorems:**

| Lean (`formal/CdsLink/`) | RTL | Property proved on the RTL |
| --- | --- | --- |
| `Position`: `counter_of_position`, `index_lt`, `rowKind_spec`, `era_of_block` | `tx_build.sv`, `wire_pack_header.sv` | The block, index and era registers always equal the values obtained from the counter by division. Every index is exactly one of key row, data row and repair |
| `Carousel`: `slot_lt`, `fragAt`, `fragment_repeats_from` | `tx_era.sv`, `tx_build.sv` | Key-row slot `s` of an era carries fragment `(s − s0) mod cycle` of the snapshot in use. The fragment index stays inside that snapshot |
| `KeySchedule`: `no_app_under_K0`, and the sender's half of `key_choice_exact` | `sender.sv`, `tx_build.sv` | A symbol holding application bytes is never in a key row and never sealed under `K0` |
| `KeySchedule`: `eraKey_sound`, `eraKey_retired`, `eraKey_evicts` | `rx_era_keys.sv` | A lookup returns a key only from a slot whose stored era equals the era requested. After a retire at era `e`, no slot holds an era `KEEP_ERAS` or more behind `e`. A retired slot is zero |
| `Counter`: `counters_nodup`, within one run | `sender.sv`, `tx/tx_regs.sv` | The transmit counter rises with every tick. No packet leaves with a counter at or above the limit, and a tick lacks a packet only then. The limit never falls: it starts at most one reserve above the first counter and rises by exactly one reserve per write, so at most one silent stretch begins in every 2^22 counters |
| `Window`: `next_gives_up_only_incomplete`, `insert_never_evicts_complete`, `drain_first_head_delivered` | `rx_window.sv` | The three theorems, on the RTL's reused slots. Also: the `present` bits of a slot all belong to one block, and no two blocks in the window share a slot |
| `Replay`: `window_nodup`, `high_mono` | `rx_window.sv`, `receiver.sv` | `next_block` and the high-water mark never fall during a run, so no block number is delivered twice |
| `Replay`: `adopt_only_newer`, `below_mark_not_adopted` | `receiver.sv` | A run is adopted only on a packet that opened and whose counter is above the mark, whatever result the checker chooses for `wire_open` |
| `Replay`: `trials_le`, `first_trial_allowed` | `rx_trial.sv` | At least `m` datagrams pass between two trials of the same kind, whatever the random draw |
| `Replay`: `lockout_alarms`, `replays_cannot_silence`, `junk_cannot_silence`, `stale_traffic_wipes_keys` | `rx_stall.sv`, `receiver.sv` | The stall and silence clocks restart only on `RX_INSERTED` or an adoption. Without either, an alarm is raised within `T + 1` datagrams and within `S` poll pulses, and the era keys are zero within `2 (T + 1)` datagrams |
| `Exfil`: `isDataRow` | `tx_build.sv` | Application bytes enter only the symbol of a data row, and at most `appPerSymbol` of them |
| `gf_mul_bitwise` | `prim/gf256_mul.sv` | The output equals the bitwise reference for all 65,536 input pairs |

**Isolation and assumption A1** (mostly two-copy proofs; no Lean model unless named):

| Property | RTL | What is proved |
| --- | --- | --- |
| `Exfil`, A1: one packet every tick, from a sender fixed before the run | `tick_timer.sv`, `sender.sv`, `net/udp_tx.sv`, `net/mac_tx.sv` | Copies differ only in the application's bytes and when it writes them. Every packet starts on the same cycle in both, with the same length, IP, UDP and link headers, key and row kind. Only the plaintext of data rows and repairs differs. Holds for any firmware once `TX_GO` is written |
| What the engine can pass to the network | `top/tx_diode.sv` | Copies differ in the snapshot contents the firmware writes and when it raises the counter limit. On every tick where both send, packets start on the same cycle with the same length and headers, differing only in key material and the keys they are sealed under. A copy skips a tick only where its counter has reached its limit, so timing can differ only by silent stretches, at most one per 2^22 counters. Holds for any firmware. Together with the next row and the register-map row, the bound of `Exfil` does not depend on the firmware being correct |
| `Exfil`, A1: enclave software reaches the hardware only through the bytes it writes | `top/rx_diode.sv` | Copies receive the same packets and era keys, and differ only in when the application reads the output FIFO or clears its flag. Every firmware-readable register holds the same value in both on every cycle: same key objects, slot counts and status values. This requires every delivery to take the same number of cycles whether its bytes are stored or discarded |
| The isolation of the diodes | `top/tx_diode.sv`, `top/rx_diode.sv`, the board's top-level module | A structural check by the tools. The transmit diode has no input from a transceiver, and the receive diode no output to one. In the board's top-level module no signal joins the two diodes: each connects only to its clock, the reset, the CPU's bus, its half of the application's transport, its own transceiver half, and (receive diode) its alarm pins. A transport half connects to one diode and to board pins, and nothing else |
| The rules of the register map | `tx/tx_regs.sv` with the transmit diode; `rx/rx_regs.sv` with the receive diode | Copies differ only in `K0`, the PSK, the static secret, the data keys, the era keys or the application's bytes. The firmware reads the same values in both, given that the removed primitives return the same outputs in both. Also: a write-once register accepts one write |
| `Links.lean` (new), after `Guard/Inbound.takes_invisible` | `mbox/fixed_rate_link.sv`, `mbox/snapshot_link.sv` | Copies differ only in when the receiving side takes messages; the sending side sees the same thing in both. Also: one message or decoy leaves every slot, in order, none twice |

**Other properties** (no Lean model):

| Property | RTL | What is proved |
| --- | --- | --- |
| `secure_zero` | Every module holding a key | After a reset, and after each wipe the C makes, key registers are zero. For a memory, the checker picks any address, and the word there is zero when the wipe ends |
| The C's constant-time aim (`core/primitives/README.md`: no secret-dependent branches or memory indices) | `prim/aead_chacha20poly1305.sv`, `prim/gf256_mul.sv`, `prim/rs_encode_add.sv`, `wire_seal.sv`, `wire_open.sv` | Two-copy proof: copies differ only in key and data, and finish on the same cycle. `wire_open` takes the same time wherever the first differing tag byte is |
| `next_interval_ns` in `sender.c` | `tick_timer.sv` | The carry stays below one interval, so `n` ticks take `n` intervals, to within one clock cycle |
| The flood alarm | `rx/rx_flood.sv` | The pin is high from the cycle after the receive queue drops a packet, and from the cycle on which the frames counted in the current window of one era's time pass two eras' worth. It falls only at the end of a whole window with neither. It has no input from a key, a register or the application |

After Phase 6, each optimized module is checked to be equivalent to the readable module it replaces, with the same tools. This should finish for small modules but may not for a wide multiplier; there, co-simulation is the only check, and the README says so.

#### New Lean models

The models in `formal/` follow the spec, which this plan changes in two places. Each change gets a Lean file whose main theorems are added to `scripts/axioms.lean`, so that `make proofs` checks them.

**`Links.lean`** is written in Phase 0, together with the spec change (PROTOCOL-edge.md 6.2, 6.3), and before the C model, so the rules are proved before anything is built to them. It models a fixed-rate link with a queue on each side, and proves that:

- messages arrive in order, and none arrives twice
- a message is lost only when the receiving queue is full, and the one lost is the oldest waiting
- a message waits at most one slot, plus one slot for each message ahead of it
- a key object dated by slot count is at most two slots from the transmit counter `cdslink` would read, and with that error the timing that `Params` proves still holds (for example, a `CT` arrives before the key pair it answers is wiped, `KEEP_DK`)
- what the sending side sees does not depend on when the receiving side takes messages. This is the one-way property, which the guard's model proves as `Guard/Inbound.takes_invisible`

**`Store.lean`** is written in Phase 4 (5.1). It models the FRAM counter store (two copies written alternately, each with a check word) and proves that after a power loss at any point in a write, the next read returns either the old value or the new one. It assumes that a half-written copy fails its check word. This is the durable write that `Counter.counters_nodup` assumes, and that the C's files do not always provide (finding 2 in `formal/README.md`).

#### Tying the Lean, the C and the RTL together

- **A table of theorems.** `edge/fpga/formal/README.md` lists each Lean theorem beside the RTL assertion that restates it. `make fpga-formal` fails if a theorem in the table is missing from `scripts/axioms.lean`, or if an assertion in the table was not proved.
- **A comparison of constants.** `Params.lean` evaluates the presets of `constants.h`, the header the RTL package is generated from. `make fpga-formal` compares the two: fragments per object, cycle lengths, era length in blocks, `KEEP_DK` and `KEEP_ERAS`.
- **The Lean model as a second reference in tests.** Some Lean models are executable: `Window.insertLoop` and `next`, `Replay.stallStep` and `Budget.step`, `KeySchedule.store` and `retireKeys`. The module's testbench runs them beside the C on random inputs. This tests, but does not prove, that the assertion matches the theorem.
- **The sync manifest** will name the Lean file behind each assertion, so that `make fpga-sync` reports a module when its theorem changes. Today it names only the C files.

#### What is not proved

- **That an assertion states the same thing as its theorem.** It is written by hand, reviewed against the table of theorems, and tested as above.
- **The arithmetic of the primitives.** That ChaCha20-Poly1305, SHA-256, HKDF and the Reed-Solomon decoder compute the right values rests, as today, on test vectors from RFC 8439 and the Python and on comparison with the C. A model checker cannot handle Poly1305's multiplier, and `formal/README.md` already lists `rs_decode` as not proved correct.
- **`Symbolic`, `Delivery`, `Params`, and the counting argument of `Exfil`.** These are about the protocol and its numbers, not a circuit, and stay as they are. The RTL proofs establish parts of assumption A1. Assumption A2, that the link is the enclave's only exit, remains an assumption about the deployment.
- **The firmware.** It is the unchanged C, tested but not proved (`formal/README.md`). The properties that span runs and crashes (`runs_ordered`, `choose_first_counter`) depend on it.
- **Real time.** The proofs count clock cycles and datagrams; how long a cycle lasts depends on the oscillators.
- **What passes through the engine.** The proofs limit what the firmware can do to packets, whatever it does, and show that nothing the enclave's software does reaches it. They do not show that it passes on only what the key exchange needs: the firmware makes each `EK` and `CT`, and the RTL cannot tell a genuine one from other bytes of the same length. Nor do they limit how long a silent stretch lasts (decision 14).
- **Anything below the RTL**: synthesis, place and route, the fencing of the diodes on the chip, and the transceivers. Nothing is proved about what the engine's CPU can do without using the registers (decision 1).
- **Liveness**, apart from the bounded waits above. That the link delivers everything over a faithful network is tested in co-simulation, not proved.

---

## Decisions and risks

### Decisions

All dates are in December 2026. The reasons follow the table.

| # | Question | Decision | Date |
| --- | --- | --- | --- |
| 1 | Board and CPU | ZCU106 board: AMD Zynq UltraScale+ ZU7EV, with a hard Arm core | 14th; board and cost 17th |
| 2 | Language and simulator | SystemVerilog, Verilator | 14th |
| 3 | Application ports | Two byte FIFOs; a UART in two halves for bring-up | 14th; transport 20th |
| 4 | First end to build | Enclave | 14th |
| 5 | Non-volatile store | FRAM | 14th |
| 6 | A slow application | The receive diode discards what does not fit, flags it, and takes the same time either way | 14th; changed 17th; timing 20th |
| 7 | Network addresses | Fixed at build time | 14th |
| 8 | Formal tools | SymbiYosys, Lean 4 | **Proposed** 15th |
| 9 | A full link queue | Drops its oldest message | 17th |
| 10 | Where the links are built | RTL and a C model | 17th |
| 11 | Snapshot piece | 4 KB per slot | 17th |
| 12 | Isolation | Two data diodes | 17th |
| 13 | Ethernet hardware | 1000BASE-X over fibre, no vendor MAC | 17th |
| 14 | The counter limit | Raised one reserve at a time | 17th |
| 15 | The date of a key object | The receive diode reports its current slot count | 17th |
| 16 | Alarms | Receive-diode pins, which the engine cannot read | 17th; third pin 20th |
| 17 | Random source | A hardware entropy source, tested and conditioned by the firmware. No real key before it is assessed | 17th |
| 18 | A flood of forged or replayed packets | The limit is accepted for the first build; a faster ChaCha20 and Poly1305 come first in Phase 7 | 20th |
| 19 | Clocks | Transmit diode on its transmitter's clock, receive diode on a free-running clock, each with its own CPU bus port | 22nd, after the Phase 1 check |
| 20 | Detecting a flood | A third receive-diode pin, the flood alarm | 20th |

#### Reasons

1. **Board and CPU.** With a hard core, the engine's C runs unchanged at the speed of a real CPU. A soft core would probably need accelerators for X25519 and Keccak, which would be more RTL to keep matched to the C. The ZCU106 has Cortex-A53 cores, more on-chip memory than the 5.3 Mbit estimated here, two SFP+ cages wired to the fabric (one per diode), and Pmod headers for the FRAM. Checked on the 17th: the free Vivado edition supports the ZU7EV, and a transceiver channel can be used with only its transmitter or only its receiver, with the other half powered down. To confirm when ordering: the memory and connector figures.
   **The cost of the hard core** is that it is the chip's processing system, not just a client of the registers. It loads the fabric at boot and can reload it while running, it has its own peripherals, and the board's JTAG port reaches both it and the fabric. Nothing in Phases 0 to 6 removes these powers, so until Phase 7 the limits on the engine, and assumption A1, are claimed for the RTL and not for the board. A soft core in its own fenced region, or a separate microcontroller, could reach the diodes only through their registers; that choice belongs with a board made for this design.
2. **Language and simulator.** Verilator testbenches are C++ and can link the C directly, which the comparison with the C depends on. VHDL-2008 with GHDL and cocotb would also work, with more glue code.
3. **Application ports.** One FIFO goes into the transmit diode and one comes out of the receive diode, both inside the FPGA. Assumption A1 lets enclave software write application bytes and do nothing else, so when it reads must have no effect (decision 6). The UART is slower than the forward channel, so the board tests limit the data they offer. The transport for real use is open.
4. **First end to build.** The enclave end is the trusted sender the proofs assume, and its snapshot deadline is easier: 48 ms, against 22 ms at the external end. Meanwhile the external end can stay `cdslink`.
5. **Non-volatile store.** The high-water mark is written once per era, about 32 million times a year. NOR flash typically endures about 100,000 erase cycles per sector.
6. **A slow application.** Waiting, as the C does, would let enclave software delay key objects by not reading, and so change what the transmit diode sends, which assumption A1 does not allow. The cost is that a slow application loses data at the output FIFO, where the C loses packets at the receive queue. A delivery takes the same number of cycles whether its bytes are stored or discarded, so the application's reading cannot change when later packets are handled.
7. **Network addresses.** Under assumption A1 the IP and UDP headers belong to the trusted hardware, so the MAC address, IP addresses and ports are fixed. Neither diode can use ARP, so the next hop holds a static entry for the FPGA. Both diodes use the same MAC and IP address, so the peer sees one interface.
8. **Formal tools.** SymbiYosys with Yosys proves the RTL with its bounded and induction engines. It is open source, like Verilator, and reads the assertions the simulation already checks. A commercial checker would accept more SystemVerilog, but immediate assertions do not need that. Lean 4 is for the new models, as `formal/` uses now. Yosys reads the RTL through the `yosys-slang` plug-in (settled in Phase 1): it read and synthesized every Phase 1 primitive unchanged, while Yosys's own reader refused six of the nine (package imports in a module's header, and the functions of `gf256_pkg.sv`), and `sv2v` would add a translation step to trust.
9. **A full link queue.** The newest message is the most useful one.
10. **Where the links are built.** The RTL times the 1 ms slots, so the firmware never sees the slot clock, and the simulator uses the C model. `cdslink` keeps its mailboxes, which are internal to it. The cost is one more difference from the C: what is lost when the engine is held up.
11. **Snapshot piece.** The largest snapshot, 35 KB, arrives in 9 ms, within the deadline at both default rates.
12. **Isolation.** Outgoing packets are the only way anything leaves the enclave, so nothing arriving from outside should be able to shape them. Making the diodes separate RTL designs with no signal between them, each with its own Ethernet half and fibre, turns the isolation into a fact about wiring that a tool can check. The first build puts both on one ZCU106 in separate fenced regions. Because a diode's only connections are its ports, the two can later go on separate chips.
13. **Ethernet hardware.** A fibre strand is one-way by nature, while gigabit Ethernet over copper uses every pair in both directions. A vendor MAC handles both directions in one block, so a transmit-only half and a receive-only half are written here.
14. **The counter limit.** A register that accepted any higher value would let the firmware choose which ticks carry a packet: it could let the counter reach the limit, then raise the limit a little whenever it liked. So the first counter and limit are written once and checked, and each later write adds exactly one reserve, as the C's engine does. At most one silent stretch can then begin in every 2^22 counters, and the transmit diode stops and resumes as the C's transmit thread does. A stop lasting until reset would be simpler to prove, but a storage fault would then need an operator.
15. **The date of a key object.** The engine works out a key object's age from two slot counts of the same diode, and counts back from the transmit counter. It never compares the two diodes' counts, so they need no common start or clock, and the diodes can still go on separate chips (decision 12). The cost is a date that can be two slots off, where a shared count would give one.
16. **Alarms.** Anyone on the path can raise the stall and silence alarms without a key, by cutting or flooding the link. A register would make them an unauthenticated input to the engine. An alarm must also reach an operator in every build: a lock-out is acceptable only because an alarm reports it (`formal/README.md`). The stall and silence alarms have two pins, and decision 20 adds a third for floods.
17. **Random source.** The run id, each era's one-time keys and the spacing of the trials all come from it. The ZU7EV's security unit appears to have no random-number generator (to confirm), so the board needs its own source. The firmware tests it at start-up and while running, and conditions its output. A failed test makes the firmware's random call fail, as the C's does when the OS source fails: at start-up the end does not start; later, no snapshot is published, the transmit diode falls back as for a late snapshot (4.1), and the engine tries again. Until the source is assessed, the board runs with test keys only. Which source is open.
18. **A flood of forged or replayed packets.** Someone who can watch the link and add packets to the receive fibre can make the readable receive diode lose blocks: it can turn away about 21,000 forged forward packets a second, or 12,000 replayed ones, and the fibre can deliver about 115,000 (see [Time per packet](#time-per-packet)). `cdslink` on a laptop should withstand the same flood. PROTOCOL-edge.md 5.6 already counts a flood that fills the receiver's queue as a denial of service, to be shed before it reaches the receiver; the FPGA only reaches that point sooner. The harm is to delivery alone: nothing is exposed, and someone who can drop packets on the path can stop delivery anyway. The stall alarm need not fire, because the genuine packets that still arrive restart its clocks, so the receive diode has a flood alarm (decision 20). Keeping up with the fibre needs ChaCha20 and Poly1305 about seventeen times faster: a full fibre delivers a forward packet every 543 cycles, the framing takes about 300 of them, and opening a replayed packet takes 4,127. That breaks the one-operation-at-a-time rule for those modules. Levels 3 and 6 test the limit, and the board injects fewer forged packets than `test_link` does. If the first board is to sit on a network others share, the faster modules move into Phase 3.
19. **Clocks.** A transceiver's transmitter takes data on a clock it gives out, made by its PLL from the reference clock. A diode on any other clock would need a clock crossing for every outgoing packet, in exactly the path where the proofs say on which cycle a packet starts. With the whole transmit diode on the transmitter's clock there is no crossing. The receive diode cannot use the recovered clock, which is not dependable without light, so it gets a free-running clock and the one crossing in `pcs_rx.sv`. The diodes are then on different clocks, which decision 15 allows. A single bus to register blocks on two clocks would need a crossing block connected to both diodes, but the CPU has more than one bus port into the fabric. Phase 1 confirms the arrangement by configuring one channel as a transmitter alone and another as a receiver alone. That check also shows what the two channels share within their quad, which the fencing question depends on, and sets the clock rate: probably 62.5 MHz for gigabit Ethernet, where this plan's first estimates assumed 100 MHz.

    The check ran on the 22nd (`board/zcu106/clock_check.tcl`, Vivado 2026.1) and confirms the arrangement:
    - Two channels at 1.25 Gb/s, one with its receiver powered down and one with its transmitter powered down, place, route and meet timing, both in the SFP+ cages' quad and with the receiver's channel in the next quad.
    - The transmitter's clock and the recovered clock are both 62.5 MHz (a 16-bit word per cycle). The receive diode's free-running clock is half the board's 125 MHz.
    - Each channel uses its own PLL. The two channels share the reference clock and nothing else in the quad: its common PLL block is unused.
    - The one crossing of our own is the receive diode's, as planned. The vendor's wrapper round each channel has crossings of its own, for its reset sequence and PLL calibration, which run on a free-running clock of at most 62.5 MHz. The transmit diode's channel therefore needs that clock too, though the diode's own logic does not.
    - The vendor's generator has no usable setting for a transmitter alone or a receiver alone. It lists one, which its documents do not mention, but refuses every value except two-way. So each channel stays two-way with one half powered down, as checked.
20. **Detecting a flood.** A flood can stop delivery without raising the stall alarm (decision 18), so it needs an alarm of its own. The peer sends at a fixed rate and the fibre is meant to carry nothing else, so the receive diode knows how many frames to expect. The alarm rises when more than twice that many arrive in one era's time, whatever the frames are. That is well below the rate that overloads the diode, so the alarm comes before any loss. It also rises when the receive queue drops a packet, which a short burst can cause without reaching that count. It needs no key, and no choice of packet avoids it. On a network others share, their broadcast frames count too, and the factor may need to be higher there. The alarm reports a flood and sheds nothing: PROTOCOL-edge.md 5.6 leaves shedding to a filter in front of the receiver (Phase 7). It is a pin for the reasons of decision 16: anyone on the path can raise it, so the engine must not read it. `cdslink` has no flood alarm, so this is one more difference from the C, and it changes no packet.

#### Open questions

| Question | Settled by |
| --- | --- |
| **Where the two PSK shares are stored.** PROTOCOL-edge.md 2.1 keeps them in two separate places, so the board needs two stores | Phase 5 |
| **How long the receive diode's output FIFO is.** It must hold what the application leaves unread in normal use, since overflow is lost (decision 6). Measured with the application's reading pattern | Phase 3 |
| **Which transport the application uses after bring-up.** A second pair of one-way fibres, built from the Ethernet halves, keeps the engine as the only part connected to both diodes, but needs two more transceiver channels. PCIe is likelier on the enclave's computer, but a PCIe block serves both directions, and the computer can reset it and change its power state: it would be a second part connected to both diodes, needing a fenced region and limits of its own | When the application is known |
| **Whether the next hop accepts the two fibres.** It sees an ordinary fibre pair with light on both strands, so the link is not one-way from its side. It must run with autonegotiation off and static addresses. Most gigabit fibre ports allow this, but some reportedly keep the port down | Phase 6, with the actual host and switch |
| **How the two diodes are fenced on one chip.** AMD's isolation design flow (XAPP1335) and its checker support Zynq UltraScale+ from Vivado 2018.3. Still to confirm: the area cost, and the transceivers. The ZCU106's two SFP+ cages are on one transceiver quad, which shares a clock block, and the flow's 7-series rules allow a quad in only one fenced region. If that holds here, one diode uses an SFP+ cage and the other a transceiver in another quad, through an SFP+ card on the FMC connector. The alternative is two chips, with the engine links as board wiring. The Phase 1 clock check shows that both arrangements build, and that two channels in one quad share only the reference clock. Whether the flow's checker accepts one quad in two fenced regions is still to confirm | Phase 6 |
| **What else the engine's CPU can reach** (decision 1). Its peripherals include an Ethernet port; it can reload the fabric while running; the JTAG port reaches both it and the fabric. The build must leave the peripherals off, take no clock or reset for the diodes from the CPU, and fence the CPU. Compromised firmware could still try to switch peripherals on or load other logic. A board made for this design would not wire the peripherals, and might not use a hard core | Phase 7: how much secure boot and the chip's protection can lock |
| **Which random source** (decision 17): a device on a Pmod header, or ring oscillators in their own fenced region. A separate device is easier to assess but adds a bus the engine must trust; ring oscillators need no extra part but are harder to assess | Before Phase 5 |
| **Whether the UDP checksum is zero or computed.** IPv4 allows zero, which keeps every header byte fixed | Phase 6 |

### Risks

| Risk | Effect | What the plan does about it |
| --- | --- | --- |
| A slow engine | Late snapshots | If the engine misses its deadline, eras are sealed under `K0` and application data waits. Use the default backend, and measure on a Cortex-A53 before building the external end. Fallbacks: accelerators, or a C change that makes each era's key pair earlier |
| A large receiver | Slow progress, subtle mismatches | The receiver is the largest module (650 lines of C) and the most sensitive to the order of operations. Write one module per C function, and compare with the C after every packet. Fallback: a small second CPU runs the receive control, while RTL keeps the AEAD, the erasure code and the window |
| The C changes | RTL out of step | Start from a tagged commit. The sync manifest and the testbenches that link the C report a mismatch the day it appears |
| The fixed-rate links | Later delivery, lost key objects | A snapshot or era key arrives up to one slot later than through a mailbox, and a held-up engine can lose key objects that `cdslink` would receive again. A slot is 1 ms, against deadlines of 22 and 48 ms. Phase 0 chose queue lengths of 4 with the hold-up scenario. The engine runs bare-metal, so no other software can hold it up |
| Hardware-only faults | Failures no C test shows | Clock crossings, resets and memory timing. Each diode has one clock and one reset, the only crossing (`pcs_rx.sv`) is tested and proved on its own, and Phase 1 confirmed the clocks (decision 19). The whole peer is simulated before it runs on the board |
| A flood of forged or replayed packets | Blocks lost while the flood lasts | Nothing is exposed, and the flood alarm reports it where the stall alarm need not (decision 20). A faster ChaCha20 and Poly1305 come first in Phase 7, or move into Phase 3 if the board will sit on a shared network (decision 18) |
| Our own Ethernet halves | More RTL to get right | Their mistakes show only on real fibre. Each half does the least Ethernet allows: one speed, full frames only, no negotiation. Level 2 tests them against the standard's code tables and known frames, and Phase 6 against a commercial network card |
| The engine joins both diodes | Received data shapes what is sent | The registers limit the engine to keys and key material, and a proof shows it cannot change a packet's timing, length or headers, whatever the firmware does, except for at most one silent stretch per 2^22 counters (decision 14). It never holds application bytes, a second proof shows the application's reading cannot reach it, its only outside input is key objects authenticated under `K0`, and it runs from read-only memory. On the ZCU106 its CPU has powers beyond the registers, left to Phase 7 and a later board (decision 1) |
| Secret-dependent timing | A side channel | Keep the C's constant-time practice: the bitwise GF multiply on plaintext, and fixed cycle counts in the AEAD. Packets leave on the tick whatever was prepared. Two-copy proofs in Phase 4 show both |
| An unfinished proof | Tested, not proved | The induction may lack an invariant, or the receiver may have too much state. Leave memories and cryptography out, prove one module at a time, and take the invariant from the Lean file. Failing that, report the bound reached and call it a bound |
| A drifting assertion | Wrong property proved | Four checks: the table of theorems, the Lean model run as a second reference, the old rules the checker must reject, and the sync manifest |

---

## Reference

### Where each part of the C goes

Every C function of the edge link goes to one of three places: an RTL module, the firmware unchanged, or the firmware through a small adapter.

**The C that becomes RTL** is named in the RTL itself. Each file under `edge/fpga/rtl/` starts with a comment giving the C functions it copies, the spec section and the tests. A file that is not written yet holds only this comment.

**The C that does not become RTL:**

| C (file: functions) | Spec | Where it goes | How it is tested |
| --- | --- | --- | --- |
| `keyframe.c`: `kf_pack_header`, `kf_fragment` | 3.2, 3.3 | Firmware, unchanged | `test_keyframe` on the target CPU |
| `channel.c`: `channel_for`, `channel_key_rows`; `era.c`: `era_channel_at_rate`, `era_carousel_fragments`; the checks in `peer_start` | 3.1, 3.3 | Both: the firmware calls them at start-up, and `gen_pkg.c` calls them at build time to produce the RTL package | The `test_session` and `test_era` cases; the committed package |
| `peer.c`: `peer_step`, `prepare_ahead`, `publish_era`, `take_objects`, `follow_peer_run`, `keep_counter_reserved`, `persist_high_water`, `choose_first_counter` | 4.1, 5.1, 6.2 | Firmware: the same code, using `engine_io.h` (Phase 0) | `test_era` on the target CPU; simulation of the whole peer |
| `peer.c`: `peer_start`, `peer_stop`; `sender_thread.c`: `sender_start`, `sender_stop`; `receiver_thread.c`: `receiver_start`, `receiver_stop` | 5.1, 6 | Firmware start-up, using `engine_io.h`: load the keys, draw the run id, reserve counters, write the first counter and limit, publish the first snapshot, then write `TX_GO` and `RX_GO`. A reset wipes what the stop functions wipe | Simulation of the whole peer; power-cycle tests on the board |
| `era.c`; `core/src/schedule.c`, `exchange.c`; `x25519`, `mlkem768`, `keccak`, `sha256`, `hkdf`, `kdf` | 2.3, 4.1 | Firmware, unchanged, with the default backend (the vendored libraries). The vendored `randombytes.c` is replaced by a stub, because nothing calls it | `test_exchange`, `test_era` and the primitives tests on the target CPU |
| `session.c`: `session_load_keys`, `session_identity` | 2.1 | Firmware. `session_file.c`, which reads the files, is left out (Phase 0) | `test_session` on the target CPU |
| `persist.c` | 5.1 | Firmware, storing to FRAM instead of files | The `test_persist` cases on the target |
| `platform/*.c` |  | A firmware layer for the hardware TRNG and the timer | Health tests of the TRNG |
| `sender_thread.c`, `receiver_thread.c`: the sockets, the waiting for each tick, the receive loop, standard output and standard error |  | Not copied. The Ethernet halves, the tick timer, the application FIFO and the alarm pins replace them |  |
| `main.c`: the command line, the feeder thread, the `DEBUG` printing |  | Not copied. Build parameters, the application FIFO and debug counters replace them |  |

### Layout in the repository

The FPGA code is in `edge/fpga/`, next to the C it copies, using the same folder names where possible. The top-level `Makefile` has the targets `fpga-pkg`, `fpga-pkg-check`, `fpga-sim` and `fpga-sync`, and gains `fpga-formal` in Phase 4 and `fpga-fw` in Phase 5.

```
edge/fpga/
├── Makefile           builds the package, lints the RTL and runs the testbenches (`make fpga-pkg`, `fpga-pkg-check`, `fpga-sim`, `fpga-sync`)
├── README.md          the C-to-RTL map, the differences from the C, how to build and test
├── SYNC               per RTL module: the C files and functions it copies, with the files' git blob hashes; from Phase 4, the Lean files it asserts
├── sync.sh            the script behind `make fpga-sync`
├── gen/               the program that includes the C headers and prints the RTL package
├── rtl/               the RTL of the two diodes
│   ├── pkg/           the package of constants (generated, committed)
│   ├── prim/          the primitives: ChaCha20-Poly1305, GF(2^8) and Reed-Solomon, SHA-256 and HKDF; and a RAM
│   ├── wire/          the packet format: header, symbol, seal and open
│   ├── tx/            the sending side: the sender, its tick timer and its register block (transmit diode only)
│   ├── rx/            the receiving side: the receiver, its window, era keys and alarms, and its register block (receive diode only)
│   ├── mbox/          the fixed-rate links to the engine, and the application FIFOs
│   ├── net/           the Ethernet halves: transmit (transmit diode only); receive, with its queue (receive diode only)
│   └── top/           the two diodes; one top per board, which places them and the application's transport halves, and holds no logic
├── ref/               RTL by others, used only in simulation to check this project's RTL; no part of a diode
├── fw/                the engine firmware: the unchanged C for the Arm core, with `engine_io` over the registers and the platform layer
├── sim/               the Verilator testbenches, which link the C as the reference: per module, per diode and for the whole peer
├── formal/            the proofs on the RTL: SymbiYosys tasks, the two-copy proofs, the old rules the checker must reject, and the table of theorems
└── board/<name>/      constraints, the fences of the two diodes, vendor IP (transceivers, CPU), build scripts
```

New files and changes outside `edge/fpga/`:

- `formal/CdsLink/Store.lean`, with a section in `formal/README.md`
- done: `core/src/session_file.c`, the `KDF_LABEL_` names in `kdf.h`, `edge/tests/test_golden.c`, `edge/src/sender_thread.c` and `receiver_thread.c`, `edge/include/engine_io.h` with `engine_io_threads.h` and `edge/src/engine_io_threads.c`, the rules of the fixed-rate links in PROTOCOL-edge.md 6.3, `formal/CdsLink/Links.lean`, the links' C model `edge/tests/engine_io_links.h` and `engine_io_links.c`, `SPEC/REGISTERS-edge.md`, and `edge/fpga/gen/gen_pkg.c` with the package it prints
