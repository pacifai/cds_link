# FPGA plan for the cds_link edge link

Revised December 17, 2026

## Summary

This plan builds one end of the edge link on an FPGA, as two data diodes. The link already has two software implementations, the C program `cdslink` and a Python reference, and the FPGA must exchange packets with both.

The FPGA end has three parts:

- **The transmit diode** is hand-written RTL. It turns application bytes into packets and sends them. It has a network transmitter and no receiver, so nothing from the network can reach it.
- **The receive diode** is hand-written RTL. It receives packets and turns them back into application bytes. It has a network receiver and no transmitter, so it can send nothing to the network.
- **The engine** is firmware on a CPU inside the FPGA: the existing C code, compiled without changes. It makes the new keys for each era, using X25519 and ML-KEM-768, and stores the counters that must survive a restart.

The two diodes are separate designs. They share no logic and no signal, down to the network port: each has its own half of an Ethernet MAC and its own optical fibre. Only the engine is connected to both, by one-way links that send at a fixed rate. The key exchange needs that connection: the reply to a key the peer sends must go out in the other direction.

`cdslink` already has the same three parts, as threads that pass messages through mailboxes (PROTOCOL-edge.md section 6). On the FPGA, each RTL module copies one C function, and the mailboxes become the one-way links.

The plan has four goals:

| Goal | How the plan meets it |
| --- | --- |
| Sending and receiving are isolated from each other | The two diodes are separate RTL designs with one-way network hardware. A build check fails if any signal joins them, and proofs limit what the engine can pass between them |
| The RTL is readable first, and optimized later | Each RTL module copies one C function, uses the C's names, and does one operation at a time. That is fast enough: a forward packet takes about 57 µs of work, and one is due every 500 µs at the default rate |
| The RTL is easy to update when the C changes | Constants are generated from the C headers. A manifest records which C code each module copies, and reports the modules whose C has changed. The testbenches run the current C beside the RTL and compare the results (co-simulation) |
| The FPGA is compatible with the C and the Python | Tested at six levels, from test vectors written by the Python up to the board running against `cdslink` and the Python on a real network |

Tests cover only the inputs they try, so the plan also proves properties of the RTL for every input. They are the properties `formal/` already proves in Lean about models of the protocol, such as that the receiver never delivers a block twice. The two parts new to the protocol, the fixed-rate links and the counter store, each get a new Lean model.

Phase 0 prepares the C code and changes no packet. Phases 1 to 6 build and test the RTL, the proofs, the firmware and the board.

Twelve of the thirteen decisions are taken, including the board (an AMD ZCU106) and the two diodes. Decision 8, the formal tools, is proposed. Eight questions are open ([Decisions](#decisions)).

## Terms

PROTOCOL-edge.md defines the protocol's terms, and this plan uses them as defined there. These are the ones needed to read it:

- **RTL**: the hardware description of the FPGA's logic, written here in SystemVerilog.
- **Firmware**: the program that runs on the CPU inside the FPGA.
- **Enclave end**, **external end**: the two ends of the link. The enclave end is inside the protected network. It receives the forward channel (1,024-byte packets, 2,000 a second by default) and sends the backward channel (256-byte packets, 500 a second).
- **Transmit diode**, **receive diode**: the two RTL designs of one end. The first can only send to the network, and the second can only receive from it.
- **Engine**: the part of one end that runs the key exchange.
- **Era**: about a second of packets. The data keys change every era.
- **`K0`**, **era key**: `K0` seals the packets that carry key material, for a whole run. An era key seals the data packets of one era.
- **`EK`**, **`CT`**: the two messages of the key exchange that produces the next era key.
- **Snapshot**: the message the engine gives the transmit diode for each era. It holds the era's keys and the key material to send.
- **Key object**: an `EK` or `CT` that the receive diode has put together from the peer's packets and passes to the engine.

## Scope

The FPGA is one end of the edge link, protocol version 9, in quantum-safe mode. Its role (enclave or external) and both packet rates are fixed when it is built.

The enclave end is built first: it is the trusted hardware sender that the proofs in `formal/` assume (assumption A1, in `Exfil.lean`). The same design can later be built as the external end.

|  | What | Why |
| --- | --- | --- |
| Included | `edge/`: the wire format, blocks, key frames, sender, receiver, era engine and persisted counters | This is the edge link |
| Included | From `core/`: `exchange`, `schedule`, `session`; ChaCha20-Poly1305, Reed-Solomon over GF(2^8), SHA-256, HMAC, HKDF, the `kdf_` derivations, X25519, ML-KEM-768, Keccak | The edge link calls these |
| Excluded | `guard/`, and what only the guard uses: AES-256-GCM, ML-KEM-1024, the `kdf10_` derivations | The guard is a separate design |
| Excluded | Classical mode | It is deprecated, and switched off in both the C and the Python |
| Excluded | The boundary controls of PROTOCOL-edge.md 5.6: the single exit, the re-timing gate and the outer tag | The spec postpones them. Phase 7 leaves room for them, at the transmit diode's fibre |
| Excluded | The gateways that let many agents share one link | The C does not build them either |
| Simulation only | Keys from a passphrase (`--secret`), and the `--insecure-k0-data` option | `link_sim.h` and the single-peer tests need them. The board build leaves them out and is tested with key files |

## Architecture

![Two data diodes in RTL, joined only by the engine](FPGA-PLAN-edge-architecture.svg)

### The three parts

The transmit diode takes application bytes and sends one packet on every tick. The receive diode takes packets from the network and delivers application bytes. The engine makes the keys for each era, and never handles application bytes or packets.

Each diode is a complete design with its own top-level module, its own cipher, memories and registers, and its own network port. Nothing in a diode's RTL assumes that the other diode is on the same chip.

### The network ports

A vendor Ethernet MAC handles both directions in one block, so the plan does not use one. Each diode has its own half:

| | Transmit diode | Receive diode |
| --- | --- | --- |
| RTL | `udp_tx`, `mac_tx`, `pcs_tx` | `pcs_rx`, `mac_rx`, `udp_rx` |
| Transceiver | The transmitter of one channel. The channel's receiver is powered down and not connected | The receiver of another channel. The channel's transmitter is powered down and not connected |
| Fibre | One strand out, from the first SFP+ cage | One strand in, at the second SFP+ cage, whose laser is switched off |

- **The medium is gigabit Ethernet over fibre** (1000BASE-X). A fibre strand carries light one way. Gigabit Ethernet over copper uses every wire pair in both directions at once, so it cannot be split.
- **To the next hop, the two strands are an ordinary fibre pair.** The next hop must have autonegotiation switched off, because neither diode can answer it.
- **Neither diode speaks any other protocol.** There is no ARP, no pause frame and no ICMP. Addresses are fixed when the FPGA is built (decision 7).

### The links to the engine

Four fixed-rate links connect the engine to the diodes. They are the four arrows at the engine in the figure:

| Link | From | To | Carries |
| --- | --- | --- | --- |
| Snapshot | Engine | Transmit diode | Each era's keys and the key material to send |
| Counter | Transmit diode | Engine | The transmit diode's current packet counter and era |
| Era keys | Engine | Receive diode | The keys that open the peer's packets |
| Key objects | Receive diode | Engine | Each `EK` or `CT` received from the peer |

### What passes from one direction to the other

Nothing passes between the diodes directly. Two things pass through the engine:

- **The key exchange.** The peer's newest `EK` arrives through the receive diode, and the engine's reply to it goes out in a later snapshot. PROTOCOL-edge.md 6.2 requires this path. The engine can change only what a snapshot holds: keys and key material. It cannot change when a packet leaves, how long it is, or its headers ([What is proved on the RTL](#what-is-proved-on-the-rtl)).
- **The date of a key object.** The engine must know when each key object arrived, counted in the transmit diode's packets. In `cdslink` the receive thread reads the transmit counter. On the FPGA the receive diode stamps the key object with its own slot count, and the engine converts that to a transmit counter.

The diodes also share the board's clock source, its reset and its power, and the enclave application is connected to both. The application cannot use the receive diode to reach the engine: the receive diode handles packets at the same pace whether or not the application reads what it delivers ([Design rules](#sending-and-receiving-are-isolated-from-each-other)).

## Design rules

### Sending and receiving are isolated from each other

- **Each diode is its own top-level module.** `tx_diode.sv` and `rx_diode.sv` are simulated, proved and built separately. Neither instantiates the other, and no module instance is shared.
- **A diode's ports are fixed.** They are its clock, its reset, its registers for the engine, its application port and its transceiver half. The transmit diode has no input from the network. The receive diode has no output to it.
- **The board's top-level module only places the parts.** It contains the two diodes, the CPU and the transceivers, and no logic of its own. `make fpga-sim` fails if it contains a signal that joins the two diodes.
- **On the chip, each diode has its own fenced region.** Only the declared ports cross the fence (Phase 6).
- **The engine is the only part connected to both.** It reaches each diode through that diode's registers, and the registers limit what it can pass ([The registers](#the-registers)).
- **The receive diode never waits for the application.** Assumption A1 lets software in the enclave write application bytes and do nothing else, but that software also chooses when to read. If a slow reader could hold up the receive diode, key objects would reach the engine late, and the key material in outgoing packets would change. So when the output FIFO is full, the receive diode discards the bytes that do not fit and sets an overflow flag for the application. The discard is the last step of the data path: a block leaves the reorder window as it would otherwise. The flag wipes no key, and the engine cannot read it.
- **The engine takes in only complete, authenticated key objects.** The receive diode opens every key packet under `K0`, and assembles each `EK` or `CT` itself. The firmware receives an object of one fixed length, with nothing to parse, and only from a sender that holds `K0`.
- **The firmware runs from read-only memory**, and no memory it can write is executable (Phase 5). A fault in the firmware then cannot outlast a reset.

### The RTL is readable first, and optimized later

- **Each RTL module copies one C function or file**, with the C's names for modules, states and signals. For example, `rx_window.sv` holds `next_block`, `high_block`, `later_packets`, `present` and `k0_rows`, the fields of `rx_window_t`.
- **Every module starts with a header comment** that names the C function it copies, the spec section and its tests, and lists anything it does differently. The files under `edge/fpga/rtl/` already hold these comments.
- **Each state of a state machine is one step of the C function**, in the C's order, with a comment quoting the C line it implements.
- **A module does one operation at a time.** Datapaths are 32 bits wide, with no pipelining and no unrolled rounds. Modules share no hardware, so each diode has its own AEAD, hashes and memories.
- **Memories are laid out like the C arrays.** Block `b` is in slot `b % WINDOW_BLOCKS`, and within it symbol `i`, byte `n`.
- **Each diode has one clock and one synchronous reset.** Both diodes take their clock from the board's oscillator. There is one clock crossing, in the receive diode's `pcs_rx.sv`, from the clock recovered from the fibre.
- **The RTL contains no literal numbers.** Every constant comes from a generated package.
- **Style is checked by tools.** `make fpga-sim` runs Verilator's lint at `-Wall` and the Verible formatter before any test.
- **Each Lean theorem about a module is an assertion in that module**, under the theorem's name: `insert_never_evicts_complete` is in `rx_window.sv`. Every simulation checks the assertions, and Phase 4 proves them. They are immediate assertions inside clocked blocks, a form that Verilator and the open-source Yosys front ends can all read.
- **Storage is kept apart from control.** Every data memory is an instance of `prim/ram.sv`, and every use of the AEAD or a hash goes through that primitive's ports. A proof can then leave out the stored bytes and the cryptography, and keep only the registers that decide what happens: `present`, the counts, the block numbers and the clocks.
- **The RTL wipes what the C wipes.** Where the C calls `secure_zero` on a key, a symbol or a slot, the RTL clears the matching register or memory, and the co-simulation compares the two.
- **Optimization waits until after Phase 6.** An optimized module keeps the ports of the readable module it replaces, which stays as the reference. The two are checked to be equivalent where the checker can do so, as the C's fast `gf_mul` is checked against the readable `gf_mul_bitwise`.

Copying one function at a time works because the C follows the repository's rules for code headed to hardware (`docs/BUILDING.md`): no allocation, loops of fixed length, and bit-level operations.

### The RTL is easy to update when the C changes

1. **The most likely changes need no RTL.** The key exchange and the era schedule are firmware, so a change to them needs only a firmware rebuild.
2. **The constants are generated.** A small C program, `gen_pkg.c`, includes `constants.h`, `exchange.h`, `schedule.h`, `rs.h` and `kdf.h`, and prints the RTL package `cds_edge_pkg.sv`.
   - It calls `channel_for()`, `channel_key_rows()` and `era_channel_at_rate()` for the role and rates of the build.
   - It refuses any configuration that `peer_start` would refuse.
   - It prints the HKDF labels.
   - Compiling it checks every `_Static_assert` in those headers.

   `make fpga-pkg` regenerates the package, and `make fpga-sim` fails if the committed copy differs from a fresh one.
3. **A sync manifest records what each module copies**: the C files and functions, and the Lean files whose theorems it asserts, each with its git blob hash when the module was last checked. `make fpga-sync` reports every module whose C or Lean file has changed since.
4. **The testbenches run the current C.** Each Verilator testbench links the C and compares the RTL with it, so a C change that the RTL has not followed fails the affected module's test.
5. **Changes start in the C**, with its tests and the Python. The RTL is then changed to match.

The spec lists several changes as open. Each would require this on the FPGA:

| Possible change to the C (section of PROTOCOL-edge.md) | What changes on the FPGA |
| --- | --- |
| Bind the transcript into `era_secret` (8, Open) | The firmware is rebuilt. No RTL changes |
| Use 2 or 3 backward key rows (8, Open) | The package is regenerated and the firmware rebuilt |
| Change any constant: `KEEP_DK`, `STALL_ERAS`, `REORDER_WINDOW`, `LOSS_TIMEOUT_BLOCKS`, the packet sizes | The package is regenerated and the firmware rebuilt |
| Wipe an era key once the window leaves its era (8, Open) | The retire rule in `rx_era_keys.sv` changes |
| Add a direction label to `K0` (4.2, 8) | The labels in the package change, and the firmware is rebuilt |
| Draw the key-row positions from `K0` (5.2, hardening) | The carousel placement in `tx_build.sv` and the key-row test in `receiver.sv` change |

### The FPGA is compatible with the C and the Python

- **The packets are the same.** The header, symbol, AEAD, Reed-Solomon code, key frames, carousel and era schedule use the C's constants and algorithms, which only PROTOCOL-edge.md defines.
- **The key files are the same.** The firmware reads the format that `secure_link.py --keygen` writes, so one provisioning tool serves all three implementations.
- **The counter rules are the same**: an 8-byte big-endian value, reserved 2^22 counters ahead and written before use (5.1). The FPGA keeps it in non-volatile memory instead of a file.
- **Where the C and the Python differ internally, the FPGA follows the C.** The C detects loss by counting packets rather than by time, and has no delay alarm. Neither affects the packets.

## The interface between firmware and datapath

The engine reaches the two diodes only through the functions of one header, `edge/include/engine_io.h`, which has three implementations:

- in `cdslink`, threads and atomic variables
- in the Verilator co-simulation, a bridge to the simulated RTL
- on the FPGA, memory-mapped registers

The guard uses the same method: its `fw/csr.h` is implemented by its C model today and by registers later (`SPEC/REGISTERS.md`). The edge link's registers will be specified in a new file, `SPEC/REGISTERS-edge.md`, with offsets assigned when the RTL is written.

### The registers

The registers are in two blocks, one inside each diode: `tx_regs.sv` and `rx_regs.sv`. The engine has no other connection to a diode.

| Register | Diode | Firmware access | Carries | The same thing in the C today |
| --- | --- | --- | --- | --- |
| `TX_ID`, `RX_ID` | Each | Read | "CDSL", version 9, the role, both packet rates, build flags | `--role`, `--pps`, `--peer-pps` |
| `TX_RUN_KEYS` | Transmit | Write once, never read | `run_id`, `K0` | `sender_config_t.keys` |
| `RX_SECRETS` | Receive | Write once, never read | The PSK, the static secret, this end's `run_id`, the trial key, the persisted high-water mark | `receiver_config_t` |
| `TX_GO`, `RX_GO` | Each | Write | Starts the diode. The firmware writes `TX_GO` after publishing the first snapshot | `sender_start`, the receive thread |
| `SNAPSHOT`, `SNAPSHOT_PUBLISH` | Transmit | Write | The era, data key, next key and key material. The whole snapshot is sent to the transmit diode over a fixed-rate link | `snapshot_box_write` |
| `TX_COUNTER`, `TX_ERA` | Transmit | Read | The transmit diode's current counter and era | `sender.tx_counter`, `tx_era` |
| `COUNTER_LIMIT` | Transmit | Write; the value can only rise | The highest counter covered by the persisted reserve | `sender.counter_limit` |
| `ERA_KEY_PUT` | Receive | Write port, with a flag that shows when the engine's own queue is full | A peer run, an era and its key | `ring_put(keys_ring)` |
| `KEY_OBJECT` | Receive | Read port, with a valid flag | A completed `EK` or `CT`, the peer run it belongs to, that run's root, the adoption count, and the receive diode's slot count when it was completed | `ring_take(objects)` |
| `RX_HIGH`, `RX_ADOPTIONS` | Receive | Read | The high-water mark, and the number of peer runs adopted | `receiver.high`, `adoptions` |
| `ALARMS` | Receive | Read; reading clears it | The stall alarm, and whether silence raised it | `ALARM stall` on standard error |
| `COUNTERS` | Each | Read, in debug builds only | `sender_stats_t`, `receiver_stats_t` | The `DEBUG` statistics |

The register map also limits what the firmware can do:

- **The firmware cannot read a key back.** No register returns `K0`, a data key, an era key, the PSK or the static secret. The one exception, which the C shares, is the root secret of the peer's run inside each key object. It gives the firmware nothing new: the firmware holds the PSK and the static secret, and can derive that root itself.
- **The firmware never sees application bytes**, and it cannot send a packet of its own making.
- **The firmware cannot move a packet.** What it writes to the transmit diode changes keys and key material only, not a packet's timing, length or headers. It can stop the sending altogether, by not raising `COUNTER_LIMIT`.
- **The firmware cannot see whether the application is reading.** No register shows the state of the output FIFO or its overflow flag.
- **The firmware can read traffic counters only in debug builds**, as the C prints them only when built with `DEBUG=1`. They are a side channel.

### The fixed-rate links

PROTOCOL-edge.md 6.3 says that in the FPGA the three parts are joined by one-way links, which run at a fixed rate and send decoys when they have nothing real to send.

The mailboxes in `cdslink` are not one-way: information flows back from the reader to the writer. A ring's reader updates a count that the writer reads to see whether the ring is full, and the snapshot box's reader marks the buffer it is copying.

`cdslink` keeps its mailboxes, which connect threads inside one program and do not affect the packets. The fixed-rate links are built in two other places:

- in the RTL (Phase 2)
- in a C model that the link simulator uses in place of the mailboxes, behind `engine_io.h` (Phase 0)

Phase 0 also adds the links' rules to the spec. The RTL behaves exactly like the C model, so the two produce identical bytes in co-simulation. The model counts slots in simulated time, so the threat scenarios give the same result on every run.

A link follows these rules:

- **Every slot carries one message or one decoy**, whatever the traffic.
- **Nothing flows backwards.** Each side has its own queue, and the sending side never learns whether the receiving side took a message.
- **A full queue drops its oldest message.** The newest message is the most useful one: the engine wants the peer's newest `EK`, and the receive diode needs the newest era key for current packets.
- **A slot lasts 1 ms**, the engine's step (`ENGINE_STEP_NS`), so a message waits at most 1 ms in an era of about a second. The FPGA's clock times the slots. The firmware writes a register and never sees the slot clock.
- **Each diode counts its own slots.** The receive diode stamps each key object with its slot count. The engine reads the transmit diode's counter with that diode's slot count, and works out which transmit counter the stamp corresponds to. No signal runs between the diodes for this.
- **Status values use the same links.** The transmit counter and era, the high-water mark, the adoption count and the counter limit are sampled once per slot.

A snapshot is sent whole once per era, in 4 KB pieces, one per slot:

- A typical snapshot is about 7 KB (one `EK`, two `CT`s and two keys) and takes 2 slots.
- The largest snapshot any channel can need is 35 KB, the size of the C's buffers. It takes 9 slots, or 9 ms.
- The snapshot must arrive before the era that uses it. At the default rates the engine prepares each era 22 ms ahead on the forward channel and 48 ms ahead on the backward channel, so 9 ms fits.
- A higher packet rate leaves less time. `gen_pkg.c` refuses a configuration that leaves less than 9 ms, which is any forward rate above about 4,900 packets a second.

The links differ from the mailboxes in two cases. The first is when the engine falls behind and the queue of key objects fills:

- In `cdslink`, the receive thread sees that the engine's mailbox is full. It discards the key object, and receives it again when the carousel next repeats it.
- On the FPGA, the receive diode sees only its own queue. A key object dropped at the engine's side is lost, as an era key travelling the other way already is in `cdslink` (6.2).

The second is the date of a key object. The FPGA dates it to the nearest slot, where `cdslink` reads the exact transmit counter. An `EK` that arrives within a slot of the moment the engine prepares an era can therefore be used one era later than in `cdslink`. The timing proofs of `Params.lean` take the exact counter, so `Links.lean` proves that a date one slot off stays within the margin they leave.

Otherwise, while the engine keeps up, no queue fills, and the FPGA sends the packets `cdslink` would send. The C model follows the FPGA in both cases, so the RTL and the model agree exactly.

One question is open: how long the queues at the receiving sides should be, which sets how much is lost when the engine is held up. Phase 0 answers it by running the threat scenario "Holding up the sending engine" on the model with several queue lengths.

## Where the FPGA differs from the C, on purpose

The FPGA replaces the behaviour that exists only because the C runs on an operating system, and changes nothing that the peer can observe. The FPGA's README will list each difference, as `edge/tests/README.md` lists those between the C and the Python.

| Topic | The C | The FPGA | Why the peer sees no difference |
| --- | --- | --- | --- |
| Role and rates | Set at start-up with `--role`, `--pps`, `--peer-pps` | Set when the FPGA is built | PROTOCOL-edge.md 8 already says that a deployment fixes the rates in hardware |
| Ticks | The thread sleeps and then spins, at real-time priority. A missed tick is skipped | A cycle counter applies the carry rule of `next_interval_ns`. Each packet is prepared early and released on its tick | The rate and the counters are the same. A tick can be missed only if preparing a packet takes too long, and an assertion detects that |
| Network port | One network interface, used in both directions through the kernel | Two one-way fibres, each with its own half of an Ethernet MAC written here. No autonegotiation, ARP or pause frames | The Ethernet frames, and the packets in them, are the same |
| IP and UDP headers | Written by the kernel | Fixed bytes: no options, don't-fragment set, identification 0. The UDP checksum is either zero or computed (open) | The link's own packet is unchanged, and the peer's socket accepts either checksum |
| Receive queue | A 4 MiB socket buffer, which holds about 0.9 s of forward packets | A queue in block RAM, first sized at 32 ms. Packets that overflow it are dropped and counted | A dropped packet is an ordinary loss, the same as when the operating system drops one |
| Poll timeout | `recv` returns every 50 ms | A pulse every `RECEIVE_POLL_US` | The silence alarm fires within `RECEIVE_POLL_US` of its due time in both |
| Mailboxes between the engine and the diodes | Rings whose writer can see when they are full | One-way links at a fixed rate ([The fixed-rate links](#the-fixed-rate-links)) | The packets are the same while the engine keeps up. When it is held up, the two lose different key objects, and the hold-up scenarios report different counts |
| Dating a key object | The receive thread reads the transmit counter | The receive diode stamps its own slot count, and the engine converts it | The date is the same to within one slot. An `EK` that arrives within a slot of the engine's preparing an era may be used one era later |
| Output | `fwrite` to standard output, which can block. The receive queue then fills, and packets are lost | A FIFO to the application. When it is full, the receive diode discards the bytes that do not fit and sets an overflow flag (decision 6) | No packet is affected. An application that reads too slowly loses data in both, at different places |
| Counter storage | Files, written with `fsync` and rename | FRAM, holding two copies written alternately, each with a check word. A power loss leaves either the old value or the new one | The values and the reserve of 2^22 are the same |
| Key storage | Files, refused if other users can read them | The same text format, in protected storage. Where the two shares of the PSK are kept apart is open | The keys are the same |
| Randomness | `getentropy` | A hardware TRNG, with health tests at start-up and while running | Both give random values |
| Start and stop | Options at start-up. A signal stops the program and wipes its secrets | Power-on or reset starts a new run. A reset wipes every key register and memory | A restart is a new run in both (5.3) |
| Messages | Warnings and alarms on standard error | Status and alarm bits, and a UART log in debug builds | No packet is affected |
| Running without a counter file | Allowed for tests: the first counter is taken from the wall clock | Not offered | This is a test option only |
| Classical mode | Refused unless built with `CLASSICAL_MODE` | Not built | Both software implementations refuse it by default |
| Statistics | Printed when built with `DEBUG=1` | Always counted, but readable only through a debug port in debug builds | No packet is affected |

## Sizing

The readable design fits in the on-chip memory of a mid-size FPGA, and at the default rates the datapath is idle most of the time. The figures are estimates, from the C's buffer sizes and from counting the steps of the planned modules. Phase 1 replaces them with measurements.

### Memory

| Buffer | Size in the C | Bytes |
| --- | --- | --- |
| Input stream | `STREAM_BYTES` | 262,144 |
| Reorder window | `rx_window_t.slots`: 9 blocks × 22 symbols × 976 | 193,248 |
| Era snapshots: the one in use and the one arriving | 2 × (36 fragments × 973 + keys), the C's worst case | \~70,400 |
| Receive queue, replacing the 4 MiB socket buffer | 64 forward packets (the number is still to be chosen) | 65,536 |
| Transmit block | `tx_block_t`: 22 × 976 | 21,472 |
| Key objects waiting for the engine | 8 × `key_object_t` | \~19,100 |
| Key-frame reassembly | 6 slots × 3,072 | 18,432 |
| Delivered block | 16 × 976 | 15,616 |
| Era keys waiting for the receive diode | 8 × 56 | 448 |
| **Total** |  | **\~665 KB, 5.3 Mbit** |

- These sizes are the maxima in `constants.h`, large enough for either channel. A build for one role needs less: the enclave end sends the backward channel, whose transmit block and snapshots are several times smaller than the forward channel's.
- The receive queue is the first size to reconsider. It holds 32 ms of forward packets at the default rate, against about 0.9 s in the C's socket buffer.
- The firmware's memory is not in this table. Its deepest call, ML-KEM-768 decapsulation, uses about 8 KB of stack.

### Time per packet

Clock cycles to seal one forward packet of 1,024 bytes, one step at a time, with a 100 MHz clock:

| Work | Cycles |
| --- | --- |
| ChaCha20: 17 blocks, at one quarter round per cycle, about 100 cycles each | \~1,700 |
| Poly1305: 64 blocks of 16 bytes, at one 32-bit multiply per cycle, about 35 cycles each | \~2,200 |
| Reed-Solomon: one source symbol added into 6 repairs, at 4 bytes per cycle | \~1,500 |
| Symbol, header and framing | \~300 |
| **Total** | **\~5,700, about 57 µs** |

- **Sending the forward channel at 2,000 packets a second:** 57 µs of work every 500 µs. Without wider datapaths, the transmit diode could reach about 17,000 packets a second.
- **Sending the backward channel at 500 packets a second:** about 1,400 cycles (14 µs) of work every 2 ms.
- **Receiving:** opening a packet costs about as much as sealing it.
  - Trying a packet from an unknown run adds two HKDF computations, about 1,200 cycles. The trial budget of 5.3 limits how often this happens.
  - Rebuilding a forward block that lost 6 source packets costs about 32,000 cycles (0.3 ms). A forward block lasts 11 ms.

### Time per era, in the engine

The engine must publish each era's snapshot `PREPARE_AHEAD_BLOCKS` = 2 blocks before the era starts. At the default rates this deadline is 22 ms on the forward channel and 48 ms on the backward channel. It shrinks as the packet rate rises: at 20,000 forward packets a second it is 2.2 ms.

`make bench-link` measures the key work one end does for one era:

| Machine | Backend | Time per era |
| --- | --- | --- |
| Apple M3 Pro, measured 2026-12-17 | Default (the vendored libraries) | 754 µs: key pair 116, encapsulation 356, decapsulation 283 |
| Apple-silicon MacBook Air, measured | Default | 0.7 ms |
| Apple-silicon MacBook Air, measured | The in-house code | 8.4 ms |
| Cortex-A53 at 1.2 to 1.5 GHz, estimated | Default | 8 to 15 ms |

- The FPGA's CPU is a Cortex-A53, assumed to be 10 to 20 times slower than the laptop. That is a rule of thumb, not a measurement.
- The firmware uses the default backend. The in-house code is about twelve times slower, and would miss both deadlines on a Cortex-A53.
- Phase 5 requires the engine to finish in half the deadline.
  - The enclave end sends the backward channel, so it has 24 ms. The estimate of 8 to 15 ms fits.
  - The external end sends the forward channel, so it has 11 ms. The estimate may not fit.
- The time will be measured on a real Cortex-A53 before the external end is built.

## Verification

Each level reuses tests the repository already has, so the FPGA must pass the same tests as the C. The expected values come from the Python and RFC 8439 at level 1, and from the C, run beside the RTL, at levels 2 and 3. Levels 5 and 6 run the C's own test programs and interop scripts on the hardware.

| Level | What is tested | Where the expected values come from | Where it runs |
| --- | --- | --- | --- |
| 1. Primitives | ChaCha20-Poly1305 seal and open, GF(2^8) multiply, Reed-Solomon encode and decode, SHA-256, HKDF | RFC 8439. Vectors from the Python: `gen_vectors.py` writes them as `.hex` files as well as C headers. Random inputs, compared with the C | Verilator |
| 2. Modules | Header checks, symbols, the transmit block, the reorder window, key-frame reassembly, the fixed-rate links, the Ethernet halves | The test cases of `test_wire`, `test_block`, `test_keyframe`, `test_stream` and the link model. Every call is compared with the C function. For the Ethernet halves: frames with known check sequences, and the code tables of IEEE 802.3 clause 36 | Verilator |
| 3. Diodes | The whole transmit diode and the whole receive diode, each simulated alone as its own top-level module | The link simulator `link_sim.h`, with the RTL replacing `prepare()` and `receive_turn()`. Three pairings are run: RTL to C, C to RTL, and RTL to RTL | Verilator with the C link simulator |
| 4. Proofs | The properties from `formal/`, on the RTL, for every input and for a run of any length. Also the new Lean models | The Lean theorems, rewritten as RTL assertions ([Formal verification](#formal-verification)) | SymbiYosys; Lean |
| 5. Firmware | The engine, the key exchange, the key files, the counter store | `test_exchange`, `test_era`, `test_session`, `test_keyframe`, `test_persist` and the primitives tests, compiled for the target | The target CPU |
| 6. Board | A whole peer on a network, over its two fibres | The four runs of `interop.sh` against `cdslink` and `pipe_tool.py`, using key files from `--keygen` instead of the passphrase. The checks of `test_link`. The two live threat scenarios, through a relay host | The board and a Linux host |

Level 3 passes when:

- Each packet the RTL sends is byte-identical to the packet the C sender makes from the same snapshot, stream and counter.
- The RTL receiver's counters equal the C receiver's counters after every packet.
- The isolation check passes: the board's top-level module has no signal that joins the two diodes.
- Every offline threat scenario ends with the same verdict as in the C: no FAIL, and a GAP only where the C reports one (today, for replaying the window-reset blocks).

Level 6 passes when all of the following hold, for each role at the default rates:

- The four interop runs pass on both channels: FPGA to C, C to FPGA, FPGA to Python, and Python to FPGA.
- The packet rate is steady, and packet timing is the same on an idle link as on a busy one (the Welch test of `test_link`). The board compares an idle period with a busy period, so it does not need the `--insecure-k0-data` option.
- A block that loses as many packets as it has repairs is rebuilt. A block that loses one more is reported as a single hole in the stream.
- Packets recorded from an earlier run are refused when replayed, and the counters survive a power cycle.
- A packet from an unknown run costs the receiver no more than a packet with a bad tag, measured in cycles with the debug counters.
- Each diode works without the other's fibre. With the incoming fibre unplugged, the transmit diode keeps sending at its rate. With the outgoing fibre unplugged, the receive diode keeps receiving. In both cases the key exchange stops, as the protocol expects.
- The link runs for 24 hours on a clean path with no lost block and no stall alarm.

## Formal verification

The tests show that the RTL agrees with the C on the inputs that were tried. Formal verification proves, for every input, that the RTL has the properties the Lean theorems in `formal/` state. It is Phase 4 of the plan and level 4 of the verification, and has four parts:

1. **Proofs on the control modules.** Each Lean theorem about a state machine is proved on the RTL module that contains that state machine.
2. **Two-copy proofs**, which show that an input cannot affect an output. The checker runs two copies of a module whose inputs are identical except one, and proves that the outputs are equal. For example, the application's bytes cannot change the time of a tick, and a key cannot reach a register that the firmware can read.
3. **New Lean models** of the fixed-rate links and the counter store. The existing Lean models do not cover them.
4. **Checks that connect the Lean, the C and the RTL.** No tool can prove that an RTL assertion states the same thing as a Lean theorem, so other checks are needed.

### How a proof on the RTL corresponds to a Lean proof

- **Both use the same state.** A Lean model keeps only the variables its property depends on: `Window.lean` keeps `next`, `high` and a symbol count per block. The RTL module has registers with the same meaning, under the C's names, and the theorem becomes an assertion about them.
- **Both use the same method.** A Lean proof finds an invariant and shows that every step preserves it. SymbiYosys first searches for a counterexample up to a bounded number of steps, and then proves by induction that the property holds for a run of any length. If the induction needs a helper invariant, the `Inv` structure in the Lean file shows what it should be.
- **Both make the same assumptions about cryptography.** The Lean models treat it as ideal: a symbol either opens or does not. The RTL proofs remove the AEAD, the hashes and the data memories, and let the checker choose any values for their outputs, so a property proved this way holds whatever those outputs are.
- **The RTL proof covers more.** Lean counts with unbounded numbers and gives every block its own slot. The RTL has 64-bit counters, and reuses `WINDOW_BLOCKS` slots indexed by `b % WINDOW_BLOCKS`. Only the RTL proof covers counter wrap-around and two blocks that map to the same slot.
- **The RTL proof covers less.** Lean proves a property for every value of the parameters. An RTL proof holds only for the constants in the committed package, so `make fpga-formal` runs once for each build: each role at its rates.

Three rules make the proofs trustworthy:

- **The proofs assume nothing about the firmware.** They hold for any sequence of register writes. Where a property does depend on the firmware, the table below says so, and `SPEC/REGISTERS-edge.md` lists what the firmware must do.
- **Every assumption is proved elsewhere.** What one module's proof assumes about its inputs is proved as an assertion in the module that drives them. `make fpga-formal` fails if an assumption has no matching assertion.
- **The checker must reject the old rules.** `formal/` proves that each rule it replaced was wrong (`old_insert_can_drop_complete`, `old_rule_replay_silences_alarm`, `old_rule_junk_keeps_keys`). The proof setup keeps a copy of each RTL module with its old rule, and the checker must find the counterexample. A proof that passed with both rules would show nothing.

### What is proved on the RTL

| Lean (`formal/CdsLink/`) | RTL | Property proved on the RTL |
| --- | --- | --- |
| `Position`: `counter_of_position`, `index_lt`, `rowKind_spec`, `era_of_block` | `tx_build.sv`, `wire_header.sv` | The block, index and era registers always equal the values obtained from the counter by division. Every index is exactly one of key row, data row and repair |
| `Carousel`: `slot_lt`, `fragAt`, `fragment_repeats_from` | `tx_era.sv`, `tx_build.sv` | Key-row slot `s` of an era carries fragment `(s − s0) mod cycle` of the snapshot in use. The fragment index stays inside that snapshot |
| `KeySchedule`: `no_app_under_K0`, and the sender's half of `key_choice_exact` | `sender.sv`, `tx_build.sv` | A symbol that holds application bytes is never in a key row and is never sealed under `K0` |
| `KeySchedule`: `eraKey_sound`, `eraKey_retired`, `eraKey_evicts` | `rx_era_keys.sv` | A lookup returns a key only from a slot whose stored era equals the era requested. After a retire at era `e`, no slot holds an era `KEEP_ERAS` or more behind `e`. A retired slot is zero |
| `Counter`: `counters_nodup`, within one run | `sender.sv`, `tx/tx_regs.sv` | The transmit counter rises with every packet. No packet leaves with a counter at or above `COUNTER_LIMIT`. `COUNTER_LIMIT` never falls |
| `Window`: `next_gives_up_only_incomplete`, `insert_never_evicts_complete`, `drain_first_head_delivered` | `rx_window.sv` | The three theorems, on the RTL's reused slots. In addition: the `present` bits of a slot all belong to one block, and no two blocks in the window share a slot |
| `Replay`: `window_nodup`, `high_mono` | `rx_window.sv`, `receiver.sv` | `next_block` and the high-water mark never fall during a run, so no block number is delivered twice |
| `Replay`: `adopt_only_newer`, `below_mark_not_adopted` | `receiver.sv` | A run is adopted only on a packet that opened and whose counter is above the mark. The checker may choose any result for `wire_open` |
| `Replay`: `trials_le`, `first_trial_allowed` | `rx_trial.sv` | At least `m` datagrams pass between two trials of the same kind, whatever the random draw |
| `Replay`: `lockout_alarms`, `replays_cannot_silence`, `junk_cannot_silence`, `stale_traffic_wipes_keys` | `rx_stall.sv`, `receiver.sv` | The stall and silence clocks restart only on `RX_INSERTED` or an adoption. Without either, an alarm is raised within `T + 1` datagrams and within `S` poll pulses, and the era keys are zero within `2 (T + 1)` datagrams |
| `Exfil`, assumption A1: one packet on every tick, and a sender fixed before the run | `tick_timer.sv`, `sender.sv`, `net/udp_tx.sv`, `net/mac_tx.sv` | Two-copy proof. The copies differ only in the application's bytes and in when the application writes them. Every packet starts on the same cycle in both, with the same length, the same IP, UDP and link headers, the same key and the same row kind. The packets differ only in the plaintext of data rows and repairs. This holds for any firmware, once `TX_GO` is written |
| What the engine can pass to the network. No Lean model | `top/tx_diode.sv` | Two-copy proof. The copies differ only in the contents of the snapshots the firmware writes, with `COUNTER_LIMIT` equal in both. Every packet starts on the same cycle in both, with the same length and the same headers. The packets differ only in the key material and in the keys they are sealed under. This holds for any firmware, so the bound of `Exfil` does not depend on the firmware being correct |
| `Exfil`, assumption A1: software in the enclave reaches the hardware only through the bytes it writes. No Lean model | `top/rx_diode.sv` | Two-copy proof. The copies receive the same packets and the same era keys, and differ only in when the application reads the output FIFO. Every register the firmware can read holds the same value in both on every cycle: the same key objects, with the same slot counts, and the same status values |
| The isolation of the diodes. No Lean model | `top/tx_diode.sv`, `top/rx_diode.sv`, the board's top-level module | A check of structure, made by the tools on the design they read. The transmit diode has no input from a transceiver, and the receive diode has no output to one. In the board's top-level module, no signal joins the two diodes: each connects only to the clock, the reset, the CPU's bus, its application port and its own transceiver half |
| `Exfil`: `isDataRow` | `tx_build.sv` | Application bytes enter only the symbol of a data row, and at most `appPerSymbol` of them |
| `Links.lean` (new), following the pattern of `Guard/Inbound.takes_invisible` | `mbox/fixed_rate_link.sv`, `mbox/snapshot_link.sv` | Two-copy proof. The copies differ only in when the receiving side takes messages. The sending side sees the same thing in both. Also: one message or one decoy leaves in every slot, in order, and none leaves twice |
| The rules of the register map. No Lean model | `tx/tx_regs.sv` with the transmit diode; `rx/rx_regs.sv` with the receive diode | Two-copy proof. The copies differ only in `K0`, the PSK, the static secret, the data keys, the era keys or the application's bytes. The firmware reads the same values in both, given that the removed primitives return the same outputs in both. Also: a write-once register accepts one write |
| `secure_zero`. No Lean model | Every module that holds a key | After a reset, and after each wipe the C makes, the key registers are zero. For a memory, the checker picks any one address, and the word there is zero when the wipe ends |
| The constant-time rule of `docs/BUILDING.md`. No Lean model | `prim/aead_chacha20poly1305.sv`, `prim/gf256_mul.sv`, `prim/rs_encode_add.sv`, `wire_seal.sv`, `wire_open.sv` | Two-copy proof. The copies differ only in key and data, and finish on the same cycle. `wire_open` takes the same time wherever the first differing tag byte is |
| `next_interval_ns` in `sender.c`. No Lean model | `tick_timer.sv` | The carry stays below one interval, so `n` ticks take `n` intervals, to within one clock cycle |
| `gf_mul_bitwise` | `prim/gf256_mul.sv` | The output equals the bitwise reference for all 65,536 input pairs |

After Phase 6, each optimized module is checked to be equivalent to the readable module it replaces, with the same tools. The check should finish for small modules and may not for a wide multiplier. There the co-simulation is the only check, and the README says so.

### New Lean models

The models in `formal/` follow the spec, which this plan changes in two places. Each change gets a Lean file, whose main theorems are added to `scripts/axioms.lean` so that `make proofs` checks them.

**`Links.lean`** is written in Phase 0, together with the spec change (PROTOCOL-edge.md 6.2, 6.3). It models a fixed-rate link with a queue on each side, and proves that:

- messages arrive in order, and none arrives twice
- a message is lost only when the receiving side's queue is full, and the message lost is the oldest one waiting
- a message waits at most one slot, plus one slot for each message ahead of it in the queue
- a key object dated by slot count is dated at most one slot from the transmit counter that `cdslink` would read, and with that error the timing `Params` proves still holds, such as that a `CT` arrives before the key pair it answers is wiped (`KEEP_DK`)
- what the sending side sees does not depend on when the receiving side takes messages. This is the one-way property. The guard's model proves the same property as `Guard/Inbound.takes_invisible`

The Lean model is written before the C model, so the rules are proved before anything is built to them.

**`Store.lean`** is written in Phase 4 (5.1). It models the FRAM counter store: two copies, written alternately, each with a check word. It proves that after a power loss at any point during a write, the next read returns either the old value or the new one. It assumes that a half-written copy fails its check word. This is the durable write that `Counter.counters_nodup` assumes, and that the C's files do not always provide (finding 2 in `formal/README.md`).

### Connecting the Lean, the C and the RTL

- **A table of theorems.** `edge/fpga/formal/README.md` lists each Lean theorem beside the RTL assertion that restates it. `make fpga-formal` fails if a theorem in the table is missing from `scripts/axioms.lean`, or if an assertion in the table was not proved.
- **A comparison of constants.** `Params.lean` evaluates the presets of `constants.h`, the header the RTL package is generated from. `make fpga-formal` compares the two sets of values: the fragments per object, the cycle lengths, the era length in blocks, `KEEP_DK` and `KEEP_ERAS`.
- **The Lean model as a second reference in tests.** Some Lean models are executable functions: `Window.insertLoop` and `next`, `Replay.stallStep` and `Budget.step`, `KeySchedule.store` and `retireKeys`. The module's testbench runs the compiled functions beside the C on random inputs. This tests that the assertion matches the theorem. It does not prove it.
- **The sync manifest.** It names the Lean file behind each assertion, so `make fpga-sync` reports a module when its theorem changes.

### What is not proved

- **That an assertion states the same thing as its theorem.** The assertion is written by hand, reviewed against the table of theorems, and tested as described above.
- **The arithmetic of the primitives.** That ChaCha20-Poly1305, SHA-256, HKDF and the Reed-Solomon decoder compute the right values rests, as it does today, on the test vectors from RFC 8439 and the Python, and on comparison with the C. A model checker cannot handle Poly1305's multiplier, and `formal/README.md` already lists `rs_decode` as not proved correct.
- **`Symbolic`, `Delivery`, `Params`, and the counting argument of `Exfil`.** These are about the protocol and its numbers, not about a circuit, and they stay as they are. The RTL proofs establish parts of assumption A1. Assumption A2, that the link is the enclave's only exit, remains an assumption about the deployment.
- **The firmware.** It is the unchanged C, which is tested and not proved (`formal/README.md`). The properties that span runs and crashes (`runs_ordered`, `choose_first_counter`) depend on it.
- **Real time.** The proofs count clock cycles and datagrams. That a cycle lasts 10 ns depends on the oscillator.
- **What passes through the engine.** The proofs limit what the firmware can do to the packets, whatever it does, and show that nothing the enclave's software does reaches it. They do not show that it passes on only what the key exchange needs: an `EK` or `CT` is made by the firmware, and the RTL cannot tell a genuine one from other bytes of the same length.
- **Anything below the RTL**: synthesis, place and route, the fencing of the two diodes on the chip, and the transceivers.
- **Liveness**, apart from the bounded waits above. That the link delivers everything over a faithful network is tested in co-simulation, not proved.

## Phases

Phase 0 changes the C, the spec and the Lean models, and no packet. Each later phase is complete when one verification level passes. Phases 1, 2, 3 and 5 can proceed in parallel once Phase 0 is complete, and Phase 4 can start on a module as soon as it passes level 2.

| Phase | Work | Complete when |
| --- | --- | --- |
| 0. Prepare the C | Eight steps, listed below | See the list below |
| 1. Primitives | ChaCha20, Poly1305, the AEAD, GF(2^8), Reed-Solomon encode and decode, SHA-256, HKDF | Level 1 passes. The cycle counts are measured, and the estimates in this plan are updated |
| 2. Wire, blocks, key frames, Ethernet | Header and symbol, seal and open, the transmit block, the reorder window, reassembly, the fixed-rate links, the application FIFOs, the two Ethernet halves | Level 2 passes |
| 3. The two diodes | `tick_timer`, `sender`, `receiver`, `rx_era_keys`, `rx_stall`, `rx_trial`, the two register blocks, and the two top-level modules `tx_diode` and `rx_diode` | Level 3 passes in all three pairings, and the isolation check passes |
| 4. Formal proofs | The assertions of Phases 1 to 3, proved with SymbiYosys. The two-copy proofs. `Store.lean`. The table of theorems and the other checks that connect the RTL to the Lean | Level 4 passes. `make fpga-formal` proves every property in the table for a run of any length; if a proof reaches only a bound, the README states the bound. Each old rule produces its counterexample. `make proofs` passes with the new files |
| 5. Engine firmware | The unchanged C, running bare-metal on one Arm core, built with the default backend. `engine_io` implemented with registers. The TRNG, the timer and the FRAM. Key provisioning, with the two shares of the PSK stored in separate places. The firmware in read-only memory, with no writable memory executable. Then a simulation of the whole peer | Level 5 passes on the target. Each era's snapshot is published within half of its deadline |
| 6. Board | The two transceiver halves and their fibres, the fencing of the two diodes on the chip, the application ports, and bring-up | Level 6 passes for both roles at the default rates |
| 7. Later | The boundary controls (5.6). Wider datapaths for faster forward channels, each checked to be equivalent to its readable module. Secure boot, key storage and a locked JTAG port. Assessment of the TRNG | Each item will have its own plan |

### Phase 0, step by step

1. **Tag a starting commit**, `fpga-phase0-base`. The sync manifest records the file hashes at this commit. A new test, `edge/tests/test_golden.c`, records a digest of every packet that two simulated ends send in one fixed run at this commit, and fails if a later change alters any packet.
2. **Split `sender.c` and `receiver.c`**, separating the per-packet code from the sockets, the threads and the printing. Each diode then copies a file with no operating-system code.
3. **Add `engine_io.h`**, with its implementation for threads, and change `peer_step` to use it. After this step the engine reaches the transmit and receive code only through this header. Its functions are in two groups, one for each diode.
4. **Specify and model the fixed-rate links**: add the rules to PROTOCOL-edge.md 6.3, write the Lean model `formal/CdsLink/Links.lean`, then write the C model that the link simulator uses behind `engine_io.h`. The model also dates key objects by slot count, as the FPGA does, and `Links.lean` proves that this keeps the timing `Params` proves. The link simulator can then run with the mailboxes, as `cdslink` does, or with the model. `test_golden` runs with the mailboxes. Finally, choose the queue lengths by running the hold-up scenario on the model.
5. **Give the HKDF labels names in `kdf.h`.** Today they are string literals inside `kdf.c`, where `gen_pkg.c` cannot use them.
6. **Separate the reading of key files from their parsing** in `session.c`. This is the only file access in `core/`, and the firmware has no file system.
7. **Write `gen_pkg.c` and `SPEC/REGISTERS-edge.md`.**
8. **Estimate the engine's time per era on an Arm core** ([Sizing](#time-per-era-in-the-engine)). The estimate fits the enclave end, so the FPGA part was chosen on that basis (decision 1). The time must be measured on a real Cortex-A53, such as a Raspberry Pi 3 or the board itself, before Phase 5 builds the external end.

Phase 0 is complete when:

- `make short-tests`, `make tsan`, `make asan`, `make threats`, `make interop` and `make proofs` all pass, and `make proofs` includes `Links.lean`. No existing test of `cdslink` has been rewritten.
- No packet has changed: `make vectors` regenerates the vectors with no difference, and `test_golden` still passes.
- The engine's time per era on an Arm core has been estimated, and the FPGA part has been chosen.

## Decisions

All dates are in December 2026.

| # | Question | Decision | Reason | Date |
| - | --- | --- | ------------------------------ | - |
| 1 | Board and CPU | ZCU106 board: AMD Zynq UltraScale+ ZU7EV, with a hard Arm core | With a hard core, the engine's C runs unchanged at the speed of a real CPU. A soft core would probably need accelerators for X25519 and Keccak, which would be more RTL to keep matched to the C. The ZCU106 has Cortex-A53 cores, more on-chip memory than the 5.3 Mbit estimated here, two SFP+ cages connected to the FPGA fabric (one for each diode), and Pmod headers for the FRAM. Checked on the 17th: the free Vivado edition supports the ZU7EV, and a transceiver channel can be used with its transmitter or its receiver alone, the other half powered down. To confirm when ordering: the memory and connector figures | 14th; board 17th |
| 2 | Language and simulator | SystemVerilog, Verilator | Verilator testbenches are C++ and can link the C directly, which the comparison with the C depends on. VHDL-2008 with GHDL and cocotb would also work, with more connecting code | 14th |
| 3 | Application ports | Two byte FIFOs | One FIFO goes into the transmit diode and one comes out of the receive diode, both inside the FPGA. Assumption A1 allows software in the enclave to write application bytes and to do nothing else, so when it reads must have no effect (decision 6). For bring-up, a UART or a second Ethernet port with fixed framing. PCIe later if needed | 14th |
| 4 | First end to build | Enclave | It is the trusted sender that the proofs assume, and its snapshot deadline is easier: 48 ms, against 22 ms at the external end. Meanwhile the external end can remain `cdslink` | 14th |
| 5 | Non-volatile store | FRAM | The high-water mark is written once per era, about 32 million times a year. NOR flash typically endures about 100,000 erase cycles per sector | 14th |
| 6 | A slow application | The receive diode discards what does not fit, and flags it | Waiting, as the C does, would let software in the enclave delay key objects by not reading, and so change what the transmit diode sends. Assumption A1 does not allow that. The cost is that a slow application loses data at the output FIFO, where the C loses packets at the receive queue | 14th; changed 17th |
| 7 | Network addresses | Fixed at build time | The MAC address, IP addresses and ports are fixed, because under assumption A1 the IP and UDP headers belong to the trusted hardware. Neither diode can use ARP, so the next hop holds a static entry for the FPGA. Both diodes use the same MAC and IP address, so the peer sees one interface | 14th |
| 8 | Formal tools | SymbiYosys, Lean 4 | SymbiYosys with Yosys proves the RTL, using its bounded and induction engines. It is open source, like Verilator, and reads the assertions that the simulation already checks. A commercial checker would accept more of SystemVerilog, but immediate assertions do not need it. Lean 4 is for the new models, as `formal/` uses now | Proposed 15th |
| 9 | A full link queue | Drops its oldest message | The newest message is the most useful one | 17th |
| 10 | Where the links are built | RTL and a C model | The RTL times the 1 ms slots, so the firmware never sees the slot clock. The simulator uses the C model. `cdslink` keeps its mailboxes, which are internal to it. The cost is one more difference from the C: what is lost when the engine is held up | 17th |
| 11 | Snapshot piece | 4 KB per slot | The largest snapshot, 35 KB, arrives in 9 ms, which is within the deadline at both default rates | 17th |
| 12 | Isolation | Two data diodes | Outgoing packets are the only way anything leaves the enclave, so nothing that arrives from outside should be able to shape them. The diodes are separate RTL designs with no signal between them, each with its own half of an Ethernet MAC and its own fibre. That makes the isolation a fact about wiring, which a tool can check. The first build puts both on one ZCU106, in separate fenced regions. Because a diode's only connections are its ports, the two can later go on separate chips | 17th |
| 13 | Ethernet hardware | 1000BASE-X over fibre, no vendor MAC | A fibre strand is one-way by nature, and gigabit Ethernet over copper uses every pair in both directions. A vendor MAC handles both directions in one block, so a transmit-only half and a receive-only half are written here | 17th |

Decisions 9 to 11 are explained under [The fixed-rate links](#the-fixed-rate-links).

### Open questions

- **Where the two shares of the PSK are stored.** PROTOCOL-edge.md 2.1 keeps them in two separate places, so the board needs two stores.
- **How long the queues of the fixed-rate links are.** Phase 0 measures what each length loses when the engine is held up ([The fixed-rate links](#the-fixed-rate-links)).
- **How long the receive diode's output FIFO is.** It must hold what the application leaves unread in normal use, since what overflows is lost (decision 6). To be measured in Phase 3 with the application's reading pattern.
- **Whether the next hop accepts the two fibres.** The next hop sees an ordinary fibre pair with light on both strands, so the link is not one-way from its side. It must run with autonegotiation off and hold static addresses. Most gigabit fibre ports allow this, but some have been reported to keep a port down. To be tried in Phase 6 with the host and the switch to be used.
- **How the two diodes are fenced on one chip.** AMD's isolation design flow (XAPP1335) and its checker support the Zynq UltraScale+ family, from Vivado 2018.3. Two things remain to be confirmed. First, the area it costs. Second, the transceivers: the ZCU106's two SFP+ cages are on channels of one transceiver quad, which share a clock block, and the flow's rules for the older 7 series allow a quad in one fenced region only. If the same holds here, one diode uses an SFP+ cage and the other a transceiver of another quad, through an SFP+ card on the FMC connector. The alternative is two chips, with the links to the engine as board wiring.
- **What else the engine's CPU can reach.** The hard Arm core has its own peripherals, and on the ZCU106 they include an Ethernet port. The build must leave them switched off and the isolation flow must fence the CPU, but firmware that has been taken over could try to switch them on. A board made for this design would not wire them.
- **Whether the UDP checksum is zero or computed.** IPv4 allows zero, and zero keeps every header byte fixed. To be settled in Phase 6.
- **How Yosys reads the RTL.** There are three options. Yosys's own reader accepts only a small part of SystemVerilog. The `yosys-slang` plug-in accepts packages, structures and enumerations. `sv2v` translates SystemVerilog to Verilog first. Phase 1 chooses one by trying the first primitive, `gf256_mul`, before the coding style of the other modules is fixed.

## Risks

| Risk | Effect | What the plan does about it |
| --- | --- | ------------------------------ |
| A slow engine | Late snapshots | If the engine misses its deadline on the chosen CPU, eras are sealed under `K0` and application data waits. Use the default backend. Measure on a Cortex-A53 before building the external end. Fallbacks: accelerators, or a C change that makes each era's key pair earlier |
| A large receiver | Slow progress, subtle mismatches | The receiver is the largest module (650 lines of C) and the most sensitive to the order of operations. Write one module per C function, and compare with the C after every packet. Fallback: a small second CPU runs the receive control, and RTL keeps the AEAD, the erasure code and the window |
| The C changes | RTL out of step | Start from a tagged commit. The sync manifest and the testbenches that link the C report a mismatch on the day it appears |
| The fixed-rate links | Later delivery, lost key objects | A snapshot or an era key arrives up to one slot later than through a mailbox, and a held-up engine can lose key objects that `cdslink` would receive again. A slot is 1 ms, against deadlines of 22 and 48 ms. Phase 0 chooses the queue lengths with the threat scenarios. The engine runs bare-metal, so no other software can hold it up |
| Hardware-only faults | Failures no C test shows | These are clock crossings, resets and memory timing. Each diode has one clock and one reset. The only clock crossing is in `pcs_rx.sv`, which is tested and proved on its own. The whole peer is simulated before it runs on the board |
| Our own Ethernet halves | More RTL to get right | The halves are written here, not taken from the vendor, and their mistakes show only on real fibre. Each half does the least Ethernet allows: one speed, full frames only, no negotiation. Level 2 tests them against the standard's code tables and known frames, and Phase 6 against a commercial network card |
| The engine joins both diodes | Received data shapes what is sent | A firmware fault could carry something received into what is sent. The registers limit the engine to keys and key material, and a proof shows it cannot change a packet's timing, length or headers, whatever the firmware does. The engine never holds application bytes, and a second proof shows that the application's reading cannot reach it. Its only outside input is key objects authenticated under `K0`, and it runs from read-only memory |
| Secret-dependent timing | A side channel | Keep the C's constant-time rules: the bitwise GF multiply on plaintext, and fixed cycle counts in the AEAD. Packets leave on the tick whatever was prepared. Two-copy proofs in Phase 4 show both |
| An unfinished proof | Tested, not proved | A proof may not finish because the induction lacks an invariant, or because the receiver has too much state. Leave the memories and the cryptography out of the proof. Prove one module at a time. Take the invariant from the Lean file. Failing that, report the bound reached, and call it a bound |
| A drifting assertion | Wrong property proved | An assertion may stop matching the theorem it restates. Four checks catch this: the table of theorems, the Lean model run as a second reference, the old rules that the checker must reject, and the sync manifest |

## Reference: where each part of the C goes

Every C function of the edge link goes to one of three places: an RTL module, the firmware with no change, or the firmware through a small adapter.

**The C that becomes RTL** is named in the RTL itself. Each file under `edge/fpga/rtl/` starts with a comment that gives the C functions the module copies, the spec section and the tests. The files exist now and hold only these comments. The comments are the first version of the sync manifest.

**The C that does not become RTL** is in this table:

| C (file: functions) | Spec | Where it goes | How it is tested |
| --- | --- | --- | --- |
| `keyframe.c`: `kf_pack_header`, `kf_fragment` | 3.2, 3.3 | Firmware, unchanged | `test_keyframe` on the target CPU |
| `channel.c`: `channel_for`, `channel_key_rows`; `era.c`: `era_channel_at_rate`, `era_carousel_fragments`; the checks in `peer_start` | 3.1, 3.3 | Both. The firmware calls them at start-up. `gen_pkg.c` calls them at build time to produce the RTL package | The `test_session` and `test_era` cases; the committed package |
| `peer.c`: `peer_step`, `prepare_ahead`, `publish_era`, `take_objects`, `follow_peer_run`, `keep_counter_reserved`, `persist_high_water`, `choose_first_counter` | 4.1, 5.1, 6.2 | Firmware: the same code, using `engine_io.h` (Phase 0) | `test_era` on the target CPU; simulation of the whole peer |
| `peer.c`: `peer_start`, `peer_stop`; `sender_start`, `sender_stop`; `receiver_start`, `receiver_stop` | 5.1, 6 | Firmware start-up, using `engine_io.h`: load the keys, draw the run id, reserve counters, publish the first snapshot, then write `TX_GO` and `RX_GO`. A reset wipes what the stop functions wipe | Simulation of the whole peer; power-cycle tests on the board |
| `era.c`; `core/src/schedule.c`, `exchange.c`; `x25519`, `mlkem768`, `keccak`, `sha256`, `hkdf`, `kdf` | 2.3, 4.1 | Firmware, unchanged, built with the default backend (the vendored libraries). The vendored `randombytes.c` is replaced by a stub, because nothing calls it | `test_exchange`, `test_era` and the primitives tests on the target CPU |
| `session.c`: `session_load_keys`, `session_identity` | 2.1 | Firmware. The reading of the file is separated from the parsing (Phase 0) | `test_session` on the target CPU |
| `persist.c` | 5.1 | Firmware, storing to FRAM instead of files | The `test_persist` cases on the target |
| `platform/*.c` |  | A firmware layer for the hardware TRNG and the timer | Health tests of the TRNG |
| `main.c`: the command line, the feeder thread, the `DEBUG` printing |  | Not copied. Build parameters, the application FIFO and debug counters replace them |  |

## Reference: layout in the repository

The FPGA code is in `edge/fpga/`, next to the C it copies, and uses the same folder names where possible. The top-level `Makefile` gains five targets: `fpga-pkg`, `fpga-sync`, `fpga-sim`, `fpga-formal` and `fpga-fw`.

```
edge/fpga/
├── README.md          the C-to-RTL map, the differences from the C, how to build and test
├── SYNC               per RTL module: the C files and functions it copies, the Lean files it asserts, and their git blob hashes
├── gen/
│   └── gen_pkg.c      includes the C headers, prints rtl/pkg/cds_edge_pkg.sv
├── rtl/
│   ├── pkg/           cds_edge_pkg.sv (generated, committed)
│   ├── prim/          chacha20_block, poly1305, aead_chacha20poly1305, gf256_mul,
│   │                  rs_encode_add, rs_decode, sha256, hkdf_sha256, ram
│   ├── wire/          wire_header, symbol, wire_seal, wire_open
│   ├── tx/            tick_timer, tx_block, tx_build, tx_era, sender, tx_regs      (transmit diode only)
│   ├── rx/            rx_window, kf_reasm, rx_era_keys, rx_stall, rx_trial, receiver, rx_regs   (receive diode only)
│   ├── mbox/          fixed_rate_link, snapshot_link, app_fifo
│   ├── net/           udp_tx, mac_tx, pcs_tx (transmit diode only); pcs_rx, mac_rx, udp_rx (receive diode only)
│   └── top/           tx_diode, rx_diode; one top per board, which places them and holds no logic
├── fw/
│   ├── Makefile       builds core/ and edge/src/{era,keyframe}.c unchanged for the Arm core (BACKEND=lib)
│   ├── engine_main.c  the engine loop: peer_step over engine_io
│   ├── engine_io_fpga.c
│   └── platform_fpga.c  TRNG, timer, FRAM, key provisioning
├── sim/
│   ├── tb_*.cpp       per-module Verilator testbenches, which link the C as the reference
│   ├── engine_io_sim.c  the engine run on the host against the RTL
│   └── link_sim_rtl.h   link_sim.h with the RTL diodes in place of the C's
├── formal/
│   ├── README.md      each Lean theorem beside the assertion that restates it; what is removed from the proofs; bounds reached
│   ├── *.sby          one SymbiYosys task per module: bounded search, then induction
│   ├── two_copy_*.sv  the two-copy proofs: ticks, registers, links, cycle counts
│   └── old_rules/     each module with its replaced rule, which the checker must reject
└── board/<name>/      constraints, the fences of the two diodes, vendor IP (transceivers, CPU), build scripts
```

New files and changes outside `edge/fpga/`:

- `edge/include/engine_io.h` and `edge/src/engine_io_threads.c`
- the rules of the fixed-rate links in PROTOCOL-edge.md 6.3, and their C model next to `edge/tests/link_sim.h`
- `SPEC/REGISTERS-edge.md`
- `.hex` output from `core/primitives/tests/gen_vectors.py`
- `formal/CdsLink/Links.lean` and `Store.lean`, each with a section in `formal/README.md`
