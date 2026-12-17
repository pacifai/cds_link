# FPGA plan for the cds_link edge link

Revised December 17, 2026

## Summary

This plan describes how to build one end of the edge link on an FPGA, as two data diodes. The edge link already has two software implementations: a C program, `cdslink`, and a Python reference. The FPGA must exchange packets with both.

The FPGA end has three parts:

- **The transmit diode** is hand-written RTL. It turns application bytes into packets and sends them. It has a network transmitter and no receiver, so nothing from the network can reach it.
- **The receive diode** is hand-written RTL. It receives packets and turns them back into application bytes. It has a network receiver and no transmitter, so it can send nothing to the network.
- **The engine** is firmware on a CPU inside the FPGA. It makes the new keys for each era, using X25519 and ML-KEM-768, and stores the counters that must survive a restart. The firmware is the existing C code, compiled without changes.

The two diodes are separate designs. They share no logic and no signal, down to the network port: each has its own half of an Ethernet MAC and its own optical fibre. Only the engine is connected to both, by one-way links that send at a fixed rate. The key exchange needs that connection: the reply to a key the peer sends must go out in the other direction.

`cdslink` is already organised in three parts, called transmit, receive and engine. They run as separate threads and pass messages through mailboxes (PROTOCOL-edge.md section 6). On the FPGA, each RTL module is a copy of one C function, and the mailboxes become the one-way links.

The plan has four goals:

| Goal | How the plan meets it |
| --- | --- |
| Sending and receiving are isolated from each other | The two diodes are separate RTL designs, each with network hardware that works in one direction only. A build check fails if any signal joins them, and proofs show what the engine can and cannot pass between them |
| The RTL is readable first, and optimized later | Each RTL module copies one C function, uses the C's names, and does one operation at a time. This is fast enough: a forward packet takes about 57 µs of work, and at the default rate a packet is due every 500 µs |
| The RTL is easy to update when the C changes | The RTL's constants are generated from the C headers. A manifest lists which C code each RTL module copies, and reports the modules whose C has changed. The testbenches run the current C beside the RTL and compare the results, which this plan calls co-simulation |
| The FPGA is compatible with the C and the Python | Compatibility is tested at six levels. The lowest uses test vectors written by the Python. The highest runs the board against `cdslink` and against the Python on a real network |

Tests cover only the inputs they try. So the plan also proves properties of the RTL for every possible input. These are the properties that `formal/` already proves in Lean about models of the protocol: for example, that the receiver never delivers a block twice. Two parts of this plan are new to the protocol, the fixed-rate links and the counter store, and each gets a new Lean model.

The work is in phases. Phase 0 prepares the C code and changes no packet. Phases 1 to 6 build and test the RTL, the proofs, the firmware and the board.

Twelve of the thirteen decisions are taken, including the board, an AMD ZCU106, and the two diodes. Decision 8, the choice of formal tools, is proposed but not yet taken. Seven smaller questions are open. All are listed under [Decisions](#decisions).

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

The FPGA is one end of the edge link, protocol version 9, in quantum-safe mode. Whether it is the enclave end or the external end is fixed when the FPGA is built, and so are both packet rates.

The enclave end is built first. The proofs in `formal/` assume that the enclave's sender is trusted hardware (assumption A1, in `Exfil.lean`), and the FPGA is that hardware. The same design can later be built as the external end.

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

- **The transmit diode** is RTL. It takes application bytes and sends one packet on every tick.
- **The receive diode** is RTL. It takes packets from the network and delivers application bytes.
- **The engine** is firmware. It makes the keys for each era. It never handles application bytes or packets.

Each diode is a complete design with its own top-level module, its own cipher, memories and registers, and its own network port. Nothing in a diode's RTL assumes that the other diode is on the same chip.

### What each diode cannot do

| | Transmit diode | Receive diode |
| --- | --- | --- |
| Network hardware | A transmitter only | A receiver only |
| Receive from the network | No: it has no receiver | Yes |
| Send to the network | Yes | No: it has no transmitter |
| Application bytes | Takes them in | Gives them out |
| Signals to or from the other diode | None | None |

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

The engine is connected to the two diodes by four fixed-rate links. They are the four arrows at the engine in the figure:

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

The diodes also share the board's clock source, its reset and its power, and the enclave application is connected to both.

## Design rules

### Sending and receiving are isolated from each other

- **Each diode is its own top-level module.** `tx_diode.sv` and `rx_diode.sv` are simulated, proved and built separately. Neither instantiates the other, and no module instance is shared.
- **A diode's ports are fixed.** They are its clock, its reset, its registers for the engine, its application port and its transceiver half. The transmit diode has no input from the network. The receive diode has no output to it.
- **The board's top-level module only places the parts.** It contains the two diodes, the CPU and the transceivers, and no logic of its own. `make fpga-sim` fails if it contains a signal that joins the two diodes.
- **On the chip, each diode has its own fenced region.** Only the declared ports cross the fence (Phase 6).
- **The engine is the only part connected to both.** It reaches each diode through that diode's registers, and the registers limit what it can pass ([The registers](#the-registers)).

### The RTL is readable first, and optimized later

- **Each RTL module copies one C function or file.** Modules, states and signals have the C's names. For example, `rx_window.sv` holds `next_block`, `high_block`, `later_packets`, `present` and `k0_rows`, which are the fields of `rx_window_t` in the C.
- **Every module starts with a header comment.** It names the C function the module copies and the section of the spec, and lists anything the module does differently from the C.
- **Each state of a state machine is one step of the C function.** The states are in the C's order, and each has a comment quoting the C line it implements.
- **A module does one operation at a time.** Datapaths are 32 bits wide. There is no pipelining and no unrolling of rounds. Modules do not share hardware, so each diode has its own AEAD, hashes and memories.
- **Memories are laid out like the C arrays.** Block `b` is in slot `b % WINDOW_BLOCKS`, and within it symbol `i`, byte `n`.
- **Each diode has one clock and one synchronous reset.** Both diodes take their clock from the board's oscillator. There is one clock crossing, in the receive diode's `pcs_rx.sv`, from the clock recovered from the fibre.
- **The RTL contains no literal numbers.** Every constant comes from a generated package.
- **Style is checked by tools.** `make fpga-sim` runs Verilator's lint at `-Wall` and the Verible formatter before any test.
- **Each Lean theorem about a module is written as an assertion in that module.** The assertion has the theorem's name: `insert_never_evicts_complete` is in `rx_window.sv`. The simulation checks the assertions in every test, and Phase 4 proves them. They are written as immediate assertions inside clocked blocks, because Verilator and the open-source Yosys front ends can all read that form.
- **Storage is kept apart from control.** Every data memory is an instance of one plain module, `prim/ram.sv`. Every use of the AEAD or a hash goes through the ports of that primitive. A proof can then ignore the stored bytes and the cryptography, and consider only the registers that decide what happens: `present`, the counts, the block numbers and the clocks.
- **The RTL wipes what the C wipes.** Wherever the C calls `secure_zero` on a key, a symbol or a slot, the RTL clears the matching register or memory. The co-simulation compares the two.
- **Optimization waits until after Phase 6.** An optimized module has the same ports as the readable module it replaces. The readable module is kept as the reference, and the two are checked to be equivalent where the checker can do so. The C primitives already work this way: the fast `gf_mul` is checked against the readable `gf_mul_bitwise`.

Copying the C one function at a time is possible because the C was written under the repository's rules for code headed to hardware (`docs/BUILDING.md`): no allocation, loops of fixed length, and bit-level operations.

### The RTL is easy to update when the C changes

1. **The most likely changes need no RTL.** The key exchange and the era schedule are firmware, compiled from the unchanged C. A change to them needs only a firmware rebuild.
2. **The constants are generated.** A small C program, `gen_pkg.c`, includes `constants.h`, `exchange.h`, `schedule.h`, `rs.h` and `kdf.h`, and prints the RTL package `cds_edge_pkg.sv`.
   - It calls `channel_for()`, `channel_key_rows()` and `era_channel_at_rate()` for the role and rates of the build.
   - It refuses any configuration that `peer_start` would refuse.
   - It prints the HKDF labels.
   - Compiling it checks every `_Static_assert` in those headers.

   `make fpga-pkg` regenerates the package. The package is committed, and `make fpga-sim` fails if the committed copy differs from a fresh one.
3. **A sync manifest records what each module copies.** For each RTL module it lists the C files and functions the module copies, and the Lean files whose theorems the module asserts. It stores the git blob hash of each file at the time the module was last checked against it. `make fpga-sync` reports every module whose C or Lean file has changed since then.
4. **The testbenches run the current C.** Each Verilator testbench links the C and compares the RTL's results with it. If the C changes and the RTL has not followed, the test of the affected module fails.
5. **Changes start in the C.** A protocol change is made in the C first, together with its tests and the Python. The RTL is then changed to match. No change starts in the RTL.

The spec lists several changes as open. The table shows what each would require on the FPGA:

| Possible change to the C (section of PROTOCOL-edge.md) | What changes on the FPGA |
| --- | --- |
| Bind the transcript into `era_secret` (8, Open) | The firmware is rebuilt. No RTL changes |
| Use 2 or 3 backward key rows (8, Open) | The package is regenerated and the firmware rebuilt |
| Change any constant: `KEEP_DK`, `STALL_ERAS`, `REORDER_WINDOW`, `LOSS_TIMEOUT_BLOCKS`, the packet sizes | The package is regenerated and the firmware rebuilt |
| Wipe an era key once the window leaves its era (8, Open) | The retire rule in `rx_era_keys.sv` changes |
| Add a direction label to `K0` (4.2, 8) | The labels in the package change, and the firmware is rebuilt |
| Draw the key-row positions from `K0` (5.2, hardening) | The carousel placement in `tx_build.sv` and the key-row test in `receiver.sv` change |

### The FPGA is compatible with the C and the Python

- **The packets are the same.** The header, symbol, AEAD, Reed-Solomon code, key frames, carousel and era schedule use the same constants and algorithms as the C. They are defined in PROTOCOL-edge.md and nowhere else.
- **The key files are the same.** The firmware reads the format that `secure_link.py --keygen` writes, so one provisioning tool serves all three implementations.
- **The counter rules are the same.** The persisted counter is an 8-byte big-endian value, reserved 2^22 counters ahead and written before use (5.1). The FPGA keeps it in non-volatile memory instead of a file.
- **Where the C and the Python differ internally, the FPGA follows the C.** There are two such differences: the C detects loss by counting packets rather than by time, and the C has no delay alarm. Neither affects the packets, so neither affects compatibility with the Python.
- **Compatibility is tested at six levels**, described under [Verification](#verification).

## The interface between firmware and datapath

The engine reaches the two diodes only through the functions declared in one header, `edge/include/engine_io.h`. The header has three implementations:

- in `cdslink`, threads and atomic variables
- in the Verilator co-simulation, a bridge to the simulated RTL
- on the FPGA, memory-mapped registers

The guard uses the same method. Its header `fw/csr.h` is implemented by the guard's C model today and will be implemented by registers later (`SPEC/REGISTERS.md`). The edge link's registers will be specified in a new file, `SPEC/REGISTERS-edge.md`. The register offsets will be assigned when the RTL is written.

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

- **The firmware cannot read a key back.** No register returns `K0`, a data key, an era key, the PSK or the static secret. There is one exception, which the C has too: each key object contains the root secret of the peer's run. This gives the firmware nothing new, because the firmware holds the PSK and the static secret and can derive that root itself.
- **The firmware never sees application bytes**, and it cannot send a packet of its own making.
- **The firmware cannot move a packet.** What it writes to the transmit diode changes keys and key material only. It cannot change when a packet leaves, its length or its headers. It can stop the sending altogether, by not raising `COUNTER_LIMIT`.
- **The firmware can read traffic counters only in debug builds.** Traffic counters are a side channel. The C prints them only when built with `DEBUG=1`.

### The fixed-rate links

PROTOCOL-edge.md 6.3 says that in the FPGA the three parts are joined by one-way links, which run at a fixed rate and send decoy messages when they have nothing real to send.

The mailboxes in `cdslink` are not one-way. In a ring, the reader updates a count, and the writer reads that count to see whether the ring is full. In the snapshot box, the reader marks the buffer it is copying. In both cases information flows back from the reader to the writer.

`cdslink` keeps its mailboxes unchanged. They connect threads inside one program, and they do not affect the packets. The fixed-rate links are built in two other places:

- in the RTL (Phase 2)
- in a C model that the link simulator uses in place of the mailboxes, behind `engine_io.h` (Phase 0)

Phase 0 also adds the rules of the links to the spec. The RTL is built to behave exactly like the C model, so that in co-simulation the RTL and the C produce identical bytes. The model counts slots in simulated time, not real time, so that the threat scenarios give the same result on every run.

A link follows these rules:

- **Every slot carries one message or one decoy.** The link sends in every slot, whatever the traffic.
- **Nothing flows backwards.** Each side has its own queue. The sending side never learns whether the receiving side took a message.
- **A full queue drops its oldest message.** The newest message is the most useful one: the engine wants the peer's newest `EK`, and the receive diode needs the newest era key for current packets.
- **A slot lasts 1 ms.** This is the engine's step, `ENGINE_STEP_NS`. A message waits at most 1 ms, and an era lasts about a second. The FPGA's clock times the slots. The firmware writes a register and never sees the slot clock.
- **Each diode counts its own slots.** The receive diode stamps each key object with its slot count. The engine reads the transmit diode's counter with that diode's slot count, and works out which transmit counter the stamp corresponds to. No signal runs between the diodes for this.
- **Status values use the same links.** The transmit counter and era, the high-water mark, the adoption count and the counter limit are sampled once per slot.

A snapshot is sent whole once per era, in pieces of 4 KB, one piece per slot:

- A typical snapshot is about 7 KB: one `EK`, two `CT`s and two keys. It takes 2 slots.
- The largest snapshot any channel can need is 35 KB, which is the size of the C's buffers. It takes 9 slots, or 9 ms.
- The snapshot must arrive before the era that uses it. The engine prepares each era 22 ms ahead on the forward channel and 48 ms ahead on the backward channel, at the default rates. Both leave room for 9 ms.
- At higher packet rates the engine has less time. `gen_pkg.c` refuses to build a configuration that leaves less than 9 ms, which is any forward rate above about 4,900 packets a second.

The fixed-rate links behave differently from the mailboxes in one case: when the engine falls behind and the queue of key objects fills.

- In `cdslink`, the receive thread can see that the engine's mailbox is full. It discards the key object, and it receives the object again when the carousel next repeats it.
- On the FPGA, the receive diode sees only its own queue. A key object that is dropped at the engine's side is lost, and nothing sends it again.

Era keys travelling the other way are already lost in this manner in `cdslink` (6.2). The FPGA also dates a key object to the nearest slot, where `cdslink` reads the exact transmit counter. An `EK` that arrives within a slot of the moment the engine prepares an era can therefore be used one era later than in `cdslink`.

Apart from that, while the engine keeps up, no queue fills, and the FPGA sends the packets `cdslink` would send. The C model follows the FPGA in both cases, so the RTL and the model agree exactly.

One question about the links is open: how long the queues at the receiving sides should be, which determines how much is lost when the engine is held up. Phase 0 answers it by running the threat scenario "Holding up the sending engine" on the model with several queue lengths.

## Where the FPGA differs from the C, on purpose

Some of the C's behaviour exists only because it runs on an operating system. The FPGA replaces that behaviour, and changes nothing that the peer can observe. The FPGA's README will list each difference, in the way `edge/tests/README.md` lists the differences between the C and the Python.

| Topic | The C | The FPGA | Why the peer sees no difference |
| --- | --- | --- | --- |
| Role and rates | Set at start-up with `--role`, `--pps`, `--peer-pps` | Set when the FPGA is built | PROTOCOL-edge.md 8 already says that a deployment fixes the rates in hardware |
| Ticks | The thread sleeps and then spins, at real-time priority. A missed tick is skipped | A cycle counter applies the carry rule of `next_interval_ns`. Each packet is prepared early and released on its tick | The rate and the counters are the same. A tick can be missed only if preparing a packet takes too long, and an assertion detects that |
| Network port | One network interface, used in both directions through the kernel | Two one-way fibres, each with its own half of an Ethernet MAC written here. No autonegotiation, ARP or pause frames | The Ethernet frames, and the packets in them, are the same |
| IP and UDP headers | Written by the kernel | Fixed bytes: no options, don't-fragment set, identification 0. The UDP checksum is either zero or computed (open) | The link's own packet is unchanged, and the peer's socket accepts either checksum |
| Receive queue | A 4 MiB socket buffer, which holds about 0.9 s of forward packets | A queue in block RAM, first sized at 32 ms. Packets that overflow it are dropped and counted | A dropped packet is an ordinary loss, the same as when the operating system drops one |
| Poll timeout | `recv` returns every 50 ms | A pulse every `RECEIVE_POLL_US` | The silence alarm fires within `RECEIVE_POLL_US` of its due time in both |
| Mailboxes between the engine and the diodes | Rings whose writer can see when they are full, so a dropped key object is received again later | One-way links at a fixed rate, where a dropped key object is lost ([The fixed-rate links](#the-fixed-rate-links)) | The packets are the same while the engine keeps up. When the engine is held up, the two lose different key objects, and the hold-up scenarios report different counts |
| Dating a key object | The receive thread reads the transmit counter | The receive diode stamps its own slot count, and the engine converts it | The date is the same to within one slot. An `EK` that arrives within a slot of the engine's preparing an era may be used one era later |
| Output | `fwrite` to standard output, which can block | A FIFO to the application. When it is full, the receive diode waits, as `fwrite` does | The behaviour is the same until the receive queue overflows (decision 6) |
| Counter storage | Files, written with `fsync` and rename | FRAM, holding two copies written alternately, each with a check word. A power loss leaves either the old value or the new one | The values and the reserve of 2^22 are the same |
| Key storage | Files, refused if other users can read them | The same text format, in protected storage. Where the two shares of the PSK are kept apart is open | The keys are the same |
| Randomness | `getentropy` | A hardware TRNG, with health tests at start-up and while running | Both give random values |
| Start and stop | Options at start-up. A signal stops the program and wipes its secrets | Power-on or reset starts a new run. A reset wipes every key register and memory | A restart is a new run in both (5.3) |
| Messages | Warnings and alarms on standard error | Status and alarm bits, and a UART log in debug builds | No packet is affected |
| Running without a counter file | Allowed for tests: the first counter is taken from the wall clock | Not offered | This is a test option only |
| Classical mode | Refused unless built with `CLASSICAL_MODE` | Not built | Both software implementations refuse it by default |
| Statistics | Printed when built with `DEBUG=1` | Always counted, but readable only through a debug port in debug builds | No packet is affected |

## Sizing

The readable design fits in the on-chip memory of a mid-size FPGA. At the default rates the datapath is idle most of the time.

The figures in this section are estimates. The memory figures come from the C's buffer sizes, and the cycle counts come from counting the steps of the planned modules. Phase 1 replaces them with measurements.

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

- These sizes are the maxima in `constants.h`, which are large enough for either channel. A build for one role needs less. For example, the enclave end sends the backward channel, whose transmit block and snapshots are several times smaller than the forward channel's.
- The receive queue is the first size to reconsider. It holds 32 ms of forward packets at the default rate. The C's socket buffer holds about 0.9 s.
- The firmware's memory is not in this table. Its deepest call, ML-KEM-768 decapsulation, uses about 8 KB of stack.

### Time per packet

The table counts clock cycles to seal one forward packet of 1,024 bytes, doing one step at a time with a 100 MHz clock:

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

The engine must publish each era's snapshot `PREPARE_AHEAD_BLOCKS` = 2 blocks before the era starts. At the default rates, 2 blocks last 22 ms on the forward channel and 48 ms on the backward channel. This is the engine's deadline. The deadline shrinks as the packet rate rises: at 20,000 forward packets a second it is 2.2 ms.

`make bench-link` measures the key work one end does for one era:

| Machine | Backend | Time per era |
| --- | --- | --- |
| Apple M3 Pro, measured 2026-12-17 | Default (the vendored libraries) | 754 µs: key pair 116, encapsulation 356, decapsulation 283 |
| Apple-silicon MacBook Air, measured | Default | 0.7 ms |
| Apple-silicon MacBook Air, measured | The in-house code | 8.4 ms |
| Cortex-A53 at 1.2 to 1.5 GHz, estimated | Default | 8 to 15 ms |

- The FPGA's CPU is a Cortex-A53. The estimate assumes it is 10 to 20 times slower than the laptop, which is a rule of thumb and not a measurement.
- The firmware uses the default backend. The in-house code is about twelve times slower, and on a Cortex-A53 it would miss both deadlines.
- Phase 5 requires the engine to finish in half the deadline.
  - The enclave end sends the backward channel, so it has 24 ms. The estimate of 8 to 15 ms fits.
  - The external end sends the forward channel, so it has 11 ms. The estimate may not fit.
- The time will be measured on a real Cortex-A53 before the external end is built.

## Verification

Each level reuses tests the repository already has, so the FPGA must pass the same tests as the C. At level 1 the expected values come from the Python and from RFC 8439. At levels 2 and 3 they come from the C, run beside the RTL. At levels 5 and 6 the C's own test programs and interop scripts are run on the hardware.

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
- Every offline threat scenario ends with the same verdict as in the C. That means no FAIL, and a GAP only where the C reports one. Today the C reports one GAP, for replaying the window-reset blocks.

Level 6 passes when all of the following hold, for each role at the default rates:

- The four interop runs pass on both channels: FPGA to C, C to FPGA, FPGA to Python, and Python to FPGA.
- The packet rate is steady, and packet timing is the same when the link is idle as when it is busy. `test_link` checks this with a Welch test. On the board the test compares an idle period with a busy period, so the board does not need the `--insecure-k0-data` option.
- A block that loses as many packets as it has repairs is rebuilt. A block that loses one more is reported as a single hole in the stream.
- Packets recorded from an earlier run are refused when replayed, and the counters survive a power cycle.
- A packet from an unknown run costs the receiver no more than a packet with a bad tag. The cost is measured in cycles with the debug counters.
- Each diode works without the other's fibre. With the incoming fibre unplugged, the transmit diode keeps sending at its rate. With the outgoing fibre unplugged, the receive diode keeps receiving. In both cases the key exchange stops, as the protocol expects.
- The link runs for 24 hours on a clean path with no lost block and no stall alarm.

## Formal verification

The tests show that the RTL agrees with the C on the inputs that were tried. Formal verification proves that the RTL has certain properties for every input. The properties are the ones the Lean theorems in `formal/` state. This work is Phase 4 of the plan and level 4 of the verification. It has four parts:

1. **Proofs on the control modules.** Each Lean theorem about a state machine is proved on the RTL module that contains that state machine.
2. **Two-copy proofs.** These show that some input cannot affect some output. The checker runs two copies of a module with identical inputs except one, and proves that the outputs are equal. For example, the application's bytes cannot change the time of a tick, and a key cannot reach a register that the firmware can read.
3. **New Lean models** of the fixed-rate links and the counter store. The existing Lean models do not cover them.
4. **Checks that connect the Lean, the C and the RTL.** No tool can prove that an RTL assertion states the same thing as a Lean theorem, so other checks are needed.

### How a proof on the RTL corresponds to a Lean proof

- **Both use the same state.** A Lean model keeps only the variables its property depends on. `Window.lean` keeps `next`, `high` and a symbol count per block. The RTL module has registers with the same meaning, under the C's names. The theorem becomes an assertion about those registers.
- **Both use the same method.** A Lean proof finds an invariant and shows that every step preserves it. SymbiYosys does the same on the RTL. It first searches for a counterexample up to a bounded number of steps, and then proves by induction that the property holds for a run of any length. If the induction needs a helper invariant, the `Inv` structure in the Lean file shows what it should be.
- **Both make the same assumptions about cryptography.** The Lean models treat the cryptography as ideal: a symbol either opens or does not. The RTL proofs remove the AEAD, the hashes and the data memories from the design, and let the checker choose any values for their outputs. A property proved this way holds whatever those outputs are.
- **The RTL proof covers more.** Lean counts with unbounded numbers and gives every block its own slot. The RTL has 64-bit counters, and `WINDOW_BLOCKS` slots that are reused, indexed by `b % WINDOW_BLOCKS`. The RTL proof therefore covers counter wrap-around and two blocks that map to the same slot. No Lean model covers these.
- **The RTL proof covers less.** Lean proves a property for every value of the parameters. An RTL proof holds only for the constants in the committed package. `make fpga-formal` therefore runs once for each build, that is, for each role at its rates.

Three rules make the proofs trustworthy:

- **The proofs assume nothing about the firmware.** They hold for any sequence of register writes. Where a property does depend on the firmware's behaviour, the table below says so, and `SPEC/REGISTERS-edge.md` lists what the firmware must do.
- **Every assumption is proved elsewhere.** If the proof of one module assumes something about the module's inputs, the same statement is proved as an assertion in the module that drives those inputs. `make fpga-formal` fails if an assumption has no matching assertion.
- **The checker must reject the old rules.** `formal/` proves that each rule it replaced was wrong (`old_insert_can_drop_complete`, `old_rule_replay_silences_alarm`, `old_rule_junk_keeps_keys`). For each, the proof setup keeps a copy of the RTL module with the old rule, and the checker must find the counterexample. If a proof passed with both the old rule and the new one, it would show nothing.

### What is proved on the RTL

Each row gives the Lean theorems, the RTL modules they are proved on, and the property as it is stated for the RTL.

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
| What the engine can pass to the network. No Lean model | `top/tx_diode.sv` | Two-copy proof. The copies differ only in the contents of the snapshots the firmware writes, with `COUNTER_LIMIT` equal in both. Every packet starts on the same cycle in both, with the same length and the same headers. The packets differ only in the key material and in the keys they are sealed under |
| The isolation of the diodes. No Lean model | `top/tx_diode.sv`, `top/rx_diode.sv`, the board's top-level module | A check of structure, made by the tools on the design they read. The transmit diode has no input from a transceiver, and the receive diode has no output to one. In the board's top-level module, no signal joins the two diodes: each connects only to the clock, the reset, the CPU's bus, its application port and its own transceiver half |
| `Exfil`: `isDataRow` | `tx_build.sv` | Application bytes enter only the symbol of a data row, and at most `appPerSymbol` of them |
| `Links.lean` (new), following the pattern of `Guard/Inbound.takes_invisible` | `mbox/fixed_rate_link.sv`, `mbox/snapshot_link.sv` | Two-copy proof. The copies differ only in when the receiving side takes messages. The sending side sees the same thing in both. Also: one message or one decoy leaves in every slot, in order, and none leaves twice |
| The rules of the register map. No Lean model | `tx/tx_regs.sv` with the transmit diode; `rx/rx_regs.sv` with the receive diode | Two-copy proof. The copies differ only in `K0`, the PSK, the static secret, the data keys, the era keys or the application's bytes. The firmware reads the same values in both, given that the removed primitives return the same outputs in both. Also: a write-once register accepts one write |
| `secure_zero`. No Lean model | Every module that holds a key | After a reset, and after each wipe the C makes, the key registers are zero. For a memory, the checker picks any one address, and the word there is zero when the wipe ends |
| The constant-time rule of `docs/BUILDING.md`. No Lean model | `prim/aead_chacha20poly1305.sv`, `prim/gf256_mul.sv`, `prim/rs_encode_add.sv`, `wire_seal.sv`, `wire_open.sv` | Two-copy proof. The copies differ only in key and data, and finish on the same cycle. `wire_open` takes the same time wherever the first differing tag byte is |
| `next_interval_ns` in `sender.c`. No Lean model | `tick_timer.sv` | The carry stays below one interval, so `n` ticks take `n` intervals, to within one clock cycle |
| `gf_mul_bitwise` | `prim/gf256_mul.sv` | The output equals the bitwise reference for all 65,536 input pairs |

After Phase 6, each optimized module is checked to be equivalent to the readable module it replaces, with the same tools. The check should succeed for small modules. It may not finish for a wide multiplier. In that case the co-simulation is the only check, and the README says so.

### New Lean models

The models in `formal/` follow the spec, and this plan changes the spec in two places. Each change gets a Lean file. The main theorems of each file are added to `scripts/axioms.lean`, so that `make proofs` checks them.

**`Links.lean`** is written in Phase 0, together with the spec change (PROTOCOL-edge.md 6.2, 6.3). It models a fixed-rate link with a queue on each side, and proves that:

- messages arrive in order, and none arrives twice
- a message is lost only when the receiving side's queue is full, and the message lost is the oldest one waiting
- a message waits at most one slot, plus one slot for each message ahead of it in the queue
- what the sending side sees does not depend on when the receiving side takes messages. This is the one-way property. The guard's model proves the same property as `Guard/Inbound.takes_invisible`

The Lean model is written before the C model, so that the rules are proved before anything is built to them.

**`Store.lean`** is written in Phase 4 (5.1). It models the FRAM counter store: two copies, written alternately, each with a check word. It proves that if power is lost at any point during a write, the next read returns either the old value or the new one, and never anything else. The model assumes that a half-written copy fails its check word.

This is the durable write that `Counter.counters_nodup` assumes. Finding 2 in `formal/README.md` shows that the C's files do not always provide it.

### Connecting the Lean, the C and the RTL

- **A table of theorems.** `edge/fpga/formal/README.md` lists each Lean theorem beside the RTL assertion that restates it. `make fpga-formal` fails if a theorem in the table is missing from `scripts/axioms.lean`, or if an assertion in the table was not proved.
- **A comparison of constants.** `Params.lean` evaluates the presets of `constants.h`, and the RTL package is generated from the same header. `make fpga-formal` compares the two sets of values: the fragments per object, the cycle lengths, the era length in blocks, `KEEP_DK` and `KEEP_ERAS`.
- **The Lean model as a second reference in tests.** Some Lean models are executable functions: `Window.insertLoop` and `next`, `Replay.stallStep` and `Budget.step`, `KeySchedule.store` and `retireKeys`. Lean compiles these, and the module's testbench runs them beside the C on random inputs. This tests that the assertion matches the theorem. It does not prove it.
- **The sync manifest.** It names the Lean file behind each assertion, so `make fpga-sync` reports a module when its theorem changes.

### What is not proved

- **That an assertion states the same thing as its theorem.** The assertion is written by hand, reviewed against the table of theorems, and tested as described above.
- **The arithmetic of the primitives.** The correctness of ChaCha20-Poly1305, SHA-256, HKDF and the Reed-Solomon decoder rests on the test vectors from RFC 8439 and the Python, and on comparison with the C, as it does today. A model checker cannot handle Poly1305's multiplier. `formal/README.md` already lists `rs_decode` as not proved correct.
- **`Symbolic`, `Delivery`, `Params`, and the counting argument of `Exfil`.** These are about the protocol and its numbers, not about a circuit, and they stay as they are. The RTL proofs establish parts of assumption A1. Assumption A2, that the link is the enclave's only exit, remains an assumption about the deployment.
- **The firmware.** It is the unchanged C. `formal/README.md` says the C is tested and not proved, and the same applies here. The properties that span runs and crashes (`runs_ordered`, `choose_first_counter`) depend on the firmware.
- **Real time.** The proofs count clock cycles and datagrams. That a cycle lasts 10 ns depends on the oscillator.
- **What passes through the engine.** The engine is connected to both diodes, and it is firmware. The proofs limit what it can do to the packets, whatever it does. They do not show that it passes on only what the key exchange needs.
- **Anything below the RTL.** This includes synthesis, place and route, the fencing of the two diodes on the chip, and the transceivers.
- **Liveness**, apart from the bounded waits above. That the link delivers everything over a faithful network is tested in co-simulation, not proved.

## Phases

Phase 0 changes the C, the spec and the Lean models. It does not change any packet. Each later phase is complete when one verification level passes.

Phases 1, 2, 3 and 5 can proceed in parallel once Phase 0 is complete. Phase 4 can start on a module as soon as that module passes level 2.

| Phase | Work | Complete when |
| --- | --- | --- |
| 0. Prepare the C | Eight steps, listed below | See the list below |
| 1. Primitives | ChaCha20, Poly1305, the AEAD, GF(2^8), Reed-Solomon encode and decode, SHA-256, HKDF | Level 1 passes. The cycle counts are measured, and the estimates in this plan are updated |
| 2. Wire, blocks, key frames, Ethernet | Header and symbol, seal and open, the transmit block, the reorder window, reassembly, the fixed-rate links, the application FIFOs, the two Ethernet halves | Level 2 passes |
| 3. The two diodes | `tick_timer`, `sender`, `receiver`, `rx_era_keys`, `rx_stall`, `rx_trial`, the two register blocks, and the two top-level modules `tx_diode` and `rx_diode` | Level 3 passes in all three pairings, and the isolation check passes |
| 4. Formal proofs | The assertions of Phases 1 to 3, proved with SymbiYosys. The two-copy proofs. `Store.lean`. The table of theorems and the other checks that connect the RTL to the Lean | Level 4 passes. `make fpga-formal` proves every property in the table for a run of any length; if a proof reaches only a bound, the README states the bound. Each old rule produces its counterexample. `make proofs` passes with the new files |
| 5. Engine firmware | The unchanged C, running bare-metal on one Arm core, built with the default backend. `engine_io` implemented with registers. The TRNG, the timer and the FRAM. Key provisioning, with the two shares of the PSK stored in separate places. Then a simulation of the whole peer | Level 5 passes on the target. Each era's snapshot is published within half of its deadline |
| 6. Board | The two transceiver halves and their fibres, the fencing of the two diodes on the chip, the application ports, and bring-up | Level 6 passes for both roles at the default rates |
| 7. Later | The boundary controls (5.6). Wider datapaths for faster forward channels, each checked to be equivalent to its readable module. Secure boot, key storage and a locked JTAG port. Assessment of the TRNG | Each item will have its own plan |

### Phase 0, step by step

1. **Tag a starting commit**, `fpga-phase0-base`. The sync manifest records the file hashes at this commit. A new test, `edge/tests/test_golden.c`, records a digest of every packet that two simulated ends send in one fixed run at this commit. The test fails if a later change alters any packet.
2. **Split `sender.c` and `receiver.c`.** The per-packet code is separated from the sockets, the threads and the printing. Each diode then copies a file that contains no operating-system code.
3. **Add `engine_io.h`**, with its implementation for threads, and change `peer_step` to use it. After this step the engine reaches the transmit and receive code only through this header. Its functions are in two groups, one for each diode.
4. **Specify and model the fixed-rate links**, in three steps: add the rules to PROTOCOL-edge.md 6.3, write the Lean model `formal/CdsLink/Links.lean`, and write the C model that the link simulator uses behind `engine_io.h`. The model also dates key objects as the FPGA does, by slot count. The link simulator can then run in two ways: with the mailboxes, as `cdslink` does, or with the model. `test_golden` runs with the mailboxes. Then choose the queue lengths by running the hold-up scenario on the model.
5. **Give the HKDF labels names in `kdf.h`.** Today they are string literals inside `kdf.c`, where `gen_pkg.c` cannot use them.
6. **Separate the reading of key files from their parsing** in `session.c`. This is the only file access in `core/`, and the firmware has no file system.
7. **Write `gen_pkg.c` and `SPEC/REGISTERS-edge.md`.**
8. **Estimate the engine's time per era on an Arm core.** The estimate is under [Sizing](#time-per-era-in-the-engine). It fits the enclave end, so the FPGA part was chosen on that basis (decision 1). Before Phase 5 builds the external end, the time must be measured on a real Cortex-A53, such as a Raspberry Pi 3 or the board itself.

Phase 0 is complete when:

- `make short-tests`, `make tsan`, `make asan`, `make threats`, `make interop` and `make proofs` all pass, and `make proofs` includes `Links.lean`. No existing test of `cdslink` has been rewritten.
- No packet has changed. This is shown in two ways: `make vectors` regenerates the vectors with no difference, and `test_golden` still passes.
- The engine's time per era on an Arm core has been estimated, and the FPGA part has been chosen.

## Decisions

All dates are in December 2026.

| # | Question | Decision | Reason | Date |
| --- | --- | --- | --- | --- |
| 1 | Board and CPU | An FPGA with a hard Arm core: the AMD Zynq UltraScale+ ZU7EV, on a ZCU106 board | With a hard core, the engine's C runs unchanged at the speed of a real CPU. A soft core would probably need accelerators for X25519 and Keccak, which would be more RTL to keep matched to the C. The ZCU106 has Cortex-A53 cores, more on-chip memory than the 5.3 Mbit estimated here, two SFP+ cages connected to the FPGA fabric (one for each diode), and Pmod headers for the FRAM. Checked on the 17th: the free Vivado edition supports the ZU7EV, and a transceiver channel can be used with its transmitter or its receiver alone, the other half powered down. To confirm when ordering: the memory and connector figures | 14th; the board on the 17th |
| 2 | Language and simulator | SystemVerilog, simulated with Verilator | Verilator testbenches are C++ and can link the C directly, which the comparison with the C depends on. VHDL-2008 with GHDL and cocotb would also work, with more connecting code | 14th |
| 3 | The application ports at the enclave end | Two byte FIFOs inside the FPGA: one into the transmit diode, one out of the receive diode. For bring-up, a UART or a second Ethernet port with fixed framing. PCIe later if needed | Assumption A1 allows software in the enclave to write application bytes and to do nothing else | 14th |
| 4 | Which end to build first | The enclave end | It is the trusted sender that the proofs assume, and its snapshot deadline is easier: 48 ms, against 22 ms at the external end. Meanwhile the external end can remain `cdslink` | 14th |
| 5 | Non-volatile store | FRAM | The high-water mark is written once per era, about 32 million times a year. NOR flash typically endures about 100,000 erase cycles per sector | 14th |
| 6 | What happens when the application reads too slowly | The receive diode waits, as `fwrite` does in the C, and the receive queue fills | This is what the C does. Dropping data at the output would lose data that the C keeps | 14th |
| 7 | Network addressing | The MAC address, IP addresses and ports are fixed when the FPGA is built. Neither diode can use ARP, so the next hop holds a static entry for the FPGA. Both diodes use the same MAC and IP address, so the peer sees one interface | Under assumption A1, the IP and UDP headers belong to the trusted hardware | 14th |
| 8 | Formal tools | SymbiYosys with Yosys for the RTL, using its bounded and induction engines. Lean 4 for the new models, as `formal/` uses now | Both are open source, like Verilator. SymbiYosys reads the assertions that the simulation already checks. A commercial checker would accept more of SystemVerilog, but immediate assertions do not need it | Proposed on the 15th; not yet taken |
| 9 | What a full queue on a fixed-rate link drops | Its oldest message | The newest message is the most useful one | 17th |
| 10 | Where the fixed-rate links are built | In the RTL, which times their 1 ms slots, and in a C model for the simulator. `cdslink` keeps its mailboxes | The firmware never sees the slot clock, and the mailboxes of `cdslink` are internal to it. The cost is one more difference from the C: what is lost when the engine is held up | 17th |
| 11 | Size of a snapshot piece | 4 KB per slot | The largest snapshot, 35 KB, arrives in 9 ms, which is within the deadline at both default rates | 17th |
| 12 | How sending is isolated from receiving | Two data diodes: separate RTL designs with no signal between them, each with its own half of an Ethernet MAC and its own fibre. The first build puts both on one ZCU106, in separate fenced regions | Outgoing packets are the only way anything leaves the enclave, so nothing that arrives from outside should be able to shape them. Separate designs make that a fact about wiring, which a tool can check. Because a diode's only connections are its ports, the two can later go on separate chips | 17th |
| 13 | The Ethernet hardware | Gigabit Ethernet over fibre (1000BASE-X), with a transmit-only half and a receive-only half written here. No vendor MAC | A vendor MAC handles both directions in one block. A fibre strand is one-way by nature. Gigabit Ethernet over copper uses every pair in both directions | 17th |

Decisions 9 to 11 are explained under [The fixed-rate links](#the-fixed-rate-links).

### Open questions

- **Where the two shares of the PSK are stored.** PROTOCOL-edge.md 2.1 keeps them in two separate places, so the board needs two stores.
- **How long the queues of the fixed-rate links are**, and so how much is lost when the engine is held up. Phase 0 measures this with the hold-up scenario at several queue lengths.
- **Whether the next hop accepts the two fibres.** The next hop sees an ordinary fibre pair with light on both strands, so the link is not one-way from its side. It must run with autonegotiation off and hold static addresses. Most gigabit fibre ports allow this, but some have been reported to keep a port down. To be tried in Phase 6 with the host and the switch to be used.
- **How the two diodes are fenced on one chip.** AMD's isolation design flow (XAPP1335) and its checker support the Zynq UltraScale+ family, from Vivado 2018.3. Two things remain to be confirmed. First, the area it costs. Second, the transceivers: the ZCU106's two SFP+ cages are on channels of one transceiver quad, which share a clock block, and the flow's rules for the older 7 series allow a quad in one fenced region only. If the same holds here, one diode uses an SFP+ cage and the other a transceiver of another quad, through an SFP+ card on the FMC connector. The alternative is two chips, with the links to the engine as board wiring.
- **What else the engine's CPU can reach.** The hard Arm core has its own peripherals, and on the ZCU106 they include an Ethernet port. The build must leave them switched off and the isolation flow must fence the CPU, but firmware that has been taken over could try to switch them on. A board made for this design would not wire them.
- **Whether the UDP checksum is zero or computed.** IPv4 allows zero, and zero keeps every header byte fixed. To be settled in Phase 6.
- **How Yosys reads the RTL.** There are three options. Yosys's own reader accepts only a small part of SystemVerilog. The `yosys-slang` plug-in accepts packages, structures and enumerations. `sv2v` translates SystemVerilog to Verilog first. Phase 1 chooses one by trying the first primitive, `gf256_mul`, before the coding style of the other modules is fixed.

## Risks

| Risk | Effect | What the plan does about it |
| --- | --- | --- |
| The engine is too slow on the chosen CPU | Every snapshot is late. Eras are then sealed under `K0`, and application data is held back | The firmware uses the default backend. Phase 0 estimated that the engine fits the enclave end's deadline. The time is measured on a Cortex-A53 before the external end is built. If it is still too slow: add accelerators, or change the C so that each era's key pair is made earlier |
| The receiver is the largest module, and the one most sensitive to the order of operations (650 lines of C) | Slow progress and subtle mismatches with the C | Divide it into one module per C function, and compare with the C after every packet in co-simulation. If that is not enough: a small second CPU runs the receive control, and RTL keeps the AEAD, the erasure code and the window |
| The C changes while the RTL is being written | The RTL no longer matches the C | Start from a tagged commit. The sync manifest and the testbenches that link the C detect a mismatch on the day it appears |
| The fixed-rate links deliver messages later than the mailboxes do, and drop messages that overflow | A snapshot or an era key arrives up to one slot later. When the engine is held up, the FPGA can lose key objects that `cdslink` would receive again | A slot is 1 ms, and the deadlines are 22 and 48 ms. The queue lengths are chosen in Phase 0 with the threat scenarios. On the FPGA the engine runs bare-metal, so no other software can hold it up |
| Faults that only hardware has: clock crossings, resets, memory timing | Failures that no C test can reveal | One clock and one reset in each diode. The only clock crossing is in `pcs_rx.sv`, a small module tested and proved on its own. The whole peer is simulated before it runs on the board |
| The Ethernet halves are written here, not taken from the vendor | More RTL to write and test, in a part where mistakes show only on real fibre | Each half does the least Ethernet allows: one speed, full frames only, no negotiation. Level 2 tests them against the standard's code tables and known frames, and Phase 6 tests them against a commercial network card |
| The engine is connected to both diodes | A fault in the firmware could carry something received into what is sent | The registers limit the engine to keys and key material, and a proof shows it cannot change a packet's timing, length or headers. The engine never holds application bytes |
| Timing that depends on secrets | A side channel in the hardware | The RTL keeps the C's constant-time rules: the bitwise GF multiply on plaintext, and fixed cycle counts in the AEAD. Packets leave on the tick whatever was prepared. Both are proved with two-copy proofs in Phase 4 |
| A proof does not finish, because the induction needs an invariant that has not been found, or because the receiver has too much state | The property remains tested but not proved | Remove the memories and the cryptography from the proof. Prove one module at a time, with each assumption proved as an assertion in the neighbouring module. Take the invariant from the Lean file. If the proof still does not finish, report the bound it reached, and call it a bound |
| An assertion no longer matches the theorem it restates | The proof proves the wrong property | The table of theorems. The Lean model run as a second reference in tests. The old rules, which the checker must reject. The sync manifest |

## Reference: where each part of the C goes

Every C function of the edge link goes to exactly one of three places: an RTL module, the firmware with no change, or the firmware through a small adapter. This table will become the first version of the sync manifest.

In the last column, "compared with the C" means that the testbench runs the C function on the same inputs and compares the outputs.

| C (file: functions) | Spec | Where it goes | How it is tested |
| --- | --- | --- | --- |
| `wire.c`: `wire_pack_header`, `wire_unpack_header`, `symbol_make`, `symbol_parse` | 1 | RTL: `wire_header.sv`, `symbol.sv` | The `test_wire` cases; compared with the C |
| `wire.c`: `wire_seal`, `wire_open`; `chacha20.c`, `poly1305.c`, `chacha20poly1305.c`; `kdf.c`: `nonce_from_counter` | 1 | RTL: `wire_seal.sv`, `wire_open.sv`, `prim/chacha20_block.sv`, `prim/poly1305.sv`, `prim/aead_chacha20poly1305.sv` | RFC 8439; `aead_vectors.h` (from the Python); compared with the C |
| `gf256.c`: `gf_mul_bitwise`, `gf_mul_add_row`; `rs.c`: `rs_init`, `rs_encode_add`, `rs_decode`, `invert` | 1, 5.2 | RTL: `prim/gf256_mul.sv`, `prim/rs_encode_add.sv`, `prim/rs_decode.sv` (Gauss-Jordan elimination, in the C's steps) | `gf256_vectors.h`, `rs_vectors.h` (from the Python); compared with the C |
| `block.c`: `tx_block_begin`, `tx_block_set_source`, `tx_block_add_source` | 3.1, 5.5 | RTL: `tx_block.sv`. `tx_block_build` is not copied, because only the tests call it | The `test_block` cases; compared with the C |
| `block.c`: `rx_window_reset`, `rx_window_insert`, `rx_window_mark_k0`, `rx_window_next`, `deliver` | 4.2 step 5 | RTL: `rx_window.sv` | The `test_block` cases; the theorems of `Window.lean` and `Replay.lean`, proved on the RTL (level 4) |
| `keyframe.c`: `kf_parse`, `kf_reasm_clear`, `kf_reasm_feed`, `kf_reasm_drop`, `kf_reasm_forget_done`, `kf_reasm_prune` | 3.2, 4.2 | RTL: `kf_reasm.sv` | The `test_keyframe` cases; compared with the C |
| `keyframe.c`: `kf_pack_header`, `kf_fragment` | 3.2, 3.3 | Firmware, unchanged | `test_keyframe` on the target CPU |
| `sender.c`: `prepare`, `build_block`, `begin_era`, `take_snapshot`, `leave_out_ct`, `count_sent_symbol` | 4.1, 6.3 | RTL: `sender.sv`, `tx_build.sv`, `tx_era.sv` | Co-simulation: every packet is byte-identical |
| `sender.c`: `next_interval_ns`, `wait_for_tick`, `skip_tick` | 6.3 | RTL: `tick_timer.sv`, with the same carry rule, counted in clock cycles | The rate and timing tests of `test_link` |
| `sender.c`, `receiver.c`: the sockets |  | RTL. In the transmit diode: `net/udp_tx.sv`, `net/mac_tx.sv`, `net/pcs_tx.sv`. In the receive diode: `net/pcs_rx.sv`, `net/mac_rx.sv`, `net/udp_rx.sv`. The IPv4 and UDP headers are fixed | Known frames at level 2; interop |
| `receiver.c`: `receive_turn`, `process_packet`, `drain`, `deliver_block`, `key_frame`, `adopt_run`, `raise_high` | 4.2, 5.3 | RTL: `receiver.sv` | Co-simulation: the offline threat scenarios |
| `receiver.c`: `drain_keys`, `era_key`, `retire_era_keys`, `forget_era_keys` | 4.2 step 6 | RTL: `rx_era_keys.sv` | Co-simulation |
| `receiver.c`: `check_stall_by_count`, `check_stall_by_era`, `check_silence`, `stall_alarm` | 5.6 | RTL: `rx_stall.sv` | The threat scenarios on junk, replays and silence |
| `receiver.c`: `trial_draw`; `session.c`: `run_keys_derive`; `kdf.c`: `kdf_root`, `kdf_packet_key`; `sha256.c`, `hmac_sha256.c`, `hkdf_sha256.c` | 2.2, 5.3 | RTL: `rx_trial.sv`, `prim/sha256.sv`, `prim/hkdf_sha256.sv`, and a separate ChaCha20 block for the random draws | `kdf_vectors.h`; the test of the cost of an unknown run |
| `ring.h`: `ring_put`, `ring_take`, the snapshot box; `stream.c` | 6.2 | RTL: `mbox/fixed_rate_link.sv`, `mbox/snapshot_link.sv`, `mbox/app_fifo.sv`. The links copy the C model from Phase 0, not `ring.h` | The test cases of the link model; the `test_stream` cases |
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
