# The edge link's register map

This map is everything the firmware of an FPGA edge link may do to its two diodes, the transmit side and the receive side.  The firmware runs the engine, the C code that makes each era's keys ([PROTOCOL-edge.md, section 6](PROTOCOL-edge.md#6-the-c-peer)); the design is in [docs/FPGA-PLAN-edge.md](../docs/FPGA-PLAN-edge.md).

In this repository the map exists as C calls.  The engine (`peer_step` in [peer.c](../edge/src/peer.c)) reaches the two sides only through the eight functions of [engine_io.h](../edge/include/engine_io.h).  `cdslink` implements them with threads ([engine_io_threads.c](../edge/src/engine_io_threads.c)), the tests with a model of the FPGA's links ([engine_io_links.c](../edge/tests/engine_io_links.c)), and the FPGA's firmware implements them with the registers below.  This document specifies the registers, their directions and their effects; offsets and widths belong to the RTL.

The registers are in two blocks, one inside each diode, on that diode's clock and bus port.  The engine has no other connection to a diode.

Access: **R** firmware reads, **W** firmware writes, **W1** written once per run (a later write has no effect), **WO** write-only (a read returns zeros).

The registers other than the `ID`, write-once, `GO` and debug registers are ends of the fixed-rate links ([PROTOCOL-edge.md, section 6.3](PROTOCOL-edge.md#63-rules)): a value written crosses at the diode's next slot, and a value read was sampled at its last one.  A slot is `LINK_SLOT_NS` (1 ms).  Constants such as `LINK_SLOT_NS` are those of the generated package [cds_edge_pkg.sv](../edge/fpga/rtl/pkg/cds_edge_pkg.sv).

## The transmit diode

| Register | Access | C call | Contents |
|---|---|---|---|
| `TX_ID` | R | — | `"CDSL"`, wire version 9, the role, both packet rates, build flags (bit 0: a debug build) |
| `TX_RUN_KEYS` | W1, WO | `sender_config_t.keys` | This run's `run_id` (16) and `K0` (32) |
| `TX_FIRST` | W1, before `TX_GO` | `sender_config_t.first_counter`, `counter_limit` | The run's first counter (8) and first counter limit (8) |
| `SNAPSHOT` | WO | `engine_io_publish_snapshot` | A port: one era's snapshot, written in order.  The era (8), the data key (32), the next key (32), then each carousel body as its length (2) and bytes.  At most `SNAPSHOT_BYTES_MAX` bytes |
| `SNAPSHOT_PUBLISH` | W | `engine_io_publish_snapshot` | Any write ends the snapshot and queues it.  The queue holds one, so a snapshot that has not started to cross is replaced by the next.  It crosses in pieces of `LINK_PIECE_BYTES`, one per slot, and the transmit diode uses it from its era's first block |
| `TX_GO` | W | `sender_start` | Starts the diode: a packet leaves on every tick from then on.  No effect unless `TX_RUN_KEYS` and `TX_FIRST` are written, the limit is at or above the first counter, and it is at most one reserve (2^`COUNTER_RESERVE_LOG2` counters) above it |
| `TX_COUNTER` | R | `engine_io_tx_counter` | The counter of the next packet (8), as sampled at the last slot |
| `TX_ERA` | R | `engine_io_tx_era` | The era in progress (8), as sampled at the last slot |
| `COUNTER_LIMIT` | W | `engine_io_raise_counter_limit` | No value.  Each write raises the counter limit by exactly one reserve.  Raises take effect one per slot.  No register lowers the limit or sets it |
| `TX_COUNTERS` | R, debug builds only | `sender_stats_t` | The transmit totals, 64 bits each.  Read as zeros in any other build |

## The receive diode

| Register | Access | C call | Contents |
|---|---|---|---|
| `RX_ID` | R | — | As `TX_ID` |
| `RX_SECRETS` | W1, WO | `receiver_config_t` | The pre-shared key (32), the static secret (32), this end's `run_id` (16), the trial key (32): fresh random bytes that key the random wait between trials of a new peer run ([PROTOCOL-edge.md, section 5.3](PROTOCOL-edge.md#53-a-new-run-of-the-peer)), and the persisted high-water mark (8) with a bit saying whether there is one |
| `RX_GO` | W | the receive thread | Starts the diode.  No effect unless `RX_SECRETS` is written |
| `ERA_KEY_PUT` | WO | `engine_io_put_era_key` | A port: one era key as the peer's `run_id` (16), the era (8) and the key (32), queued for the link.  A status bit says the engine's own queue is full, and a write is then refused.  The receive diode's queue holds `LINK_KEY_QUEUE` keys; when it is full the oldest is dropped, and nothing tells the firmware |
| `KEY_OBJECT` | R | `engine_io_take_key_object` | A port: the oldest key object waiting, and a valid bit; reading it removes it.  One fixed length: the peer's `run_id` (16), that run's root (32), the adoption count at completion (8), the receive diode's slot count at completion (8), the kind (1, `K_EK` or `K_CT`), its number (8), its length (2), and `KEY_OBJ_MAX_BYTES` bytes.  The engine's queue holds `LINK_OBJECT_QUEUE` objects; when it is full the oldest is dropped |
| `RX_SLOT` | R | `engine_io_take_key_object` | The receive diode's slot count (8) |
| `RX_HIGH` | R | `engine_io_rx_high` | The high-water mark (8): the highest peer counter spent, and a bit saying whether there is one, as sampled at the last slot |
| `RX_ADOPTIONS` | R | `engine_io_rx_adoptions` | Peer runs adopted (8), as sampled at the last slot |
| `RX_COUNTERS` | R, debug builds only | `receiver_stats_t` | The receive totals, 64 bits each.  Read as zeros in any other build |

A reset wipes every register and memory that holds a key, in both diodes, and ends the run.

## The alarms are pins

The receive diode drives three pins, and no register shows any of them:

- **stall**: one pulse for each stall alarm ([PROTOCOL-edge.md, section 5.6](PROTOCOL-edge.md#56-security-properties): more than `STALL_ERAS` eras without a usable era key).
- **silence**: high during that pulse if silence raised the alarm.
- **flood**: rises when more than `RX_FLOOD_FRAMES` frames of any kind arrive in one era's time (`RX_ERA_NS`), or when the receive queue drops a packet; falls after one era's time with neither.

Anyone on the path can raise all three without a key, so a register would make them an unauthenticated input to the engine.

## What the firmware must do

The register map limits the firmware whatever it does (next section).  The link's other properties rely on the firmware doing the following, which the RTL does not check unless stated.  The C engine run unchanged as firmware does items 2 to 8 already; the list is for anyone who changes it.

1. **Start in order.**  Write `TX_RUN_KEYS`, `TX_FIRST` and `RX_SECRETS`, publish the first era's snapshot, wait `SNAPSHOT_SLOTS_MAX` slots for it to cross, and only then write `TX_GO`.  A transmit diode started with no snapshot sends its first era under `K0` with no key material.
2. **Draw `run_id` and the trial key fresh** from the entropy source at every start, and derive the root and `K0` from the pre-shared key, the static secret and that `run_id` ([PROTOCOL-edge.md, section 2.2](PROTOCOL-edge.md#22-per-run-keys)).
3. **Choose the first counter** as [PROTOCOL-edge.md, section 5.1](PROTOCOL-edge.md#51-the-persisted-counter) says: the first era boundary at or above the reserve last stored.  The RTL checks only that the first limit is within one reserve of the first counter.
4. **Store a reserve before raising the limit.**  Write `COUNTER_LIMIT` only once the new reserve is in non-volatile memory, so that no counter is used that a restart would not know of.  The firmware may leave the limit where it is; the transmit diode then sends nothing once its counter reaches it, and such a stretch can begin at most once per reserve.
5. **Step the engine at least once per slot** (`peer_step`, every `LINK_SLOT_NS`), so that each era's snapshot is published `PREPARE_AHEAD_BLOCKS` blocks ahead and has `SNAPSHOT_SLOTS_MAX` slots to cross, and so that no queue fills.  A firmware that falls behind loses key objects at its own queue, and its end may start an era before that era's snapshot arrives ([PROTOCOL-edge.md, section 4.1](PROTOCOL-edge.md#41-once-per-era)); no packet's timing, length or header changes.
6. **Date each key object** as `engine_io_take_key_object` documents: its age is `RX_SLOT` less the slot count it carries, and its date is `TX_COUNTER`, read in the same step, less the packets sent in that age.  Never compare `RX_SLOT` with anything of the transmit diode's.
7. **Store the high-water mark** whenever `RX_ADOPTIONS` changes and once per era, and give the stored mark to `RX_SECRETS` at the next start, so that a replayed run is not adopted after a restart ([PROTOCOL-edge.md, section 5.1](PROTOCOL-edge.md#51-the-persisted-counter)).
8. **Hand each era key to `ERA_KEY_PUT`** as soon as a `CT` yields it.  A key the port refuses is lost, and that era's packets will not open.
9. **Check the `ID`s.**  The firmware is built from the same headers as the package.  If the role, the rates or the version of either `ID` differ from its own, it must not start either diode.

## What is not here

- No way to read a key back: no register returns `K0`, a data key, an era key, the pre-shared key or the static secret.  The one exception, shared with the C, is the root of the peer's run inside each key object, which the firmware could derive itself.
- No way to read or supply application bytes, a packet, or a symbol, and no way to send a packet of the firmware's making.
- No way to change when a packet leaves, its length or its headers.  The firmware supplies keys and key material only.  It can leave ticks without a packet only by not raising the counter limit.
- No way to see whether the application is reading: no register shows the output FIFO or its overflow flag.
- No way to see an alarm, or to raise or clear one.
- No way to read a traffic total outside a debug build.  The totals are a side channel, as the C's `DEBUG=1` statistics are.
- No way for one diode's registers to reach the other diode.

These are limits of the RTL.  A CPU built into the FPGA, as on the ZCU106, can reach the fabric without using the registers: it can reload or read back the fabric, and it has peripherals of its own.  The registers do not limit that ([docs/FPGA-PLAN-edge.md](../docs/FPGA-PLAN-edge.md), decision 1).
