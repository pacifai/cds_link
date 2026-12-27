# The guard's register map

This map is everything a guard's firmware may do to its datapath: the whole interface between the two halves of a guard ([PROTOCOL-guard.md, section 5.5](PROTOCOL-guard.md#55-the-separation-rules)).

In this repository the map exists as C calls.  [guard/fw/csr.h](../guard/fw/csr.h) declares them, the control plane ([fw.c](../guard/fw/fw.c)) uses nothing else of the datapath, and [guard/model/csr.c](../guard/model/csr.c) implements them for the C model.  A hardware guard would implement the same header with reads and writes of the registers below.  Offsets and widths are provisional until there is RTL; the set of registers, their directions and their effects are the specification.

Access: **R** firmware reads, **W** firmware writes, **RC** read clears, **WO** write-only (a read returns zeros).

## Status and clocks

| Offset | Register | Access | C call | Contents |
|---|---|---|---|---|
| 0x000 | `ID` | R | — | `"CDSL"`, protocol version 10, role (1 host guard, 2 accelerator guard) |
| 0x008 | `STATUS` | R | `csr_status` | bit 0 `tx_keyed`: the transmit lane has a key.  bit 1 `tx_era_key`: and it is an era key.  bit 2 `rx_keyed`: the receive lane has opened a cell under its key.  bit 3 `rx_era_key`.  bit 4 `link_up`: a policy is loaded, data is enabled, both lanes are on era keys |
| 0x010 | `CELL_TIMES` | R | `csr_status` | Cell times since power-on, 64 bits: the datapath's clock, and the source of the era clock |
| 0x018 | `RX_OPENED` | R | `csr_status` | Cells opened since the last RESTART, 64 bits |
| 0x020 | `ALARMS` | RC | `csr_alarms` | bit 0 tag.  bit 1 protocol.  bit 2 key limit.  bit 3 control overflow.  bit 4 cap.  bit 5 filter.  bit 6 unseal.  Bits 0 to 3 mean the run has ended: the receive lane has wiped its keys (bits 0, 1, 3), or the lane concerned has (bit 2) |
| 0x028 | `RESTART` | W | `csr_restart` | Any write ends the run.  Wiped: both lanes, the seal and unseal roots and the record keys derived from them, the HELLO received, both control queues, every queued TLP (including records the governor still held) and the flow-control state.  The policy is unloaded and data disabled.  Kept: the governor's bucket, its clock, and the sealed window's position (records released since power-on) |

## Configuration (fixed at power-on; firmware reads only)

| Offset | Register | Access | C call | Contents |
|---|---|---|---|---|
| 0x040 | `ERA_CELLS` | R | `dp_config_t` | Cell times per era: what the governor's release clock divides |
| 0x048 | `KEY_CELLS_MAX` | R | `dp_config_t` | The configured limit on the cells one key may seal or open: (1 + grace eras) × `ERA_CELLS`, never more than the constant `KEY_CELLS_MAX` of [PROTOCOL-guard.md, section 2.5](PROTOCOL-guard.md#25-how-much-one-key-may-seal).  A lane that reaches it wipes its key and raises the key-limit alarm.  Firmware cannot write it after power-on, so the limit holds when firmware errs |

## HELLO

| Offset | Register | Access | C call | Contents |
|---|---|---|---|---|
| 0x080 | `HELLO_TX` | W | `csr_hello_set` | The 44 bytes the transmit lane sends as a HELLO cell every cell time it has no key |
| 0x0C0 | `HELLO_RX` | RC | `csr_hello_recv` | The newest well-formed HELLO of the other role received since the last read, and a valid bit |

## Key slots

| Offset | Register | Access | C call | Contents |
|---|---|---|---|---|
| 0x100 | `SLOT_TX` | WO | `csr_slot_write(DIR_TX)` | Key (32), nonce salt (4), and one bit: era key or `K0`.  Fills the transmit lane's *next* slot |
| 0x140 | `SLOT_RX` | WO | `csr_slot_write(DIR_RX)` | The same for the receive lane.  The lane switches to it at the first cell whose epoch bit differs from the key in use (for a run's first key: at the first cell that opens under it) |
| 0x180 | `SLOT_ARM` | W | `csr_slot_arm` | Any write makes the transmit lane's next key the key in use from the next cell on: the epoch bit flips, the key's cell count (what the limit counts) restarts at 0, the old key is overwritten, and `SLOT_TX` may be written again.  No effect without a next key |

No register returns a key, a salt or a counter, and none selects the epoch: a slot's epoch follows from the lane's.

## Control messages

| Offset | Register | Access | C call | Contents |
|---|---|---|---|---|
| 0x200 | `CTRL_TX` | W | `csr_ctrl_send` | A port, not memory: firmware writes one control message (type, length, up to 4,072 bytes) through it, queued for the next CTRL cells; a status bit says the queue of 8 is full |
| 0x208 | `CTRL_RX` | RC | `csr_ctrl_recv` | A port like `CTRL_TX`: the oldest control message received, and a valid bit.  If 8 are waiting when another arrives, the run ends with the control-overflow alarm |

Control messages and HELLOs are the only cell contents firmware ever sees or supplies.

## Policy (accelerator guard; a host guard loads the wire profile, or allow-list rows only)

| Offset | Register | Access | C call | Contents |
|---|---|---|---|---|
| 0x300 | `POLICY` | W | `csr_policy_load` | The policy's 228 canonical bytes ([policy.c](../guard/model/policy.c); allow-list kind bits in [PROTOCOL-guard.md, section 6.5](PROTOCOL-guard.md#65-the-policy-and-its-hash)).  Refused, with a status bit, if `policy_check` refuses it (a guarded policy whose era length is not `ERA_CELLS`; numbers the cap's accounting cannot cover; a window or the restore base not on 4 KiB pages, or a window or the restore range wrapping past 2^64) or if this run already has a policy.  One per run: RESTART unloads it.  Must be written before any era key: a DATA cell that arrives with no policy loaded ends the run |
| 0x3F0 | `DATA_ENABLE` | W | `csr_data_enable` | bit 0: TLPs may flow once both lanes are on era keys.  No effect while no policy is loaded |
| 0x400 | `SEAL_KEY` | WO | `csr_seal_key_write` | Run id (32), seal root (32), salt (4): what this run's sealed records are written under.  The datapath derives from the root the key of each epoch of 2^24 records as needed ([PROTOCOL-guard.md, section 6.2](PROTOCOL-guard.md#62-sealed-records)).  Starts the record sequence number at 0.  Refused, with a status bit, if this run already has a seal root: one per run, so no nonce repeats under a root.  RESTART wipes it |
| 0x450 | `UNSEAL_WANTED` | R | `csr_unseal_wanted` | A valid bit and the run id (32) of a record waiting to be restored |
| 0x480 | `UNSEAL_KEY` | WO | `csr_unseal_key_write` | The answer to `UNSEAL_WANTED`: run id (32), that run's seal root (32), salt (4), and a "no key" bit, which refuses the waiting record |

## Counters

Read-only, 64 bits each, counted from power-on, at 0x800 onward in the order of `csr_counters_t` in [csr.h](../guard/fw/csr.h):

- transmit: cells sent, in all and by kind (hello, data, control, fill), data bytes sent, key changes;
- receive: the same, and cells refused;
- TLPs taken, delivered and refused from the local side; bytes lost with runs that ended;
- sealed records and bytes, readable TLPs and bytes, waits for the cap;
- inbound TLPs refused by the allow-list; records restored and records refused for restore;
- at an accelerator guard under a guarded policy ([PROTOCOL-guard.md, sections 5.3 and 6.4](PROTOCOL-guard.md#53-flow-control)): `inbound_dropped`, inbound TLPs lost because the queue toward the accelerator was full, and `refusals_dropped`, refusals not sent because the queue toward the tunnel was full.

Counters say how many cells, TLPs, records and bytes there were and what became of them (passed, refused, sealed, restored, dropped), never a byte that a TLP carried.  Some therefore depend on TLP headers: a TLP's kind, its address against the policy's windows and allow-list, and whether a record opened.

`inbound_dropped` reflects how far the accelerator fell behind in taking TLPs, which the accelerator controls.  Firmware must never send it, or anything derived from it, toward the host: that would reopen the channel that returning credit on arrival closes.

## What is not here

- No way to read or write an inner TLP, a DATA cell, or either TLP queue.
- No way to read a key slot, a seal root, a record key, or a lane's counter.
- No way to send a cell of firmware's making other than a HELLO or a control message.
- No way to change `KEY_CELLS_MAX`, the governor's bucket or its clock.
