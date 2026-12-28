# C_walkthrough

A reading order for the edge link's C, from what the link is for to how its threads meet, ending with a short look at the guard.  Each table lists the files for one step.

![One end of the link: four threads and no shared lock](edge-threads.svg)

## Why it exists

| File | What it holds |
|---|---|
| [`README.md`](../../README.md) | what the edge link and the guard are for, and the bound on exfiltration that a fixed packet rate gives |
| [`edge/include/constants.h`](../../edge/include/constants.h) | every number the link depends on, with its range and reason; the two channel presets in section 4 |

## Shape of one end

| File | What it holds |
|---|---|
| [`edge/main.c`](../../edge/main.c) | the command line, the feeder thread from standard input, the engine loop |
| [`edge/src/peer.c`](../../edge/src/peer.c) | one end of the link: starts the threads, runs the engine's step every millisecond, owns the mailboxes and the counter files |

## Keys

| File | What it holds |
|---|---|
| [`core/primitives/include/kdf.h`](../../core/primitives/include/kdf.h) | every key derivation, with its label |
| [`core/src/session.c`](../../core/src/session.c), [`session_file.c`](../../core/src/session_file.c) | the key files (read by `session_file.c`, parsed by `session.c`), and a run's root and `K0` |
| [`core/src/exchange.c`](../../core/src/exchange.c) | each era's hybrid X25519 + ML-KEM-768 exchange |
| [`core/src/schedule.c`](../../core/src/schedule.c) | the once-per-era key pairs and replies, shared with the guard |
| [`edge/src/era.c`](../../edge/src/era.c) | the era snapshot: this era's data key, the next era's, and the carousel of key frames |
| [`edge/src/keyframe.c`](../../edge/src/keyframe.c) | key objects cut into key-row fragments and put back together |

## Transmit path

| File | What it holds |
|---|---|
| [`edge/src/sender.c`](../../edge/src/sender.c) | the packet for each counter (`prepare`); `begin_era` decides which key seals an era |
| [`edge/src/sender_thread.c`](../../edge/src/sender_thread.c) | the transmit thread: the socket and the clock, one packet sent per tick |
| [`edge/src/block.c`](../../edge/src/block.c) | erasure-coded blocks on the way out: repairs built one source per tick |
| [`edge/src/wire.c`](../../edge/src/wire.c) | the header, sealing and opening; the counter is the nonce |

## Receive path

| File | What it holds |
|---|---|
| [`edge/src/receiver.c`](../../edge/src/receiver.c) | what is done with each datagram (`receive_turn`): header checks, run adoption, opening, delivery, the stall alarms |
| [`edge/src/receiver_thread.c`](../../edge/src/receiver_thread.c) | the receive thread: the socket, the receive loop, standard output and standard error |
| [`edge/src/block.c`](../../edge/src/block.c) | erasure-coded blocks on the way in: the reorder window and Reed-Solomon recovery |

## Concurrency and persistence

| File | What it holds |
|---|---|
| [`edge/include/ring.h`](../../edge/include/ring.h) | the SPSC ring and the triple-buffered snapshot box between the threads |
| [`edge/include/engine_io.h`](../../edge/include/engine_io.h) | the eight functions that are the engine's only access to the other two threads |
| [`edge/src/stream.c`](../../edge/src/stream.c) | the lock-free byte ring from the feeder to the transmit thread |
| [`edge/src/persist.c`](../../edge/src/persist.c) | the counter and high-water files, written atomically |

## The guard, in brief

| File | What it holds |
|---|---|
| [`guard/model/datapath.h`](../../guard/model/datapath.h) | the bit-exact model of one guard's datapath, with a diagram at its top |
| [`guard/fw/csr.h`](../../guard/fw/csr.h) | the registers, all the guard's firmware can touch: it can write a key slot but never read one |
