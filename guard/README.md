# guard
## The host–accelerator link: datapath model, control plane, softguard

An accelerator that holds model weights is joined to its host by PCIe.  A *guard* is a pair of devices placed in that link: the **host guard** at the host's root port and the **accelerator guard** at the accelerator.  Together they do three things:

1. **Seal the link between them.**  Everything on the *tunnel hop*, the PCIe link between the two guards, travels in cells of one size, one per cell time, encrypted and authenticated, whether or not there is anything to carry.  An interposer on that hop learns nothing, not even whether the link is busy, and any change it makes is detected.
2. **Change keys every second.**  Each direction gets a fresh key once per *era* (about a second) from a hybrid X25519 + ML-KEM-1024 exchange bound to both guards' identities.  A stolen key soon stops working, and recorded cells stay sealed.
3. **Hold the accelerator to a policy.**  The accelerator guard decides what the host may send in (an allow-list).  It sorts what the accelerator sends out into *sealed* output, re-encrypted under a key the host does not hold, and *readable* output, which is metered to a fixed cap.  That cap, and not the link's speed, bounds what the accelerator can leak to the host.

```
          plain PCIe            tunnel hop: sealed cells, one size,            plain PCIe
  host ◄────────────► host  ◄═══ one per cell time, new keys every era ═══► accelerator ◄────────────► accelerator
                      guard                                                 guard
                                                                            · allow-list on what comes in
                                                                            · sealed or capped on what goes out
```

The terms used below (TLP, cell, run, era, `K0` and the rest) are in the [Glossary](#glossary) at the end.

The protocol is [SPEC/PROTOCOL-guard.md](../SPEC/PROTOCOL-guard.md) (version 10); this page summarizes it.  The guard is the second link in this repository.  The first, the [edge link](../edge) (version 9), joins a weight enclave to the subnet of agents that use it, and data centers to one another; the two share their key management ([../core](../core)) and no key.

## Contents

- [What is here](#what-is-here)
- [Security guarantees](#security-guarantees)
- [What changed from the edge link, and what was given up](#what-changed-from-the-edge-link-and-what-was-given-up)
- [What is not covered](#what-is-not-covered)
- [Building and testing](#building-and-testing)
- [softguard](#softguard)
- [What the tests check](#what-the-tests-check)
  - [`test_cell`: the wire format (7 tests)](#test_cell-the-wire-format-7-tests)
  - [`test_tlp`: TLPs (4 tests)](#test_tlp-tlps-4-tests)
  - [`test_datapath`: two datapath models joined cell for cell (13 tests)](#test_datapath-two-datapath-models-joined-cell-for-cell-13-tests)
  - [`test_governor`: the policy (19 tests)](#test_governor-the-policy-19-tests)
  - [`test_keys`: the shared core in the guard's mode (5 tests)](#test_keys-the-shared-core-in-the-guards-mode-5-tests)
  - [`test_pair`: two whole guards (11 tests)](#test_pair-two-whole-guards-11-tests)
  - [`test_threats`: the threat suite (31 scenarios)](#test_threats-the-threat-suite-31-scenarios)
  - [`demo.sh`: two processes](#demosh-two-processes)
- [How fast it is: `make bench`](#how-fast-it-is-make-bench)
- [Proofs](#proofs)
- [Glossary](#glossary)

## What is here

There is no hardware design (RTL) yet.  This directory holds the two halves of a guard as C, split the way the device will be, and a program that runs them without hardware:

- [model/](model): what will be **hardware**, as a bit-exact C model: cells, key lanes, the packing of TLPs into cells, flow control, and the accelerator guard's policy.  It holds cell keys only, never a long-term secret.
- [fw/](fw): what will be **firmware**: the HELLO that opens a run, the once-per-era key exchange (shared with the edge link: [../core](../core)), the hand-over of keys, the alarms.  It reaches the model only through [fw/csr.h](fw/csr.h), the register map of [SPEC/REGISTERS.md](../SPEC/REGISTERS.md) as C calls: it can write a key slot but never read one, and it never sees a data cell.
- [softguard/](softguard): the two as **one program**, with TCP standing in for the tunnel hop and files standing in for the host and the accelerator.

The model is what RTL would be checked against, and `softguard` is how the protocol and the firmware are tested before any RTL exists.  The firmware in [fw/](fw) is the real control-plane logic, portable C.  It runs in every test of a guard pair (`test_pair`, `test_threats`), in `softguard` and in the benchmark; the tests of the model alone (`test_datapath`, `test_governor`) write keys through the CSRs themselves, standing in for it.  The C keeps the repository's rules for code headed to hardware: no allocation, fixed-size loops, and every number in one header with its range and reason ([include/guard_constants.h](include/guard_constants.h)).

## Security guarantees

Each guarantee below holds in the C model and is checked by a scenario of the threat suite (`make threats`).  Where a Lean theorem proves it, the theorem is named.  Section 8 of the [specification](../SPEC/PROTOCOL-guard.md#8-security-properties) has the full list.

**Against an interposer on the tunnel hop.**  The most it can do is deny service, as it could by cutting the link.

| It tries to | What happens |
|---|---|
| Read the traffic | Nothing is readable: every cell is sealed with AES-256-GCM, its type included |
| Tell a busy link from an idle one | It cannot: one cell per cell time, one size, one header.  The only bit that varies, the key epoch, flips once an era whatever the load |
| Inject, alter, drop, repeat or reorder cells | Detected by the next cell at the latest, including cells dropped just before a key change.  Nothing it touched is delivered; the run ends and a new one starts.  What a guard delivers is always a prefix of what was sent (`Tunnel.delivered_prefix`, `Tunnel.deviation_ends_run`) |
| Replay a recorded run | Refused: each guard draws a fresh nonce for every run, so an old run's keys never recur and not one old cell opens (`Nonce.replayed_hello_new_keys`).  No key ever seals two cells under one counter, with nothing persisted (`Nonce.seals_nodup`) |
| Reflect a guard's cells back at it | Refused: each direction has its own key and header flag |

**Against stolen keys.**

- *Recorded cells stay sealed* when both guards' key files are stolen later.  The thief opens only the bootstrap cells of a run, which hold public keys and filler: no data is ever sent under the bootstrap key `K0`, and both datapaths enforce that.
- *Sealed records* (the accelerator's output, sealed for storage on the host) are protected differently.  The host holds them all but never the storage key, which is only ever in accelerator guards and their key files.  Whoever steals a storage key opens every record sealed under it that they hold, of any run ([section 8](../SPEC/PROTOCOL-guard.md#8-security-properties)).
- *A copied guard stops working within three eras*.  A copy of a guard's whole state (not its source of randomness) opens what the guard receives until the peer's keys answer key pairs made after the copy: through the second era after the one the copy was taken in.  It opens what the guard sends for less than two eras.  The first bound grows by the time a new key pair takes to reach the peer when the two guards' era boundaries fall close together.  Both hold only while keys change on time; a late key is kept for its grace period ([PROTOCOL-guard.md 4.4](../SPEC/PROTOCOL-guard.md#44-when-a-key-is-late)).  The threat suite measures 2.64 and 1.64 eras, and nothing after.
- *The pre-shared key alone* opens and forges nothing.  *One guard's key file and the second share of the pre-shared key* let a thief open a run under `K0` but not key an era, so no TLP is read or injected.
- *A quantum computer*, given the pre-shared key and every X25519 secret, still reads and forges nothing: `K0` needs the pair secret, and every era key needs three ML-KEM secrets.

**Against the host and the accelerator** (under the *guarded* policy profile).

- The host reaches only the accelerator ranges on the allow-list, atomics included.  Requests outside it are refused, and answered by the guard if they expect an answer.
- Readable output never exceeds the cap, at any moment and across restarts: over `T` release intervals, at most `burst + T × cap per interval` bytes (`Governor.window_bound`).  The default is 60,000 bytes per era, 0.48 Mbit/s: the application data the edge link's backward channel carried in its classical mode, kept as the starting figure.  In quantum-safe mode that channel carries 0.41 Mbit/s.
- Nothing else of the accelerator reaches the host: the accelerator guard returns credit and answers refused requests as TLPs arrive, not as the accelerator takes them, so the host's own backpressure and its refusals do not depend on the accelerator (`Inbound.takes_invisible`, `Inbound.credit_returned`; returning credit as the accelerator takes TLPs would open a channel, `Inbound.old_rule_takes_signal`).  The price: an accelerator that falls more than 1 MiB behind in taking TLPs loses them, and the host's driver must pace what it sends to what the accelerator sinks.
- Sealed output shows the host nothing but how many records leave in each release interval.  The sizes, addresses, headers and order of the accelerator's writes are hidden, and the cap is charged for the count (`Governor.views_le`).
- Sealed records that the host altered, spliced or invented are not restored to the accelerator.  A genuine record given back twice, or an older one in place of a newer one, is restored: restore checks that a record is genuine, not that it is current.

**Against a guard's own firmware failing.**  The datapath enforces the key-use limit and the rule against data under `K0` by itself, with the firmware hung (`KeySwitch.handover_cells_per_key_le`).  Keys change only to a key the receiver holds (`KeySwitch.switch_only_to_held_key`).

## What changed from the edge link, and what was given up

The guard keeps the edge link's key management unchanged in kind: long-term identities, a pre-shared key in two shares, a bootstrap key `K0` that carries no data, and a hybrid exchange per direction every era.  It changes what sits around it, because PCIe is not a lossy network and the threat at the far end is a different one.

| The edge link (version 9) | The guard (version 10) | For security |
|---|---|---|
| Repairs loss and reordering (erasure code, reorder window); junk packets are dropped and cost nothing | Treats any damage as interference: it is detected and **ends the run** | **Given up: resilience.**  One injected or altered cell takes the link down for about two short eras, and TLPs in flight are lost.  Anyone on the tunnel hop can keep it down |
| A new run is adopted only if it authenticates and its persisted counter is higher; a spoofed restart is rejected | HELLOs, which open a run, are **not authenticated** | **Given up: protection against forced restarts.**  Anyone on the hop can end a run with a HELLO.  It cannot make a key recur or a cell open.  Authenticating HELLOs would not stop the denial of service, which altering one cell also gives |
| Exfiltration is bounded physically: two one-way diodes, the fixed rate of the channel that leaves an enclave | Exfiltration is bounded by a **policy** in the accelerator guard: the cap on readable output | **Weakened: the bound is only as good as the policy.**  It holds if the policy is right and the accelerator's software sends bulk output through the sealed window.  Policies are not signed yet, and the cap is per link (the edge links still bound the enclave's total) |
| A packet counter is persisted across restarts and sent in the clear with the run id | Nothing persisted; no counter on the wire; each run keyed from two fresh nonces | Changed, not lost: a key could recur only if both guards' random sources repeated.  Less is visible on the wire |
| Classical and quantum-safe modes | Quantum-safe only, with ML-KEM-1024 | Nothing lost: the classical mode's two documented gaps are gone |
| ChaCha20-Poly1305 | AES-256-GCM, which the target hardware provides | Same strength; the datapath enforces each key's usage limit |
| A holder of one end's key file and the PSK can shift data that the erasure code rebuilds ([finding 1](../formal/README.md#findings)) | Nothing is rebuilt | **Gained**: such a thief can only deny service |
| Separation between three threads of one program | Separation between hardware and firmware: firmware never sees data or reads a key | **Gained**: a firmware fault cannot leak data or a key in use |

## What is not covered

- **A guard whose firmware is malicious.**  It holds the long-term secrets and is outside the model.
- **Side channels that do not pass through PCIe**: power, sideband pins, and the timing of sealed traffic within the count per release interval.
- **An accelerator whose software does not use the sealed window.**  Defining the sealed window with an accelerator vendor is the largest open item; the sealed-record format here (SEAL-1) is provisional.
- **Freshness of restored records, and a ratchet of the storage key.**  The host can roll restored state back to an older record, and one stolen storage key opens every record sealed under it.
- **PCIe's ordering rules at the local side.**  Each guard delivers TLPs from one queue; hardware needs one per credit class so that posted writes and completions can pass a blocked read ([section 10](../SPEC/PROTOCOL-guard.md#10-status-and-limits)).
- **Hardware**: there is no RTL, and nothing here measures SerDes, cipher pipelines or the plain hops.
- **The firmware's speed on a real core.**  The protocol needs one era's key exchange (key pair, encapsulation, decapsulation) in less than a short era, 15.6 ms, and ideally in a quarter of one, 3.9 ms ([section 4.3](../SPEC/PROTOCOL-guard.md#43-eras-and-the-hand-over-of-keys)).  The tests assume a firmware that meets this.  On a laptop this repository's C does: the default build within the target, the in-house code (`BACKEND=src`) within the limit only ([How fast it is](#how-fast-it-is-make-bench)).  A guard's management core is much slower, so its time has to be measured there, and it may need optimized code or an ML-KEM engine.
- **PCIe 6 flit-mode TLP headers and TLP prefixes**, signed policies, and links other than PCIe (NVLink-C2C).
- **softguard's AES-GCM** is a readable reference (table lookups, not constant time, a few megabytes a second).  `softguard` is a test bench and must not carry production traffic.

[Section 10](../SPEC/PROTOCOL-guard.md#10-status-and-limits) of the specification has the full list.

## Building and testing

```
make                   # softguard/softguard and ../tools/guard_keygen
make test              # the six unit-test programs (about 15 seconds)
make threats           # the threat suite: 31 scenarios (about a minute)
make demo              # two softguard processes over a local TCP port
make demo-data         # record the runs the replay demo shows, into ../demos/guard/data (about 15 seconds)
make bench             # speed: the cipher, the key exchange, the datapath, R and throughput, latency (about two minutes)
make asan              # all the tests under AddressSanitizer + UndefinedBehaviorSanitizer
make cell              # one test program (or tlp, datapath, governor, keys, pair)
```

Nothing here needs a network, privileges or real-time priority.  The repository root runs the same targets as `make guard`, `make guard-threats` and so on ([docs/BUILDING.md](../docs/BUILDING.md)).  The test vectors come from the Python reference, [../ref_python/guard_ref.py](../ref_python/guard_ref.py), through `make -C ../core/primitives vectors-v10`.

```
guard/
├── Makefile
├── include/
│   └── guard_constants.h   the cell layout, the schedule, the policy's accounting, the alarm bits
├── model/                  the datapath: what will be hardware
│   ├── cell.[ch]           the wire format: sealing and opening a cell, the HELLO, control messages
│   ├── tlp.[ch]            a TLP's length and kind from its header; the TLPs the guard builds itself
│   ├── byteq.h             a fixed-size FIFO of bytes
│   ├── datapath.[ch]       the cell scheduler, the two key lanes, packing and unpacking, flow control
│   ├── policy.[ch]         a policy: its fields, its checks, its canonical bytes and hash
│   ├── governor.c          the accelerator guard's policy at work: sealing, the cap, the allow-list, restore
│   └── csr.c               fw/csr.h for this model: what each register does to the datapath
├── fw/                     the control plane: what will be firmware
│   ├── csr.h               everything firmware may do to the datapath
│   └── fw.[ch]             HELLO, runs, eras, the hand-over of keys, alarms
├── softguard/
│   ├── main.c              softguard: one guard as a program
│   ├── guard.h             a datapath and a control plane together
│   └── keygen.h            writes a guard pair's key files (../tools/guard_keygen is this as a program)
└── tests/
    ├── guard_test.h        the shared harness: a guard pair in one process, the firmware's delay, a seeded generator, traffic
    ├── bare_pair.h         two datapaths with no control plane, keyed by the test
    ├── test_cell.c         7 tests
    ├── test_tlp.c          4 tests
    ├── test_datapath.c     13 tests
    ├── test_governor.c     19 tests
    ├── test_keys.c         5 tests
    ├── test_pair.c         11 tests
    ├── test_threats.c      31 scenarios
    ├── bench_guard.c       the benchmark, built twice (bench_guard, bench_guard_logic)
    ├── demo_record.c       records the guard's replay demo (make demo-data)
    └── demo.sh             the two-process demonstration
```

## softguard

```
softguard accelerator --secret "a phrase" --listen 9100 --tlp-in to_host.tlp --tlp-out from_host.tlp
softguard host        --secret "a phrase" --connect 127.0.0.1:9100 --tlp-in to_acc.tlp --tlp-out from_acc.tlp
```

`--listen PORT` listens on the loopback address only; `--listen HOST:PORT` listens on HOST (`0.0.0.0:9100` on every IPv4 address).  `--tlp-out` is created with mode 0600 and not through a symbolic link.

Each guard reads a stream of TLPs (back to back, each as long as its header says) and writes the stream that arrives from the other side; [../tools/tlp.py](../tools/tlp.py) makes and prints such streams.  One cell crosses per cell time, 200 a second by default, whether or not there is anything to carry.  Events and alarms go to standard error.  `softguard --help` lists the options, among them:

- `--key-file` and `--share-file` in place of `--secret`, with files from `../tools/guard_keygen DIR`;
- `--guarded`, `--cap`, `--intervals`, `--sealed-window`, `--unseal-window` and `--allow` at the accelerator guard, for the guarded profile.  The policy options require `--guarded` and are refused without it, since the wire profile passes everything; a record is restored only if it fits in the `--sealed-window` of the run that restores it.  The policy names the era length, so its hash changes with `--era-cells`.  With a key file that has no valid `storage-key` line, a sealed or unseal window is refused at start: the guard could neither seal nor restore;
- `--expect-policy HASH` at the host guard, to pass data only when the accelerator guard reports that policy;
- `--era-cells`, `--bringup-cells` and `--grace`, an era's length and a short era's in cell times, and the eras a late key may be kept.  (1 + grace) eras must stay within one AES-GCM key's limit, `KEY_CELLS_MAX` cells, or `softguard` refuses to start.  An era is a second's worth by default, and a short era an eighth of one, not the protocol's sixty-fourth: the firmware needs at least 16 cell times in a short era, and at 200 cells a second a sixty-fourth is three.

`softguard` is a test bench: its AES-GCM is the slow reference, `--secret` derives every key from one phrase, and the policy is taken unsigned from the command line.

## What the tests check

Each program is a table of `static void test_...(void)` functions run by the primitives' harness ([test_main.h](../core/primitives/tests/test_main.h)).  A failed `CHECK` is recorded and the run carries on.  **[Py]** marks a comparison with bytes that the Python reference produced.  The random inputs come from the run's seed ([test_seed.h](../core/primitives/tests/test_seed.h)): `TEST_SEED` from the environment, else a fresh one, printed as `seed: TEST_SEED=n` after a failure and at the end.  The [Py] tests, the benchmark and the demo recorder keep fixed inputs.

The guard's key derivations are also checked against OpenSSL, which shares no code with this repository or the Python reference: `test_v10_derivations_openssl` and `test_v10_passphrase_openssl` in the primitives' [test_kdf.c](../core/primitives/tests/test_kdf.c) ([what they cover](../core/primitives/README.md#test_kdf-the-protocols-key-derivations-16-tests)).

### `test_cell`: the wire format (7 tests)
- `test_layout`: the sizes of the specification's section 1; the twelve header bytes of every cell; the flags.
- `test_round_trip`: each cell type survives sealing and opening, every field and the whole body.
- `test_python_cells`: a DATA, a CTRL and a FILL cell match the Python's bytes (OpenSSL's AES-GCM). [Py]
- `test_rejections`: a cell opens only under its own key, salt, counter, epoch and direction.  One bit changed anywhere is refused, and nothing is written out unless the tag verifies.
- `test_malformed`: ten authentic cells whose headers break the format's rules are refused.
- `test_hello`: the HELLO matches the Python's bytes [Py] and parses back; nine near misses are refused.
- `test_control_messages`: messages of nine lengths go into a cell and come back; cells that misstate their message are refused.

### `test_tlp`: TLPs (4 tests)
- `test_total_bytes`: fifteen first words give the right length, or are refused (prefixes, reserved formats).
- `test_build_and_parse`, `test_refusal`: the writes, reads, completions and refusals that the guard builds parse back to what was asked for.  A refusal carries the request's 10-bit tag, traffic class and attributes, in all 256 combinations of their bits.
- `test_parse_kinds_and_lengths`: twenty-five type codes sort into the kinds that the policy tells apart; AtomicOps and deferrable writes are requests with an address that expect an answer.

### `test_datapath`: two datapath models joined cell for cell (13 tests)
- `test_link_never_idles`: with nothing to carry, one cell goes out every cell time, and no two are alike.
- `test_tlps_cross_intact`: 300 TLPs of every size each way at once; small ones share cells, large ones straddle them.
- `test_packing_matches_python`: three TLPs queued together become the cells that the Python reference makes. [Py]
- `test_flow_control`: a receiver that stops taking TLPs holds the sender at exactly one window; taking them again resumes it.
- `test_no_data_under_k0`: under the bootstrap key no TLP is taken, and a DATA cell that arrives under it ends the run.
- `test_key_handover`: the receiver follows the epoch bit and traffic is not interrupted.  The key's cell count restarts while the run's cell counter goes on, and the old key is gone from both datapaths' memory.
- `test_key_limit`: a key is wiped at its cell limit whatever firmware does; cells beyond it are refused.
- `test_what_ends_a_run`: one cell dropped, repeated, swapped, altered (body, header, tag) or followed by junk, or dropped just before a key change: each ends an established run, and nothing is delivered afterward.
- `test_drop_before_key_change`: the case only the counter catches.  With one write per cell and the cells before a key change dropped, the first cell under the new key fails its tag.
- `test_failures_before_a_run_cost_nothing`: stale cells and junk before the first good cell raise no alarm.
- `test_rule_breaking_peer`: a wrong first-TLP offset, an inner TLP of a format not carried, credit never spent, data past the window: each ends the run.
- `test_control_messages`: they cross in order and ahead of data; if not read, they end the run rather than being lost silently.
- `test_hello_and_restart`: the HELLO goes out while there is no key; RESTART leaves no key in memory.

### `test_governor`: the policy (19 tests)
- `test_policy_encoding_and_checks`: a policy's canonical bytes and hash match the Python's [Py]; twenty-three policies that the accounting or the 4 KiB rule cannot cover, that wrap past 2^64 or that name another era length are refused, by the datapath too.
- `test_no_policy_no_data`, `test_data_before_policy`, `test_wire_profile`: without a policy nothing flows, and a second one is refused until a restart; a DATA cell that arrives before the policy ends the run; under the wire profile everything flows.
- `test_readable_is_capped`: with far more offered than the cap, the bound of the specification's section 6.3 holds at every cell time over 40 eras, across a restart.  Output leaves only on the release clock, and the cap is 90 % used.
- `test_intervals_round_up`: an interval is the era over the intervals, rounded up; with 33 intervals asked of a 64-cell era, output stays under the cap in every era (rounded down, it would be nearly twice the cap).
- `test_sealed_records`: records have one size, the window's next addresses, the policy's requester id and a counting sequence number, and the data is not in them.  The sixth matches the Python's bytes [Py]; a hundred pass under a cap that lets nothing readable out.
- `test_seal_epochs`: across the boundary of two epochs the key changes, the record there matches the Python's bytes [Py], and records of both epochs restore in mixed order; one whose sequence number is moved does not.
- `test_places_after_restart`: records held when a run ends take no place in the window: the next run's first record goes to the next place.
- `test_order_is_kept`: sealed and readable output leave in the order they came.
- `test_restore`: records come back as the data that was sealed, at its offsets; a later run asks firmware for the old run's key; altered, foreign and short records are refused.
- `test_restore_stays_in_window`: a record sealed under a 16-page window, given back in a run whose window is 8 pages, is refused and counted if its offset lies beyond the 8; one inside them is restored.
- `test_seal_key_once`: a second seal root in a run, the same or another, is refused and the record sequence runs on; after a restart one is taken again.
- `test_refill_does_not_wrap`: with a cap of 2^32 − 1 bytes in one interval, the bucket fills to the burst at every interval.
- `test_allow_list`: fourteen inbound TLPs against a four-row list, to the word at the edges of the range, atomics among them.  Refused requests are answered by the guard even when the cap lets nothing else out.
- `test_refused_on_arrival`, `test_refusal_without_room`, `test_dropped_when_full`: with an accelerator that takes nothing, refusals come back in the cell time of the request and the host's writes never wait; a refusal that finds no room is counted and not sent, and the ones sent are the first, in order; TLPs that find the queue toward the accelerator full are lost and counted, and the run goes on.
- `test_noninterference`: the same host twice, against an accelerator that takes all it can every cell time and one that takes nothing for 400 cell times and then follows a secret bit pattern: which TLPs the host's guard accepted and when, and what it delivered and when, are the same in both, cell for cell, over 1,600 cell times.  A guard that returned credit and refused as the accelerator took TLPs would fail this test at the first refusal, in the second cell time.

### `test_keys`: the shared core in the guard's mode (5 tests)
- `test_exchange_matches_python`: EK, CT and the era secret for fixed seeds match the Python's (kyber-py, OpenSSL's X25519). [Py]
- `test_exchange_binds_identities`: any one identity secret wrong, at either end, gives a different secret.
- `test_passphrase_identities`: both guards' secrets from a phrase match the Python's [Py]; the edge link gets unrelated keys from the same phrase.
- `test_key_files`: files from `guard_keygen` load at both guards and agree; the wrong role's or the edge link's are refused, and a second run into the same directory writes nothing and leaves the first run's files (the four refusal messages it prints are expected).
- `test_schedule`: six eras in both directions, a fresh secret each; a CT for a key pair wiped since is refused.

### `test_pair`: two whole guards (11 tests)

The pair, and the threat suite below, run the firmware as it would run beside hardware.  Both datapaths send a cell every cell time, and the firmware takes time for its work: what it sends to the peer (EK, CT, READY) leaves only when the work is done.  By default it takes 3.9 ms for one era's exchange, the speed the specification asks for ([guard_test.h](tests/guard_test.h), `fw_delay_t`).

- `test_bring_up`: from power-on to TLPs flowing in two short eras; no DATA cell before; one cell every cell time from the first.
- `test_firmware_delay`: the firmware's speed requirement at the production short era (1/64 of an era, 15.6 ms).  A firmware that meets it, and one three times slower, bring the link up with less than an era of cells under `K0`.  One five times slower, past the limit, never does: its CTs answer key pairs already wiped, and each run fails closed.
- `test_data_both_ways`, `test_new_key_every_era`: 400 TLPs each way; over 40 eras, a different key at every look, three control cells an era, no stall.
- `test_restart_and_relink`: either guard, or both, starting over: each restart ends the run once, gets a new run id, and has the link up again in two short eras.
- `test_late_key`: the peer's firmware hangs.  Stall alarm at the first miss, the key kept for its grace and no longer, then the guard fails closed; with grace 0, at once.
- `test_datapath_enforces_key_limit`: both control planes hang, and each datapath wipes its key at the limit by itself.
- `test_no_peer`, `test_configuration_checks`: with nobody answering, HELLO, a stall alarm and no key; configurations that cannot work are refused, among them a key's (1 + grace) eras past AES-GCM's limit and a guarded policy for another era length.
- `test_policy_report`: the host guard learns the policy's hash, and passes data only for the one it expects.
- `test_seal_and_restore_across_runs`: records sealed in one run are restored in the next, the control plane deriving the keys.

### `test_threats`: the threat suite (31 scenarios)

One scenario per adversary capability, each reported PASS, GAP (a documented weakness) or FAIL, with what was measured.  Twenty carry over from the edge link's suite.  Seven of those have a new expected result, because the guard detects damage that the edge link repaired or ignored.  *Dropping the cells before a key change* checks finding 8 of [formal/README.md](../formal/README.md#fixed).  The output is in the three groups below; `[new]` marks the eleven scenarios with no counterpart in the edge link's suite.

| On the tunnel hop | With keys | At the ends |
|---|---|---|
| Reading the traffic | Recording now, decrypting later | Late key |
| Watching cell size and volume | Breaking into a guard | Firmware that never replaces a key |
| Send rate independent of data | Stealing the pre-shared key (decrypt) | Data before era keys |
| Injecting random cells; forging with a genuine header | Stealing the pre-shared key (impersonate) | Host reads protected memory |
| Corrupting, dropping, replaying, reordering cells | Stolen identity key + pre-shared key | Accelerator floods readable output |
| Dropping the cells before a key change | Quantum adversary + leaked pre-shared key | Signaling through sealed traffic |
| Delaying the stream; replaying a recorded earlier run | Quantum adversary + leaked pre-shared key (active) | Tampering with sealed records |
| Injecting HELLOs; reflecting cells at their sender | Peer restart | Signaling by when TLPs are taken |
| Live attack, both directions | | |

`./tests/test_threats WORD...` runs the scenarios whose names contain one of the words.  Every scenario draws its inputs from the run's seed, so `TEST_SEED=n` repeats its result.

### `demo.sh`: two processes

`demo.sh` runs two `softguard` programs over TCP.  With key files and the wire profile, 300 TLPs fed to each come out of the other byte for byte.  With the guarded profile, 40 writes into the sealed window reach the host side as 40 records; the Python reference opens them with the storage key and gets the 40 writes back, so the C guard's records are the reference's records.  That last step needs a Python with `cryptography` and `kyber-py` (`PYTHON=... make demo`); without them it is skipped and says so.

## How fast it is: `make bench`

The benchmark is [`tests/bench_guard.c`](tests/bench_guard.c), built twice.  `BENCH_ARGS=--quick` runs it in a few seconds with fewer repetitions.

| Section | What it measures |
|---|---|
| **`bench_guard`**: the model as `softguard` runs it | |
| 1. The cipher | Microseconds to seal and to open one cell with the model's reference AES-256-GCM, and with OpenSSL's hardware-AES code when its headers are found at build time, through `pkg-config` on the PATH or in MacPorts or Homebrew (`OPENSSL=no` to skip).  From those, how many engines of that speed one guard needs to seal one direction and open the other at PCIe 5.0 and 6.0 x16 |
| 2. The control plane | One era's exchange per guard (a key pair made, a CT made, a CT opened), ML-KEM-1024 beside the edge link's ML-KEM-768 on the same code, and its share of a one-second era |
| 3. The whole model | Power-on, bring-up in cell times, and a guard pair's cells per second saturated both ways: `softguard`'s ceiling |
| 4. Memory | What a datapath and a control plane hold |
| **`bench_guard_logic`**: the cipher replaced by a copy (`GUARD_BENCH_NULL_CIPHER` in [model/cell.c](model/cell.c); nothing else is built that way) | |
| 5. Work per cell | The datapath model's work per cell for four workloads: idle, small writes, 4 KB writes both ways, readable output through the governor |
| 6. R and throughput measured on the model | Payload delivered over cells sent at saturation, for accelerator payloads of 256 to 4,096 bytes, beside [rcalc](../tools/rcalc.py)'s formula and in flit mode.  Then the same as Gbit/s of payload at PCIe 5.0 and 6.0 x16: a plain hop, the tunnel, and the guarded link end to end |
| 7. Latency | Through a guard pair, in cell times, by offered load (10 to 99 %), with what that is at PCIe 5.0 and 6.0 |

Figures from a full `make bench` on 2026-11-24, on an Apple M3 Pro (Apple clang, OpenSSL 3.6.5 from MacPorts), machine otherwise idle, built with `BACKEND=src`.  Only the exchange's rows depend on the backend; the second of them is from another machine:

| Measure | Result |
|---|---|
| Seal or open one cell | 67 to 71 µs with the reference AES; 0.5 µs with OpenSSL's hardware AES (64 Gbit/s on one core) |
| Cores of that speed one guard needs | 16 at PCIe 5.0 x16, 29 at 6.0 |
| One era's X25519 + ML-KEM-1024 exchange, per guard, `BACKEND=src` | 6.1 ms (5.5 ms with ML-KEM-768): 0.6 % of a one-second era |
| The same, default build (X25519 from the vendored library) | 1.1 ms (0.7 ms), against 9.4 ms (8.4 ms) for `BACKEND=src` on the same machine: an Apple-silicon MacBook Air, in a Linux VM with gcc, 2026-12-13 |
| `softguard`'s ceiling, reference cipher | about 3,600 cells a second each way (116 Mbit/s of TLPs) |
| R measured on the model | agrees with rcalc's to the third decimal at every payload size, and to the fourth at all but 2,048 bytes (1.0194 at 256-byte payloads, 0.9922 at 4,096) |
| Payload throughput end to end, one direction | PCIe 5.0 x16: 461 Gbit/s at 256-byte payloads (the plain hops' rate), 497 at 4,096 (the tunnel's rate, 3.9 Gbit/s below a plain link).  PCIe 6.0 x16: 882 to 933 Gbit/s, 0.8 % below a plain link at every size |
| Latency | one cell time at 10 % load; p99 of 4 cell times at 90 % and 40 at 99 % (queueing near capacity) |

On a 2.1 GHz two-core Xeon, a run took 220 to 240 µs a cell with the reference AES and 0.6 µs with AES-NI (18 and 33 cores), and 15 to 19 ms for an era's exchange (the in-house code).

**Why R can be above 1, and why that is not a faster link.**  Below PCIe 6, every TLP on a plain link pays 8 bytes of framing (a start token and a link CRC) on top of its header and payload.  The tunnel sends one large TLP per cell.  It pays that framing, a 12-byte header, a 4-byte cell header and a 16-byte tag once per 4,116 bytes on the wire, 40 bytes in all, and it packs the inner TLPs back to back with only their own headers.  At 256-byte payloads a plain link spends 8 of every 280 bytes on framing (2.9 %), while the cell spends 40 of 4,116 (0.97 %).  So the tunnel hop carries about 2 % more payload per wire byte: R = 1.0194.  The break-even is near 800-byte payloads, and at 4,096 bytes the cell's overhead dominates (R = 0.9922).

R compares the tunnel hop with a plain hop.  A guarded link, though, is three hops in a row: host to host guard (plain), the tunnel, then accelerator guard to accelerator (plain).  The plain hops still carry every TLP with its own framing, so end-to-end throughput is the slower of the two, the plain rate times min(1, R).  With R above 1 the tunnel is simply not the bottleneck, and the guard costs nothing.  The throughput table in section 6 shows this.  In flit mode (PCIe 6 and later) framing is per flit on every link, so packing saves nothing, and R is the cell's own efficiency, 4,076 / 4,108 = 0.9922, at every payload size.  Neither link's DLLPs (link-level acknowledgments and flow-control updates) are counted.

Software figures size the cipher engines and confirm the protocol's arithmetic; they are not hardware timings.  The SerDes, the guards' cipher pipelines and the two plain hops are outside them.

## Proofs

[formal/CdsLink/Guard](../formal/CdsLink/Guard), built by `make proofs` from the top directory, proves in a model:

- what the receiving guard delivers is a prefix of what was sent;
- keys change only to a key the receiver holds;
- no key and counter are used twice, with nothing persisted, and no seal key protects more than 2^24 records;
- the governor's bound, including what the shape of the output reveals, restarts included;
- the accelerator guard's inbound rule: the credit and refusals the host sees are the same wherever the accelerator's takes fall, every byte that arrives is returned, and returning credit as the accelerator takes TLPs would let it send any bit string through the credit field ([Inbound.lean](../formal/CdsLink/Guard/Inbound.lean));
- the numbers in [SPEC/PROTOCOL-guard.md](../SPEC/PROTOCOL-guard.md), among them that an era holds at most the intervals its policy names and that an epoch of records stays within a key's limit.

[formal/README.md](../formal/README.md) lists the theorems.

## Glossary

The full list is in [the specification](../SPEC/PROTOCOL-guard.md#glossary).

- **TLP**: a PCIe *transaction-layer packet* (header, optional payload, optional digest), the unit in which hosts and accelerators exchange reads, writes and completions.  An *inner TLP* is one of theirs, carried inside cells.
- **cell**: the fixed 4,108-byte unit on the tunnel hop, one PCIe write whose 4,096-byte payload is sealed as a whole.  A **cell time** is the slot for one cell: 65 ns at PCIe 5.0 x16 (version 5.0, sixteen lanes).
- **run**: one keyed session between the two guards.  It opens with an exchange of **HELLO** cells, the only cells not sealed, each carrying a fresh random nonce, and it ends at the first sign of interference.
- **era**: about one second.  Each direction gets a new key every era.  **`K0`** is a run's bootstrap key, derived from the HELLO nonces and the long-term secrets.  It carries the first key exchange and never any data.  While a guard still sends under `K0` its eras are *short*, a sixty-fourth of a second.
- **EK / DK / CT**: an ML-KEM *encapsulation key* (public), its *decapsulation key* (secret), and the *ciphertext* that answers an EK and carries a shared secret.
- **PSK**: the pre-shared key, installed on both guards as two separate shares.
- **CSR**: *control and status registers*, the only interface the firmware has to the datapath ([fw/csr.h](fw/csr.h)).
- **wire / guarded profile**: the two kinds of policy.  *Wire* only seals the tunnel hop.  *Guarded* adds the allow-list, the sealed window and the cap on readable output.
- **R**: payload carried per byte on the tunnel hop, over the same on a plain PCIe link: the throughput ratio.
