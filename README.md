# Cross-Domain Links for SL5 data centers

> **Research prototype.  Not audited for deployment.** 
> - **Authorship.**  The design is the author's (Ari Trachtenberg).  Much of the code was written by Claude from that design, and the author has not yet reviewed the guard ([Authorship and review](#authorship-and-review)).
> - **Cryptography.**  Part of it is implemented here with an eye toward a future FPGA implementation, rather than taken from an audited library: the guard's AES-256-GCM and ML-KEM-1024, the erasure code, the key derivations, and the adapters to the vendored libraries that supply the rest by default.
> To report a weakness, see [`SECURITY.md`](SECURITY.md).

This repository holds three projects from the SL5 cross-domain solution (CDS) work at Pacifai: a secure link between an [SL5](https://sl5.org/) weight enclave and the agents that use it, a guard for the PCIe link between a host and an accelerator, and an instrument for measuring the covert channels such a link must bound.

**The edge link** (protocol version 9) is the cross-domain link.  Its main use joins a weight enclave, which holds the model weights, to an agents subnet, whose agents send the enclave requests and read its answers.  The two are usually on one local network, sometimes a wide-area one.  The same link also joins data centers to one another, or a data center to the Internet, over the open Internet or another network such as a private line.

It is two one-way data diodes.  Each sends fixed-size packets at a constant rate, authenticated and encrypted under keys that change about once a second, and repairs losses by erasure coding, never by acknowledgements.  The key exchange is quantum-safe (X25519 with ML-KEM-768); the older classical mode is deprecated and switched off.  The link carries one byte stream each way; the gateways that would let many agents share it belong to the application and are not built.

A channel that leaves an enclave is held to a low rate, and that rate bounds what can be exfiltrated through it; a channel that enters can be much faster.  So the agents' requests go in fast, and the model's answers come out on a channel all the agents share: 51 kB a second of application data at its preset, roughly 12,800 tokens a second of text.  Where only one end holds weights, as in the main use, its channel is the low one and the other runs at or above its floor of 1.8 Mbit/s on the wire; where both do, as between two data centers, the forward direction runs at that floor and the backward direction at 1 Mbit/s on the wire or lower.

An enclave's limit, or a data center's, is a budget for the sum of its links.  A link counts for what it puts on the wire, 128 kB a second at the limited channel's preset, or only for its application data where its sender is trusted hardware; [`tools/link_budget.py`](tools/link_budget.py) adds an enclave's links up.  Both bounds are proved under stated assumptions about the hardware ([`formal/`](formal), `Exfil.lean`).  In a deployment the network designers fix the rates in the link's hardware.  In this prototype they are start-up options that nothing enforces: whoever runs it is assumed to give every link the right rates.

**The guard** (protocol version 10) works inside the enclave.  It sits in the PCIe link between a host and an accelerator, as a pair of devices: one at the host's root port, one at the accelerator.  Between them every byte travels in sealed cells of one size, one per cell time, under the same once-a-second key schedule.  At the accelerator's side a governor sorts what leaves into sealed output, which the host cannot read, and readable output, which is metered.  What is here is the protocol, a bit-exact C model of the datapath, the control plane as firmware, and `softguard`, which runs the two as a program; there is no hardware design yet.  The guard is left as it stands for now.

The two links share their key schedule, their primitives and their conventions, but no key.

**The timing-channel testbed** ([`timing_channel/`](timing_channel)) measures how much a network covert channel can carry: what an unshaped path beside the edge link would leak.

## Where to start

- **The slides**: [`docs/Overview.pptx`](docs/Overview.pptx).
- **The protocols**: [`SPEC/PROTOCOL-edge.md`](SPEC/PROTOCOL-edge.md) for the edge link, [`SPEC/PROTOCOL-guard.md`](SPEC/PROTOCOL-guard.md) for the guard.
- **Building and testing** both: [`docs/BUILDING.md`](docs/BUILDING.md).
- **The demos**, which need no build: open [`demos/edge/index.html`](demos/edge/index.html) or [`demos/guard/index.html`](demos/guard/index.html) to watch either link under attack.  Each replays recorded runs of the code in this repository, an untouched wire beside an attacked one ([`demos/README.md`](demos/README.md)).

## Layout

```
cds_link/
├── README.md                 this file
├── SECURITY.md               what this prototype does not promise, and how to report a weakness
├── Makefile                  every build and test target (`make help`)
├── SPEC/
│   ├── PROTOCOL-edge.md      the edge link's protocol (version 9)
│   ├── PROTOCOL-guard.md     the guard's protocol (version 10)
│   └── REGISTERS.md          the guard's register map: all that its firmware may do to its datapath
├── core/                     shared by both links: C11, no allocation
│   ├── primitives/           cryptography (by default mostly from vendored libraries), erasure code, key derivations
│   └── include/, src/        the era exchange, long-term identities, the once-per-era key schedule
├── edge/                     the edge link's C peer, `cdslink`, and its tests
├── guard/                    the guard
│   ├── model/                the bit-exact C model of the datapath: what will be hardware
│   ├── fw/                   the control plane: what will be firmware
│   ├── softguard/            the two as one program: a guard with no hardware
│   └── tests/                unit tests, a guard pair in one process, the threat suite, a two-process demo
├── ref_python/               the Python references the C is checked against byte for byte
├── formal/                   Lean 4 proofs of both protocols' properties
├── demos/                    replay demos of both links: recorded runs, an untouched wire beside an attacked one
├── tools/                    link_budget.py (what can leave an enclave by its edge links), rcalc.py (the guard's
│                             budgets), guard_keygen (key files), tlp.py (TLP streams), demo_check.py,
│                             demo_bundle.py and demo_publish.py (the demos' validator, packager and publisher)
├── timing_channel/           a testbed that measures how much a network covert channel can carry
├── docs/                     the slides (Overview.pptx and a conference talk), and the build and test guide
├── data/                     threat-suite and benchmark output saved from one cloud machine on 2026-11-24, before
│                             classical mode was switched off (so the edge suite ran it first)
├── cds_link.xcworkspace      the Xcode workspace
└── secure_cds_C.xcodeproj    the Xcode project: the folders above, and schemes all, test, guard and proofs that run `make`
```

Each directory's README lists its own files.

## Authorship and review

The design is the author's (Ari Trachtenberg).  Much of the code was written by Claude from that design.

- **Checked by the author:** the edge link, the primitives it uses and its proofs.
- **Not yet fully checked:** the guard, which is new (`guard/`, `formal/CdsLink/Guard/`, `ref_python/guard_ref.py`, `tools/`, and the version-10 additions under `core/`).
