# Cross-Domain Links for SL5 data centers

> **Research prototype.  Reviewed, but not ready for deployment.**
> - **Authorship.**  Ari Trachtenberg designed the approach in a collaboration between Pacifai and SL5; Claude wrote much of the code (see [Authorship and review](#authorship-and-review)).
> - **Cryptography.**  Some of it is written here, with a future FPGA implementation in mind, rather than taken from an audited library: the guard's AES-256-GCM and ML-KEM-1024, the erasure code, the key derivations, and the adapters to the vendored libraries that supply the rest by default.
>
> To report a weakness, see [`SECURITY.md`](SECURITY.md).

[SL5](https://sl5.org/) is the top level of RAND's security levels for AI model weights: protection against the most capable nation-state attackers.  A cross-domain solution (CDS) is a controlled connection between two networks of different trust.  This repository holds three projects from Pacifai's SL5 CDS work:

**The edge link** (protocol version 9) joins a *weight enclave*, the network that holds the model weights, to an *agents subnet*, whose agents send the enclave requests and read its answers.  The two are usually on one local network, sometimes a wide-area one.  The same link can also join two data centers, or a data center to the Internet.

It is a pair of one-way data diodes.  Each sends fixed-size packets at a constant rate, encrypted and authenticated under keys that change about once a second (an *era*).  It repairs losses with erasure coding, never with acknowledgments.  The key exchange is quantum-safe (X25519 with ML-KEM-768); the older classical mode is deprecated and switched off.  The link carries one byte stream each way; the gateways that would let many agents share it belong to the application and are not built.

A channel that leaves an enclave is held to a low rate, and that rate bounds what can be exfiltrated through it.  A channel that enters can be much faster.  So the agents' requests go in fast, and the model's answers come out on one shared channel: 51 kB a second of application data at its preset, roughly 12,800 tokens a second of text.  Where both ends hold weights, as between two data centers, both directions are limited.  The rules and floors are in [Where the link runs](SPEC/PROTOCOL-edge.md#where-the-link-runs).

An enclave's limit is a budget for the sum of its links.  Each link counts against it at its wire rate (128 kB a second for the limited channel at its preset), or only at its application-data rate when its sender is trusted hardware; [`tools/link_budget.py`](tools/link_budget.py) totals an enclave's links.  Both bounds are proved under stated assumptions about the hardware ([`formal/`](formal), `Exfil.lean`).  In a deployment the rates are fixed in the link's hardware.  In this prototype they are unenforced start-up options, and whoever runs it is trusted to set them correctly.

**The guard** (protocol version 10) works inside the enclave, on the PCIe link between a host and an accelerator.  It is a pair of devices, one at the host's root port and one at the accelerator.  Between them every byte travels in *cells*: sealed packets of one size, one per cell time, keyed by the same once-a-second schedule.  At the accelerator, a *governor* sorts what leaves into sealed output, which the host cannot read, and readable output, which it meters.  What is here is the protocol, a bit-exact C model of the datapath, the control plane as firmware, and `softguard`, which runs the two as a program; there is no hardware design yet.  Work on the guard is paused (as of December 2026).

The two links share their key schedule, primitives and conventions, but no key.

**The timing-channel testbed** ([`timing_channel/`](timing_channel)) measures how much a network covert channel can carry: what an unshaped path beside the edge link would leak.

## Where to start

- **The slides**: [`docs/Overview.pptx`](docs/Overview.pptx).
- **The protocols**: [`SPEC/PROTOCOL-edge.md`](SPEC/PROTOCOL-edge.md) for the edge link, [`SPEC/PROTOCOL-guard.md`](SPEC/PROTOCOL-guard.md) for the guard.
- **Building and testing**: [`docs/BUILDING.md`](docs/BUILDING.md).
- **The edge link's C, in reading order**: [`docs/C_walkthrough`](docs/C_walkthrough/README.md).
- **The demos** need no build: open [`demos/edge/index.html`](demos/edge/index.html) or [`demos/guard/index.html`](demos/guard/index.html) to watch either link under attack.  Each replays recorded runs of this code, an untouched wire beside an attacked one ([`demos/README.md`](demos/README.md)).

## Layout

```
cds_link/
├── README.md                 this file
├── SECURITY.md               what this prototype does not promise, and how to report a weakness
├── LICENSE                   the MIT license
├── Makefile                  every build and test target (`make help`)
├── SPEC/
│   ├── PROTOCOL-edge.md      the edge link's protocol (version 9)
│   ├── PROTOCOL-guard.md     the guard's protocol (version 10)
│   ├── REGISTERS.md          the guard's register map: all that its firmware may do to its datapath
│   └── REGISTERS-edge.md     the FPGA edge link's register map: all that the engine's firmware may do to the two diodes
├── core/                     shared by both links: C11, no allocation
│   ├── primitives/           cryptography (by default mostly from vendored libraries), erasure code, key derivations
│   └── include/, src/        the per-era key exchange, long-term identities, the key schedule
├── edge/                     the edge link's C peer, `cdslink`, its tests, and fpga/, its port to an FPGA
├── guard/                    the guard
│   ├── model/                the bit-exact C model of the datapath: what will be hardware
│   ├── fw/                   the control plane: what will be firmware
│   ├── softguard/            the two as one program: a guard with no hardware
│   └── tests/                unit tests, a guard pair in one process, the threat suite, a two-process demo
├── ref_python/               the Python references the C is checked against byte for byte
├── formal/                   Lean 4 proofs of both protocols' properties
├── demos/                    replay demos of both links
├── tools/                    link_budget.py (what can leave an enclave by its edge links), rcalc.py (the guard's
│                             budgets), guard_keygen (key files), tlp.py (TLP streams), demo_check.py,
│                             demo_bundle.py and demo_publish.py (the demos' validator, packager and publisher),
│                             test_summary.py (the summary report at the end of `make tests`)
├── timing_channel/           the covert-channel testbed
├── docs/                     the slides (Overview.pptx and a conference talk), the build and test guide,
│                             a walkthrough of the edge link's C, and the FPGA plan
├── data/                     threat-suite and benchmark output from one cloud machine, 2026-11-24, with
│                             classical mode on and the primitives built from the in-house code (BACKEND=src)
├── cds_link.xcworkspace      the Xcode workspace
└── secure_cds_C.xcodeproj    the Xcode project: the folders above, and schemes all, test, guard and proofs that run `make`
```

Each directory's README lists its own files.

## Authorship and review

The design is Ari Trachtenberg's; Claude wrote much of the code from it.

- **Reviewed by the author:** the edge link, the primitives it uses and its proofs.
- **Not yet fully reviewed by the author:** the guard (`guard/`, `formal/CdsLink/Guard/`, `ref_python/guard_ref.py`, `tools/`, and the version-10 additions under `core/`).
