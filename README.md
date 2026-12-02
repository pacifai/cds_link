# Cross-Domain Links for SL5 data centers

Projects related to the SL5 CDS work at Pacifai: a secure link between an [SL5](https://sl5.org/) weight enclave and the agents that use it, an instrument for measuring the covert channels such a link must bound, and a guard for the PCIe link between a host and an accelerator.

**The edge link** (protocol version 9) is the cross-domain link.  Its main use joins two subnets: a weight enclave, which holds the model weights, and an agents subnet, whose agents send the enclave requests and read its answers.  The two are usually on one local network and may be across a wide-area one; the open Internet stays the case the link is designed against.  The same link also joins data centers to one another, or a data center to the Internet itself, over the Internet or some other networking infrastructure, such as a private line.  It is two one-way data diodes.  Each sends fixed-size packets at a constant rate, authenticated and encrypted under keys that change about once a second, with losses repaired by erasure coding and never by acknowledgements.  The key exchange is quantum-safe (X25519 with ML-KEM-768); the older classical mode is deprecated and switched off.  A channel that leaves the enclave is held to a low rate, and that rate is the bound on what can be exfiltrated through it; a channel that enters it is under no such bound and can be much faster.  So the agents' requests go in fast, and the model's answers come out on a channel all the agents share: 51 kB a second of application data at its preset, roughly 12,800 tokens a second of text.  The link carries one byte stream each way; the gateways that would let many agents share it are the application's, and are not built.  In a deployment the network designers fix both rates and bake them into the link's hardware; in this prototype they are start-up options that stand in for that.  Where only one end holds weights, as in the main use, its channel is the low one and the other runs at about 1 Mbit/s or more; where both do, as between two data centers, one direction runs at about 1 Mbit/s, the lowest that channel goes, and the other at that or lower.  An enclave's limit, or a data center's, is a budget for the sum of its links, and a link counts for what it puts on the wire, 128 kB a second at the limited channel's preset; the 51 kB a second of application data in that is what it counts for only where its sender is trusted hardware ([`tools/link_budget.py`](tools/link_budget.py) adds an enclave's links up).  Both bounds are proved, under stated assumptions about the hardware ([`formal/`](formal), `Exfil.lean`).  Nothing in this prototype enforces a limit for now: whoever runs it is assumed to give every link the right rates.

**The guard** (protocol version 10) sits in the PCIe link between a host and an accelerator, as a pair of devices: one at the host's root port, one at the accelerator.  Between them every byte travels in sealed cells of one size, one per cell time, under the same once-a-second key schedule.  At the accelerator's side a governor sorts what leaves into sealed output, which the host cannot read, and readable output, which is metered.  What is here is the protocol, a bit-exact C model of the datapath, the control plane as firmware, and `softguard`, which runs the two as a program; there is no hardware design yet.  The guard works inside the enclave, between a host and its accelerator, and is left as it stands for now.

The two links share their key schedule, their primitives and their conventions, and share no key.

Start with the slides in [`docs/Overview.pptx`](docs/Overview.pptx).  Then, for the edge link, [`SPEC/PROTOCOL-edge.md`](SPEC/PROTOCOL-edge.md); for the guard, [`SPEC/PROTOCOL-guard.md`](SPEC/PROTOCOL-guard.md).  [`docs/BUILDING.md`](docs/BUILDING.md) covers building and testing both.

To watch either link under attack without building anything, open [`demos/edge/index.html`](demos/edge/index.html) or [`demos/guard/index.html`](demos/guard/index.html): each replays recorded runs of the code in this repository, an untouched wire beside an attacked one ([`demos/README.md`](demos/README.md)).

## Layout

```
cds_link/
├── README.md                 this file
├── Makefile                  every build and test target (`make help`)
├── SPEC/
│   ├── PROTOCOL-edge.md      the edge link's protocol (version 9)
│   ├── PROTOCOL-guard.md     the guard's protocol (version 10)
│   └── REGISTERS.md          the guard's register map: all that its firmware may do to its datapath
├── core/                     shared by both links: C11, no allocation
│   ├── primitives/           cryptography, erasure code and key derivations, with vendored libraries to check against
│   ├── include/, src/        the era exchange, long-term identities, the once-per-era key schedule
├── edge/                     the edge link's C peer, `cdslink`, and its tests
├── guard/                    the guard
│   ├── model/                the bit-exact C model of the datapath: what will be hardware
│   ├── fw/                   the control plane: what will be firmware
│   ├── softguard/            the two as one program: a guard with no hardware
│   └── tests/                unit tests, a guard pair in one process, the threat suite, a two-process demo
├── ref/                      the Python references the C is checked against byte for byte
├── formal/                   Lean 4 proofs of both protocols' properties
├── demos/                    replay demos of both links: recorded runs, an untouched wire beside an attacked one
├── tools/                    link_budget.py (what can leave an enclave by its edge links), rcalc.py (the guard's
│                             budgets), guard_keygen (key files), tlp.py (TLP streams), demo_check.py,
│                             demo_bundle.py and demo_publish.py (the demos' validator, packager and publisher)
├── timing_channel/           a testbed that measures how much a network covert channel can carry
├── docs/                     the slides, and the build and test guide
├── cds_link.xcworkspace      the Xcode workspace
└── secure_cds_C.xcodeproj    the Xcode project: the folders above, and schemes all, test, guard and proofs that run `make`
```

Each directory's README lists its own files.

---
*Much of this code is Claude generated from the author's designs.  The edge link, the primitives it uses and its proofs have been checked by the author.  The guard (`guard/`, `formal/CdsLink/Guard/`, `ref/guard_ref.py`, `tools/`, and the version-10 additions under `core/`) is new and has not been yet.*
