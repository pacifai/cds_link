# Cross-Domain Solution for an SL5 data center

Projects related to the SL5 CDS work at Pacifai: two secure links for an [SL5](https://sl5.org/) data center, and an instrument for measuring the covert channels such links must bound.

**The edge link** (protocol version 9) joins a Weights Enclave to the External environment over Ethernet.  It is two one-way data diodes.  Each sends fixed-size packets at a constant rate, authenticated and encrypted under keys that change about once a second, with losses repaired by erasure coding and never by acknowledgements.  The backward channel's rate is the exfiltration bound.

**The guard** (protocol version 10) sits in the PCIe link between a host and an accelerator, as a pair of devices: one at the host's root port, one at the accelerator.  Between them every byte travels in sealed cells of one size, one per cell time, under the same once-a-second key schedule.  At the accelerator's side a governor sorts what leaves into sealed output, which the host cannot read, and readable output, which is metered.  What is here is the protocol, a bit-exact C model of the datapath, the control plane as firmware, and `softguard`, which runs the two as a program; there is no hardware design yet.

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
├── tools/                    rcalc.py (the guard's budgets), guard_keygen (key files), tlp.py (TLP streams),
│                             demo_check.py and demo_bundle.py (the demos' validator and packager)
├── timing_channel/           a testbed that measures how much a network covert channel can carry
├── docs/                     the slides, and the build and test guide
├── cds_link.xcworkspace      the Xcode workspace
└── secure_cds_C.xcodeproj    the Xcode project: the folders above, and schemes all, test, guard and proofs that run `make`
```

Each directory's README lists its own files.

---
*Much of this code is Claude generated from the author's designs.  The edge link, the primitives it uses and its proofs have been checked by the author.  The guard (`guard/`, `formal/CdsLink/Guard/`, `ref/guard_ref.py`, `tools/`, and the version-10 additions under `core/`) is new and has not been yet.*
