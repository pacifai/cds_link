# Cross-Domain Solution for an SL5 data center

Projects related to the SL5 CDS work at Pacifai: a secure two-way link between a Weights Enclave and the External environment of an [SL5](https://sl5.org/) data center, and an instrument for measuring the covert channels such a link must bound.

The link is two one-way data diodes.  Each sends fixed-size packets at a constant rate, authenticated and encrypted under keys that change about once a second, with losses repaired by erasure coding and never by acknowledgements.  The backward channel's rate is the exfiltration bound.  The only interactions between the threads happen locally through a lock-free mailbox that passes key material from one thread to another.

Start with the slides in [`Overview.pptx`](Overview.pptx), then [`secure_cds_C/PROTOCOL.md`](secure_cds_C/PROTOCOL.md) for the protocol and [`secure_cds_C/README.md`](secure_cds_C/README.md) for building and testing.

## Layout

```
cds_link/
├── README.md                 this file
├── Overview.pptx             the slides: approach, threats, measured results
├── cds_link.xcworkspace      the Xcode workspace: the three directories below
├── secure_cds_py/            the Python implementation, the reference the C is checked against byte for byte
├── secure_cds_C/             the current protocol (version 9) and the C implementation
│   ├── PROTOCOL.md           the protocol both implementations follow
│   ├── Makefile              every build and test target (`make help`)
│   ├── primitives/           the C cryptography and erasure code, with vendored libraries to check against
│   ├── fixed_rate_sender/    the C peer, `cdslink`, and its unit, end-to-end, interop and scaling tests
│   └── formal/               Lean 4 proofs of the protocol's properties
└── timing_channel/           a testbed that measures how much a network covert channel can carry
```

Each directory's README lists its own files.

---
*Much of this code is Claude generated from the author's designs, and has been checked by the author.*
