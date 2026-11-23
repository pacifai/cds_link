# Cross-Domain Solution for an SL5 data center

Projects related to the SL5 CDS work at Pacifai: a secure two-way link between a
Weights Enclave and the External environment of an [SL5](https://sl5.org/) data center,
and an instrument for measuring the covert channels such a link must bound.

The link is two one-way data diodes.  Each sends fixed-size packets at a constant rate,
authenticated and encrypted under keys that change about once a second, with losses
repaired by erasure coding and never by acknowledgements.  The backward channel's rate is
the exfiltration bound.

Start with the slides in `secure_cds_py/Overview.pptx`, then `secure_cds_C/PROTOCOL.md` for
the protocol and `secure_cds_C/README.md` for building and testing.

## Layout

```
cds_link/
├── README.md                 this file
├── cds_link.xcworkspace      the Xcode workspace: the three directories below
├── secure_cds_py/            the Python implementation, the reference the C is checked against byte for byte
│   └── Overview.pptx         the slides: approach, threats, measured results
├── secure_cds_C/             the current protocol (version 9) and the C implementation
│   ├── PROTOCOL.md           the protocol both implementations follow
│   ├── Makefile              every build and test target (`make help`)
│   ├── primitives/           the C cryptography and erasure code, with vendored libraries to check against
│   ├── fixed_rate_sender/    the C peer, `cdslink`, and its unit, end-to-end, interop and scaling tests
│   └── formal/               Lean 4 proofs of the protocol's properties
└── timing_channel/           a testbed that measures how much a network covert channel can carry
```

Each directory's README lists its own files.

| Directory | What it holds |
|---|---|
| [secure_cds_py](secure_cds_py) | The Overview slides, and the Python implementation of the link with its test and benchmark suites: the reference the C port is checked against. |
| [secure_cds_C](secure_cds_C) | The current protocol ([PROTOCOL.md](secure_cds_C/PROTOCOL.md)) and the C port, written for an eventual FPGA.  Also the machine-checked proofs of the protocol's properties ([formal](secure_cds_C/formal)). |
| [timing_channel](timing_channel) | A sender/receiver pair that measures how many bits a network covert channel (packet timing, sizes, header fields) can carry, to size the exfiltration bound the link enforces. |

Much of this code is Claude generated from the author's designs, and has been checked by
the author.
