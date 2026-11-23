# Cross-Domain Solution

Information and code about a Cross-Domain Solution interfacing a Weights Enclave to an
External environment in an [SL5](https://sl5.org/) data center.

It is designed to have the following properties:
* Resilience to threat actors that can observe, inject, corrupt, or drop packets.
* Resilience to side-channel attacks aimed at uncovering the data being transmitted.
* Resilience to exfiltration of weights from the Weights Enclave.
* Operation at line speed (or close to it).

## Layout

```
secure_cds/
├── README.md                     this file
├── Overview.pptx                 the slides
└── src/                          the original Python implementation (protocol version 7)
    ├── README.md                 how to install, test and use it
    ├── secure_link.py            the protocol, as a module; run directly, a smoke test or a two-machine demo
    ├── unit_tests.py             seeded unit tests of the components
    ├── link_tests.py             the threat suite and benchmarks, both ends in one process
    ├── network_tests.py          end-to-end tests of a running link, across two hosts or two processes
    ├── sample_out_link_tests.txt the output of one `link_tests.py` run, for reference
    └── reqs.sh                   installs the Python packages it needs
```

- **Overview.pptx**: a presentation of the approach, with the measured results of the
  threat suite, the micro-benchmarks and the live throughput sweep.  The figures are those
  of the Python reference in [../secure_cds_C/compare_py](../secure_cds_C/compare_py)
  (`link_tests.py`), measured on 2026-11-20 on an Apple M3 Pro; the slide notes say how.
- **src**: the original Python implementation, with its testing and benchmarking regime and
  the documentation for programmatic use of the channel.  Its README describes that version.

The protocol has since moved on.  The current version (9) is written up in
[PROTOCOL.md](../secure_cds_C/PROTOCOL.md): a persisted packet counter that orders
everything, one independent key exchange per direction, and key frames in fixed rows of
every block.  Two implementations follow it, both in [../secure_cds_C](../secure_cds_C):
the Python reference in `compare_py`, derived from the code in **src** here, and the C
port in `fixed_rate_sender`, which the reference is checked against byte for byte.  The
protocol's properties are proved in Lean in `formal`.

# Note
Much of this code is Claude generated from author designs.
