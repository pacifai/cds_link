# Secure Cross-Domain Solution - C implementation

This is a C-based implementation of the Python-based [Cross Domain Solution](https://github.com/pacifai/cds_link/tree/main/secure_cds_py) linking a Weights Enclave to an External environment in an [SL5](https://sl5.org/) data center.  The ultimate goal of this port is an FPGA implementation, and it thus attempts to keep in mind the following implementation guidelines, where feasible:
- Avoid dynamic memory allocation / deallocation at runtime.  Similarly avoid recursion, function pointers, and system calls.
- Prefer fixed-sized loops.
- Prefer fixed-point arithmetic.
- Prefer bit-level operations, where possible.

## Layout

```
secure_cds_C/
├── README.md                this file
├── Makefile                 every build and test target, from one place (`make help`)
├── primitives/              the C library: cryptography, erasure code, key derivations
│   ├── include/, src/       one header and one source per module
│   ├── tests/               one test program per module, the benchmark, the vector generator
│   │   └── vectors/         expected values from the Python reference and NIST ACVP
│   └── third_party/         vendored libraries (Monocypher, RFC 6234, pq-crystals Kyber, XKCP)
├── fixed_rate_sender/       the C peer, `cdslink`: one end of the link
│   ├── main.c               the command line, the input thread, the engine loop
│   ├── include/, src/       the modules; src/platform/ holds the Linux and macOS parts
│   └── tests/               unit tests, end-to-end tests, interop with the Python, the scaling sweep
├── formal/                  Lean 4 proofs of the protocol's properties
│   ├── CdsLink/             one file per group of properties
│   └── scripts/             the axioms check and the K0 key-row demonstration
└── secure_cds_C.xcodeproj   the Xcode project the sources are edited in; `make` is the documented build
```

- [PROTOCOL.md](../PROTOCOL.md): a persisted packet counter that orders everything, one independent key exchange per direction, key frames in fixed rows of every block, eras that keep their length in seconds at any rate, and the C peer's separation of transmit, receive and key work.
- [primitives](primitives): the low-level algorithms (hashing, AEAD, X25519, ML-KEM-768, Reed-Solomon, the key derivations), each read against its specification and tested against the Python reference, independent vectors and the vendored libraries.
- [fixed_rate_sender](fixed_rate_sender): one end of the link as one program, `cdslink`: the fixed-rate, encrypted, erasure-coded transmit thread, the receive thread, and the engine that runs the per-direction key exchange, with lock-free mailboxes between them.
- [`../secure_cds_py`](../secure_cds_py): the Python reference for the protocol, the original Python implementation brought up to the current protocol.  It is what the C tests check against: [`primitives/tests/gen_vectors.py`](primitives/tests/gen_vectors.py) reads it, and [`fixed_rate_sender/tests/interop.sh`](fixed_rate_sender/tests/interop.sh) runs the C peer against its `pipe_tool.py`.
- [formal](formal): machine-checked proofs of what PROTOCOL.md claims, with the model's assumptions and its findings.

Each directory's README lists its own files.

## Building and testing

Every target is available from this directory; `make help` lists them.

| Target | What it does |
|---|---|
| `make` | builds `primitives/libcrypto.a` and `fixed_rate_sender/cdslink` |
| `make test` | every suite: the 11 [primitives](primitives) test programs, the 9 [fixed_rate_sender](fixed_rate_sender/tests) unit-test programs, then the end-to-end link tests (two real peers over loopback: an adversarial relay, the move of the data rows onto era keys, restarts of either end, replay of an earlier run, the persisted counters) |
| `make unit` | the unit tests only: no network, no real-time priority needed |
| `make link` | the end-to-end tests only (the transmit thread needs real-time priority and locked memory: fine for an ordinary user on macOS, usually root on Linux) |
| `make longtest` | the primitives tests over far more inputs (about a minute) |
| `make crosscheck`, `make libtest` | the in-house primitives against the vendored third-party libraries, and the whole primitives suite run against those libraries |
| `make asan`, `make tsan` | the sanitizer builds of both suites; the lock-free mailboxes (stream, ring) under ThreadSanitizer |
| `make interop` | the C peer against the Python reference in [`../secure_cds_py`](../secure_cds_py), in both directions, in both modes |
| `make scale` | the live throughput and latency sweep of two C peers over loopback, the C counterpart of `link_tests.py sweep` (a measurement, about two minutes; see [fixed_rate_sender/tests/README.md](fixed_rate_sender/tests/README.md)) |
| `make threats` | the threat suite, the C counterpart of `link_tests.py threats`: 24 scenarios per mode, one per adversary capability, reported PASS, GAP (a documented weakness) or FAIL; 22 drive both ends of the link in one process from the program's own sources, 2 run real peers over loopback (about 30 seconds; real-time priority as for `make link`) |
| `python3 ../secure_cds_py/secure_link.py --keygen DIR` | writes a set of production key files: one per end, plus the PSK's second share to keep apart from them (both programs take `--key-file` and `--psk-share-file`; `--secret` is for tests) |
| `make bench` | microseconds per primitive operation |
| `make bench-link` | processor time per packet on the link's own paths (send; receive with no loss and with 10 % loss) and per era's key exchange, both ends in one process: Tables 1 and 3 of `Overview.pptx` for the C, the counterpart of `link_tests.py bench` (a few seconds, no privileges; see [fixed_rate_sender/tests/README.md](fixed_rate_sender/tests/README.md)) |
| `make vectors` | regenerates the Python-derived test vectors from [`../secure_cds_py`](../secure_cds_py) |

A suite runs to completion even when an earlier one failed, and the exit status is non-zero if any failed.  Each directory's own Makefile runs its suite alone; see [primitives/README.md](primitives/README.md) and [fixed_rate_sender/tests/README.md](fixed_rate_sender/tests/README.md) for what each test checks.  `make interop` and `make vectors` need a Python with `numpy`, `cryptography` and `kyber-py` (`PY=` and `PYTHON=` select the interpreter).

# Note
Much of this code is Claude generated from author designs.  However, it has also been manually checked by the author.
