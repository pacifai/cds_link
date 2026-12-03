# Building and testing

The C in this repository implements two links for [SL5](https://sl5.org/) data centers: the edge link, which joins a weight enclave to the subnet of agents that use it, and also data centers to one another or a data center to the Internet ([`edge/`](../edge), from the Python in [`ref_python/`](../ref_python)), and the guard between a host and an accelerator inside the enclave ([`guard/`](../guard); left as it stands for now).  Both are written with hardware in mind, and keep to these guidelines where feasible:
- Avoid dynamic memory allocation / deallocation at runtime.  Similarly avoid recursion, function pointers, and system calls.
- Prefer fixed-sized loops.
- Prefer fixed-point arithmetic.
- Prefer bit-level operations, where possible.

## Layout

```
cds_link/
├── Makefile                 every build and test target, from one place (`make help`)
├── SPEC/                    the two protocols and the guard's register map
├── core/                    what both links share
│   ├── primitives/          the C library: cryptography, erasure code, key derivations
│   │   ├── include/, src/   one header and one source per module
│   │   ├── tests/           one test program per module, the benchmark, the vector generators
│   │   │   └── vectors/     expected values from the Python references and NIST ACVP
│   │   └── third_party/     vendored libraries (Monocypher, RFC 6234, pq-crystals Kyber, XKCP): most primitives, by default
│   └── include/, src/       exchange (the era exchange), session (identities), schedule (the once-per-era steps)
├── edge/                    the edge link's C peer, `cdslink`: one end of the link
│   ├── main.c               the command line, the input thread, the engine loop
│   ├── include/, src/       the modules; src/platform/ holds the Linux and macOS parts
│   └── tests/               unit tests, end-to-end tests, interop with the Python, the scaling sweep, the threat suite
├── guard/                   the guard
│   ├── include/             every number the guard depends on
│   ├── model/               the datapath model: cells, lanes, packing, flow control, the governor
│   ├── fw/                  the control plane, and csr.h: the register map as C calls
│   ├── softguard/           one guard as a program; the key-file writer
│   └── tests/               unit tests, the guard pair, the threat suite, the two-process demo
├── ref_python/              the Python references: secure_link.py (edge), guard_ref.py (guard)
├── formal/                  Lean 4 proofs of both protocols' properties
│   ├── CdsLink/             one file per group of properties; Guard/ holds the guard's
│   └── scripts/             the axioms check and the K0 key-row demonstration
├── demos/                   the two replay demos: the kit, the pages and the recorded traces
├── tools/                   link_budget.py, rcalc.py, guard_keygen.c, tlp.py, demo_check.py, demo_bundle.py,
│                            demo_publish.py
└── secure_cds_C.xcodeproj   the Xcode project: the folders above, and schemes that run `make`
```

- [SPEC/PROTOCOL-edge.md](../SPEC/PROTOCOL-edge.md): where the link runs and which of its channels is limited, how the limits of an enclave's links add up to its budget, a persisted packet counter that orders everything, one independent key exchange per direction, key frames in fixed rows of every block, eras that keep their length in seconds at any rate, and the C peer's separation of transmit, receive and key work.
- [SPEC/PROTOCOL-guard.md](../SPEC/PROTOCOL-guard.md): sealed cells of one size at one per cell time, runs keyed from two fresh nonces, the same per-direction exchange, the hand-over of keys by an epoch bit, the datapath's own key limit, and the accelerator guard's policy.
- [core/primitives](../core/primitives): the low-level algorithms (hashing, the two AEADs, X25519, ML-KEM-768 and -1024, Reed-Solomon, the key derivations), each read against its specification and tested against the Python references, independent vectors and the vendored libraries.  By default the hashes, ChaCha20-Poly1305, X25519 and ML-KEM-768 come from those libraries and the rest from the in-house code; `BACKEND=src` builds everything from the in-house code.
- [core](../core): what the two links' key management has in common.
- [edge](../edge): one end of the edge link as one program, `cdslink`: the fixed-rate, encrypted, erasure-coded transmit thread, the receive thread, and the engine that runs the per-direction key exchange, with lock-free mailboxes between them.
- [guard](../guard): the guard's datapath model and control plane, and `softguard`, which runs them as a program.
- [ref_python](../ref_python): the Python references.  They are what the C tests check against: [`gen_vectors.py`](../core/primitives/tests/gen_vectors.py) and [`gen_vectors_v10.py`](../core/primitives/tests/gen_vectors_v10.py) read them, and [`edge/tests/interop.sh`](../edge/tests/interop.sh) runs the C peer against `pipe_tool.py`.
- [formal](../formal): machine-checked proofs of what PROTOCOL-edge.md and PROTOCOL-guard.md claim, with the models' assumptions and their findings.

Each directory's README lists its own files.

## Targets

Every target is available from the repository's top directory; `make help` lists them.

| Target | What it does |
|---|---|
| `make` | builds `core/primitives/libcdscrypto.a`, `edge/cdslink`, `guard/softguard/softguard` and `tools/guard_keygen` |
| `make test` | every suite: the 14 [primitives](../core/primitives) test programs (and the 7 whose code differs between backends again against the in-house code), the 11 [edge](../edge/tests) unit-test programs, the 6 [guard](../guard) test programs, then the edge link's end-to-end tests (two real peers over loopback: an adversarial relay, the move of the data rows onto era keys, restarts of either end, replay of an earlier run, the persisted counters) |
| `make unit` | the same without the end-to-end tests: no network, no real-time priority needed |
| `make longtest` | the primitives tests over far more inputs (about three minutes) |
| `make crosscheck`, `make srctest` | the in-house primitives against the vendored third-party libraries; the whole primitives suite run against the in-house code (`BACKEND=src`), where the default build takes most primitives from those libraries |
| `make asan` | AddressSanitizer and UndefinedBehaviorSanitizer builds of all three suites (the primitives with the vendored code too), and of the guard's threat suite |
| `make bench` | microseconds per primitive operation |
| `make vectors` | regenerates the Python-derived test vectors of both links from [`ref_python`](../ref_python) (`ACVP=DIR` adds NIST's ML-KEM-1024 vectors) |
| `make proofs` | builds the Lean 4 proofs of both links in [formal](../formal) and prints the axioms behind each of the 150 main theorems, 105 of the edge link and 45 of the guard (needs Lean 4.36.0 through elan; about 10 seconds) |

The edge link:

| Target | What it does |
|---|---|
| `make link` | the end-to-end tests only, in quantum-safe mode (the transmit thread needs real-time priority and locked memory: fine for an ordinary user on macOS, usually root on Linux) |
| `make tsan` | the lock-free mailboxes (stream, ring) under ThreadSanitizer |
| `make interop` | the C peer against the Python reference, in both directions, on both channels |
| `make scale` | the live throughput and latency sweep of two C peers over loopback, the C counterpart of `link_tests.py sweep` (a measurement, about two minutes; see [edge/tests/README.md](../edge/tests/README.md)) |
| `make threats` | the threat suite, the C counterpart of `link_tests.py threats`: 24 scenarios, one per adversary capability, reported PASS, GAP (a documented weakness) or FAIL; 22 drive both ends of the link in one process from the program's own sources, 2 run real peers over loopback (about 15 seconds; real-time priority as for `make link`) |
| `make bench-link` | processor time per packet on the link's own paths (send; receive with no loss and with 10 % loss) and per era's key exchange, both ends in one process: Table 3 of `Overview.pptx` for the C, the counterpart of `link_tests.py bench` (a few seconds, no privileges) |
| `make budget` | what can leave an enclave by its edge links ([`tools/link_budget.py`](../tools/link_budget.py)): each link on the wire and as application data, what it counts for, the sum, the time the weights would take, and whether each link's pair of rates is one the protocol holds at.  `BUDGET_ARGS` names the links, as in `BUDGET_ARGS="--hold-days 365 enclave:250:2000 external:220:500"`; with none it prints the presets and the floors.  Arithmetic only: nothing is measured or enforced |
| the mode | both programs run the quantum-safe exchange, and so does every target above.  Classical mode is deprecated and switched off (`CLASSICAL_MODE` in [`edge/include/constants.h`](../edge/include/constants.h) section 8 and in [`ref_python/secure_link.py`](../ref_python/secure_link.py)).  The unit tests still check its code.  Its end-to-end tests remain, but only `CLASSICAL=1` runs them: `make CLASSICAL=1 link`, and likewise `interop`, `threats`, `scale` and `bench-link`, each with programs built with the switch on ([`edge/tests/README.md`](../edge/tests/README.md)) |
| `python3 ref_python/secure_link.py --keygen DIR` | writes a set of production key files: one per end, plus the PSK's second share to keep apart from them (both programs take `--key-file` and `--psk-share-file`; `--secret` is for tests) |

The guard:

| Target | What it does |
|---|---|
| `make guard` | its six test programs: the wire format, TLPs, the datapath model, the governor, keys, and two whole guards joined in one process (about 15 seconds, no privileges, no network) |
| `make guard-threats` | its threat suite: 31 scenarios on a guard pair, each with a stated outcome (about a minute; `THREATS_ARGS="Dropping Replaying"` picks scenarios by name) |
| `make guard-demo` | two `softguard` processes over a local TCP port: TLPs cross both ways byte for byte, and the Python reference opens the records the C guard sealed (a few seconds; the last step needs `cryptography` and `kyber-py`) |
| `make rcalc` | the guard's budgets: throughput ratio against a plain link, cell time, how much one key seals per era, what the cap means |
| `make guard-bench` | how fast the guard is: the cipher per cell (against OpenSSL's hardware AES when its headers are found, by `pkg-config` or in MacPorts' or Homebrew's) and the engines that implies, one era's key exchange, the whole model, memory; then the datapath's work per cell, R measured on the model, latency in cell times by load (about two minutes; `BENCH_ARGS=--quick` for seconds; see [guard/README.md](../guard/README.md)) |
| `make demo-data` | records the two replay demos: builds `edge/tests/demo_record` and `guard/tests/demo_record` and writes the traces to `demos/edge/data` and `demos/guard/data` (under a minute, no privileges) |
| `make demo-check` | validates every recorded trace against the trace format in [`demos/README.md`](../demos/README.md#recording-format) (`tools/demo_check.py`) |
| `make demos` | both of the above, then `demos/dist`: a folder to host and one self-contained page per demo ([`demos/README.md`](../demos/README.md)) |
| `tools/guard_keygen DIR` | writes the key files of one guard pair: `host.key`, `accelerator.key`, and the PSK's second share to keep apart from them (`softguard` takes `--key-file` and `--share-file`; `--secret` is for tests) |

A suite runs to completion even when an earlier one failed, and the exit status is non-zero if any failed.  Each directory's own Makefile runs its suite alone; see [core/primitives/README.md](../core/primitives/README.md), [edge/tests/README.md](../edge/tests/README.md) and [guard/README.md](../guard/README.md) for what each test checks.  `make interop` and `make vectors` need a Python with `numpy`, `cryptography` and `kyber-py` (`PY=` and `PYTHON=` select the interpreter).

In Xcode, open `cds_link.xcworkspace`: the schemes `all`, `test`, `guard` and `proofs` run `make`, `make test`, `make guard` and `make proofs` from the top directory, and Product › Clean runs `make clean`.  The project holds no sources of its own; the Makefiles are the only build description.

## Not built here

- **Hardware.**  The guard has no RTL in this repository; `guard/model` is what RTL would be checked against.

---
*Much of this code is Claude generated from the author's designs.  The edge link, the primitives it uses and its proofs have also been manually checked by the author; the guard, its proofs and the version-10 additions under `core/` are new and have not been checked yet.*
