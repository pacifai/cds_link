# Building and testing

The C in this repository implements two links for [SL5](https://sl5.org/) data centers:

- **the edge link** ([`edge/`](../edge), ported from the Python in [`ref_python/`](../ref_python)), which joins a weight enclave to the subnet of agents that use it, data centers to one another, or a data center to the Internet;
- **the guard** ([`guard/`](../guard); left as it stands for now), between a host and an accelerator inside the enclave.

Both are written with a future hardware implementation in mind, and keep to these guidelines where feasible:

- No dynamic memory allocation or deallocation at run time; likewise no recursion, function pointers or system calls.
- Fixed-size loops.
- Fixed-point arithmetic.
- Bit-level operations.

## Layout

The [README](../README.md#layout) has the tree of the whole repository.  The top-level [`Makefile`](../Makefile) holds every build and test target (`make help`).  What each part holds:

- [SPEC/PROTOCOL-edge.md](../SPEC/PROTOCOL-edge.md): the edge link's protocol: where it runs, its rate limits and how they add up to an enclave's budget, the persisted packet counter, the key exchange in each direction, key rows and eras, and how the C peer splits its work between threads.
- [SPEC/PROTOCOL-guard.md](../SPEC/PROTOCOL-guard.md): the guard's protocol: fixed-size sealed cells, runs keyed from two fresh nonces, the same per-direction key exchange, the hand-over of keys, the datapath's own key-use limit, and the accelerator guard's policy.
- [core/primitives](../core/primitives): the low-level algorithms (hashing, the two AEADs, X25519, ML-KEM-768 and -1024, Reed-Solomon, the key derivations), tested against the Python references, independent vectors and vendored third-party libraries.  By default the hashes, ChaCha20-Poly1305, X25519 and ML-KEM-768 come from those libraries and the rest from the in-house code; `BACKEND=src` builds everything from the in-house code.
- [core](../core): the key management the two links share.
- [edge](../edge): one end of the edge link as one program, `cdslink`.
- [guard](../guard): the guard's datapath model and control plane, and `softguard`, which runs them as a program.
- [ref_python](../ref_python): the Python references the C tests check against.  [`gen_vectors.py`](../core/primitives/tests/gen_vectors.py) and [`gen_vectors_v10.py`](../core/primitives/tests/gen_vectors_v10.py) generate test vectors from them, and [`edge/tests/interop.sh`](../edge/tests/interop.sh) runs the C peer against `pipe_tool.py`.
- [formal](../formal): Lean proofs of what the two protocol specifications claim, with the models' assumptions and findings.
- [demos](../demos): the two replay demos: the kit, the pages and the recorded traces.
- [tools](../tools): `link_budget.py`, `rcalc.py`, `guard_keygen.c`, `tlp.py`, and the demos' validator, packager and publisher (`demo_check.py`, `demo_bundle.py`, `demo_publish.py`).

Each directory's README lists its own files.

## Targets

Run every target from the repository's top directory.

| Target | What it does |
|---|---|
| `make` | builds `core/primitives/libcdscrypto.a`, `edge/cdslink`, `guard/softguard/softguard` and `tools/guard_keygen` |
| `make tests` | every test target below, one after another, continuing past failures: `short-tests`, `long-tests`, `crosscheck`, `srctest`, `asan`, `tsan`, `interop`, `threats`, `scale`, `bench`, `bench-link`, `guard-threats`, `guard-demo`, `guard-bench` and `demo-check`.  It needs what each of them needs (real-time priority for the edge link's end-to-end tests, a Python with `numpy`, `cryptography` and `kyber-py`), and does not run `make proofs` |
| `make short-tests` | every suite: the 15 [primitives](../core/primitives) test programs (the 8 whose code differs between backends run a second time against the in-house code), the 12 [edge](../edge/tests) unit-test programs, the 6 [guard](../guard) test programs, then the edge link's end-to-end tests (two real peers over loopback) |
| `make unit` | the same without the end-to-end tests: no network, no real-time priority needed |
| `make long-tests` | the primitives tests over far more inputs (about three minutes) |
| `make crosscheck` | the in-house primitives against the vendored third-party libraries |
| `make srctest` | the whole primitives suite against the in-house code alone (`BACKEND=src`) |
| `make asan` | AddressSanitizer and UndefinedBehaviorSanitizer builds of all three suites (the primitives with the vendored code too) and of the guard's threat suite |
| `make bench` | microseconds per primitive operation |
| `make vectors` | regenerates both links' test vectors from [`ref_python`](../ref_python) (`ACVP=DIR` adds NIST's ML-KEM-1024 vectors) |
| `make proofs` | builds the Lean 4 proofs in [formal](../formal) and prints the axioms behind each of the 153 main theorems (108 for the edge link, 45 for the guard).  It fails if any theorem rests on an axiom beyond Lean's three standard ones.  Needs Lean 4.36.0 through elan; about 10 seconds |
| `make clean` | removes everything the Makefiles built |

The edge link:

| Target | What it does |
|---|---|
| `make link` | the end-to-end tests only (the transmit thread needs real-time priority and locked memory: fine for an ordinary user on macOS, usually root on Linux) |
| `make tsan` | the lock-free mailboxes (stream, ring) under ThreadSanitizer |
| `make interop` | the C peer against the Python reference, in both directions, on both channels |
| `make scale` | throughput and latency of two C peers over loopback as the forward rate rises (a measurement, about two minutes) |
| `make threats` | the threat suite: 29 scenarios, one per adversary capability, each reported PASS, GAP (a documented weakness) or FAIL.  27 run both ends in one process; 2 run real peers over loopback and need real-time priority as `make link` does (about 15 seconds) |
| `make bench-link` | processor time per packet (send; receive with no loss and with 10 % loss) and per era's key exchange: Table 3 of `Overview.pptx` for the C (a few seconds, no privileges) |
| `make budget` | what can leave an enclave by its edge links ([`tools/link_budget.py`](../tools/link_budget.py)), and whether each link's pair of rates keeps the protocol's guarantees.  `BUDGET_ARGS` names the links, as in `BUDGET_ARGS="--hold-days 365 enclave:250:2000 external:220:500"`; with none it prints the presets and the floors.  Arithmetic only: nothing is measured or enforced |

`scale`, `threats` and `bench-link` are the C counterparts of `link_tests.py sweep`, `threats` and `bench` in `ref_python`; [edge/tests/README.md](../edge/tests/README.md) describes each.

**The mode.**  Every program and target runs the quantum-safe key exchange.  Classical mode is deprecated and switched off (`CLASSICAL_MODE` in [`edge/include/constants.h`](../edge/include/constants.h) section 8 and in [`ref_python/secure_link.py`](../ref_python/secure_link.py)).  The unit tests still check its code.  Its end-to-end tests run only with `CLASSICAL=1` (`make CLASSICAL=1 link`, and likewise `interop`, `threats`, `scale` and `bench-link`), which builds separate programs with the switch on ([`edge/tests/README.md`](../edge/tests/README.md)).

The guard:

| Target | What it does |
|---|---|
| `make guard` | its six test programs, the last joining two whole guards in one process (about 15 seconds, no privileges, no network) |
| `make guard-threats` | its threat suite: 31 scenarios on a guard pair, each with a stated outcome (about a minute; `THREATS_ARGS="Dropping Replaying"` picks scenarios by name) |
| `make guard-demo` | two `softguard` processes over a local TCP port: TLPs cross both ways byte for byte, and the Python reference opens the records the C guard sealed (a few seconds; the last step needs `cryptography` and `kyber-py`) |
| `make rcalc` | the guard's budgets: throughput ratio against a plain link, cell time, how much one key seals per era, what the cap means |
| `make guard-bench` | how fast the guard is: the cipher, the key exchange, the datapath, throughput and latency (about two minutes; `BENCH_ARGS=--quick` for seconds; see [guard/README.md](../guard/README.md#how-fast-it-is-make-bench)) |

The demos:

| Target | What it does |
|---|---|
| `make demo-data` | records both replay demos into `demos/edge/data` and `demos/guard/data` (under a minute, no privileges) |
| `make demo-check` | validates every recorded trace against the [trace format](../demos/README.md#recording-format) (`tools/demo_check.py`) |
| `make demos` | both of the above, then `demos/dist`: a folder to host and one self-contained page per demo ([`demos/README.md`](../demos/README.md)) |

A suite runs to completion even when an earlier one failed, and the exit status is non-zero if any failed.  Each directory's own Makefile runs its suite alone; [core/primitives/README.md](../core/primitives/README.md), [edge/tests/README.md](../edge/tests/README.md) and [guard/README.md](../guard/README.md) say what each test checks.  `make interop` and `make vectors` need a Python with `numpy`, `cryptography` and `kyber-py` (`PY=` and `PYTHON=` respectively select the interpreter).

**Key files.**  `python3 ref_python/secure_link.py --keygen DIR` writes a production key set for the edge link: one key file per end, plus the PSK's second share, to be stored apart from them (`cdslink` and the Python programs take `--key-file` and `--psk-share-file`).  `tools/guard_keygen DIR` does the same for a guard pair: `host.key`, `accelerator.key` and the second share (`softguard` takes `--key-file` and `--share-file`).  `--secret PHRASE` replaces the files in tests.

**Xcode.**  Open `cds_link.xcworkspace`.  The schemes `all`, `test`, `guard` and `proofs` run `make`, `make short-tests`, `make guard` and `make proofs` from the top directory, and Product › Clean runs `make clean`.  The project holds no sources of its own; the Makefiles are the only build description.

## Not built here

- **Hardware.**  The guard has no RTL in this repository; `guard/model` is what RTL would be checked against.

---
*The design is Ari Trachtenberg's; Claude wrote much of the code from it.  The author has reviewed the edge link, the primitives it uses and its proofs, but has not yet fully reviewed the guard, its proofs or the version-10 additions under `core/` ([README](../README.md#authorship-and-review)).*
