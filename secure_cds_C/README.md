# Secure Cross-Domain Solution - C implementation

This is a C-based implementation of the Python-based [Cross Domain Solution](https://github.com/pacifai/cds_link/tree/main/secure_cds)
linking a Weights Enclave to an External environment in an [SL5](https://sl5.org/) data center.  The ultimate goal of this port is an FPGA implementation, and it thus attempts to keep in mind the following implementation guidelines, where feasible:
- Avoid dynamic memory allocation / deallocation at runtime.  Similarly avoid recursion, function pointers, and system calls.
- Prefer fixed-sized loops.
- Prefer fixed-point arithmetic.
- Prefer bit-level operations, where possible.

## Layout

- [primitives](primitives) — the low-level algorithms (hashing, AEAD, X25519, ML-KEM-768, Reed-Solomon, the key derivations), each read against its specification and tested against the Python reference and independent vectors.
- [fixed_rate_sender](fixed_rate_sender) — one end of the link as one program, `cdslink`: the fixed-rate, encrypted, erasure-coded transmit thread, the receive thread, and the engine that runs the per-direction key exchange in the data path, with lock-free mailboxes between them.
- [PROTOCOL.md](PROTOCOL.md) — the protocol both implementations follow: a persisted packet counter that orders everything, one independent key exchange per direction, key frames in fixed rows of every block, and the C peer's separation of transmit, receive and key work.
- [compare_py](compare_py) — the Python reference for the protocol, derived from the original Python implementation in [`../secure_cds/src`](../secure_cds).  It is what the C tests check against: `primitives/tests/gen_vectors.py` reads it, and `fixed_rate_sender/tests/interop.sh` runs the C peer against its `pipe_tool.py`.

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
| `make interop` | the C peer against the Python reference in [compare_py](compare_py), in both directions, in both modes |
| `python3 compare_py/secure_link.py --keygen DIR` | writes a set of production key files: one per end, plus the PSK's second share to keep apart from them (both programs take `--key-file` and `--psk-share-file`; `--secret` is for tests) |
| `make bench` | microseconds per primitive operation |
| `make vectors` | regenerates the Python-derived test vectors from [compare_py](compare_py) |

A suite runs to completion even when an earlier one failed, and the exit status is non-zero if any failed.  Each directory's own Makefile runs its suite alone; see [primitives/README.md](primitives/README.md) and [fixed_rate_sender/tests/README.md](fixed_rate_sender/tests/README.md) for what each test checks.  `make interop` and `make vectors` need a Python with `numpy`, `cryptography` and `kyber-py` (`PY=` and `PYTHON=` select the interpreter).

# Note
Much of this code is Claude generated from author designs.  However, it has also been manually checked by the author.
