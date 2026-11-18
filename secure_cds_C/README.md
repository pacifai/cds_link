# Secure Cross-Domain Solution - C implementation

This is a C-based implementation of the Python-based [Cross Domain Solution](https://github.com/pacifai/cds_link/tree/main/secure_cds)
linking a Weights Enclave to an External environment in an [SL5](https://sl5.org/) data center.  The ultimate goal of this port is an FPGA implementation, and it thus attempts to keep in mind the following implementation guidelines, where feasible:
- Avoid dynamic memory allocation / deallocation at runtime.  Similarly avoid recursion, function pointers, and system calls.
- Prefer fixed-sized loops.
- Prefer fixed-point arithmetic.
- Prefer bit-level operations, where possible.

## Layout

- [primitives](primitives) — the low-level algorithms (hashing, AEAD, X25519, ML-KEM-768, Reed-Solomon, the key derivations), each read against its specification and tested against the Python reference and independent vectors.
- [fixed_rate_sender](fixed_rate_sender) — the data plane: the fixed-rate, encrypted, erasure-coded sender and receiver.
- [compare_py](compare_py) — a copy of the Python reference ([`../secure_cds/src`](../secure_cds)) carrying the one wire-format change this port and the Python agreed on (version 8: a 32-byte header, a ChaCha20 generation mask, an explicit dummy symbol type).  It is the reference the C tests check against: `primitives/tests/gen_vectors.py` reads it, and `fixed_rate_sender/tests/interop.sh` runs the C link against its `pipe_tool.py`.

## Testing

`make test` at this level runs every suite in turn: the [primitives](primitives) tests, then the [fixed_rate_sender](fixed_rate_sender/tests) stream, wire, block and loopback link tests.  `make asan` runs the sanitizer builds of both.  Each directory's own Makefile runs its suite alone.  Regenerating the Python-derived vectors (`make vectors` in `primitives`) and the interop test need a Python with `numpy`, `cryptography` and `kyber-py`.

# Note
Much of this code is Claude generated from author designs.  However, it has also been manually checked by the author.
