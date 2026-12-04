# Security

This repository is a research prototype.  It has not been audited, and nothing in it should be used to protect real data or real model weights.  In particular:

- **The cryptographic primitives** in [`core/primitives`](core/primitives) are partly implemented here.
  - The default build (`BACKEND=lib`) takes SHA-256, HMAC, HKDF, ChaCha20-Poly1305, X25519, Keccak and ML-KEM-768 from the vendored libraries in `core/primitives/third_party` (Monocypher, RFC 6234, pq-crystals Kyber, XKCP), through adapters written here.
  - The guard's AES-256-GCM and ML-KEM-1024, the Reed-Solomon code and the key derivations are implemented here, and so is every primitive in the `BACKEND=src` build.
  - All of it is tested against the specifications, independent vectors and the other implementation.  But the code written here has had no independent review, and no claim is made that any of it is free of side channels.
- **The code** was largely written by Claude from the author's design ([`README.md`](README.md#authorship-and-review)).  The author has not yet reviewed the guard ([`guard/`](guard), protocol version 10).
- **The Lean proofs** in [`formal/`](formal) are of models of the protocols, under the assumptions stated in them; they say nothing about the C beyond what the tests check.
- **Known weaknesses** are documented: the edge link's under [Limitations](ref_python/README.md#limitations) in `ref_python/README.md` and in [`SPEC/PROTOCOL-edge.md`](SPEC/PROTOCOL-edge.md), the guard's in [`SPEC/PROTOCOL-guard.md`](SPEC/PROTOCOL-guard.md) and [`guard/README.md`](guard/README.md).  The threat suites report each one they exercise as `GAP`.

## Reporting a weakness

Reports of weaknesses in the protocols, the proofs or the code are welcome.  Please send them to [ari@pacif.ai](mailto:ari@pacif.ai) rather than opening a public issue, with enough information to reproduce them: the commit, the command or test, and what you saw.
