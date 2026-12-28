# Security

This repository is a research prototype.  Its code has been reviewed but not formally verified (the Lean proofs cover models of the protocols, not the C), and nothing in it should protect real data or real model weights.  In particular:

- **The cryptographic primitives** in [`core/primitives`](core/primitives) are partly written here.
  - The default build (`BACKEND=lib`) takes SHA-256, HMAC, ChaCha20-Poly1305, X25519, Keccak and ML-KEM-768 from the vendored libraries in `core/primitives/third_party` (Monocypher, RFC 6234, pq-crystals Kyber, XKCP), through adapters written here.  HKDF is written here, in those adapters, over the RFC 6234 HMAC.
  - Written here: the guard's AES-256-GCM and ML-KEM-1024, the Reed-Solomon code, the key derivations, and every primitive in the `BACKEND=src` build.
  - All of it is tested against the specifications, independent vectors and the other backend.  The code written here has been reviewed, but none of it is claimed to be free of side channels.
- **The code**: who wrote it and what the author has reviewed are in [Authorship and review](README.md#authorship-and-review).
- **The Lean proofs** in [`formal/`](formal) are of models of the protocols, under the assumptions stated in them; they say nothing about the C beyond what the tests check.
- **Known weaknesses** are documented: the edge link's in [`SPEC/PROTOCOL-edge.md`](SPEC/PROTOCOL-edge.md) and under [Limitations](ref_python/README.md#limitations) in `ref_python/README.md`; the guard's in [`SPEC/PROTOCOL-guard.md`](SPEC/PROTOCOL-guard.md) and [`guard/README.md`](guard/README.md).  The threat suites report each one they exercise as `GAP`.

## Reporting a weakness

Reports of weaknesses in the protocols, the proofs or the code are welcome.  Please email [ari@pacif.ai](mailto:ari@pacif.ai) rather than opening a public issue, and include enough to reproduce the problem: the commit, the command or test, and what you saw.
