# Security

This repository is a research prototype.  It has not been audited, and nothing in it should protect real data or real model weights.  In particular:

- The cryptographic primitives in [`core/primitives`](core/primitives) (the AEADs, X25519, ML-KEM, the hashes and key derivations) are implemented here.  They are tested against their specifications, independent vectors and the vendored libraries in `core/primitives/third_party`, but they have had no independent review, and no claim is made that they are free of side channels.
- The guard ([`guard/`](guard), protocol version 10) has not yet been reviewed by its author.
- The Lean proofs in [`formal/`](formal) are of models of the protocols, under the assumptions stated in them; they say nothing about the C beyond what the tests check.
- Known weaknesses are documented: the edge link's under [Limitations](ref_python/README.md#limitations) in `ref_python/README.md` and in [`SPEC/PROTOCOL-edge.md`](SPEC/PROTOCOL-edge.md), the guard's in [`SPEC/PROTOCOL-guard.md`](SPEC/PROTOCOL-guard.md) and [`guard/README.md`](guard/README.md).  The threat suites report each one they exercise as GAP.

## Reporting a weakness

Weaknesses in the protocols, the proofs or the code are welcome.  Please send them to [ari@pacif.ai](mailto:ari@pacif.ai) rather than opening a public issue, with enough to reproduce them: the commit, the command or test, and what you saw.
