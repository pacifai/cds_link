# core
## What the two links share

The edge link ([../edge](../edge), protocol version 9) and the guard ([../guard](../guard), version 10) manage keys the same way: long-term identities, a root key per run, and a fresh key exchange per direction once per era (about a second), driven by that direction's receiver.  That code is here.  It is C11 with no allocation and no system calls, except that `session_file.c` reads key files.

```
core/
├── primitives/           the cryptography, the erasure code and the named key derivations (its own README)
├── include/, src/
│   ├── exchange.[ch]     the era exchange: the receiver's EK, the sender's CT, the era secret
│   ├── session.[ch]      one end's long-term secrets, from a passphrase (testing) or from the text of key files
│   ├── session_file.c    reads the key files for session.c: the only file access here
│   └── schedule.[ch]     the once-per-era steps: a fresh key pair, the reply to the peer's, what to keep and for how long
```

`EK` is an encapsulation (public) key and `CT` the ciphertext that answers it; the specifications ([PROTOCOL-edge.md](../SPEC/PROTOCOL-edge.md), [PROTOCOL-guard.md](../SPEC/PROTOCOL-guard.md)) define these and the other terms.

| Module | Edge link | Guard |
|---|---|---|
| `exchange` | modes `classical` (X25519; deprecated, and switched off in the edge link's programs) and `pq` (X25519 + ML-KEM-768), "udp-link/v9" labels | mode `pq1024` (X25519 + ML-KEM-1024), "cds-link/v10" labels |
| `session` | roles `enclave` and `external`; one run's root and `K0` | roles `host` and `accelerator`; the roots are per direction and derived by the guard's control plane |
| `schedule` | driven by [edge/src/era.c](../edge/src/era.c), which adds the carousel of key rows | driven by [guard/fw/fw.c](../guard/fw/fw.c), which sends each object in one control cell |

`schedule` deals in era secrets, not keys: turning a secret into a key takes a root and a label, and those differ between the links.  It began as the once-per-era half of `era.c` and moved here when the guard needed it; `era.c` now wraps it, with unchanged behavior.

Tests: the edge link's modes in [../edge/tests](../edge/tests) (`test_exchange`, `test_session`, `test_era`), the guard's in [../guard/tests/test_keys.c](../guard/tests/test_keys.c); both against vectors from the Python references in [../ref_python](../ref_python).
