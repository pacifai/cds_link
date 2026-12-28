# primitives
## Error correction, encryption and hashing primitives

A standalone C library of the low-level algorithms both links need below the packet layer.  It is written to be read against the specification each algorithm implements and against the Python references in [ref_python](../../ref_python): [secure_link.py](../../ref_python/secure_link.py) for the edge link ([PROTOCOL-edge.md](../../SPEC/PROTOCOL-edge.md)) and [guard_ref.py](../../ref_python/guard_ref.py) for the guard ([PROTOCOL-guard.md](../../SPEC/PROTOCOL-guard.md)).

Every constant, label, byte order and construction comes from those references.  The tests compare each module with values the Python produced (`tests/vectors/*.h`, written by [`tests/gen_vectors.py`](tests/gen_vectors.py) and [`tests/gen_vectors_v10.py`](tests/gen_vectors_v10.py)): rerunning the generators after a change to the Python and seeing no diff shows that the two still agree.  The tests also carry values from sources independent of both implementations ([External test vectors](#external-test-vectors)).

## Contents

- [Building and testing](#building-and-testing)
- [What is here](#what-is-here)
- [Quantum safety](#quantum-safety)
- [Conventions](#conventions)
- [Tests and benchmark](#tests-and-benchmark)
  - [Third-party implementations](#third-party-implementations)
  - [What the tests check](#what-the-tests-check)
  - [External test vectors](#external-test-vectors)
  - [Benchmark](#benchmark)

## Building and testing

The repository root's Makefile runs this suite with the others ([docs/BUILDING.md](../../docs/BUILDING.md)).  From this directory:

```
make                   # libcdscrypto.a, by default from the vendored third-party libraries (BACKEND=lib)
make test              # build and run every test: 15 programs, 154 tests; then the 8 programs whose code differs
                       # between the backends again, against src/ (74 tests); checks the generated ML-KEM-1024 files first
make crosscheck        # src/ against the third-party libraries on many inputs (also part of make test)
make longtest          # all tests above, over more inputs/seeds/messages, and single calls over 2 and 4 GiB (about three minutes)
make asan              # make test with everything, the vendored libraries included, under AddressSanitizer and UBSan
make bench             # microseconds per operation (see "Benchmark" below)
make vectors           # regenerate tests/vectors/*.h from the edge link's Python reference
make vectors-v10       # the guard's vectors (tests/gen_vectors_v10.py); ACVP=DIR adds NIST's ML-KEM-1024 ones
make generated         # rewrite src/mlkem1024.c and include/mlkem1024.h from the 768 files
```

`make vectors` needs a Python with `numpy`, `cryptography` and `kyber-py` (a pure-Python ML-KEM; the vectors were made with kyber-py 1.2.0).  Without `kyber-py` the ML-KEM vectors are skipped with a warning.  The other targets need only a C11 compiler.

**Choosing the implementation: `BACKEND`.**  By default (`BACKEND=lib`) `libcdscrypto.a` puts the vendored [third-party libraries](#third-party-implementations) behind this library's API for SHA-256, HMAC, ChaCha20, Poly1305, the AEAD, X25519, SHA-3, SHAKE, Keccak and ML-KEM-768; HKDF is written in the adapter over the vendored HMAC ([details](third_party/README.md#notes-on-the-adapters)).  `gf256`, `rs`, `kdf`, `aes256gcm` and `mlkem1024` have no vendored counterpart and come from [`src/`](src) under either backend.  `BACKEND=src`, added to any target that builds or runs the library, builds everything from the in-house code instead (`make test BACKEND=src`, `make bench BACKEND=src`, ...).

Under the default backend, `make test` runs the 8 programs whose code differs between backends (`test_sha256`, `test_hkdf`, `test_chacha20poly1305`, `test_keccak`, `test_x25519`, `test_mlkem768_api`, `test_kdf`, `test_residue`) a second time against `src/`, so every in-house module meets its vectors on every run.  Each backend builds in its own directory (`build/lib/` for the default, `build/` for `BACKEND=src`; long tests in `build/lib/long/` or `build/long/`, sanitizer builds in `build/asan/lib/` or `build/asan/`), so switching never mixes objects.  Git ignores `build/`.  Every test program and the benchmark first print which code they are linked with:

| Line printed | Meaning |
|---|---|
| `Backend: third-party libraries (third_party/; gf256, rs, kdf, aes256gcm and mlkem1024 from src/)` | the default backend |
| `Backend: in-house code (src/, BACKEND=src)` | this library's own code throughout |
| `Backend: in-house code (src/); this test always builds from src/` | `test_mlkem768`, which tests the module's internal functions and so cannot use another implementation; `test_mlkem1024` likewise, adding `, and compares with third_party/kyber` |
| `Backend: in-house code (src/) compared with third-party libraries (third_party/)` | `test_crosscheck`, which links both whatever `BACKEND` is |

`make longtest` adds `  [long test]` to the line, and `make asan` adds `; AddressSanitizer and UBSan`.

**The sanitizers.**  `make asan` reruns `make test` with every object, the vendored code included, built with AddressSanitizer and UndefinedBehaviorSanitizer.  `-fno-sanitize-recover=undefined` makes undefined behavior fail its program, as an AddressSanitizer report does.  It takes about 15 seconds, building included.

**The long test.**  `make longtest` builds the same programs with `LONG_TEST=1` (see `SHORT_OR_LONG` in [`tests/test_main.h`](tests/test_main.h)).  It takes about three minutes per backend and is meant for releases and changes to a primitive, not every build.  It adds:

| Program | `make test` | `make longtest` |
|---|---|---|
| `test_sha256` | NIST SHA-2 Additional Examples #1–#10 | also #11–#13: 512 MiB, 1 GiB and 1.5 GiB messages, streamed (`test_nist_long_messages`); and one call over 2^32 + 3 bytes (`test_one_call_over_4_gib`) |
| `test_hkdf` | RFC 4231, RFC 5869 and Wycheproof vectors | also HMAC over 2^32 + 3 bytes in one call, and HKDF with a 2 GiB salt and info (`test_inputs_over_2_gib`) |
| `test_chacha20poly1305` | tampering: every 13th ciphertext byte, the top bit of each tag byte | every bit of the ciphertext and of the tag |
| `test_aes256gcm` | tampering: every 13th ciphertext byte, the top bit of each tag byte | every bit of the ciphertext and of the tag |
| `test_mlkem768` | Barrett reduction on [0, 2^20); 16 sampler seeds; 8 round-trip seeds | every 32-bit input; 2,000 sampler seeds; 20,000 round-trip seeds |
| `test_mlkem1024` | 40 seeds against the vendored reference; 8 round-trip seeds | 20,000 of each |
| `test_crosscheck` | lengths up to 300 bytes; 4 Poly1305 keys; 16 X25519, 12 ML-KEM seeds; 4 permutations | lengths up to 4,096 bytes; 16 keys; 30,000 X25519, 20,000 ML-KEM seeds; 10,000 permutations |

The inputs over 2 GiB are zeros from `calloc`, which most systems map lazily.  A part whose memory cannot be allocated is skipped with a note, and the two calls over 2^32 + 3 bytes are left out where `size_t` has 32 bits.  The other programs are already exhaustive (`test_gf256`, the k-subsets of `test_rs`) or check fixed published vectors, so they run unchanged.  The RFC 7748 one-million-iteration X25519 vector is left out: at about 300 µs per scalar multiplication it alone would take five minutes.

**Shared with the other suites.**  The edge link's and the guard's tests reuse this directory's `CHECK` macros ([`tests/check.h`](tests/check.h)), its harness ([`tests/test_main.h`](tests/test_main.h)), the run's seed ([`tests/test_seed.h`](tests/test_seed.h)) and its vectors.

**Random inputs.**  The inputs that `fill_pattern` makes differ from run to run.  A run has one seed: `TEST_SEED` from the environment, else a fresh one.  A program prints `seed: TEST_SEED=n` after a test that failed and at its end; `TEST_SEED=n make test` repeats that run's inputs.  A test that compares with recorded answers (the Python reference's vectors) starts with `FIXED_INPUTS()` and keeps the fixed pattern.

**Programs with their own rules.**  `test_mlkem768` includes [`src/mlkem768.c`](src/mlkem768.c) to test the module's internal arithmetic directly, and `test_mlkem1024` includes the generated `src/mlkem1024.c` the same way; these two and `test_crosscheck` have their own Makefile rules.  `test_mlkem768_api` tests ML-KEM-768 through the archive instead, so under the default backend it covers the vendored reference and the FIPS 203 input checks the adapter adds to it.

## What is here

```
primitives/
├── README.md            this file
├── Makefile             the library, the tests, the long tests, the benchmark, the vectors
├── include/             one header per module (table below), plus bytes.h, the shared helpers
├── src/                 one source per module
├── tests/
│   ├── test_*.c         one test program per module, plus test_bytes.c, test_mlkem768_api.c, test_crosscheck.c
│   │                    and test_residue.c
│   ├── test_main.h, check.h, test_seed.h   the test harness, its CHECK macros and the run's seed, shared with
│   │                    ../../edge and ../../guard
│   ├── bench.c          microseconds per operation (`make bench`)
│   ├── gen_vectors.py   writes vectors/ from the edge link's Python reference (`make vectors`)
│   ├── gen_vectors_v10.py   writes the version-10 vectors: AES-GCM from OpenSSL, ML-KEM-1024 from kyber-py
│   │                    and NIST, and the guard's from ../../ref_python/guard_ref.py (`make vectors-v10`)
│   └── vectors/         expected values: *_vectors.h from the Python, mlkem*_acvp.h from NIST
├── gen_mlkem1024.py     writes src/mlkem1024.c and include/mlkem1024.h from the 768 files (`make generated`)
└── third_party/         vendored libraries and the adapters that put them behind this API;
                         see third_party/README.md
```

`make` writes `libcdscrypto.a` here, a copy of the selected backend's archive, and its objects and test programs under `build/` ([Building and testing](#building-and-testing)).

| Module | Implements | Specification | Role in the protocol |
|---|---|---|---|
| `gf256` | Arithmetic in GF(2^8), polynomial 0x11D | `secure_link.py` `_init_gf`, `_gf_mul`, `gf_inv` | base field for the Reed-Solomon code |
| `rs` | Systematic generalized Reed-Solomon (Cauchy) **erasure** code | `secure_link.py` `RSCode` | any k of k + r packets rebuild a block |
| `sha256` | SHA-256 | FIPS 180-4 | the only hash the protocol uses |
| `hmac_sha256` | HMAC | RFC 2104 | inside HKDF |
| `hkdf_sha256` | HKDF-Extract and one block of Expand | RFC 5869 | used in every key derivation |
| `chacha20` | ChaCha20 stream cipher | RFC 8439 §2.1-2.4 | inside the AEAD |
| `poly1305` | Poly1305 one-time authenticator | RFC 8439 §2.5 | inside the AEAD |
| `chacha20poly1305` | AEAD: seal and open | RFC 8439 §2.8 | protects every packet |
| `keccak` | Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256 | FIPS 202 | inside ML-KEM |
| `x25519` | Curve25519 key agreement | RFC 7748 | identity keys and the per-era exchange |
| `mlkem768` | ML-KEM-768 key encapsulation | FIPS 203 | the quantum-safe half of the edge link's per-era exchange |
| `mlkem1024` | ML-KEM-1024 key encapsulation | FIPS 203 | the same for the guard (protocol version 10).  **Generated** from `mlkem768` by [`gen_mlkem1024.py`](gen_mlkem1024.py): the two differ in three parameters (k, d_u, d_v), so the reviewed source stays the only one edited, and `make test` fails if the generated files drift from it |
| `aes256gcm` | AES-256 and GCM: seal and open | FIPS 197, NIST SP 800-38D | protects every cell of the guard, and its sealed records.  A readable reference (S-box table, bit-by-bit GHASH), not constant time and not fast: what the guard's hardware is checked against |
| `kdf` | The protocols' named derivations, nonce, passphrase identities (the guard's are the `kdf10_` functions, under "cds-link/v10" labels, against [`ref_python/guard_ref.py`](../../ref_python/guard_ref.py)) | [`ref_python/secure_link.py`](../../ref_python/secure_link.py): `psk_from_shares`, `derive_root`, `packet_key`, `era_secret`, `pq_static_secret`, `_nonce`, `derive_psk`, `derive_identity` | the PSK from its two shares, the pq static secret with the pair secret, run root, `K0` and era keys, era secrets in both modes |

Each module is one `include/x.h` and one `src/x.c`; [`include/bytes.h`](include/bytes.h) holds the byte-order, rotation and constant-time helpers they share.

## Quantum safety

**The hash stays SHA-256.**  It keeps 128 bits of preimage security against a quantum adversary (Grover's algorithm halves the exponent), which is the level the rest of the design targets, so the quantum-safe variant does not change the hash.  As the [Overview slides](../../docs/Overview.pptx) note, only the two elliptic-curve components are quantum-vulnerable; AEAD, the pre-shared key, key derivation and FEC already resist quantum attack.

**Quantum safety comes from ML-KEM-768 in the key exchange**, which `mlkem768` implements from FIPS 203 (the final standard: `G(d || k)` in key generation and `SampleNTT(rho || j || i)` for the matrix, both of which differ from the drafts).  Keccak is here because ML-KEM uses SHA3-256, SHA3-512, SHAKE128 and SHAKE256 internally.  The guard's ML-KEM-1024 is generated from the same source (`mlkem1024` in the table above).

**The implementation.**  The module exposes the standard's deterministic "internal" forms, `KeyGen_internal(d, z)` and `Encaps_internal(ek, m)`: they make the tests reproducible, and the passphrase test mode derives each end's static ML-KEM identity key from seeds (`kdf_demo_mlkem_identity`).  The lattice arithmetic is plain 16-bit coefficients modulo 3329 with a Barrett reduction, and the public matrix is sampled one polynomial at a time rather than held whole.

## Conventions

The code follows the repository's guidelines for code headed to hardware ([docs/BUILDING.md](../../docs/BUILDING.md)) plus rules specific to cryptography:

- **Read against the spec.**  Every function's comment names the section it implements (`RFC 8439 §2.3`, `FIPS 180-4 §6.2.2`, `RSCode.decode`), and the code is laid out in the spec's order with the spec's names.
- **Fixed bounds, no allocation, no recursion, no function pointers.**  Every loop runs over a compile-time maximum (`RS_K_MAX`, 64 SHA-256 rounds, 24 Keccak rounds, 255 ladder steps, 256 lattice coefficients) or over the bytes of one buffer.  The one loop FIPS 203 leaves open-ended, the rejection sampling of ML-KEM's public matrix, is capped at 5 SHAKE128 blocks per polynomial (failing with probability about 2^-261, reported as an error).  The Reed-Solomon decoder's scratch matrix is 2 KB on the stack; ML-KEM-768's decapsulation, its deepest call chain (the re-encryption inside it), uses about 8 KB at `-O2`, ML-KEM-1024's about 9 KB.
- **No secret-dependent branches or memory indices** in ChaCha20, Poly1305, X25519, ML-KEM (Barrett reduction and compression by multiply-and-shift, implicit rejection by a mask computed arithmetically, `ct_equal_mask`), the tag comparison (`ct_equal`), or the Reed-Solomon code's work on plaintext symbols (`gf_mul_add_row`: eight masked XORs per byte, no table indexed by the data).  The table-based `gf_mul` is used only on public values (the code's coefficients and the decoder's matrix).  Swaps and selections are done by mask.  A comment marks each place where a careless version would branch.
- **Tables are ROMs.**  SHA-256's `K`, Keccak's round constants and rotation offsets, and ML-KEM's 128 roots of unity (`17^BitRev7(i) mod 3329`) are `static const` with their generating rule in a comment.  The GF(2^8) log/exp tables are built once by `gf256_init()` with the same eight-line loop as the Python, and a test checks them against Python's version.  `gf_mul_bitwise` is the table-free form a hardware multiplier would take.
- **Randomness is the caller's.**  No function here draws random bytes; key generation takes a seed.  That is what makes every test repeatable from its seed.
- **Secrets are zeroed** (`secure_zero`) in [`src/`](src) before a buffer that held them goes out of scope, including the field-arithmetic temporaries of X25519 and the per-round temporaries of Keccak.  Scalar locals, such as SHA-256's eight working variables and the `temp` of AES key expansion, are not wiped: C cannot reliably reach a value the compiler keeps in a register.  Under the default backend the vendored code keeps its authors' practice: Monocypher wipes its own temporaries, while the RFC 6234, pq-crystals and XKCP code leave theirs on the stack; the adapters ([libprims.c](third_party/libprims.c), [shims.c](third_party/shims.c)) wipe every copy of secret state they make.
- **Refusals leave nothing usable.**  `hkdf_sha256` zeroes its output and returns false for a length it cannot serve, so a caller never uses whatever was in the buffer as a key.  The AEADs refuse lengths beyond their standards' limits, far above any protocol message: `chacha20poly1305_seal` a message longer than RFC 8439 allows (2^38 − 64 bytes), `aes256gcm_seal` one longer than SP 800-38D allows (2^36 − 32 bytes) or associated data of 2^61 bytes or more, each with an all-zero ciphertext and tag; `open` then fails as for a wrong tag.  The passphrase identities refuse a role label longer than `KDF_ROLE_BYTES_MAX` (32 bytes), with the keys zeroed, rather than cut it short.

## Tests and benchmark

### Third-party implementations

`test_crosscheck` links the vendored libraries of [third_party](third_party) and [`src/`](src) into one program and compares the two on every message length across several blocks, with streaming in odd pieces, and on many keys and seeds.  [third_party/README.md](third_party/README.md) covers the libraries themselves, the adapters, and `check-shared`, the check in `make test` for a scratch variable that two threads would share ([details](third_party/README.md#a-shared-variable-in-the-rfcs-sha-code)).

### What the tests check

Each test is tagged with the source of its expected values:

- **[Py]**: vectors produced by the Python references (`secure_link.py`, and `guard_ref.py` for version 10) or by Python libraries (OpenSSL through `cryptography`, kyber-py), via [`tests/gen_vectors.py`](tests/gen_vectors.py) and [`tests/gen_vectors_v10.py`](tests/gen_vectors_v10.py), stored in `tests/vectors/*.h`.
- **[Ext]**: values published by a source independent of both implementations (RFCs, NIST, Wycheproof, Backblaze, XKCP, OpenSSL); see [External test vectors](#external-test-vectors).
- **[Prop]**: a mathematical property or self-consistency check; no stored expected value.
- **[Lib]**: agreement with the vendored third-party implementations in [`third_party/`](third_party), computed at test time.

#### `test_bytes`: the shared helpers (5 tests)
- `test_load_store_round_trips`: the little- and big-endian loads read the stated order and the stores reproduce the bytes. [Prop]
- `test_store_then_load_identity`: 200 values survive a store and load in every width and order. [Prop]
- `test_rotations`: `rotl32` and `rotl64`, including rotation by 0 and by width − 1. [Prop]
- `test_ct_equal`: equal buffers, a difference in the first or last byte, and the empty case. [Prop]
- `test_secure_zero`: clears every byte asked for and nothing beyond. [Prop]

#### `test_gf256`: GF(256) field arithmetic (9 tests)
- `test_tables_match_python`: exp/log tables equal the Python's byte for byte. [Py]
- `test_two_is_primitive`: the powers of 2 return to 1 only at 255. [Prop]
- `test_log_and_exp_are_inverses`: `exp[log[a]] == a`, and the reverse. [Prop]
- `test_table_multiply_matches_bitwise`: table `gf_mul` equals `gf_mul_bitwise` for all 65,536 pairs. [Prop]
- `test_zero_and_one`: 0 and 1 behave as additive and multiplicative identities. [Prop]
- `test_inverse`: `a * inv(a) = 1` for every non-zero `a`, and matches Python's `gf_inv`. [Prop] [Py]
- `test_tables_match_backblaze`: the tables equal the published Backblaze, Thonky, and Lin & Costello tables. [Ext]
- `test_multiplication_known_answers`: products published by Backblaze and Wikiversity. [Ext]
- `test_inverse_known_answers`: inverses read by hand from the published tables (`EXP[255 − LOG[a]]`). [Ext]

#### `test_rs`: generalized Reed-Solomon (Cauchy) erasure code (20 tests)

The erasure code is a Reed-Solomon code over GF(256): the length-256 extended RS code of dimension k, punctured to the points 0, …, m − 1 (sources at 0, …, k − 1, repairs at k, …, m − 1), with the repairs scaled by a constant μ, which makes it strictly a generalized RS code.  It is computed in Cauchy form, G = [I_k | Cᵀ] with C[i][j] = 1 / ((k + i) XOR j).  Parameters are (m, k), or (m, k, d) with d = m − k + 1 (MDS): any k symbols rebuild the block.  The forward preset is (22, 16, 7) and the backward preset is (12, 8, 5).

- `test_init_rejects_bad_parameters`: `rs_init` rejects every (m, k) that Python's `RSCode.__init__` rejects, plus this library's own limits. [Py]
- `test_matrix_matches_definition_and_python`: the Cauchy matrix C[i][j] = 1 / ((k + i) XOR j) equals both the formula and the Python's matrix, for both presets. [Prop] [Py]
- `test_hardcoded_matrices_are_consistent`: the hand-typed H and G matrices have no typos (checked with the table-free multiplier only). [Prop]
- `test_matrix_matches_hardcoded`: `rs_init` reproduces the hand-typed C for (6, 4), (12, 8), and (22, 16). [Ext]
- `test_generator_rows_from_unit_sources`: encoding a unit source gives the matching row of G. [Prop]
- `test_parity_check_annihilates_codewords`: H·c = 0 for codewords from the library, the Python, and the hand-derived (6, 4) codeword. [Prop] [Py]
- `test_parity_check_detects_single_errors`: a single-byte error gives the matching column of H, so the check above is not vacuous. [Prop]
- `test_encode_matches_python_22_16`: repair symbols equal Python's `RSCode.encode` for (22, 16). [Py]
- `test_encode_matches_python_12_8`: the same for (12, 8). [Py]
- `test_encode_follows_cauchy_definition`: repair i = XOR over j of C[i][j]·source[j]. [Prop]
- `test_encode_is_linear`: encode(a XOR b) = encode(a) XOR encode(b). [Prop]
- `test_encode_add_equals_encode`: k calls of `rs_encode_add`, in either order, equal `rs_encode`; a zero source adds nothing (the sender spreads encoding over the k source ticks this way). [Prop]
- `test_hardcoded_codeword_6_4_encodes`: encoding the hand-derived (6, 4) sources gives the hand-derived repairs. [Ext]
- `test_every_k_subset_decodes_12_8`: every 8-of-12 subset (495) rebuilds the (12, 8, 5) block. [Prop]
- `test_every_k_subset_decodes_22_16`: every 16-of-22 subset (74,613) rebuilds the (22, 16, 7) block. [Prop]
- `test_decode_with_more_than_k_present`: decoding works with more than k symbols, including no losses. [Prop]
- `test_fewer_than_k_symbols_refused`: with k − 1 symbols, decode refuses and leaves the output untouched. [Prop]
- `test_decode_in_place`: decoding works when output buffers alias input symbols. [Prop]
- `test_hardcoded_codeword_6_4_decodes`: the hand-derived codeword decodes from all 15 four-of-six subsets, and every three-of-six subset is refused. [Ext]
- `test_degenerate_codes`: the edge cases k = 1 and r = 0 work. [Prop]

**Hard-coded matrices in `test_rs`.** For a code with k source and r repair symbols, C is the r×k Cauchy block with C[i][j] = 1 / ((k + i) XOR j). The parity-check matrix is H = [C | I_r] and the generator matrix is G = [I_k | Cᵀ]. H for the (6, 4), (12, 8), and (22, 16) codes and G for (6, 4) are typed in by hand. Each entry is a lookup `EXP[255 − LOG[x]]` in the published GF(256) table, so it can be rechecked without this library.

#### `test_sha256`: SHA-256 (8 tests; 10 under `make longtest`)
- `test_empty`: the empty message. [Ext]
- `test_abc`: FIPS 180-4 "abc" (one block). [Ext]
- `test_two_blocks`: FIPS 180-4 56-byte message (the length field spills into a second block). [Ext]
- `test_three_blocks`: 112-byte message (two blocks plus a padding block). [Ext]
- `test_million_a_streamed`: one million 'a', fed in odd-sized pieces. [Ext]
- `test_nist_additional_examples`: NIST SHA-2 Additional Examples #1–#10. [Ext]
- `test_nist_long_messages` (`make longtest` only): NIST SHA-2 Additional Examples #11–#13, 512 MiB to 1.5 GiB. [Ext]
- `test_one_call_over_4_gib` (`make longtest` only): one `sha256` call over 2^32 + 3 zero bytes, a length 32 bits cannot hold, against Python's `hashlib`. [Ext]
- `test_streaming_matches_one_shot`: splitting the input at any point gives the same digest. [Prop]
- `test_padding_boundaries`: lengths 55, 56, 63, 64, and 65 agree between one-shot and streamed. [Prop]

#### `test_hkdf`: HMAC-SHA256 and HKDF-SHA256 (12 tests; 13 under `make longtest`)
- `test_hmac_case_1` … `test_hmac_case_7`: RFC 4231 cases 1–7 (7 tests). Case 5 is truncated to 128 bits; cases 6–7 use a key longer than the block. [Ext]
- `test_hkdf_case_1` … `test_hkdf_case_3`: RFC 5869 cases 1–3 (3 tests). Case 3 has empty salt and info. [Ext]
- `test_hkdf_wycheproof`: Wycheproof cases covering every combination of empty and non-empty salt and info. [Ext]
- `test_hkdf_refuses_long_output`: requests longer than one block (or empty) return false and zero the requested bytes. [Prop]
- `test_inputs_over_2_gib` (`make longtest` only): HMAC over 2^32 + 3 zero bytes in one call, and HKDF with a salt and an info of 2^31 zero bytes, against Python's `hashlib` and `hmac`. [Ext]

#### `test_chacha20poly1305`: ChaCha20, Poly1305, and the AEAD (14 tests)
- `test_chacha20_block_vector`: RFC 8439 §2.3.2 block function. [Ext]
- `test_chacha20_encrypt_vector`: RFC 8439 §2.4.2 encryption. [Ext]
- `test_chacha20_block_appendix_a1`: RFC 8439 A.1 vectors 1–5. [Ext]
- `test_chacha20_encrypt_appendix_a2`: RFC 8439 A.2 vectors 1–3. [Ext]
- `test_poly1305_vector`: RFC 8439 §2.5.2 tag. [Ext]
- `test_poly1305_key_generation_vector`: RFC 8439 §2.6.2 one-time key. [Ext]
- `test_poly1305_wraparound`: the final reduction past 2¹³⁰ − 5 (hand-computed tag = 3). [Prop]
- `test_poly1305_appendix_a3`: RFC 8439 A.3 vectors 1–11, including the arithmetic edge cases. [Ext]
- `test_poly1305_keygen_appendix_a4`: RFC 8439 A.4 vectors 1–3. [Ext]
- `test_aead_seal_vector`: RFC 8439 §2.8.2 seal. [Ext]
- `test_aead_decrypt_appendix_a5`: RFC 8439 A.5 opens, and re-sealing gives the same ciphertext and tag. [Ext]
- `test_aead_rejects_tampering`: any change to the ciphertext, tag, AAD, nonce, or key is rejected, and every rejection zeroes a separate output buffer; opened in place, a rejected message keeps its ciphertext; a length over P_MAX is refused before anything is read. [Prop]
- `test_aead_edge_cases`: empty plaintext, empty AAD, and in-place operation. [Prop]
- `test_python_sealed_packet`: a packet sealed by the Python reference opens here and re-seals identically. [Py]

#### `test_keccak`: SHA-3 and SHAKE (9 tests)
- `test_sha3_256`: SHA3-256 of "" and "abc". [Ext]
- `test_sha3_512`: SHA3-512 of "" and "abc". [Ext]
- `test_sha3_256_million_a`: one million 'a' (absorbing many blocks). [Ext]
- `test_sha3_1600_bit_message`: NIST 200-byte message for SHA3-256 and SHA3-512. [Ext]
- `test_shake_empty`: SHAKE128 and SHAKE256 of "". [Ext]
- `test_shake_1600_bit_message`: NIST 200-byte message for SHAKE128 and SHAKE256, squeezed all at once and in pieces. [Ext]
- `test_shake_squeeze_in_pieces`: piecewise squeezing equals one-shot squeezing across a rate boundary. [Prop]
- `test_permutation_of_zero_state`: Keccak-f[1600] on the zero state gives the published lanes. [Ext]
- `test_permutation_of_zero_state_all_lanes`: all 25 lanes match XKCP's intermediate values. [Ext]

#### `test_x25519`: X25519 key agreement (8 tests)
- `test_rfc7748_vector_1`: RFC 7748 §5.2 first vector. [Ext]
- `test_rfc7748_vector_2`: RFC 7748 §5.2 second vector (the top bit of u must be masked). [Ext]
- `test_rfc7748_iterated`: RFC 7748 iterated ladder after 1 and 1,000 iterations. [Ext]
- `test_rfc7748_diffie_hellman`: RFC 7748 §6.1 Alice and Bob keys and shared secret. [Ext]
- `test_wycheproof_normal_and_twist`: Wycheproof tcId 1–3 (normal case and public keys on the twist). [Ext]
- `test_wycheproof_low_order_points`: Wycheproof tcId 32, 33, and 63 give an all-zero secret (the caller must check for this). [Ext]
- `test_clamping`: scalar bits 0–2 and 255 are ignored, and bit 254 is forced on. [Prop]
- `test_agreement`: two fresh key pairs agree on a shared secret. [Prop]

#### `test_mlkem768`: ML-KEM-768 key encapsulation (19 tests)
- `test_zeta_table_rule`: all 128 roots of unity equal `17^BitRev7(i) mod q`, the `gamma_i = 17^(2 BitRev7(i) + 1)` identity the multiplier relies on, `17^128 = −1`, and `128 · 3303 = 1`. [Prop]
- `test_barrett_reduce`: the reduction equals `x mod q` over the first 2^20 values, near every multiple of q up to 2^32, and at 2^32 − 1; add, subtract and multiply on a grid. [Prop]
- `test_compress_decompress`: for d = 1, 4, 10, `Compress_d` equals its integer definition for every x; the FIPS 203 §4.2.1 bound `|Decompress(Compress(x)) − x| ≤ round(q / 2^(d+1))` holds; `Compress(Decompress(y)) = y`. [Prop]
- `test_byte_encode_decode`: `ByteEncode_d` and `ByteDecode_d` are inverses for d = 1, 4, 10, 12; a hand-worked encoding; the modulo-q reduction of 12-bit values. [Prop]
- `test_ntt_inverse_roundtrip`: `NTT⁻¹(NTT(f)) = f`. [Prop]
- `test_multiply_ntts_is_schoolbook`: `NTT⁻¹(NTT(f) ∘ NTT(g))` equals the schoolbook product in `Z_q[X] / (X^256 + 1)`. [Prop]
- `test_sample_poly_cbd`: the bit-trick sampler equals Algorithm 8 written out bit by bit over the same SHAKE256 output; coefficient range and distribution. [Prop]
- `test_sample_ntt_bound`: the block-wise rejection sampler equals Algorithm 7 over an unbounded stream for 16 seeds and all 9 matrix entries; the cap is 5 blocks. [Prop]
- `test_keygen_acvp`: `KeyGen_internal(d, z)` gives NIST's ek and dk, 3 cases. [Ext]
- `test_encaps_acvp`: `Encaps_internal(ek, m)` gives NIST's ciphertext and secret, 3 cases. [Ext]
- `test_decaps_acvp`: `Decaps_internal` gives NIST's secret for two valid ciphertexts and one modified ciphertext (implicit rejection). [Ext]
- `test_key_checks_acvp`: NIST's out-of-range ek ("noisy linear system values too large") and modified-hash dk are refused. [Ext]
- `test_keygen_matches_python`: `ML_KEM_768._keygen_internal(d, z)`. [Py]
- `test_encaps_decaps_match_python`: `_encaps_internal(ek, m)`, `decaps`, and `decaps` of a damaged ciphertext. [Py]
- `test_roundtrip_seeds`: both sides agree on a non-zero secret for 8 seeds; different messages give different ciphertexts. [Prop]
- `test_implicit_rejection`: a ciphertext with one bit flipped decapsulates to `SHAKE256(z || c')`, computed independently, not to the honest secret. [Prop]
- `test_encaps_rejects_unreduced_ek`: a coefficient of 3329 or 4095 in ek is refused and the outputs zeroed; 3328 is accepted. [Prop]
- `test_decaps_rejects_bad_hash`: a damaged ek or hash inside dk is refused; a damaged z is accepted but changes only the rejection secret. [Prop]
- `test_dk_layout`: `dk = dk_PKE || ek || H(ek) || z` and `ek` ends with `rho = G(d || 3)[0..32)`. [Prop]

#### `test_mlkem768_api`: ML-KEM-768 through the archive, under either backend (5 tests)
- `test_acvp`: NIST's key generation, encapsulation and decapsulation cases, the modified ciphertext included. [Ext]
- `test_key_checks_acvp`: NIST's out-of-range ek and modified-hash dk are refused, with the outputs zeroed. [Ext]
- `test_matches_python`: kyber-py's key pair, encapsulation, and decapsulation of a good and a damaged ciphertext. [Py]
- `test_encaps_rejects_unreduced_ek`: a first or last ek coefficient of 3329 or 4095 is refused with the outputs zeroed; 3328 is accepted (FIPS 203 §7.2). [Prop]
- `test_decaps_rejects_bad_hash`: a dk whose stored ek or hash has its first or last byte damaged is refused with the secret zeroed; a damaged z is accepted (§7.3). [Prop]

#### `test_kdf`: the protocols' key derivations (16 tests)
- `test_psk_from_shares`: `psk_from_shares` (HKDF over the two shares); each share and their order matter. [Py]
- `test_pq_static_secret`: `pq_static_secret` (HKDF over the X25519 static secret and the pair secret) equals the Python's and `openssl`'s; each input matters. [Py] [Ext]
- `test_root`: `derive_root` (HKDF with the run id as salt over `psk || static_ss`). [Py]
- `test_packet_key`: `packet_key`, for an era secret and for `K0` (the all-zero salt). [Py]
- `test_era_secret`: `era_secret` in both modes (SHA-256 over the label, the three X25519 terms `ee`, `es`, `se` and, in pq mode, the three ML-KEM secrets `kem_ee`, `kem_es`, `kem_se`). [Py]
- `test_nonce`: `_nonce`: four zero bytes then the counter big-endian. [Py]
- `test_passphrase_derivations`: `derive_psk`, `derive_identity` (with the ML-KEM identity and the pair secret of pq mode), and the shared static secret. [Py]
- `test_hkdf_derivations_openssl`: the HKDF-based derivations on fixed inputs, checked against `openssl`. [Ext]
- `test_era_secret_openssl`: the era secret in both modes on fixed inputs, checked against `openssl`. [Ext]
- `test_distinct_inputs_distinct_keys`: different inputs give different keys. [Prop]
- `test_identity_label_length`: in both versions a 32-byte role label is used whole (the X25519 keys checked against `openssl`), and a 33-byte one is refused with every key zeroed. [Ext] [Prop]
- `test_v10_run_keys`: the guard's PSK from its shares, static secret, both directions' roots, `K0` and an era key with their nonce salts; the same shares give the edge link another PSK. [Py]
- `test_v10_era_secret_seal_key_nonce`: the version-10 era secret (another label, another secret), the seal key of a run, the nonce: salt, then the counter. [Py]
- `test_v10_passphrase_derivations`: every long-term secret of both guards from a phrase, the ML-KEM-1024 identities by their SHA-256; the edge link gets other keys from the same phrase. [Py]
- `test_v10_derivations_openssl`: every keyed version-10 derivation on fixed inputs (PSK, static secret, both roots, a cell key and `K0` with their salts, the era secret, the seal key and salt), checked against OpenSSL 3.6. [Ext]
- `test_v10_passphrase_openssl`: both guards' long-term secrets from the phrase "test", checked against OpenSSL 3.6. This covers the HKDFs, the X25519 public keys and shared secret, the static secret built on it, and the ML-KEM-1024 keys from OpenSSL's own key generation on the same seed (`z` and the SHA-256 of `ek`). [Ext]

#### `test_aes256gcm`: AES-256-GCM (6 tests)
- `test_block_fips197`: the FIPS 197 Appendix C.3 block, which is also OpenSSL's; in place. [Ext]
- `test_gcm_specification_cases`: the GCM specification's test cases 13 and 14 (a 256-bit zero key; empty and one-block messages). [Ext]
- `test_gcm_matches_openssl`: seal and open against OpenSSL's AES-GCM (through `cryptography`) for ten cases: empty, partial-block, whole-block and cell-sized (4,080-byte) messages, with and without associated data; also in place. [Py]
- `test_gcm_rejects_tampering`: single-bit changes to the ciphertext, the tag, the associated data and the nonce, a shorter AAD and a truncated message are refused, and the output is zeroed. [Prop]
- `test_gcm_key_and_nonce_separate`: other keys and other nonces give unrelated output; the same inputs, the same. [Prop]
- `test_gcm_refuses_overlong_aad`: associated data longer than 2^61 − 1 bytes is refused before it is read: seal gives an all-zero ciphertext and tag, open fails with the output zeroed. [Prop]

#### `test_mlkem1024`: ML-KEM-1024 key encapsulation (12 tests)
- `test_parameters`, `test_compress_decompress`, `test_byte_encode_decode`: what the three changed parameters touch: k = 4, d_u = 11, d_v = 5 and the sizes that follow; compression value by value for d = 1, 5 and 11 (the 768 source argued its multiply-and-shift for d ≤ 10); byte encoding for d = 5, 11 and 12. [Prop]
- `test_keygen_acvp`, `test_encaps_acvp`, `test_decaps_acvp`, `test_key_checks_acvp`: NIST ACVP's ML-KEM-1024 groups: 25 key generations, the encapsulations, decapsulations of valid and modified ciphertexts, and the key checks. [Ext]
- `test_matches_python`, `test_matches_python_digests`: kyber-py's seeded internal forms, and two dozen more seeds by digest. [Py]
- `test_matches_reference`: the vendored pq-crystals reference built for Kyber-1024: key pair, ciphertext and both secrets byte for byte. [Lib]
- `test_roundtrip_seeds`, `test_dk_layout`: as for ML-KEM-768. [Prop]

#### `test_residue`: no secret left on the stack (2 tests)
- `test_decaps_leaves_nothing`: after an ML-KEM-768 decapsulation, the 32 kB of stack below the caller hold neither the shared secret nor the decrypted message m′.  The vendored Kyber does not wipe its frames, so under the default backend this checks the scrub in [`third_party/libprims.c`](third_party/libprims.c); without it the test fails.  Skipped under the sanitizers, which move frames. [Prop]
- `test_hkdf_leaves_nothing`: after an HKDF, no HMAC key XOR ipad is left on the stack. [Prop]

#### `test_crosscheck`: this library against the third-party implementations (9 tests)
- `test_sha256_agrees`: one-shot and streamed SHA-256 for every length up to 300 bytes. [Lib]
- `test_hmac_agrees`: HMAC-SHA256 for key lengths across the block size and data lengths across blocks, one-shot and streamed. [Lib]
- `test_hkdf_agrees`: HKDF-SHA256 for every output length up to 32, with and without salt and info, and with a salt longer than the block. [Lib]
- `test_chacha20_agrees`: keystream blocks and XOR for several counters and lengths. [Lib]
- `test_poly1305_agrees`: one-shot and streamed tags for every length up to 300 bytes and several keys, including an unclamped one. [Lib]
- `test_aead_agrees`: equal ciphertext and tag, each side opens the other's output, both reject the same tampering. [Lib]
- `test_x25519_agrees`: shared secrets and public keys for many scalars and points, including high-bit inputs. [Lib]
- `test_keccak_agrees`: the permutation on random states, SHA3-256/512 for every length, SHAKE128/256 streamed and squeezed in pieces. [Lib]
- `test_mlkem768_agrees`: identical keys, ciphertexts and secrets for many seeds; each side decapsulates the other's ciphertext; implicit rejection agrees. [Lib]

### External test vectors

Hard-coded values that come from neither this library nor the Python reference:

| Test | Source |
|---|---|
| `test_gf256`, `test_rs` | GF(256) log/exp tables and products from Backblaze JavaReedSolomon, [`Galois.java`](https://github.com/Backblaze/JavaReedSolomon/blob/master/src/main/java/com/backblaze/erasure/Galois.java) and [`GaloisTest.java`](https://github.com/Backblaze/JavaReedSolomon/blob/master/src/test/java/com/backblaze/erasure/GaloisTest.java); the same field as [Thonky's QR table](https://www.thonky.com/qr-code-tutorial/log-antilog-table) (agrees entry for entry) and Lin & Costello, *Error Control Coding*, Appendix A |
| `test_gf256` | worked products from [Wikiversity, Reed-Solomon codes for coders](https://en.wikiversity.org/wiki/Reed%E2%80%93Solomon_codes_for_coders) |
| `test_sha256` | [NIST example values](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values) and [SHA-2 Additional Algorithm Examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA2_Additional.pdf); under `make longtest`, Python's `hashlib` for the call over 4 GiB |
| `test_hkdf` | [RFC 4231 §4](https://www.rfc-editor.org/rfc/rfc4231#section-4); [RFC 5869 Appendix A](https://www.rfc-editor.org/rfc/rfc5869#appendix-A); [Wycheproof `hkdf_sha256_test.json`](https://github.com/C2SP/wycheproof/blob/master/testvectors_v1/hkdf_sha256_test.json); under `make longtest`, Python's `hashlib` and `hmac` for the inputs over 2 GiB |
| `test_chacha20poly1305` | [RFC 8439 §2 and Appendix A](https://www.rfc-editor.org/rfc/rfc8439#appendix-A) |
| `test_keccak` | [NIST SHA-3 example files](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values); [XKCP `KeccakF-1600-IntermediateValues.txt`](https://github.com/XKCP/XKCP/blob/master/tests/TestVectors/KeccakF-1600-IntermediateValues.txt) |
| `test_x25519` | [RFC 7748 §5.2 and §6.1](https://www.rfc-editor.org/rfc/rfc7748#section-5.2); [Wycheproof `x25519_test.json`](https://github.com/C2SP/wycheproof/blob/master/testvectors_v1/x25519_test.json) |
| `test_mlkem768`, `test_mlkem768_api` | [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files), `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203` `internalProjection.json`, ML-KEM-768 groups, at commit `975de31eb83d`; the cases used are in [`tests/vectors/mlkem768_acvp.h`](tests/vectors/mlkem768_acvp.h) with their test-case ids |
| `test_mlkem1024` | the same two NIST ACVP files at the same commit, ML-KEM-1024 groups; the cases used are in [`tests/vectors/mlkem1024_acvp.h`](tests/vectors/mlkem1024_acvp.h) |
| `test_aes256gcm` | [FIPS 197 Appendix C.3](https://csrc.nist.gov/pubs/fips/197/final); McGrew and Viega, *The Galois/Counter Mode of Operation*, Appendix B, test cases 13 and 14 |
| `test_kdf` | the system OpenSSL command line (`openssl dgst -sha256`, with `-mac HMAC` for HKDF's two steps).  No published vector exists for the protocol's own labels; the exact commands are recorded beside each value |

### Benchmark

`make bench` prints the cost of each operation on a forward-channel packet (976-byte symbols, (m, k) = (22, 16)).  The units are those of the micro-benchmark tables in [`Overview.pptx`](../../docs/Overview.pptx) (processor time per 1,024-byte packet), so the C can be set against the Python reference's figures there.  Nothing is optimized beyond plain C; the figures are a baseline.  `make bench` measures the default backend and `make bench BACKEND=src` the in-house code; the first line of output says which.  The erasure code's objects (`gf256.o`, `rs.o`) are built at `-O3`: their constant-time byte loop is fast only when the compiler vectorizes it, which gcc does at `-O3` but not at `-O2` (about 25 times slower there); Apple clang vectorizes it at either.

Each figure is the median of 250 runs (each run times a loop of 50 to 2,000 calls), followed by `+/-` and a 95% confidence interval for that median; the whole benchmark takes about 20 seconds.  The interval is the distribution-free one for a median: with the runs sorted, the values 16 places either side of the median bracket the true median with about 95% probability.  It assumes nothing about how the timings are distributed, so an occasional slow run (an interrupt, a context switch) does not widen it.  The interval may be lopsided; the larger side is printed, so median `+/-` that value contains it.

The interval measures how stable the median is *within one run* of `make bench`, not how reproducible it is.  Clock speed, temperature and other load stay roughly constant during a run but change between runs, and that moves the medians by a few percent (X25519 has measured 298 µs and 314 µs on the same machine), far more than the printed intervals of under 0.5%.  To compare the two backends, run `make bench` and `make bench BACKEND=src` back to back, and treat differences of a few percent as noise.  A `+/- 0.00 us` means the spread is below the timer's 1 ns resolution.
