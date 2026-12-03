# third_party

Well-known C implementations of the same primitives as [src](../src), vendored unmodified, with two uses:

- By default (`BACKEND=lib`) `make` in the parent directory builds `libcdscrypto.a` with these libraries behind this library's own API, via [shims.c](shims.c) and [libprims.c](libprims.c), and the whole test suite runs against them; `make BACKEND=src` builds it from `src/` alone.  The modules for which no library here stands in (`gf256`, `rs`, `kdf`, `aes256gcm`, `mlkem1024`) come from `src/` under either backend; `kdf` then runs over the library-backed HKDF, SHA-256, X25519 and ML-KEM-768, and `mlkem1024` over the library-backed SHA-3 and SHAKE.
- `make test` always includes `test_crosscheck`, which links `src/` and these libraries into one program and compares them on many inputs ([tests/test_crosscheck.c](../tests/test_crosscheck.c)).

Everything here is free for commercial use.  Nothing is modified; each directory holds the upstream licence.

```
third_party/
├── README.md       this file
├── monocypher/     Monocypher 4.0.3
├── rfc6234/        the RFC 6234 reference code (shatest.c, its own test, and hkdf.c are not built here)
├── kyber/          the pq-crystals ML-KEM reference
├── xkcp/           the Keccak team's compact Keccak-f[1600]
├── libprims.c, .h  the only file that includes the libraries' headers; a neutral API over them
└── shims.c         this library's API (include/*.h) implemented over libprims
```

| Directory | Library | Version / retrieval | Licence | Provides |
|---|---|---|---|---|
| [`monocypher/`](monocypher) | [Monocypher](https://monocypher.org) | 4.0.3 (tag `4.0.3`, `src/monocypher.c`, `src/monocypher.h`, [`LICENCE.md`](monocypher/LICENCE.md)), fetched 2026-11-17 | 2-clause BSD or CC0, at the user's choice | ChaCha20 (IETF), Poly1305, ChaCha20-Poly1305 (RFC 8439 via the incremental "ietf" interface), X25519 |
| [`rfc6234/`](rfc6234) | [RFC 6234](https://www.rfc-editor.org/rfc/rfc6234) §8 reference code | extracted from the RFC's text (`rfc6234.txt`, 2026-11-17) by stripping page headers and footers; the RFC's own [`shatest.c`](rfc6234/shatest.c) passes its built-in known answers | Simplified BSD (IETF Trust, in each file) | SHA-256 and HMAC (the SHA-1/224/384/512 code is built because the RFC's HMAC links it; the RFC's HKDF is not used, see below) |
| [`kyber/`](kyber) | [pq-crystals/kyber](https://github.com/pq-crystals/kyber), `ref/`, branch `standard` (FIPS 203 final) | commit `d5b791c0c601b543233daccbae2845c6197a9e77` (2024-08-21), fetched 2026-11-17 | CC0 or Apache 2.0, at the user's choice ([`LICENSE`](kyber/LICENSE)) | SHA3-256/512, SHAKE128/256 ([`fips202.c`](kyber/fips202.c)), ML-KEM-768 (`-DKYBER_K=3`) |
| [`xkcp/`](xkcp) | [XKCP](https://github.com/XKCP/XKCP) `Standalone/CompactFIPS202/C/Keccak-readable-and-compact.c`, by the Keccak team | commit `d20c8fcaecc543f816a0721d0dfc13b4cf27c14d`, fetched 2026-11-17 | CC0 (stated in the file; [`LICENSE`](xkcp/LICENSE) is the XKCP licence summary) | the Keccak-f[1600] permutation (`KeccakF1600_StatePermute`), which the Kyber reference keeps static |

Why these: each is small, plain portable C99/C11 with fixed-size state and no allocation, written by the algorithm's designers or the standards body, and widely audited or deployed (Monocypher has had independent audits; the pq-crystals code is NIST's reference and the base of most ML-KEM deployments; the RFC code is the IETF's own).  For the FPGA goal they are also readable in the same way `src/` is.  Not vendored: the Reed-Solomon code and the GF(256) field, whose Cauchy construction is this protocol's own (the closest match, Intel ISA-L's `gf_gen_cauchy1_matrix`, builds the same matrix but its base is assembly-oriented), and the KDF labels.

## Notes on the adapters

- The RFC's SHA-256 context does not fit in this library's `sha256_t`, so [libprims.c](libprims.c) translates between the two on every streaming call.  Monocypher's Poly1305 context and the reference's Keccak state do fit and are copied in and out.  Every such copy of secret state, and every context libprims.c makes, is wiped before it returns.
- The RFC's functions take their lengths as `int` or `unsigned int`, this library's as `size_t`.  libprims.c therefore gives them a message in pieces of 2^30 bytes, so that inputs of any length are hashed whole.
- The RFC's HMAC context is larger than `hmac_sha256_t`; the shim's streaming HMAC is therefore the RFC 2104 construction over the library's SHA-256 streaming, while the one-shot `hmac_sha256` uses the RFC's own HMAC functions (`hmacReset`, `hmacInput`, `hmacResult`), with a key longer than the block hashed first, as RFC 2104 defines.  HKDF is RFC 5869's Extract and Expand written over those functions in libprims.c, because the RFC's `hkdf()` takes its salt, key and info lengths as `int`; [`hkdf.c`](rfc6234/hkdf.c) is therefore not built.  If the RFC's code reports an error, the shim's `hkdf_sha256` zeroes its output and returns false.
- Monocypher's one-shot AEAD is XChaCha20-Poly1305; the RFC 8439 cipher with a 12-byte nonce is its incremental interface initialised with `crypto_aead_init_ietf`, whose first message is RFC 8439 exactly.  On a bad tag Monocypher writes nothing; the shim zeroes a separate plaintext buffer, as this library's API promises, and leaves one that is the ciphertext as it was.  The shim refuses a message longer than RFC 8439's P_MAX (2^38 − 64 bytes) as `src/` does: beyond it Monocypher would carry the block counter into the nonce rather than stop.
- The Kyber reference implements FIPS 203's `_internal` algorithms (`crypto_kem_keypair_derand(pk, sk, d || z)`, `crypto_kem_enc_derand(ct, ss, pk, m)`) but not the §7.2 encapsulation-key modulus check or the §7.3 decapsulation-key hash check; the shim adds both.  Its [`randombytes.c`](kyber/randombytes.c) (a system call) is compiled only because [`kem.c`](kyber/kem.c) references it from the non-deterministic entry points, which nothing here calls.
- The XKCP permutation works on the state as 200 bytes of little-endian lanes; the adapter converts from and to this library's 64-bit lanes explicitly, so the comparison is right on any host.
- The Kyber headers rename their functions with macros (`#define shake128_init pqcrystals_kyber_fips202_ref_shake128_init`), which would rename this library's declarations too, so only [`libprims.c`](libprims.c) includes library headers; everything else sees [`libprims.h`](libprims.h).
