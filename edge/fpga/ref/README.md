# Reference RTL

This folder holds RTL cores written by other people. They are used only in simulation, as a
second check of this project's own RTL.

## Why it is here

The modules in `rtl/` are written by copying the C, and their testbenches compare them with that
same C. If the C had a mistake, the module would copy it, and the two would still agree. A core
written by someone who never saw this project's C does not share such a mistake.

Each test here gives the same inputs to three things: a module of `rtl/`, a reference core, and
the C. All three must give the same result. If they do not, there are two cases:

- The module differs from the other two. Then the module is wrong.
- The module and the C agree with each other, but not with the reference core. Then either the C
  has a mistake that the module copied, or the reference core is wrong. The published test
  vectors, such as the examples in RFC 8439, show which of the two it is.

## Rules for this folder

- **Simulation only.** Nothing in this folder is part of a diode, and no file under `ref/` may be
  listed in a diode's build.
- **The cores are kept as published.** They are not edited, and they do not follow the RTL
  conventions of [../README.md](../README.md). For that reason `make lint` and `make format` skip
  them (the setting is in `../Makefile`).
- **The wrappers are this project's own code.** A wrapper, `NAME_ref.sv`, places a module of
  `rtl/` beside its reference core and converts between the byte orders of the two. Wrappers are
  linted and format-checked like the RTL in `rtl/`.
- **Every core has a license that allows any use**, commercial or not. The core's license file
  is kept in the core's folder.

## The cores

Each folder holds the core's license file and, in `rtl/`, the source files that the test needs,
copied without change from the core's `src/rtl/`.

| Folder | Core | License | Checks | Run with |
| --- | --- | --- | --- | --- |
| `secworks_sha256/` | [secworks/sha256](https://github.com/secworks/sha256), commit `ccb3c08a2e268dfffd14d0a9f3fc55bf36de2b48` (copied on 21 December 2026) | [BSD 2-Clause](secworks_sha256/LICENSE) | `rtl/prim/sha256.sv` | `make sim-sha256_ref` |
| `secworks_chacha/` | [secworks/chacha](https://github.com/secworks/chacha), commit `c853bb38937b4f4616ea9ca9a8667617aa3de065` (copied on 21 December 2026) | [BSD 2-Clause](secworks_chacha/LICENSE) | `rtl/prim/chacha20_block.sv` | `make sim-chacha20_block_ref` |
| `secworks_poly1305/` | [secworks/poly1305](https://github.com/secworks/poly1305), commit `b783219ec67283c175281ee6ed5faf4b1b42c1d5` (copied on 21 December 2026) | [BSD 2-Clause](secworks_poly1305/LICENSE) | `rtl/prim/poly1305.sv` | `make sim-poly1305_ref` |

Two notes on these cores:

- **secworks/chacha** implements the original ChaCha, which has a 64-bit counter and a 64-bit
  nonce. RFC 8439, which this project follows, divides the same 128 bits into a 32-bit counter
  and a 96-bit nonce. The wrapper converts one form to the other, and one test checks the
  reference alone against the RFC's example.
- **secworks/poly1305** is described by its author as complete and working, but not yet used in
  a design, and to be used with caution. That is acceptable here, because the core is only a
  second opinion in simulation. A mistake in it would appear as a disagreement, and the RFC's
  examples would then show that the core is the one at fault.

## Modules without a reference core

No reference core was found for these modules, so they are checked against the C, against
published test vectors, and against the vectors made by the Python model:

- **`aead_chacha20poly1305.sv`.** No small, separate core with a suitable license was found. Its
  two parts, ChaCha20 and Poly1305, each have a reference core above, and the module is tested
  with the examples of RFC 8439.
- **`hkdf_sha256.sv`.** The public HMAC cores that were found belong to larger projects and need
  those projects' own libraries. The SHA-256 inside the module has a reference core above, and
  the module is tested with the examples of RFC 5869 and of Wycheproof.
- **`rs_encode_add.sv` and `rs_decode.sv`.** The Reed-Solomon code is this project's own
  construction, so no public core computes the same values.

## Updating a core

Copy the same files from the newer commit, change the commit in the table above, and run the
core's test.

## Adding a core

1. Check that the core's license allows any use, commercial or not.
2. Copy the source files that are needed, without change, into `NEW_FOLDER/rtl/`, and the
   license file into `NEW_FOLDER/`.
3. Write the wrapper `NAME_ref.sv` here and the testbench `tb_NAME_ref.cpp` in `../sim/`.
4. Add `NAME_ref` to `TESTBENCHES` in `../Makefile`, with its lists of RTL and C files.
5. Add a row to the table above.
