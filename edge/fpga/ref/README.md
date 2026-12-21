# Reference RTL

Independent RTL by others, used only in simulation to check this project's RTL. A testbench
gives the same inputs to a module of `rtl/`, to a reference core and to the C, and all three
must agree. A difference where the RTL and the C agree points to the C.

Nothing here is part of a diode: no file under `ref/` is listed in a diode's build, and the
files here do not follow the RTL conventions of [../README.md](../README.md). Verilator's lint
is switched off for the vendored code (the waiver is in `../Makefile`), but not for the
wrappers written here.

Every reference is under a licence that allows any use, commercial or not, and keeps its
licence file beside it.

| Directory | Source | Licence | Files | Checks |
| --- | --- | --- | --- | --- |
| `secworks_sha256/` | [secworks/sha256](https://github.com/secworks/sha256) at commit `ccb3c08a2e268dfffd14d0a9f3fc55bf36de2b48` (9 December 2026) | BSD-2-Clause, [secworks_sha256/LICENSE](secworks_sha256/LICENSE) | `src/rtl/sha256_core.v`, `sha256_w_mem.v`, `sha256_k_constants.v`, unmodified, in `rtl/` | `rtl/prim/sha256.sv`, through the wrapper `sha256_ref.sv` and `sim/tb_sha256_ref.cpp` (`make sim-sha256_ref`) |

To update a reference, copy the same files from a newer commit, change the commit in this table,
and run its testbench.
