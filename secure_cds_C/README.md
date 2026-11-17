# Secure Cross-Domain Solution - C implementation

This is a C-based implementation of the Python-based [Cross Domain Solution](https://github.com/pacifai/cds_link/tree/main/secure_cds)
linking a Weights Enclave to an External environment in an [SL5](https://sl5.org/) data center.  The ultimate goal of this port is an FPGA implementation, and it thus attempts to keep in mind the following implementation guidelines, where feasible:
- Avoid dynamic memory allocation / deallocation at runtime.  Similarly avoid recursion, function pointers, and system calls.
- Prefer fixed-sized loops.
- Prefer fixed-point arithmetic.
- Prefer bit-level operations, where possible.

## Testing

`make test` at this level runs every suite in turn: the [primitives](primitives) tests, then the [fixed_rate_sender](fixed_rate_sender/tests) FIFO and loopback link tests.  `make asan` runs the sanitizer builds of both.  Each directory's own Makefile runs its suite alone.

# Note
Much of this code is Claude generated from author designs.  However, it has also been manually checked by the author.
