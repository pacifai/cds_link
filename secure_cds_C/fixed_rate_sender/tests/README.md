# Tests for the secure link

Four test programs plus an interop script:

- **`test_stream`**: the lock-free, single-producer / single-consumer byte ring
  ([`../src/stream.c`](../src/stream.c)) between the application and the sender.
- **`test_wire`**: the wire format ([`../src/wire.c`](../src/wire.c)): header
  pack/unpack and rejection, the generation mask, seal/open round trips, symbol
  make/parse, and a complete packet the Python reference sealed (proving the two
  implementations agree byte for byte).
- **`test_block`**: building erasure-coded blocks from the stream and
  reassembling them ([`../src/block.c`](../src/block.c)): the repairs against an
  independent encode, recovery from up to `r` losses, in-order delivery, loss
  timeout, reorder, late and repeated packets.
- **`test_link`**: end-to-end tests of the real sender (`cdslink --sender`) over
  UDP on loopback.  The test holds the peer's keys, so it unmasks, authenticates,
  decrypts and reassembles exactly as the receiver would, and checks the
  recovered byte stream, the rate and spacing, the timing indistinguishability
  of data and decoy packets, and that a stall drops the ticks it missed.

## Running

From this directory (`fixed_rate_sender/tests`):

```sh
make          # run all the tests (same as `make test`)
make stream   # the byte-ring tests only
make wire     # the wire-format tests only
make block    # the block tests only
make link     # the end-to-end sender tests only
make interop  # the C link against the Python reference (needs the venv; see below)
make asan     # the stream tests with AddressSanitizer + UndefinedBehaviorSanitizer
make tsan     # the stream tests with ThreadSanitizer
make clean
```

`make` builds the crypto library in [`../../primitives`](../../primitives) first.
`test_wire` and `test_block` reuse the primitives' test harness
(`test_main.h`) and the Python-generated vectors there, so the primitives'
`make vectors` (which reads `../../compare_py`) must have been run for those
vectors to be current.

**Permissions for the link tests.** The sender refuses to run without real-time
priority and locked memory.  On macOS an ordinary user usually has both, though
the grant is occasionally denied under load; on Linux they usually need root or
raised limits:

```sh
sudo make link
# or, as an ordinary user, if the limits allow it:
ulimit -r 50; ulimit -l unlimited; make link
```

## Interop with the Python reference

`make interop` runs [`interop.sh`](interop.sh), which pipes a file through the
link in both directions on both channels, with the C binary at one end and
[`../../compare_py/pipe_tool.py`](../../compare_py/pipe_tool.py) at the other,
and compares the output.  It needs a Python with `numpy`, `cryptography` and
`kyber-py`; set `PY` to that interpreter (it defaults to the venv the vectors
were generated with).  The Python role is the opposite of the C role so their
channels agree.

## What the link tests cover, and what they do not

The link tests exercise the real sender binary: the pacing, the socket, the
block building and sealing, and (in the test's own code) the opening and
reassembly.  They do not exercise the `cdslink --receiver` program itself; that
shares `receiver.c`'s logic, which `test_block` covers through `rx_window_*`.
`make interop` closes the gap by running both real programs against the Python.

No test framework is used.  Each test is a `static void test_...(void)` in the
`tests[]` table at the bottom of its program; a failed `CHECK` records the
failure and carries on, so one run reports every problem.
