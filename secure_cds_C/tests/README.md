# Tests for the fixed-rate sender

Two test programs:

- **`test_fifo`**: unit tests for the lock-free, single-producer /
  single-consumer FIFO in
  [`../secure_cds_C/fixed_rate_sender/fifo.c`](../secure_cds_C/fixed_rate_sender/fifo.c)
  and [`include/fifo.h`](../secure_cds_C/fixed_rate_sender/include/fifo.h).
  The FIFO sits between the application, which enqueues data, and the
  sender's pacer thread, which dequeues one item per packet (or a dummy when
  there is nothing to send).
- **`test_link`**: end-to-end tests of the real sender program
  ([`sender.c`](../secure_cds_C/fixed_rate_sender/sender.c)) over UDP on
  loopback.  These check the size of every packet, the rate and spacing of
  the packets, that data and dummies leave at the same time relative to
  their tick, and what happens when the sender is held up.

## Running

From this directory:

```sh
make         # run all the tests (same as `make test`)
make fifo    # the FIFO unit tests only
make link    # the end-to-end sender tests only
make asan    # the FIFO tests with AddressSanitizer + UndefinedBehaviorSanitizer
make tsan    # the FIFO tests with ThreadSanitizer
make clean   # remove the built binaries
```

The only requirements are a C11 compiler (`cc`) and POSIX threads, `fork`
and `pipe`.  Everything runs on macOS and Linux.  `make link` builds its
own copy of the sender from `../secure_cds_C/fixed_rate_sender/` and runs
it, so there is no need to build the sender first.  The link tests take
about ten seconds.

**Permissions for the link tests.**  The sender refuses to run without
real-time priority and locked memory.  On macOS an ordinary user has both,
so `make` just works.  On Linux they usually need root or raised limits:

```sh
sudo make link                                  # simplest
# or, as an ordinary user, if the limits allow it:
ulimit -r 50; ulimit -l unlimited; make link
```

In a Docker container on a Mac (the sender's Linux build), from this directory:

```sh
docker run --rm -v "$PWD/..":/src -w /src/tests --cap-add=SYS_NICE \
    --ulimit rtprio=99 --ulimit memlock=-1 gcc:14 make CC=gcc
```

Each test prints `[PASS]` or `[FAIL]`, and a failed check prints its file,
line, and expression.  The program exits with status 0 only if every test
passes, so `make` can be used in CI or a pre-commit hook.

## Layout

| File | Contents |
|---|---|
| `check.h` | The minimal `CHECK` / `CHECK_EQ` / `TEST` harness both programs use |
| `test_fifo.c` | The FIFO tests and their `main()` |
| `test_link.c` | The end-to-end sender tests and their `main()`; takes the path to the sender as its argument |
| `Makefile` | Builds and runs both; sanitizer builds of the FIFO tests |

No test framework is used.  Each test is a `static void test_...(void)`
function listed in the `tests[]` table at the bottom of its program.

## Adding a test

1. Write a `static void test_something(void)` function in `test_fifo.c` or
   `test_link.c`, using `CHECK(cond)` and `CHECK_EQ(a, b)` for assertions.
   A failed check records the failure and carries on, so one run reports
   every problem.
2. Add `TEST(test_something)` to that file's `tests[]` table.

Useful helpers in `test_fifo.c`:

| Helper | Purpose |
|---|---|
| `new_fifo()` | Heap-allocates and initialises a FIFO (it is about 260 KB, too big for the stack); `free()` it when done |
| `enqueue_pattern(fifo, length, seed)` | Enqueues `length` bytes of a pattern determined by `seed` |
| `check_data(item, length, seed)` | Checks that an item holds that pattern followed by zeros |
| `check_dummy(item)` | Checks that an item is a dummy: `KIND_DUMMY`, length 0, all zeros |
| `set_counters(fifo, start)` | Sets both counters to `start`, as if `start` items had already passed through; used to test counter wrap-around without 4 billion operations |

## FIFO tests (`test_fifo`)

### `fifo_init`
- `test_init_empties_fifo`: initialising a FIFO full of garbage values zeroes the counters and slots.
- `test_init_resets_used_fifo`: initialising a FIFO that holds items empties it.

### Dequeuing from an empty FIFO
- `test_dequeue_empty_gives_dummy`: the result is a dummy, and every field of the output is overwritten.
- `test_dequeue_empty_repeatedly`: repeated dummies never move the counters, and the FIFO works normally afterwards.
- `test_dequeue_after_drain_gives_dummy`: a dummy never repeats data left over in a slot.

### Enqueue lengths and copying
- `test_enqueue_dequeue_one`: one item goes in and comes out.
- `test_enqueue_zero_length`: 0 bytes with a `NULL` pointer is accepted and comes out as `KIND_DATA`, not a dummy.
- `test_enqueue_one_byte`, `test_enqueue_max_length`: 1 byte and `PAYLOAD_BYTES` bytes.
- `test_enqueue_too_long`: `PAYLOAD_BYTES + 1`, 65,536 and `SIZE_MAX` return `DATA_TOO_LONG` and leave the FIFO untouched.
- `test_enqueue_too_long_checked_before_full`: when both errors apply, `DATA_TOO_LONG` is returned, since retrying would never succeed.
- `test_enqueue_copies_data`: the caller can reuse its buffer straight after enqueuing.
- `test_enqueue_does_not_modify_input`: the caller's buffer is not written.

### Order and capacity
- `test_fifo_order`: items come out in the order they went in.
- `test_fill_to_capacity`: exactly `FIFO_SLOTS` items fit.
- `test_full_rejects_and_leaves_fifo_unchanged`: `FIFO_FULL` leaves the FIFO byte-for-byte unchanged, and the queued items stay intact.
- `test_full_then_retry_after_dequeue`: after one dequeue, exactly one retried enqueue succeeds.
- `test_count_tracks_interleaved_ops`: `fifo_count` is correct after every step of 20,000 pseudo-random enqueues and dequeues, including on an empty or full FIFO.

### Slot reuse and counter wrap-around
- `test_slot_index_wraps`: every slot is reused several times as the index wraps past the end of the array.
- `test_reused_slot_has_no_stale_bytes`: a short item (or a 0-byte item) written into a slot that held a long one exposes none of the old bytes.
- `test_counter_wrap_ordering`: order and count stay correct when the 32-bit counters roll over from `UINT32_MAX` to 0.
- `test_counter_wrap_full_detection`: `FIFO_FULL` is still detected when the FIFO fills across the rollover.
- `test_counter_wrap_exact_boundary`: one item enqueued and dequeued with both counters at exactly `UINT32_MAX`.

### Concurrency
Each of these passes 200,000 items of every length from 0 to `PAYLOAD_BYTES`
through the FIFO, from one thread that enqueues to another that dequeues, as
`main` and the pacer thread do in the sender.  Every byte of every item is
checked, and dummies may appear whenever the dequeuing thread catches up.

- `test_concurrent_spsc`: the dequeuing thread checks each item itself, and
  that the count never exceeds `FIFO_SLOTS`.
- `test_concurrent_spsc_across_wrap`: the same, with the counters rolling over partway through.

### End to end: sender and receiver processes
These mirror the real link, with a pipe standing in for the UDP socket.
`fork()` creates two processes that share nothing but the pipe:

- The **child is the sender**.  It owns a private FIFO; its main thread
  enqueues the 200,000 items, and a pacer thread dequeues one item at a time
  (a dummy whenever the FIFO is empty) and writes it to the pipe as a fixed
  1,016-byte record: kind (1 byte), length (2 bytes, big-endian), payload.
  When every item has been enqueued and the FIFO has drained, it closes the
  pipe and exits with status 0, or non-zero if anything failed.
- The **parent is the receiver**.  It has no FIFO.  It reads records until the
  pipe closes, checks that every dummy is all zeros, drops the dummies, and
  checks that the data items arrive complete, in order and byte-for-byte
  correct, with no partial record at the end.

Each process sets a 60-second `alarm()`, so a lost item fails the test instead
of hanging it.

- `test_end_to_end`: as described.
- `test_end_to_end_across_wrap`: the same, with the sender's counters rolling over partway through.

These do not exercise the UDP, timing or packet-counter code in `sender.c` and
`receiver.c`; they test the FIFO as the sender uses it.  The link tests below test the sender itself.

## Link tests (`test_link`)

Each test runs the sender as a child process at 1,000 packets a second,
pointed at a UDP socket on 127.0.0.1 that the test opens, in place of
`receiver.c`.  The sender runs with real-time priority and locked memory,
as it would in use.  A thread feeds the sender 1,500 lines of every length from
0 to `PAYLOAD_BYTES` on standard input, pausing for a second halfway so that
the sender also sends dummies.  The kernel timestamps every packet as it
arrives (`SO_TIMESTAMP`), so delays in the test program itself do not
distort the timing.  A summary of each run is printed, e.g.

```
    2016 packets (1500 data, 516 dummy), 2016 ticks, 0 missed; tick rate 1000.01/s (asked 1000)
    gaps (us): min 963, median 1000, p99 1022, max 1041; 0 short, 0 off schedule
    offset from schedule (us): data mean -0.22 (n=1500), dummies mean +0.63 (n=515), t = -2.22
```

Every run checks:

| Property | Check |
|---|---|
| Size | Every packet, data or dummy, is exactly `PACKET_BYTES`.  It is read into a buffer one byte larger, so a packet that is too long cannot pass. |
| Content | Every line arrives once, in order, byte for byte, with zeros after it; every dummy is all zeros. |
| Counter | The packet counter strictly increases. |
| Rate | The counter advances at the requested rate, within 1 %, measured against arrival times. |
| Missed ticks | At most 1 % of ticks have no packet (apart from any the test caused on purpose). |
| Schedule | At most 1 % of gaps between packets are more than half a tick from where the counter puts them. |
| No bursts | At most 0.1 % of gaps are shorter than half a tick. |

The tolerances allow for the sender not having its own core while the tests
run.  They are set near the top of `test_link.c`.

- `test_steady_rate`: the checks above, on an ordinary run.
- `test_data_and_dummy_timing_match`: whether data packets and dummies can
  be told apart by *when* they leave.  A line is fitted through (counter,
  arrival time) for every packet; that line is the tick schedule as seen by
  the receiver's clock, and each packet's distance from it is how early or
  late it left its tick.  The mean distance for data packets and for dummies
  is compared with Welch's t-test.  The test fails if the two differ by more
  than 2 µs with |t| > 4.5.  It can see shifts of a few microseconds; finer
  ones are below the resolution of the kernel timestamps.

  For this test the lines are fed one every two ticks, so data and dummies
  alternate rather than arriving in separate blocks of time.  That matters:
  the sender's clock and the kernel's timestamp clock wander against each
  other by a few microseconds over a run, and when the kinds were in
  separate blocks that wander looked like a data/dummy difference (|t| up
  to 4.7, with the sign changing from run to run).  Interleaved, the wander
  shifts both kinds alike and |t| stays near 1.

  A sender given 20 µs of extra work for data packets after the tick is
  caught with t ≈ 55 and the shift measured as 20.07 µs.  The test reads the
  `kind` field to classify packets, so once packets are encrypted it will
  need the key.
- `test_stall_drops_missed_ticks`: partway through, the test stops the
  sender with `SIGSTOP` for 200 ms and then resumes it with `SIGCONT`.  The
  sender must drop the ticks it missed instead of catching up.  On the wire
  that shows as one long gap, in which the counter jumps by as many ticks as
  the gap lasted (to within one tick), followed by packets back on schedule.
  The burst-of-catch-up behaviour this replaced fails the test: after a
  200 ms stall, about 200 packets arrived microseconds apart.

What the link tests do not cover: whether the sender *stalls* in a way that
depends on the data (they only check that a stall, when it happens, is
handled safely), the network card and kernel queueing between `send()` and
the wire, and the receiver program.

## Sanitizer notes

- `make asan` catches out-of-bounds accesses, use of uninitialised memory in
  slot handling, and undefined behaviour such as signed overflow.
- `make tsan` checks for data races between the thread that enqueues and the
  thread that dequeues, in both the two-thread tests and the sender process of
  the end-to-end tests.
