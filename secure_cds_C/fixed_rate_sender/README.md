# Fixed-Rate Sender (and Receiver)

This folder implements a fixed-rate, fixed packet-size sender (and associated receiver).
Data is staged to the sender through a first-in first-out (FIFO) data structure:
-  Data arrives at the FIFO and is staged one tick ahead of transmission.
  - This avoid a correlation between data processing and transmission.
- Data is sent at every tick.
  - If nothing is queued for a transmission, a dummy packet of all zeros is used instead.
  - It is expect that an encryption layer will render the dummy indistinguishable from data packets.
- Data is transmitted over UDP in a single direction (i.e., *a data diode*).

The packet layout is in one module, `src/packet.c` (`packet_encode()` for
the sender, `packet_decode()` for the receiver), which is also where the
encryption layer will go.  `src/sender.c` and `src/receiver.c` share the same
shape (`*_config_t`, `*_stats_t`, `*_t`, `*_start()` / `*_stop()`), with
`main.c` owning both and printing their statistics.

## Building and the `DEBUG` flag

```sh
make            # production build: no packet statistics compiled in
make DEBUG=1    # debugging build: prints packet statistics on standard error
make clean      # remove what make built
```

The production build (`make`, or Xcode's Release configuration) prints only
errors, warnings and the sender's one-time startup report (rate, core,
real-time priority, locked memory).  Nothing that depends on the traffic is
printed, and the code that would print it is not compiled in at all:

- the sender's end-of-run totals (packets sent, data vs dummy, missed ticks,
  late packets, worst lateness, send errors, lines too long);
- the receiver's totals on Ctrl-C (packets received, data vs dummy, lost,
  late or repeated, rejected);
- the per-line warning `line N skipped: longer than 1013 bytes` while sending.

This is deliberate.  Output that depends on what was sent is a side channel,
so a production build has none.

Building with `DEBUG=1` (equivalently `-DDEBUG` in `CFLAGS`; Xcode's Debug
configuration already defines `DEBUG=1`) compiles the reports back in.  At end
of input the sender then prints, for example:

```
sent 2016 packets of 1024 bytes: 1500 data, 516 dummy
missed ticks 0, late 0, worst lateness 0.041 ms, send errors 0, lines too long 0
```

and on Ctrl-C the receiver prints:

```
received 2016 packets: 1500 data, 516 dummy
lost 0, late or repeated 0
rejected: 0 wrong size, 0 unknown kind, 0 length out of range
```

The statistics are still *counted* in every build (`sender_stats_t` in
`include/sender.h` and `receiver_stats_t` in `include/receiver.h` are always
filled in, so a caller can read them after `sender_stop()` or
`receiver_stop()`); only the printing is gated.  The tests in `tests/` never
read this output, so they pass with or without `DEBUG`.
