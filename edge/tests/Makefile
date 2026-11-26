# Makefile -- builds and runs the tests for the secure link.
#
#   make              run every test: the unit tests, then the end-to-end link tests
#   make unit         the unit tests only (no network, no real-time priority needed)
#   make link         the end-to-end tests: the real programs over UDP on loopback
#   make interop      the C programs against the Python reference (needs the venv; see interop.sh)
#   make asan         the unit tests under AddressSanitizer + UndefinedBehaviorSanitizer
#   make tsan         the lock-free rings (stream, ring) under ThreadSanitizer
#   make scale        the live throughput and latency sweep: two peers (a DEBUG build, cdslink_dbg)
#                     over loopback, the forward rate stepped up; a measurement, not part of `make test`.
#                     SCALE_ARGS passes options, e.g. SCALE_ARGS="--modes pq --pps-list 2000,4000 --seconds 10"
#   make threats      the threat suite, the counterpart of ref/link_tests.py threats: one scenario
#                     per adversary capability, both modes; 22 run both ends in this process from the
#                     program's sources, 2 run two real peers (cdslink_dbg) over loopback.  Not part of
#                     `make test`.  THREATS_ARGS passes options, e.g. THREATS_ARGS="pq --offline"
#   make bench-link   processor time per packet (send, receive, receive with 10 % loss) and per era's key
#                     exchange, both ends in this process: Tables 1 and 3 of Overview.pptx for the C, the
#                     counterpart of ref/link_tests.py bench.  BENCH_ARGS="pq" picks a mode
#   make demo-data    record the scenarios of the edge link replay demo (demo_record.c, both ends in this
#                     process through link_sim.h) into ../../demos/edge/data; DEMO_SOURCE and DEMO_DATE
#                     name the source revision and the date written into the traces
#   make clean        remove what make built
#   make DEBUG=1 link the link tests with programs that print their statistics
#
# One unit-test program per module; `make NAME` builds and runs one:
#   stream    the byte ring between the application and the transmit thread (src/stream.c)
#   ring      the mailboxes between the peer's threads: SPSC ring, snapshot box (include/ring.h)
#   wire      header, seal/open, symbols, incl. a Python-sealed packet       (src/wire.c)
#   block     erasure-coded blocks and the receiver's reorder window         (src/block.c)
#   session   passphrase identities, run keys, role -> channel               (src/session.c)
#   keyframe  key-frame fragmentation and reassembly                         (src/keyframe.c)
#   exchange  the classical and quantum-safe exchanges, vs Python vectors    (src/exchange.c)
#   era       the engine: era schedule, carousel, key objects -> era keys    (src/era.c)
#   persist   the counter files                                              (src/persist.c)
#
# The link tests run the real program, whose transmit thread needs real-time
# priority and locked memory.  On macOS an ordinary user usually has both.  On Linux, run
# `sudo make link`, or raise the limits:  ulimit -r 50; ulimit -l unlimited.

CC        = cc
SRC       = ..
PRIM      = ../../core/primitives
CORE      = ../../core
CFLAGS    = -std=c11 -O2 -g -Wall -Wextra -I. -I$(SRC)/include -I$(CORE)/include -I$(PRIM)/include -I$(PRIM)/tests \
            -DCRYPTO_BACKEND='"in-house code (primitives/libcrypto.a)"'
LDFLAGS   = -pthread
LIBCRYPTO = $(PRIM)/libcrypto.a

ifeq ($(DEBUG),1)
CFLAGS += -DDEBUG
endif

# The modules each test program links, besides libcrypto.a.
UNIT_TESTS    = stream ring wire block session keyframe exchange era persist
MODS_stream   = stream
MODS_ring     =
MODS_wire     = wire
MODS_block    = block stream wire
MODS_session  = session exchange schedule era channel keyframe
MODS_keyframe = keyframe
MODS_exchange = exchange
MODS_era      = era exchange schedule channel keyframe session
MODS_persist  = persist
# (the platform files let it check for real-time priority, as the peer will, before the tests that need it)
MODS_link     = wire session exchange schedule channel block stream keyframe era persist \
                platform/common platform/sender_linux platform/sender_mac
MODS_scale    =
# test_threats.c #includes peer.c, sender.c and receiver.c itself (to reach their per-packet functions).
MODS_threats  = era exchange schedule channel keyframe session block stream wire persist \
                platform/common platform/sender_linux platform/sender_mac

UNIT_BINS = $(UNIT_TESTS:%=test_%)
ASAN_BINS = $(UNIT_TESTS:%=test_%_asan)
TSAN_BINS = test_stream_tsan test_ring_tsan
HEADERS   = $(PRIM)/tests/check.h link_sim.h $(PRIM)/tests/test_main.h $(wildcard $(SRC)/include/*.h) \
            $(wildcard $(CORE)/include/*.h) $(wildcard $(PRIM)/tests/vectors/*.h)

# Where a module's source is: the three shared with the guard are in $(CORE)/src, the rest in $(SRC)/src.
CORE_MODS = exchange session schedule
modpath   = $(foreach m,$(1),$(if $(filter $(m),$(CORE_MODS)),$(CORE)/src/$(m).c,$(SRC)/src/$(m).c))

ASAN_CFLAGS = -O1 -fno-omit-frame-pointer -fsanitize=address,undefined
TSAN_CFLAGS = -O1 -fsanitize=thread

.SECONDEXPANSION:

test: unit link

all: test

unit: $(UNIT_BINS)
	@status=0; for t in $(UNIT_BINS); do echo "== $$t"; ./$$t || status=1; echo; done; exit $$status

$(UNIT_TESTS): %: test_%
	./test_$*

link: test_link cdslink
	./test_link ./cdslink

interop: cdslink
	./interop.sh ./cdslink

scale: test_scale cdslink_dbg
	./test_scale ./cdslink_dbg $(SCALE_ARGS)

threats: test_threats cdslink_dbg
	./test_threats ./cdslink_dbg $(THREATS_ARGS)

test_threats: $(SRC)/src/peer.c $(SRC)/src/sender.c $(SRC)/src/receiver.c

bench-link: bench_link
	./bench_link $(BENCH_ARGS)

# bench_link.c, like test_threats.c, builds both ends from the program's sources (link_sim.h).
bench_link: bench_link.c $(SRC)/src/peer.c $(SRC)/src/sender.c $(SRC)/src/receiver.c \
            $(call modpath,$(MODS_threats)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(call modpath,$(MODS_threats)) $(LIBCRYPTO) -o $@ -lm

# demo_record.c, like test_threats.c, builds both ends from the program's sources (link_sim.h).
DEMO_SOURCE ?= $(shell git describe --always --dirty 2>/dev/null || echo unknown)
DEMO_DATE   ?= $(shell date -u +%F)

demo_record: demo_record.c $(SRC)/src/peer.c $(SRC)/src/sender.c $(SRC)/src/receiver.c \
             $(call modpath,$(MODS_threats)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(call modpath,$(MODS_threats)) $(LIBCRYPTO) -o $@ -lm

demo-data: demo_record
	./demo_record --out ../../demos/edge/data --source "$(DEMO_SOURCE)" --date "$(DEMO_DATE)"

asan: $(ASAN_BINS)
	@status=0; for t in $(ASAN_BINS); do echo "== $$t"; ./$$t || status=1; echo; done; exit $$status

tsan: $(TSAN_BINS)
	@status=0; for t in $(TSAN_BINS); do echo "== $$t"; ./$$t || status=1; echo; done; exit $$status

# Build (or rebuild) the crypto library from its own directory.
$(LIBCRYPTO): force
	$(MAKE) -C $(PRIM)
force:

test_%: test_%.c $$(call modpath,$$(MODS_$$*)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(call modpath,$(MODS_$*)) $(LIBCRYPTO) -o $@ -lm

test_%_asan: test_%.c $$(call modpath,$$(MODS_$$*)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(ASAN_CFLAGS) $(LDFLAGS) $< $(call modpath,$(MODS_$*)) $(LIBCRYPTO) -o $@

test_%_tsan: test_%.c $$(call modpath,$$(MODS_$$*)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(TSAN_CFLAGS) $(LDFLAGS) $< $(call modpath,$(MODS_$*)) $(LIBCRYPTO) -o $@

# The program under test (one end of the link), built here from its sources.
LINK_SOURCES = $(SRC)/main.c $(SRC)/src/peer.c $(SRC)/src/sender.c $(SRC)/src/receiver.c $(SRC)/src/era.c \
               $(SRC)/src/channel.c $(SRC)/src/keyframe.c $(SRC)/src/persist.c $(SRC)/src/stream.c \
               $(SRC)/src/wire.c $(SRC)/src/block.c \
               $(CORE)/src/exchange.c $(CORE)/src/session.c $(CORE)/src/schedule.c \
               $(SRC)/src/platform/common.c $(SRC)/src/platform/sender_linux.c $(SRC)/src/platform/sender_mac.c
cdslink: $(LINK_SOURCES) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $(LINK_SOURCES) $(LIBCRYPTO) -o $@

# The same program with its statistics compiled in, which the scaling sweep reads.
cdslink_dbg: $(LINK_SOURCES) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) -DDEBUG $(LDFLAGS) $(LINK_SOURCES) $(LIBCRYPTO) -o $@

clean:
	rm -rf $(UNIT_BINS) $(ASAN_BINS) $(TSAN_BINS) test_link test_scale test_threats bench_link demo_record cdslink cdslink_dbg *.dSYM

.PHONY: all test unit link interop scale threats bench-link demo-data asan tsan clean force $(UNIT_TESTS)
