# Makefile -- builds and runs the tests for the edge link.
#
#   make              run every test: the unit tests, then the end-to-end link tests
#   make unit         the unit tests only (no network, no real-time priority needed)
#   make link         the end-to-end tests: the real programs over UDP on loopback
#   make interop      the C programs against the Python reference (needs a Python with numpy, cryptography and kyber-py; PY=... names it; see interop.sh)
#   make asan         the unit tests under AddressSanitizer + UndefinedBehaviorSanitizer
#   make tsan         the lock-free rings (stream, ring) under ThreadSanitizer
#   make scale        the live throughput and latency sweep: two peers (a DEBUG build, cdslink_dbg)
#                     over loopback, the forward rate stepped up; a measurement, not part of `make test`.
#                     SCALE_ARGS passes options, e.g. SCALE_ARGS="--pps-list 2000,4000 --seconds 10"
#   make threats      the threat suite, the counterpart of ref_python/link_tests.py threats: one scenario
#                     per adversary capability; 27 simulate both ends in this process (link_sim.h), 2 run
#                     two real peers (cdslink_dbg) over loopback.  Not part of `make test`.
#                     THREATS_ARGS passes options, e.g. THREATS_ARGS="--offline"
#   make threats-links  the threat suite's 27 simulated scenarios again, with the engine joined to the two
#                     diodes by the model of the FPGA's fixed-rate links (engine_io_links.c) in place of
#                     the mailboxes.  Not part of `make test`; part of the top directory's `make tests`
#   make links-holdup what an end loses when its engine is held up, for each length of the links' queues,
#                     and with the mailboxes for comparison (links_holdup.c): a measurement
#   make bench-link   processor time per packet (send, receive, receive with 10 % loss) and per era's key
#                     exchange, both ends in this process: Table 3 of Overview.pptx for the C (Table 1
#                     with CLASSICAL=1), the counterpart of ref_python/link_tests.py bench
#   make CLASSICAL=1 link     the same end-to-end tests in classical mode, which is deprecated and switched
#                     off: they remain, but nothing runs them unless asked.  It works the same way with
#                     interop, threats, scale and bench-link.  The programs these runs need are built with
#                     the switch on and named apart (cdslink_classical, cdslink_classical_dbg)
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
#   session   passphrase identities, run keys, role -> channel               (../core/src/session*.c, src/channel.c)
#   keyframe  key-frame fragmentation and reassembly                         (src/keyframe.c)
#   exchange  the classical and quantum-safe exchanges, vs Python vectors    (../core/src/exchange.c)
#   era       the engine: era schedule, carousel, key objects -> era keys    (src/era.c, ../core/src/schedule.c)
#   persist   the counter files                                              (src/persist.c)
#   receiver  the receive path around the reorder window's restarts         (src/receiver.c, via link_sim.h)
#   golden    every packet of one fixed run of two ends, against a recorded digest (via link_sim.h)
#   modes     the mode the program runs in, and the switch for classical mode (main.c)
#
# The link tests run the real program, whose transmit thread needs real-time
# priority and locked memory.  On macOS an ordinary user usually has both.  On Linux, run
# `sudo make link`, or raise the limits:  ulimit -r 50; ulimit -l unlimited.

CC        = cc
SRC       = ..
PRIM      = ../../core/primitives
CORE      = ../../core
include $(PRIM)/backend.mk
CFLAGS    = -std=c11 -O2 -g -Wall -Wextra -I. -I$(SRC)/include -I$(CORE)/include -I$(PRIM)/include -I$(PRIM)/tests \
            -DCRYPTO_BACKEND='"$(BACKEND_NAME)"'
LDFLAGS   = -pthread
LIBCRYPTO = $(PRIM)/libcdscrypto.a

ifeq ($(DEBUG),1)
CFLAGS += -DDEBUG
endif

# Classical mode is deprecated and switched off in the program (../include/constants.h section 8,
# CLASSICAL_MODE).  Everything here is built as the program is shipped, with the switch off, and the
# end-to-end tests run in quantum-safe mode.  The classical runs of those tests remain, but only
# CLASSICAL=1 runs them.  A classical run needs a program that accepts --mode classical, so it uses
# its own builds with the switch on (cdslink_classical, cdslink_classical_dbg): a program built one
# way is never run the other.  The unit tests need no switch: they call the classical code directly.
CLASSICAL_ON = -DCLASSICAL_MODE=1
ifeq ($(CLASSICAL),1)
PEER          = cdslink_classical
PEER_DBG      = cdslink_classical_dbg
MODE_ARG      = classical
SCALE_MODES   = --modes classical
else
PEER          = cdslink
PEER_DBG      = cdslink_dbg
MODE_ARG      =
SCALE_MODES   =
endif

# The modules each test program links, besides libcdscrypto.a.
UNIT_TESTS    = stream ring wire block session keyframe exchange era persist receiver golden modes
MODS_stream   = stream
MODS_ring     =
MODS_wire     = wire
MODS_block    = block stream wire
MODS_session  = session session_file exchange schedule era channel keyframe
MODS_keyframe = keyframe
MODS_exchange = exchange
MODS_era      = era exchange schedule channel keyframe session
MODS_persist  = persist
# test_receiver.c, like test_threats.c, #includes peer.c and the sender's and receiver's sources (link_sim.h).
MODS_receiver = engine_io_threads era exchange schedule channel keyframe session session_file block stream wire \
                persist platform/common platform/sender_linux platform/sender_mac
# test_golden.c likewise.
MODS_golden   = $(MODS_receiver)
# test_modes.c #includes main.c itself (to reach its command-line parser), so it links the rest of the program.
MODS_modes    = peer engine_io_threads sender sender_thread receiver receiver_thread era channel keyframe persist \
                stream wire block exchange session session_file schedule \
                platform/common platform/sender_linux platform/sender_mac
# (the platform files let it check for real-time priority, as the peer will, before the tests that need it)
MODS_link     = wire session exchange schedule channel block stream keyframe era persist \
                platform/common platform/sender_linux platform/sender_mac
MODS_scale    =
# test_threats.c #includes peer.c and the sender's and receiver's sources itself (to reach their per-packet
# functions): SIM_SOURCES, the files link_sim.h #includes.
MODS_threats  = engine_io_threads era exchange schedule channel keyframe session session_file block stream wire \
                persist platform/common platform/sender_linux platform/sender_mac
SIM_SOURCES   = $(SRC)/src/peer.c $(SRC)/src/sender.c $(SRC)/src/sender_thread.c $(SRC)/src/receiver.c \
                $(SRC)/src/receiver_thread.c

UNIT_BINS = $(UNIT_TESTS:%=test_%) test_modes_on
ASAN_BINS = $(UNIT_TESTS:%=test_%_asan)
TSAN_BINS = test_stream_tsan test_ring_tsan
HEADERS   = $(PRIM)/tests/check.h link_sim.h $(PRIM)/tests/test_main.h $(PRIM)/tests/test_seed.h $(wildcard $(SRC)/include/*.h) \
            $(wildcard $(CORE)/include/*.h) $(wildcard $(PRIM)/tests/vectors/*.h)

# Where a module's source is: the three shared with the guard are in $(CORE)/src, the rest in $(SRC)/src.
CORE_MODS = exchange session session_file schedule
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

link: test_link $(PEER)
	./test_link ./$(PEER) $(MODE_ARG)

interop: $(PEER)
	./interop.sh ./$(PEER) $(MODE_ARG)

scale: test_scale $(PEER_DBG)
	./test_scale ./$(PEER_DBG) $(SCALE_MODES) $(SCALE_ARGS)

threats: test_threats $(PEER_DBG)
	./test_threats ./$(PEER_DBG) $(MODE_ARG) $(THREATS_ARGS)

test_threats test_receiver test_receiver_asan test_golden test_golden_asan: $(SIM_SOURCES)

# The threat suite again, with the engine joined to the two diodes by the model of the FPGA's fixed-rate links
# (engine_io_links.c) in place of the mailboxes.  Offline only: the live scenarios run cdslink itself.
MODS_threats_links = $(filter-out engine_io_threads,$(MODS_threats))
threats-links: test_threats_links $(PEER_DBG)
	./test_threats_links ./$(PEER_DBG) --offline $(MODE_ARG) $(THREATS_ARGS)

# What a held-up engine costs for each queue length, on the link model, and on the mailboxes for comparison.
links-holdup: links_holdup links_holdup_mailboxes
	./links_holdup_mailboxes $(MODE_ARG)
	./links_holdup $(MODE_ARG)

links_holdup: links_holdup.c engine_io_links.c engine_io_links.h $(SIM_SOURCES) \
              $(call modpath,$(MODS_threats_links)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) -DENGINE_IO_LINKS $(LDFLAGS) $< engine_io_links.c $(call modpath,$(MODS_threats_links)) \
	    $(LIBCRYPTO) -o $@ -lm

links_holdup_mailboxes: links_holdup.c $(SIM_SOURCES) $(call modpath,$(MODS_threats)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(call modpath,$(MODS_threats)) $(LIBCRYPTO) -o $@ -lm

test_threats_links: test_threats.c engine_io_links.c engine_io_links.h $(SIM_SOURCES) \
                    $(call modpath,$(MODS_threats_links)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) -DENGINE_IO_LINKS $(LDFLAGS) $< engine_io_links.c $(call modpath,$(MODS_threats_links)) \
	    $(LIBCRYPTO) -o $@ -lm

bench-link: bench_link
	./bench_link $(MODE_ARG) $(BENCH_ARGS)

# bench_link.c, like test_threats.c, builds both ends from the program's sources (link_sim.h).
bench_link: bench_link.c $(SIM_SOURCES) \
            $(call modpath,$(MODS_threats)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(call modpath,$(MODS_threats)) $(LIBCRYPTO) -o $@ -lm

# demo_record.c, like test_threats.c, builds both ends from the program's sources (link_sim.h).
DEMO_SOURCE ?= $(shell git describe --always --dirty 2>/dev/null || echo unknown)
DEMO_DATE   ?= $(shell date -u +%F)

demo_record: demo_record.c $(SIM_SOURCES) \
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
	$(MAKE) -C $(PRIM) BACKEND=$(BACKEND)
force:

test_%: test_%.c $$(call modpath,$$(MODS_$$*)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(call modpath,$(MODS_$*)) $(LIBCRYPTO) -o $@ -lm

test_%_asan: test_%.c $$(call modpath,$$(MODS_$$*)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(ASAN_CFLAGS) $(LDFLAGS) $< $(call modpath,$(MODS_$*)) $(LIBCRYPTO) -o $@

test_%_tsan: test_%.c $$(call modpath,$$(MODS_$$*)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(TSAN_CFLAGS) $(LDFLAGS) $< $(call modpath,$(MODS_$*)) $(LIBCRYPTO) -o $@

# test_modes is built as the program is shipped, so constants.h's own setting is what it tests.
# test_modes_on is the same test with the switch on, which is how the programs for CLASSICAL=1 are built.
test_modes test_modes_asan test_modes_on: $(SRC)/main.c
test_modes_on: test_modes.c $(call modpath,$(MODS_modes)) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(CLASSICAL_ON) -DEXPECT_CLASSICAL_MODE=1 $(LDFLAGS) $< $(call modpath,$(MODS_modes)) $(LIBCRYPTO) -o $@ -lm

# The program under test (one end of the link), built here from its sources.
LINK_SOURCES = $(SRC)/main.c $(SRC)/src/peer.c $(SRC)/src/engine_io_threads.c $(SRC)/src/sender.c \
               $(SRC)/src/sender_thread.c $(SRC)/src/receiver.c $(SRC)/src/receiver_thread.c $(SRC)/src/era.c \
               $(SRC)/src/channel.c $(SRC)/src/keyframe.c $(SRC)/src/persist.c $(SRC)/src/stream.c \
               $(SRC)/src/wire.c $(SRC)/src/block.c \
               $(CORE)/src/exchange.c $(CORE)/src/session.c $(CORE)/src/session_file.c $(CORE)/src/schedule.c \
               $(SRC)/src/platform/common.c $(SRC)/src/platform/sender_linux.c $(SRC)/src/platform/sender_mac.c
cdslink: $(LINK_SOURCES) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $(LINK_SOURCES) $(LIBCRYPTO) -o $@

# The same program with its statistics compiled in, which the scaling sweep reads.
cdslink_dbg: $(LINK_SOURCES) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) -DDEBUG $(LDFLAGS) $(LINK_SOURCES) $(LIBCRYPTO) -o $@

# The two programs again with classical mode switched on, for the runs CLASSICAL=1 asks for.
cdslink_classical: $(LINK_SOURCES) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(CLASSICAL_ON) $(LDFLAGS) $(LINK_SOURCES) $(LIBCRYPTO) -o $@

cdslink_classical_dbg: $(LINK_SOURCES) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(CLASSICAL_ON) -DDEBUG $(LDFLAGS) $(LINK_SOURCES) $(LIBCRYPTO) -o $@

clean:
	rm -rf $(UNIT_BINS) $(ASAN_BINS) $(TSAN_BINS) test_link test_scale test_threats test_threats_links links_holdup links_holdup_mailboxes bench_link demo_record \
	       cdslink cdslink_dbg cdslink_classical cdslink_classical_dbg *.dSYM

.PHONY: all test unit link interop scale threats threats-links links-holdup bench-link demo-data asan tsan clean force $(UNIT_TESTS)
