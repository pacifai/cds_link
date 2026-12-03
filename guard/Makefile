# Makefile -- the guard: the host-accelerator link, protocol version 10.
#
#   make              build softguard (one guard as a program, the C model standing in for hardware)
#                     and ../tools/guard_keygen (makes a guard pair's key files)
#   make test         the unit tests, then the guard pair (both in this process, no network)
#   make threats      the threat suite: one scenario per adversary capability, on a guard pair
#   make demo         two softguard processes over a local socket carry TLPs both ways (tests/demo.sh)
#   make bench        how fast the guard is: the cipher per cell (against OpenSSL's hardware AES if its
#                     headers are found; OPENSSL=no to skip), one era's key exchange, the whole model, memory; then,
#                     with the cipher replaced by a copy, the datapath's logic per cell, the throughput
#                     ratio R measured on the model, and latency in cell times by load.  About two
#                     minutes; BENCH_ARGS=--quick for a few seconds
#   make demo-data    record the runs the guard replay demo shows (tests/demo_record.c) into
#                     ../demos/guard/data; check them with python3 ../tools/demo_check.py ../demos/guard
#   make asan         every test under AddressSanitizer + UndefinedBehaviorSanitizer
#   make clean        remove what make built
#
# One test program per part; `make NAME` builds and runs one:
#   cell       the wire format: sealing, opening, HELLO, control messages; vs the Python reference
#   tlp        TLP lengths and kinds; the TLPs the guard builds
#   datapath   lanes and key hand-over, packing across cells, flow control, what ends a run
#   governor   the policy: classes, the cap, sealed records, restore, the allow-list
#   keys       the shared core in the guard's mode: exchange, identities, schedule; vs the Python reference
#   pair       two guards end to end: bring-up, data, an era key every era, restarts, late keys
#
# Vectors come from ref_python/guard_ref.py through `make -C ../core/primitives vectors-v10`.

CC        = cc
PRIM      = ../core/primitives
CORE      = ../core
include $(PRIM)/backend.mk
CFLAGS    = -std=c11 -O2 -g -Wall -Wextra -Iinclude -Imodel -Ifw -Isoftguard -Itests \
            -I$(CORE)/include -I$(PRIM)/include -I$(PRIM)/tests \
            -DCRYPTO_BACKEND='"$(BACKEND_NAME)"'
LIBCRYPTO = $(PRIM)/libcdscrypto.a

MODEL   = model/tlp.c model/cell.c model/policy.c model/datapath.c model/governor.c model/csr.c
FW      = fw/fw.c $(CORE)/src/exchange.c $(CORE)/src/schedule.c $(CORE)/src/session.c
HEADERS = $(wildcard include/*.h model/*.h fw/*.h softguard/*.h tests/*.h) $(wildcard $(CORE)/include/*.h) \
          $(PRIM)/tests/check.h $(PRIM)/tests/test_main.h $(wildcard $(PRIM)/tests/vectors/*.h)

TESTS     = cell tlp datapath governor keys pair
TEST_BINS = $(TESTS:%=tests/test_%)
ASAN_BINS = $(TESTS:%=tests/test_%_asan) tests/test_threats_asan
ASAN_CFLAGS = -O1 -fno-omit-frame-pointer -fsanitize=address,undefined

# OpenSSL, for the benchmark's comparison only: found by pkg-config (on the PATH, or MacPorts' or
# Homebrew's when the PATH has none), or in /usr/include.
PKG_CONFIG ?= $(firstword $(shell command -v pkg-config 2>/dev/null) \
                          $(wildcard /opt/local/bin/pkg-config /opt/homebrew/bin/pkg-config /usr/local/bin/pkg-config))
OPENSSL ?= $(shell ($(PKG_CONFIG) --exists openssl 2>/dev/null || test -f /usr/include/openssl/evp.h) && echo yes || echo no)
ifeq ($(OPENSSL),yes)
OPENSSL_CFLAGS = -DHAVE_OPENSSL $(shell $(PKG_CONFIG) --cflags openssl 2>/dev/null)
OPENSSL_LIBS   = $(shell $(PKG_CONFIG) --libs-only-L openssl 2>/dev/null) -lcrypto
endif

all: softguard/softguard ../tools/guard_keygen

test: $(TEST_BINS)
	@status=0; for t in $(TEST_BINS); do echo "== $$t"; ./$$t || status=1; echo; done; exit $$status

$(TESTS): %: tests/test_%
	./tests/test_$*

threats: tests/test_threats
	./tests/test_threats $(THREATS_ARGS)

demo: softguard/softguard ../tools/guard_keygen
	sh tests/demo.sh softguard/softguard

bench: tests/bench_guard tests/bench_guard_logic
	./tests/bench_guard $(BENCH_ARGS)
	./tests/bench_guard_logic $(BENCH_ARGS)

# The reference build, and the logic build with the cipher replaced by a copy (model/cell.c).
tests/bench_guard: tests/bench_guard.c $(MODEL) $(FW) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(OPENSSL_CFLAGS) $< $(MODEL) $(FW) $(LIBCRYPTO) $(OPENSSL_LIBS) -o $@

tests/bench_guard_logic: tests/bench_guard.c $(MODEL) $(FW) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) -DGUARD_BENCH_NULL_CIPHER $< $(MODEL) $(FW) $(LIBCRYPTO) -o $@

# The replay demo's recorder and its data (demos/README.md).  Not `demo`, which is the softguard demo above.
DEMO_SOURCE ?= $(shell git describe --always --dirty 2>/dev/null || echo unknown)
DEMO_DATE   ?= $(shell date -u +%F)

tests/demo_record: tests/demo_record.c $(MODEL) $(FW) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $< $(MODEL) $(FW) $(LIBCRYPTO) -o $@

demo-data: tests/demo_record
	mkdir -p ../demos/guard/data
	./tests/demo_record --out ../demos/guard/data --source "$(DEMO_SOURCE)" --date "$(DEMO_DATE)"

asan: $(ASAN_BINS)
	@status=0; for t in $(ASAN_BINS); do echo "== $$t"; ./$$t || status=1; echo; done; exit $$status

$(LIBCRYPTO): force
	$(MAKE) -C $(PRIM) BACKEND=$(BACKEND)
force:

softguard/softguard: softguard/main.c $(MODEL) $(FW) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) softguard/main.c $(MODEL) $(FW) $(LIBCRYPTO) -o $@

../tools/guard_keygen: ../tools/guard_keygen.c softguard/keygen.h $(LIBCRYPTO)
	$(CC) $(CFLAGS) ../tools/guard_keygen.c $(LIBCRYPTO) -o $@

tests/test_%: tests/test_%.c $(MODEL) $(FW) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $< $(MODEL) $(FW) $(LIBCRYPTO) -o $@

tests/test_%_asan: tests/test_%.c $(MODEL) $(FW) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(ASAN_CFLAGS) $< $(MODEL) $(FW) $(LIBCRYPTO) -o $@

clean:
	rm -rf softguard/softguard ../tools/guard_keygen tests/bench_guard tests/bench_guard_logic $(TEST_BINS) tests/test_threats tests/demo_record $(ASAN_BINS) tests/*.dSYM softguard/*.dSYM

.PHONY: all test threats demo demo-data bench asan clean force $(TESTS)
