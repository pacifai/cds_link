# Makefile -- every build and test target in this repository, from one place.
#
#   make help        this list
#   make             build everything: primitives/libcrypto.a and fixed_rate_sender/cdslink
#   make test        every test suite, in order: primitives (11 programs), then
#                    fixed_rate_sender unit tests (9 programs), then the end-to-end
#                    link tests (two real peers over loopback)
#   make unit        the unit tests only: primitives plus fixed_rate_sender/tests `unit`
#                    (no network, no real-time priority needed)
#   make link        the end-to-end tests only (need real-time priority; see below)
#   make longtest    the primitives tests over far more inputs (about a minute)
#   make crosscheck  primitives/src against the vendored third-party libraries
#   make libtest     the primitives suite against the third-party libraries (BACKEND=lib)
#   make asan        the sanitizer builds of both suites (AddressSanitizer + UndefinedBehaviorSanitizer):
#                    the primitives' Reed-Solomon, AEAD and ML-KEM tests, every fixed_rate_sender unit test
#   make tsan        the lock-free mailboxes (stream, ring) under ThreadSanitizer
#   make interop     the C programs against the Python reference in ../secure_cds_py
#                    (needs a Python with numpy, cryptography and kyber-py; see
#                    fixed_rate_sender/tests/interop.sh and the PY variable)
#   make scale       the live throughput and latency sweep: two C peers over loopback, the
#                    forward rate stepped up (a measurement, not part of `make test`;
#                    SCALE_ARGS="--modes pq --pps-list 1000,2000" passes options)
#   make threats     the threat suite, the counterpart of ../secure_cds_py/link_tests.py threats: one
#                    scenario per adversary capability, both modes, reported PASS, GAP (a documented
#                    weakness) or FAIL (not part of `make test`; needs real-time priority like `make link`;
#                    THREATS_ARGS="pq --offline" passes options)
#   make bench       microseconds per primitive operation
#   make bench-link  processor time per packet on the link's own paths and per era's key exchange,
#                    both ends in one process: Tables 1 and 3 of Overview.pptx for the C
#                    (the counterpart of ../secure_cds_py/link_tests.py bench; BENCH_ARGS="pq" picks a mode)
#   make vectors     regenerate primitives/tests/vectors/*.h from ../secure_cds_py
#                    (PYTHON=... selects the interpreter)
#   make clean       remove everything the Makefiles built
#
# A suite runs to completion even when an earlier one failed; the exit status
# is non-zero if any failed.  Each directory's own Makefile runs its suite alone
# (see primitives/README.md and fixed_rate_sender/tests/README.md).
#
# The link tests run the real peer, whose transmit thread warns, and may miss the timing checks,
# without real-time priority and locked memory.  On macOS an ordinary user usually has both.  On
# Linux, run them as root (`sudo make link`) or raise the limits:
#     ulimit -r 50; ulimit -l unlimited

PRIM = primitives
LINK = fixed_rate_sender
LINK_TESTS = $(LINK)/tests

# Runs one make target in each listed directory, continuing past failures.
define run_in
	@status=0; for d in $(1); do echo "#### $$d: make $(2)"; $(MAKE) -C $$d $(2) || status=1; echo; done; exit $$status
endef

all:
	$(MAKE) -C $(PRIM)
	$(MAKE) -C $(LINK)

help:
	@sed -n '2,/^$$/p' Makefile | sed 's/^# \{0,1\}//'

test:
	$(call run_in,$(PRIM) $(LINK_TESTS),test)

unit:
	@status=0; $(MAKE) -C $(PRIM) test || status=1; echo; $(MAKE) -C $(LINK_TESTS) unit || status=1; exit $$status

link:
	$(MAKE) -C $(LINK_TESTS) link

longtest:
	$(MAKE) -C $(PRIM) longtest

crosscheck:
	$(MAKE) -C $(PRIM) crosscheck

libtest:
	$(MAKE) -C $(PRIM) test BACKEND=lib

asan:
	$(call run_in,$(PRIM) $(LINK_TESTS),asan)

tsan:
	$(MAKE) -C $(LINK_TESTS) tsan

interop:
	$(MAKE) -C $(LINK_TESTS) interop

scale:
	$(MAKE) -C $(LINK_TESTS) scale SCALE_ARGS="$(SCALE_ARGS)"

threats:
	$(MAKE) -C $(LINK_TESTS) threats THREATS_ARGS="$(THREATS_ARGS)"

bench:
	$(MAKE) -C $(PRIM) bench

bench-link:
	$(MAKE) -C $(LINK_TESTS) bench-link BENCH_ARGS="$(BENCH_ARGS)"

vectors:
	$(MAKE) -C $(PRIM) vectors

clean:
	$(MAKE) -C $(PRIM) clean
	$(MAKE) -C $(LINK) clean

.PHONY: all help test unit link longtest crosscheck libtest asan tsan interop scale threats bench bench-link vectors clean
