# Makefile -- every build and test target in this repository, from one place.
#
#   make help        this list
#   make             build everything: core/primitives/libcdscrypto.a, edge/cdslink (the edge link),
#                    guard/softguard/softguard (the guard) and tools/guard_keygen
#
# Both links
#   make tests       every test, check and measurement below, one after another: short-tests,
#                    long-tests, crosscheck, srctest, asan, tsan, interop, threats, threats-links,
#                    fpga-pkg-check, fpga-sim, scale, bench, bench-link, guard-threats, guard-demo, guard-bench,
#                    demo-check.  Takes as long as all of them together, and needs what each one needs:
#                    real-time priority for the edge link's, a Python with numpy, cryptography and kyber-py
#                    for interop (PY=...) and guard-demo's last step (PYTHON=...), Verilator for fpga-sim.
#                    Not the proofs (make proofs).
#                    Each one's output is kept in test-logs/ (TEST_LOGS=...), and a summary report
#                    ends the run: per target, ok or failed, and the tests, threat scenarios and
#                    checks it ran, passed, failed, skipped or reported as documented gaps.
#                    RUN_TESTS="short-tests asan" runs only those.  The tests' random inputs differ
#                    from run to run; the report ends with the run's seed, and TEST_SEED=n repeats it
#   make test-summary  that report again, from the logs of the last `make tests`
#   make short-tests every test suite, in order: the primitives (15 programs, then the 8 whose code
#                    differs between backends again against src/), the edge link's unit tests (13
#                    programs), the guard's (6 programs), then the edge link's end-to-end tests (two
#                    real peers over loopback)
#   make unit        the same without the end-to-end tests: no network, no real-time priority needed
#   make asan        the sanitizer builds (AddressSanitizer + UndefinedBehaviorSanitizer): every
#                    primitives test program with the vendored code, every edge and guard unit test,
#                    the guard's threat suite
#   make long-tests  the primitives tests over far more inputs (about three minutes)
#   make crosscheck  core/primitives/src against the vendored third-party libraries
#   make srctest     the primitives suite against the in-house code (BACKEND=src)
#   make bench       microseconds per primitive operation
#   make vectors     regenerate core/primitives/tests/vectors/*.h from the Python reference in ref_python/:
#                    the edge link's (secure_link.py), then the guard's (guard_ref.py; ACVP=DIR adds
#                    NIST's ML-KEM-1024 vectors).  Needs numpy, cryptography and kyber-py;
#                    PYTHON=... selects the interpreter
#   make clean       remove everything the Makefiles built
#
# By default (BACKEND=lib) the primitives come from the vendored third-party libraries where one exists,
# and from core/primitives/src otherwise.  BACKEND=src, added to any target (`make BACKEND=src short-tests`),
# builds and tests everything with the in-house code instead.
#
# The edge link (protocol version 9: a weight enclave and its agents, or data centers; designed for the open Internet)
#   make link        its end-to-end tests only (need real-time priority; see below)
#   make tsan        its lock-free mailboxes (stream, ring) under ThreadSanitizer
#   make interop     the C peer against the Python reference (needs the Python above; see
#                    edge/tests/interop.sh and the PY variable)
#   make threats     its threat suite (the C counterpart of ref_python/link_tests.py threats): one
#                    scenario per adversary capability, reported PASS, GAP (a documented weakness) or
#                    FAIL.  Not part of `make short-tests`; needs real-time priority like `make link`;
#                    THREATS_ARGS="--offline" passes options
#   make threats-links  the simulated scenarios of that suite on the model of the FPGA's fixed-rate links
#                    (PROTOCOL-edge.md 6.3) in place of the mailboxes; `make links-holdup` measures what
#                    a held-up engine costs for each length of the links' queues
#   make fpga-pkg    regenerate the FPGA's RTL package (edge/fpga/rtl/pkg/cds_edge_pkg.sv) from the C headers;
#                    `make fpga-pkg-check` fails if the committed package is out of date
#   make fpga-sim    the FPGA's checks and Verilator tests (edge/fpga/README.md): the package check,
#                    lint, then each written RTL module of edge/fpga/rtl against the C it copies, and a
#                    summary report like `make tests`'.  Needs Verilator, on PATH or in ~/homebrew/bin
#                    (VERILATOR=...); part of `make tests`
#   make fpga-sync   each RTL module whose copied C file has changed since the module was last checked
#                    against it (edge/fpga/SYNC)
#   make scale       throughput and latency of two C peers over loopback as the forward rate steps up
#                    (a measurement, not part of `make short-tests`; SCALE_ARGS="--pps-list 1000,2000" passes options)
#   make bench-link  processor time per packet on the link's own paths and per era's key exchange:
#                    Table 3 of docs/Overview.pptx for the C
#   make budget      what can leave an enclave by its edge links (tools/link_budget.py): each link on
#                    the wire and as application data, the sum, the time the weights would take, and
#                    whether the protocol's guarantees hold at each link's rates.  BUDGET_ARGS names the
#                    links: BUDGET_ARGS="--hold-days 365 enclave:250:2000 external:220:500"
#   make CLASSICAL=1 link    the end-to-end tests in classical mode (deprecated and switched off, so
#                    nothing runs them unless asked); CLASSICAL=1 also works with interop, threats,
#                    scale and bench-link (see edge/tests/README.md)
#
# The guard (protocol version 10: host to accelerator, over PCIe)
#   make guard          its unit tests and the guard pair (both guards in one process; a part of
#                       `make short-tests` and `make unit`)
#   make guard-threats  its threat suite: 31 scenarios on a guard pair, about a minute, no privileges
#                       (THREATS_ARGS="Dropping Replaying" runs the scenarios so named)
#   make guard-demo     two softguard processes over a local TCP port carry TLPs both ways, and the
#                       Python reference opens the records the C guard sealed
#   make rcalc          the guard's budgets: throughput ratio, cell time, key usage, the cap
#   make guard-bench    how fast the guard is: the cipher per cell (against OpenSSL's hardware AES when found),
#                       one era's key exchange, the whole model, memory; then the datapath's work per cell,
#                       the throughput ratio measured on the model, and latency in cell times by load
#                       (about two minutes; BENCH_ARGS=--quick for seconds)
#
# Proofs
#   make proofs      the Lean 4 proofs of both links (formal/): builds them, then prints the axioms behind
#                    every main theorem, failing if any uses an axiom beyond Lean's three standard ones
#                    (needs Lean 4.36.0 through elan; LAKE=... names lake)
#
# Demos (demos/: replays of recorded runs, an untouched wire beside an attacked one; see demos/README.md)
#   make demo-data   record both demos: builds edge/tests/demo_record and guard/tests/demo_record and writes
#                    the traces to demos/edge/data and demos/guard/data (under a minute, no privileges)
#   make demo-check  validate every recorded trace against the trace format in demos/README.md
#   make demos       both of the above, then demos/dist: one folder to host and one self-contained page
#                    per demo (DEMO_BUNDLE_ARGS passes options to tools/demo_bundle.py)
#   To publish them unlisted inside another site (demo.pacif.ai): python3 tools/demo_publish.py --into DIR
#
# A suite runs to completion even when an earlier one failed; the exit status is non-zero if any
# failed.  Each directory's own Makefile runs its suite alone (core/primitives/README.md,
# edge/tests/README.md, guard/README.md).
#
# The edge link's end-to-end tests run the real peer.  Without real-time priority and locked memory
# its transmit thread warns and may miss the timing checks.  On macOS an ordinary user usually has
# both.  On Linux, run the tests as root (`sudo make link`) or raise the limits:
#     ulimit -r 50; ulimit -l unlimited

PRIM = core/primitives
LINK = edge
LINK_TESTS = $(LINK)/tests
GUARD = guard
PYTHON ?= python3
LAKE ?= $(shell command -v lake 2>/dev/null || echo $(HOME)/.elan/bin/lake)

# Runs one make target in each listed directory, continuing past failures.
define run_in
	@status=0; for d in $(1); do echo "#### $$d: make $(2)"; $(MAKE) -C $$d $(2) || status=1; echo; done; exit $$status
endef

all:
	$(MAKE) -C $(PRIM)
	$(MAKE) -C $(LINK)
	$(MAKE) -C $(GUARD)

help:
	@sed -n '2,/^$$/p' Makefile | sed 's/^# \{0,1\}//'

# Every test target, in this order; each runs even when one before it failed.
ALL_TESTS = short-tests long-tests crosscheck srctest asan tsan interop threats threats-links fpga-pkg-check fpga-sim scale bench bench-link \
            guard-threats guard-demo guard-bench demo-check

# RUN_TESTS selects some of them (`make tests RUN_TESTS="short-tests asan"`); TEST_LOGS is where each one's
# output (TARGET.log), exit status and time are kept for the summary report (tools/test_summary.py).  Not
# named TESTS: a variable given on the command line reaches every sub-make, and guard/Makefile and
# core/primitives/Makefile have a TESTS of their own.
RUN_TESTS ?= $(ALL_TESTS)
TEST_LOGS ?= test-logs

# The seed of the tests' random inputs (core/primitives/tests/test_seed.h for the C suites,
# edge/fpga/sim/tb_common.h for the FPGA testbenches): TEST_SEED if given, else a fresh one for each
# run of make, passed to every test program and printed with the summary.  Tests that compare with
# recorded answers, the benchmarks and the demos' recorders keep fixed inputs.
ifeq ($(origin TEST_SEED),undefined)
TEST_SEED := $(shell od -An -N8 -tu8 /dev/urandom | tr -d ' ')
endif
export TEST_SEED

tests:
	@mkdir -p "$(TEST_LOGS)"; rm -f "$(TEST_LOGS)"/*.log "$(TEST_LOGS)"/*.status "$(TEST_LOGS)"/*.seconds \
	"$(TEST_LOGS)"/summary.txt; \
	echo "Seed of the random inputs: TEST_SEED=$(TEST_SEED) (give it to make to repeat them)" > "$(TEST_LOGS)/notes"; \
	for t in $(RUN_TESTS); do echo "######## make $$t"; start=$$(date +%s); \
	{ $(MAKE) $$t; echo $$? > "$(TEST_LOGS)/$$t.status"; } 2>&1 | tee "$(TEST_LOGS)/$$t.log"; \
	echo $$(( $$(date +%s) - start )) > "$(TEST_LOGS)/$$t.seconds"; echo; done; \
	$(PYTHON) tools/test_summary.py "$(TEST_LOGS)" $(RUN_TESTS)

# The summary report of the last `make tests` again, from its logs.
test-summary:
	@$(PYTHON) tools/test_summary.py "$(TEST_LOGS)" $(RUN_TESTS)

short-tests:
	@status=0; $(MAKE) -C $(PRIM) test || status=1; echo; $(MAKE) -C $(LINK_TESTS) unit || status=1; echo; \
	$(MAKE) -C $(GUARD) test || status=1; echo; $(MAKE) -C $(LINK_TESTS) link || status=1; exit $$status

unit:
	@status=0; $(MAKE) -C $(PRIM) test || status=1; echo; $(MAKE) -C $(LINK_TESTS) unit || status=1; echo; \
	$(MAKE) -C $(GUARD) test || status=1; exit $$status

link:
	$(MAKE) -C $(LINK_TESTS) link

long-tests:
	$(MAKE) -C $(PRIM) longtest

crosscheck:
	$(MAKE) -C $(PRIM) crosscheck

srctest:
	$(MAKE) -C $(PRIM) test BACKEND=src

asan:
	$(call run_in,$(PRIM) $(LINK_TESTS) $(GUARD),asan)

tsan:
	$(MAKE) -C $(LINK_TESTS) tsan

interop:
	$(MAKE) -C $(LINK_TESTS) interop

scale:
	$(MAKE) -C $(LINK_TESTS) scale SCALE_ARGS="$(SCALE_ARGS)"

threats:
	$(MAKE) -C $(LINK_TESTS) threats THREATS_ARGS="$(THREATS_ARGS)"

threats-links:
	$(MAKE) -C $(LINK_TESTS) threats-links THREATS_ARGS="$(THREATS_ARGS)"

links-holdup:
	$(MAKE) -C $(LINK_TESTS) links-holdup

fpga-pkg:
	$(MAKE) -C edge/fpga pkg

fpga-pkg-check:
	$(MAKE) -C edge/fpga pkg-check

fpga-sim:
	$(MAKE) -C edge/fpga sim

fpga-sync:
	$(MAKE) -C edge/fpga sync

guard:
	$(MAKE) -C $(GUARD) test

guard-threats:
	$(MAKE) -C $(GUARD) threats THREATS_ARGS="$(THREATS_ARGS)"

guard-demo:
	$(MAKE) -C $(GUARD) demo

rcalc:
	$(PYTHON) tools/rcalc.py

guard-bench:
	$(MAKE) -C $(GUARD) bench BENCH_ARGS="$(BENCH_ARGS)"

proofs:
	@test -x "$(LAKE)" || { echo "make proofs: no lake at $(LAKE); install elan (formal/README.md) or set LAKE=..."; exit 1; }
	cd formal && "$(LAKE)" build && "$(LAKE)" env lean scripts/axioms.lean

demo-data:
	$(MAKE) -C $(LINK_TESTS) demo-data
	$(MAKE) -C $(GUARD) demo-data

demo-check:
	$(PYTHON) tools/demo_check.py demos/edge demos/guard

demos: demo-data demo-check
	$(PYTHON) tools/demo_bundle.py --out demos/dist $(DEMO_BUNDLE_ARGS)

bench:
	$(MAKE) -C $(PRIM) bench

bench-link:
	$(MAKE) -C $(LINK_TESTS) bench-link BENCH_ARGS="$(BENCH_ARGS)"

budget:
	$(PYTHON) tools/link_budget.py $(BUDGET_ARGS)

vectors:
	$(MAKE) -C $(PRIM) vectors
	$(MAKE) -C $(PRIM) vectors-v10

clean:
	$(MAKE) -C $(PRIM) clean
	$(MAKE) -C $(LINK) clean
	$(MAKE) -C edge/fpga clean
	$(MAKE) -C $(GUARD) clean

.PHONY: all help tests test-summary short-tests unit link long-tests crosscheck srctest asan tsan interop scale threats threats-links links-holdup fpga-pkg fpga-pkg-check fpga-sim fpga-sync guard guard-threats \
        guard-demo guard-bench rcalc proofs demo-data demo-check demos bench bench-link budget vectors clean
