# Makefile -- runs every test suite in this repository, one after the other.
#
#   make test     primitives tests (10 programs), then the fixed_rate_sender tests
#                 (FIFO unit tests, then the end-to-end link tests on loopback)
#   make asan     the sanitizer builds of both suites
#   make clean    remove what the suites built
#
# Each suite runs to completion even if an earlier one failed; the exit status
# is non-zero if any of them failed.  See primitives/README.md and
# fixed_rate_sender/tests/README.md for what the suites check.

SUITES = primitives fixed_rate_sender/tests

test:
	@status=0; for d in $(SUITES); do echo "#### $$d"; $(MAKE) -C $$d test || status=1; echo; done; exit $$status

asan:
	@status=0; for d in $(SUITES); do echo "#### $$d (asan)"; $(MAKE) -C $$d asan || status=1; echo; done; exit $$status

clean:
	@for d in $(SUITES); do $(MAKE) -C $$d clean; done

.PHONY: test asan clean
