# Makefile -- builds the crypto library and runs its tests.
#
#   make                 build libcdscrypto.a, by default from the vendored third-party libraries
#   make test            build and run every test program (one per module, the ML-KEM-768 API
#                        test and the cross-check); under the default backend, the programs whose
#                        code differs between the backends (SRC_PASS) then run again against src/.
#                        First, check-shared checks the RFC 6234 SHA objects (see below)
#   make longtest        the same tests over more inputs, longer messages and more seeds, and
#                        single calls over 2 and 4 GiB (about three minutes); built in $(BUILD)/long
#   make crosscheck      build and run tests/test_crosscheck.c alone: src/ against the libraries
#   make asan            `make test` with every object, the vendored libraries' included, built
#                        with AddressSanitizer and UBSan, where any report fails the program;
#                        built in build/asan/
#   make bench           microseconds per operation, in the units of Overview.pptx slide 11
#   make vectors         regenerate tests/vectors/*.h from the Python reference
#                        (needs PYTHON with numpy, cryptography and kyber-py; see tests/gen_vectors.py)
#   make clean           remove what make built
#
# BACKEND selects the code behind the API (backend.mk).  By default (BACKEND=lib) libcdscrypto.a
# is built from the vendored third-party libraries (see third_party/README.md), with the modules
# they have no counterpart for from src/.  BACKEND=src may be added to any target above
# (`make BACKEND=src`, `make test BACKEND=src`, `make bench BACKEND=src`, ...) to build it from
# the in-house code in src/ instead.  Every test program and the benchmark print a "Backend:"
# line first, naming the code they are linked with.
#
# Each backend's archive is built in its own directory; libcdscrypto.a here, which the edge link
# and the guard link, is a copy of the selected one, replaced whenever BACKEND changes so that
# everything linked with it is relinked.
#
# The CHECK macros the tests use are in tests/check.h, shared with ../../edge/tests and ../../guard/tests.
# test_mlkem768 reaches its module's static functions by including
# src/mlkem768.c, so it has its own rules below: it links keccak alone,
# since libcdscrypto.a would duplicate the module's public symbols.
# test_mlkem768_api links the archive instead, so that under the default
# backend it tests the vendored ML-KEM and the input checks the shims add.
# test_crosscheck is always built from src/ plus the libraries, whatever
# BACKEND is, since comparing the libraries with themselves proves nothing.
# Each backend builds in its own directory (build/ or build/lib/; build/asan/
# and build/asan/lib/ with the sanitizers) so that switching never mixes objects.

CC      = cc
AR      = ar
PYTHON  = python3
PY_REF  = ../../ref_python         # the Python reference (see ../../ref_python/README.md)
LONG    = 0

# SANITIZE=1, which `make asan` sets, builds everything with the sanitizers, in build/asan/.
SANITIZE = 0
ifeq ($(SANITIZE),1)
SANITIZER_FLAGS = -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined
SANITIZED       = ; AddressSanitizer and UBSan
BUILD_ROOT      = build/asan
else
BUILD_ROOT      = build
endif
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Iinclude $(SANITIZER_FLAGS)

include backend.mk

MODULES = gf256 rs sha256 hmac_sha256 hkdf_sha256 chacha20 poly1305 chacha20poly1305 keccak x25519 mlkem768 kdf \
          aes256gcm mlkem1024
SOURCES = $(MODULES:%=src/%.c)
HEADERS = include/bytes.h $(MODULES:%=include/%.h)

# --- The vendored libraries (third_party/README.md) -------------------------

# The RFC's hmac.c reaches SHA-256 through usha.c, which links every SHA in the RFC.  Its hkdf.c is
# not built: libprims.c computes HKDF over the RFC's HMAC, since hkdf() takes its lengths as ints.
VENDOR_SOURCES = third_party/monocypher/monocypher.c \
                 third_party/rfc6234/sha1.c third_party/rfc6234/sha224-256.c third_party/rfc6234/sha384-512.c \
                 third_party/rfc6234/usha.c third_party/rfc6234/hmac.c \
                 third_party/xkcp/Keccak-readable-and-compact.c \
                 $(wildcard third_party/kyber/*.c)
# -D_DEFAULT_SOURCE is for the Kyber reference's randombytes.c: it defines _GNU_SOURCE after its
# first #includes, too late for the Linux headers under -std=c11, and would call syscall()
# undeclared (a warning from older compilers, an error from gcc 14 and clang 16).  Nothing here
# calls that function.
VENDOR_CFLAGS  = -std=c11 -O2 -D_DEFAULT_SOURCE -DKYBER_K=3 $(SANITIZER_FLAGS)   # their code, their warnings: not held to -Wall -Wextra
ADAPTER_CFLAGS = $(CFLAGS) -Ithird_party

# What each program prints on its "Backend:" line.  test_mlkem768, test_mlkem1024 and
# test_crosscheck always compile src/ directly, so they name their own.
SRC_NAME = in-house code (src/)

ifeq ($(BACKEND),lib)
BUILD       = $(BUILD_ROOT)/lib
OWN_MODULES = gf256 rs kdf aes256gcm mlkem1024 # protocol-specific, or with no vendored counterpart behind this API
LIB_OBJECTS = $(OWN_MODULES:%=$(BUILD)/%.o) $(BUILD)/third_party/shims.o $(BUILD)/third_party/libprims.o \
              $(VENDOR_SOURCES:%.c=$(BUILD)/%.o)
else
BUILD       = $(BUILD_ROOT)
LIB_OBJECTS = $(MODULES:%=$(BUILD)/%.o)
endif
LIBCRYPTO   = $(BUILD)/libcdscrypto.a

VENDOR_OBJECTS = $(VENDOR_SOURCES:%.c=$(BUILD)/%.o)

# `make longtest` reruns `make test` with LONG=1 and TEST_BUILD=$(BUILD)/long, so the long
# binaries sit beside the normal ones and share the same library.
TEST_BUILD   = $(BUILD)
TESTS        = bytes gf256 rs sha256 hkdf chacha20poly1305 keccak x25519 mlkem768 mlkem768_api kdf crosscheck \
               aes256gcm mlkem1024 residue
TEST_BINS    = $(TESTS:%=$(TEST_BUILD)/test_%)
TEST_HEADERS = tests/test_main.h tests/test_seed.h tests/check.h $(wildcard tests/vectors/*.h)
TEST_CFLAGS  = $(CFLAGS) -Itests -DLONG_TEST=$(LONG)

# The programs whose code differs between the backends: `make test` under the default backend
# runs them a second time, against src/.  (gf256, rs, aes256gcm and the programs that always
# build from src/ run the same code either way.)  Not under `make longtest`.
SRC_PASS     = $(filter sha256 hkdf chacha20poly1305 keccak x25519 mlkem768_api kdf residue,$(TESTS))
ifeq ($(BACKEND)$(LONG),lib0)
THEN_SRC     = $(SRC_PASS)
endif

all: libcdscrypto.a

$(LIBCRYPTO): $(LIB_OBJECTS)
	$(AR) rcs $@ $^

# The archive the edge link and the guard link: the selected backend's, copied again when it is rebuilt
# or when BACKEND changes (backend.stamp is rewritten only then).
libcdscrypto.a: $(LIBCRYPTO) backend.stamp
	cp $(LIBCRYPTO) $@

backend.stamp: force
	@echo $(BACKEND) | cmp -s - $@ || echo $(BACKEND) > $@

force:

$(BUILD)/%.o: src/%.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

# The erasure code's constant-time GF(256) multiply (gf_mul_add_row) is a byte loop that is fast
# only once the compiler vectorizes it, which gcc does at -O3 but not -O2 (about 25 times slower).
# The output is the same; the loop stays branch-free.
$(BUILD)/gf256.o $(BUILD)/rs.o: CFLAGS += -O3
$(BUILD)/gf256.o $(BUILD)/rs.o: Makefile

$(BUILD)/third_party/shims.o: third_party/shims.c third_party/libprims.h $(HEADERS)
	@mkdir -p $(@D)
	$(CC) $(ADAPTER_CFLAGS) -c $< -o $@

$(BUILD)/third_party/libprims.o: third_party/libprims.c third_party/libprims.h
	@mkdir -p $(@D)
	$(CC) $(ADAPTER_CFLAGS) -c $< -o $@

$(BUILD)/third_party/%.o: third_party/%.c
	@mkdir -p $(@D)
	$(CC) $(VENDOR_CFLAGS) -c $< -o $@

$(BUILD):
	mkdir -p $(BUILD)

# --- Tests ------------------------------------------------------------------

# The RFC 6234 SHA files keep a scratch variable, addTemp, at file scope (third_party/README.md,
# "A shared variable in the RFC's SHA code"), which every hashing thread would share.  An
# optimizing compiler removes it; check-shared fails if an object built for the library still
# has it, or if nm cannot list an object's symbols.  Under BACKEND=src there is nothing to check.
NM = nm
ifeq ($(BACKEND),lib)
RFC_SHA_OBJECTS = $(BUILD)/third_party/rfc6234/sha224-256.o $(BUILD)/third_party/rfc6234/sha1.o \
                  $(BUILD)/third_party/rfc6234/sha384-512.o
endif

check-shared: $(RFC_SHA_OBJECTS)
	@for o in $(RFC_SHA_OBJECTS); do \
	    symbols=`$(NM) $$o` || { echo "check-shared: FAILED: cannot run $(NM) on $$o"; exit 1; }; \
	    echo "$$symbols" | grep -q -E ' T _?SHA(1|256|512)Input$$' \
	        || { echo "check-shared: FAILED: cannot read the symbols of $$o"; exit 1; }; \
	    if echo "$$symbols" | grep -q -E ' _?addTemp$$'; then \
	        echo "check-shared: FAILED: $$o keeps the variable addTemp, which every thread that hashes shares"; \
	        echo "              (third_party/README.md, \"A shared variable in the RFC's SHA code\")"; \
	        exit 1; \
	    fi; \
	done; \
	if [ -n "$(RFC_SHA_OBJECTS)" ]; then echo "== check-shared: no addTemp in the RFC 6234 SHA objects"; echo; fi

test: check-generated check-shared $(TEST_BINS)
	@status=0; for t in $(TEST_BINS); do echo "== $$t"; ./$$t || status=1; echo; done; \
	if [ -n "$(THEN_SRC)" ]; then \
	    echo "#### Again against src/ (BACKEND=src): the programs whose code differs between the backends"; echo; \
	    $(MAKE) --no-print-directory test BACKEND=src TESTS="$(THEN_SRC)" || status=1; \
	fi; exit $$status

# src/mlkem1024.c and include/mlkem1024.h are written from the 768 files by gen_mlkem1024.py.
generated:
	$(PYTHON) -I gen_mlkem1024.py

check-generated:
	@$(PYTHON) -I gen_mlkem1024.py --check

longtest: $(LIBCRYPTO)
	$(MAKE) test LONG=1 TEST_BUILD=$(BUILD)/long

$(TEST_BUILD)/test_%: tests/test_%.c $(LIBCRYPTO) $(TEST_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(TEST_CFLAGS) -DCRYPTO_BACKEND='"$(BACKEND_NAME)$(SANITIZED)"' $< $(LIBCRYPTO) -o $@

$(TEST_BUILD)/test_mlkem768: tests/test_mlkem768.c src/mlkem768.c $(BUILD)/keccak.o $(HEADERS) $(TEST_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(TEST_CFLAGS) -DCRYPTO_BACKEND='"$(SRC_NAME); this test always builds from src/$(SANITIZED)"' \
	      $< $(BUILD)/keccak.o -o $@

# test_mlkem1024 includes src/mlkem1024.c in the same way, and compares it with the vendored
# reference built for ML-KEM-1024 (KYBER_K=4), which has its own object directory.
KYBER1024_OBJECTS = $(patsubst third_party/kyber/%.c,$(BUILD)/kyber1024/%.o,$(wildcard third_party/kyber/*.c))

$(BUILD)/kyber1024/%.o: third_party/kyber/%.c
	@mkdir -p $(@D)
	$(CC) -std=c11 -O2 -D_DEFAULT_SOURCE -DKYBER_K=4 $(SANITIZER_FLAGS) -c $< -o $@   # the flags of VENDOR_CFLAGS, with k = 4

$(TEST_BUILD)/test_mlkem1024: tests/test_mlkem1024.c src/mlkem1024.c $(BUILD)/keccak.o $(BUILD)/sha256.o \
                              $(KYBER1024_OBJECTS) $(HEADERS) $(TEST_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(TEST_CFLAGS) -DCRYPTO_BACKEND='"$(SRC_NAME); this test always builds from src/, and compares with third_party/kyber$(SANITIZED)"' \
	      $< $(BUILD)/keccak.o $(BUILD)/sha256.o $(KYBER1024_OBJECTS) -o $@

$(TEST_BUILD)/test_crosscheck: tests/test_crosscheck.c $(SOURCES) $(HEADERS) $(TEST_HEADERS) \
                               $(BUILD)/third_party/libprims.o $(VENDOR_OBJECTS)
	@mkdir -p $(@D)
	$(CC) $(TEST_CFLAGS) -DCRYPTO_BACKEND='"$(SRC_NAME) compared with third-party libraries (third_party/)$(SANITIZED)"' \
	      -Ithird_party $< $(SOURCES) $(BUILD)/third_party/libprims.o $(VENDOR_OBJECTS) -o $@

crosscheck: $(TEST_BUILD)/test_crosscheck
	./$(TEST_BUILD)/test_crosscheck

# Every object, the vendored libraries' included, and every program are rebuilt with the sanitizers in
# build/asan/, and `make test` runs there: under the default backend, the src/ pass included.
asan:
	@$(MAKE) --no-print-directory test SANITIZE=1

# --- Benchmark --------------------------------------------------------------

bench: $(BUILD)/bench
	./$(BUILD)/bench

$(BUILD)/bench: tests/bench.c $(LIBCRYPTO) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -DCRYPTO_BACKEND='"$(BACKEND_NAME)"' $< $(LIBCRYPTO) -o $@

# --- Vectors ----------------------------------------------------------------

vectors:
	$(PYTHON) -I tests/gen_vectors.py $(PY_REF) tests/vectors

# The version-10 vectors (AES-256-GCM, ML-KEM-1024, the guard's derivations and cells).
# ACVP=DIR adds NIST's ML-KEM-1024 vectors from the two JSON files in DIR (see the script).
vectors-v10:
	$(PYTHON) -I tests/gen_vectors_v10.py $(PY_REF) tests/vectors $(ACVP)

clean:
	rm -rf build libcdscrypto.a backend.stamp *.dSYM

.PHONY: all test longtest crosscheck asan bench vectors vectors-v10 generated check-generated check-shared clean force
