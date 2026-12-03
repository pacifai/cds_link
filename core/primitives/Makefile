# Makefile -- builds the crypto library and runs its tests.
#
#   make                 build libcdscrypto.a, by default from the vendored third-party libraries
#   make test            build and run every test program (one per module, plus the cross-check)
#   make longtest        the same tests over more inputs, longer messages and more seeds
#                        (a minute or two); built in $(BUILD)/long
#   make crosscheck      build and run tests/test_crosscheck.c alone: src/ against the libraries
#   make asan            the Reed-Solomon, AEAD and ML-KEM tests under AddressSanitizer + UBSan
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
# test_crosscheck is always built from src/ plus the libraries, whatever
# BACKEND is, since comparing the libraries with themselves proves nothing.
# Each backend builds in its own directory (build/ or build/lib/) so that
# switching between them never mixes objects.

CC      = cc
AR      = ar
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Iinclude
PYTHON  = python3
PY_REF  = ../../ref_python         # the Python reference (see ../../ref_python/README.md)
LONG    = 0

include backend.mk

MODULES = gf256 rs sha256 hmac_sha256 hkdf_sha256 chacha20 poly1305 chacha20poly1305 keccak x25519 mlkem768 kdf \
          aes256gcm mlkem1024
SOURCES = $(MODULES:%=src/%.c)
HEADERS = include/bytes.h $(MODULES:%=include/%.h)

# --- The vendored libraries (third_party/README.md) -------------------------

VENDOR_SOURCES = third_party/monocypher/monocypher.c \
                 third_party/rfc6234/sha1.c third_party/rfc6234/sha224-256.c third_party/rfc6234/sha384-512.c \
                 third_party/rfc6234/usha.c third_party/rfc6234/hmac.c third_party/rfc6234/hkdf.c \
                 third_party/xkcp/Keccak-readable-and-compact.c \
                 $(wildcard third_party/kyber/*.c)
VENDOR_CFLAGS  = -std=c11 -O2 -DKYBER_K=3     # their code, their warnings: not held to this library's -Wall -Wextra
ADAPTER_CFLAGS = $(CFLAGS) -Ithird_party

# What each program prints on its "Backend:" line.  test_mlkem768, test_crosscheck and the
# sanitizer builds always compile src/ directly, so they name their own.
SRC_NAME = in-house code (src/)

ifeq ($(BACKEND),lib)
BUILD       = build/lib
OWN_MODULES = gf256 rs kdf aes256gcm mlkem1024 # protocol-specific, or with no vendored counterpart behind this API
LIB_OBJECTS = $(OWN_MODULES:%=$(BUILD)/%.o) $(BUILD)/third_party/shims.o $(BUILD)/third_party/libprims.o \
              $(VENDOR_SOURCES:%.c=$(BUILD)/%.o)
else
BUILD       = build
LIB_OBJECTS = $(MODULES:%=$(BUILD)/%.o)
endif
LIBCRYPTO   = $(BUILD)/libcdscrypto.a

VENDOR_OBJECTS = $(VENDOR_SOURCES:%.c=$(BUILD)/%.o)

# `make longtest` reruns `make test` with LONG=1 and TEST_BUILD=$(BUILD)/long, so the long
# binaries sit beside the normal ones and share the same library.
TEST_BUILD   = $(BUILD)
TESTS        = bytes gf256 rs sha256 hkdf chacha20poly1305 keccak x25519 mlkem768 kdf crosscheck aes256gcm mlkem1024
TEST_BINS    = $(TESTS:%=$(TEST_BUILD)/test_%)
TEST_HEADERS = tests/test_main.h tests/check.h $(wildcard tests/vectors/*.h)
TEST_CFLAGS  = $(CFLAGS) -Itests -DLONG_TEST=$(LONG)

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

test: check-generated $(TEST_BINS)
	@status=0; for t in $(TEST_BINS); do echo "== $$t"; ./$$t || status=1; echo; done; exit $$status

# src/mlkem1024.c and include/mlkem1024.h are written from the 768 files by gen_mlkem1024.py.
generated:
	$(PYTHON) -I gen_mlkem1024.py

check-generated:
	@$(PYTHON) -I gen_mlkem1024.py --check

longtest: $(LIBCRYPTO)
	$(MAKE) test LONG=1 TEST_BUILD=$(BUILD)/long

$(TEST_BUILD)/test_%: tests/test_%.c $(LIBCRYPTO) $(TEST_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(TEST_CFLAGS) -DCRYPTO_BACKEND='"$(BACKEND_NAME)"' $< $(LIBCRYPTO) -o $@

$(TEST_BUILD)/test_mlkem768: tests/test_mlkem768.c src/mlkem768.c $(BUILD)/keccak.o $(HEADERS) $(TEST_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(TEST_CFLAGS) -DCRYPTO_BACKEND='"$(SRC_NAME); this test always builds from src/"' \
	      $< $(BUILD)/keccak.o -o $@

# test_mlkem1024 includes src/mlkem1024.c in the same way, and compares it with the vendored
# reference built for ML-KEM-1024 (KYBER_K=4), which has its own object directory.
KYBER1024_OBJECTS = $(patsubst third_party/kyber/%.c,$(BUILD)/kyber1024/%.o,$(wildcard third_party/kyber/*.c))

$(BUILD)/kyber1024/%.o: third_party/kyber/%.c
	@mkdir -p $(@D)
	$(CC) -std=c11 -O2 -DKYBER_K=4 -c $< -o $@

$(TEST_BUILD)/test_mlkem1024: tests/test_mlkem1024.c src/mlkem1024.c $(BUILD)/keccak.o $(BUILD)/sha256.o \
                              $(KYBER1024_OBJECTS) $(HEADERS) $(TEST_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(TEST_CFLAGS) -DCRYPTO_BACKEND='"$(SRC_NAME); this test always builds from src/, and compares with third_party/kyber"' \
	      $< $(BUILD)/keccak.o $(BUILD)/sha256.o $(KYBER1024_OBJECTS) -o $@

$(TEST_BUILD)/test_crosscheck: tests/test_crosscheck.c $(SOURCES) $(HEADERS) $(TEST_HEADERS) \
                               $(BUILD)/third_party/libprims.o $(VENDOR_OBJECTS)
	@mkdir -p $(@D)
	$(CC) $(TEST_CFLAGS) -DCRYPTO_BACKEND='"$(SRC_NAME) compared with third-party libraries (third_party/)"' \
	      -Ithird_party $< $(SOURCES) $(BUILD)/third_party/libprims.o $(VENDOR_OBJECTS) -o $@

crosscheck: $(TEST_BUILD)/test_crosscheck
	./$(TEST_BUILD)/test_crosscheck

asan: $(BUILD)/test_rs_asan $(BUILD)/test_chacha20poly1305_asan $(BUILD)/test_mlkem768_asan
	./$(BUILD)/test_rs_asan
	./$(BUILD)/test_chacha20poly1305_asan
	./$(BUILD)/test_mlkem768_asan

ASAN_CFLAGS = $(TEST_CFLAGS) -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined

ASAN_NAME   = -DCRYPTO_BACKEND='"$(SRC_NAME); sanitizer builds always use src/"'

$(BUILD)/test_%_asan: tests/test_%.c $(SOURCES) $(HEADERS) $(TEST_HEADERS) | $(BUILD)
	$(CC) $(ASAN_CFLAGS) $(ASAN_NAME) $< $(SOURCES) -o $@

$(BUILD)/test_mlkem768_asan: tests/test_mlkem768.c src/mlkem768.c src/keccak.c $(HEADERS) $(TEST_HEADERS) | $(BUILD)
	$(CC) $(ASAN_CFLAGS) $(ASAN_NAME) $< src/keccak.c -o $@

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

.PHONY: all test longtest crosscheck asan bench vectors vectors-v10 generated check-generated clean force
