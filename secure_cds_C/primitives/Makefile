# Makefile -- builds the crypto library and runs its tests.
#
#   make            build libcrypto.a
#   make test       build and run every test (same as `make all test`)
#   make asan       the Reed-Solomon, AEAD and ML-KEM tests under AddressSanitizer + UBSan
#   make bench      microseconds per operation, in the units of Overview.pptx slide 11
#   make vectors    regenerate tests/vectors/*.h from the Python reference
#                   (needs PYTHON with numpy, cryptography and kyber-py; see tests/gen_vectors.py)
#   make clean      remove what make built
#
# The tests reuse the CHECK macros of ../fixed_rate_sender/tests/check.h.
# test_mlkem768 reaches its module's static functions by including
# src/mlkem768.c, so it has its own rules below: it links keccak alone,
# since libcrypto.a would duplicate the module's public symbols.

CC      = cc
AR      = ar
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Iinclude
PYTHON  = python3
PY_REF  = ../../secure_cds/src

MODULES = gf256 rs sha256 hmac_sha256 hkdf_sha256 chacha20 poly1305 chacha20poly1305 keccak x25519 mlkem768 kdf
SOURCES = $(MODULES:%=src/%.c)
HEADERS = include/bytes.h $(MODULES:%=include/%.h)
OBJECTS = $(MODULES:%=build/%.o)

TESTS        = gf256 rs sha256 hkdf chacha20poly1305 keccak x25519 mlkem768 kdf
TEST_BINS    = $(TESTS:%=build/test_%)
TEST_HEADERS = tests/test_main.h ../fixed_rate_sender/tests/check.h $(wildcard tests/vectors/*.h)
TEST_CFLAGS  = $(CFLAGS) -Itests -I../fixed_rate_sender/tests

all: libcrypto.a

libcrypto.a: $(OBJECTS)
	$(AR) rcs $@ $^

build/%.o: src/%.c $(HEADERS) | build
	$(CC) $(CFLAGS) -c $< -o $@

build:
	mkdir -p build

# --- Tests ------------------------------------------------------------------

test: $(TEST_BINS)
	@status=0; for t in $(TEST_BINS); do echo "== $$t"; ./$$t || status=1; echo; done; exit $$status

build/test_%: tests/test_%.c libcrypto.a $(TEST_HEADERS) | build
	$(CC) $(TEST_CFLAGS) $< libcrypto.a -o $@

build/test_mlkem768: tests/test_mlkem768.c src/mlkem768.c build/keccak.o $(HEADERS) $(TEST_HEADERS) | build
	$(CC) $(TEST_CFLAGS) $< build/keccak.o -o $@

asan: build/test_rs_asan build/test_chacha20poly1305_asan build/test_mlkem768_asan
	./build/test_rs_asan
	./build/test_chacha20poly1305_asan
	./build/test_mlkem768_asan

ASAN_CFLAGS = $(TEST_CFLAGS) -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined

build/test_%_asan: tests/test_%.c $(SOURCES) $(HEADERS) $(TEST_HEADERS) | build
	$(CC) $(ASAN_CFLAGS) $< $(SOURCES) -o $@

build/test_mlkem768_asan: tests/test_mlkem768.c src/mlkem768.c src/keccak.c $(HEADERS) $(TEST_HEADERS) | build
	$(CC) $(ASAN_CFLAGS) $< src/keccak.c -o $@

# --- Benchmark --------------------------------------------------------------

bench: build/bench
	./build/bench

build/bench: tests/bench.c libcrypto.a $(HEADERS) | build
	$(CC) $(CFLAGS) $< libcrypto.a -o $@

# --- Vectors ----------------------------------------------------------------

vectors:
	$(PYTHON) -I tests/gen_vectors.py $(PY_REF) tests/vectors

clean:
	rm -rf build libcrypto.a *.dSYM

.PHONY: all test asan bench vectors clean
