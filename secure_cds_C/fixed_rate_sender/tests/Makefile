# Makefile -- builds and runs the tests for the secure link.
#
#   make          run all the tests (same as `make test`)
#   make stream   unit tests of the byte stream (src/stream.c)
#   make wire     unit tests of the wire format (src/wire.c), incl. Python vectors
#   make block    unit tests of block building and reassembly (src/block.c)
#   make link     end-to-end tests of the real sender over UDP on loopback
#   make interop  C against the Python reference (needs the venv; see interop.sh)
#   make asan     the stream tests with AddressSanitizer + UndefinedBehaviorSanitizer
#   make tsan     the stream tests with ThreadSanitizer (checks the concurrent tests)
#   make clean    remove what make built
#   make DEBUG=1 link   the link tests with a sender that prints its statistics
#
# The link tests run the sender, which needs real-time priority and locked
# memory.  On macOS an ordinary user usually has both.  On Linux, run
# `sudo make link`, or raise the limits:  ulimit -r 50; ulimit -l unlimited.

CC      = cc
SRC     = ..
PRIM    = ../../primitives
CFLAGS  = -std=c11 -O2 -g -Wall -Wextra -I. -I$(SRC)/include -I$(PRIM)/include -I$(PRIM)/tests
LDFLAGS = -pthread
LIBCRYPTO = $(PRIM)/libcrypto.a

ifeq ($(DEBUG),1)
CFLAGS += -DDEBUG
endif

# The modules each test links (plus libcrypto.a for the crypto).
WIRE_SRC   = $(SRC)/src/wire.c
BLOCK_SRC  = $(SRC)/src/block.c $(SRC)/src/stream.c $(SRC)/src/wire.c
LINK_MODS  = $(SRC)/src/wire.c $(SRC)/src/session.c $(SRC)/src/block.c $(SRC)/src/stream.c

HEADERS = check.h $(wildcard $(SRC)/include/*.h)

test: stream wire block link

all: test

stream: test_stream
	./test_stream
wire: test_wire
	./test_wire
block: test_block
	./test_block
link: test_link cdslink
	./test_link ./cdslink

asan: test_stream_asan
	./test_stream_asan
tsan: test_stream_tsan
	./test_stream_tsan

# Build (or rebuild) the crypto library from its own directory.
$(LIBCRYPTO): force
	$(MAKE) -C $(PRIM)
force:

test_stream: test_stream.c $(SRC)/src/stream.c $(HEADERS)
	$(CC) $(CFLAGS) $(LDFLAGS) test_stream.c $(SRC)/src/stream.c -o $@

test_stream_asan: test_stream.c $(SRC)/src/stream.c $(HEADERS)
	$(CC) $(CFLAGS) -O1 -fno-omit-frame-pointer -fsanitize=address,undefined $(LDFLAGS) \
	    test_stream.c $(SRC)/src/stream.c -o $@

test_stream_tsan: test_stream.c $(SRC)/src/stream.c $(HEADERS)
	$(CC) $(CFLAGS) -O1 -fsanitize=thread $(LDFLAGS) test_stream.c $(SRC)/src/stream.c -o $@

test_wire: test_wire.c $(WIRE_SRC) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) test_wire.c $(WIRE_SRC) $(LIBCRYPTO) -o $@

test_block: test_block.c $(BLOCK_SRC) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) test_block.c $(BLOCK_SRC) $(LIBCRYPTO) -o $@

# test_link opens and reassembles the packets with the link's own modules.
test_link: test_link.c $(LINK_MODS) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) test_link.c $(LINK_MODS) $(LIBCRYPTO) -o $@ -lm

# The program under test (run as --sender), built here from its sources.
LINK_SOURCES = $(SRC)/main.c $(SRC)/src/sender.c $(SRC)/src/receiver.c $(SRC)/src/stream.c \
               $(SRC)/src/wire.c $(SRC)/src/session.c $(SRC)/src/block.c \
               $(SRC)/src/platform/sender_linux.c $(SRC)/src/platform/sender_mac.c
cdslink: $(LINK_SOURCES) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $(LINK_SOURCES) $(LIBCRYPTO) -o $@

interop: cdslink
	./interop.sh ./cdslink

clean:
	rm -rf test_stream test_stream_asan test_stream_tsan test_wire test_block test_link cdslink *.dSYM

.PHONY: all test stream wire block link interop asan tsan clean force
