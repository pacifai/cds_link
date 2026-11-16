# Makefile -- builds and runs the tests for fixed_rate_sender.
#
#   make          run all the tests (same as `make test`)
#   make fifo     unit tests of fifo.c
#   make link     end-to-end tests of the real sender over UDP on loopback
#   make asan     the FIFO tests with AddressSanitizer + UndefinedBehaviorSanitizer
#   make tsan     the FIFO tests with ThreadSanitizer (checks the concurrent tests)
#   make clean    remove what make built
#   make DEBUG=1 link   the link tests with a sender that prints its statistics
#
# The link tests run the sender, which needs real-time priority and locked
# memory.  On macOS an ordinary user has both.  On Linux, run `sudo make link`,
# or raise the limits:  ulimit -r 50; ulimit -l unlimited  (if allowed), or
# grant the binary CAP_SYS_NICE and CAP_IPC_LOCK.

CC      = cc
SRC_DIR = ..
CFLAGS  = -std=c11 -O2 -g -Wall -Wextra -I$(SRC_DIR)/include
LDFLAGS = -pthread

# DEBUG=1 compiles the sender's packet-statistics reports in (see
# ../README.md).  The tests never read them.
ifeq ($(DEBUG),1)
CFLAGS += -DDEBUG
endif

FIFO_SOURCES = test_fifo.c $(SRC_DIR)/src/fifo.c
HEADERS      = check.h $(SRC_DIR)/include/fifo.h $(SRC_DIR)/include/constants.h

test: fifo link

all: test

fifo: test_fifo
	./test_fifo

link: test_link cdslink
	./test_link ./cdslink

asan: test_fifo_asan
	./test_fifo_asan

tsan: test_fifo_tsan
	./test_fifo_tsan

test_fifo: $(FIFO_SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) $(LDFLAGS) $(FIFO_SOURCES) -o $@

test_fifo_asan: $(FIFO_SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) -O1 -fno-omit-frame-pointer -fsanitize=address,undefined \
	    $(LDFLAGS) $(FIFO_SOURCES) -o $@

test_fifo_tsan: $(FIFO_SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) -O1 -fsanitize=thread $(LDFLAGS) $(FIFO_SOURCES) -o $@

# test_link decodes the packets it receives with the link's own packet.c.
TEST_LINK_SOURCES = test_link.c $(SRC_DIR)/src/packet.c
TEST_LINK_HEADERS = check.h $(SRC_DIR)/include/constants.h $(SRC_DIR)/include/fifo.h \
                    $(SRC_DIR)/include/packet.h $(SRC_DIR)/include/util.h
test_link: $(TEST_LINK_SOURCES) $(TEST_LINK_HEADERS)
	$(CC) $(CFLAGS) $(LDFLAGS) $(TEST_LINK_SOURCES) -o $@ -lm

# The program under test (run as --sender), built here from its sources.
LINK_SOURCES = $(SRC_DIR)/main.c $(SRC_DIR)/src/sender.c $(SRC_DIR)/src/receiver.c \
               $(SRC_DIR)/src/packet.c $(SRC_DIR)/src/fifo.c \
               $(SRC_DIR)/src/platform/sender_linux.c $(SRC_DIR)/src/platform/sender_mac.c
LINK_HEADERS = $(HEADERS) $(SRC_DIR)/include/packet.h $(SRC_DIR)/include/platform.h \
               $(SRC_DIR)/include/sender.h $(SRC_DIR)/include/receiver.h $(SRC_DIR)/include/util.h
cdslink: $(LINK_SOURCES) $(LINK_HEADERS)
	$(CC) $(CFLAGS) $(LDFLAGS) $(LINK_SOURCES) -o $@

clean:
	rm -rf test_fifo test_fifo_asan test_fifo_tsan test_link cdslink *.dSYM

.PHONY: all test fifo link asan tsan clean
