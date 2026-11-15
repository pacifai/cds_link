# Makefile -- builds and runs the tests for fixed_rate_sender.
#
#   make          run all the tests (same as `make test`)
#   make fifo     unit tests of fifo.c
#   make link     end-to-end tests of the real sender over UDP on loopback
#   make asan     the FIFO tests with AddressSanitizer + UndefinedBehaviorSanitizer
#   make tsan     the FIFO tests with ThreadSanitizer (checks the concurrent tests)
#   make clean    remove what make built
#
# The link tests run the sender, which needs real-time priority and locked
# memory.  On macOS an ordinary user has both.  On Linux, run `sudo make link`,
# or raise the limits:  ulimit -r 50; ulimit -l unlimited  (if allowed), or
# grant the binary CAP_SYS_NICE and CAP_IPC_LOCK.

CC      = cc
SRC_DIR = ../fixed_rate_sender
CFLAGS  = -std=c11 -O2 -g -Wall -Wextra -I$(SRC_DIR)/include
LDFLAGS = -pthread

FIFO_SOURCES = test_fifo.c $(SRC_DIR)/fifo.c
HEADERS      = check.h $(SRC_DIR)/include/fifo.h $(SRC_DIR)/include/constants.h

test: fifo link

all: test

fifo: test_fifo
	./test_fifo

link: test_link sender
	./test_link ./sender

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

test_link: test_link.c check.h $(SRC_DIR)/include/constants.h
	$(CC) $(CFLAGS) $(LDFLAGS) test_link.c -o $@ -lm

# The sender under test, built here from its sources.
SENDER_SOURCES = $(SRC_DIR)/sender.c $(SRC_DIR)/fifo.c \
                 $(SRC_DIR)/platform/sender_linux.c $(SRC_DIR)/platform/sender_mac.c
sender: $(SENDER_SOURCES) $(HEADERS) $(SRC_DIR)/include/platform.h
	$(CC) $(CFLAGS) $(LDFLAGS) $(SENDER_SOURCES) -o $@

clean:
	rm -rf test_fifo test_fifo_asan test_fifo_tsan test_link sender *.dSYM

.PHONY: all test fifo link asan tsan clean
