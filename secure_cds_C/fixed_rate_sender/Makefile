# Makefile -- builds the fixed-rate link: one program that runs as the
# sender or the receiver.
#
#   make          build cdslink (production: no packet statistics compiled in)
#   make DEBUG=1  build cdslink with the packet-statistics reports compiled in
#   make test     build and run the tests in tests/ (see the README there)
#   make clean    remove what make built, here and in tests/
#
# Run:  ./cdslink --receiver PORT > output.txt          (Ctrl-C to stop)
#       ./cdslink --sender DEST_IP DEST_PORT PACKETS_PER_SECOND [CPU] < input.txt

CC      = cc
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Iinclude
LDFLAGS = -pthread

# DEBUG=1 compiles in the packet-statistics reports printed on stderr (see
# README.md).  Without it nothing that depends on the traffic is ever printed.
ifeq ($(DEBUG),1)
CFLAGS += -DDEBUG
endif

HEADERS  = include/constants.h include/fifo.h include/packet.h include/platform.h \
           include/receiver.h include/sender.h include/util.h

# Both platform files are always compiled; the one for the other OS is empty.
PLATFORM = src/platform/sender_linux.c src/platform/sender_mac.c

SOURCES  = main.c src/sender.c src/receiver.c src/packet.c src/fifo.c $(PLATFORM)

all: cdslink

cdslink: $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) $(LDFLAGS) $(SOURCES) -o cdslink

test:
	$(MAKE) -C tests

clean:
	rm -f cdslink
	$(MAKE) -C tests clean

.PHONY: all test clean
