# Makefile -- builds the secure link: one program that runs as the sender or
# the receiver.
#
#   make          build cdslink (production: no packet statistics compiled in)
#   make DEBUG=1  build cdslink with the packet-statistics reports compiled in
#   make test     build and run the tests in tests/ (see the README there)
#   make clean    remove what make built, here and in tests/
#
# Run:  ./cdslink --receiver PORT --secret PHRASE --role enclave > output.txt
#       ./cdslink --sender DEST_IP DEST_PORT PPS [CPU] --secret PHRASE --role external < input.txt

CC      = cc
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Iinclude -I../primitives/include
LDFLAGS = -pthread

# DEBUG=1 compiles in the packet-statistics reports printed on stderr (see
# README.md).  Without it nothing that depends on the traffic is ever printed.
ifeq ($(DEBUG),1)
CFLAGS += -DDEBUG
endif

# The crypto primitives are built by their own Makefile into this archive.
LIBCRYPTO = ../primitives/libcrypto.a

HEADERS  = include/constants.h include/stream.h include/wire.h include/session.h include/block.h \
           include/platform.h include/receiver.h include/sender.h include/util.h

# Both platform files are always compiled; the one for the other OS is empty.
PLATFORM = src/platform/sender_linux.c src/platform/sender_mac.c

SOURCES  = main.c src/sender.c src/receiver.c src/stream.c src/wire.c src/session.c src/block.c $(PLATFORM)

all: cdslink

cdslink: $(SOURCES) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $(SOURCES) $(LIBCRYPTO) -o cdslink

# Build (or rebuild) the crypto library from its own directory.
$(LIBCRYPTO): force
	$(MAKE) -C ../primitives
force:

test:
	$(MAKE) -C tests

clean:
	rm -f cdslink
	$(MAKE) -C tests clean

.PHONY: all test clean force
