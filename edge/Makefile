# Makefile -- builds the secure link: one program, one end of the link.
#
#   make          build cdslink (production: no packet statistics compiled in)
#   make DEBUG=1  build cdslink with the packet-statistics reports compiled in
#   make test     build and run the tests in tests/ (see the README there)
#   make clean    remove what make built, here and in tests/
#
# Run:  ./cdslink --role enclave --secret PHRASE --listen 5001 --dest 10.0.0.2:5002 --pps 2000 < in > out
#       ./cdslink --role external --secret PHRASE --listen 5002 --dest 10.0.0.1:5001 --pps 2000 < in > out

CC      = cc
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Iinclude -I../core/include -I../core/primitives/include
LDFLAGS = -pthread

# DEBUG=1 compiles in the packet-statistics reports printed on stderr (see
# README.md).  Without it nothing that depends on the traffic is ever printed.
ifeq ($(DEBUG),1)
CFLAGS += -DDEBUG
endif

# The crypto primitives are built by their own Makefile into this archive: by default from the
# vendored third-party libraries, with BACKEND=src from the in-house code (../core/primitives/backend.mk).
include ../core/primitives/backend.mk
LIBCRYPTO = ../core/primitives/libcdscrypto.a

HEADERS  = $(wildcard include/*.h) $(wildcard ../core/include/*.h)

# The key management this link shares with the guard: the era exchange, the long-term identities, the schedule.
CORE     = ../core/src/exchange.c ../core/src/session.c ../core/src/session_file.c ../core/src/schedule.c

# All three platform files are always compiled; the one for the other OS is empty.
PLATFORM = src/platform/common.c src/platform/sender_linux.c src/platform/sender_mac.c

SOURCES  = main.c src/peer.c src/engine_io_threads.c src/sender.c src/sender_thread.c src/receiver.c \
           src/receiver_thread.c src/era.c src/channel.c src/keyframe.c src/persist.c src/stream.c src/wire.c \
           src/block.c $(CORE) $(PLATFORM)

all: cdslink

cdslink: $(SOURCES) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) $(SOURCES) $(LIBCRYPTO) -o cdslink

# Build (or rebuild) the crypto library from its own directory.
$(LIBCRYPTO): force
	$(MAKE) -C ../core/primitives BACKEND=$(BACKEND)
force:

test:
	$(MAKE) -C tests

clean:
	rm -f cdslink
	$(MAKE) -C tests clean

.PHONY: all test clean force
