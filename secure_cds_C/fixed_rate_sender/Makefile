# Makefile -- builds the fixed-rate link: the sender and the receiver.
#
#   make          build both programs
#   make clean    remove what make built
#   The tests are in ../tests (see the README there).
#
# Run:  ./receiver PORT > output.txt                           (Ctrl-C to stop)
#       ./sender DEST_IP DEST_PORT PACKETS_PER_SECOND [CPU] < input.txt

CC      = cc
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Iinclude
LDFLAGS = -pthread

HEADERS  = include/constants.h include/fifo.h include/platform.h

# Both platform files are always compiled; the one for the other OS is empty.
PLATFORM = platform/sender_linux.c platform/sender_mac.c

all: sender receiver

sender: sender.c fifo.c $(PLATFORM) $(HEADERS)
	$(CC) $(CFLAGS) $(LDFLAGS) sender.c fifo.c $(PLATFORM) -o sender

receiver: receiver.c include/constants.h
	$(CC) $(CFLAGS) receiver.c -o receiver

clean:
	rm -f sender receiver

.PHONY: all clean
