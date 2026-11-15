# Makefile -- builds the fixed-rate link: the sender and the receiver.
#
#   make          build both programs
#   make clean    remove what make built
#   The tests are in ../../tests (see the README there).
#
# Run:  ./receiver PORT > output.txt                           (Ctrl-C to stop)
#       ./sender DEST_IP DEST_PORT PACKETS_PER_SECOND [CPU] < input.txt

CC      = cc
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Iinclude
LDFLAGS = -pthread

HEADERS = include/constants.h include/fifo.h

all: sender receiver

sender: sender.c fifo.c $(HEADERS)
	$(CC) $(CFLAGS) $(LDFLAGS) sender.c fifo.c -o sender

receiver: receiver.c include/constants.h
	$(CC) $(CFLAGS) receiver.c -o receiver

clean:
	rm -f sender receiver

.PHONY: all clean
