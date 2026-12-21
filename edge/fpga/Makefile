# Makefile -- the edge link's FPGA code.  So far only the generated RTL package.
#
#   make pkg        regenerate rtl/pkg/cds_edge_pkg.sv from the C (gen/gen_pkg.c)
#   make pkg-check  fail if the committed package differs from a fresh one
#   make clean      remove what make built
#
# The committed package is the enclave end at the preset rates.  PKG_ARGS picks another end or other
# rates for `make pkg`, e.g. PKG_ARGS="--role external --pps 2000 --peer-pps 500".

CC      = cc
CFLAGS  = -std=c11 -O2 -Wall -Wextra -I../include -I../../core/include -I../../core/primitives/include

include ../../core/primitives/backend.mk
LIBCRYPTO = ../../core/primitives/libcdscrypto.a

PKG       = rtl/pkg/cds_edge_pkg.sv
PKG_ARGS ?= --role enclave

# gen_pkg.c calls channel.c and era.c, which need the rest.  The headers include kdf.h, whose labels the
# package copies, so a change to any of them rebuilds gen_pkg.
GEN_SOURCES = gen/gen_pkg.c ../src/channel.c ../src/era.c ../src/keyframe.c ../../core/src/exchange.c \
              ../../core/src/schedule.c ../../core/src/session.c
HEADERS     = $(wildcard ../include/*.h ../../core/include/*.h ../../core/primitives/include/*.h)

pkg: gen/gen_pkg
	./gen/gen_pkg $(PKG_ARGS) > $(PKG).new
	mv $(PKG).new $(PKG)

pkg-check: gen/gen_pkg
	./gen/gen_pkg $(PKG_ARGS) | diff - $(PKG)
	@echo "fpga pkg-check: $(PKG) matches the C headers"

gen/gen_pkg: $(GEN_SOURCES) $(HEADERS) $(LIBCRYPTO)
	$(CC) $(CFLAGS) $(GEN_SOURCES) $(LIBCRYPTO) -o $@

$(LIBCRYPTO): force
	$(MAKE) -C ../../core/primitives BACKEND=$(BACKEND)
force:

clean:
	rm -f gen/gen_pkg $(PKG).new

.PHONY: pkg pkg-check clean force
