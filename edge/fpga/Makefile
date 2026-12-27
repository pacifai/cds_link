# Makefile -- the edge link's FPGA code: the generated RTL package, lint, and the Verilator testbenches.
#
#   make pkg        regenerate rtl/pkg/cds_edge_pkg.sv from the C (gen/gen_pkg.c)
#   make pkg-check  fail if the committed package differs from a fresh one
#   make lint       verilator --lint-only -Wall on each written module of rtl/, one at a time
#   make format     check the formatting of the RTL (not the generated package) and of the wrappers
#                   in ref/ with Verible; skipped if Verible is not installed
#   make sim        pkg-check, lint and format, then build and run every testbench, each even when one
#                   before it failed; ends with a summary report like `make tests`' (logs in sim/obj/logs)
#   make sim-NAME   build and run one testbench, sim/tb_NAME.cpp (e.g. make sim-gf256_mul)
#   make sync       list each module whose copied C file has changed since it was checked (SYNC)
#   make clean      remove what make built
#
# The committed package is the enclave end at the preset rates.  PKG_ARGS picks another end or other
# rates for `make pkg`, e.g. PKG_ARGS="--role external --pps 2000 --peer-pps 500".
#
# Verilator is the one on PATH, else $(HOME)/homebrew/bin/verilator; VERILATOR=... names another.
# Each testbench is built under sim/obj/NAME from its RTL (RTL_NAME, under rtl/), the C files it
# compares with (C_NAME, under core/primitives/src, and EDGE_C_NAME, under edge/src, compiled as C)
# and sim/tb_NAME.cpp.  A testbench not yet written is skipped, as is the lint of a module whose
# file says "Not yet written".  A NAME that ends in _rx or _tx builds a module a second time, at the
# size of the other channel, as the other end of the link uses it.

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

# ---------------------------------------------------------------------------------------------------
# Testbenches.  Each NAME is a module of rtl/ and a testbench sim/tb_NAME.cpp.  RTL_NAME lists its
# SystemVerilog files in compile order (packages first), C_NAME the C files of core/primitives/src it
# calls, EDGE_C_NAME those of edge/src, VFLAGS_NAME extra Verilator options (also used by lint) and
# TBFLAGS_NAME extra C++ flags.
# When NAME is a second build of a module, TOP_NAME names that module, and the testbench is that
# module's, sim/tb_MODULE.cpp.

VERILATOR ?= $(shell command -v verilator 2>/dev/null || echo $(HOME)/homebrew/bin/verilator)

PRIM    = ../../core/primitives
OBJ     = sim/obj
PKG_SV  = pkg/cds_edge_pkg.sv

TESTBENCHES = gf256_mul ram chacha20_block chacha20_block_ref poly1305 poly1305_ref aead_chacha20poly1305 \
              sha256 sha256_ref hkdf_sha256 rs_encode_add rs_decode rs_encode_add_rx rs_decode_tx \
              wire_pack_header wire_unpack_header wire_unpack_header_tx \
              symbol_make symbol_make_rx symbol_parse symbol_parse_tx \
              wire_seal wire_seal_rx wire_seal_py wire_open wire_open_tx wire_open_py \
              tx_block tx_block_rx \
              rx_window rx_window_tx kf_reasm kf_reasm_tx app_fifo app_fifo_small \
              fixed_rate_link fixed_rate_link_objects snapshot_link \
              net_pkg_check pcs_tx mac_tx udp_tx udp_tx_rx udp_tx_odd pcs_rx mac_rx udp_rx udp_rx_tx udp_rx_odd \
              rx_queue rx_queue_tx net_loop net_loop_rx \
              symbol_make_odd symbol_parse_odd wire_seal_odd wire_open_odd tx_block_odd

# The value of a constant of the generated package, e.g. $(call pkg_value,RX_K).
pkg_value = $(or $(shell sed -n 's/^ *localparam int unsigned *$(1) *= *\([0-9][0-9]*\);.*/\1/p' $(PKG)), \
                 $(error fpga: $(1) not found in $(PKG)))

RTL_gf256_mul             = $(PKG_SV) prim/gf256_pkg.sv prim/gf256_mul.sv
C_gf256_mul               = gf256.c

RAM_WORDS                 = 48
RTL_ram                   = prim/ram.sv
C_ram                     =
VFLAGS_ram                = -GWORDS=$(RAM_WORDS)
TBFLAGS_ram               = -DRAM_WORDS=$(RAM_WORDS)

RTL_chacha20_block        = $(PKG_SV) prim/chacha20_block.sv
C_chacha20_block          = chacha20.c

RTL_poly1305              = $(PKG_SV) prim/poly1305.sv
C_poly1305                = poly1305.c

# chacha20_block.sv and poly1305.sv, each beside an independent core, secworks/chacha and
# secworks/poly1305 (ref/README.md), in the wrappers ref/chacha20_block_ref.sv and ref/poly1305_ref.sv.
REF_SECWORKS_CHACHA       = $(addprefix ../ref/secworks_chacha/rtl/,chacha_qr.v chacha_core.v)
RTL_chacha20_block_ref    = $(PKG_SV) prim/chacha20_block.sv $(REF_SECWORKS_CHACHA) ../ref/chacha20_block_ref.sv
C_chacha20_block_ref      = chacha20.c

REF_SECWORKS_POLY1305     = $(addprefix ../ref/secworks_poly1305/rtl/,poly1305_mulacc.v poly1305_pblock.v \
                                                                       poly1305_final.v poly1305_core.v)
RTL_poly1305_ref          = $(PKG_SV) prim/poly1305.sv $(REF_SECWORKS_POLY1305) ../ref/poly1305_ref.sv
C_poly1305_ref            = poly1305.c

RTL_aead_chacha20poly1305 = $(PKG_SV) prim/chacha20_block.sv prim/poly1305.sv prim/aead_chacha20poly1305.sv
C_aead_chacha20poly1305   = chacha20.c poly1305.c chacha20poly1305.c

RTL_sha256                = $(PKG_SV) prim/sha256.sv
C_sha256                  = sha256.c

# sha256.sv beside an independent core, secworks/sha256 (ref/README.md), in the wrapper ref/sha256_ref.sv.
# Paths are from rtl/, and ref/ is simulation only: no diode lists it.
REF_SECWORKS_SHA256       = $(addprefix ../ref/secworks_sha256/rtl/,sha256_k_constants.v sha256_w_mem.v sha256_core.v)
RTL_sha256_ref            = $(PKG_SV) prim/sha256.sv $(REF_SECWORKS_SHA256) ../ref/sha256_ref.sv
C_sha256_ref              = sha256.c

# kdf.c also derives the demonstration identities, so it needs X25519 and ML-KEM (and their Keccak).
RTL_hkdf_sha256           = $(PKG_SV) prim/sha256.sv prim/hkdf_sha256.sv
C_hkdf_sha256             = sha256.c hmac_sha256.c hkdf_sha256.c kdf.c x25519.c mlkem768.c mlkem1024.c keccak.c

RTL_rs_encode_add         = $(PKG_SV) prim/gf256_pkg.sv prim/rs_encode_add.sv
C_rs_encode_add           = gf256.c rs.c

RTL_rs_decode             = $(PKG_SV) prim/gf256_pkg.sv prim/rs_decode.sv
C_rs_decode               = gf256.c rs.c

# The defaults are this end's: rs_encode_add at TX_K and TX_R, rs_decode at RX_K and RX_R.  The other
# end has the roles reversed, so each is also built at the other channel's block size.
TOP_rs_encode_add_rx      = rs_encode_add
RTL_rs_encode_add_rx      = $(RTL_rs_encode_add)
C_rs_encode_add_rx        = $(C_rs_encode_add)
VFLAGS_rs_encode_add_rx   = -GK=$(call pkg_value,RX_K) -GR=$(call pkg_value,RX_R)

TOP_rs_decode_tx          = rs_decode
RTL_rs_decode_tx          = $(RTL_rs_decode)
C_rs_decode_tx            = $(C_rs_decode)
VFLAGS_rs_decode_tx       = -GK=$(call pkg_value,TX_K) -GR=$(call pkg_value,TX_R)

# The packet's header and the symbol inside it (rtl/wire), against edge/src/wire.c.  wire.c also seals
# and opens, so it needs the AEAD and nonce_from_counter of kdf.c, and kdf.c what hkdf_sha256 lists.
C_WIRE                    = chacha20.c poly1305.c chacha20poly1305.c $(C_hkdf_sha256)

RTL_wire_pack_header      = $(PKG_SV) wire/wire_pack_header.sv
C_wire_pack_header        = $(C_WIRE)
EDGE_C_wire_pack_header   = wire.c

RTL_wire_unpack_header    = $(PKG_SV) wire/wire_unpack_header.sv
C_wire_unpack_header      = $(C_WIRE)
EDGE_C_wire_unpack_header = wire.c

RTL_symbol_make           = $(PKG_SV) wire/symbol_make.sv
C_symbol_make             = $(C_WIRE)
EDGE_C_symbol_make        = wire.c

RTL_symbol_parse          = $(PKG_SV) wire/symbol_parse.sv
C_symbol_parse            = $(C_WIRE)
EDGE_C_symbol_parse       = wire.c

RTL_AEAD                  = prim/chacha20_block.sv prim/poly1305.sv prim/aead_chacha20poly1305.sv
RTL_wire_seal             = $(PKG_SV) $(RTL_AEAD) wire/wire_pack_header.sv wire/wire_seal.sv
C_wire_seal               = $(C_WIRE)
EDGE_C_wire_seal          = wire.c

RTL_wire_open             = $(PKG_SV) $(RTL_AEAD) wire/wire_open.sv
C_wire_open               = $(C_WIRE)
EDGE_C_wire_open          = wire.c

# The defaults are this end's: wire_unpack_header, symbol_parse and wire_open at the size of the
# channel it receives, symbol_make and wire_seal at the size of the channel it sends.  Each is also
# built at the other size.  (wire_pack_header has no size.)  wire_seal and wire_open are built a
# third time, as wire_seal_py and wire_open_py, at the size of the packet the Python sealed
# (aead_vectors.h: a symbol of 64 bytes).  A testbench is given its build's size as PACKET_BYTES or
# PAYLOAD_BYTES.
PY_PAYLOAD_BYTES          = 64
PY_PACKET_BYTES           = $(shell expr $(PY_PAYLOAD_BYTES) + $(call pkg_value,OVERHEAD_BYTES))
TBFLAGS_wire_unpack_header    = -DPACKET_BYTES=$(call pkg_value,RX_PACKET_BYTES)
TBFLAGS_symbol_make           = -DPAYLOAD_BYTES=$(call pkg_value,TX_PAYLOAD_BYTES)
TBFLAGS_symbol_parse          = -DPAYLOAD_BYTES=$(call pkg_value,RX_PAYLOAD_BYTES)

TOP_wire_unpack_header_tx     = wire_unpack_header
RTL_wire_unpack_header_tx     = $(RTL_wire_unpack_header)
C_wire_unpack_header_tx       = $(C_wire_unpack_header)
EDGE_C_wire_unpack_header_tx  = $(EDGE_C_wire_unpack_header)
VFLAGS_wire_unpack_header_tx  = -GPACKET_BYTES=$(call pkg_value,TX_PACKET_BYTES)
TBFLAGS_wire_unpack_header_tx = -DPACKET_BYTES=$(call pkg_value,TX_PACKET_BYTES)

TOP_symbol_make_rx            = symbol_make
RTL_symbol_make_rx            = $(RTL_symbol_make)
C_symbol_make_rx              = $(C_symbol_make)
EDGE_C_symbol_make_rx         = $(EDGE_C_symbol_make)
VFLAGS_symbol_make_rx         = -GPAYLOAD_BYTES=$(call pkg_value,RX_PAYLOAD_BYTES)
TBFLAGS_symbol_make_rx        = -DPAYLOAD_BYTES=$(call pkg_value,RX_PAYLOAD_BYTES)

TOP_symbol_parse_tx           = symbol_parse
RTL_symbol_parse_tx           = $(RTL_symbol_parse)
C_symbol_parse_tx             = $(C_symbol_parse)
EDGE_C_symbol_parse_tx        = $(EDGE_C_symbol_parse)
VFLAGS_symbol_parse_tx        = -GPAYLOAD_BYTES=$(call pkg_value,TX_PAYLOAD_BYTES)
TBFLAGS_symbol_parse_tx       = -DPAYLOAD_BYTES=$(call pkg_value,TX_PAYLOAD_BYTES)

TBFLAGS_wire_seal = -DPAYLOAD_BYTES=$(call pkg_value,TX_PAYLOAD_BYTES)
TBFLAGS_wire_open = -DPACKET_BYTES=$(call pkg_value,RX_PACKET_BYTES)

TOP_wire_seal_rx = wire_seal
RTL_wire_seal_rx = $(RTL_wire_seal)
C_wire_seal_rx = $(C_wire_seal)
EDGE_C_wire_seal_rx = $(EDGE_C_wire_seal)
VFLAGS_wire_seal_rx = -GPAYLOAD_BYTES=$(call pkg_value,RX_PAYLOAD_BYTES)
TBFLAGS_wire_seal_rx = -DPAYLOAD_BYTES=$(call pkg_value,RX_PAYLOAD_BYTES)

TOP_wire_seal_py = wire_seal
RTL_wire_seal_py = $(RTL_wire_seal)
C_wire_seal_py = $(C_wire_seal)
EDGE_C_wire_seal_py = $(EDGE_C_wire_seal)
VFLAGS_wire_seal_py = -GPAYLOAD_BYTES=$(PY_PAYLOAD_BYTES)
TBFLAGS_wire_seal_py = -DPAYLOAD_BYTES=$(PY_PAYLOAD_BYTES)

TOP_wire_open_tx = wire_open
RTL_wire_open_tx = $(RTL_wire_open)
C_wire_open_tx = $(C_wire_open)
EDGE_C_wire_open_tx = $(EDGE_C_wire_open)
VFLAGS_wire_open_tx = -GPACKET_BYTES=$(call pkg_value,TX_PACKET_BYTES)
TBFLAGS_wire_open_tx = -DPACKET_BYTES=$(call pkg_value,TX_PACKET_BYTES)

TOP_wire_open_py = wire_open
RTL_wire_open_py = $(RTL_wire_open)
C_wire_open_py = $(C_wire_open)
EDGE_C_wire_open_py = $(EDGE_C_wire_open)
VFLAGS_wire_open_py = -GPACKET_BYTES=$(PY_PACKET_BYTES)
TBFLAGS_wire_open_py = -DPACKET_BYTES=$(PY_PACKET_BYTES)

# The block being sent (rtl/tx), against edge/src/block.c.  The testbench is given its build's sizes.
# tx_block_rx is the block of the other end of the link, which sends the channel this end receives.
RTL_tx_block     = $(PKG_SV) prim/gf256_pkg.sv prim/rs_encode_add.sv wire/symbol_make.sv tx/tx_block.sv
C_tx_block       = $(C_WIRE) gf256.c rs.c
EDGE_C_tx_block  = wire.c block.c stream.c
TBFLAGS_tx_block = -DK=$(call pkg_value,TX_K) -DR=$(call pkg_value,TX_R) \
                   -DPAYLOAD_BYTES=$(call pkg_value,TX_PAYLOAD_BYTES)

TOP_tx_block_rx     = tx_block
RTL_tx_block_rx     = $(RTL_tx_block)
C_tx_block_rx       = $(C_tx_block)
EDGE_C_tx_block_rx  = $(EDGE_C_tx_block)
VFLAGS_tx_block_rx  = -GK=$(call pkg_value,RX_K) -GR=$(call pkg_value,RX_R) \
                      -GPAYLOAD_BYTES=$(call pkg_value,RX_PAYLOAD_BYTES)
TBFLAGS_tx_block_rx = -DK=$(call pkg_value,RX_K) -DR=$(call pkg_value,RX_R) \
                      -DPAYLOAD_BYTES=$(call pkg_value,RX_PAYLOAD_BYTES)

# The channels' symbols are whole 32-bit words, and the C allows any size.  So each module that moves
# a symbol a word at a time is also built with a symbol whose last word holds one byte: the sent
# channel's size and one byte more.
ODD_PAYLOAD_BYTES = $(shell expr $(call pkg_value,TX_PAYLOAD_BYTES) + 1)
ODD_PACKET_BYTES  = $(shell expr $(ODD_PAYLOAD_BYTES) + $(call pkg_value,OVERHEAD_BYTES))

TOP_symbol_make_odd     = symbol_make
RTL_symbol_make_odd     = $(RTL_symbol_make)
C_symbol_make_odd       = $(C_symbol_make)
EDGE_C_symbol_make_odd  = $(EDGE_C_symbol_make)
VFLAGS_symbol_make_odd  = -GPAYLOAD_BYTES=$(ODD_PAYLOAD_BYTES)
TBFLAGS_symbol_make_odd = -DPAYLOAD_BYTES=$(ODD_PAYLOAD_BYTES)

TOP_symbol_parse_odd     = symbol_parse
RTL_symbol_parse_odd     = $(RTL_symbol_parse)
C_symbol_parse_odd       = $(C_symbol_parse)
EDGE_C_symbol_parse_odd  = $(EDGE_C_symbol_parse)
VFLAGS_symbol_parse_odd  = -GPAYLOAD_BYTES=$(ODD_PAYLOAD_BYTES)
TBFLAGS_symbol_parse_odd = -DPAYLOAD_BYTES=$(ODD_PAYLOAD_BYTES)

TOP_wire_seal_odd     = wire_seal
RTL_wire_seal_odd     = $(RTL_wire_seal)
C_wire_seal_odd       = $(C_wire_seal)
EDGE_C_wire_seal_odd  = $(EDGE_C_wire_seal)
VFLAGS_wire_seal_odd  = -GPAYLOAD_BYTES=$(ODD_PAYLOAD_BYTES)
TBFLAGS_wire_seal_odd = -DPAYLOAD_BYTES=$(ODD_PAYLOAD_BYTES)

TOP_wire_open_odd     = wire_open
RTL_wire_open_odd     = $(RTL_wire_open)
C_wire_open_odd       = $(C_wire_open)
EDGE_C_wire_open_odd  = $(EDGE_C_wire_open)
VFLAGS_wire_open_odd  = -GPACKET_BYTES=$(ODD_PACKET_BYTES)
TBFLAGS_wire_open_odd = -DPACKET_BYTES=$(ODD_PACKET_BYTES)

TOP_tx_block_odd     = tx_block
RTL_tx_block_odd     = $(RTL_tx_block)
C_tx_block_odd       = $(C_tx_block)
EDGE_C_tx_block_odd  = $(EDGE_C_tx_block)
VFLAGS_tx_block_odd  = -GK=$(call pkg_value,TX_K) -GR=$(call pkg_value,TX_R) -GPAYLOAD_BYTES=$(ODD_PAYLOAD_BYTES)
TBFLAGS_tx_block_odd = -DK=$(call pkg_value,TX_K) -DR=$(call pkg_value,TX_R) -DPAYLOAD_BYTES=$(ODD_PAYLOAD_BYTES)

# The reorder window (rtl/rx), against edge/src/block.c.  rx_window_tx is the window of the other end
# of the link, which receives the channel this end sends.
RTL_rx_window     = $(PKG_SV) prim/gf256_pkg.sv prim/rs_decode.sv rx/rx_window.sv
C_rx_window       = $(C_WIRE) gf256.c rs.c
EDGE_C_rx_window  = wire.c block.c stream.c
TBFLAGS_rx_window = -DK=$(call pkg_value,RX_K) -DR=$(call pkg_value,RX_R) \
                    -DPAYLOAD_BYTES=$(call pkg_value,RX_PAYLOAD_BYTES)

TOP_rx_window_tx     = rx_window
RTL_rx_window_tx     = $(RTL_rx_window)
C_rx_window_tx       = $(C_rx_window)
EDGE_C_rx_window_tx  = $(EDGE_C_rx_window)
VFLAGS_rx_window_tx  = -GK=$(call pkg_value,TX_K) -GR=$(call pkg_value,TX_R) \
                       -GPAYLOAD_BYTES=$(call pkg_value,TX_PAYLOAD_BYTES)
TBFLAGS_rx_window_tx = -DK=$(call pkg_value,TX_K) -DR=$(call pkg_value,TX_R) \
                       -DPAYLOAD_BYTES=$(call pkg_value,TX_PAYLOAD_BYTES)

# Key-frame reassembly (rtl/rx), against edge/src/keyframe.c.  kf_reasm_tx is that of the other end
# of the link.
RTL_kf_reasm     = $(PKG_SV) rx/kf_reasm.sv
EDGE_C_kf_reasm  = keyframe.c
TBFLAGS_kf_reasm = -DPAYLOAD_BYTES=$(call pkg_value,RX_PAYLOAD_BYTES) -DFPS=$(call pkg_value,RX_FRAG_PER_SYMBOL)

TOP_kf_reasm_tx     = kf_reasm
RTL_kf_reasm_tx     = $(RTL_kf_reasm)
EDGE_C_kf_reasm_tx  = $(EDGE_C_kf_reasm)
VFLAGS_kf_reasm_tx  = -GPAYLOAD_BYTES=$(call pkg_value,TX_PAYLOAD_BYTES) -GFPS=$(call pkg_value,TX_FRAG_PER_SYMBOL)
TBFLAGS_kf_reasm_tx = -DPAYLOAD_BYTES=$(call pkg_value,TX_PAYLOAD_BYTES) -DFPS=$(call pkg_value,TX_FRAG_PER_SYMBOL)

# The application FIFO (rtl/mbox), against edge/src/stream.c.  app_fifo_small is a FIFO of 16 bytes,
# which is full, empty or at its end in most cycles; the C's stream has one length, so that build is
# compared with a copy of the C functions at 16 bytes, in the testbench.
RTL_app_fifo    = $(PKG_SV) mbox/app_fifo.sv
EDGE_C_app_fifo = stream.c

TOP_app_fifo_small     = app_fifo
RTL_app_fifo_small     = $(RTL_app_fifo)
VFLAGS_app_fifo_small  = -GBYTES=16
TBFLAGS_app_fifo_small = -DBYTES=16

# The fixed-rate links (rtl/mbox), against the C model of the links, edge/tests/engine_io_links.c,
# which sim/link_model.c sets up.  fixed_rate_link is the era-key link, from the engine to the
# receive diode; fixed_rate_link_objects is the key-object link, from the receive diode to the engine.
RTL_fixed_rate_link     = $(PKG_SV) mbox/fixed_rate_link.sv
TEST_C_fixed_rate_link  = engine_io_links.c
SIM_C_fixed_rate_link   = link_model.c
TBFLAGS_fixed_rate_link = -DMESSAGE_BYTES=$(call pkg_value,LINK_KEY_BYTES) \
                          -DSEND_QUEUE=$(call pkg_value,LINK_KEY_SEND_QUEUE) \
                          -DRECV_QUEUE=$(call pkg_value,LINK_KEY_QUEUE)

TOP_fixed_rate_link_objects     = fixed_rate_link
RTL_fixed_rate_link_objects     = $(RTL_fixed_rate_link)
TEST_C_fixed_rate_link_objects  = $(TEST_C_fixed_rate_link)
SIM_C_fixed_rate_link_objects   = $(SIM_C_fixed_rate_link)
VFLAGS_fixed_rate_link_objects  = -GMESSAGE_BYTES=$(call pkg_value,LINK_OBJECT_BYTES) \
                                  -GSEND_QUEUE=$(call pkg_value,LINK_OBJECT_SEND_QUEUE) \
                                  -GRECV_QUEUE=$(call pkg_value,LINK_OBJECT_QUEUE)
TBFLAGS_fixed_rate_link_objects = -DOBJECT_LINK -DMESSAGE_BYTES=$(call pkg_value,LINK_OBJECT_BYTES) \
                                  -DSEND_QUEUE=$(call pkg_value,LINK_OBJECT_SEND_QUEUE) \
                                  -DRECV_QUEUE=$(call pkg_value,LINK_OBJECT_QUEUE)

# The snapshot link (rtl/mbox), against the same C model.
RTL_snapshot_link     = $(PKG_SV) mbox/snapshot_link.sv
TEST_C_snapshot_link  = engine_io_links.c
SIM_C_snapshot_link   = link_model.c
TBFLAGS_snapshot_link = -DBYTES_MAX=$(call pkg_value,SNAPSHOT_BYTES_MAX) \
                        -DPIECE_BYTES=$(call pkg_value,LINK_PIECE_BYTES)

# The Ethernet halves (rtl/net).  They copy no C: each is compared with sim/net_model.h, which writes
# out the standard's tables and rules.  net_pkg_check is the package's functions with ports
# (sim/net_pkg_check.sv), and net_loop the seven modules joined by a fiber (sim/net_loop.sv).  udp_tx
# and rx_queue are built at the packet length of the channel this end sends or receives, and udp_tx_rx,
# udp_rx_tx and rx_queue_tx at the other channel's, as the other end of the link uses them; udp_tx_odd
# and udp_rx_odd have a packet of an odd number of bytes, whose last pair of bytes is half full.
NET_PKG              = $(PKG_SV) net/net_pkg.sv
RTL_net_pkg_check    = $(NET_PKG) ../sim/net_pkg_check.sv
RTL_pcs_tx           = $(NET_PKG) net/pcs_tx.sv
RTL_mac_tx           = $(NET_PKG) net/mac_tx.sv
RTL_udp_tx           = $(NET_PKG) net/udp_tx.sv
TBFLAGS_udp_tx       = -DPACKET_BYTES=$(call pkg_value,TX_PACKET_BYTES)
TOP_udp_tx_rx        = udp_tx
RTL_udp_tx_rx        = $(RTL_udp_tx)
VFLAGS_udp_tx_rx     = -GPACKET_BYTES=$(call pkg_value,RX_PACKET_BYTES)
TBFLAGS_udp_tx_rx    = -DPACKET_BYTES=$(call pkg_value,RX_PACKET_BYTES)
TOP_udp_tx_odd       = udp_tx
RTL_udp_tx_odd       = $(RTL_udp_tx)
VFLAGS_udp_tx_odd    = -GPACKET_BYTES=255
TBFLAGS_udp_tx_odd   = -DPACKET_BYTES=255
RTL_pcs_rx           = $(NET_PKG) net/pcs_rx.sv
RTL_mac_rx           = $(NET_PKG) net/mac_rx.sv
RTL_udp_rx           = $(NET_PKG) net/udp_rx.sv
TBFLAGS_udp_rx       = -DPACKET_BYTES=$(call pkg_value,RX_PACKET_BYTES)
TOP_udp_rx_tx        = udp_rx
RTL_udp_rx_tx        = $(RTL_udp_rx)
VFLAGS_udp_rx_tx     = -GPACKET_BYTES=$(call pkg_value,TX_PACKET_BYTES)
TBFLAGS_udp_rx_tx    = -DPACKET_BYTES=$(call pkg_value,TX_PACKET_BYTES)
TOP_udp_rx_odd       = udp_rx
RTL_udp_rx_odd       = $(RTL_udp_rx)
VFLAGS_udp_rx_odd    = -GPACKET_BYTES=255
TBFLAGS_udp_rx_odd   = -DPACKET_BYTES=255
RTL_rx_queue         = $(NET_PKG) net/rx_queue.sv
VFLAGS_rx_queue      = -GPACKETS=5
TBFLAGS_rx_queue     = -DPACKET_BYTES=$(call pkg_value,RX_PACKET_BYTES) -DPACKETS=5
TOP_rx_queue_tx      = rx_queue
RTL_rx_queue_tx      = $(RTL_rx_queue)
VFLAGS_rx_queue_tx   = -GPACKET_BYTES=$(call pkg_value,TX_PACKET_BYTES) -GPACKETS=64
TBFLAGS_rx_queue_tx  = -DPACKET_BYTES=$(call pkg_value,TX_PACKET_BYTES) -DPACKETS=64
RTL_net_loop         = $(NET_PKG) net/pcs_tx.sv net/mac_tx.sv net/udp_tx.sv net/pcs_rx.sv net/mac_rx.sv \
                       net/udp_rx.sv net/rx_queue.sv prim/ram.sv ../sim/net_loop.sv
VFLAGS_net_loop      = -GPACKETS=8
TBFLAGS_net_loop     = -DPACKET_BYTES=$(call pkg_value,TX_PACKET_BYTES) -DPACKETS=8
TOP_net_loop_rx      = net_loop
RTL_net_loop_rx      = $(RTL_net_loop)
VFLAGS_net_loop_rx   = -GPACKET_BYTES=$(call pkg_value,RX_PACKET_BYTES) -GPACKETS=5
TBFLAGS_net_loop_rx  = -DPACKET_BYTES=$(call pkg_value,RX_PACKET_BYTES) -DPACKETS=5

# The generated package holds every constant and each module uses a few, so its unused parameters are
# not warned about; the same goes for the Ethernet halves' package.  The vendored reference cores of ref/ (ref/README.md) are not linted at all: they
# are others' code, used only in simulation.  This Verilator configuration file is the only waiver.
VLT = $(OBJ)/cds_edge_pkg.vlt

# A C++ testbench includes the C headers, tb_common.h and the vectors (vectors/NAME_vectors.h).
TB_CXXFLAGS = -I$(CURDIR)/sim -I$(CURDIR)/$(PRIM)/include -I$(CURDIR)/$(PRIM)/tests -I$(CURDIR)/../include \
              -I$(CURDIR)/../../core/include
C_CFLAGS    = -std=c11 -O2 -Wall -Wextra -I$(PRIM)/include -I$(PRIM)/tests
PRIM_HEADERS = $(wildcard $(PRIM)/include/*.h)
PRIM_VECTORS = $(wildcard $(PRIM)/tests/vectors/*.h)

verilator-check:
	@test -x "$(VERILATOR)" || { echo "fpga: Verilator not found on PATH or at $(HOME)/homebrew/bin/verilator;" \
	    "install it or set VERILATOR=..."; exit 1; }

$(VLT): Makefile
	@mkdir -p $(OBJ)
	@printf '%s\n' '`verilator_config' 'lint_off -rule UNUSEDPARAM -file "*cds_edge_pkg.sv"' \
	    'lint_off -rule UNUSEDPARAM -file "*net_pkg.sv"' \
	    'lint_off -file "*/ref/secworks_*"' > $@

# One testbench's module: skipped while its file (the one of RTL_NAME named after the module) says
# "Not yet written", else linted with the files and parameters of that build.
define lint_one
	if grep -qs "Not yet written" $(filter %/$(or $(TOP_$(1)),$(1)).sv,$(addprefix rtl/,$(RTL_$(1)))) /dev/null; \
	then echo "lint $(1): skipped, not yet written"; \
	elif "$(VERILATOR)" --lint-only -Wall --quiet --top-module $(or $(TOP_$(1)),$(1)) $(VFLAGS_$(1)) $(VLT) \
	    $(addprefix rtl/,$(RTL_$(1))); \
	then echo "lint $(1): ok"; else echo "lint $(1): FAILED"; status=1; fi;
endef

lint: verilator-check $(VLT)
	@status=0; $(foreach m,$(TESTBENCHES),$(call lint_one,$(m))) exit $$status

# Verible is the one on PATH, else $(HOME)/homebrew/bin/verible-verilog-format; VERIBLE=... names another.
# It checks one file at a time: with --verify it refuses more than one.  The written wrappers of ref/ are
# checked too; the vendored cores are not.
VERIBLE      ?= $(shell command -v verible-verilog-format 2>/dev/null || echo $(HOME)/homebrew/bin/verible-verilog-format)
VERIBLE_FLAGS = --indentation_spaces=4 --column_limit=110
FORMAT_FILES  = $(filter-out rtl/pkg/%,$(wildcard rtl/*/*.sv)) $(wildcard ref/*.sv)

format:
	@if [ -x "$(VERIBLE)" ]; then status=0; \
	    for f in $(FORMAT_FILES); do "$(VERIBLE)" --verify $(VERIBLE_FLAGS) "$$f" >/dev/null 2>&1 || \
	        { echo "format: $$f is not formatted (see: $(VERIBLE) $(VERIBLE_FLAGS) $$f | diff $$f -)"; status=1; }; \
	    done; [ $$status -eq 0 ] && echo "format: rtl and ref are formatted"; exit $$status; \
	else echo "format: skipped, Verible (verible-verilog-format) is not installed"; fi

# Each step of `make sim` runs even when one before it failed, with its output, exit status and time
# kept in SIM_LOGS; then tools/test_summary.py reports, per step, ok or failed and the tests it ran,
# as at the end of `make tests`.
# The seed of the FPGA testbenches' random inputs (edge/fpga/sim/tb_common.h): TEST_SEED if given,
# else a fresh one for each run, passed to every testbench and printed with the summary.
ifeq ($(origin TEST_SEED),undefined)
TEST_SEED := $(shell od -An -N8 -tu8 /dev/urandom | tr -d ' ')
endif
export TEST_SEED

PYTHON    ?= python3
SIM_LOGS  ?= $(OBJ)/logs
SIM_STEPS  = pkg-check lint format $(addprefix sim-,$(TESTBENCHES))

sim:
	@mkdir -p "$(SIM_LOGS)"; rm -f "$(SIM_LOGS)"/*.log "$(SIM_LOGS)"/*.status "$(SIM_LOGS)"/*.seconds \
	"$(SIM_LOGS)"/summary.txt; \
	echo "Testbench seed: TEST_SEED=$(TEST_SEED) (give it to make to repeat this run's inputs)" > "$(SIM_LOGS)/notes"; \
	for t in $(SIM_STEPS); do start=$$(date +%s); \
	{ $(MAKE) --no-print-directory $$t; echo $$? > "$(SIM_LOGS)/$$t.status"; } 2>&1 | tee "$(SIM_LOGS)/$$t.log"; \
	echo $$(( $$(date +%s) - start )) > "$(SIM_LOGS)/$$t.seconds"; done; \
	$(PYTHON) ../../tools/test_summary.py --title "make sim" "$(SIM_LOGS)" $(SIM_STEPS)

sim-%: verilator-check
	@if [ -f sim/tb_$(or $(TOP_$*),$*).cpp ]; then \
	    $(MAKE) --no-print-directory $(OBJ)/$*/tb && echo "#### sim-$*" && ./$(OBJ)/$*/tb; \
	else echo "sim-$*: skipped, sim/tb_$(or $(TOP_$*),$*).cpp not yet written"; fi

# The C files that the testbenches compare with, compiled as C and shared by every testbench: those
# of core/primitives/src in sim/obj/c, those of edge/src in sim/obj/c/edge.
# `c_objects NAME` lists the object files of one testbench.
c_objects = $(addprefix $(OBJ)/c/,$(patsubst %.c,%.o,$(C_$(1)))) \
            $(addprefix $(OBJ)/c/edge/,$(patsubst %.c,%.o,$(EDGE_C_$(1)))) \
            $(addprefix $(OBJ)/c/tests/,$(patsubst %.c,%.o,$(TEST_C_$(1)))) \
            $(addprefix $(OBJ)/c/sim/,$(patsubst %.c,%.o,$(SIM_C_$(1))))
$(OBJ)/c/%.o: $(PRIM)/src/%.c $(PRIM_HEADERS)
	@mkdir -p $(OBJ)/c
	$(CC) $(C_CFLAGS) -c $< -o $@
$(OBJ)/c/edge/%.o: ../src/%.c $(HEADERS)
	@mkdir -p $(OBJ)/c/edge
	$(CC) $(CFLAGS) -c $< -o $@
# The C models of edge/tests (TEST_C_NAME), and the C files of sim/ that wrap them for a testbench
# (SIM_C_NAME).
$(OBJ)/c/tests/%.o: ../tests/%.c $(HEADERS) $(wildcard ../tests/*.h)
	@mkdir -p $(OBJ)/c/tests
	$(CC) $(CFLAGS) -I../tests -c $< -o $@
$(OBJ)/c/sim/%.o: sim/%.c $(HEADERS) $(wildcard ../tests/*.h sim/*.h)
	@mkdir -p $(OBJ)/c/sim
	$(CC) $(CFLAGS) -I../tests -Isim -c $< -o $@

.SECONDEXPANSION:
$(OBJ)/%/tb: $$(addprefix rtl/,$$(RTL_$$*)) sim/tb_$$(or $$(TOP_$$*),$$*).cpp sim/tb_common.h \
             $$(call c_objects,$$*) $(HEADERS) $(PRIM_VECTORS) $(VLT) Makefile
	"$(VERILATOR)" --cc --exe --build -j 0 -Wall --assert --quiet -MAKEFLAGS -s \
	    --top-module $(or $(TOP_$*),$*) $(VFLAGS_$*) -Mdir $(OBJ)/$* -o tb \
	    -CFLAGS "$(TB_CXXFLAGS) $(TBFLAGS_$*)" $(VLT) $(addprefix rtl/,$(RTL_$*)) \
	    $(CURDIR)/sim/tb_$(or $(TOP_$*),$*).cpp \
	    $(addprefix $(CURDIR)/,$(call c_objects,$*))

# Kept between runs, so that only what changed is rebuilt.
.PRECIOUS: $(OBJ)/c/%.o $(OBJ)/c/edge/%.o $(OBJ)/c/tests/%.o $(OBJ)/c/sim/%.o $(OBJ)/%/tb

sync:
	@sh ./sync.sh check

clean:
	rm -f gen/gen_pkg $(PKG).new
	rm -rf $(OBJ)

.PHONY: pkg pkg-check lint format sim sync clean force verilator-check
