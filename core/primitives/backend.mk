# backend.mk -- which code is behind the primitives' API.  Included by every Makefile that links
# libcdscrypto.a, so that each program's "Backend:" line names the code it is linked with.
#
#   BACKEND=lib   the default: the vendored third-party libraries (third_party/README.md) behind this
#                 library's API, with the modules they have no counterpart for taken from src/
#   BACKEND=src   the in-house code in src/ throughout
#
# Given on the command line of the top Makefile, BACKEND reaches every sub-make.

BACKEND ?= lib

ifeq ($(BACKEND),lib)
BACKEND_NAME = third-party libraries (third_party/; gf256, rs, kdf, aes256gcm and mlkem1024 from src/)
else ifeq ($(BACKEND),src)
BACKEND_NAME = in-house code (src/, BACKEND=src)
else
$(error BACKEND must be lib or src, not $(BACKEND))
endif
