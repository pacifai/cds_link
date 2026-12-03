#!/usr/bin/env python3
"""
Unit tests for secure_link.py (the protocol of ../SPEC/PROTOCOL-edge.md)

    python3 unit_tests.py                 # default seed
    python3 unit_tests.py --seed 42       # reproduce a run
    python3 unit_tests.py --seed 42 -v    # verbose
    SEED=42 python3 unit_tests.py         # seed via environment
    python3 unit_tests.py --seeds 20      # run the whole suite for seeds 0..20
                                          # and report which seeds (and tests) failed
    python3 unit_tests.py --seeds 999 -j 0   # the same, one worker process per CPU core

Every randomised test derives its own random generator from the seed AND the
test's name, so a failure is reproducible with the same seed regardless of the
order the tests ran in.  The seed is printed at the start of every run.

Where possible, methods are checked against EXTERNAL knowledge rather than
against themselves:
  * GF(2^8) arithmetic ........ against schoolbook polynomial multiplication
                                 and the published antilog table for 0x11D
  * Reed-Solomon ............... against the Cauchy-matrix definition and the
                                 MDS property ("any k of k+r rebuild the block")
  * X25519 ..................... against RFC 7748 test vectors
  * HKDF (derive_root etc.) .... against an independent RFC 5869 implementation,
                                 itself validated on the RFC's test case 1
  * era secret ................. against SHA-256 computed directly with hashlib
  * ChaCha20-Poly1305 .......... against the RFC 8439 test vector
  * ML-KEM-768 ................. against FIPS 203 sizes and cross-implementation
                                 agreement (pqcrypto vs kyber-py) when both exist
  * "no cryptography happened" . by counting AEAD calls with a stand-in class

Each test class covers one component; each test method states, in its docstring,
exactly what property is being checked.

Classical mode is deprecated and switched off in secure_link (CLASSICAL_MODE).
These tests go on checking its code until it is taken out, so they switch it
on, below; TestClassicalSwitch checks the switch itself.
"""

import argparse
import contextlib
import errno
import fractions
import hashlib
import hmac
import io
import os
import random
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import secure_link as L

L.CLASSICAL_MODE = True      # deprecated and off in secure_link; on here so that both modes are still tested

# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------
SEED = int(os.environ.get("SEED", "1234"))


class SeededTest(unittest.TestCase):
    """Base class: every test gets a deterministic RNG from (SEED, test name)."""

    def setUp(self):
        # keyed on class + method name, not self.id(), so the stream is identical whether this
        # file runs as a script, is imported, or runs in a parallel worker process
        self.rng = random.Random(f"{SEED}:{type(self).__name__}.{self._testMethodName}")

    def rand_bytes(self, n):
        return bytes(self.rng.getrandbits(8) for _ in range(n))

    def need_kem(self):
        try:
            L.kem()
        except Exception as e:
            self.skipTest(f"no ML-KEM backend available: {e}")


# ---------------------------------------------------------------------------
# Independent reference implementations used as external checks
# ---------------------------------------------------------------------------
def ref_gf_mul(a, b, poly=0x11D):
    """Schoolbook carry-less multiplication reduced modulo the field polynomial.
    This is the definition of GF(2^8) multiplication, written without tables."""
    result = 0
    for bit in range(8):
        if (b >> bit) & 1:
            result ^= a << bit
    for bit in range(15, 7, -1):          # reduce degree 15..8 down to < 8
        if (result >> bit) & 1:
            result ^= poly << (bit - 8)
    return result


def ref_hkdf_sha256(ikm, salt, info, length):
    """RFC 5869 HKDF-SHA256, extract then expand, written from the RFC."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


# ===========================================================================
# 1. GF(2^8) arithmetic
# ===========================================================================
class TestGaloisField(SeededTest):

    def test_antilog_table_matches_published_values(self):
        """The first entries of the exp table for polynomial 0x11D must match the
        widely published antilog table used by QR codes and Reed-Solomon codecs."""
        published = [1, 2, 4, 8, 16, 32, 64, 128, 29, 58, 116, 232, 205, 135, 19, 38,
                     76, 152, 45, 90, 180, 117, 234, 201, 143, 3]
        self.assertEqual(L.GF_EXP[:len(published)], published)

    def test_two_is_a_primitive_element(self):
        """2 generates all 255 non-zero field elements and the table has period 255."""
        self.assertEqual(len(set(L.GF_EXP[:255])), 255)
        self.assertEqual(L.GF_EXP[255], L.GF_EXP[0])
        self.assertNotIn(0, L.GF_EXP)

    def test_log_and_exp_are_inverses(self):
        """exp[log[x]] == x for every non-zero x, and log[exp[i]] == i for i < 255."""
        for x in range(1, 256):
            self.assertEqual(L.GF_EXP[L.GF_LOG[x]], x)
        for i in range(255):
            self.assertEqual(L.GF_LOG[L.GF_EXP[i]], i)

    def test_multiplication_matches_schoolbook_definition(self):
        """Table-based _gf_mul equals carry-less polynomial multiplication mod 0x11D
        on 2,000 random pairs plus every pair involving 0 and 1."""
        for _ in range(2000):
            a, b = self.rng.randrange(256), self.rng.randrange(256)
            self.assertEqual(L._gf_mul(a, b), ref_gf_mul(a, b), f"{a} * {b}")
        for a in range(256):
            self.assertEqual(L._gf_mul(a, 0), 0)
            self.assertEqual(L._gf_mul(a, 1), a)

    def test_inverse_is_a_true_inverse(self):
        """gf_inv(a) * a == 1 for every non-zero a, checked with the reference multiply."""
        for a in range(1, 256):
            self.assertEqual(ref_gf_mul(a, L.gf_inv(a)), 1)

    def test_matrix_inverse_on_random_invertible_matrices(self):
        """_gf_mat_inv(A) * A == identity, using the reference multiply for the product."""
        for _ in range(20):
            n = self.rng.randint(1, 8)
            # random Cauchy matrix: always invertible
            xs = self.rng.sample(range(256), 2 * n)
            A = [[L.gf_inv(xs[i] ^ xs[n + j]) for j in range(n)] for i in range(n)]
            Ainv = L._gf_mat_inv(A)
            for i in range(n):
                for j in range(n):
                    dot = 0
                    for t in range(n):
                        dot ^= ref_gf_mul(Ainv[i][t], A[t][j])
                    self.assertEqual(dot, 1 if i == j else 0)


# ===========================================================================
# 2. Reed-Solomon erasure code
# ===========================================================================
class TestReedSolomon(SeededTest):

    def random_code(self):
        k = self.rng.randint(1, 24)
        r = self.rng.randint(1, 12)
        return L.RSCode(k, k + r), k, r

    def test_constructor_rejects_impossible_parameters(self):
        """k must be at least 1, k <= m, and m <= 256 (field size limit)."""
        with self.assertRaises(ValueError):
            L.RSCode(0, 5)
        with self.assertRaises(ValueError):
            L.RSCode(10, 5)
        with self.assertRaises(ValueError):
            L.RSCode(200, 257)
        L.RSCode(200, 256)                      # boundary is allowed

    def test_encode_is_systematic(self):
        """The first k output symbols are the source symbols, unchanged."""
        rs, k, r = self.random_code()
        src = [self.rand_bytes(40) for _ in range(k)]
        out = rs.encode(src)
        self.assertEqual(len(out), k + r)
        self.assertEqual(out[:k], src)

    def test_repair_symbols_follow_the_cauchy_definition(self):
        """Repair symbol i must equal XOR_j C[i][j] * source_j byte by byte, with
        C[i][j] = 1 / ((k+i) XOR j), computed here with the reference multiply."""
        rs, k, r = self.random_code()
        length = 17
        src = [self.rand_bytes(length) for _ in range(k)]
        out = rs.encode(src)
        for i in range(r):
            for pos in range(length):
                expected = 0
                for j in range(k):
                    c = L.gf_inv((k + i) ^ j)
                    expected ^= ref_gf_mul(c, src[j][pos])
                self.assertEqual(out[k + i][pos], expected, f"repair {i} byte {pos}")

    def test_any_k_of_k_plus_r_symbols_rebuild_the_block(self):
        """MDS property: every random subset of exactly k received symbols decodes
        to the original sources, whichever symbols were lost."""
        rs, k, r = self.random_code()
        src = [self.rand_bytes(33) for _ in range(k)]
        out = rs.encode(src)
        for _ in range(25):
            keep = self.rng.sample(range(k + r), k)
            self.assertEqual(rs.decode({i: out[i] for i in keep}), src)

    def test_decode_with_more_than_k_symbols_and_with_none_lost(self):
        """Extra surviving symbols are harmless; the no-loss fast path is exact."""
        rs, k, r = self.random_code()
        src = [self.rand_bytes(8) for _ in range(k)]
        out = rs.encode(src)
        self.assertEqual(rs.decode(dict(enumerate(out))), src)
        n_keep = self.rng.randint(k, k + r)
        keep = self.rng.sample(range(k + r), n_keep)
        self.assertEqual(rs.decode({i: out[i] for i in keep}), src)

    def test_encoding_is_linear(self):
        """encode(a XOR b) == encode(a) XOR encode(b): the code is a linear map."""
        rs, k, r = self.random_code()
        a = [self.rand_bytes(12) for _ in range(k)]
        b = [self.rand_bytes(12) for _ in range(k)]
        axb = [bytes(x ^ y for x, y in zip(p, q)) for p, q in zip(a, b)]
        ea, eb, eaxb = rs.encode(a), rs.encode(b), rs.encode(axb)
        for p, q, s in zip(ea, eb, eaxb):
            self.assertEqual(bytes(x ^ y for x, y in zip(p, q)), s)

    def test_fewer_than_k_symbols_cannot_decode(self):
        """With only k-1 symbols the decoder must refuse with a clear ValueError, never return
        garbage.  When the random draw gives k = 1 this is decoding from zero symbols, which
        must be refused just the same.  Zero symbols are also refused for any k."""
        rs, k, r = self.random_code()
        src = [self.rand_bytes(8) for _ in range(k)]
        out = rs.encode(src)
        keep = self.rng.sample(range(k + r), k - 1)
        with self.assertRaisesRegex(ValueError, "need at least k"):
            rs.decode({i: out[i] for i in keep})
        with self.assertRaisesRegex(ValueError, "need at least k"):
            rs.decode({})

    def test_decode_rejects_malformed_input(self):
        """Symbol indices outside 0..k+r-1, and symbols of unequal length, are refused with a
        ValueError instead of failing somewhere inside the matrix algebra."""
        rs, k, r = self.random_code()
        src = [self.rand_bytes(8) for _ in range(k)]
        out = rs.encode(src)
        good = {i: out[i] for i in range(k)}
        for bad_index in (k + r, k + r + self.rng.randint(1, 50), -1):
            with self.assertRaisesRegex(ValueError, "outside"):
                rs.decode({**good, bad_index: out[0]})
        uneven = {**good, k: out[k]}                 # k+1 symbols, so at least two to compare
        uneven[self.rng.choice(list(uneven))] = self.rand_bytes(self.rng.randint(1, 7))
        with self.assertRaisesRegex(ValueError, "differ in length"):
            rs.decode(uneven)


# ===========================================================================
# 3. X25519 and ML-KEM primitives
# ===========================================================================
class TestX25519(SeededTest):
    # RFC 7748 section 6.1
    ALICE_SK = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    ALICE_PK = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    BOB_SK = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    BOB_PK = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    SHARED = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    def test_rfc7748_shared_secret(self):
        """x25519() reproduces the RFC 7748 Alice/Bob shared secret from both sides."""
        self.assertEqual(L.x25519(self.ALICE_SK, self.BOB_PK), self.SHARED)
        self.assertEqual(L.x25519(self.BOB_SK, self.ALICE_PK), self.SHARED)

    def test_rfc7748_public_keys(self):
        """The public key derived from each RFC private key matches the RFC."""
        for sk, pk in ((self.ALICE_SK, self.ALICE_PK), (self.BOB_SK, self.BOB_PK)):
            derived = X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            self.assertEqual(derived, pk)

    def test_keypair_shape_and_agreement(self):
        """x25519_keypair() gives 32-byte keys, and two fresh pairs agree on a secret."""
        for _ in range(5):
            sk1, pk1 = L.x25519_keypair()
            sk2, pk2 = L.x25519_keypair()
            self.assertEqual((len(sk1), len(pk1)), (32, 32))
            self.assertEqual(L.x25519(sk1, pk2), L.x25519(sk2, pk1))
            self.assertNotEqual(pk1, pk2)

    def test_low_order_point_is_refused_by_the_library(self):
        """X25519 with the all-zero public key (a low-order point) has an all-zero result, which
        the cryptography library refuses with ValueError instead of returning it (RFC 7748
        section 6.1 advises checking for it).  Exchange therefore never sees ZERO32 from
        x25519(); it must catch this error to refuse such a key."""
        sk, _ = L.x25519_keypair()
        with self.assertRaises(ValueError):
            L.x25519(sk, bytes(32))


def with_coefficient(ek, i, value):
    """An ML-KEM-768 encapsulation key with its i-th 12-bit coefficient (of the 768 packed two to three
    bytes in its first 1,152 bytes, FIPS 203 ByteEncode_12) set to `value`."""
    b, j = bytearray(ek), 3 * (i // 2)
    if i % 2 == 0:
        b[j], b[j + 1] = value & 0xFF, (b[j + 1] & 0xF0) | (value >> 8)
    else:
        b[j + 1], b[j + 2] = (b[j + 1] & 0x0F) | ((value & 0x0F) << 4), value >> 4
    return bytes(b)


def with_byte_flipped(data, i):
    b = bytearray(data)
    b[i] ^= 0x01
    return bytes(b)


class TestMLKEM(SeededTest):

    def setUp(self):
        super().setUp()
        self.need_kem()
        self.kem = L.kem()

    def test_key_checks_are_those_of_fips203(self):
        """mlkem_ek_valid is FIPS 203 7.2's input check: a key from keygen passes; one coefficient of
        3,328 (q - 1) still passes, and one of 3,329 (q) or 4,095 fails, at the first and last of the
        768 positions, either half of a byte triple, and random ones; a byte short or long fails.  The
        library agrees: it encapsulates to the first and raises ValueError on the others (kyber-py and
        pqcrypto alike).  mlkem_dk_valid is 7.3's: a dk from keygen passes; one whose stored H(ek) or
        embedded ek is changed, or of the wrong length, fails."""
        pk, sk = self.kem.keygen()
        self.assertTrue(L.mlkem_ek_valid(pk))
        self.assertTrue(L.mlkem_dk_valid(sk))
        for i in [0, 1, 766, 767] + self.rng.sample(range(2, 766), 4):
            edge = with_coefficient(pk, i, 3328)
            self.assertTrue(L.mlkem_ek_valid(edge), i)
            self.assertEqual(len(self.kem.encaps(edge)[0]), 1088)
            for value in (3329, 4095):
                bad = with_coefficient(pk, i, value)
                self.assertFalse(L.mlkem_ek_valid(bad), (i, value))
                with self.assertRaises(ValueError, msg=(i, value)):
                    self.kem.encaps(bad)
        self.assertFalse(L.mlkem_ek_valid(pk[:-1]))
        self.assertFalse(L.mlkem_ek_valid(pk + b"\x00"))
        for where in (1152 + 1184, 1152 + 1184 + 31, 1152 + self.rng.randrange(1184)):   # H(ek), and the ek it covers
            self.assertFalse(L.mlkem_dk_valid(with_byte_flipped(sk, where)), where)
        self.assertFalse(L.mlkem_dk_valid(sk[:-1]))

    def test_fips203_sizes(self):
        """ML-KEM-768 sizes per FIPS 203: public key 1184, ciphertext 1088, secret 32."""
        pk, sk = self.kem.keygen()
        ct, ss = self.kem.encaps(pk)
        self.assertEqual((len(pk), len(ct), len(ss)), (1184, 1088, 32))
        self.assertEqual((L._KEM.PK, L._KEM.CT, L._KEM.SS), (1184, 1088, 32))

    def test_round_trip_and_implicit_rejection(self):
        """decaps(sk, ct) returns the encapsulated secret; a corrupted ciphertext
        yields a DIFFERENT secret (FIPS 203 implicit rejection), never an error."""
        for _ in range(3):
            pk, sk = self.kem.keygen()
            ct, ss = self.kem.encaps(pk)
            self.assertEqual(self.kem.decaps(sk, ct), ss)
            bad = bytearray(ct)
            bad[self.rng.randrange(len(bad))] ^= 1 << self.rng.randrange(8)
            self.assertNotEqual(self.kem.decaps(sk, bytes(bad)), ss)

    def test_two_independent_implementations_agree(self):
        """Keys made by one implementation must work with the other: an external
        cross-check that the wrapper really implements ML-KEM-768."""
        try:
            from pqcrypto.kem import ml_kem_768 as PQ
            from kyber_py.ml_kem import ML_KEM_768 as KY
        except Exception:
            self.skipTest("both pqcrypto and kyber-py are needed for the cross-check")
        pk, sk = PQ.keygen()
        secret, ct = KY.encaps(pk)                 # kyber-py returns (secret, ciphertext)
        self.assertEqual(PQ.decaps(sk, ct), secret)
        ek, dk = KY.keygen()
        ct2, secret2 = PQ.encaps(ek)
        self.assertEqual(KY.decaps(dk, ct2), secret2)


# ===========================================================================
# 4. Key derivation and wire-format helpers
# ===========================================================================
class TestKeyDerivation(SeededTest):

    def test_reference_hkdf_passes_rfc5869_test_case_1(self):
        """Sanity-check the reference used below against the RFC's own vector."""
        okm = ref_hkdf_sha256(b"\x0b" * 22, bytes(range(13)), bytes(range(0xF0, 0xFA)), 42)
        self.assertEqual(okm.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

    def test_derive_root_is_hkdf_of_psk_and_static_secret(self):
        """derive_root(psk, run_id, ss) == HKDF(ikm = psk||ss, salt = run_id, info = "udp-link/v9 root", 32)."""
        for _ in range(10):
            psk, run_id, ss = self.rand_bytes(32), self.rand_bytes(16), self.rand_bytes(32)
            self.assertEqual(L.derive_root(psk, run_id, ss),
                             ref_hkdf_sha256(psk + ss, run_id, b"udp-link/v9 root", 32))

    def test_packet_key_is_hkdf_of_root_and_era_secret(self):
        """packet_key(root, S) == HKDF(ikm = root, salt = S, info = "udp-link/v9 packet key", 32)."""
        for _ in range(10):
            root, S = self.rand_bytes(32), self.rand_bytes(32)
            self.assertEqual(L.packet_key(root, S), ref_hkdf_sha256(root, S, b"udp-link/v9 packet key", 32))

    def test_k0_is_the_packet_key_with_a_zero_salt(self):
        """A peer's K0 is packet_key(root, ZERO32) with root = derive_root(psk, run_id, static_ss),
        and both peers of a link compute the same static secret."""
        enclave, external, psk = L.make_link("classical")
        self.assertEqual(enclave.static_ss, external.static_ss)
        x_pk = X25519PrivateKey.from_private_bytes(external._static_sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.assertEqual(enclave.static_ss, L.x25519(enclave._static_sk, x_pk))
        self.assertEqual(external.root, ref_hkdf_sha256(psk + external.static_ss, external.run_id, b"udp-link/v9 root", 32))
        self.assertEqual(external.K0, L.packet_key(external.root, L.ZERO32))
        self.assertEqual(external.K0, ref_hkdf_sha256(external.root, b"\x00" * 32, b"udp-link/v9 packet key", 32))

    def test_era_secret_is_sha256_of_label_and_its_terms(self):
        """era_secret(ee, es, se, kem_ss) == SHA-256("udp-link/v9 era secret" || ee || es || se || kem_ss);
        without a KEM secret the hash stops after se; every term changes the result."""
        ee, es, se, kss = (self.rand_bytes(32) for _ in range(4))
        L_ = b"udp-link/v9 era secret"
        self.assertEqual(L.era_secret(ee, es, se), hashlib.sha256(L_ + ee + es + se).digest())
        self.assertEqual(L.era_secret(ee, es, se, kss), hashlib.sha256(L_ + ee + es + se + kss).digest())
        base = L.era_secret(ee, es, se, kss)
        for changed in (L.era_secret(se, es, ee, kss), L.era_secret(ee, se, es, kss), L.era_secret(ee, es, se),
                        L.era_secret(ee, es, se, self.rand_bytes(32))):
            self.assertNotEqual(base, changed)

    def test_psk_from_shares_is_hkdf_of_both_shares(self):
        """psk_from_shares(a, b) == HKDF(salt=None, info="udp-link/v9 psk", ikm=a||b); either share
        alone determines nothing (changing one changes the PSK), and the order matters."""
        a, b = self.rand_bytes(32), self.rand_bytes(32)
        self.assertEqual(L.psk_from_shares(a, b), ref_hkdf_sha256(a + b, b"", b"udp-link/v9 psk", 32))
        self.assertNotEqual(L.psk_from_shares(a, b), L.psk_from_shares(b, a))
        self.assertNotEqual(L.psk_from_shares(a, b), L.psk_from_shares(a, self.rand_bytes(32)))

    def test_different_inputs_give_different_keys(self):
        """Changing any input (psk, run id, static secret, era secret) changes the key."""
        psk, run_id, ss, S = self.rand_bytes(32), self.rand_bytes(16), self.rand_bytes(32), self.rand_bytes(32)
        base = L.packet_key(L.derive_root(psk, run_id, ss), S)
        self.assertNotEqual(base, L.packet_key(L.derive_root(self.rand_bytes(32), run_id, ss), S))
        self.assertNotEqual(base, L.packet_key(L.derive_root(psk, self.rand_bytes(16), ss), S))
        self.assertNotEqual(base, L.packet_key(L.derive_root(psk, run_id, self.rand_bytes(32)), S))
        self.assertNotEqual(base, L.packet_key(L.derive_root(psk, run_id, ss), self.rand_bytes(32)))
        self.assertNotEqual(base, L.packet_key(L.derive_root(psk, run_id, ss), L.ZERO32))


class TestWireFormat(SeededTest):

    def test_header_layout_and_size(self):
        """Header = version(1) = 9 || reserved(3) = 0 || run id(16) || counter(8 BE) || reserved(4) = 0,
        32 bytes; unpack returns the three fields."""
        self.assertEqual(L.HDR.size, 32)
        self.assertEqual(L.VERSION, 9)
        run_id = self.rand_bytes(16)
        counter = self.rng.getrandbits(64)
        packed = L.HDR.pack(L.VERSION, run_id, counter)
        self.assertEqual(packed[0], 9)
        self.assertEqual(packed[1:4], b"\x00\x00\x00")
        self.assertEqual(packed[4:20], run_id)
        self.assertEqual(packed[20:28], counter.to_bytes(8, "big"))
        self.assertEqual(packed[28:32], b"\x00\x00\x00\x00")
        self.assertEqual(L.HDR.unpack(packed), (9, run_id, counter))

    def test_nonce_is_12_bytes_from_the_counter(self):
        """Nonce = 4 zero bytes || 8-byte big-endian counter; distinct counters give distinct nonces."""
        n = L._nonce(0x0102030405060708)
        self.assertEqual(n, b"\x00\x00\x00\x00" + bytes.fromhex("0102030405060708"))
        self.assertEqual(len({L._nonce(c) for c in range(1000)}), 1000)
        self.assertEqual(len(L._nonce(2 ** 64 - 1)), 12)

    def test_symbol_pack_and_parse_round_trip(self):
        """make_symbol pads to the payload size; parse_symbol recovers type and body exactly."""
        for _ in range(30):
            payload = self.rng.randint(64, 1500)
            typ = self.rng.choice([L.T_APP, L.T_KEY, L.T_DUMMY])
            body = self.rand_bytes(self.rng.randint(0, payload - 3))
            sym = L.make_symbol(body, typ, payload)
            self.assertEqual(len(sym), payload)
            self.assertEqual(L.parse_symbol(sym), (typ, body))

    def test_key_frame_header_layout(self):
        """KF = kind(1) || num(8 BE) || idx(1) || total(1): 11 bytes, eras are 64-bit."""
        self.assertEqual(L.KF.size, 11)
        num = self.rng.getrandbits(64)
        packed = L.KF.pack(L.K_CT, num, 3, 7)
        self.assertEqual(packed[0], L.K_CT)
        self.assertEqual(packed[1:9], num.to_bytes(8, "big"))
        self.assertEqual(packed[9:], bytes([3, 7]))
        self.assertEqual((L.K_EK, L.K_CT), (1, 2))
        self.assertEqual((L.T_APP, L.T_KEY, L.T_DUMMY), (0, 1, 2))

    def test_aead_primitive_matches_rfc8439(self):
        """The AEAD the protocol relies on reproduces the RFC 8439 section 2.8.2 vector."""
        key = bytes(range(0x80, 0xA0))
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
              b"for the future, sunscreen would be it.")
        ct = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
        self.assertEqual(ct[:16].hex(), "d31a8d34648e60db7b86afbc53ef7ec2")
        self.assertEqual(ct[-16:].hex(), "1ae10b594f09e26a7e902ecbd0600691")

    def test_packet_is_header_plus_aead_of_symbol_with_header_as_aad(self):
        """A sent packet = HDR || ChaCha20-Poly1305(key, nonce = _nonce(counter), symbol, aad = HDR):
        opening it directly with the module's primitives recovers a symbol of payload bytes,
        and a packet is exactly 32 + payload + 16 bytes."""
        peer = fresh_external(self)
        p = peer._next_packet()
        v, run_id, counter = L.HDR.unpack(p[:L.HDR.size])
        self.assertEqual(len(p), peer.scfg.packet_size)
        self.assertEqual(len(p), L.HDR.size + peer.scfg.payload + L.TAG)
        pt = ChaCha20Poly1305(peer.K0).decrypt(L.NONCE_PREFIX + counter.to_bytes(8, "big"), p[L.HDR.size:], p[:L.HDR.size])
        self.assertEqual(len(pt), peer.scfg.payload)
        with self.assertRaises(InvalidTag):           # the header is authenticated
            bad = bytearray(p); bad[4] ^= 1
            ChaCha20Poly1305(peer.K0).decrypt(L._nonce(counter), bytes(bad[L.HDR.size:]), bytes(bad[:L.HDR.size]))


# ===========================================================================
# 5. Configuration
# ===========================================================================
class TestProtocolConfig(SeededTest):

    def test_payload_arithmetic(self):
        """payload = packet_size - 32 (header) - 16 (tag); app bytes = payload - 3; fragments = payload - 14."""
        for _ in range(20):
            size = self.rng.randint(80, 1500)
            cfg = L.ProtocolConfig(packet_size=size)
            self.assertEqual(cfg.payload, size - 48)
            self.assertEqual(cfg.app_per_symbol, size - 51)
            self.assertEqual(cfg.frag_per_symbol, size - 62)
            self.assertEqual(cfg.m, cfg.k + cfg.r)
        self.assertEqual(L.forward_config().frag_per_symbol, 962)       # PROTOCOL-edge.md 3.2
        self.assertEqual(L.backward_config().frag_per_symbol, 194)

    def test_validate_rejects_bad_settings(self):
        """k+r > 256, a packet too small to hold a key fragment, a zero era, key rows outside
        1..k-1 in either mode, or fewer than two kept keys all raise."""
        with self.assertRaises(ValueError):
            L.ProtocolConfig(k=200, r=57).validate()
        with self.assertRaises(ValueError):
            L.ProtocolConfig(packet_size=60).validate()
        with self.assertRaises(ValueError):
            L.ProtocolConfig(era_blocks=0).validate()
        with self.assertRaises(ValueError):
            L.ProtocolConfig(key_rows_classical=0).validate()
        with self.assertRaises(ValueError):
            L.ProtocolConfig(key_rows_pq=16).validate()
        with self.assertRaises(ValueError):
            L.ProtocolConfig(keep_dk=1).validate()
        with self.assertRaises(ValueError):
            L.ProtocolConfig(keep_eras=1).validate()
        L.ProtocolConfig().validate()

    def test_presets_and_overrides(self):
        """Forward is 1024 B at 2000/s, k=16, era 90 blocks, 1 key row in both modes; backward is
        256 B at 500/s, k=8, era 40 blocks, 1 key row classical / 2 quantum-safe (PROTOCOL-edge.md 3.1);
        keyword overrides apply."""
        f, b = L.forward_config(), L.backward_config()
        self.assertEqual((f.packet_size, round(1 / f.interval), f.k, f.era_blocks), (1024, 2000, 16, 90))
        self.assertEqual((b.packet_size, round(1 / b.interval), b.k, b.era_blocks), (256, 500, 8, 40))
        self.assertEqual((f.key_rows("classical"), f.key_rows("pq")), (1, 1))
        self.assertEqual((b.key_rows("classical"), b.key_rows("pq")), (1, 2))
        self.assertEqual(L.forward_config(r=9, interval=0.001).r, 9)
        self.assertEqual(L.backward_config(era_blocks=7).era_blocks, 7)
        self.assertIn("Mbit/s", f.describe("x"))
        self.assertEqual(f.trial_interval, f.m)

    def test_eras_at_other_rates(self):
        """A rate given without era_blocks keeps the preset's era length in seconds, rounded half
        up, and at least two carousel passes in the more demanding mode (PROTOCOL-edge.md 3.1).  The
        same values as the C's test_eras_at_other_rates, so both ends agree on every era."""
        fwd = {2000: 90, 1000: 45, 4000: 180, 8000: 360, 16000: 720, 3333: 150,
               500: 23,                    # 22.5: half up, not Python's round-to-even
               100: 18}                    # 4.5, raised to two quantum-safe passes
        bwd = {500: 40, 1000: 80, 449: 36, 250: 36}
        for pps, blocks in fwd.items():
            self.assertEqual(L.forward_config(interval=1.0 / pps).era_blocks, blocks, pps)
        for pps, blocks in bwd.items():
            self.assertEqual(L.backward_config(interval=1.0 / pps).era_blocks, blocks, pps)
        self.assertEqual(L.forward_config(interval=1.0 / 8000, era_blocks=7).era_blocks, 7)   # explicit wins
        for pps in (1000, 5000, 8000, 20000):
            c = L.forward_config(interval=1.0 / pps)
            self.assertLessEqual(abs(c.era_blocks * c.m * c.interval - 0.99), c.m * c.interval)
        # network_tests builds its channels with the same rule
        import network_tests as N
        self.assertEqual(N.channel_config("fwd", 8000, None).era_blocks, 360)
        self.assertEqual(N.channel_config("bwd", 250, None).era_blocks, 36)
        self.assertEqual(L.ProtocolConfig(trial_interval_packets=5).trial_interval, 5)

    def test_carousel_cycle_lengths_match_the_specification(self):
        """Fragments per carousel cycle (EK(g), CT(g), CT(g+1)) per PROTOCOL-edge.md 3.3: forward
        3 classical / 9 quantum-safe; backward 3 classical / 36 quantum-safe."""
        f, b = L.forward_config(), L.backward_config()
        self.assertEqual(L.Peer.carousel_fragments(f, "classical"), 3)
        self.assertEqual(L.Peer.carousel_fragments(f, "pq"), 9)
        self.assertEqual(L.Peer.carousel_fragments(b, "classical"), 3)
        self.assertEqual(L.Peer.carousel_fragments(b, "pq"), 36)

    def test_peer_refuses_an_era_too_short_for_two_carousel_passes(self):
        """Peer() raises unless era_blocks * key_rows >= 2 * cycle for both of its configs: the
        backward preset in pq mode needs era_blocks >= 36 (cycle 36, 2 key rows)."""
        self.need_kem()
        sk, pk = L.Exchange.generate_identity("pq")
        for era, ok in ((6, False), (35, False), (36, True)):
            bwd = L.backward_config(era_blocks=era)
            if ok:
                L.Peer("enclave", b"k" * 32, bwd, L.forward_config(), lambda b: None, sk, pk, mode="pq").close()
            else:
                with self.assertRaisesRegex(ValueError, "carousel"):
                    L.Peer("enclave", b"k" * 32, bwd, L.forward_config(), lambda b: None, sk, pk, mode="pq")
        sk, pk = L.Exchange.generate_identity()
        L.Peer("enclave", b"k" * 32, L.backward_config(era_blocks=6), L.forward_config(), lambda b: None, sk, pk).close()

    def test_pq_mode_requires_ml_kem_identity_keys(self):
        """A quantum-safe peer refuses X25519-only identity keys, and identity keys without the pair
        secret (PROTOCOL-edge.md 2): without them, a quantum attacker with the PSK could compute K0 and
        pose as either end."""
        self.need_kem()
        sk, pk = L.Exchange.generate_identity()
        with self.assertRaisesRegex(ValueError, "ML-KEM"):
            L.Peer("enclave", b"k" * 32, L.backward_config(), L.forward_config(), lambda b: None, sk, pk, mode="pq")
        sk, pk = L.Exchange.generate_identity("pq")
        with self.assertRaisesRegex(ValueError, "pair secret"):
            L.Peer("enclave", b"k" * 32, L.backward_config(), L.forward_config(), lambda b: None, sk[:2], pk, mode="pq")

    def test_pq_static_secret_needs_the_pair_secret(self):
        """In quantum-safe mode the static secret the run roots come from is HKDF(x25519 static ||
        pair, "udp-link/v9 pq static"): what a quantum computer recovers from the two public keys (the
        X25519 static secret) gives neither it nor K0; the two ends agree; another pair secret gives
        another root.  Classical mode keeps the X25519 static secret."""
        self.need_kem()
        enclave, external, psk = L.make_link("pq")
        x_static = L.x25519(L._x_part(enclave._static_sk), L._x_part(enclave._peer_static_pk))
        self.assertEqual(enclave.static_ss, external.static_ss)
        self.assertEqual(enclave.static_ss, ref_hkdf_sha256(x_static + enclave._static_sk[2], b"",
                                                            b"udp-link/v9 pq static", 32))
        self.assertNotEqual(enclave.static_ss, x_static)
        quantum_root = L.derive_root(psk, external.run_id, x_static)          # PSK + every X25519 secret
        self.assertNotEqual(L.packet_key(quantum_root, L.ZERO32), external.K0)
        self.assertNotEqual(L.pq_static_secret(x_static, self.rand_bytes(32)), enclave.static_ss)
        enclave.close(); external.close()
        classical_e, classical_x, _ = L.make_link("classical")
        self.assertEqual(classical_e.static_ss, L.x25519(classical_e._static_sk, classical_e._peer_static_pk))
        classical_e.close(); classical_x.close()


# ===========================================================================
# 6. The per-direction exchange
# ===========================================================================
class TestExchange(SeededTest):

    def modes(self):
        for mode in L.MODES:
            if mode == "pq":
                try:
                    L.kem()
                except Exception:
                    continue
            with self.subTest(mode=mode):
                yield mode, L.Exchange(mode)

    def ids(self, mode):
        """The identities of one channel's two ends: (sender sk, sender pk, receiver sk, receiver pk)."""
        s_sk, s_pk = L.Exchange.generate_identity(mode)
        r_sk, r_pk = L.Exchange.generate_identity(mode)
        return s_sk, s_pk, r_sk, r_pk

    def test_sizes_and_identities(self):
        """EK/CT are 32/32 bytes classical and 2304/2208 quantum-safe (X25519 || ML-KEM-768 ek ||
        ML-KEM ciphertext to the sender's static key; X25519 || two ML-KEM ciphertexts); identities
        are 32-byte X25519 keys classically, and X25519 plus static ML-KEM keys quantum-safe; an
        unknown mode is refused."""
        for mode, X in self.modes():
            s_sk, s_pk, r_sk, r_pk = self.ids(mode)
            ek, dk = X.keygen(s_pk)
            ct, ss = X.encaps(ek, s_sk, r_pk)
            want = (32, 32) if mode == "classical" else (32 + 1184 + 1088, 32 + 2 * 1088)
            self.assertEqual((len(ek), len(ct)), want)
            self.assertEqual((X.EK, X.CT), want)
            self.assertEqual(len(ss), 32)
            self.assertEqual(len(dk), 1 if mode == "classical" else 3)
            sk, pk = L.Exchange.generate_identity(mode)
            if mode == "classical":
                self.assertEqual((len(sk), len(pk)), (32, 32))
            else:
                self.assertEqual((len(sk[0]), len(sk[1]), len(pk[0]), len(pk[1])), (32, 2400, 32, 1184))
        with self.assertRaises(ValueError):
            L.Exchange("rsa")
        self.assertEqual(L.MODES, ("classical", "pq"))
        self.assertIs(L.EXCHANGES, L.MODES)

    def test_encaps_and_decaps_agree_and_differ_per_call(self):
        """decaps(dk, CT) returns the encapsulated secret; two encapsulations to the same EK give
        different CTs and secrets; a CT decapsulated with another key gives a different secret."""
        for mode, X in self.modes():
            s_sk, s_pk, r_sk, r_pk = self.ids(mode)
            ek, dk = X.keygen(s_pk)
            ct1, ss1 = X.encaps(ek, s_sk, r_pk)
            ct2, ss2 = X.encaps(ek, s_sk, r_pk)
            self.assertEqual(X.decaps(dk, ct1, r_sk, s_pk), ss1)
            self.assertEqual(X.decaps(dk, ct2, r_sk, s_pk), ss2)
            self.assertNotEqual(ct1, ct2)
            self.assertNotEqual(ss1, ss2)
            _, dk_other = X.keygen(s_pk)
            self.assertNotEqual(X.decaps(dk_other, ct1, r_sk, s_pk), ss1)

    def test_era_secret_binds_both_identities(self):
        """PROTOCOL-edge.md 2: an attacker holding the receiver's identity secret but not the
        sender's cannot forge a CT the receiver opens to the same secret; one who substitutes
        their own EK cannot derive the secret the real sender encapsulates, since that needs the
        receiver's identity secret.  Each end's identity secret and the peer's public key are
        thus both needed; the wrong peer public key gives a different secret."""
        for mode, X in self.modes():
            s_sk, s_pk, r_sk, r_pk = self.ids(mode)
            m_sk, m_pk = L.Exchange.generate_identity(mode)           # Mallory
            ek, dk = X.keygen(s_pk)
            ct, ss_forged = X.encaps(ek, m_sk, r_pk)                    # a CT "from the sender" without its key
            self.assertNotEqual(X.decaps(dk, ct, r_sk, s_pk), ss_forged)
            ct, ss_real = X.encaps(ek, s_sk, r_pk)                      # the sender encapsulates to Mallory's EK
            self.assertNotEqual(X.decaps(dk, ct, m_sk, s_pk), ss_real)  # Mallory holds dk, not the receiver's identity
            self.assertEqual(X.decaps(dk, ct, r_sk, s_pk), ss_real)
            self.assertNotEqual(X.decaps(dk, ct, r_sk, m_pk), ss_real)  # the wrong sender identity

    def test_quantum_attacker_needs_an_identity_key(self):
        """PROTOCOL-edge.md 5.6: an attacker who holds every X25519 secret (a quantum computer recovers
        both identities' from their public keys) but neither end's static ML-KEM key can neither forge a
        CT the receiver derives the same secret from, nor learn what the sender encapsulates to an EK it
        substituted.  In classical mode the same attacker succeeds at both, so the test is meaningful;
        with the receiver's ML-KEM key the substitution succeeds too, so the attempt was otherwise right."""
        for mode, X in self.modes():
            s_sk, s_pk, r_sk, r_pk = self.ids(mode)
            m_sk, _ = L.Exchange.generate_identity(mode)
            pq = mode == "pq"
            mix = (lambda real, mallory: (real[0], mallory[1])) if pq else (lambda real, mallory: real)
            ek, dk = X.keygen(s_pk)
            ct, ss_forged = X.encaps(ek, mix(s_sk, m_sk), r_pk)       # posing as the sender
            self.assertEqual(X.decaps(dk, ct, r_sk, s_pk) == ss_forged, not pq)
            ek_m, dk_m = X.keygen(s_pk)                                # posing as the receiver: its own EK
            ct, ss_real = X.encaps(ek_m, s_sk, r_pk)
            self.assertEqual(X.decaps(dk_m, ct, mix(r_sk, m_sk), s_pk) == ss_real, not pq)
            self.assertEqual(X.decaps(dk_m, ct, r_sk, s_pk), ss_real)

    def test_malformed_lengths_give_none(self):
        """An EK or CT of the wrong length is refused with None, not an exception."""
        for mode, X in self.modes():
            s_sk, s_pk, r_sk, r_pk = self.ids(mode)
            ek, dk = X.keygen(s_pk)
            ct, _ = X.encaps(ek, s_sk, r_pk)
            for n in (0, 31, 33, X.EK - 1, X.EK + 1):
                self.assertIsNone(X.encaps(self.rand_bytes(n), s_sk, r_pk), f"EK of {n} bytes")
            for n in (0, 31, 33, X.CT - 1, X.CT + 1):
                self.assertIsNone(X.decaps(dk, self.rand_bytes(n), r_sk, s_pk), f"CT of {n} bytes")

    def test_unusable_ml_kem_key_in_an_ek_gives_none(self):
        """Quantum-safe: an EK whose ML-KEM key fails FIPS 203's modulus check, which anyone holding K0
        can put in a key row, produces no CT (None), as in the C, and so does one the library refuses
        on its own, with either library's ValueError (pqcrypto's 'invalid public key' and 'invalid
        public key length' included): the sender stays under K0 and carries on."""
        self.need_kem()
        X = L.Exchange("pq")
        s_sk, s_pk, r_sk, r_pk = self.ids("pq")
        ek, dk = X.keygen(s_pk)
        kem_part = ek[32:32 + 1184]
        for value in (3329, 4095):
            bad = ek[:32] + with_coefficient(kem_part, self.rng.randrange(768), value) + ek[32 + 1184:]
            self.assertIsNone(X.encaps(bad, s_sk, r_pk), value)
        for message in ("invalid public key", "invalid public key length"):
            with mock.patch.object(L.kem(), "encaps", side_effect=ValueError(message)):
                self.assertIsNone(X.encaps(ek, s_sk, r_pk), message)
        ct, ss = X.encaps(ek, s_sk, r_pk)
        self.assertEqual(X.decaps(dk, ct, r_sk, s_pk), ss)

    def test_low_order_point_gives_none(self):
        """An EK whose X25519 half is the all-zero point produces no CT, a CT whose X25519 half is
        that point decapsulates to None, and so does a low-order peer identity, in both modes
        (PROTOCOL-edge.md section 2): the library's ValueError for an all-zero shared secret is
        caught, so a peer fed such an object in a key row carries on."""
        for mode in L.MODES:
            if mode == "pq":
                self.need_kem()
            X = L.Exchange(mode)
            s_sk, s_pk, r_sk, r_pk = self.ids(mode)
            ek, dk = X.keygen(s_pk)
            low = (lambda key: (bytes(32), key[1])) if mode == "pq" else (lambda key: bytes(32))
            self.assertIsNone(X.encaps(bytes(32) + ek[32:], s_sk, r_pk), mode)
            self.assertIsNone(X.encaps(ek, s_sk, low(r_pk)), f"{mode}: low-order receiver identity")
            ct, _ = X.encaps(ek, s_sk, r_pk)
            self.assertIsNone(X.decaps(dk, bytes(32) + ct[32:], r_sk, s_pk), mode)
            self.assertIsNone(X.decaps(dk, ct, r_sk, low(s_pk)), f"{mode}: low-order sender identity")

    def test_secret_is_the_era_secret_of_its_terms(self):
        """ss == era_secret(ee, es, se[, kem_ee, kem_es, kem_se]) with ee = X25519(dk, CT), es =
        X25519(receiver identity, CT), se = X25519(dk, sender identity), and in quantum-safe mode the
        three ML-KEM secrets: from the ephemeral ciphertext, from the one to the receiver's static key,
        and the one the receiver encapsulated to the sender's static key.  Quantum-safe: dropping the
        lattice part (as a quantum adversary who solved every X25519 would) does NOT reproduce it."""
        for mode, X in self.modes():
            s_sk, s_pk, r_sk, r_pk = self.ids(mode)
            ek, dk = X.keygen(s_pk)
            ct, ss = X.encaps(ek, s_sk, r_pk)
            rx, sx = L._x_part(r_sk), L._x_part(s_pk)
            ee, es, se = L.x25519(dk[0], ct[:32]), L.x25519(rx, ct[:32]), L.x25519(dk[0], sx)
            if mode == "classical":
                self.assertEqual(ss, L.era_secret(ee, es, se))
            else:
                self.assertNotEqual(ss, L.era_secret(ee, es, se))
                self.assertNotEqual(ss, ee)
                kem_ee = L.kem().decaps(dk[1], ct[32:32 + 1088])
                kem_es = L.kem().decaps(r_sk[1], ct[32 + 1088:])
                kem_se = L.kem().decaps(s_sk[1], ek[32 + 1184:])          # what the sender recovers
                self.assertEqual(kem_se, dk[2])
                self.assertEqual(ss, L.era_secret(ee, es, se, kem_ee, kem_es, kem_se))


# ===========================================================================
# 7. Peer: eras, packet building, receiving, delivery, alarms
# ===========================================================================
def offline_link(mode, seed, bwd_overrides=None, **fwd_overrides):
    """Two peers wired over loopback, driven WITHOUT threads by calling _next_packet() /
    process() directly.  The plausibility filter and the wall-clock loss timeout are both
    disabled, because offline runs produce packets faster than real time (tests that target
    those features set their own values).  Eras are short: forward 18 blocks (396 packets),
    backward 16 blocks of 512-byte packets (192 packets); both hold two carousel passes in
    either mode (pq forward cycle 9 with 1 key row; pq backward at 512 B cycle 16 with 2 rows)."""
    fwd_kw = dict(era_blocks=18, loss_timeout_blocks=1e9)
    fwd_kw.update(fwd_overrides)
    bwd_kw = dict(packet_size=512, era_blocks=16, loss_timeout_blocks=1e9)
    bwd_kw.update(bwd_overrides or {})
    fwd, bwd = L.forward_config(**fwd_kw), L.backward_config(**bwd_kw)
    got_e, got_x = bytearray(), bytearray()
    enclave, external, psk = L.make_link(mode, fwd, bwd, on_enclave_data=got_e.extend, on_external_data=got_x.extend)
    return enclave, external, got_e, got_x, psk


def file_link(test, mode="classical", start=1, **fwd_overrides):
    """offline_link() in deployment mode: both peers have counter files (in a temporary
    directory), so their counters start at the first era boundary at or above `start`
    instead of the wall clock."""
    d = tempfile.TemporaryDirectory()
    test.addCleanup(d.cleanup)
    fwd = L.forward_config(era_blocks=18, loss_timeout_blocks=1e9, **fwd_overrides)
    bwd = L.backward_config(packet_size=512, era_blocks=16, loss_timeout_blocks=1e9)
    psk, pair = test.rand_bytes(32), test.rand_bytes(32)
    e_sk, e_pk = L.Exchange.generate_identity(mode, pair)
    x_sk, x_pk = L.Exchange.generate_identity(mode, pair)
    got_e, got_x = bytearray(), bytearray()
    files = {n: os.path.join(d.name, n) for n in ("enclave", "external")}
    for f in files.values():
        L.write_u64_file(f, start)
    enclave = L.Peer("enclave", psk, bwd, fwd, got_e.extend, e_sk, x_pk, mode=mode, counter_file=files["enclave"])
    external = L.Peer("external", psk, fwd, bwd, got_x.extend, x_sk, e_pk, mode=mode, counter_file=files["external"])
    enclave.dest, external.dest = external.addr, enclave.addr
    test.addCleanup(enclave.close); test.addCleanup(external.close)
    return enclave, external, got_e, got_x, psk


def fresh_external(test, mode="classical"):
    """A lone external peer (the forward sender) with the offline configs."""
    enclave, external, *_ = offline_link(mode, SEED)
    enclave.close()
    return external


def restart(peer, sink=None):
    """A new instance of `peer`'s role with the same identity, PSK and configs: a restart.
    It draws a fresh run id and, in test mode, a counter from the (possibly virtual) clock."""
    fresh = L.Peer(peer.role, peer.psk, peer.scfg, peer.rcfg, sink or (lambda b: None),
                   peer._static_sk, peer._peer_static_pk, mode=peer.mode)
    fresh.dest = peer.dest
    return fresh


def era_packets(cfg):
    return cfg.m * cfg.era_blocks


def fields(p):
    """(version, run_id, counter) of a packet."""
    return L.HDR.unpack(p[:L.HDR.size])


def open_packet(key, p):
    """The symbol a packet carries under `key`, or None if the key does not authenticate it."""
    v, run_id, counter = fields(p)
    try:
        return ChaCha20Poly1305(key).decrypt(L._nonce(counter), p[L.HDR.size:], p[:L.HDR.size])
    except InvalidTag:
        return None


class VirtualClock:
    """Replaces the module's clock for the duration of a test, so timing behaviour is exact and
    independent of how fast (or how loaded) the machine is.  Time moves only when the test says:
    pump(..., clock=c) advances it by one forward-packet interval per forward packet, i.e. at the
    sender's schedule, and c.sleep(dt) models a pause.  Peers created under the clock take their
    starting counter from its time_ns(), as they would from the wall clock.
    Usage:  with VirtualClock() as c: ..."""

    def __init__(self, start=1000.0):
        self.now = start

    def perf_counter(self):
        return self.now

    def time_ns(self):
        return int(self.now * 1e9)

    def sleep(self, dt):
        self.now += max(0.0, dt)

    def advance(self, dt):
        self.now += dt

    def __enter__(self):
        self._real = L.time
        L.time = self                  # secure_link reads the clock only through its `time` module
        return self

    def __exit__(self, *exc):
        L.time = self._real
        return False


@contextlib.contextmanager
def aead_decrypts():
    """Swap the module's AEAD class for a counting stand-in, so a test can prove that a packet
    was dropped BEFORE any cryptography: yields a dict whose "n" is the number of decrypt calls."""
    real = L.ChaCha20Poly1305
    count = {"n": 0}

    class Spy:
        def __init__(self, key):
            self._real = real(key)

        def encrypt(self, nonce, pt, aad):
            return self._real.encrypt(nonce, pt, aad)

        def decrypt(self, nonce, ct, aad):
            count["n"] += 1
            return self._real.decrypt(nonce, ct, aad)

    L.ChaCha20Poly1305 = Spy
    try:
        yield count
    finally:
        L.ChaCha20Poly1305 = real


def pump(enclave, external, ticks, fwd_per_tick=4, bwd_per_tick=1, fwd_hook=None, bwd_hook=None, clock=None):
    """Exchange packets both ways; fwd_hook / bwd_hook may drop (None) or alter packets.  With a
    VirtualClock, time advances one forward interval per forward packet (the sender's schedule)."""
    for _ in range(ticks):
        for _ in range(fwd_per_tick):
            p = external._next_packet()
            if clock is not None:
                clock.advance(external.scfg.interval)
            if fwd_hook is not None:
                p = fwd_hook(p)
            if p is not None:
                enclave.process(p)
        for _ in range(bwd_per_tick):
            p = enclave._next_packet()
            if bwd_hook is not None:
                p = bwd_hook(p)
            if p is not None:
                external.process(p)


def pump_until(enclave, external, pred, max_ticks, step=10, clock=None, **kw):
    """pump() in steps until pred() holds; returns whether it did within max_ticks."""
    for _ in range(0, max_ticks, step):
        if pred():
            return True
        pump(enclave, external, step, clock=clock, **kw)
    return pred()


def both_keyed(enclave, external):
    return enclave.rx["eras_keyed"] >= 1 and external.rx["eras_keyed"] >= 1 and \
        enclave.rx["max_used_gen"] >= 0 and external.rx["max_used_gen"] >= 0


def keyed_link(mode, seed, clock=None, **kw):
    """offline_link() pumped until both directions carry data under era keys.  Data goes out only
    under an era key (PROTOCOL-edge.md 4.1), so a test that feeds bytes and expects them starts here."""
    enclave, external, got_e, got_x, psk = offline_link(mode, seed, **kw)
    sending = lambda p: p._era_key[1] != p.K0
    ok = pump_until(enclave, external, lambda: both_keyed(enclave, external) and sending(enclave) and sending(external),
                    3000, clock=clock)
    assert ok, "the link did not key up"
    # Leave both senders at a block boundary, as a fresh link is, so a test that counts packets in
    # blocks (or leaves a block half sent on purpose) starts from a whole block.
    while external._counter % external.scfg.m:
        p = external._next_packet()
        if clock is not None:
            clock.advance(external.scfg.interval)
        enclave.process(p)
    while enclave._counter % enclave.scfg.m:
        external.process(enclave._next_packet())
    return enclave, external, got_e, got_x, psk


class TestEraSchedule(SeededTest):
    """The sender's schedule of PROTOCOL-edge.md 4.1 as a function of the counter alone."""

    def test_rejects_unknown_role(self):
        with self.assertRaises(ValueError):
            sk, pk = L.Exchange.generate_identity()
            L.Peer("attacker", b"k" * 32, L.forward_config(), L.backward_config(), lambda b: None, sk, pk)

    def test_counter_starts_at_an_era_boundary_and_packets_are_well_formed(self):
        """The first counter is a multiple of m * era_blocks (every era of a run is whole and its
        first packet a key row); every packet is exactly packet_size bytes, carries the wire version
        and the constant 16-byte run id, and counters are consecutive."""
        external = fresh_external(self)
        E = era_packets(external.scfg)
        self.assertEqual(external.first_counter % E, 0)
        self.assertEqual(len(external.run_id), 16)
        for i in range(60):
            p = external._next_packet()
            self.assertEqual(len(p), external.scfg.packet_size)
            self.assertEqual(fields(p), (9, external.run_id, external.first_counter + i))

    def test_test_mode_counter_comes_from_the_clock(self):
        """Without a counter file the counter starts from time_ns() (rounded up to an era), so two
        peers started one after the other never share a counter: the later one starts higher."""
        with VirtualClock(start=1000.0) as clock:
            a = fresh_external(self)
            self.assertGreaterEqual(a.first_counter, 10 ** 12)
            self.assertLess(a.first_counter, 10 ** 12 + era_packets(a.scfg))
            for _ in range(500):
                a._next_packet()
            clock.advance(1e-3)                        # 1 ms later: a million counters further on
            b = fresh_external(self)
            self.assertGreater(b.first_counter, a._counter)
            a.close(); b.close()

    def test_era_is_counter_over_m_over_era_blocks(self):
        """While sending, the era the sender is in equals counter // m // era_blocks; an era start
        happens exactly once per era (tx["eras"]) and the current era key is labelled with it."""
        external = fresh_external(self)
        cfg = external.scfg
        for _ in range(3 * era_packets(cfg) + 5):
            c = external._counter
            external._next_packet()
            self.assertEqual(external._era, c // cfg.m // cfg.era_blocks)
            self.assertEqual(external._era_key[0], external._era)
        self.assertEqual(external.tx["eras"], 4)

    def test_key_rows_are_the_first_rows_of_every_block_under_k0(self):
        """Rows 0..key_rows-1 of every block open under K0 to T_KEY symbols carrying a key-frame
        header; no other row of the block opens under K0 to a T_KEY symbol once the era is keyed,
        and in the first era (bootstrap) the data rows open under K0 as app/dummy symbols."""
        for mode in L.MODES:
            if mode == "pq":
                self.need_kem()
            with self.subTest(mode=mode):
                enclave, external, *_ = offline_link(mode, SEED)
                cfg, rows = external.scfg, external.key_rows
                self.assertEqual(rows, cfg.key_rows(mode))
                for _ in range(3):                              # three blocks of the first era
                    for _ in range(cfg.m):
                        p = external._next_packet()
                        idx = fields(p)[2] % cfg.m
                        pt = open_packet(external.K0, p)
                        if idx < rows:
                            typ, body = L.parse_symbol(pt)
                            self.assertEqual(typ, L.T_KEY)
                            self.assertGreaterEqual(len(body), L.KF.size)
                            self.assertIn(L.KF.unpack(body[:L.KF.size])[0], (L.K_EK, L.K_CT))
                        elif idx < cfg.k:
                            self.assertIn(L.parse_symbol(pt)[0], (L.T_APP, L.T_DUMMY), "bootstrap data row under K0")
                        else:
                            self.assertIsNotNone(pt, "repairs of a K0 era are under K0 too")
                enclave.close(); external.close()

    def test_idle_sender_emits_decoys_that_carry_no_data(self):
        """With nothing fed, every data row is a dummy (type T_DUMMY) with an empty body, while
        the key rows are still present: an idle link looks exactly like a busy one."""
        external = fresh_external(self)
        cfg = external.scfg
        block = [external._next_packet() for _ in range(cfg.m)]
        n_key = n_dummy = 0
        for p in block[:cfg.k]:
            typ, body = L.parse_symbol(open_packet(external.K0, p))
            if typ == L.T_KEY:
                n_key += 1
            else:
                self.assertEqual((typ, body), (L.T_DUMMY, b""))
                n_dummy += 1
        self.assertEqual(n_key, external.key_rows)
        self.assertEqual(n_dummy, cfg.k - external.key_rows)

    def test_take_consumes_fed_bytes_in_order(self):
        """_take(n) returns the next n fed bytes, spanning chunk boundaries, then empties."""
        external = fresh_external(self)
        chunks = [self.rand_bytes(self.rng.randint(1, 300)) for _ in range(6)]
        for c in chunks:
            external.feed(c)
        out = b""
        while True:
            piece = external._take(self.rng.randint(1, 200))
            if not piece:
                break
            out += piece
        self.assertEqual(out, b"".join(chunks))

    def test_a_run_without_a_peer_key_stays_under_k0(self):
        """A sender that never hears from its peer seals every era under K0: data rows of three
        successive eras all open under K0, no era is keyed (tx["eras_keyed"] == 0), and the key
        rows announce only EK fragments (there is no CT to carry)."""
        external = fresh_external(self)
        cfg = external.scfg
        kinds = set()
        for _ in range(3 * era_packets(cfg)):
            p = external._next_packet()
            idx = fields(p)[2] % cfg.m
            pt = open_packet(external.K0, p)
            self.assertIsNotNone(pt, "everything of an unkeyed run opens under K0")
            if idx < external.key_rows:
                kinds.add(L.KF.unpack(L.parse_symbol(pt)[1][:L.KF.size])[0])
        self.assertEqual(kinds, {L.K_EK})
        self.assertEqual(external.tx["eras_keyed"], 0)
        self.assertEqual(external._era_key[1], external.K0)
        self.assertIsNone(external._ct_cur); self.assertIsNone(external._ct_next)

    def test_keyed_era_data_rows_open_only_under_the_era_key(self):
        """Once the peer's EK is known, the data rows and repairs of a later era do NOT open under
        K0 but do open under the era key, which the receiver derived for itself from the CT it
        got through the key rows (white box: receiver._rx_keys[era] == sender._era_key)."""
        for mode in L.MODES:
            if mode == "pq":
                self.need_kem()
            with self.subTest(mode=mode):
                enclave, external, *_ = offline_link(mode, SEED)
                cfg = external.scfg
                self.assertTrue(pump_until(enclave, external, lambda: enclave.rx["max_used_gen"] >= 0, 600))
                while external._counter % cfg.m:               # finish the block in flight
                    enclave.process(external._next_packet())
                era, key = external._era_key
                self.assertNotEqual(key, external.K0)
                self.assertEqual(enclave._rx_keys.get(era), key, "the receiver derived the same era key")
                for _ in range(cfg.m):
                    p = external._next_packet()
                    idx = fields(p)[2] % cfg.m
                    if idx < external.key_rows:
                        self.assertIsNotNone(open_packet(external.K0, p))
                    else:
                        self.assertIsNone(open_packet(external.K0, p), "data rows and repairs are not under K0")
                        self.assertIsNotNone(open_packet(key, p))
                enclave.close(); external.close()

    def test_carousel_order_and_repeats(self):
        """During an era the key rows cycle through the fragments of EK(g), CT(g), CT(g+1) in that
        order, restarting at the era's first block, and every object goes out at least twice per
        era.  K_EK frames carry num = the sender's own era g; K_CT frames carry num = the era the
        key is for and a body j(8 BE) || CT naming a key j the receiver actually holds (its dk)."""
        for mode in L.MODES:
            if mode == "pq":
                self.need_kem()
            with self.subTest(mode=mode):
                enclave, external, *_ = offline_link(mode, SEED)
                cfg, X = external.scfg, external.exchange
                self.assertTrue(pump_until(enclave, external, lambda: enclave.rx["max_used_gen"] >= 0, 600))
                E = era_packets(cfg)
                tick = [0]

                def forward_one():
                    """One forward packet, and one backward packet every fourth, so the external keeps
                    hearing the enclave's EK repeated (else it drops the key as stale, 4.1 step 3)."""
                    p = external._next_packet()
                    enclave.process(p)
                    tick[0] += 1
                    if tick[0] % 4 == 0:
                        external.process(enclave._next_packet())
                    return p
                while external._counter % E:                   # go to the next era boundary
                    forward_one()
                pkts = [forward_one() for _ in range(E)]
                g = external._era
                self.assertIsNotNone(external._ct_cur); self.assertIsNotNone(external._ct_next)
                self.assertEqual((external._ct_cur[0], external._ct_next[0]), (g, g + 1))
                frag = lambda n: -(-n // cfg.frag_per_symbol)
                cycle = [(L.K_EK, g, i, frag(X.EK)) for i in range(frag(X.EK))]
                for num in (g, g + 1):
                    cycle += [(L.K_CT, num, i, frag(8 + X.CT)) for i in range(frag(8 + X.CT))]
                self.assertEqual(len(cycle), L.Peer.carousel_fragments(cfg, mode))
                seen, bodies = [], {}
                for p in pkts:
                    if fields(p)[2] % cfg.m < external.key_rows:
                        typ, body = L.parse_symbol(open_packet(external.K0, p))
                        self.assertEqual(typ, L.T_KEY)
                        kf = L.KF.unpack(body[:L.KF.size])
                        seen.append(kf)
                        bodies.setdefault(kf[:2], {})[kf[2]] = body[L.KF.size:]
                self.assertEqual(len(seen), cfg.era_blocks * external.key_rows)
                self.assertEqual(seen, [cycle[i % len(cycle)] for i in range(len(seen))])
                for obj in cycle:
                    self.assertGreaterEqual(seen.count(obj), 2, f"{obj} repeated at least twice per era")
                ek = b"".join(bodies[(L.K_EK, g)][i] for i in range(frag(X.EK)))
                self.assertEqual(len(ek), X.EK)
                for num, ct in ((g, external._ct_cur[1]), (g + 1, external._ct_next[1])):
                    data = b"".join(bodies[(L.K_CT, num)][i] for i in range(frag(8 + X.CT)))
                    self.assertEqual(data, ct)
                    j = int.from_bytes(data[:8], "big")
                    self.assertIn(j, enclave._dks, "the CT names a key the peer still holds")
                    self.assertEqual(len(data) - 8, X.CT)
                enclave.close(); external.close()

    def test_keep_dk_and_key_table_are_bounded(self):
        """A peer holds decapsulation keys for its last keep_dk own eras only, and era keys for
        the peer's last keep_eras eras only; older ones are deleted, newer ones present."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 900)                           # 13 forward eras, 7 backward eras
        fwd, bwd = external.scfg, enclave.scfg
        self.assertEqual(sorted(external._dks), list(range(external._era - fwd.keep_dk + 1, external._era + 1)))
        self.assertEqual(sorted(enclave._dks), list(range(enclave._era - bwd.keep_dk + 1, enclave._era + 1)))
        g = enclave.rx["max_used_gen"]
        self.assertGreaterEqual(g, 0)
        self.assertLessEqual(len(enclave._rx_keys), fwd.keep_eras)
        self.assertTrue(all(k_ > g - fwd.keep_eras for k_ in enclave._rx_keys))
        self.assertIn(g, enclave._rx_keys)

    def test_fragmentation_and_reassembly_round_trip(self):
        """An object split by _fragments() is rebuilt exactly by _key_frame() from its fragments
        in any order: an EK of the right length becomes the newest peer key; one of the wrong
        length is ignored; a CT for a key we hold yields the era key, one for a key we do not
        hold yields nothing."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 30)                            # both adopted each other's run
        X, now, n0 = enclave.exchange, 0.0, enclave.rx["key_objects"]
        feed = lambda frags: [enclave._key_frame(f, now) for f in self.rng.sample(frags, len(frags))]
        # an EK newer than anything held
        num = enclave._peer_ek[0] + self.rng.randint(1, 1000)
        ek = self.rand_bytes(X.EK)
        self.assertGreater(len(frags := external._fragments(L.K_EK, num, ek)), 0)
        self.assertEqual(len(frags), -(-X.EK // external.scfg.frag_per_symbol))
        feed(frags)
        self.assertEqual(enclave._peer_ek[:2], (num, ek))
        # a malformed EK (wrong length), even newer: ignored
        feed(external._fragments(L.K_EK, num + 1, self.rand_bytes(X.EK - 1)))
        self.assertEqual(enclave._peer_ek[:2], (num, ek))
        # a CT for one of our own keys: the era key appears and equals the sender's derivation
        j = max(enclave._dks)
        ek_j, dk_j = X.keygen()
        enclave._dks[j] = dk_j
        ct, ss = X.encaps(ek_j, external._static_sk, external._peer_static_pk)   # the external, to the enclave
        g = self.rng.randint(10 ** 6, 10 ** 9)
        feed(external._fragments(L.K_CT, g, j.to_bytes(8, "big") + ct))
        self.assertEqual(enclave._rx_keys.get(g), L.packet_key(enclave._peer_root, ss))
        # a CT for a key we never had: nothing stored
        feed(external._fragments(L.K_CT, g + 1, (j + 777).to_bytes(8, "big") + ct))
        self.assertNotIn(g + 1, enclave._rx_keys)
        self.assertEqual(enclave.rx["key_objects"], n0 + 4)


class TestPeerReceiving(SeededTest):

    def test_end_to_end_delivery_and_ratchet_both_modes(self):
        """Random data fed each way arrives intact, nothing is lost, and both directions reach an
        era key (eras_keyed >= 1, max_used_gen >= 0 at both receivers)."""
        for mode in L.MODES:
            if mode == "pq":
                self.need_kem()
            with self.subTest(mode=mode):
                enclave, external, got_e, got_x, _ = offline_link(mode, SEED)
                msg_f, msg_b = self.rand_bytes(40_000), self.rand_bytes(6_000)
                external.feed(msg_f); enclave.feed(msg_b)
                # Data waits under K0 until each direction is keyed (two of its eras), then flows.
                pump_until(enclave, external, lambda: len(got_e) >= len(msg_f) and len(got_x) >= len(msg_b), 2000)
                enclave.flush(); external.flush()
                self.assertEqual(bytes(got_e), msg_f)
                self.assertEqual(bytes(got_x), msg_b)
                self.assertTrue(both_keyed(enclave, external))
                self.assertEqual((enclave.rx["lost_blocks"], external.rx["lost_blocks"]), (0, 0))
                self.assertGreaterEqual(external.tx["eras_keyed"], 1)
                self.assertGreaterEqual(enclave.tx["eras_keyed"], 1)
                enclave.close(); external.close()

    def test_random_loss_within_budget_is_repaired(self):
        """Any loss of at most r packets per block is repaired: the blocks carrying the message
        each lose exactly r packets (the worst case the code guarantees), every other block a
        random number from 0 to r, always at random positions (key rows included); the data
        still arrives intact with no block lost.  (Random loss at a fixed RATE is not a valid
        test of this guarantee: at 10% loss a 22-packet block exceeds r = 6 about 0.44% of the
        time, and the code is then right to report that block lost.)"""
        enclave, external, got_e, _, _ = offline_link("classical", SEED)
        msg = self.rand_bytes(30_000); external.feed(msg)
        cfg = external.scfg
        m, r, k = cfg.m, cfg.r, cfg.k - external.key_rows
        first = external._counter // m
        data_blocks = range(first, first + -(-len(msg) // cfg.app_per_symbol) // k + 2)
        doomed, dropped = {}, [0]

        def hook(p):
            block, pos = divmod(fields(p)[2], m)
            if block not in doomed:
                n = r if block in data_blocks else self.rng.randint(0, r)
                doomed[block] = set(self.rng.sample(range(m), n))
            if pos in doomed[block]:
                dropped[0] += 1
                return None
            return p
        pump(enclave, external, 300, fwd_hook=hook)
        enclave.flush()
        self.assertGreater(dropped[0], 0)
        self.assertTrue(all(len(doomed[b]) == r for b in data_blocks), "message blocks lost the full budget")
        self.assertEqual(enclave.rx["lost_blocks"], 0)
        self.assertEqual(bytes(got_e), msg)

    def test_equal_packet_sizes_are_refused(self):
        """Both ends derive the same K0 from a run id, so with one packet size on both channels a
        packet an end sent, sent back to it, would authenticate as a run of its peer and lock the
        real peer out (assessment R2): one of its current run could be told apart (own_run), but
        one of an EARLIER run of its own, recorded before a restart, could not.  A Peer is refused
        unless the two sizes differ (PROTOCOL-edge.md 4.2), at whatever size."""
        sk, pk = L.Exchange.generate_identity()
        for size in (256, 512, 1024):
            with self.assertRaisesRegex(ValueError, "packet sizes must differ"):
                L.Peer("enclave", b"k" * 32, L.backward_config(packet_size=size), L.forward_config(packet_size=size),
                       lambda b: None, sk, pk)

    def test_reflected_own_packet_is_dropped(self):
        """An end's own packets sent back to it are dropped before any cryptography: by their size,
        whatever run they belong to, its current one or an earlier one (a restart's predecessor);
        and a packet of the right size that claims this end's own current run, as own_run.  No
        adoption, no change to the high-water mark, and the real peer keeps delivering."""
        enclave, external, got_e, _, _ = offline_link("classical", SEED)
        self.assertNotEqual(enclave.scfg.packet_size, enclave.rcfg.packet_size)
        pump(enclave, external, 50)
        earlier = restart(enclave)                      # what an earlier run of this end sent looks like this
        runs, high, rejected = enclave.rx["runs"], enclave._high, enclave.rx["rejected"]
        size = enclave.rcfg.packet_size
        with aead_decrypts() as count:
            for _ in range(10):
                enclave.process(enclave._next_packet())          # its own current run, reflected
                enclave.process(earlier._next_packet())          # an earlier run of its own, replayed
            for _ in range(5):
                enclave.process(L.HDR.pack(L.VERSION, enclave.run_id, high + 1000) + self.rand_bytes(size - L.HDR.size))
        self.assertEqual(count["n"], 0, "nothing reached the cryptography")
        self.assertEqual(enclave.rx["rejected"], rejected + 20, "dropped by their size")
        self.assertEqual(enclave.rx["own_run"], 5)
        self.assertEqual((enclave.rx["runs"], enclave._high), (runs, high))
        msg = self.rand_bytes(5_000); external.feed(msg)
        self.assertTrue(pump_until(enclave, external, lambda: len(got_e) >= len(msg), 2000))
        enclave.flush()
        self.assertEqual(bytes(got_e), msg)
        for peer in (earlier, enclave, external):
            peer.close()

    def test_malformed_ml_kem_identity_is_refused(self):
        """Quantum-safe: no Peer is made with an identity dk that fails FIPS 203 7.3's checks (here
        its stored hash of the ek changed) or a peer identity ek that fails 7.2's modulus check: an
        era start would use them, and the C refuses the same keys at start-up."""
        self.need_kem()
        sk, _ = L.Exchange.generate_identity("pq")
        _, peer_pk = L.Exchange.generate_identity("pq")
        make = lambda own, peer: L.Peer("enclave", b"k" * 32, L.backward_config(), L.forward_config(), lambda b: None,
                                        own, peer, mode="pq", warnings=False)
        make(sk, peer_pk).close()
        bad_dk = (sk[0], with_byte_flipped(sk[1], 1152 + 1184 + self.rng.randrange(32)), sk[2])
        bad_ek = (peer_pk[0], with_coefficient(peer_pk[1], self.rng.randrange(768), 3329))
        for own, peer in ((bad_dk, peer_pk), (sk, bad_ek)):
            with self.assertRaisesRegex(ValueError, "ML-KEM identity key is malformed"):
                make(own, peer)

    def test_a_malformed_peer_ek_leaves_the_sender_under_k0(self):
        """Quantum-safe: a holder of K0 can put an EK whose ML-KEM key fails the modulus check in a key
        row.  A sender that takes it as the peer's newest carries on: its next era start encapsulates
        nothing, raises nothing, and the era after goes out under K0 (PROTOCOL-edge.md 4.1)."""
        self.need_kem()
        enclave, external, *_ = keyed_link("pq", SEED)
        self.assertNotEqual(external._era_key[1], external.K0)
        j, ek, _ = external._peer_ek
        bad = ek[:32] + with_coefficient(ek[32:32 + 1184], self.rng.randrange(768), 4095) + ek[32 + 1184:]
        external._peer_ek = (j + 1, bad, external._era)            # as the reassembler stores an EK it completed
        keyed, start = external.tx["eras_keyed"], external._era
        while external._era < start + 2:                           # the backward channel is cut: nothing replaces it
            enclave.process(external._next_packet())
        self.assertEqual(external.tx["eras_keyed"], keyed)
        self.assertEqual(external._era_key, (start + 2, external.K0))
        enclave.close(); external.close()

    def test_block_forged_under_k0_delivers_nothing_even_if_the_era_key_arrives_first(self):
        """The per-symbol rule of PROTOCOL-edge.md 4.2: a holder of K0 forges a whole block of data rows
        under K0 for an era whose key the receiver does not hold yet, then the era key arrives (the
        genuine CT gets through) before the block is delivered.  Nothing is delivered: each row was
        marked as opened under K0 when it was placed, whatever key is held at delivery time."""
        enclave, external, got_e, _, _ = keyed_link("classical", SEED)
        cfg, m, k = external.scfg, external.scfg.m, external.scfg.k
        # The next era's block: the receiver holds no key for it yet (its CT is still in the carousel).
        era_next = external._era + 1
        block = era_next * cfg.era_blocks + 1
        self.assertNotIn(era_next, enclave._rx_keys)
        # A thief with K0 (the PSK and an identity key) forges every row of that block under K0.
        payload = bytes(cfg.payload - 3 - 7) + b"stolen!"
        syms = [L.make_symbol(payload, L.T_APP, cfg.payload) for _ in range(k)]
        hdrs = [L.HDR.pack(L.VERSION, external.run_id, block * m + i) for i in range(k)]
        forged = [h + ChaCha20Poly1305(external.K0).encrypt(L._nonce(block * m + i), s, h)
                  for i, (h, s) in enumerate(zip(hdrs, syms))]
        for p in forged[1:]:                       # every row but the key row: all k - 1 data rows
            enclave.process(p)
        # The block is in the window, incomplete (k - 1 of k rows); the receiver has no era key.
        self.assertIn(block, enclave._sess.blocks)
        self.assertNotIn(era_next, enclave._rx_keys)
        # Now the genuine traffic carries the era key: pump until the receiver holds K for era_next.
        ok = pump_until(enclave, external, lambda: era_next in enclave._rx_keys, 2000)
        self.assertTrue(ok, "the receiver never got the next era's key")
        # Complete the forged block with its key row (also under K0, as key rows are), then let the
        # genuine stream advance the window past it, so that it is delivered.
        enclave.process(forged[0])
        ok = pump_until(enclave, external, lambda: enclave._sess.next_block > block, 2000)
        self.assertTrue(ok, "the window never passed the forged block")
        self.assertNotIn(b"stolen!", bytes(got_e), "forged data under K0 was delivered")
        self.assertGreaterEqual(enclave.rx["k0_data_dropped"], k - 1)

    def test_random_garbage_and_wrong_size_are_rejected_without_state_change(self):
        """Random packets of the right size and of wrong sizes are all refused; the accepted
        count, the peer run, the key table and the era state are untouched."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 40)
        before, run, keys = dict(enclave.rx), enclave._peer_run, dict(enclave._rx_keys)
        for _ in range(100):
            enclave.process(self.rand_bytes(external.scfg.packet_size))
            enclave.process(self.rand_bytes(self.rng.choice([1, 31, 32, 48, 1023, 1025, 2000])))
        self.assertEqual(enclave.rx["accepted"], before["accepted"])
        self.assertEqual(enclave.rx["max_used_gen"], before["max_used_gen"])
        self.assertEqual(enclave.rx["runs"], before["runs"])
        self.assertEqual((enclave._peer_run, enclave._rx_keys), (run, keys))
        refused = ("rejected", "old_run", "untried", "not_ready", "late")
        self.assertEqual(sum(enclave.rx[f] for f in refused), sum(before[f] for f in refused) + 200)

    def test_corrupted_packet_fails_authentication(self):
        """Flipping any single bit of a genuine packet makes it unacceptable."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 40)
        for _ in range(20):
            p = bytearray(external._next_packet())
            p[self.rng.randrange(len(p))] ^= 1 << self.rng.randrange(8)
            acc = enclave.rx["accepted"]
            enclave.process(bytes(p))
            self.assertEqual(enclave.rx["accepted"], acc)

    def test_replayed_packet_is_dropped_before_cryptography(self):
        """A packet from an already-finished block is counted as 'late', never decrypted, and its
        data is not delivered a second time."""
        enclave, external, got_e, _, _ = offline_link("classical", SEED)
        external.feed(self.rand_bytes(5000))
        early = [external._next_packet() for _ in range(external.scfg.m)]
        for p in early:
            enclave.process(p)
        pump(enclave, external, 40)                # move well past the first block
        late0, acc0, n_bytes = enclave.rx["late"], enclave.rx["accepted"], len(got_e)
        with aead_decrypts() as count:
            for p in early:
                enclave.process(p)
        self.assertEqual(count["n"], 0)
        self.assertEqual(enclave.rx["late"], late0 + len(early))
        self.assertEqual(enclave.rx["accepted"], acc0)
        self.assertEqual(len(got_e), n_bytes)

    def test_nonzero_reserved_bytes_are_rejected_before_crypto(self):
        """A packet with a non-zero byte in either reserved field (1-3 or 28-31), or a wrong
        version, is rejected (rx["rejected"]) without reaching the AEAD; the same packet with
        the bytes zero is accepted."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 10)
        m = external.scfg.m
        while external._counter % m:                  # probe with the first rows of a fresh block
            enclave.process(external._next_packet())
        for pos in (1, 2, 3, 28, 29, 30, 31):
            p = external._next_packet()
            bad = bytearray(p); bad[pos] = self.rng.randint(1, 255)
            rej, acc = enclave.rx["rejected"], enclave.rx["accepted"]
            with aead_decrypts() as count:
                enclave.process(bytes(bad))
            self.assertEqual(count["n"], 0, f"byte {pos}: no cryptography")
            self.assertEqual((enclave.rx["rejected"], enclave.rx["accepted"]), (rej + 1, acc))
            enclave.process(p)
            self.assertEqual((enclave.rx["rejected"], enclave.rx["accepted"]), (rej + 1, acc + 1))
        p = external._next_packet()
        bad = bytearray(p); bad[0] = 8
        with aead_decrypts() as count:
            enclave.process(bytes(bad))
        self.assertEqual(count["n"], 0)

    def test_far_future_counter_of_the_real_run_is_just_a_forgery(self):
        """A packet of the current run whose counter is 10 million ahead (about 80 minutes at
        2,000/s) is a forgery like any other: it costs one AEAD, is rejected, and leaves the
        reorder window, the high-water mark and the run untouched (nothing before authentication
        reacts to the counter, so a spoofed counter cannot move the receiver: PROTOCOL-edge.md 4.2).
        Checked with file counters (small numbers) and wall-clock counters (about 1.8e18)."""
        for enclave, external, *_ in (file_link(self), offline_link("classical", SEED)):
            pump(enclave, external, 40)
            v, run_id, c = fields(external._next_packet())
            spoof = L.HDR.pack(L.VERSION, run_id, c + 10_000_000) + self.rand_bytes(external.scfg.packet_size - L.HDR.size)
            before, sess = dict(enclave.rx), enclave._sess
            state = (sess.next_block, sess.high_block, enclave._high, enclave._peer_run)
            with aead_decrypts() as count:
                enclave.process(spoof)
            self.assertEqual(count["n"], 1)
            refused = lambda rx: rx["rejected"] + rx["not_ready"]      # a data row of an era with no key counts as not_ready
            self.assertEqual(refused(enclave.rx), refused(before) + 1)
            self.assertEqual(enclave.rx["accepted"], before["accepted"])
            self.assertEqual(enclave.rx["rejoin"], before["rejoin"])
            self.assertEqual((sess.next_block, sess.high_block, enclave._high, enclave._peer_run), state)
            enclave.close(); external.close()

    def test_unknown_run_with_a_lower_counter_is_dropped_without_key_work(self):
        """PROTOCOL-edge.md 5.3 step 1: a packet of a foreign run id whose counter is at or below
        the high-water mark is counted old_run and never reaches any key derivation or AEAD."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 40)
        high = enclave._high
        with aead_decrypts() as count:
            for _ in range(50):
                c = high - self.rng.randrange(0, 1000)
                enclave.process(L.HDR.pack(L.VERSION, self.rand_bytes(16), c) + self.rand_bytes(external.scfg.packet_size - L.HDR.size))
        self.assertEqual(count["n"], 0)
        self.assertEqual(enclave.rx["old_run"], 50)
        self.assertEqual(enclave.rx["runs"], 1)

    def test_replay_of_an_earlier_run_after_a_restart_is_dropped_as_old_run(self):
        """Packets recorded from run A are replayed after the external restarted as run B and was
        adopted: every one is counted old_run, none decrypted, nothing delivered, the current
        run and key table unchanged."""
        enclave, external, got_e, _, _ = offline_link("classical", SEED)
        external.feed(self.rand_bytes(20_000))
        recorded = []
        pump(enclave, external, 200, fwd_hook=lambda p: (recorded.append(p), p)[1])
        fresh = restart(external)
        pump(enclave, fresh, 200)
        self.assertEqual(enclave.rx["runs"], 2)
        self.assertEqual(enclave._peer_run, fresh.run_id)
        state = (dict(enclave.rx), dict(enclave._rx_keys), len(got_e))
        with aead_decrypts() as count:
            for p in self.rng.sample(recorded, 300):
                enclave.process(p)
        self.assertEqual(count["n"], 0)
        self.assertEqual(enclave.rx["old_run"], state[0]["old_run"] + 300)
        self.assertEqual(enclave.rx["accepted"], state[0]["accepted"])
        self.assertEqual((enclave._rx_keys, len(got_e), enclave._peer_run), (state[1], state[2], fresh.run_id))

    def test_unknown_run_ids_cost_at_most_one_trial_per_block(self):
        """10 m junk key-row packets with made-up run ids and counters above the high-water mark
        are tried at most once per m received packets (so at most 11 times), the rest counted
        untried; each trial is one root derivation plus one AEAD check, and nothing is adopted."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 40)
        m, high = external.scfg.m, enclave._high
        N = 10 * m
        before = dict(enclave.rx)
        with aead_decrypts() as count:
            for i in range(N):
                c = (high // m + 1 + i) * m                      # a key-row position above the high-water mark
                enclave.process(L.HDR.pack(L.VERSION, self.rand_bytes(16), c) + self.rand_bytes(external.scfg.packet_size - L.HDR.size))
        tried = enclave.rx["rejected"] - before["rejected"]
        self.assertLessEqual(tried, N // m + 1)
        self.assertEqual(count["n"], tried, "one AEAD check per trial")
        self.assertGreaterEqual(enclave.rx["untried"] - before["untried"], N - 11)
        self.assertEqual(enclave.rx["untried"] - before["untried"] + tried, N)
        self.assertEqual(enclave.rx["runs"], 1)
        self.assertEqual(enclave._peer_run, external.run_id)
        self.assertEqual(enclave._high, high, "junk never moves the high-water mark")

    def test_data_rows_of_an_unknown_run_have_their_own_trial_budget(self):
        """A data-row position of a foreign run is tried too (a new run's first era is under K0,
        PROTOCOL-edge.md 5.3), on a budget separate from the key rows': a second data-row packet
        within trial_interval packets is counted untried, while a key-row packet is still tried."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 40)
        m = external.scfg.m
        base = (enclave._high // m + 5) * m
        junk = lambda idx: L.HDR.pack(L.VERSION, self.rand_bytes(16), base + idx) + self.rand_bytes(external.scfg.packet_size - L.HDR.size)
        data_idx = self.rng.randint(external.rkey_rows, m - 1)
        accepted0 = enclave.rx["accepted"]
        with aead_decrypts() as count:
            enclave.process(junk(data_idx))                    # tried: one AEAD, rejected
            enclave.process(junk(data_idx))                    # the data-row budget is spent
            enclave.process(junk(0))                           # a key row has its own budget: tried
            enclave.process(junk(0))                           # and now that one is spent too
        self.assertEqual(count["n"], 2)
        self.assertEqual(enclave.rx["untried"], 2)
        self.assertEqual(enclave.rx["accepted"], accepted0, "no junk packet was accepted")

    def test_trial_gaps_are_the_interval_plus_a_secret_random_part(self):
        """PROTOCOL-edge.md 5.3: after a trial of a kind, the next opens trial_interval + r received
        packets later (m by default), r uniform in [0, m).  Under a flood of key-row junk with an
        unknown run id the gaps between trials take every value from m to 2m - 1 and no other.  r
        comes from a generator seeded from the OS, so two receivers draw different gaps."""
        gaps = []
        for n_trials in (600, 50):
            enclave, external, *_ = offline_link("classical", SEED)
            pump(enclave, external, 40)
            if not gaps:
                enclave._trial_rng = random.Random(self.rng.getrandbits(64))    # this one reproducible
            m, size = external.scfg.m, external.scfg.packet_size
            run, body, base = self.rand_bytes(16), self.rand_bytes(size - L.HDR.size), (enclave._high // m + 1) * m
            tried_at, i = [], 0
            while len(tried_at) < n_trials:
                rejected = enclave.rx["rejected"]
                enclave.process(L.HDR.pack(L.VERSION, run, base + i * m) + body)
                i += 1
                if enclave.rx["rejected"] > rejected:
                    tried_at.append(enclave._seen)
            gaps.append([b - a for a, b in zip(tried_at, tried_at[1:])])
            enclave.close(); external.close()
        self.assertEqual(set(gaps[0]), set(range(m, 2 * m)))
        self.assertTrue(all(m <= g < 2 * m for g in gaps[1]))
        self.assertNotEqual(gaps[0][:len(gaps[1])], gaps[1], "two receivers, two sequences of gaps")

    def test_junk_timed_to_each_opening_cannot_keep_a_new_run_out(self):
        """What the random part of the gap is for.  An attacker who counts the packets reaching the
        receiver sends one junk packet of a kind just as, by its count, that kind's next trial opens,
        so that a restarted peer's packets always fall in the gap after it.  Were the gap fixed at m
        (r always 0) that would take every trial with two packets a block, and the new run would
        never be adopted; with the gaps drawn as they are, the attacker misses the openings and the
        new run is adopted within a few blocks."""
        class FixedGap:
            @staticmethod
            def randrange(n):
                return 0
        adopted, junk_sent, blocks = {}, {}, 30
        for fixed in (True, False):
            enclave, external, *_ = offline_link("classical", SEED)
            pump(enclave, external, 40)
            enclave._trial_rng = FixedGap() if fixed else random.Random(self.rng.getrandbits(64))
            fresh = restart(external)
            m, rows, size = fresh.scfg.m, fresh.key_rows, fresh.scfg.packet_size
            runs0, high = enclave.rx["runs"], enclave._high
            run, body = self.rand_bytes(16), self.rand_bytes(size - L.HDR.size)
            opens, sent = [enclave._seen + 1] * 2, 0          # the attacker's count: both kinds open now
            for _ in range(blocks * m):
                p = fresh._next_packet()
                kind = 0 if fields(p)[2] % m < rows else 1
                if enclave._seen + 1 >= opens[kind]:          # p would be tried: take the trial first
                    c = (high // m + 1) * m + (0 if kind == 0 else rows)
                    enclave.process(L.HDR.pack(L.VERSION, run, c) + body)
                    opens[kind], sent = enclave._seen + m, sent + 1
                enclave.process(p)
                if enclave.rx["runs"] > runs0:
                    break
            adopted[fixed], junk_sent[fixed] = enclave.rx["runs"] - runs0, sent
            for peer in (enclave, external, fresh):
                peer.close()
        self.assertEqual(adopted[True], 0, "a fixed gap: the new run was kept out")
        self.assertLessEqual(junk_sent[True], 2 * blocks + 2, "by two junk packets a block")
        self.assertEqual(adopted[False], 1, "random gaps: the new run was adopted")

    def test_peer_restart_is_adopted_within_one_block_and_data_flows(self):
        """Either peer is replaced by a fresh instance (same identity, new run id, higher counter).
        The survivor adopts the new run on its first block (rx["runs"] becomes 2), keeps its own
        decapsulation keys and loses nothing (the new run starts under K0').  The restarted peer
        cannot open the survivor's current era (its CT names a key the old instance held): per
        PROTOCOL-edge.md 5.4 it loses one to two eras of that channel, no more, after which both
        directions deliver data intact under era keys with no further loss."""
        for role in ("external", "enclave"):
            with self.subTest(restarted=role):
                enclave, external, got_e, got_x, _ = offline_link("classical", SEED)
                pump(enclave, external, 400)
                self.assertTrue(both_keyed(enclave, external))
                old = external if role == "external" else enclave
                survivor = enclave if role == "external" else external
                sink = got_e if role == "external" else got_x
                dks_before = dict(survivor._dks)
                sink_other = got_x if role == "external" else got_e
                fresh = restart(old, sink_other.extend)
                if role == "external":
                    enclave, external = survivor, fresh
                else:
                    enclave, external = fresh, survivor
                runs0 = survivor.rx["runs"]
                # one block of the restarted peer's channel
                for _ in range(fresh.scfg.m):
                    survivor.process(fresh._next_packet())
                self.assertEqual(survivor.rx["runs"], runs0 + 1, "adopted within one block")
                self.assertEqual(survivor._peer_run, fresh.run_id)
                self.assertEqual(survivor._dks, dks_before, "own decapsulation keys are kept")
                lost0 = survivor.rx["lost_blocks"]
                # three eras of the longer channel: the recovery window of 5.4 is two eras plus a carousel cycle
                ticks = 3 * max(era_packets(fresh.scfg) // (4 if fresh.role == "external" else 1),
                                era_packets(survivor.scfg) // (4 if survivor.role == "external" else 1))
                pump(enclave, external, ticks)
                rcfg = fresh.rcfg
                window = fresh.rx["lost_blocks"]
                self.assertLessEqual(window, 2 * rcfg.era_blocks + 2 * rcfg.reorder_window, "at most two eras lost")
                self.assertGreaterEqual(fresh.rx["eras_keyed"], 1)
                self.assertGreaterEqual(fresh.rx["max_used_gen"], 0)
                sink.clear(); sink_other.clear()
                msg_f, msg_b = self.rand_bytes(20_000), self.rand_bytes(3_000)
                external.feed(msg_f); enclave.feed(msg_b)
                pump(enclave, external, 200)
                enclave.flush(); external.flush()
                self.assertEqual(bytes(got_e), msg_f)
                self.assertEqual(bytes(got_x), msg_b)
                self.assertEqual(fresh.rx["lost_blocks"], window, "no loss after the recovery window")
                self.assertEqual(survivor.rx["lost_blocks"], lost0, "the survivor loses nothing")
                self.assertGreaterEqual(survivor.rx["max_used_gen"], fresh._era - 1, "the survivor opens the new run's eras under era keys")
                enclave.close(); external.close()

    def test_both_peers_restarting_recover_within_two_eras(self):
        """Both ends are replaced at once (new run ids, higher counters, same identities): each
        adopts the other within a block and within about two eras both directions are under
        era keys with data intact."""
        for mode in L.MODES:
            if mode == "pq":
                self.need_kem()
            with self.subTest(mode=mode):
                enclave, external, got_e, got_x, _ = offline_link(mode, SEED)
                pump(enclave, external, 400)
                self.assertTrue(both_keyed(enclave, external))
                e2, x2 = restart(enclave, got_e.extend), restart(external, got_x.extend)
                for _ in range(max(e2.scfg.m, x2.scfg.m)):
                    e2.process(x2._next_packet()); x2.process(e2._next_packet())
                self.assertEqual((e2.rx["runs"], x2.rx["runs"]), (1, 1))
                pump(e2, x2, 2 * era_packets(e2.scfg))        # two backward eras (the longer one)
                got_e.clear(); got_x.clear()
                msg_f, msg_b = self.rand_bytes(20_000), self.rand_bytes(3_000)
                x2.feed(msg_f); e2.feed(msg_b)
                pump(e2, x2, 150)
                e2.flush(); x2.flush()
                self.assertEqual(bytes(got_e), msg_f)
                self.assertEqual(bytes(got_x), msg_b)
                self.assertTrue(both_keyed(e2, x2))
                for p in (enclave, external, e2, x2):
                    p.close()

    def test_counter_jump_within_a_run_is_a_rejoin_not_a_pile_of_lost_blocks(self):
        """A counter jump of more than rejoin_blocks within the same run (a reserve skip or a long
        outage) restarts the reorder window at the new block: rx["rejoin"] == 1, no block is
        reported lost, and data fed after the jump arrives intact once the sender has keyed the
        new era (the jumped-to era is under K0, as the sender had no key prepared for it, so its
        data waits for the era after)."""
        enclave, external, got_e, _, _ = keyed_link("classical", SEED)
        cfg = external.scfg
        while external._counter % cfg.m:
            enclave.process(external._next_packet())
        external._counter += (cfg.rejoin_blocks + 3) * cfg.m
        msg = self.rand_bytes(10_000); external.feed(msg)
        lost0 = enclave.rx["lost_blocks"]
        self.assertTrue(pump_until(enclave, external, lambda: len(got_e) >= len(msg), 600))
        enclave.flush()
        self.assertEqual(enclave.rx["rejoin"], 1)
        self.assertEqual(enclave.rx["lost_blocks"], lost0)
        self.assertEqual(bytes(got_e), msg)
        self.assertEqual(enclave.rx["runs"], 1)


class TestPeerLossAndAlarms(SeededTest):

    def test_era_keys_age_while_the_link_runs_under_k0(self):
        """Era keys age by the peer's counter on every authenticated packet, not only on packets
        under an era key (assessment R3).  With the reverse channel cut, the forward sender drops
        the stale EK and falls back to K0; the enclave then sees only K0 packets, yet its forward
        era keys are still wiped once they are keep_eras eras old."""
        enclave, external, *_ = keyed_link("classical", SEED)
        self.assertTrue(enclave._rx_keys)
        cfg = external.scfg
        bootstrap = enclave.rx["bootstrap_pkts"]
        eras = cfg.keep_dk + cfg.keep_eras + 2
        pump(enclave, external, eras * era_packets(cfg) // 4, bwd_hook=lambda p: None)
        self.assertGreater(enclave.rx["bootstrap_pkts"], bootstrap, "the forward channel fell back to K0")
        self.assertEqual(enclave._rx_keys, {})

    def test_era_keys_forgotten_after_silence(self):
        """When nothing new arrives at all, the peer's counter cannot age the era keys: tick() forgets
        them after stall_eras eras of silence."""
        enclave, external, *_ = keyed_link("classical", SEED)
        self.assertTrue(enclave._rx_keys)
        enclave.tick()
        self.assertTrue(enclave._rx_keys, "not yet silent")
        cfg = enclave.rcfg
        enclave._sess.last_arrival -= (cfg.stall_eras + 1) * cfg.era_blocks * cfg.m * cfg.interval
        enclave.tick()
        self.assertEqual(enclave._rx_keys, {})

    def test_block_beyond_repair_budget_is_declared_lost_by_count(self):
        """Dropping more than r packets of one block loses that block (and only that block)
        once reorder_window later blocks have arrived; data before and after is intact."""
        enclave, external, got_e, _, _ = keyed_link("classical", SEED)
        msg = self.rand_bytes(40_000); external.feed(msg)
        m, r = external.scfg.m, external.scfg.r
        victim = external._counter // m + 1                     # a block that carries message bytes
        dropped = []

        def hook(p):
            c = fields(p)[2]
            if c // m == victim and len(dropped) < r + 1:
                dropped.append(c); return None
            return p
        pump(enclave, external, 300, fwd_hook=hook)
        enclave.flush()
        self.assertEqual(enclave.rx["lost_blocks"], 1)
        delivered = bytes(got_e)
        self.assertLess(len(delivered), len(msg))
        self.assertTrue(msg.startswith(delivered[:4000]), "data before the lost block is intact")
        self.assertIn(delivered[-2000:], msg, "data after the lost block is intact, not garbage")

    def test_time_based_loss_fires_for_a_silenced_sender(self):
        """If the sender goes silent with an incomplete block outstanding, tick() declares
        it lost once the stream has been silent for the grace period, instead of waiting
        forever -- and gives up only that block, not blocks that were never sent."""
        GRACE_BLOCKS = 1.0
        with VirtualClock() as clock:
            enclave, external, *_ = offline_link("classical", SEED, loss_timeout_blocks=GRACE_BLOCKS)
            cfg = external.scfg
            grace = GRACE_BLOCKS * cfg.m * cfg.interval
            pump(enclave, external, 30, clock=clock)
            m = cfg.m
            while external._counter % m != 0:           # finish the block currently in flight
                clock.advance(cfg.interval); enclave.process(external._next_packet())
            first = external._counter // m              # the block we will leave half-delivered
            for _ in range(cfg.k // 2):
                clock.advance(cfg.interval); enclave.process(external._next_packet())
            sess = enclave._sess
            n0 = enclave.rx["lost_by_timeout"]
            clock.sleep(0.9 * grace)                    # silent, but not yet for a full grace period
            enclave.tick()
            self.assertEqual(enclave.rx["lost_by_timeout"], n0, "not overdue yet")
            self.assertEqual(sess.next_block, first, "the half block is still awaited")
            clock.sleep(0.2 * grace)                    # now past the grace period
            enclave.tick()
            self.assertEqual(enclave.rx["lost_by_timeout"], n0 + 1, "exactly the half block, no phantom blocks")
            self.assertEqual(sess.next_block, first + 1, "the half block was given up on schedule")
            clock.sleep(10 * grace)                     # a long silence gives up nothing further
            enclave.tick()
            self.assertEqual(enclave.rx["lost_by_timeout"], n0 + 1)

    def test_late_sender_is_not_mistaken_for_loss(self):
        """A sender that falls ever further behind its schedule is still delivering: no block
        may be declared lost and the data must arrive intact.  (Regression: the receiver once
        measured deadlines against the sender's schedule, so a slow sender lost every block.)"""
        with VirtualClock() as clock:
            enclave, external, got_e, _, _ = keyed_link("classical", SEED, clock=clock, loss_timeout_blocks=1.0)
            msg = self.rand_bytes(15_000); external.feed(msg)
            m, interval = external.scfg.m, external.scfg.interval
            for _ in range(m * 3):                      # a few blocks on time: anchors the schedule
                clock.advance(interval); enclave.process(external._next_packet())
            for _ in range(12):                         # then each block arrives 3x slower than scheduled
                for _ in range(m):
                    clock.advance(interval); enclave.process(external._next_packet())
                clock.sleep(2 * m * interval)
                enclave.tick()
            enclave.flush()
            self.assertEqual(enclave.rx["lost_blocks"], 0)
            self.assertEqual(bytes(got_e), msg)

    def test_socket_buffers_hold_about_a_second_of_traffic(self):
        """By default each peer asks the kernel for a receive buffer of socket_buffer_s seconds
        of incoming traffic (at least 4 MiB) and a send buffer of socket_buffer_s seconds of
        outgoing traffic (at least 1 MiB), so a briefly starved receiver does not lose a burst of
        packets.  An explicit rcvbuf overrides the receive size.  Granted sizes are recorded."""
        enclave, external, _ = L.make_link("classical")
        f, b = L.forward_config(), L.backward_config()
        one_second = lambda cfg: cfg.socket_buffer_s * cfg.packet_size / cfg.interval
        self.assertEqual(enclave.socket_buffers["rx_requested"], int(max(4 << 20, one_second(f))))
        self.assertEqual(external.socket_buffers["rx_requested"], int(max(4 << 20, one_second(b))))
        self.assertEqual(external.socket_buffers["tx_requested"], int(max(1 << 20, one_second(f))))
        self.assertGreaterEqual(enclave.socket_buffers["rx_requested"], one_second(f))
        for peer in (enclave, external):
            self.assertGreater(peer.socket_buffers["rx_granted"], 0)
        # an explicit rcvbuf is honoured as the request
        size = self.rng.choice([1 << 20, 3 << 20, 6 << 20])
        sk, pk = L.Exchange.generate_identity()
        peer = L.Peer("enclave", b"k" * 32, b, f, lambda d: None, sk, pk, rcvbuf=size)
        self.assertEqual(peer.socket_buffers["rx_requested"], size)
        for p in (enclave, external, peer):
            p.close()

    def _stall_link(self):
        """A link whose receiver (the enclave) alarms after stall_eras = 3 forward eras without a
        new era key; both directions run at the same 2 ms interval with 6-block eras so that
        pump(..., 1, 1, clock=c) keeps both on schedule (forward era 264 ms, backward 144 ms)."""
        fwd = L.forward_config(era_blocks=6, loss_timeout_blocks=1e9, interval=0.002)
        bwd = L.backward_config(packet_size=512, era_blocks=6, loss_timeout_blocks=1e9, interval=0.002)
        enclave, external, _ = L.make_link("classical", fwd, bwd)
        alarms = []
        enclave.on_alarm = lambda kind, detail: alarms.append(kind)
        stall_s = fwd.stall_eras * fwd.era_blocks * fwd.m * fwd.interval
        return enclave, external, alarms, stall_s

    def test_stall_alarm_when_the_peer_falls_silent(self):
        """When the peer stops sending altogether, so no new era key arrives for longer than
        stall_eras eras, the idle receiver's tick() (what the receive loop calls when the socket
        is quiet) raises a stall alarm through on_alarm, counts it in health(), and gen_stalled()
        reports it for as long as the stall lasts; a second stall interval raises a second alarm,
        not a flood."""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            pump(enclave, external, 400, fwd_per_tick=1, bwd_per_tick=1, clock=clock)
            self.assertGreaterEqual(enclave.rx["eras_keyed"], 1)
            self.assertNotIn("stall", alarms)
            clock.sleep(1.5 * stall_s)
            self.assertTrue(enclave.gen_stalled(), "health shows the stall before anything is called")
            enclave.tick()
            self.assertEqual(alarms.count("stall"), 1)
            self.assertEqual(enclave.health()["gen_stall_alarms"], 1)
            self.assertTrue(enclave.gen_stalled(), "health keeps showing the stall after the alarm")
            clock.sleep(0.5 * stall_s); enclave.tick()
            self.assertEqual(alarms.count("stall"), 1, "one alarm per stall interval")
            clock.sleep(stall_s); enclave.tick()
            self.assertEqual(alarms.count("stall"), 2)

    def test_destroyed_key_rows_show_as_stalled_in_health(self):
        """When every forward key row is destroyed while the data keeps flowing, no new era key
        can be derived: the eras after the current one are unreadable (not_ready grows) and
        health()["gen_stalled"] turns true once stall_eras eras have passed without a key.
        (Dropping the key rows alone is not enough: the receiver feeds key rows that the erasure
        code rebuilds to the reassembler, so the repairs must go too.)"""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            pump(enclave, external, 400, fwd_per_tick=1, bwd_per_tick=1, clock=clock)
            self.assertGreaterEqual(enclave.rx["eras_keyed"], 1)
            keyed = enclave.rx["eras_keyed"]
            m, k, rows = external.scfg.m, external.scfg.k, external.key_rows
            kill = lambda p: None if fields(p)[2] % m < rows or fields(p)[2] % m >= k else p
            pump(enclave, external, int(1.5 * stall_s / 0.002), fwd_per_tick=1, bwd_per_tick=1, fwd_hook=kill, clock=clock)
            self.assertEqual(enclave.rx["eras_keyed"], keyed, "no new era key without key rows")
            self.assertGreater(enclave.rx["not_ready"], 0, "data of eras without a key is not readable")
            self.assertTrue(enclave.health()["gen_stalled"])

    def test_stall_alarm_while_unreadable_packets_keep_arriving(self):
        """The stall alarm must also be RAISED (on_alarm, gen_stall_alarms) when the key rows
        (and the repairs that could rebuild them) are destroyed but packets keep arriving: the
        stall is checked on every received packet, not only when the socket falls idle, so an
        attacker who lets the unreadable data flow cannot suppress the alarm."""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            pump(enclave, external, 400, fwd_per_tick=1, bwd_per_tick=1, clock=clock)
            m, k, rows = external.scfg.m, external.scfg.k, external.key_rows
            kill = lambda p: None if fields(p)[2] % m < rows or fields(p)[2] % m >= k else p
            pump(enclave, external, int(3 * stall_s / 0.002), fwd_per_tick=1, bwd_per_tick=1, fwd_hook=kill, clock=clock)
            self.assertIn("stall", alarms)
            self.assertGreaterEqual(enclave.rx["gen_stall_alarms"], 1)

    def test_stall_alarm_under_a_flood_that_never_authenticates(self):
        """A receiver kept busy by packets that never authenticate -- here an earlier run of the
        peer replayed at line rate, which is also what a rolled-back counter file looks like
        (PROTOCOL-edge.md 5.1) -- must still raise the stall alarm: the socket never falls idle, so
        the check runs on every received datagram, before any key work."""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            pump(enclave, external, 400, fwd_per_tick=1, bwd_per_tick=1, clock=clock)
            self.assertNotIn("stall", alarms)
            old_run, high, size = self.rand_bytes(16), enclave._high, enclave.rcfg.packet_size
            interval = external.scfg.interval
            n0 = enclave.rx["old_run"]
            while clock.now - enclave._key_time < 1.5 * stall_s:
                clock.advance(interval)
                counter = high - self.rng.randint(1, 1000)                # below the high-water mark: old_run
                enclave.process(L.HDR.pack(L.VERSION, old_run, counter) + self.rand_bytes(size - L.HDR.size))
            self.assertGreater(enclave.rx["old_run"], n0, "the flood was dropped as old_run")
            self.assertEqual(alarms.count("stall"), 1, "one alarm, raised from process(), with no tick()")
            self.assertEqual(enclave.rx["gen_stall_alarms"], 1)
            self.assertTrue(enclave.gen_stalled())

    def test_stall_alarm_before_any_run_is_adopted(self):
        """A fresh receiver that hears only junk (nothing ever authenticates, so no run is adopted)
        raises the alarm too, measured from its start."""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            size, interval = enclave.rcfg.packet_size, external.scfg.interval
            while clock.now - enclave._key_time < 1.5 * stall_s:
                clock.advance(interval)
                enclave.process(L.HDR.pack(L.VERSION, self.rand_bytes(16), 10 ** 12) + self.rand_bytes(size - L.HDR.size))
            self.assertEqual(enclave.rx["runs"], 0)
            self.assertEqual(alarms.count("stall"), 1)

    def test_stall_alarm_while_a_replayed_packet_keeps_opening(self):
        """An attacker who drops everything and replays one recorded data row of the block the
        receiver is waiting on (short of k symbols, nothing later received) must not keep the
        stall alarm quiet.  The replay is not late, so it opens under the era key while the key is
        held, but only a packet the receiver had not already received restarts the stall clock
        (PROTOCOL-edge.md 5.6; finding 10 in formal/README.md), or the silence clock.  The first
        alarm wipes the era keys, so from then on the replay opens under nothing."""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            pump(enclave, external, 400, fwd_per_tick=1, bwd_per_tick=1, clock=clock)
            m, rows, interval = external.scfg.m, external.key_rows, external.scfg.interval
            era_of = lambda counter: counter // m // external.scfg.era_blocks

            def forward_one():
                p = external._next_packet(); clock.advance(interval); enclave.process(p)
                return p
            for _ in range(10 * m * external.scfg.era_blocks):     # to a block boundary in an era keyed at both ends
                if external._counter % m == 0 and era_of(external._counter) in enclave._rx_keys:
                    break
                forward_one()
            for _ in range(rows):                                   # the next block's key rows...
                forward_one()
            accepted0, k0_0 = enclave.rx["accepted"], enclave.rx["bootstrap_pkts"]
            recorded = forward_one()                                # ...and its first data row; then nothing gets through
            self.assertEqual((enclave.rx["accepted"], enclave.rx["bootstrap_pkts"]), (accepted0 + 1, k0_0),
                             "the recorded row opened under an era key")
            self.assertNotIn("stall", alarms)
            late0, t0, last_new, opened = enclave.rx["late"], clock.now, enclave._sess.last_arrival, []
            while clock.now - t0 < 2.5 * stall_s:
                clock.advance(interval)
                accepted = enclave.rx["accepted"]
                enclave.process(recorded)
                opened.append((enclave.rx["accepted"] > accepted, clock.now - t0))
            self.assertEqual(enclave.rx["late"], late0, "the window still waits on the block: no replay is late")
            self.assertTrue(all(o for o, t in opened if t < stall_s - interval / 2), "every replay opened until the alarm")
            self.assertFalse(any(o for o, t in opened if t > stall_s + interval / 2), "and none after it")
            self.assertEqual(alarms.count("stall"), 2, "one alarm per stall interval, as if nothing had arrived")
            self.assertEqual(enclave._rx_keys, {})
            self.assertEqual(enclave._sess.last_arrival, last_new, "no replay restarted the silence clock")

    def test_a_replayed_repeat_does_not_restart_the_silence_clock(self):
        """The silence clock restarts only on a packet of the current run that authenticates and is new
        (PROTOCOL-edge.md 5.6).  Everything is dropped but one recorded data row of the block the
        receiver waits on, replayed just inside each silence window (as one replay every 2.9 s would
        be against the 2.97 s of the forward preset): the first replay opens under the era key, yet
        the keys are wiped once the last new packet is stall_eras eras old.  The stall alarm, which
        wipes them too, is switched off, so this is the silence rule alone."""
        with VirtualClock() as clock:
            enclave, external, *_ = keyed_link("classical", SEED, clock=clock)
            cfg = external.scfg
            window = cfg.stall_eras * cfg.era_blocks * cfg.m * cfg.interval
            for _ in range(external.key_rows):
                clock.advance(cfg.interval); enclave.process(external._next_packet())
            recorded = external._next_packet()
            clock.advance(cfg.interval); enclave.process(recorded)          # the last new packet
            last_new, accepted = clock.now, enclave.rx["accepted"]
            self.assertTrue(enclave._rx_keys)
            with mock.patch.object(enclave, "_check_stall", lambda now: None):
                clock.advance(0.98 * window)
                enclave.process(recorded)
                self.assertEqual(enclave.rx["accepted"], accepted + 1, "the replay opened under the era key")
                self.assertTrue(enclave._rx_keys, "not yet a whole window of silence")
                clock.advance(0.98 * window)
                enclave.process(recorded)
                self.assertEqual(enclave._rx_keys, {}, "the replay did not restart the silence clock")
                self.assertEqual(enclave._sess.last_arrival, last_new)

    def test_junk_faster_than_the_receive_timeout_cannot_hold_off_the_silence_wipe(self):
        """Junk that arrives faster than the receive timeout leaves the receive loop no timeout on which
        to call tick(), so the silence clock is read on every datagram.  With the current run silent
        and only junk arriving, every 10 ms against the loop's 50 ms (wrong sizes, garbage under the
        run's own header, made-up runs), the era keys are kept until the last new packet is stall_eras
        eras old and wiped by the first datagram after, from process() alone; no junk restarts the
        clock.  The stall alarm is switched off, so this is the silence rule alone."""
        with VirtualClock() as clock:
            enclave, external, *_ = keyed_link("classical", SEED, clock=clock)
            cfg = enclave.rcfg
            window = cfg.stall_eras * cfg.era_blocks * cfg.m * cfg.interval
            last_new, size, high = enclave._sess.last_arrival, cfg.packet_size, enclave._high
            junk = (lambda: self.rand_bytes(self.rng.choice([1, 33, size - 1, size + 1])),
                    lambda: L.HDR.pack(L.VERSION, external.run_id, high + self.rng.randint(1, 10 ** 6)) + bytes(size - L.HDR.size),
                    lambda: L.HDR.pack(L.VERSION, self.rand_bytes(16), high + self.rng.randint(1, 10 ** 6)) + bytes(size - L.HDR.size))
            with mock.patch.object(enclave, "_check_stall", lambda now: None):
                while clock.now + 0.01 - last_new < window:
                    clock.advance(0.01)
                    enclave.process(self.rng.choice(junk)())
                self.assertTrue(enclave._rx_keys, "kept while the silence is shorter than the window")
                clock.advance(0.015)
                enclave.process(junk[0]())
                self.assertEqual(enclave._rx_keys, {}, "wiped by a datagram, with no tick()")
            self.assertEqual(enclave._sess.last_arrival, last_new, "junk restarted nothing")

    def test_stall_alarm_keeps_the_era_keys_while_new_packets_come(self):
        """The stall alarm (no new packet under an era key for stall_eras eras) wipes no era key while
        new packets of the run keep arriving, even under K0: the peer's counter ages the keys, as the
        C's alarm by count does.  Here only the key rows get through: the alarm is raised, and the
        keys are still held when it is."""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            pump(enclave, external, 400, fwd_per_tick=1, bwd_per_tick=1, clock=clock)
            self.assertTrue(enclave._rx_keys)
            m, rows = external.scfg.m, external.key_rows
            at_alarm = []
            enclave.on_alarm = lambda kind, detail: at_alarm.append(
                (kind, dict(enclave._rx_keys), clock.now - enclave._sess.last_arrival))
            key_rows_only = lambda p: p if fields(p)[2] % m < rows else None
            pump(enclave, external, int(1.5 * stall_s / 0.002), fwd_per_tick=1, bwd_per_tick=1,
                 fwd_hook=key_rows_only, clock=clock)
            stalls = [a for a in at_alarm if a[0] == "stall"]
            self.assertEqual(len(stalls), 1)
            self.assertLessEqual(stalls[0][2], 2 * m * 0.002, "raised while new packets of the run were arriving")
            self.assertTrue(stalls[0][1], "and the keys were kept")

    def test_stall_alarm_with_nothing_new_wipes_the_keys_up_to_the_newest_era(self):
        """When none of the packets since the stall clock last restarted was new, the alarm wipes the
        keys of the eras up to the newest one the run has shown (the high-water mark's), with the CT
        objects they came from, and keeps a key that came in ahead of its era.  The silence rule,
        which would wipe them all at the same moment here, is switched off, so this is the stall
        alarm alone."""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            pump(enclave, external, 400, fwd_per_tick=1, bwd_per_tick=1, clock=clock)
            m, rows, interval = external.scfg.m, external.key_rows, external.scfg.interval
            epk = era_packets(external.scfg)

            def forward_one():
                p = external._next_packet(); clock.advance(interval); enclave.process(p)
            for _ in range(10 * epk):                     # until the next era's key has come in ahead of it
                if enclave._high // epk + 1 in enclave._rx_keys:
                    break
                forward_one()
            era = enclave._high // epk
            self.assertIn(era + 1, enclave._rx_keys)
            self.assertIn(era, enclave._rx_keys)
            while external._counter % m < rows:            # then a data row under this era's key, the last new packet
                forward_one()
            forward_one()
            self.assertEqual(enclave._sess.last_arrival, enclave._key_time, "the last new packet opened under an era key")
            self.assertEqual(enclave._high // epk, era)
            with mock.patch.object(enclave, "_check_silence", lambda now: None):
                clock.advance(stall_s * 1.01)
                enclave.tick()
            self.assertEqual(alarms.count("stall"), 1)
            self.assertEqual(sorted(enclave._rx_keys), [era + 1], "the keys up to the newest era wiped, the one ahead kept")
            self.assertFalse([k for k in enclave._reasm if k[0] == L.K_CT and k[1] <= era], "with their CT objects")

    def test_stall_alarm_at_bring_up_under_a_flood_loses_no_data(self):
        """The C's first-era loss (PROTOCOL-edge.md 5.6): a stall alarm that lands while the link keys
        up, after the key of the first keyed era came in and before data opened under it, must not
        wipe that key.  The backward channel is down for the first 0.3 s, so the forward channel
        keys up late and its first era key is held, unused, when the alarm comes 3 eras after the
        run was adopted; 20 packets of made-up runs come ahead of every packet, as in the C's
        regression.  New packets of the run (key rows and data under K0) kept arriving, so the
        alarm wipes nothing, and the data fed at the start arrives whole.  (Wiping on every alarm,
        as before, loses a block of it for outages from 0.22 to 0.5 s.)"""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            got = bytearray()
            enclave.on_data = got.extend
            msg = self.rand_bytes(20000)
            external.feed(msg)
            fwd, epk = external.scfg, era_packets(external.scfg)
            at_alarm = []
            enclave.on_alarm = lambda kind, detail: at_alarm.append(
                (kind, sorted(enclave._rx_keys), enclave._high // epk, enclave.rx["max_used_gen"]))
            t0, flooded = clock.now, 0
            while clock.now - t0 < 4.0 and len(got) < len(msg):
                p = external._next_packet()
                high = enclave._high if enclave._high is not None else 0
                for _ in range(20):
                    enclave.process(L.HDR.pack(L.VERSION, self.rand_bytes(16), high + 1000)
                                    + self.rand_bytes(fwd.packet_size - L.HDR.size))
                    flooded += 1
                clock.advance(fwd.interval)
                enclave.process(p)
                b = enclave._next_packet()
                if clock.now - t0 >= 0.3:
                    external.process(b)
            stalls = [a for a in at_alarm if a[0] == "stall"]
            self.assertTrue(stalls, "a stall alarm came while the link keyed up")
            kind, keys, era, used = stalls[0]
            self.assertIn(era, keys, "with the key of the era the run was in already held")
            self.assertLess(used, era, "and no packet yet opened under it")
            self.assertGreater(enclave.rx["untried"], flooded // 2, "the flood was dropped untried")
            self.assertEqual(enclave.rx["runs"], 1)
            self.assertEqual(enclave.rx["lost_blocks"], 0)
            self.assertEqual(bytes(got), msg, "the first keyed era's data arrived whole")

    def test_wiped_era_keys_come_back_from_the_carousel(self):
        """After a wipe the carousel's repeats of the current era's CT derive its key again within one
        pass of the carousel: the wipe also forgets the CT objects already reassembled, which the
        reassembler would otherwise ignore as repeats until the next era's CT."""
        enclave, external, *_ = keyed_link("classical", SEED)
        cfg = external.scfg
        while external._counter % era_packets(cfg) != 3 * cfg.m:            # three blocks into an era
            enclave.process(external._next_packet())
        era = external._era
        self.assertIn(era, enclave._rx_keys)
        enclave._forget_era_keys()
        self.assertEqual(enclave._rx_keys, {})
        one_pass = -(-L.Peer.carousel_fragments(cfg, "classical") // external.key_rows)    # blocks
        for _ in range((one_pass + 1) * cfg.m):
            enclave.process(external._next_packet())
        self.assertEqual(external._era, era)
        self.assertIn(era, enclave._rx_keys, "derived again within a pass of the carousel")
        enclave.close(); external.close()

    def test_delay_is_measured_exactly_at_real_counter_values(self):
        """Without a counter file the counter is the clock in nanoseconds, about 1.8e18, and the counter
        times the interval rounds to steps of 0.125 s forward and 0.5 s backward.  The receiver
        measures from the session's first block instead, so on either channel a packet held back
        3 ms reads as 3 ms late, and on-time packets read as on time and raise no delay alarm
        (delay_alarm_s 2 ms)."""
        with VirtualClock(start=time.time()) as clock:
            enclave, external, *_ = offline_link("classical", SEED, bwd_overrides=dict(delay_alarm_s=0.002),
                                                 delay_alarm_s=0.002)
            for sender, receiver in ((external, enclave), (enclave, external)):
                self.assertGreater(sender.first_counter, 10 ** 18)
                alarms = []
                receiver.on_alarm = lambda kind, detail: alarms.append(kind)
                interval = sender.scfg.interval
                for _ in range(3 * sender.scfg.m):
                    clock.advance(interval); receiver.process(sender._next_packet())
                self.assertEqual(alarms, [], sender.role)
                self.assertLess(receiver.rx["worst_delay_s"], 1e-4, sender.role)
                held = sender._next_packet()
                clock.advance(interval + 0.003)
                receiver.process(held)
                self.assertEqual(alarms, ["delay"], sender.role)
                self.assertAlmostEqual(receiver.rx["worst_delay_s"], 0.003, delta=1e-4, msg=sender.role)
            enclave.close(); external.close()

    def test_no_stall_alarm_while_eras_are_keyed(self):
        """A healthy link whose era keys keep arriving must raise NO stall alarm, however long
        it runs (ten stall intervals of virtual time), and its keyed-era count keeps growing."""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            start = clock.now
            while clock.now - start < 10 * stall_s:
                pump(enclave, external, 10, fwd_per_tick=1, bwd_per_tick=1, clock=clock)
                enclave.tick()
            self.assertGreaterEqual(enclave.rx["eras_keyed"], 8, "era keys kept arriving")
            self.assertNotIn("stall", alarms)
            self.assertEqual(enclave.rx["gen_stall_alarms"], 0)
            self.assertFalse(enclave.gen_stalled())

    def test_delay_alarm_on_held_back_packets(self):
        """Packets released after being held back for longer than delay_alarm_s trigger a delay
        alarm reporting how far behind they arrived; on-time packets trigger none."""
        with VirtualClock() as clock:
            enclave, external, *_ = offline_link("classical", SEED, delay_alarm_s=0.05)
            alarms = []
            enclave.on_alarm = lambda kind, detail: alarms.append(kind)
            interval = external.scfg.interval
            for _ in range(50):                         # on time
                clock.advance(interval); enclave.process(external._next_packet())
            self.assertNotIn("delay", alarms)
            held = [external._next_packet() for _ in range(10)]
            clock.sleep(0.15)                           # the attacker holds these back
            for p in held:
                enclave.process(p)
            self.assertIn("delay", alarms)
            self.assertAlmostEqual(enclave.rx["worst_delay_s"], 0.15, delta=0.01)

    def test_health_snapshot_fields(self):
        """health() exposes the documented fields with sane values on a healthy link."""
        with VirtualClock() as clock:
            enclave, external, *_ = offline_link("classical", SEED)
            pump(enclave, external, 60, clock=clock)
            h = enclave.health()
        for field in ("max_used_gen", "gen_stalled", "worst_delay_s", "lost_blocks",
                      "lost_by_timeout", "gen_stall_alarms", "delay_alarms"):
            self.assertIn(field, h)
        self.assertFalse(h["gen_stalled"])
        self.assertEqual(h["lost_blocks"], 0)

    def test_joining_a_running_stream_reports_no_phantom_losses(self):
        """A receiver that joins a stream already in progress must not report the blocks sent
        before it was listening as lost, nor raise a loss alarm.  The sender never heard a peer,
        so its data is still under K0 and the first packet seen, whatever its row, adopts the run
        (nothing is left untried); a partial first block is counted prejoin_blocks, within the
        reorder window, never as a loss."""
        with VirtualClock() as clock:
            enclave, external, *_ = offline_link("classical", SEED)
            fwd = external.scfg
            alarms = []
            enclave.on_alarm = lambda kind, detail: alarms.append(kind)
            offset = self.rng.randint(0, fwd.m - 1)
            for _ in range(self.rng.randint(40, 80) * fwd.m + offset):
                clock.advance(fwd.interval); external._next_packet()     # before the enclave listens
            pump(enclave, external, 500, clock=clock)
            self.assertEqual(enclave.rx["lost_blocks"], 0)
            self.assertNotIn("loss", alarms)
            self.assertEqual(enclave.rx["untried"], 0)
            self.assertLessEqual(enclave.rx["prejoin_blocks"], fwd.reorder_window + 1)
            self.assertEqual(enclave.rx["runs"], 1)
            self.assertGreaterEqual(enclave.rx["recovered_blocks"], 2000 // fwd.m - 2)


class TestCounterFiles(SeededTest):
    """The persisted counter and high-water mark (PROTOCOL-edge.md 5.1)."""

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "counter")

    def peer(self, **kw):
        sk, pk = L.Exchange.generate_identity()
        p = L.Peer("external", b"k" * 32, L.forward_config(era_blocks=12), L.backward_config(packet_size=512, era_blocks=10),
                   lambda b: None, sk, pk, **kw)
        self.addCleanup(p.close)
        return p

    def test_u64_file_round_trip_missing_and_malformed(self):
        """write_u64_file / read_u64_file round-trip any 64-bit value (0 and 2^64-1 included), a
        missing file reads as 0, and a file of the wrong length raises ValueError."""
        for v in (0, 1, 2 ** 64 - 1, self.rng.getrandbits(64), self.rng.getrandbits(40)):
            L.write_u64_file(self.path, v)
            self.assertEqual(L.read_u64_file(self.path), v)
            self.assertEqual(os.path.getsize(self.path), 8)
        self.assertEqual(L.read_u64_file(os.path.join(self.dir.name, "absent")), 0)
        for n in (0, 7, 9):
            with open(self.path, "wb") as f:
                f.write(self.rand_bytes(n))
            with self.assertRaises(ValueError):
                L.read_u64_file(self.path)
        self.assertFalse([f for f in os.listdir(self.dir.name) if ".tmp." in f], "no temporary files left behind")

    def test_a_directory_that_cannot_be_flushed_is_not_an_error(self):
        """write_u64_file flushes the directory after the rename where it can (PROTOCOL-edge.md 5.1).  A
        filesystem that refuses to flush a directory (EINVAL, as some do) or to open one is not an
        error, as in the C: the value is in place.  A failure to put the value in place still is, and
        leaves the old value and no temporary file."""
        real_fsync, real_open = os.fsync, os.open

        def fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "Invalid argument")
            return real_fsync(fd)

        def open_(path, flags, *args):
            if os.path.isdir(path):
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_open(path, flags, *args)
        with mock.patch.object(L.os, "fsync", fsync):
            L.write_u64_file(self.path, 7)
        self.assertEqual(L.read_u64_file(self.path), 7)
        with mock.patch.object(L.os, "open", open_):
            L.write_u64_file(self.path, 8)
        self.assertEqual(L.read_u64_file(self.path), 8)
        with mock.patch.object(L.os, "replace", side_effect=OSError(errno.EIO, "Input/output error")):
            with self.assertRaises(OSError):
                L.write_u64_file(self.path, 9)
        self.assertEqual(L.read_u64_file(self.path), 8)
        self.assertFalse([f for f in os.listdir(self.dir.name) if ".tmp." in f], "no temporary files left behind")

    def test_start_claims_a_reserve_and_a_restart_starts_above_it(self):
        """With a counter file, a peer starts at the first era boundary at or above the file's
        value (0 for a new file) and writes N + COUNTER_RESERVE before sending; a second peer
        started from the same file begins above every counter the first one used, and a
        malformed file is a start-up error."""
        R = L.COUNTER_RESERVE
        self.assertEqual(R, 1 << 22)
        a = self.peer(counter_file=self.path)
        self.assertEqual(a.first_counter, 0)
        self.assertEqual(L.read_u64_file(self.path), R)
        n = self.rng.randint(100, 2000)
        last = fields([a._next_packet() for _ in range(n)][-1])[2]
        self.assertEqual(last, n - 1)
        b = self.peer(counter_file=self.path)
        self.assertGreaterEqual(b.first_counter, R)
        self.assertGreater(b.first_counter, last)
        self.assertEqual(b.first_counter % era_packets(b.scfg), 0)
        self.assertEqual(L.read_u64_file(self.path), b.first_counter // R * R + R if b.first_counter % R else b.first_counter + R)
        with open(self.path, "wb") as f:
            f.write(b"\x01\x02\x03")
        with self.assertRaises(ValueError):
            self.peer(counter_file=self.path)

    def test_a_run_starting_at_counter_zero_is_adopted_on_its_first_packet(self):
        """A sender with a NEW counter file starts at counter 0; the receiver, which has accepted
        nothing yet (its high-water mark is None, not 0, so 5.3 step 1 drops nothing), must adopt
        it on that first packet and lose no block."""
        external = self.peer(counter_file=self.path)
        sk, pk = L.Exchange.generate_identity()
        enclave = L.Peer("enclave", b"k" * 32, external.rcfg, external.scfg, lambda b: None, sk, pk)
        self.addCleanup(enclave.close)
        enclave._static_sk, enclave.static_ss = None, external.static_ss      # same identities, in short
        enclave.psk = external.psk
        self.assertEqual(external.first_counter, 0)
        enclave.process(external._next_packet())
        self.assertEqual((enclave.rx["runs"], enclave.rx["accepted"], enclave.rx["old_run"]), (1, 1, 0))

    def test_reserve_is_extended_before_it_runs_out(self):
        """When the counter passes the written value minus RESERVE / 2 the file is advanced by
        another RESERVE, so the promise in the file always exceeds every counter in use."""
        R = L.COUNTER_RESERVE
        a = self.peer(counter_file=self.path)
        m = a.scfg.m
        a._counter = (R // 2 - 2 * m) // m * m                   # just short of the refill point, on a block boundary
        a._blk = None
        for _ in range(4 * m):
            a._next_packet()
            self.assertGreater(L.read_u64_file(self.path), a._counter)
        self.assertEqual(L.read_u64_file(self.path), 2 * R)

    def test_high_water_mark_survives_a_receiver_restart(self):
        """With a high-water file, the highest counter accepted from the peer is persisted; a
        receiver restarted from that file drops a replay of a foreign run at or below it as
        old_run (replay protection across restarts) while a run above it is still adopted."""
        hw = os.path.join(self.dir.name, "high")
        fwd, bwd = L.forward_config(era_blocks=12), L.backward_config(packet_size=512, era_blocks=10)
        e_sk, e_pk = L.Exchange.generate_identity(); x_sk, x_pk = L.Exchange.generate_identity()
        L.write_u64_file(self.path, self.rng.randint(1, 10 ** 6))       # a sender that has run before
        external = L.Peer("external", b"k" * 32, fwd, bwd, lambda b: None, x_sk, e_pk, counter_file=self.path)
        enclave = L.Peer("enclave", b"k" * 32, bwd, fwd, lambda b: None, e_sk, x_pk, high_water_file=hw)
        recorded = [external._next_packet() for _ in range(3 * fwd.m)]
        for p in recorded:
            enclave.process(p)
        self.assertEqual(enclave.rx["accepted"], 3 * fwd.k, "a block completes after k rows; its repairs are late")
        self.assertEqual(enclave.rx["late"], 3 * fwd.r)
        high = fields(recorded[-1])[2]                                    # a delivered block spends all its counters
        self.assertEqual(enclave._high, high)
        self.assertEqual(L.read_u64_file(hw), fields(recorded[0])[2], "persisted on adoption, then once per era")
        enclave._persist_high(force=True)                                 # what a clean shutdown would write
        self.assertEqual(L.read_u64_file(hw), high)
        enclave.close()
        enclave2 = L.Peer("enclave", b"k" * 32, bwd, fwd, lambda b: None, e_sk, x_pk, high_water_file=hw)
        self.assertEqual(enclave2._high, high)
        for p in recorded:
            enclave2.process(p)
        self.assertEqual(enclave2.rx["old_run"], len(recorded), "every recorded packet, repairs included, is below the mark")
        self.assertEqual(enclave2.rx["untried"], 0)
        self.assertEqual(enclave2.rx["accepted"], 0)
        external2 = L.Peer("external", b"k" * 32, fwd, bwd, lambda b: None, x_sk, e_pk, counter_file=self.path)
        enclave2.process(external2._next_packet())
        self.assertEqual((enclave2.rx["runs"], enclave2.rx["accepted"]), (1, 1))
        for p in (external, external2, enclave2):
            p.close()


class TestKeyFiles(SeededTest):
    """generate_keys and load_keys (secure_link.py --keygen, and --key-file in every tool): the keys
    are checked as the C checks them, and a bad one is refused with its file named."""

    def setUp(self):
        super().setUp()
        self.need_kem()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = d.name
        L.generate_keys(self.dir)
        self.share = os.path.join(self.dir, "psk-share-b.key")

    def key_file(self, role):
        return os.path.join(self.dir, f"{role}.key")

    def change(self, role, name, how):
        """Rewrite the hex value `name` of role's key file as how(value)."""
        with open(self.key_file(role)) as f:
            lines = f.read().splitlines()
        for i, line in enumerate(lines):
            if line.startswith(name + " "):
                lines[i] = f"{name} {how(bytes.fromhex(line.split()[1])).hex()}"
        with open(self.key_file(role), "w") as f:
            f.write("\n".join(lines) + "\n")

    def test_generated_keys_load_and_work_together(self):
        """The two ends' files load in both modes, give the same PSK, and their identities work
        together: an era's EK, CT and secret made with them agree at both ends of each channel."""
        for mode in L.MODES:
            loaded = {r: L.load_keys(r, self.key_file(r), self.share, mode) for r in L.ROLES}
            (psk_e, sk_e, pk_e), (psk_x, sk_x, pk_x) = loaded["enclave"], loaded["external"]
            self.assertEqual(psk_e, psk_x, mode)
            X = L.Exchange(mode)
            for (s_sk, r_pk), (r_sk, s_pk) in (((sk_x, pk_x), (sk_e, pk_e)), ((sk_e, pk_e), (sk_x, pk_x))):
                ek, dk = X.keygen(s_pk)                     # the receiver's EK, for this sender
                ct, ss = X.encaps(ek, s_sk, r_pk)
                self.assertEqual(X.decaps(dk, ct, r_sk, s_pk), ss, mode)

    def test_a_bad_key_is_refused_naming_its_file(self):
        """load_keys refuses with a ValueError naming the key file: a peer ML-KEM key that fails
        FIPS 203's modulus check; this end's ML-KEM key with its stored hash changed, or its secret
        part changed (it no longer decapsulates what is encapsulated to it, which only trying shows);
        a peer X25519 key that is a low-order point.  pipe_tool.py says so and exits 2."""
        cases = (("peer-kem-public-key", lambda v: with_coefficient(v, self.rng.randrange(768), 3329), "pq",
                  "ML-KEM key is malformed"),
                 ("kem-secret-key", lambda v: with_byte_flipped(v, 1152 + 1184 + self.rng.randrange(32)), "pq",
                  "ML-KEM key is malformed"),
                 ("kem-secret-key", lambda v: with_byte_flipped(v, self.rng.randrange(1152)), "pq",
                  "ML-KEM key is malformed"),
                 ("peer-public-key", lambda v: bytes(32), "classical", "low-order point"))
        for name, how, mode, why in cases:
            with self.subTest(name=name, why=why):
                with open(self.key_file("enclave")) as f:
                    good = f.read()
                self.change("enclave", name, how)
                with self.assertRaisesRegex(ValueError, re.escape(self.key_file("enclave")) + ".*" + why):
                    L.load_keys("enclave", self.key_file("enclave"), self.share, mode)
                L.load_keys("external", self.key_file("external"), self.share, mode)    # the other end's file still loads
                if name == "peer-kem-public-key":
                    tool = os.path.join(os.path.dirname(os.path.abspath(L.__file__)), "pipe_tool.py")
                    run = subprocess.run([sys.executable, tool, "--role", "enclave", "--listen", "0", "--dest", "127.0.0.1:9",
                                          "--key-file", self.key_file("enclave"), "--psk-share-file", self.share],
                                         capture_output=True, text=True, timeout=120)
                    self.assertEqual(run.returncode, 2)
                    self.assertIn("ML-KEM key is malformed", run.stderr)
                with open(self.key_file("enclave"), "w") as f:
                    f.write(good)

    def test_a_file_others_can_read_or_write_is_refused(self):
        """As the C does (core/src/session.c), load_keys refuses a key file or a share file with any
        permission bit for group or others, naming the file and its mode, whatever the keys in it;
        the same file at 0600, as generate_keys writes them, loads."""
        for path in (self.key_file("enclave"), self.share):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0, "generate_keys writes them private")
            for bit in (self.rng.choice([0o040, 0o020, 0o010]), self.rng.choice([0o004, 0o002, 0o001])):
                with self.subTest(path=os.path.basename(path), mode=oct(0o600 | bit)):
                    os.chmod(path, 0o600 | bit)
                    with self.assertRaisesRegex(ValueError, re.escape(path) + r": other users can read or write it "
                                                rf"\(mode {0o600 | bit:04o}\).*chmod 600"):
                        L.load_keys("enclave", self.key_file("enclave"), self.share, "pq")
                    os.chmod(path, 0o600)
            L.load_keys("enclave", self.key_file("enclave"), self.share, "pq")


class TestNetworkTestsFraming(SeededTest):
    """The record framing network_tests.py uses to tell which data was lost: everything that
    tool reports rests on the parser finding the next good record after a hole in the stream."""

    def setUp(self):
        super().setUp()
        try:
            import network_tests
        except ImportError as e:
            self.skipTest(f"network_tests.py not found: {e}")
        self.N = network_tests

    def records(self, n):
        pay = self.N.Payloads(SEED, 16, 600)
        return [(seq, pay.make(seq)) for seq in range(n)], pay

    def test_round_trip_in_arbitrary_pieces(self):
        """Records fed in randomly sized pieces come out whole, in order, with nothing skipped."""
        recs, _ = self.records(200)
        stream = b"".join(self.N.frame(self.N.T_DATA, seq, p) for seq, p in recs)
        parser, out, i = self.N.RecordParser(16384), [], 0
        while i < len(stream):
            j = i + self.rng.randint(1, 700)
            out += parser.feed(stream[i:j]); i = j
        self.assertEqual([(seq, p) for _, _, seq, p in out], recs)
        self.assertEqual(parser.skipped, 0)
        self.assertEqual(parser.bad_crc, 0)

    def test_resynchronises_after_holes(self):
        """Cutting random spans out of the stream (as a lost block does) loses only the records
        the cut touches: every record wholly outside a cut is still delivered, intact and in order,
        and nothing that is not a genuine, intact record is ever delivered.  (A record whose only
        lost byte is the first byte of its magic can still be recovered when the byte before the
        cut happens to equal it; that is correct behaviour, so such extras are allowed.)"""
        recs, _ = self.records(300)
        framed = [self.N.frame(self.N.T_DATA, seq, p) for seq, p in recs]
        starts, pos = [], 0
        for f in framed:
            starts.append(pos); pos += len(f)
        stream = b"".join(framed)
        cuts = sorted((a, a + self.rng.randint(50, 1500)) for a in self.rng.sample(range(len(stream) - 2000), 6))
        keep, last = bytearray(), 0
        for a, b in cuts:
            if a > last:
                keep += stream[last:a]
            last = max(last, b)
        keep += stream[last:]
        untouched = [recs[i] for i, f in enumerate(framed)
                     if not any(a < starts[i] + len(f) and b > starts[i] for a, b in cuts)]
        parser = self.N.RecordParser(16384)
        got = [(seq, p) for _, _, seq, p in parser.feed(bytes(keep))]
        genuine = set(recs)
        self.assertTrue(all(g in genuine for g in got), "only genuine, intact records are delivered")
        self.assertEqual([g for g in got if g in set(untouched)], untouched, "every untouched record, in order")
        self.assertEqual(len(got), len(set(got)), "no record twice")
        self.assertGreater(parser.skipped, 0)

    def test_stray_magic_with_a_long_length_does_not_hold_back_good_records(self):
        """A hole can leave a stray magic followed by noise that parses as a header claiming a
        long payload, longer than what is left in the buffer.  The parser must not wait for those
        bytes while complete, valid records already sit inside the claimed span: genuine records
        never overlap, so the stray header is skipped and the records behind it are delivered."""
        recs, _ = self.records(10)
        tail = b"".join(self.N.frame(self.N.T_DATA, seq, p) for seq, p in recs)
        stray = self.N.REC.pack(self.N.MAGIC, self.N.T_DATA, 0, 0, len(tail) + 1000)   # claims past the end
        parser = self.N.RecordParser(16384)
        got = [(seq, p) for _, _, seq, p in parser.feed(stray + tail)]
        self.assertEqual(got, recs)
        self.assertEqual(parser.skipped, len(stray))
        # A stray header with nothing valid inside its span is still waited on (it may be genuine).
        parser = self.N.RecordParser(16384)
        self.assertEqual(parser.feed(stray + b"\x00" * 100), [])
        self.assertEqual(parser.skipped, 0)

    def test_damaged_record_is_not_delivered(self):
        """A record with one flipped bit fails its checksum and is dropped; its neighbours survive."""
        recs, _ = self.records(20)
        framed = [bytearray(self.N.frame(self.N.T_DATA, seq, p)) for seq, p in recs]
        victim = self.rng.randrange(1, 19)
        framed[victim][self.rng.randrange(self.N.REC.size, len(framed[victim]) - 4)] ^= 1 << self.rng.randrange(8)
        parser = self.N.RecordParser(16384)
        got = [seq for _, _, seq, _ in parser.feed(b"".join(bytes(f) for f in framed))]
        self.assertEqual(got, [i for i in range(20) if i != victim])

    def test_payloads_are_a_function_of_seed_and_sequence(self):
        """Both ends derive each record's content from (seed, sequence number) alone."""
        a, b = self.N.Payloads(SEED, 16, 900), self.N.Payloads(SEED, 16, 900)
        other = self.N.Payloads(SEED + 1, 16, 900)
        seqs = [self.rng.randrange(10**6) for _ in range(50)]
        self.assertEqual([a.make(s_) for s_ in seqs], [b.make(s_) for s_ in seqs])
        self.assertNotEqual([a.make(s_) for s_ in seqs], [other.make(s_) for s_ in seqs])
        self.assertTrue(all(16 <= len(a.make(s_)) <= 900 for s_ in seqs))

    def test_channel_config_keeps_eras_long_enough_for_the_carousel(self):
        """channel_config() scales era_blocks with the packet rate but never below what two
        carousel passes need in either mode, so the peers it builds pass start-up validation."""
        for pps in (50, 100, 250, 500, 2000, 8000):
            for direction in ("fwd", "bwd"):
                cfg = self.N.channel_config(direction, pps, None)
                for mode in L.MODES:
                    self.assertGreaterEqual(cfg.era_blocks * cfg.key_rows(mode), 2 * L.Peer.carousel_fragments(cfg, mode),
                                            f"{direction} at {pps}/s in {mode}")
        self.assertEqual(self.N.channel_config("fwd", None, None).era_blocks, 90)
        self.assertEqual(self.N.channel_config("bwd", None, None).era_blocks, 40)
        self.assertLess(self.N.usable_bps(L.backward_config(), "pq"), self.N.usable_bps(L.backward_config(), "classical"))


class TestNetworkTestsVerdicts(SeededTest):
    """network_tests.py's verdict on what it measured, and its refusals of a command line."""

    def setUp(self):
        super().setUp()
        try:
            import network_tests
        except ImportError as e:
            self.skipTest(f"network_tests.py not found: {e}")
        self.N = network_tests

    @staticmethod
    def step(n, pps, sent, lost, problems=()):
        """One step's results as measure() reports them, with what judge() reads."""
        return {"step": n, "pps": pps, "error": None, "came_up": True, "integrity": 0, "sent": sent, "lost": lost,
                "loss_pct": 100.0 * lost / sent, "lost_ranges": [{"sent_at_s": [2.5, 2.5]}] if lost else [],
                "lost_external_to_enclave": lost, "lost_enclave_to_external": 0, "lost_unknown": 0,
                "problems": list(problems), "interrupted": False, "end_confirmed": True,
                "link_enclave": {"lost_blocks": 0}, "sustained": not problems and 100.0 * lost / sent <= 0.1}

    def test_scale_fails_on_loss_at_a_rate_both_hosts_held(self):
        """The scale test steps past what the hosts can carry, and loss at a step where one host could
        not keep up is put down to that host (the step is not sustained, nothing fails).  Loss at a
        step both hosts held is the link's or the network's: more than --max-loss fails the test, as
        in the echo test, and less is a warning."""
        P = types.SimpleNamespace(test="scale", steps=[1000, 2000, 4000], max_loss=0.1, O="external", R="enclave",
                                  path_out="forward", path_ret="backward")
        held, overloaded = self.step(1, 1000, 50_000, 0), self.step(3, 4000, 200_000, 9_000, ["the external sent 80 %"])
        status, reasons = self.N.judge(P, [held, self.step(2, 2000, 100_000, 0), overloaded], 0)
        self.assertEqual(status, "PASS", reasons)
        status, reasons = self.N.judge(P, [held, self.step(2, 2000, 100_000, 500), overloaded], 0)
        self.assertEqual(status, "FAIL", reasons)
        self.assertIn("more than --max-loss (0.1 %)", reasons[0])
        status, reasons = self.N.judge(P, [held, self.step(2, 2000, 100_000, 50), overloaded], 0)
        self.assertEqual(status, "WARN", reasons)
        self.assertIn("at a rate both hosts held", reasons[0])

    def test_equal_packet_sizes_are_refused(self):
        """--external-size and --enclave-size may not give both channels one packet size (secure_link
        refuses such a link; PROTOCOL-edge.md 4.2): the command line is refused before anything runs."""
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as refused:
            self.N.main(["echo", "--duration", "3", "--seed", "1", "--external-size", "512", "--enclave-size", "512"])
        self.assertEqual(refused.exception.code, 2)
        self.assertIn("must differ", err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.N.main(["echo", "--duration", "3", "--seed", "1", "--enclave-size", "1024"])     # the external's preset


class TestMakeLink(SeededTest):

    def test_roles_configs_and_wiring(self):
        """make_link returns an enclave and an external, cross-wired, with forward = external's
        send config = enclave's receive config, and backward the reverse; both compute the same
        static secret and distinct run ids and K0s."""
        fwd, bwd = L.forward_config(), L.backward_config()
        enclave, external, psk = L.make_link("classical", fwd, bwd)
        self.assertEqual((enclave.role, external.role), ("enclave", "external"))
        self.assertIs(external.scfg, fwd); self.assertIs(enclave.rcfg, fwd)
        self.assertIs(enclave.scfg, bwd); self.assertIs(external.rcfg, bwd)
        self.assertEqual(enclave.dest, external.addr)
        self.assertEqual(external.dest, enclave.addr)
        self.assertEqual(len(psk), 32)
        self.assertEqual(enclave.static_ss, external.static_ss)
        self.assertNotEqual(enclave.run_id, external.run_id)
        self.assertNotEqual(enclave.K0, external.K0)
        enclave.close(); external.close()


# ===========================================================================
# The switch for classical mode (deprecated, and off in secure_link itself)
# ===========================================================================
class TestClassicalSwitch(SeededTest):
    """secure_link.CLASSICAL_MODE: off as shipped, which this file turns on for its other tests."""

    def setUp(self):
        super().setUp()
        self._was = L.CLASSICAL_MODE

    def tearDown(self):
        L.CLASSICAL_MODE = self._was

    def test_shipped_setting_is_off(self):
        """A fresh copy of the module, as any program imports it, has the switch off and 'pq' as
        the mode its tools run by default."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("secure_link_as_shipped", L.__file__)
        fresh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fresh)
        self.assertIs(fresh.CLASSICAL_MODE, False)
        self.assertEqual(fresh.DEFAULT_MODE, "pq")
        self.assertIsNotNone(fresh.classical_mode_off("classical"))
        self.assertIsNone(fresh.classical_mode_off("pq"))

    def test_off_refuses_a_classical_peer(self):
        """With the switch off no Peer is made in classical mode, by Peer(), make_link() or
        make_peer(), and the refusal says the mode is deprecated."""
        L.CLASSICAL_MODE = False
        sk, pk = L.Exchange.generate_identity()
        with self.assertRaisesRegex(ValueError, "deprecated and switched off"):
            L.Peer("enclave", b"k" * 32, L.backward_config(), L.forward_config(), lambda b: None, sk, pk)
        with self.assertRaisesRegex(ValueError, "deprecated and switched off"):
            L.Peer("enclave", b"k" * 32, L.backward_config(), L.forward_config(), lambda b: None, sk, pk,
                   mode="classical")
        with self.assertRaisesRegex(ValueError, "deprecated and switched off"):
            L.make_link("classical")
        with self.assertRaisesRegex(ValueError, "deprecated and switched off"):
            L.make_peer("external", b"k" * 32, sk, pk, "classical", ("127.0.0.1", 0), None, lambda b: None)

    def test_off_leaves_quantum_safe_mode_alone(self):
        """The switch concerns classical mode only: a quantum-safe link is made with it off."""
        self.need_kem()
        L.CLASSICAL_MODE = False
        enclave, external, _ = L.make_link("pq")
        self.assertEqual((enclave.mode, external.mode), ("pq", "pq"))
        enclave.close(); external.close()

    def test_on_accepts_a_classical_peer(self):
        """With the switch on, as these tests have it, a classical Peer is made as before."""
        L.CLASSICAL_MODE = True
        enclave, external, _ = L.make_link("classical")
        self.assertEqual((enclave.mode, external.mode), ("classical", "classical"))
        enclave.close(); external.close()

    def test_the_tools_default_to_quantum_safe_and_refuse_classical(self):
        """secure_link.py and network_tests.py, run as programs, refuse --mode classical with the
        switch off, and say why; neither names classical as its default."""
        import subprocess
        here = os.path.dirname(os.path.abspath(L.__file__))
        for tool, args in (("secure_link.py", ["--external", "127.0.0.1:9", "--mode", "classical", "--seconds", "0.1"]),
                           ("network_tests.py", ["echo", "--duration", "3", "--seed", "1", "--mode", "classical"])):
            run = subprocess.run([sys.executable, os.path.join(here, tool), *args],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            self.assertNotEqual(run.returncode, 0, tool)
            self.assertIn(b"deprecated and switched off", run.stderr, tool)
            usage = subprocess.run([sys.executable, os.path.join(here, tool), "--help"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60).stdout
            self.assertIn(b"default: pq", b" ".join(usage.split()), tool)      # the help text may wrap


# ===========================================================================
# tools/link_budget.py: what leaves an enclave by its links
# ===========================================================================
class TestLinkBudget(SeededTest):
    """tools/link_budget.py, the calculator of PROTOCOL-edge.md "An enclave's budget": its numbers
    against this reference's presets, its arithmetic against the figures the documents give, and
    its two checks on a link's rates against the cases the specification and formal/ state."""

    def setUp(self):
        super().setUp()
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.abspath(L.__file__)), os.pardir, "tools", "link_budget.py")
        if not os.path.exists(path):
            self.skipTest("tools/link_budget.py not found")
        spec = importlib.util.spec_from_file_location("link_budget", path)
        self.B = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.B)

    def run_tool(self, *args):
        """(exit status, what it printed) for one run of the calculator."""
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = self.B.main(list(args))
        return status, out.getvalue()

    def test_its_numbers_are_the_presets(self):
        """Every number the calculator holds is the one the reference's presets hold, in
        quantum-safe mode: it has copies, and this is what keeps them from drifting."""
        B = self.B
        for ch, cfg in ((B.FORWARD, L.forward_config()), (B.BACKWARD, L.backward_config())):
            self.assertEqual((ch.packet, ch.block, ch.source), (cfg.packet_size, cfg.m, cfg.k), ch.name)
            self.assertEqual(ch.key_rows, cfg.key_rows("pq"), ch.name)
            self.assertEqual(ch.fragments, L.Peer.carousel_fragments(cfg, "pq"), ch.name)
            self.assertEqual(ch.preset_pps, round(1 / cfg.interval), ch.name)
            self.assertEqual(ch.preset_era_blocks, cfg.era_blocks, ch.name)
            self.assertEqual(ch.packet - B.OVERHEAD - B.SYMBOL_HEADER, cfg.app_per_symbol, ch.name)
            self.assertEqual(B.KEEP_DK, cfg.keep_dk, ch.name)
        self.assertEqual((B.cycle_blocks(B.FORWARD), B.cycle_blocks(B.BACKWARD)), (9, 18))

    def test_eras_and_goodput_follow_the_reference_at_any_rate(self):
        """At rates from 50 to 50,000 packets a second its era length is era_blocks_at_rate's, and
        its goodput and wire rate are the ones the reference's configuration gives."""
        B = self.B
        for ch, preset in ((B.FORWARD, L.forward_config), (B.BACKWARD, L.backward_config)):
            for pps in (50, 90, 100, 120, 125, 130, 150, 189, 200, 207, 219, 220, 250, 399, 400, 449, 450, 488, 500,
                        1000, 2000, 3333, 4000, 8000, 16000, 50000):
                cfg = preset(interval=1.0 / pps)
                self.assertEqual(B.era_blocks(ch, pps), cfg.era_blocks, f"{ch.name} at {pps}")
                good = (cfg.k - cfg.key_rows("pq")) * cfg.app_per_symbol / (cfg.m * cfg.interval)
                self.assertAlmostEqual(B.goodput(ch, pps), good, delta=good * 1e-9, msg=f"{ch.name} at {pps}")
                self.assertAlmostEqual(B.wire(ch, pps), cfg.packet_size / cfg.interval, delta=1e-6 * pps)

    def test_the_figures_of_the_documents(self):
        """The two figures of each setting the documents name (PROTOCOL-edge.md 5.5, "Where the link
        runs" and "An enclave's budget"): the presets, the backward floors, the backward channel
        between two data centers, the forward floor."""
        B = self.B
        self.assertEqual((B.wire(B.BACKWARD, 500), B.goodput(B.BACKWARD, 500)), (128000, 51250))       # 1.02, 0.41 Mbit/s
        self.assertEqual((B.wire(B.BACKWARD, 488), B.goodput(B.BACKWARD, 488)), (124928, 50020))       # 1.00, 0.40 Mbit/s
        self.assertEqual((B.wire(B.BACKWARD, 250), B.goodput(B.BACKWARD, 250)), (64000, 25625))
        self.assertEqual((B.wire(B.BACKWARD, 130), B.goodput(B.BACKWARD, 130)), (33280, 13325))        # 0.27, 0.11 Mbit/s
        self.assertEqual((B.wire(B.FORWARD, 220), B.goodput(B.FORWARD, 220)), (225280, 145950))        # 1.80, 1.17 Mbit/s
        self.assertEqual(B.wire(B.FORWARD, 2000), 2048000)                                             # 16.4 Mbit/s
        self.assertAlmostEqual(B.goodput(B.FORWARD, 2000) * 8 / 1e6, 10.6, places=1)
        days = lambda bytes_per_second: 1e12 / bytes_per_second / 86400
        self.assertAlmostEqual(days(B.wire(B.BACKWARD, 500)), 90.4, places=1)          # 1 TB: three months
        self.assertAlmostEqual(days(B.goodput(B.BACKWARD, 500)), 225.8, places=1)      # seven and a half
        self.assertAlmostEqual(days(B.wire(B.FORWARD, 220)), 51.4, places=1)
        self.assertAlmostEqual(days(B.goodput(B.FORWARD, 220)), 79.3, places=1)        # about 80 days
        self.assertAlmostEqual(days(B.wire(B.BACKWARD, 130)), 347.8, places=1)         # 348 days
        self.assertAlmostEqual(days(B.goodput(B.BACKWARD, 130)) / 365, 2.38, places=2)  # 2.4 years

    def test_the_floors_are_those_of_the_specification(self):
        """PROTOCOL-edge.md 3.1: the forward floor is 207 beside a backward channel at 450 or more,
        the backward floor 219 beside a forward channel at 400 or more and 120 beside one at its
        own floor of 220, where 130 leaves a margin; rates the specification records as run are not
        below a floor, and the ones it records as stalling are."""
        B = self.B
        self.assertEqual([B.lowest_rate(B.FORWARD, B.BACKWARD, b) for b in (450, 500, 1000)], [207, 207, 207])
        self.assertEqual([B.lowest_rate(B.BACKWARD, B.FORWARD, f) for f in (400, 2000, 16000)], [219, 219, 219])
        self.assertEqual(B.lowest_rate(B.BACKWARD, B.FORWARD, 220), 120)
        for f, b in ((2000, 500), (220, 500), (207, 500), (2000, 250), (2000, 219), (220, 130), (220, 125),
                     (220, 120), (189, 400), (150, 250), (90, 130)):
            self.assertNotEqual(B.check_rates(f, b).verdict, "fails", f"{f} forward, {b} backward")
        for f, b, slow, lowest in ((200, 500, B.FORWARD, 207), (206, 500, B.FORWARD, 207), (189, 500, B.FORWARD, 207),
                                   (2000, 150, B.BACKWARD, 219), (2000, 218, B.BACKWARD, 219)):
            r = B.check_rates(f, b)
            self.assertEqual((r.verdict, r.slow, r.lowest), ("fails", slow, lowest), f"{f} forward, {b} backward")
            self.assertGreater(r.ratio, 2.0)
        self.assertFalse(B.check_rates(220, 500).at_floor)            # 220, 250 and 130 leave a margin
        self.assertFalse(B.check_rates(2000, 250).at_floor)
        self.assertFalse(B.check_rates(220, 130).at_floor)
        self.assertTrue(B.check_rates(207, 500).at_floor)             # the floors themselves leave none
        self.assertTrue(B.check_rates(2000, 219).at_floor)
        self.assertTrue(B.check_rates(220, 120).at_floor)

    def test_the_timing_check_agrees_with_the_proofs(self):
        """PROTOCOL-edge.md 4.1 as formal/CdsLink/Params.lean states it (keepDkAt): it holds at
        rates across the ranges keep_dk_forward_rates and keep_dk_backward_rates prove (400 to
        50,000 forward, 250 to 4,000 backward), fails at the two of keep_dk_slow_fails, and at
        the presets has the 0.43 s to spare the specification gives."""
        B = self.B
        for f in (400, 500, 1000, 2000, 4000, 5000, 8000, 10000, 16000, 20000, 25000, 40000, 50000):
            self.assertEqual(B.check_rates(f, 500).verdict, "holds", f"{f} forward")
        for b in (250, 400, 500, 1000, 2000, 4000):
            self.assertEqual(B.check_rates(2000, b).verdict, "holds", f"{b} backward")
        for f, b in ((2000, 200), (250, 500)):
            r = B.check_rates(f, b)
            self.assertLess(r.spare, 0, f"{f} forward, {b} backward")
            self.assertNotEqual(r.verdict, "holds")
        self.assertAlmostEqual(B.check_rates(2000, 500).spare, 0.429, places=3)
        self.assertEqual(B.check_rates(220, 500).verdict, "measured")      # the forward floor: run, not proved
        self.assertEqual(B.check_rates(220, 130).verdict, "measured")

    def test_the_timing_check_takes_the_round_trip(self):
        """PROTOCOL-edge.md 4.1 across a path: the round trip comes out of the time to spare, exactly
        (spare = (KEEP_DK - 2) x the shorter era - both carousel cycles - rtt).  With none, the backward
        floor beside 2,000 forward is 243 and the forward floor beside 500 backward 376 (at 375 the
        spare is exactly 0, which fails: the inequality is strict), and 250 backward and 400 forward
        have 0.027 and 0.033 s to spare.  A round trip of 0.1 s raises the two to 274 and 463;
        "measured only" says from which rate of either channel it holds.  --rtt sets the round trip;
        a negative or unreadable one is refused."""
        B, F = self.B, fractions.Fraction
        self.assertEqual(B.timing_spare(2000, 500), F(429, 1000))
        self.assertEqual((B.timing_spare(2000, 250), B.timing_spare(400, 500)), (F(27, 1000), F(33, 1000)))
        self.assertEqual(B.timing_spare(375, 500), 0)
        self.assertEqual(B.timing_spare(2000, 500, 0.1), F(429, 1000) - F(1, 10))
        for f, b, rtt, verdict in ((2000, 243, 0, "holds"), (2000, 242, 0, "measured"), (376, 500, 0, "holds"),
                                   (375, 500, 0, "measured"), (2000, 274, 0.1, "holds"), (2000, 273, 0.1, "measured"),
                                   (463, 500, 0.1, "holds"), (462, 500, 0.1, "measured"), (2000, 250, 0.03, "measured"),
                                   (400, 500, 0.03, "holds")):
            self.assertEqual(B.check_rates(f, b, rtt).verdict, verdict, f"{f} forward, {b} backward, round trip {rtt}")
        self.assertEqual(B.check_rates(2000, 250, 0.1).holds_from[1], 274)
        self.assertEqual(B.check_rates(400, 500, 0.1).holds_from[0], 463)
        self.assertIsNone(B.check_rates(2000, 250).holds_from)
        status, out = self.run_tool("--rtt", "0.1", "enclave:250:2000")
        self.assertEqual(status, 0)
        self.assertIn("a round trip of 0.1 s", out)
        self.assertIn("measured only (4.1 short by 0.07 s; it holds with the forward at 7234 or the backward at 274)", out)
        for bad in ("-0.1", "soon"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as refused:
                self.B.main(["--rtt", bad, "enclave:250:2000"])
            self.assertEqual(refused.exception.code, 2)

    def test_a_link_counts_on_the_wire_unless_its_sender_is_trusted(self):
        """The enclave's end leaves by the backward channel and the external's by the forward one;
        a link counts for its wire rate, or its goodput with :trusted; the rate that enters
        defaults to that channel's preset; a link it cannot read is refused."""
        B = self.B
        row = B.assess(B.parse_link("enclave:500:2000"))
        self.assertEqual((row.leaves, row.wire, row.goodput, row.counts), (B.BACKWARD, 128000, 51250, 128000))
        self.assertEqual(B.assess(B.parse_link("enclave:500:2000:trusted")).counts, 51250)
        row = B.assess(B.parse_link("external:220:500"))
        self.assertEqual((row.leaves, row.counts), (B.FORWARD, 225280))
        self.assertEqual(B.assess(B.parse_link("external:220:500:trusted")).counts, 145950)
        self.assertEqual(B.parse_link("enclave:500"), B.Link("enclave", 500, 2000, False))
        self.assertEqual(B.parse_link("external:220:trusted"), B.Link("external", 220, 500, True))
        self.assertEqual(B.assess(B.parse_link("enclave:250")).rates, B.check_rates(2000, 250))
        self.assertEqual(B.assess(B.parse_link("external:220")).rates, B.check_rates(220, 500))
        for bad in ("gateway:500", "enclave", "enclave:0", "enclave:fast", "enclave:500:2000:1:trusted",
                    "external:220:500:untrusted", "enclave:-5", ""):
            with self.assertRaises(ValueError, msg=bad):
                B.parse_link(bad)

    def test_the_sum_the_budget_and_the_exit_status(self):
        """Bounds add: three links give their sum and the time the weights take at it.  The exit
        status is 1 when the sum is over the budget or a link is below its floor, 2 for a link
        it cannot read, 0 otherwise; with no link named it prints the reference rows and no sum."""
        status, out = self.run_tool("enclave:500:2000", "enclave:250:2000", "external:220:500")
        self.assertEqual(status, 0)
        self.assertIn("417.3 kB/s", out)                         # 128.0 + 64.0 + 225.3
        self.assertIn("the weights take 28 days", out)
        self.assertNotIn("budget:", out)
        status, out = self.run_tool("--hold-days", "365", "enclave:250:2000", "enclave:250:2000:trusted")
        self.assertEqual(status, 1)                              # 89.6 kB/s against 31.7
        self.assertIn("31.7 kB/s", out)
        self.assertIn("OVER THE BUDGET", out)
        status, out = self.run_tool("--hold-days", "365", "enclave:130:220:trusted", "enclave:130:220:trusted")
        self.assertEqual(status, 0)                              # 26.7 kB/s against 31.7: room for two
        self.assertIn("within the budget", out)
        status, out = self.run_tool("--hold-days", "365", "enclave:130:220")
        self.assertEqual(status, 1)                              # 33.3 kB/s on the wire: no room for one
        self.assertIn("OVER THE BUDGET", out)
        status, out = self.run_tool("--weights-gb", "100", "--hold-days", "365", "enclave:130:220:trusted")
        self.assertEqual(status, 1)                              # a tenth of the weights: a tenth of the budget
        status, out = self.run_tool("enclave:150:2000")
        self.assertEqual(status, 1)
        self.assertIn("BELOW THE FLOOR of 219", out)
        status, out = self.run_tool()
        self.assertEqual(status, 0)
        self.assertNotIn("the sum", out)
        self.assertEqual(sum(text in out for _, text in self.B.REFERENCE), len(self.B.REFERENCE))
        import io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as refused:
            self.B.main(["gateway:500"])
        self.assertEqual(refused.exception.code, 2)


# ===========================================================================
# tools/demo_bundle.py and tools/demo_publish.py: they delete only what they wrote
# ===========================================================================
class TestDemoTools(SeededTest):
    """The two tools that replace folders delete and overwrite only what they wrote, and refuse the home
    directory, the repository, any folder above either, and any folder holding something else.  They
    run on a copy of the tools and demos inside a temporary directory, with HOME pointed at a temporary
    home around it: never on a real folder."""

    def setUp(self):
        super().setUp()
        src = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(L.__file__)), os.pardir))
        tools = [os.path.join(src, "tools", n) for n in ("demo_bundle.py", "demo_publish.py", "demo_check.py")]
        if not all(os.path.isfile(t) for t in tools) or not os.path.isfile(os.path.join(src, "demos", "index.html")):
            self.skipTest("tools/demo_*.py or demos/ not found")
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.top = os.path.realpath(d.name)
        self.home = os.path.join(self.top, "home")
        self.repo = os.path.join(self.home, "src", "cds_link")
        os.makedirs(os.path.join(self.repo, "tools"))
        for t in tools:
            shutil.copy(t, os.path.join(self.repo, "tools"))
        for name in ("edge", "guard", "shared"):
            shutil.copytree(os.path.join(src, "demos", name), os.path.join(self.repo, "demos", name))
        for name in ("index.html", "pacifai-tabs.json"):
            shutil.copy(os.path.join(src, "demos", name), os.path.join(self.repo, "demos", name))
        self.env = dict(os.environ, HOME=self.home)

    def run_tool(self, name, *args):
        """(exit status, output) of tools/<name>.py run from the copy, with the temporary home."""
        run = subprocess.run([sys.executable, "-I", "-B", os.path.join(self.repo, "tools", name + ".py"), *args],
                             env=self.env, cwd=self.top, capture_output=True, text=True, timeout=300)
        return run.returncode, run.stdout + run.stderr

    def snapshot(self, top):
        """Every file under `top` with its content, and every folder and link."""
        tree = {}
        for folder, dirs, files in os.walk(top):
            for name in dirs + files:
                path = os.path.join(folder, name)
                if os.path.islink(path) or os.path.isdir(path):
                    tree[path] = os.readlink(path) if os.path.islink(path) else "/"
                else:
                    with open(path, "rb") as f:
                        tree[path] = f.read()
        return tree

    @staticmethod
    def write(path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def test_refused_folders_are_left_as_they_are(self):
        """Exit status 2, and nothing anywhere changes, for --out or --into the home directory or a
        folder above it, the repository or a folder above it, a folder in the repository holding its
        sources (demos/, demos/shared/, demos/edge/, tools/), someone's folder of other files, and
        a link to the home directory."""
        foreign = os.path.join(self.home, "site")
        self.write(os.path.join(foreign, "notes.txt"), "mine")
        self.write(os.path.join(foreign, "edge", "keep.txt"), "mine too")
        os.symlink(self.home, os.path.join(self.top, "to-home"))
        before = self.snapshot(self.top)
        for path in (self.home, self.top, self.repo, os.path.dirname(self.repo), os.path.join(self.repo, "demos"),
                     os.path.join(self.repo, "demos", "shared"), os.path.join(self.repo, "demos", "edge"),
                     os.path.join(self.repo, "tools"), foreign, os.path.join(self.top, "to-home")):
            for tool, option in (("demo_bundle", "--out"), ("demo_publish", "--into")):
                status, out = self.run_tool(tool, option, path)
                self.assertEqual(status, 2, f"{tool} {option} {path}: {out}")
                self.assertIn("refusing", out)
        self.assertEqual(self.snapshot(self.top), before)

    def test_bundle_replaces_only_what_it_wrote(self):
        """A run into a new folder (the default, demos/dist) lists what it writes in OUT/.demo_bundle,
        and the next run replaces those entries and nothing else: a file put beside them stays; an
        entry in the way that the list does not name is refused (exit 1) and kept.  A folder written
        before the list existed is recognised by the site.js header in all it holds, and refused if
        it holds anything else."""
        dist = os.path.join(self.repo, "demos", "dist")
        self.assertEqual(self.run_tool("demo_bundle")[0], 0)
        listed = lambda: sorted(n for n in open(os.path.join(dist, ".demo_bundle")).read().splitlines()
                                if n and not n.startswith("#"))
        self.assertEqual(listed(), ["cds_link-edge-demo.html", "cds_link-guard-demo.html", "edge", "guard", "index.html"])
        self.assertEqual(sorted(os.listdir(dist)), sorted(listed() + [".demo_bundle"]))
        self.write(os.path.join(dist, "README.txt"), "not the tool's")
        self.assertEqual(self.run_tool("demo_bundle")[0], 0)
        self.assertEqual(open(os.path.join(dist, "README.txt")).read(), "not the tool's")
        shutil.rmtree(os.path.join(dist, "guard"))
        self.write(os.path.join(dist, ".demo_bundle"), "".join(n + "\n" for n in listed() if n != "guard"))
        self.write(os.path.join(dist, "guard", "precious.txt"), "someone's")
        status, out = self.run_tool("demo_bundle")
        self.assertEqual(status, 1, out)
        self.assertIn("guard: folder REFUSED", out)
        self.assertEqual(os.listdir(os.path.join(dist, "guard")), ["precious.txt"])
        legacy = os.path.join(self.home, "legacy")
        self.assertEqual(self.run_tool("demo_bundle", "--out", legacy)[0], 0)
        os.remove(os.path.join(legacy, ".demo_bundle"))
        self.assertEqual(self.run_tool("demo_bundle", "--out", legacy)[0], 0)
        os.remove(os.path.join(legacy, ".demo_bundle"))
        self.write(os.path.join(legacy, "other.html"), "<p>someone's page</p>")
        before = self.snapshot(legacy)
        self.assertEqual(self.run_tool("demo_bundle", "--out", legacy)[0], 2)
        self.assertEqual(self.snapshot(legacy), before)

    def test_publish_replaces_only_its_own_folder(self):
        """demo_publish.py fills a new or an empty folder, marks its index.html, and replaces the folder
        on the next run; once something else is put in it, the folder is refused and left as it is.
        A folder written before the mark existed is recognised by the site.js header inlined in its
        landing page."""
        into = os.path.join(self.home, "site-checkout", "public", "demos")
        mark = "<!-- written by tools/demo_publish.py, which replaces this folder when it runs again -->"
        self.assertEqual(self.run_tool("demo_publish", "--into", into)[0], 0)
        self.assertEqual(sorted(os.listdir(into)), ["edge", "guard", "index.html"])
        self.assertIn(mark, open(os.path.join(into, "index.html")).read())
        self.assertEqual(self.run_tool("demo_publish", "--into", into)[0], 0)
        self.write(os.path.join(into, "extra.txt"), "someone's")
        before = self.snapshot(into)
        status, out = self.run_tool("demo_publish", "--into", into)
        self.assertEqual(status, 2, out)
        self.assertIn("extra.txt", out)
        self.assertEqual(self.snapshot(into), before)
        os.remove(os.path.join(into, "extra.txt"))
        page = os.path.join(into, "index.html")
        self.write(page, open(page).read().replace(mark + "\n", ""))
        self.assertEqual(self.run_tool("demo_publish", "--into", into)[0], 0)
        empty = os.path.join(self.home, "empty")
        os.makedirs(empty)
        self.assertEqual(self.run_tool("demo_publish", "--into", empty)[0], 0)


# ===========================================================================
# Runner
# ===========================================================================
def build_suite(pattern=None):
    """The full suite, optionally narrowed to tests whose id contains `pattern`."""
    suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])
    if not pattern:
        return suite

    def filt(s):
        out = unittest.TestSuite()
        for t in s:
            if isinstance(t, unittest.TestSuite):
                out.addTests(filt(t))
            elif pattern in t.id():
                out.addTest(t)
        return out
    return filt(suite)


def run_one_seed(seed, pattern=None, verbose=False, stream=None):
    """Run the suite once under `seed`; return the unittest result."""
    global SEED
    SEED = seed
    runner = unittest.TextTestRunner(stream=stream, verbosity=2 if verbose else 1)
    return runner.run(build_suite(pattern))


def _seed_worker(job):
    """Run the suite for one seed in a worker process; return a picklable summary."""
    import io
    seed, pattern = job
    result = run_one_seed(seed, pattern, verbose=False, stream=io.StringIO())
    bad = [t.id().split(".", 1)[1] for t, _ in result.failures + result.errors]   # drop the module prefix
    return seed, result.testsRun, len(result.failures), len(result.errors), len(result.skipped), bad


def run_many_seeds(last_seed, pattern=None, jobs=1):
    """Run the suite for every seed in 0..last_seed and report which seeds failed.

    jobs > 1 runs seeds in that many worker processes (0 = one per CPU core).  Each worker is a
    separate process with its own interpreter, so seeds cannot interfere with each other, and
    each test's random stream depends only on (seed, test name), so a seed gives the same draws
    in parallel as in sequence.  Every timing test runs on a virtual clock, so CPU contention
    from parallel workers cannot change any outcome.  Results print in seed order."""
    jobs = jobs or os.cpu_count() or 1
    failures = {}                       # seed -> [test id, ...]
    total_tests = 0
    print(f"secure_link unit tests — seeds 0..{last_seed}" + (f", {jobs} parallel workers" if jobs > 1 else ""))
    work = [(seed, pattern) for seed in range(last_seed + 1)]
    if jobs > 1:
        from concurrent.futures import ProcessPoolExecutor
        pool = ProcessPoolExecutor(max_workers=jobs)
        results = pool.map(_seed_worker, work, chunksize=max(1, len(work) // (jobs * 8)))
    else:
        pool, results = None, map(_seed_worker, work)
    try:
        for seed, n, n_fail, n_err, n_skip, bad in results:
            total_tests += n
            print(f"  seed {seed:>5d}: {'OK ' if not bad else 'FAIL'}  {n} tests, "
                  f"{n_fail} failures, {n_err} errors, {n_skip} skipped", flush=True)
            if bad:
                failures[seed] = bad
    finally:
        if pool is not None:
            pool.shutdown()
    print()
    if not failures:
        print(f"ALL PASSED: {last_seed + 1} seeds, {total_tests} test runs, no failures.")
        return True
    print(f"FAILED on {len(failures)} of {last_seed + 1} seeds:")
    for seed, tests in failures.items():
        for t in tests:
            short = t.split(".")[-1].split(" (")[0]          # drop any subTest suffix
            print(f"  seed {seed}: {t}")
            print(f"      reproduce: python3 unit_tests.py --seed {seed} -k {short} -v")
    return False


def main():
    parser = argparse.ArgumentParser(description="Unit tests for secure_link.py")
    parser.add_argument("--seed", type=int, default=SEED, help="random seed (default: SEED env var or 1234)")
    parser.add_argument("--seeds", type=int, metavar="NN", default=None,
                        help="run the whole suite once per seed for seeds 0..NN and report any failures")
    parser.add_argument("-j", "--jobs", type=int, default=1, metavar="N",
                        help="with --seeds: run seeds in N worker processes (0 = one per CPU core; default 1)")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-k", "--pattern", default=None, help="only run tests whose id contains this text")
    args = parser.parse_args()
    if args.seeds is not None:
        if args.seeds < 0:
            parser.error("--seeds must be 0 or greater")
        if args.jobs < 0:
            parser.error("--jobs must be 0 or greater")
        sys.exit(0 if run_many_seeds(args.seeds, args.pattern, args.jobs) else 1)
    print(f"secure_link unit tests — seed {args.seed}  (reproduce with: python3 unit_tests.py --seed {args.seed})")
    result = run_one_seed(args.seed, args.pattern, args.verbose)
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
