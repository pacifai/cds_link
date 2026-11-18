#!/usr/bin/env python3
"""
Unit tests for secure_link.py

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
  * generation mask ............ against a ChaCha20 known answer computed directly
                                 with cryptography, plus a fixed hex vector shared
                                 with the C port
  * ChaCha20-Poly1305 .......... against the RFC 8439 test vector
  * ML-KEM-768 ................. against FIPS 203 sizes and cross-implementation
                                 agreement (pqcrypto vs kyber-py) when both exist

Each test class covers one component; each test method states, in its docstring,
exactly what property is being checked.
"""

import argparse
import hashlib
import hmac
import os
import random
import sys
import time
import unittest

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import secure_link as L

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


class TestMLKEM(SeededTest):

    def setUp(self):
        super().setUp()
        try:
            self.kem = L.kem()
        except Exception as e:
            self.skipTest(f"no ML-KEM backend available: {e}")

    def test_fips203_sizes(self):
        """ML-KEM-768 sizes per FIPS 203: public key 1184, ciphertext 1088, secret 32."""
        pk, sk = self.kem.keygen()
        ct, ss = self.kem.encaps(pk)
        self.assertEqual((len(pk), len(ct), len(ss)), (1184, 1088, 32))
        self.assertEqual((L._KEM.PK, L._KEM.CT, L._KEM.SS), (1184, 1088, 32))

    def test_round_trip_and_implicit_rejection(self):
        """decaps(sk, ct) returns the encapsulated secret; a corrupted ciphertext
        yields a DIFFERENT secret (FIPS 203 implicit rejection), never an error."""
        for _ in range(5):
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
        """derive_root(psk, sid, ss) == HKDF(ikm = psk||ss, salt = sid, info = label, 32)."""
        for _ in range(10):
            psk, sid, ss = self.rand_bytes(32), self.rand_bytes(16), self.rand_bytes(32)
            self.assertEqual(L.derive_root(psk, sid, ss),
                             ref_hkdf_sha256(psk + ss, sid, b"udp-link/v6 session root", 32))

    def test_packet_key_is_hkdf_of_root_and_generation_secret(self):
        """packet_key(root, S) == HKDF(ikm = root, salt = S, info = label, 32)."""
        for _ in range(10):
            root, S = self.rand_bytes(32), self.rand_bytes(32)
            self.assertEqual(L.packet_key(root, S), ref_hkdf_sha256(root, S, b"udp-link/v6 packet key", 32))

    def test_different_inputs_give_different_keys(self):
        """Changing any input (psk, session id, static secret, generation secret) changes the key."""
        psk, sid, ss, S = (self.rand_bytes(32) for _ in range(4))
        base = L.packet_key(L.derive_root(psk, sid[:16], ss), S)
        self.assertNotEqual(base, L.packet_key(L.derive_root(self.rand_bytes(32), sid[:16], ss), S))
        self.assertNotEqual(base, L.packet_key(L.derive_root(psk, self.rand_bytes(16), ss), S))
        self.assertNotEqual(base, L.packet_key(L.derive_root(psk, sid[:16], self.rand_bytes(32)), S))
        self.assertNotEqual(base, L.packet_key(L.derive_root(psk, sid[:16], ss), self.rand_bytes(32)))

    def test_generation_mask_is_an_involution_and_varies_per_packet(self):
        """unmask(mask(g)) == g; the mask differs across counters and across roots."""
        root = self.rand_bytes(32)
        mk = L._mask_key(root)
        for _ in range(50):
            counter, g = self.rng.getrandbits(40), self.rng.getrandbits(32)
            self.assertEqual(L._unmask_gen(mk, counter, L._mask_gen(mk, counter, g)), g)
        masks = {L._gen_mask(mk, c) for c in range(500)}
        self.assertGreater(len(masks), 490, "masks must look distinct across counters")
        self.assertNotEqual(L._gen_mask(mk, 7), L._gen_mask(L._mask_key(self.rand_bytes(32)), 7))

    def test_generation_mask_is_chacha20_known_answer(self):
        """_mask_key(root) == HKDF(ikm = root, salt = zeros, info = label, 32), and _gen_mask(mk, c) is
        the first 4 keystream bytes of ChaCha20(mk, block counter 0, nonce = _nonce(c)).  The fixed
        vector at the end is the one the C port's test_kdf embeds."""
        root = self.rand_bytes(32)
        mk = L._mask_key(root)
        self.assertEqual(mk, ref_hkdf_sha256(root, b"\x00" * 32, b"udp-link/v8 mask key", 32))
        for counter in (0, 1, 12345, 2 ** 40):
            enc = Cipher(algorithms.ChaCha20(mk, b"\x00" * 4 + L._nonce(counter)), mode=None).encryptor()
            self.assertEqual(L._gen_mask(mk, counter), enc.update(b"\x00" * 4))
        root = bytes(range(32))
        mk = L._mask_key(root)
        self.assertEqual(mk.hex(), "f97ff6b616d72d832a560737b2f3c2a7f0078ec8b13ab3f9770378a7f4efc79a")
        self.assertEqual(L._gen_mask(mk, 0).hex(), "471ac67b")
        self.assertEqual(L._gen_mask(mk, 1).hex(), "d338a28f")
        self.assertEqual(L._gen_mask(mk, 0x0102030405060708).hex(), "627226f2")
        self.assertEqual(L._gen_mask(mk, 2 ** 40).hex(), "ba38ad39")
        self.assertEqual(L._mask_gen(mk, 0x0102030405060708, 0xAABBCCDD), 0xC8C9EA2F)


class TestWireFormat(SeededTest):

    def test_header_layout_and_size(self):
        """Header = version(1) || reserved(3) || session id(16) || counter(8) || generation(4) = 32 bytes, big-endian."""
        self.assertEqual(L.HDR.size, 32)
        self.assertEqual(L.VERSION, 8)
        packed = L.HDR.pack(L.VERSION, b"S" * 16, 0x0102030405060708, 0xAABBCCDD)
        self.assertEqual(packed[0], L.VERSION)
        self.assertEqual(packed[1:4], b"\x00\x00\x00")
        self.assertEqual(packed[4:20], b"S" * 16)
        self.assertEqual(packed[20:28], bytes.fromhex("0102030405060708"))
        self.assertEqual(packed[28:32], bytes.fromhex("aabbccdd"))

    def test_nonce_is_12_bytes_from_the_counter(self):
        """Nonce = 4 zero bytes || 8-byte big-endian counter; distinct counters give distinct nonces."""
        n = L._nonce(0x0102030405060708)
        self.assertEqual(n, b"\x00\x00\x00\x00" + bytes.fromhex("0102030405060708"))
        self.assertEqual(len({L._nonce(c) for c in range(1000)}), 1000)

    def test_symbol_pack_and_parse_round_trip(self):
        """make_symbol pads to the payload size; parse_symbol recovers type and body exactly."""
        for _ in range(30):
            payload = self.rng.randint(64, 1500)
            typ = self.rng.choice([L.T_APP, L.T_KEY, L.T_DUMMY])
            body = self.rand_bytes(self.rng.randint(0, payload - 3))
            sym = L.make_symbol(body, typ, payload)
            self.assertEqual(len(sym), payload)
            self.assertEqual(L.parse_symbol(sym), (typ, body))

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


# ===========================================================================
# 5. Configuration
# ===========================================================================
class TestProtocolConfig(SeededTest):

    def test_payload_arithmetic(self):
        """payload = packet_size - 32 (header) - 16 (tag); app bytes = payload - 3; fragments = payload - 10."""
        for _ in range(20):
            size = self.rng.randint(80, 1500)
            cfg = L.ProtocolConfig(packet_size=size)
            self.assertEqual(cfg.payload, size - 48)
            self.assertEqual(cfg.app_per_symbol, size - 51)
            self.assertEqual(cfg.frag_per_symbol, size - 58)
            self.assertEqual(cfg.m, cfg.k + cfg.r)

    def test_validate_rejects_bad_settings(self):
        """k+r > 256, a packet too small to hold a key fragment, or a zero era all raise."""
        with self.assertRaises(ValueError):
            L.ProtocolConfig(k=200, r=57).validate()
        with self.assertRaises(ValueError):
            L.ProtocolConfig(packet_size=60).validate()
        with self.assertRaises(ValueError):
            L.ProtocolConfig(era_blocks=0).validate()
        with self.assertRaises(ValueError):
            L.ProtocolConfig(keep_generations=1).validate()
        L.ProtocolConfig().validate()

    def test_presets_and_overrides(self):
        """Forward is 1024 B at 2000/s, backward is 256 B at 500/s; keyword overrides apply."""
        f, b = L.forward_config(), L.backward_config()
        self.assertEqual((f.packet_size, round(1 / f.interval)), (1024, 2000))
        self.assertEqual((b.packet_size, round(1 / b.interval)), (256, 500))
        self.assertEqual(L.forward_config(r=9, interval=0.001).r, 9)
        self.assertIn("Mbit/s", f.describe("x"))


# ===========================================================================
# 6. Key exchanges
# ===========================================================================
def paired_exchanges(cls):
    """Two exchange objects provisioned with each other's identity public key."""
    e_sk, e_pk = cls.generate_identity()
    x_sk, x_pk = cls.generate_identity()
    return cls("enclave", e_sk, x_pk), cls("external", x_sk, e_pk)


def run_generation(A, B, gen):
    """Drive one generation of the exchange between A and B, including responses."""
    adv_a, adv_b = A.advert(gen), B.advert(gen)
    resp_a, resp_b = A.on_peer_advert(gen, adv_b), B.on_peer_advert(gen, adv_a)
    if resp_a is not None:
        B.on_peer_resp(gen, resp_a)
    if resp_b is not None:
        A.on_peer_resp(gen, resp_b)


class TestClassicalExchange(SeededTest):
    CLS = L.ClassicalExchange

    def test_identity_and_advert_sizes(self):
        """Classical identity keys and adverts are raw 32-byte X25519 keys; no response is needed."""
        sk, pk = self.CLS.generate_identity()
        self.assertEqual((len(sk), len(pk)), (32, 32))
        A, B = paired_exchanges(self.CLS)
        self.assertEqual(len(A.advert(0)), 32)
        self.assertIsNone(A.on_peer_advert(0, B.advert(0)))
        self.assertFalse(self.CLS.needs_resp)

    def test_static_secret_agrees_and_is_x25519(self):
        """Both sides derive the same static secret, equal to X25519 of the identity keys."""
        e_sk, e_pk = self.CLS.generate_identity()
        x_sk, x_pk = self.CLS.generate_identity()
        A, B = self.CLS("enclave", e_sk, x_pk), self.CLS("external", x_sk, e_pk)
        self.assertEqual(A.static_ss, B.static_ss)
        self.assertEqual(A.static_ss, L.x25519(e_sk, x_pk))

    def test_generation_secrets_agree_and_differ_across_generations(self):
        """For each generation both peers compute the same secret; secrets differ by generation."""
        A, B = paired_exchanges(self.CLS)
        secrets = []
        for g in range(6):
            self.assertFalse(A.established(g))
            run_generation(A, B, g)
            self.assertTrue(A.established(g) and B.established(g))
            self.assertEqual(A.secret(g), B.secret(g))
            secrets.append(A.secret(g))
        self.assertEqual(len(set(secrets)), 6)

    def test_prune_erases_old_generations(self):
        """After prune(floor), generations below floor are gone and cannot be re-derived."""
        A, B = paired_exchanges(self.CLS)
        for g in range(5):
            run_generation(A, B, g)
        A.prune(3)
        for g in (0, 1, 2):
            self.assertFalse(A.established(g))
            self.assertNotIn(g, A.own)
        for g in (3, 4):
            self.assertTrue(A.established(g))

    def test_reset_peer_keeps_own_keys_but_forgets_the_peer(self):
        """reset_peer() models a peer restart: our keys survive, theirs are forgotten."""
        A, B = paired_exchanges(self.CLS)
        run_generation(A, B, 0)
        A.reset_peer()
        self.assertIn(0, A.own)
        self.assertFalse(A.established(0))

    def test_beacon_secret_is_none_for_classical(self):
        """Classical mode has no static lattice secret, so key frames use the root key."""
        A, _ = paired_exchanges(self.CLS)
        self.assertIsNone(A.beacon_secret())

    def test_malformed_advert_is_ignored(self):
        """An advert of the wrong length does not establish anything."""
        A, _ = paired_exchanges(self.CLS)
        A.advert(0)
        A.on_peer_advert(0, self.rand_bytes(31))
        self.assertFalse(A.established(0))


class TestPQHybridExchange(SeededTest):
    CLS = L.PQHybridExchange

    def setUp(self):
        super().setUp()
        try:
            L.kem()
        except Exception as e:
            self.skipTest(f"no ML-KEM backend: {e}")

    def test_identity_and_advert_sizes(self):
        """Hybrid identity = X25519 (32) + ML-KEM-768 (public 1184 / secret 2400); advert = 32 + 1184."""
        sk, pk = self.CLS.generate_identity()
        self.assertEqual(len(pk), 32 + 1184)
        self.assertEqual(len(sk), 32 + 2400)
        A, B = paired_exchanges(self.CLS)
        self.assertEqual(len(A.advert(0)), 32 + 1184)
        self.assertTrue(self.CLS.needs_resp)

    def test_response_sizes_with_and_without_static_ciphertext(self):
        """The first response carries two ciphertexts (1 + 8 + 1088 + 1088: flag, fingerprint,
        ciphertexts); once the peer is known to hold the static secret, responses carry one
        (1 + 8 + 1088)."""
        A, B = paired_exchanges(self.CLS)
        first = B.on_peer_advert(0, A.advert(0), peer_has_statics=False)
        later = B.on_peer_advert(1, A.advert(1), peer_has_statics=True)
        self.assertEqual(len(first), 1 + 8 + 2 * 1088)
        self.assertEqual(first[0], 1)
        self.assertEqual(len(later), 1 + 8 + 1088)
        self.assertEqual(later[0], 0)

    def test_response_to_another_advert_is_ignored(self):
        """A response written for a previous instance of this peer (same identity, new keys: a
        restart) must be ignored entirely -- not its ciphertext, not its static ciphertext -- and
        the real response accepted afterwards.  (Regression: the first response for a generation
        was kept, so a stale one in flight across a restart broke the keys.)"""
        e_sk, e_pk = self.CLS.generate_identity()
        x_sk, x_pk = self.CLS.generate_identity()
        A_old = self.CLS("enclave", e_sk, x_pk)        # the enclave before its restart ...
        A_new = self.CLS("enclave", e_sk, x_pk)        # ... and after: same identity, fresh keys
        B = self.CLS("external", x_sk, e_pk)
        gen = self.rng.randint(0, 50)
        stale = B.on_peer_advert(gen, A_old.advert(gen), peer_has_statics=False)   # B answers the OLD instance
        A_new.advert(gen)                                                          # the new instance's own keys
        B.reset_peer()                                                             # B notices the new peer session
        self.assertIs(A_new.on_peer_resp(gen, stale), False)
        self.assertNotIn(gen, A_new.kss_peer)
        self.assertIsNone(A_new.sss_peer)
        self.assertEqual(A_new.stale_resps, 1)
        real = B.on_peer_advert(gen, A_new.advert(gen), peer_has_statics=False)
        resp_a = A_new.on_peer_advert(gen, B.advert(gen))
        self.assertIs(A_new.on_peer_resp(gen, real), True)
        B.on_peer_resp(gen, resp_a)
        self.assertTrue(A_new.established(gen) and B.established(gen))
        self.assertEqual(A_new.secret(gen), B.secret(gen))

    def test_response_mixed_from_two_responses_is_ignored(self):
        """Fragments of a stale response can mix with fragments of the real one during reassembly.
        The fingerprint covers the whole response, so a mixed object is rejected too."""
        A, B = paired_exchanges(self.CLS)
        gen = self.rng.randint(0, 50)
        real = B.on_peer_advert(gen, A.advert(gen), peer_has_statics=False)
        B.reset_peer()
        other = B.on_peer_advert(gen, A.advert(gen), peer_has_statics=False)        # a second, different answer
        self.assertNotEqual(real, other)
        cut = self.rng.randrange(9 + 1, len(real) - 1)                               # keep real's fingerprint
        mixed = real[:cut] + other[cut:]
        self.assertIs(A.on_peer_resp(gen, mixed), False)
        self.assertNotIn(gen, A.kss_peer)
        self.assertIs(A.on_peer_resp(gen, other), True)

    def test_establishment_requires_both_responses_and_static_secrets(self):
        """A generation is established only after each side has the other's advert AND
        response, and the static identity secrets have been exchanged once."""
        A, B = paired_exchanges(self.CLS)
        adv_a, adv_b = A.advert(0), B.advert(0)
        resp_b = B.on_peer_advert(0, adv_a)
        self.assertFalse(B.established(0))          # B still lacks A's response
        resp_a = A.on_peer_advert(0, adv_b)
        A.on_peer_resp(0, resp_b)
        B.on_peer_resp(0, resp_a)
        self.assertTrue(A.established(0) and B.established(0))
        self.assertEqual(A.secret(0), B.secret(0))

    def test_secret_mixes_lattice_material(self):
        """The generation secret is not just the X25519 part: dropping the lattice
        contribution (as a quantum adversary would) does not reproduce it."""
        A, B = paired_exchanges(self.CLS)
        run_generation(A, B, 0)
        dh_only = L.x25519(A.own[0][0], B.own[0][1])
        self.assertNotEqual(A.secret(0), dh_only)
        self.assertNotEqual(A.secret(0), hashlib.sha256(dh_only).digest())

    def test_beacon_secret_appears_only_after_static_exchange_and_agrees(self):
        """beacon_secret() is None until both static ciphertexts have been processed,
        then identical on both peers and stable across generations."""
        A, B = paired_exchanges(self.CLS)
        self.assertIsNone(A.beacon_secret())
        run_generation(A, B, 0)
        self.assertIsNotNone(A.beacon_secret())
        self.assertEqual(A.beacon_secret(), B.beacon_secret())
        before = A.beacon_secret()
        run_generation(A, B, 1)
        self.assertEqual(A.beacon_secret(), before)

    def test_responses_are_idempotent(self):
        """Re-sending the same advert yields the identical response (so repeats are safe)."""
        A, B = paired_exchanges(self.CLS)
        adv = A.advert(0)
        self.assertEqual(B.on_peer_advert(0, adv), B.on_peer_advert(0, adv))

    def test_prune_and_reset(self):
        """prune() erases old generations; reset_peer() clears peer and static state."""
        A, B = paired_exchanges(self.CLS)
        for g in range(4):
            run_generation(A, B, g)
        A.prune(2)
        self.assertFalse(A.established(1))
        self.assertTrue(A.established(3))
        A.reset_peer()
        self.assertFalse(A.established(3))
        self.assertIsNone(A.beacon_secret())


# ===========================================================================
# 7. Peer: packet building, receiving, delivery, alarms
# ===========================================================================
def offline_link(mode, seed, **fwd_overrides):
    """Two peers wired over loopback, driven WITHOUT threads by calling
    _next_packet() / process() directly.  The plausibility filter and the
    wall-clock loss timeout are both disabled, because offline runs produce
    packets faster than real time (tests that target those features set their
    own values)."""
    fwd_kw = dict(era_blocks=8, key_switch_blocks=4, key_repeat_blocks=3, future_margin_s=1e9, loss_timeout_blocks=1e9)
    fwd_kw.update(fwd_overrides)
    fwd = L.forward_config(**fwd_kw)
    bwd = L.backward_config(packet_size=512, era_blocks=6, key_switch_blocks=3, key_repeat_blocks=3,
                            future_margin_s=1e9, loss_timeout_blocks=1e9)
    got_e, got_x = bytearray(), bytearray()
    enclave, external, psk = L.make_link(mode, fwd, bwd, on_enclave_data=got_e.extend, on_external_data=got_x.extend)
    return enclave, external, got_e, got_x, psk


class VirtualClock:
    """Replaces the module's clock for the duration of a test, so timing behaviour is exact and
    independent of how fast (or how loaded) the machine is.  Time moves only when the test says:
    pump(..., clock=c) advances it by one forward-packet interval per forward packet, i.e. at the
    sender's schedule, and c.sleep(dt) models a pause.  Usage:  with VirtualClock() as c: ..."""

    def __init__(self, start=1000.0):
        self.now = start

    def perf_counter(self):
        return self.now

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


def pump(enclave, external, ticks, fwd_per_tick=4, bwd_per_tick=1, fwd_hook=None, clock=None):
    """Exchange packets both ways; fwd_hook may drop (None) or alter forward packets.  With a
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
            external.process(enclave._next_packet())


def true_generation(sender, packet):
    v, sid, counter, wire_gen = L.HDR.unpack(packet[:L.HDR.size])
    return L._unmask_gen(sender.mask_key, counter, wire_gen)


class TestPeerSending(SeededTest):

    def test_rejects_unknown_role(self):
        with self.assertRaises(ValueError):
            sk, pk = L.ClassicalExchange.generate_identity()
            L.Peer("attacker", b"k" * 32, L.forward_config(), L.backward_config(), lambda b: None, sk, pk)

    def test_packets_are_fixed_size_with_sequential_counters(self):
        """Every packet is exactly packet_size bytes; counters run 0, 1, 2, ...; the
        session id is constant; the version byte is the module's VERSION."""
        enclave, external, *_ = offline_link("classical", SEED)
        for i in range(60):
            p = external._next_packet()
            self.assertEqual(len(p), external.scfg.packet_size)
            v, sid, counter, _ = L.HDR.unpack(p[:L.HDR.size])
            self.assertEqual((v, sid, counter), (L.VERSION, external.session_id, i))

    def test_take_consumes_fed_bytes_in_order(self):
        """_take(n) returns the next n fed bytes, spanning chunk boundaries, then empties."""
        enclave, external, *_ = offline_link("classical", SEED)
        chunks = [self.rand_bytes(self.rng.randint(1, 300)) for _ in range(6)]
        for c in chunks:
            external.feed(c)
        joined = b"".join(chunks)
        out, n = b"", 0
        while True:
            piece = external._take(self.rng.randint(1, 200))
            if not piece:
                break
            out += piece
        self.assertEqual(out, joined)

    def test_idle_sender_emits_decoys_that_carry_no_data(self):
        """With nothing fed, source symbols are dummies (type T_DUMMY) with empty bodies."""
        enclave, external, *_ = offline_link("classical", SEED)
        block = [external._next_packet() for _ in range(external.scfg.m)]
        # decrypt with the bootstrap key (no generation yet) to inspect the symbols
        key = L.packet_key(external.session_root, L.ZERO32)
        n_key, n_dummy = 0, 0
        for p in block[:external.scfg.k]:
            v, sid, c, wg = L.HDR.unpack(p[:L.HDR.size])
            used = L._unmask_gen(external.mask_key, c, wg)
            aad = p[:L.HDR.size] + used.to_bytes(4, "big")
            typ, body = L.parse_symbol(ChaCha20Poly1305(key).decrypt(L._nonce(c), p[L.HDR.size:], aad))
            if typ == L.T_KEY:
                n_key += 1
            else:
                self.assertEqual((typ, body), (L.T_DUMMY, b""))
                n_dummy += 1
        self.assertGreater(n_dummy, 0)
        self.assertGreater(n_key, 0, "the first block must also carry the generation-0 advert")

    def test_fragmentation_and_reassembly_round_trip(self):
        """A key object split by _fragment() is rebuilt exactly by _key_frame()."""
        enclave, external, *_ = offline_link("classical", SEED)
        data = self.rand_bytes(self.rng.randint(1, 20 * external.scfg.frag_per_symbol))
        external._fragment(L.K_RESP, 7, data, block_id=0)
        frames = list(external._frags)
        self.assertEqual(len(frames), -(-len(data) // external.scfg.frag_per_symbol))
        # feed the fragments to the enclave's reassembler in random order and
        # capture the reassembled object via on_peer_resp
        seen = {}
        enclave.kx.on_peer_resp = lambda gen, obj: seen.__setitem__(gen, obj)
        self.rng.shuffle(frames)
        for f in frames:
            enclave._key_frame(f)
        self.assertEqual(seen.get(7), data)
        self.assertEqual(enclave.rx["key_objects"], 1)


class TestPeerReceiving(SeededTest):

    def test_end_to_end_delivery_and_ratchet_both_modes(self):
        """Random data fed each way arrives intact, and both directions advance past bootstrap."""
        for mode in ("classical", "pq"):
            with self.subTest(mode=mode):
                if mode == "pq":
                    try:
                        L.kem()
                    except Exception as e:
                        self.skipTest(f"no ML-KEM backend: {e}")
                enclave, external, got_e, got_x, _ = offline_link(mode, SEED)
                msg_f, msg_b = self.rand_bytes(40_000), self.rand_bytes(6_000)
                external.feed(msg_f); enclave.feed(msg_b)
                pump(enclave, external, 300)
                enclave.flush(); external.flush()
                self.assertEqual(bytes(got_e), msg_f)
                self.assertEqual(bytes(got_x), msg_b)
                self.assertGreaterEqual(enclave.rx["max_used_gen"], 1)
                self.assertGreaterEqual(external.rx["max_used_gen"], 1)
                self.assertEqual(enclave.rx["lost_blocks"], 0)

    def test_random_loss_within_budget_is_repaired(self):
        """Any loss of at most r packets per block is repaired: the blocks carrying the message
        each lose exactly r packets (the worst case the code guarantees), every other block a
        random number from 0 to r, always at random positions; the data still arrives intact
        with no block lost.  (Random loss at a fixed RATE is not a valid test of this guarantee:
        at 10% loss a 22-packet block exceeds r = 6 about 0.44% of the time, and the code is
        then right to report that block lost.)"""
        enclave, external, got_e, _, _ = offline_link("classical", SEED)
        msg = self.rand_bytes(30_000); external.feed(msg)
        m, r, k = external.scfg.m, external.scfg.r, external.scfg.k
        data_blocks = range(0, -(-len(msg) // external.scfg.app_per_symbol) // k + 2)   # message + key frames
        doomed = {}                                   # block -> positions to drop in it
        dropped = [0]
        def hook(p):
            counter = L.HDR.unpack(p[:L.HDR.size])[2]
            block, pos = divmod(counter, m)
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

    def test_random_garbage_and_wrong_size_are_rejected_without_state_change(self):
        """Random packets of the right size are rejected; wrong-size packets are rejected;
        the generation state and accepted count are untouched."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 40)
        before = dict(enclave.rx)
        for _ in range(100):
            enclave.process(self.rand_bytes(external.scfg.packet_size))
            enclave.process(self.rand_bytes(self.rng.randint(1, 2000)))
        self.assertEqual(enclave.rx["accepted"], before["accepted"])
        self.assertEqual(enclave.rx["max_used_gen"], before["max_used_gen"])
        self.assertEqual(enclave.rx["rejected"] + enclave.rx["not_ready"], before["rejected"] + before["not_ready"] + 200)

    def test_corrupted_packet_fails_authentication(self):
        """Flipping any single bit of a genuine packet makes it unacceptable."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 40)
        p = bytearray(external._next_packet())
        p[self.rng.randrange(len(p))] ^= 1 << self.rng.randrange(8)
        acc = enclave.rx["accepted"]
        enclave.process(bytes(p))
        self.assertEqual(enclave.rx["accepted"], acc)

    def test_replayed_packet_is_dropped_before_cryptography(self):
        """A packet from an already-finished block is counted as 'late' and never decrypted."""
        enclave, external, *_ = offline_link("classical", SEED)
        early = [external._next_packet() for _ in range(external.scfg.m)]
        for p in early:
            enclave.process(p)
        pump(enclave, external, 40)                # move well past the first block
        late0, acc0 = enclave.rx["late"], enclave.rx["accepted"]
        for p in early:
            enclave.process(p)
        self.assertEqual(enclave.rx["late"], late0 + len(early))
        self.assertEqual(enclave.rx["accepted"], acc0)

    def test_nonzero_reserved_bytes_are_rejected_before_crypto(self):
        """A packet whose reserved header bytes are not zero is rejected (counted in rx["rejected"])
        and never reaches the AEAD; the same packet with the bytes zero is accepted."""
        enclave, external, *_ = offline_link("classical", SEED)
        p = external._next_packet()
        bad = p[:1] + b"\x01" + p[2:]
        rej, acc = enclave.rx["rejected"], enclave.rx["accepted"]
        enclave.process(bad)
        self.assertEqual((enclave.rx["rejected"], enclave.rx["accepted"]), (rej + 1, acc))
        enclave.process(p)
        self.assertEqual((enclave.rx["rejected"], enclave.rx["accepted"]), (rej + 1, acc + 1))

    def test_far_future_counter_is_rejected_by_the_plausibility_filter(self):
        """Once a session has a timing anchor, a counter far beyond what the sender's rate
        allows is rejected without any cryptography."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 40)
        enclave.rcfg.future_margin_s = 0.25        # re-enable the filter with a normal margin
        v, sid, c, wg = L.HDR.unpack(external._next_packet()[:L.HDR.size])
        spoof = L.HDR.pack(L.VERSION, sid, c + 10_000_000, wg) + self.rand_bytes(external.scfg.packet_size - L.HDR.size)
        n = enclave.rx["rejected_future"]
        enclave.process(spoof)
        self.assertEqual(enclave.rx["rejected_future"], n + 1)

    def test_generation_field_on_the_wire_is_masked(self):
        """The cleartext generation field must not reveal the generation: it differs from
        the true value, and unmasking with the session root recovers the true value."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 120)
        seen_true, seen_wire = set(), set()
        for _ in range(100):
            p = external._next_packet()
            v, sid, c, wire = L.HDR.unpack(p[:L.HDR.size])
            seen_wire.add(wire)
            seen_true.add(true_generation(external, p))
            enclave.process(p)
        self.assertGreater(len(seen_wire), 90, "wire values look random")
        self.assertTrue(seen_true <= set(range(0, 50)) | {L.GEN_NONE, L.GEN_BEACON})

    def test_peer_restart_is_recovered(self):
        """A new External session (same identity) is accepted, re-bootstrapped, and data flows."""
        enclave, external, got_e, _, psk = offline_link("classical", SEED)
        pump(enclave, external, 60)
        restarted = L.Peer("external", psk, external.scfg, external.rcfg, lambda b: None,
                           external._static_sk, external._peer_static_pk, mode="classical")
        restarted.dest = enclave.addr
        msg = self.rand_bytes(10_000); restarted.feed(msg)
        before = len(got_e)
        for _ in range(200):
            for _ in range(4):
                enclave.process(restarted._next_packet())
            restarted.process(enclave._next_packet())
        enclave.flush()
        self.assertEqual(bytes(got_e[before:]), msg)
        self.assertGreaterEqual(restarted.rx["max_used_gen"], 0)


class TestPeerLossAndAlarms(SeededTest):

    def test_block_beyond_repair_budget_is_declared_lost_by_count(self):
        """Dropping more than r packets of one block loses that block (and only that block)
        once reorder_window later blocks have arrived; data before and after is intact."""
        enclave, external, got_e, _, _ = offline_link("classical", SEED)
        msg = self.rand_bytes(40_000); external.feed(msg)
        m, r = external.scfg.m, external.scfg.r
        victim = 1                                  # a block that carries message bytes
        dropped = []
        def hook(p):
            c = L.HDR.unpack(p[:L.HDR.size])[2]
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
            sess = enclave._rx[external.session_id]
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
            enclave, external, got_e, _, _ = offline_link("classical", SEED, loss_timeout_blocks=1.0)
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
        sk, pk = L.ClassicalExchange.generate_identity()
        peer = L.Peer("enclave", b"k" * 32, b, f, lambda d: None, sk, pk, rcvbuf=size)
        self.assertEqual(peer.socket_buffers["rx_requested"], size)

    def _stall_link(self):
        """A link whose keys change quickly (every 2 blocks) and whose receiver alarms after
        stall_generations = 2 key periods without a new generation; both directions run at
        the same 2 ms interval so pump(..., 1, 1, clock=c) keeps both on schedule."""
        fwd = L.forward_config(era_blocks=2, key_switch_blocks=1, key_repeat_blocks=1, future_margin_s=1e9,
                               loss_timeout_blocks=1e9, stall_generations=2, interval=0.002)
        bwd = L.backward_config(packet_size=512, era_blocks=2, key_switch_blocks=1, key_repeat_blocks=1,
                                future_margin_s=1e9, loss_timeout_blocks=1e9, interval=0.002)
        enclave, external, _ = L.make_link("classical", fwd, bwd)
        alarms = []
        enclave.on_alarm = lambda kind, detail: alarms.append(kind)
        stall_s = fwd.stall_generations * fwd.era_blocks * fwd.m * fwd.interval
        return enclave, external, alarms, stall_s

    def test_stall_alarm_when_the_peer_stops_advancing(self):
        """When no new generation arrives for longer than the stall interval, the receiver raises
        a stall alarm through on_alarm and counts it in health()."""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            pump(enclave, external, 200, fwd_per_tick=1, bwd_per_tick=1, clock=clock)
            self.assertGreaterEqual(enclave.rx["max_used_gen"], 1)
            self.assertNotIn("stall", alarms)
            clock.sleep(1.5 * stall_s)                  # the peer falls silent: no new generation
            enclave.tick()
            self.assertIn("stall", alarms)
            self.assertGreaterEqual(enclave.health()["gen_stall_alarms"], 1)

    def test_no_stall_alarm_while_generations_advance(self):
        """A healthy link whose generation keeps advancing must raise NO stall alarm, however
        long it runs.  (Regression: seeding the session's last generation from the first packet,
        normally a bootstrap packet marked 0xFFFFFFFF, made every later generation look older,
        so the alarm fired on a perfectly healthy link.)"""
        with VirtualClock() as clock:
            enclave, external, alarms, stall_s = self._stall_link()
            start = clock.now
            while clock.now - start < 10 * stall_s:    # ten stall intervals of (virtual) time
                pump(enclave, external, 10, fwd_per_tick=1, bwd_per_tick=1, clock=clock)
                enclave.tick()
            self.assertGreaterEqual(enclave.rx["max_used_gen"], 5, "the generation did advance")
            self.assertNotIn("stall", alarms)
            self.assertEqual(enclave.rx["gen_stall_alarms"], 0)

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


class TestGenerationAgreement(SeededTest):
    """Both ends must agree on generation NUMBERS, however far apart they start, however their
    key periods or clocks differ, and across restarts.  All on the virtual clock."""

    FWD = dict(era_blocks=9, key_switch_blocks=2, key_repeat_blocks=2, future_margin_s=1e9, loss_timeout_blocks=1e9)
    BWD = dict(era_blocks=4, key_switch_blocks=1, key_repeat_blocks=1, future_margin_s=1e9, loss_timeout_blocks=1e9)
    # forward key period 9 x 22 x 0.5 ms = 99 ms, backward 4 x 12 x 2 ms = 96 ms: deliberately unequal

    def link(self, mode="classical"):
        self.got_e, self.got_x = bytearray(), bytearray()
        fwd, bwd = L.forward_config(**self.FWD), L.backward_config(**self.BWD)
        enclave, external, psk = L.make_link(mode, fwd, bwd, on_enclave_data=self.got_e.extend,
                                             on_external_data=self.got_x.extend)
        return enclave, external, psk, fwd, bwd

    @staticmethod
    def run_for(clock, enclave, external, seconds):
        """Both directions on schedule: 4 forward packets (0.5 ms each) per backward packet (2 ms)."""
        for _ in range(int(seconds / 0.002)):
            for _ in range(4):
                clock.advance(0.0005); enclave.process(external._next_packet())
            external.process(enclave._next_packet())

    def assert_healthy(self, enclave, external, msg_f, msg_b):
        self.assertEqual(bytes(self.got_e), msg_f, "forward data intact")
        self.assertEqual(bytes(self.got_x), msg_b, "backward data intact")
        self.assertEqual(enclave.rx["lost_blocks"], 0)
        self.assertEqual(external.rx["lost_blocks"], 0)
        self.assertLessEqual(abs(enclave._own_gen - external._own_gen), 1, "both ends on the same generation number")

    def test_peers_started_apart_converge_at_once(self):
        """One peer runs alone for a random while (its packets going nowhere) before the other
        starts.  They must agree on a generation within a fraction of a second -- not after a
        delay as long as the head start -- and data sent from then on must arrive intact.
        (Regression: generation numbers once came from each side's own packet counter, so the
        late starter had to count up to the early one's number before any key could be agreed,
        and data keyed in the meantime was undecryptable.)"""
        for early in ("external", "enclave"):
            with self.subTest(early=early), VirtualClock() as clock:
                enclave, external, psk, fwd, bwd = self.link()
                head_start = self.rng.uniform(3, 10)                 # seconds alone
                first = external if early == "external" else enclave
                cfg = first.scfg
                for _ in range(int(head_start / cfg.interval)):
                    clock.advance(cfg.interval); first._next_packet()   # sent into the void
                gen_early = first._own_gen
                self.assertGreater(gen_early, 25)
                t0 = clock.now
                self.run_for(clock, enclave, external, 0.5)          # link comes up
                self.assertGreaterEqual(enclave.rx["max_used_gen"], gen_early, "enclave decrypts under the early peer's numbering")
                self.assertGreaterEqual(external.rx["max_used_gen"], gen_early)
                msg_f, msg_b = self.rand_bytes(20_000), self.rand_bytes(2_000)
                external.feed(msg_f); enclave.feed(msg_b)
                self.run_for(clock, enclave, external, 2.0)
                enclave.flush(); external.flush()
                self.assert_healthy(enclave, external, msg_f, msg_b)
                self.assertEqual(enclave.rx["gen_stall_alarms"] + external.rx["gen_stall_alarms"], 0)

    def test_generation_numbers_do_not_drift_apart(self):
        """With unequal key periods the two ends must stay on the same generation number, hold
        only a handful of key pairs, and advance at the FASTER side's rate (not the sum of both).
        (Regression: the numbers once drifted apart without limit, and the leading side stored
        one more key pair for every generation of drift.)"""
        with VirtualClock() as clock:
            enclave, external, psk, fwd, bwd = self.link()
            seconds = 12
            self.run_for(clock, enclave, external, seconds)
            self.assertLessEqual(abs(enclave._own_gen - external._own_gen), 1)
            keep = fwd.keep_generations
            for peer in (enclave, external):
                self.assertLessEqual(len(peer.kx.own), keep + 4, "own key pairs held stay bounded")
                self.assertLessEqual(len(peer.kx.peer), keep + 4, "peer announcements held stay bounded")
            faster = 1 / (bwd.era_blocks * bwd.m * bwd.interval)       # 10.4 generations per second
            rate = enclave._own_gen / seconds
            self.assertAlmostEqual(rate, faster, delta=0.05 * faster)

    def test_restarted_peer_adopts_the_running_numbering(self):
        """After long uptime either peer is replaced by a fresh instance (new session, counting
        from zero).  Both directions must be back on fresh keys within half a second under the
        survivor's numbering, and data sent after that must arrive intact with nothing lost."""
        for role in ("enclave", "external"):
            with self.subTest(restarted=role), VirtualClock() as clock:
                enclave, external, psk, fwd, bwd = self.link()
                self.run_for(clock, enclave, external, self.rng.uniform(6, 12))
                gen_before = max(enclave._own_gen, external._own_gen)
                old = enclave if role == "enclave" else external
                survivor = external if role == "enclave" else enclave
                sink = self.got_e if role == "enclave" else self.got_x
                send_cfg, recv_cfg = (bwd, fwd) if role == "enclave" else (fwd, bwd)
                fresh = L.Peer(role, psk, send_cfg, recv_cfg, sink.extend, old._static_sk, old._peer_static_pk)
                fresh.dest = survivor.addr
                enclave, external = (fresh, external) if role == "enclave" else (enclave, fresh)
                lost0 = survivor.rx["lost_blocks"]
                self.run_for(clock, enclave, external, 0.5)
                self.assertGreaterEqual(fresh._own_gen, gen_before, "the restarted peer adopted the running number")
                self.assertGreaterEqual(fresh.rx["max_used_gen"], gen_before)
                self.assertIsNotNone(fresh._out_used); self.assertIsNotNone(survivor._out_used)
                self.got_e.clear(); self.got_x.clear()
                msg_f, msg_b = self.rand_bytes(20_000), self.rand_bytes(2_000)
                external.feed(msg_f); enclave.feed(msg_b)
                self.run_for(clock, enclave, external, 2.0)
                enclave.flush(); external.flush()
                self.assertEqual(bytes(self.got_e), msg_f); self.assertEqual(bytes(self.got_x), msg_b)
                self.assertEqual(fresh.rx["lost_blocks"], 0)
                self.assertEqual(survivor.rx["lost_blocks"], lost0)

    def test_quantum_safe_restart_with_overlap_keeps_keys_consistent(self):
        """Both ends restart, the new external briefly overlapping the old enclave before the new
        enclave appears (as between the steps of a two-host test, or after quick restarts).  The
        new pair must agree on every generation's keys: no authentication failures beyond a few
        stale packets, data intact.  Overlaps are swept, because whether a stale response is in
        flight at the switch depends on exact timing.  (Regression: a stale response was accepted
        and broke a generation's keys, or, through the static secret, the whole session.)"""
        try:
            L.kem()
        except Exception as e:
            self.skipTest(f"no ML-KEM backend: {e}")
        fwd = L.forward_config(future_margin_s=1e9, loss_timeout_blocks=1e9)
        bwd = L.backward_config(future_margin_s=1e9, loss_timeout_blocks=1e9)
        overlaps = [23] + self.rng.sample(range(2, 300), 5)       # 23 ticks reproduced the bug deterministically
        for ov in overlaps:
            with self.subTest(overlap_ticks=ov), VirtualClock() as clock:
                E1, X1, psk = L.make_link("pq", fwd, bwd)
                self.run_for(clock, E1, X1, self.rng.uniform(2, 4))
                X2 = L.Peer("external", psk, fwd, bwd, lambda b: None, X1._static_sk, X1._peer_static_pk, mode="pq")
                for _ in range(ov):                                  # X2 talks briefly to the OLD enclave
                    for _ in range(4):
                        clock.advance(fwd.interval); E1.process(X2._next_packet())
                    X2.process(E1._next_packet())
                got = bytearray()
                E2 = L.Peer("enclave", psk, bwd, fwd, got.extend, E1._static_sk, E1._peer_static_pk, mode="pq")
                self.run_for(clock, E2, X2, 1.0)
                msg = self.rand_bytes(30_000); X2.feed(msg)
                self.run_for(clock, E2, X2, 2.0)
                E2.flush()
                self.assertEqual(E2.kx.sss_peer, X2.kx.sss_mine, "static secrets agree")
                self.assertLessEqual(E2.rx["rejected"], 2 * fwd.m, "at most a couple of blocks of stale packets rejected")
                self.assertEqual(bytes(got), msg)

    def test_joining_a_running_stream_reports_no_phantom_losses(self):
        """A receiver that joins a stream already in progress must not report the blocks sent
        before it was listening as lost; they are counted separately as prejoin_blocks."""
        with VirtualClock() as clock:
            enclave, external, psk, fwd, bwd = self.link()
            alarms = []
            enclave.on_alarm = lambda kind, detail: alarms.append(kind)
            for _ in range(self.rng.randint(40, 80) * fwd.m + self.rng.randint(0, fwd.m - 1)):
                clock.advance(fwd.interval); external._next_packet()     # before the enclave exists
            self.run_for(clock, enclave, external, 1.0)
            self.assertEqual(enclave.rx["lost_blocks"], 0)
            self.assertNotIn("loss", alarms)
            self.assertGreaterEqual(enclave.rx["prejoin_blocks"], 1)
            self.assertLessEqual(enclave.rx["prejoin_blocks"], fwd.reorder_window + 1)

    def test_key_material_cannot_starve_data(self):
        """Quantum-safe key objects are large; with a short key period on the small backward
        channel they could fill every block.  While data is waiting they may take at most
        key_share of a block, so data keeps flowing.  (Regression: key material had unlimited
        priority and could occupy the channel completely.)"""
        try:
            L.kem()
        except Exception as e:
            self.skipTest(f"no ML-KEM backend: {e}")
        with VirtualClock() as clock:
            fwd = L.forward_config(era_blocks=12, key_switch_blocks=6, key_repeat_blocks=4, future_margin_s=1e9, loss_timeout_blocks=1e9)
            bwd = L.backward_config(era_blocks=6, key_switch_blocks=4, key_repeat_blocks=3, future_margin_s=1e9, loss_timeout_blocks=1e9)
            got_x = bytearray()
            enclave, external, _ = L.make_link("pq", fwd, bwd, on_external_data=got_x.extend)
            seconds = 3.0
            data_capacity = seconds / bwd.interval * bwd.k / bwd.m * bwd.app_per_symbol     # if there were no key traffic at all
            msg = self.rand_bytes(int(1.2 * data_capacity)); enclave.feed(msg)                # more than the channel can carry
            self.run_for(clock, enclave, external, seconds)
            self.assertGreaterEqual(len(got_x), 0.45 * data_capacity, "data got at least ~half the channel")
            self.assertTrue(msg.startswith(bytes(got_x)), "and what arrived is intact")
            self.assertGreaterEqual(external.rx["max_used_gen"], 5, "while keys still advanced")

    def test_switch_delay_longer_than_a_key_period_is_rejected(self):
        """key_switch_blocks > era_blocks announces generations faster than they can come into
        use; the configuration is refused with a clear error.  key_share must be in (0, 1]."""
        era = self.rng.randint(1, 20)
        with self.assertRaisesRegex(ValueError, "key_switch_blocks"):
            L.backward_config(era_blocks=era, key_switch_blocks=era + self.rng.randint(1, 10)).validate()
        L.backward_config(era_blocks=era, key_switch_blocks=era, key_repeat_blocks=1).validate()     # equal is allowed
        for bad in (0, -0.1, 1.01):
            with self.assertRaisesRegex(ValueError, "key_share"):
                L.forward_config(key_share=bad).validate()

    def test_reserved_generation_numbers_are_ignored_in_key_frames(self):
        """A key frame naming a generation in the reserved range (at or above MAX_GEN, where the
        bootstrap and beacon markers live) is ignored: it creates no state and moves no numbering."""
        enclave, external, *_ = offline_link("classical", SEED)
        pump(enclave, external, 40)
        target0, own0 = enclave._gen_target, dict(enclave.kx.peer)
        for gen in (L.MAX_GEN, L.GEN_BEACON, L.GEN_NONE, self.rng.randint(L.MAX_GEN, 0xFFFFFFFF)):
            body = L.KF.pack(L.K_ADVERT, gen, 0, 1) + self.rand_bytes(32)
            self.assertEqual(enclave._key_frame(body), [])
        self.assertEqual(enclave._gen_target, target0)
        self.assertEqual(enclave.kx.peer, own0)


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
        the cut touches: every record wholly outside a cut is still delivered, intact and in order."""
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
        self.assertEqual(got, untouched)
        self.assertGreater(parser.skipped, 0)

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


class TestMakeLink(SeededTest):

    def test_roles_configs_and_wiring(self):
        """make_link returns an enclave and an external, cross-wired, with forward = external's
        send config = enclave's receive config, and backward the reverse."""
        fwd, bwd = L.forward_config(), L.backward_config()
        enclave, external, psk = L.make_link("classical", fwd, bwd)
        self.assertEqual((enclave.role, external.role), ("enclave", "external"))
        self.assertIs(external.scfg, fwd); self.assertIs(enclave.rcfg, fwd)
        self.assertIs(enclave.scfg, bwd); self.assertIs(external.rcfg, bwd)
        self.assertEqual(enclave.dest, external.addr)
        self.assertEqual(external.dest, enclave.addr)
        self.assertEqual(len(psk), 32)
        self.assertEqual(enclave.kx.static_ss, external.kx.static_ss)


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
