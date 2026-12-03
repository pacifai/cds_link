/*
 * test_chacha20poly1305.c -- unit tests for src/chacha20.c, src/poly1305.c
 * and src/chacha20poly1305.c against the RFC 8439 vectors (§2 worked
 * examples and the whole of Appendix A), tampering, and a packet sealed by
 * the Python reference.
 *
 * External source of every hard-coded value: RFC 8439, §2.3.2, §2.4.2,
 * §2.5.2, §2.6.2, §2.8.2 and Appendix A.1 - A.5,
 * https://www.rfc-editor.org/rfc/rfc8439#appendix-A
 */

#include "test_main.h"
#include "chacha20.h"
#include "chacha20poly1305.h"
#include "poly1305.h"
#include "vectors/aead_vectors.h"

/* The 114-byte message used throughout RFC 8439 §2. */
static const char SUNSCREEN[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
    "for the future, sunscreen would be it.";

/* ------------------------------------------------------------------------ */
/* ChaCha20                                                                 */
/* ------------------------------------------------------------------------ */

/** RFC 8439 §2.3.2: the block function on the given key, nonce and counter 1. */
static void test_chacha20_block_vector(void)
{
    uint8_t key[32], nonce[12], expected[64], block[64];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    hex_to_bytes("000000090000004a00000000", nonce);
    hex_to_bytes("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                 "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", expected);
    chacha20_block(key, 1, nonce, block);
    CHECK_BYTES(block, expected, 64);
}

/** RFC 8439 §2.4.2: encrypting the sunscreen message. */
static void test_chacha20_encrypt_vector(void)
{
    uint8_t key[32], nonce[12], expected[114], out[114];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    hex_to_bytes("000000000000004a00000000", nonce);
    CHECK_EQ(hex_to_bytes(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d", expected), 114);
    chacha20_xor(key, 1, nonce, (const uint8_t *)SUNSCREEN, out, 114);
    CHECK_BYTES(out, expected, 114);
    /* Decrypting is the same operation. */
    chacha20_xor(key, 1, nonce, out, out, 114);
    CHECK_BYTES(out, SUNSCREEN, 114);
}

/** RFC 8439 Appendix A.1, test vectors 1-5: the block function on edge-case keys, nonces and counters. */
static void test_chacha20_block_appendix_a1(void)
{
    static const struct { const char *key, *nonce; uint32_t counter; const char *keystream; } cases[] = {
        { "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", 0,
          "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
          "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586" },   /* #1 */
        { "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", 1,
          "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed"
          "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f" },   /* #2 */
        { "0000000000000000000000000000000000000000000000000000000000000001", "000000000000000000000000", 1,
          "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a"
          "8eca00bbb4a73bdad192b5c42f73f2fd4e273644c8b36125a64addeb006c13a0" },   /* #3 */
        { "00ff000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", 2,
          "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca"
          "13b25aa26cb4a648cb9b9d1be65b2c0924a66c54d545ec1b7374f4872e99f096" },   /* #4 */
        { "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000002", 0,
          "c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c7"
          "8a970e0e955c14f3a88e741b97c286f75f8fc299e8148362fa198a39531bed6d" },   /* #5 */
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t key[32], nonce[12], expected[64], block[64];
        CHECK_EQ(hex_to_bytes(cases[i].key, key), 32);
        CHECK_EQ(hex_to_bytes(cases[i].nonce, nonce), 12);
        CHECK_EQ(hex_to_bytes(cases[i].keystream, expected), 64);
        chacha20_block(key, cases[i].counter, nonce, block);
        CHECK_BYTES(block, expected, 64);
    }
}

/** RFC 8439 Appendix A.2, test vectors 1-3: encryption with counters 0, 1 and 42, across block boundaries. */
static void test_chacha20_encrypt_appendix_a2(void)
{
    static const struct { const char *key, *nonce; uint32_t counter; const char *plaintext, *ciphertext; } cases[] = {
        { "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", 0,
          "0000000000000000000000000000000000000000000000000000000000000000"
          "0000000000000000000000000000000000000000000000000000000000000000",
          "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
          "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586" },   /* #1 */
        { "0000000000000000000000000000000000000000000000000000000000000001", "000000000000000000000002", 1,
          "416e79207375626d697373696f6e20746f20746865204945544620696e74656e"
          "6465642062792074686520436f6e7472696275746f7220666f72207075626c69"
          "636174696f6e20617320616c6c206f722070617274206f6620616e2049455446"
          "20496e7465726e65742d4472616674206f722052464320616e6420616e792073"
          "746174656d656e74206d6164652077697468696e2074686520636f6e74657874"
          "206f6620616e204945544620616374697669747920697320636f6e7369646572"
          "656420616e20224945544620436f6e747269627574696f6e222e205375636820"
          "73746174656d656e747320696e636c756465206f72616c2073746174656d656e"
          "747320696e20494554462073657373696f6e732c2061732077656c6c20617320"
          "7772697474656e20616e6420656c656374726f6e696320636f6d6d756e696361"
          "74696f6e73206d61646520617420616e792074696d65206f7220706c6163652c"
          "207768696368206172652061646472657373656420746f",
          "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec"
          "2a97948bd3722915c8f3d337f7d370050e9e96d647b7c39f56e031ca5eb6250d"
          "4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e527950"
          "42bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85a"
          "d00f8449ed8f72d0d662ab052691ca66424bc86d2df80ea41f43abf937d3259d"
          "c4b2d0dfb48a6c9139ddd7f76966e928e635553ba76c5c879d7b35d49eb2e62b"
          "0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf3daa8b6c"
          "cc3aaf9f3979c92b3720fc88dc95ed84a1be059c6499b9fda236e7e818b04b0b"
          "c39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f"
          "5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fda79a86f6e6"
          "98ced759c3ff9b6477338f3da4f9cd8514ea9982ccafb341b2384dd902f3d1ab"
          "7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221" },                       /* #2, 375 bytes */
        { "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", "000000000000000000000002", 42,
          "2754776173206272696c6c69672c20616e642074686520736c6974687920746f"
          "7665730a446964206779726520616e642067696d626c6520696e207468652077"
          "6162653a0a416c6c206d696d737920776572652074686520626f726f676f7665"
          "732c0a416e6420746865206d6f6d65207261746873206f757467726162652e",
          "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf"
          "166d3df2d721caf9b21e5fb14c616871fd84c54f9d65b283196c7fe4f60553eb"
          "f39c6402c42234e32a356b3e764312a61a5532055716ead6962568f87d3f3f77"
          "04c6a8d1bcd1bf4d50d6154b6da731b187b58dfd728afa36757a797ac188d1" },      /* #3, 127 bytes */
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t key[32], nonce[12], pt[375], expected[375], out[375];
        CHECK_EQ(hex_to_bytes(cases[i].key, key), 32);
        CHECK_EQ(hex_to_bytes(cases[i].nonce, nonce), 12);
        size_t n = hex_to_bytes(cases[i].plaintext, pt);
        CHECK_EQ(hex_to_bytes(cases[i].ciphertext, expected), n);
        chacha20_xor(key, cases[i].counter, nonce, pt, out, n);
        CHECK_BYTES(out, expected, n);
        chacha20_xor(key, cases[i].counter, nonce, out, out, n);
        CHECK_BYTES(out, pt, n);
    }
}

/* ------------------------------------------------------------------------ */
/* Poly1305                                                                 */
/* ------------------------------------------------------------------------ */

/**
 * RFC 8439 Appendix A.3, test vectors 1-11.  Vectors 5-11 are the RFC's
 * arithmetic edge cases: partial reduction, s overflowing 2^128, an all-ones
 * limb with carry, polynomial results of exactly 2^130-5 and 2^130-6, and
 * 131-bit intermediate and final results.  The key is r || s.
 */
static void test_poly1305_appendix_a3(void)
{
    static const char *const ietf_text =
        "416e79207375626d697373696f6e20746f20746865204945544620696e74656e"
        "6465642062792074686520436f6e7472696275746f7220666f72207075626c69"
        "636174696f6e20617320616c6c206f722070617274206f6620616e2049455446"
        "20496e7465726e65742d4472616674206f722052464320616e6420616e792073"
        "746174656d656e74206d6164652077697468696e2074686520636f6e74657874"
        "206f6620616e204945544620616374697669747920697320636f6e7369646572"
        "656420616e20224945544620436f6e747269627574696f6e222e205375636820"
        "73746174656d656e747320696e636c756465206f72616c2073746174656d656e"
        "747320696e20494554462073657373696f6e732c2061732077656c6c20617320"
        "7772697474656e20616e6420656c656374726f6e696320636f6d6d756e696361"
        "74696f6e73206d61646520617420616e792074696d65206f7220706c6163652c"
        "207768696368206172652061646472657373656420746f";
    static const char *const jabberwock =
        "2754776173206272696c6c69672c20616e642074686520736c6974687920746f"
        "7665730a446964206779726520616e642067696d626c6520696e207468652077"
        "6162653a0a416c6c206d696d737920776572652074686520626f726f676f7665"
        "732c0a416e6420746865206d6f6d65207261746873206f757467726162652e";
    static const struct { const char *key, *text, *tag; } cases[] = {
        { "0000000000000000000000000000000000000000000000000000000000000000",
          "0000000000000000000000000000000000000000000000000000000000000000"
          "0000000000000000000000000000000000000000000000000000000000000000",
          "00000000000000000000000000000000" },                                   /* #1  */
        { "0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e", NULL,
          "36e5f6b5c5e06070f0efca96227a863e" },                                   /* #2  r = 0: tag is s */
        { "36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000", NULL,
          "f3477e7cd95417af89a6b8794c310cf0" },                                   /* #3  s = 0 */
        { "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", jabberwock,
          "4541669a7eaaee61e708dc7cbcc5eb62" },                                   /* #4  */
        { "0200000000000000000000000000000000000000000000000000000000000000",
          "ffffffffffffffffffffffffffffffff",
          "03000000000000000000000000000000" },                                   /* #5  */
        { "02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
          "02000000000000000000000000000000",
          "03000000000000000000000000000000" },                                   /* #6  */
        { "0100000000000000000000000000000000000000000000000000000000000000",
          "ffffffffffffffffffffffffffffffff" "f0ffffffffffffffffffffffffffffff"
          "11000000000000000000000000000000",
          "05000000000000000000000000000000" },                                   /* #7  */
        { "0100000000000000000000000000000000000000000000000000000000000000",
          "ffffffffffffffffffffffffffffffff" "fbfefefefefefefefefefefefefefefe"
          "01010101010101010101010101010101",
          "00000000000000000000000000000000" },                                   /* #8  */
        { "0200000000000000000000000000000000000000000000000000000000000000",
          "fdffffffffffffffffffffffffffffff",
          "faffffffffffffffffffffffffffffff" },                                   /* #9  */
        { "0100000000000000040000000000000000000000000000000000000000000000",
          "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000"
          "0000000000000000000000000000000001000000000000000000000000000000",
          "14000000000000005500000000000000" },                                   /* #10 */
        { "0100000000000000040000000000000000000000000000000000000000000000",
          "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000"
          "00000000000000000000000000000000",
          "13000000000000000000000000000000" },                                   /* #11 */
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t key[32], text[375], expected[16], tag[16];
        CHECK_EQ(hex_to_bytes(cases[i].key, key), 32);
        size_t n = hex_to_bytes(cases[i].text != NULL ? cases[i].text : ietf_text, text);
        CHECK_EQ(hex_to_bytes(cases[i].tag, expected), 16);
        poly1305(key, text, n, tag);
        CHECK_BYTES(tag, expected, 16);
    }
}

/** RFC 8439 §2.5.2: the tag of "Cryptographic Forum Research Group". */
static void test_poly1305_vector(void)
{
    uint8_t key[32], expected[16], tag[16];
    const char *msg = "Cryptographic Forum Research Group";
    hex_to_bytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key);
    hex_to_bytes("a8061dc1305136c6c22b8baf0c0127a9", expected);
    poly1305(key, (const uint8_t *)msg, strlen(msg), tag);
    CHECK_BYTES(tag, expected, 16);

    /* Streamed in pieces that straddle the 16-byte blocks. */
    poly1305_t ctx;
    poly1305_init(&ctx, key);
    poly1305_update(&ctx, (const uint8_t *)msg, 5);
    poly1305_update(&ctx, (const uint8_t *)msg + 5, 20);
    poly1305_update(&ctx, (const uint8_t *)msg + 25, strlen(msg) - 25);
    poly1305_final(&ctx, tag);
    CHECK_BYTES(tag, expected, 16);
}

/** RFC 8439 §2.6.2: the one-time key is ChaCha20 block 0 under the key and nonce. */
static void test_poly1305_key_generation_vector(void)
{
    uint8_t key[32], nonce[12], expected[32], block[64];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)(0x80 + i);
    }
    hex_to_bytes("000000000001020304050607", nonce);
    hex_to_bytes("8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646", expected);
    chacha20_block(key, 0, nonce, block);
    CHECK_BYTES(block, expected, 32);
}

/**
 * The final reduction wraps past 2^130 - 5.  With r = 2, s = 0 and one
 * block of 0xff: h = (2^128 - 1 + 2^128) * 2 = 2^130 - 2 = 3 (mod p), so
 * the tag is 3.  A reduction that forgot the "- 5" would give 2^130 - 2.
 */
static void test_poly1305_wraparound(void)
{
    uint8_t key[32] = {0}, msg[16], tag[16], expected[16];
    key[0] = 2;                 /* r = 2 (the clamp leaves it), s = 0 */
    memset(msg, 0xff, sizeof msg);
    poly1305(key, msg, sizeof msg, tag);
    hex_to_bytes("03000000000000000000000000000000", expected);
    CHECK_BYTES(tag, expected, 16);
}

/** RFC 8439 Appendix A.4, test vectors 1-3: the one-time key is the first 32 bytes of block 0. */
static void test_poly1305_keygen_appendix_a4(void)
{
    static const struct { const char *key, *nonce, *otk; } cases[] = {
        { "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000",
          "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7" },   /* #1 */
        { "0000000000000000000000000000000000000000000000000000000000000001", "000000000000000000000002",
          "ecfa254f845f647473d3cb140da9e87606cb33066c447b87bc2666dde3fbb739" },   /* #2 */
        { "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", "000000000000000000000002",
          "965e3bc6f9ec7ed9560808f4d229f94b137ff275ca9b3fcbdd59deaad23310ae" },   /* #3 */
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t key[32], nonce[12], expected[32], block[64];
        CHECK_EQ(hex_to_bytes(cases[i].key, key), 32);
        CHECK_EQ(hex_to_bytes(cases[i].nonce, nonce), 12);
        CHECK_EQ(hex_to_bytes(cases[i].otk, expected), 32);
        chacha20_block(key, 0, nonce, block);
        CHECK_BYTES(block, expected, 32);
    }
}

/* ------------------------------------------------------------------------ */
/* AEAD                                                                     */
/* ------------------------------------------------------------------------ */

/** RFC 8439 Appendix A.5: decrypting a 265-byte message; re-sealing gives the same ciphertext and tag. */
static void test_aead_decrypt_appendix_a5(void)
{
    uint8_t key[32], nonce[12], aad[12], ct[265], tag[16], expected_pt[265], pt[265], ct2[265], tag2[16];
    hex_to_bytes("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", key);
    hex_to_bytes("000000000102030405060708", nonce);
    hex_to_bytes("f33388860000000000004e91", aad);
    hex_to_bytes("eead9d67890cbb22392336fea1851f38", tag);
    CHECK_EQ(hex_to_bytes(
        "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2"
        "4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf"
        "332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
        "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4"
        "b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e"
        "af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
        "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10"
        "49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29"
        "a6ad5cb4022b02709b", ct), 265);
    CHECK_EQ(hex_to_bytes(
        "496e7465726e65742d4472616674732061726520647261667420646f63756d65"
        "6e74732076616c696420666f722061206d6178696d756d206f6620736978206d"
        "6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
        "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65"
        "6e747320617420616e792074696d652e20497420697320696e617070726f7072"
        "6961746520746f2075736520496e7465726e65742d4472616674732061732072"
        "65666572656e6365206d6174657269616c206f7220746f206369746520746865"
        "6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67"
        "726573732e2fe2809d", expected_pt), 265);

    CHECK(chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, pt));
    CHECK_BYTES(pt, expected_pt, 265);

    chacha20poly1305_seal(key, nonce, aad, sizeof aad, expected_pt, 265, ct2, tag2);
    CHECK_BYTES(ct2, ct, 265);
    CHECK_BYTES(tag2, tag, 16);

    tag[0] ^= 0x01;
    CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, pt));
}

/** RFC 8439 §2.8.2: sealing the sunscreen message. */
static void test_aead_seal_vector(void)
{
    uint8_t key[32], nonce[12], aad[12], expected_ct[114], expected_tag[16], ct[114], tag[16];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)(0x80 + i);
    }
    hex_to_bytes("070000004041424344454647", nonce);
    hex_to_bytes("50515253c0c1c2c3c4c5c6c7", aad);
    CHECK_EQ(hex_to_bytes(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116", expected_ct), 114);
    hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691", expected_tag);

    chacha20poly1305_seal(key, nonce, aad, sizeof aad, (const uint8_t *)SUNSCREEN, 114, ct, tag);
    CHECK_BYTES(ct, expected_ct, 114);
    CHECK_BYTES(tag, expected_tag, 16);

    /* And it opens again. */
    uint8_t pt[114];
    CHECK(chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, 114, tag, pt));
    CHECK_BYTES(pt, SUNSCREEN, 114);
}

/**
 * Any change to ciphertext, tag, associated data, nonce or key is rejected.  Every rejection
 * zeroes a separate output buffer; a message opened in place is left as it arrived.
 */
static void test_aead_rejects_tampering(void)
{
    static const uint8_t zeros[100] = {0};
    uint8_t key[32], nonce[12], aad[33], pt[100], ct[100], tag[16], out[100], buf[100];
    fill_pattern(key, sizeof key, 1);
    fill_pattern(nonce, sizeof nonce, 2);
    fill_pattern(aad, sizeof aad, 3);
    fill_pattern(pt, sizeof pt, 4);
    chacha20poly1305_seal(key, nonce, aad, sizeof aad, pt, sizeof pt, ct, tag);

    /* A flipped ciphertext bit: bit 0 of every 13th byte, or every bit under `make longtest`. */
    for (size_t i = 0; i < sizeof ct; i += SHORT_OR_LONG(13, 1)) {
        for (unsigned bit = 0; bit < SHORT_OR_LONG(1, 8); bit++) {
            ct[i] ^= (uint8_t)(1u << bit);
            memset(out, 0xEE, sizeof out);
            CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, out));
            CHECK_BYTES(out, zeros, sizeof out);         /* no byte of a rejected message is released */
            ct[i] ^= (uint8_t)(1u << bit);
        }
    }
    /* A flipped tag bit, one at a time: the top bit of each byte, or every bit under `make longtest`. */
    for (size_t i = 0; i < sizeof tag; i++) {
        for (unsigned bit = 0; bit < SHORT_OR_LONG(1, 8); bit++) {
            tag[i] ^= (uint8_t)(0x80u >> bit);
            memset(out, 0xEE, sizeof out);
            CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, out));
            CHECK_BYTES(out, zeros, sizeof out);
            tag[i] ^= (uint8_t)(0x80u >> bit);
        }
    }
    /* Associated data altered, the wrong nonce, the wrong key. */
    uint8_t *const altered[] = { &aad[7], &nonce[0], &key[31] };
    for (size_t i = 0; i < sizeof altered / sizeof altered[0]; i++) {
        *altered[i] ^= 0x10;
        memset(out, 0xEE, sizeof out);
        CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, out));
        CHECK_BYTES(out, zeros, sizeof out);
        *altered[i] ^= 0x10;
    }

    /* Opened in place, a rejected message is not decrypted: the buffer keeps the ciphertext. */
    memcpy(buf, ct, sizeof ct);
    buf[50] ^= 0x01;
    CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, buf, sizeof buf, tag, buf));
    buf[50] ^= 0x01;
    CHECK_BYTES(buf, ct, sizeof ct);
#if SIZE_MAX > UINT32_MAX
    /* Longer than P_MAX: refused before anything is read, so the buffer need not be that long. */
    CHECK(!chacha20poly1305_open(key, nonce, aad, sizeof aad, buf, (size_t)AEAD_MESSAGE_BYTES_MAX + 1, tag, buf));
    CHECK_BYTES(buf, ct, sizeof ct);
#endif

    CHECK(chacha20poly1305_open(key, nonce, aad, sizeof aad, ct, sizeof ct, tag, out));   /* untouched: opens */
    CHECK_BYTES(out, pt, sizeof pt);
}

/** Empty plaintext, empty aad, and in-place operation all work. */
static void test_aead_edge_cases(void)
{
    uint8_t key[32], nonce[12], tag[16], buf[70], copy[70];
    fill_pattern(key, sizeof key, 5);
    fill_pattern(nonce, sizeof nonce, 6);

    chacha20poly1305_seal(key, nonce, NULL, 0, NULL, 0, NULL, tag);
    CHECK(chacha20poly1305_open(key, nonce, NULL, 0, NULL, 0, tag, NULL));
    tag[3] ^= 1;
    CHECK(!chacha20poly1305_open(key, nonce, NULL, 0, NULL, 0, tag, NULL));

    /* In place: ciphertext overwrites plaintext, then plaintext overwrites ciphertext. */
    fill_pattern(buf, sizeof buf, 7);
    memcpy(copy, buf, sizeof buf);
    chacha20poly1305_seal(key, nonce, copy, 10, buf, sizeof buf, buf, tag);
    CHECK(memcmp(buf, copy, sizeof buf) != 0);
    CHECK(chacha20poly1305_open(key, nonce, copy, 10, buf, sizeof buf, tag, buf));
    CHECK_BYTES(buf, copy, sizeof buf);
}

/** A packet sealed by the Python reference (ChaCha20Poly1305 from `cryptography`) opens here and re-seals identically. */
static void test_python_sealed_packet(void)
{
    uint8_t pt[sizeof PYV_AEAD_PLAINTEXT], ct[sizeof PYV_AEAD_CIPHERTEXT], tag[16];

    CHECK(chacha20poly1305_open(PYV_AEAD_KEY, PYV_AEAD_NONCE, PYV_AEAD_HEADER, sizeof PYV_AEAD_HEADER,
                                PYV_AEAD_CIPHERTEXT, sizeof PYV_AEAD_CIPHERTEXT, PYV_AEAD_TAG, pt));
    CHECK_BYTES(pt, PYV_AEAD_PLAINTEXT, sizeof pt);

    chacha20poly1305_seal(PYV_AEAD_KEY, PYV_AEAD_NONCE, PYV_AEAD_HEADER, sizeof PYV_AEAD_HEADER,
                          PYV_AEAD_PLAINTEXT, sizeof PYV_AEAD_PLAINTEXT, ct, tag);
    CHECK_BYTES(ct, PYV_AEAD_CIPHERTEXT, sizeof ct);
    CHECK_BYTES(tag, PYV_AEAD_TAG, 16);

    /* The associated data is the 32-byte packet header itself. */
    CHECK_EQ(sizeof PYV_AEAD_HEADER, 32);
    CHECK_EQ(PYV_AEAD_HEADER[0], 9);                   /* VERSION */
    CHECK_EQ(PYV_AEAD_HEADER[1] | PYV_AEAD_HEADER[2] | PYV_AEAD_HEADER[3], 0);   /* reserved bytes */
    CHECK_EQ(PYV_AEAD_HEADER[28] | PYV_AEAD_HEADER[29] | PYV_AEAD_HEADER[30] | PYV_AEAD_HEADER[31], 0);
}

static const test_case_t tests[] = {
    TEST(test_chacha20_block_vector),
    TEST(test_chacha20_encrypt_vector),
    TEST(test_chacha20_block_appendix_a1),
    TEST(test_chacha20_encrypt_appendix_a2),
    TEST(test_poly1305_vector),
    TEST(test_poly1305_key_generation_vector),
    TEST(test_poly1305_wraparound),
    TEST(test_poly1305_appendix_a3),
    TEST(test_poly1305_keygen_appendix_a4),
    TEST(test_aead_seal_vector),
    TEST(test_aead_decrypt_appendix_a5),
    TEST(test_aead_rejects_tampering),
    TEST(test_aead_edge_cases),
    TEST(test_python_sealed_packet),
};

TEST_MAIN(tests)
