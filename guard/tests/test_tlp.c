/*
 * test_tlp.c -- unit tests for model/tlp.c: lengths and kinds from headers,
 * and the TLPs the guard builds itself.
 */

#include "guard_test.h"

static uint8_t tlp[TLP_BYTES_MAX], payload[TLP_PAYLOAD_BYTES_MAX];

/** The length of a TLP follows from its first word: header size, payload, digest. */
static void test_total_bytes(void)
{
    static const struct { uint8_t first[4]; unsigned total; } cases[] = {
        { { 0x00, 0, 0x00, 0x01 }, 12 },                  /* MRd, 3-word header: the length is what to read      */
        { { 0x20, 0, 0x00, 0x10 }, 16 },                  /* MRd, 4-word header                                  */
        { { 0x40, 0, 0x00, 0x01 }, 12 + 4 },              /* MWr of one word                                     */
        { { 0x40, 0, 0x00, 0x00 }, 12 + 4096 },           /* Length 0 is 1024 words                              */
        { { 0x60, 0, 0x03, 0xFF }, 16 + 4 * 1023 },       /* MWr, 4-word header, 1023 words                      */
        { { 0x40, 0, 0x80, 0x02 }, 12 + 8 + 4 },          /* with the end-to-end digest                          */
        { { 0x00, 0, 0x80, 0x02 }, 12 + 4 },              /* a digest on a TLP without data                      */
        { { 0x0A, 0, 0x00, 0x00 }, 12 },                  /* Cpl                                                 */
        { { 0x4A, 0, 0x00, 0x08 }, 12 + 32 },             /* CplD                                                */
        { { 0x04, 0, 0x00, 0x01 }, 12 },                  /* CfgRd0                                              */
        { { 0x44, 0, 0x00, 0x01 }, 16 },                  /* CfgWr0                                              */
        { { 0x30, 0, 0x00, 0x00 }, 16 },                  /* Msg                                                 */
        { { 0x80, 0, 0x00, 0x01 }, 0 },                   /* a TLP prefix: not carried                           */
        { { 0xA0, 0, 0x00, 0x01 }, 0 },                   /* reserved formats                                    */
        { { 0xE0, 0, 0x00, 0x01 }, 0 },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        CHECK_MSG(tlp_total_bytes(cases[i].first) == cases[i].total, "case %zu: got %u bytes, want %u", i,
                  tlp_total_bytes(cases[i].first), cases[i].total);
        CHECK(cases[i].total % 4 == 0 && cases[i].total <= TLP_BYTES_MAX);
    }
}

/** The TLPs the guard builds parse back to what was asked for. */
static void test_build_and_parse(void)
{
    tlp_info_t info;
    fill_pattern(payload, sizeof payload, 5);

    unsigned n = tlp_build_mwr(tlp, 0x0123, 0x45, 0x89ABCDE0, payload, 64);
    CHECK_EQ(n, 12 + 64);
    CHECK(tlp_parse(tlp, n, &info));
    CHECK_EQ(info.kind, TLP_MWR);
    CHECK(info.has_data && !info.non_posted);
    CHECK_EQ(info.header_bytes, 12);
    CHECK_EQ(info.payload_bytes, 64);
    CHECK_EQ(info.requester_id, 0x0123);
    CHECK_EQ(info.tag, 0x45);
    CHECK(info.address == 0x89ABCDE0);
    CHECK_BYTES(tlp + 12, payload, 64);

    n = tlp_build_mwr(tlp, 1, 2, UINT64_C(0x123456789ABCDEF0), payload, 4096);      /* above 4 GiB: a 4-word header */
    CHECK_EQ(n, 16 + 4096);
    CHECK(tlp_parse(tlp, n, &info));
    CHECK_EQ(info.header_bytes, 16);
    CHECK_EQ(info.length_words, 1024);
    CHECK(info.address == UINT64_C(0x123456789ABCDEF0));

    n = tlp_build_mrd(tlp, 0x0200, 9, 0x1000, 1024);
    CHECK_EQ(n, 12);
    CHECK(tlp_parse(tlp, n, &info));
    CHECK_EQ(info.kind, TLP_MRD);
    CHECK(!info.has_data && info.non_posted);
    CHECK_EQ(info.length_words, 1024);
    CHECK_EQ(info.payload_bytes, 0);
    CHECK(info.address == 0x1000);

    n = tlp_build_cpld(tlp, 0x0300, 0x0200, 9, payload, 128);
    CHECK_EQ(n, 12 + 128);
    CHECK(tlp_parse(tlp, n, &info));
    CHECK_EQ(info.kind, TLP_CPL);
    CHECK(info.has_data && !info.non_posted);
    CHECK_EQ(info.requester_id, 0x0200);                  /* a completion names the requester it answers */
    CHECK_EQ(info.tag, 9);

    /* Arguments PCIe does not allow. */
    CHECK_EQ(tlp_build_mwr(tlp, 0, 0, 0x1002, payload, 4), 0);          /* not a word address */
    CHECK_EQ(tlp_build_mwr(tlp, 0, 0, 0x1000, payload, 6), 0);          /* not whole words    */
    CHECK_EQ(tlp_build_mwr(tlp, 0, 0, 0x1000, payload, 0), 0);
    CHECK_EQ(tlp_build_mwr(tlp, 0, 0, 0x1000, payload, 4100), 0);
    CHECK_EQ(tlp_build_mrd(tlp, 0, 0, 0x1000, 0), 0);
    CHECK_EQ(tlp_build_mrd(tlp, 0, 0, 0x1000, 1025), 0);
}

/**
 * A refusal answers the request it refuses: same requester, 10-bit tag, traffic class and attributes,
 * no data, status Unsupported Request.
 */
static void test_refusal(void)
{
    tlp_info_t request, info;
    uint8_t    refusal[12];
    unsigned   n = tlp_build_mrd(tlp, 0x0456, 0x78, UINT64_C(0x200000000), 16);
    CHECK(tlp_parse(tlp, n, &request));
    CHECK_EQ(tlp_build_refusal(refusal, 0x0100, &request), 12);
    CHECK(tlp_parse(refusal, 12, &info));
    CHECK_EQ(info.kind, TLP_CPL);
    CHECK(!info.has_data);
    CHECK_EQ(info.requester_id, 0x0456);
    CHECK_EQ(info.tag, 0x78);
    CHECK_EQ(refusal[6] >> 5, 1);                         /* completion status: Unsupported Request */
    CHECK_EQ(load_u16_be(refusal + 4), 0x0100);           /* the completer */
    CHECK_EQ(refusal[1], 0);
    CHECK_EQ(refusal[2] & 0x30, 0);

    /* Every combination of T9, T8, traffic class and the three attribute bits comes back as it went. */
    for (unsigned v = 0; v < 256; v++) {
        unsigned tag = (v & 3) << 8 | 0xAB, tc = (v >> 2) & 7, attr = (v >> 5) & 7;
        n = tlp_build_mrd(tlp, 0x0456, 0xAB, 0x1000, 1);
        tlp[1] = (uint8_t)((tag >> 9 & 1) << 7 | tc << 4 | (tag >> 8 & 1) << 3 | (attr >> 2) << 2);
        tlp[2] = (uint8_t)(tlp[2] | (attr & 3) << 4);
        CHECK(tlp_parse(tlp, n, &request));
        CHECK_EQ(request.tag, tag);
        CHECK_EQ(request.traffic_class, tc);
        CHECK_EQ(request.attributes, attr);
        tlp_build_refusal(refusal, 0x0100, &request);
        CHECK(tlp_parse(refusal, 12, &info));
        CHECK_EQ(info.tag, tag);                          /* a requester using 10-bit tags can match it */
        CHECK_EQ(info.traffic_class, tc);
        CHECK_EQ(info.attributes, attr);
        CHECK_EQ(refusal[1] & 0x03, 0);                   /* LN and TH clear */
        CHECK_EQ(refusal[2] & 0xC3, 0);                   /* no digest, not poisoned, no data */
    }
}

/** tlp_parse insists on the exact length, and sorts every kind the policy tells apart. */
static void test_parse_kinds_and_lengths(void)
{
    tlp_info_t info;
    unsigned   n = tlp_build_mwr(tlp, 0, 0, 0x1000, payload, 32);
    CHECK(!tlp_parse(tlp, n - 4, &info));
    CHECK(!tlp_parse(tlp, n + 4, &info));
    CHECK(!tlp_parse(tlp, 8, &info));
    CHECK(tlp_parse(tlp, n, &info));

    static const struct { uint8_t byte0; tlp_kind_t kind; bool non_posted; } kinds[] = {
        { 0x00, TLP_MRD, true },   { 0x20, TLP_MRD, true },  { 0x01, TLP_MRD, true },       /* MRd, MRd64, MRdLk */
        { 0x40, TLP_MWR, false },  { 0x60, TLP_MWR, false },
        { 0x02, TLP_IO, true },    { 0x42, TLP_IO, true },
        { 0x04, TLP_CFG, true },   { 0x44, TLP_CFG, true },  { 0x05, TLP_CFG, true },
        { 0x0A, TLP_CPL, false },  { 0x4A, TLP_CPL, false }, { 0x0B, TLP_CPL, false },
        { 0x30, TLP_MSG, false },  { 0x34, TLP_MSG, false }, { 0x73, TLP_MSG, false },
        { 0x4C, TLP_ATOMIC, true }, { 0x6C, TLP_ATOMIC, true },                              /* FetchAdd, 32 and 64-bit address */
        { 0x4D, TLP_ATOMIC, true }, { 0x4E, TLP_ATOMIC, true },                              /* Swap, CAS */
        { 0x5B, TLP_ATOMIC, true }, { 0x7B, TLP_ATOMIC, true },                              /* DMWr */
        { 0x0C, TLP_OTHER, false }, { 0x1B, TLP_OTHER, false },                              /* the same types without data */
        { 0x5F, TLP_OTHER, false },
    };
    for (size_t i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
        memset(tlp, 0, sizeof tlp);
        tlp[0] = kinds[i].byte0;
        tlp[3] = 1;
        CHECK(tlp_parse(tlp, tlp_total_bytes(tlp), &info));
        CHECK_MSG(info.kind == kinds[i].kind, "byte 0x%02x sorted as %d", kinds[i].byte0, (int)info.kind);
        CHECK_EQ(info.non_posted, kinds[i].non_posted);
    }

    /* An atomic carries an address, read from the header as a memory request's is. */
    memset(tlp, 0, sizeof tlp);
    tlp[0] = 0x6E;                                        /* CAS, 64-bit address */
    tlp[3] = 4;                                           /* two 64-bit operands */
    store_u64_be(tlp + 8, UINT64_C(0x0000004512345678));
    CHECK(tlp_parse(tlp, tlp_total_bytes(tlp), &info));
    CHECK_EQ(info.kind, TLP_ATOMIC);
    CHECK_EQ(info.payload_bytes, 16);
    CHECK(info.address == UINT64_C(0x0000004512345678));
}

static const test_case_t tests[] = {
    TEST(test_total_bytes),
    TEST(test_build_and_parse),
    TEST(test_refusal),
    TEST(test_parse_kinds_and_lengths),
};

TEST_MAIN(tests)
