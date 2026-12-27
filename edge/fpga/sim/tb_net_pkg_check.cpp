// tb_net_pkg_check.cpp -- the 8B/10B code and the frame check sequence of rtl/net/net_pkg.sv,
// through sim/net_pkg_check.sv, against the tables of IEEE 802.3 clause 36 as sim/net_model.h
// writes them out.
//
// The tables in net_model.h were typed in, so the first tests check them against what the
// standard says of the code as a whole: every code group has four, five or six ones; no two
// bytes share a code group; no run of more than five equal bits appears, within a code group or
// across two; the comma appears only in K28.1, K28.5 and K28.7, and across a boundary only next
// to K28.7; and a list of code groups known by heart.  A mistyped entry breaks one of these.
// The remaining tests compare the package with the tables: every byte and special code group at
// both disparities, and every ten-bit value decoded at both.

#include <cstring>
#include <vector>

#include "Vnet_pkg_check.h"
#include "net_model.h"
#include "tb_common.h"

static Vnet_pkg_check *top;

// Every code group there is: 256 data bytes and 12 special ones.
struct Group {
    uint8_t value;
    bool    special;
};
static std::vector<Group> all_groups()
{
    std::vector<Group> groups;
    for (unsigned value = 0; value < 256; value++) {
        groups.push_back({(uint8_t)value, false});
    }
    for (const net::Special &s : net::SPECIAL) {
        groups.push_back({s.value, true});
    }
    return groups;
}

// The seven bits a b c d e i f of a comma at bit `start` of `bits`.
static bool comma_at(uint32_t bits, unsigned start)
{
    unsigned seven = (bits >> start) & 0x7F;
    return seven == net::bits_of("0011111") || seven == net::bits_of("1100000");
}

// The tables themselves: the weight of each code group, and that the two columns of a byte are
// the same code group or each other's complement.
static void test_tables_balance()
{
    for (const Group &g : all_groups()) {
        unsigned negative = net::encode(g.value, g.special, false), positive = net::encode(g.value, g.special, true);
        unsigned ones = net::ones_of(negative);
        TB_CHECK_MSG(ones == 5 || ones == 6, "%s 0x%02x at a negative disparity has %u ones", g.special ? "K" : "D",
                     g.value, ones);
        ones = net::ones_of(positive);
        TB_CHECK_MSG(ones == 5 || ones == 4, "%s 0x%02x at a positive disparity has %u ones", g.special ? "K" : "D",
                     g.value, ones);
        // Each sub-block is the same in both columns or its own complement, and a code group
        // with more ones in one column has more zeros in the other.  The special code groups
        // are complements throughout.  (Dx.7 has two forms of its last four bits, and six
        // bytes use one form in each column.)
        TB_CHECK((positive & 0x3F) == (negative & 0x3F) || (positive & 0x3F) == (~negative & 0x3F));
        if (g.special || g.value >> 5 != 7) {
            TB_CHECK((positive >> 6) == (negative >> 6) || (positive >> 6) == ((~negative >> 6) & 0xF));
        }
        TB_CHECK_EQ(net::ones_of(negative) == 6, net::ones_of(positive) == 4);
        if (g.special) {
            TB_CHECK_EQ(positive, ~negative & 0x3FF);
        }
        // The disparity after: flipped by an unbalanced code group, kept by a balanced one.
        TB_CHECK_EQ(net::disparity_after(negative, false), net::ones_of(negative) == 6);
        TB_CHECK_EQ(net::disparity_after(positive, true), net::ones_of(positive) != 4);
    }
}

// No two bytes share a code group.
static void test_tables_distinct()
{
    std::vector<int> owner(1024, -1);
    std::vector<Group> groups = all_groups();
    unsigned used = 0;
    for (size_t n = 0; n < groups.size(); n++) {
        for (unsigned column = 0; column < 2; column++) {
            unsigned code = net::encode(groups[n].value, groups[n].special, column != 0);
            TB_CHECK_MSG(owner[code] == -1 || owner[code] == (int)n, "code group 0x%03x stands for two bytes", code);
            used += owner[code] == -1;
            owner[code] = (int)n;
        }
    }
    // 268 names; those with two different columns use two of the 1,024 values.
    unsigned expected = 0;
    for (const Group &g : groups) {
        expected += net::encode(g.value, g.special, false) == net::encode(g.value, g.special, true) ? 1 : 2;
    }
    TB_CHECK_EQ(used, expected);
}

// Any two code groups that can follow each other: no run of more than five equal bits, and no
// comma except in K28.1, K28.5 and K28.7 or beside K28.7.
static void test_tables_runs_and_commas()
{
    std::vector<Group> groups = all_groups();
    for (const Group &first : groups) {
        for (unsigned column = 0; column < 2; column++) {
            unsigned a      = net::encode(first.value, first.special, column != 0);
            bool     middle = net::disparity_after(a, column != 0);
            bool     a_has_comma = first.special && (first.value == 0x3C || first.value == 0xBC || first.value == 0xFC);
            for (unsigned start = 0; start <= 3; start++) {
                TB_CHECK_MSG(comma_at(a, start) == (a_has_comma && start == 0), "a comma at bit %u of %s 0x%02x", start,
                             first.special ? "K" : "D", first.value);
            }
            for (const Group &second : groups) {
                unsigned b    = net::encode(second.value, second.special, middle);
                uint32_t both = a | b << 10;
                unsigned run  = 1, longest = 1;
                for (unsigned n = 1; n < 20; n++) {
                    run     = ((both >> n) & 1) == ((both >> (n - 1)) & 1) ? run + 1 : 1;
                    longest = run > longest ? run : longest;
                }
                TB_CHECK_MSG(longest <= 5, "a run of %u in %s 0x%02x then %s 0x%02x", longest, first.special ? "K" : "D",
                             first.value, second.special ? "K" : "D", second.value);
                bool k28_7 = (first.special && first.value == 0xFC) || (second.special && second.value == 0xFC);
                for (unsigned start = 4; start < 10; start++) {
                    TB_CHECK_MSG(!comma_at(both, start) || k28_7, "a comma across %s 0x%02x and %s 0x%02x",
                                 first.special ? "K" : "D", first.value, second.special ? "K" : "D", second.value);
                }
            }
        }
    }
}

// Code groups known by heart, as the standard prints them: a b c d e i, then f g h j.
static void test_tables_known()
{
    struct Known {
        uint8_t     value;
        bool        special, disparity;
        const char *six, *four;
    };
    static const Known known[] = {
        {0x00, false, false, "100111", "0100"},        // D0.0
        {0x00, false, true, "011000", "1011"},
        {0xB5, false, false, "101010", "1010"},        // D21.5: ones and zeros in turn
        {0xB5, false, true, "101010", "1010"},
        {0x4A, false, false, "010101", "0101"},        // D10.2
        {0xC5, false, false, "101001", "0110"},        // D5.6, of the idle pair /I1/
        {0x50, false, false, "011011", "0101"},        // D16.2, of the idle pair /I2/
        {0x50, false, true, "100100", "0101"},
        {0x42, false, false, "101101", "0101"},        // D2.2, of a configuration set
        {0x55, false, false, "101010", "0101"},        // D21.2: the preamble's 0x55
        {0xD5, false, false, "101010", "0110"},        // D21.6: the start delimiter's 0xD5
        {0xFF, false, false, "101011", "0001"},        // D31.7
        {0xFF, false, true, "010100", "1110"},
        {0xF1, false, false, "100011", "0111"},        // D17.7: the other form of Dx.7
        {0xEB, false, true, "110100", "1000"},         // D11.7
        {0x67, false, false, "111000", "1100"},        // D7.3
        {0x67, false, true, "000111", "0011"},
        {0xBC, true, false, "001111", "1010"},         // K28.5, the comma
        {0xBC, true, true, "110000", "0101"},
        {0xFB, true, false, "110110", "1000"},         // K27.7, /S/
        {0xFD, true, false, "101110", "1000"},         // K29.7, /T/
        {0xF7, true, false, "111010", "1000"},         // K23.7, /R/
        {0xFE, true, false, "011110", "1000"},         // K30.7, /V/
    };
    for (const Known &k : known) {
        unsigned want = net::bits_of(k.six) | net::bits_of(k.four) << 6;
        TB_CHECK_MSG(net::encode(k.value, k.special, k.disparity) == want, "%s 0x%02x at disparity %d: got 0x%03x, want 0x%03x",
                     k.special ? "K" : "D", k.value, (int)k.disparity, net::encode(k.value, k.special, k.disparity), want);
    }
    // The idle pair leaves the disparity negative, whatever it was.
    for (unsigned column = 0; column < 2; column++) {
        net::Line line;
        line.disparity = column != 0;
        line.idle(1);
        TB_CHECK(!line.disparity);
    }
}

// The package's encoder: every code group at both disparities.
static void test_encode()
{
    unsigned checked = 0;
    for (const Group &g : all_groups()) {
        for (unsigned column = 0; column < 2; column++) {
            top->value     = g.value;
            top->special   = g.special;
            top->disparity = column;
            top->eval();
            unsigned want = net::encode(g.value, g.special, column != 0);
            TB_CHECK_MSG((top->encoded & 0x3FFu) == want, "%s 0x%02x at disparity %u: got 0x%03x, want 0x%03x",
                         g.special ? "K" : "D", g.value, column, top->encoded & 0x3FFu, want);
            TB_CHECK_EQ(top->encoded >> 10, net::disparity_after(want, column != 0));
            checked++;
        }
    }
    TB_CHECK_EQ(checked, 536);
    for (unsigned value = 0; value < 256; value++) {
        top->value = value;
        top->eval();
        TB_CHECK_EQ(top->value_is_special, net::is_special((uint8_t)value));
    }
}

// The package's decoder: every ten bits at both disparities.
static void test_decode()
{
    unsigned valid = 0, known = 0;
    for (unsigned code = 0; code < 1024; code++) {
        for (unsigned column = 0; column < 2; column++) {
            top->code      = code;
            top->disparity = column;
            top->eval();
            net::Decoded want = net::decode(code, column != 0);
            TB_CHECK_MSG(((top->decoded >> 9) & 1u) == want.valid, "0x%03x at disparity %u: valid %u, want %d", code, column,
                         (top->decoded >> 9) & 1u, (int)want.valid);
            if (want.known) {
                TB_CHECK_MSG((top->decoded & 0xFFu) == want.value && ((top->decoded >> 8) & 1u) == want.special,
                             "0x%03x at disparity %u: got %s 0x%02x, want %s 0x%02x", code, column,
                             (top->decoded >> 8) & 1u ? "K" : "D", top->decoded & 0xFFu, want.special ? "K" : "D", want.value);
            }
            TB_CHECK_EQ(top->decoded >> 10, net::disparity_after(code, column != 0));
            valid += want.valid;
            known += want.known;
        }
    }
    // Each of the 268 names is valid in one column at each disparity.
    TB_CHECK_EQ(valid, 536);
    std::printf("    %u of 1,024 ten-bit values are code groups\n", known / 2);
}

// The check sequence: the value everyone knows, random bytes, and what is left after a frame
// and its check sequence.
static void test_crc()
{
    auto check_of = [](const uint8_t *bytes, size_t length, bool complement) {
        uint32_t crc = 0xFFFFFFFFu;
        for (size_t n = 0; n < length; n++) {
            top->crc   = crc;
            top->value = bytes[n];
            top->eval();
            crc = top->crc_next;
        }
        return complement ? ~crc : crc;
    };
    const char *digits = "123456789";
    TB_CHECK_EQ(net::fcs((const uint8_t *)digits, 9), 0xCBF43926u);
    TB_CHECK_EQ(check_of((const uint8_t *)digits, 9, true), 0xCBF43926u);

    tb::Rng rng(31);
    for (unsigned run = 0; run < 200; run++) {
        std::vector<uint8_t> frame(1 + rng.below(1600));
        rng.fill(frame.data(), frame.size());
        TB_CHECK_EQ(check_of(frame.data(), frame.size(), true), net::fcs(frame.data(), frame.size()));
        std::vector<uint8_t> whole = net::with_fcs(frame);
        TB_CHECK_EQ(check_of(whole.data(), whole.size(), false), top->crc_residue);
        whole[rng.below((uint32_t)whole.size())] ^= (uint8_t)(1u << rng.below(8));
        TB_CHECK(check_of(whole.data(), whole.size(), false) != top->crc_residue);
    }
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top = new Vnet_pkg_check(tb::context.get());
    tb::run("test_tables_balance", test_tables_balance);
    tb::run("test_tables_distinct", test_tables_distinct);
    tb::run("test_tables_runs_and_commas", test_tables_runs_and_commas);
    tb::run("test_tables_known", test_tables_known);
    tb::run("test_encode", test_encode);
    tb::run("test_decode", test_decode);
    tb::run("test_crc", test_crc);
    top->final();
    delete top;
    return tb::finish();
}
