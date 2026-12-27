// net_model.h -- what the testbenches of rtl/net compare the modules with: the 8B/10B code of
// IEEE 802.3 clause 36 written out as its tables, the code groups a 1000BASE-X sender puts on
// the fiber for frames and idle, the frame check sequence, and the Ethernet, IPv4 and UDP
// headers of a packet's frame.
//
// The tables are written here as the standard prints them, a column for each running
// disparity, and not as rtl/net/net_pkg.sv works them out, so that a mistake in one is not
// repeated in the other.  tb_net_pkg_check.cpp also checks them against what the standard says
// of the code as a whole.
//
// A code group is ten bits, a b c d e i f g h j, sent in that order: here bit 0 is a.  A running
// disparity is false when negative and true when positive.

#ifndef NET_MODEL_H
#define NET_MODEL_H

#include <cstddef>
#include <cstdint>
#include <vector>

namespace net {

// ---------------------------------------------------------------------------------------------
// The code.

// Table 36-1, the first six bits (a b c d e i) of D0 to D31: the column for a negative running
// disparity, then the one for a positive.
static const char *const SIX[32][2] = {
    {"100111", "011000"}, {"011101", "100010"}, {"101101", "010010"}, {"110001", "110001"},
    {"110101", "001010"}, {"101001", "101001"}, {"011001", "011001"}, {"111000", "000111"},
    {"111001", "000110"}, {"100101", "100101"}, {"010101", "010101"}, {"110100", "110100"},
    {"001101", "001101"}, {"101100", "101100"}, {"011100", "011100"}, {"010111", "101000"},
    {"011011", "100100"}, {"100011", "100011"}, {"010011", "010011"}, {"110010", "110010"},
    {"001011", "001011"}, {"101010", "101010"}, {"011010", "011010"}, {"111010", "000101"},
    {"110011", "001100"}, {"100110", "100110"}, {"010110", "010110"}, {"110110", "001001"},
    {"001110", "001110"}, {"101110", "010001"}, {"011110", "100001"}, {"101011", "010100"},
};

// The last four bits (f g h j) of Dx.0 to Dx.7, by the running disparity after the first six.
static const char *const FOUR[8][2] = {
    {"1011", "0100"}, {"1001", "1001"}, {"0101", "0101"}, {"1100", "0011"},
    {"1101", "0010"}, {"1010", "1010"}, {"0110", "0110"}, {"1110", "0001"},
};
// The other form of Dx.7: after a negative disparity for x = 17, 18, 20, after a positive for
// x = 11, 13, 14.
static const char *const FOUR_A7[2] = {"0111", "1000"};

// Table 36-2, the twelve special code groups.
struct Special {
    uint8_t     value;
    const char *negative, *positive;
};
static const Special SPECIAL[12] = {
    {0x1C, "0011110100", "1100001011"},   // K28.0
    {0x3C, "0011111001", "1100000110"},   // K28.1
    {0x5C, "0011110101", "1100001010"},   // K28.2
    {0x7C, "0011110011", "1100001100"},   // K28.3
    {0x9C, "0011110010", "1100001101"},   // K28.4
    {0xBC, "0011111010", "1100000101"},   // K28.5
    {0xDC, "0011110110", "1100001001"},   // K28.6
    {0xFC, "0011111000", "1100000111"},   // K28.7
    {0xF7, "1110101000", "0001010111"},   // K23.7
    {0xFB, "1101101000", "0010010111"},   // K27.7
    {0xFD, "1011101000", "0100010111"},   // K29.7
    {0xFE, "0111101000", "1000010111"},   // K30.7
};

const uint8_t K28_5 = 0xBC, K27_7 = 0xFB, K29_7 = 0xFD, K23_7 = 0xF7, K30_7 = 0xFE;
const uint8_t D5_6 = 0xC5, D16_2 = 0x50, D21_5 = 0xB5;

// The bits of a string such as "100111", its first character in bit 0.
inline unsigned bits_of(const char *text)
{
    unsigned bits = 0;
    for (unsigned n = 0; text[n] != 0; n++) {
        bits |= (unsigned)(text[n] == '1') << n;
    }
    return bits;
}

inline unsigned ones_of(unsigned bits)
{
    unsigned ones = 0;
    for (; bits != 0; bits >>= 1) {
        ones += bits & 1;
    }
    return ones;
}

// The running disparity after a sub-block of `length` bits (36.2.4.4): positive after more ones
// or 000111 or 0011, negative after more zeros or 111000 or 1100, else as it was.
inline bool disparity_after_block(unsigned bits, unsigned length, bool disparity)
{
    unsigned ones = ones_of(bits);
    if (2 * ones > length) {
        return true;
    }
    if (2 * ones < length) {
        return false;
    }
    if (bits == bits_of(length == 6 ? "000111" : "0011")) {
        return true;
    }
    if (bits == bits_of(length == 6 ? "111000" : "1100")) {
        return false;
    }
    return disparity;
}

// The running disparity after any ten bits.
inline bool disparity_after(unsigned code, bool disparity)
{
    return disparity_after_block(code >> 6, 4, disparity_after_block(code & 0x3F, 6, disparity));
}

// The code group of a byte at a running disparity.  `special` asks for the special code group
// of that name, which must be one of the twelve.
inline unsigned encode(uint8_t value, bool special, bool disparity)
{
    if (special) {
        for (const Special &s : SPECIAL) {
            if (s.value == value) {
                return bits_of(disparity ? s.positive : s.negative);
            }
        }
        return 0x3FF;   // no such code group
    }
    unsigned x = value & 31, y = value >> 5;
    unsigned six    = bits_of(SIX[x][disparity]);
    bool     middle = disparity_after_block(six, 6, disparity);
    bool     other  = y == 7 && (middle ? (x == 11 || x == 13 || x == 14) : (x == 17 || x == 18 || x == 20));
    unsigned four   = bits_of(other ? FOUR_A7[middle] : FOUR[y][middle]);
    return six | four << 6;
}

inline bool is_special(uint8_t value)
{
    for (const Special &s : SPECIAL) {
        if (s.value == value) {
            return true;
        }
    }
    return false;
}

// What ten received bits stand for at a running disparity, found by looking through every code
// group there is.  `valid` is false for bits that are no code group of that disparity's column;
// `known` says that they are a code group of either column, and then `value` and `special`
// are its.
struct Decoded {
    bool    known, valid, special;
    uint8_t value;
};
inline Decoded decode(unsigned code, bool disparity)
{
    Decoded d = {false, false, false, 0};
    for (unsigned special = 0; special < 2; special++) {
        for (unsigned value = 0; value < 256; value++) {
            if (special != 0 && !is_special((uint8_t)value)) {
                continue;
            }
            for (unsigned column = 0; column < 2; column++) {
                if (encode((uint8_t)value, special != 0, column != 0) == code) {
                    d.known   = true;
                    d.special = special != 0;
                    d.value   = (uint8_t)value;
                    d.valid   = d.valid || (column != 0) == disparity;
                }
            }
        }
    }
    return d;
}

// ---------------------------------------------------------------------------------------------
// The line: the code groups a sender puts on the fiber (36.2.5.2.1, without autonegotiation).

struct Line {
    bool                  disparity = false;
    std::vector<uint16_t> groups;

    void put(uint8_t value, bool special)
    {
        unsigned code = encode(value, special, disparity);
        disparity     = disparity_after(code, disparity);
        groups.push_back((uint16_t)code);
    }
    // Idle pairs: the comma, then D5.6 if the disparity is positive (which makes it negative) or
    // D16.2 if it is negative (which keeps it).
    void idle(unsigned pairs)
    {
        for (unsigned n = 0; n < pairs; n++) {
            bool positive = disparity;
            put(K28_5, true);
            put(positive ? D5_6 : D16_2, false);
        }
    }
    // A frame, from its preamble to its check sequence: /S/ in place of the first byte, the
    // rest, /T/, /R/, and one more /R/ if the idle after it would not start in an even
    // position.  It starts in an even position.
    void frame(const std::vector<uint8_t> &bytes)
    {
        put(K27_7, true);
        for (size_t n = 1; n < bytes.size(); n++) {
            put(bytes[n], false);
        }
        put(K29_7, true);
        put(K23_7, true);
        if (groups.size() % 2 != 0) {
            put(K23_7, true);
        }
    }
};

// ---------------------------------------------------------------------------------------------
// Frames.

// The frame check sequence of `length` bytes (clause 3.2.9): CRC-32, one bit at a time.
inline uint32_t fcs(const uint8_t *bytes, size_t length)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t n = 0; n < length; n++) {
        crc ^= bytes[n];
        for (int bit_index = 0; bit_index < 8; bit_index++) {
            crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
        }
    }
    return ~crc;
}

// The frame with its check sequence after it, low byte first.
inline std::vector<uint8_t> with_fcs(std::vector<uint8_t> frame)
{
    uint32_t check = fcs(frame.data(), frame.size());
    for (int n = 0; n < 4; n++) {
        frame.push_back((uint8_t)(check >> (8 * n)));
    }
    return frame;
}

// The frame with the preamble and start delimiter before it; `preamble` is the number of 0x55
// bytes, seven as a MAC sends it.
inline std::vector<uint8_t> with_preamble(const std::vector<uint8_t> &frame, unsigned preamble = 7)
{
    std::vector<uint8_t> all(preamble, 0x55);
    all.push_back(0xD5);
    all.insert(all.end(), frame.begin(), frame.end());
    return all;
}

// The ones' complement sum of 16-bit words, high byte first, that the IPv4 and UDP checksums
// use; an odd last byte counts as a high byte.
inline uint16_t ones_sum(const uint8_t *bytes, size_t length, uint32_t start = 0)
{
    uint32_t sum = start;
    for (size_t n = 0; n < length; n++) {
        sum += (n % 2 == 0) ? (uint32_t)bytes[n] << 8 : bytes[n];
    }
    while (sum >> 16 != 0) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)sum;
}

// The addresses and ports of a datagram, as numbers: 0x020000000001 is 02:00:00:00:00:01 and
// 0xC0000201 is 192.0.2.1.
struct Addresses {
    uint64_t mac_destination, mac_source;
    uint32_t ip_source, ip_destination;
    uint16_t port_source, port_destination;
    uint8_t  time_to_live;
};

// The frame of a UDP datagram, from the destination address to the payload's last byte:
// Ethernet (14 bytes), IPv4 without options, identification 0, don't fragment (20), UDP (8).
// `udp_checksum` chooses a computed UDP checksum or none (0).
inline std::vector<uint8_t> udp_frame(const Addresses &a, const uint8_t *payload, size_t length, bool udp_checksum)
{
    std::vector<uint8_t> f;
    for (int n = 5; n >= 0; n--) {
        f.push_back((uint8_t)(a.mac_destination >> (8 * n)));
    }
    for (int n = 5; n >= 0; n--) {
        f.push_back((uint8_t)(a.mac_source >> (8 * n)));
    }
    f.push_back(0x08);
    f.push_back(0x00);
    size_t   ip        = f.size();
    uint16_t ip_length = (uint16_t)(28 + length), udp_length = (uint16_t)(8 + length);
    const uint8_t ip_header[20] = {0x45,
                                   0x00,
                                   (uint8_t)(ip_length >> 8),
                                   (uint8_t)ip_length,
                                   0x00,
                                   0x00,
                                   0x40,
                                   0x00,
                                   a.time_to_live,
                                   17,
                                   0x00,
                                   0x00,
                                   (uint8_t)(a.ip_source >> 24),
                                   (uint8_t)(a.ip_source >> 16),
                                   (uint8_t)(a.ip_source >> 8),
                                   (uint8_t)a.ip_source,
                                   (uint8_t)(a.ip_destination >> 24),
                                   (uint8_t)(a.ip_destination >> 16),
                                   (uint8_t)(a.ip_destination >> 8),
                                   (uint8_t)a.ip_destination};
    f.insert(f.end(), ip_header, ip_header + 20);
    uint16_t ip_check = (uint16_t)~ones_sum(&f[ip], 20);
    f[ip + 10]        = (uint8_t)(ip_check >> 8);
    f[ip + 11]        = (uint8_t)ip_check;
    size_t udp        = f.size();
    const uint8_t udp_header[8] = {(uint8_t)(a.port_source >> 8),      (uint8_t)a.port_source,
                                   (uint8_t)(a.port_destination >> 8), (uint8_t)a.port_destination,
                                   (uint8_t)(udp_length >> 8),         (uint8_t)udp_length,
                                   0x00,                               0x00};
    f.insert(f.end(), udp_header, udp_header + 8);
    f.insert(f.end(), payload, payload + length);
    if (udp_checksum) {
        // Over the two addresses, the protocol, the UDP length, the UDP header and the payload.
        uint32_t pseudo = ones_sum(&f[ip + 12], 8) + 17u + udp_length;
        uint16_t check  = (uint16_t)~ones_sum(&f[udp], 8 + length, pseudo);
        if (check == 0) {
            check = 0xFFFF;   // 0 would mean "none"
        }
        f[udp + 6] = (uint8_t)(check >> 8);
        f[udp + 7] = (uint8_t)check;
    }
    return f;
}

}  // namespace net

#endif  // NET_MODEL_H
