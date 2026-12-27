/*
 * gen_pkg.c -- prints the RTL package cds_edge_pkg.sv, the FPGA's copy of the
 * C constants, so that no number is typed into the RTL by hand.
 *
 * A package is for one end of the link at one pair of packet rates.  TX_
 * constants describe the channel that end sends, RX_ constants the channel it
 * receives, worked out as peer_start() does.  The rest come from constants.h,
 * exchange.h, schedule.h, kdf.h, wire.h, block.h, keyframe.h and the
 * primitives' headers.
 * Compiling this file also checks every _Static_assert in those headers.
 *
 * It refuses (exit status 1) any configuration that peer_start() refuses, and
 * any packet rate at which the largest snapshot could not cross its link in
 * the time the engine prepares an era ahead.  Quantum-safe mode only: the
 * FPGA does not build classical mode.
 *
 * Usage: gen_pkg --role enclave|external [--pps N] [--peer-pps N] > cds_edge_pkg.sv
 *        A rate not given is the channel's preset.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "block.h"
#include "chacha20.h"
#include "chacha20poly1305.h"
#include "channel.h"
#include "constants.h"
#include "era.h"
#include "exchange.h"
#include "gf256.h"
#include "hkdf_sha256.h"
#include "kdf.h"
#include "keyframe.h"
#include "poly1305.h"
#include "rs.h"
#include "sha256.h"
#include "schedule.h"
#include "session.h"
#include "wire.h"

/* The queues on the sending side of two fixed-rate links.  No header that this file can include
 * has them: they are LINKS_QUEUE_MAX of edge/tests/engine_io_links.h (the engine's queue of era
 * keys in the C model of the links) and OBJECT_RING_SLOTS of peer.h (the receive side's ring of
 * key objects).  sim/link_model.c includes both headers, and tb_fixed_rate_link.cpp checks these
 * values against them. */
enum {
    LINK_KEY_SEND_QUEUE    = 16,
    LINK_OBJECT_SEND_QUEUE = 8
};

/* Prints one line of the package: type, name, value, and a comment if there is one. */
static void line(const char *type, const char *name, const char *value, const char *comment)
{
    printf("    localparam %-16s %-26s = %s;%s%s\n", type, name, value, *comment ? "  // " : "", comment);
}

/* A number that fits 32 bits. */
static void put(const char *name, unsigned long value, const char *comment)
{
    char text[32];
    snprintf(text, sizeof text, "%lu", value);
    line("int unsigned", name, text, comment);
}

/* A number that may need 64 bits. */
static void put64(const char *name, unsigned long long value, const char *comment)
{
    char text[32];
    snprintf(text, sizeof text, "%llu", value);
    line("longint unsigned", name, text, comment);
}

/* An HKDF label with character i in bits 8*i +: 8, as hkdf_sha256.info takes it, then its length as
 * NAME_BYTES.  The comment gives the label as text. */
static void put_label(const char *name, const char *label, const char *comment)
{
    char   type[32], text[2 * 64 + 16], note[128], length_name[64];
    size_t length = strlen(label), at;
    snprintf(type, sizeof type, "logic [%zu:0]", 8 * length - 1);
    at = (size_t)snprintf(text, sizeof text, "%zu'h", 8 * length);
    for (size_t i = length; i > 0; i--) {
        at += (size_t)snprintf(text + at, sizeof text - at, "%02x", (unsigned char)label[i - 1]);
    }
    snprintf(note, sizeof note, "\"%s\" (%s)", label, comment);
    line(type, name, text, note);
    snprintf(length_name, sizeof length_name, "%s_BYTES", name);
    put(length_name, (unsigned long)length, "");
}

static void section(const char *title)
{
    printf("\n    // %s\n", title);
}

/* The time `packets` packets take at `pps`: the sender averages exactly 10^9 / pps ns per packet. */
static unsigned long long packets_ns(unsigned long long packets, long pps)
{
    return packets * NANOSECONDS_PER_SECOND / (unsigned long long)pps;
}

/* One channel's constants, each name prefixed "TX_" or "RX_". */
static void put_channel(const char *prefix, const channel_t *channel, long pps, unsigned key_rows, unsigned cycle)
{
    struct {
        const char   *name;
        unsigned long value;
        const char   *comment;
    } rows[] = {
        {"PACKET_BYTES", channel->packet_bytes, "every packet's length"},
        {"PAYLOAD_BYTES", channel->payload_bytes, "the symbol: the packet less header and tag"},
        {"APP_PER_SYMBOL", channel->app_per_symbol, "data bytes a symbol can carry"},
        {"FRAG_PER_SYMBOL", channel->frag_per_symbol, "key-frame bytes a symbol can carry"},
        {"K", channel->k, "source symbols per block"},
        {"R", channel->r, "repair symbols per block"},
        {"M", channel->m, "packets per block: k + r"},
        {"KEY_ROWS", key_rows, "source rows of each block that carry key frames"},
        {"ERA_BLOCKS", channel->era_blocks, "blocks per era at this rate"},
        {"CAROUSEL_FRAGS", cycle, "key frames in one pass of the carousel: an EK and two CTs"},
        {"PPS", (unsigned long)pps, "packets per second"},
    };
    char name[64];
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        snprintf(name, sizeof name, "%s_%s", prefix, rows[i].name);
        put(name, rows[i].value, rows[i].comment);
    }
    snprintf(name, sizeof name, "%s_ERA_PACKETS", prefix);
    put64(name, era_packets(channel), "packets per era: m * era_blocks");
    snprintf(name, sizeof name, "%s_ERA_NS", prefix);
    put64(name, packets_ns(era_packets(channel), pps), "one era's time");
}

/* A packet rate from the command line; exits if it is not a whole number in range. */
static long rate_from(const char *option, const char *text)
{
    char *end;
    long  value = strtol(text, &end, 10);
    if (*text == '\0' || *end != '\0' || value < PACKETS_PER_SECOND_MIN || value > PACKETS_PER_SECOND_MAX) {
        fprintf(stderr, "gen_pkg: %s must be a number from %d to %d\n", option, PACKETS_PER_SECOND_MIN,
                PACKETS_PER_SECOND_MAX);
        exit(2);
    }
    return value;
}

int main(int argc, char **argv)
{
    const link_mode_t mode      = MODE_PQ;
    const char       *role_name = NULL;
    long              pps = 0, peer_pps = 0;
    bool              usage_error = false;
    for (int i = 1; i < argc && !usage_error; i++) {
        bool has_value = i + 1 < argc;
        if (strcmp(argv[i], "--role") == 0 && has_value) {
            role_name = argv[++i];
        } else if (strcmp(argv[i], "--pps") == 0 && has_value) {
            pps = rate_from("--pps", argv[++i]);
        } else if (strcmp(argv[i], "--peer-pps") == 0 && has_value) {
            peer_pps = rate_from("--peer-pps", argv[++i]);
        } else {
            usage_error = true;
        }
    }
    bool enclave  = role_name != NULL && strcmp(role_name, "enclave") == 0;
    bool external = role_name != NULL && strcmp(role_name, "external") == 0;
    if (usage_error || !(enclave || external)) {
        fprintf(stderr, "usage: gen_pkg --role enclave|external [--pps N] [--peer-pps N] > cds_edge_pkg.sv\n");
        return 2;
    }
    role_t role = enclave ? ROLE_ENCLAVE : ROLE_EXTERNAL;

    /* The two channels at their rates, with the checks of configure_channels() in src/peer.c. */
    const channel_t *send_preset = channel_for(role, true), *recv_preset = channel_for(role, false);
    channel_t        tx, rx;
    pps      = pps != 0 ? pps : preset_pps(send_preset);
    peer_pps = peer_pps != 0 ? peer_pps : preset_pps(recv_preset);
    if (!era_channel_at_rate(send_preset, pps, &tx) || !era_channel_at_rate(recv_preset, peer_pps, &rx)) {
        fprintf(stderr, "gen_pkg: a packet rate is too high: an era would need more than %u blocks\n", UINT16_MAX);
        return 1;
    }
    if (tx.packet_bytes == rx.packet_bytes) {
        fprintf(stderr, "gen_pkg: both channels have %u-byte packets; their sizes must differ\n",
                (unsigned)tx.packet_bytes);
        return 1;
    }
    unsigned tx_rows = channel_key_rows(&tx, mode), rx_rows = channel_key_rows(&rx, mode);
    unsigned tx_cycle = era_carousel_fragments(&tx, mode), rx_cycle = era_carousel_fragments(&rx, mode);
    if (tx.era_blocks * tx_rows < 2 * tx_cycle || rx.era_blocks * rx_rows < 2 * rx_cycle) {
        fprintf(stderr, "gen_pkg: an era has too few key rows for two passes of the carousel\n");
        return 1;
    }

    /* The largest snapshot (as era_snapshot_t: era, two keys, then each fragment's length and bytes) must
     * cross its link, one piece per slot, between the engine preparing an era and the era starting. */
    unsigned long      snapshot_bytes = 8 + 32 + 32 + (unsigned long)CAROUSEL_FRAGS_MAX * (2 + FRAG_BODY_BYTES_MAX);
    unsigned long      snapshot_slots = (snapshot_bytes + LINK_PIECE_BYTES - 1) / LINK_PIECE_BYTES;
    unsigned long long ahead_ns       = packets_ns((unsigned long long)PREPARE_AHEAD_BLOCKS * tx.m, pps);
    if (ahead_ns < (unsigned long long)snapshot_slots * LINK_SLOT_NS) {
        fprintf(stderr, "gen_pkg: at %ld packets a second the engine prepares an era %llu us ahead, but the largest "
                        "snapshot takes %lu slots of %d us to cross\n", pps, ahead_ns / 1000, snapshot_slots,
                LINK_SLOT_NS / 1000);
        return 1;
    }

    printf("// cds_edge_pkg.sv -- the constants of the edge link's RTL.\n"
           "//\n"
           "// GENERATED by edge/fpga/gen/gen_pkg.c from the C.  Do not edit: change the C, then run `make fpga-pkg`.\n"
           "//\n"
           "// The %s end, sending %ld and receiving %ld packets a second, quantum-safe mode.\n"
           "// TX_ is the channel this end sends, RX_ the channel it receives.\n"
           "\n"
           "package cds_edge_pkg;\n",
           enclave ? "enclave" : "external", pps, peer_pps);

    section("This end (PROTOCOL-edge.md 3.1)");
    put("ROLE_ENCLAVE", ROLE_ENCLAVE, "");
    put("ROLE_EXTERNAL", ROLE_EXTERNAL, "");
    put("ROLE", role, "this end");

    section("The packet (PROTOCOL-edge.md 1)");
    put("WIRE_VERSION", WIRE_VERSION, "");
    put("RUN_ID_BYTES", RUN_ID_BYTES, "");
    put("COUNTER_BYTES", COUNTER_BYTES, "");
    put("TAG_BYTES", TAG_BYTES, "the AEAD's tag");
    put("RESERVED_BYTES", RESERVED_BYTES, "always 0");
    put("RESERVED2_BYTES", RESERVED2_BYTES, "always 0");
    put("OFFSET_VERSION", OFFSET_VERSION, "");
    put("OFFSET_RESERVED", OFFSET_RESERVED, "");
    put("OFFSET_RUN_ID", OFFSET_RUN_ID, "");
    put("OFFSET_COUNTER", OFFSET_COUNTER, "");
    put("OFFSET_RESERVED2", OFFSET_RESERVED2, "");
    put("HEADER_BYTES", HEADER_BYTES, "");
    put("OFFSET_CIPHERTEXT", OFFSET_CIPHERTEXT, "the sealed symbol follows the header");
    put("AAD_BYTES", AAD_BYTES, "the AEAD's associated data is the header");
    put("OVERHEAD_BYTES", OVERHEAD_BYTES, "header and tag");

    section("What wire_unpack_header returns (wire.h, wire_result_t)");
    put("WIRE_OK", WIRE_OK, "");
    put("WIRE_WRONG_SIZE", WIRE_WRONG_SIZE, "not exactly the channel's packet size");
    put("WIRE_BAD_VERSION", WIRE_BAD_VERSION, "byte 0 is not WIRE_VERSION");
    put("WIRE_BAD_RESERVED", WIRE_BAD_RESERVED, "a reserved byte is not zero");

    section("The symbol (PROTOCOL-edge.md 1)");
    put("SYMBOL_LENGTH_BYTES", SYMBOL_LENGTH_BYTES, "the length field, big-endian");
    put("SYMBOL_HEADER_BYTES", SYMBOL_HEADER_BYTES, "length, then type (1)");
    put("T_APP", T_APP, "type: application data");
    put("T_KEY", T_KEY, "type: a key frame");
    put("T_DUMMY", T_DUMMY, "type: a decoy");

    section("The channel this end sends");
    put_channel("TX", &tx, pps, tx_rows, tx_cycle);
    put("STREAM_BYTES", STREAM_BYTES, "application bytes waiting to be sent");
    put("PREPARE_AHEAD_BLOCKS", PREPARE_AHEAD_BLOCKS, "the engine prepares an era this many blocks early");
    put("COUNTER_RESERVE_LOG2", COUNTER_RESERVE_LOG2, "one raise of the counter limit: 2^22 counters");

    section("The channel this end receives");
    put_channel("RX", &rx, peer_pps, rx_rows, rx_cycle);
    put("REORDER_WINDOW", REORDER_WINDOW, "blocks held beyond the one awaited");
    put("WINDOW_BLOCKS", WINDOW_BLOCKS, "REORDER_WINDOW + 1");
    put("LOSS_TIMEOUT_BLOCKS", LOSS_TIMEOUT_BLOCKS, "blocks of later packets before a block is given up");
    put("REJOIN_BLOCKS", REJOIN_BLOCKS, "a counter jump beyond this restarts the window");
    put("K_MAX", K_MAX, "the most source rows of either channel");
    put("M_MAX", M_MAX, "the most rows of either channel");
    put("KEEP_ERAS", KEEP_ERAS, "peer era keys kept");
    put("STALL_ERAS", STALL_ERAS, "eras without a new era key before the stall alarm");
    put("FLOOD_FACTOR", FLOOD_FACTOR, "");
    put64("RX_FLOOD_FRAMES", (unsigned long long)FLOOD_FACTOR * era_packets(&rx),
          "the flood alarm rises above this many frames in RX_ERA_NS");

    section("What rx_window_insert returns (block.h, rx_insert_t)");
    put("RX_INSERTED", RX_INSERTED, "placed");
    put("RX_LATE", RX_LATE, "its block was already delivered or given up on");
    put("RX_REPEATED", RX_REPEATED, "that row of that block had already arrived");
    put("RX_DRAIN_FIRST", RX_DRAIN_FIRST, "not placed: a complete block must be delivered first");

    section("What rx_window_next returns (block.h, rx_drain_t)");
    put("RX_NOTHING", RX_NOTHING, "the next block is not ready");
    put("RX_DELIVERED", RX_DELIVERED, "a block, every source arrived");
    put("RX_RECOVERED", RX_RECOVERED, "a block, some sources rebuilt from repairs");
    put("RX_LOST", RX_LOST, "a block given up on");
    put("RX_PREJOIN", RX_PREJOIN, "a block given up on that began before this run was joined");

    section("Key frames (PROTOCOL-edge.md 3)");
    put("K_EK", K_EK, "kind");
    put("K_CT", K_CT, "kind");
    put("KF_HEADER_BYTES", KF_HEADER_BYTES, "kind, num, idx, total");
    put("KF_TOTAL_MAX", KF_TOTAL_MAX, "the most fragments of one object");
    put("KEY_OBJ_MAX_BYTES", KEY_OBJ_MAX_BYTES, "the largest key object");
    put("EX_EK_BYTES", exchange_ek_bytes(mode), "an EK");
    put("EX_CT_OBJ_BYTES", 8 + exchange_ct_bytes(mode), "a CT object: the answered EK's era (8), then the CT");
    put("CAROUSEL_FRAGS_MAX", CAROUSEL_FRAGS_MAX, "the most key frames in one carousel pass, any channel");
    put("FRAG_BODY_BYTES_MAX", FRAG_BODY_BYTES_MAX, "the largest key frame, any channel");
    put("REASM_SLOTS", REASM_SLOTS, "objects reassembled at once");
    put("REASM_PARTS_MAX", REASM_PARTS_MAX, "fragments per object");
    put("REASM_BYTES", REASM_BYTES, "bytes per object being reassembled");
    put("KF_IGNORED", KF_IGNORED, "kf_reasm_feed: malformed, already done, or over the table's bounds");
    put("KF_STORED", KF_STORED, "kf_reasm_feed: placed; the object is not complete yet");
    put("KF_COMPLETE", KF_COMPLETE, "kf_reasm_feed: this fragment completed the object");
    put("KEEP_DK", SCH_KEEP_DK, "own eras a decapsulation key is kept (firmware)");

    section("The fixed-rate links (PROTOCOL-edge.md 6.3)");
    put("LINK_SLOT_NS", LINK_SLOT_NS, "");
    put("LINK_PIECE_BYTES", LINK_PIECE_BYTES, "snapshot bytes per slot");
    put("LINK_OBJECT_QUEUE", LINK_OBJECT_QUEUE, "key objects the engine's queue holds");
    put("LINK_KEY_QUEUE", LINK_KEY_QUEUE, "era keys the receive diode's queue holds");
    put("LINK_KEY_SEND_QUEUE", LINK_KEY_SEND_QUEUE, "era keys the engine's own queue holds");
    put("LINK_OBJECT_SEND_QUEUE", LINK_OBJECT_SEND_QUEUE, "key objects the receive diode's own queue holds");
    put("LINK_KEY_BYTES", RUN_ID_BYTES + 8 + 32, "an era key on its link: the peer run, the era, the key");
    put("LINK_OBJECT_BYTES", RUN_ID_BYTES + 32 + 8 + 8 + 1 + 8 + 2 + KEY_OBJ_MAX_BYTES,
        "a key object on its link: run, root, epoch, stamp, kind, number, length, bytes");
    put("SNAPSHOT_BYTES_MAX", snapshot_bytes, "the largest snapshot");
    put("SNAPSHOT_SLOTS_MAX", snapshot_slots, "slots it takes to cross");

    section("Key derivation (kdf.h).  A label has character i in bits 8*i +: 8, as hkdf_sha256.info takes it");
    put("KDF_KEY_BYTES", KDF_KEY_BYTES, "every key and secret");
    put("KDF_NONCE_BYTES", KDF_NONCE_BYTES, "4 zero bytes, then the counter");
    put_label("KDF_LABEL_ROOT", KDF_LABEL_ROOT, "kdf_root");
    put_label("KDF_LABEL_PACKET_KEY", KDF_LABEL_PACKET_KEY, "kdf_packet_key");
    put_label("KDF_LABEL_ERA_SECRET", KDF_LABEL_ERA_SECRET, "kdf_era_secret");
    put_label("KDF_LABEL_PQ_STATIC", KDF_LABEL_PQ_STATIC, "kdf_pq_static_secret");
    put_label("KDF_LABEL_PSK", KDF_LABEL_PSK, "kdf_psk_from_shares");

    section("Primitives (core/primitives/include)");
    put("CHACHA20_KEY_BYTES", CHACHA20_KEY_BYTES, "");
    put("CHACHA20_NONCE_BYTES", CHACHA20_NONCE_BYTES, "");
    put("CHACHA20_BLOCK_BYTES", CHACHA20_BLOCK_BYTES, "one block of key stream");
    put("POLY1305_KEY_BYTES", POLY1305_KEY_BYTES, "r (16 bytes, clamped) then s (16 bytes)");
    put("POLY1305_TAG_BYTES", POLY1305_TAG_BYTES, "");
    put("POLY1305_BLOCK_BYTES", POLY1305_BLOCK_BYTES, "");
    put("AEAD_KEY_BYTES", AEAD_KEY_BYTES, "");
    put("AEAD_NONCE_BYTES", AEAD_NONCE_BYTES, "");
    put("AEAD_TAG_BYTES", AEAD_TAG_BYTES, "");
    put("GF_PRIMITIVE_POLYNOMIAL", GF_PRIMITIVE_POLYNOMIAL, "0x11D: x^8 + x^4 + x^3 + x^2 + 1");
    put("GF_ORDER", GF_ORDER, "elements in the field");
    put("GF_MULTIPLICATIVE_ORDER", GF_MULTIPLICATIVE_ORDER, "non-zero elements");
    put("RS_K_MAX", RS_K_MAX, "the most source symbols per block");
    put("RS_R_MAX", RS_R_MAX, "the most repair symbols per block");
    put("RS_M_MAX", RS_M_MAX, "RS_K_MAX + RS_R_MAX");
    put("SHA256_BLOCK_BYTES", SHA256_BLOCK_BYTES, "");
    put("SHA256_DIGEST_BYTES", SHA256_DIGEST_BYTES, "");
    put("HKDF_OUTPUT_BYTES_MAX", HKDF_OUTPUT_BYTES_MAX, "the most bytes one call derives");

    printf("\nendpackage\n");
    return 0;
}
