/*
 * tlp.c -- see tlp.h.
 */

#include <string.h>

#include "bytes.h"
#include "tlp.h"

enum {
    FMT_4DW  = 1,      /* Fmt bit 0: a 4-word header     */
    FMT_DATA = 2,      /* Fmt bit 1: a payload follows   */

    TYPE_MEM    = 0x00,
    TYPE_MEM_LK = 0x01,
    TYPE_IO     = 0x02,
    TYPE_CFG0   = 0x04,
    TYPE_CFG1   = 0x05,
    TYPE_CPL    = 0x0A,
    TYPE_CPL_LK = 0x0B,
    TYPE_FETCH_ADD = 0x0C,  /* the three AtomicOps */
    TYPE_SWAP      = 0x0D,
    TYPE_CAS       = 0x0E,
    TYPE_MSG    = 0x10,     /* 1_0rrr: the low three bits are the routing */
    TYPE_DMWR   = 0x1B,     /* deferrable memory write */

    STATUS_UNSUPPORTED_REQUEST = 1
};

/* The Length field, in words: 10 bits, where 0 means 1024. */
static unsigned length_words(const uint8_t first[4])
{
    unsigned words = ((unsigned)(first[2] & 3) << 8) | first[3];
    return words == 0 ? 1024 : words;
}

unsigned tlp_total_bytes(const uint8_t first[4])
{
    unsigned fmt = first[0] >> 5;
    if (fmt > 3) {
        return 0;                                        /* a prefix, or reserved */
    }
    unsigned words = length_words(first);
    unsigned total = (fmt & FMT_4DW) ? 16 : 12;
    if (fmt & FMT_DATA) {
        total += 4 * words;
    }
    if (first[2] & 0x80) {
        total += TLP_DIGEST_BYTES;
    }
    return total;
}

bool tlp_parse(const uint8_t *tlp, size_t length, tlp_info_t *info)
{
    memset(info, 0, sizeof *info);
    if (length < 12 || tlp_total_bytes(tlp) != length) {
        return false;
    }
    unsigned fmt  = tlp[0] >> 5;
    unsigned type = tlp[0] & 0x1F;

    info->has_data     = (fmt & FMT_DATA) != 0;
    info->header_bytes = (fmt & FMT_4DW) ? 16 : 12;
    info->length_words = length_words(tlp);
    info->payload_bytes = info->has_data ? 4 * info->length_words : 0;
    info->total_bytes   = (unsigned)length;
    info->requester_id  = load_u16_be(tlp + 4);
    info->traffic_class = (uint8_t)((tlp[1] >> 4) & 7);
    info->attributes    = (uint8_t)(((tlp[1] >> 2) & 1) << 2 | ((tlp[2] >> 4) & 3));
    unsigned tag_high   = ((unsigned)(tlp[1] >> 7) & 1) << 9 | ((unsigned)(tlp[1] >> 3) & 1) << 8;   /* T9, T8 */
    info->tag           = (uint16_t)(tag_high | tlp[6]);

    bool with_address = false;
    if (type == TYPE_MEM || type == TYPE_MEM_LK) {
        info->kind       = info->has_data ? TLP_MWR : TLP_MRD;
        info->non_posted = !info->has_data;
        with_address     = true;
    } else if (type == TYPE_IO) {
        info->kind       = TLP_IO;
        info->non_posted = true;
        with_address     = true;
    } else if (type == TYPE_CFG0 || type == TYPE_CFG1) {
        info->kind       = TLP_CFG;
        info->non_posted = true;
    } else if (type == TYPE_CPL || type == TYPE_CPL_LK) {
        info->kind         = TLP_CPL;
        info->requester_id = load_u16_be(tlp + 8);       /* a completion names its requester here */
        info->tag          = (uint16_t)(tag_high | tlp[10]);
    } else if ((type == TYPE_FETCH_ADD || type == TYPE_SWAP || type == TYPE_CAS || type == TYPE_DMWR) && info->has_data) {
        /* Writes that the requester waits on: refused, they need a refusal; allowed, a range covers them. */
        info->kind       = TLP_ATOMIC;
        info->non_posted = true;
        with_address     = true;
    } else if ((type & 0x18) == TYPE_MSG) {
        info->kind = TLP_MSG;
    } else {
        info->kind = TLP_OTHER;
    }
    if (with_address) {
        info->address = (info->header_bytes == 16) ? load_u64_be(tlp + 8) : load_u32_be(tlp + 8);
        info->address &= ~(uint64_t)3;
    }
    return true;
}

/* Writes the header of a memory request and returns its length. */
static unsigned memory_header(uint8_t *out, bool with_data, uint16_t requester_id, uint8_t tag, uint64_t address,
                              unsigned words)
{
    bool wide = address > UINT32_MAX;
    out[0] = (uint8_t)(((with_data ? FMT_DATA : 0) | (wide ? FMT_4DW : 0)) << 5 | TYPE_MEM);
    out[1] = 0;
    out[2] = (uint8_t)((words >> 8) & 3);                /* 1024 is written as 0 */
    out[3] = (uint8_t)words;
    store_u16_be(out + 4, requester_id);
    out[6] = tag;
    out[7] = (words == 1) ? 0x0F : 0xFF;                 /* byte enables: every byte of every word */
    if (wide) {
        store_u64_be(out + 8, address);
        return 16;
    }
    store_u32_be(out + 8, (uint32_t)address);
    return 12;
}

unsigned tlp_build_mwr(uint8_t *out, uint16_t requester_id, uint8_t tag, uint64_t address,
                       const uint8_t *payload, unsigned payload_bytes)
{
    if ((address & 3) != 0 || payload_bytes == 0 || payload_bytes % 4 != 0 || payload_bytes > TLP_PAYLOAD_BYTES_MAX) {
        return 0;
    }
    unsigned header = memory_header(out, true, requester_id, tag, address, payload_bytes / 4);
    memcpy(out + header, payload, payload_bytes);
    return header + payload_bytes;
}

unsigned tlp_build_mrd(uint8_t *out, uint16_t requester_id, uint8_t tag, uint64_t address, unsigned words)
{
    if ((address & 3) != 0 || words == 0 || words > 1024) {
        return 0;
    }
    return memory_header(out, false, requester_id, tag, address, words);
}

/*
 * Writes a completion header: status, and the byte count still to come (this completion included).
 * The requester id, the 10-bit tag, the traffic class and the attributes are the request's: PCIe
 * requires a completion to carry them, and a requester matches its completions by the tag.
 */
static void completion_header(uint8_t *out, bool with_data, uint16_t completer_id, uint16_t requester_id,
                              uint16_t tag, uint8_t traffic_class, uint8_t attributes, unsigned status,
                              unsigned words, unsigned byte_count)
{
    out[0] = (uint8_t)((with_data ? FMT_DATA : 0) << 5 | TYPE_CPL);
    out[1] = (uint8_t)(((tag >> 9) & 1) << 7 | (traffic_class & 7) << 4 | ((tag >> 8) & 1) << 3
                       | ((attributes >> 2) & 1) << 2);
    out[2] = (uint8_t)((attributes & 3) << 4 | ((words >> 8) & 3));
    out[3] = (uint8_t)words;
    store_u16_be(out + 4, completer_id);
    out[6] = (uint8_t)(status << 5 | ((byte_count >> 8) & 0x0F));     /* 4096 is written as 0 */
    out[7] = (uint8_t)byte_count;
    store_u16_be(out + 8, requester_id);
    out[10] = (uint8_t)tag;
    out[11] = 0;                                                       /* lower address */
}

unsigned tlp_build_cpld(uint8_t *out, uint16_t completer_id, uint16_t requester_id, uint8_t tag,
                        const uint8_t *payload, unsigned payload_bytes)
{
    if (payload_bytes == 0 || payload_bytes % 4 != 0 || payload_bytes > TLP_PAYLOAD_BYTES_MAX) {
        return 0;
    }
    completion_header(out, true, completer_id, requester_id, tag, 0, 0, 0, payload_bytes / 4, payload_bytes);
    memcpy(out + 12, payload, payload_bytes);
    return 12 + payload_bytes;
}

unsigned tlp_build_refusal(uint8_t *out, uint16_t completer_id, const tlp_info_t *request)
{
    completion_header(out, false, completer_id, request->requester_id, request->tag, request->traffic_class,
                      request->attributes, STATUS_UNSUPPORTED_REQUEST, 0, 4);
    return 12;
}
