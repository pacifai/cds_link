/*
 * channel.h -- which channel preset each role sends and receives, and how
 * many key rows a channel has in each mode (PROTOCOL-edge.md 3.1).  The
 * presets themselves are in constants.h section 4.  See src/channel.c.
 */

#ifndef CHANNEL_H
#define CHANNEL_H

#include <stdbool.h>

#include "constants.h"
#include "session.h"

/**
 * Picks the channel preset a role sends or receives on: the external end
 * sends on the forward channel, the enclave on the backward one.
 *
 * @param role     which end this is: ROLE_ENCLAVE or ROLE_EXTERNAL
 * @param sending  true for the channel this role sends on, false for the one it receives on
 * @return the channel preset (constants.h section 4)
 */
const channel_t *channel_for(role_t role, bool sending);

/**
 * Gives the number of key rows per block of a channel in a mode.
 *
 * @param channel  a channel
 * @param mode     the mode: classical or pq
 * @return rows of every block of that channel that carry key frames
 */
unsigned channel_key_rows(const channel_t *channel, link_mode_t mode);

/**
 * Gives the length of an era of a channel, in packets.
 *
 * @param channel  a channel
 * @return packets (counters) per era: m * era_blocks
 */
static inline uint64_t era_packets(const channel_t *channel)
{
    return (uint64_t)channel->m * channel->era_blocks;
}

/**
 * Gives the packet rate a channel preset was designed for.
 *
 * @param preset  a channel preset
 * @return packets per second: 1000000 / interval_us
 */
static inline long preset_pps(const channel_t *preset)
{
    return 1000000L / preset->interval_us;
}

#endif /* CHANNEL_H */
