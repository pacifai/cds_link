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
 * @param role     which end this is: ROLE_ENCLAVE or ROLE_EXTERNAL
 * @param sending  true for the channel this role sends on, false for the one it receives on
 * @return the channel preset (constants.h section 4)
 */
const channel_t *channel_for(role_t role, bool sending);

/**
 * @param channel  a channel
 * @param mode     the mode: classical or pq
 * @return rows of every block of that channel that carry key frames
 */
unsigned channel_key_rows(const channel_t *channel, link_mode_t mode);

#endif /* CHANNEL_H */
