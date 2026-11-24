/*
 * channel.c -- see channel.h.
 */

#include "channel.h"

const channel_t *channel_for(role_t role, bool sending)
{
    bool forward = (role == ROLE_EXTERNAL) == sending;    /* the external sends forward; the enclave receives it */
    return forward ? &CHANNEL_FORWARD : &CHANNEL_BACKWARD;
}

unsigned channel_key_rows(const channel_t *channel, link_mode_t mode)
{
    return mode == MODE_PQ ? channel->key_rows_pq : channel->key_rows_classical;
}
