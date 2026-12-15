/*
 * guard.h -- one guard without hardware: the datapath model and the control
 * plane together.  softguard (main.c) and the tests build on this.
 */

#ifndef GUARD_H
#define GUARD_H

#include "datapath.h"
#include "fw.h"

typedef struct {
    datapath_t dp;      /* what would be hardware (model/)   */
    fw_t       fw;      /* what would be firmware (fw/)      */
} guard_t;

/**
 * Powers a guard on: the datapath with the configuration fw_datapath_config derives, then the
 * control plane (fw_init), which sets the HELLO going out.
 *
 * @param g               the guard; about 3 MiB, so give it static storage
 * @param cfg             the control plane's configuration; the datapath's follows from it
 * @param id              the long-term secrets (session_identity or session_load_keys, MODE_PQ1024)
 * @param random          the source of randomness
 * @param random_context  passed to it
 * @return false if the configuration cannot work (fw_init)
 */
static inline bool guard_init(guard_t *g, const fw_config_t *cfg, const identity_t *id,
                              fw_random_fn random, void *random_context)
{
    dp_config_t dp_cfg;
    fw_datapath_config(cfg, &dp_cfg);
    dp_init(&g->dp, &dp_cfg);
    return fw_init(&g->fw, cfg, id, &g->dp, random, random_context);
}

#endif /* GUARD_H */
