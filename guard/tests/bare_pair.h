/*
 * bare_pair.h -- two datapaths joined cell for cell with no control plane:
 * the test writes the keys firmware would.  For the tests of the model
 * alone (test_datapath.c, test_governor.c); one translation unit each.
 */

#ifndef BARE_PAIR_H
#define BARE_PAIR_H

#include "guard_test.h"

#include "vectors/cell_vectors.h"

static datapath_t *H, *A;                       /* the host guard's datapath and the accelerator guard's */
static uint8_t     cell[CELL_WIRE_BYTES];       /* the last cell sent */
static uint8_t     key_h2a[32], key_a2h[32], salt_h2a[4], salt_a2h[4];

/**
 * Powers both datapaths on (allocating them on first use) and sets the keys key_both() will load.
 *
 * The host-to-accelerator key and salt are the ones the Python's cell vectors use.
 *
 * @param key_cells_max  cells a key may seal before it must be replaced
 * @param era_cells      the era length in cells
 */
static void power_on(uint64_t key_cells_max, uint32_t era_cells)
{
    dp_config_t cfg = { .role = HELLO_ROLE_HOST, .era_cells = era_cells, .key_cells_max = key_cells_max };
    if (H == NULL) {
        H = malloc(sizeof *H);
        A = malloc(sizeof *A);
    }
    dp_init(H, &cfg);
    cfg.role = HELLO_ROLE_ACCELERATOR;
    dp_init(A, &cfg);
    fill_pattern(key_h2a, 32, CV_SEED_KEY);
    fill_pattern(salt_h2a, 4, CV_SEED_SALT);
    fill_pattern(key_a2h, 32, 91);
    fill_pattern(salt_a2h, 4, 92);
}

/**
 * Runs one cell time: each side sends a cell, if it has one, and the other receives it.
 *
 * @return which sides sent, as bits: 1 = host, 2 = accelerator
 */
static unsigned tick(void)
{
    unsigned sent = 0;
    if (dp_tx_cell(H, cell)) {
        dp_rx_cell(A, cell);
        sent |= 1;
    }
    if (dp_tx_cell(A, cell)) {
        dp_rx_cell(H, cell);
        sent |= 2;
    }
    return sent;
}

/**
 * Gives both lanes of both sides their first key, loads the wire policy where the test loaded none,
 * enables data and runs one tick.
 *
 * @param era_keys  true to load the keys as era keys, false as K0
 */
static void key_both(bool era_keys)
{
    csr_slot_write(H, DIR_TX, key_h2a, salt_h2a, era_keys);
    csr_slot_write(A, DIR_RX, key_h2a, salt_h2a, era_keys);
    csr_slot_write(A, DIR_TX, key_a2h, salt_a2h, era_keys);
    csr_slot_write(H, DIR_RX, key_a2h, salt_a2h, era_keys);
    csr_slot_arm(H);
    csr_slot_arm(A);
    for (int i = 0; i < 2; i++) {                       /* the wire profile, unless the test loaded a policy */
        datapath_t *dp = i == 0 ? H : A;
        policy_t    wire;
        policy_wire(&wire);
        if (!dp->gov.loaded) {
            csr_policy_load(dp, &wire);
        }
    }
    csr_data_enable(H, true);
    csr_data_enable(A, true);
    tick();
}

#endif /* BARE_PAIR_H */
