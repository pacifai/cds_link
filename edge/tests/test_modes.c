/*
 * test_modes.c -- unit tests for the mode the program runs in, and for the
 * switch that keeps the deprecated classical mode off (constants.h section 8,
 * CLASSICAL_MODE): quantum-safe mode is the default, and --mode classical is
 * refused unless the build switched it on.
 *
 * This file #includes main.c to reach its command-line parser, as
 * test_threats.c includes peer.c.  The Makefile builds it twice:
 *
 *     test_modes      as the program is shipped, with no switch given, so
 *                     that the default in constants.h is what is tested;
 *     test_modes_on   with the switch on, as the programs for the classical
 *                     runs are built (`make CLASSICAL=1 link` and the like).
 *
 * The refusals print their messages on standard error; those are expected.
 */

/* main.c comes before every other header, as it does when the program is built: its feature-test
 * macro (_GNU_SOURCE on Linux) counts only if it precedes the first system header, and without it
 * the Linux headers under -std=c11 leave out strdup(), which parse() below calls. */
#define main cdslink_main /* main.c's own; this file's is TEST_MAIN's */
#include "../main.c"
#undef main

#include <stdlib.h>
#include <string.h>

#include "test_main.h"

/* What the Makefile says this build is: 0 as shipped, 1 with the switch on. */
#ifndef EXPECT_CLASSICAL_MODE
#define EXPECT_CLASSICAL_MODE 0
#endif

/**
 * Runs main.c's parser on a complete command line: the required options,
 * then `extra`.  The words are copies, since the parser blanks --secret in
 * place and moves the others about.
 *
 * @param extra    further words (may be NULL when n_extra is 0)
 * @param n_extra  how many
 * @param config   receives the configuration
 * @return what the parser returned: true if it accepted the line
 */
static bool parse(const char *const *extra, int n_extra, peer_config_t *config)
{
    static const char *const required[] = {"cdslink",  "--role", "enclave",        "--secret", "a test phrase",
                                           "--listen", "5001",   "--dest",         "127.0.0.1:5002",
                                           "--pps",    "500"};
    enum { N_REQUIRED = sizeof required / sizeof required[0], N_MAX = N_REQUIRED + 8 };
    char *argv[N_MAX + 1], *copies[N_MAX];
    int   argc = 0;

    for (int i = 0; i < (int)N_REQUIRED; i++) {
        copies[argc] = argv[argc] = strdup(required[i]);
        argc++;
    }
    for (int i = 0; i < n_extra && argc < (int)N_MAX; i++) {
        copies[argc] = argv[argc] = strdup(extra[i]);
        argc++;
    }
    argv[argc] = NULL;
    int  n               = argc;
    bool exit_after_eof  = false;
    bool accepted        = parse_arguments(argc, argv, config, &exit_after_eof);
    for (int i = 0; i < n; i++) {
        free(copies[i]);
    }
    return accepted;
}

/** The build is the one the Makefile meant: the switch is off as shipped, on in the build for the classical runs. */
static void test_switch_is_as_built(void)
{
    CHECK_EQ(CLASSICAL_MODE, EXPECT_CLASSICAL_MODE);
    printf("  (CLASSICAL_MODE is %s in this build)\n", CLASSICAL_MODE ? "on" : "off, as shipped");
}

/** With no --mode the program runs the quantum-safe exchange. */
static void test_default_is_quantum_safe(void)
{
    peer_config_t config;
    CHECK(parse(NULL, 0, &config));
    CHECK(config.mode == MODE_PQ);
}

/** --mode pq is accepted, whatever the switch. */
static void test_pq_is_accepted(void)
{
    const char *const words[] = {"--mode", "pq"};
    peer_config_t     config;
    CHECK(parse(words, 2, &config));
    CHECK(config.mode == MODE_PQ);
}

/** --mode classical follows the switch: refused when it is off, accepted when it is on. */
static void test_classical_follows_the_switch(void)
{
    const char *const words[] = {"--mode", "classical"};
    peer_config_t     config;
    bool              accepted = parse(words, 2, &config);
    if (CLASSICAL_MODE) {
        CHECK(accepted);
        CHECK(config.mode == MODE_CLASSICAL);
    } else {
        CHECK_MSG(!accepted, "--mode classical was accepted with CLASSICAL_MODE off");
    }
}

/** Anything else is refused: the guard's mode, an empty word, a near miss. */
static void test_other_modes_are_refused(void)
{
    const char *const names[] = {"pq1024", "", "PQ", "classic", "quantum-safe"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        const char *const words[] = {"--mode", names[i]};
        peer_config_t     config;
        CHECK_MSG(!parse(words, 2, &config), "--mode \"%s\" was accepted", names[i]);
    }
}

static const test_case_t tests[] = {
    TEST(test_switch_is_as_built),
    TEST(test_default_is_quantum_safe),
    TEST(test_pq_is_accepted),
    TEST(test_classical_follows_the_switch),
    TEST(test_other_modes_are_refused),
};

TEST_MAIN(tests)
