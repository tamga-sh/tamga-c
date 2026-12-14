/*
 * A test-only switch for src/util/random.c: compiled in only by the whitebox test that
 * defines TAMGA_RANDOM_TEST_SEAM, never by the library. Set it to make the entropy
 * source skip getrandom() and read /dev/urandom, the path of a libc or kernel without it.
 */
#ifndef TAMGA_TEST_RANDOM_SEAM_H
#define TAMGA_TEST_RANDOM_SEAM_H

#include <stdbool.h>

extern bool tamga_test_random_skip_getrandom;

#endif /* TAMGA_TEST_RANDOM_SEAM_H */
