/*
 * random.h -- the operating system's CSPRNG, the one entropy source of the
 * library: a response-signature nonce and every offline-activation nonce come
 * from here, nothing else reads entropy.
 */
#ifndef TAMGA_UTIL_RANDOM_H
#define TAMGA_UTIL_RANDOM_H

#include <stdbool.h>
#include <stddef.h>

#include "tamga_compat.h"

/**
 * Fills `out` with `len` bytes from the operating system. False when no
 * entropy could be read (nothing may then be signed, encrypted or used as a
 * nonce); `out` is unspecified in that case. A zero `len` succeeds.
 */
TAMGA_NODISCARD bool tamga_os_random(unsigned char *out, size_t len);

#endif /* TAMGA_UTIL_RANDOM_H */
