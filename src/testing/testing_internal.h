/*
 * testing_internal.h -- what the files of libtamga_testing share. Not installed.
 */
#ifndef TAMGA_TESTING_INTERNAL_H
#define TAMGA_TESTING_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>

#include "tamga.h"
#include "tamga_compat.h"
#include "tamga_testing.h"
#include "util/json.h"

/**
 * Fills `out` with `len` bytes from the operating system's CSPRNG: getrandom on
 * Linux, arc4random_buf on macOS and the BSDs, BCryptGenRandom on Windows.
 * False when no entropy could be read; nothing may then be signed or encrypted.
 */
TAMGA_NODISCARD bool tamga_testing_random(unsigned char *out, size_t len);

/**
 * Merges the JSON object `overrides` over `*payload` (RFC 7396: members replace,
 * objects merge recursively, null deletes) and replaces `*payload` with the
 * result. `*payload` is freed in every case and is NULL on failure, with the
 * error slot set and its code returned. A NULL `overrides` changes nothing.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_testing_apply_overrides(TamgaJson **payload,
                                                             const char *overrides);

/** An out-of-memory answer for a builder: sets the error slot and returns the code. */
TamgaErrorCode tamga_testing_oom(const char *what);

/**
 * A standard-base64 encoding of `payload` as an owned string, shared by the two
 * file builders; NULL with the error slot set on allocation failure.
 */
TAMGA_NODISCARD char *tamga_testing_base64(const unsigned char *bytes, size_t len);

#endif /* TAMGA_TESTING_INTERNAL_H */
