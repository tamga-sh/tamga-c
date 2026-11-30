/*
 * verify_options.h -- the caller's expectations of a verified offline file,
 * and the checks that turn a signed payload into a verdict about them.
 *
 * Shared by license_file.c and machine_file.c so that the two file kinds apply
 * the same iat/exp rules and the same product/policy comparison, instead of
 * two copies that drift.
 */
#ifndef TAMGA_CHECKOUT_VERIFY_OPTIONS_H
#define TAMGA_CHECKOUT_VERIFY_OPTIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "checkout/claims.h"
#include "tamga.h"
#include "tamga_compat.h"
#include "util/json.h"

/**
 * Copies the caller's options into `*out`, reading only the `struct_size`
 * bytes the caller's build knew about and defaulting the rest. NULL `in`
 * yields the defaults. `now_unix == 0` is replaced by the system clock, which
 * fails -- rather than guessing -- when the clock cannot be read.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_verify_options_resolve(const TamgaVerifyOptions *in,
                                                            TamgaVerifyOptions *out);

/** The defaults, with `now_unix` already set to `now_unix`. For internal
 *  callers that hold their own clock reading. */
void tamga_verify_options_defaults(TamgaVerifyOptions *out, int64_t now_unix);

/**
 * `meta.iat` / `meta.exp` / `require_expiry`, in that order of concern.
 * Returns TAMGA_ERR_FILE_NOT_YET_VALID, TAMGA_ERR_EXPIRED or
 * TAMGA_ERR_EXPIRY_REQUIRED, or TAMGA_OK. `expired_out` is set when the error
 * is TAMGA_ERR_EXPIRED so the caller can hand back the verified file.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_check_file_times(const TamgaFileClaims *claims,
                                                      const TamgaVerifyOptions *options,
                                                      const char *what);

/** Whether a caller's `struct_size` is one this library can read as a prefix of
 *  its own struct (at least a size_t, and on a field boundary). */
bool tamga_options_size_is_valid(size_t struct_size, size_t alignment);

/** Whether a JSON string equals `expected`, comparing the stored length too. */
bool tamga_json_string_is(const TamgaJson *value, const char *expected);

/** Whether a JSON string equals one of `count` strings (NULL entries never). */
bool tamga_json_string_in_set(const TamgaJson *value, const char *const *set, size_t count);

/** `payload.data.attributes[name]` as a JSON value, or NULL. */
const TamgaJson *tamga_payload_attribute(const TamgaJson *payload, const char *name);

/**
 * The string at `attributes[name]`, or NULL when absent, null or not a
 * string. `payload` is the whole signed document.
 */
const char *tamga_payload_attribute_string(const TamgaJson *payload, const char *name);

/** `payload.data.id`. */
const char *tamga_payload_data_id(const TamgaJson *payload);

/** `payload.data.attributes`, or NULL when it is not an object. */
const TamgaJson *tamga_payload_attributes(const TamgaJson *payload);

#endif /* TAMGA_CHECKOUT_VERIFY_OPTIONS_H */
