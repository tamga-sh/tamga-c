/*
 * license_file.h -- `.lic` parsing and verification.
 *
 * Format:
 *
 *     -----BEGIN LICENSE FILE-----
 *     <base64 of {"enc": "<base64>", "sig": "<base64>", "alg": "<algorithm>"}>
 *     -----END LICENSE FILE-----
 *
 * `alg` is exactly "base64+ml-dsa-87" (plain) or "aes-256-gcm+ml-dsa-87"
 * (encrypted), matched in full; any other string is refused, with no
 * fallback to an older format. `alg` is not signed, so it is pinned here
 * rather than trusted.
 *
 * The signature is ML-DSA-87 under the context string "tamga/license-file/v1".
 * That context is chosen because the caller called the licence-file verifier,
 * and only for that reason: the PEM label is required to be exactly
 * "LICENSE FILE" and a file with any other label is refused before its
 * signature is looked at, so a genuine machine file cannot be presented here.
 *
 * ⚠️ The signature covers `enc`'s base64 STRING -- the ASCII bytes of the
 * encoded text itself -- and NOT the bytes that string decodes to. This is
 * the single most common way to get the format wrong, and a verifier that
 * decodes first produces a false negative against every real file.
 */
#ifndef TAMGA_CHECKOUT_LICENSE_FILE_H
#define TAMGA_CHECKOUT_LICENSE_FILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "checkout/claims.h"
#include "tamga.h"
#include "tamga_compat.h"
#include "util/json.h"

/**
 * Verifies a `.lic` file under one ML-DSA-87 public key (its SPKI DER) and
 * yields the embedded licence resource.
 *
 * `license_key` is required only for the encrypted variant. `now_unix` is the
 * current time to check the signed `exp` claim against; a caller holding a
 * server-supplied timestamp should pass that instead of the local clock,
 * which the user controls.
 *
 * On success `*out_resource` owns the decoded licence resource and is
 * released with tamga_json_free().
 */
TAMGA_NODISCARD TamgaErrorCode
tamga_license_file_verify_at(const char *pem, size_t pem_len, const unsigned char *public_key,
                             size_t public_key_len, const char *license_key, int64_t now_unix,
                             TamgaJson **out_resource, TamgaFileClaims *out_claims);

/**
 * As tamga_license_file_verify_at(), against every key in a set the caller
 * already trusts. The `kid` the file names only labels a failure; see
 * checkout/key_set.h.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_license_file_verify_at_with_key_set(
    const char *pem, size_t pem_len, const TamgaSigningKeySet *keys, const char *license_key,
    int64_t now_unix, TamgaJson **out_resource, TamgaFileClaims *out_claims);

/**
 * The full verification, with the caller's options (already resolved with
 * tamga_verify_options_resolve()). Exactly one of `public_key` (an SPKI DER of
 * `public_key_len` bytes) and `keys` is non-NULL.
 *
 * On success `*out_payload` owns the WHOLE signed document, `{data, meta}`, and
 * is released with tamga_json_free(). It is ALSO filled -- alongside the error
 * -- for TAMGA_ERR_EXPIRED, TAMGA_ERR_LICENSE_EXPIRED and
 * TAMGA_ERR_LICENSE_SUSPENDED, which are verdicts about a file that did verify;
 * every other failure leaves it NULL. `strict` additionally requires the
 * signed `policy_id` and `product_id`.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_license_file_verify_full(
    const char *pem, size_t pem_len, const unsigned char *public_key, size_t public_key_len,
    const TamgaSigningKeySet *keys, const char *license_key, bool strict,
    const TamgaVerifyOptions *options, TamgaJson **out_payload, TamgaFileClaims *out_claims);

#endif /* TAMGA_CHECKOUT_LICENSE_FILE_H */
