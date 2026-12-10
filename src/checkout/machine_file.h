/*
 * machine_file.h -- `.mach` parsing and verification.
 *
 * Same envelope and inner structure as the licence file, with three
 * differences that matter:
 *
 *   - the signature is ML-DSA-87 under its own context string,
 *     "tamga/machine-file/v1". The caller called the machine-file verifier,
 *     which is what picks that context; the PEM label must be exactly
 *     "MACHINE FILE" and any other label is refused before the signature is
 *     looked at, so a genuine licence file cannot be presented here;
 *   - the encryption key is derived with a different HKDF salt and binds the
 *     machine fingerprint, so decrypting needs both the licence key and the
 *     target machine's identity;
 *   - an encrypted payload is "<nonce_b64>.<ciphertext_b64>" -- two halves,
 *     each base64-encoded SEPARATELY -- rather than one base64 blob of
 *     nonce||ciphertext||tag. See tamga_machine_open_encrypted().
 *
 * `alg` is exactly "base64+ml-dsa-87" or "aes-256-gcm+ml-dsa-87". It is not
 * signed, so it is pinned rather than trusted, and it never selects anything.
 * The caller's licence scheme must be ML_DSA_87_SIGN (or NONE, which is what a
 * licence with no scheme set means); every other scheme is refused.
 *
 * ⚠️ The signature covers `enc`'s base64 STRING -- the ASCII bytes of the
 * encoded text itself -- and NOT the bytes that string decodes to.
 */
#ifndef TAMGA_CHECKOUT_MACHINE_FILE_H
#define TAMGA_CHECKOUT_MACHINE_FILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "checkout/claims.h"
#include "tamga.h"
#include "tamga_compat.h"
#include "util/json.h"

/** Maximum ttl the server accepts for a machine-file checkout: 365 days. */
#define TAMGA_MACHINE_FILE_MAX_TTL_SECONDS 31536000

/**
 * Mirrors the server's ttl validation (> 0 and <= 365 days) so a caller finds
 * out before the round trip rather than only via a 422.
 */
TAMGA_NODISCARD bool tamga_machine_file_ttl_is_valid(int64_t ttl_seconds);

/**
 * The full verification, with the caller's options (already resolved with
 * tamga_verify_options_resolve()). Exactly one of `pubkey` (an SPKI DER of
 * `pubkey_len` bytes) and `keys` is non-NULL.
 *
 * On success `*out_payload` owns the WHOLE signed document, `{data, meta}`
 * (tamga_json_free()). It is also filled alongside TAMGA_ERR_EXPIRED, a
 * verdict about a file that did verify; every other failure leaves it NULL.
 * The signed `license_id` and `policy_id` and a signed integer `iat` are
 * always required.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_machine_file_verify_full(
    const char *pem, size_t pem_len, uint32_t scheme, const unsigned char *pubkey,
    size_t pubkey_len, const TamgaSigningKeySet *keys, const char *license_key,
    const char *fingerprint, const TamgaVerifyOptions *options, TamgaJson **out_payload,
    TamgaFileClaims *out_claims);

#endif /* TAMGA_CHECKOUT_MACHINE_FILE_H */
