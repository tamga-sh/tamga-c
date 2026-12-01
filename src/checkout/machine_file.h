/*
 * machine_file.h -- `.mach` parsing and verification.
 *
 * Same envelope and inner structure as the licence file, with three
 * differences that matter:
 *
 *   - the signature scheme comes from the LICENCE's scheme field, supplied by
 *     the caller, not from the file's own alg string. The file cannot
 *     disambiguate RSA_2048_PKCS1_SIGN from RSA_2048_JWT_RS256 (both map to
 *     the same alg suffix server-side), and letting untrusted input pick a
 *     cryptographic primitive is algorithm confusion regardless;
 *   - the encryption key is derived with a different HKDF salt and binds the
 *     machine fingerprint, so decrypting needs both the licence key and the
 *     target machine's identity;
 *   - an encrypted payload is "<nonce_b64>.<ciphertext_b64>" -- two halves,
 *     each base64-encoded SEPARATELY -- rather than one base64 blob of
 *     nonce||ciphertext||tag. See tamga_machine_open_encrypted().
 *
 * ⚠️ Format v2 only. `alg` is "<encoding>+<signing suffix>+v2", and a file
 * without the "+v2" marker is refused with no fallback: a v1 payload carried
 * no signed `exp` (so a time-limited file was cryptographically valid
 * forever) and derived its AES key by zero-padding the licence key instead of
 * running HKDF.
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
 * tamga_verify_options_resolve()). Exactly one of `pubkey` and `keys` is
 * non-NULL; `keys` is for Ed25519 only.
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
