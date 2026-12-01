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
 * TEST SEAM, not part of the public API (this header is internal and is not
 * installed, and the shared library hides the symbol; a static archive keeps
 * it, as it keeps every internal symbol, so nothing here is a security
 * boundary -- it is simply not declared where a consumer would look). Verifies a machine file
 * WITHOUT requiring the signed `license_id` / `policy_id`, so that the twelve server-minted
 * fixtures in tests/fixtures/server-machine-files/ -- issued before 2026-09-06, when the server
 * began signing them -- can still exercise the crypto stage (signature, decryption, claims). Every
 * public entry point (tamga_machine_file_verify*, tamga_verify_license_and_machine) requires the
 * ids, via tamga_machine_file_verify_full() with `strict` set.
 *
 * Labelled "legacy, no ids". TODO: swap those fixtures for ones the API team
 * regenerates with the ids, and delete this seam.
 *
 * Verifies a machine file and yields the embedded machine resource.
 *
 * `scheme` must be a TamgaScheme value, and it comes from the governing
 * licence, never from the file. `pubkey` is the key matching it: 32 raw bytes
 * for Ed25519, a PKCS#1 RSAPublicKey or SubjectPublicKeyInfo DER blob for
 * either RSA variant, or a 65-byte uncompressed point (or SPKI) for ECDSA.
 *
 * `license_key` and `fingerprint` are needed only for an encrypted file.
 *
 * `now_unix` is the time to check the signed `exp` claim against; a caller
 * holding a server-supplied timestamp should pass that instead of the local
 * clock, which the user controls. This mirrors the licence-file path, and for
 * the same reason.
 *
 * On success `*out_resource` owns the decoded machine resource and is
 * released with tamga_json_free(). `out_claims` is optional.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_machine_file_verify_at(
    const char *pem, size_t pem_len, uint32_t scheme, const unsigned char *pubkey,
    size_t pubkey_len, const char *license_key, const char *fingerprint, int64_t now_unix,
    TamgaJson **out_resource, TamgaFileClaims *out_claims);

/**
 * TEST SEAM, as tamga_machine_file_verify_at() (no ids required), choosing the
 * key by the file's own signed `kid` claim. **Ed25519 only** -- TAMGA_ERR_KEY_ID_NOT_APPLICABLE for
 * the other three schemes, because a machine file's `kid` names the account's Ed25519 key whatever
 * scheme signed the bytes, so for an RSA- or ECDSA-signed file it names a key that had no part in
 * the signature.
 *
 * Same pre-verification decode ordering as
 * tamga_license_file_verify_at_with_key_set(); see there and key_set.h.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_machine_file_verify_at_with_key_set(
    const char *pem, size_t pem_len, uint32_t scheme, const TamgaSigningKeySet *keys,
    const char *license_key, const char *fingerprint, int64_t now_unix, TamgaJson **out_resource,
    TamgaFileClaims *out_claims);

/**
 * The full verification, with the caller's options (already resolved with
 * tamga_verify_options_resolve()). Exactly one of `pubkey` and `keys` is
 * non-NULL; `keys` is for Ed25519 only.
 *
 * On success `*out_payload` owns the WHOLE signed document, `{data, meta}`
 * (tamga_json_free()). It is also filled alongside TAMGA_ERR_EXPIRED, a
 * verdict about a file that did verify; every other failure leaves it NULL.
 * `strict` requires the signed `license_id` and `policy_id` and a signed integer
 * `iat`; every public entry point passes true.
 */
TAMGA_NODISCARD TamgaErrorCode tamga_machine_file_verify_full(
    const char *pem, size_t pem_len, uint32_t scheme, const unsigned char *pubkey,
    size_t pubkey_len, const TamgaSigningKeySet *keys, const char *license_key,
    const char *fingerprint, bool strict, const TamgaVerifyOptions *options,
    TamgaJson **out_payload, TamgaFileClaims *out_claims);

#endif /* TAMGA_CHECKOUT_MACHINE_FILE_H */
