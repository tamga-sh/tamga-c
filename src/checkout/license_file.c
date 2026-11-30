#include "checkout/license_file.h"

#include <string.h>

#include "checkout/cert.h"
#include "checkout/claims.h"
#include "checkout/key_set.h"
#include "checkout/pem.h"
#include "checkout/verify_options.h"
#include "crypto/ct.h"
#include "crypto/ed25519.h"
#include "crypto/gcm.h"
#include "crypto/hkdf.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/rfc3339.h"

static const char TAMGA_LICENSE_PEM_BEGIN[] = "-----BEGIN LICENSE FILE-----";
static const char TAMGA_LICENSE_PEM_END[] = "-----END LICENSE FILE-----";

static const char TAMGA_ALG_PLAIN[] = "base64+ed25519+v2";
static const char TAMGA_ALG_ENCRYPTED[] = "aes-256-gcm+ed25519+v2";

/* Unwraps the PEM envelope, parses the inner certificate and settles which of
 * the two legal algorithms it declares. */
static TamgaErrorCode tamga_license_open(const char *pem, size_t pem_len, TamgaCert *out_cert,
                                         bool *out_encrypted) {
    TamgaErrorCode status;
    char *body = NULL;
    size_t body_len = 0u;

    status = tamga_pem_extract(pem, pem_len, TAMGA_LICENSE_PEM_BEGIN, TAMGA_LICENSE_PEM_END, &body,
                               &body_len);
    if (status != TAMGA_OK) {
        return status;
    }

    status = tamga_cert_parse(body, body_len, out_cert);
    tamga_string_free(body);
    if (status != TAMGA_OK) {
        return status;
    }

    /* Exactly two algorithm strings are legal, matched in full and by length.
     * A prefix or substring match would let "base64+ed25519+v2+anything"
     * through, and a strcmp would let an interior NUL do the same. */
    if (tamga_cert_alg_equals(out_cert, TAMGA_ALG_PLAIN, sizeof(TAMGA_ALG_PLAIN) - 1u)) {
        *out_encrypted = false;
        return TAMGA_OK;
    }
    if (tamga_cert_alg_equals(out_cert, TAMGA_ALG_ENCRYPTED, sizeof(TAMGA_ALG_ENCRYPTED) - 1u)) {
        *out_encrypted = true;
        return TAMGA_OK;
    }
    tamga_cert_free(out_cert);
    return tamga_error_set(TAMGA_ERR_UNSUPPORTED_SCHEME,
                           "unsupported licence-file algorithm; only offline format v2 "
                           "is accepted, and there is no v1 fallback");
}

/* Decodes the signature field and checks it is the length Ed25519 requires. */
static TamgaErrorCode tamga_license_decode_signature(const TamgaCert *cert,
                                                     unsigned char **out_signature) {
    size_t signature_len = 0u;
    TamgaBase64Failure why;
    unsigned char *signature;

    *out_signature = NULL;
    signature = tamga_base64_decode_alloc_why(cert->sig, cert->sig_len, &signature_len, &why);
    if (signature == NULL) {
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the signature");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "the signature field is not valid base64");
    }
    if (signature_len != TAMGA_ED25519_SIG_LEN) {
        tamga_free(signature);
        return tamga_error_set(TAMGA_ERR_SIGNATURE_INVALID, "signature is not the expected length");
    }
    *out_signature = signature;
    return TAMGA_OK;
}

/*
 * Decodes `enc`, decrypting it first when the file says so.
 *
 * ⚠️ A licence file's encrypted payload is ONE base64 blob of
 * nonce(12) || ciphertext || tag(16). The machine file's is two separately
 * encoded halves joined by a '.', and assuming either framing for the other
 * breaks it -- see machine_file.c.
 *
 * `*out_capacity` is what was ALLOCATED and `*out_len` is what was written;
 * AES-GCM shortens the second on the way out because the tag is not plaintext.
 * Every free of this buffer must use the capacity, or the tail of a buffer
 * holding licence-key-derived plaintext is left unzeroed.
 */
static TamgaErrorCode tamga_license_decode_payload(const TamgaCert *cert, bool encrypted,
                                                   const char *license_key,
                                                   unsigned char **out_plaintext, size_t *out_len,
                                                   size_t *out_capacity) {
    unsigned char *enc_bytes;
    size_t enc_len = 0u;
    unsigned char *plaintext;
    size_t plaintext_capacity;
    size_t plaintext_len;
    unsigned char key[TAMGA_FILE_KEY_LEN];
    TamgaBase64Failure why;

    *out_plaintext = NULL;
    *out_len = 0u;
    *out_capacity = 0u;

    enc_bytes = tamga_base64_decode_alloc_why(cert->enc, cert->enc_len, &enc_len, &why);
    if (enc_bytes == NULL) {
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the payload");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "the enc field is not valid base64");
    }

    if (!encrypted) {
        *out_plaintext = enc_bytes;
        *out_len = enc_len;
        *out_capacity = enc_len;
        return TAMGA_OK;
    }

    if (license_key == NULL) {
        tamga_secure_free(enc_bytes, enc_len);
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "this licence file is encrypted and needs the licence key");
    }
    /* nonce(12) || ciphertext || tag(16): at least 28 bytes even for an
     * empty plaintext. */
    if (enc_len < (TAMGA_GCM_NONCE_LEN + TAMGA_GCM_TAG_LEN)) {
        tamga_secure_free(enc_bytes, enc_len);
        return tamga_error_set(TAMGA_ERR_DECRYPTION_FAILED,
                               "encrypted payload is too short to contain a nonce and tag");
    }
    if (!tamga_derive_license_file_key(license_key, key)) {
        tamga_secure_free(enc_bytes, enc_len);
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "key derivation failed");
    }

    plaintext_capacity = enc_len - TAMGA_GCM_NONCE_LEN;
    plaintext_len = plaintext_capacity;
    plaintext = (unsigned char *)tamga_malloc(plaintext_capacity);
    if (plaintext == NULL) {
        tamga_secure_zero(key, sizeof(key));
        tamga_secure_free(enc_bytes, enc_len);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the payload");
    }

    if (!tamga_gcm_open(key, enc_bytes, NULL, 0u, &enc_bytes[TAMGA_GCM_NONCE_LEN],
                        enc_len - TAMGA_GCM_NONCE_LEN, plaintext, &plaintext_len)) {
        tamga_secure_zero(key, sizeof(key));
        tamga_secure_free(plaintext, plaintext_capacity);
        tamga_secure_free(enc_bytes, enc_len);
        return tamga_error_set(TAMGA_ERR_DECRYPTION_FAILED,
                               "could not decrypt the licence file; the licence key is "
                               "wrong or the payload was altered");
    }
    tamga_secure_zero(key, sizeof(key));
    tamga_secure_free(enc_bytes, enc_len);

    *out_plaintext = plaintext;
    *out_len = plaintext_len;
    *out_capacity = plaintext_capacity;
    return TAMGA_OK;
}

/* Parses the signed payload, keeping "this machine is out of memory" distinct
 * from "your licence file is corrupt". */
static TamgaErrorCode tamga_license_parse_payload(const unsigned char *plaintext, size_t len,
                                                  TamgaJson **out_payload) {
    const char *parse_error = NULL;

    *out_payload = tamga_json_parse((const char *)plaintext, len, &parse_error);
    if (*out_payload != NULL) {
        return TAMGA_OK;
    }
    if (tamga_json_error_is_out_of_memory(parse_error)) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse the licence payload");
    }
    return tamga_error_set(TAMGA_ERR_INVALID_JSON, "licence payload is malformed: %s",
                           (parse_error != NULL) ? parse_error : "unknown");
}

/* The signed payload must be {data: {attributes: {...}}, meta: {...}}. `strict`
 * adds the two ids the server always signs; the older entry points do not
 * demand them, so a file from before they existed still opens there. */
static TamgaErrorCode tamga_license_check_shape(const TamgaJson *payload, bool strict) {
    const TamgaJson *data = tamga_json_object_get(payload, "data");

    if (data == NULL || tamga_json_type(data) != TAMGA_JSON_OBJECT) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the licence payload has no data object");
    }
    if (strict) {
        int64_t issued = 0;

        /* The server always signs an iat; one that is missing or not an
         * integer would otherwise skip the clock-rollback check. */
        if (!tamga_json_as_int(tamga_json_object_get(tamga_json_object_get(payload, "meta"), "iat"),
                               &issued)) {
            return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                                   "the licence payload carries no integer iat");
        }
        if (tamga_payload_attributes(payload) == NULL) {
            return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                                   "the licence payload has no attributes object");
        }
        if (tamga_payload_attribute_string(payload, "policy_id") == NULL ||
            tamga_payload_attribute_string(payload, "product_id") == NULL) {
            return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                                   "the licence payload does not carry policy_id and product_id");
        }
    }
    return TAMGA_OK;
}

/* A plain file's signed `key` against the key the caller says it holds. An
 * encrypted file already bound the key by decrypting under it. */
static TamgaErrorCode tamga_license_check_key(const TamgaJson *payload, const char *license_key) {
    const char *signed_key;
    size_t signed_len;
    size_t given_len;

    signed_key = tamga_json_as_string(
        tamga_json_object_get(tamga_payload_attributes(payload), "key"), &signed_len);
    if (license_key == NULL || signed_key == NULL) {
        return TAMGA_OK;
    }
    given_len = strlen(license_key);
    if (given_len != signed_len || !tamga_ct_memeq(license_key, signed_key, given_len)) {
        return tamga_error_set(TAMGA_ERR_LICENSE_KEY_MISMATCH,
                               "the licence key does not match the one this plain licence file "
                               "was issued for");
    }
    return TAMGA_OK;
}

static TamgaErrorCode tamga_license_check_scope(const TamgaJson *payload,
                                                const TamgaVerifyOptions *options) {
    const TamgaJson *product = tamga_payload_attribute(payload, "product_id");
    const TamgaJson *policy = tamga_payload_attribute(payload, "policy_id");

    if (options->expected_product_id != NULL &&
        !tamga_json_string_is(product, options->expected_product_id)) {
        return tamga_error_set(TAMGA_ERR_PRODUCT_MISMATCH,
                               "the licence file was issued for a different product");
    }
    if (options->expected_policy_id_count > 0u &&
        !tamga_json_string_in_set(policy, options->expected_policy_ids,
                                  options->expected_policy_id_count)) {
        return tamga_error_set(TAMGA_ERR_POLICY_MISMATCH,
                               "the licence file's policy is not one this build accepts");
    }
    return TAMGA_OK;
}

/* The licence's own signed state. The file's `exp` says how long the FILE is
 * good for; this says whether the LICENCE still is. */
static TamgaErrorCode tamga_license_check_state(const TamgaJson *payload,
                                                const TamgaVerifyOptions *options) {
    const TamgaJson *attributes = tamga_payload_attributes(payload);
    const TamgaJson *suspended = tamga_json_object_get(attributes, "suspended");
    const TamgaJson *expiry = tamga_json_object_get(attributes, "expiry");
    int64_t expires = 0;

    if (options->skip_license_state) {
        return TAMGA_OK;
    }
    if (tamga_json_bool_or(suspended, false)) {
        return tamga_error_set(TAMGA_ERR_LICENSE_SUSPENDED, "the licence is suspended");
    }
    if (expiry != NULL && !tamga_json_is_null(expiry)) {
        const char *text = tamga_json_as_string(expiry, NULL);

        /* An expiry that cannot be read is not "no expiry". */
        if (text == NULL || !tamga_rfc3339_parse(text, &expires)) {
            return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                                   "the licence payload's expiry is not an RFC 3339 timestamp");
        }
        if (options->now_unix > expires &&
            (options->now_unix - expires) > TAMGA_CLOCK_SKEW_TOLERANCE_SECONDS) {
            return tamga_error_set(TAMGA_ERR_LICENSE_EXPIRED, "the licence has expired");
        }
    }
    return TAMGA_OK;
}

static TamgaErrorCode tamga_license_check_entitlements(const TamgaJson *payload,
                                                       const TamgaVerifyOptions *options) {
    const TamgaJson *list;
    size_t i;
    size_t j;
    size_t count;

    if (options->required_entitlement_count == 0u) {
        return TAMGA_OK;
    }
    list = tamga_json_object_get(tamga_payload_attributes(payload), "entitlements");
    if (list == NULL || tamga_json_type(list) != TAMGA_JSON_ARRAY) {
        return tamga_error_set(TAMGA_ERR_ENTITLEMENTS_UNAVAILABLE,
                               "the licence file carries no signed entitlements, so none can be "
                               "required of it");
    }
    count = tamga_json_array_len(list);
    for (i = 0u; i < options->required_entitlement_count; i++) {
        bool held = false;
        const char *wanted = options->required_entitlements[i];

        for (j = 0u; wanted != NULL && j < count && !held; j++) {
            held = tamga_json_string_is(tamga_json_array_at(list, j), wanted);
        }
        if (!held) {
            return tamga_error_set(TAMGA_ERR_ENTITLEMENTS_MISSING,
                                   "a required entitlement is not in the licence file");
        }
    }
    return TAMGA_OK;
}

/*
 * Everything after the signature has verified, in the order the header
 * documents. Owns `payload`: it is handed back through `*out_payload` on
 * success AND for the three verdicts that leave the verified file readable
 * (TAMGA_ERR_EXPIRED, TAMGA_ERR_LICENSE_EXPIRED, TAMGA_ERR_LICENSE_SUSPENDED),
 * and freed on every other failure.
 */
static TamgaErrorCode tamga_license_finish(TamgaJson *payload, bool encrypted,
                                           const char *license_key, bool strict,
                                           const TamgaVerifyOptions *options,
                                           TamgaJson **out_payload, TamgaFileClaims *out_claims) {
    TamgaFileClaims claims;
    TamgaErrorCode status;

    status = tamga_claims_read(tamga_json_object_get(payload, "meta"), &claims);
    if (status == TAMGA_OK) {
        status = tamga_license_check_shape(payload, strict);
    }
    if (status == TAMGA_OK && !encrypted) {
        status = tamga_license_check_key(payload, license_key);
    }
    /* Product and policy BEFORE time and state, so that an expired or suspended
     * file of ANOTHER product is refused as that, and never reaches a handler
     * written to keep reading a grace period's signed limits. */
    if (status == TAMGA_OK) {
        status = tamga_license_check_scope(payload, options);
    }
    if (status != TAMGA_OK) {
        tamga_json_free(payload);
        return status;
    }

    /*
     * The signature proves the file is authentic. It does not prove it is
     * still valid -- that is what these checks are, and skipping them is
     * exactly what made v1 files permanent. The machine-file path runs the
     * same helper, so the two grace periods cannot drift apart. Only from here
     * on may an error hand the verified licence back.
     */
    status = tamga_check_file_times(&claims, options, "licence file");
    if (status == TAMGA_ERR_EXPIRED) {
        *out_payload = payload;
        if (out_claims != NULL) {
            *out_claims = claims;
        }
        return status;
    }
    if (status == TAMGA_OK) {
        status = tamga_license_check_state(payload, options);
        if (status == TAMGA_ERR_LICENSE_EXPIRED || status == TAMGA_ERR_LICENSE_SUSPENDED) {
            *out_payload = payload;
            if (out_claims != NULL) {
                *out_claims = claims;
            }
            return status;
        }
    }
    if (status == TAMGA_OK) {
        status = tamga_license_check_entitlements(payload, options);
    }
    if (status != TAMGA_OK) {
        tamga_json_free(payload);
        return status;
    }

    *out_payload = payload;
    if (out_claims != NULL) {
        *out_claims = claims;
    }
    return TAMGA_OK;
}

/*
 * The shared body of every entry point. Exactly one of `ed25519_pubkey` and
 * `keys` is non-NULL, and on BOTH the signature is checked before a byte of
 * `enc` is decoded.
 *
 * With a single key that is the order the format is designed for. With a key
 * set, every held key is tried against the signature over enc's base64
 * STRING (tamga_key_set_find_verifier()); the `kid` the payload names is read
 * only when none verifies, and only to label the failure
 * (tamga_key_set_label_failure()). So the JSON parser and the cipher see
 * attacker-chosen bytes on exactly one path -- a signature that has already
 * failed -- and nothing they produce is trusted: the one value read is the
 * `kid`, and it can only choose a LABEL, never a key. That parser is fuzzed,
 * depth-capped and length-capped for the same reason as before.
 *
 * `options` is already resolved (see tamga_verify_options_resolve()).
 */
static TamgaErrorCode
tamga_license_file_verify_core(const char *pem, size_t pem_len, const unsigned char *ed25519_pubkey,
                               const TamgaSigningKeySet *keys, const char *license_key, bool strict,
                               const TamgaVerifyOptions *options, TamgaJson **out_payload,
                               TamgaFileClaims *out_claims) {
    TamgaErrorCode status;
    TamgaCert cert;
    bool encrypted = false;
    unsigned char *signature = NULL;
    unsigned char *plaintext = NULL;
    size_t plaintext_len = 0u;
    size_t plaintext_capacity = 0u;
    TamgaJson *payload = NULL;
    bool verified;

    if (pem == NULL || out_payload == NULL || (ed25519_pubkey == NULL && keys == NULL)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out_payload = NULL;

    status = tamga_license_open(pem, pem_len, &cert, &encrypted);
    if (status != TAMGA_OK) {
        return status;
    }

    status = tamga_license_decode_signature(&cert, &signature);
    if (status != TAMGA_OK) {
        tamga_cert_free(&cert);
        return status;
    }

    /*
     * ⚠️ Verify against enc's base64 STRING bytes, without decoding them.
     * Decoding first and verifying the decoded bytes is the classic mistake
     * with this format and fails against every real server-issued file.
     */
    if (keys != NULL) {
        verified = tamga_key_set_find_verifier(keys, (const unsigned char *)cert.enc, cert.enc_len,
                                               signature, TAMGA_ED25519_SIG_LEN, NULL);
    } else {
        verified = tamga_ed25519_verify(ed25519_pubkey, (const unsigned char *)cert.enc,
                                        cert.enc_len, signature);
    }
    tamga_free(signature);

    if (!verified && keys == NULL) {
        /* Single key: nothing parses bytes an attacker chose. */
        tamga_cert_free(&cert);
        return tamga_error_set(TAMGA_ERR_SIGNATURE_INVALID,
                               "licence-file signature did not verify");
    }
    /* After the signature, before a byte of enc is decoded: a plain file the
     * caller refuses is never opened. */
    if (verified && options->require_encrypted && !encrypted) {
        tamga_cert_free(&cert);
        return tamga_error_set(TAMGA_ERR_ENCRYPTION_REQUIRED,
                               "this licence file is not encrypted, and the caller requires "
                               "an encrypted one");
    }

    /* Decoded only now: with the signature behind it, or -- on a key-set
     * failure -- solely so the kid can label the failure. */
    status = tamga_license_decode_payload(&cert, encrypted, license_key, &plaintext, &plaintext_len,
                                          &plaintext_capacity);
    if (status == TAMGA_OK) {
        status = tamga_license_parse_payload(plaintext, plaintext_len, &payload);
        /* Freed at the CAPACITY it was allocated with, never at the length
         * AES-GCM reported -- the difference is the tag, and leaving it
         * behind leaves licence-key-derived plaintext in freed memory. */
        tamga_secure_free(plaintext, plaintext_capacity);
    }
    tamga_cert_free(&cert);

    if (!verified) {
        /* A key set, and no held key signed this: the payload above was
         * opened only so its kid can label the failure. */
        status = tamga_key_set_label_failure(keys, status, payload);
    }
    if (status != TAMGA_OK) {
        tamga_json_free(payload);
        return status;
    }
    return tamga_license_finish(payload, encrypted, license_key, strict, options, out_payload,
                                out_claims);
}

TamgaErrorCode
tamga_license_file_verify_full(const char *pem, size_t pem_len, const unsigned char *ed25519_pubkey,
                               const TamgaSigningKeySet *keys, const char *license_key, bool strict,
                               const TamgaVerifyOptions *options, TamgaJson **out_payload,
                               TamgaFileClaims *out_claims) {
    if ((ed25519_pubkey == NULL) == (keys == NULL) || options == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "exactly one of a public key and a key set is required");
    }
    return tamga_license_file_verify_core(pem, pem_len, ed25519_pubkey, keys, license_key, strict,
                                          options, out_payload, out_claims);
}

/* The older entry points hand back the `data` resource alone. */
static TamgaErrorCode tamga_license_file_resource_only(const char *pem, size_t pem_len,
                                                       const unsigned char *pubkey,
                                                       const TamgaSigningKeySet *keys,
                                                       const char *license_key, int64_t now_unix,
                                                       TamgaJson **out_resource,
                                                       TamgaFileClaims *out_claims) {
    TamgaVerifyOptions options;
    TamgaJson *payload = NULL;
    TamgaErrorCode status;

    if (out_resource == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out_resource = NULL;
    tamga_verify_options_defaults(&options, now_unix);
    status = tamga_license_file_verify_core(pem, pem_len, pubkey, keys, license_key, false,
                                            &options, &payload, out_claims);
    if (status != TAMGA_OK) {
        /* Three verdicts keep the verified payload alive; this entry point has
         * nowhere to hand it, so it is released. */
        tamga_json_free(payload);
        return status;
    }
    *out_resource = tamga_json_clone(tamga_json_object_get(payload, "data"));
    tamga_json_free(payload);
    if (*out_resource == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not copy the licence resource");
    }
    return TAMGA_OK;
}

TamgaErrorCode tamga_license_file_verify_at(const char *pem, size_t pem_len,
                                            const unsigned char ed25519_pubkey[32],
                                            const char *license_key, int64_t now_unix,
                                            TamgaJson **out_resource, TamgaFileClaims *out_claims) {
    if (ed25519_pubkey == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    return tamga_license_file_resource_only(pem, pem_len, ed25519_pubkey, NULL, license_key,
                                            now_unix, out_resource, out_claims);
}

TamgaErrorCode tamga_license_file_verify_at_with_key_set(const char *pem, size_t pem_len,
                                                         const TamgaSigningKeySet *keys,
                                                         const char *license_key, int64_t now_unix,
                                                         TamgaJson **out_resource,
                                                         TamgaFileClaims *out_claims) {
    if (keys == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a key set is required");
    }
    return tamga_license_file_resource_only(pem, pem_len, NULL, keys, license_key, now_unix,
                                            out_resource, out_claims);
}
