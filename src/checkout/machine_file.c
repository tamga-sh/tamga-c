#include "checkout/machine_file.h"

#include <string.h>

#include "checkout/cert.h"
#include "checkout/claims.h"
#include "checkout/key_set.h"
#include "checkout/pem.h"
#include "checkout/verify_options.h"
#include "crypto/ct.h"
#include "crypto/gcm.h"
#include "crypto/hkdf.h"
#include "crypto/ml_dsa.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"

static const char TAMGA_MACHINE_PEM_BEGIN[] = "-----BEGIN MACHINE FILE-----";
static const char TAMGA_MACHINE_PEM_END[] = "-----END MACHINE FILE-----";

static const char TAMGA_MACHINE_ALG_PLAIN[] = "base64+ml-dsa-87";
static const char TAMGA_MACHINE_ALG_ENCRYPTED[] = "aes-256-gcm+ml-dsa-87";

bool tamga_machine_file_ttl_is_valid(int64_t ttl_seconds) {
    return ttl_seconds > 0 && ttl_seconds <= TAMGA_MACHINE_FILE_MAX_TTL_SECONDS;
}

/* NONE is what a licence without a scheme means, and the server treats a NULL
 * scheme as ML_DSA_87_SIGN. Every other value, the five retired ones
 * included, is refused. */
static bool tamga_machine_scheme_is_supported(uint32_t scheme) {
    return scheme == (uint32_t)TAMGA_SCHEME_NONE || scheme == (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN;
}

/*
 * Opens the encrypted form of `enc`.
 *
 * ⚠️ The encrypted payload is "<nonce_b64>.<cipher_b64>": two halves, each
 * base64-encoded SEPARATELY, joined by a literal '.'. It is NOT one base64
 * blob of nonce||ciphertext||tag, and slicing a 12-byte nonce off the front of
 * a single decode -- which is what this SDK did, and what the server's own
 * stale doc comment still describes -- cannot open a single real file. The
 * ciphertext half already carries the 16-byte GCM tag.
 *
 * Called only after the signature has verified, on both paths.
 */
static TamgaErrorCode tamga_machine_open_encrypted(const char *enc, size_t enc_len,
                                                   const char *license_key, const char *fingerprint,
                                                   unsigned char **out_plaintext,
                                                   size_t *out_plaintext_len,
                                                   size_t *out_plaintext_capacity) {
    unsigned char key[TAMGA_FILE_KEY_LEN];
    const char *dot;
    const char *cipher_b64;
    size_t nonce_b64_len;
    size_t cipher_b64_len;
    unsigned char *nonce = NULL;
    size_t nonce_len = 0u;
    unsigned char *cipher = NULL;
    size_t cipher_len = 0u;
    unsigned char *plaintext = NULL;
    size_t plaintext_len = 0u;
    size_t plaintext_capacity = 0u;
    TamgaBase64Failure why;
    bool opened;

    *out_plaintext = NULL;
    *out_plaintext_len = 0u;
    *out_plaintext_capacity = 0u;

    if (license_key == NULL || fingerprint == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "this machine file is encrypted and needs both the licence "
                               "key and the machine fingerprint");
    }

    dot = (const char *)memchr(enc, '.', enc_len);
    if (dot == NULL) {
        return tamga_error_set(TAMGA_ERR_DECRYPTION_FAILED,
                               "an encrypted machine file's payload must be "
                               "\"<nonce>.<ciphertext>\"; this one has no separator");
    }
    nonce_b64_len = (size_t)(dot - enc);
    cipher_b64 = dot + 1;
    cipher_b64_len = enc_len - nonce_b64_len - 1u;
    if (nonce_b64_len == 0u || cipher_b64_len == 0u) {
        return tamga_error_set(TAMGA_ERR_DECRYPTION_FAILED,
                               "an encrypted machine file's payload has an empty half");
    }
    /* Exactly one separator. Neither half is base64 that could legitimately
     * contain a '.', so a second one means this is not the format it claims. */
    if (memchr(cipher_b64, '.', cipher_b64_len) != NULL) {
        return tamga_error_set(TAMGA_ERR_DECRYPTION_FAILED,
                               "an encrypted machine file's payload has more than one separator");
    }

    nonce = tamga_base64_decode_alloc_why(enc, nonce_b64_len, &nonce_len, &why);
    if (nonce == NULL) {
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the nonce");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "the nonce is not valid base64");
    }
    if (nonce_len != TAMGA_GCM_NONCE_LEN) {
        tamga_secure_free(nonce, nonce_len);
        return tamga_error_set(TAMGA_ERR_DECRYPTION_FAILED, "the nonce is not 12 bytes");
    }

    cipher = tamga_base64_decode_alloc_why(cipher_b64, cipher_b64_len, &cipher_len, &why);
    if (cipher == NULL) {
        tamga_secure_free(nonce, nonce_len);
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the ciphertext");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "the ciphertext is not valid base64");
    }
    /* Strictly greater: the tag alone would decrypt to an empty payload, which
     * is never valid JSON, and it would ask for a zero-length buffer. */
    if (cipher_len <= TAMGA_GCM_TAG_LEN) {
        tamga_secure_free(cipher, cipher_len);
        tamga_secure_free(nonce, nonce_len);
        return tamga_error_set(TAMGA_ERR_DECRYPTION_FAILED,
                               "the ciphertext is too short to contain a tag and a payload");
    }

    if (!tamga_derive_machine_file_key(license_key, fingerprint, key)) {
        tamga_secure_free(cipher, cipher_len);
        tamga_secure_free(nonce, nonce_len);
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "key derivation failed");
    }

    plaintext_capacity = cipher_len - TAMGA_GCM_TAG_LEN;
    plaintext_len = plaintext_capacity;
    plaintext = (unsigned char *)tamga_malloc(plaintext_capacity);
    if (plaintext == NULL) {
        tamga_secure_zero(key, sizeof(key));
        tamga_secure_free(cipher, cipher_len);
        tamga_secure_free(nonce, nonce_len);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the payload");
    }

    opened = tamga_gcm_open(key, nonce, NULL, 0u, cipher, cipher_len, plaintext, &plaintext_len);
    tamga_secure_zero(key, sizeof(key));
    tamga_secure_free(cipher, cipher_len);
    tamga_secure_free(nonce, nonce_len);
    if (!opened) {
        tamga_secure_free(plaintext, plaintext_capacity);
        return tamga_error_set(TAMGA_ERR_DECRYPTION_FAILED,
                               "could not decrypt the machine file; the licence key or "
                               "fingerprint is wrong, or the payload was altered");
    }

    *out_plaintext = plaintext;
    *out_plaintext_len = plaintext_len;
    *out_plaintext_capacity = plaintext_capacity;
    return TAMGA_OK;
}

/* Unwraps the PEM envelope, parses the certificate, and settles which of the
 * two legal algorithms it declares, after checking the CALLER's scheme. */
static TamgaErrorCode tamga_machine_open(const char *pem, size_t pem_len, uint32_t scheme,
                                         TamgaCert *out_cert, bool *out_encrypted) {
    TamgaErrorCode status;
    char *body = NULL;
    size_t body_len = 0u;

    /* Emptied first, because the scheme check below returns before anything
     * would otherwise touch it. A caller reading a certificate back out of a
     * failed call gets an empty one rather than an indeterminate one, and the
     * function has no path that leaves its out-parameter unwritten. */
    memset(out_cert, 0, sizeof(*out_cert));

    if (!tamga_machine_scheme_is_supported(scheme)) {
        return tamga_error_set(TAMGA_ERR_UNSUPPORTED_SCHEME,
                               "machine files are signed with ML-DSA-87 only; this licence "
                               "scheme is not supported");
    }

    status = tamga_pem_extract(pem, pem_len, TAMGA_MACHINE_PEM_BEGIN, TAMGA_MACHINE_PEM_END, &body,
                               &body_len);
    if (status != TAMGA_OK) {
        return status;
    }

    status = tamga_cert_parse(body, body_len, out_cert);
    tamga_string_free(body);
    if (status != TAMGA_OK) {
        return status;
    }

    /* Matched in full and by length, like the licence file's. */
    if (tamga_cert_alg_equals(out_cert, TAMGA_MACHINE_ALG_PLAIN,
                              sizeof(TAMGA_MACHINE_ALG_PLAIN) - 1u)) {
        *out_encrypted = false;
        return TAMGA_OK;
    }
    if (tamga_cert_alg_equals(out_cert, TAMGA_MACHINE_ALG_ENCRYPTED,
                              sizeof(TAMGA_MACHINE_ALG_ENCRYPTED) - 1u)) {
        *out_encrypted = true;
        return TAMGA_OK;
    }
    tamga_cert_free(out_cert);
    return tamga_error_set(TAMGA_ERR_UNSUPPORTED_SCHEME,
                           "unsupported machine-file algorithm; only base64+ml-dsa-87 and "
                           "aes-256-gcm+ml-dsa-87 are accepted");
}

/*
 * Decodes `enc` into the signed payload's bytes.
 *
 * `*out_capacity` is what was ALLOCATED and `*out_len` what was written; the
 * two differ for an encrypted file because the GCM tag is not plaintext, and
 * every free of this buffer must use the capacity or leave licence-key-derived
 * plaintext behind in freed memory.
 */
static TamgaErrorCode tamga_machine_decode_payload(const TamgaCert *cert, bool encrypted,
                                                   const char *license_key, const char *fingerprint,
                                                   unsigned char **out_plaintext, size_t *out_len,
                                                   size_t *out_capacity) {
    TamgaBase64Failure why;

    *out_plaintext = NULL;
    *out_len = 0u;
    *out_capacity = 0u;

    if (encrypted) {
        return tamga_machine_open_encrypted(cert->enc, cert->enc_len, license_key, fingerprint,
                                            out_plaintext, out_len, out_capacity);
    }
    /* A plain payload is one base64 blob, with no separator. Branching on
     * the alg prefix rather than on whether a '.' happens to be present
     * keeps the file's shape a consequence of what it declared. */
    *out_plaintext = tamga_base64_decode_alloc_why(cert->enc, cert->enc_len, out_len, &why);
    if (*out_plaintext == NULL) {
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the payload");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "the enc field is not valid base64");
    }
    *out_capacity = *out_len;
    return TAMGA_OK;
}

/* Parses the signed payload, keeping "this machine is out of memory" distinct
 * from "your machine file is corrupt". */
static TamgaErrorCode tamga_machine_parse_payload(const unsigned char *plaintext, size_t len,
                                                  TamgaJson **out_payload) {
    const char *parse_error = NULL;

    *out_payload = tamga_json_parse_unique((const char *)plaintext, len, &parse_error);
    if (*out_payload != NULL) {
        return TAMGA_OK;
    }
    if (tamga_json_error_is_out_of_memory(parse_error)) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse the machine payload");
    }
    return tamga_error_set(TAMGA_ERR_INVALID_JSON, "machine payload is malformed: %s",
                           (parse_error != NULL) ? parse_error : "unknown");
}

/* The signed payload must be {data: {attributes: {...}}, meta: {...}} with a
 * signed integer `iat`. The licence and policy ids are a separate rule -- see
 * tamga_machine_ids_present(). */
static TamgaErrorCode tamga_machine_check_shape(const TamgaJson *payload) {
    const TamgaJson *data = tamga_json_object_get(payload, "data");
    int64_t issued = 0;

    if (data == NULL || tamga_json_type(data) != TAMGA_JSON_OBJECT) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the machine payload has no data object");
    }
    if (!tamga_json_as_int(tamga_json_object_get(tamga_json_object_get(payload, "meta"), "iat"),
                           &issued)) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                               "the machine payload carries no integer iat");
    }
    if (tamga_payload_attributes(payload) == NULL) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                               "the machine payload has no attributes object");
    }
    return TAMGA_OK;
}

/* The server signs `license_id` and `policy_id` into every machine file it has
 * issued since 2026-09-06. A payload without them cannot be tied to a licence
 * or a policy, so it is a format error and never a pass. */
static bool tamga_machine_ids_present(const TamgaJson *payload) {
    return tamga_payload_attribute_string(payload, "license_id") != NULL &&
           tamga_payload_attribute_string(payload, "policy_id") != NULL;
}

/*
 * The fingerprint the file was issued for, against the one the caller is on.
 *
 * Always on whenever the caller supplies one. For an encrypted file the
 * decryption already bound it; for a PLAIN file nothing did, which is how a
 * plain machine file used to work unchanged on every machine it was copied
 * to. A payload with no fingerprint cannot be confirmed to be anyone's, so it
 * fails the same way rather than passing.
 */
static TamgaErrorCode tamga_machine_check_fingerprint(const TamgaJson *payload,
                                                      const char *fingerprint) {
    const char *signed_fingerprint;
    size_t signed_len = 0u;
    size_t given_len;

    if (fingerprint == NULL) {
        return TAMGA_OK;
    }
    signed_fingerprint = tamga_json_as_string(
        tamga_json_object_get(tamga_payload_attributes(payload), "fingerprint"), &signed_len);
    given_len = strlen(fingerprint);
    if (signed_fingerprint == NULL || given_len != signed_len ||
        !tamga_ct_memeq(fingerprint, signed_fingerprint, given_len)) {
        return tamga_error_set(TAMGA_ERR_FINGERPRINT_MISMATCH,
                               "the machine file was issued for a different machine "
                               "fingerprint");
    }
    return TAMGA_OK;
}

static TamgaErrorCode tamga_machine_check_scope(const TamgaJson *payload,
                                                const TamgaVerifyOptions *options) {
    const TamgaJson *license_id = tamga_payload_attribute(payload, "license_id");
    const TamgaJson *policy_id = tamga_payload_attribute(payload, "policy_id");

    if (options->expected_license_id != NULL &&
        !tamga_json_string_is(license_id, options->expected_license_id)) {
        return tamga_error_set(TAMGA_ERR_LICENSE_MISMATCH,
                               "the machine file belongs to a different licence");
    }
    if (options->expected_policy_id_count > 0u &&
        !tamga_json_string_in_set(policy_id, options->expected_policy_ids,
                                  options->expected_policy_id_count)) {
        return tamga_error_set(TAMGA_ERR_POLICY_MISMATCH,
                               "the machine file's policy is not one this build accepts");
    }
    return TAMGA_OK;
}

/* Everything after the signature has verified. Owns `payload`: handed back
 * through `*out_payload` on success and for TAMGA_ERR_EXPIRED -- a verdict
 * about a file that did verify -- and freed on every other failure. The
 * signed ids and a signed iat are always required. */
static TamgaErrorCode tamga_machine_finish(TamgaJson *payload, const char *fingerprint,
                                           const TamgaVerifyOptions *options,
                                           TamgaJson **out_payload, TamgaFileClaims *out_claims) {
    TamgaFileClaims claims;
    TamgaErrorCode status;
    TamgaErrorCode time_status;

    status = tamga_claims_read(tamga_json_object_get(payload, "meta"), &claims);
    if (status == TAMGA_OK) {
        status = tamga_machine_check_shape(payload);
    }
    if (status == TAMGA_OK) {
        status = tamga_machine_check_fingerprint(payload, fingerprint);
    }
    if (status != TAMGA_OK) {
        tamga_json_free(payload);
        return status;
    }

    /*
     * A machine file carries the same signed claims a licence file does, and
     * its `exp` is enforced through the same helper and the same skew
     * tolerance. `exp` is legitimately absent when the checkout asked for no
     * ttl, and that file genuinely never expires -- unless the caller said it
     * must have one.
     */
    time_status = tamga_check_file_times(&claims, options, "machine file");

    /* A file without its ids is never opened. An expired one is still reported
     * as expired -- a refusal either way -- but only a file that has them is
     * handed back alongside that error. */
    if (!tamga_machine_ids_present(payload)) {
        tamga_json_free(payload);
        if (time_status == TAMGA_ERR_EXPIRED) {
            return time_status;
        }
        return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                               "the machine payload does not carry license_id and policy_id; a "
                               "file issued before they were signed must be checked out again");
    }
    status = tamga_machine_check_scope(payload, options);
    if (status == TAMGA_OK) {
        status = time_status;
    }
    if (status != TAMGA_OK && status != TAMGA_ERR_EXPIRED) {
        tamga_json_free(payload);
        return status;
    }
    *out_payload = payload;
    if (out_claims != NULL) {
        *out_claims = claims;
    }
    return status;
}

/*
 * The shared body of every entry point. Exactly one of `pubkey` and `keys` is
 * non-NULL, and on BOTH the signature is checked before a byte of `enc` is
 * decoded -- see license_file.c's core, which makes the same trade for the
 * same reason.
 */
static TamgaErrorCode
tamga_machine_file_verify_core(const char *pem, size_t pem_len, uint32_t scheme,
                               const unsigned char *pubkey, size_t pubkey_len,
                               const TamgaSigningKeySet *keys, const char *license_key,
                               const char *fingerprint, const TamgaVerifyOptions *options,
                               TamgaJson **out_payload, TamgaFileClaims *out_claims) {
    TamgaErrorCode status;
    TamgaCert cert;
    bool encrypted = false;
    unsigned char *signature = NULL;
    size_t signature_len = 0u;
    unsigned char *plaintext = NULL;
    size_t plaintext_len = 0u;
    size_t plaintext_capacity = 0u;
    TamgaJson *payload = NULL;
    TamgaBase64Failure why;
    bool verified;

    if (pem == NULL || out_payload == NULL || (pubkey == NULL && keys == NULL)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out_payload = NULL;

    if (keys == NULL && !tamga_ml_dsa_spki_is_valid(pubkey, pubkey_len)) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "the public key is not an ML-DSA-87 SubjectPublicKeyInfo (2614 "
                               "bytes of DER)");
    }

    status = tamga_machine_open(pem, pem_len, scheme, &cert, &encrypted);
    if (status != TAMGA_OK) {
        return status;
    }

    signature = tamga_base64_decode_alloc_why(cert.sig, cert.sig_len, &signature_len, &why);
    if (signature == NULL) {
        tamga_cert_free(&cert);
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the signature");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "the signature field is not valid base64");
    }

    /* ⚠️ Over enc's base64 STRING bytes, before decoding -- same rule as the
     * licence file, on BOTH paths. */
    if (keys != NULL) {
        verified = tamga_key_set_find_verifier(keys, TAMGA_SIGNING_CONTEXT_MACHINE_FILE,
                                               (const unsigned char *)cert.enc, cert.enc_len,
                                               signature, signature_len);
    } else {
        verified = tamga_ml_dsa_87_verify(pubkey, pubkey_len, TAMGA_SIGNING_CONTEXT_MACHINE_FILE,
                                          (const unsigned char *)cert.enc, cert.enc_len, signature,
                                          signature_len);
    }
    tamga_free(signature);

    if (!verified) {
        /* Nothing parses bytes an attacker chose: not even the kid. */
        tamga_cert_free(&cert);
        return (keys != NULL) ? tamga_key_set_refuse(keys, "machine-file")
                              : tamga_error_set(TAMGA_ERR_SIGNATURE_INVALID,
                                                "machine-file signature did not verify");
    }
    if (options->require_encrypted && !encrypted) {
        tamga_cert_free(&cert);
        return tamga_error_set(TAMGA_ERR_ENCRYPTION_REQUIRED,
                               "this machine file is not encrypted, and the caller requires "
                               "an encrypted one");
    }

    status = tamga_machine_decode_payload(&cert, encrypted, license_key, fingerprint, &plaintext,
                                          &plaintext_len, &plaintext_capacity);
    if (status == TAMGA_OK) {
        status = tamga_machine_parse_payload(plaintext, plaintext_len, &payload);
        /* At the CAPACITY it was allocated with, not the length GCM
         * reported -- the difference is the tag. */
        tamga_secure_free(plaintext, plaintext_capacity);
    }
    tamga_cert_free(&cert);

    if (status != TAMGA_OK) {
        tamga_json_free(payload);
        return status;
    }
    return tamga_machine_finish(payload, fingerprint, options, out_payload, out_claims);
}

TamgaErrorCode tamga_machine_file_verify_full(const char *pem, size_t pem_len, uint32_t scheme,
                                              const unsigned char *pubkey, size_t pubkey_len,
                                              const TamgaSigningKeySet *keys,
                                              const char *license_key, const char *fingerprint,
                                              const TamgaVerifyOptions *options,
                                              TamgaJson **out_payload,
                                              TamgaFileClaims *out_claims) {
    if ((pubkey == NULL) == (keys == NULL) || options == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "exactly one of a public key and a key set is required");
    }
    return tamga_machine_file_verify_core(pem, pem_len, scheme, pubkey, pubkey_len, keys,
                                          license_key, fingerprint, options, out_payload,
                                          out_claims);
}
