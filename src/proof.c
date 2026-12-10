#include "proof.h"

#include <string.h>

#include "checkout/key_set.h"
#include "checkout/verify_options.h"
#include "crypto/ml_dsa.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/json.h"

/* --- v3 -------------------------------------------------------------------- */

static const char TAMGA_PROOF_V3_PREFIX[] = "v3.";

/* Compares a signed `account.id`-style field with the caller's expectation,
 * length included: an embedded NUL in the signed string must not truncate it. */
static bool tamga_proof_field_equals(const TamgaJson *object, const char *a, const char *b,
                                     const char *expected) {
    const TamgaJson *inner = (a != NULL) ? tamga_json_object_get(object, a) : object;

    return tamga_json_string_is(tamga_json_object_get(inner, b), expected);
}

static TamgaErrorCode tamga_proof_check_dataset(const TamgaJson *payload,
                                                const char *expected_json) {
    const char *parse_error = NULL;
    TamgaJson *expected;
    char *want;
    char *have;
    bool equal;

    expected = tamga_json_parse(expected_json, strlen(expected_json), &parse_error);
    if (expected == NULL) {
        if (tamga_json_error_is_out_of_memory(parse_error)) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse the dataset");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the expected dataset is not valid JSON: %s",
                               (parse_error != NULL) ? parse_error : "unknown");
    }
    if (tamga_json_type(expected) != TAMGA_JSON_OBJECT) {
        tamga_json_free(expected);
        return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                               "the expected dataset must be a JSON object");
    }
    /* Canonical serialisation sorts keys at every level, so equal documents
     * are equal strings whatever order either side wrote them in. */
    want = tamga_json_write_canonical(expected, NULL);
    have = tamga_json_write_canonical(tamga_json_object_get(payload, "dataset"), NULL);
    tamga_json_free(expected);
    if (want == NULL || have == NULL) {
        tamga_string_free(want);
        tamga_string_free(have);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not compare the dataset");
    }
    equal = strcmp(want, have) == 0;
    tamga_string_free(want);
    tamga_string_free(have);
    if (!equal) {
        return tamga_error_set(TAMGA_ERR_PROOF_MISMATCH,
                               "the proof carries a different dataset than the one expected");
    }
    return TAMGA_OK;
}

/* Everything after the signature has verified and the payload parsed. */
static TamgaErrorCode tamga_proof_judge(const TamgaJson *payload,
                                        const TamgaProofOptions *options) {
    int64_t version = 0;
    int64_t issued_at = 0;
    const TamgaJson *license = tamga_json_object_get(payload, "license");

    if (tamga_json_type(payload) != TAMGA_JSON_OBJECT ||
        !tamga_json_as_int(tamga_json_object_get(payload, "v"), &version) || version != 3) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the proof payload is not version 3");
    }
    if (!tamga_json_as_int(tamga_json_object_get(payload, "iat"), &issued_at) || issued_at < 0) {
        /* A negative iat is not a time anyone signed, and it would overflow
         * the age arithmetic below. */
        return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                               "the proof payload carries no valid integer iat");
    }
    /* The licence object and its `suspended` flag are always signed. Missing or
     * mistyped is a payload error, not "not suspended". */
    if (tamga_json_type(license) != TAMGA_JSON_OBJECT ||
        tamga_json_type(tamga_json_object_get(license, "suspended")) != TAMGA_JSON_BOOL) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                               "the proof payload carries no licence state");
    }
    if (!tamga_proof_field_equals(payload, "account", "id", options->expected_account_id) ||
        !tamga_proof_field_equals(payload, "machine", "id", options->expected_machine_id)) {
        return tamga_error_set(TAMGA_ERR_PROOF_MISMATCH,
                               "the proof was issued for a different account or machine");
    }
    if (!tamga_proof_field_equals(payload, "machine", "fingerprint",
                                  options->expected_fingerprint)) {
        return tamga_error_set(TAMGA_ERR_PROOF_MISMATCH,
                               "the proof was issued for a different machine fingerprint");
    }
    if (options->expected_license_id != NULL &&
        !tamga_proof_field_equals(license, NULL, "id", options->expected_license_id)) {
        return tamga_error_set(TAMGA_ERR_LICENSE_MISMATCH,
                               "the proof was issued for a different licence");
    }
    if (options->expected_product_id != NULL &&
        !tamga_proof_field_equals(license, NULL, "product_id", options->expected_product_id)) {
        return tamga_error_set(TAMGA_ERR_PRODUCT_MISMATCH,
                               "the proof was issued for a different product");
    }
    if (tamga_json_bool_or(tamga_json_object_get(license, "suspended"), false)) {
        return tamga_error_set(TAMGA_ERR_LICENSE_SUSPENDED, "the licence is suspended");
    }
    if ((issued_at - TAMGA_PROOF_FUTURE_TOLERANCE_SECONDS) > options->now_unix) {
        return tamga_error_set(TAMGA_ERR_PROOF_NOT_YET_VALID,
                               "the proof was issued in the future: the clock was rolled back, "
                               "or the proof is not valid yet");
    }
    if (options->max_age_seconds != TAMGA_PROOF_MAX_AGE_UNLIMITED &&
        (options->now_unix - issued_at) > options->max_age_seconds) {
        return tamga_error_set(TAMGA_ERR_PROOF_TOO_OLD, "the proof is older than the allowed age");
    }
    if (options->expected_dataset_json != NULL) {
        return tamga_proof_check_dataset(payload, options->expected_dataset_json);
    }
    return TAMGA_OK;
}

TamgaErrorCode tamga_proof_v3_verify(const char *proof, const TamgaSigningKeySet *keys,
                                     const TamgaProofOptions *options, TamgaJson **out_payload) {
    const size_t prefix_len = sizeof(TAMGA_PROOF_V3_PREFIX) - 1u;
    const char *middle;
    const char *dot;
    size_t proof_len;
    size_t middle_len;
    size_t signature_len = 0u;
    unsigned char *signature;
    unsigned char *payload_bytes;
    size_t payload_len = 0u;
    TamgaBase64Failure why;
    TamgaJson *payload;
    const char *parse_error = NULL;
    TamgaErrorCode status;

    *out_payload = NULL;
    proof_len = strlen(proof);
    if (proof_len <= prefix_len || memcmp(proof, TAMGA_PROOF_V3_PREFIX, prefix_len) != 0) {
        /* A v2 or v1x0 proof is a retired scheme, the answer the retired
         * entry points give too. */
        return tamga_error_set(TAMGA_ERR_UNSUPPORTED_SCHEME,
                               "an offline proof v3 starts with \"v3.\"");
    }
    middle = &proof[prefix_len];
    dot = strchr(middle, '.');
    if (dot == NULL || dot == middle || dot[1] == '\0' || strchr(dot + 1, '.') != NULL) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                               "an offline proof v3 is \"v3.<payload>.<signature>\"");
    }
    middle_len = (size_t)(dot - middle);

    signature = tamga_base64url_decode_alloc_why(dot + 1, strlen(dot + 1), &signature_len, &why);
    if (signature == NULL && why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the proof signature");
    }
    /* Over the ASCII of the middle segment, before it is decoded. A signature
     * segment that is not base64url is refused like any other bad signature. */
    status = tamga_key_set_verify(keys, TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
                                  (const unsigned char *)middle, middle_len, signature,
                                  signature_len, "the offline proof's");
    tamga_free(signature);
    if (status != TAMGA_OK) {
        return status;
    }

    payload_bytes = tamga_base64url_decode_alloc_why(middle, middle_len, &payload_len, &why);
    if (payload_bytes == NULL) {
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the proof payload");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "the proof payload is not base64url");
    }
    payload = tamga_json_parse_unique((const char *)payload_bytes, payload_len, &parse_error);
    tamga_secure_free(payload_bytes, payload_len);
    if (payload == NULL) {
        if (tamga_json_error_is_out_of_memory(parse_error)) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse the proof payload");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the proof payload is malformed: %s",
                               (parse_error != NULL) ? parse_error : "unknown");
    }

    status = tamga_proof_judge(payload, options);
    if (status != TAMGA_OK) {
        tamga_json_free(payload);
        return status;
    }
    *out_payload = payload;
    return TAMGA_OK;
}
