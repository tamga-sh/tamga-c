#include "proof.h"

#include <string.h>

#include "checkout/key_set.h"
#include "checkout/verify_options.h"
#include "crypto/ed25519.h"
#include "crypto/rsa.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/json.h"
#include "util/uuid.h"

static const char TAMGA_PROOF_PREFIX[] = "v1x0.";

/*
 * Builds the payload as a value tree and lets the canonical serialiser order
 * it, exactly as the server's serde_json does. Writing the fields in source
 * order and trusting that order would be wrong -- see proof.h.
 */
static TamgaErrorCode tamga_proof_build_payload(const char *account_id, const char *machine_id,
                                                const char *fingerprint, const char *dataset_json,
                                                char **out_payload, size_t *out_payload_len) {
    char account_canonical[TAMGA_UUID_STRING_SIZE];
    char machine_canonical[TAMGA_UUID_STRING_SIZE];
    TamgaJson *root = NULL;
    TamgaJson *account = NULL;
    TamgaJson *machine = NULL;
    TamgaJson *dataset = NULL;
    const char *parse_error = NULL;
    char *payload;

    /* The server serialises these as uuid::Uuid, which always renders
     * lowercase and hyphenated. A caller who passes the same UUID in a
     * different spelling must still produce the same signed bytes, so both
     * are normalised rather than copied through. */
    if (!tamga_uuid_normalize(account_id, account_canonical)) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the account id is not a valid UUID");
    }
    if (!tamga_uuid_normalize(machine_id, machine_canonical)) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the machine id is not a valid UUID");
    }

    dataset = tamga_json_parse(dataset_json, strlen(dataset_json), &parse_error);
    if (dataset == NULL) {
        if (tamga_json_error_is_out_of_memory(parse_error)) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse the dataset");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the dataset is not valid JSON: %s",
                               (parse_error != NULL) ? parse_error : "unknown");
    }
    /* The server rejects a non-object dataset with 422 DATASET_INVALID, so a
     * proof could never have been issued for one. */
    if (tamga_json_type(dataset) != TAMGA_JSON_OBJECT) {
        tamga_json_free(dataset);
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the dataset must be a JSON object");
    }

    root = tamga_json_new_object();
    account = tamga_json_new_object();
    machine = tamga_json_new_object();
    if (root == NULL || account == NULL || machine == NULL) {
        tamga_json_free(root);
        tamga_json_free(account);
        tamga_json_free(machine);
        tamga_json_free(dataset);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the proof payload");
    }

    /*
     * Written as a staircase rather than one chained condition, because what
     * is still outstanding differs at every step.
     *
     * tamga_json_object_set takes ownership of its `item` whether it
     * succeeds or fails -- but only of `item`. Until `account` has been set
     * INTO `root`, root does not own it, so a failure before that point
     * leaves account, machine and dataset live. A single chained condition
     * with one `tamga_json_free(root)` cleanup leaked exactly those: found by
     * failing allocation 24 of 50 in tests/unit/alloc_failure_test.c, worth
     * 16 blocks.
     */
    if (!tamga_json_object_set(
            account, "id", tamga_json_new_string(account_canonical, strlen(account_canonical))) ||
        !tamga_json_object_set(
            machine, "id", tamga_json_new_string(machine_canonical, strlen(machine_canonical))) ||
        !tamga_json_object_set(machine, "fingerprint",
                               tamga_json_new_string(fingerprint, strlen(fingerprint)))) {
        tamga_json_free(root);
        tamga_json_free(account);
        tamga_json_free(machine);
        tamga_json_free(dataset);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the proof payload");
    }
    /* Each of the three below hands one child to root. On success root owns
     * it; on failure the setter has already released it. Either way it drops
     * out of the cleanup list from that line on. */
    if (!tamga_json_object_set(root, "account", account)) {
        tamga_json_free(root);
        tamga_json_free(machine);
        tamga_json_free(dataset);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the proof payload");
    }
    if (!tamga_json_object_set(root, "machine", machine)) {
        tamga_json_free(root);
        tamga_json_free(dataset);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the proof payload");
    }
    if (!tamga_json_object_set(root, "dataset", dataset)) {
        tamga_json_free(root);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the proof payload");
    }

    payload = tamga_json_write_canonical(root, out_payload_len);
    tamga_json_free(root);
    if (payload == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not serialise the proof payload");
    }
    *out_payload = payload;
    return TAMGA_OK;
}

TamgaErrorCode tamga_proof_verify(const char *proof, const unsigned char *rsa_pubkey,
                                  size_t rsa_pubkey_len, const char *account_id,
                                  const char *machine_id, const char *fingerprint,
                                  const char *dataset_json, bool *out_valid) {
    TamgaErrorCode status;
    char *payload = NULL;
    size_t payload_len = 0u;
    unsigned char *signature = NULL;
    TamgaBase64Failure why;
    size_t signature_len = 0u;
    size_t prefix_len = sizeof(TAMGA_PROOF_PREFIX) - 1u;
    size_t proof_len;

    if (proof == NULL || rsa_pubkey == NULL || account_id == NULL || machine_id == NULL ||
        fingerprint == NULL || dataset_json == NULL || out_valid == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out_valid = false;

    if (rsa_pubkey_len == 0u || rsa_pubkey_len > TAMGA_MAX_REASONABLE_LEN) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "public key length is zero or exceeds the accepted maximum");
    }

    status = tamga_proof_build_payload(account_id, machine_id, fingerprint, dataset_json, &payload,
                                       &payload_len);
    if (status != TAMGA_OK) {
        return status;
    }

    /* From here on, anything wrong with the proof string itself is reported
     * as "not valid" rather than as a call failure: the caller asked whether
     * the proof holds, and it does not. */
    proof_len = strlen(proof);
    if (proof_len <= prefix_len || memcmp(proof, TAMGA_PROOF_PREFIX, prefix_len) != 0) {
        tamga_string_free(payload);
        return TAMGA_OK;
    }

    signature = tamga_base64_decode_alloc_why(&proof[prefix_len], proof_len - prefix_len,
                                              &signature_len, &why);
    if (signature == NULL) {
        tamga_string_free(payload);
        /* A signature that is not valid base64 makes the proof invalid, which
         * is an answer. Running out of memory is not an answer, and reporting
         * it as one would tell the caller a genuine proof was forged. */
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the proof signature");
        }
        return TAMGA_OK;
    }

    *out_valid =
        tamga_rsa_verify_pkcs1_sha256(rsa_pubkey, rsa_pubkey_len, (const unsigned char *)payload,
                                      payload_len, signature, signature_len);

    tamga_free(signature);
    tamga_string_free(payload);
    return TAMGA_OK;
}

/* --- v2 -------------------------------------------------------------------- */

static const char TAMGA_PROOF_V2_PREFIX[] = "v2.";

/* Compares a signed `account.id`-style field with the caller's expectation,
 * length included: an embedded NUL in the signed string must not truncate it. */
static bool tamga_proof_field_equals(const TamgaJson *object, const char *a, const char *b,
                                     const char *expected) {
    const TamgaJson *inner = (a != NULL) ? tamga_json_object_get(object, a) : object;

    return tamga_json_string_is(tamga_json_object_get(inner, b), expected);
}

static TamgaErrorCode tamga_proof_v2_check_dataset(const TamgaJson *payload,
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
static TamgaErrorCode tamga_proof_v2_judge(const TamgaJson *payload,
                                           const TamgaProofV2Options *options) {
    int64_t version = 0;
    int64_t issued_at = 0;
    const TamgaJson *license = tamga_json_object_get(payload, "license");

    if (tamga_json_type(payload) != TAMGA_JSON_OBJECT ||
        !tamga_json_as_int(tamga_json_object_get(payload, "v"), &version) || version != 2) {
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the proof payload is not version 2");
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
        return tamga_proof_v2_check_dataset(payload, options->expected_dataset_json);
    }
    return TAMGA_OK;
}

TamgaErrorCode tamga_proof_v2_verify(const char *proof, const TamgaSigningKeySet *keys,
                                     const TamgaProofV2Options *options, TamgaJson **out_payload) {
    const size_t prefix_len = sizeof(TAMGA_PROOF_V2_PREFIX) - 1u;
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
    if (proof_len <= prefix_len || memcmp(proof, TAMGA_PROOF_V2_PREFIX, prefix_len) != 0) {
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "an offline proof v2 starts with \"v2.\"");
    }
    middle = &proof[prefix_len];
    dot = strchr(middle, '.');
    if (dot == NULL || dot == middle || dot[1] == '\0' || strchr(dot + 1, '.') != NULL) {
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64,
                               "an offline proof v2 is \"v2.<payload>.<signature>\"");
    }
    middle_len = (size_t)(dot - middle);

    signature = tamga_base64url_decode_alloc_why(dot + 1, strlen(dot + 1), &signature_len, &why);
    if (signature == NULL) {
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the proof signature");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "the proof signature is not base64url");
    }
    /* Over the ASCII of the middle segment, before it is decoded. */
    if (signature_len != TAMGA_ED25519_SIG_LEN ||
        !tamga_key_set_find_verifier(keys, (const unsigned char *)middle, middle_len, signature,
                                     signature_len, NULL)) {
        tamga_free(signature);
        return tamga_error_set(TAMGA_ERR_SIGNATURE_INVALID,
                               "the offline proof's signature did not verify under any held key");
    }
    tamga_free(signature);

    payload_bytes = tamga_base64url_decode_alloc_why(middle, middle_len, &payload_len, &why);
    if (payload_bytes == NULL) {
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the proof payload");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "the proof payload is not base64url");
    }
    payload = tamga_json_parse((const char *)payload_bytes, payload_len, &parse_error);
    tamga_secure_free(payload_bytes, payload_len);
    if (payload == NULL) {
        if (tamga_json_error_is_out_of_memory(parse_error)) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse the proof payload");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the proof payload is malformed: %s",
                               (parse_error != NULL) ? parse_error : "unknown");
    }

    status = tamga_proof_v2_judge(payload, options);
    if (status != TAMGA_OK) {
        tamga_json_free(payload);
        return status;
    }
    *out_payload = payload;
    return TAMGA_OK;
}
