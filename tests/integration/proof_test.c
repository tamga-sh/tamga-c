/*
 * Offline proof v3 verification beyond the shared vectors: the expectations a
 * caller must state, the dataset and machine binding, payload fields that are
 * untrusted shape even after the signature passes, the context, and the
 * argument guards.
 *
 * The seven shared cases run in ml_dsa_vectors_test.c. The proofs under
 * tests/fixtures/hardening/ are signed by the hardening key with Python
 * `cryptography`'s ML-DSA-87.
 */
#include "tamga_test.h"

#include "tamga.h"
#include "util/json.h"

#include <stdio.h>
#include <string.h>

#define VECTOR_CAP 262144
#define CREATED 1764460800

static char g_text[VECTOR_CAP];

static TamgaJson *load_vectors(const char *name) {
    char path[128];
    size_t len;
    const char *error = NULL;

    (void)snprintf(path, sizeof(path), "vectors/%s", name);
    len = tt_read_fixture(path, (unsigned char *)g_text, sizeof(g_text) - 1u);
    if (len == (size_t)-1) {
        return NULL;
    }
    return tamga_json_parse(g_text, len, &error);
}

static const char *str(const TamgaJson *object, const char *key) {
    return tamga_json_as_string(tamga_json_object_get(object, key), NULL);
}

static TamgaSigningKeySet *key_set_of(const TamgaJson *vectors, const char *member) {
    TamgaSigningKeySet *set = NULL;

    if (tamga_signing_key_set_new(&set) != TAMGA_OK ||
        tamga_signing_key_set_add_public_key(set, str(vectors, member)) != TAMGA_OK) {
        tamga_signing_key_set_free(set);
        return NULL;
    }
    return set;
}

/* A key set holding the hardening keys named by `constants` ("public_key_b64",
 * "other_public_key_b64"), NULL-terminated. */
static TamgaSigningKeySet *hardening_keys(const char *const *constants) {
    TamgaSigningKeySet *set = NULL;
    char b64[4096];

    if (tamga_signing_key_set_new(&set) != TAMGA_OK) {
        return NULL;
    }
    for (; *constants != NULL; constants++) {
        if (!tt_fixture_string("hardening/constants.txt", *constants, b64, sizeof(b64)) ||
            tamga_signing_key_set_add_public_key(set, b64) != TAMGA_OK) {
            tamga_signing_key_set_free(set);
            return NULL;
        }
    }
    return set;
}

/* --- offline proof v3 ----------------------------------------------------- */

static TamgaErrorCode run_proof_case(const TamgaJson *vectors, const char *name, int64_t now,
                                     int64_t max_age) {
    const TamgaJson *cases = tamga_json_object_get(vectors, "cases");
    const TamgaJson *expected = tamga_json_object_get(vectors, "expected");
    TamgaSigningKeySet *keys = key_set_of(vectors, "public_key_b64");
    TamgaProofOptions options;
    TamgaErrorCode status = TAMGA_ERR_UNKNOWN;
    char *dataset = NULL;
    size_t i;

    tamga_proof_options_init(&options);
    options.expected_account_id = str(expected, "account_id");
    options.expected_machine_id = str(expected, "machine_id");
    options.expected_fingerprint = str(expected, "fingerprint");
    options.expected_license_id = str(expected, "license_id");
    options.expected_product_id = str(expected, "product_id");
    dataset = tamga_json_write(tamga_json_object_get(expected, "dataset"), NULL);
    options.expected_dataset_json = dataset;
    options.max_age_seconds = max_age;
    options.now_unix = now;

    for (i = 0u; keys != NULL && i < tamga_json_array_len(cases); i++) {
        const TamgaJson *entry = tamga_json_array_at(cases, i);

        if (strcmp(str(entry, "name"), name) == 0) {
            char *payload = NULL;

            status = tamga_offline_proof_v3_verify(str(entry, "proof"), keys, &options, &payload);
            /* A verified proof hands back its payload, and only then. */
            if ((status == TAMGA_OK) != (payload != NULL)) {
                status = TAMGA_ERR_UNKNOWN;
            }
            tamga_string_free(payload);
        }
    }
    tamga_string_free(dataset);
    tamga_signing_key_set_free(keys);
    return status;
}

TT_TEST(offline_proof_v3_demands_an_explicit_max_age_and_expectations) {
    TamgaJson *vectors = load_vectors("offline-proof-v3.json");

    TT_ASSERT_NOT_NULL(vectors);
    /* max_age_seconds left at zero: not "unlimited", not an age -- refused. */
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "valid", CREATED + 60, 0), TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "valid", CREATED + 60, -5), TAMGA_ERR_LENGTH_INVALID);
    tamga_json_free(vectors);
}

TT_TEST(offline_proof_v3_binds_the_dataset_and_the_machine) {
    TamgaJson *vectors = load_vectors("offline-proof-v3.json");
    const TamgaJson *entry = tamga_json_array_at(tamga_json_object_get(vectors, "cases"), 0u);
    const TamgaJson *expected = tamga_json_object_get(vectors, "expected");
    TamgaSigningKeySet *keys = key_set_of(vectors, "public_key_b64");
    TamgaProofOptions options;

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT_NOT_NULL(keys);
    tamga_proof_options_init(&options);
    options.expected_account_id = str(expected, "account_id");
    options.expected_machine_id = str(expected, "machine_id");
    options.expected_fingerprint = str(expected, "fingerprint");
    options.max_age_seconds = 86400;
    options.now_unix = CREATED + 60;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_OK);

    options.expected_dataset_json = "{\"nonce\":\"another\"}";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_ERR_PROOF_MISMATCH);
    options.expected_dataset_json = "{ \"nonce\" : \"verifier-nonce-123\" }";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_OK);
    options.expected_dataset_json = NULL;

    options.expected_fingerprint = "another-fingerprint";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_ERR_PROOF_MISMATCH);
    options.expected_fingerprint = str(expected, "fingerprint");
    options.expected_machine_id = "01936f3e-0000-7000-8000-000000000999";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_ERR_PROOF_MISMATCH);
    options.expected_machine_id = str(expected, "machine_id");
    options.expected_license_id = "01936f3e-0000-7000-8000-000000000999";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_ERR_LICENSE_MISMATCH);

    /* Shape errors are errors, never "valid = false": another version prefix
     * is a retired scheme, a wrong segment count a malformed proof. Neither
     * is a base64 problem. */
    options.expected_license_id = NULL;
    TT_ASSERT_REFUSED_AT(tamga_offline_proof_v3_verify("v1x0.AAAA", keys, &options, NULL),
                         TAMGA_ERR_UNSUPPORTED_SCHEME, "starts with \"v3.\"");
    TT_ASSERT_REFUSED_AT(tamga_offline_proof_v3_verify("v3.only-one-segment", keys, &options, NULL),
                         TAMGA_ERR_INVALID_JSON, "is \"v3.<payload>.<signature>\"");
    TT_ASSERT_REFUSED_AT(tamga_offline_proof_v3_verify("v3.a.b.c", keys, &options, NULL),
                         TAMGA_ERR_INVALID_JSON, "is \"v3.<payload>.<signature>\"");
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
}

/* Proofs a server would never mint: the payload's own fields are still
 * untrusted shape after the signature passes. */
static TamgaErrorCode verify_fixture_proof(const char *name, int64_t now) {
    TamgaJson *vectors = load_vectors("offline-proof-v3.json");
    const TamgaJson *expected = tamga_json_object_get(vectors, "expected");
    static const char *const KEY_A[] = {"public_key_b64", NULL};
    TamgaSigningKeySet *keys = hardening_keys(KEY_A);
    TamgaProofOptions options;
    char path[128];
    char proof[16384];
    size_t len;
    TamgaErrorCode status = TAMGA_ERR_UNKNOWN;

    (void)snprintf(path, sizeof(path), "hardening/%s", name);
    len = tt_read_fixture(path, (unsigned char *)proof, sizeof(proof) - 1u);
    if (vectors != NULL && keys != NULL && len != (size_t)-1) {
        proof[len] = '\0';
        tamga_proof_options_init(&options);
        options.expected_account_id = str(expected, "account_id");
        options.expected_machine_id = str(expected, "machine_id");
        options.expected_fingerprint = str(expected, "fingerprint");
        options.max_age_seconds = TAMGA_PROOF_MAX_AGE_UNLIMITED;
        options.now_unix = now;
        status = tamga_offline_proof_v3_verify(proof, keys, &options, NULL);
    }
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
    return status;
}

TT_TEST(offline_proof_v3_treats_signed_fields_as_untrusted_shape) {
    /* iat near INT64_MIN would overflow the age arithmetic and read as fresh. */
    TT_ASSERT_REFUSED_AT(verify_fixture_proof("proof_negative_iat.txt", CREATED),
                         TAMGA_ERR_INVALID_JSON, "no valid integer iat");
    /* suspended as a string, and no licence object: not "not suspended". */
    TT_ASSERT_REFUSED_AT(verify_fixture_proof("proof_suspended_is_a_string.txt", CREATED),
                         TAMGA_ERR_INVALID_JSON, "no licence state");
    TT_ASSERT_REFUSED_AT(verify_fixture_proof("proof_no_license.txt", CREATED),
                         TAMGA_ERR_INVALID_JSON, "no licence state");
    /* A signed account id with an embedded NUL does not equal its prefix. */
    TT_ASSERT_REFUSED_AT(verify_fixture_proof("proof_nul_in_account.txt", CREATED),
                         TAMGA_ERR_PROOF_MISMATCH, "different account or machine");
}

TT_TEST(offline_proof_v3_is_bound_to_its_prefix_version_key_and_context) {
    static const char *const BOTH[] = {"public_key_b64", "other_public_key_b64", NULL};
    TamgaSigningKeySet *both = hardening_keys(BOTH);

    TT_ASSERT_EQ_INT(verify_fixture_proof("proof_valid.txt", CREATED), TAMGA_OK);
    /* The retired "v2." form, even signed under the v3 context, is refused
     * by its prefix; a "v3." proof whose payload says v2 by its version. */
    TT_ASSERT_REFUSED_AT(verify_fixture_proof("proof_v2_prefix.txt", CREATED),
                         TAMGA_ERR_UNSUPPORTED_SCHEME, "starts with \"v3.\"");
    TT_ASSERT_REFUSED_AT(verify_fixture_proof("proof_version_2_payload.txt", CREATED),
                         TAMGA_ERR_INVALID_JSON, "not version 3");
    /* Signed under the licence-file context: a genuine signature, the wrong
     * context, refused. */
    TT_ASSERT_REFUSED_AT(verify_fixture_proof("proof_licence_context.txt", CREATED),
                         TAMGA_ERR_SIGNATURE_INVALID, "proof's signature did not verify");
    /* Signed by a key the set does not hold, and then by one it does. */
    TT_ASSERT_REFUSED_AT(verify_fixture_proof("proof_signed_by_other_key.txt", CREATED),
                         TAMGA_ERR_SIGNATURE_INVALID, "proof's signature did not verify");
    TT_ASSERT_NOT_NULL(both);
    {
        TamgaProofOptions options;
        char proof[16384];
        size_t len = tt_read_fixture("hardening/proof_signed_by_other_key.txt",
                                     (unsigned char *)proof, sizeof(proof) - 1u);

        TT_ASSERT(len != (size_t)-1);
        proof[len] = '\0';
        tamga_proof_options_init(&options);
        options.expected_account_id = "01936f3e-0000-7000-8000-00000000a001";
        options.expected_machine_id = "01936f3e-0000-7000-8000-00000000e001";
        options.expected_fingerprint =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        options.max_age_seconds = TAMGA_PROOF_MAX_AGE_UNLIMITED;
        options.now_unix = CREATED;
        TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(proof, both, &options, NULL), TAMGA_OK);
    }
    tamga_signing_key_set_free(both);
}

/* The valid fixture proof with its signature segment replaced. */
static TamgaErrorCode verify_with_signature_segment(const char *segment) {
    TamgaJson *vectors = load_vectors("offline-proof-v3.json");
    const TamgaJson *expected = tamga_json_object_get(vectors, "expected");
    static const char *const KEY_A[] = {"public_key_b64", NULL};
    TamgaSigningKeySet *keys = hardening_keys(KEY_A);
    TamgaProofOptions options;
    static char proof[16384];
    size_t len =
        tt_read_fixture("hardening/proof_valid.txt", (unsigned char *)proof, sizeof(proof) - 1u);
    char *last_dot;
    TamgaErrorCode status = TAMGA_ERR_UNKNOWN;

    if (vectors != NULL && keys != NULL && len != (size_t)-1) {
        proof[len] = '\0';
        last_dot = strrchr(proof, '.');
        if (last_dot != NULL && (size_t)(last_dot + 1 - proof) + strlen(segment) < sizeof(proof)) {
            (void)snprintf(last_dot + 1, sizeof(proof) - (size_t)(last_dot + 1 - proof), "%s",
                           segment);
            tamga_proof_options_init(&options);
            options.expected_account_id = str(expected, "account_id");
            options.expected_machine_id = str(expected, "machine_id");
            options.expected_fingerprint = str(expected, "fingerprint");
            options.max_age_seconds = TAMGA_PROOF_MAX_AGE_UNLIMITED;
            options.now_unix = CREATED;
            status = tamga_offline_proof_v3_verify(proof, keys, &options, NULL);
        }
    }
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
    return status;
}

TT_TEST(offline_proof_v3_gives_one_refusal_for_every_bad_signature_segment) {
    /* Not base64url, the standard alphabet, padding, and the wrong length:
     * all the same refusal as a signature that simply does not verify. */
    TT_ASSERT_REFUSED_AT(verify_with_signature_segment("!!!!"), TAMGA_ERR_SIGNATURE_INVALID,
                         "proof's signature did not verify under any of the 1 held key(s)");
    TT_ASSERT_REFUSED_AT(verify_with_signature_segment("ab+/"), TAMGA_ERR_SIGNATURE_INVALID,
                         "proof's signature did not verify under any of the 1 held key(s)");
    TT_ASSERT_REFUSED_AT(verify_with_signature_segment("AA=="), TAMGA_ERR_SIGNATURE_INVALID,
                         "proof's signature did not verify under any of the 1 held key(s)");
    TT_ASSERT_REFUSED_AT(verify_with_signature_segment("AAAA"), TAMGA_ERR_SIGNATURE_INVALID,
                         "proof's signature did not verify under any of the 1 held key(s)");
}

TT_TEST(offline_proof_v3_refuses_a_negative_clock_and_a_cut_struct_and_clears_its_output) {
    TamgaJson *vectors = load_vectors("offline-proof-v3.json");
    const TamgaJson *entry = tamga_json_array_at(tamga_json_object_get(vectors, "cases"), 0u);
    const TamgaJson *expected = tamga_json_object_get(vectors, "expected");
    TamgaSigningKeySet *keys = key_set_of(vectors, "public_key_b64");
    TamgaProofOptions options;
    char *payload = (char *)(uintptr_t)1u; /* garbage a caller might free on error */

    TT_ASSERT_NOT_NULL(keys);
    tamga_proof_options_init(&options);
    options.expected_account_id = str(expected, "account_id");
    options.expected_machine_id = str(expected, "machine_id");
    options.expected_fingerprint = str(expected, "fingerprint");
    options.max_age_seconds = 86400;
    options.now_unix = -5;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(str(entry, "proof"), keys, &options, &payload),
                     TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_NULL(payload);
    options.now_unix = CREATED + 60;
    options.struct_size = sizeof(size_t) + 3u;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_ERR_LENGTH_INVALID);
    /* Cleared even when an argument is missing. */
    payload = (char *)(uintptr_t)1u;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(NULL, keys, &options, &payload),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_NULL(payload);
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
}

TT_TEST(offline_proof_v3_payload_json_is_strict) {
    TT_ASSERT_EQ_INT(verify_fixture_proof("proof_duplicate_machine.txt", CREATED),
                     TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "proof payload is malformed"));
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "duplicate key"));
    TT_ASSERT_EQ_INT(verify_fixture_proof("proof_huge_iat.txt", CREATED), TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "number is out of range"));
}

int main(void) {
    TT_RUN(offline_proof_v3_demands_an_explicit_max_age_and_expectations);
    TT_RUN(offline_proof_v3_binds_the_dataset_and_the_machine);
    TT_RUN(offline_proof_v3_treats_signed_fields_as_untrusted_shape);
    TT_RUN(offline_proof_v3_is_bound_to_its_prefix_version_key_and_context);
    TT_RUN(offline_proof_v3_gives_one_refusal_for_every_bad_signature_segment);
    TT_RUN(offline_proof_v3_refuses_a_negative_clock_and_a_cut_struct_and_clears_its_output);
    TT_RUN(offline_proof_v3_payload_json_is_strict);
    return TT_SUMMARY();
}
