/*
 * The shared golden vectors (tests/fixtures/vectors/), every case.
 *
 * Both files come from the hardening contract's generator and are asserted by
 * every SDK and by the server, so a pass here is evidence that this SDK agrees
 * with the others about the exact bytes of a signed response and of an offline
 * proof v2 -- which is the only thing that makes either of them useful.
 */
#include "tamga_test.h"

#include "tamga.h"
#include "util/json.h"

#include <stdio.h>
#include <string.h>

#define VECTOR_CAP 65536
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

/* --- offline proof v2 ----------------------------------------------------- */

static TamgaErrorCode run_proof_case(const TamgaJson *vectors, const char *name, int64_t now,
                                     int64_t max_age) {
    const TamgaJson *cases = tamga_json_object_get(vectors, "cases");
    const TamgaJson *expected = tamga_json_object_get(vectors, "expected");
    TamgaSigningKeySet *keys = key_set_of(vectors, "public_key_b64");
    TamgaProofV2Options options;
    TamgaErrorCode status = TAMGA_ERR_UNKNOWN;
    char *dataset = NULL;
    size_t i;

    tamga_proof_v2_options_init(&options);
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

            status = tamga_offline_proof_v2_verify(str(entry, "proof"), keys, &options, &payload);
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

TT_TEST(offline_proof_v2_vectors) {
    TamgaJson *vectors = load_vectors("offline-proof-v2.json");

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT_EQ_SIZE(tamga_json_array_len(tamga_json_object_get(vectors, "cases")), 7u);

    TT_ASSERT_EQ_INT(run_proof_case(vectors, "valid", CREATED + 3600, 86400), TAMGA_OK);
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "too_old", CREATED, 86400), TAMGA_ERR_PROOF_TOO_OLD);
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "issued_in_future", CREATED, 86400),
                     TAMGA_ERR_PROOF_NOT_YET_VALID);
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "other_product", CREATED + 3600, 86400),
                     TAMGA_ERR_PRODUCT_MISMATCH);
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "suspended_licence", CREATED + 3600, 86400),
                     TAMGA_ERR_LICENSE_SUSPENDED);
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "signed_by_unknown_key", CREATED + 3600, 86400),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(
        run_proof_case(vectors, "payload_swapped_signature_kept", CREATED + 3600, 86400),
        TAMGA_ERR_SIGNATURE_INVALID);

    /* The tolerance and the age bound sit exactly where the contract says. */
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "issued_in_future", CREATED + 600 - 60, 86400),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "valid", CREATED + 86400, 86400), TAMGA_OK);
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "valid", CREATED + 86401, 86400),
                     TAMGA_ERR_PROOF_TOO_OLD);
    TT_ASSERT_EQ_INT(
        run_proof_case(vectors, "valid", CREATED + 10 * 86400, TAMGA_PROOF_MAX_AGE_UNLIMITED),
        TAMGA_OK);
    tamga_json_free(vectors);
}

TT_TEST(offline_proof_v2_demands_an_explicit_max_age_and_expectations) {
    TamgaJson *vectors = load_vectors("offline-proof-v2.json");

    TT_ASSERT_NOT_NULL(vectors);
    /* max_age_seconds left at zero: not "unlimited", not an age -- refused. */
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "valid", CREATED + 60, 0), TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "valid", CREATED + 60, -5), TAMGA_ERR_LENGTH_INVALID);
    tamga_json_free(vectors);
}

TT_TEST(offline_proof_v2_binds_the_dataset_and_the_machine) {
    TamgaJson *vectors = load_vectors("offline-proof-v2.json");
    const TamgaJson *entry = tamga_json_array_at(tamga_json_object_get(vectors, "cases"), 0u);
    const TamgaJson *expected = tamga_json_object_get(vectors, "expected");
    TamgaSigningKeySet *keys = key_set_of(vectors, "public_key_b64");
    TamgaProofV2Options options;

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT_NOT_NULL(keys);
    tamga_proof_v2_options_init(&options);
    options.expected_account_id = str(expected, "account_id");
    options.expected_machine_id = str(expected, "machine_id");
    options.expected_fingerprint = str(expected, "fingerprint");
    options.max_age_seconds = 86400;
    options.now_unix = CREATED + 60;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_OK);

    options.expected_dataset_json = "{\"nonce\":\"another\"}";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_ERR_PROOF_MISMATCH);
    options.expected_dataset_json = "{ \"nonce\" : \"verifier-nonce-123\" }";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_OK);
    options.expected_dataset_json = NULL;

    options.expected_fingerprint = "another-fingerprint";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_ERR_PROOF_MISMATCH);
    options.expected_fingerprint = str(expected, "fingerprint");
    options.expected_machine_id = "01936f3e-0000-7000-8000-000000000999";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_ERR_PROOF_MISMATCH);
    options.expected_machine_id = str(expected, "machine_id");
    options.expected_license_id = "01936f3e-0000-7000-8000-000000000999";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_ERR_LICENSE_MISMATCH);

    /* Shape errors are errors, never "valid = false". */
    options.expected_license_id = NULL;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify("v1x0.AAAA", keys, &options, NULL),
                     TAMGA_ERR_INVALID_BASE64);
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify("v2.only-one-segment", keys, &options, NULL),
                     TAMGA_ERR_INVALID_BASE64);
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify("v2.a.b.c", keys, &options, NULL),
                     TAMGA_ERR_INVALID_BASE64);
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
}

/* Proofs a server would never mint: the payload's own fields are still
 * untrusted shape after the signature passes. */
static TamgaErrorCode verify_fixture_proof(const char *name, int64_t now) {
    TamgaJson *vectors = load_vectors("offline-proof-v2.json");
    const TamgaJson *expected = tamga_json_object_get(vectors, "expected");
    TamgaSigningKeySet *keys = key_set_of(vectors, "public_key_b64");
    TamgaProofV2Options options;
    char path[128];
    char proof[4096];
    size_t len;
    TamgaErrorCode status = TAMGA_ERR_UNKNOWN;

    (void)snprintf(path, sizeof(path), "hardening/%s", name);
    len = tt_read_fixture(path, (unsigned char *)proof, sizeof(proof) - 1u);
    if (vectors != NULL && keys != NULL && len != (size_t)-1) {
        proof[len] = '\0';
        tamga_proof_v2_options_init(&options);
        options.expected_account_id = str(expected, "account_id");
        options.expected_machine_id = str(expected, "machine_id");
        options.expected_fingerprint = str(expected, "fingerprint");
        options.max_age_seconds = TAMGA_PROOF_MAX_AGE_UNLIMITED;
        options.now_unix = now;
        status = tamga_offline_proof_v2_verify(proof, keys, &options, NULL);
    }
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
    return status;
}

TT_TEST(offline_proof_v2_treats_signed_fields_as_untrusted_shape) {
    /* iat near INT64_MIN would overflow the age arithmetic and read as fresh. */
    TT_ASSERT_EQ_INT(verify_fixture_proof("proof_negative_iat.txt", CREATED),
                     TAMGA_ERR_INVALID_JSON);
    /* suspended as a string, and no licence object: not "not suspended". */
    TT_ASSERT_EQ_INT(verify_fixture_proof("proof_suspended_is_a_string.txt", CREATED),
                     TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_EQ_INT(verify_fixture_proof("proof_no_license.txt", CREATED), TAMGA_ERR_INVALID_JSON);
    /* A signed account id with an embedded NUL does not equal its prefix. */
    TT_ASSERT_EQ_INT(verify_fixture_proof("proof_nul_in_account.txt", CREATED),
                     TAMGA_ERR_PROOF_MISMATCH);
}

TT_TEST(offline_proof_v2_refuses_a_negative_clock_and_a_cut_struct_and_clears_its_output) {
    TamgaJson *vectors = load_vectors("offline-proof-v2.json");
    const TamgaJson *entry = tamga_json_array_at(tamga_json_object_get(vectors, "cases"), 0u);
    const TamgaJson *expected = tamga_json_object_get(vectors, "expected");
    TamgaSigningKeySet *keys = key_set_of(vectors, "public_key_b64");
    TamgaProofV2Options options;
    char *payload = (char *)(uintptr_t)1u; /* garbage a caller might free on error */

    TT_ASSERT_NOT_NULL(keys);
    tamga_proof_v2_options_init(&options);
    options.expected_account_id = str(expected, "account_id");
    options.expected_machine_id = str(expected, "machine_id");
    options.expected_fingerprint = str(expected, "fingerprint");
    options.max_age_seconds = 86400;
    options.now_unix = -5;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify(str(entry, "proof"), keys, &options, &payload),
                     TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_NULL(payload);
    options.now_unix = CREATED + 60;
    options.struct_size = sizeof(size_t) + 3u;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify(str(entry, "proof"), keys, &options, NULL),
                     TAMGA_ERR_LENGTH_INVALID);
    /* Cleared even when an argument is missing. */
    payload = (char *)(uintptr_t)1u;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v2_verify(NULL, keys, &options, &payload),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_NULL(payload);
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
}

int main(void) {
    TT_RUN(offline_proof_v2_vectors);
    TT_RUN(offline_proof_v2_demands_an_explicit_max_age_and_expectations);
    TT_RUN(offline_proof_v2_binds_the_dataset_and_the_machine);
    TT_RUN(offline_proof_v2_treats_signed_fields_as_untrusted_shape);
    TT_RUN(offline_proof_v2_refuses_a_negative_clock_and_a_cut_struct_and_clears_its_output);
    return TT_SUMMARY();
}
