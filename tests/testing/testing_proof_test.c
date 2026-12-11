/*
 * Offline proofs (v3) built by tamga_testing, verified by
 * tamga_offline_proof_v3_verify().
 */
#include "testing_helpers.h"

#include <stdio.h>

typedef struct ProofFixture {
    TamgaTestingKey *key;
    TamgaSigningKeySet *keys;
    char *proof;
} ProofFixture;

static void fixture_free(ProofFixture *fixture) {
    tamga_string_free(fixture->proof);
    tamga_signing_key_set_free(fixture->keys);
    tamga_testing_key_free(fixture->key);
    memset(fixture, 0, sizeof(*fixture));
}

static bool fixture_init(ProofFixture *fixture, const TamgaTestingProofSpec *spec) {
    char *payload = NULL;
    bool ok;

    memset(fixture, 0, sizeof(*fixture));
    fixture->key = th_new_key();
    fixture->keys = (fixture->key != NULL) ? th_key_set(fixture->key) : NULL;
    ok = fixture->keys != NULL &&
         tamga_testing_proof_payload(fixture->key, spec, &payload) == TAMGA_OK &&
         tamga_testing_offline_proof(fixture->key, payload, &fixture->proof) == TAMGA_OK;
    tamga_string_free(payload);
    if (!ok) {
        fixture_free(fixture);
    }
    return ok;
}

static void default_options(TamgaProofOptions *options) {
    tamga_proof_options_init(options);
    options->expected_account_id = TAMGA_TESTING_DEFAULT_ACCOUNT_ID;
    options->expected_machine_id = TAMGA_TESTING_DEFAULT_MACHINE_ID;
    options->expected_fingerprint = TAMGA_TESTING_DEFAULT_FINGERPRINT;
    options->expected_license_id = TAMGA_TESTING_DEFAULT_LICENSE_ID;
    options->expected_product_id = TAMGA_TESTING_DEFAULT_PRODUCT_ID;
    options->max_age_seconds = 3600;
}

TT_TEST(a_proof_round_trips_and_returns_its_payload) {
    TamgaTestingProofSpec spec;
    ProofFixture fixture;
    TamgaProofOptions options;
    char *payload = NULL;

    tamga_testing_proof_spec_init(&spec);
    TT_ASSERT(fixture_init(&fixture, &spec));
    default_options(&options);
    TT_ASSERT(strncmp(fixture.proof, "v3.", 3u) == 0);
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(fixture.proof, fixture.keys, &options, &payload),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(payload);
    TT_ASSERT(strstr(payload, TAMGA_TESTING_DEFAULT_MACHINE_ID) != NULL);
    TT_ASSERT(strstr(payload, "\"v\":3") != NULL);
    tamga_string_free(payload);
    fixture_free(&fixture);
}

TT_TEST(the_proof_has_three_base64url_segments_without_padding) {
    TamgaTestingProofSpec spec;
    ProofFixture fixture;
    const char *first_dot;
    const char *second_dot;

    tamga_testing_proof_spec_init(&spec);
    TT_ASSERT(fixture_init(&fixture, &spec));
    first_dot = strchr(fixture.proof, '.');
    TT_ASSERT_NOT_NULL(first_dot);
    second_dot = strchr(first_dot + 1, '.');
    TT_ASSERT_NOT_NULL(second_dot);
    TT_ASSERT_NULL(strchr(second_dot + 1, '.'));
    TT_ASSERT_NULL(strpbrk(fixture.proof, "+/="));
    fixture_free(&fixture);
}

TT_TEST(a_dataset_is_signed_and_must_match_when_the_verifier_asks) {
    TamgaTestingProofSpec spec;
    ProofFixture fixture;
    TamgaProofOptions options;
    char *payload = NULL;

    tamga_testing_proof_spec_init(&spec);
    spec.dataset_json = "{\"nonce\":\"abc\",\"n\":1}";
    TT_ASSERT(fixture_init(&fixture, &spec));
    default_options(&options);
    /* Key order is irrelevant to the comparison. */
    options.expected_dataset_json = "{\"n\":1,\"nonce\":\"abc\"}";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(fixture.proof, fixture.keys, &options, &payload),
                     TAMGA_OK);
    tamga_string_free(payload);

    options.expected_dataset_json = "{\"nonce\":\"other\",\"n\":1}";
    payload = NULL;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(fixture.proof, fixture.keys, &options, &payload),
                     TAMGA_ERR_PROOF_MISMATCH);
    TT_ASSERT_NULL(payload);
    fixture_free(&fixture);
}

TT_TEST(a_proof_for_another_account_machine_or_fingerprint_is_a_mismatch) {
    TamgaTestingProofSpec spec;
    ProofFixture fixture;
    TamgaProofOptions options;
    char *payload = NULL;

    tamga_testing_proof_spec_init(&spec);
    TT_ASSERT(fixture_init(&fixture, &spec));

    default_options(&options);
    options.expected_account_id = "01936f3e-0000-7000-8000-00000000a999";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(fixture.proof, fixture.keys, &options, &payload),
                     TAMGA_ERR_PROOF_MISMATCH);
    default_options(&options);
    options.expected_machine_id = "01936f3e-0000-7000-8000-00000000e999";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(fixture.proof, fixture.keys, &options, &payload),
                     TAMGA_ERR_PROOF_MISMATCH);
    default_options(&options);
    options.expected_fingerprint = "not-the-fingerprint";
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(fixture.proof, fixture.keys, &options, &payload),
                     TAMGA_ERR_PROOF_MISMATCH);
    TT_ASSERT_NULL(payload);
    fixture_free(&fixture);
}

TT_TEST(an_old_proof_and_a_future_proof_are_judged_by_the_time) {
    TamgaTestingProofSpec spec;
    ProofFixture fixture;
    TamgaProofOptions options;
    char *payload = NULL;

    tamga_testing_proof_spec_init(&spec);
    spec.issued_at = 1700000000;
    TT_ASSERT(fixture_init(&fixture, &spec));
    default_options(&options);
    options.now_unix = 1700000000 + 7200;
    options.max_age_seconds = 3600;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(fixture.proof, fixture.keys, &options, &payload),
                     TAMGA_ERR_PROOF_TOO_OLD);
    options.max_age_seconds = TAMGA_PROOF_MAX_AGE_UNLIMITED;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(fixture.proof, fixture.keys, &options, &payload),
                     TAMGA_OK);
    tamga_string_free(payload);
    payload = NULL;
    options.now_unix = 1700000000 - 7200;
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(fixture.proof, fixture.keys, &options, &payload),
                     TAMGA_ERR_PROOF_NOT_YET_VALID);
    fixture_free(&fixture);
}

TT_TEST(a_tampered_proof_and_a_proof_from_another_key_are_refused) {
    TamgaTestingProofSpec spec;
    ProofFixture fixture;
    TamgaProofOptions options;
    TamgaTestingKey *other = th_seeded_key(0x07);
    char *payload = NULL;
    char *tampered;
    char *foreign = NULL;
    char *foreign_payload = NULL;
    char *dot;

    tamga_testing_proof_spec_init(&spec);
    TT_ASSERT(fixture_init(&fixture, &spec));
    TT_ASSERT_NOT_NULL(other);
    default_options(&options);

    /* One character of the signed middle segment changed (the first is the
     * payload's own '{', so use the one after it, a letter in base64url). */
    tampered = (char *)tamga_malloc(strlen(fixture.proof) + 1u);
    TT_ASSERT_NOT_NULL(tampered);
    memcpy(tampered, fixture.proof, strlen(fixture.proof) + 1u);
    dot = strchr(tampered, '.');
    TT_ASSERT_NOT_NULL(dot);
    dot[2] = (dot[2] == 'A') ? 'B' : 'A';
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(tampered, fixture.keys, &options, &payload),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NULL(payload);
    tamga_free(tampered);

    TT_ASSERT_EQ_INT(tamga_testing_proof_payload(other, &spec, &foreign_payload), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_offline_proof(other, foreign_payload, &foreign), TAMGA_OK);
    TT_ASSERT(tamga_offline_proof_v3_verify(foreign, fixture.keys, &options, &payload) != TAMGA_OK);
    TT_ASSERT_NULL(payload);

    tamga_string_free(foreign);
    tamga_string_free(foreign_payload);
    tamga_testing_key_free(other);
    fixture_free(&fixture);
}

TT_TEST(a_proof_signed_under_another_context_is_refused) {
    /* The same proof body, signed under the LICENCE-file context. */
    TamgaTestingProofSpec spec;
    ProofFixture fixture;
    TamgaProofOptions options;
    char *payload_json = NULL;
    char *proof = NULL;
    char *payload = NULL;
    const char *first_dot;
    const char *second_dot;
    unsigned char signature[TAMGA_ML_DSA_87_SIGNATURE_LEN];
    char *sig_b64;
    size_t middle_len;
    char *middle;
    size_t proof_cap;
    size_t i;

    tamga_testing_proof_spec_init(&spec);
    TT_ASSERT(fixture_init(&fixture, &spec));
    default_options(&options);
    first_dot = strchr(fixture.proof, '.');
    second_dot = strchr(first_dot + 1, '.');
    middle_len = (size_t)(second_dot - first_dot - 1);
    middle = (char *)tamga_malloc(middle_len + 1u);
    TT_ASSERT_NOT_NULL(middle);
    memcpy(middle, first_dot + 1, middle_len);
    middle[middle_len] = '\0';
    TT_ASSERT_EQ_INT(tamga_testing_sign(fixture.key, TAMGA_TESTING_CONTEXT_LICENSE_FILE,
                                        (const unsigned char *)middle, middle_len, signature),
                     TAMGA_OK);
    sig_b64 = tamga_base64_encode_alloc(signature, sizeof(signature));
    TT_ASSERT_NOT_NULL(sig_b64);
    for (i = 0u; sig_b64[i] != '\0'; i++) {
        sig_b64[i] = (sig_b64[i] == '+') ? '-' : (sig_b64[i] == '/') ? '_' : sig_b64[i];
    }
    sig_b64[strcspn(sig_b64, "=")] = '\0';
    proof_cap = middle_len + strlen(sig_b64) + 8u;
    proof = (char *)tamga_malloc(proof_cap);
    TT_ASSERT_NOT_NULL(proof);
    (void)snprintf(proof, proof_cap, "v3.%s.%s", middle, sig_b64);
    TT_ASSERT_EQ_INT(tamga_offline_proof_v3_verify(proof, fixture.keys, &options, &payload),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NULL(payload);
    tamga_free(proof);
    tamga_string_free(sig_b64);
    tamga_free(middle);
    tamga_string_free(payload_json);
    fixture_free(&fixture);
}

TT_TEST(proof_fields_can_be_overridden_and_bad_input_is_refused) {
    TamgaTestingProofSpec spec;
    char *payload = NULL;

    tamga_testing_proof_spec_init(&spec);
    spec.suspended = true;
    spec.license_expiry = NULL;
    spec.overrides_json = "{\"v\":4,\"license\":{\"status\":\"EXPIRED\"}}";
    TT_ASSERT_EQ_INT(tamga_testing_proof_payload(NULL, &spec, &payload), TAMGA_OK);
    TT_ASSERT(strstr(payload, "\"v\":4") != NULL);
    TT_ASSERT(strstr(payload, "\"status\":\"EXPIRED\"") != NULL);
    TT_ASSERT(strstr(payload, "\"suspended\":true") != NULL);
    /* No key named: no kid is written. */
    TT_ASSERT(strstr(payload, "\"kid\"") == NULL);
    tamga_string_free(payload);

    tamga_testing_proof_spec_init(&spec);
    spec.dataset_json = "[1]";
    TT_ASSERT_EQ_INT(tamga_testing_proof_payload(NULL, &spec, &payload), TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_NULL(payload);
    TT_ASSERT_EQ_INT(tamga_testing_proof_payload(NULL, NULL, &payload), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_testing_offline_proof(NULL, "{}", &payload), TAMGA_ERR_NULL_ARGUMENT);
}

int main(void) {
    TT_RUN(a_proof_round_trips_and_returns_its_payload);
    TT_RUN(the_proof_has_three_base64url_segments_without_padding);
    TT_RUN(a_dataset_is_signed_and_must_match_when_the_verifier_asks);
    TT_RUN(a_proof_for_another_account_machine_or_fingerprint_is_a_mismatch);
    TT_RUN(an_old_proof_and_a_future_proof_are_judged_by_the_time);
    TT_RUN(a_tampered_proof_and_a_proof_from_another_key_are_refused);
    TT_RUN(a_proof_signed_under_another_context_is_refused);
    TT_RUN(proof_fields_can_be_overridden_and_bad_input_is_refused);
    return TT_SUMMARY();
}
