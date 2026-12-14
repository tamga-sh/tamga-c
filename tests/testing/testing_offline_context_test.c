/*
 * The offline-bundle signing context (module 21): its signer entry point and the
 * live-key-only verification an import uses.
 */
#include "testing_helpers.h"

#include "checkout/key_set.h"
#include "crypto/ml_dsa.h"

static const unsigned char MESSAGE[] = "the enc string of a bundle";

TT_TEST(the_bundle_context_signs_and_verifies_only_as_a_bundle) {
    TamgaTestingKey *key = th_new_key();
    TamgaSigningKeySet *set = th_key_set(key);
    unsigned char signature[TAMGA_ML_DSA_87_SIG_LEN];

    TT_ASSERT_NOT_NULL(key);
    TT_ASSERT_NOT_NULL(set);
    TT_ASSERT_EQ_INT(tamga_testing_sign(key, TAMGA_TESTING_CONTEXT_OFFLINE_BUNDLE, MESSAGE,
                                        sizeof(MESSAGE) - 1u, signature),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_key_set_verify(set, TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE, MESSAGE,
                                          sizeof(MESSAGE) - 1u, signature, sizeof(signature),
                                          "offline bundle"),
                     TAMGA_OK);
    /* The same bytes under every other format's context are refused. */
    TT_ASSERT_EQ_INT(tamga_key_set_verify(set, TAMGA_SIGNING_CONTEXT_LICENSE_FILE, MESSAGE,
                                          sizeof(MESSAGE) - 1u, signature, sizeof(signature),
                                          "licence-file"),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(tamga_key_set_verify(set, TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF, MESSAGE,
                                          sizeof(MESSAGE) - 1u, signature, sizeof(signature),
                                          "offline proof"),
                     TAMGA_ERR_SIGNATURE_INVALID);
    tamga_signing_key_set_free(set);
    tamga_testing_key_free(key);
}

TT_TEST(the_live_verify_skips_a_retired_key_and_the_plain_one_does_not) {
    TamgaTestingKey *active = th_seeded_key(1u);
    TamgaTestingKey *retired = th_seeded_key(2u);
    TamgaTestingKeyEntry entries[2];
    TamgaSigningKeySet *set = NULL;
    char *json = NULL;
    unsigned char by_active[TAMGA_ML_DSA_87_SIG_LEN];
    unsigned char by_retired[TAMGA_ML_DSA_87_SIG_LEN];
    const size_t len = sizeof(MESSAGE) - 1u;

    TT_ASSERT_NOT_NULL(active);
    TT_ASSERT_NOT_NULL(retired);
    entries[0].key = active;
    entries[0].retired = false;
    entries[1].key = retired;
    entries[1].retired = true;
    TT_ASSERT_EQ_INT(tamga_testing_signing_keys_json(entries, 2u, &json), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(set, json, strlen(json), NULL, NULL, NULL),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_testing_sign(active, TAMGA_TESTING_CONTEXT_OFFLINE_BUNDLE, MESSAGE, len, by_active),
        TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_testing_sign(retired, TAMGA_TESTING_CONTEXT_OFFLINE_BUNDLE, MESSAGE, len, by_retired),
        TAMGA_OK);

    TT_ASSERT_EQ_INT(tamga_key_set_verify_live(set, TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE, MESSAGE,
                                               len, by_active, sizeof(by_active), "offline bundle"),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_key_set_verify_live(set, TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE, MESSAGE,
                                               len, by_retired, sizeof(by_retired),
                                               "offline bundle"),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(tamga_key_set_verify(set, TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE, MESSAGE, len,
                                          by_retired, sizeof(by_retired), "offline bundle"),
                     TAMGA_OK);
    /* A wrong-length signature is the same refusal, never a crash. */
    TT_ASSERT_EQ_INT(tamga_key_set_verify_live(set, TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE, MESSAGE,
                                               len, by_active, sizeof(by_active) - 1u,
                                               "offline bundle"),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(tamga_key_set_verify_live(set, TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE, MESSAGE,
                                               len, NULL, 0u, "offline bundle"),
                     TAMGA_ERR_SIGNATURE_INVALID);

    tamga_string_free(json);
    tamga_signing_key_set_free(set);
    tamga_testing_key_free(active);
    tamga_testing_key_free(retired);
}

int main(void) {
    TT_RUN(the_bundle_context_signs_and_verifies_only_as_a_bundle);
    TT_RUN(the_live_verify_skips_a_retired_key_and_the_plain_one_does_not);
    return TT_SUMMARY();
}
