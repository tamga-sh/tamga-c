/*
 * The test-only key: generation, the SPKI/kid it publishes, determinism from a
 * seed, and the signatures it makes under each context.
 */
#include "testing_helpers.h"

#include "crypto/ml_dsa.h"

#include <stdlib.h>

/* ML-DSA-87 from_seed(sha256("tamga-c hardening fixture key A")): the key the
 * committed hardening fixtures were signed with by an implementation that is
 * not this one. */
#define HARDENING_SEED_A_HEX "2ace5138e0c0f78aff9f038071172141529d6db65a21f1e2223f1e9751b6acaa"

TT_TEST(a_generated_key_publishes_a_valid_spki_and_kid) {
    TamgaTestingKey *key = th_new_key();
    const unsigned char *spki;
    size_t spki_len = 0u;
    char kid[TAMGA_TESTING_KEY_ID_SIZE];
    char computed[TAMGA_KEY_ID_SIZE];
    char *base64 = NULL;

    TT_ASSERT_NOT_NULL(key);
    spki = tamga_testing_key_public_spki(key, &spki_len);
    TT_ASSERT_NOT_NULL(spki);
    TT_ASSERT_EQ_SIZE(spki_len, 2614u);
    TT_ASSERT(tamga_ml_dsa_spki_is_valid(spki, spki_len));

    TT_ASSERT_EQ_INT(tamga_testing_key_public_base64(key, &base64), TAMGA_OK);
    TT_ASSERT_NOT_NULL(base64);
    TT_ASSERT_EQ_INT(tamga_testing_key_id(key, kid), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(strlen(kid), 16u);
    /* The library's own derivation, from the base64 an application would pin. */
    TT_ASSERT_EQ_INT(tamga_signing_key_id(base64, computed), TAMGA_OK);
    TT_ASSERT_EQ_STR(kid, computed);

    tamga_string_free(base64);
    tamga_testing_key_free(key);
}

TT_TEST(two_generated_keys_differ) {
    TamgaTestingKey *a = th_new_key();
    TamgaTestingKey *b = th_new_key();
    char kid_a[TAMGA_TESTING_KEY_ID_SIZE];
    char kid_b[TAMGA_TESTING_KEY_ID_SIZE];

    TT_ASSERT_NOT_NULL(a);
    TT_ASSERT_NOT_NULL(b);
    TT_ASSERT_EQ_INT(tamga_testing_key_id(a, kid_a), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_key_id(b, kid_b), TAMGA_OK);
    TT_ASSERT(strcmp(kid_a, kid_b) != 0);
    tamga_testing_key_free(a);
    tamga_testing_key_free(b);
}

TT_TEST(a_seed_gives_the_same_key_every_time_and_matches_an_independent_implementation) {
    unsigned char seed[TAMGA_TESTING_SEED_BYTES];
    TamgaTestingKey *first = NULL;
    TamgaTestingKey *second = NULL;
    char *base64 = NULL;
    char expected[4096];
    char expected_kid[32];
    char kid[TAMGA_TESTING_KEY_ID_SIZE];

    TT_ASSERT_EQ_SIZE(tt_hex2bin(HARDENING_SEED_A_HEX, seed, sizeof(seed)), sizeof(seed));
    TT_ASSERT_EQ_INT(tamga_testing_key_from_seed(seed, &first), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_key_from_seed(seed, &second), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_key_public_base64(first, &base64), TAMGA_OK);

    /* Known answer: the public key and kid Python's `cryptography` derives from
     * the same seed, committed with the hardening fixtures. */
    TT_ASSERT(
        tt_fixture_string("hardening/constants.txt", "public_key_b64", expected, sizeof(expected)));
    TT_ASSERT(
        tt_fixture_string("hardening/constants.txt", "kid", expected_kid, sizeof(expected_kid)));
    TT_ASSERT_EQ_STR(base64, expected);
    TT_ASSERT_EQ_INT(tamga_testing_key_id(first, kid), TAMGA_OK);
    TT_ASSERT_EQ_STR(kid, expected_kid);

    {
        size_t len_a = 0u;
        size_t len_b = 0u;
        const unsigned char *a = tamga_testing_key_public_spki(first, &len_a);
        const unsigned char *b = tamga_testing_key_public_spki(second, &len_b);

        TT_ASSERT_EQ_SIZE(len_a, len_b);
        TT_ASSERT_EQ_MEM(a, b, len_a);
    }
    tamga_string_free(base64);
    tamga_testing_key_free(first);
    tamga_testing_key_free(second);
}

TT_TEST(signatures_are_4627_bytes_randomised_and_verify_under_their_own_context_only) {
    TamgaTestingKey *key = th_new_key();
    const unsigned char message[] = "a message";
    unsigned char first[TAMGA_ML_DSA_87_SIGNATURE_LEN];
    unsigned char second[TAMGA_ML_DSA_87_SIGNATURE_LEN];
    size_t spki_len = 0u;
    const unsigned char *spki;
    int context;

    TT_ASSERT_NOT_NULL(key);
    spki = tamga_testing_key_public_spki(key, &spki_len);
    TT_ASSERT_EQ_INT(tamga_testing_sign(key, TAMGA_TESTING_CONTEXT_LICENSE_FILE, message,
                                        sizeof(message) - 1u, first),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_sign(key, TAMGA_TESTING_CONTEXT_LICENSE_FILE, message,
                                        sizeof(message) - 1u, second),
                     TAMGA_OK);
    /* Hedged signing: the same message signed twice differs, both verify. */
    TT_ASSERT(memcmp(first, second, sizeof(first)) != 0);

    for (context = 0; context < 4; context++) {
        unsigned char signature[TAMGA_ML_DSA_87_SIGNATURE_LEN];
        int verifier;

        TT_ASSERT_EQ_INT(tamga_testing_sign(key, (TamgaTestingContext)context, message,
                                            sizeof(message) - 1u, signature),
                         TAMGA_OK);
        for (verifier = 0; verifier < 4; verifier++) {
            bool ok = tamga_ml_dsa_87_verify(spki, spki_len, (TamgaSigningContext)verifier, message,
                                             sizeof(message) - 1u, signature,
                                             sizeof(signature)) == TAMGA_OK;

            /* Accepted by exactly the context it was made under. */
            if (ok != (verifier == context)) {
                TT_FAIL_("signed under context %d, verifier context %d gave %d", context, verifier,
                         (int)ok);
            }
        }
    }
    tamga_testing_key_free(key);
}

TT_TEST(a_raw_context_signature_is_refused_by_every_real_context) {
    TamgaTestingKey *key = th_new_key();
    const unsigned char message[] = "a message";
    static const unsigned char wrong[] = "tamga/not-a-format/v1";
    unsigned char signature[TAMGA_ML_DSA_87_SIGNATURE_LEN];
    size_t spki_len = 0u;
    const unsigned char *spki;
    int verifier;

    TT_ASSERT_NOT_NULL(key);
    spki = tamga_testing_key_public_spki(key, &spki_len);
    TT_ASSERT_EQ_INT(tamga_testing_sign_with_raw_context(key, wrong, sizeof(wrong) - 1u, message,
                                                         sizeof(message) - 1u, signature),
                     TAMGA_OK);
    for (verifier = 0; verifier < 4; verifier++) {
        TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(spki, spki_len, (TamgaSigningContext)verifier,
                                                message, sizeof(message) - 1u, signature,
                                                sizeof(signature)),
                         TAMGA_ERR_SIGNATURE_INVALID);
    }
    /* An empty message and an empty context are both legal FIPS 204 inputs. */
    TT_ASSERT_EQ_INT(tamga_testing_sign_with_raw_context(key, NULL, 0u, NULL, 0u, signature),
                     TAMGA_OK);
    /* A context is at most 255 bytes. */
    {
        unsigned char too_long[256];

        memset(too_long, 'c', sizeof(too_long));
        TT_ASSERT_EQ_INT(tamga_testing_sign_with_raw_context(key, too_long, sizeof(too_long),
                                                             message, sizeof(message) - 1u,
                                                             signature),
                         TAMGA_ERR_LENGTH_INVALID);
    }
    tamga_testing_key_free(key);
}

TT_TEST(null_arguments_are_refused_and_free_accepts_null) {
    unsigned char seed[TAMGA_TESTING_SEED_BYTES] = {0};
    TamgaTestingKey *key = NULL;
    unsigned char signature[TAMGA_ML_DSA_87_SIGNATURE_LEN];
    char kid[TAMGA_TESTING_KEY_ID_SIZE];
    char *base64 = NULL;

    TT_ASSERT_EQ_INT(tamga_testing_key_generate(NULL), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_testing_key_from_seed(NULL, &key), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_testing_key_from_seed(seed, NULL), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_NULL(tamga_testing_key_public_spki(NULL, NULL));
    TT_ASSERT_EQ_INT(tamga_testing_key_public_base64(NULL, &base64), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_testing_key_id(NULL, kid), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(
        tamga_testing_sign(NULL, TAMGA_TESTING_CONTEXT_LICENSE_FILE, NULL, 0u, signature),
        TAMGA_ERR_NULL_ARGUMENT);
    tamga_testing_key_free(NULL);

    TT_ASSERT_EQ_INT(tamga_testing_key_from_seed(seed, &key), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_sign(key, (TamgaTestingContext)99, NULL, 0u, signature),
                     TAMGA_ERR_UNKNOWN);
    tamga_testing_key_free(key);
}

int main(void) {
    TT_RUN(a_generated_key_publishes_a_valid_spki_and_kid);
    TT_RUN(two_generated_keys_differ);
    TT_RUN(a_seed_gives_the_same_key_every_time_and_matches_an_independent_implementation);
    TT_RUN(signatures_are_4627_bytes_randomised_and_verify_under_their_own_context_only);
    TT_RUN(a_raw_context_signature_is_refused_by_every_real_context);
    TT_RUN(null_arguments_are_refused_and_free_accepts_null);
    return TT_SUMMARY();
}
