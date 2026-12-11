/*
 * Licence and machine files built by tamga_testing, verified by the PUBLIC
 * verifiers, plain and encrypted, alone and as a pair -- and refused when the
 * context, a byte, the key, the licence key or the fingerprint is wrong.
 */
#include "testing_helpers.h"

#include <stdio.h>

#define KEY_B "TAMGA-TESTING-OTHER-KEY"

/* --- fixtures ------------------------------------------------------------- */

typedef struct Built {
    TamgaTestingKey *key;
    TamgaSigningKeySet *keys;
    char *license_pem;
    char *machine_pem;
} Built;

static void built_free(Built *built) {
    tamga_string_free(built->license_pem);
    tamga_string_free(built->machine_pem);
    tamga_signing_key_set_free(built->keys);
    tamga_testing_key_free(built->key);
    memset(built, 0, sizeof(*built));
}

static bool built_init(Built *built, bool encrypted) {
    TamgaTestingLicenseSpec license;
    TamgaTestingMachineSpec machine;
    char *license_payload = NULL;
    char *machine_payload = NULL;
    bool ok = false;

    memset(built, 0, sizeof(*built));
    built->key = th_new_key();
    built->keys = (built->key != NULL) ? th_key_set(built->key) : NULL;
    tamga_testing_license_spec_init(&license);
    tamga_testing_machine_spec_init(&machine);
    if (built->keys != NULL &&
        tamga_testing_license_payload(built->key, &license, &license_payload) == TAMGA_OK &&
        tamga_testing_machine_payload(built->key, &machine, &machine_payload) == TAMGA_OK) {
        if (encrypted) {
            ok = tamga_testing_license_file_encrypted(built->key, license_payload,
                                                      TAMGA_TESTING_DEFAULT_LICENSE_KEY,
                                                      &built->license_pem) == TAMGA_OK &&
                 tamga_testing_machine_file_encrypted(
                     built->key, machine_payload, TAMGA_TESTING_DEFAULT_LICENSE_KEY,
                     TAMGA_TESTING_DEFAULT_FINGERPRINT, &built->machine_pem) == TAMGA_OK;
        } else {
            ok = tamga_testing_license_file_plain(built->key, license_payload,
                                                  &built->license_pem) == TAMGA_OK &&
                 tamga_testing_machine_file_plain(built->key, machine_payload,
                                                  &built->machine_pem) == TAMGA_OK;
        }
    }
    tamga_string_free(license_payload);
    tamga_string_free(machine_payload);
    if (!ok) {
        built_free(built);
    }
    return ok;
}

static TamgaErrorCode verify_license(const Built *built, const char *pem, const char *license_key,
                                     bool require_encrypted, TamgaLicenseFile **out) {
    TamgaVerifyOptions options;

    th_strict_options(&options);
    options.require_encrypted = require_encrypted;
    return tamga_license_file_verify_ex(pem, strlen(pem), NULL, built->keys, license_key, &options,
                                        out);
}

static TamgaErrorCode verify_machine(const Built *built, const char *pem, const char *license_key,
                                     const char *fingerprint, bool require_encrypted,
                                     TamgaMachineFile **out) {
    TamgaVerifyOptions options;

    th_strict_options(&options);
    options.require_encrypted = require_encrypted;
    options.expected_license_id = TAMGA_TESTING_DEFAULT_LICENSE_ID;
    return tamga_machine_file_verify_ex(pem, strlen(pem), TAMGA_SCHEME_ML_DSA_87_SIGN, NULL, 0u,
                                        built->keys, license_key, fingerprint, &options, out);
}

/* --- plain ---------------------------------------------------------------- */

TT_TEST(a_plain_license_file_round_trips_through_the_public_verifier) {
    Built built;
    TamgaLicenseFile *file = NULL;

    TT_ASSERT(built_init(&built, false));
    TT_ASSERT_EQ_INT(
        verify_license(&built, built.license_pem, TAMGA_TESTING_DEFAULT_LICENSE_KEY, false, &file),
        TAMGA_OK);
    TT_ASSERT_NOT_NULL(file);
    TT_ASSERT_EQ_STR(tamga_license_file_id(file), TAMGA_TESTING_DEFAULT_LICENSE_ID);
    TT_ASSERT_EQ_STR(tamga_license_file_product_id(file), TAMGA_TESTING_DEFAULT_PRODUCT_ID);
    TT_ASSERT_EQ_STR(tamga_license_file_policy_id(file), TAMGA_TESTING_DEFAULT_POLICY_ID);
    tamga_license_file_free(file);

    /* The PEM envelope is the server's. */
    TT_ASSERT(strncmp(built.license_pem, "-----BEGIN LICENSE FILE-----\n", 29) == 0);
    TT_ASSERT(strstr(built.license_pem, "-----END LICENSE FILE-----\n") != NULL);
    built_free(&built);
}

TT_TEST(a_plain_machine_file_round_trips_through_the_public_verifier) {
    Built built;
    TamgaMachineFile *file = NULL;

    TT_ASSERT(built_init(&built, false));
    TT_ASSERT_EQ_INT(verify_machine(&built, built.machine_pem, NULL,
                                    TAMGA_TESTING_DEFAULT_FINGERPRINT, false, &file),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(file);
    TT_ASSERT_EQ_STR(tamga_machine_file_id(file), TAMGA_TESTING_DEFAULT_MACHINE_ID);
    TT_ASSERT_EQ_STR(tamga_machine_file_license_id(file), TAMGA_TESTING_DEFAULT_LICENSE_ID);
    TT_ASSERT_EQ_STR(tamga_machine_file_policy_id(file), TAMGA_TESTING_DEFAULT_POLICY_ID);
    TT_ASSERT_EQ_STR(tamga_machine_file_fingerprint(file), TAMGA_TESTING_DEFAULT_FINGERPRINT);
    tamga_machine_file_free(file);
    TT_ASSERT(strncmp(built.machine_pem, "-----BEGIN MACHINE FILE-----\n", 29) == 0);
    built_free(&built);
}

/* --- encrypted ------------------------------------------------------------ */

TT_TEST(an_encrypted_license_file_round_trips_and_needs_the_license_key) {
    Built built;
    TamgaLicenseFile *file = NULL;

    TT_ASSERT(built_init(&built, true));
    TT_ASSERT_EQ_INT(
        verify_license(&built, built.license_pem, TAMGA_TESTING_DEFAULT_LICENSE_KEY, true, &file),
        TAMGA_OK);
    TT_ASSERT_NOT_NULL(file);
    TT_ASSERT_EQ_STR(tamga_license_file_id(file), TAMGA_TESTING_DEFAULT_LICENSE_ID);
    tamga_license_file_free(file);

    /* The wrong licence key cannot open it, and the verdict is never OK. */
    file = NULL;
    TT_ASSERT(verify_license(&built, built.license_pem, KEY_B, true, &file) != TAMGA_OK);
    TT_ASSERT_NULL(file);
    /* No key at all cannot either. */
    TT_ASSERT(verify_license(&built, built.license_pem, NULL, true, &file) != TAMGA_OK);
    TT_ASSERT_NULL(file);
    /* The ciphertext is not the plaintext. */
    TT_ASSERT(strstr(built.license_pem, "-----BEGIN LICENSE FILE-----") != NULL);
    built_free(&built);
}

TT_TEST(an_encrypted_machine_file_round_trips_and_is_bound_to_key_and_fingerprint) {
    Built built;
    TamgaMachineFile *file = NULL;
    char other_fingerprint[65];

    TT_ASSERT(built_init(&built, true));
    TT_ASSERT_EQ_INT(verify_machine(&built, built.machine_pem, TAMGA_TESTING_DEFAULT_LICENSE_KEY,
                                    TAMGA_TESTING_DEFAULT_FINGERPRINT, true, &file),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(file);
    TT_ASSERT_EQ_STR(tamga_machine_file_fingerprint(file), TAMGA_TESTING_DEFAULT_FINGERPRINT);
    tamga_machine_file_free(file);

    memset(other_fingerprint, 'a', 64u);
    other_fingerprint[64] = '\0';
    file = NULL;
    TT_ASSERT(verify_machine(&built, built.machine_pem, TAMGA_TESTING_DEFAULT_LICENSE_KEY,
                             other_fingerprint, true, &file) != TAMGA_OK);
    TT_ASSERT_NULL(file);
    TT_ASSERT(verify_machine(&built, built.machine_pem, KEY_B, TAMGA_TESTING_DEFAULT_FINGERPRINT,
                             true, &file) != TAMGA_OK);
    TT_ASSERT_NULL(file);
    built_free(&built);
}

TT_TEST(a_plain_file_is_refused_when_encryption_is_required) {
    Built built;
    TamgaLicenseFile *file = NULL;

    TT_ASSERT(built_init(&built, false));
    TT_ASSERT_EQ_INT(
        verify_license(&built, built.license_pem, TAMGA_TESTING_DEFAULT_LICENSE_KEY, true, &file),
        TAMGA_ERR_ENCRYPTION_REQUIRED);
    TT_ASSERT_NULL(file);
    built_free(&built);
}

/* --- the pair ------------------------------------------------------------- */

static void pair_round_trip(bool encrypted) {
    Built built;
    TamgaVerifyOptions options;
    TamgaLicenseFile *license = NULL;
    TamgaMachineFile *machine = NULL;

    TT_ASSERT(built_init(&built, encrypted));
    th_strict_options(&options);
    options.require_encrypted = encrypted;
    TT_ASSERT_EQ_INT(tamga_verify_license_and_machine(built.license_pem, strlen(built.license_pem),
                                                      built.machine_pem, strlen(built.machine_pem),
                                                      TAMGA_TESTING_DEFAULT_LICENSE_KEY,
                                                      TAMGA_TESTING_DEFAULT_FINGERPRINT, built.keys,
                                                      &options, &license, &machine),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(license);
    TT_ASSERT_NOT_NULL(machine);
    TT_ASSERT_EQ_STR(tamga_machine_file_license_id(machine), tamga_license_file_id(license));
    tamga_license_file_free(license);
    tamga_machine_file_free(machine);

    /* Swapped, each is under the other's PEM label and context: a failure. */
    license = NULL;
    machine = NULL;
    TT_ASSERT(tamga_verify_license_and_machine(built.machine_pem, strlen(built.machine_pem),
                                               built.license_pem, strlen(built.license_pem),
                                               TAMGA_TESTING_DEFAULT_LICENSE_KEY,
                                               TAMGA_TESTING_DEFAULT_FINGERPRINT, built.keys,
                                               &options, &license, &machine) != TAMGA_OK);
    TT_ASSERT_NULL(license);
    TT_ASSERT_NULL(machine);
    built_free(&built);
}

TT_TEST(a_plain_license_and_machine_pair_verifies_together) {
    pair_round_trip(false);
}

TT_TEST(an_encrypted_license_and_machine_pair_verifies_together) {
    pair_round_trip(true);
}

/* --- negatives ------------------------------------------------------------ */

TT_TEST(a_tampered_byte_in_either_file_fails_the_signature) {
    Built built;
    TamgaLicenseFile *license = NULL;
    TamgaMachineFile *machine = NULL;
    const char *which[] = {"enc", "sig"};
    size_t i;

    TT_ASSERT(built_init(&built, false));
    for (i = 0u; i < 2u; i++) {
        char *bad_license = th_tamper(built.license_pem, which[i]);
        char *bad_machine = th_tamper(built.machine_pem, which[i]);

        TT_ASSERT_NOT_NULL(bad_license);
        TT_ASSERT_NOT_NULL(bad_machine);
        TT_ASSERT_EQ_INT(
            verify_license(&built, bad_license, TAMGA_TESTING_DEFAULT_LICENSE_KEY, false, &license),
            TAMGA_ERR_SIGNATURE_INVALID);
        TT_ASSERT_NULL(license);
        TT_ASSERT_EQ_INT(verify_machine(&built, bad_machine, NULL,
                                        TAMGA_TESTING_DEFAULT_FINGERPRINT, false, &machine),
                         TAMGA_ERR_SIGNATURE_INVALID);
        TT_ASSERT_NULL(machine);
        tamga_string_free(bad_license);
        tamga_string_free(bad_machine);
    }
    built_free(&built);
}

TT_TEST(a_file_signed_by_another_key_is_refused) {
    Built built;
    TamgaTestingKey *other = th_seeded_key(0x42);
    TamgaTestingLicenseSpec spec;
    char *payload = NULL;
    char *pem = NULL;
    TamgaLicenseFile *file = NULL;

    TT_ASSERT(built_init(&built, false));
    TT_ASSERT_NOT_NULL(other);
    tamga_testing_license_spec_init(&spec);
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(other, &spec, &payload), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(other, payload, &pem), TAMGA_OK);
    /* The pinned set does not hold the other key's kid. */
    TT_ASSERT(verify_license(&built, pem, TAMGA_TESTING_DEFAULT_LICENSE_KEY, false, &file) !=
              TAMGA_OK);
    TT_ASSERT_NULL(file);
    tamga_string_free(payload);
    tamga_string_free(pem);
    tamga_testing_key_free(other);
    built_free(&built);
}

TT_TEST(a_signature_under_the_wrong_context_is_refused) {
    /* A licence file whose signature was made under the MACHINE context. Built
     * by hand: the same certificate the builder writes, signed wrongly. */
    Built built;
    char *payload = NULL;
    char *enc;
    char *sig;
    unsigned char signature[TAMGA_ML_DSA_87_SIGNATURE_LEN];
    char certificate[16384];
    char *body;
    char pem[16384];
    TamgaTestingLicenseSpec spec;
    TamgaLicenseFile *file = NULL;

    TT_ASSERT(built_init(&built, false));
    tamga_testing_license_spec_init(&spec);
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(built.key, &spec, &payload), TAMGA_OK);
    enc = tamga_base64_encode_alloc((const unsigned char *)payload, strlen(payload));
    TT_ASSERT_NOT_NULL(enc);
    TT_ASSERT_EQ_INT(tamga_testing_sign(built.key, TAMGA_TESTING_CONTEXT_MACHINE_FILE,
                                        (const unsigned char *)enc, strlen(enc), signature),
                     TAMGA_OK);
    sig = tamga_base64_encode_alloc(signature, sizeof(signature));
    TT_ASSERT_NOT_NULL(sig);
    (void)snprintf(certificate, sizeof(certificate),
                   "{\"enc\":\"%s\",\"sig\":\"%s\",\"alg\":\"base64+ml-dsa-87\"}", enc, sig);
    body = tamga_base64_encode_alloc((const unsigned char *)certificate, strlen(certificate));
    TT_ASSERT_NOT_NULL(body);
    (void)snprintf(pem, sizeof(pem),
                   "-----BEGIN LICENSE FILE-----\n%s\n-----END LICENSE FILE-----\n", body);
    TT_ASSERT_EQ_INT(verify_license(&built, pem, TAMGA_TESTING_DEFAULT_LICENSE_KEY, false, &file),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NULL(file);
    tamga_string_free(body);
    tamga_string_free(sig);
    tamga_string_free(enc);
    tamga_string_free(payload);
    built_free(&built);
}

/* --- payload overrides ---------------------------------------------------- */

TT_TEST(every_license_field_can_be_overridden_and_the_verifier_notices) {
    Built built;
    TamgaTestingLicenseSpec spec;
    char *payload = NULL;
    char *pem = NULL;
    TamgaLicenseFile *file = NULL;

    TT_ASSERT(built_init(&built, false));

    /* A different product: the pinned product no longer matches. */
    tamga_testing_license_spec_init(&spec);
    spec.product_id = "01936f3e-0000-7000-8000-00000000d999";
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(built.key, &spec, &payload), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(built.key, payload, &pem), TAMGA_OK);
    TT_ASSERT_EQ_INT(verify_license(&built, pem, NULL, false, &file), TAMGA_ERR_PRODUCT_MISMATCH);
    tamga_string_free(payload);
    tamga_string_free(pem);
    payload = pem = NULL;

    /* Suspended: the verified file is handed back with the error. */
    tamga_testing_license_spec_init(&spec);
    spec.suspended = true;
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(built.key, &spec, &payload), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(built.key, payload, &pem), TAMGA_OK);
    TT_ASSERT_EQ_INT(verify_license(&built, pem, NULL, false, &file), TAMGA_ERR_LICENSE_SUSPENDED);
    tamga_license_file_free(file);
    file = NULL;
    tamga_string_free(payload);
    tamga_string_free(pem);
    payload = pem = NULL;

    /* An already-expired file: meta.exp in the past. */
    tamga_testing_license_spec_init(&spec);
    spec.issued_at = 1000000000;
    spec.file_ttl_seconds = 60;
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(built.key, &spec, &payload), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(built.key, payload, &pem), TAMGA_OK);
    TT_ASSERT_EQ_INT(verify_license(&built, pem, NULL, false, &file), TAMGA_ERR_EXPIRED);
    tamga_license_file_free(file);
    file = NULL;
    tamga_string_free(payload);
    tamga_string_free(pem);
    payload = pem = NULL;

    /* No expiry at all: require_expiry refuses it. */
    tamga_testing_license_spec_init(&spec);
    spec.file_ttl_seconds = 0;
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(built.key, &spec, &payload), TAMGA_OK);
    TT_ASSERT(strstr(payload, "\"exp\"") == NULL);
    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(built.key, payload, &pem), TAMGA_OK);
    TT_ASSERT_EQ_INT(verify_license(&built, pem, NULL, false, &file), TAMGA_ERR_EXPIRY_REQUIRED);
    tamga_string_free(payload);
    tamga_string_free(pem);
    built_free(&built);
}

TT_TEST(entitlements_and_merge_patch_overrides_land_in_the_signed_payload) {
    Built built;
    TamgaTestingLicenseSpec spec;
    const char *entitlements[] = {"alpha", "beta"};
    char *payload = NULL;
    char *pem = NULL;
    TamgaLicenseFile *file = NULL;
    TamgaVerifyOptions options;
    const char *required[] = {"beta"};

    TT_ASSERT(built_init(&built, false));
    tamga_testing_license_spec_init(&spec);
    spec.entitlements = entitlements;
    spec.entitlement_count = 2u;
    /* RFC 7396: replace, add, merge into an object, delete with null. */
    spec.overrides_json = "{\"data\":{\"attributes\":{\"name\":\"Renamed\",\"max_machines\":9,"
                          "\"metadata\":{\"tier\":\"pro\"},\"owner_id\":null,\"extra\":true}}}";
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(built.key, &spec, &payload), TAMGA_OK);
    TT_ASSERT(strstr(payload, "\"name\":\"Renamed\"") != NULL);
    TT_ASSERT(strstr(payload, "\"max_machines\":9") != NULL);
    TT_ASSERT(strstr(payload, "\"tier\":\"pro\"") != NULL);
    TT_ASSERT(strstr(payload, "\"extra\":true") != NULL);
    TT_ASSERT(strstr(payload, "\"owner_id\"") == NULL);
    TT_ASSERT(strstr(payload, "\"policy_id\"") != NULL);

    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(built.key, payload, &pem), TAMGA_OK);
    th_strict_options(&options);
    options.required_entitlements = required;
    options.required_entitlement_count = 1u;
    TT_ASSERT_EQ_INT(
        tamga_license_file_verify_ex(pem, strlen(pem), NULL, built.keys, NULL, &options, &file),
        TAMGA_OK);
    TT_ASSERT_EQ_SIZE(tamga_license_file_entitlement_count(file), 2u);
    tamga_license_file_free(file);
    tamga_string_free(payload);
    tamga_string_free(pem);
    built_free(&built);
}

TT_TEST(bad_override_json_is_an_error_and_not_a_payload) {
    TamgaTestingLicenseSpec spec;
    char sentinel[] = "untouched";
    char *payload = sentinel;

    tamga_testing_license_spec_init(&spec);
    spec.overrides_json = "{not json";
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(NULL, &spec, &payload), TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_NULL(payload);
    spec.overrides_json = "[1,2]";
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(NULL, &spec, &payload), TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_NULL(payload);
}

TT_TEST(a_hand_written_payload_can_be_signed_through_the_raw_json_path) {
    Built built;
    const char *payload =
        "{\"data\":{\"type\":\"licenses\",\"id\":\"x\",\"attributes\":{"
        "\"policy_id\":\"p\",\"product_id\":\"01936f3e-0000-7000-8000-00000000d001\","
        "\"key\":\"K\"}},\"meta\":{\"iat\":1700000000,\"exp\":4102444800}}";
    char *pem = NULL;
    TamgaLicenseFile *file = NULL;

    TT_ASSERT(built_init(&built, false));
    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(built.key, payload, &pem), TAMGA_OK);
    TT_ASSERT_EQ_INT(verify_license(&built, pem, NULL, false, &file), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_license_file_id(file), "x");
    tamga_license_file_free(file);
    tamga_string_free(pem);
    built_free(&built);
}

TT_TEST(machine_payload_fields_can_be_overridden) {
    Built built;
    TamgaTestingMachineSpec spec;
    char *payload = NULL;
    char *pem = NULL;
    TamgaMachineFile *file = NULL;

    TT_ASSERT(built_init(&built, false));
    tamga_testing_machine_spec_init(&spec);
    spec.license_id = "01936f3e-0000-7000-8000-00000000b777";
    TT_ASSERT_EQ_INT(tamga_testing_machine_payload(built.key, &spec, &payload), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_machine_file_plain(built.key, payload, &pem), TAMGA_OK);
    /* Bound to a different licence than the one the verifier expects. */
    TT_ASSERT_EQ_INT(
        verify_machine(&built, pem, NULL, TAMGA_TESTING_DEFAULT_FINGERPRINT, false, &file),
        TAMGA_ERR_LICENSE_MISMATCH);
    TT_ASSERT_NULL(file);
    tamga_string_free(payload);
    tamga_string_free(pem);
    built_free(&built);
}

TT_TEST(file_builders_refuse_null_arguments) {
    TamgaTestingKey *key = th_new_key();
    char *out = NULL;

    TT_ASSERT_NOT_NULL(key);
    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(NULL, "{}", &out), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(key, NULL, &out), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(key, "{}", NULL), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_testing_license_file_encrypted(key, "{}", NULL, &out),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_testing_machine_file_encrypted(key, "{}", "k", NULL, &out),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(key, NULL, &out), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_NULL(out);
    tamga_testing_key_free(key);
}

int main(void) {
    TT_RUN(a_plain_license_file_round_trips_through_the_public_verifier);
    TT_RUN(a_plain_machine_file_round_trips_through_the_public_verifier);
    TT_RUN(an_encrypted_license_file_round_trips_and_needs_the_license_key);
    TT_RUN(an_encrypted_machine_file_round_trips_and_is_bound_to_key_and_fingerprint);
    TT_RUN(a_plain_file_is_refused_when_encryption_is_required);
    TT_RUN(a_plain_license_and_machine_pair_verifies_together);
    TT_RUN(an_encrypted_license_and_machine_pair_verifies_together);
    TT_RUN(a_tampered_byte_in_either_file_fails_the_signature);
    TT_RUN(a_file_signed_by_another_key_is_refused);
    TT_RUN(a_signature_under_the_wrong_context_is_refused);
    TT_RUN(every_license_field_can_be_overridden_and_the_verifier_notices);
    TT_RUN(entitlements_and_merge_patch_overrides_land_in_the_signed_payload);
    TT_RUN(bad_override_json_is_an_error_and_not_a_payload);
    TT_RUN(a_hand_written_payload_can_be_signed_through_the_raw_json_path);
    TT_RUN(machine_payload_fields_can_be_overridden);
    TT_RUN(file_builders_refuse_null_arguments);
    return TT_SUMMARY();
}
