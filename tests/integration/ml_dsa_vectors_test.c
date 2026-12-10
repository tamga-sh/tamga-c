/*
 * The server's ML-DSA-87 conformance vectors (tests/fixtures/vectors/), every
 * case.
 *
 * The vectors were signed by a second ML-DSA implementation (Python
 * `cryptography`), so a pass here is evidence that this SDK agrees with the
 * server and the other SDKs about the exact bytes each format signs and the
 * context string each one is signed under. ML-DSA signing is hedged, so every
 * check verifies; none compares signature bytes.
 */
#include "tamga_test.h"

#include "crypto/ml_dsa.h"
#include "http/response_signature.h"
#include "tamga.h"
#include "tamga_mem.h"
#include "util/base64.h"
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

static const char *nested_str(const TamgaJson *object, const char *a, const char *b) {
    return str(tamga_json_object_get(object, a), b);
}

static TamgaSigningKeySet *key_set_of(const char *public_key) {
    TamgaSigningKeySet *set = NULL;

    if (public_key == NULL || tamga_signing_key_set_new(&set) != TAMGA_OK ||
        tamga_signing_key_set_add_public_key(set, public_key) != TAMGA_OK) {
        tamga_signing_key_set_free(set);
        return NULL;
    }
    return set;
}

static TamgaVerifyOptions options_at(int64_t now) {
    TamgaVerifyOptions options;

    tamga_verify_options_init(&options);
    options.now_unix = now;
    return options;
}

static TamgaErrorCode verify_licence(const char *pem, const TamgaSigningKeySet *keys,
                                     const char *license_key, TamgaLicenseFile **out) {
    TamgaVerifyOptions options = options_at(CREATED + 3600);

    return tamga_license_file_verify_ex(pem, strlen(pem), NULL, keys, license_key, &options, out);
}

static TamgaErrorCode verify_machine(const char *pem, const unsigned char *spki) {
    TamgaVerifyOptions options = options_at(CREATED + 3600);
    TamgaMachineFile *handle = NULL;
    TamgaErrorCode status = tamga_machine_file_verify_ex(
        pem, strlen(pem), TAMGA_SCHEME_ML_DSA_87_SIGN, spki, TAMGA_ML_DSA_87_PUBLIC_KEY_LEN, NULL,
        NULL, NULL, &options, &handle);

    tamga_machine_file_free(handle);
    return status;
}

/* Decodes the vector key's SPKI, as a machine-file caller holds it. */
static bool spki_of(const char *public_key, unsigned char out[TAMGA_ML_DSA_87_SPKI_LEN]) {
    return public_key != NULL &&
           tamga_ml_dsa_decode_public_key(public_key, strlen(public_key), out) == TAMGA_OK;
}

/* Verifies a certificate's signature directly under `context`, without the
 * file verifier's payload checks: the PEM body is base64 of {enc, sig, alg}. */
static bool certificate_signature_holds(const char *pem, const unsigned char *spki,
                                        TamgaSigningContext context) {
    const char *body = strchr(pem, '\n');
    const char *end = (body != NULL) ? strstr(body, "\n-----END ") : NULL;
    unsigned char *cert_bytes;
    unsigned char *sig;
    size_t cert_len = 0u;
    size_t sig_len = 0u;
    size_t enc_len = 0u;
    const char *enc;
    const char *error = NULL;
    TamgaJson *cert;
    bool verified = false;

    if (end == NULL) {
        return false;
    }
    cert_bytes = tamga_base64_decode_alloc(body + 1, (size_t)(end - (body + 1)), &cert_len);
    cert =
        (cert_bytes != NULL) ? tamga_json_parse((const char *)cert_bytes, cert_len, &error) : NULL;
    enc = tamga_json_as_string(tamga_json_object_get(cert, "enc"), &enc_len);
    sig = (cert != NULL)
              ? tamga_base64_decode_alloc(str(cert, "sig"), strlen(str(cert, "sig")), &sig_len)
              : NULL;
    if (enc != NULL && sig != NULL) {
        verified =
            tamga_ml_dsa_87_verify(spki, TAMGA_ML_DSA_87_SPKI_LEN, context,
                                   (const unsigned char *)enc, enc_len, sig, sig_len) == TAMGA_OK;
    }
    tamga_free(sig);
    tamga_json_free(cert);
    tamga_free(cert_bytes);
    return verified;
}

/* --- ml_dsa_vectors.json ------------------------------------------------------ */

TT_TEST(the_vector_key_has_the_published_kid_and_the_contexts_are_the_documented_strings) {
    TamgaJson *vectors = load_vectors("ml_dsa_vectors.json");
    const TamgaJson *contexts = tamga_json_object_get(vectors, "contexts");
    char kid[TAMGA_KEY_ID_SIZE];
    size_t len = 0u;

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT_EQ_STR(str(vectors, "algorithm"), "ml-dsa-87");
    TT_ASSERT_EQ_INT(tamga_signing_key_id(nested_str(vectors, "key", "public_key_spki_b64"), kid),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(kid, nested_str(vectors, "key", "kid"));
    TT_ASSERT_EQ_STR(tamga_signing_context_string(TAMGA_SIGNING_CONTEXT_LICENSE_FILE, &len),
                     str(contexts, "license_file"));
    TT_ASSERT_EQ_STR(tamga_signing_context_string(TAMGA_SIGNING_CONTEXT_MACHINE_FILE, &len),
                     str(contexts, "machine_file"));
    TT_ASSERT_EQ_STR(tamga_signing_context_string(TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF, &len),
                     str(contexts, "offline_proof"));
    TT_ASSERT_EQ_STR(tamga_signing_context_string(TAMGA_SIGNING_CONTEXT_VALIDATION_RESPONSE, &len),
                     str(contexts, "validation_response"));
    tamga_json_free(vectors);
}

TT_TEST(the_licence_file_vectors_verify_plain_and_encrypted) {
    TamgaJson *vectors = load_vectors("ml_dsa_vectors.json");
    const TamgaJson *licence = tamga_json_object_get(vectors, "licence_file");
    TamgaSigningKeySet *keys = key_set_of(nested_str(vectors, "key", "public_key_spki_b64"));
    TamgaLicenseFile *handle = NULL;
    const TamgaJson *encrypted = tamga_json_object_get(licence, "encrypted");

    TT_ASSERT_NOT_NULL(keys);
    TT_ASSERT_EQ_INT(
        verify_licence(nested_str(licence, "plain", "certificate"), keys, NULL, &handle), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_license_file_id(handle), "01936f3e-0000-7000-8000-00000000b001");
    TT_ASSERT_EQ_STR(tamga_license_file_product_id(handle), "01936f3e-0000-7000-8000-00000000d001");
    tamga_license_file_free(handle);

    handle = NULL;
    TT_ASSERT_EQ_INT(
        verify_licence(str(encrypted, "certificate"), keys, str(encrypted, "license_key"), &handle),
        TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_license_file_policy_id(handle), "01936f3e-0000-7000-8000-00000000c001");
    tamga_license_file_free(handle);

    /* The wrong licence key cannot open the encrypted one. */
    handle = NULL;
    TT_ASSERT_REFUSED_AT(
        verify_licence(str(encrypted, "certificate"), keys, "TAMGA-VECTOR-KEY-9999", &handle),
        TAMGA_ERR_DECRYPTION_FAILED, "could not decrypt the licence file");
    TT_ASSERT_NULL(handle);

    /* Under a key set that does not hold the vector key it is refused, and the
     * refusal names the key the set does hold. */
    tamga_signing_key_set_free(keys);
    keys = key_set_of(str(vectors, "other_public_key_spki_b64"));
    TT_ASSERT_NOT_NULL(keys);
    TT_ASSERT_REFUSED_AT(
        verify_licence(nested_str(licence, "plain", "certificate"), keys, NULL, &handle),
        TAMGA_ERR_SIGNATURE_INVALID, "licence-file signature did not verify");
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "licence-file signature"));
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), "b3ff80b967190625"));
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
}

TT_TEST(the_machine_file_vector_verifies_end_to_end) {
    TamgaJson *vectors = load_vectors("ml_dsa_vectors.json");
    const char *pem = nested_str(vectors, "machine_file", "certificate");
    unsigned char spki[TAMGA_ML_DSA_87_SPKI_LEN];
    TamgaSigningKeySet *keys = key_set_of(nested_str(vectors, "key", "public_key_spki_b64"));
    TamgaVerifyOptions options = options_at(CREATED + 3600);
    TamgaMachineFile *handle = NULL;
    int64_t issued_at = 0;

    TT_ASSERT_NOT_NULL(pem);
    TT_ASSERT_NOT_NULL(keys);
    TT_ASSERT(spki_of(nested_str(vectors, "key", "public_key_spki_b64"), spki));
    TT_ASSERT(certificate_signature_holds(pem, spki, TAMGA_SIGNING_CONTEXT_MACHINE_FILE));
    TT_ASSERT_FALSE(certificate_signature_holds(pem, spki, TAMGA_SIGNING_CONTEXT_LICENSE_FILE));

    /* The full path, through the raw key and through a key set: signature,
     * pinned alg, payload, the signed ids and claims. */
    TT_ASSERT_EQ_INT(verify_machine(pem, spki), TAMGA_OK);
    options.expected_license_id = "01936f3e-0000-7000-8000-00000000b001";
    TT_ASSERT_EQ_INT(tamga_machine_file_verify_ex(pem, strlen(pem), TAMGA_SCHEME_ML_DSA_87_SIGN,
                                                  NULL, 0u, keys, NULL,
                                                  "ffffffffffffffffffffffffffffffffffffffffffffffff"
                                                  "ffffffffffffffff",
                                                  &options, &handle),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_machine_file_id(handle), "01936f3e-0000-7000-8000-00000000e001");
    TT_ASSERT_EQ_STR(tamga_machine_file_license_id(handle), "01936f3e-0000-7000-8000-00000000b001");
    TT_ASSERT_EQ_STR(tamga_machine_file_policy_id(handle), "01936f3e-0000-7000-8000-00000000c001");
    TT_ASSERT(tamga_machine_file_issued_at(handle, &issued_at));
    TT_ASSERT_EQ_INT(issued_at, CREATED);
    tamga_machine_file_free(handle);
    handle = NULL;

    /* Another machine's fingerprint is refused even though the file is genuine. */
    TT_ASSERT_REFUSED_AT(tamga_machine_file_verify_ex(pem, strlen(pem), TAMGA_SCHEME_ML_DSA_87_SIGN,
                                                      NULL, 0u, keys, NULL, "another-fingerprint",
                                                      &options, &handle),
                         TAMGA_ERR_FINGERPRINT_MISMATCH, "different machine fingerprint");
    TT_ASSERT_NULL(handle);
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
}

TT_TEST(every_wrong_context_file_is_refused) {
    TamgaJson *vectors = load_vectors("ml_dsa_vectors.json");
    const TamgaJson *wrong = tamga_json_object_get(vectors, "wrong_context");
    TamgaSigningKeySet *keys = key_set_of(nested_str(vectors, "key", "public_key_spki_b64"));
    unsigned char spki[TAMGA_ML_DSA_87_SPKI_LEN];
    TamgaLicenseFile *handle = NULL;

    TT_ASSERT_NOT_NULL(keys);
    TT_ASSERT(spki_of(nested_str(vectors, "key", "public_key_spki_b64"), spki));

    TT_ASSERT_REFUSED_AT(verify_machine(str(wrong, "machine_file_signed_as_licence_file"), spki),
                         TAMGA_ERR_SIGNATURE_INVALID, "machine-file signature did not verify");
    TT_ASSERT_REFUSED_AT(verify_machine(str(wrong, "machine_file_signed_with_empty_context"), spki),
                         TAMGA_ERR_SIGNATURE_INVALID, "machine-file signature did not verify");
    /* Through a key set holding the kid it names: a held key, a bad signature. */
    TT_ASSERT_REFUSED_AT(
        verify_licence(str(wrong, "licence_file_signed_as_machine_file"), keys, NULL, &handle),
        TAMGA_ERR_SIGNATURE_INVALID, "licence-file signature did not verify");
    TT_ASSERT_NULL(handle);

    /* Each one does verify under the context it was really signed with, so
     * the refusals above are the context and nothing else. */
    TT_ASSERT(certificate_signature_holds(str(wrong, "machine_file_signed_as_licence_file"), spki,
                                          TAMGA_SIGNING_CONTEXT_LICENSE_FILE));
    TT_ASSERT(certificate_signature_holds(str(wrong, "licence_file_signed_as_machine_file"), spki,
                                          TAMGA_SIGNING_CONTEXT_MACHINE_FILE));
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
}

TT_TEST(a_genuine_file_of_the_other_kind_is_refused_by_its_label) {
    TamgaJson *vectors = load_vectors("ml_dsa_vectors.json");
    TamgaSigningKeySet *keys = key_set_of(nested_str(vectors, "key", "public_key_spki_b64"));
    unsigned char spki[TAMGA_ML_DSA_87_SPKI_LEN];
    TamgaLicenseFile *handle = NULL;
    TamgaMachineFile *machine = NULL;
    const char *machine_pem = nested_str(vectors, "machine_file", "certificate");
    const char *licence_pem = tamga_json_as_string(
        tamga_json_object_get(
            tamga_json_object_get(tamga_json_object_get(vectors, "licence_file"), "plain"),
            "certificate"),
        NULL);

    TT_ASSERT_NOT_NULL(keys);
    TT_ASSERT(spki_of(nested_str(vectors, "key", "public_key_spki_b64"), spki));
    /* A genuine machine file handed to the licence verifier, and the reverse:
     * the caller's kind fixes the label, and the label does not match. */
    TT_ASSERT_REFUSED_AT(verify_licence(machine_pem, keys, NULL, &handle), TAMGA_ERR_INVALID_PEM,
                         "missing the opening PEM marker");
    TT_ASSERT_NULL(handle);
    TT_ASSERT_REFUSED_AT(tamga_license_file_verify_with_key_set(machine_pem, strlen(machine_pem),
                                                                keys, NULL, &handle),
                         TAMGA_ERR_INVALID_PEM, "missing the opening PEM marker");
    TT_ASSERT_REFUSED_AT(verify_machine(licence_pem, spki), TAMGA_ERR_INVALID_PEM,
                         "missing the opening PEM marker");
    TT_ASSERT_REFUSED_AT(tamga_machine_file_verify_with_key_set(licence_pem, strlen(licence_pem),
                                                                TAMGA_SCHEME_ML_DSA_87_SIGN, keys,
                                                                NULL, NULL, &machine),
                         TAMGA_ERR_INVALID_PEM, "missing the opening PEM marker");
    TT_ASSERT_NULL(machine);
    tamga_signing_key_set_free(keys);
    tamga_json_free(vectors);
}

/* --- offline proofs ------------------------------------------------------------ */

static TamgaErrorCode verify_proof(const char *proof, const char *public_key,
                                   const TamgaJson *expected, int64_t now, int64_t max_age) {
    TamgaSigningKeySet *keys = key_set_of(public_key);
    TamgaProofOptions options;
    TamgaErrorCode status;
    char *dataset = NULL;
    char *payload = NULL;

    if (keys == NULL) {
        return TAMGA_ERR_UNKNOWN;
    }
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
    status = tamga_offline_proof_v3_verify(proof, keys, &options, &payload);
    /* A verified proof hands back its payload, and only then. */
    if ((status == TAMGA_OK) != (payload != NULL)) {
        status = TAMGA_ERR_UNKNOWN;
    }
    tamga_string_free(payload);
    tamga_string_free(dataset);
    tamga_signing_key_set_free(keys);
    return status;
}

static TamgaErrorCode run_proof_case(const TamgaJson *vectors, const char *name, int64_t now,
                                     int64_t max_age) {
    const TamgaJson *cases = tamga_json_object_get(vectors, "cases");
    size_t i;

    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *entry = tamga_json_array_at(cases, i);

        if (strcmp(str(entry, "name"), name) == 0) {
            return verify_proof(str(entry, "proof"), str(vectors, "public_key_b64"),
                                tamga_json_object_get(vectors, "expected"), now, max_age);
        }
    }
    return TAMGA_ERR_UNKNOWN;
}

TT_TEST(offline_proof_v3_vectors) {
    TamgaJson *vectors = load_vectors("offline-proof-v3.json");

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT_EQ_SIZE(tamga_json_array_len(tamga_json_object_get(vectors, "cases")), 7u);

    TT_ASSERT_EQ_INT(run_proof_case(vectors, "valid", CREATED + 3600, 86400), TAMGA_OK);
    TT_ASSERT_REFUSED_AT(run_proof_case(vectors, "too_old", CREATED, 86400),
                         TAMGA_ERR_PROOF_TOO_OLD, "older than the allowed age");
    TT_ASSERT_REFUSED_AT(run_proof_case(vectors, "issued_in_future", CREATED, 86400),
                         TAMGA_ERR_PROOF_NOT_YET_VALID, "issued in the future");
    TT_ASSERT_REFUSED_AT(run_proof_case(vectors, "other_product", CREATED + 3600, 86400),
                         TAMGA_ERR_PRODUCT_MISMATCH, "different product");
    TT_ASSERT_REFUSED_AT(run_proof_case(vectors, "suspended_licence", CREATED + 3600, 86400),
                         TAMGA_ERR_LICENSE_SUSPENDED, "the licence is suspended");
    TT_ASSERT_REFUSED_AT(run_proof_case(vectors, "signed_by_unknown_key", CREATED + 3600, 86400),
                         TAMGA_ERR_SIGNATURE_INVALID, "proof's signature did not verify");
    TT_ASSERT_REFUSED_AT(
        run_proof_case(vectors, "payload_swapped_signature_kept", CREATED + 3600, 86400),
        TAMGA_ERR_SIGNATURE_INVALID, "proof's signature did not verify");

    /* The tolerance and the age bound sit exactly where the contract says. */
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "issued_in_future", CREATED + 600 - 60, 86400),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(run_proof_case(vectors, "valid", CREATED + 86400, 86400), TAMGA_OK);
    TT_ASSERT_REFUSED_AT(run_proof_case(vectors, "valid", CREATED + 86401, 86400),
                         TAMGA_ERR_PROOF_TOO_OLD, "older than the allowed age");
    TT_ASSERT_EQ_INT(
        run_proof_case(vectors, "valid", CREATED + 10 * 86400, TAMGA_PROOF_MAX_AGE_UNLIMITED),
        TAMGA_OK);
    tamga_json_free(vectors);
}

TT_TEST(the_offline_proof_vector_and_its_wrong_context_twins) {
    TamgaJson *vectors = load_vectors("ml_dsa_vectors.json");
    TamgaJson *proof_vectors = load_vectors("offline-proof-v3.json");
    const TamgaJson *expected = tamga_json_object_get(proof_vectors, "expected");
    const TamgaJson *wrong =
        tamga_json_object_get(tamga_json_object_get(vectors, "wrong_context"), "offline_proofs");
    const char *public_key = nested_str(vectors, "key", "public_key_spki_b64");
    size_t i;

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT_NOT_NULL(proof_vectors);
    TT_ASSERT_EQ_INT(verify_proof(nested_str(vectors, "offline_proof", "proof"), public_key,
                                  expected, CREATED + 3600, 86400),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(str(wrong, "signed_as_licence_file"));
    TT_ASSERT_NOT_NULL(str(wrong, "signed_with_empty_context"));
    for (i = 0u; i < tamga_json_object_len(wrong); i++) {
        const char *proof = tamga_json_as_string(tamga_json_object_value_at(wrong, i), NULL);

        if (verify_proof(proof, public_key, expected, CREATED + 3600, 86400) !=
            TAMGA_ERR_SIGNATURE_INVALID) {
            TT_FAIL_("wrong-context proof %s was not refused at the signature",
                     tamga_json_object_key_at(wrong, i));
        }
    }
    tamga_json_free(proof_vectors);
    tamga_json_free(vectors);
}

/* --- signed validation responses --------------------------------------------- */

/* Runs one response case through the verifier, fed exactly what the vector's
 * request carried; the request digest is recomputed from those bytes. */
static TamgaErrorCode verify_response_envelope(const TamgaSigningKeySet *keys,
                                               const TamgaJson *entry, const char *envelope) {
    const TamgaJson *request = tamga_json_object_get(entry, "request");
    const TamgaJson *response = tamga_json_object_get(entry, "response");
    TamgaSignedRequest signed_request;
    TamgaSignedResponse signed_response;
    const char *accept = nested_str(request, "headers", "Tamga-Accept-Signature");
    const char *nonce_at = (accept != NULL) ? strstr(accept, "nonce=\"") : NULL;
    const char *body = str(request, "body");
    char nonce[80];
    char *inner = NULL;
    size_t inner_len = 0u;
    int64_t http_status = 0;
    TamgaErrorCode status;

    if (keys == NULL || nonce_at == NULL ||
        !tamga_json_as_int(tamga_json_object_get(response, "status"), &http_status)) {
        return TAMGA_ERR_UNKNOWN;
    }
    (void)snprintf(nonce, sizeof(nonce), "%s", nonce_at + 7);
    nonce[strlen(nonce) - 1u] = '\0';
    signed_request.method = str(request, "method");
    signed_request.url = str(request, "path");
    signed_request.nonce = nonce;
    signed_request.body = body;
    signed_request.body_len = (body != NULL) ? strlen(body) : 0u;
    signed_response.status = (int)http_status;
    signed_response.body = (envelope != NULL) ? envelope : str(response, "envelope");
    signed_response.body_len = strlen(signed_response.body);
    status = tamga_response_signature_verify(keys, true, &signed_request, &signed_response, &inner,
                                             &inner_len);
    if (status == TAMGA_OK && (inner == NULL || strcmp(inner, str(response, "body")) != 0)) {
        status = TAMGA_ERR_UNKNOWN;
    }
    if (status != TAMGA_OK && inner != NULL) {
        status = TAMGA_ERR_UNKNOWN; /* a failure must never hand back the body */
    }
    tamga_free(inner);
    return status;
}

static TamgaErrorCode verify_response_with(const TamgaSigningKeySet *keys, const TamgaJson *entry) {
    return verify_response_envelope(keys, entry, NULL);
}

static TamgaErrorCode verify_response_case(const char *public_key, const TamgaJson *entry) {
    TamgaSigningKeySet *keys = key_set_of(public_key);
    TamgaErrorCode status = verify_response_with(keys, entry);

    tamga_signing_key_set_free(keys);
    return status;
}

/* The vectors' `failed_step`, as the words this verifier's refusal uses for
 * it. A refusal at any other step fails the vector. */
static const char *failed_step_message(const char *step) {
    static const struct {
        const char *step;
        const char *message;
    } STEPS[] = {
        {"form", "signature_input is not the canonical form"},
        {"nonce", "the nonce is not the one this request sent"},
        {"content_digest", "content_digest does not match the body"},
        {"signature", "the signature does not verify under the key it names"},
        {"skew", "created time is far from the body's ts"},
    };
    size_t i;

    for (i = 0u; step != NULL && i < sizeof(STEPS) / sizeof(STEPS[0]); i++) {
        if (strcmp(STEPS[i].step, step) == 0) {
            return STEPS[i].message;
        }
    }
    return NULL;
}

static bool response_case_passes(const char *public_key, const TamgaJson *entry) {
    const char *expected = nested_str(entry, "outcome", "verification");
    TamgaErrorCode status = verify_response_case(public_key, entry);
    const char *step;
    const char *message;

    if (strcmp(expected, "OK") == 0) {
        return status == TAMGA_OK;
    }
    step = failed_step_message(nested_str(entry, "outcome", "failed_step"));
    message = tamga_last_error_message();
    return strcmp(expected, "RESPONSE_SIGNATURE_INVALID") == 0 &&
           status == TAMGA_ERR_RESPONSE_SIGNATURE_INVALID && step != NULL && message != NULL &&
           strstr(message, step) != NULL;
}

TT_TEST(response_signature_vectors) {
    TamgaJson *vectors = load_vectors("response-signature.json");
    const TamgaJson *cases = tamga_json_object_get(vectors, "cases");
    int64_t version = 0;
    size_t i;

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT(tamga_json_as_int(tamga_json_object_get(vectors, "version"), &version));
    TT_ASSERT_EQ_INT(version, 4);
    TT_ASSERT_EQ_STR(str(vectors, "algorithm"), "ml-dsa-87");
    TT_ASSERT_EQ_SIZE(tamga_json_array_len(cases), 11u);
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *entry = tamga_json_array_at(cases, i);

        if (!response_case_passes(str(vectors, "public_key_b64"), entry)) {
            TT_FAIL_("response vector %s: got %s", str(entry, "name"),
                     tamga_error_name(verify_response_case(str(vectors, "public_key_b64"), entry)));
            return;
        }
    }
    /* Signed by a key the set does not hold: refused, and no other key tried. */
    TT_ASSERT_REFUSED_AT(
        verify_response_case(str(vectors, "other_public_key_b64"), tamga_json_array_at(cases, 0u)),
        TAMGA_ERR_RESPONSE_SIGNATURE_INVALID,
        "no live (active, not retired) held key has the keyid");
    tamga_json_free(vectors);
}

/* Runs case `index` with its envelope rewritten by `edit`, which returns false
 * if the envelope did not have the shape it expected. */
static TamgaErrorCode verify_edited_envelope(const TamgaJson *vectors, size_t index,
                                             bool (*edit)(const char *, char *, size_t)) {
    const TamgaJson *first = tamga_json_array_at(tamga_json_object_get(vectors, "cases"), index);
    const char *envelope = nested_str(first, "response", "envelope");
    TamgaSigningKeySet *keys = key_set_of(str(vectors, "public_key_b64"));
    size_t cap = (envelope != NULL) ? strlen(envelope) + 256u : 0u;
    char *buffer = (cap > 0u) ? (char *)tamga_malloc(cap) : NULL;
    TamgaErrorCode status = TAMGA_ERR_UNKNOWN;

    if (buffer != NULL && keys != NULL && edit(envelope, buffer, cap)) {
        status = verify_response_envelope(keys, first, buffer);
    }
    tamga_free(buffer);
    tamga_signing_key_set_free(keys);
    return status;
}

/* Repeats the signature member, with the genuine value last. */
static bool repeat_signature(const char *envelope, char *out, size_t cap) {
    const char *at = strstr(envelope, "\"signature\":");
    int written;

    if (at == NULL) {
        return false;
    }
    written =
        snprintf(out, cap, "%.*s\"signature\":\"AAAA\",%s", (int)(at - envelope), envelope, at);
    return written > 0 && (size_t)written < cap;
}

/* Adds a top-level member holding a number past the double range. */
static bool add_huge_number(const char *envelope, char *out, size_t cap) {
    int written;

    if (envelope[0] != '{') {
        return false;
    }
    written = snprintf(out, cap, "{\"n\":1e400,%s", envelope + 1);
    return written > 0 && (size_t)written < cap;
}

/* Drops the '=' padding from the signed body, leaving the same bytes in the
 * unpadded spelling. */
static bool strip_body_padding(const char *envelope, char *out, size_t cap) {
    const char *at = strstr(envelope, "\"body\":\"");
    const char *end;
    size_t keep;
    int written;

    if (at == NULL) {
        return false;
    }
    at += strlen("\"body\":\"");
    end = strchr(at, '"');
    if (end == NULL || end == at || end[-1] != '=') {
        return false;
    }
    keep = (size_t)(end - envelope);
    while (keep > 0u && envelope[keep - 1u] == '=') {
        keep--;
    }
    written = snprintf(out, cap, "%.*s%s", (int)keep, envelope, end);
    return written > 0 && (size_t)written < cap;
}

TT_TEST(the_signed_envelope_is_parsed_strictly) {
    TamgaJson *vectors = load_vectors("response-signature.json");

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT_EQ_INT(verify_edited_envelope(vectors, 0u, repeat_signature),
                     TAMGA_ERR_RESPONSE_SIGNATURE_INVALID);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "without repeated keys"));
    /* No parser accepts 1e400, so the body is not JSON at all and cannot even
     * claim a signature: refused as unsigned, never verified or returned. */
    TT_ASSERT_EQ_INT(verify_edited_envelope(vectors, 0u, add_huge_number),
                     TAMGA_ERR_RESPONSE_SIGNATURE_MISSING);
    /* The server pads the body; the unpadded spelling is refused before the
     * signature is looked at. Case 3 is the vector whose body ends in "==". */
    TT_ASSERT_EQ_STR(str(tamga_json_array_at(tamga_json_object_get(vectors, "cases"), 3u), "name"),
                     "tampered_body_valid_flipped");
    TT_ASSERT_REFUSED_AT(verify_edited_envelope(vectors, 3u, strip_body_padding),
                         TAMGA_ERR_RESPONSE_SIGNATURE_INVALID, "not padded standard base64");
    tamga_json_free(vectors);
}

/* A key set fetched from GET /signing-keys holding the vector key with the
 * given status. */
static TamgaSigningKeySet *fetched_set_of(const char *public_key, const char *status) {
    static char document[16384];
    TamgaSigningKeySet *set = NULL;
    char kid[TAMGA_KEY_ID_SIZE];
    uintptr_t added = 0u;
    int written;

    if (tamga_signing_key_id(public_key, kid) != TAMGA_OK) {
        return NULL;
    }
    written = snprintf(document, sizeof(document),
                       "{\"data\":[{\"type\":\"signing-keys\",\"id\":\"%s\",\"attributes\":{"
                       "\"algorithm\":\"ml_dsa_87\",\"publicKey\":\"%s\",\"status\":\"%s\","
                       "\"created\":\"2025-01-01T00:00:00Z\"}}]}",
                       kid, public_key, status);
    if (written <= 0 || (size_t)written >= sizeof(document) ||
        tamga_signing_key_set_new(&set) != TAMGA_OK ||
        tamga_signing_key_set_add_json(set, document, (uintptr_t)written, &added, NULL, NULL) !=
            TAMGA_OK ||
        added != 1u) {
        tamga_signing_key_set_free(set);
        return NULL;
    }
    return set;
}

/*
 * A validation response is live, so the active key signed it: a retired key
 * never vouches for one, even when the set holds it and the signature is
 * genuine. Files and proofs signed before a rotation still verify under it.
 */
TT_TEST(a_retired_key_verifies_files_and_proofs_but_never_a_response) {
    TamgaJson *responses = load_vectors("response-signature.json");
    TamgaJson *vectors = load_vectors("ml_dsa_vectors.json");
    const char *key = str(responses, "public_key_b64");
    TamgaSigningKeySet *active = fetched_set_of(key, "active");
    TamgaSigningKeySet *retired = fetched_set_of(key, "retired");
    const TamgaJson *first = tamga_json_array_at(tamga_json_object_get(responses, "cases"), 0u);
    TamgaLicenseFile *handle = NULL;

    TT_ASSERT_NOT_NULL(active);
    TT_ASSERT_NOT_NULL(retired);
    TT_ASSERT_EQ_STR(nested_str(first, "outcome", "verification"), "OK");
    TT_ASSERT_EQ_INT(verify_response_with(active, first), TAMGA_OK);
    TT_ASSERT_REFUSED_AT(verify_response_with(retired, first), TAMGA_ERR_RESPONSE_SIGNATURE_INVALID,
                         "no live (active, not retired) held key has the keyid");

    /* The same key signed the licence vector; retired, it still opens. */
    TT_ASSERT_EQ_STR(key, nested_str(vectors, "key", "public_key_spki_b64"));
    TT_ASSERT_EQ_INT(verify_licence(nested_str(tamga_json_object_get(vectors, "licence_file"),
                                               "plain", "certificate"),
                                    retired, NULL, &handle),
                     TAMGA_OK);
    tamga_license_file_free(handle);
    tamga_signing_key_set_free(active);
    tamga_signing_key_set_free(retired);
    tamga_json_free(vectors);
    tamga_json_free(responses);
}

TT_TEST(the_signed_validation_vector_and_its_wrong_context_twin) {
    TamgaJson *vectors = load_vectors("ml_dsa_vectors.json");
    const char *public_key = nested_str(vectors, "key", "public_key_spki_b64");
    const TamgaJson *wrong = tamga_json_object_get(tamga_json_object_get(vectors, "wrong_context"),
                                                   "validation_responses");
    size_t i;

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT(
        response_case_passes(public_key, tamga_json_object_get(vectors, "signed_validation")));
    TT_ASSERT_EQ_SIZE(tamga_json_array_len(wrong), 1u);
    for (i = 0u; i < tamga_json_array_len(wrong); i++) {
        TT_ASSERT_EQ_INT(verify_response_case(public_key, tamga_json_array_at(wrong, i)),
                         TAMGA_ERR_RESPONSE_SIGNATURE_INVALID);
    }
    tamga_json_free(vectors);
}

int main(void) {
    TT_RUN(the_vector_key_has_the_published_kid_and_the_contexts_are_the_documented_strings);
    TT_RUN(the_licence_file_vectors_verify_plain_and_encrypted);
    TT_RUN(the_machine_file_vector_verifies_end_to_end);
    TT_RUN(every_wrong_context_file_is_refused);
    TT_RUN(a_genuine_file_of_the_other_kind_is_refused_by_its_label);
    TT_RUN(offline_proof_v3_vectors);
    TT_RUN(the_offline_proof_vector_and_its_wrong_context_twins);
    TT_RUN(response_signature_vectors);
    TT_RUN(the_signed_validation_vector_and_its_wrong_context_twin);
    TT_RUN(a_retired_key_verifies_files_and_proofs_but_never_a_response);
    TT_RUN(the_signed_envelope_is_parsed_strictly);
    return TT_SUMMARY();
}
