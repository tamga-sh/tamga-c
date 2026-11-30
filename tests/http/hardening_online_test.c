/*
 * The online half of the 2026-11 hardening: the product pin and the
 * client-side scope assertion, validate-by-key with a scope, activation that
 * does not fail open, signed validation responses (against the shared golden
 * vectors) and the places a secret must not appear.
 *
 * Everything runs through the in-process mock transport.
 */
#include "tamga_test.h"

#include "http/client.h"
#include "http/response_signature.h"
#include "mock_transport.h"
#include "tamga_error.h"
#include "util/json.h"

#include <stdio.h>
#include <string.h>

static const char ACCOUNT[] = "01936f3e-0000-7000-8000-00000000a001";
static const char LICENSE_ID[] = "01936f3e-0000-7000-8000-00000000b001";
static const char POLICY_ID[] = "01936f3e-0000-7000-8000-00000000c001";
static const char PRODUCT[] = "01936f3e-0000-7000-8000-00000000d001";
static const char OTHER_PRODUCT[] = "01936f3e-0000-7000-8000-00000000d999";
static const char MACHINE_ID[] = "01936f3e-0000-7000-8000-00000000e001";
static const char PUBLIC_KEY[] = "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ=";

static TamgaClient *make_client(MockTransport *mock) {
    TamgaClient *client = NULL;

    if (tamga_client_new(ACCOUNT, "api.tamga.sh", &client) != TAMGA_OK) {
        return NULL;
    }
    if (tamga_client_set_auth(client, TAMGA_AUTH_LICENSE, "SECRET-LICENCE-KEY-123", NULL) !=
            TAMGA_OK ||
        tamga_client_set_transport(client, mock_perform, mock, NULL) != TAMGA_OK) {
        tamga_client_free(client);
        return NULL;
    }
    return client;
}

/* A validation body for a licence of `product`, with the server's own verdict. */
static void body_for(char *out, size_t cap, const char *product, bool valid, const char *code) {
    (void)snprintf(out, cap,
                   "{\"data\":{\"type\":\"licenses\",\"id\":\"%s\",\"attributes\":{"
                   "\"policy_id\":\"%s\",\"product_id\":\"%s\",\"status\":\"ACTIVE\"}},"
                   "\"meta\":{\"ts\":\"2025-11-30T00:00:00.000Z\",\"valid\":%s,"
                   "\"detail\":\"d\",\"code\":\"%s\"}}",
                   LICENSE_ID, POLICY_ID, product, valid ? "true" : "false", code);
}

/* --- B2 / B5: the product pin and the scope assertion ------------------------ */

TT_TEST(a_pinned_client_sends_scope_product_on_validate_by_key) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char body[1024];

    mock_reset(&mock);
    body_for(body, sizeof(body), PRODUCT, true, "VALID");
    mock_reply(&mock, 200, body);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_set_product_id(client, PRODUCT), TAMGA_OK);

    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
    TT_ASSERT_EQ_STR(mock.calls[0].body, "{\"key\":\"KEY-1\",\"scope\":{\"product\":\""
                                         "01936f3e-0000-7000-8000-00000000d001\"}}");
    TT_ASSERT(tamga_response_validation_is_valid(response));
    tamga_response_free(response);
    tamga_client_free(client);
}

TT_TEST(validate_by_key_scoped_sends_the_scope_and_drops_unsupported_members) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key_scoped(
                         client, "KEY-1",
                         "{\"policy\":\"p\",\"version\":\"1.0\",\"checksum\":\"c\"}", NULL,
                         &response),
                     TAMGA_OK);
    /* version and checksum would be answered with 422 SCOPE_NOT_SUPPORTED. */
    TT_ASSERT_EQ_STR(mock.calls[0].body, "{\"key\":\"KEY-1\",\"scope\":{\"policy\":\"p\"}}");
    tamga_response_free(response);
    tamga_client_free(client);
}

TT_TEST(an_explicit_scope_product_wins_over_the_pin) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char body[1024];

    mock_reset(&mock);
    body_for(body, sizeof(body), OTHER_PRODUCT, true, "VALID");
    mock_reply(&mock, 200, body);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_set_product_id(client, PRODUCT), TAMGA_OK);

    TT_ASSERT_EQ_INT(tamga_client_validate_by_key_scoped(
                         client, "KEY-1", "{\"product\":\"01936f3e-0000-7000-8000-00000000d999\"}",
                         NULL, &response),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(strstr(mock.calls[0].body, "d999"));
    TT_ASSERT_NULL(strstr(mock.calls[0].body, "d001"));
    /* The licence IS for the product the caller asked about, so it is valid. */
    TT_ASSERT(tamga_response_validation_is_valid(response));
    tamga_response_free(response);
    tamga_client_free(client);
}

TT_TEST(the_pin_is_asserted_even_when_the_server_dropped_the_scope) {
    /* An old server ignores `scope` on validate-key and answers `valid: true`
     * for a licence of another product. The assertion is what refuses it. */
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char body[1024];

    mock_reset(&mock);
    body_for(body, sizeof(body), OTHER_PRODUCT, true, "VALID");
    mock_reply(&mock, 200, body);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_set_product_id(client, PRODUCT), TAMGA_OK);

    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
    TT_ASSERT_FALSE(tamga_response_validation_is_valid(response));
    TT_ASSERT_EQ_STR(tamga_response_validation_code(response), "PRODUCT_SCOPE_MISMATCH");
    TT_ASSERT_EQ_INT(tamga_response_validation_code_enum(response),
                     TAMGA_VALIDATION_PRODUCT_SCOPE_MISMATCH);
    TT_ASSERT_NOT_NULL(tamga_response_validation_detail(response));
    /* The raw body is untouched: only the verdict was overridden. */
    TT_ASSERT_NOT_NULL(strstr(tamga_response_json(response, NULL), "\"valid\":true"));
    tamga_response_free(response);

    /* The same for by-id, quick-validate and the policy member. */
    response = NULL;
    mock_reset(&mock);
    mock_reply(&mock, 200, body);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_id(client, LICENSE_ID, NULL, false, NULL, &response),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_response_validation_code(response), "PRODUCT_SCOPE_MISMATCH");
    tamga_response_free(response);

    response = NULL;
    mock_reset(&mock);
    mock_reply(&mock, 200, body);
    TT_ASSERT_EQ_INT(tamga_client_quick_validate(client, LICENSE_ID, NULL, &response), TAMGA_OK);
    TT_ASSERT_FALSE(tamga_response_validation_is_valid(response));
    tamga_response_free(response);

    response = NULL;
    TT_ASSERT_EQ_INT(tamga_client_set_product_id(client, NULL), TAMGA_OK);
    mock_reset(&mock);
    mock_reply(&mock, 200, body);
    TT_ASSERT_EQ_INT(
        tamga_client_validate_by_id(client, LICENSE_ID,
                                    "{\"policy\":\"01936f3e-0000-7000-8000-00000000c999\"}", false,
                                    NULL, &response),
        TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_response_validation_code(response), "POLICY_SCOPE_MISMATCH");
    tamga_response_free(response);
    tamga_client_free(client);
}

TT_TEST(an_unpinned_client_is_unchanged_on_the_wire) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char body[1024];

    mock_reset(&mock);
    body_for(body, sizeof(body), OTHER_PRODUCT, true, "VALID");
    mock_reply(&mock, 200, body);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
    TT_ASSERT_EQ_STR(mock.calls[0].body, "{\"key\":\"KEY-1\"}");
    TT_ASSERT(tamga_response_validation_is_valid(response));
    tamga_response_free(response);
    TT_ASSERT_EQ_INT(tamga_client_set_product_id(client, "not-a-uuid"), TAMGA_ERR_NULL_ARGUMENT);
    tamga_client_free(client);
}

/* --- B5: activation does not fail open -------------------------------------- */

static TamgaErrorCode activate(MockTransport *mock, TamgaClient *client, TamgaResponse **response) {
    (void)mock;
    return tamga_client_activate_machine(client, LICENSE_ID, "fp-1", NULL, NULL, false, response);
}

static void script_activation(MockTransport *mock, const char *validation_body, int delete_status) {
    mock_reset(mock);
    mock_reply(mock, 201, "{\"data\":{\"id\":\"01936f3e-0000-7000-8000-00000000e001\"}}");
    mock_reply(mock, 200, validation_body);
    mock_reply(mock, delete_status, delete_status == 204 ? "" : "{\"errors\":[{\"code\":\"X\"}]}");
}

TT_TEST(activation_rolls_back_on_a_product_scope_mismatch_the_server_missed) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char body[1024];

    body_for(body, sizeof(body), OTHER_PRODUCT, true, "VALID");
    script_activation(&mock, body, 204);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_set_product_id(client, PRODUCT), TAMGA_OK);

    TT_ASSERT_EQ_INT(activate(&mock, client, &response), TAMGA_ERR_PRODUCT_MISMATCH);
    TT_ASSERT_EQ_SIZE(mock.call_count, 3u);
    TT_ASSERT_EQ_STR(mock.calls[2].method, "DELETE");
    TT_ASSERT_NOT_NULL(strstr(mock.calls[2].url, MACHINE_ID));
    TT_ASSERT_EQ_STR(tamga_response_validation_code(response), "PRODUCT_SCOPE_MISMATCH");
    tamga_response_free(response);
    tamga_client_free(client);
}

TT_TEST(activation_rolls_back_on_suspended_and_expired_verdicts) {
    static const struct {
        const char *code;
        TamgaErrorCode error;
    } CASES[] = {{"SUSPENDED", TAMGA_ERR_LICENSE_SUSPENDED},
                 {"EXPIRED", TAMGA_ERR_LICENSE_EXPIRED},
                 {"ENTITLEMENTS_MISSING", TAMGA_ERR_ENTITLEMENTS_MISSING},
                 {"OVERDUE", TAMGA_ERR_API}};
    size_t i;

    for (i = 0u; i < (sizeof(CASES) / sizeof(CASES[0])); i++) {
        MockTransport mock;
        TamgaClient *client;
        TamgaResponse *response = NULL;
        char body[1024];

        body_for(body, sizeof(body), PRODUCT, false, CASES[i].code);
        script_activation(&mock, body, 204);
        client = make_client(&mock);
        TT_ASSERT_NOT_NULL(client);
        TT_ASSERT_EQ_INT(activate(&mock, client, &response), CASES[i].error);
        TT_ASSERT_EQ_SIZE(mock.call_count, 3u);
        TT_ASSERT_EQ_STR(mock.calls[2].method, "DELETE");
        TT_ASSERT_EQ_STR(tamga_response_validation_code(response), CASES[i].code);
        tamga_response_free(response);
        tamga_client_free(client);
    }
}

TT_TEST(a_failed_rollback_is_reported_with_both_failures) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char body[1024];
    const char *message;

    body_for(body, sizeof(body), PRODUCT, false, "SUSPENDED");
    script_activation(&mock, body, 500);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);

    TT_ASSERT_EQ_INT(activate(&mock, client, &response), TAMGA_ERR_ACTIVATION_ROLLBACK_FAILED);
    message = tamga_last_error_message();
    TT_ASSERT_NOT_NULL(message);
    TT_ASSERT_NOT_NULL(strstr(message, "SUSPENDED"));
    TT_ASSERT_NOT_NULL(strstr(message, "could not be deleted"));
    TT_ASSERT_NOT_NULL(response);
    tamga_response_free(response);
    tamga_client_free(client);
}

TT_TEST(a_valid_verdict_keeps_the_machine_and_a_failed_validation_deletes_nothing) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char body[1024];

    body_for(body, sizeof(body), PRODUCT, true, "VALID");
    script_activation(&mock, body, 204);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(activate(&mock, client, &response), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(mock.call_count, 2u);
    tamga_response_free(response);

    /* The validation itself failing is "unknown", not "negative": nothing is
     * deleted and the error is surfaced. */
    response = NULL;
    mock_reset(&mock);
    mock_reply(&mock, 201, "{\"data\":{\"id\":\"01936f3e-0000-7000-8000-00000000e001\"}}");
    mock_reply(&mock, 503, "{\"errors\":[{\"code\":\"UNAVAILABLE\"}]}");
    TT_ASSERT_EQ_INT(tamga_client_set_max_retries(client, 0u), TAMGA_OK);
    TT_ASSERT_EQ_INT(activate(&mock, client, &response), TAMGA_ERR_SERVER);
    TT_ASSERT_EQ_SIZE(mock.call_count, 2u);
    tamga_response_free(response);
    tamga_client_free(client);
}

TT_TEST(an_over_limit_verdict_keeps_its_documented_shape_but_a_failed_delete_is_reported) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char body[1024];

    body_for(body, sizeof(body), PRODUCT, false, "TOO_MANY_MACHINES");
    script_activation(&mock, body, 204);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    /* Not asked to delete: the verdict comes back on a TAMGA_OK, nothing deleted. */
    TT_ASSERT_EQ_INT(activate(&mock, client, &response), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(mock.call_count, 2u);
    tamga_response_free(response);

    response = NULL;
    script_activation(&mock, body, 500);
    TT_ASSERT_EQ_INT(
        tamga_client_activate_machine(client, LICENSE_ID, "fp-1", NULL, NULL, true, &response),
        TAMGA_ERR_ACTIVATION_ROLLBACK_FAILED);
    tamga_response_free(response);
    tamga_client_free(client);
}

/* --- B5: server codes, and the proof accessors ------------------------------- */

TT_TEST(the_new_server_codes_parse_into_typed_errors) {
    static const struct {
        const char *code;
        TamgaErrorCode error;
    } CASES[] = {{"ENCRYPTION_REQUIRED", TAMGA_ERR_ENCRYPTION_REQUIRED},
                 {"LICENSE_SUSPENDED", TAMGA_ERR_LICENSE_SUSPENDED},
                 {"LICENSE_EXPIRED", TAMGA_ERR_LICENSE_EXPIRED}};
    size_t i;

    for (i = 0u; i < (sizeof(CASES) / sizeof(CASES[0])); i++) {
        MockTransport mock;
        TamgaClient *client;
        TamgaResponse *response = NULL;
        char body[256];

        (void)snprintf(body, sizeof(body), "{\"errors\":[{\"status\":\"422\",\"code\":\"%s\"}]}",
                       CASES[i].code);
        mock_reset(&mock);
        mock_reply(&mock, 422, body);
        client = make_client(&mock);
        TT_ASSERT_NOT_NULL(client);
        TT_ASSERT_EQ_INT(tamga_client_check_out_license(client, LICENSE_ID, false, 3600, &response),
                         CASES[i].error);
        TT_ASSERT_EQ_STR(tamga_response_error_code(response), CASES[i].code);
        tamga_response_free(response);
        tamga_client_free(client);
    }
}

TT_TEST(the_proof_accessors_read_both_proofs_and_tolerate_an_older_server) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    mock_reply(&mock, 200,
               "{\"data\":{},\"meta\":{\"proof\":\"v1x0.AAAA\",\"proof_v2\":\"v2.a.b\"}}");
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_generate_offline_proof(client, MACHINE_ID, NULL, &response),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_response_offline_proof(response), "v1x0.AAAA");
    TT_ASSERT_EQ_STR(tamga_response_offline_proof_v2(response), "v2.a.b");
    tamga_response_free(response);

    response = NULL;
    mock_reset(&mock);
    mock_reply(&mock, 200, "{\"data\":{},\"meta\":{\"proof\":\"v1x0.AAAA\"}}");
    TT_ASSERT_EQ_INT(tamga_client_generate_offline_proof(client, MACHINE_ID, NULL, &response),
                     TAMGA_OK);
    TT_ASSERT_NULL(tamga_response_offline_proof_v2(response));
    TT_ASSERT_NULL(tamga_response_offline_proof(NULL));
    tamga_response_free(response);

    response = NULL;
    mock_reset(&mock);
    mock_reply(&mock, 200, "{\"data\":{},\"meta\":{\"proof\":\"v1x0.AAAA\",\"proof_v2\":null}}");
    TT_ASSERT_EQ_INT(tamga_client_generate_offline_proof(client, MACHINE_ID, NULL, &response),
                     TAMGA_OK);
    TT_ASSERT_NULL(tamga_response_offline_proof_v2(response));
    tamga_response_free(response);
    tamga_client_free(client);
}

/* --- A5: signed validation responses ---------------------------------------- */

static char g_nonce[64];

static bool fixed_nonce(char *out) {
    /* Exactly the generator's 32 characters plus the NUL, and no more. */
    memcpy(out, g_nonce, TAMGA_SIGNATURE_NONCE_CHARS);
    out[TAMGA_SIGNATURE_NONCE_CHARS] = '\0';
    return true;
}

static const char *str(const TamgaJson *object, const char *key) {
    return tamga_json_as_string(tamga_json_object_get(object, key), NULL);
}

static TamgaSigningKeySet *key_set(const char *public_key) {
    TamgaSigningKeySet *set = NULL;

    if (tamga_signing_key_set_new(&set) != TAMGA_OK ||
        tamga_signing_key_set_add_public_key(set, public_key) != TAMGA_OK) {
        tamga_signing_key_set_free(set);
        return NULL;
    }
    return set;
}

/* The nonce a vector's request header carries. */
static void nonce_of(const char *accept_signature, char *out) {
    const char *at = strstr(accept_signature, "nonce=\"");

    (void)snprintf(out, 64u, "%s", at + 7);
    out[strlen(out) - 1u] = '\0';
}

static char g_vectors[65536];

/*
 * Runs one vector case through a client whose transport answers with the
 * recorded response, and returns the call's status. `pin` is the product the
 * client is pinned to, or NULL.
 */
static TamgaErrorCode run_response_case(const TamgaJson *vectors, size_t index, bool require,
                                        const char *pin, TamgaResponse **out_response,
                                        MockTransport *mock) {
    const TamgaJson *entry = tamga_json_array_at(tamga_json_object_get(vectors, "cases"), index);
    const TamgaJson *request = tamga_json_object_get(entry, "request");
    const TamgaJson *response = tamga_json_object_get(entry, "response");
    const TamgaJson *headers = tamga_json_object_get(response, "headers");
    TamgaSigningKeySet *keys = key_set(str(vectors, "public_key_b64"));
    TamgaClient *client = make_client(mock);
    TamgaErrorCode status;
    int64_t http_status = 0;

    if (client == NULL || keys == NULL) {
        tamga_client_free(client);
        tamga_signing_key_set_free(keys);
        return TAMGA_ERR_UNKNOWN;
    }
    if (!tamga_json_as_int(tamga_json_object_get(response, "status"), &http_status)) {
        http_status = 0;
    }
    nonce_of(str(request, "tamga_accept_signature"), g_nonce);

    mock_reset(mock);
    mock_reply_with_header(mock, (int)http_status, str(response, "body"), "Content-Digest",
                           str(headers, "Content-Digest"));
    mock_reply_add_header(mock, "Signature-Input", str(headers, "Signature-Input"));
    mock_reply_add_header(mock, "Signature", str(headers, "Signature"));

    status = tamga_client_set_response_signing(client, keys, require);
    tamga_signing_key_set_free(keys); /* the client keeps its own copy */
    if (status == TAMGA_OK && pin != NULL) {
        status = tamga_client_set_product_id(client, pin);
    }
    tamga_client_set_nonce_source_for_test(client, fixed_nonce);
    if (status == TAMGA_OK) {
        if (strstr(str(request, "path"), "/actions/validate-key") != NULL) {
            status = tamga_client_validate_by_key(client, "KEY-1", NULL, out_response);
        } else {
            status =
                tamga_client_validate_by_id(client, LICENSE_ID, NULL, false, NULL, out_response);
        }
    }
    tamga_client_free(client);
    return status;
}

TT_TEST(response_signature_vectors) {
    const char *error = NULL;
    size_t len = tt_read_fixture("vectors/response-signature.json", (unsigned char *)g_vectors,
                                 sizeof(g_vectors) - 1u);
    TamgaJson *vectors = (len == (size_t)-1) ? NULL : tamga_json_parse(g_vectors, len, &error);
    MockTransport mock;
    TamgaResponse *response = NULL;

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT_EQ_SIZE(tamga_json_array_len(tamga_json_object_get(vectors, "cases")), 6u);

    /* 0: the good one. The client sent exactly the header the vector shows. */
    TT_ASSERT_EQ_INT(
        run_response_case(vectors, 0u, true, str(vectors, "expected_product_id"), &response, &mock),
        TAMGA_OK);
    TT_ASSERT_EQ_STR(mock_last_header(&mock, "Tamga-Accept-Signature"),
                     "algorithm=\"ed25519\"; nonce=\"q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d\"");
    TT_ASSERT(tamga_response_validation_is_valid(response));
    tamga_response_free(response);

    /* 1-4: tampered body, replayed nonce, replayed path, skewed created. */
    for (size_t i = 1u; i <= 4u; i++) {
        response = NULL;
        TT_ASSERT_EQ_INT(run_response_case(vectors, i, true, NULL, &response, &mock),
                         TAMGA_ERR_RESPONSE_SIGNATURE_INVALID);
        TT_ASSERT_NULL(response); /* a response that fails is never returned */
    }

    /* 5: a valid signature for the wrong product. The signature holds; the
     * pin is what flips the verdict. */
    response = NULL;
    TT_ASSERT_EQ_INT(
        run_response_case(vectors, 5u, true, str(vectors, "expected_product_id"), &response, &mock),
        TAMGA_OK);
    TT_ASSERT_FALSE(tamga_response_validation_is_valid(response));
    TT_ASSERT_EQ_STR(tamga_response_validation_code(response), "PRODUCT_SCOPE_MISMATCH");
    tamga_response_free(response);
    tamga_json_free(vectors);
}

TT_TEST(an_unsigned_response_is_missing_only_when_signing_is_required) {
    MockTransport mock;
    TamgaClient *client;
    TamgaSigningKeySet *keys = key_set(PUBLIC_KEY);
    TamgaResponse *response = NULL;
    char body[1024];

    body_for(body, sizeof(body), PRODUCT, true, "VALID");
    mock_reset(&mock);
    mock_reply(&mock, 200, body);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_NOT_NULL(keys);

    TT_ASSERT_EQ_INT(tamga_client_set_response_signing(client, keys, false), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
    TT_ASSERT_NOT_NULL(mock_last_header(&mock, "Tamga-Accept-Signature"));
    tamga_response_free(response);

    response = NULL;
    TT_ASSERT_EQ_INT(tamga_client_set_response_signing(client, keys, true), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response),
                     TAMGA_ERR_RESPONSE_SIGNATURE_MISSING);
    TT_ASSERT_NULL(response);

    /* Some but not all headers is never "missing": it is wrong. */
    mock_reset(&mock);
    mock_reply_with_header(&mock, 200, body, "Content-Digest", "sha-256=:AAAA:");
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response),
                     TAMGA_ERR_RESPONSE_SIGNATURE_INVALID);

    /* Non-validation routes and error statuses never ask. */
    response = NULL;
    mock_reset(&mock);
    mock_reply(&mock, 200, "{\"data\":{}}");
    TT_ASSERT_EQ_INT(tamga_client_get_license(client, LICENSE_ID, &response), TAMGA_OK);
    TT_ASSERT_NULL(mock_last_header(&mock, "Tamga-Accept-Signature"));
    tamga_response_free(response);

    /* Signing off again: no header, no verification. */
    response = NULL;
    TT_ASSERT_EQ_INT(tamga_client_set_response_signing(client, NULL, false), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_set_response_signing(client, NULL, true),
                     TAMGA_ERR_NULL_ARGUMENT);
    mock_reset(&mock);
    mock_reply(&mock, 200, body);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
    TT_ASSERT_NULL(mock_last_header(&mock, "Tamga-Accept-Signature"));
    tamga_response_free(response);
    tamga_signing_key_set_free(keys);
    tamga_client_free(client);
}

TT_TEST(every_request_carries_a_fresh_32_character_nonce_from_the_os) {
    MockTransport mock;
    TamgaClient *client;
    TamgaSigningKeySet *keys = key_set(PUBLIC_KEY);
    TamgaResponse *response = NULL;
    char first[64];
    const char *header;
    int i;

    mock_reset(&mock);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_set_response_signing(client, keys, false), TAMGA_OK);

    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
    tamga_response_free(response);
    header = mock_last_header(&mock, "Tamga-Accept-Signature");
    TT_ASSERT_NOT_NULL(header);
    nonce_of(header, first);
    TT_ASSERT_EQ_SIZE(strlen(first), 32u);
    for (i = 0; i < 32; i++) {
        char c = first[i];
        TT_ASSERT((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '-' || c == '_');
    }
    {
        char second[64];

        response = NULL;
        TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
        tamga_response_free(response);
        nonce_of(mock_last_header(&mock, "Tamga-Accept-Signature"), second);
        TT_ASSERT(strcmp(first, second) != 0);
    }
    tamga_signing_key_set_free(keys);
    tamga_client_free(client);
}

/* --- B6: secrets never print -------------------------------------------------- */

TT_TEST(no_error_text_carries_the_credential_or_the_query_string) {
    static const char SECRET[] = "SECRET-LICENCE-KEY-123";
    MockTransport mock;
    TamgaClient *client = NULL;
    TamgaResponse *response = NULL;
    TamgaErrorCode statuses[4];
    size_t i;

    /* The query-token form puts the credential in the URL, which is exactly
     * where a transport error message would quote it. */
    mock_reset(&mock);
    mock.fail_transport = true;
    TT_ASSERT_EQ_INT(tamga_client_new(ACCOUNT, "api.tamga.sh", &client), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_set_auth(client, TAMGA_AUTH_QUERY_TOKEN, SECRET, NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_set_transport(client, mock_perform, &mock, NULL), TAMGA_OK);

    statuses[0] = tamga_client_validate_by_key(client, "KEY-9", NULL, &response);
    TT_ASSERT_NOT_NULL(tamga_last_error_message());
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), SECRET));
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), "token="));
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), "KEY-9"));

    statuses[1] = tamga_client_get_license(client, LICENSE_ID, &response);
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), SECRET));
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), "?"));

    /* And through an HTTP error the server answers with. */
    mock.fail_transport = false;
    mock_reply(&mock, 401, "{\"errors\":[{\"code\":\"TOKEN_INVALID\"}]}");
    statuses[2] = tamga_client_get_license(client, LICENSE_ID, &response);
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), SECRET));
    tamga_response_free(response);
    response = NULL;

    /* A credential with a line break is refused without echoing it. */
    statuses[3] = tamga_client_set_auth(client, TAMGA_AUTH_BEARER, "tok\r\nX-Evil: 1", NULL);
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), "X-Evil"));
    for (i = 0u; i < 4u; i++) {
        TT_ASSERT(statuses[i] != TAMGA_OK);
    }
    tamga_client_free(client);
}

int main(void) {
    TT_RUN(a_pinned_client_sends_scope_product_on_validate_by_key);
    TT_RUN(validate_by_key_scoped_sends_the_scope_and_drops_unsupported_members);
    TT_RUN(an_explicit_scope_product_wins_over_the_pin);
    TT_RUN(the_pin_is_asserted_even_when_the_server_dropped_the_scope);
    TT_RUN(an_unpinned_client_is_unchanged_on_the_wire);
    TT_RUN(activation_rolls_back_on_a_product_scope_mismatch_the_server_missed);
    TT_RUN(activation_rolls_back_on_suspended_and_expired_verdicts);
    TT_RUN(a_failed_rollback_is_reported_with_both_failures);
    TT_RUN(a_valid_verdict_keeps_the_machine_and_a_failed_validation_deletes_nothing);
    TT_RUN(an_over_limit_verdict_keeps_its_documented_shape_but_a_failed_delete_is_reported);
    TT_RUN(the_new_server_codes_parse_into_typed_errors);
    TT_RUN(the_proof_accessors_read_both_proofs_and_tolerate_an_older_server);
    TT_RUN(response_signature_vectors);
    TT_RUN(an_unsigned_response_is_missing_only_when_signing_is_required);
    TT_RUN(every_request_carries_a_fresh_32_character_nonce_from_the_os);
    TT_RUN(no_error_text_carries_the_credential_or_the_query_string);
    return TT_SUMMARY();
}
