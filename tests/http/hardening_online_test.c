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
#include "tamga_mem.h"
#include "util/json.h"

#include <stdio.h>
#include <string.h>

static const char ACCOUNT[] = "01936f3e-0000-7000-8000-00000000a001";
static const char LICENSE_ID[] = "01936f3e-0000-7000-8000-00000000b001";
static const char POLICY_ID[] = "01936f3e-0000-7000-8000-00000000c001";
static const char PRODUCT[] = "01936f3e-0000-7000-8000-00000000d001";
static const char OTHER_PRODUCT[] = "01936f3e-0000-7000-8000-00000000d999";
static const char MACHINE_ID[] = "01936f3e-0000-7000-8000-00000000e001";
/* The response-signature vector key, as tt_vector_public_key() reads it. */
static char PUBLIC_KEY[4096];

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

    /* The same for by-id and the policy member. */
    response = NULL;
    mock_reset(&mock);
    mock_reply(&mock, 200, body);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_id(client, LICENSE_ID, NULL, false, NULL, &response),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_response_validation_code(response), "PRODUCT_SCOPE_MISMATCH");
    tamga_response_free(response);

    /* Quick-validate's reply is flat and names no product, so nothing can be
     * asserted on it: a pinned client's quick-validate is NOT product-bound,
     * and says so rather than failing every call (README; tamga.h). */
    response = NULL;
    mock_reset(&mock);
    mock_reply(&mock, 200,
               "{\"ts\":\"2025-11-30T00:00:00.000Z\",\"valid\":true,\"code\":\"VALID\"}");
    TT_ASSERT_EQ_INT(tamga_client_quick_validate(client, LICENSE_ID, NULL, &response), TAMGA_OK);
    TT_ASSERT(tamga_response_validation_is_valid(response));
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

TT_TEST(a_scope_member_that_is_not_a_string_cannot_defeat_the_pin) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_set_product_id(client, PRODUCT), TAMGA_OK);
    /* {"product": null} would leave nothing to assert against. */
    TT_ASSERT_EQ_INT(
        tamga_client_validate_by_key_scoped(client, "KEY-1", "{\"product\":null}", NULL, &response),
        TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_EQ_INT(
        tamga_client_validate_by_id(client, LICENSE_ID, "{\"policy\":5}", false, NULL, &response),
        TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_EQ_SIZE(mock.call_count, 0u); /* nothing was sent */
    tamga_client_free(client);
}

TT_TEST(a_reply_that_names_no_product_or_policy_fails_closed) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    static const char NO_PRODUCT[] =
        "{\"data\":{\"type\":\"licenses\",\"attributes\":{\"policy_id\":"
        "\"01936f3e-0000-7000-8000-00000000c001\",\"status\":\"ACTIVE\"}},"
        "\"meta\":{\"ts\":\"2025-11-30T00:00:00.000Z\",\"valid\":true,\"code\":\"VALID\"}}";
    static const char NO_POLICY[] =
        "{\"data\":{\"type\":\"licenses\",\"attributes\":{\"product_id\":"
        "\"01936f3e-0000-7000-8000-00000000d001\"}},"
        "\"meta\":{\"ts\":\"2025-11-30T00:00:00.000Z\",\"valid\":true,\"code\":\"VALID\"}}";

    mock_reset(&mock);
    mock_reply(&mock, 200, NO_PRODUCT);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_set_product_id(client, PRODUCT), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
    TT_ASSERT_FALSE(tamga_response_validation_is_valid(response));
    TT_ASSERT_EQ_STR(tamga_response_validation_code(response), "PRODUCT_SCOPE_MISMATCH");
    tamga_response_free(response);

    /* A reply with no JSON at all is no better. */
    response = NULL;
    mock_reset(&mock);
    mock_reply(&mock, 200, "<html>proxy</html>");
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
    TT_ASSERT_FALSE(tamga_response_validation_is_valid(response));
    tamga_response_free(response);

    /* The same for an asked-for policy that the reply does not name. */
    response = NULL;
    TT_ASSERT_EQ_INT(tamga_client_set_product_id(client, NULL), TAMGA_OK);
    mock_reset(&mock);
    mock_reply(&mock, 200, NO_POLICY);
    TT_ASSERT_EQ_INT(
        tamga_client_validate_by_id(client, LICENSE_ID,
                                    "{\"policy\":\"01936f3e-0000-7000-8000-00000000c001\"}", false,
                                    NULL, &response),
        TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_response_validation_code(response), "POLICY_SCOPE_MISMATCH");
    tamga_response_free(response);

    /* A non-2xx reply is the usual typed error and is not relabelled. */
    response = NULL;
    TT_ASSERT_EQ_INT(tamga_client_set_product_id(client, PRODUCT), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_set_max_retries(client, 0u), TAMGA_OK);
    mock_reset(&mock);
    mock_reply(&mock, 404, "{\"errors\":[{\"code\":\"NOT_FOUND\"}]}");
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response),
                     TAMGA_ERR_NOT_FOUND);
    tamga_response_free(response);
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

TT_TEST(heartbeat_not_started_keeps_the_fresh_machine) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char body[1024];

    /* A policy that requires heartbeats answers this on EVERY fresh activation:
     * a machine created a moment ago cannot have pinged. */
    body_for(body, sizeof(body), PRODUCT, false, "HEARTBEAT_NOT_STARTED");
    script_activation(&mock, body, 204);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(activate(&mock, client, &response), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(mock.call_count, 2u); /* create + validate, no DELETE */
    TT_ASSERT_EQ_STR(tamga_response_validation_code(response), "HEARTBEAT_NOT_STARTED");
    tamga_response_free(response);

    /* Its neighbour, a heartbeat that DIED, does roll back. */
    response = NULL;
    body_for(body, sizeof(body), PRODUCT, false, "HEARTBEAT_DEAD");
    script_activation(&mock, body, 204);
    TT_ASSERT_EQ_INT(activate(&mock, client, &response), TAMGA_ERR_API);
    TT_ASSERT_EQ_SIZE(mock.call_count, 3u);
    TT_ASSERT_EQ_STR(mock.calls[2].method, "DELETE");
    tamga_response_free(response);
    tamga_client_free(client);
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

TT_TEST(the_proof_accessor_reads_the_v3_proof_and_the_v2_accessor_is_retired) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    /* Even a reply that still carried proof_v2 does not surface it. */
    mock_reply(&mock, 200, "{\"data\":{},\"meta\":{\"proof\":\"v3.a.b\",\"proof_v2\":\"v2.a.b\"}}");
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_generate_offline_proof(client, MACHINE_ID, NULL, &response),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_response_offline_proof(response), "v3.a.b");
    TT_ASSERT_NULL(tamga_response_offline_proof_v2(response));
    tamga_response_free(response);

    response = NULL;
    mock_reset(&mock);
    mock_reply(&mock, 200, "{\"data\":{},\"meta\":{}}");
    TT_ASSERT_EQ_INT(tamga_client_generate_offline_proof(client, MACHINE_ID, NULL, &response),
                     TAMGA_OK);
    TT_ASSERT_NULL(tamga_response_offline_proof(response));
    TT_ASSERT_NULL(tamga_response_offline_proof(NULL));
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

static char g_vectors[262144];

static const char *nested_str(const TamgaJson *object, const char *a, const char *b) {
    return tamga_json_as_string(tamga_json_object_get(tamga_json_object_get(object, a), b), NULL);
}

/* The verdict a case must produce, from its `outcome` object. */
static bool expects_ok(const TamgaJson *entry) {
    return strcmp(nested_str(entry, "outcome", "verification"), "OK") == 0;
}

static char *url_of(const TamgaJson *request) {
    static char url[512];

    (void)snprintf(url, sizeof(url), "https://api.tamga.sh%s", str(request, "path"));
    return url;
}

/*
 * Level 1: the verifier itself, fed exactly what the vector's request carried
 * -- including request bodies this SDK would never serialise that way, such as
 * the by-id body whose keys the server's own encoder ordered differently. The
 * request digest is recomputed from those bytes; nothing is read off the reply.
 */
static TamgaErrorCode verify_case_directly(const TamgaJson *vectors, const TamgaJson *entry) {
    const TamgaJson *request = tamga_json_object_get(entry, "request");
    const TamgaJson *response = tamga_json_object_get(entry, "response");
    TamgaSigningKeySet *keys = key_set(str(vectors, "public_key_b64"));
    TamgaSignedRequest signed_request;
    TamgaSignedResponse signed_response;
    char nonce[64];
    const char *body = str(request, "body"); /* NULL for a request with none */
    int64_t http_status = 0;
    char *inner = NULL;
    size_t inner_len = 0u;
    TamgaErrorCode status;

    if (keys == NULL) {
        return TAMGA_ERR_UNKNOWN;
    }
    nonce_of(nested_str(request, "headers", "Tamga-Accept-Signature"), nonce);
    if (!tamga_json_as_int(tamga_json_object_get(response, "status"), &http_status)) {
        http_status = 0;
    }
    signed_request.method = str(request, "method");
    signed_request.url = url_of(request);
    signed_request.nonce = nonce;
    signed_request.body = body;
    signed_request.body_len = (body != NULL) ? strlen(body) : 0u;
    signed_response.status = (int)http_status;
    signed_response.body = str(response, "envelope");
    signed_response.body_len = strlen(signed_response.body);
    status = tamga_response_signature_verify(keys, true, &signed_request, &signed_response, &inner,
                                             &inner_len);
    /* A verified envelope hands back exactly the body it carried; a failure
     * hands back nothing. */
    if (status == TAMGA_OK && (inner == NULL || strcmp(inner, str(response, "body")) != 0 ||
                               inner_len != strlen(inner))) {
        status = TAMGA_ERR_UNKNOWN;
    }
    if (status != TAMGA_OK && status != TAMGA_ERR_UNKNOWN && inner != NULL) {
        status = TAMGA_ERR_UNKNOWN;
    }
    tamga_free(inner);
    tamga_signing_key_set_free(keys);
    return status;
}

/*
 * Level 2: the whole client, for the cases whose request this SDK produces
 * byte for byte (validate-key with a scope, and body-less quick-validate). The
 * transport answers with the recorded reply, and what the SDK actually put on
 * the wire is compared with the vector's request body.
 */
static TamgaErrorCode run_case_through_the_client(const TamgaJson *vectors, const TamgaJson *entry,
                                                  bool pin, TamgaResponse **out_response,
                                                  MockTransport *mock, bool *out_wire_matches) {
    const TamgaJson *request = tamga_json_object_get(entry, "request");
    const TamgaJson *response = tamga_json_object_get(entry, "response");
    TamgaSigningKeySet *keys = key_set(str(vectors, "public_key_b64"));
    TamgaClient *client = make_client(mock);
    TamgaErrorCode status;
    int64_t http_status = 0;
    const char *body = str(request, "body");

    if (client == NULL || keys == NULL) {
        tamga_client_free(client);
        tamga_signing_key_set_free(keys);
        return TAMGA_ERR_UNKNOWN;
    }
    if (!tamga_json_as_int(tamga_json_object_get(response, "status"), &http_status)) {
        http_status = 0;
    }
    nonce_of(nested_str(request, "headers", "Tamga-Accept-Signature"), g_nonce);

    mock_reset(mock);
    mock_reply(mock, (int)http_status, str(response, "envelope"));

    status = tamga_client_set_response_signing(client, keys, true);
    tamga_signing_key_set_free(keys); /* the client keeps its own copy */
    if (status == TAMGA_OK && pin) {
        status = tamga_client_set_product_id(client, str(vectors, "expected_product_id"));
    }
    tamga_client_set_nonce_source_for_test(client, fixed_nonce);
    if (status == TAMGA_OK) {
        if (body == NULL) {
            status = tamga_client_quick_validate(client, LICENSE_ID, NULL, out_response);
        } else {
            status = tamga_client_validate_by_key_scoped(
                client, "TAMGA-VECTOR-KEY-0001",
                "{\"product\":\"01936f3e-0000-7000-8000-00000000d001\",\"fingerprint\":"
                "\"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\"}",
                NULL, out_response);
        }
    }
    *out_wire_matches = mock->call_count == 1u &&
                        strcmp(mock->calls[0].body, (body != NULL) ? body : "") == 0 &&
                        strcmp(mock->calls[0].method, str(request, "method")) == 0;
    tamga_client_free(client);
    return status;
}

TT_TEST(response_signature_vectors) {
    const char *error = NULL;
    size_t len = tt_read_fixture("vectors/response-signature.json", (unsigned char *)g_vectors,
                                 sizeof(g_vectors) - 1u);
    TamgaJson *vectors = (len == (size_t)-1) ? NULL : tamga_json_parse(g_vectors, len, &error);
    const TamgaJson *cases;
    int64_t version = 0;
    size_t i;
    size_t through_client = 0u;

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT(tamga_json_as_int(tamga_json_object_get(vectors, "version"), &version));
    TT_ASSERT_EQ_INT(version, 4);
    cases = tamga_json_object_get(vectors, "cases");
    TT_ASSERT_EQ_SIZE(tamga_json_array_len(cases), 11u);

    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *entry = tamga_json_array_at(cases, i);
        const char *name = str(entry, "name");
        const char *scope = nested_str(entry, "outcome", "client_scope_assertion");
        TamgaErrorCode direct = verify_case_directly(vectors, entry);

        if (expects_ok(entry)) {
            if (direct != TAMGA_OK) {
                TT_FAIL_("vector %s: expected the signature to verify, got %s", name,
                         tamga_error_name(direct));
                return;
            }
        } else if (direct != TAMGA_ERR_RESPONSE_SIGNATURE_INVALID) {
            TT_FAIL_("vector %s: expected RESPONSE_SIGNATURE_INVALID, got %s", name,
                     tamga_error_name(direct));
            return;
        }

        /* Only cases this SDK can reproduce on the wire go through the client. */
        if (str(tamga_json_object_get(entry, "request"), "body") != NULL &&
            strstr(str(tamga_json_object_get(entry, "request"), "path"), "/actions/validate-key") ==
                NULL) {
            continue;
        }
        {
            MockTransport mock;
            TamgaResponse *response = NULL;
            bool wire_matches = false;
            TamgaErrorCode via_client = run_case_through_the_client(
                vectors, entry, scope != NULL, &response, &mock, &wire_matches);

            through_client++;
            if (!wire_matches) {
                TT_FAIL_("vector %s: the SDK did not put the vector's request on the wire", name);
                return;
            }
            if (expects_ok(entry) != (via_client == TAMGA_OK)) {
                TT_FAIL_("vector %s: through the client got %s", name,
                         tamga_error_name(via_client));
                return;
            }
            if (!expects_ok(entry) &&
                (via_client != TAMGA_ERR_RESPONSE_SIGNATURE_INVALID || response != NULL)) {
                TT_FAIL_("vector %s: a failed response must not be returned", name);
                return;
            }
            if (scope != NULL) {
                /* The signature holds; the pin is what flips the verdict. */
                TT_ASSERT_FALSE(tamga_response_validation_is_valid(response));
                TT_ASSERT_EQ_STR(tamga_response_validation_code(response), scope);
            } else if (expects_ok(entry)) {
                TT_ASSERT(tamga_response_validation_is_valid(response));
                /* The application reads the inner body, never the envelope. */
                TT_ASSERT_EQ_STR(tamga_response_json(response, NULL),
                                 str(tamga_json_object_get(entry, "response"), "body"));
            }
            if (expects_ok(entry)) {
                /* The client sent exactly the header the vector shows. */
                TT_ASSERT_EQ_STR(mock_last_header(&mock, "Tamga-Accept-Signature"),
                                 tamga_json_as_string(
                                     tamga_json_object_get(
                                         tamga_json_object_get(
                                             tamga_json_object_get(entry, "request"), "headers"),
                                         "Tamga-Accept-Signature"),
                                     NULL));
            }
            tamga_response_free(response);
        }
    }
    /* validate-key x7, quick-validate x2 (the by-id cases are direct only). */
    TT_ASSERT_EQ_SIZE(through_client, 9u);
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

    /* A body that names meta.signed but is not the exact envelope is never
     * "missing": it is wrong, required or not. */
    mock_reset(&mock);
    mock_reply(&mock, 200, "{\"meta\":{\"signed\":{\"body\":\"e30=\"}}}");
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response),
                     TAMGA_ERR_RESPONSE_SIGNATURE_INVALID);
    TT_ASSERT_NULL(response);
    TT_ASSERT_EQ_INT(tamga_client_set_response_signing(client, keys, false), TAMGA_OK);
    mock_reset(&mock);
    mock_reply(&mock, 200, "{\"meta\":{\"signed\":{\"body\":\"e30=\"}}}");
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response),
                     TAMGA_ERR_RESPONSE_SIGNATURE_INVALID);
    TT_ASSERT_NULL(response);
    TT_ASSERT_EQ_INT(tamga_client_set_response_signing(client, keys, true), TAMGA_OK);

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

/*
 * Error mapping keys on the response's error `code`, never on the HTTP status.
 * The server answers LICENSE_SUSPENDED and LICENSE_EXPIRED with 401 at
 * authentication and with 422 for a vendor token, and a rejected validate-key
 * body with 422 BODY_INVALID, not 400.
 */
static TamgaErrorCode failing_call(MockTransport *mock, TamgaClient *client, int status,
                                   const char *code, bool by_key, TamgaResponse **response) {
    char body[256];

    (void)snprintf(body, sizeof(body), "{\"errors\":[{\"status\":\"%d\",\"code\":\"%s\"}]}", status,
                   code);
    mock_reset(mock);
    mock_reply(mock, status, body);
    return by_key ? tamga_client_validate_by_key(client, "KEY-1", NULL, response)
                  : tamga_client_check_out_license(client, LICENSE_ID, false, 3600, response);
}

TT_TEST(licence_state_errors_map_by_code_whether_the_status_is_401_or_422) {
    static const int STATUSES[] = {401, 422};
    static const struct {
        const char *code;
        TamgaErrorCode error;
    } CASES[] = {{"LICENSE_SUSPENDED", TAMGA_ERR_LICENSE_SUSPENDED},
                 {"LICENSE_EXPIRED", TAMGA_ERR_LICENSE_EXPIRED}};
    size_t i;
    size_t j;
    size_t by_key;

    for (i = 0u; i < (sizeof(CASES) / sizeof(CASES[0])); i++) {
        for (j = 0u; j < (sizeof(STATUSES) / sizeof(STATUSES[0])); j++) {
            for (by_key = 0u; by_key < 2u; by_key++) {
                MockTransport mock;
                TamgaClient *client;
                TamgaResponse *response = NULL;

                mock_reset(&mock);
                client = make_client(&mock);
                TT_ASSERT_NOT_NULL(client);
                TT_ASSERT_EQ_INT(failing_call(&mock, client, STATUSES[j], CASES[i].code,
                                              by_key != 0u, &response),
                                 CASES[i].error);
                TT_ASSERT_EQ_STR(tamga_response_error_code(response), CASES[i].code);
                tamga_response_free(response);
                tamga_client_free(client);
            }
        }
    }
}

TT_TEST(a_rejected_validate_key_body_is_a_422_api_error_and_no_status_is_assumed) {
    /* No dedicated code: the point is that the answer is the API error with
     * the server's own `BODY_INVALID` attached, at the real 422 and at any
     * other status, so nothing here depends on 400. */
    static const int STATUSES[] = {422, 400};
    size_t j;

    for (j = 0u; j < (sizeof(STATUSES) / sizeof(STATUSES[0])); j++) {
        MockTransport mock;
        TamgaClient *client;
        TamgaResponse *response = NULL;

        mock_reset(&mock);
        client = make_client(&mock);
        TT_ASSERT_NOT_NULL(client);
        TT_ASSERT_EQ_INT(failing_call(&mock, client, STATUSES[j], "BODY_INVALID", true, &response),
                         TAMGA_ERR_API);
        TT_ASSERT_EQ_STR(tamga_response_error_code(response), "BODY_INVALID");
        TT_ASSERT_EQ_INT(tamga_response_status(response), STATUSES[j]);
        tamga_response_free(response);
        tamga_client_free(client);
    }
}

TT_TEST(a_missing_signing_key_is_a_typed_error_with_signing_on_whether_or_not_it_is_required) {
    size_t require;

    for (require = 0u; require < 2u; require++) {
        MockTransport mock;
        TamgaClient *client;
        TamgaSigningKeySet *keys = key_set(PUBLIC_KEY);
        TamgaResponse *response = NULL;

        mock_reset(&mock);
        client = make_client(&mock);
        TT_ASSERT_NOT_NULL(client);
        TT_ASSERT_NOT_NULL(keys);
        TT_ASSERT_EQ_INT(tamga_client_set_response_signing(client, keys, require != 0u), TAMGA_OK);

        /* The server never answers unsigned here: the request asked for a
         * signature and the account has no key, so the reply is this 422
         * (itself unsigned). It must not be read as a missing signature, and
         * it must not be a generic failure. */
        TT_ASSERT_EQ_INT(failing_call(&mock, client, 422, "SIGNING_KEY_MISSING", true, &response),
                         TAMGA_ERR_SIGNING_KEY_MISSING);
        TT_ASSERT_NOT_NULL(mock_last_header(&mock, "Tamga-Accept-Signature"));
        TT_ASSERT_EQ_STR(tamga_response_error_code(response), "SIGNING_KEY_MISSING");
        tamga_response_free(response);
        tamga_signing_key_set_free(keys);
        tamga_client_free(client);
    }
}

int main(void) {
    if (!tt_vector_public_key("response-signature.json", PUBLIC_KEY, sizeof(PUBLIC_KEY))) {
        (void)fprintf(stderr, "could not read the vector key\n");
        return 1;
    }
    TT_RUN(a_pinned_client_sends_scope_product_on_validate_by_key);
    TT_RUN(validate_by_key_scoped_sends_the_scope_and_drops_unsupported_members);
    TT_RUN(an_explicit_scope_product_wins_over_the_pin);
    TT_RUN(the_pin_is_asserted_even_when_the_server_dropped_the_scope);
    TT_RUN(an_unpinned_client_is_unchanged_on_the_wire);
    TT_RUN(a_scope_member_that_is_not_a_string_cannot_defeat_the_pin);
    TT_RUN(a_reply_that_names_no_product_or_policy_fails_closed);
    TT_RUN(activation_rolls_back_on_a_product_scope_mismatch_the_server_missed);
    TT_RUN(activation_rolls_back_on_suspended_and_expired_verdicts);
    TT_RUN(heartbeat_not_started_keeps_the_fresh_machine);
    TT_RUN(a_failed_rollback_is_reported_with_both_failures);
    TT_RUN(a_valid_verdict_keeps_the_machine_and_a_failed_validation_deletes_nothing);
    TT_RUN(an_over_limit_verdict_keeps_its_documented_shape_but_a_failed_delete_is_reported);
    TT_RUN(the_new_server_codes_parse_into_typed_errors);
    TT_RUN(the_proof_accessor_reads_the_v3_proof_and_the_v2_accessor_is_retired);
    TT_RUN(response_signature_vectors);
    TT_RUN(an_unsigned_response_is_missing_only_when_signing_is_required);
    TT_RUN(every_request_carries_a_fresh_32_character_nonce_from_the_os);
    TT_RUN(no_error_text_carries_the_credential_or_the_query_string);
    TT_RUN(licence_state_errors_map_by_code_whether_the_status_is_401_or_422);
    TT_RUN(a_rejected_validate_key_body_is_a_422_api_error_and_no_status_is_assumed);
    TT_RUN(a_missing_signing_key_is_a_typed_error_with_signing_on_whether_or_not_it_is_required);
    return TT_SUMMARY();
}
