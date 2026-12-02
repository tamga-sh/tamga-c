/*
 * The two client conveniences around hardware fingerprint detection: the
 * namespace comes from the client's account id, and activation sends the
 * detected value with `metadata.fingerprint` -- both asserted on the request
 * that would go over the wire.
 */
#include "tamga_test.h"

#include "mock_transport.h"
#include "tamga_error.h"
#include "util/hw_internal.h"

static const char ACCOUNT[] = "01926b3e-0000-7000-8000-0000000000aa";
static const char LICENSE_ID[] = "01926b3e-0000-7000-8000-000000000001";

static TamgaClient *make_client(const char *account, MockTransport *mock) {
    TamgaClient *client = NULL;
    if (tamga_client_new(account, "api.tamga.sh", &client) != TAMGA_OK) {
        return NULL;
    }
    if (tamga_client_set_auth(client, TAMGA_AUTH_BEARER, "tok", NULL) != TAMGA_OK ||
        tamga_client_set_transport(client, mock_perform, mock, NULL) != TAMGA_OK) {
        tamga_client_free(client);
        return NULL;
    }
    return client;
}

static tamga_hw_fingerprint make_fp(void) {
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);

    memset(fp.value, 'b', TAMGA_FINGERPRINT_LENGTH);
    fp.source = TAMGA_HW_SOURCE_BOOT_DISK_SERIAL;
    fp.strength = TAMGA_HW_STRENGTH_HARDWARE;
    tamga_hw_fingerprint_bind(&fp);
    return fp;
}

TT_TEST(detect_uses_the_clients_account_id_as_the_namespace) {
    MockTransport mock;
    TamgaClient *client;
    tamga_hw_fingerprint client_fp;
    tamga_hw_fingerprint_init(&client_fp);
    tamga_hw_fingerprint direct_fp;
    tamga_hw_fingerprint_init(&direct_fp);
    TamgaErrorCode via_client;
    TamgaErrorCode direct;

    mock_reset(&mock);
    client = make_client(ACCOUNT, &mock);
    TT_ASSERT_NOT_NULL(client);

    via_client = tamga_client_detect_fingerprint(client, NULL, &client_fp, NULL);
    direct = tamga_hw_fingerprint_detect(ACCOUNT, NULL, &direct_fp, NULL);
    TT_ASSERT_EQ_INT(via_client, direct);
    if (direct == TAMGA_OK) {
        TT_ASSERT_EQ_STR(client_fp.value, direct_fp.value);
    }
    TT_ASSERT_EQ_SIZE(mock.call_count, 0u); /* detection never touches the network */
    tamga_client_free(client);
}

TT_TEST(detect_refuses_a_client_created_with_a_slug) {
    MockTransport mock;
    TamgaClient *client;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);

    mock_reset(&mock);
    client = make_client("my-account-slug", &mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_detect_fingerprint(client, NULL, &fp, NULL),
                     TAMGA_ERR_HW_INVALID_NAMESPACE);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "tamga_hw_fingerprint_detect"));
    tamga_client_free(client);
    TT_ASSERT_EQ_INT(tamga_client_detect_fingerprint(NULL, NULL, &fp, NULL),
                     TAMGA_ERR_NULL_ARGUMENT);
}

TT_TEST(activation_sends_the_detected_value_and_the_metadata_claim) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    tamga_hw_fingerprint fp = make_fp();

    mock_reset(&mock);
    mock_reply(&mock, 201, "{\"data\":{\"id\":\"01926b3e-0000-7000-8000-000000000002\"}}");
    mock_reply(&mock, 200, "{\"data\":{},\"meta\":{\"valid\":true,\"code\":\"VALID\"}}");
    client = make_client(ACCOUNT, &mock);
    TT_ASSERT_NOT_NULL(client);

    TT_ASSERT_EQ_INT(tamga_client_activate_machine_hw(client, LICENSE_ID, &fp, "{\"name\":\"box\"}",
                                                      NULL, true, &response),
                     TAMGA_OK);
    TT_ASSERT_EQ_SIZE(mock.call_count, 2u);
    TT_ASSERT_EQ_STR(mock.calls[0].method, "POST");
    TT_ASSERT_NOT_NULL(strstr(mock.calls[0].body, fp.value));
    TT_ASSERT_NOT_NULL(strstr(mock.calls[0].body, "\"name\":\"box\""));
    TT_ASSERT_NOT_NULL(strstr(
        mock.calls[0].body,
        "\"metadata\":{\"fingerprint\":{\"scheme\":\"tamga-hw-v1\",\"source\":\"boot-disk-serial\","
        "\"strength\":\"hardware\"}}"));
    tamga_response_free(response);
    tamga_client_free(client);
}

/*
 * The behaviour change of 1.6.0: the existing activation call, with a plain
 * string fingerprint, records that the fingerprint is custom. Its signature is
 * unchanged. tamga_client_create_machine() stays raw and sends only what it is
 * given.
 */
TT_TEST(the_plain_activation_records_a_custom_fingerprint) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    mock_reply(&mock, 201, "{\"data\":{\"id\":\"01926b3e-0000-7000-8000-000000000002\"}}");
    mock_reply(&mock, 200, "{\"data\":{},\"meta\":{\"valid\":true,\"code\":\"VALID\"}}");
    client = make_client(ACCOUNT, &mock);
    TT_ASSERT_NOT_NULL(client);

    TT_ASSERT_EQ_INT(tamga_client_activate_machine(client, LICENSE_ID, "custom-1",
                                                   "{\"metadata\":{\"team\":\"a\"}}", NULL, true,
                                                   &response),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(strstr(mock.calls[0].body, "\"fingerprint\":\"custom-1\""));
    TT_ASSERT_NOT_NULL(strstr(mock.calls[0].body, "\"team\":\"a\""));
    TT_ASSERT_NOT_NULL(
        strstr(mock.calls[0].body,
               "\"metadata\":{\"team\":\"a\",\"fingerprint\":{\"scheme\":\"custom\"}}"));
    tamga_response_free(response);
    tamga_client_free(client);
}

TT_TEST(the_raw_creation_call_still_sends_no_metadata_claim) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    mock_reply(&mock, 201, "{\"data\":{\"id\":\"01926b3e-0000-7000-8000-000000000002\"}}");
    client = make_client(ACCOUNT, &mock);
    TT_ASSERT_NOT_NULL(client);

    TT_ASSERT_EQ_INT(tamga_client_create_machine(client, LICENSE_ID, "custom-1", NULL, &response),
                     TAMGA_OK);
    TT_ASSERT_NULL(strstr(mock.calls[0].body, "metadata"));
    tamga_response_free(response);
    tamga_client_free(client);
}

/* Both existing activation calls refuse the reserved key before any request,
 * whatever value the caller put there. */
TT_TEST(the_existing_activation_calls_refuse_a_callers_fingerprint_key) {
    const char *const collisions[] = {
        "{\"metadata\":{\"fingerprint\":\"mine\"}}",
        "{\"metadata\":{\"fingerprint\":null}}",
        "{\"metadata\":{\"fingerprint\":{\"scheme\":\"custom\"}}}",
    };
    size_t i;

    for (i = 0u; i < sizeof(collisions) / sizeof(collisions[0]); i++) {
        MockTransport mock;
        TamgaClient *client;
        TamgaResponse *response = (TamgaResponse *)&mock; /* must be reset to NULL */

        mock_reset(&mock);
        client = make_client(ACCOUNT, &mock);
        TT_ASSERT_NOT_NULL(client);
        TT_ASSERT_EQ_INT(tamga_client_activate_machine(client, LICENSE_ID, "custom-1",
                                                       collisions[i], NULL, true, &response),
                         TAMGA_ERR_HW_RESERVED_METADATA_KEY);
        TT_ASSERT_NULL(response);
        response = (TamgaResponse *)&mock;
        TT_ASSERT_EQ_INT(tamga_client_activate_machine_idempotent(
                             client, LICENSE_ID, "custom-1", collisions[i], NULL, true, &response),
                         TAMGA_ERR_HW_RESERVED_METADATA_KEY);
        TT_ASSERT_NULL(response);
        TT_ASSERT_EQ_SIZE(mock.call_count, 0u);
        tamga_client_free(client);
    }
}

TT_TEST(the_idempotent_activation_records_a_custom_fingerprint_too) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    mock_reply(&mock, 201, "{\"data\":{\"id\":\"01926b3e-0000-7000-8000-000000000002\"}}");
    mock_reply(&mock, 200, "{\"data\":{},\"meta\":{\"valid\":true,\"code\":\"VALID\"}}");
    client = make_client(ACCOUNT, &mock);
    TT_ASSERT_NOT_NULL(client);

    TT_ASSERT_EQ_INT(tamga_client_activate_machine_idempotent(client, LICENSE_ID, "custom-1", NULL,
                                                              NULL, true, &response),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(
        strstr(mock.calls[0].body, "\"metadata\":{\"fingerprint\":{\"scheme\":\"custom\"}}"));
    tamga_response_free(response);
    tamga_client_free(client);
}

TT_TEST(a_reserved_key_collision_fails_before_any_request) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = (TamgaResponse *)&mock; /* must be reset to NULL */
    tamga_hw_fingerprint fp = make_fp();

    mock_reset(&mock);
    client = make_client(ACCOUNT, &mock);
    TT_ASSERT_NOT_NULL(client);

    TT_ASSERT_EQ_INT(tamga_client_activate_machine_hw(client, LICENSE_ID, &fp,
                                                      "{\"metadata\":{\"fingerprint\":\"mine\"}}",
                                                      NULL, true, &response),
                     TAMGA_ERR_HW_RESERVED_METADATA_KEY);
    TT_ASSERT_NULL(response);
    TT_ASSERT_EQ_SIZE(mock.call_count, 0u);
    tamga_client_free(client);
}

TT_TEST(an_unfilled_fingerprint_is_refused_before_any_request) {
    MockTransport mock;
    TamgaClient *client;
    tamga_hw_fingerprint fp;
    tamga_hw_fingerprint_init(&fp);
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    client = make_client(ACCOUNT, &mock);
    TT_ASSERT_NOT_NULL(client);

    memset(fp.value, 'x', sizeof(fp.value)); /* no NUL where a 64-character value ends */
    TT_ASSERT_EQ_INT(
        tamga_client_activate_machine_hw(client, LICENSE_ID, &fp, NULL, NULL, true, &response),
        TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT);
    TT_ASSERT_EQ_INT(
        tamga_client_activate_machine_hw(client, LICENSE_ID, NULL, NULL, NULL, true, &response),
        TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_SIZE(mock.call_count, 0u);
    tamga_client_free(client);
}

TT_TEST(an_edited_fingerprint_is_refused_before_any_request) {
    MockTransport mock;
    TamgaClient *client;
    tamga_hw_fingerprint fp = make_fp();
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    client = make_client(ACCOUNT, &mock);
    TT_ASSERT_NOT_NULL(client);

    fp.source = TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID; /* the claim no longer matches the value */
    TT_ASSERT_EQ_INT(
        tamga_client_activate_machine_hw(client, LICENSE_ID, &fp, NULL, NULL, true, &response),
        TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT);
    TT_ASSERT_NULL(response);
    TT_ASSERT_EQ_SIZE(mock.call_count, 0u);
    tamga_client_free(client);
}

/*
 * Stamping parses the options, and must not change which error a bad call gets.
 * For every call that was already an error, the activation answers exactly what
 * tamga_client_create_machine() answers -- argument checks first, in their order,
 * then the licence id, then the options -- and an empty or blank options string
 * is still INVALID_JSON, not "no options".
 */
TT_TEST(a_bad_call_gets_the_error_it_always_got_whatever_the_options_hold) {
    static const char *const options[] = {"", " ", "\n\t", "{", "[]", "\"x\"", "42", "{\"a\":"};
    static const char *const licenses[] = {NULL, "not-a-uuid", LICENSE_ID};
    static const char *const fingerprints[] = {NULL, "fp-1"};
    size_t o;
    size_t l;
    size_t f;
    size_t c;

    for (c = 0u; c < 2u; c++) { /* c == 0: no client at all */
        for (f = 0u; f < 2u; f++) {
            for (l = 0u; l < 3u; l++) {
                for (o = 0u; o < sizeof(options) / sizeof(options[0]); o++) {
                    MockTransport mock;
                    TamgaClient *client = NULL;
                    TamgaResponse *created = NULL;
                    TamgaResponse *activated = NULL;
                    TamgaResponse *idem = NULL;
                    TamgaErrorCode expected;
                    TamgaErrorCode got;
                    TamgaErrorCode got_idem;

                    mock_reset(&mock);
                    if (c == 1u) {
                        client = make_client(ACCOUNT, &mock);
                        TT_ASSERT_NOT_NULL(client);
                    }
                    expected = tamga_client_create_machine(client, licenses[l], fingerprints[f],
                                                           options[o], &created);
                    got = tamga_client_activate_machine(client, licenses[l], fingerprints[f],
                                                        options[o], NULL, true, &activated);
                    got_idem = tamga_client_activate_machine_idempotent(
                        client, licenses[l], fingerprints[f], options[o], NULL, true, &idem);
                    if (expected == TAMGA_OK || got != expected || got_idem != expected) {
                        tt_failures_++;
                        (void)fprintf(
                            stderr,
                            "FAIL %s: client=%zu fingerprint=%zu license=%zu options=%zu: "
                            "create %d, activate %d, idempotent %d\n",
                            tt_current_, c, f, l, o, (int)expected, (int)got, (int)got_idem);
                    }
                    TT_ASSERT_EQ_SIZE(mock.call_count, 0u);
                    tamga_response_free(created);
                    tamga_response_free(activated);
                    tamga_response_free(idem);
                    tamga_client_free(client);
                }
            }
        }
    }
}

int main(void) {
    TT_RUN(detect_uses_the_clients_account_id_as_the_namespace);
    TT_RUN(detect_refuses_a_client_created_with_a_slug);
    TT_RUN(activation_sends_the_detected_value_and_the_metadata_claim);
    TT_RUN(the_plain_activation_records_a_custom_fingerprint);
    TT_RUN(the_raw_creation_call_still_sends_no_metadata_claim);
    TT_RUN(the_existing_activation_calls_refuse_a_callers_fingerprint_key);
    TT_RUN(the_idempotent_activation_records_a_custom_fingerprint_too);
    TT_RUN(a_reserved_key_collision_fails_before_any_request);
    TT_RUN(an_unfilled_fingerprint_is_refused_before_any_request);
    TT_RUN(an_edited_fingerprint_is_refused_before_any_request);
    TT_RUN(a_bad_call_gets_the_error_it_always_got_whatever_the_options_hold);
    return TT_SUMMARY();
}
