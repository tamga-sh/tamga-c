/*
 * Signed validation responses and key sets built by tamga_testing, verified by
 * the real client (through a transport that answers like the server does) and
 * by tamga_signing_key_set_add_json().
 */
#include "testing_helpers.h"

#include "util/rfc3339.h"

#include <stdio.h>

static const char ACCOUNT[] = TAMGA_TESTING_DEFAULT_ACCOUNT_ID;

/* --- a server that signs ---------------------------------------------------- */

typedef enum Fault {
    FAULT_NONE = 0,
    FAULT_WRONG_NONCE,
    FAULT_FLIP_BODY,
    FAULT_OTHER_PATH,
    FAULT_STALE_CREATED,
    FAULT_NO_REQUEST_BODY_BINDING,
    FAULT_UNSIGNED
} Fault;

typedef struct Server {
    const TamgaTestingKey *signer;
    Fault fault;
    int status;
    char last_nonce[65];
    char last_method[16];
    char last_url[512];
    char last_body[512];
    size_t last_body_len;
    int calls;
} Server;

/* Writes `value` as `width` decimal digits at out[*at], zero padded. */
static void put_digits(char *out, size_t *at, int64_t value, size_t width) {
    size_t i;

    for (i = width; i > 0u; i--) {
        out[*at + i - 1u] = (char)('0' + (value % 10));
        value /= 10;
    }
    *at += width;
}

/* "YYYY-MM-DDTHH:MM:SS.000Z" (24 characters and a NUL) for Unix seconds, without
 * leaning on the C library's gmtime (not thread-safe, absent as gmtime_r on
 * MSVC). Digits are written by hand: a bounded snprintf of a 64-bit year trips
 * -Wformat-truncation on gcc. */
static void iso_time(int64_t t, char out[25]) {
    int64_t days = t / 86400;
    int64_t rest = t % 86400;
    int64_t z = days + 719468;
    int64_t era = z / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t year = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t day = doy - (153 * mp + 2) / 5 + 1;
    int64_t month = mp < 10 ? mp + 3 : mp - 9;
    size_t at = 0u;

    if (month <= 2) {
        year++;
    }
    put_digits(out, &at, year, 4u);
    out[at++] = '-';
    put_digits(out, &at, month, 2u);
    out[at++] = '-';
    put_digits(out, &at, day, 2u);
    out[at++] = 'T';
    put_digits(out, &at, rest / 3600, 2u);
    out[at++] = ':';
    put_digits(out, &at, (rest % 3600) / 60, 2u);
    out[at++] = ':';
    put_digits(out, &at, rest % 60, 2u);
    memcpy(&out[at], ".000Z", 6u);
}

static bool server_perform(void *user_data, const char *method, const char *url,
                           const char *const *header_names, const char *const *header_values,
                           uintptr_t header_count, const char *body, uintptr_t body_len,
                           unsigned int timeout_ms, TamgaHttpResult *result) {
    Server *server = (Server *)user_data;
    TamgaTestingSignedRequest request;
    char inner[1024];
    char ts[25];
    char *envelope = NULL;
    const char *accept = NULL;
    int64_t now = 0;
    int64_t created;
    uintptr_t i;
    bool flat;

    (void)timeout_ms;
    server->calls++;
    for (i = 0u; i < header_count; i++) {
        if (strcmp(header_names[i], "Tamga-Accept-Signature") == 0) {
            accept = header_values[i];
        }
    }
    (void)snprintf(server->last_method, sizeof(server->last_method), "%s", method);
    (void)snprintf(server->last_url, sizeof(server->last_url), "%s", url);
    server->last_body_len = (size_t)body_len;
    if (body != NULL && body_len < sizeof(server->last_body)) {
        memcpy(server->last_body, body, (size_t)body_len);
    }
    if (accept == NULL || tamga_testing_nonce_from_accept_signature(
                              accept, server->last_nonce, sizeof(server->last_nonce)) != TAMGA_OK) {
        return false;
    }

    if (!tamga_time_now_unix(&now)) {
        return false;
    }
    created = (server->fault == FAULT_STALE_CREATED) ? now + 3600 : now;
    iso_time(now, ts);
    /* The flat reply of the body-less route, the data/meta one of the rest. */
    flat = strstr(url, "/actions/validate") != NULL && strstr(url, "validate-key") == NULL &&
           body_len == 0u;
    if (flat) {
        (void)snprintf(inner, sizeof(inner),
                       "{\"ts\":\"%s\",\"valid\":true,\"detail\":\"is valid\",\"code\":\"VALID\"}",
                       ts);
    } else {
        (void)snprintf(inner, sizeof(inner),
                       "{\"data\":{\"type\":\"licenses\",\"id\":\"%s\",\"attributes\":{"
                       "\"policy_id\":\"%s\",\"product_id\":\"%s\",\"status\":\"ACTIVE\"}},"
                       "\"meta\":{\"ts\":\"%s\",\"valid\":true,\"detail\":\"is valid\","
                       "\"code\":\"VALID\"}}",
                       TAMGA_TESTING_DEFAULT_LICENSE_ID, TAMGA_TESTING_DEFAULT_POLICY_ID,
                       TAMGA_TESTING_DEFAULT_PRODUCT_ID, ts);
    }
    tamga_http_result_set_status(result, server->status);
    if (server->fault == FAULT_UNSIGNED) {
        return tamga_http_result_set_body(result, inner, (uintptr_t)strlen(inner));
    }

    request.method = method;
    request.url = (server->fault == FAULT_OTHER_PATH)
                      ? "https://api.tamga.sh/v1/accounts/other/licenses/actions/validate-key"
                      : url;
    request.nonce = (server->fault == FAULT_WRONG_NONCE) ? "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                                                         : server->last_nonce;
    request.body = (server->fault == FAULT_NO_REQUEST_BODY_BINDING) ? NULL : body;
    request.body_len = (server->fault == FAULT_NO_REQUEST_BODY_BINDING) ? 0u : (size_t)body_len;
    if (tamga_testing_signed_response(server->signer, server->status, &request, inner,
                                      strlen(inner), created, &envelope) != TAMGA_OK) {
        return false;
    }
    if (server->fault == FAULT_FLIP_BODY) {
        char *at = strstr(envelope, "\"body\":\"");

        if (at == NULL) {
            tamga_string_free(envelope);
            return false;
        }
        at[8] = (at[8] == 'A') ? 'B' : 'A';
    }
    i = tamga_http_result_set_body(result, envelope, (uintptr_t)strlen(envelope)) ? 1u : 0u;
    tamga_string_free(envelope);
    return i == 1u;
}

static TamgaClient *client_for(Server *server, const TamgaSigningKeySet *keys, bool require) {
    TamgaClient *client = NULL;

    if (tamga_client_new(ACCOUNT, "api.tamga.sh", &client) != TAMGA_OK) {
        return NULL;
    }
    if (tamga_client_set_auth(client, TAMGA_AUTH_LICENSE, "SECRET-LICENCE-KEY-123", NULL) !=
            TAMGA_OK ||
        tamga_client_set_transport(client, server_perform, server, NULL) != TAMGA_OK ||
        tamga_client_set_response_signing(client, keys, require) != TAMGA_OK) {
        tamga_client_free(client);
        return NULL;
    }
    return client;
}

/* --- the happy paths ---------------------------------------------------------- */

TT_TEST(a_signed_response_with_a_request_body_verifies_through_the_client) {
    TamgaTestingKey *key = th_new_key();
    TamgaSigningKeySet *keys = th_key_set(key);
    Server server;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    memset(&server, 0, sizeof(server));
    server.signer = key;
    server.status = 200;
    client = client_for(&server, keys, true);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
    TT_ASSERT_NOT_NULL(response);
    TT_ASSERT(tamga_response_validation_is_valid(response));
    TT_ASSERT_EQ_STR(tamga_response_validation_code(response), "VALID");
    /* The client read the inner body, never the envelope. */
    TT_ASSERT(strstr(tamga_response_json(response, NULL), "\"signed\"") == NULL);
    TT_ASSERT_EQ_STR(server.last_method, "POST");
    TT_ASSERT(server.last_body_len > 0u);
    TT_ASSERT_EQ_SIZE(strlen(server.last_nonce), 32u);

    tamga_response_free(response);
    tamga_client_free(client);
    tamga_signing_key_set_free(keys);
    tamga_testing_key_free(key);
}

TT_TEST(a_signed_response_to_a_body_less_request_verifies_through_the_client) {
    TamgaTestingKey *key = th_new_key();
    TamgaSigningKeySet *keys = th_key_set(key);
    Server server;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    memset(&server, 0, sizeof(server));
    server.signer = key;
    server.status = 200;
    client = client_for(&server, keys, true);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(
        tamga_client_quick_validate(client, TAMGA_TESTING_DEFAULT_LICENSE_ID, NULL, &response),
        TAMGA_OK);
    TT_ASSERT_EQ_STR(server.last_method, "GET");
    TT_ASSERT_EQ_SIZE(server.last_body_len, 0u);
    TT_ASSERT(tamga_response_validation_is_valid(response));
    tamga_response_free(response);
    tamga_client_free(client);
    tamga_signing_key_set_free(keys);
    tamga_testing_key_free(key);
}

/* --- negatives ---------------------------------------------------------------- */

static void expect_refused(Fault fault, bool signer_is_pinned) {
    TamgaTestingKey *key = th_new_key();
    TamgaTestingKey *stranger = th_seeded_key(0x5a);
    TamgaSigningKeySet *keys = th_key_set(key);
    Server server;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    TamgaErrorCode status;

    memset(&server, 0, sizeof(server));
    server.signer = signer_is_pinned ? key : stranger;
    server.status = 200;
    server.fault = fault;
    client = client_for(&server, keys, true);
    TT_ASSERT_NOT_NULL(client);
    status = tamga_client_validate_by_key(client, "KEY-1", NULL, &response);
    if (fault == FAULT_UNSIGNED) {
        TT_ASSERT_EQ_INT(status, TAMGA_ERR_RESPONSE_SIGNATURE_MISSING);
    } else {
        TT_ASSERT_EQ_INT(status, TAMGA_ERR_RESPONSE_SIGNATURE_INVALID);
    }
    /* A response that failed its signature is never returned. */
    TT_ASSERT_NULL(response);
    tamga_client_free(client);
    tamga_signing_key_set_free(keys);
    tamga_testing_key_free(stranger);
    tamga_testing_key_free(key);
}

TT_TEST(a_response_signed_by_a_key_that_is_not_pinned_is_refused) {
    expect_refused(FAULT_NONE, false);
}

TT_TEST(a_response_for_another_nonce_is_refused) {
    expect_refused(FAULT_WRONG_NONCE, true);
}

TT_TEST(a_response_with_a_tampered_body_is_refused) {
    expect_refused(FAULT_FLIP_BODY, true);
}

TT_TEST(a_response_signed_for_another_path_is_refused) {
    expect_refused(FAULT_OTHER_PATH, true);
}

TT_TEST(a_response_created_far_from_its_timestamp_is_refused) {
    expect_refused(FAULT_STALE_CREATED, true);
}

TT_TEST(a_response_that_ignores_the_request_body_is_refused) {
    expect_refused(FAULT_NO_REQUEST_BODY_BINDING, true);
}

TT_TEST(an_unsigned_response_is_missing_when_signing_is_required) {
    expect_refused(FAULT_UNSIGNED, true);
}

/* --- builder argument checks ------------------------------------------------- */

TT_TEST(the_nonce_parser_finds_the_nonce_and_refuses_what_is_not_one) {
    char nonce[65];
    char tiny[4];

    TT_ASSERT_EQ_INT(
        tamga_testing_nonce_from_accept_signature(
            "algorithm=\"ml-dsa-87\"; nonce=\"abcdefghijklmnopqrstuvwx\"", nonce, sizeof(nonce)),
        TAMGA_OK);
    TT_ASSERT_EQ_STR(nonce, "abcdefghijklmnopqrstuvwx");
    TT_ASSERT_EQ_INT(
        tamga_testing_nonce_from_accept_signature("algorithm=\"ml-dsa-87\"", nonce, sizeof(nonce)),
        TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_EQ_INT(
        tamga_testing_nonce_from_accept_signature("nonce=\"abcdefghijklmnop\"", tiny, sizeof(tiny)),
        TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_EQ_INT(tamga_testing_nonce_from_accept_signature(NULL, nonce, sizeof(nonce)),
                     TAMGA_ERR_NULL_ARGUMENT);
}

TT_TEST(the_response_builder_refuses_a_bad_request) {
    TamgaTestingKey *key = th_new_key();
    TamgaTestingSignedRequest request = {"GET", "https://api.tamga.sh/v1/accounts/a/x",
                                         "abcdefghijklmnopqrstuvwx", NULL, 0u};
    char sentinel[] = "untouched";
    char *envelope = sentinel;

    TT_ASSERT_NOT_NULL(key);
    TT_ASSERT_EQ_INT(
        tamga_testing_signed_response(key, 200, &request, "{}", 2u, 1700000000, &envelope),
        TAMGA_OK);
    TT_ASSERT(strstr(envelope,
                     "\"signature_input\":\"sig1=(\\\"@status\\\" \\\"content-digest\\\" "
                     "\\\"@method\\\";req \\\"@path\\\";req);created=1700000000;") != NULL);
    tamga_string_free(envelope);

    request.nonce = "short";
    TT_ASSERT_EQ_INT(
        tamga_testing_signed_response(key, 200, &request, "{}", 2u, 1700000000, &envelope),
        TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_NULL(envelope);
    request.nonce = "abcdefghijklmnopqrstuvwx";
    request.url = "https://api.tamga.sh/not-the-api";
    TT_ASSERT_EQ_INT(
        tamga_testing_signed_response(key, 200, &request, "{}", 2u, 1700000000, &envelope),
        TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_EQ_INT(
        tamga_testing_signed_response(NULL, 200, &request, "{}", 2u, 1700000000, &envelope),
        TAMGA_ERR_NULL_ARGUMENT);
    tamga_testing_key_free(key);
}

/* --- key sets, with a retired key ------------------------------------------- */

TT_TEST(a_key_set_with_an_active_and_a_retired_key_loads_and_finds_both) {
    TamgaTestingKey *active = th_seeded_key(0x11);
    TamgaTestingKey *retired = th_seeded_key(0x22);
    TamgaTestingKeyEntry entries[2];
    TamgaSigningKeySet *set = NULL;
    char *json = NULL;
    uintptr_t added = 0u;
    uintptr_t skipped = 0u;
    uintptr_t mismatched = 0u;
    char kid[TAMGA_TESTING_KEY_ID_SIZE];

    entries[0].key = active;
    entries[0].retired = false;
    entries[1].key = retired;
    entries[1].retired = true;
    TT_ASSERT_EQ_INT(tamga_testing_signing_keys_json(entries, 2u, &json), TAMGA_OK);
    TT_ASSERT(strstr(json, "\"algorithm\":\"ml_dsa_87\"") != NULL);
    TT_ASSERT(strstr(json, "\"status\":\"retired\"") != NULL);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_signing_key_set_add_json(set, json, strlen(json), &added, &skipped, &mismatched),
        TAMGA_OK);
    TT_ASSERT_EQ_SIZE(added, 2u);
    TT_ASSERT_EQ_SIZE(skipped, 0u);
    TT_ASSERT_EQ_SIZE(mismatched, 0u);
    TT_ASSERT_EQ_SIZE(tamga_signing_key_set_count(set), 2u);
    TT_ASSERT_EQ_INT(tamga_testing_key_id(active, kid), TAMGA_OK);
    TT_ASSERT(tamga_signing_key_set_find(set, kid, NULL));
    TT_ASSERT_EQ_INT(tamga_testing_key_id(retired, kid), TAMGA_OK);
    TT_ASSERT(tamga_signing_key_set_find(set, kid, NULL));

    tamga_signing_key_set_free(set);
    tamga_string_free(json);
    tamga_testing_key_free(retired);
    tamga_testing_key_free(active);
}

TT_TEST(a_retired_key_still_verifies_files_and_proofs_but_not_live_responses) {
    TamgaTestingKey *active = th_seeded_key(0x11);
    TamgaTestingKey *retired = th_seeded_key(0x22);
    TamgaTestingKeyEntry entries[2];
    TamgaSigningKeySet *set = NULL;
    char *json = NULL;
    TamgaTestingLicenseSpec spec;
    char *payload = NULL;
    char *pem = NULL;
    TamgaLicenseFile *file = NULL;
    TamgaVerifyOptions options;
    Server server;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    entries[0].key = active;
    entries[0].retired = false;
    entries[1].key = retired;
    entries[1].retired = true;
    TT_ASSERT_EQ_INT(tamga_testing_signing_keys_json(entries, 2u, &json), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(set, json, strlen(json), NULL, NULL, NULL),
                     TAMGA_OK);

    /* A licence file the retired key issued before it was rotated out. */
    tamga_testing_license_spec_init(&spec);
    TT_ASSERT_EQ_INT(tamga_testing_license_payload(retired, &spec, &payload), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_license_file_plain(retired, payload, &pem), TAMGA_OK);
    th_strict_options(&options);
    TT_ASSERT_EQ_INT(
        tamga_license_file_verify_ex(pem, strlen(pem), NULL, set, NULL, &options, &file), TAMGA_OK);
    tamga_license_file_free(file);

    /* The same retired key as a LIVE responder: refused. */
    memset(&server, 0, sizeof(server));
    server.signer = retired;
    server.status = 200;
    client = client_for(&server, set, true);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response),
                     TAMGA_ERR_RESPONSE_SIGNATURE_INVALID);
    TT_ASSERT_NULL(response);
    tamga_client_free(client);

    /* The active key is accepted by the very same set. */
    server.signer = active;
    client = client_for(&server, set, true);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, "KEY-1", NULL, &response), TAMGA_OK);
    tamga_response_free(response);
    tamga_client_free(client);

    tamga_string_free(pem);
    tamga_string_free(payload);
    tamga_signing_key_set_free(set);
    tamga_string_free(json);
    tamga_testing_key_free(retired);
    tamga_testing_key_free(active);
}

TT_TEST(an_empty_key_set_and_bad_arguments) {
    TamgaTestingKeyEntry entry = {NULL, false};
    char *json = NULL;
    TamgaSigningKeySet *set = NULL;

    TT_ASSERT_EQ_INT(tamga_testing_signing_keys_json(NULL, 0u, &json), TAMGA_OK);
    TT_ASSERT_EQ_STR(json, "{\"data\":[]}");
    tamga_string_free(json);
    json = NULL;
    TT_ASSERT_EQ_INT(tamga_testing_signing_keys_json(&entry, 1u, &json), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_NULL(json);
    TT_ASSERT_EQ_INT(tamga_testing_signing_keys_json(NULL, 1u, &json), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_testing_key_set_add(set, NULL), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_testing_key_set_add(NULL, NULL), TAMGA_ERR_NULL_ARGUMENT);
    tamga_signing_key_set_free(set);
}

int main(void) {
    TT_RUN(a_signed_response_with_a_request_body_verifies_through_the_client);
    TT_RUN(a_signed_response_to_a_body_less_request_verifies_through_the_client);
    TT_RUN(a_response_signed_by_a_key_that_is_not_pinned_is_refused);
    TT_RUN(a_response_for_another_nonce_is_refused);
    TT_RUN(a_response_with_a_tampered_body_is_refused);
    TT_RUN(a_response_signed_for_another_path_is_refused);
    TT_RUN(a_response_created_far_from_its_timestamp_is_refused);
    TT_RUN(a_response_that_ignores_the_request_body_is_refused);
    TT_RUN(an_unsigned_response_is_missing_when_signing_is_required);
    TT_RUN(the_nonce_parser_finds_the_nonce_and_refuses_what_is_not_one);
    TT_RUN(the_response_builder_refuses_a_bad_request);
    TT_RUN(a_key_set_with_an_active_and_a_retired_key_loads_and_finds_both);
    TT_RUN(a_retired_key_still_verifies_files_and_proofs_but_not_live_responses);
    TT_RUN(an_empty_key_set_and_bad_arguments);
    return TT_SUMMARY();
}
