/*
 * The environment header, the installation identity and the sequenced
 * heartbeat, asserted on the requests that would go over the wire.
 */
#include <stdio.h>

#include "tamga_test.h"

#include "mock_transport.h"
#include "offline/backend.h"
#include "offline/offline_mem_backend.h"
#include "tamga_error.h"

#define ACCOUNT "01926b3e-0000-7000-8000-0000000000aa"
#define LICENSE_ID "01926b3e-0000-7000-8000-000000000001"
#define MACHINE_ID "01926b3e-0000-7000-8000-000000000002"
#define OTHER_MACHINE "01926b3e-0000-7000-8000-000000000003"

#define BEAT(sequence, status)                                                                     \
    "{\"data\":{\"type\":\"machines\",\"id\":\"" MACHINE_ID "\",\"attributes\":{}},"               \
    "\"meta\":{\"sequence\":\"" sequence "\",\"sequence_status\":\"" status "\"}}"

static TamgaClient *make_client(MockTransport *mock) {
    TamgaClient *client = NULL;

    if (tamga_client_new(ACCOUNT, "api.tamga.sh", &client) != TAMGA_OK ||
        tamga_client_set_auth(client, TAMGA_AUTH_LICENSE, "KEY", NULL) != TAMGA_OK ||
        tamga_client_set_transport(client, mock_perform, mock, NULL) != TAMGA_OK) {
        tamga_client_free(client);
        return NULL;
    }
    return client;
}

static TamgaInstallationIdentity *open_mem(OtMem *mem) {
    TamgaOfflineStateBackend backend;
    TamgaInstallationIdentity *identity = NULL;

    ot_mem_backend(mem, &backend);
    if (tamga_installation_identity_open(&backend, &identity) != TAMGA_OK) {
        return NULL;
    }
    return identity;
}

/* The `boot` value of a recorded heartbeat body, copied into `out`. */
static bool boot_of(const char *body, char *out, size_t cap) {
    const char *at = strstr(body, "\"boot\":\"");
    const char *end;

    if (at == NULL) {
        return false;
    }
    at += 8;
    end = strchr(at, '"');
    if (end == NULL || (size_t)(end - at) >= cap) {
        return false;
    }
    memcpy(out, at, (size_t)(end - at));
    out[end - at] = '\0';
    return true;
}

TT_TEST(the_environment_header_is_sent_only_when_set) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(client);
    TT_ASSERT_EQ_INT(tamga_client_get_license(client, LICENSE_ID, &response), TAMGA_OK);
    tamga_response_free(response);
    TT_ASSERT_NULL(mock_last_header(&mock, "Tamga-Environment"));

    TT_ASSERT_EQ_INT(tamga_client_set_environment(client, "sandbox"), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_get_license(client, LICENSE_ID, &response), TAMGA_OK);
    tamga_response_free(response);
    TT_ASSERT_EQ_STR(mock_last_header(&mock, "Tamga-Environment"), "sandbox");

    TT_ASSERT_EQ_INT(tamga_client_set_environment(client, "a\r\nX: y"), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_client_set_environment(client, ""), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_client_set_environment(client, NULL), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_get_license(client, LICENSE_ID, &response), TAMGA_OK);
    tamga_response_free(response);
    TT_ASSERT_NULL(mock_last_header(&mock, "Tamga-Environment"));
    tamga_client_free(client);
}

TT_TEST(the_fingerprint_matches_the_shared_vector) {
    char out[TAMGA_FINGERPRINT_SIZE];

    TT_ASSERT_EQ_INT(tamga_installation_fingerprint("2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00", out),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(out, "2b573eac3c2c555872209a38c5f52d28c0d74ec4d040e8a855039484e0b4b186");
    TT_ASSERT_EQ_INT(tamga_installation_fingerprint("nope", out), TAMGA_ERR_NULL_ARGUMENT);
}

TT_TEST(the_identity_is_created_once_and_reloaded) {
    OtMem mem = {0};
    TamgaInstallationIdentity *first = open_mem(&mem);
    TamgaInstallationIdentity *second;
    const char *id;

    TT_ASSERT_NOT_NULL(first);
    id = tamga_installation_identity_id(first);
    TT_ASSERT_EQ_SIZE(strlen(id), 36u);
    TT_ASSERT_EQ_INT(id[14], '4');
    TT_ASSERT(strchr("89ab", id[19]) != NULL);
    second = open_mem(&mem);
    TT_ASSERT_NOT_NULL(second);
    TT_ASSERT_EQ_STR(tamga_installation_identity_id(second), id);
    TT_ASSERT_EQ_STR(tamga_installation_identity_fingerprint(second),
                     tamga_installation_identity_fingerprint(first));
    TT_ASSERT_EQ_INT(mem.stores, 1);
    tamga_installation_identity_free(first);
    tamga_installation_identity_free(second);
    ot_mem_free(&mem);
}

TT_TEST(a_damaged_or_failing_store_never_mints_a_new_identity) {
    OtMem mem = {0};
    TamgaOfflineStateBackend backend;
    TamgaInstallationIdentity *identity = NULL;

    ot_mem_backend(&mem, &backend);
    mem.force_load = true;
    mem.forced_load_status = TAMGA_OFFLINE_STATE_ERROR;
    TT_ASSERT_EQ_INT(tamga_installation_identity_open(&backend, &identity),
                     TAMGA_ERR_STATE_BACKEND);
    TT_ASSERT_NULL(identity);
    mem.forced_load_status = TAMGA_OFFLINE_STATE_INVALID;
    TT_ASSERT_EQ_INT(tamga_installation_identity_open(&backend, &identity),
                     TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(mem.stores, 0);
    mem.force_load = false;
    mem.bytes = (unsigned char *)malloc(2u);
    TT_ASSERT_NOT_NULL(mem.bytes);
    memcpy(mem.bytes, "{}", 2u);
    mem.len = 2u;
    mem.has = true;
    TT_ASSERT_EQ_INT(tamga_installation_identity_open(&backend, &identity),
                     TAMGA_ERR_STATE_TAMPERED);
    TT_ASSERT_EQ_INT(mem.stores, 0);
    ot_mem_free(&mem);
}

/* A record another process overwrites just after this one stored its own. */
static TamgaOfflineStateStatus raced_store(void *user, const unsigned char *bytes, size_t len,
                                           TamgaOfflineStateResult *result) {
    static const char OTHER[] =
        "{\"v\":1,\"installation_id\":\"2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00\"}";

    (void)bytes;
    (void)len;
    return ot_mem_store(user, (const unsigned char *)OTHER, sizeof(OTHER) - 1u, result);
}

TT_TEST(an_identity_lost_to_a_concurrent_create_is_adopted) {
    OtMem mem = {0};
    TamgaOfflineStateBackend backend;
    TamgaInstallationIdentity *identity = NULL;

    ot_mem_backend(&mem, &backend);
    backend.store = raced_store;
    TT_ASSERT_EQ_INT(tamga_installation_identity_open(&backend, &identity), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_installation_identity_id(identity),
                     "2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00");
    tamga_installation_identity_free(identity);
    ot_mem_free(&mem);
}

static TamgaOfflineStateStatus g_lock_during_request;

static bool perform_probing_the_lock(void *user_data, const char *method, const char *url,
                                     const char *const *header_names,
                                     const char *const *header_values, uintptr_t header_count,
                                     const char *body, uintptr_t body_len, unsigned int timeout_ms,
                                     TamgaHttpResult *result) {
    TamgaOfflineFsLock *lock = NULL;
    char message[TAMGA_OFFLINE_STATE_MESSAGE_CAP];

    g_lock_during_request =
        tamga_offline_fs_lock("tamga-identity-test", false, 0, &lock, message, sizeof(message));
    tamga_offline_fs_unlock(lock);
    return mock_perform(user_data, method, url, header_names, header_values, header_count, body,
                        body_len, timeout_ms, result);
}

TT_TEST(a_directory_identity_is_locked_across_the_heartbeat) {
    MockTransport mock;
    TamgaInstallationIdentity *identity = NULL;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    TamgaOfflineFsLock *lock = NULL;
    char message[TAMGA_OFFLINE_STATE_MESSAGE_CAP];

    mock_reset(&mock);
    mock_reply(&mock, 200, BEAT("s1", "ENROLLED"));
    client = make_client(&mock);
    TT_ASSERT_EQ_INT(tamga_client_set_transport(client, perform_probing_the_lock, &mock, NULL),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_installation_identity_open_dir("tamga-identity-test", &identity),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_ping_heartbeat_sequence(client, MACHINE_ID, identity, &response),
                     TAMGA_OK);
    TT_ASSERT(g_lock_during_request != TAMGA_OFFLINE_STATE_OK);
    /* ...and released afterwards. */
    TT_ASSERT_EQ_INT(
        tamga_offline_fs_lock("tamga-identity-test", false, 0, &lock, message, sizeof(message)),
        TAMGA_OFFLINE_STATE_OK);
    tamga_offline_fs_unlock(lock);
    tamga_response_free(response);
    tamga_client_free(client);
    tamga_installation_identity_free(identity);
}

TT_TEST(the_directory_form_keeps_its_record) {
    TamgaInstallationIdentity *first = NULL;
    TamgaInstallationIdentity *second = NULL;

    TT_ASSERT_EQ_INT(tamga_installation_identity_open_dir("tamga-identity-test", &first), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_installation_identity_open_dir("tamga-identity-test", &second),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_installation_identity_id(second), tamga_installation_identity_id(first));
    tamga_installation_identity_free(first);
    tamga_installation_identity_free(second);
}

TT_TEST(activation_claims_the_installation_scheme) {
    MockTransport mock;
    OtMem mem = {0};
    TamgaInstallationIdentity *identity = open_mem(&mem);
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    mock_reply(&mock, 201, "{\"data\":{\"type\":\"machines\",\"id\":\"" MACHINE_ID "\"}}");
    mock_reply(&mock, 200, "{\"data\":{\"type\":\"licenses\"},\"meta\":{\"valid\":true}}");
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(identity);
    TT_ASSERT_EQ_INT(tamga_client_activate_machine_installation(client, LICENSE_ID, identity, NULL,
                                                                NULL, false, &response),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(strstr(mock.calls[0].body,
                              "\"fingerprint\":{\"scheme\":\"tamga-install-v1\","
                              "\"source\":\"installation-id\"}"));
    TT_ASSERT_NOT_NULL(
        strstr(mock.calls[0].body, tamga_installation_identity_fingerprint(identity)));
    tamga_response_free(response);
    tamga_client_free(client);
    tamga_installation_identity_free(identity);
    ot_mem_free(&mem);
}

TT_TEST(the_heartbeat_sends_and_stores_the_sequence) {
    MockTransport mock;
    OtMem mem = {0};
    TamgaInstallationIdentity *identity = open_mem(&mem);
    TamgaInstallationIdentity *reopened;
    TamgaClient *client;
    TamgaResponse *response = NULL;
    char first_boot[80];
    char boot[80];

    mock_reset(&mock);
    mock_reply(&mock, 200, BEAT("s1", "ENROLLED"));
    mock_reply(&mock, 200, BEAT("s2", "OK"));
    mock_reply(&mock, 200, BEAT("s3", "OK"));
    mock_reply(&mock, 200, BEAT("o1", "ENROLLED"));
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(identity);

    TT_ASSERT_EQ_INT(tamga_client_ping_heartbeat_sequence(client, MACHINE_ID, identity, &response),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_response_heartbeat_sequence_status(response), "ENROLLED");
    tamga_response_free(response);
    TT_ASSERT_NOT_NULL(strstr(mock.calls[0].body, "\"sequence\":null"));
    TT_ASSERT(boot_of(mock.calls[0].body, first_boot, sizeof(first_boot)));
    TT_ASSERT_EQ_SIZE(strlen(first_boot), 32u);
    TT_ASSERT_EQ_INT(mem.stores, 2);

    TT_ASSERT_EQ_INT(tamga_client_ping_heartbeat_sequence(client, MACHINE_ID, identity, &response),
                     TAMGA_OK);
    tamga_response_free(response);
    TT_ASSERT_NOT_NULL(strstr(mock.calls[1].body, "\"sequence\":\"s1\""));
    TT_ASSERT(boot_of(mock.calls[1].body, boot, sizeof(boot)));
    TT_ASSERT_EQ_STR(boot, first_boot);

    /* A second handle in the same process: stored sequence, same boot. */
    reopened = open_mem(&mem);
    TT_ASSERT_EQ_INT(tamga_client_ping_heartbeat_sequence(client, MACHINE_ID, reopened, &response),
                     TAMGA_OK);
    tamga_response_free(response);
    TT_ASSERT_NOT_NULL(strstr(mock.calls[2].body, "\"sequence\":\"s2\""));
    TT_ASSERT(boot_of(mock.calls[2].body, boot, sizeof(boot)));
    TT_ASSERT_EQ_STR(boot, first_boot);

    /* Another machine must not be sent this one's sequence. */
    TT_ASSERT_EQ_INT(
        tamga_client_ping_heartbeat_sequence(client, OTHER_MACHINE, identity, &response), TAMGA_OK);
    tamga_response_free(response);
    TT_ASSERT_NOT_NULL(strstr(mock.calls[3].body, "\"sequence\":null"));

    tamga_client_free(client);
    tamga_installation_identity_free(identity);
    tamga_installation_identity_free(reopened);
    ot_mem_free(&mem);
}

TT_TEST(a_sequence_that_cannot_be_stored_is_reported) {
    MockTransport mock;
    OtMem mem = {0};
    TamgaInstallationIdentity *identity = open_mem(&mem);
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    mock_reply(&mock, 200, BEAT("s1", "ENROLLED"));
    client = make_client(&mock);
    TT_ASSERT_NOT_NULL(identity);
    mem.fail_store = true;
    TT_ASSERT_EQ_INT(tamga_client_ping_heartbeat_sequence(client, MACHINE_ID, identity, &response),
                     TAMGA_ERR_STATE_BACKEND);
    TT_ASSERT_NOT_NULL(response);
    tamga_response_free(response);
    tamga_client_free(client);
    tamga_installation_identity_free(identity);
    ot_mem_free(&mem);
}

TT_TEST(without_an_identity_the_heartbeat_has_no_body) {
    MockTransport mock;
    TamgaClient *client;
    TamgaResponse *response = NULL;

    mock_reset(&mock);
    client = make_client(&mock);
    TT_ASSERT_EQ_INT(tamga_client_ping_heartbeat_sequence(client, MACHINE_ID, NULL, &response),
                     TAMGA_OK);
    TT_ASSERT_EQ_STR(mock.calls[0].body, "");
    TT_ASSERT_NULL(mock_last_header(&mock, "Content-Type"));
    TT_ASSERT_NULL(tamga_response_heartbeat_sequence_status(response));
    tamga_response_free(response);
    tamga_client_free(client);
}

int main(void) {
    TT_RUN(the_environment_header_is_sent_only_when_set);
    TT_RUN(the_fingerprint_matches_the_shared_vector);
    TT_RUN(the_identity_is_created_once_and_reloaded);
    TT_RUN(a_damaged_or_failing_store_never_mints_a_new_identity);
    TT_RUN(an_identity_lost_to_a_concurrent_create_is_adopted);
    TT_RUN(a_directory_identity_is_locked_across_the_heartbeat);
    TT_RUN(the_directory_form_keeps_its_record);
    TT_RUN(activation_claims_the_installation_scheme);
    TT_RUN(the_heartbeat_sends_and_stores_the_sequence);
    TT_RUN(a_sequence_that_cannot_be_stored_is_reported);
    TT_RUN(without_an_identity_the_heartbeat_has_no_body);
    return TT_SUMMARY();
}
