/*
 * The integration group against a real server: activate with an installation
 * identity, two sequenced heartbeats, deactivate. It runs only when
 * TAMGA_TEST_URL, TAMGA_TEST_ACCOUNT and TAMGA_TEST_LICENSE_KEY are all set,
 * and needs a build with a built-in HTTP backend. It activates a new machine
 * on that licence and deletes it again.
 */
#include <stdio.h>
#include <stdlib.h>

#include "tamga_test.h"

#include "offline/offline_mem_backend.h"
#include "util/json.h"

#define SKIPPED 77 /* SKIP_RETURN_CODE in CMakeLists.txt */

static const char *g_url;
static const char *g_account;
static const char *g_key;

static bool data_id(const TamgaResponse *response, char *out, size_t cap) {
    uintptr_t len = 0u;
    const char *text = tamga_response_json(response, &len);
    const char *error = NULL;
    TamgaJson *root = (text == NULL) ? NULL : tamga_json_parse(text, (size_t)len, &error);
    size_t id_len = 0u;
    const char *id = tamga_json_as_string(
        tamga_json_object_get(tamga_json_object_get(root, "data"), "id"), &id_len);
    bool ok = id != NULL && id_len < cap;

    if (ok) {
        memcpy(out, id, id_len + 1u);
    }
    tamga_json_free(root);
    return ok;
}

TT_TEST(activate_beat_twice_deactivate) {
    OtMem mem = {0};
    TamgaOfflineStateBackend backend;
    TamgaInstallationIdentity *identity = NULL;
    TamgaClient *client = NULL;
    TamgaResponse *response = NULL;
    char license_id[64] = "";
    char *machine_id = NULL;
    TamgaErrorCode first;
    TamgaErrorCode second;
    char first_status[32] = "";
    char second_status[32] = "";
    const char *status;

    ot_mem_backend(&mem, &backend);
    TT_ASSERT_EQ_INT(tamga_installation_identity_open(&backend, &identity), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_new(g_account, g_url, &client), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_client_set_auth(client, TAMGA_AUTH_LICENSE, g_key, NULL), TAMGA_OK);

    TT_ASSERT_EQ_INT(tamga_client_validate_by_key(client, g_key, NULL, &response), TAMGA_OK);
    TT_ASSERT(data_id(response, license_id, sizeof(license_id)));
    tamga_response_free(response);
    response = NULL;

    TT_ASSERT_EQ_INT(tamga_client_activate_machine_installation(client, license_id, identity, NULL,
                                                                NULL, false, &response),
                     TAMGA_OK);
    tamga_response_free(response);
    response = NULL;
    TT_ASSERT_EQ_INT(
        tamga_client_find_machine_by_fingerprint(
            client, license_id, tamga_installation_identity_fingerprint(identity), &machine_id),
        TAMGA_OK);
    TT_ASSERT_NOT_NULL(machine_id);

    /* Results are kept and asserted after the machine is gone, so that a
     * failing heartbeat does not leave a seat taken. */
    first = tamga_client_ping_heartbeat_sequence(client, machine_id, identity, &response);
    status = tamga_response_heartbeat_sequence_status(response);
    (void)snprintf(first_status, sizeof(first_status), "%s", (status != NULL) ? status : "");
    tamga_response_free(response);
    response = NULL;
    second = tamga_client_ping_heartbeat_sequence(client, machine_id, identity, &response);
    status = tamga_response_heartbeat_sequence_status(response);
    (void)snprintf(second_status, sizeof(second_status), "%s", (status != NULL) ? status : "");
    tamga_response_free(response);
    response = NULL;

    TT_ASSERT_EQ_INT(tamga_client_delete_machine(client, machine_id, &response), TAMGA_OK);
    tamga_response_free(response);
    tamga_string_free(machine_id);
    tamga_client_free(client);
    tamga_installation_identity_free(identity);
    ot_mem_free(&mem);

    TT_ASSERT_EQ_INT(first, TAMGA_OK);
    TT_ASSERT_EQ_STR(first_status, "ENROLLED");
    TT_ASSERT_EQ_INT(second, TAMGA_OK);
    TT_ASSERT_EQ_STR(second_status, "OK");
}

int main(void) {
    g_url = getenv("TAMGA_TEST_URL");
    g_account = getenv("TAMGA_TEST_ACCOUNT");
    g_key = getenv("TAMGA_TEST_LICENSE_KEY");
    if (g_url == NULL || g_account == NULL || g_key == NULL) {
        (void)printf("skipped: set TAMGA_TEST_URL, TAMGA_TEST_ACCOUNT and "
                     "TAMGA_TEST_LICENSE_KEY to run against a live server\n");
        return SKIPPED;
    }
    TT_RUN(activate_beat_twice_deactivate);
    return TT_SUMMARY();
}
