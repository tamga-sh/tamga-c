#include <string.h>

#include "tamga_error.h"
#include "tamga_mem.h"
#include "testing/json_build.h"
#include "testing/testing_internal.h"
#include "util/rfc3339.h"

static const char TAMGA_TESTING_CREATED[] = "2025-01-01T00:00:00Z";
static const char TAMGA_TESTING_UPDATED[] = "2025-06-01T00:00:00Z";

static int64_t tamga_testing_now(void) {
    int64_t now = 0;

    return tamga_time_now_unix(&now) ? now : 0;
}

TamgaErrorCode tamga_testing_oom(const char *what) {
    return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate memory to build the %s",
                           what);
}

/* `meta` as the server signs it: iat, then exp when the file expires,
 * a jti, and the kid when a key names one. */
static bool tamga_testing_build_meta(TamgaJson *root, const TamgaTestingKey *key, int64_t issued_at,
                                     int64_t ttl, const char *jti) {
    TamgaJson *meta = NULL;
    char kid[TAMGA_TESTING_KEY_ID_SIZE];

    if (!tj_object(root, "meta", &meta) || !tj_int(meta, "iat", issued_at)) {
        return false;
    }
    if (ttl > 0 && !tj_int(meta, "exp", issued_at + ttl)) {
        return false;
    }
    if (!tj_str(meta, "jti", jti)) {
        return false;
    }
    if (key == NULL) {
        return true;
    }
    return tamga_testing_key_id(key, kid) == TAMGA_OK && tj_str(meta, "kid", kid);
}

/* Applies the overrides to `*root` and writes it out as an owned string. Takes
 * ownership of `*root`. File payloads are written canonically (sorted keys, as
 * the server's serde_json does); a proof keeps its field order. */
static TamgaErrorCode tamga_testing_finish(TamgaJson *root, const char *overrides, bool canonical,
                                           const char *what, char **out_json) {
    TamgaErrorCode status = tamga_testing_apply_overrides(&root, overrides);

    if (status != TAMGA_OK) {
        return status;
    }
    *out_json = canonical ? tamga_json_write_canonical(root, NULL) : tamga_json_write(root, NULL);
    tamga_json_free(root);
    return (*out_json != NULL) ? TAMGA_OK : tamga_testing_oom(what);
}

static TamgaErrorCode tamga_testing_null_argument(void) {
    return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
}

/* --- licence ----------------------------------------------------------------- */

void tamga_testing_license_spec_init(TamgaTestingLicenseSpec *spec) {
    if (spec == NULL) {
        return;
    }
    memset(spec, 0, sizeof(*spec));
    spec->license_id = TAMGA_TESTING_DEFAULT_LICENSE_ID;
    spec->product_id = TAMGA_TESTING_DEFAULT_PRODUCT_ID;
    spec->policy_id = TAMGA_TESTING_DEFAULT_POLICY_ID;
    spec->license_key = TAMGA_TESTING_DEFAULT_LICENSE_KEY;
    spec->name = "tamga-testing licence";
    spec->expiry = TAMGA_TESTING_DEFAULT_LICENSE_EXPIRY;
    spec->issued_at = tamga_testing_now();
    spec->file_ttl_seconds = TAMGA_TESTING_DEFAULT_FILE_TTL_SECONDS;
}

static bool tamga_testing_license_attributes(TamgaJson *attributes,
                                             const TamgaTestingLicenseSpec *spec) {
    TamgaJson *entitlements = NULL;
    TamgaJson *metadata = NULL;
    size_t i;

    if (!tj_str(attributes, "policy_id", spec->policy_id) ||
        !tj_str(attributes, "product_id", spec->product_id) || !tj_null(attributes, "owner_id") ||
        !tj_null(attributes, "group_id") || !tj_null(attributes, "environment_id") ||
        !tj_str(attributes, "name", spec->name) || !tj_str(attributes, "key", spec->license_key) ||
        !tj_str(attributes, "status", spec->suspended ? "SUSPENDED" : "ACTIVE") ||
        !tj_str(attributes, "expiry", spec->expiry) ||
        !tj_bool(attributes, "suspended", spec->suspended) ||
        !tj_bool(attributes, "protected", false) || !tj_null(attributes, "scheme") ||
        !tj_bool(attributes, "encrypted", false) || !tj_bool(attributes, "strict", false) ||
        !tj_bool(attributes, "floating", false) || !tj_int(attributes, "max_machines", 5) ||
        !tj_null(attributes, "max_cores") || !tj_null(attributes, "max_memory") ||
        !tj_null(attributes, "max_disk") || !tj_null(attributes, "max_processes") ||
        !tj_array(attributes, "entitlements", &entitlements) ||
        !tj_object(attributes, "metadata", &metadata) ||
        !tj_str(attributes, "created", TAMGA_TESTING_CREATED) ||
        !tj_str(attributes, "updated", TAMGA_TESTING_UPDATED)) {
        return false;
    }
    for (i = 0u; i < spec->entitlement_count; i++) {
        if (spec->entitlements[i] == NULL ||
            !tamga_json_array_append(
                entitlements,
                tamga_json_new_string(spec->entitlements[i], strlen(spec->entitlements[i])))) {
            return false;
        }
    }
    return true;
}

TamgaErrorCode tamga_testing_license_payload(const TamgaTestingKey *key,
                                             const TamgaTestingLicenseSpec *spec,
                                             char **out_payload_json) {
    TamgaJson *root;
    TamgaJson *data = NULL;
    TamgaJson *attributes = NULL;

    if (spec == NULL || out_payload_json == NULL) {
        return tamga_testing_null_argument();
    }
    *out_payload_json = NULL;
    root = tamga_json_new_object();
    if (root == NULL || !tj_object(root, "data", &data) || !tj_str(data, "type", "licenses") ||
        !tj_str(data, "id", spec->license_id) || !tj_object(data, "attributes", &attributes) ||
        !tamga_testing_license_attributes(attributes, spec) ||
        !tamga_testing_build_meta(root, key, spec->issued_at, spec->file_ttl_seconds,
                                  "tamga-testing-license-jti")) {
        tamga_json_free(root);
        return tamga_testing_oom("licence payload");
    }
    return tamga_testing_finish(root, spec->overrides_json, true, "licence payload",
                                out_payload_json);
}

/* --- machine ----------------------------------------------------------------- */

void tamga_testing_machine_spec_init(TamgaTestingMachineSpec *spec) {
    if (spec == NULL) {
        return;
    }
    memset(spec, 0, sizeof(*spec));
    spec->machine_id = TAMGA_TESTING_DEFAULT_MACHINE_ID;
    spec->license_id = TAMGA_TESTING_DEFAULT_LICENSE_ID;
    spec->policy_id = TAMGA_TESTING_DEFAULT_POLICY_ID;
    spec->fingerprint = TAMGA_TESTING_DEFAULT_FINGERPRINT;
    spec->hostname = "tamga-testing-host";
    spec->platform = "linux";
    spec->name = "tamga-testing machine";
    spec->issued_at = tamga_testing_now();
    spec->file_ttl_seconds = TAMGA_TESTING_DEFAULT_FILE_TTL_SECONDS;
}

static bool tamga_testing_machine_attributes(TamgaJson *attributes,
                                             const TamgaTestingMachineSpec *spec) {
    TamgaJson *metadata = NULL;

    return tj_str(attributes, "license_id", spec->license_id) &&
           tj_str(attributes, "policy_id", spec->policy_id) && tj_null(attributes, "owner_id") &&
           tj_null(attributes, "group_id") && tj_null(attributes, "environment_id") &&
           tj_str(attributes, "fingerprint", spec->fingerprint) && tj_int(attributes, "cores", 8) &&
           tj_int(attributes, "memory", 17179869184) && tj_null(attributes, "disk") &&
           tj_null(attributes, "ip") && tj_str(attributes, "hostname", spec->hostname) &&
           tj_str(attributes, "platform", spec->platform) &&
           tj_str(attributes, "name", spec->name) &&
           tj_str(attributes, "heartbeat_status", "NOT_STARTED") &&
           tj_object(attributes, "metadata", &metadata) &&
           tj_str(attributes, "created", TAMGA_TESTING_CREATED) &&
           tj_str(attributes, "updated", TAMGA_TESTING_UPDATED);
}

TamgaErrorCode tamga_testing_machine_payload(const TamgaTestingKey *key,
                                             const TamgaTestingMachineSpec *spec,
                                             char **out_payload_json) {
    TamgaJson *root;
    TamgaJson *data = NULL;
    TamgaJson *attributes = NULL;

    if (spec == NULL || out_payload_json == NULL) {
        return tamga_testing_null_argument();
    }
    *out_payload_json = NULL;
    root = tamga_json_new_object();
    if (root == NULL || !tj_object(root, "data", &data) || !tj_str(data, "type", "machines") ||
        !tj_str(data, "id", spec->machine_id) || !tj_object(data, "attributes", &attributes) ||
        !tamga_testing_machine_attributes(attributes, spec) ||
        !tamga_testing_build_meta(root, key, spec->issued_at, spec->file_ttl_seconds,
                                  "tamga-testing-machine-jti")) {
        tamga_json_free(root);
        return tamga_testing_oom("machine payload");
    }
    return tamga_testing_finish(root, spec->overrides_json, true, "machine payload",
                                out_payload_json);
}

/* --- offline bundle ------------------------------------------------------------ */

#define TAMGA_TESTING_DEFAULT_BUNDLE_ID "01936f3e-0000-7000-8000-00000000f001"

void tamga_testing_bundle_spec_init(TamgaTestingBundleSpec *spec) {
    if (spec == NULL) {
        return;
    }
    memset(spec, 0, sizeof(*spec));
    spec->kind = "activate";
    spec->jti = TAMGA_TESTING_DEFAULT_BUNDLE_ID;
    spec->account_id = TAMGA_TESTING_DEFAULT_ACCOUNT_ID;
    spec->product_id = TAMGA_TESTING_DEFAULT_PRODUCT_ID;
    spec->license_id = TAMGA_TESTING_DEFAULT_LICENSE_ID;
    spec->machine_id = TAMGA_TESTING_DEFAULT_MACHINE_ID;
    spec->fingerprint = TAMGA_TESTING_DEFAULT_FINGERPRINT;
    spec->issued_at = tamga_testing_now();
}

static bool tamga_testing_bundle_attributes(TamgaJson *attributes,
                                            const TamgaTestingBundleSpec *spec) {
    return tj_str(attributes, "kind", spec->kind) &&
           tj_str(attributes, "account_id", spec->account_id) &&
           tj_str(attributes, "product_id", spec->product_id) &&
           tj_str(attributes, "license_id", spec->license_id) &&
           tj_str(attributes, "machine_id", spec->machine_id) &&
           tj_str(attributes, "fingerprint", spec->fingerprint) &&
           tj_str(attributes, "request_nonce", spec->request_nonce) &&
           tj_str(attributes, "request_digest", spec->request_digest) &&
           tj_str(attributes, "license_file", spec->license_file) &&
           tj_str(attributes, "machine_file", spec->machine_file);
}

TamgaErrorCode tamga_testing_bundle_payload(const TamgaTestingKey *key,
                                            const TamgaTestingBundleSpec *spec,
                                            char **out_payload_json) {
    TamgaJson *root;
    TamgaJson *data = NULL;
    TamgaJson *attributes = NULL;
    int64_t ttl;

    if (spec == NULL || out_payload_json == NULL || spec->kind == NULL || spec->jti == NULL ||
        spec->request_nonce == NULL || spec->request_digest == NULL || spec->license_file == NULL ||
        spec->machine_file == NULL) {
        return tamga_testing_null_argument();
    }
    *out_payload_json = NULL;
    ttl = (spec->expires_at > spec->issued_at) ? spec->expires_at - spec->issued_at : 0;
    root = tamga_json_new_object();
    if (root == NULL || !tj_object(root, "data", &data) ||
        !tj_str(data, "type", "offline-bundles") || !tj_str(data, "id", spec->jti) ||
        !tj_object(data, "attributes", &attributes) ||
        !tamga_testing_bundle_attributes(attributes, spec) ||
        !tamga_testing_build_meta(root, key, spec->issued_at, ttl, spec->jti)) {
        tamga_json_free(root);
        return tamga_testing_oom("bundle payload");
    }
    return tamga_testing_finish(root, spec->overrides_json, true, "bundle payload",
                                out_payload_json);
}

/* --- offline proof ------------------------------------------------------------ */

void tamga_testing_proof_spec_init(TamgaTestingProofSpec *spec) {
    if (spec == NULL) {
        return;
    }
    memset(spec, 0, sizeof(*spec));
    spec->account_id = TAMGA_TESTING_DEFAULT_ACCOUNT_ID;
    spec->license_id = TAMGA_TESTING_DEFAULT_LICENSE_ID;
    spec->policy_id = TAMGA_TESTING_DEFAULT_POLICY_ID;
    spec->product_id = TAMGA_TESTING_DEFAULT_PRODUCT_ID;
    spec->machine_id = TAMGA_TESTING_DEFAULT_MACHINE_ID;
    spec->fingerprint = TAMGA_TESTING_DEFAULT_FINGERPRINT;
    spec->issued_at = tamga_testing_now();
}

/* The caller's dataset as a tree, `{}` when it gave none; a non-object is an
 * error. */
static TamgaErrorCode tamga_testing_dataset(const char *dataset_json, TamgaJson **out) {
    const char *parse_error = NULL;

    *out = NULL;
    if (dataset_json == NULL) {
        *out = tamga_json_new_object();
        return (*out != NULL) ? TAMGA_OK : tamga_testing_oom("proof dataset");
    }
    *out = tamga_json_parse_unique(dataset_json, strlen(dataset_json), &parse_error);
    if (*out == NULL) {
        if (tamga_json_error_is_out_of_memory(parse_error)) {
            return tamga_testing_oom("proof dataset");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "dataset_json is not valid JSON: %s",
                               (parse_error != NULL) ? parse_error : "unknown");
    }
    if (tamga_json_type(*out) != TAMGA_JSON_OBJECT) {
        tamga_json_free(*out);
        *out = NULL;
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "dataset_json must be a JSON object");
    }
    return TAMGA_OK;
}

static bool tamga_testing_proof_members(TamgaJson *root, const TamgaTestingKey *key,
                                        const TamgaTestingProofSpec *spec) {
    TamgaJson *account = NULL;
    TamgaJson *license = NULL;
    TamgaJson *machine = NULL;
    char kid[TAMGA_TESTING_KEY_ID_SIZE];

    /* The server's field order: v, iat, kid, account, license, machine, dataset. */
    if (!tj_int(root, "v", 3) || !tj_int(root, "iat", spec->issued_at)) {
        return false;
    }
    if (key != NULL && (tamga_testing_key_id(key, kid) != TAMGA_OK || !tj_str(root, "kid", kid))) {
        return false;
    }
    return tj_object(root, "account", &account) && tj_str(account, "id", spec->account_id) &&
           tj_object(root, "license", &license) && tj_str(license, "id", spec->license_id) &&
           tj_str(license, "policy_id", spec->policy_id) &&
           tj_str(license, "product_id", spec->product_id) &&
           tj_str(license, "status", spec->suspended ? "SUSPENDED" : "ACTIVE") &&
           tj_str(license, "expiry", spec->license_expiry) &&
           tj_bool(license, "suspended", spec->suspended) && tj_object(root, "machine", &machine) &&
           tj_str(machine, "id", spec->machine_id) &&
           tj_str(machine, "fingerprint", spec->fingerprint);
}

TamgaErrorCode tamga_testing_proof_payload(const TamgaTestingKey *key,
                                           const TamgaTestingProofSpec *spec,
                                           char **out_payload_json) {
    TamgaJson *root;
    TamgaJson *dataset = NULL;
    TamgaErrorCode status;

    if (spec == NULL || out_payload_json == NULL) {
        return tamga_testing_null_argument();
    }
    *out_payload_json = NULL;
    status = tamga_testing_dataset(spec->dataset_json, &dataset);
    if (status != TAMGA_OK) {
        return status;
    }
    root = tamga_json_new_object();
    if (root == NULL || !tamga_testing_proof_members(root, key, spec)) {
        tamga_json_free(dataset);
        tamga_json_free(root);
        return tamga_testing_oom("proof payload");
    }
    /* Hands `dataset` over whether or not it succeeds. */
    if (!tj_set(root, "dataset", dataset)) {
        tamga_json_free(root);
        return tamga_testing_oom("proof payload");
    }
    return tamga_testing_finish(root, spec->overrides_json, false, "proof payload",
                                out_payload_json);
}
