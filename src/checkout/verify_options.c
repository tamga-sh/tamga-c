#include "checkout/verify_options.h"

#include <string.h>

#include "tamga_error.h"
#include "util/rfc3339.h"

void tamga_verify_options_defaults(TamgaVerifyOptions *out, int64_t now_unix) {
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->now_unix = now_unix;
}

TamgaErrorCode tamga_verify_options_resolve(const TamgaVerifyOptions *in, TamgaVerifyOptions *out) {
    size_t known;
    int64_t now = 0;

    if (out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    tamga_verify_options_defaults(out, 0);
    if (in != NULL) {
        if (in->struct_size < sizeof(size_t)) {
            return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                                   "options->struct_size is not set; call "
                                   "tamga_verify_options_init() first");
        }
        known = (in->struct_size < sizeof(*out)) ? in->struct_size : sizeof(*out);
        memcpy(out, in, known);
        out->struct_size = sizeof(*out);
    }
    if ((out->expected_policy_id_count > 0u && out->expected_policy_ids == NULL) ||
        (out->required_entitlement_count > 0u && out->required_entitlements == NULL)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "a policy or entitlement list has a count but no array");
    }
    if (out->now_unix == 0) {
        if (!tamga_time_now_unix(&now)) {
            /* The clock decides every expiry check; a substituted value
             * decides them silently. */
            return tamga_error_set(TAMGA_ERR_UNKNOWN,
                                   "the system clock could not be read, so the file's times "
                                   "could not be checked");
        }
        out->now_unix = now;
    }
    return TAMGA_OK;
}

TamgaErrorCode tamga_check_file_times(const TamgaFileClaims *claims,
                                      const TamgaVerifyOptions *options, const char *what) {
    /* `iat + 0 > now + skew` without overflow on an extreme claim. */
    if (claims->issued_at > 0 &&
        (claims->issued_at - TAMGA_CLOCK_SKEW_TOLERANCE_SECONDS) > options->now_unix) {
        return tamga_error_set(TAMGA_ERR_FILE_NOT_YET_VALID,
                               "the %s was issued in the future: the clock was rolled back, or "
                               "the file is not valid yet",
                               what);
    }
    if (tamga_claims_are_expired(claims, options->now_unix)) {
        return tamga_error_set(TAMGA_ERR_EXPIRED,
                               "the %s is authentic but expired; check out a fresh one", what);
    }
    if (options->require_expiry && !claims->has_expiry) {
        return tamga_error_set(TAMGA_ERR_EXPIRY_REQUIRED,
                               "the %s has no signed expiry, and one is required", what);
    }
    return TAMGA_OK;
}

bool tamga_string_in_set(const char *value, const char *const *set, size_t count) {
    size_t i;

    if (value == NULL) {
        return false;
    }
    for (i = 0u; i < count; i++) {
        if (set[i] != NULL && strcmp(set[i], value) == 0) {
            return true;
        }
    }
    return false;
}

const TamgaJson *tamga_payload_attributes(const TamgaJson *payload) {
    const TamgaJson *attributes =
        tamga_json_object_get(tamga_json_object_get(payload, "data"), "attributes");

    return (tamga_json_type(attributes) == TAMGA_JSON_OBJECT) ? attributes : NULL;
}

const char *tamga_payload_attribute_string(const TamgaJson *payload, const char *name) {
    return tamga_json_as_string(tamga_json_object_get(tamga_payload_attributes(payload), name),
                                NULL);
}

const char *tamga_payload_data_id(const TamgaJson *payload) {
    return tamga_json_as_string(tamga_json_object_get(tamga_json_object_get(payload, "data"), "id"),
                                NULL);
}
