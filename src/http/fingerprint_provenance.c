/*
 * fingerprint_provenance.c -- reading how the server rated a fingerprint, out
 * of a machine or a policy response.
 *
 * Kept apart from client.c (which already holds every other response
 * accessor) because nothing here talks to the server: it only reads four
 * machine attributes and one policy attribute that tamga-api 0.5.2 added, and
 * it does so through the same typed-resource lookup the entitlement accessors
 * use. The attributes are decoded by src/models/fingerprint_strength.c, which
 * the machine-file accessors share.
 */
#include <string.h>

#include "http/client.h"
#include "models/fingerprint_strength.h"
#include "tamga_error.h"

static const TamgaJson *tamga_machine_attributes_at(const TamgaResponse *response,
                                                    uintptr_t index) {
    return tamga_json_object_get(tamga_response_typed_resource(response, index, "machines"),
                                 "attributes");
}

uintptr_t tamga_response_machine_count(const TamgaResponse *response) {
    const TamgaJson *data;

    tamga_error_clear();
    if (response == NULL || response->json == NULL) {
        return 0u;
    }
    data = tamga_json_object_get(response->json, "data");
    if (data == NULL) {
        return 0u;
    }
    /* The array's length, not the number of rows that turn out to be
     * readable: filtering here would shift every index off the row it names. */
    if (tamga_json_type(data) == TAMGA_JSON_ARRAY) {
        return (uintptr_t)tamga_json_array_len(data);
    }
    return (tamga_response_typed_resource(response, 0u, "machines") != NULL) ? 1u : 0u;
}

const char *tamga_response_machine_fingerprint_scheme_at(const TamgaResponse *response,
                                                         uintptr_t index) {
    tamga_error_clear();
    return tamga_machine_attr_fingerprint_scheme(tamga_machine_attributes_at(response, index));
}

const char *tamga_response_machine_fingerprint_source_at(const TamgaResponse *response,
                                                         uintptr_t index) {
    tamga_error_clear();
    return tamga_machine_attr_fingerprint_source(tamga_machine_attributes_at(response, index));
}

const char *tamga_response_machine_fingerprint_strength_at(const TamgaResponse *response,
                                                           uintptr_t index) {
    const TamgaJson *attributes;

    tamga_error_clear();
    attributes = tamga_machine_attributes_at(response, index);
    if (attributes == NULL) {
        /* Not "UNREPORTED": that is the answer for a machine whose response
         * lacks the attribute, and an index or response that names no machine
         * must not read as one. */
        return NULL;
    }
    return tamga_machine_attr_fingerprint_strength(attributes);
}

TamgaFingerprintStrength
tamga_response_machine_fingerprint_strength_enum_at(const TamgaResponse *response,
                                                    uintptr_t index) {
    return tamga_fingerprint_strength_parse(
        tamga_response_machine_fingerprint_strength_at(response, index));
}

bool tamga_response_machine_fingerprint_below_minimum_at(const TamgaResponse *response,
                                                         uintptr_t index) {
    tamga_error_clear();
    return tamga_machine_attr_fingerprint_below_minimum(
        tamga_machine_attributes_at(response, index));
}

/* A policy response is one `data` object of type `policies`. */
static const TamgaJson *tamga_policy_minimum(const TamgaResponse *response) {
    const TamgaJson *minimum = tamga_json_object_get(
        tamga_json_object_get(tamga_response_typed_resource(response, 0u, "policies"),
                              "attributes"),
        "fingerprint_min_strength");

    return (minimum == NULL || tamga_json_is_null(minimum)) ? NULL : minimum;
}

const char *tamga_response_policy_fingerprint_min_strength(const TamgaResponse *response) {
    tamga_error_clear();
    return tamga_json_as_string(tamga_policy_minimum(response), NULL);
}

bool tamga_response_policy_fingerprint_min_strength_enum(const TamgaResponse *response,
                                                         TamgaFingerprintStrength *out_strength) {
    const TamgaJson *minimum;

    tamga_error_clear();
    if (out_strength == NULL) {
        return false;
    }
    minimum = tamga_policy_minimum(response);
    if (minimum == NULL) {
        return false;
    }
    /* A minimum that is present but not a string is a minimum this SDK cannot
     * name, so it reads as UNKNOWN rather than as "no minimum". */
    *out_strength = tamga_fingerprint_strength_parse(tamga_json_as_string(minimum, NULL));
    return true;
}
