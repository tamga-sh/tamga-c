#include <string.h>

#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/hw_internal.h"
#include "util/json.h"

#define TAMGA_HW_METADATA_KEY "fingerprint"

static TamgaJson *tamga_hw_json_string(const char *text) {
    return tamga_json_new_string(text, strlen(text));
}

/* Builds {"scheme": ..., ["source": ..., "strength": ...]}. */
static TamgaJson *tamga_hw_fingerprint_object(const tamga_hw_fingerprint *fingerprint) {
    TamgaJson *object = tamga_json_new_object();
    const char *source;
    const char *strength;

    if (object == NULL) {
        return NULL;
    }
    if (fingerprint == NULL) {
        if (!tamga_json_object_set(object, "scheme", tamga_hw_json_string("custom"))) {
            tamga_json_free(object);
            return NULL;
        }
        return object;
    }
    /* Both labels were checked by the caller before any allocation. */
    source = tamga_hw_source_label(fingerprint->source);
    strength = tamga_hw_strength_label(fingerprint->strength);
    if (!tamga_json_object_set(object, "scheme", tamga_hw_json_string("tamga-hw-v1")) ||
        !tamga_json_object_set(object, "source", tamga_hw_json_string(source)) ||
        !tamga_json_object_set(object, "strength", tamga_hw_json_string(strength))) {
        tamga_json_free(object);
        return NULL;
    }
    return object;
}

/*
 * Parses the caller's options into an object this function may edit. NULL means
 * no options; anything else is parsed exactly as tamga_client_create_machine()
 * parses it, so an empty or blank string is the same INVALID_JSON it always was.
 */
static TamgaErrorCode tamga_hw_parse_options(const char *options_json, TamgaJson **out_root) {
    TamgaJson *root;
    const char *parse_error = NULL;

    if (options_json == NULL) {
        root = tamga_json_new_object();
        if (root == NULL) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the options");
        }
        *out_root = root;
        return TAMGA_OK;
    }
    root = tamga_json_parse(options_json, strlen(options_json), &parse_error);
    if (root == NULL) {
        if (tamga_json_error_is_out_of_memory(parse_error)) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse options_json");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "options_json is not valid JSON: %s",
                               (parse_error != NULL) ? parse_error : "unknown");
    }
    if (tamga_json_type(root) != TAMGA_JSON_OBJECT) {
        tamga_json_free(root);
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "options_json must be a JSON object");
    }
    *out_root = root;
    return TAMGA_OK;
}

TamgaErrorCode tamga_stamp_fingerprint_claim(const char *options_json, TamgaJson *claim,
                                             char **out_options_json) {
    TamgaJson *root = NULL;
    const TamgaJson *existing;
    TamgaJson *metadata;
    char *text;
    TamgaErrorCode status;

    status = tamga_hw_parse_options(options_json, &root);
    if (status != TAMGA_OK) {
        tamga_json_free(claim);
        return status;
    }

    /* `metadata` is rebuilt as a copy with the claim added and then set over
     * the original, which keeps its position among the caller's keys. */
    existing = tamga_json_object_get(root, "metadata");
    if (existing != NULL && !tamga_json_is_null(existing) &&
        tamga_json_type(existing) != TAMGA_JSON_OBJECT) {
        tamga_json_free(root);
        tamga_json_free(claim);
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "options_json: metadata must be an object");
    }
    if (existing != NULL && tamga_json_object_get(existing, TAMGA_HW_METADATA_KEY) != NULL) {
        tamga_json_free(root);
        tamga_json_free(claim);
        return tamga_error_set(TAMGA_ERR_HW_RESERVED_METADATA_KEY,
                               "metadata.fingerprint is reserved for the SDK; remove it from the "
                               "options");
    }
    metadata = (existing == NULL || tamga_json_is_null(existing)) ? tamga_json_new_object()
                                                                  : tamga_json_clone(existing);
    if (metadata == NULL) {
        tamga_json_free(root);
        tamga_json_free(claim);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the options");
    }
    if (!tamga_json_object_set(metadata, TAMGA_HW_METADATA_KEY, claim)) {
        tamga_json_free(metadata);
        tamga_json_free(root);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the options");
    }
    if (!tamga_json_object_set(root, "metadata", metadata)) {
        tamga_json_free(root);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the options");
    }

    text = tamga_json_write(root, NULL);
    tamga_json_free(root);
    if (text == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the options");
    }
    *out_options_json = text;
    return TAMGA_OK;
}

TamgaErrorCode tamga_hw_activation_options(const char *options_json,
                                           const tamga_hw_fingerprint *fingerprint,
                                           char **out_options_json) {
    TamgaJson *claim;

    tamga_error_clear();
    if (out_options_json == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_options_json is required");
    }
    if (fingerprint != NULL && fingerprint->struct_size < TAMGA_HW_FINGERPRINT_MIN_SIZE) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "the fingerprint's struct_size is not set; it must come from "
                               "tamga_hw_fingerprint_detect()");
    }
    if (fingerprint != NULL && !tamga_hw_fingerprint_is_bound(fingerprint)) {
        return tamga_error_set(TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT,
                               "the fingerprint was not produced by tamga_hw_fingerprint_detect(), "
                               "or was changed after it was");
    }
    if (fingerprint != NULL && (tamga_hw_source_label(fingerprint->source) == NULL ||
                                tamga_hw_strength_label(fingerprint->strength) == NULL)) {
        return tamga_error_set(TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT,
                               "the fingerprint carries an unknown source or strength");
    }
    claim = tamga_hw_fingerprint_object(fingerprint);
    if (claim == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the options");
    }
    return tamga_stamp_fingerprint_claim(options_json, claim, out_options_json);
}
