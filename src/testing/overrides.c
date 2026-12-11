#include <string.h>

#include "tamga_error.h"
#include "tamga_mem.h"
#include "testing/testing_internal.h"
#include "util/base64.h"
#include "util/json.h"

char *tamga_testing_base64(const unsigned char *bytes, size_t len) {
    char *encoded = tamga_base64_encode_alloc(bytes, len);

    if (encoded == NULL) {
        (void)tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not encode base64");
    }
    return encoded;
}

static TamgaJson *tamga_testing_merge(const TamgaJson *target, const TamgaJson *patch);

/* `value` as it belongs in the merged tree: a patch object is merged into an
 * empty object, so the nulls inside it delete rather than being written. */
static TamgaJson *tamga_testing_merged_member(const TamgaJson *existing, const TamgaJson *patch) {
    if (tamga_json_type(patch) == TAMGA_JSON_OBJECT) {
        return tamga_testing_merge(existing, patch);
    }
    return tamga_json_clone(patch);
}

/* RFC 7396 MergePatch, returning a new tree and leaving both inputs alone. A
 * target that is not an object is treated as empty. */
static TamgaJson *tamga_testing_merge(const TamgaJson *target, const TamgaJson *patch) {
    TamgaJson *result;
    size_t count;
    size_t i;

    if (tamga_json_type(patch) != TAMGA_JSON_OBJECT) {
        return tamga_json_clone(patch);
    }
    result = tamga_json_new_object();
    if (result == NULL) {
        return NULL;
    }
    if (tamga_json_type(target) == TAMGA_JSON_OBJECT) {
        count = tamga_json_object_len(target);
        for (i = 0u; i < count; i++) {
            const char *key = tamga_json_object_key_at(target, i);
            const TamgaJson *current = tamga_json_object_value_at(target, i);
            const TamgaJson *change = tamga_json_object_get(patch, key);
            TamgaJson *item;

            if (change != NULL && tamga_json_is_null(change)) {
                continue;
            }
            item = (change == NULL) ? tamga_json_clone(current)
                                    : tamga_testing_merged_member(current, change);
            if (item == NULL || !tamga_json_object_set(result, key, item)) {
                tamga_json_free(result);
                return NULL;
            }
        }
    }
    count = tamga_json_object_len(patch);
    for (i = 0u; i < count; i++) {
        const char *key = tamga_json_object_key_at(patch, i);
        const TamgaJson *change = tamga_json_object_value_at(patch, i);
        TamgaJson *item;

        if (tamga_json_is_null(change) || (tamga_json_type(target) == TAMGA_JSON_OBJECT &&
                                           tamga_json_object_get(target, key) != NULL)) {
            continue;
        }
        item = tamga_testing_merged_member(NULL, change);
        if (item == NULL || !tamga_json_object_set(result, key, item)) {
            tamga_json_free(result);
            return NULL;
        }
    }
    return result;
}

TamgaErrorCode tamga_testing_apply_overrides(TamgaJson **payload, const char *overrides) {
    const char *parse_error = NULL;
    TamgaJson *patch;
    TamgaJson *merged;

    if (overrides == NULL) {
        return TAMGA_OK;
    }
    patch = tamga_json_parse_unique(overrides, strlen(overrides), &parse_error);
    if (patch == NULL) {
        tamga_json_free(*payload);
        *payload = NULL;
        if (tamga_json_error_is_out_of_memory(parse_error)) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse the overrides");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "overrides_json is not valid JSON: %s",
                               (parse_error != NULL) ? parse_error : "unknown");
    }
    if (tamga_json_type(patch) != TAMGA_JSON_OBJECT) {
        tamga_json_free(patch);
        tamga_json_free(*payload);
        *payload = NULL;
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "overrides_json must be a JSON object");
    }
    merged = tamga_testing_merge(*payload, patch);
    tamga_json_free(patch);
    tamga_json_free(*payload);
    *payload = merged;
    if (merged == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not merge the overrides");
    }
    return TAMGA_OK;
}
