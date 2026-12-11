/*
 * json_build.h -- terse helpers for assembling the payload trees. Each takes
 * ownership of what it is given, as tamga_json_object_set() does, and reports
 * only success or an allocation failure, so a builder chains them with && and
 * checks once.
 */
#ifndef TAMGA_TESTING_JSON_BUILD_H
#define TAMGA_TESTING_JSON_BUILD_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "tamga_compat.h"
#include "util/json.h"

/* A member holding `item`; false when `item` is NULL (its allocation failed). */
TAMGA_NODISCARD static inline bool tj_set(TamgaJson *object, const char *key, TamgaJson *item) {
    return item != NULL && tamga_json_object_set(object, key, item);
}

/* A string member, or JSON null when `value` is NULL. */
TAMGA_NODISCARD static inline bool tj_str(TamgaJson *object, const char *key, const char *value) {
    return tj_set(object, key,
                  (value != NULL) ? tamga_json_new_string(value, strlen(value))
                                  : tamga_json_new_null());
}

TAMGA_NODISCARD static inline bool tj_int(TamgaJson *object, const char *key, int64_t value) {
    return tj_set(object, key, tamga_json_new_int(value));
}

TAMGA_NODISCARD static inline bool tj_bool(TamgaJson *object, const char *key, bool value) {
    return tj_set(object, key, tamga_json_new_bool(value));
}

TAMGA_NODISCARD static inline bool tj_null(TamgaJson *object, const char *key) {
    return tj_set(object, key, tamga_json_new_null());
}

/* An empty object member, handed back through `*out` for the caller to fill.
 * Attached to its parent first, so a failure while filling it leaks nothing:
 * the parent's single free releases it. */
TAMGA_NODISCARD static inline bool tj_object(TamgaJson *object, const char *key, TamgaJson **out) {
    TamgaJson *child = tamga_json_new_object();

    if (child == NULL) {
        return false;
    }
    /* The parent owns `child` from here, set or not -- see tamga_json_object_set(). */
    *out = child;
    return tamga_json_object_set(object, key, child);
}

/* As tj_object(), for an empty array. */
TAMGA_NODISCARD static inline bool tj_array(TamgaJson *object, const char *key, TamgaJson **out) {
    TamgaJson *child = tamga_json_new_array();

    if (child == NULL) {
        return false;
    }
    *out = child;
    return tamga_json_object_set(object, key, child);
}

#endif /* TAMGA_TESTING_JSON_BUILD_H */
