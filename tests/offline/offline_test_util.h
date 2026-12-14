/*
 * Helpers shared by the offline-activation tests: whole-file fixture reads and
 * small conveniences over the library's JSON tree.
 */
#ifndef TAMGA_OFFLINE_TEST_UTIL_H
#define TAMGA_OFFLINE_TEST_UTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tamga_test.h"
#include "util/json.h"

/* An assertion for helpers that return a value: it records the failure and
 * carries on, where TT_ASSERT returns void. */
#define OT_CHECK(cond)                                                                             \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            TT_FAIL_("expected true: %s", #cond);                                                  \
        }                                                                                          \
    } while (0)

/* A whole file under tests/fixtures, NUL terminated and malloc'd (free() it).
 * NULL when it cannot be read. */
TT_MAYBE_UNUSED static char *ot_read_fixture(const char *relative, size_t *out_len) {
    char path[1024];
    FILE *file;
    long size;
    char *data;
    size_t got;

    if (snprintf(path, sizeof(path), "%s/%s", TAMGA_FIXTURES_DIR, relative) < 0) {
        return NULL;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        (void)fprintf(stderr, "fixture not found: %s\n", path);
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (size = ftell(file)) < 0 ||
        fseek(file, 0, SEEK_SET) != 0) {
        (void)fclose(file);
        return NULL;
    }
    data = (char *)malloc((size_t)size + 1u);
    if (data == NULL) {
        (void)fclose(file);
        return NULL;
    }
    got = fread(data, 1u, (size_t)size, file);
    (void)fclose(file);
    if (got != (size_t)size) {
        free(data);
        return NULL;
    }
    data[got] = '\0';
    if (out_len != NULL) {
        *out_len = got;
    }
    return data;
}

/* Parses a fixture as JSON (duplicate keys refused). NULL on any failure. */
TT_MAYBE_UNUSED static TamgaJson *ot_load_json(const char *relative) {
    size_t len = 0u;
    char *text = ot_read_fixture(relative, &len);
    const char *error = NULL;
    TamgaJson *json;

    if (text == NULL) {
        return NULL;
    }
    json = tamga_json_parse_unique(text, len, &error);
    free(text);
    return json;
}

/* A member as a C string, or NULL. */
TT_MAYBE_UNUSED static const char *ot_str(const TamgaJson *object, const char *key) {
    return tamga_json_as_string(tamga_json_object_get(object, key), NULL);
}

#endif /* TAMGA_OFFLINE_TEST_UTIL_H */
