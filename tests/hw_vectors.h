/*
 * Helpers shared by the tests that iterate the hardware-fingerprint vectors in
 * tests/fixtures/hardware-fingerprint/ (a byte-for-byte copy, see PROVENANCE.md).
 *
 * Every test drives itself from the files: a case added to the vectors is run
 * without a test edit. A failing case is reported by file and name and the
 * loop carries on, so one divergence does not hide the rest.
 */
#ifndef TAMGA_TEST_HW_VECTORS_H
#define TAMGA_TEST_HW_VECTORS_H

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tamga.h"
#include "tamga_compat.h"
#include "tamga_test.h"
#include "util/hex.h"
#include "util/hw_internal.h"
#include "util/json.h"

#if defined(__GNUC__) || defined(__clang__)
#define HWV_UNUSED __attribute__((unused))
#else
#define HWV_UNUSED
#endif

#define HWV_DIR TAMGA_FIXTURES_DIR "/hardware-fingerprint"

/* A reported divergence: counted once per case, never returns. */
HWV_UNUSED TAMGA_PRINTF(3, 4) static void hwv_fail(const char *file, const char *name,
                                                   const char *fmt, ...) {
    va_list args;

    tt_failures_++;
    (void)fprintf(stderr, "FAIL %s: case \"%s\": ", file, name);
    va_start(args, fmt);
    (void)vfprintf(stderr, fmt, args);
    va_end(args);
    (void)fprintf(stderr, "\n");
}

/* Reads a whole file into a malloc'd, NUL-terminated buffer. */
HWV_UNUSED static char *hwv_read_file(const char *path, size_t *out_len) {
    FILE *file = fopen(path, "rb");
    char *buffer;
    size_t capacity = 65536u;
    size_t used = 0u;

    if (file == NULL) {
        return NULL;
    }
    buffer = (char *)malloc(capacity);
    while (buffer != NULL) {
        size_t n = fread(buffer + used, 1u, capacity - used - 1u, file);

        used += n;
        if (used + 1u < capacity) {
            break;
        }
        capacity *= 2u;
        buffer = (char *)realloc(buffer, capacity);
    }
    (void)fclose(file);
    if (buffer != NULL) {
        buffer[used] = '\0';
        if (out_len != NULL) {
            *out_len = used;
        }
    }
    return buffer;
}

/* Parses vectors/<relative> into a JSON tree, or reports why not. */
HWV_UNUSED static TamgaJson *hwv_load_json_path(const char *path) {
    size_t len = 0u;
    char *text = hwv_read_file(path, &len);
    const char *error = NULL;
    TamgaJson *json;

    if (text == NULL) {
        (void)fprintf(stderr, "vector file not readable: %s\n", path);
        return NULL;
    }
    json = tamga_json_parse(text, len, &error);
    free(text);
    if (json == NULL) {
        (void)fprintf(stderr, "vector file is not JSON: %s (%s)\n", path, error);
    }
    return json;
}

HWV_UNUSED static TamgaJson *hwv_load_json(const char *relative) {
    char path[1024];

    (void)snprintf(path, sizeof(path), "%s/%s", HWV_DIR, relative);
    return hwv_load_json_path(path);
}

HWV_UNUSED static const char *hwv_str(const TamgaJson *object, const char *key) {
    return tamga_json_as_string(tamga_json_object_get(object, key), NULL);
}

HWV_UNUSED static bool hwv_has(const TamgaJson *object, const char *key) {
    return tamga_json_object_get(object, key) != NULL;
}

/* Hex string member to bytes; the buffer is malloc'd and may be empty. */
HWV_UNUSED static unsigned char *hwv_hex_member(const TamgaJson *object, const char *key,
                                                size_t *out_len) {
    const char *hex = hwv_str(object, key);
    size_t len = (hex != NULL) ? strlen(hex) : 0u;
    unsigned char *bytes = (unsigned char *)malloc((len / 2u) + 1u);

    *out_len = 0u;
    if (bytes == NULL || hex == NULL || !tamga_hex_decode(hex, len, bytes)) {
        free(bytes);
        return NULL;
    }
    *out_len = len / 2u;
    return bytes;
}

/* Maps a label to the enum; false for a label this API cannot express. */
HWV_UNUSED static bool hwv_source(const char *label, tamga_hw_source *out) {
    return tamga_hw_source_from_label(label, out);
}

/* Compares a reader result with `expect` ({"value"} or {"reason"}). */
HWV_UNUSED static void hwv_check_result(const char *file, const char *name, const char *what,
                                        tamga_hw_reason reason, TamgaHwValue *value,
                                        const TamgaJson *expect) {
    const char *want_value = hwv_str(expect, "value");
    const char *want_reason = hwv_str(expect, "reason");

    if (want_value != NULL) {
        if (reason != TAMGA_HW_OK) {
            hwv_fail(file, name, "%s: expected value, got reason %s", what,
                     tamga_hw_reason_label(reason));
        } else if (value->text == NULL || strcmp(value->text, want_value) != 0 ||
                   value->len != strlen(value->text)) {
            hwv_fail(file, name, "%s: expected \"%s\", got \"%s\"", what, want_value,
                     (value->text != NULL) ? value->text : "(none)");
        }
    } else if (want_reason != NULL) {
        const char *got = (reason == TAMGA_HW_OK) ? "<a value>" : tamga_hw_reason_label(reason);

        if (reason == TAMGA_HW_OK || strcmp(got, want_reason) != 0) {
            hwv_fail(file, name, "%s: expected reason %s, got %s", what, want_reason, got);
        }
        if (reason != TAMGA_HW_OK && (value->len != 0u || value->text != NULL)) {
            hwv_fail(file, name, "%s: a failed read left a value behind", what);
        }
    } else {
        hwv_fail(file, name, "%s: the vector has neither value nor reason", what);
    }
    /* The value is owned by whoever read it; the vectors are done with it. */
    tamga_hw_value_wipe(value);
}

#endif /* TAMGA_TEST_HW_VECTORS_H */
