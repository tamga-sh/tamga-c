/*
 * example_io.h -- the file reading the examples share. Not part of the SDK.
 */
#ifndef TAMGA_EXAMPLE_IO_H
#define TAMGA_EXAMPLE_IO_H

#include <stdio.h>
#include <stdlib.h>

#include "tamga.h"

/* The whole file, NUL-terminated; NULL when it cannot be read. */
static inline char *read_file(const char *path, size_t *out_len) {
    FILE *file = fopen(path, "rb");
    char *data;
    long size;

    if (file == NULL) {
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (size = ftell(file)) < 0 ||
        fseek(file, 0, SEEK_SET) != 0) {
        (void)fclose(file);
        return NULL;
    }
    data = (char *)malloc((size_t)size + 1u);
    if (data == NULL || fread(data, 1u, (size_t)size, file) != (size_t)size) {
        free(data);
        (void)fclose(file);
        return NULL;
    }
    (void)fclose(file);
    data[size] = '\0';
    *out_len = (size_t)size;
    return data;
}

/* A key set holding the one key in `path`, trailing newline and all. */
static inline TamgaSigningKeySet *key_set_from_file(const char *path) {
    TamgaSigningKeySet *keys = NULL;
    size_t len = 0u;
    char *key = read_file(path, &len);

    if (key == NULL) {
        return NULL;
    }
    while (len > 0u && (key[len - 1u] == '\n' || key[len - 1u] == '\r' || key[len - 1u] == ' ')) {
        key[--len] = '\0';
    }
    if (tamga_signing_key_set_new(&keys) != TAMGA_OK ||
        tamga_signing_key_set_add_public_key(keys, key) != TAMGA_OK) {
        tamga_signing_key_set_free(keys);
        keys = NULL;
    }
    free(key);
    return keys;
}

#endif /* TAMGA_EXAMPLE_IO_H */
