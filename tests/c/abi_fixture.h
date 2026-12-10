/*
 * abi_fixture.h -- fixture loading for the ABI harness.
 *
 * The harness may include tamga.h and nothing else of this library, so it
 * cannot borrow the internal base64 decoder; a machine file's verifier takes
 * the raw SPKI DER bytes, which the fixtures carry as base64.
 */
#ifndef TAMGA_ABI_FIXTURE_H
#define TAMGA_ABI_FIXTURE_H

#include <stdio.h>
#include <string.h>

/* Not every harness uses every helper, and an unused static function is an
 * error under this repository's warning settings. */
#if defined(__GNUC__) || defined(__clang__)
#define ABI_MAYBE_UNUSED __attribute__((unused))
#else
#define ABI_MAYBE_UNUSED
#endif

/* Reads a fixture under tests/fixtures into `out` (NUL-terminated); returns
 * its length, or 0 when it is missing or does not fit. */
static ABI_MAYBE_UNUSED size_t abi_read_fixture(const char *relative_path, char *out, size_t cap) {
    char path[1024];
    FILE *file;
    size_t len;

    (void)snprintf(path, sizeof(path), "%s/%s", TAMGA_FIXTURES_DIR, relative_path);
    file = fopen(path, "rb");
    if (file == NULL) {
        return 0u;
    }
    len = fread(out, 1u, cap - 1u, file);
    if (len == cap - 1u && fgetc(file) != EOF) {
        len = 0u;
    }
    (void)fclose(file);
    out[len] = '\0';
    return len;
}

/* Reads `key=value` from a .txt fixture of such lines into `out`. */
static ABI_MAYBE_UNUSED int abi_fixture_value(const char *relative_path, const char *key, char *out,
                                              size_t cap) {
    static char text[65536];
    char needle[128];
    const char *start;
    const char *end;

    if (abi_read_fixture(relative_path, text, sizeof(text)) == 0u) {
        return 0;
    }
    (void)snprintf(needle, sizeof(needle), "%s=", key);
    start = strstr(text, needle);
    while (start != NULL && start != text && start[-1] != '\n') {
        start = strstr(start + 1, needle);
    }
    if (start == NULL) {
        return 0;
    }
    start += strlen(needle);
    end = strchr(start, '\n');
    if (end == NULL || (size_t)(end - start) >= cap) {
        return 0;
    }
    memcpy(out, start, (size_t)(end - start));
    out[end - start] = '\0';
    return 1;
}

/* Standard padded base64 to bytes; returns the decoded length, 0 on error. */
static ABI_MAYBE_UNUSED size_t abi_base64_decode(const char *in, unsigned char *out, size_t cap) {
    static const char ALPHABET[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t len = strlen(in);
    size_t written = 0u;
    size_t i;

    if (len == 0u || len % 4u != 0u) {
        return 0u;
    }
    for (i = 0u; i < len; i += 4u) {
        unsigned long group = 0u;
        int pad = 0;
        int j;

        for (j = 0; j < 4; j++) {
            const char c = in[i + (size_t)j];
            const char *at = (c == '=') ? NULL : strchr(ALPHABET, c);

            if (c == '=') {
                pad++;
            } else if (at == NULL || c == '\0' || pad > 0) {
                return 0u;
            }
            group = (group << 6) | (unsigned long)((at != NULL) ? (at - ALPHABET) : 0);
        }
        if (written + 3u - (size_t)pad > cap) {
            return 0u;
        }
        out[written++] = (unsigned char)(group >> 16);
        if (pad < 2) {
            out[written++] = (unsigned char)(group >> 8);
        }
        if (pad < 1) {
            out[written++] = (unsigned char)group;
        }
    }
    return written;
}

#endif /* TAMGA_ABI_FIXTURE_H */
