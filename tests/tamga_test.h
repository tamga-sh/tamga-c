/*
 * tamga_test.h -- the entire test framework for this repository.
 *
 * Deliberately hand-rolled and header-only. A unit-test framework would be
 * the single largest dependency in a project whose defining property is
 * having none, and nothing here needs more than "run these functions, report
 * which assertions failed, exit non-zero if any did".
 *
 * Usage:
 *
 *     #include "tamga_test.h"
 *
 *     TT_TEST(decodes_a_known_vector) {
 *         TT_ASSERT_EQ_SIZE(base64_decoded_len("aGk="), 2u);
 *     }
 *
 *     int main(void) {
 *         TT_RUN(decodes_a_known_vector);
 *         return TT_SUMMARY();
 *     }
 *
 * A failing TT_ASSERT_* reports file/line plus the actual values and returns
 * from the current test function -- subsequent tests still run, so one broken
 * assertion does not mask the rest of the file.
 */
#ifndef TAMGA_TEST_H
#define TAMGA_TEST_H

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Not every test file uses every helper below, and an unused static function
 * is a hard error under this repo's warning settings. */
#if defined(__GNUC__) || defined(__clang__)
#define TT_MAYBE_UNUSED __attribute__((unused))
#else
#define TT_MAYBE_UNUSED
#endif

TT_MAYBE_UNUSED static int tt_failures_ = 0;
TT_MAYBE_UNUSED static int tt_tests_run_ = 0;
TT_MAYBE_UNUSED static const char *tt_current_ = "<none>";

#define TT_TEST(name) static void name(void)

#define TT_RUN(fn)                                                                                 \
    do {                                                                                           \
        tt_current_ = #fn;                                                                         \
        tt_tests_run_++;                                                                           \
        fn();                                                                                      \
    } while (0)

#define TT_FAIL_(fmt, ...)                                                                         \
    do {                                                                                           \
        tt_failures_++;                                                                            \
        (void)fprintf(stderr, "FAIL %s\n  at %s:%d\n  " fmt "\n", tt_current_, __FILE__, __LINE__, \
                      __VA_ARGS__);                                                                \
    } while (0)

#define TT_ASSERT(cond)                                                                            \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            TT_FAIL_("expected true: %s", #cond);                                                  \
            return;                                                                                \
        }                                                                                          \
    } while (0)

#define TT_ASSERT_FALSE(cond)                                                                      \
    do {                                                                                           \
        if (cond) {                                                                                \
            TT_FAIL_("expected false: %s", #cond);                                                 \
            return;                                                                                \
        }                                                                                          \
    } while (0)

#define TT_ASSERT_EQ_INT(actual, expected)                                                         \
    do {                                                                                           \
        long long tt_a_ = (long long)(actual);                                                     \
        long long tt_e_ = (long long)(expected);                                                   \
        if (tt_a_ != tt_e_) {                                                                      \
            TT_FAIL_("%s: expected %lld, got %lld", #actual, tt_e_, tt_a_);                        \
            return;                                                                                \
        }                                                                                          \
    } while (0)

#define TT_ASSERT_EQ_SIZE(actual, expected)                                                        \
    do {                                                                                           \
        size_t tt_a_ = (size_t)(actual);                                                           \
        size_t tt_e_ = (size_t)(expected);                                                         \
        if (tt_a_ != tt_e_) {                                                                      \
            TT_FAIL_("%s: expected %zu, got %zu", #actual, tt_e_, tt_a_);                          \
            return;                                                                                \
        }                                                                                          \
    } while (0)

#define TT_ASSERT_EQ_STR(actual, expected)                                                         \
    do {                                                                                           \
        const char *tt_a_ = (actual);                                                              \
        const char *tt_e_ = (expected);                                                            \
        if (tt_a_ == NULL || tt_e_ == NULL || strcmp(tt_a_, tt_e_) != 0) {                         \
            TT_FAIL_("%s: expected \"%s\", got \"%s\"", #actual, tt_e_ ? tt_e_ : "(null)",         \
                     tt_a_ ? tt_a_ : "(null)");                                                    \
            return;                                                                                \
        }                                                                                          \
    } while (0)

#define TT_ASSERT_NULL(ptr)                                                                        \
    do {                                                                                           \
        const void *tt_p_ = (const void *)(ptr);                                                   \
        if (tt_p_ != NULL) {                                                                       \
            TT_FAIL_("%s: expected NULL, got %p", #ptr, tt_p_);                                    \
            return;                                                                                \
        }                                                                                          \
    } while (0)

/*
 * A refusal: `call` returns `expected` and the thread's error message names
 * the step that refused it (`step` is a substring of the message), so a test
 * cannot pass because an earlier, unrelated check happened to fail with the
 * same code. Needs tamga.h for tamga_last_error_message().
 */
#define TT_ASSERT_REFUSED_AT(call, expected, step)                                                 \
    do {                                                                                           \
        long long tt_a_ = (long long)(call);                                                       \
        long long tt_e_ = (long long)(expected);                                                   \
        const char *tt_m_ = tamga_last_error_message();                                            \
        if (tt_a_ != tt_e_) {                                                                      \
            TT_FAIL_("%s: expected %lld, got %lld (%s)", #call, tt_e_, tt_a_,                      \
                     (tt_m_ != NULL) ? tt_m_ : "no message");                                      \
            return;                                                                                \
        }                                                                                          \
        if (tt_m_ == NULL || strstr(tt_m_, (step)) == NULL) {                                      \
            TT_FAIL_("%s: refused, but not at \"%s\" (%s)", #call, (step),                         \
                     (tt_m_ != NULL) ? tt_m_ : "no message");                                      \
            return;                                                                                \
        }                                                                                          \
    } while (0)

#define TT_ASSERT_NOT_NULL(ptr)                                                                    \
    do {                                                                                           \
        if ((const void *)(ptr) == NULL) {                                                         \
            TT_FAIL_("%s: expected non-NULL%s", #ptr, "");                                         \
            return;                                                                                \
        }                                                                                          \
    } while (0)

/* Byte-buffer equality with a hex diff on failure -- the crypto known-answer
 * tests are unreadable without seeing which byte diverged. */
#define TT_ASSERT_EQ_MEM(actual, expected, len)                                                    \
    do {                                                                                           \
        const unsigned char *tt_a_ = (const unsigned char *)(actual);                              \
        const unsigned char *tt_e_ = (const unsigned char *)(expected);                            \
        size_t tt_n_ = (size_t)(len);                                                              \
        if (memcmp(tt_a_, tt_e_, tt_n_) != 0) {                                                    \
            tt_failures_++;                                                                        \
            (void)fprintf(stderr, "FAIL %s\n  at %s:%d\n  %s: byte mismatch\n", tt_current_,       \
                          __FILE__, __LINE__, #actual);                                            \
            tt_print_hex_("    expected", tt_e_, tt_n_);                                           \
            tt_print_hex_("    actual  ", tt_a_, tt_n_);                                           \
            return;                                                                                \
        }                                                                                          \
    } while (0)

#define TT_SUMMARY() tt_summary_()

TT_MAYBE_UNUSED static void tt_print_hex_(const char *label, const unsigned char *data,
                                          size_t len) {
    size_t i;
    (void)fprintf(stderr, "%s: ", label);
    for (i = 0; i < len; i++) {
        (void)fprintf(stderr, "%02x", data[i]);
    }
    (void)fprintf(stderr, "\n");
}

/* Decodes a hex string literal into `out`, for embedding RFC/NIST test
 * vectors verbatim. Returns the number of bytes written, or SIZE_MAX on a
 * malformed input -- which is a bug in the test, not in the library, so
 * callers assert on it. */
TT_MAYBE_UNUSED static size_t tt_hex2bin(const char *hex, unsigned char *out, size_t out_cap) {
    size_t len = strlen(hex);
    size_t i;
    if ((len % 2u) != 0u || (len / 2u) > out_cap) {
        return (size_t)-1;
    }
    for (i = 0; i < len; i += 2u) {
        unsigned int hi, lo;
        const char *digits = "0123456789abcdef";
        const char *p_hi =
            strchr(digits, (hex[i] >= 'A' && hex[i] <= 'F') ? (hex[i] + ('a' - 'A')) : hex[i]);
        const char *p_lo =
            strchr(digits, (hex[i + 1u] >= 'A' && hex[i + 1u] <= 'F') ? (hex[i + 1u] + ('a' - 'A'))
                                                                      : hex[i + 1u]);
        if (p_hi == NULL || p_lo == NULL || hex[i] == '\0' || hex[i + 1u] == '\0') {
            return (size_t)-1;
        }
        hi = (unsigned int)(p_hi - digits);
        lo = (unsigned int)(p_lo - digits);
        out[i / 2u] = (unsigned char)((hi << 4) | lo);
    }
    return len / 2u;
}

TT_MAYBE_UNUSED /*
                 * Reads a file from tests/fixtures/ into `out`. Returns the byte count, or
                 * SIZE_MAX if the file is missing or larger than `out_cap` -- both of which
                 * are bugs in the test setup, so callers assert on the result.
                 *
                 * TAMGA_FIXTURES_DIR is defined by the build so tests can run from any
                 * working directory.
                 */
    TT_MAYBE_UNUSED static size_t
    tt_read_fixture(const char *relative_path, unsigned char *out, size_t out_cap) {
    char path[1024];
    FILE *file;
    size_t read_bytes;

    if (snprintf(path, sizeof(path), "%s/%s", TAMGA_FIXTURES_DIR, relative_path) < 0) {
        return (size_t)-1;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        (void)fprintf(stderr, "fixture not found: %s\n", path);
        return (size_t)-1;
    }
    read_bytes = fread(out, 1u, out_cap, file);
    /* fread stopping exactly at out_cap does not by itself mean the file
     * ended there -- EOF is only reported once a read runs past the end. One
     * extra getc distinguishes "fits exactly" from "does not fit", which
     * matters because several fixtures (a 32-byte public key, for one) are
     * exactly the size of the buffer they are read into. */
    if (read_bytes == out_cap && fgetc(file) != EOF) {
        (void)fclose(file);
        (void)fprintf(stderr, "fixture too large for the buffer: %s\n", path);
        return (size_t)-1;
    }
    (void)fclose(file);
    return read_bytes;
}

/*
 * Reads the string value `key` names out of a fixture: `"key": "value"` in a
 * JSON file (the first occurrence; the values read this way carry no escapes)
 * or `key=value` on its own line in a .txt file. Returns false when the file,
 * the key or the room in `out` is missing.
 */
static TT_MAYBE_UNUSED int tt_fixture_string(const char *relative_path, const char *key, char *out,
                                             size_t out_cap) {
    static char text[262144];
    char needle[128];
    const char *start;
    const char *end;
    size_t len = tt_read_fixture(relative_path, (unsigned char *)text, sizeof(text) - 1u);
    int is_json;

    if (len == (size_t)-1) {
        return 0;
    }
    text[len] = '\0';
    is_json = strstr(relative_path, ".json") != NULL;
    (void)snprintf(needle, sizeof(needle), is_json ? "\"%s\": \"" : "%s=", key);
    start = strstr(text, needle);
    while (!is_json && start != NULL && start != text && start[-1] != '\n') {
        start = strstr(start + 1, needle);
    }
    if (start == NULL) {
        return 0;
    }
    start += strlen(needle);
    end = is_json ? strchr(start, '"') : strchr(start, '\n');
    if (end == NULL || (size_t)(end - start) >= out_cap) {
        return 0;
    }
    memcpy(out, start, (size_t)(end - start));
    out[end - start] = '\0';
    return 1;
}

/* The vector key of one of tests/fixtures/vectors/'s files. */
static TT_MAYBE_UNUSED int tt_vector_public_key(const char *vector_file, char *out,
                                                size_t out_cap) {
    char path[256];

    (void)snprintf(path, sizeof(path), "vectors/%s", vector_file);
    return tt_fixture_string(path, "public_key_b64", out, out_cap) ||
           tt_fixture_string(path, "public_key_spki_b64", out, out_cap);
}

static TT_MAYBE_UNUSED int tt_summary_(void) {
    if (tt_failures_ == 0) {
        (void)fprintf(stderr, "ok: %d test(s) passed\n", tt_tests_run_);
        return 0;
    }
    (void)fprintf(stderr, "FAILED: %d assertion failure(s) across %d test(s)\n", tt_failures_,
                  tt_tests_run_);
    return 1;
}

#endif /* TAMGA_TEST_H */
