/*
 * Shared by the tamga_testing tests: a key set built from test keys, and the
 * strictest verification options, so a round trip proves the file would pass
 * an application that set every option it should.
 */
#ifndef TAMGA_TESTING_TEST_HELPERS_H
#define TAMGA_TESTING_TEST_HELPERS_H

#include <stdbool.h>
#include <string.h>

#include "tamga.h"
#include "tamga_mem.h"
#include "tamga_test.h"
#include "tamga_testing.h"
#include "testing/testing_internal.h"
#include "util/base64.h"

#define TH_MAYBE_UNUSED TT_MAYBE_UNUSED

/* A key set holding `key`, as an application pins it. NULL on failure. */
TH_MAYBE_UNUSED static TamgaSigningKeySet *th_key_set(const TamgaTestingKey *key) {
    TamgaSigningKeySet *set = NULL;

    if (tamga_signing_key_set_new(&set) != TAMGA_OK) {
        return NULL;
    }
    if (tamga_testing_key_set_add(set, key) != TAMGA_OK) {
        tamga_signing_key_set_free(set);
        return NULL;
    }
    return set;
}

TH_MAYBE_UNUSED static TamgaTestingKey *th_new_key(void) {
    TamgaTestingKey *key = NULL;

    return (tamga_testing_key_generate(&key) == TAMGA_OK) ? key : NULL;
}

/* A fixed key, so two keys in one test differ on purpose and by construction. */
TH_MAYBE_UNUSED static TamgaTestingKey *th_seeded_key(unsigned char fill) {
    unsigned char seed[TAMGA_TESTING_SEED_BYTES];
    TamgaTestingKey *key = NULL;

    memset(seed, fill, sizeof(seed));
    return (tamga_testing_key_from_seed(seed, &key) == TAMGA_OK) ? key : NULL;
}

/* The options a careful application sets. */
TH_MAYBE_UNUSED static void th_strict_options(TamgaVerifyOptions *options) {
    tamga_verify_options_init(options);
    options->expected_product_id = TAMGA_TESTING_DEFAULT_PRODUCT_ID;
    options->require_expiry = true;
}

/*
 * A copy of `pem` with one byte of the signed `enc` changed (`which` = "enc") or
 * one of the `sig` (`which` = "sig"), re-wrapped in the same PEM envelope. The
 * outer JSON stays well formed, so the only thing wrong is the signature --
 * which is what a verifier must say. Owned; free with tamga_string_free().
 */
TH_MAYBE_UNUSED static char *th_tamper(const char *pem, const char *which) {
    const char *begin = strchr(pem, '\n');
    const char *end = strstr(pem, "\n-----END");
    unsigned char *json;
    size_t json_len = 0u;
    char needle[16];
    char *at;
    char *body;
    char *out;
    size_t out_cap;
    size_t label_len;

    if (begin == NULL || end == NULL || end <= begin) {
        return NULL;
    }
    json = tamga_base64_decode_alloc(begin + 1, (size_t)(end - begin - 1), &json_len);
    if (json == NULL) {
        return NULL;
    }
    (void)snprintf(needle, sizeof(needle), "\"%s\":\"", which);
    at = strstr((char *)json, needle);
    if (at == NULL) {
        tamga_free(json);
        return NULL;
    }
    at += strlen(needle);
    /* Another valid base64 character, so the value still decodes. */
    *at = (*at == 'A') ? 'B' : 'A';
    body = tamga_testing_base64(json, json_len);
    tamga_free(json);
    if (body == NULL) {
        return NULL;
    }
    label_len = (size_t)(begin - pem);
    out_cap = label_len + strlen(body) + strlen(end) + 3u;
    out = (char *)tamga_malloc(out_cap);
    if (out != NULL) {
        (void)snprintf(out, out_cap, "%.*s\n%s%s", (int)label_len, pem, body, end);
    }
    tamga_string_free(body);
    return out;
}

#endif /* TAMGA_TESTING_TEST_HELPERS_H */
