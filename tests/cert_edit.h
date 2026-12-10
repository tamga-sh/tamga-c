/*
 * cert_edit.h -- rebuilds a signed licence or machine file with its `sig`
 * value changed, so a test can hand the verifier a signature that is missing,
 * not base64, unpadded or the wrong length while everything else stays the
 * genuine file.
 */
#ifndef TAMGA_TESTS_CERT_EDIT_H
#define TAMGA_TESTS_CERT_EDIT_H

#include <stdio.h>
#include <string.h>

#include "tamga.h"
#include "tamga_mem.h"
#include "util/base64.h"

typedef enum TtSigEdit {
    TT_SIG_KEEP = 0,      /* re-encode unchanged: proves the rebuild itself is faithful */
    TT_SIG_STRIP_PADDING, /* drop the trailing '=' characters */
    TT_SIG_REPLACE        /* use `replacement` instead */
} TtSigEdit;

/*
 * Writes the rebuilt file, NUL-terminated, into `out` and returns its length,
 * or 0 when `pem` is not a single-body file this helper understands. `label`
 * is the PEM label ("LICENSE FILE", "MACHINE FILE").
 */
static inline size_t tt_rebuild_with_sig(const char *pem, const char *label, TtSigEdit edit,
                                         const char *replacement, char *out, size_t out_cap) {
    static char body[16384];
    static char json[16384];
    const char *start = strchr(pem, '\n');
    const char *end = strstr(pem, "-----END ");
    size_t body_len = 0u;
    unsigned char *decoded;
    size_t decoded_len = 0u;
    const char *sig;
    const char *sig_end;
    size_t keep;
    char *encoded;
    int written;

    if (start == NULL || end == NULL || end < start) {
        return 0u;
    }
    for (; start < end; start++) {
        if (*start != '\n' && *start != '\r' && *start != ' ') {
            if (body_len + 1u >= sizeof(body)) {
                return 0u;
            }
            body[body_len++] = *start;
        }
    }
    decoded = tamga_base64_decode_alloc(body, body_len, &decoded_len);
    if (decoded == NULL || decoded_len + 1u >= sizeof(json)) {
        tamga_free(decoded);
        return 0u;
    }
    memcpy(json, decoded, decoded_len);
    json[decoded_len] = '\0';
    tamga_free(decoded);

    sig = strstr(json, "\"sig\":\"");
    if (sig == NULL) {
        return 0u;
    }
    sig += strlen("\"sig\":\"");
    sig_end = strchr(sig, '"');
    if (sig_end == NULL) {
        return 0u;
    }
    keep = (size_t)(sig_end - sig);
    if (edit == TT_SIG_STRIP_PADDING) {
        while (keep > 0u && sig[keep - 1u] == '=') {
            keep--;
        }
    }
    written = snprintf(body, sizeof(body), "%.*s%.*s%s", (int)(sig - json), json,
                       (edit == TT_SIG_REPLACE) ? (int)strlen(replacement) : (int)keep,
                       (edit == TT_SIG_REPLACE) ? replacement : sig, sig_end);
    if (written <= 0 || (size_t)written >= sizeof(body)) {
        return 0u;
    }
    encoded = tamga_base64_encode_alloc((const unsigned char *)body, (size_t)written);
    if (encoded == NULL) {
        return 0u;
    }
    written =
        snprintf(out, out_cap, "-----BEGIN %s-----\n%s\n-----END %s-----\n", label, encoded, label);
    tamga_free(encoded);
    return (written > 0 && (size_t)written < out_cap) ? (size_t)written : 0u;
}

#endif /* TAMGA_TESTS_CERT_EDIT_H */
