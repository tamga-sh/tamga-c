#include "http/response_signature.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "checkout/key_set.h"
#include "crypto/ed25519.h"
#include "crypto/sha256.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/buf.h"
#include "util/json.h"
#include "util/rfc3339.h"

#if defined(_WIN32)
#include <windows.h>
/* RtlGenRandom, exported by advapi32 under this name and absent from the
 * public headers. Used by every major runtime for exactly this purpose, and
 * unlike BCryptGenRandom it needs no extra import library. */
BOOLEAN NTAPI SystemFunction036(PVOID buffer, ULONG length);
#endif

/* --- entropy --------------------------------------------------------------- */

static bool tamga_os_random(unsigned char *out, size_t len) {
#if defined(_WIN32)
    return SystemFunction036(out, (ULONG)len) != 0;
#else
    FILE *source = fopen("/dev/urandom", "rb");
    bool ok;

    if (source == NULL) {
        return false;
    }
    /* Unbuffered, so stdio does not pull a whole page of entropy into a heap
     * buffer that is freed without being erased. */
    (void)setvbuf(source, NULL, _IONBF, 0u);
    ok = fread(out, 1u, len, source) == len;
    (void)fclose(source);
    return ok;
#endif
}

static const char TAMGA_B64URL_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

bool tamga_signature_nonce_generate(char *out) {
    unsigned char raw[TAMGA_SIGNATURE_NONCE_BYTES];
    size_t i;
    size_t o = 0u;

    if (out == NULL || !tamga_os_random(raw, sizeof(raw))) {
        return false;
    }
    /* 24 bytes is a whole number of 3-byte groups, so base64url without
     * padding is exactly 32 characters and needs no tail handling. */
    for (i = 0u; i < sizeof(raw); i += 3u) {
        unsigned int triple =
            ((unsigned int)raw[i] << 16) | ((unsigned int)raw[i + 1u] << 8) | raw[i + 2u];
        out[o++] = TAMGA_B64URL_ALPHABET[(triple >> 18) & 0x3Fu];
        out[o++] = TAMGA_B64URL_ALPHABET[(triple >> 12) & 0x3Fu];
        out[o++] = TAMGA_B64URL_ALPHABET[(triple >> 6) & 0x3Fu];
        out[o++] = TAMGA_B64URL_ALPHABET[triple & 0x3Fu];
    }
    out[o] = '\0';
    tamga_secure_zero(raw, sizeof(raw));
    return true;
}

/* --- Signature-Input ------------------------------------------------------- */

/* Both forms share everything after the component list; they differ only by
 * the trailing "content-digest";req component the server adds when the request
 * had a body. */
static const char TAMGA_SIG_INPUT_PREFIX_4[] =
    "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@path\";req);created=";
static const char TAMGA_SIG_INPUT_PREFIX_5[] =
    "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@path\";req "
    "\"content-digest\";req);created=";
static const char TAMGA_SIG_INPUT_KEYID[] = ";keyid=\"";
static const char TAMGA_SIG_INPUT_ALG[] = "\";alg=\"ed25519\";nonce=\"";

typedef struct TamgaSignatureParams {
    int64_t created;
    char keyid[17];
    const char *nonce; /* points into the header, not NUL-terminated */
    size_t nonce_len;
} TamgaSignatureParams;

static bool tamga_is_digit(char c) {
    return c >= '0' && c <= '9';
}

static bool tamga_is_lower_hex(char c) {
    return tamga_is_digit(c) || (c >= 'a' && c <= 'f');
}

static bool tamga_is_nonce_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || tamga_is_digit(c) || c == '-' ||
           c == '_';
}

/*
 * ^sig1=\("@status" "content-digest" "@method";req "@path";req
 *   ["content-digest";req]\);created=(\d{1,12});keyid="([0-9a-f]{16})";alg="ed25519";
 *   nonce="([A-Za-z0-9_-]{16,64})"$
 *
 * Hand-matched rather than built on a regex engine, which C does not have, and
 * strict for the same reason the regex is: the whole header is signed
 * byte-for-byte, so any spelling other than the canonical one is not the
 * header the server signed.
 */
static bool tamga_parse_signature_input(const char *input, bool five_components,
                                        TamgaSignatureParams *out) {
    const char *prefix = five_components ? TAMGA_SIG_INPUT_PREFIX_5 : TAMGA_SIG_INPUT_PREFIX_4;
    const size_t prefix_len = five_components ? sizeof(TAMGA_SIG_INPUT_PREFIX_5) - 1u
                                              : sizeof(TAMGA_SIG_INPUT_PREFIX_4) - 1u;
    const char *cursor = input;
    size_t digits = 0u;
    size_t i;
    int64_t created = 0;

    if (strncmp(cursor, prefix, prefix_len) != 0) {
        return false;
    }
    cursor += prefix_len;
    while (tamga_is_digit(cursor[digits])) {
        digits++;
        if (digits > 12u) {
            return false;
        }
    }
    if (digits == 0u) {
        return false;
    }
    for (i = 0u; i < digits; i++) {
        created = (created * 10) + (cursor[i] - '0');
    }
    cursor += digits;

    if (strncmp(cursor, TAMGA_SIG_INPUT_KEYID, sizeof(TAMGA_SIG_INPUT_KEYID) - 1u) != 0) {
        return false;
    }
    cursor += sizeof(TAMGA_SIG_INPUT_KEYID) - 1u;
    for (i = 0u; i < 16u; i++) {
        if (!tamga_is_lower_hex(cursor[i])) {
            return false;
        }
        out->keyid[i] = cursor[i];
    }
    out->keyid[16] = '\0';
    cursor += 16;

    if (strncmp(cursor, TAMGA_SIG_INPUT_ALG, sizeof(TAMGA_SIG_INPUT_ALG) - 1u) != 0) {
        return false;
    }
    cursor += sizeof(TAMGA_SIG_INPUT_ALG) - 1u;
    out->nonce = cursor;
    out->nonce_len = 0u;
    while (tamga_is_nonce_char(cursor[out->nonce_len])) {
        out->nonce_len++;
    }
    if (out->nonce_len < 16u || out->nonce_len > 64u || cursor[out->nonce_len] != '"' ||
        cursor[out->nonce_len + 1u] != '\0') {
        return false;
    }
    out->created = created;
    return true;
}

/* --- the request path -------------------------------------------------------- */

/*
 * The path the SDK actually requested, from the first "/v1/" on and without
 * the query. Cutting at "/v1/" rather than taking the URL's path verbatim is
 * what lets a deployment behind a reverse proxy that adds a prefix still
 * match what the server signed.
 */
static bool tamga_signed_path(const char *url, const char **out_start, size_t *out_len) {
    const char *cursor = strstr(url, "://");
    const char *start;
    size_t len;

    cursor = (cursor != NULL) ? cursor + 3 : url;
    cursor = strchr(cursor, '/');
    if (cursor == NULL) {
        return false;
    }
    start = strstr(cursor, "/v1/");
    if (start == NULL) {
        return false;
    }
    len = strcspn(start, "?#");
    *out_start = start;
    *out_len = len;
    return len > 0u;
}

/* --- Content-Digest and Signature ------------------------------------------ */

/* "sha-256=:<std base64 of SHA-256(bytes)>:" -- the RFC 9530 spelling both the
 * response's Content-Digest and the request-digest base line use. */
static void tamga_content_digest_of(const char *bytes, size_t len, char *out, size_t cap) {
    unsigned char digest[TAMGA_SHA256_DIGEST_LEN];
    char encoded[64];

    tamga_sha256((bytes != NULL) ? bytes : "", len, digest);
    tamga_base64_encode(digest, sizeof(digest), encoded);
    (void)snprintf(out, cap, "sha-256=:%s:", encoded);
}

static bool tamga_digest_matches(const TamgaSignedResponse *response) {
    char expected[96];

    tamga_content_digest_of(response->body, response->body_len, expected, sizeof(expected));
    return strcmp(expected, response->content_digest) == 0;
}

/* `sig1=:<std base64 of 64 bytes>:` */
static bool tamga_decode_signature_header(const char *header, unsigned char out[64],
                                          bool *out_oom) {
    static const char prefix[] = "sig1=:";
    size_t len = strlen(header);
    unsigned char *decoded;
    size_t decoded_len = 0u;
    TamgaBase64Failure why = TAMGA_BASE64_FAILURE_MALFORMED;
    bool ok;

    if (len <= sizeof(prefix) || strncmp(header, prefix, sizeof(prefix) - 1u) != 0 ||
        header[len - 1u] != ':') {
        return false;
    }
    decoded = tamga_base64_decode_alloc_why(&header[sizeof(prefix) - 1u],
                                            len - (sizeof(prefix) - 1u) - 1u, &decoded_len, &why);
    /* Running out of memory is not a forged signature. */
    *out_oom = decoded == NULL && why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY;
    ok = decoded != NULL && decoded_len == TAMGA_ED25519_SIG_LEN;
    if (ok) {
        memcpy(out, decoded, TAMGA_ED25519_SIG_LEN);
    }
    tamga_free(decoded);
    return ok;
}

/* The signed timestamp of the body, as Unix seconds: `meta.ts` of a validation
 * resource, or the top-level `ts` of quick-validate's flat reply. Which one is
 * decided by the request the SDK sent, never by the reply: a body-less request
 * is quick-validate, and a flat reply must not be able to pass itself off as
 * the other shape (or the reverse). */
static bool tamga_body_timestamp(const TamgaSignedResponse *response, bool flat, int64_t *out,
                                 bool *out_oom) {
    const char *error = NULL;
    TamgaJson *document;
    const char *ts;
    bool ok;

    document = tamga_json_parse((response->body != NULL) ? response->body : "", response->body_len,
                                &error);
    if (document == NULL) {
        *out_oom = tamga_json_error_is_out_of_memory(error);
        return false;
    }
    ts = tamga_json_as_string(
        flat ? tamga_json_object_get(document, "ts")
             : tamga_json_object_get(tamga_json_object_get(document, "meta"), "ts"),
        NULL);
    ok = ts != NULL && tamga_rfc3339_parse(ts, out);
    tamga_json_free(document);
    return ok;
}

static TamgaErrorCode tamga_signature_invalid(const char *why) {
    return tamga_error_set(TAMGA_ERR_RESPONSE_SIGNATURE_INVALID,
                           "the response's signature is not valid: %s", why);
}

/* Verifies under the key `keyid` names, then under every held key. */
static bool tamga_verify_under_set(const TamgaSigningKeySet *keys, const char *keyid,
                                   const unsigned char *message, size_t message_len,
                                   const unsigned char *signature) {
    unsigned char key[TAMGA_ED25519_PUBKEY_LEN];

    if (tamga_key_set_lookup(keys, keyid, key) &&
        tamga_ed25519_verify(key, message, message_len, signature)) {
        return true;
    }
    return tamga_key_set_find_verifier(keys, message, message_len, signature, TAMGA_ED25519_SIG_LEN,
                                       NULL);
}

TamgaErrorCode tamga_response_signature_verify(const TamgaSigningKeySet *keys, bool require,
                                               const TamgaSignedRequest *request,
                                               const TamgaSignedResponse *response) {
    TamgaSignatureParams params;
    unsigned char signature[TAMGA_ED25519_SIG_LEN];
    const char *path = NULL;
    size_t path_len = 0u;
    TamgaBuf base;
    char *message;
    size_t message_len = 0u;
    int64_t timestamp = 0;
    bool verified;
    size_t nonce_len;
    bool out_of_memory = false;
    const bool has_body = request->body != NULL && request->body_len > 0u;

    if (response->content_digest == NULL && response->signature_input == NULL &&
        response->signature == NULL) {
        if (require) {
            return tamga_error_set(TAMGA_ERR_RESPONSE_SIGNATURE_MISSING,
                                   "the response carries no signature, and signed responses "
                                   "are required");
        }
        return TAMGA_OK;
    }
    if (response->content_digest == NULL || response->signature_input == NULL ||
        response->signature == NULL) {
        return tamga_signature_invalid("one of the three signature headers is missing");
    }

    /* 1 */
    if (!tamga_parse_signature_input(response->signature_input, has_body, &params)) {
        return tamga_signature_invalid(
            "Signature-Input is not the canonical form for this request");
    }
    /* 2 */
    nonce_len = strlen(request->nonce);
    if (params.nonce_len != nonce_len || memcmp(params.nonce, request->nonce, nonce_len) != 0) {
        return tamga_signature_invalid("the nonce is not the one this request sent");
    }
    /* 3 */
    if (!tamga_digest_matches(response)) {
        return tamga_signature_invalid("Content-Digest does not match the body");
    }
    /* 4 */
    if (!tamga_signed_path(request->url, &path, &path_len) ||
        !tamga_decode_signature_header(response->signature, signature, &out_of_memory)) {
        if (out_of_memory) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the signature");
        }
        return tamga_signature_invalid("the request path or the Signature header is malformed");
    }
    tamga_buf_init(&base);
    tamga_buf_append_fmt(&base, "\"@status\": %d\n\"content-digest\": %s\n\"@method\";req: %s\n",
                         response->status, response->content_digest, request->method);
    tamga_buf_append_str(&base, "\"@path\";req: ");
    tamga_buf_append(&base, path, path_len);
    if (has_body) {
        /* Recomputed from what THIS client sent. The reply never carries it. */
        char request_digest[96];

        tamga_content_digest_of(request->body, request->body_len, request_digest,
                                sizeof(request_digest));
        tamga_buf_append_fmt(&base, "\n\"content-digest\";req: %s", request_digest);
    }
    /* Everything after "sig1=", byte for byte: the signature parameters. */
    tamga_buf_append_fmt(&base, "\n\"@signature-params\": %s",
                         &response->signature_input[sizeof("sig1=") - 1u]);
    message = tamga_buf_detach_string(&base, &message_len);
    tamga_buf_free(&base);
    if (message == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the signature base");
    }
    /* 5 */
    verified = tamga_verify_under_set(keys, params.keyid, (const unsigned char *)message,
                                      message_len, signature);
    tamga_string_free(message);
    if (!verified) {
        return tamga_signature_invalid("the signature does not verify under any held key");
    }
    /* 6 */
    if (!tamga_body_timestamp(response, !has_body, &timestamp, &out_of_memory)) {
        if (out_of_memory) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse the response");
        }
        return tamga_signature_invalid("the body carries no readable signed timestamp");
    }
    if ((params.created > timestamp ? params.created - timestamp : timestamp - params.created) >
        TAMGA_SIGNATURE_MAX_SKEW_SECONDS) {
        return tamga_signature_invalid("the signature's created time is far from the body's ts");
    }
    return TAMGA_OK;
}
