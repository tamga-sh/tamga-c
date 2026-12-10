#include "http/response_signature.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "checkout/key_set.h"
#include "crypto/ml_dsa.h"
#include "crypto/sha512.h"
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

/* --- the envelope ------------------------------------------------------------ */

/* The four strings a signed reply carries, borrowed from the parsed envelope. */
typedef struct TamgaEnvelope {
    const char *body; /* base64 of the original response body */
    size_t body_len;
    const char *content_digest;
    const char *signature_input;
    const char *signature;
} TamgaEnvelope;

/* A string member as a C string: present, a string, and free of embedded NUL
 * bytes, which would make every comparison below stop short. */
static const char *tamga_envelope_string(const TamgaJson *object, const char *key,
                                         size_t *out_len) {
    size_t len = 0u;
    const char *value = tamga_json_as_string(tamga_json_object_get(object, key), &len);

    if (value == NULL || strlen(value) != len) {
        return NULL;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return value;
}

/* An object holding exactly one member, named `key`. */
static const TamgaJson *tamga_only_member(const TamgaJson *object, const char *key) {
    if (tamga_json_type(object) != TAMGA_JSON_OBJECT || tamga_json_object_len(object) != 1u) {
        return NULL;
    }
    return tamga_json_object_get(object, key);
}

/* Whether the body names `meta.signed`, read leniently. Only that decides
 * whether the reply is signed; whether it is a VALID envelope is the strict
 * parse's job, so an envelope with a smuggled sibling is a failure rather than
 * an unsigned reply. */
static bool tamga_body_claims_signature(const TamgaJson *document) {
    return tamga_json_type(document) == TAMGA_JSON_OBJECT &&
           tamga_json_object_get(tamga_json_object_get(document, "meta"), "signed") != NULL;
}

/* --- signature_input --------------------------------------------------------- */

/* Both forms share everything after the component list; they differ only by
 * the trailing "content-digest";req component the server adds when the request
 * had a body. */
static const char TAMGA_SIG_INPUT_PREFIX_4[] =
    "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@path\";req);created=";
static const char TAMGA_SIG_INPUT_PREFIX_5[] =
    "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@path\";req "
    "\"content-digest\";req);created=";
static const char TAMGA_SIG_INPUT_KEYID[] = ";keyid=\"";
static const char TAMGA_SIG_INPUT_ALG[] = "\";alg=\"ml-dsa-87\";nonce=\"";

typedef struct TamgaSignatureParams {
    int64_t created;
    char keyid[TAMGA_ML_DSA_KEY_ID_SIZE];
    const char *nonce; /* points into the string, not NUL-terminated */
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
 * The whole string must match
 *
 *   sig1=\("@status" "content-digest" "@method";req "@path";req
 *     ["content-digest";req]\);created=([0-9]{1,12});keyid="([0-9a-f]{16})";
 *     alg="ml-dsa-87";nonce="([A-Za-z0-9_-]{16,64})"
 *
 * Hand-matched rather than built on a regex engine, which C does not have, and
 * anchored at both ends for the same reason the contract demands a full match:
 * the string is signed byte-for-byte, so any spelling other than the canonical
 * one is not what the server signed.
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
    for (i = 0u; i < TAMGA_ML_DSA_KEY_ID_SIZE - 1u; i++) {
        if (!tamga_is_lower_hex(cursor[i])) {
            return false;
        }
        out->keyid[i] = cursor[i];
    }
    out->keyid[TAMGA_ML_DSA_KEY_ID_SIZE - 1u] = '\0';
    cursor += TAMGA_ML_DSA_KEY_ID_SIZE - 1u;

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

/* --- digests and the signature ----------------------------------------------- */

/* "sha-512=:" + 88 base64 characters + ":" and a terminator. */
#define TAMGA_CONTENT_DIGEST_SIZE 100u

/* "sha-512=:<std base64 of SHA-512(bytes)>:" -- the RFC 9530 spelling both
 * the response's content_digest and the request-digest base line use. Built
 * by hand: this file is compiled at a feature level that hides snprintf on
 * some libcs, and every piece is fixed-size. */
static void tamga_content_digest_of(const unsigned char *bytes, size_t len,
                                    char out[TAMGA_CONTENT_DIGEST_SIZE]) {
    static const char prefix[] = "sha-512=:";
    unsigned char digest[TAMGA_SHA512_DIGEST_LEN];
    size_t encoded_len;

    tamga_sha512((bytes != NULL) ? bytes : (const unsigned char *)"", len, digest);
    memcpy(out, prefix, sizeof(prefix) - 1u);
    tamga_base64_encode(digest, sizeof(digest), &out[sizeof(prefix) - 1u]);
    encoded_len = strlen(out);
    out[encoded_len] = ':';
    out[encoded_len + 1u] = '\0';
}

/* `sig1=:<std base64 of 4627 bytes>:`, decoded into an owned buffer. */
static unsigned char *tamga_decode_signature(const char *value, bool *out_oom) {
    static const char prefix[] = "sig1=:";
    size_t len = strlen(value);
    unsigned char *decoded;
    size_t decoded_len = 0u;
    TamgaBase64Failure why = TAMGA_BASE64_FAILURE_MALFORMED;

    *out_oom = false;
    if (len <= sizeof(prefix) || strncmp(value, prefix, sizeof(prefix) - 1u) != 0 ||
        value[len - 1u] != ':') {
        return NULL;
    }
    decoded = tamga_base64_decode_alloc_why(&value[sizeof(prefix) - 1u],
                                            len - (sizeof(prefix) - 1u) - 1u, &decoded_len, &why);
    if (decoded == NULL) {
        /* Running out of memory is not a forged signature. */
        *out_oom = why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY;
        return NULL;
    }
    if (decoded_len != TAMGA_ML_DSA_87_SIG_LEN) {
        tamga_free(decoded);
        return NULL;
    }
    return decoded;
}

/* The signed timestamp of the body, as Unix seconds: `meta.ts` of a validation
 * resource, or the top-level `ts` of quick-validate's flat reply. Which one is
 * decided by the request the SDK sent, never by the reply: a body-less request
 * is quick-validate, and a flat reply must not be able to pass itself off as
 * the other shape (or the reverse). */
static bool tamga_body_timestamp(const char *body, size_t body_len, bool flat, int64_t *out,
                                 bool *out_oom) {
    const char *error = NULL;
    TamgaJson *document;
    const char *ts;
    bool ok;

    document = tamga_json_parse_unique(body, body_len, &error);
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

/* Both return the code itself rather than tamga_error_set()'s result, so the
 * analyser (which cannot see into tamga_error.c) knows a refusal is never
 * TAMGA_OK and that the fields checked before it are non-NULL after it. */
static TamgaErrorCode tamga_signature_invalid(const char *why) {
    (void)tamga_error_set(TAMGA_ERR_RESPONSE_SIGNATURE_INVALID,
                          "the response's signature is not valid: %s", why);
    return TAMGA_ERR_RESPONSE_SIGNATURE_INVALID;
}

static TamgaErrorCode tamga_signature_out_of_memory(const char *what) {
    (void)tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not %s", what);
    return TAMGA_ERR_OUT_OF_MEMORY;
}

/* Builds the signature base from the request this client sent. Owned by the
 * caller (tamga_string_free); NULL on allocation failure. */
static char *tamga_signature_base(const TamgaSignedRequest *request, int status,
                                  const TamgaEnvelope *envelope, const char *path, size_t path_len,
                                  bool has_body, size_t *out_len) {
    TamgaBuf base;
    char *message;

    tamga_buf_init(&base);
    tamga_buf_append_fmt(&base, "\"@status\": %d\n\"content-digest\": %s\n\"@method\";req: %s\n",
                         status, envelope->content_digest, request->method);
    tamga_buf_append_str(&base, "\"@path\";req: ");
    tamga_buf_append(&base, path, path_len);
    if (has_body) {
        /* Recomputed from what THIS client sent. The reply never carries it. */
        char request_digest[TAMGA_CONTENT_DIGEST_SIZE];

        tamga_content_digest_of((const unsigned char *)request->body, request->body_len,
                                request_digest);
        tamga_buf_append_fmt(&base, "\n\"content-digest\";req: %s", request_digest);
    }
    /* Everything after "sig1=", byte for byte: the signature parameters. */
    tamga_buf_append_fmt(&base, "\n\"@signature-params\": %s",
                         &envelope->signature_input[sizeof("sig1=") - 1u]);
    message = tamga_buf_detach_string(&base, out_len);
    tamga_buf_free(&base);
    return message;
}

/* Step 1: the strict envelope. Fills `out` with strings borrowed from
 * `*out_document`, which the caller frees. */
static TamgaErrorCode tamga_envelope_parse(const TamgaSignedResponse *response,
                                           TamgaJson **out_document, TamgaEnvelope *out) {
    const char *error = NULL;
    const TamgaJson *meta;
    const TamgaJson *signed_object;

    *out_document = tamga_json_parse_unique(response->body, response->body_len, &error);
    if (*out_document == NULL) {
        if (tamga_json_error_is_out_of_memory(error)) {
            return tamga_signature_out_of_memory("parse the response");
        }
        return tamga_signature_invalid("the signed envelope is not a JSON document without "
                                       "repeated keys");
    }
    meta = tamga_only_member(*out_document, "meta");
    signed_object = tamga_only_member(meta, "signed");
    if (signed_object == NULL || tamga_json_type(signed_object) != TAMGA_JSON_OBJECT ||
        tamga_json_object_len(signed_object) != 4u) {
        return tamga_signature_invalid("the envelope is not exactly {\"meta\":{\"signed\":{...}}} "
                                       "with four members");
    }
    out->body = tamga_envelope_string(signed_object, "body", &out->body_len);
    out->content_digest = tamga_envelope_string(signed_object, "content_digest", NULL);
    out->signature_input = tamga_envelope_string(signed_object, "signature_input", NULL);
    out->signature = tamga_envelope_string(signed_object, "signature", NULL);
    if (out->body == NULL || out->content_digest == NULL || out->signature_input == NULL ||
        out->signature == NULL) {
        return tamga_signature_invalid("the envelope does not carry the four signed strings");
    }
    return TAMGA_OK;
}

/* Steps 2 to 7, on a parsed envelope and its decoded body. */
static TamgaErrorCode tamga_envelope_verify(const TamgaSigningKeySet *keys,
                                            const TamgaSignedRequest *request,
                                            const TamgaSignedResponse *response,
                                            const TamgaEnvelope *envelope,
                                            const unsigned char *body, size_t body_len) {
    TamgaSignatureParams params;
    char digest[TAMGA_CONTENT_DIGEST_SIZE];
    const unsigned char *key;
    unsigned char *signature;
    const char *path = NULL;
    size_t path_len = 0u;
    char *message;
    size_t message_len = 0u;
    int64_t timestamp = 0;
    size_t nonce_len;
    TamgaErrorCode verdict;
    bool out_of_memory = false;
    const bool has_body = request->body != NULL && request->body_len > 0u;

    /* 2 */
    if (!tamga_parse_signature_input(envelope->signature_input, has_body, &params)) {
        return tamga_signature_invalid(
            "signature_input is not the canonical form for this request");
    }
    /* 3 */
    nonce_len = strlen(request->nonce);
    if (params.nonce_len != nonce_len || memcmp(params.nonce, request->nonce, nonce_len) != 0) {
        return tamga_signature_invalid("the nonce is not the one this request sent");
    }
    /* 4 */
    tamga_content_digest_of(body, body_len, digest);
    if (strcmp(digest, envelope->content_digest) != 0) {
        return tamga_signature_invalid("content_digest does not match the body");
    }
    /* 5 */
    if (!tamga_signed_path(request->url, &path, &path_len)) {
        return tamga_signature_invalid("the request path carries no /v1/ segment");
    }
    message = tamga_signature_base(request, response->status, envelope, path, path_len, has_body,
                                   &message_len);
    if (message == NULL) {
        return tamga_signature_out_of_memory("build the signature base");
    }
    /* 6: under the key keyid names and no other, and only a live one. A
     * response is live, so the active key signed it; trying the rest, or a
     * key that is not active, would let a verdict signed by an old key pass
     * forever, since step 7 never consults the clock. */
    signature = tamga_decode_signature(envelope->signature, &out_of_memory);
    key = tamga_key_set_lookup_live(keys, params.keyid);
    verdict = TAMGA_ERR_SIGNATURE_INVALID;
    if (signature != NULL && key != NULL) {
        verdict = tamga_ml_dsa_87_verify(
            key, TAMGA_ML_DSA_87_SPKI_LEN, TAMGA_SIGNING_CONTEXT_VALIDATION_RESPONSE,
            (const unsigned char *)message, message_len, signature, TAMGA_ML_DSA_87_SIG_LEN);
    }
    tamga_free(signature);
    tamga_string_free(message);
    if (out_of_memory) {
        return tamga_signature_out_of_memory("decode the signature");
    }
    if (key == NULL) {
        return tamga_signature_invalid("no live (active, not retired) held key has the keyid "
                                       "the signature names");
    }
    if (verdict == TAMGA_ERR_OUT_OF_MEMORY) {
        return tamga_signature_out_of_memory("allocate the signature verifier's working memory");
    }
    if (verdict != TAMGA_OK) {
        return tamga_signature_invalid("the signature does not verify under the key it names");
    }
    /* 7 */
    if (!tamga_body_timestamp((const char *)body, body_len, !has_body, &timestamp,
                              &out_of_memory)) {
        if (out_of_memory) {
            return tamga_signature_out_of_memory("parse the response");
        }
        return tamga_signature_invalid("the body carries no readable signed timestamp");
    }
    if ((params.created > timestamp ? params.created - timestamp : timestamp - params.created) >
        TAMGA_SIGNATURE_MAX_SKEW_SECONDS) {
        return tamga_signature_invalid("the signature's created time is far from the body's ts");
    }
    return TAMGA_OK;
}

/* Whether the reply names `meta.signed`. False for a body that is not JSON at
 * all, which an unsigned reply may well be (a proxy's HTML error page). */
static TamgaErrorCode tamga_response_is_signed(const TamgaSignedResponse *response,
                                               bool *out_signed) {
    const char *error = NULL;
    TamgaJson *document;

    *out_signed = false;
    if (response->body == NULL || response->body_len == 0u) {
        return TAMGA_OK;
    }
    document = tamga_json_parse(response->body, response->body_len, &error);
    if (document == NULL) {
        return tamga_json_error_is_out_of_memory(error)
                   ? tamga_signature_out_of_memory("parse the response")
                   : TAMGA_OK;
    }
    *out_signed = tamga_body_claims_signature(document);
    tamga_json_free(document);
    return TAMGA_OK;
}

TamgaErrorCode tamga_response_signature_verify(const TamgaSigningKeySet *keys, bool require,
                                               const TamgaSignedRequest *request,
                                               const TamgaSignedResponse *response, char **out_body,
                                               size_t *out_body_len) {
    TamgaJson *document = NULL;
    TamgaEnvelope envelope;
    unsigned char *body;
    size_t body_len = 0u;
    TamgaBase64Failure why = TAMGA_BASE64_FAILURE_MALFORMED;
    TamgaErrorCode status;
    bool is_signed = false;

    *out_body = NULL;
    *out_body_len = 0u;
    status = tamga_response_is_signed(response, &is_signed);
    if (status != TAMGA_OK) {
        return status;
    }
    if (!is_signed) {
        if (require) {
            return tamga_error_set(TAMGA_ERR_RESPONSE_SIGNATURE_MISSING,
                                   "the response carries no signature, and signed responses "
                                   "are required");
        }
        return TAMGA_OK;
    }

    /* 1 */
    memset(&envelope, 0, sizeof(envelope));
    status = tamga_envelope_parse(response, &document, &envelope);
    if (status != TAMGA_OK) {
        tamga_json_free(document);
        return status;
    }
    body = tamga_base64_decode_padded_alloc_why(envelope.body, envelope.body_len, &body_len, &why);
    if (body == NULL) {
        tamga_json_free(document);
        if (why == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) {
            return tamga_signature_out_of_memory("decode the signed body");
        }
        return tamga_signature_invalid("the signed body is not padded standard base64");
    }

    status = tamga_envelope_verify(keys, request, response, &envelope, body, body_len);
    tamga_json_free(document);
    if (status == TAMGA_OK) {
        /* NUL-terminated for the response layer, which reads it as text. */
        char *terminated = tamga_memdup_terminated((const char *)body, body_len);
        if (terminated == NULL) {
            status = tamga_signature_out_of_memory("hold the signed body");
        } else {
            *out_body = terminated;
            *out_body_len = body_len;
        }
    }
    tamga_secure_free(body, body_len);
    return status;
}
