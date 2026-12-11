#include <stdio.h>
#include <string.h>

#include "crypto/sha512.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "testing/json_build.h"
#include "testing/testing_internal.h"
#include "util/base64.h"
#include "util/buf.h"

#define TAMGA_TESTING_NONCE_MIN 16u
#define TAMGA_TESTING_NONCE_MAX 64u

static const char TAMGA_TESTING_SIG_INPUT_4[] =
    "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@path\";req);created=";
static const char TAMGA_TESTING_SIG_INPUT_5[] =
    "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@path\";req "
    "\"content-digest\";req);created=";

static TamgaErrorCode tamga_testing_null_argument(void) {
    return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
}

/* --- keys in a key set ---------------------------------------------------------- */

TamgaErrorCode tamga_testing_key_set_add(TamgaSigningKeySet *set, const TamgaTestingKey *key) {
    char *base64 = NULL;
    TamgaErrorCode status;

    if (set == NULL || key == NULL) {
        return tamga_testing_null_argument();
    }
    status = tamga_testing_key_public_base64(key, &base64);
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_signing_key_set_add_public_key(set, base64);
    tamga_string_free(base64);
    return status;
}

static bool tamga_testing_key_resource(TamgaJson *resource, const TamgaTestingKeyEntry *entry) {
    char kid[TAMGA_TESTING_KEY_ID_SIZE];
    char *public_key = NULL;
    TamgaJson *attributes = NULL;
    bool ok;

    if (tamga_testing_key_id(entry->key, kid) != TAMGA_OK ||
        tamga_testing_key_public_base64(entry->key, &public_key) != TAMGA_OK) {
        return false;
    }
    /* `publicKey` is camelCase inside an otherwise snake_case resource, and the
     * resource id is the kid: both exactly as the server serialises a key. */
    ok = tj_str(resource, "type", "signing-keys") && tj_str(resource, "id", kid) &&
         tj_object(resource, "attributes", &attributes) &&
         tj_str(attributes, "algorithm", "ml_dsa_87") &&
         tj_str(attributes, "publicKey", public_key) &&
         tj_str(attributes, "status", entry->retired ? "retired" : "active") &&
         tj_str(attributes, "created", "2025-01-01T00:00:00Z") &&
         (!entry->retired || tj_str(attributes, "retired", "2025-06-01T00:00:00Z"));
    tamga_string_free(public_key);
    return ok;
}

TamgaErrorCode tamga_testing_signing_keys_json(const TamgaTestingKeyEntry *entries, size_t count,
                                               char **out_json) {
    TamgaJson *root;
    TamgaJson *data = NULL;
    size_t i;

    if ((entries == NULL && count != 0u) || out_json == NULL) {
        return tamga_testing_null_argument();
    }
    *out_json = NULL;
    for (i = 0u; i < count; i++) {
        if (entries[i].key == NULL) {
            return tamga_testing_null_argument();
        }
    }
    root = tamga_json_new_object();
    if (root == NULL || !tj_array(root, "data", &data)) {
        tamga_json_free(root);
        return tamga_testing_oom("key set");
    }
    for (i = 0u; i < count; i++) {
        TamgaJson *resource = tamga_json_new_object();

        /* Owned by the array from this call on, success or not. */
        if (resource == NULL || !tamga_json_array_append(data, resource) ||
            !tamga_testing_key_resource(resource, &entries[i])) {
            tamga_json_free(root);
            return tamga_testing_oom("key set");
        }
    }
    *out_json = tamga_json_write(root, NULL);
    tamga_json_free(root);
    return (*out_json != NULL) ? TAMGA_OK : tamga_testing_oom("key set");
}

/* --- the nonce ------------------------------------------------------------------- */

static bool tamga_testing_is_nonce_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '_';
}

static bool tamga_testing_nonce_is_valid(const char *nonce) {
    size_t len = strlen(nonce);
    size_t i;

    if (len < TAMGA_TESTING_NONCE_MIN || len > TAMGA_TESTING_NONCE_MAX) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (!tamga_testing_is_nonce_char(nonce[i])) {
            return false;
        }
    }
    return true;
}

TamgaErrorCode tamga_testing_nonce_from_accept_signature(const char *header_value, char *out,
                                                         size_t out_size) {
    static const char marker[] = "nonce=\"";
    const char *start;
    const char *end;
    size_t len;

    if (header_value == NULL || out == NULL || out_size == 0u) {
        return tamga_testing_null_argument();
    }
    out[0] = '\0';
    start = strstr(header_value, marker);
    if (start == NULL) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "the Tamga-Accept-Signature value carries no nonce");
    }
    start += sizeof(marker) - 1u;
    end = strchr(start, '"');
    if (end == NULL) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "the Tamga-Accept-Signature nonce is not terminated");
    }
    len = (size_t)(end - start);
    if (len >= out_size) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID, "the nonce does not fit the buffer");
    }
    memcpy(out, start, len);
    out[len] = '\0';
    return TAMGA_OK;
}

/* --- the signed response --------------------------------------------------------- */

/* The path the server signs: from the first "/v1/" after the authority, without
 * the query or fragment -- the cut the verifier makes, so a prefix a reverse
 * proxy adds does not matter. */
static bool tamga_testing_signed_path(const char *url, const char **out_start, size_t *out_len) {
    const char *cursor = strstr(url, "://");
    const char *start;

    cursor = (cursor != NULL) ? cursor + 3 : url;
    cursor = strchr(cursor, '/');
    if (cursor == NULL) {
        return false;
    }
    start = strstr(cursor, "/v1/");
    if (start == NULL) {
        return false;
    }
    *out_start = start;
    *out_len = strcspn(start, "?#");
    return *out_len > 0u;
}

/* "sha-512=:<standard base64 of SHA-512(bytes)>:" appended to `out`: the RFC 9530
 * spelling both the response's content digest and the request-digest line use. */
static bool tamga_testing_append_digest(TamgaBuf *out, const char *bytes, size_t len) {
    unsigned char digest[TAMGA_SHA512_DIGEST_LEN];
    char *encoded;

    tamga_sha512((len > 0u) ? (const void *)bytes : (const void *)"", len, digest);
    encoded = tamga_testing_base64(digest, sizeof(digest));
    if (encoded == NULL) {
        return false;
    }
    tamga_buf_append_fmt(out, "sha-512=:%s:", encoded);
    tamga_string_free(encoded);
    return tamga_buf_ok(out);
}

static char *tamga_testing_digest_string(const char *bytes, size_t len) {
    TamgaBuf buf;
    char *text = NULL;

    tamga_buf_init(&buf);
    if (tamga_testing_append_digest(&buf, bytes, len)) {
        text = tamga_buf_detach_string(&buf, NULL);
    }
    tamga_buf_free(&buf);
    return text;
}

/* Everything the signature covers, one component per line. `params` is the
 * signature input without its leading "sig1=". */
static char *tamga_testing_signature_base(int status, const char *content_digest,
                                          const TamgaTestingSignedRequest *request,
                                          const char *path, size_t path_len, bool has_body,
                                          const char *params, size_t *out_len) {
    TamgaBuf base;
    char *message;

    tamga_buf_init(&base);
    tamga_buf_append_fmt(&base, "\"@status\": %d\n\"content-digest\": %s\n\"@method\";req: %s\n",
                         status, content_digest, request->method);
    tamga_buf_append_str(&base, "\"@path\";req: ");
    tamga_buf_append(&base, path, path_len);
    if (has_body) {
        tamga_buf_append_str(&base, "\n\"content-digest\";req: ");
        (void)tamga_testing_append_digest(&base, request->body, request->body_len);
    }
    tamga_buf_append_fmt(&base, "\n\"@signature-params\": %s", params);
    message = tamga_buf_detach_string(&base, out_len);
    tamga_buf_free(&base);
    return message;
}

static char *tamga_testing_signature_input(bool has_body, int64_t created, const char *kid,
                                           const char *nonce) {
    TamgaBuf input;
    char *text;

    tamga_buf_init(&input);
    tamga_buf_append_str(&input, has_body ? TAMGA_TESTING_SIG_INPUT_5 : TAMGA_TESTING_SIG_INPUT_4);
    tamga_buf_append_fmt(&input, "%lld;keyid=\"%s\";alg=\"ml-dsa-87\";nonce=\"%s\"",
                         (long long)created, kid, nonce);
    text = tamga_buf_detach_string(&input, NULL);
    tamga_buf_free(&input);
    return text;
}

/* `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`
 * for the four finished strings. */
static char *tamga_testing_envelope(const char *body, size_t body_len, const char *content_digest,
                                    const char *signature_input, const char *signature_b64) {
    TamgaJson *root = tamga_json_new_object();
    TamgaJson *meta = NULL;
    TamgaJson *signed_object = NULL;
    char *body_b64 = tamga_testing_base64((const unsigned char *)body, body_len);
    char *signature_field = NULL;
    char *envelope = NULL;
    TamgaBuf field;

    tamga_buf_init(&field);
    tamga_buf_append_fmt(&field, "sig1=:%s:", signature_b64);
    signature_field = tamga_buf_detach_string(&field, NULL);
    tamga_buf_free(&field);
    if (root != NULL && body_b64 != NULL && signature_field != NULL &&
        tj_object(root, "meta", &meta) && tj_object(meta, "signed", &signed_object) &&
        tj_str(signed_object, "body", body_b64) &&
        tj_str(signed_object, "content_digest", content_digest) &&
        tj_str(signed_object, "signature_input", signature_input) &&
        tj_str(signed_object, "signature", signature_field)) {
        envelope = tamga_json_write(root, NULL);
    }
    tamga_json_free(root);
    tamga_string_free(body_b64);
    tamga_string_free(signature_field);
    return envelope;
}

static TamgaErrorCode tamga_testing_check_request(const TamgaTestingSignedRequest *request) {
    if (request->method == NULL || request->url == NULL || request->nonce == NULL ||
        (request->body == NULL && request->body_len != 0u)) {
        return tamga_testing_null_argument();
    }
    if (!tamga_testing_nonce_is_valid(request->nonce)) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "a nonce is 16 to 64 characters of A-Z a-z 0-9 - _");
    }
    return TAMGA_OK;
}

TamgaErrorCode tamga_testing_signed_response(const TamgaTestingKey *key, int status,
                                             const TamgaTestingSignedRequest *request,
                                             const char *body, size_t body_len,
                                             int64_t created_unix, char **out_envelope) {
    unsigned char signature[TAMGA_ML_DSA_87_SIGNATURE_LEN];
    char kid[TAMGA_TESTING_KEY_ID_SIZE];
    const char *path = NULL;
    size_t path_len = 0u;
    const bool has_body = request != NULL && request->body != NULL && request->body_len > 0u;
    char *content_digest = NULL;
    char *signature_input = NULL;
    char *base = NULL;
    char *signature_b64 = NULL;
    size_t base_len = 0u;
    TamgaErrorCode result;

    if (key == NULL || request == NULL || out_envelope == NULL ||
        (body == NULL && body_len != 0u)) {
        return tamga_testing_null_argument();
    }
    *out_envelope = NULL;
    result = tamga_testing_check_request(request);
    if (result != TAMGA_OK) {
        return result;
    }
    if (!tamga_testing_signed_path(request->url, &path, &path_len)) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "the request URL carries no /v1/ path segment");
    }
    if (tamga_testing_key_id(key, kid) != TAMGA_OK) {
        return TAMGA_ERR_UNKNOWN;
    }
    content_digest = tamga_testing_digest_string(body, body_len);
    signature_input = tamga_testing_signature_input(has_body, created_unix, kid, request->nonce);
    if (content_digest != NULL && signature_input != NULL) {
        /* Everything after "sig1=", byte for byte: the signature parameters. */
        base =
            tamga_testing_signature_base(status, content_digest, request, path, path_len, has_body,
                                         &signature_input[sizeof("sig1=") - 1u], &base_len);
    }
    if (base == NULL) {
        result = tamga_testing_oom("signed response");
    } else {
        result = tamga_testing_sign(key, TAMGA_TESTING_CONTEXT_VALIDATION_RESPONSE,
                                    (const unsigned char *)base, base_len, signature);
    }
    if (result == TAMGA_OK) {
        signature_b64 = tamga_testing_base64(signature, sizeof(signature));
        *out_envelope = (signature_b64 != NULL)
                            ? tamga_testing_envelope(body, body_len, content_digest,
                                                     signature_input, signature_b64)
                            : NULL;
        if (*out_envelope == NULL) {
            result = tamga_testing_oom("signed response");
        }
    }
    tamga_string_free(signature_b64);
    tamga_string_free(base);
    tamga_string_free(signature_input);
    tamga_string_free(content_digest);
    return result;
}
