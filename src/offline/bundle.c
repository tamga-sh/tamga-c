/*
 * bundle.c -- reads a `.tamga` bundle: armour, envelope, signature, payload.
 *
 * Unknown members are tolerated in the envelope and in the payload. The
 * signature covers `enc` as a string, so a member the server adds later cannot
 * be smuggled in, and a deployed SDK keeps working when one appears. Only
 * duplicate keys are refused: a member that appears twice has no single value.
 */
#include "offline/bundle.h"

#include <string.h>

#include "checkout/key_set.h"
#include "crypto/ml_dsa.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/buf.h"
#include "util/json.h"

static const char TAMGA_BUNDLE_ALG[] = "base64+ml-dsa-87";
static const char TAMGA_BUNDLE_RESOURCE_TYPE[] = "offline-bundles";

typedef enum Failure { FAIL_NONE = 0, FAIL_INVALID, FAIL_MEMORY } Failure;

static bool is_ascii_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static TamgaErrorCode finish(Failure failure) {
    if (failure == FAIL_MEMORY) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the offline bundle");
    }
    return tamga_error_set(TAMGA_ERR_OFFLINE_BUNDLE_INVALID, "%s",
                           TAMGA_OFFLINE_BUNDLE_INVALID_MESSAGE);
}

/* The armour body with every ASCII whitespace byte removed, as a new string. */
static Failure armour_body(const char *text, size_t len, char **out, size_t *out_len) {
    static const char HEADER[] = TAMGA_OFFLINE_BUNDLE_PEM_HEADER;
    static const char FOOTER[] = TAMGA_OFFLINE_BUNDLE_PEM_FOOTER;
    const size_t header_len = sizeof(HEADER) - 1u;
    const size_t footer_len = sizeof(FOOTER) - 1u;
    size_t start = 0u;
    size_t end = len;
    char *body;
    size_t used = 0u;
    size_t i;

    while (start < end && is_ascii_space(text[start])) {
        start++;
    }
    while (end > start && is_ascii_space(text[end - 1u])) {
        end--;
    }
    if (end - start < header_len + footer_len || memcmp(text + start, HEADER, header_len) != 0 ||
        memcmp(text + end - footer_len, FOOTER, footer_len) != 0) {
        return FAIL_INVALID;
    }
    start += header_len;
    end -= footer_len;
    body = (char *)tamga_malloc((end - start) + 1u);
    if (body == NULL) {
        return FAIL_MEMORY;
    }
    for (i = start; i < end; i++) {
        if (!is_ascii_space(text[i])) {
            body[used++] = text[i];
        }
    }
    body[used] = '\0';
    *out = body;
    *out_len = used;
    return FAIL_NONE;
}

/* A string member that has no embedded NUL, or NULL. */
static const char *member_string(const TamgaJson *object, const char *key, size_t *out_len) {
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

static bool is_lower_hex(const char *s, size_t len) {
    size_t i;

    for (i = 0u; i < len; i++) {
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) {
            return false;
        }
    }
    return true;
}

static char *duplicate(const char *s, size_t len) {
    char *copy = (char *)tamga_malloc(len + 1u);

    if (copy != NULL) {
        memcpy(copy, s, len);
        copy[len] = '\0';
    }
    return copy;
}

/* Reads a UUID member in any accepted spelling and writes the canonical one. */
static bool member_uuid(const TamgaJson *object, const char *key,
                        char out[TAMGA_UUID_STRING_SIZE]) {
    const char *value = member_string(object, key, NULL);

    return value != NULL && tamga_uuid_normalize(value, out);
}

/* Fills `b` from the verified payload. */
static Failure read_payload(const TamgaJson *root, TamgaOfflineBundle *b) {
    const TamgaJson *data = tamga_json_object_get(root, "data");
    const TamgaJson *meta = tamga_json_object_get(root, "meta");
    const TamgaJson *attrs = tamga_json_object_get(data, "attributes");
    const char *type;
    const char *kind;
    const char *value;
    char data_id[TAMGA_UUID_STRING_SIZE];
    size_t len = 0u;
    const TamgaJson *exp;

    if (tamga_json_type(root) != TAMGA_JSON_OBJECT || tamga_json_type(data) != TAMGA_JSON_OBJECT ||
        tamga_json_type(meta) != TAMGA_JSON_OBJECT || tamga_json_type(attrs) != TAMGA_JSON_OBJECT) {
        return FAIL_INVALID;
    }
    type = member_string(data, "type", NULL);
    if (type == NULL || strcmp(type, TAMGA_BUNDLE_RESOURCE_TYPE) != 0) {
        return FAIL_INVALID;
    }
    if (!member_uuid(data, "id", data_id) || !member_uuid(meta, "jti", b->jti) ||
        strcmp(data_id, b->jti) != 0) {
        return FAIL_INVALID;
    }
    kind = member_string(attrs, "kind", NULL);
    if (kind == NULL) {
        return FAIL_INVALID;
    }
    /* A bundle answers an activation or a renewal; there is none for a
     * deactivation. */
    if (strcmp(kind, "activate") == 0) {
        b->kind = TAMGA_OFFLINE_ACTIVATE;
    } else if (strcmp(kind, "renew") == 0) {
        b->kind = TAMGA_OFFLINE_RENEW;
    } else {
        return FAIL_INVALID;
    }
    if (!member_uuid(attrs, "account_id", b->account_id) ||
        !member_uuid(attrs, "product_id", b->product_id) ||
        !member_uuid(attrs, "license_id", b->license_id) ||
        !member_uuid(attrs, "machine_id", b->machine_id)) {
        return FAIL_INVALID;
    }
    value = member_string(attrs, "request_nonce", &len);
    if (value == NULL || !tamga_offline_nonce_is_canonical(value, len)) {
        return FAIL_INVALID;
    }
    memcpy(b->request_nonce, value, len + 1u);
    value = member_string(attrs, "request_digest", &len);
    if (value == NULL || len != TAMGA_OFFLINE_DIGEST_LEN || !is_lower_hex(value, len)) {
        return FAIL_INVALID;
    }
    memcpy(b->request_digest, value, len + 1u);

    if (!tamga_json_int_literal(tamga_json_object_get(meta, "iat"), &b->iat) || b->iat < 0) {
        return FAIL_INVALID;
    }
    exp = tamga_json_object_get(meta, "exp");
    if (exp != NULL && !tamga_json_is_null(exp)) {
        if (!tamga_json_int_literal(exp, &b->exp) || b->exp <= b->iat) {
            return FAIL_INVALID;
        }
        b->has_exp = true;
    }

    value = member_string(meta, "kid", &len);
    if (value == NULL) {
        return FAIL_INVALID;
    }
    b->kid = duplicate(value, len);
    value = member_string(attrs, "fingerprint", &len);
    if (value == NULL || len == 0u) {
        return b->kid == NULL ? FAIL_MEMORY : FAIL_INVALID;
    }
    b->fingerprint = duplicate(value, len);
    value = member_string(attrs, "license_file", &len);
    if (value == NULL || len == 0u) {
        return FAIL_INVALID;
    }
    b->license_file = duplicate(value, len);
    b->license_file_len = len;
    value = member_string(attrs, "machine_file", &len);
    if (value == NULL || len == 0u) {
        return FAIL_INVALID;
    }
    b->machine_file = duplicate(value, len);
    b->machine_file_len = len;
    if (b->kid == NULL || b->fingerprint == NULL || b->license_file == NULL ||
        b->machine_file == NULL) {
        return FAIL_MEMORY;
    }
    return FAIL_NONE;
}

/* The armoured bundle as the issuer wrote it and nothing more: the signed `enc`
 * and `sig`, re-wrapped. Unknown members and padding are not signed, so they are
 * not kept (A29). `enc` and `sig` decoded as base64, so they hold no character
 * that needs escaping. */
static Failure canonical_armour(const char *enc, size_t enc_len, const char *sig, size_t sig_len,
                                TamgaOfflineBundle *bundle) {
    TamgaBuf json;
    TamgaBuf armour;
    char *encoded;
    Failure failure = FAIL_MEMORY;

    tamga_buf_init(&json);
    tamga_buf_append_fmt(&json, "{\"enc\":\"%.*s\",\"sig\":\"%.*s\",\"alg\":\"%s\"}", (int)enc_len,
                         enc, (int)sig_len, sig, TAMGA_BUNDLE_ALG);
    if (json.failed) {
        tamga_buf_free(&json);
        return FAIL_MEMORY;
    }
    encoded = tamga_base64_encode_alloc((const unsigned char *)json.data, json.len);
    tamga_buf_free(&json);
    if (encoded == NULL) {
        return FAIL_MEMORY;
    }
    tamga_buf_init(&armour);
    tamga_buf_append_fmt(&armour, "%s\n%s\n%s\n", TAMGA_OFFLINE_BUNDLE_PEM_HEADER, encoded,
                         TAMGA_OFFLINE_BUNDLE_PEM_FOOTER);
    tamga_free(encoded);
    bundle->canonical = tamga_buf_detach_string(&armour, &bundle->canonical_len);
    tamga_buf_free(&armour);
    if (bundle->canonical != NULL) {
        failure = FAIL_NONE;
    }
    return failure;
}

static Failure open_inner(const char *text, size_t len, const TamgaSigningKeySet *keys,
                          TamgaOfflineKeyUse key_use, TamgaOfflineBundle *bundle) {
    Failure failure = FAIL_INVALID;
    char *body = NULL;
    size_t body_len = 0u;
    unsigned char *envelope_bytes = NULL;
    size_t envelope_len = 0u;
    TamgaJson *envelope = NULL;
    unsigned char *sig = NULL;
    size_t sig_len = 0u;
    unsigned char *payload_bytes = NULL;
    size_t payload_len = 0u;
    TamgaJson *payload = NULL;
    TamgaBase64Failure b64_failure = TAMGA_BASE64_FAILURE_MALFORMED;
    const char *parse_error = NULL;
    const char *enc;
    const char *sig_text;
    const char *alg;
    size_t enc_len = 0u;
    size_t sig_text_len = 0u;
    TamgaErrorCode verdict;

    failure = armour_body(text, len, &body, &body_len);
    if (failure != FAIL_NONE) {
        return failure;
    }
    failure = FAIL_INVALID;
    envelope_bytes =
        tamga_base64_decode_padded_alloc_why(body, body_len, &envelope_len, &b64_failure);
    if (envelope_bytes == NULL) {
        failure = (b64_failure == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) ? FAIL_MEMORY : FAIL_INVALID;
        goto done;
    }
    envelope = tamga_json_parse_unique((const char *)envelope_bytes, envelope_len, &parse_error);
    if (envelope == NULL) {
        failure = tamga_json_error_is_out_of_memory(parse_error) ? FAIL_MEMORY : FAIL_INVALID;
        goto done;
    }
    if (tamga_json_type(envelope) != TAMGA_JSON_OBJECT) {
        goto done;
    }
    enc = member_string(envelope, "enc", &enc_len);
    sig_text = member_string(envelope, "sig", &sig_text_len);
    alg = member_string(envelope, "alg", NULL);
    if (enc == NULL || sig_text == NULL || alg == NULL || strcmp(alg, TAMGA_BUNDLE_ALG) != 0) {
        goto done;
    }
    sig = tamga_base64_decode_padded_alloc_why(sig_text, sig_text_len, &sig_len, &b64_failure);
    if (sig == NULL) {
        failure = (b64_failure == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) ? FAIL_MEMORY : FAIL_INVALID;
        goto done;
    }
    /* Nothing of `enc` is decoded unless a trusted key vouched for its bytes. */
    verdict = (key_use == TAMGA_OFFLINE_KEYS_IMPORT)
                  ? tamga_key_set_verify_live(keys, TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE,
                                              (const unsigned char *)enc, enc_len, sig, sig_len,
                                              "offline bundle")
                  : tamga_key_set_verify(keys, TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE,
                                         (const unsigned char *)enc, enc_len, sig, sig_len,
                                         "offline bundle");
    if (verdict != TAMGA_OK) {
        failure = (verdict == TAMGA_ERR_OUT_OF_MEMORY) ? FAIL_MEMORY : FAIL_INVALID;
        goto done;
    }
    payload_bytes = tamga_base64_decode_padded_alloc_why(enc, enc_len, &payload_len, &b64_failure);
    if (payload_bytes == NULL) {
        failure = (b64_failure == TAMGA_BASE64_FAILURE_OUT_OF_MEMORY) ? FAIL_MEMORY : FAIL_INVALID;
        goto done;
    }
    payload = tamga_json_parse_unique((const char *)payload_bytes, payload_len, &parse_error);
    if (payload == NULL) {
        failure = tamga_json_error_is_out_of_memory(parse_error) ? FAIL_MEMORY : FAIL_INVALID;
        goto done;
    }
    failure = read_payload(payload, bundle);
    if (failure == FAIL_NONE) {
        failure = canonical_armour(enc, enc_len, sig_text, sig_text_len, bundle);
    }

done:
    tamga_free(body);
    tamga_free(envelope_bytes);
    tamga_json_free(envelope);
    tamga_free(sig);
    tamga_secure_free(payload_bytes, payload_len);
    tamga_json_free(payload);
    return failure;
}

TamgaErrorCode tamga_offline_bundle_open(const char *text, size_t len,
                                         const TamgaSigningKeySet *keys, TamgaOfflineKeyUse key_use,
                                         TamgaOfflineBundle **out) {
    TamgaOfflineBundle *bundle;
    Failure failure;

    if (out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out = NULL;
    if (text == NULL || keys == NULL || len > TAMGA_OFFLINE_MAX_BUNDLE_BYTES) {
        return finish(FAIL_INVALID);
    }
    bundle = (TamgaOfflineBundle *)tamga_calloc(1u, sizeof(*bundle));
    if (bundle == NULL) {
        return finish(FAIL_MEMORY);
    }
    failure = open_inner(text, len, keys, key_use, bundle);
    if (failure != FAIL_NONE) {
        tamga_offline_bundle_free(bundle);
        return finish(failure);
    }
    *out = bundle;
    return TAMGA_OK;
}

#if defined(TAMGA_FUZZ_ENTRY)
/* Compiled only into the fuzz library (tests/fuzz/CMakeLists.txt), never into the
 * shipped one: the payload reader with the signature taken away. Behind a real
 * signature a fuzzer cannot reach it, and it is the code that reads attacker-shaped
 * JSON the moment an issuer's key signs something odd. */
TamgaErrorCode tamga_offline_bundle_read_payload_unsigned(const char *json, size_t len,
                                                          TamgaOfflineBundle **out);

TamgaErrorCode tamga_offline_bundle_read_payload_unsigned(const char *json, size_t len,
                                                          TamgaOfflineBundle **out) {
    TamgaOfflineBundle *bundle;
    TamgaJson *payload;
    const char *parse_error = NULL;
    Failure failure;

    if (json == NULL || out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out = NULL;
    payload = tamga_json_parse_unique(json, len, &parse_error);
    if (payload == NULL) {
        return finish(tamga_json_error_is_out_of_memory(parse_error) ? FAIL_MEMORY : FAIL_INVALID);
    }
    bundle = (TamgaOfflineBundle *)tamga_calloc(1u, sizeof(*bundle));
    if (bundle == NULL) {
        tamga_json_free(payload);
        return finish(FAIL_MEMORY);
    }
    failure = read_payload(payload, bundle);
    tamga_json_free(payload);
    if (failure != FAIL_NONE) {
        tamga_offline_bundle_free(bundle);
        return finish(failure);
    }
    *out = bundle;
    return TAMGA_OK;
}
#endif

void tamga_offline_bundle_free(TamgaOfflineBundle *bundle) {
    if (bundle == NULL) {
        return;
    }
    tamga_free(bundle->kid);
    tamga_secure_free(bundle->fingerprint,
                      bundle->fingerprint != NULL ? strlen(bundle->fingerprint) : 0u);
    tamga_free(bundle->license_file);
    tamga_free(bundle->machine_file);
    tamga_free(bundle->canonical);
    tamga_free(bundle);
}
