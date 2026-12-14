/*
 * request.c -- builds the offline activation request (module 21, section 19.2).
 *
 * The server hashes the text exactly as transmitted and parses the payload with
 * its own member order, so the payload is written member by member in the
 * contract's order. Every free-text member is checked here with the rules the
 * server applies, so a request that would be refused is never shown as a QR
 * code the customer then has to carry somewhere to find out.
 */
#include "offline/request.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "crypto/sha256.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/buf.h"
#include "util/hex.h"
#include "util/json.h"
#include "util/random.h"
#include "util/uuid.h"

#define TAMGA_OFFLINE_MAX_FINGERPRINT_BYTES 255u
#define TAMGA_OFFLINE_MAX_MACHINE_TEXT_BYTES 255u
#define TAMGA_OFFLINE_MAX_LABEL_BYTES 64u
#define TAMGA_OFFLINE_MAX_SDK_BYTES 64u
#define TAMGA_OFFLINE_MAX_CORES 2147483647

/* --- UTF-8 and the character categories --------------------------------- */

/*
 * Decodes one scalar value, strictly: no overlong form, no surrogate, nothing
 * above U+10FFFF. Returns the byte length, or 0 for a malformed sequence.
 */
static size_t utf8_next(const unsigned char *s, size_t len, uint32_t *out) {
    uint32_t cp;
    size_t need;
    size_t i;

    if (len == 0u) {
        return 0u;
    }
    if (s[0] < 0x80u) {
        *out = s[0];
        return 1u;
    }
    if (s[0] >= 0xC2u && s[0] <= 0xDFu) {
        need = 2u;
        cp = s[0] & 0x1Fu;
    } else if (s[0] >= 0xE0u && s[0] <= 0xEFu) {
        need = 3u;
        cp = s[0] & 0x0Fu;
    } else if (s[0] >= 0xF0u && s[0] <= 0xF4u) {
        need = 4u;
        cp = s[0] & 0x07u;
    } else {
        return 0u;
    }
    if (len < need) {
        return 0u;
    }
    for (i = 1u; i < need; i++) {
        if ((s[i] & 0xC0u) != 0x80u) {
            return 0u;
        }
        cp = (cp << 6) | (s[i] & 0x3Fu);
    }
    if ((need == 3u && cp < 0x800u) || (need == 4u && cp < 0x10000u) ||
        (cp >= 0xD800u && cp <= 0xDFFFu) || cp > 0x10FFFFu) {
        return 0u;
    }
    *out = cp;
    return need;
}

/*
 * General category Cf (format) as of Unicode 16 -- unchanged since 15, which
 * the server's check follows. The C library has no category tables, hence the
 * list; when the server's Unicode version moves, regenerate it from
 * UnicodeData.txt (the rows whose category field is Cf). The test sweeps every
 * code point against an independent copy.
 */
static const uint32_t TAMGA_FORMAT_RANGES[][2] = {
    {0x00ADu, 0x00ADu},   {0x0600u, 0x0605u},   {0x061Cu, 0x061Cu},   {0x06DDu, 0x06DDu},
    {0x070Fu, 0x070Fu},   {0x0890u, 0x0891u},   {0x08E2u, 0x08E2u},   {0x180Eu, 0x180Eu},
    {0x200Bu, 0x200Fu},   {0x202Au, 0x202Eu},   {0x2060u, 0x2064u},   {0x2066u, 0x206Fu},
    {0xFEFFu, 0xFEFFu},   {0xFFF9u, 0xFFFBu},   {0x110BDu, 0x110BDu}, {0x110CDu, 0x110CDu},
    {0x13430u, 0x1343Fu}, {0x1BCA0u, 0x1BCA3u}, {0x1D173u, 0x1D17Au}, {0xE0001u, 0xE0001u},
    {0xE0020u, 0xE007Fu},
};

/* Control (Cc), format (Cf), line separator (Zl) and paragraph separator (Zp). */
static bool is_forbidden(uint32_t cp) {
    size_t i;

    if (cp < 0x20u || (cp >= 0x7Fu && cp <= 0x9Fu) || cp == 0x2028u || cp == 0x2029u) {
        return true;
    }
    for (i = 0u; i < sizeof(TAMGA_FORMAT_RANGES) / sizeof(TAMGA_FORMAT_RANGES[0]); i++) {
        if (cp >= TAMGA_FORMAT_RANGES[i][0] && cp <= TAMGA_FORMAT_RANGES[i][1]) {
            return true;
        }
    }
    return false;
}

/* The White_Space property. The control characters among them are already
 * forbidden, so only the spaces that are not are listed. */
static bool is_space(uint32_t cp) {
    return cp == 0x20u || cp == 0xA0u || cp == 0x1680u || (cp >= 0x2000u && cp <= 0x200Au) ||
           cp == 0x202Fu || cp == 0x205Fu || cp == 0x3000u;
}

bool tamga_offline_text_is_acceptable(const char *text, size_t max_bytes) {
    const unsigned char *s = (const unsigned char *)text;
    size_t len;
    size_t at = 0u;
    bool any_non_space = false;

    if (text == NULL) {
        return false;
    }
    len = strlen(text);
    if (len == 0u || len > max_bytes) {
        return false;
    }
    while (at < len) {
        uint32_t cp = 0u;
        size_t step = utf8_next(s + at, len - at, &cp);

        if (step == 0u || is_forbidden(cp)) {
            return false;
        }
        if (!is_space(cp)) {
            any_non_space = true;
        }
        at += step;
    }
    return any_non_space;
}

/* Whether `text` holds a character that is not White_Space. */
static bool has_non_space(const char *text, size_t len) {
    const unsigned char *s = (const unsigned char *)text;
    size_t at = 0u;

    while (at < len) {
        uint32_t cp = 0u;
        size_t step = utf8_next(s + at, len - at, &cp);

        if (step == 0u) {
            return false;
        }
        if (!is_space(cp)) {
            return true;
        }
        at += step;
    }
    return false;
}

/* Valid UTF-8 of 1 to `max_bytes` bytes, with no other rule: the fingerprint is
 * free text on the online API too. */
static bool is_bounded_utf8(const char *text, size_t max_bytes) {
    const unsigned char *s = (const unsigned char *)text;
    size_t len;
    size_t at = 0u;

    if (text == NULL) {
        return false;
    }
    len = strlen(text);
    if (len == 0u || len > max_bytes) {
        return false;
    }
    while (at < len) {
        uint32_t cp = 0u;
        size_t step = utf8_next(s + at, len - at, &cp);

        if (step == 0u) {
            return false;
        }
        at += step;
    }
    return true;
}

/* --- small helpers ------------------------------------------------------- */

const char *tamga_offline_kind_name(TamgaOfflineKind kind) {
    switch (kind) {
    case TAMGA_OFFLINE_ACTIVATE:
        return "activate";
    case TAMGA_OFFLINE_RENEW:
        return "renew";
    case TAMGA_OFFLINE_DEACTIVATE:
        return "deactivate";
    default:
        return NULL;
    }
}

static char url_safe_char(char c) {
    if (c == '+') {
        return '-';
    }
    return (c == '/') ? '_' : c;
}

TamgaErrorCode tamga_offline_new_nonce(char out[TAMGA_OFFLINE_NONCE_LEN + 1u]) {
    unsigned char bytes[TAMGA_OFFLINE_NONCE_BYTES];
    char encoded[(((TAMGA_OFFLINE_NONCE_BYTES + 2u) / 3u) * 4u) + 1u];
    size_t i;

    if (!tamga_os_random(bytes, sizeof(bytes))) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN,
                               "the operating system's random number generator failed");
    }
    tamga_base64_encode(bytes, sizeof(bytes), encoded);
    tamga_secure_zero(bytes, sizeof(bytes));
    for (i = 0u; i < TAMGA_OFFLINE_NONCE_LEN; i++) {
        out[i] = url_safe_char(encoded[i]);
    }
    out[TAMGA_OFFLINE_NONCE_LEN] = '\0';
    return TAMGA_OK;
}

/* The standard-alphabet spelling of a base64url character. */
static char standard_char(char c) {
    if (c == '-') {
        return '+';
    }
    return (c == '_') ? '/' : c;
}

bool tamga_offline_nonce_is_canonical(const char *nonce, size_t len) {
    /* No allocation: an out-of-memory must never read as a malformed nonce, which
     * the state decoder would report as tampering. */
    char standard[TAMGA_OFFLINE_NONCE_LEN + 1u];
    unsigned char raw[TAMGA_OFFLINE_NONCE_LEN];
    size_t raw_len = 0u;
    size_t i;

    if (nonce == NULL || len != TAMGA_OFFLINE_NONCE_LEN) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        char c = nonce[i];

        if (c == '+' || c == '/' || c == '=') {
            return false;
        }
        standard[i] = standard_char(c);
    }
    standard[len] = '\0';
    return tamga_base64_decode(standard, len, raw, &raw_len) &&
           raw_len == TAMGA_OFFLINE_NONCE_BYTES;
}

/* A local failure to build the request: never the server's OFFLINE_REQUEST_INVALID. */
static TamgaErrorCode invalid(const char *what) {
    return tamga_error_set(TAMGA_ERR_OFFLINE_CONFIG_INVALID, "the offline request is invalid: %s",
                           what);
}

static TamgaErrorCode out_of_memory(void) {
    return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the offline request");
}

/* --- the machine members -------------------------------------------------- */

void tamga_offline_machine_info_init(TamgaOfflineMachineInfo *info) {
    if (info == NULL) {
        return;
    }
    memset(info, 0, sizeof(*info));
    info->struct_size = sizeof(*info);
}

static TamgaErrorCode check_machine(const TamgaOfflineMachineInfo *m) {
    const char *const texts[3] = {m->name, m->hostname, m->platform};
    size_t i;

    if (m->struct_size < sizeof(*m)) {
        return invalid("the machine info's struct_size is not set; call "
                       "tamga_offline_machine_info_init() first");
    }
    for (i = 0u; i < 3u; i++) {
        if (texts[i] != NULL &&
            !tamga_offline_text_is_acceptable(texts[i], TAMGA_OFFLINE_MAX_MACHINE_TEXT_BYTES)) {
            return invalid("a machine text member is empty, too long, blank or holds a control, "
                           "format or separator character");
        }
    }
    if (m->has_cores && (m->cores < 0 || m->cores > TAMGA_OFFLINE_MAX_CORES)) {
        return invalid("machine cores is negative or does not fit 32 bits");
    }
    if (m->has_memory && m->memory < 0) {
        return invalid("machine memory is negative");
    }
    if (m->has_disk && m->disk < 0) {
        return invalid("machine disk is negative");
    }
    return TAMGA_OK;
}

/* Adds `value` as a string member when it is set. False on allocation failure. */
static bool set_string(TamgaJson *object, const char *key, const char *value) {
    TamgaJson *item = tamga_json_new_string(value, strlen(value));

    if (item == NULL) {
        return false;
    }
    /* The object owns `item` whether or not the set succeeds. */
    return tamga_json_object_set(object, key, item);
}

static bool set_int(TamgaJson *object, const char *key, int64_t value) {
    TamgaJson *item = tamga_json_new_int(value);

    if (item == NULL) {
        return false;
    }
    /* The object owns `item` whether or not the set succeeds. */
    return tamga_json_object_set(object, key, item);
}

static bool set_null(TamgaJson *object, const char *key) {
    TamgaJson *item = tamga_json_new_null();

    if (item == NULL) {
        return false;
    }
    /* The object owns `item` whether or not the set succeeds. */
    return tamga_json_object_set(object, key, item);
}

/* Takes ownership of `child` in every case. */
static bool set_object(TamgaJson *object, const char *key, TamgaJson *child) {
    return tamga_json_object_set(object, key, child);
}

static TamgaJson *machine_json(const TamgaOfflineMachineInfo *m) {
    TamgaJson *obj = tamga_json_new_object();

    if (obj == NULL) {
        return NULL;
    }
    if (m != NULL && ((m->name != NULL && !set_string(obj, "name", m->name)) ||
                      (m->hostname != NULL && !set_string(obj, "hostname", m->hostname)) ||
                      (m->platform != NULL && !set_string(obj, "platform", m->platform)) ||
                      (m->has_cores && !set_int(obj, "cores", m->cores)) ||
                      (m->has_memory && !set_int(obj, "memory", m->memory)) ||
                      (m->has_disk && !set_int(obj, "disk", m->disk)))) {
        tamga_json_free(obj);
        return NULL;
    }
    return obj;
}

static TamgaJson *meta_json(const char *scheme, const char *source) {
    TamgaJson *obj = tamga_json_new_object();

    if (obj == NULL) {
        return NULL;
    }
    if (!set_string(obj, "scheme", scheme) ||
        (source != NULL && !set_string(obj, "source", source))) {
        tamga_json_free(obj);
        return NULL;
    }
    return obj;
}

bool tamga_offline_fingerprint_is_acceptable(const char *fingerprint) {
    return is_bounded_utf8(fingerprint, TAMGA_OFFLINE_MAX_FINGERPRINT_BYTES);
}

/* --- encoding -------------------------------------------------------------- */

static void hex_of_prefix(const unsigned char *bytes, size_t n, char *out) {
    tamga_hex_encode(bytes, n, out);
}

TamgaErrorCode tamga_offline_request_wrap(TamgaOfflineKind kind, const char *text,
                                          const char *nonce, const char *account_id,
                                          const char *fingerprint, const char *page_base_url,
                                          TamgaOfflineRequest **out) {
    TamgaOfflineRequest *req;
    const char *kind_name = tamga_offline_kind_name(kind);
    unsigned char hash[TAMGA_SHA256_DIGEST_LEN];
    char account[TAMGA_UUID_STRING_SIZE];
    char prefix[9];
    size_t text_len;
    size_t name_len;

    if (out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out = NULL;
    if (kind_name == NULL || text == NULL || nonce == NULL || account_id == NULL ||
        fingerprint == NULL || !tamga_uuid_normalize(account_id, account) ||
        strlen(nonce) != TAMGA_OFFLINE_NONCE_LEN) {
        return invalid("a request needs its kind, text, nonce, account and fingerprint");
    }
    text_len = strlen(text);
    req = (TamgaOfflineRequest *)tamga_calloc(1u, sizeof(*req));
    if (req == NULL) {
        return out_of_memory();
    }
    req->kind = kind;
    req->text_len = text_len;
    req->text = (char *)tamga_malloc(text_len + 1u);
    req->file_bytes = (unsigned char *)tamga_malloc(text_len + 1u);
    name_len = strlen("tamga--.req") + strlen(kind_name) + 8u + 1u;
    req->file_name = (char *)tamga_malloc(name_len);
    if (req->text == NULL || req->file_bytes == NULL || req->file_name == NULL) {
        tamga_offline_request_free(req);
        return out_of_memory();
    }
    memcpy(req->text, text, text_len + 1u);
    memcpy(req->file_bytes, text, text_len);
    req->file_bytes[text_len] = '\n';
    memcpy(req->nonce, nonce, TAMGA_OFFLINE_NONCE_LEN + 1u);

    tamga_sha256(text, text_len, hash);
    tamga_hex_encode(hash, sizeof(hash), req->digest);
    tamga_sha256(fingerprint, strlen(fingerprint), hash);
    hex_of_prefix(hash, 4u, prefix);
    (void)snprintf(req->file_name, name_len, "tamga-%s-%s.req", kind_name, prefix);

    if (page_base_url != NULL) {
        size_t base_len = strlen(page_base_url);
        size_t url_cap;

        while (base_len > 0u && page_base_url[base_len - 1u] == '/') {
            base_len--;
        }
        url_cap =
            base_len + 1u + (TAMGA_UUID_STRING_SIZE - 1u) + strlen("/activate#r=") + text_len + 1u;
        req->url = (char *)tamga_malloc(url_cap);
        if (req->url == NULL) {
            tamga_offline_request_free(req);
            return out_of_memory();
        }
        (void)snprintf(req->url, url_cap, "%.*s/%s/activate#r=%s", (int)base_len, page_base_url,
                       account, text);
    }
    *out = req;
    return TAMGA_OK;
}

static bool is_uuid(const char *text, char out[TAMGA_UUID_STRING_SIZE]) {
    return text != NULL && tamga_uuid_normalize(text, out);
}

/* The JSON payload in wire order. NULL on allocation failure. */
static TamgaJson *payload_json(const TamgaOfflineRequestInputs *in, const char *account,
                               const char *product, const char *license, const char *machine_id) {
    TamgaJson *root = tamga_json_new_object();
    TamgaJson *meta = NULL;
    TamgaJson *machine = NULL;
    bool ok;

    if (root == NULL) {
        return NULL;
    }
    meta = meta_json(in->scheme, in->source);
    machine = machine_json(in->machine);
    if (meta == NULL || machine == NULL) {
        tamga_json_free(meta);
        tamga_json_free(machine);
        tamga_json_free(root);
        return NULL;
    }
    ok = set_int(root, "v", 1) && set_string(root, "kind", tamga_offline_kind_name(in->kind)) &&
         set_string(root, "account_id", account) && set_string(root, "product_id", product) &&
         (license != NULL ? set_string(root, "license_id", license)
                          : set_null(root, "license_id")) &&
         (machine_id != NULL ? set_string(root, "machine_id", machine_id)
                             : set_null(root, "machine_id")) &&
         set_string(root, "fingerprint", in->fingerprint);
    /* set_object takes `meta` and `machine` even when it fails; what it was never
     * given is still ours. */
    if (ok) {
        ok = set_object(root, "fingerprint_meta", meta);
        meta = NULL;
    }
    if (ok) {
        ok = set_object(root, "machine", machine);
        machine = NULL;
    }
    ok = ok && set_string(root, "nonce", in->nonce) && set_int(root, "iat", in->iat) &&
         set_string(root, "sdk", in->sdk);
    if (!ok) {
        tamga_json_free(meta);
        tamga_json_free(machine);
        tamga_json_free(root);
        return NULL;
    }
    return root;
}

TamgaErrorCode tamga_offline_request_encode(const TamgaOfflineRequestInputs *in,
                                            const char *page_base_url, TamgaOfflineRequest **out) {
    char account[TAMGA_UUID_STRING_SIZE];
    char product[TAMGA_UUID_STRING_SIZE];
    char license[TAMGA_UUID_STRING_SIZE];
    char machine_id[TAMGA_UUID_STRING_SIZE];
    TamgaErrorCode code;
    TamgaJson *payload;
    char *json;
    size_t json_len = 0u;
    char *b64;
    TamgaBuf text;
    size_t i;
    const char *sdk_slash;
    size_t sdk_len;
    char *text_str;
    size_t text_len = 0u;

    if (in == NULL || out == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out = NULL;
    if (tamga_offline_kind_name(in->kind) == NULL) {
        return invalid("the request kind is not one this library knows");
    }
    if (!is_uuid(in->account_id, account) || !is_uuid(in->product_id, product)) {
        return invalid("the account or product identifier is not a UUID");
    }
    if ((in->license_id != NULL && !is_uuid(in->license_id, license)) ||
        (in->machine_id != NULL && !is_uuid(in->machine_id, machine_id))) {
        return invalid("the licence or machine identifier is not a UUID");
    }
    if (!is_bounded_utf8(in->fingerprint, TAMGA_OFFLINE_MAX_FINGERPRINT_BYTES)) {
        return invalid("the fingerprint is empty, longer than 255 bytes or not UTF-8");
    }
    if (!tamga_offline_text_is_acceptable(in->sdk, TAMGA_OFFLINE_MAX_SDK_BYTES)) {
        return invalid("the sdk identifier is empty, too long or holds a forbidden character");
    }
    sdk_slash = strchr(in->sdk, '/');
    sdk_len = strlen(in->sdk);
    /* Each part holds a real character: a name or a version of blanks is none. */
    if (sdk_slash == NULL || !has_non_space(in->sdk, (size_t)(sdk_slash - in->sdk)) ||
        !has_non_space(sdk_slash + 1, sdk_len - (size_t)(sdk_slash - in->sdk) - 1u)) {
        return invalid("the sdk identifier is not <name>/<version>");
    }
    if (in->machine != NULL) {
        code = check_machine(in->machine);
        if (code != TAMGA_OK) {
            return code;
        }
    }
    if (!tamga_offline_text_is_acceptable(in->scheme, TAMGA_OFFLINE_MAX_LABEL_BYTES)) {
        return invalid("the fingerprint scheme is empty, too long or holds a forbidden character");
    }
    if (in->source != NULL &&
        !tamga_offline_text_is_acceptable(in->source, TAMGA_OFFLINE_MAX_LABEL_BYTES)) {
        return invalid("the fingerprint source is empty, too long or holds a forbidden character");
    }
    if (in->nonce == NULL || !tamga_offline_nonce_is_canonical(in->nonce, strlen(in->nonce))) {
        return invalid("the nonce is not 43 canonical base64url characters");
    }

    payload = payload_json(in, account, product, in->license_id != NULL ? license : NULL,
                           in->machine_id != NULL ? machine_id : NULL);
    if (payload == NULL) {
        return out_of_memory();
    }
    json = tamga_json_write(payload, &json_len);
    tamga_json_free(payload);
    if (json == NULL) {
        return out_of_memory();
    }
    b64 = tamga_base64_encode_alloc((const unsigned char *)json, json_len);
    tamga_free(json);
    if (b64 == NULL) {
        return out_of_memory();
    }
    /* base64url without padding. */
    tamga_buf_init(&text);
    tamga_buf_append_str(&text, TAMGA_OFFLINE_REQUEST_PREFIX);
    for (i = 0u; b64[i] != '\0' && b64[i] != '='; i++) {
        tamga_buf_append_byte(&text, (unsigned char)url_safe_char(b64[i]));
    }
    tamga_free(b64);
    text_str = tamga_buf_detach_string(&text, &text_len);
    if (text_str == NULL) {
        tamga_buf_free(&text); /* a failed detach leaves the buffer's memory with the caller */
        return out_of_memory();
    }
    if (text_len > TAMGA_OFFLINE_MAX_REQUEST_BYTES) {
        tamga_free(text_str);
        return tamga_error_set(
            TAMGA_ERR_OFFLINE_REQUEST_TOO_LARGE,
            "the offline request is invalid: the request is longer than 1536 bytes; shorten the "
            "machine text");
    }
    code = tamga_offline_request_wrap(in->kind, text_str, in->nonce, account, in->fingerprint,
                                      page_base_url, out);
    tamga_free(text_str);
    return code;
}

/* --- public accessors -------------------------------------------------------- */

void tamga_offline_request_free(TamgaOfflineRequest *request) {
    if (request == NULL) {
        return;
    }
    tamga_free(request->text);
    tamga_free(request->file_name);
    tamga_free(request->file_bytes);
    tamga_free(request->url);
    tamga_free(request);
}

TamgaOfflineKind tamga_offline_request_kind(const TamgaOfflineRequest *request) {
    return request != NULL ? request->kind : TAMGA_OFFLINE_ACTIVATE;
}

const char *tamga_offline_request_text(const TamgaOfflineRequest *request) {
    return request != NULL ? request->text : NULL;
}

const char *tamga_offline_request_file_name(const TamgaOfflineRequest *request) {
    return request != NULL ? request->file_name : NULL;
}

const unsigned char *tamga_offline_request_file_bytes(const TamgaOfflineRequest *request,
                                                      size_t *out_len) {
    if (out_len != NULL) {
        *out_len = (request != NULL) ? request->text_len + 1u : 0u;
    }
    return request != NULL ? request->file_bytes : NULL;
}

const char *tamga_offline_request_url(const TamgaOfflineRequest *request) {
    return request != NULL ? request->url : NULL;
}

const char *tamga_offline_request_nonce(const TamgaOfflineRequest *request) {
    return request != NULL ? request->nonce : NULL;
}

const char *tamga_offline_request_digest(const TamgaOfflineRequest *request) {
    return request != NULL ? request->digest : NULL;
}
