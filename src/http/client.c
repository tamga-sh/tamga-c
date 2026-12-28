/*
 * nanosleep and getpid are POSIX, and glibc hides both under a strict -std=c11
 * (which defines __STRICT_ANSI__) unless a feature-test macro asks for them.
 * Apple's headers expose them regardless, so a macOS-only build never notices
 * -- this file did not compile on Linux at all until this was added.
 *
 * It has to precede every include, this file's own header included, because a
 * feature-test macro only takes effect before the first system header is
 * pulled in.
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
/* A leading underscore makes this a reserved identifier, which clang-tidy
 * flags -- correctly in general, and unavoidably here: defining the macro is
 * the only sanctioned way to request a POSIX feature set. It is kept in the
 * source rather than passed from CMake so the file is still correct when
 * compiled outside this build system. */
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) */
#define _POSIX_C_SOURCE 199309L
#endif

#include "http/client.h"
#include "http/response_signature.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#include <unistd.h>
#endif

#include "checkout/key_set.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/buf.h"
#include "util/uuid.h"

/* --- small platform helpers --------------------------------------------- */

static void tamga_sleep_ms(unsigned int milliseconds) {
#if defined(_WIN32)
    Sleep((DWORD)milliseconds);
#else
    struct timespec request;
    request.tv_sec = (time_t)(milliseconds / 1000u);
    request.tv_nsec = (long)((milliseconds % 1000u) * 1000000u);
    (void)nanosleep(&request, NULL);
#endif
}

static unsigned long tamga_process_id(void) {
#if defined(_WIN32)
    return (unsigned long)GetCurrentProcessId();
#else
    return (unsigned long)getpid();
#endif
}

/* --- headers and versions ------------------------------------------------ */

char *tamga_sanitize_api_version(const char *version) {
    TamgaBuf buf;
    size_t i;
    size_t kept = 0u;

    if (version == NULL) {
        return NULL;
    }
    tamga_buf_init(&buf);
    for (i = 0u; version[i] != '\0' && kept < 32u; i++) {
        char c = version[i];
        bool allowed = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                       c == '.' || c == '-';
        if (allowed) {
            tamga_buf_append_byte(&buf, (unsigned char)c);
            kept++;
        }
    }
    {
        char *result = tamga_buf_detach_string(&buf, NULL);
        tamga_buf_free(&buf);
        return result;
    }
}

bool tamga_header_value_is_safe(const char *value) {
    size_t i;

    if (value == NULL) {
        return false;
    }
    for (i = 0u; value[i] != '\0'; i++) {
        if (value[i] == '\r' || value[i] == '\n') {
            return false;
        }
    }
    return true;
}

/*
 * The three routes the server signs: validate-key, validate by id and
 * quick-validate. Matched by the path's tail like the retry list below, so a
 * path built against a different prefix still counts.
 */
#define TAMGA_ACCEPT_SIGNATURE_PREFIX "algorithm=\"ml-dsa-87\"; nonce=\""

static bool tamga_request_is_validation(const char *method, const char *path) {
    static const char by_id[] = "/actions/validate";
    static const char by_key[] = "/licenses/actions/validate-key";
    size_t path_len;

    if (method == NULL || path == NULL) {
        return false;
    }
    path_len = strlen(path);
    if (strcmp(method, "POST") == 0 && path_len >= sizeof(by_key) - 1u &&
        strcmp(&path[path_len - (sizeof(by_key) - 1u)], by_key) == 0) {
        return true;
    }
    return (strcmp(method, "POST") == 0 || strcmp(method, "GET") == 0) &&
           path_len >= sizeof(by_id) - 1u &&
           strcmp(&path[path_len - (sizeof(by_id) - 1u)], by_id) == 0;
}

bool tamga_request_is_retryable(const char *method, const char *path) {
    /*
     * `/actions/ping-heartbeat` and `/actions/reset-heartbeat` are listed
     * explicitly and are not covered by `/actions/ping`: matching is by whole
     * suffix, so `/actions/ping` matches only the process ping route.
     *
     * Both heartbeat actions are bare idempotent state writes -- the server's
     * ping is an unconditional `last_heartbeat_at = NOW()` with no seat cost
     * and no resurrection check -- so repeating one is unconditionally safe.
     * Leaving them out was the more dangerous choice: the rate limiter keys
     * on the route pattern rather than the caller, so an entire fleet shares
     * one bucket on `/actions/ping-heartbeat` and throttles itself, and a
     * heartbeat dropped on a 429 is a machine the server culls.
     */
    static const char *const retryable_suffixes[] = {
        "/actions/validate",        "/actions/validate-key", "/actions/check-in",
        "/actions/check-out",       "/actions/ping",         "/actions/ping-heartbeat",
        "/actions/reset-heartbeat",
    };
    size_t i;
    size_t path_len;

    if (method == NULL || path == NULL) {
        return false;
    }
    if (strcmp(method, "GET") == 0) {
        return true;
    }
    if (strcmp(method, "POST") != 0) {
        return false;
    }

    path_len = strlen(path);
    for (i = 0u; i < (sizeof(retryable_suffixes) / sizeof(retryable_suffixes[0])); i++) {
        size_t suffix_len = strlen(retryable_suffixes[i]);
        if (path_len >= suffix_len &&
            strcmp(&path[path_len - suffix_len], retryable_suffixes[i]) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Deterministic per-process jitter, 0-999 ms.
 *
 * Derived from the process id and the attempt number rather than from an RNG:
 * different processes get different offsets, which is the property that
 * matters, while one process stays predictable enough to reason about in a
 * log. It also keeps the library free of a random-number dependency it needs
 * for nothing else.
 */
static unsigned int tamga_retry_jitter_ms(unsigned int attempt) {
    uint64_t seed = (uint64_t)tamga_process_id() * 2654435761ull;
    seed += (uint64_t)attempt * 40503ull;
    return (unsigned int)(seed % 1000ull);
}

unsigned int tamga_retry_delay_ms(unsigned int attempt, int64_t retry_after_seconds) {
    unsigned int base;

    if (retry_after_seconds > 0) {
        if (retry_after_seconds > 60) {
            retry_after_seconds = 60;
        }
        return (unsigned int)(retry_after_seconds * 1000);
    }
    /* 1, 2, 4, 8, 16, 32 seconds, then flat. */
    base = 1u << ((attempt > 5u) ? 5u : attempt);
    return (base * 1000u) + tamga_retry_jitter_ms(attempt);
}

/* --- response ------------------------------------------------------------ */

static void tamga_response_release(TamgaResponse *response) {
    size_t i;

    if (response == NULL) {
        return;
    }
    tamga_secure_free(response->body, response->body_len);
    tamga_json_free(response->json);
    for (i = 0u; i < response->header_count; i++) {
        tamga_free(response->headers[i].name);
        tamga_free(response->headers[i].value);
    }
    tamga_free(response->headers);
    tamga_string_free(response->api_error_code);
    tamga_secure_free(response, sizeof(*response));
}

void tamga_response_free(TamgaResponse *response) {
    tamga_response_release(response);
}

int tamga_response_status(const TamgaResponse *response) {
    return (response == NULL) ? 0 : response->status;
}

const char *tamga_response_json(const TamgaResponse *response, uintptr_t *out_len) {
    if (response == NULL) {
        return NULL;
    }
    if (out_len != NULL) {
        *out_len = (uintptr_t)response->body_len;
    }
    return response->body;
}

const char *tamga_response_header(const TamgaResponse *response, const char *name) {
    size_t i;
    if (response == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0u; i < response->header_count; i++) {
        const char *candidate = response->headers[i].name;
        size_t j = 0u;
        bool equal = true;
        while (candidate[j] != '\0' && name[j] != '\0') {
            char a = candidate[j];
            char b = name[j];
            if (a >= 'A' && a <= 'Z') {
                a = (char)(a + ('a' - 'A'));
            }
            if (b >= 'A' && b <= 'Z') {
                b = (char)(b + ('a' - 'A'));
            }
            if (a != b) {
                equal = false;
                break;
            }
            j++;
        }
        if (equal && candidate[j] == '\0' && name[j] == '\0') {
            return response->headers[i].value;
        }
    }
    return NULL;
}

const char *tamga_response_error_code(const TamgaResponse *response) {
    return (response == NULL) ? NULL : response->api_error_code;
}

const char *tamga_response_error_detail(const TamgaResponse *response) {
    const TamgaJson *errors;

    if (response == NULL || response->json == NULL) {
        return NULL;
    }
    errors = tamga_json_object_get(response->json, "errors");
    return tamga_json_as_string(tamga_json_object_get(tamga_json_array_at(errors, 0u), "detail"),
                                NULL);
}

/* Reaches into meta.<field> on a validation response. */
static const TamgaJson *tamga_response_meta_field(const TamgaResponse *response,
                                                  const char *field) {
    const TamgaJson *meta;

    if (response == NULL || response->json == NULL) {
        return NULL;
    }
    /* Quick-validate returns the flat body with no data envelope, so the
     * fields live at the top level; the other two nest them under meta. */
    meta = tamga_json_object_get(response->json, "meta");
    if (meta == NULL) {
        meta = response->json;
    }
    return tamga_json_object_get(meta, field);
}

bool tamga_response_validation_is_valid(const TamgaResponse *response) {
    if (response != NULL && response->verdict_override != NULL) {
        return false;
    }
    return tamga_json_bool_or(tamga_response_meta_field(response, "valid"), false);
}

const char *tamga_response_validation_code(const TamgaResponse *response) {
    if (response != NULL && response->verdict_override != NULL) {
        return response->verdict_override;
    }
    return tamga_json_as_string(tamga_response_meta_field(response, "code"), NULL);
}

const char *tamga_response_offline_proof(const TamgaResponse *response) {
    if (response == NULL || response->json == NULL) {
        return NULL;
    }
    return tamga_json_as_string(
        tamga_json_object_get(tamga_json_object_get(response->json, "meta"), "proof"), NULL);
}

const char *tamga_response_offline_proof_v2(const TamgaResponse *response) {
    /* The server no longer sends meta.proof_v2, and a v2 proof would not
     * verify against an ML-DSA-87 key set anyway. */
    (void)response;
    return NULL;
}

/* Compares two UUID spellings by value, and anything else by bytes. */
static bool tamga_ids_equal(const char *a, const char *b) {
    char left[TAMGA_UUID_STRING_SIZE];
    char right[TAMGA_UUID_STRING_SIZE];

    if (tamga_uuid_normalize(a, left) && tamga_uuid_normalize(b, right)) {
        return strcmp(left, right) == 0;
    }
    return strcmp(a, b) == 0;
}

void tamga_response_apply_scope_assertion(TamgaResponse *response, const char *want_product,
                                          const char *want_policy) {
    const TamgaJson *attributes = NULL;
    const char *product;
    const char *policy;

    if (response == NULL) {
        return;
    }
    if (response->json != NULL) {
        attributes =
            tamga_json_object_get(tamga_json_object_get(response->json, "data"), "attributes");
    }
    product = tamga_json_as_string(tamga_json_object_get(attributes, "product_id"), NULL);
    policy = tamga_json_as_string(tamga_json_object_get(attributes, "policy_id"), NULL);
    /*
     * Fail-closed: a reply that does not NAME the product (or policy) the scope
     * asked for is as wrong as one that names another. A server that dropped
     * the scope and a relay that stripped the licence resource both look like
     * a missing `product_id`, and neither may be read as "valid".
     */
    if (want_product != NULL && (product == NULL || !tamga_ids_equal(product, want_product))) {
        response->verdict_override = "PRODUCT_SCOPE_MISMATCH";
    } else if (want_policy != NULL && (policy == NULL || !tamga_ids_equal(policy, want_policy))) {
        response->verdict_override = "POLICY_SCOPE_MISMATCH";
    }
}

static const char *tamga_response_validation_detail_text(const TamgaResponse *response) {
    if (response != NULL && response->verdict_override != NULL) {
        return "the licence belongs to a different product or policy than the scope asked for";
    }
    return tamga_json_as_string(tamga_response_meta_field(response, "detail"), NULL);
}

const char *tamga_response_next_cursor(const TamgaResponse *response, uint32_t limit) {
    const TamgaJson *data;
    const TamgaJson *last;
    size_t count;

    tamga_error_clear();
    if (response == NULL || response->json == NULL || limit == 0u) {
        return NULL;
    }
    data = tamga_json_object_get(response->json, "data");
    if (data == NULL || tamga_json_type(data) != TAMGA_JSON_ARRAY) {
        return NULL;
    }
    count = tamga_json_array_len(data);
    /* Exactly full, not merely non-empty. A short page is the last page, and
     * an equally-plausible `count > 0` test would loop forever against a
     * server that keeps answering the same short tail. */
    if (count == 0u || count != (size_t)limit) {
        return NULL;
    }
    last = tamga_json_array_at(data, count - 1u);
    if (last == NULL || tamga_json_type(last) != TAMGA_JSON_OBJECT) {
        return NULL;
    }
    return tamga_json_as_string(tamga_json_object_get(last, "id"), NULL);
}

const char *tamga_response_validation_detail(const TamgaResponse *response) {
    return tamga_response_validation_detail_text(response);
}

bool tamga_response_page(const TamgaResponse *response, int64_t *out_number, int64_t *out_size,
                         int64_t *out_total, int64_t *out_total_pages) {
    static const struct {
        const char *key;
        size_t slot;
    } FIELDS[] = {{"number", 0u}, {"size", 1u}, {"total", 2u}, {"totalPages", 3u}};
    int64_t values[4] = {0, 0, 0, 0};
    const TamgaJson *meta;
    const TamgaJson *page;
    size_t i;

    tamga_error_clear();
    if (response == NULL || response->json == NULL) {
        return false;
    }
    meta = tamga_json_object_get(response->json, "meta");
    page = tamga_json_object_get(meta, "page");
    if (page == NULL || tamga_json_type(page) != TAMGA_JSON_OBJECT) {
        return false;
    }
    /*
     * All four or none. A partially-decoded page object would hand the caller
     * a zero for a field it could not read, and a zero `totalPages` reads as
     * "there is nothing here" -- which would stop a paging loop on its first
     * iteration against a server whose metadata this SDK simply failed to
     * understand. Refusing outright sends the caller to the raw body instead.
     */
    for (i = 0u; i < (sizeof(FIELDS) / sizeof(FIELDS[0])); i++) {
        if (!tamga_json_as_int(tamga_json_object_get(page, FIELDS[i].key),
                               &values[FIELDS[i].slot])) {
            return false;
        }
    }

    /* Written only once every field has been read, so a caller that ignores
     * the return value cannot act on a half-filled set. */
    if (out_number != NULL) {
        *out_number = values[0];
    }
    if (out_size != NULL) {
        *out_size = values[1];
    }
    if (out_total != NULL) {
        *out_total = values[2];
    }
    if (out_total_pages != NULL) {
        *out_total_pages = values[3];
    }
    return true;
}

bool tamga_response_heartbeat_window_secs(const TamgaResponse *response, int64_t *out_seconds) {
    const TamgaJson *attributes;
    const TamgaJson *duration;
    int64_t seconds = 0;

    tamga_error_clear();
    if (out_seconds == NULL || response == NULL || response->json == NULL) {
        return false;
    }
    attributes = tamga_json_object_get(tamga_json_object_get(response->json, "data"), "attributes");
    duration = tamga_json_object_get(attributes, "heartbeat_duration");
    if (duration == NULL) {
        /* Not a policy resource. Answering 600 here would be indistinguishable
         * from a policy that genuinely leaves the window unset, so a caller
         * that passed the wrong response would silently ping on the default
         * schedule instead of being told it asked the wrong question. */
        return false;
    }
    /* `heartbeat_duration` is `Option<i32>` server-side with no
     * skip_serializing_if, so the key is always present and an unset window
     * arrives as JSON null -- which is the 600-second fallback, not an error.
     * Mirrors Policy::effective_heartbeat_duration_secs(). */
    if (tamga_json_is_null(duration)) {
        *out_seconds = TAMGA_DEFAULT_HEARTBEAT_WINDOW_SECONDS;
        return true;
    }
    if (!tamga_json_as_int(duration, &seconds) || seconds <= 0) {
        return false;
    }
    *out_seconds = seconds;
    return true;
}

/* --- entitlements ---------------------------------------------------------
 *
 * This SDK has no typed Entitlement struct -- every field is read out of a
 * TamgaResponse with an accessor, same as artifacts and signing keys below.
 */

/*
 * The resource of JSON:API `type` an accessor should read at `index`.
 *
 * Accepts both document shapes, exactly like tamga_response_artifact():
 * tamga_client_list_entitlements() answers a `data` array, while
 * tamga_client_get_entitlement() and the three actions in endpoints.c answer
 * a single `data` object read as a one-element collection -- `index` 0 and
 * nothing else. `type` is checked for the same reason it is there: every
 * other single-resource response this SDK returns also has a `data` object,
 * and without the check the first accessor called on one would read its
 * attributes by name and report whatever happened to be missing as an
 * unreadable resource rather than as the wrong response.
 */
const TamgaJson *tamga_response_typed_resource(const TamgaResponse *response, uintptr_t index,
                                               const char *type) {
    const TamgaJson *data;
    const TamgaJson *resource;

    if (response == NULL || response->json == NULL) {
        return NULL;
    }
    data = tamga_json_object_get(response->json, "data");
    if (data == NULL) {
        return NULL;
    }
    if (tamga_json_type(data) == TAMGA_JSON_ARRAY) {
        if ((size_t)index >= tamga_json_array_len(data)) {
            return NULL;
        }
        resource = tamga_json_array_at(data, (size_t)index);
    } else if (tamga_json_type(data) == TAMGA_JSON_OBJECT && index == 0u) {
        resource = data;
    } else {
        return NULL;
    }
    if (resource == NULL || tamga_json_type(resource) != TAMGA_JSON_OBJECT) {
        return NULL;
    }
    {
        const char *actual = tamga_json_as_string(tamga_json_object_get(resource, "type"), NULL);
        if (actual == NULL || strcmp(actual, type) != 0) {
            return NULL;
        }
    }
    return resource;
}

static const TamgaJson *tamga_response_entitlement(const TamgaResponse *response, uintptr_t index) {
    return tamga_response_typed_resource(response, index, "entitlements");
}

uintptr_t tamga_response_entitlement_count(const TamgaResponse *response) {
    const TamgaJson *data;

    tamga_error_clear();
    if (response == NULL || response->json == NULL) {
        return 0u;
    }
    data = tamga_json_object_get(response->json, "data");
    if (data == NULL) {
        return 0u;
    }
    /* The array's length, not the number of rows that turn out to be
     * readable -- see tamga_response_artifact_count() for why filtering here
     * would shift every index off the row it names. */
    if (tamga_json_type(data) == TAMGA_JSON_ARRAY) {
        return (uintptr_t)tamga_json_array_len(data);
    }
    return (tamga_response_entitlement(response, 0u) != NULL) ? 1u : 0u;
}

const char *tamga_response_entitlement_kind_at(const TamgaResponse *response, uintptr_t index) {
    const TamgaJson *resource;

    tamga_error_clear();
    resource = tamga_response_entitlement(response, index);
    if (resource == NULL) {
        return NULL;
    }
    /* Required server-side, unlike max_value/current_value below -- NULL here
     * means the index or response was wrong, never a real entitlement with
     * no kind. */
    return tamga_json_as_string(
        tamga_json_object_get(tamga_json_object_get(resource, "attributes"), "kind"), NULL);
}

bool tamga_response_entitlement_max_value_at(const TamgaResponse *response, uintptr_t index,
                                             int64_t *out_max_value) {
    const TamgaJson *resource;
    const TamgaJson *max_value;
    int64_t value = 0;

    tamga_error_clear();
    if (out_max_value == NULL) {
        return false;
    }
    resource = tamga_response_entitlement(response, index);
    if (resource == NULL) {
        return false;
    }
    /* Nullable: null means unlimited, and that is the ordinary state of a
     * meter (or the meaningless-but-present value on a flag) with no cap set
     * -- not a reason to refuse the row. False, writing nothing, is the same
     * convention tamga_response_artifact_filesize_at() uses for its own
     * nullable integer. */
    max_value = tamga_json_object_get(tamga_json_object_get(resource, "attributes"), "max_value");
    if (max_value == NULL || tamga_json_is_null(max_value) ||
        !tamga_json_as_int(max_value, &value)) {
        return false;
    }
    *out_max_value = value;
    return true;
}

bool tamga_response_entitlement_current_value_at(const TamgaResponse *response, uintptr_t index,
                                                 int64_t *out_current_value) {
    const TamgaJson *resource;
    const TamgaJson *current_value;
    int64_t value = 0;

    tamga_error_clear();
    if (out_current_value == NULL) {
        return false;
    }
    resource = tamga_response_entitlement(response, index);
    if (resource == NULL) {
        return false;
    }
    /* Always present on the licence-scoped shape (0 if never incremented),
     * unlike max_value above -- absent or unreadable here means this
     * response is not one that carries a counter (a policy-scoped listing,
     * for instance), not that the count is unlimited. */
    current_value =
        tamga_json_object_get(tamga_json_object_get(resource, "attributes"), "current_value");
    if (current_value == NULL || !tamga_json_as_int(current_value, &value)) {
        return false;
    }
    *out_current_value = value;
    return true;
}

/* The `data` array of a signing-key listing, or NULL when this is not one. */
static const TamgaJson *tamga_response_signing_keys(const TamgaResponse *response) {
    const TamgaJson *data;

    if (response == NULL || response->json == NULL) {
        return NULL;
    }
    data = tamga_json_object_get(response->json, "data");
    if (data == NULL || tamga_json_type(data) != TAMGA_JSON_ARRAY) {
        return NULL;
    }
    return data;
}

uintptr_t tamga_response_signing_key_count(const TamgaResponse *response) {
    tamga_error_clear();
    /*
     * Zero for an error document or the wrong response, and zero for an
     * account that has simply never rotated -- which is the ordinary state of
     * a healthy one, not a fault. The two are told apart by
     * tamga_response_status(), not here.
     */
    return (uintptr_t)tamga_json_array_len(tamga_response_signing_keys(response));
}

bool tamga_response_signing_key_at(const TamgaResponse *response, uintptr_t index,
                                   const char **out_key_id, const char **out_algorithm,
                                   const char **out_public_key, const char **out_status,
                                   const char **out_created, const char **out_retired) {
    const TamgaJson *data;
    const TamgaJson *resource;
    const TamgaJson *attributes;
    const char *key_id;
    const char *algorithm;
    const char *public_key;
    const char *status;
    const char *created;
    const char *retired;

    tamga_error_clear();
    data = tamga_response_signing_keys(response);
    if (data == NULL || (size_t)index >= tamga_json_array_len(data)) {
        return false;
    }
    resource = tamga_json_array_at(data, (size_t)index);
    if (resource == NULL || tamga_json_type(resource) != TAMGA_JSON_OBJECT) {
        return false;
    }
    attributes = tamga_json_object_get(resource, "attributes");

    /* ⚠️ On this route the resource `id` IS the `kid` -- not a UUID like every
     * other resource this SDK reads. It is the same value an offline file's
     * claim carries, which is what makes matching a file to its key a lookup
     * rather than a computation. */
    key_id = tamga_json_as_string(tamga_json_object_get(resource, "id"), NULL);
    algorithm = tamga_json_as_string(tamga_json_object_get(attributes, "algorithm"), NULL);
    /* ⚠️ `publicKey` is the ONE camelCase field on an otherwise snake_case
     * resource. The three around it are bare. */
    public_key = tamga_json_as_string(tamga_json_object_get(attributes, "publicKey"), NULL);
    status = tamga_json_as_string(tamga_json_object_get(attributes, "status"), NULL);
    created = tamga_json_as_string(tamga_json_object_get(attributes, "created"), NULL);
    /* Absent, not null, while a key is still active: the server skips the
     * field entirely. So its absence is the documented "not retired" state and
     * NOT a reason to refuse the whole row. */
    retired = tamga_json_as_string(tamga_json_object_get(attributes, "retired"), NULL);

    if (key_id == NULL || algorithm == NULL || public_key == NULL || status == NULL ||
        created == NULL) {
        return false;
    }

    /* All five required fields read before any is stored, so a caller that
     * ignores the return value cannot act on a half-filled set -- an entry
     * carrying an id but no key would be indexed and then verify nothing. */
    if (out_key_id != NULL) {
        *out_key_id = key_id;
    }
    if (out_algorithm != NULL) {
        *out_algorithm = algorithm;
    }
    if (out_public_key != NULL) {
        *out_public_key = public_key;
    }
    if (out_status != NULL) {
        *out_status = status;
    }
    if (out_created != NULL) {
        *out_created = created;
    }
    if (out_retired != NULL) {
        *out_retired = retired;
    }
    return true;
}

/* --- releases ------------------------------------------------------------ */

static const TamgaJson *tamga_release_resource(const TamgaResponse *response, uintptr_t index) {
    return tamga_response_typed_resource(response, index, "releases");
}

uintptr_t tamga_response_release_count(const TamgaResponse *response) {
    const TamgaJson *data;

    tamga_error_clear();
    if (response == NULL || response->json == NULL) {
        return 0u;
    }
    data = tamga_json_object_get(response->json, "data");
    if (data == NULL) {
        return 0u;
    }
    if (tamga_json_type(data) == TAMGA_JSON_ARRAY) {
        return (uintptr_t)tamga_json_array_len(data);
    }
    return (tamga_release_resource(response, 0u) != NULL) ? 1u : 0u;
}

bool tamga_response_release_at(const TamgaResponse *response, uintptr_t index, const char **out_id,
                               const char **out_product_id, const char **out_version,
                               const char **out_channel, const char **out_status) {
    const TamgaJson *resource;
    const TamgaJson *attributes;
    const char *id;
    const char *product_id;
    const char *version;
    const char *channel;
    const char *status;

    tamga_error_clear();
    resource = tamga_release_resource(response, index);
    if (resource == NULL) {
        return false;
    }
    attributes = tamga_json_object_get(resource, "attributes");
    /* camelCase on this resource, like the artifact's. */
    id = tamga_json_as_string(tamga_json_object_get(resource, "id"), NULL);
    product_id = tamga_json_as_string(tamga_json_object_get(attributes, "productId"), NULL);
    version = tamga_json_as_string(tamga_json_object_get(attributes, "version"), NULL);
    channel = tamga_json_as_string(tamga_json_object_get(attributes, "channel"), NULL);
    status = tamga_json_as_string(tamga_json_object_get(attributes, "status"), NULL);
    if (id == NULL || product_id == NULL || version == NULL || channel == NULL || status == NULL) {
        return false;
    }

    if (out_id != NULL) {
        *out_id = id;
    }
    if (out_product_id != NULL) {
        *out_product_id = product_id;
    }
    if (out_version != NULL) {
        *out_version = version;
    }
    if (out_channel != NULL) {
        *out_channel = channel;
    }
    if (out_status != NULL) {
        *out_status = status;
    }
    return true;
}

bool tamga_response_release_details_at(const TamgaResponse *response, uintptr_t index,
                                       const char **out_name, const char **out_tag,
                                       const char **out_created, const char **out_updated) {
    const TamgaJson *resource;
    const TamgaJson *attributes;
    const char *created;
    const char *updated;

    tamga_error_clear();
    resource = tamga_release_resource(response, index);
    if (resource == NULL) {
        return false;
    }
    attributes = tamga_json_object_get(resource, "attributes");
    created = tamga_json_as_string(tamga_json_object_get(attributes, "created"), NULL);
    updated = tamga_json_as_string(tamga_json_object_get(attributes, "updated"), NULL);
    if (created == NULL || updated == NULL) {
        return false;
    }

    if (out_name != NULL) {
        *out_name = tamga_json_as_string(tamga_json_object_get(attributes, "name"), NULL);
    }
    if (out_tag != NULL) {
        *out_tag = tamga_json_as_string(tamga_json_object_get(attributes, "tag"), NULL);
    }
    if (out_created != NULL) {
        *out_created = created;
    }
    if (out_updated != NULL) {
        *out_updated = updated;
    }
    return true;
}

char *tamga_response_release_metadata_at(const TamgaResponse *response, uintptr_t index) {
    const TamgaJson *resource;
    const TamgaJson *metadata;

    tamga_error_clear();
    resource = tamga_release_resource(response, index);
    if (resource == NULL) {
        return NULL;
    }
    metadata = tamga_json_object_get(tamga_json_object_get(resource, "attributes"), "metadata");
    if (metadata == NULL || tamga_json_is_null(metadata)) {
        return NULL;
    }
    return tamga_json_write(metadata, NULL);
}

/* --- artifacts ----------------------------------------------------------- */

/*
 * The artifact resource an accessor should read at `index`.
 *
 * Deliberately accepts BOTH document shapes. `GET .../releases/{id}/artifacts`
 * answers a `data` array, while `GET .../artifacts/{id}` and the download
 * action answer a single `data` object -- and a caller picking a build out of
 * a listing and then re-reading it after the download action would otherwise
 * need two families of accessors for one resource. A single-resource document
 * is read as a one-element collection: `index` 0 and nothing else.
 *
 * `type` is checked because of that leniency, not in spite of it. Every other
 * single-resource response this SDK returns -- a machine, a licence, a policy
 * -- also has a `data` object, and without the check the first artifact
 * accessor called on one would start reading its attributes by name and report
 * whatever happened to be missing as an unreadable artifact rather than as the
 * wrong response.
 */
static const TamgaJson *tamga_response_artifact(const TamgaResponse *response, uintptr_t index) {
    const TamgaJson *data;
    const TamgaJson *resource;

    if (response == NULL || response->json == NULL) {
        return NULL;
    }
    data = tamga_json_object_get(response->json, "data");
    if (data == NULL) {
        return NULL;
    }
    if (tamga_json_type(data) == TAMGA_JSON_ARRAY) {
        if ((size_t)index >= tamga_json_array_len(data)) {
            return NULL;
        }
        resource = tamga_json_array_at(data, (size_t)index);
    } else if (tamga_json_type(data) == TAMGA_JSON_OBJECT && index == 0u) {
        resource = data;
    } else {
        return NULL;
    }
    if (resource == NULL || tamga_json_type(resource) != TAMGA_JSON_OBJECT) {
        return NULL;
    }
    {
        const char *type = tamga_json_as_string(tamga_json_object_get(resource, "type"), NULL);
        if (type == NULL || strcmp(type, "artifacts") != 0) {
            return NULL;
        }
    }
    return resource;
}

uintptr_t tamga_response_artifact_count(const TamgaResponse *response) {
    const TamgaJson *data;

    tamga_error_clear();
    if (response == NULL || response->json == NULL) {
        return 0u;
    }
    data = tamga_json_object_get(response->json, "data");
    if (data == NULL) {
        return 0u;
    }
    /*
     * The array's length, NOT the number of rows that turn out to be readable.
     * `index` addresses the i-th element of `data`, so filtering here would
     * shift every index off the row it names -- and a listing with one
     * malformed row in the middle would silently truncate to the rows before
     * it. Whether a given row can be read is tamga_response_artifact_at()'s
     * answer, exactly as it is for a signing key.
     */
    if (tamga_json_type(data) == TAMGA_JSON_ARRAY) {
        return (uintptr_t)tamga_json_array_len(data);
    }
    /*
     * A single-resource document has no index to iterate, so the count is the
     * only place the `type` check can report "this is not an artifact
     * response" -- which is why this half filters and the array half does not.
     */
    return (tamga_response_artifact(response, 0u) != NULL) ? 1u : 0u;
}

bool tamga_response_artifact_at(const TamgaResponse *response, uintptr_t index, const char **out_id,
                                const char **out_filename, const char **out_filetype,
                                const char **out_platform, const char **out_arch,
                                const char **out_status) {
    const TamgaJson *resource;
    const TamgaJson *attributes;
    const char *id;
    const char *filename;
    const char *filetype;
    const char *platform;
    const char *arch;
    const char *status;

    tamga_error_clear();
    resource = tamga_response_artifact(response, index);
    if (resource == NULL) {
        return false;
    }
    attributes = tamga_json_object_get(resource, "attributes");

    id = tamga_json_as_string(tamga_json_object_get(resource, "id"), NULL);
    filename = tamga_json_as_string(tamga_json_object_get(attributes, "filename"), NULL);
    status = tamga_json_as_string(tamga_json_object_get(attributes, "status"), NULL);
    /* Option<String> server-side with no skip_serializing_if, so these arrive
     * as JSON null rather than being omitted -- and null is the ordinary state
     * of a build that targets no particular platform. NULL with a true return,
     * never a refusal of the row. */
    filetype = tamga_json_as_string(tamga_json_object_get(attributes, "filetype"), NULL);
    platform = tamga_json_as_string(tamga_json_object_get(attributes, "platform"), NULL);
    arch = tamga_json_as_string(tamga_json_object_get(attributes, "arch"), NULL);

    if (id == NULL || filename == NULL || status == NULL) {
        return false;
    }

    /* The three required fields are read before any of the six is stored, so a
     * caller that ignores the return value cannot act on a half-filled set --
     * a row carrying a platform but no filename would be matched and then
     * downloaded by name. */
    if (out_id != NULL) {
        *out_id = id;
    }
    if (out_filename != NULL) {
        *out_filename = filename;
    }
    if (out_filetype != NULL) {
        *out_filetype = filetype;
    }
    if (out_platform != NULL) {
        *out_platform = platform;
    }
    if (out_arch != NULL) {
        *out_arch = arch;
    }
    if (out_status != NULL) {
        *out_status = status;
    }
    return true;
}

bool tamga_response_artifact_integrity_at(const TamgaResponse *response, uintptr_t index,
                                          const char **out_checksum, const char **out_signature,
                                          const char **out_created, const char **out_updated) {
    const TamgaJson *resource;
    const TamgaJson *attributes;
    const char *checksum;
    const char *signature;
    const char *created;
    const char *updated;

    tamga_error_clear();
    resource = tamga_response_artifact(response, index);
    if (resource == NULL) {
        return false;
    }
    attributes = tamga_json_object_get(resource, "attributes");

    checksum = tamga_json_as_string(tamga_json_object_get(attributes, "checksum"), NULL);
    signature = tamga_json_as_string(tamga_json_object_get(attributes, "signature"), NULL);
    /* ⚠️ `created` and `updated`, NOT `createdAt`/`updatedAt`. ArtifactAttributes
     * is `rename_all = "camelCase"` -- which is what makes the neighbouring
     * `redirectUrl` camelCase -- but carries explicit
     * `#[serde(rename = "created")]` and `#[serde(rename = "updated")]` that
     * override it for exactly these two. Applying the container rule to the
     * whole resource reads NULL for both and takes the row down with them. */
    created = tamga_json_as_string(tamga_json_object_get(attributes, "created"), NULL);
    updated = tamga_json_as_string(tamga_json_object_get(attributes, "updated"), NULL);

    if (created == NULL || updated == NULL) {
        return false;
    }

    if (out_checksum != NULL) {
        *out_checksum = checksum;
    }
    if (out_signature != NULL) {
        *out_signature = signature;
    }
    if (out_created != NULL) {
        *out_created = created;
    }
    if (out_updated != NULL) {
        *out_updated = updated;
    }
    return true;
}

bool tamga_response_artifact_filesize_at(const TamgaResponse *response, uintptr_t index,
                                         int64_t *out_bytes) {
    const TamgaJson *resource;
    const TamgaJson *filesize;
    int64_t bytes = 0;

    tamga_error_clear();
    if (out_bytes == NULL) {
        return false;
    }
    resource = tamga_response_artifact(response, index);
    if (resource == NULL) {
        return false;
    }
    /* `Option<i64>`, so an artifact whose row was created before its bytes were
     * uploaded carries a JSON null here. That is "not recorded yet", which is
     * why absence is a false return rather than a zero written into the
     * out-parameter: a caller comparing a downloaded length against zero would
     * reject every real file. */
    filesize = tamga_json_object_get(tamga_json_object_get(resource, "attributes"), "filesize");
    if (filesize == NULL || tamga_json_is_null(filesize) || !tamga_json_as_int(filesize, &bytes)) {
        return false;
    }
    *out_bytes = bytes;
    return true;
}

const char *tamga_response_artifact_release_id_at(const TamgaResponse *response, uintptr_t index) {
    const TamgaJson *resource;

    tamga_error_clear();
    resource = tamga_response_artifact(response, index);
    if (resource == NULL) {
        return NULL;
    }
    return tamga_json_as_string(
        tamga_json_object_get(tamga_json_object_get(resource, "attributes"), "releaseId"), NULL);
}

const char *tamga_response_artifact_download_url(const TamgaResponse *response) {
    const TamgaJson *resource;

    tamga_error_clear();
    resource = tamga_response_artifact(response, 0u);
    if (resource == NULL) {
        return NULL;
    }
    /* ⚠️ `redirectUrl`, camelCase, and `skip_serializing_if = "Option::is_none"`
     * -- so it is ABSENT rather than null on a listing or a plain read, and
     * present only on the download action. NULL here therefore means "this
     * response is not a download", which is a different thing from a download
     * that failed. */
    return tamga_json_as_string(
        tamga_json_object_get(tamga_json_object_get(resource, "attributes"), "redirectUrl"), NULL);
}

/* --- request construction ------------------------------------------------ */

static bool tamga_client_auth_header(const TamgaClient *client, char **out_name, char **out_value) {
    TamgaBuf buf;
    char *encoded = NULL;
    char *pair = NULL;

    *out_name = NULL;
    *out_value = NULL;

    switch (client->auth_kind) {
    case TAMGA_AUTH_BEARER:
        tamga_buf_init(&buf);
        tamga_buf_append_str(&buf, "Bearer ");
        tamga_buf_append_str(&buf, client->auth_primary);
        *out_value = tamga_buf_detach_string(&buf, NULL);
        tamga_buf_free(&buf);
        break;
    case TAMGA_AUTH_LICENSE:
        tamga_buf_init(&buf);
        tamga_buf_append_str(&buf, "License ");
        tamga_buf_append_str(&buf, client->auth_primary);
        *out_value = tamga_buf_detach_string(&buf, NULL);
        tamga_buf_free(&buf);
        break;
    case TAMGA_AUTH_BASIC_EMAIL_PASSWORD:
    case TAMGA_AUTH_BASIC_TOKEN:
    case TAMGA_AUTH_BASIC_LICENSE:
        tamga_buf_init(&buf);
        if (client->auth_kind == TAMGA_AUTH_BASIC_EMAIL_PASSWORD) {
            tamga_buf_append_str(&buf, client->auth_primary);
            tamga_buf_append_byte(&buf, ':');
            tamga_buf_append_str(&buf, client->auth_secondary);
        } else if (client->auth_kind == TAMGA_AUTH_BASIC_TOKEN) {
            /* The token as the username with an empty password. */
            tamga_buf_append_str(&buf, client->auth_primary);
            tamga_buf_append_byte(&buf, ':');
        } else {
            tamga_buf_append_str(&buf, "license:");
            tamga_buf_append_str(&buf, client->auth_primary);
        }
        pair = tamga_buf_detach_string(&buf, NULL);
        tamga_buf_free(&buf);
        if (pair == NULL) {
            return false;
        }
        encoded = tamga_base64_encode_alloc((const unsigned char *)pair, strlen(pair));
        tamga_string_free(pair);
        if (encoded == NULL) {
            return false;
        }
        tamga_buf_init(&buf);
        tamga_buf_append_str(&buf, "Basic ");
        tamga_buf_append_str(&buf, encoded);
        /* base64 of "email:password" or "license:<key>" is a reversible
         * encoding of the credential, not a digest of it -- erased, not just
         * released, like every other copy of it. */
        tamga_string_free(encoded);
        *out_value = tamga_buf_detach_string(&buf, NULL);
        tamga_buf_free(&buf);
        break;
    case TAMGA_AUTH_QUERY_TOKEN:
        /* Carried in the URL instead of a header. */
        return true;
    default:
        return false;
    }

    if (*out_value == NULL) {
        return false;
    }
    *out_name = tamga_strdup("Authorization");
    if (*out_name == NULL) {
        tamga_string_free(*out_value);
        *out_value = NULL;
        return false;
    }
    return true;
}

/* Percent-encodes everything outside the unreserved set, so a token or a
 * licence key carried in the query string cannot inject a parameter. */
char *tamga_url_encode(const char *value) {
    static const char hex[] = "0123456789ABCDEF";
    TamgaBuf buf;
    size_t i;
    char *result;

    if (value == NULL) {
        return NULL;
    }
    tamga_buf_init(&buf);
    for (i = 0u; value[i] != '\0'; i++) {
        unsigned char c = (unsigned char)value[i];
        bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                          (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if (unreserved) {
            tamga_buf_append_byte(&buf, c);
        } else {
            tamga_buf_append_byte(&buf, '%');
            tamga_buf_append_byte(&buf, (unsigned char)hex[(c >> 4) & 0x0Fu]);
            tamga_buf_append_byte(&buf, (unsigned char)hex[c & 0x0Fu]);
        }
    }
    result = tamga_buf_detach_string(&buf, NULL);
    tamga_buf_free(&buf);
    return result;
}

static char *tamga_client_build_url(const TamgaClient *client, TamgaPathScope scope,
                                    const char *path, const char *query) {
    TamgaBuf buf;
    bool has_query = false;
    char *url;

    tamga_buf_init(&buf);
    tamga_buf_append_str(&buf, (scope == TAMGA_PATH_ORIGIN) ? client->origin : client->base_url);
    tamga_buf_append_str(&buf, path);

    if (query != NULL && query[0] != '\0') {
        tamga_buf_append_byte(&buf, '?');
        tamga_buf_append_str(&buf, query);
        has_query = true;
    }
    if (client->auth_kind == TAMGA_AUTH_QUERY_TOKEN && client->auth_configured) {
        char *encoded = tamga_url_encode(client->auth_primary);
        if (encoded == NULL) {
            tamga_buf_free(&buf);
            return NULL;
        }
        tamga_buf_append_byte(&buf, has_query ? '&' : '?');
        tamga_buf_append_str(&buf, "token=");
        tamga_buf_append_str(&buf, encoded);
        tamga_string_free(encoded);
    }

    url = tamga_buf_detach_string(&buf, NULL);
    tamga_buf_free(&buf);
    return url;
}

/*
 * Turns a JSON:API error document into a code. The server's shape is
 * {"errors":[{id,status,code,title,detail,source}]}; anything else -- an
 * empty array, a non-JSON body from a proxy -- still has to produce a usable
 * outcome rather than a parse failure the caller cannot act on.
 */
static TamgaErrorCode tamga_map_api_error(TamgaResponse *response) {
    const TamgaJson *errors;
    const TamgaJson *first;
    const char *code = NULL;

    if (response->json != NULL) {
        errors = tamga_json_object_get(response->json, "errors");
        first = tamga_json_array_at(errors, 0u);
        code = tamga_json_as_string(tamga_json_object_get(first, "code"), NULL);
    }
    if (code != NULL) {
        /* Diagnostic only, and deliberately not checked: `status` above was
         * already derived from `code`, so a failed copy costs the caller the
         * raw string in tamga_response_error_code() and nothing else. The
         * alternative -- failing the whole call because a diagnostic could
         * not be copied -- would be worse on the one path where this can
         * happen, which is an already-failing response under memory
         * pressure. */
        response->api_error_code = tamga_strdup(code);
    }

    if (response->status == 429) {
        return TAMGA_ERR_RATE_LIMITED;
    }
    if (code != NULL) {
        if (strcmp(code, "CHECK_IN_NOT_REQUIRED") == 0) {
            return TAMGA_ERR_CHECK_IN_NOT_REQUIRED;
        }
        if (strcmp(code, "LICENSE_NOT_ENCRYPTED") == 0) {
            return TAMGA_ERR_LICENSE_NOT_ENCRYPTED;
        }
        if (strcmp(code, "LICENSE_KEY_MISSING") == 0) {
            return TAMGA_ERR_LICENSE_KEY_MISSING;
        }
        if (strcmp(code, "TTL_INVALID") == 0) {
            return TAMGA_ERR_TTL_INVALID;
        }
        /* The artifact download route spells it differently -- `PRESIGN_TTL_INVALID`
         * from artifacts/service.rs:33, against the [1min, 1week] presign range,
         * where the checkout routes raise `TTL_INVALID` against [1s, 365d]
         * (check_out_license.rs:48). Same condition, so the same code: mapping
         * only the first would hand a caller TAMGA_ERR_API for one route and
         * TAMGA_ERR_TTL_INVALID for the other, and force a second branch for a
         * fault whose remedy is identical. It also has to agree with the local
         * bounds check in tamga_client_get_artifact_download_url(), which
         * already returns TAMGA_ERR_TTL_INVALID -- otherwise the code would
         * depend on which side happened to catch it. */
        if (strcmp(code, "PRESIGN_TTL_INVALID") == 0) {
            return TAMGA_ERR_TTL_INVALID;
        }
        if (strcmp(code, "ARTIFACT_NOT_READY") == 0) {
            return TAMGA_ERR_ARTIFACT_NOT_READY;
        }
        if (strcmp(code, "SCHEME_NOT_SUPPORTED") == 0) {
            return TAMGA_ERR_SCHEME_NOT_SUPPORTED;
        }
        if (strcmp(code, "FINGERPRINT_TAKEN") == 0) {
            return TAMGA_ERR_FINGERPRINT_TAKEN;
        }
        if (strcmp(code, "DATASET_INVALID") == 0) {
            return TAMGA_ERR_DATASET_INVALID;
        }
        if (strcmp(code, "PID_TAKEN") == 0) {
            return TAMGA_ERR_PID_TAKEN;
        }
        /*
         * The five limit codes below are raised at CREATION time, which the
         * server does enforce -- the outcome depends on the policy's overage
         * strategy, so the same request either fails here or succeeds and
         * reports the limit at the next validation instead. Without these,
         * a strict-strategy rejection arrived as a bare TAMGA_ERR_API and
         * was indistinguishable from any other 422.
         */
        if (strcmp(code, "MACHINE_LIMIT_EXCEEDED") == 0) {
            return TAMGA_ERR_MACHINE_LIMIT_EXCEEDED;
        }
        if (strcmp(code, "CORE_LIMIT_EXCEEDED") == 0) {
            return TAMGA_ERR_CORE_LIMIT_EXCEEDED;
        }
        if (strcmp(code, "MEMORY_LIMIT_EXCEEDED") == 0) {
            return TAMGA_ERR_MEMORY_LIMIT_EXCEEDED;
        }
        if (strcmp(code, "DISK_LIMIT_EXCEEDED") == 0) {
            return TAMGA_ERR_DISK_LIMIT_EXCEEDED;
        }
        if (strcmp(code, "TOO_MANY_PROCESSES") == 0) {
            return TAMGA_ERR_TOO_MANY_PROCESSES;
        }
        /*
         * The entitlement metering migration's own limit code, raised by the
         * three actions in tamga_client_increment_entitlement_usage() and
         * friends when an increment would push `current_value` past
         * `max_value`. Same shape as the five above -- a create/action-time
         * 422 -- and it replaces the retired TAMGA_VALIDATION_TOO_MANY_USES
         * validation code the same way those five already coexist with their
         * own validation-time counterparts.
         */
        if (strcmp(code, "METER_LIMIT_EXCEEDED") == 0) {
            return TAMGA_ERR_METER_LIMIT_EXCEEDED;
        }
        /*
         * These three arrive as 401 and would otherwise collapse into the
         * generic TAMGA_ERR_UNAUTHORIZED below, which reads as "the
         * credential was wrong" and invites a re-prompt. None of them is:
         * the credential is exactly right and the licence, or its policy,
         * refuses it. LICENSE_NOT_ALLOWED in particular is a provisioning
         * precondition -- authentication_strategy defaults to TOKEN -- and no
         * amount of retrying or re-entering a key changes it.
         */
        if (strcmp(code, "LICENSE_SUSPENDED") == 0) {
            return TAMGA_ERR_LICENSE_SUSPENDED;
        }
        if (strcmp(code, "LICENSE_EXPIRED") == 0) {
            return TAMGA_ERR_LICENSE_EXPIRED;
        }
        /* 422 on a checkout that asked for a plain file when the credential
         * or the policy demands an encrypted one. The same code the offline
         * require_encrypted check reports, because it means the same thing. */
        if (strcmp(code, "ENCRYPTION_REQUIRED") == 0) {
            return TAMGA_ERR_ENCRYPTION_REQUIRED;
        }
        if (strcmp(code, "LICENSE_NOT_ALLOWED") == 0) {
            return TAMGA_ERR_LICENSE_NOT_ALLOWED;
        }
        /*
         * Two 422s the server's own patch introduced for conditions that used
         * to be a 500: the account is missing the key material the request
         * needs signed or minted. Neither is retryable.
         */
        if (strcmp(code, "SIGNING_KEY_MISSING") == 0) {
            return TAMGA_ERR_SIGNING_KEY_MISSING;
        }
        if (strcmp(code, "SECRET_KEY_MISSING") == 0) {
            return TAMGA_ERR_SECRET_KEY_MISSING;
        }
    }

    /* Falling back on the status keeps 401 and 403 distinct: a missing
     * credential and an insufficient one are different states and must not be
     * conflated by callers deciding whether to re-prompt. */
    switch (response->status) {
    case 401:
        return TAMGA_ERR_UNAUTHORIZED;
    case 403:
        return TAMGA_ERR_FORBIDDEN;
    case 404:
        return TAMGA_ERR_NOT_FOUND;
    case 500:
    case 502:
    case 503:
    case 504:
        return TAMGA_ERR_SERVER;
    default:
        return TAMGA_ERR_API;
    }
}

static TamgaResponse *tamga_response_from_http(TamgaHttpResponse *http) {
    TamgaResponse *response = (TamgaResponse *)tamga_calloc(1u, sizeof(*response));

    if (response == NULL) {
        return NULL;
    }
    response->status = http->status;
    response->body = http->body;
    response->body_len = http->body_len;
    response->headers = http->headers;
    response->header_count = http->header_count;

    /* Ownership has moved; blank the source so its own free is a no-op. */
    http->body = NULL;
    http->body_len = 0u;
    http->headers = NULL;
    http->header_count = 0u;
    http->header_capacity = 0u;

    if (response->body != NULL && response->body_len > 0u) {
        const char *parse_error = NULL;

        /* A non-JSON body is not an error here: a proxy may return HTML, and
         * the status still means something.
         *
         * Running out of memory is a different matter, and the reason this
         * asks why rather than passing NULL. Every accessor built on `json`
         * -- tamga_response_validation_is_valid and friends -- reads a NULL
         * tree as "the field was absent" and answers false. So an allocation
         * failure here would return TAMGA_OK carrying "this licence is not
         * valid", for a licence the server had just called valid, with the
         * real answer still sitting unread in response->body. Returning NULL
         * makes the caller report TAMGA_ERR_OUT_OF_MEMORY instead. */
        response->json = tamga_json_parse(response->body, response->body_len, &parse_error);
        if (response->json == NULL && tamga_json_error_is_out_of_memory(parse_error)) {
            tamga_response_free(response);
            return NULL;
        }
    }
    return response;
}

TamgaErrorCode tamga_client_send(TamgaClient *client, const char *method, const char *path,
                                 const char *query, const char *body, const char *otp,
                                 bool json_api_body, TamgaResponse **out_response) {
    return tamga_client_send_scoped(client, TAMGA_PATH_ACCOUNT, method, path, query, body, otp,
                                    json_api_body, out_response);
}

TamgaErrorCode tamga_client_send_scoped(TamgaClient *client, TamgaPathScope scope,
                                        const char *method, const char *path, const char *query,
                                        const char *body, const char *otp, bool json_api_body,
                                        TamgaResponse **out_response) {
    /* The assertion is here so adding a header fails to compile rather than
     * overrunning -- re-counting branches is not a bound. */
    TamgaHttpRequestHeader headers[7];
    size_t header_count = 0u;
    _Static_assert(TAMGA_MAX_REQUEST_HEADERS <= 7, "the request header array is too small");
    char *auth_name = NULL;
    char *auth_value = NULL;
    char *url = NULL;
    char *version = NULL;
    TamgaErrorCode status = TAMGA_ERR_UNKNOWN;
    unsigned int attempt = 0u;
    /* Whether this request asks for a signed response, and the nonce that
     * request carries. Fresh per attempt: a retry is a new request. */
    const bool wants_signature =
        client != NULL && client->signing_keys != NULL && tamga_request_is_validation(method, path);
    char nonce[TAMGA_SIGNATURE_NONCE_CHARS + 1u];
    char accept_signature[sizeof(TAMGA_ACCEPT_SIGNATURE_PREFIX) + TAMGA_SIGNATURE_NONCE_CHARS + 1u];
    size_t signature_header_index = 0u;

    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    *out_response = NULL;

    if (client->transport == NULL) {
        return tamga_error_set(TAMGA_ERR_NO_TRANSPORT,
                               "this build has no HTTP transport; register one with "
                               "tamga_client_set_transport()");
    }
    if (!client->auth_configured) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "no credentials configured; call tamga_client_set_auth() "
                               "before making a request");
    }
    /* The OTP is caller-supplied and goes verbatim into a header. An embedded
     * CRLF would let whoever supplies it append arbitrary headers to a
     * request this library authenticates -- so it is refused here rather than
     * left to each transport to notice. The value is not echoed in the
     * message: it is a one-time credential. */
    if (otp != NULL && !tamga_header_value_is_safe(otp)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "the OTP contains a line break and cannot be sent as a "
                               "header");
    }

    if (!tamga_client_auth_header(client, &auth_name, &auth_value)) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the auth header");
    }
    url = tamga_client_build_url(client, scope, path, query);
    version = tamga_sanitize_api_version(client->api_version);
    if (url == NULL || version == NULL) {
        status = tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
        goto cleanup;
    }

    if (auth_name != NULL) {
        headers[header_count].name = auth_name;
        headers[header_count].value = auth_value;
        header_count++;
    }
    headers[header_count].name = "Tamga-Version";
    headers[header_count].value = version;
    header_count++;
    headers[header_count].name = "Accept";
    headers[header_count].value = "application/vnd.api+json, application/json";
    header_count++;
    if (body != NULL) {
        headers[header_count].name = "Content-Type";
        headers[header_count].value =
            json_api_body ? "application/vnd.api+json" : "application/json";
        header_count++;
    }
    if (otp != NULL) {
        headers[header_count].name = "Tamga-OTP";
        headers[header_count].value = otp;
        header_count++;
    }
    if (client->environment != NULL && scope == TAMGA_PATH_ACCOUNT) {
        headers[header_count].name = "Tamga-Environment";
        headers[header_count].value = client->environment;
        header_count++;
    }
    if (wants_signature) {
        signature_header_index = header_count;
        headers[header_count].name = "Tamga-Accept-Signature";
        headers[header_count].value = accept_signature;
        header_count++;
    }

    for (;;) {
        TamgaHttpRequest request;
        TamgaHttpResponse http;
        TamgaResponse *response;

        if (wants_signature) {
            bool generated = (client->nonce_source != NULL) ? client->nonce_source(nonce)
                                                            : tamga_signature_nonce_generate(nonce);
            if (!generated) {
                /* An unpredictable nonce is the replay protection. Sending
                 * without one would quietly drop it, so nothing is sent. */
                status = tamga_error_set(TAMGA_ERR_UNKNOWN,
                                         "no operating-system entropy was available for the "
                                         "response-signature nonce");
                goto cleanup;
            }
            /* Built by hand: this file asks for a POSIX feature level that
             * hides snprintf on some libcs, and the pieces are fixed-size. */
            memcpy(accept_signature, TAMGA_ACCEPT_SIGNATURE_PREFIX,
                   sizeof(TAMGA_ACCEPT_SIGNATURE_PREFIX) - 1u);
            memcpy(&accept_signature[sizeof(TAMGA_ACCEPT_SIGNATURE_PREFIX) - 1u], nonce,
                   TAMGA_SIGNATURE_NONCE_CHARS);
            memcpy(&accept_signature[sizeof(TAMGA_ACCEPT_SIGNATURE_PREFIX) - 1u +
                                     TAMGA_SIGNATURE_NONCE_CHARS],
                   "\"", 2u);
            headers[signature_header_index].value = accept_signature;
        }

        request.method = method;
        request.url = url;
        request.headers = headers;
        request.header_count = header_count;
        request.body = body;
        request.body_len = (body != NULL) ? strlen(body) : 0u;
        request.timeout_ms = client->timeout_ms;

        tamga_http_response_init(&http);
        if (!client->transport->perform(client->transport->user_data, &request, &http)) {
            TamgaTransportFailure reason = http.failure;
            tamga_http_response_free(&http);
            switch (reason) {
            case TAMGA_TRANSPORT_FAIL_OVERSIZED:
                /* Not a network fault and not worth repeating: the same
                 * response would be refused every time. */
                status = tamga_error_set(TAMGA_ERR_TRANSPORT,
                                         "the server's response exceeded the maximum size this "
                                         "library will accept");
                break;
            case TAMGA_TRANSPORT_FAIL_OUT_OF_MEMORY:
                status = tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY,
                                         "could not hold the server's response");
                break;
            case TAMGA_TRANSPORT_FAIL_NETWORK:
            default:
                status = tamga_error_set(TAMGA_ERR_TRANSPORT, "the request could not be completed");
                break;
            }
            goto cleanup;
        }

        /* 429 with retries left: wait and go again, but only for requests
         * that are safe to repeat. */
        if (http.status == 429 && attempt < client->max_retries &&
            tamga_request_is_retryable(method, path)) {
            const char *retry_after = tamga_http_response_header(&http, "Retry-After");
            int64_t seconds = 0;
            if (retry_after != NULL) {
                /* Delta-seconds only. The HTTP-date form is ignored rather
                 * than guessed at: misreading a date as a duration would be
                 * far worse than falling back to backoff. */
                seconds = (int64_t)strtoll(retry_after, NULL, 10);
            }
            tamga_http_response_free(&http);
            tamga_sleep_ms(tamga_retry_delay_ms(attempt, seconds));
            attempt++;
            continue;
        }

        /* A successful validation answer is only believed once its signature
         * checks out. `require` applies to 2xx replies only -- the server
         * signs there and nowhere else -- but a non-2xx reply that DOES carry
         * the signed envelope is verified too, and a bad one is refused rather
         * than waved through as an ordinary error. A verified reply is handed
         * on as the body it carried, never as the envelope. */
        if (wants_signature) {
            const bool success = http.status >= 200 && http.status < 300;
            TamgaSignedRequest signed_request;
            TamgaSignedResponse signed_response;
            char *signed_body = NULL;
            size_t signed_body_len = 0u;

            signed_request.method = method;
            signed_request.url = url;
            signed_request.nonce = nonce;
            signed_request.body = body;
            signed_request.body_len = request.body_len;
            signed_response.status = http.status;
            signed_response.body = http.body;
            signed_response.body_len = http.body_len;
            status = tamga_response_signature_verify(
                client->signing_keys, client->signing_required && success, &signed_request,
                &signed_response, &signed_body, &signed_body_len);
            if (status != TAMGA_OK) {
                tamga_http_response_free(&http);
                goto cleanup;
            }
            if (signed_body != NULL) {
                tamga_secure_free(http.body, http.body_len);
                http.body = signed_body;
                http.body_len = signed_body_len;
            }
        }

        response = tamga_response_from_http(&http);
        tamga_http_response_free(&http);
        if (response == NULL) {
            status = tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not read the response");
            goto cleanup;
        }

        if (response->status >= 200 && response->status < 300) {
            *out_response = response;
            status = TAMGA_OK;
            goto cleanup;
        }

        status = tamga_map_api_error(response);
        /* The response is still handed back on failure: it carries the
         * server's own error code and detail, which is usually the only
         * actionable part. */
        *out_response = response;
        (void)tamga_error_set(status, "the server returned HTTP %d%s%s", response->status,
                              (response->api_error_code != NULL) ? " " : "",
                              (response->api_error_code != NULL) ? response->api_error_code : "");
        goto cleanup;
    }

cleanup:
    /* Only the auth header and the sanitised version were allocated; every
     * other header value is a literal. */
    tamga_free(auth_name);
    tamga_string_free(auth_value);
    tamga_string_free(version);
    tamga_string_free(url);
    return status;
}

/* --- lifecycle and configuration ---------------------------------------- */

/*
 * Builds https://{host}, with no path.
 *
 * An explicit http:// is preserved rather than upgraded. Production is always
 * HTTPS, but keeping the scheme the caller gave is what lets the same client
 * point at a local mock server without a test-only code path -- and silently
 * rewriting a URL is worse than honouring it.
 */
static char *tamga_client_compose_origin(const char *host) {
    TamgaBuf buf;
    const char *trimmed = host;
    size_t len;
    char *result;

    while (*trimmed == ' ') {
        trimmed++;
    }
    len = strlen(trimmed);
    while (len > 0u && (trimmed[len - 1u] == '/' || trimmed[len - 1u] == ' ')) {
        len--;
    }

    tamga_buf_init(&buf);
    /* A scheme the caller supplied is kept as-is; a bare host gets https.
     * An explicit http:// is honoured rather than upgraded -- production is
     * always HTTPS, but silently rewriting a URL is worse than obeying it,
     * and it is what makes a local mock server usable without a test-only
     * code path. */
    if (!((len > 7u && strncmp(trimmed, "http://", 7u) == 0) ||
          (len > 8u && strncmp(trimmed, "https://", 8u) == 0))) {
        tamga_buf_append_str(&buf, "https://");
    }
    tamga_buf_append(&buf, trimmed, len);

    result = tamga_buf_detach_string(&buf, NULL);
    tamga_buf_free(&buf);
    return result;
}

/* Builds {origin}/v1/accounts/{account_id} -- the prefix every account-scoped
 * route resolves against. */
static char *tamga_client_compose_base_url(const char *origin, const char *account_id) {
    TamgaBuf buf;
    char *result;

    tamga_buf_init(&buf);
    tamga_buf_append_str(&buf, origin);
    tamga_buf_append_str(&buf, "/v1/accounts/");
    tamga_buf_append_str(&buf, account_id);

    result = tamga_buf_detach_string(&buf, NULL);
    tamga_buf_free(&buf);
    return result;
}

TamgaErrorCode tamga_client_new(const char *account_id, const char *host,
                                TamgaClient **out_client) {
    TamgaClient *client;

    tamga_error_clear();

    if (account_id == NULL || host == NULL || out_client == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "account_id, host and out_client are all required");
    }
    if (account_id[0] == '\0' || host[0] == '\0') {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "account_id and host must not be empty");
    }
    *out_client = NULL;

    client = (TamgaClient *)tamga_calloc(1u, sizeof(*client));
    if (client == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the client");
    }

    client->account_id = tamga_strdup(account_id);
    client->host = tamga_strdup(host);
    client->api_version = tamga_strdup(TAMGA_DEFAULT_API_VERSION);
    client->origin = tamga_client_compose_origin(host);
    client->base_url =
        (client->origin != NULL) ? tamga_client_compose_base_url(client->origin, account_id) : NULL;
    client->timeout_ms = TAMGA_DEFAULT_TIMEOUT_MS;
    client->max_retries = TAMGA_DEFAULT_MAX_RETRIES;
    client->auth_configured = false;

    if (client->account_id == NULL || client->host == NULL || client->api_version == NULL ||
        client->origin == NULL || client->base_url == NULL) {
        tamga_client_free(client);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the client");
    }

    /* A build with no backend still produces a usable client -- the caller
     * can register a transport, and every offline entry point is unaffected.
     * The failure surfaces at request time, with an actionable message. */
    client->transport = tamga_http_transport_create_default();
    client->transport_is_default = client->transport != NULL;

    *out_client = client;
    return TAMGA_OK;
}

void tamga_client_free(TamgaClient *client) {
    if (client == NULL) {
        return;
    }
    tamga_string_free(client->account_id);
    tamga_string_free(client->host);
    tamga_string_free(client->api_version);
    tamga_string_free(client->origin);
    tamga_string_free(client->base_url);
    /* Credentials, so erased rather than merely released. */
    tamga_string_free(client->auth_primary);
    tamga_string_free(client->auth_secondary);
    tamga_string_free(client->product_id);
    tamga_key_set_destroy(client->signing_keys);
    tamga_http_transport_destroy(client->transport);
    tamga_string_free(client->environment);
    if (client->download_destroy != NULL) {
        client->download_destroy(client->download_user_data);
    }
    tamga_secure_free(client, sizeof(*client));
}

TamgaErrorCode tamga_client_set_auth(TamgaClient *client, TamgaAuthKind kind, const char *primary,
                                     const char *secondary) {
    char *primary_copy;
    char *secondary_copy = NULL;

    tamga_error_clear();

    if (client == NULL || primary == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and primary are required");
    }
    switch (kind) {
    case TAMGA_AUTH_BEARER:
    case TAMGA_AUTH_LICENSE:
    case TAMGA_AUTH_BASIC_TOKEN:
    case TAMGA_AUTH_BASIC_LICENSE:
    case TAMGA_AUTH_QUERY_TOKEN:
        break;
    case TAMGA_AUTH_BASIC_EMAIL_PASSWORD:
        if (secondary == NULL) {
            return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "the email form requires a password");
        }
        break;
    default:
        /* Reached via a raw value from a stale header or a binding; a C enum
         * has no validity range at the ABI level. */
        return tamga_error_set(TAMGA_ERR_UNSUPPORTED_SCHEME, "unknown auth kind");
    }

    /* Bearer and License place the credential directly into a header value;
     * Basic base64-encodes it and the query transport percent-encodes it, so
     * only the first two can carry a line break through. Checked for all of
     * them anyway -- a credential containing CR or LF is a caller mistake in
     * every form. */
    if (!tamga_header_value_is_safe(primary) ||
        (secondary != NULL && !tamga_header_value_is_safe(secondary))) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "the credential contains a line break");
    }

    primary_copy = tamga_strdup(primary);
    if (primary_copy == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not store the credential");
    }
    if (secondary != NULL) {
        secondary_copy = tamga_strdup(secondary);
        if (secondary_copy == NULL) {
            tamga_string_free(primary_copy);
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not store the credential");
        }
    }

    tamga_string_free(client->auth_primary);
    tamga_string_free(client->auth_secondary);
    client->auth_primary = primary_copy;
    client->auth_secondary = secondary_copy;
    client->auth_kind = kind;
    client->auth_configured = true;
    return TAMGA_OK;
}

TamgaErrorCode tamga_client_set_api_version(TamgaClient *client, const char *version) {
    char *copy;

    tamga_error_clear();
    if (client == NULL || version == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and version are required");
    }
    copy = tamga_strdup(version);
    if (copy == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not store the version");
    }
    tamga_string_free(client->api_version);
    client->api_version = copy;
    return TAMGA_OK;
}

TamgaErrorCode tamga_client_set_timeout_ms(TamgaClient *client, unsigned int timeout_ms) {
    tamga_error_clear();
    if (client == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client is required");
    }
    if (timeout_ms == 0u) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID, "the timeout must be positive");
    }
    client->timeout_ms = timeout_ms;
    return TAMGA_OK;
}

TamgaErrorCode tamga_client_set_max_retries(TamgaClient *client, unsigned int max_retries) {
    tamga_error_clear();
    if (client == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client is required");
    }
    if (max_retries > 16u) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "an unreasonable retry count would let one call block for "
                               "hours");
    }
    client->max_retries = max_retries;
    return TAMGA_OK;
}

TamgaErrorCode tamga_client_set_product_id(TamgaClient *client, const char *product_id) {
    char canonical[TAMGA_UUID_STRING_SIZE];
    char *copy = NULL;

    tamga_error_clear();
    if (client == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client is required");
    }
    if (product_id != NULL) {
        if (!tamga_uuid_normalize(product_id, canonical)) {
            return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "product_id must be a UUID");
        }
        copy = tamga_strdup(canonical);
        if (copy == NULL) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not store the product id");
        }
    }
    tamga_string_free(client->product_id);
    client->product_id = copy;
    return TAMGA_OK;
}

TamgaErrorCode tamga_client_set_environment(TamgaClient *client, const char *environment) {
    char *copy = NULL;

    tamga_error_clear();
    if (client == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client is required");
    }
    if (environment != NULL) {
        if (environment[0] == '\0' || !tamga_header_value_is_safe(environment)) {
            return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                                   "the environment must be a non-empty single line");
        }
        copy = tamga_strdup(environment);
        if (copy == NULL) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not store the environment");
        }
    }
    tamga_string_free(client->environment);
    client->environment = copy;
    return TAMGA_OK;
}

TamgaErrorCode tamga_client_set_download_transport(TamgaClient *client, TamgaHttpDownloadFn perform,
                                                   void *user_data, void (*destroy)(void *)) {
    tamga_error_clear();
    if (client == NULL || perform == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and perform are required");
    }
    if (client->download_destroy != NULL) {
        client->download_destroy(client->download_user_data);
    }
    client->download = perform;
    client->download_user_data = user_data;
    client->download_destroy = destroy;
    return TAMGA_OK;
}

TamgaErrorCode tamga_client_set_response_signing(TamgaClient *client,
                                                 const TamgaSigningKeySet *keys, bool require) {
    TamgaSigningKeySet *copy = NULL;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client is required");
    }
    if (keys == NULL) {
        if (require) {
            return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                                   "signed responses cannot be required without a key set to "
                                   "verify them with");
        }
    } else {
        status = tamga_key_set_clone(keys, &copy);
        if (status != TAMGA_OK) {
            return status;
        }
    }
    tamga_key_set_destroy(client->signing_keys);
    client->signing_keys = copy;
    client->signing_required = require && copy != NULL;
    return TAMGA_OK;
}

void tamga_client_set_nonce_source_for_test(TamgaClient *client, bool (*source)(char *out_nonce)) {
    if (client != NULL) {
        client->nonce_source = source;
    }
}

bool tamga_has_builtin_transport(void) {
    return tamga_http_have_default_transport();
}

/* --- caller-supplied transport ------------------------------------------ */

/*
 * The bridge between the public callback signature -- which deliberately
 * exposes no struct layouts, so the ABI does not freeze them -- and the
 * internal vtable.
 */
struct TamgaHttpResult {
    TamgaHttpResponse *response;
};

typedef struct TamgaCustomTransport {
    TamgaHttpFn perform;
    void *user_data;
    void (*destroy)(void *);
} TamgaCustomTransport;

void tamga_http_result_set_status(TamgaHttpResult *result, int status) {
    if (result != NULL && result->response != NULL) {
        result->response->status = status;
    }
}

bool tamga_http_result_set_body(TamgaHttpResult *result, const char *body, uintptr_t body_len) {
    char *copy;

    if (result == NULL || result->response == NULL) {
        return false;
    }
    if (body == NULL) {
        return false;
    }
    if ((size_t)body_len > TAMGA_MAX_REASONABLE_LEN) {
        result->response->failure = TAMGA_TRANSPORT_FAIL_OVERSIZED;
        return false;
    }
    /* Length-authoritative and NUL-tolerant, matching what the built-in
     * transports do with a body containing a raw NUL. tamga_strndup would
     * reject it, which made the same response succeed through libcurl and
     * fail through a caller-supplied transport. */
    copy = tamga_memdup_terminated(body, (size_t)body_len);
    if (copy == NULL) {
        /* The reason is recorded here rather than left to the caller: a
         * transport callback can only return false, so without this the
         * client would report a machine that is out of memory as a network
         * failure, and the caller would retry it forever. */
        result->response->failure = TAMGA_TRANSPORT_FAIL_OUT_OF_MEMORY;
        return false;
    }
    tamga_secure_free(result->response->body, result->response->body_len);
    result->response->body = copy;
    result->response->body_len = (size_t)body_len;
    return true;
}

bool tamga_http_result_add_header(TamgaHttpResult *result, const char *name, const char *value) {
    if (result == NULL || result->response == NULL) {
        return false;
    }
    if (!tamga_http_response_add_header(result->response, name, value)) {
        /* Either the 512-header cap or an allocation failure. The cap is not
         * reachable from a sane transport, so attributing this to memory is
         * the useful reading; a transport that hits the cap has bigger
         * problems than the error code. */
        result->response->failure = TAMGA_TRANSPORT_FAIL_OUT_OF_MEMORY;
        return false;
    }
    return true;
}

static bool tamga_custom_perform(void *user_data, const TamgaHttpRequest *request,
                                 TamgaHttpResponse *response) {
    TamgaCustomTransport *custom = (TamgaCustomTransport *)user_data;
    const char *names[8];
    const char *values[8];
    TamgaHttpResult result;
    size_t i;
    size_t count = request->header_count;

    if (custom == NULL || custom->perform == NULL) {
        return false;
    }
    if (count > (sizeof(names) / sizeof(names[0]))) {
        return false;
    }
    for (i = 0u; i < count; i++) {
        names[i] = request->headers[i].name;
        values[i] = request->headers[i].value;
    }

    result.response = response;
    return custom->perform(custom->user_data, request->method, request->url, names, values,
                           (uintptr_t)count, request->body, (uintptr_t)request->body_len,
                           request->timeout_ms, &result);
}

static void tamga_custom_destroy(void *user_data) {
    TamgaCustomTransport *custom = (TamgaCustomTransport *)user_data;
    if (custom == NULL) {
        return;
    }
    if (custom->destroy != NULL) {
        custom->destroy(custom->user_data);
    }
    tamga_free(custom);
}

TamgaErrorCode tamga_client_set_transport(TamgaClient *client, TamgaHttpFn perform, void *user_data,
                                          void (*destroy)(void *)) {
    TamgaHttpTransport *transport;
    TamgaCustomTransport *custom;

    tamga_error_clear();
    if (client == NULL || perform == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and perform are required");
    }

    custom = (TamgaCustomTransport *)tamga_calloc(1u, sizeof(*custom));
    if (custom == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the transport");
    }
    custom->perform = perform;
    custom->user_data = user_data;
    custom->destroy = destroy;

    transport = (TamgaHttpTransport *)tamga_calloc(1u, sizeof(*transport));
    if (transport == NULL) {
        tamga_free(custom);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the transport");
    }
    transport->user_data = custom;
    transport->perform = tamga_custom_perform;
    transport->destroy = tamga_custom_destroy;

    tamga_http_transport_destroy(client->transport);
    client->transport = transport;
    client->transport_is_default = false;
    return TAMGA_OK;
}
