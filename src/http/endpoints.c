/*
 * endpoints.c -- one function per server endpoint.
 *
 * Each is a thin composition: build a path, build a body, hand both to
 * tamga_client_send(), which owns authentication, headers, the retry policy
 * and the error model. The interesting decisions live there; what lives here
 * is the protocol's shape, including the places where that shape is not
 * uniform.
 *
 * Two of those are worth knowing before reading:
 *
 *   - POST /components and POST /processes take FLAT bodies, not JSON:API
 *     envelopes, unlike POST /machines. That asymmetry is the server's, and
 *     following it is not an oversight here.
 *   - GET  .../actions/validate (quick-validate) returns a flat body with no
 *     data envelope, unlike the other two validation endpoints.
 */
#include <stdio.h>
#include <string.h>

#include "checkout/machine_file.h"
#include "checkout/verify_options.h"
#include "http/client.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/buf.h"
#include "util/hw_internal.h"
#include "util/json.h"
#include "util/uuid.h"

/* Every identifier interpolated into a path is a UUID from the server or the
 * caller. Validating it here means a path can never be built from something
 * containing a slash or a query separator -- which is how an id turns into a
 * request against a different endpoint. */
static TamgaErrorCode tamga_require_uuid(const char *value, const char *what) {
    char canonical[TAMGA_UUID_STRING_SIZE];

    if (value == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "%s is required", what);
    }
    if (!tamga_uuid_normalize(value, canonical)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "%s must be a UUID", what);
    }
    return TAMGA_OK;
}

/* Builds "<prefix><id><suffix>" with the id normalised to canonical form. */
static char *tamga_path(const char *prefix, const char *id, const char *suffix) {
    TamgaBuf buf;
    char canonical[TAMGA_UUID_STRING_SIZE];
    char *path;

    tamga_buf_init(&buf);
    tamga_buf_append_str(&buf, prefix);
    if (id != NULL) {
        if (!tamga_uuid_normalize(id, canonical)) {
            tamga_buf_free(&buf);
            return NULL;
        }
        tamga_buf_append_str(&buf, canonical);
    }
    if (suffix != NULL) {
        tamga_buf_append_str(&buf, suffix);
    }
    path = tamga_buf_detach_string(&buf, NULL);
    tamga_buf_free(&buf);
    return path;
}

/* Parses caller-supplied JSON text into a tree, or reports why not. */
static TamgaErrorCode tamga_parse_optional_object(const char *json, const char *what,
                                                  TamgaJson **out) {
    const char *error = NULL;

    *out = NULL;
    if (json == NULL) {
        return TAMGA_OK;
    }
    *out = tamga_json_parse(json, strlen(json), &error);
    if (*out == NULL) {
        if (tamga_json_error_is_out_of_memory(error)) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse %s", what);
        }
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "%s is not valid JSON: %s", what,
                               (error != NULL) ? error : "unknown");
    }
    if (tamga_json_type(*out) != TAMGA_JSON_OBJECT) {
        tamga_json_free(*out);
        *out = NULL;
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "%s must be a JSON object", what);
    }
    return TAMGA_OK;
}

/* GETs one resource: "<prefix><id><suffix>", with `id` normalised. */
static TamgaErrorCode tamga_get_resource(TamgaClient *client, const char *prefix, const char *id,
                                         const char *what, const char *suffix,
                                         TamgaResponse **out_response) {
    char *path;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(id, what);
    if (status != TAMGA_OK) {
        return status;
    }
    path = tamga_path(prefix, id, suffix);
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    status = tamga_client_send(client, "GET", path, NULL, NULL, NULL, false, out_response);
    tamga_string_free(path);
    return status;
}

/*
 * Appends "name=<percent-encoded value>" to a query buffer, with the
 * separator the position needs.
 *
 * `name` is a literal from this file and goes in verbatim, including the
 * percent-encoded brackets of a `filter[...]`/`page[...]` key; `value` is
 * caller input and is always encoded, so a fingerprint containing `&` cannot
 * add a parameter of its own.
 */
static bool tamga_query_add(TamgaBuf *buf, bool *first, const char *name, const char *value) {
    char *encoded = tamga_url_encode(value);

    if (encoded == NULL) {
        return false;
    }
    if (!*first) {
        tamga_buf_append_byte(buf, '&');
    }
    *first = false;
    tamga_buf_append_str(buf, name);
    tamga_buf_append_byte(buf, '=');
    tamga_buf_append_str(buf, encoded);
    tamga_string_free(encoded);
    return true;
}

/* --- licence validation -------------------------------------------------- */

/*
 * The scope a validation request actually carries: the caller's `scope_json`
 * plus the client's product pin, and the product and policy that scope asks
 * for, copied out so the response can be checked against them after the
 * request tree is gone.
 *
 * An explicit `product` in the caller's scope wins over the pin. With neither
 * a scope nor a pin `*out_scope` stays NULL and the wire is what it always was.
 * `drop_unsupported` removes `version` and `checksum`, which the server answers
 * with 422 SCOPE_NOT_SUPPORTED.
 */
static TamgaErrorCode tamga_effective_scope(const TamgaClient *client, const char *scope_json,
                                            bool drop_unsupported, TamgaJson **out_scope,
                                            char **out_product, char **out_policy) {
    TamgaJson *parsed = NULL;
    TamgaJson *scope;
    const char *product;
    const char *policy;
    TamgaErrorCode status;
    size_t i;

    *out_scope = NULL;
    *out_product = NULL;
    *out_policy = NULL;

    status = tamga_parse_optional_object(scope_json, "scope_json", &parsed);
    if (status != TAMGA_OK) {
        return status;
    }
    scope = parsed;
    if (parsed != NULL && drop_unsupported) {
        scope = tamga_json_new_object();
        for (i = 0u; scope != NULL && i < tamga_json_object_len(parsed); i++) {
            const char *key = tamga_json_object_key_at(parsed, i);
            TamgaJson *copy;

            if (strcmp(key, "version") == 0 || strcmp(key, "checksum") == 0) {
                continue;
            }
            copy = tamga_json_clone(tamga_json_object_value_at(parsed, i));
            if (copy == NULL || !tamga_json_object_set(scope, key, copy)) {
                tamga_json_free(scope);
                scope = NULL;
            }
        }
        tamga_json_free(parsed);
        if (scope == NULL) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
        }
    }
    /* An explicit product (or policy) must be a string. A null or a number would
     * both defeat the pin below and leave nothing for the assertion to compare
     * against, so it is refused rather than quietly ignored. */
    if ((tamga_json_object_get(scope, "product") != NULL &&
         tamga_json_as_string(tamga_json_object_get(scope, "product"), NULL) == NULL) ||
        (tamga_json_object_get(scope, "policy") != NULL &&
         tamga_json_as_string(tamga_json_object_get(scope, "policy"), NULL) == NULL)) {
        tamga_json_free(scope);
        return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                               "scope.product and scope.policy must be strings");
    }
    if (client->product_id != NULL && tamga_json_object_get(scope, "product") == NULL) {
        if (scope == NULL) {
            scope = tamga_json_new_object();
        }
        if (scope == NULL ||
            !tamga_json_object_set(
                scope, "product",
                tamga_json_new_string(client->product_id, strlen(client->product_id)))) {
            tamga_json_free(scope);
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
        }
    }

    product = tamga_json_as_string(tamga_json_object_get(scope, "product"), NULL);
    policy = tamga_json_as_string(tamga_json_object_get(scope, "policy"), NULL);
    if (product != NULL) {
        *out_product = tamga_strdup(product);
    }
    if (policy != NULL) {
        *out_policy = tamga_strdup(policy);
    }
    if ((product != NULL && *out_product == NULL) || (policy != NULL && *out_policy == NULL)) {
        tamga_string_free(*out_product);
        tamga_string_free(*out_policy);
        *out_product = NULL;
        *out_policy = NULL;
        tamga_json_free(scope);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    *out_scope = scope;
    return TAMGA_OK;
}

/* Runs the scope assertion on a successful answer, then releases the copies. */
static void tamga_assert_and_release(TamgaErrorCode status, TamgaResponse *response, char *product,
                                     char *policy) {
    if (status == TAMGA_OK) {
        tamga_response_apply_scope_assertion(response, product, policy);
    }
    tamga_string_free(product);
    tamga_string_free(policy);
}

static TamgaErrorCode tamga_validate_key_with_scope(TamgaClient *client, const char *license_key,
                                                    const char *scope_json, const char *otp,
                                                    TamgaResponse **out_response) {
    TamgaJson *body;
    TamgaJson *scope = NULL;
    char *product = NULL;
    char *policy = NULL;
    char *text;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || license_key == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "client, license_key and out_response are required");
    }
    status = tamga_effective_scope(client, scope_json, true, &scope, &product, &policy);
    if (status != TAMGA_OK) {
        return status;
    }

    body = tamga_json_new_object();
    if (body == NULL || !tamga_json_object_set(
                            body, "key", tamga_json_new_string(license_key, strlen(license_key)))) {
        tamga_json_free(body);
        tamga_json_free(scope);
        tamga_string_free(product);
        tamga_string_free(policy);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    if (scope != NULL && !tamga_json_object_set(body, "scope", scope)) {
        tamga_json_free(body);
        tamga_string_free(product);
        tamga_string_free(policy);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    text = tamga_json_write(body, NULL);
    tamga_json_free(body);
    if (text == NULL) {
        tamga_string_free(product);
        tamga_string_free(policy);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "POST", "/licenses/actions/validate-key", NULL, text, otp,
                               true, out_response);
    tamga_string_free(text);
    tamga_assert_and_release(status, *out_response, product, policy);
    return status;
}

TamgaErrorCode tamga_client_validate_by_key(TamgaClient *client, const char *license_key,
                                            const char *otp, TamgaResponse **out_response) {
    return tamga_validate_key_with_scope(client, license_key, NULL, otp, out_response);
}

TamgaErrorCode tamga_client_validate_by_key_scoped(TamgaClient *client, const char *license_key,
                                                   const char *scope_json, const char *otp,
                                                   TamgaResponse **out_response) {
    return tamga_validate_key_with_scope(client, license_key, scope_json, otp, out_response);
}

TamgaErrorCode tamga_client_validate_by_id(TamgaClient *client, const char *license_id,
                                           const char *scope_json, bool skip_touch, const char *otp,
                                           TamgaResponse **out_response) {
    TamgaJson *root;
    TamgaJson *meta;
    TamgaJson *scope = NULL;
    char *product = NULL;
    char *policy = NULL;
    char *path;
    char *text;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(license_id, "license_id");
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_effective_scope(client, scope_json, false, &scope, &product, &policy);
    if (status != TAMGA_OK) {
        return status;
    }

    /*
     * `meta` is put inside `root` BEFORE it is populated, so that from that
     * point on freeing `root` releases everything. Populating first and
     * attaching last -- the obvious order -- means a failure part-way leaves
     * `meta` owned by nobody, and the single `tamga_json_free(root)` cleanup
     * silently leaks it. That was a real leak here, in tamga_checkout_body
     * and in tamga_proof_build_payload, all three found by the allocation
     * walk in tests/unit/alloc_failure_test.c.
     */
    root = tamga_json_new_object();
    meta = tamga_json_new_object();
    if (root == NULL || meta == NULL) {
        tamga_json_free(root);
        tamga_json_free(meta);
        tamga_json_free(scope);
        tamga_string_free(product);
        tamga_string_free(policy);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    if (!tamga_json_object_set(root, "meta", meta)) {
        /* The failed setter consumed `meta`; only `scope` is still ours. */
        tamga_json_free(root);
        tamga_json_free(scope);
        tamga_string_free(product);
        tamga_string_free(policy);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    /* Insertion order is the wire order, and the wire bytes are pinned by
     * tests/http/endpoints_test.c -- so `scope` is freed explicitly on this
     * path rather than being attached early to make the ownership simpler. */
    if (!tamga_json_object_set(meta, "skip_touch", tamga_json_new_bool(skip_touch))) {
        tamga_json_free(root);
        tamga_json_free(scope);
        tamga_string_free(product);
        tamga_string_free(policy);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    if (scope != NULL && !tamga_json_object_set(meta, "scope", scope)) {
        tamga_json_free(root);
        tamga_string_free(product);
        tamga_string_free(policy);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    text = tamga_json_write(root, NULL);
    tamga_json_free(root);
    path = tamga_path("/licenses/", license_id, "/actions/validate");
    if (text == NULL || path == NULL) {
        tamga_string_free(text);
        tamga_string_free(path);
        tamga_string_free(product);
        tamga_string_free(policy);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "POST", path, NULL, text, otp, true, out_response);
    tamga_string_free(text);
    tamga_string_free(path);
    tamga_assert_and_release(status, *out_response, product, policy);
    return status;
}

TamgaErrorCode tamga_client_quick_validate(TamgaClient *client, const char *license_id,
                                           const char *otp, TamgaResponse **out_response) {
    char *path;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(license_id, "license_id");
    if (status != TAMGA_OK) {
        return status;
    }
    path = tamga_path("/licenses/", license_id, "/actions/validate");
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    status = tamga_client_send(client, "GET", path, NULL, NULL, otp, false, out_response);
    tamga_string_free(path);
    /* No assertion here, on purpose: the route takes no scope and its flat
     * reply names no product, so a pin could only ever fail it. A pinned or
     * scoped client uses tamga_client_validate_by_id() instead. */
    return status;
}

TamgaErrorCode tamga_client_check_in(TamgaClient *client, const char *license_id,
                                     TamgaResponse **out_response) {
    char *path;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(license_id, "license_id");
    if (status != TAMGA_OK) {
        return status;
    }
    path = tamga_path("/licenses/", license_id, "/actions/check-in");
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    status = tamga_client_send(client, "POST", path, NULL, NULL, NULL, true, out_response);
    tamga_string_free(path);
    return status;
}

/* --- licence and policy reads -------------------------------------------- */

/*
 * ⚠️ Neither of the two licence reads below is confined to the licence the
 * credential belongs to.
 *
 * `require_license_scope` -- the server-side check that stops a licence key
 * being used against a different licence's id -- is applied to validate,
 * quick-validate, validate-key and check-out. It is NOT applied to
 * `GET /licenses/{id}` or `GET /licenses/{id}/policy`
 * (tamga-api `src/features/licenses/get_license.rs`,
 * `get_license_policy.rs`), which gate on the `license.read` permission
 * alone -- and `Role::LicenseToken` carries `license.read` by default. The
 * licence resource's `attributes.key` is the plaintext licence key.
 *
 * So a caller holding one licence key can read every other licence's key in
 * the same account by id. That is the server's behaviour, reported upstream;
 * an SDK cannot fix it, and this note exists so that nobody reads these two
 * functions as a scoped, safe surface. Do not build a feature that hands an
 * end user's licence key to code that only needs to know its policy.
 */

TamgaErrorCode tamga_client_get_license(TamgaClient *client, const char *license_id,
                                        TamgaResponse **out_response) {
    return tamga_get_resource(client, "/licenses/", license_id, "license_id", NULL, out_response);
}

TamgaErrorCode tamga_client_get_license_policy(TamgaClient *client, const char *license_id,
                                               TamgaResponse **out_response) {
    return tamga_get_resource(client, "/licenses/", license_id, "license_id", "/policy",
                              out_response);
}

/*
 * `GET /policies/{policy_id}` gates on the `policy.read` permission, which
 * `Role::LicenseToken` does NOT carry (tamga-api
 * `src/shared/authz/mod.rs`, the LicenseToken default-permission list). A
 * licence-key credential therefore gets `403` here, whatever the policy's
 * authentication strategy. Reaching a policy from a licence key is what
 * tamga_client_get_license_policy() is for: it gates on `license.read`,
 * which a licence key does carry, and returns the identical policy resource.
 */
TamgaErrorCode tamga_client_get_policy(TamgaClient *client, const char *policy_id,
                                       TamgaResponse **out_response) {
    return tamga_get_resource(client, "/policies/", policy_id, "policy_id", NULL, out_response);
}

/* --- checkout ------------------------------------------------------------ */

static char *tamga_checkout_query(bool encrypt, int64_t ttl_seconds) {
    TamgaBuf buf;
    char *query;

    tamga_buf_init(&buf);
    tamga_buf_append_str(&buf, encrypt ? "encrypt=true" : "encrypt=false");
    if (ttl_seconds > 0) {
        tamga_buf_append_fmt(&buf, "&ttl=%lld", (long long)ttl_seconds);
    }
    query = tamga_buf_detach_string(&buf, NULL);
    tamga_buf_free(&buf);
    return query;
}

static char *tamga_checkout_body(bool encrypt, int64_t ttl_seconds) {
    TamgaJson *root = tamga_json_new_object();
    TamgaJson *meta = tamga_json_new_object();
    char *text;

    if (root == NULL || meta == NULL) {
        tamga_json_free(root);
        tamga_json_free(meta);
        return NULL;
    }
    /* Attached before it is populated -- see the note in
     * tamga_client_validate_by_id for why the other order leaks. */
    if (!tamga_json_object_set(root, "meta", meta)) {
        tamga_json_free(root);
        return NULL;
    }
    if (!tamga_json_object_set(meta, "encrypt", tamga_json_new_bool(encrypt)) ||
        !tamga_json_object_set(meta, "ttl",
                               (ttl_seconds > 0) ? tamga_json_new_int(ttl_seconds)
                                                 : tamga_json_new_null())) {
        tamga_json_free(root);
        return NULL;
    }
    text = tamga_json_write(root, NULL);
    tamga_json_free(root);
    return text;
}

/* Shared by all four checkout entry points. `raw` selects the GET form, which
 * returns the certificate verbatim, over the POST form, which wraps it in a
 * JSON:API resource with ttl/expiry/issued metadata. */
static TamgaErrorCode tamga_checkout(TamgaClient *client, const char *prefix, const char *id,
                                     const char *what, bool encrypt, int64_t ttl_seconds, bool raw,
                                     TamgaResponse **out_response) {
    char *path;
    char *query = NULL;
    char *body = NULL;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(id, what);
    if (status != TAMGA_OK) {
        return status;
    }
    /* Pre-checked so a caller gets a typed error before the round trip
     * instead of only discovering the problem as a 422. */
    if (ttl_seconds > 0 && !tamga_machine_file_ttl_is_valid(ttl_seconds)) {
        return tamga_error_set(TAMGA_ERR_TTL_INVALID, "ttl must be between 1 second and 365 days");
    }

    path = tamga_path(prefix, id, "/actions/check-out");
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    if (raw) {
        query = tamga_checkout_query(encrypt, ttl_seconds);
        if (query == NULL) {
            tamga_string_free(path);
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
        }
        status = tamga_client_send(client, "GET", path, query, NULL, NULL, false, out_response);
    } else {
        body = tamga_checkout_body(encrypt, ttl_seconds);
        if (body == NULL) {
            tamga_string_free(path);
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
        }
        status = tamga_client_send(client, "POST", path, NULL, body, NULL, true, out_response);
    }

    tamga_string_free(path);
    tamga_string_free(query);
    tamga_string_free(body);
    return status;
}

TamgaErrorCode tamga_client_check_out_license(TamgaClient *client, const char *license_id,
                                              bool encrypt, int64_t ttl_seconds,
                                              TamgaResponse **out_response) {
    return tamga_checkout(client, "/licenses/", license_id, "license_id", encrypt, ttl_seconds,
                          true, out_response);
}

TamgaErrorCode tamga_client_check_out_license_json(TamgaClient *client, const char *license_id,
                                                   bool encrypt, int64_t ttl_seconds,
                                                   TamgaResponse **out_response) {
    return tamga_checkout(client, "/licenses/", license_id, "license_id", encrypt, ttl_seconds,
                          false, out_response);
}

TamgaErrorCode tamga_client_check_out_machine(TamgaClient *client, const char *machine_id,
                                              bool encrypt, int64_t ttl_seconds,
                                              TamgaResponse **out_response) {
    return tamga_checkout(client, "/machines/", machine_id, "machine_id", encrypt, ttl_seconds,
                          true, out_response);
}

TamgaErrorCode tamga_client_check_out_machine_json(TamgaClient *client, const char *machine_id,
                                                   bool encrypt, int64_t ttl_seconds,
                                                   TamgaResponse **out_response) {
    return tamga_checkout(client, "/machines/", machine_id, "machine_id", encrypt, ttl_seconds,
                          false, out_response);
}

/* --- machines ------------------------------------------------------------ */

TamgaErrorCode tamga_client_create_machine(TamgaClient *client, const char *license_id,
                                           const char *fingerprint, const char *options_json,
                                           TamgaResponse **out_response) {
    TamgaJson *options = NULL;
    TamgaJson *root;
    TamgaJson *data;
    TamgaJson *attributes;
    TamgaJson *relationships;
    TamgaJson *license;
    TamgaJson *license_data;
    char canonical[TAMGA_UUID_STRING_SIZE];
    char *text;
    TamgaErrorCode status;
    size_t i;
    static const char *const optional_fields[] = {"name",  "ip",     "hostname", "platform",
                                                  "cores", "memory", "disk",     "metadata"};

    tamga_error_clear();
    if (client == NULL || fingerprint == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "client, fingerprint and out_response are required");
    }
    status = tamga_require_uuid(license_id, "license_id");
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_parse_optional_object(options_json, "options_json", &options);
    if (status != TAMGA_OK) {
        return status;
    }
    /* tamga_require_uuid above already parsed this same string with the
     * same parser, so this cannot fail -- but it is checked rather than
     * discarded, both because GCC rejects (void) as a suppression for a
     * warn_unused_result function and because an invariant that is
     * enforced survives the earlier call being moved. */
    if (!tamga_uuid_normalize(license_id, canonical)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "license_id must be a UUID");
    }

    root = tamga_json_new_object();
    data = tamga_json_new_object();
    attributes = tamga_json_new_object();
    relationships = tamga_json_new_object();
    license = tamga_json_new_object();
    license_data = tamga_json_new_object();
    if (root == NULL || data == NULL || attributes == NULL || relationships == NULL ||
        license == NULL || license_data == NULL) {
        tamga_json_free(root);
        tamga_json_free(data);
        tamga_json_free(attributes);
        tamga_json_free(relationships);
        tamga_json_free(license);
        tamga_json_free(license_data);
        tamga_json_free(options);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    /*
     * The whole tree is assembled first, empty, so that `root` owns every
     * node before any of them is populated. Everything after this point is
     * covered by a single tamga_json_free(root) -- which is what the cleanup
     * below has always assumed and, until the allocation walk in
     * tests/unit/alloc_failure_test.c, was not actually true.
     */
    if (!tamga_json_object_set(root, "data", data)) {
        tamga_json_free(root);
        tamga_json_free(attributes);
        tamga_json_free(relationships);
        tamga_json_free(license);
        tamga_json_free(license_data);
        tamga_json_free(options);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    /* "type" goes in before the two sub-objects because insertion order is
     * the wire order, and endpoints_test.c pins these bytes. */
    if (!tamga_json_object_set(data, "type", tamga_json_new_string("machines", 8u))) {
        tamga_json_free(root);
        tamga_json_free(attributes);
        tamga_json_free(relationships);
        tamga_json_free(license);
        tamga_json_free(license_data);
        tamga_json_free(options);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    if (!tamga_json_object_set(data, "attributes", attributes)) {
        tamga_json_free(root);
        tamga_json_free(relationships);
        tamga_json_free(license);
        tamga_json_free(license_data);
        tamga_json_free(options);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    if (!tamga_json_object_set(data, "relationships", relationships)) {
        tamga_json_free(root);
        tamga_json_free(license);
        tamga_json_free(license_data);
        tamga_json_free(options);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    if (!tamga_json_object_set(relationships, "license", license)) {
        tamga_json_free(root);
        tamga_json_free(license_data);
        tamga_json_free(options);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    if (!tamga_json_object_set(license, "data", license_data)) {
        tamga_json_free(root);
        tamga_json_free(options);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = TAMGA_OK;
    if (!tamga_json_object_set(attributes, "fingerprint",
                               tamga_json_new_string(fingerprint, strlen(fingerprint)))) {
        status = TAMGA_ERR_OUT_OF_MEMORY;
    }
    /* Only the recognised optional attributes are forwarded. Copying the
     * caller's object wholesale would let an unrelated key reach the server
     * as an attribute, which is a different request than the one they asked
     * for. */
    for (i = 0u; options != NULL && status == TAMGA_OK &&
                 i < (sizeof(optional_fields) / sizeof(optional_fields[0]));
         i++) {
        const TamgaJson *value = tamga_json_object_get(options, optional_fields[i]);
        if (value != NULL) {
            TamgaJson *copy = tamga_json_clone(value);
            if (copy == NULL || !tamga_json_object_set(attributes, optional_fields[i], copy)) {
                status = TAMGA_ERR_OUT_OF_MEMORY;
            }
        }
    }
    tamga_json_free(options);

    /* Every node below already belongs to root, so these only add leaves. */
    if (status == TAMGA_OK) {
        if (!tamga_json_object_set(license_data, "type", tamga_json_new_string("licenses", 8u)) ||
            !tamga_json_object_set(license_data, "id",
                                   tamga_json_new_string(canonical, strlen(canonical)))) {
            status = TAMGA_ERR_OUT_OF_MEMORY;
        }
    }
    if (status != TAMGA_OK) {
        tamga_json_free(root);
        return tamga_error_set(status, "could not build the request");
    }

    text = tamga_json_write(root, NULL);
    tamga_json_free(root);
    if (text == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "POST", "/machines", NULL, text, NULL, true, out_response);
    tamga_string_free(text);
    return status;
}

TamgaErrorCode tamga_client_delete_machine(TamgaClient *client, const char *machine_id,
                                           TamgaResponse **out_response) {
    char *path;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(machine_id, "machine_id");
    if (status != TAMGA_OK) {
        return status;
    }
    path = tamga_path("/machines/", machine_id, NULL);
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    status = tamga_client_send(client, "DELETE", path, NULL, NULL, NULL, false, out_response);
    tamga_string_free(path);
    return status;
}

TamgaErrorCode tamga_client_get_machine(TamgaClient *client, const char *machine_id,
                                        TamgaResponse **out_response) {
    return tamga_get_resource(client, "/machines/", machine_id, "machine_id", NULL, out_response);
}

TamgaErrorCode tamga_client_update_machine(TamgaClient *client, const char *machine_id,
                                           const char *attributes_json,
                                           TamgaResponse **out_response) {
    TamgaJson *attributes_in = NULL;
    TamgaJson *root;
    TamgaJson *data;
    TamgaJson *attributes;
    char *path;
    char *text;
    TamgaErrorCode status;
    size_t i;
    /* The same allowlist as creation, minus `fingerprint`: the server's
     * UpdateMachineAttributes has no such field, and a machine's fingerprint
     * is the identity the licence's seat is bound to. */
    static const char *const updatable_fields[] = {"name",  "ip",     "hostname", "platform",
                                                   "cores", "memory", "disk",     "metadata"};

    tamga_error_clear();
    if (client == NULL || attributes_json == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "client, attributes_json and out_response are required");
    }
    status = tamga_require_uuid(machine_id, "machine_id");
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_parse_optional_object(attributes_json, "attributes_json", &attributes_in);
    if (status != TAMGA_OK) {
        return status;
    }

    /* Enveloped, like creation and unlike the two flat creates -- and `type`
     * is required, not decorative: the server's UpdateMachineData declares it
     * as a non-optional String, so a body without it is rejected at
     * deserialization with 422 before the handler runs. */
    root = tamga_json_new_object();
    data = tamga_json_new_object();
    attributes = tamga_json_new_object();
    if (root == NULL || data == NULL || attributes == NULL) {
        tamga_json_free(root);
        tamga_json_free(data);
        tamga_json_free(attributes);
        tamga_json_free(attributes_in);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    /* Each child is attached before the next is populated, so a failure
     * part-way is covered by the single tamga_json_free(root) -- see the note
     * in tamga_client_validate_by_id. */
    if (!tamga_json_object_set(root, "data", data)) {
        tamga_json_free(root);
        tamga_json_free(attributes);
        tamga_json_free(attributes_in);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    if (!tamga_json_object_set(data, "type", tamga_json_new_string("machines", 8u))) {
        tamga_json_free(root);
        tamga_json_free(attributes);
        tamga_json_free(attributes_in);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    if (!tamga_json_object_set(data, "attributes", attributes)) {
        tamga_json_free(root);
        tamga_json_free(attributes_in);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = TAMGA_OK;
    for (i = 0u; attributes_in != NULL && status == TAMGA_OK &&
                 i < (sizeof(updatable_fields) / sizeof(updatable_fields[0]));
         i++) {
        const TamgaJson *value = tamga_json_object_get(attributes_in, updatable_fields[i]);
        if (value != NULL) {
            TamgaJson *copy = tamga_json_clone(value);
            if (copy == NULL || !tamga_json_object_set(attributes, updatable_fields[i], copy)) {
                status = TAMGA_ERR_OUT_OF_MEMORY;
            }
        }
    }
    tamga_json_free(attributes_in);
    if (status != TAMGA_OK) {
        tamga_json_free(root);
        return tamga_error_set(status, "could not build the request");
    }

    text = tamga_json_write(root, NULL);
    tamga_json_free(root);
    path = tamga_path("/machines/", machine_id, NULL);
    if (text == NULL || path == NULL) {
        tamga_string_free(text);
        tamga_string_free(path);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "PATCH", path, NULL, text, NULL, true, out_response);
    tamga_string_free(text);
    tamga_string_free(path);
    return status;
}

/*
 * What happens when the create itself fails. Shared by the plain and the
 * idempotent activation so both hand back the same thing on the same path.
 *
 * Creation DOES enforce the licence's limits, and under a strict overage
 * strategy it is where an over-limit activation is rejected: 422 with
 * MACHINE_LIMIT_EXCEEDED, CORE_LIMIT_EXCEEDED, MEMORY_LIMIT_EXCEEDED or
 * DISK_LIMIT_EXCEEDED. There is no machine row then, so nothing to validate
 * and -- critically -- nothing to delete. On that path ALONE the creation
 * response is handed back, so the caller can feed the code to
 * tamga_validation_code_from_error(). Every other failure keeps the 1.3.0
 * contract exactly: `created` is freed here and `*out_response` stays NULL.
 * Widening that would leak one TamgaResponse per failed activation in
 * caller code that did not change, on a patch upgrade. Consumes `created`.
 */
static TamgaErrorCode tamga_activate_create_failed(TamgaErrorCode status, TamgaResponse *created,
                                                   TamgaResponse **out_response) {
    bool is_create_time_limit =
        (created != NULL) && (tamga_validation_code_from_error(status) != TAMGA_VALIDATION_UNKNOWN);

    if (out_response != NULL && is_create_time_limit) {
        *out_response = created;
    } else {
        tamga_response_free(created);
    }
    return (status != TAMGA_OK)
               ? status
               : tamga_error_set(TAMGA_ERR_UNKNOWN,
                                 "the machine was created but the server returned no resource");
}

/*
 * The typed error a non-VALID verdict stands for. A table rather than a
 * switch, like the validation code tables: -Wswitch-enum would demand all 25
 * validation codes be listed to say something about a handful.
 */
static TamgaErrorCode tamga_error_for_verdict(TamgaValidationCode code) {
    static const struct {
        TamgaValidationCode verdict;
        TamgaErrorCode error;
    } MAP[] = {
        {TAMGA_VALIDATION_SUSPENDED, TAMGA_ERR_LICENSE_SUSPENDED},
        {TAMGA_VALIDATION_EXPIRED, TAMGA_ERR_LICENSE_EXPIRED},
        {TAMGA_VALIDATION_PRODUCT_SCOPE_MISMATCH, TAMGA_ERR_PRODUCT_MISMATCH},
        {TAMGA_VALIDATION_POLICY_SCOPE_MISMATCH, TAMGA_ERR_POLICY_MISMATCH},
        {TAMGA_VALIDATION_ENTITLEMENTS_MISSING, TAMGA_ERR_ENTITLEMENTS_MISSING},
        {TAMGA_VALIDATION_FINGERPRINT_SCOPE_MISMATCH, TAMGA_ERR_FINGERPRINT_MISMATCH},
        {TAMGA_VALIDATION_TOO_MANY_MACHINES, TAMGA_ERR_MACHINE_LIMIT_EXCEEDED},
        {TAMGA_VALIDATION_TOO_MANY_CORES, TAMGA_ERR_CORE_LIMIT_EXCEEDED},
        {TAMGA_VALIDATION_TOO_MUCH_MEMORY, TAMGA_ERR_MEMORY_LIMIT_EXCEEDED},
        {TAMGA_VALIDATION_TOO_MUCH_DISK, TAMGA_ERR_DISK_LIMIT_EXCEEDED},
        {TAMGA_VALIDATION_TOO_MANY_PROCESSES, TAMGA_ERR_TOO_MANY_PROCESSES},
    };
    size_t i;

    for (i = 0u; i < (sizeof(MAP) / sizeof(MAP[0])); i++) {
        if (MAP[i].verdict == code) {
            return MAP[i].error;
        }
    }
    /* Any other verdict -- OVERDUE, a heartbeat state, a code a newer server
     * adds -- still refuses the activation; its own code and detail are on the
     * response and in the message. */
    return TAMGA_ERR_API;
}

/*
 * Everything after a successful create: the validation, and what happens to
 * the machine this call just made when the verdict is not VALID (other than
 * HEARTBEAT_NOT_STARTED, which keeps it). Only a row
 * THIS call created ever reaches here, which is what keeps the rollback away
 * from an adopted machine. Consumes `created`.
 *
 * An activation that is not valid must not be reported as one. Whatever the
 * verdict -- suspended, expired, another product, a policy the caller did not
 * ask for, a missing entitlement -- the machine is deleted again and a typed
 * error comes back, with the validation response still handed through
 * `out_response` so the code and detail can be read. Failing to delete it is
 * its own error, TAMGA_ERR_ACTIVATION_ROLLBACK_FAILED, naming both failures:
 * a seat left behind must never be swallowed.
 *
 * The one verdict family that keeps its older, documented shape is the five
 * over-limit codes, because their meaning ("the licence is fine, this
 * activation is one too many") and their return value (TAMGA_OK with the
 * verdict on the response) are what callers of 1.3.x were written against:
 * they are deleted only when `auto_delete_on_overage` asks, and still return
 * TAMGA_OK -- except that a failed deletion is now reported rather than
 * dropped.
 *
 * A validation that FAILS to run -- a transport error, a 5xx -- deletes
 * nothing: the verdict is unknown, not negative, and the error is returned.
 */
static TamgaErrorCode tamga_activate_after_create(TamgaClient *client, const char *license_id,
                                                  const char *scope_json,
                                                  bool auto_delete_on_overage,
                                                  TamgaResponse *created,
                                                  TamgaResponse **out_response) {
    TamgaResponse *validated = NULL;
    TamgaErrorCode status;
    TamgaValidationCode verdict = TAMGA_VALIDATION_VALID;
    bool valid = true;

    /*
     * Under ALLOW_ACCESS or ALLOW_1_25X_OVERAGE the creation succeeded
     * despite the licence being over its limit, and this is where that
     * surfaces.
     */
    status = tamga_client_validate_by_id(client, license_id, scope_json, false, NULL, &validated);
    if (status == TAMGA_OK && validated != NULL) {
        valid = tamga_response_validation_is_valid(validated);
        verdict = tamga_response_validation_code_enum(validated);
    }

    /* HEARTBEAT_NOT_STARTED is the one verdict that does not undo the
     * activation: a machine created a moment ago cannot have pinged yet, so a
     * policy that requires heartbeats reports it on EVERY fresh activation.
     * Rolling back would make all of them fail. The machine is kept, the call
     * returns as for VALID, and the verdict stays readable on the response --
     * starting the heartbeat is the application's next step. */
    if (status == TAMGA_OK && !valid && verdict != TAMGA_VALIDATION_HEARTBEAT_NOT_STARTED) {
        bool overage = tamga_validation_code_is_overage(verdict);

        if (!overage || auto_delete_on_overage) {
            const TamgaJson *data =
                (created->json != NULL) ? tamga_json_object_get(created->json, "data") : NULL;
            const char *machine_id = tamga_json_as_string(tamga_json_object_get(data, "id"), NULL);
            TamgaResponse *deleted = NULL;
            TamgaErrorCode removed = TAMGA_ERR_UNKNOWN;
            const char *code = tamga_response_validation_code(validated);
            char verdict_name[64];

            (void)snprintf(verdict_name, sizeof(verdict_name), "%s", (code != NULL) ? code : "?");
            if (machine_id != NULL) {
                removed = tamga_client_delete_machine(client, machine_id, &deleted);
                tamga_response_free(deleted);
            }
            if (removed != TAMGA_OK) {
                /* Deleting failed (or there was no id to delete): the seat may
                 * still be held, and the caller must be told. */
                status = tamga_error_set(
                    TAMGA_ERR_ACTIVATION_ROLLBACK_FAILED,
                    "the activation was refused (%s) and the machine it created could not be "
                    "deleted again (%s); it may still hold a seat",
                    verdict_name,
                    (machine_id == NULL) ? "the create response named no machine"
                                         : tamga_error_name(removed));
            } else if (overage) {
                /* The older, documented shape: rolled back, verdict returned. */
                tamga_error_clear();
            } else {
                status =
                    tamga_error_set(tamga_error_for_verdict(verdict),
                                    "the activation was refused and rolled back: %s", verdict_name);
            }
        }
    }

    tamga_response_free(created);
    if (out_response != NULL) {
        *out_response = validated;
    } else {
        tamga_response_free(validated);
    }
    return status;
}

/*
 * The checks tamga_client_create_machine() makes before it looks at the options,
 * in its order and with its messages. Stamping parses the options, so it runs
 * AFTER these: a bad call gets the same error it always got, whatever the
 * options string holds.
 */
TamgaErrorCode tamga_activate_precheck(TamgaClient *client, const char *license_id,
                                       const char *fingerprint) {
    if (client == NULL || fingerprint == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "client, fingerprint and out_response are required");
    }
    return tamga_require_uuid(license_id, "license_id");
}

TamgaErrorCode tamga_activate_machine_with_options(TamgaClient *client, const char *license_id,
                                                   const char *fingerprint,
                                                   const char *options_json, const char *scope_json,
                                                   bool auto_delete_on_overage,
                                                   TamgaResponse **out_response) {
    TamgaResponse *created = NULL;
    TamgaErrorCode status;

    tamga_error_clear();
    if (out_response != NULL) {
        *out_response = NULL;
    }

    status = tamga_client_create_machine(client, license_id, fingerprint, options_json, &created);
    if (status != TAMGA_OK || created == NULL) {
        return tamga_activate_create_failed(status, created, out_response);
    }
    return tamga_activate_after_create(client, license_id, scope_json, auto_delete_on_overage,
                                       created, out_response);
}

/*
 * A plain string fingerprint is a CUSTOM one, and the activation says so:
 * `metadata.fingerprint = {"scheme":"custom"}` is added to the creation
 * request, and a caller whose own metadata already holds the key `fingerprint`
 * is refused before any request is made. The signature is unchanged; the
 * behaviour is not (a behaviour change, stated in the release notes).
 *
 * tamga_client_create_machine() stays the raw creation primitive and sends
 * exactly what it is given.
 */
TamgaErrorCode tamga_client_activate_machine(TamgaClient *client, const char *license_id,
                                             const char *fingerprint, const char *options_json,
                                             const char *scope_json, bool auto_delete_on_overage,
                                             TamgaResponse **out_response) {
    char *stamped = NULL;
    TamgaErrorCode status;

    tamga_error_clear();
    if (out_response != NULL) {
        *out_response = NULL;
    }
    status = tamga_activate_precheck(client, license_id, fingerprint);
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_hw_activation_options(options_json, NULL, &stamped);
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_activate_machine_with_options(client, license_id, fingerprint, stamped,
                                                 scope_json, auto_delete_on_overage, out_response);
    tamga_string_free(stamped);
    return status;
}

/* --- the machine collection, and the way out of FINGERPRINT_TAKEN --------
 *
 * `GET /machines` is the one list in this domain that is NOT keyset-
 * paginated. It goes through the server's shared offset paginator
 * (tamga-api `src/shared/list_query.rs`), so it takes `page[number]` and
 * `page[size]` and answers with `meta.page{number,size,total,totalPages}`.
 * tamga_response_next_cursor() is the wrong tool here and would loop on the
 * first page forever; tamga_response_page() is the right one.
 */

/* The server's own ceiling (MAX_PAGE_SIZE); asking for more is clamped. */
#define TAMGA_MACHINE_PAGE_SIZE 100u

/*
 * How many pages tamga_client_find_machine_by_fingerprint() will walk.
 *
 * The search below is a substring match, not an equality filter, so in
 * principle several machines can come back for one fingerprint and the exact
 * one can sit past the first page. Ten pages of a hundred is far past any
 * real licence, and a bound is what keeps a lookup from turning into an
 * unbounded request loop against a hostile or broken `total`.
 */
#define TAMGA_MACHINE_LOOKUP_MAX_PAGES 10u

/*
 * `filter[fingerprint_strength]`: the requested levels as ONE comma-separated
 * value, which is the only form the server reads (list_machines.rs). The comma
 * is percent-encoded by tamga_query_add like any other value byte, and the
 * server decodes it before it splits.
 *
 * UNKNOWN has no wire spelling, so it cannot be asked for; sending a made-up
 * string would be refused by the server as a bad filter, and an enum value
 * outside the declared range is a caller bug that deserves the same refusal
 * up front. Returns TAMGA_OK with nothing appended for an empty list.
 */
static TamgaErrorCode tamga_machine_strength_filter(TamgaBuf *query_buf, bool *first,
                                                    const TamgaFingerprintStrength *strengths,
                                                    size_t count) {
    TamgaBuf csv;
    char *joined;
    bool built;
    size_t i;

    if (count == 0u) {
        return TAMGA_OK;
    }
    if (strengths == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "fingerprint_strength_count is set but fingerprint_strengths is "
                               "NULL");
    }
    tamga_buf_init(&csv);
    for (i = 0u; i < count; i++) {
        const char *name = tamga_fingerprint_strength_name(strengths[i]);

        if (strengths[i] == TAMGA_FINGERPRINT_STRENGTH_UNKNOWN ||
            tamga_fingerprint_strength_parse(name) != strengths[i]) {
            tamga_buf_free(&csv);
            return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                                   "fingerprint_strengths holds a value that is not a "
                                   "TamgaFingerprintStrength the server can be asked for");
        }
        if (i > 0u) {
            tamga_buf_append_byte(&csv, ',');
        }
        tamga_buf_append_str(&csv, name);
    }
    joined = tamga_buf_detach_string(&csv, NULL);
    tamga_buf_free(&csv);
    if (joined == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    built = tamga_query_add(query_buf, first, "filter%5Bfingerprint_strength%5D", joined);
    tamga_string_free(joined);
    if (!built) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    return TAMGA_OK;
}

void tamga_list_machines_options_init(TamgaListMachinesOptions *options) {
    if (options == NULL) {
        return;
    }
    memset(options, 0, sizeof(*options));
    options->struct_size = sizeof(*options);
}

TamgaErrorCode tamga_client_list_machines_ex(TamgaClient *client,
                                             const TamgaListMachinesOptions *options,
                                             TamgaResponse **out_response) {
    TamgaListMachinesOptions opts;
    TamgaBuf query_buf;
    bool first = true;
    bool built = true;
    char *query;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    tamga_list_machines_options_init(&opts);
    if (options != NULL) {
        size_t known;

        if (!tamga_options_size_is_valid(options->struct_size,
                                         _Alignof(TamgaListMachinesOptions))) {
            return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                                   "options->struct_size is not set or is not a size this "
                                   "library knows; call tamga_list_machines_options_init() first");
        }
        known = (options->struct_size < sizeof(opts)) ? options->struct_size : sizeof(opts);
        memcpy(&opts, options, known);
    }
    if (opts.license_id != NULL) {
        status = tamga_require_uuid(opts.license_id, "license_id");
        if (status != TAMGA_OK) {
            return status;
        }
    }

    tamga_buf_init(&query_buf);
    if (opts.page_number > 0u) {
        tamga_buf_append_fmt(&query_buf, "page%%5Bnumber%%5D=%lu", (unsigned long)opts.page_number);
        first = false;
    }
    if (opts.page_size > 0u) {
        if (!first) {
            tamga_buf_append_byte(&query_buf, '&');
        }
        tamga_buf_append_fmt(&query_buf, "page%%5Bsize%%5D=%lu", (unsigned long)opts.page_size);
        first = false;
    }
    if (opts.license_id != NULL) {
        char canonical[TAMGA_UUID_STRING_SIZE];
        /* tamga_require_uuid above already parsed this same string with the
         * same parser, so this cannot fail -- but it is checked rather than
         * discarded, both because GCC rejects (void) as a suppression for a
         * warn_unused_result function and because an invariant that is
         * enforced survives the earlier call being moved. */
        if (!tamga_uuid_normalize(opts.license_id, canonical)) {
            tamga_buf_free(&query_buf);
            return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "license_id must be a UUID");
        }
        built = tamga_query_add(&query_buf, &first, "filter%5Blicense%5D", canonical);
    }
    /* `filter[q]` is a case-insensitive SUBSTRING search across the machine's
     * name, hostname and fingerprint (tamga-api `list_filter.rs`, ILIKE
     * '%term%'), not an equality filter -- there is no `filter[fingerprint]`.
     * Anything matching an exact value has to be re-checked by the caller;
     * tamga_client_find_machine_by_fingerprint() below is that check. */
    if (built && opts.search != NULL) {
        built = tamga_query_add(&query_buf, &first, "filter%5Bq%5D", opts.search);
    }
    if (built) {
        status = tamga_machine_strength_filter(&query_buf, &first, opts.fingerprint_strengths,
                                               opts.fingerprint_strength_count);
        if (status != TAMGA_OK) {
            tamga_buf_free(&query_buf);
            return status;
        }
    }
    /* Detached unconditionally and checked -- see the note in tamga_list for
     * why gating on the buffer's length instead would silently send the
     * server's default page. */
    query = tamga_buf_detach_string(&query_buf, NULL);
    tamga_buf_free(&query_buf);
    if (!built || query == NULL) {
        tamga_string_free(query);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "GET", "/machines", query, NULL, NULL, false, out_response);
    tamga_string_free(query);
    return status;
}

TamgaErrorCode tamga_client_list_machines(TamgaClient *client, const char *license_id,
                                          const char *search, uint32_t page_number,
                                          uint32_t page_size, TamgaResponse **out_response) {
    TamgaListMachinesOptions options;

    tamga_list_machines_options_init(&options);
    options.license_id = license_id;
    options.search = search;
    options.page_number = page_number;
    options.page_size = page_size;
    return tamga_client_list_machines_ex(client, &options, out_response);
}

/*
 * The exact-fingerprint match on one page of machines, copied out before the
 * response that owns the string is released.
 *
 * `*out_id` is NULL when this page holds no match; that is TAMGA_OK, because
 * a page without the machine is a normal step in the walk. A failed copy is
 * NOT: returning NULL for it would turn "out of memory" into "this machine is
 * not activated", and the caller above would report the fingerprint as
 * belonging to somebody else's licence.
 */
static TamgaErrorCode tamga_machine_page_exact_match(const TamgaResponse *response,
                                                     const char *fingerprint, char **out_id) {
    const TamgaJson *data;
    size_t count;
    size_t i;

    *out_id = NULL;
    data = tamga_json_object_get(response->json, "data");
    count = tamga_json_array_len(data);
    for (i = 0u; i < count; i++) {
        const TamgaJson *machine = tamga_json_array_at(data, i);
        const TamgaJson *attributes = tamga_json_object_get(machine, "attributes");
        const char *value =
            tamga_json_as_string(tamga_json_object_get(attributes, "fingerprint"), NULL);
        if (value != NULL && strcmp(value, fingerprint) == 0) {
            const char *id = tamga_json_as_string(tamga_json_object_get(machine, "id"), NULL);
            if (id != NULL) {
                *out_id = tamga_strdup(id);
                return (*out_id != NULL) ? TAMGA_OK : TAMGA_ERR_OUT_OF_MEMORY;
            }
        }
    }
    return TAMGA_OK;
}

TamgaErrorCode tamga_client_find_machine_by_fingerprint(TamgaClient *client, const char *license_id,
                                                        const char *fingerprint,
                                                        char **out_machine_id) {
    uint32_t page;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || fingerprint == NULL || out_machine_id == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "client, fingerprint and out_machine_id are required");
    }
    *out_machine_id = NULL;
    status = tamga_require_uuid(license_id, "license_id");
    if (status != TAMGA_OK) {
        return status;
    }

    for (page = 1u; page <= TAMGA_MACHINE_LOOKUP_MAX_PAGES; page++) {
        TamgaResponse *response = NULL;
        char *found;
        int64_t total_pages = 0;
        bool has_page_meta;

        status = tamga_client_list_machines(client, license_id, fingerprint, page,
                                            TAMGA_MACHINE_PAGE_SIZE, &response);
        if (status != TAMGA_OK || response == NULL) {
            tamga_response_free(response);
            return (status != TAMGA_OK)
                       ? status
                       : tamga_error_set(TAMGA_ERR_UNKNOWN,
                                         "the machine listing returned no response");
        }

        status = tamga_machine_page_exact_match(response, fingerprint, &found);
        has_page_meta = tamga_response_page(response, NULL, NULL, NULL, &total_pages);
        tamga_response_free(response);
        if (status != TAMGA_OK) {
            return tamga_error_set(status, "could not read the machine listing");
        }

        if (found != NULL) {
            *out_machine_id = found;
            return TAMGA_OK;
        }
        /* Stop at the server's own page count. Without `meta.page` -- which
         * only an unexpected body shape would omit -- one page is all that
         * can be justified, because there is nothing to say a second exists. */
        if (!has_page_meta || (int64_t)page >= total_pages) {
            return TAMGA_OK;
        }
    }
    /* The cap was reached with no exact match. Reported as "not found" rather
     * than as an error: the caller's next move is the same either way, and
     * the alternative -- a code meaning "there may be more pages" -- would be
     * a branch nobody can act on. */
    return TAMGA_OK;
}

/*
 * The machine a `409 FINGERPRINT_TAKEN` names, or NULL.
 *
 * Wire shape (API patch): `errors[0].meta.machineId`, present ONLY when the
 * machine holding the fingerprint is on the requested licence. A conflict
 * raised against another licence's machine under UNIQUE_PER_POLICY or
 * UNIQUE_PER_ACCOUNT carries no `meta`, and a pre-patch server never sends
 * it; either absence means the scoped lookup decides, as it always did.
 * Returns an owned copy. A failed copy is reported through `*out_status` so
 * it is never read as "not named".
 */
static char *tamga_conflict_machine_id(const TamgaResponse *created, TamgaErrorCode *out_status) {
    const TamgaJson *errors;
    const TamgaJson *first;
    const TamgaJson *meta;
    const char *machine_id;
    char *copy;

    *out_status = TAMGA_OK;
    if (created == NULL || created->json == NULL) {
        return NULL;
    }
    errors = tamga_json_object_get(created->json, "errors");
    first = tamga_json_array_at(errors, 0u);
    meta = tamga_json_object_get(first, "meta");
    machine_id = tamga_json_as_string(tamga_json_object_get(meta, "machineId"), NULL);
    if (machine_id == NULL) {
        return NULL;
    }
    copy = tamga_strdup(machine_id);
    if (copy == NULL) {
        *out_status = TAMGA_ERR_OUT_OF_MEMORY;
    }
    return copy;
}

static TamgaErrorCode tamga_activate_idempotent_stamped(
    TamgaClient *client, const char *license_id, const char *fingerprint, const char *options_json,
    const char *scope_json, bool auto_delete_on_overage, TamgaResponse **out_response) {
    TamgaResponse *created = NULL;
    char *existing_id = NULL;
    TamgaErrorCode status;
    TamgaErrorCode lookup;

    tamga_error_clear();
    if (out_response != NULL) {
        *out_response = NULL;
    }

    status = tamga_client_create_machine(client, license_id, fingerprint, options_json, &created);
    if (status == TAMGA_OK && created != NULL) {
        return tamga_activate_after_create(client, license_id, scope_json, auto_delete_on_overage,
                                           created, out_response);
    }
    if (status != TAMGA_ERR_FINGERPRINT_TAKEN) {
        return tamga_activate_create_failed(status, created, out_response);
    }

    /*
     * The creation was refused because this fingerprint is already activated.
     * The server's own comment on that branch (tamga-api
     * `src/features/machines/service.rs`) says the conflict means "already
     * activated, carry on" -- it checks uniqueness BEFORE the seat limits
     * precisely so a re-activation is not reported as "buy more seats". This
     * is the carrying on.
     *
     * A post-patch server names the machine holding the fingerprint right in
     * this response, at `errors[0].meta.machineId`, and only when that
     * machine is on the requested licence -- the one fact the scoped lookup
     * below exists to establish. When it is there the lookup is skipped
     * entirely: this is that check.
     */
    existing_id = tamga_conflict_machine_id(created, &lookup);
    tamga_response_free(created);
    if (lookup != TAMGA_OK) {
        return tamga_error_set(lookup, "could not read the conflict response");
    }

    if (existing_id == NULL) {
        /*
         * The API patch names the conflicting machine in the 409 itself only
         * when it is on the requested licence, so its absence here means
         * either a pre-patch server or a conflict against another licence's
         * machine -- the scoped lookup is what tells those apart.
         *
         * The lookup is scoped to the licence being activated, using the
         * server's own `filter[license]`, and that scope is the correctness
         * argument for this whole function. Widening it to the account would
         * be a seat-sharing bug, not a better diagnostic.
         *
         * The conflict is raised under the policy's `machine_uniqueness_strategy`,
         * and all three of its scopes are SUPERSETS of "a machine on this licence
         * with this fingerprint" -- every one of the EXISTS checks in
         * tamga-api `machines/service.rs` includes the caller's own licence rows:
         * UNIQUE_PER_LICENSE matches on `license_id = $2` directly,
         * UNIQUE_PER_POLICY joins licences on the policy this licence already
         * has, and UNIQUE_PER_ACCOUNT covers every machine in the account.
         *
         * So a genuine re-activation raises the conflict under all three, and a
         * licence-scoped lookup finds it under all three. What an account-wide
         * lookup would add is exactly the cross-licence case -- and that is the
         * case the server refuses on purpose: its comment says the wider scopes
         * exist to stop a customer registering one fingerprint against N licences
         * and sharing seats. Returning that machine and reporting success would
         * leave the caller heartbeating and checking out a machine its licence
         * does not own, with its own machines_count still zero, and no way to
         * notice because the resource carries no licence id.
         *
         * The scoped lookup therefore hits in exactly the cases where carrying on
         * is legitimate and misses in exactly the cases where it is not. A caller
         * that wants to know WHICH licence holds the fingerprint can ask
         * account-wide with tamga_client_list_machines(client, NULL, fingerprint,
         * ...); that is a diagnostic, and it is deliberately a separate call.
         *
         * The machine resource carries no licence id and no relationships, so
         * asking the server to filter is also the only way to establish this at
         * all.
         */
        lookup =
            tamga_client_find_machine_by_fingerprint(client, license_id, fingerprint, &existing_id);
        if (lookup == TAMGA_ERR_OUT_OF_MEMORY) {
            return lookup;
        }
        if (lookup != TAMGA_OK) {
            /* The lookup itself failed -- most often 403, because the
             * credential carries no `machine.read`. The activation genuinely
             * did not happen, so the conflict is still the answer, but the
             * reason it could not be resolved is named rather than folded
             * into the branch below. */
            tamga_string_free(existing_id);
            return tamga_error_set(TAMGA_ERR_FINGERPRINT_TAKEN,
                                   "the fingerprint is already activated, and the existing "
                                   "machine could not be looked up (%s)",
                                   tamga_error_name(lookup));
        }
        if (existing_id == NULL) {
            /* This licence really has no machine with that fingerprint, so
             * the conflict belongs to another licence under a wider
             * uniqueness scope. It stands, unchanged. */
            return tamga_error_set(TAMGA_ERR_FINGERPRINT_TAKEN,
                                   "the fingerprint is already activated on a different licence "
                                   "under the policy's uniqueness scope");
        }
    }

    /*
     * The machine already existed, so this call created nothing and rolls
     * nothing back. `auto_delete_on_overage` governed the creation attempt
     * above and is deliberately not applied here: deleting on an over-limit
     * verdict would destroy a seat that was already paid for and already in
     * use, on a call whose whole purpose is to be a no-op when the machine is
     * present.
     */
    tamga_string_free(existing_id);
    return tamga_client_validate_by_id(client, license_id, scope_json, false, NULL, out_response);
}

/* Stamps `metadata.fingerprint = {"scheme":"custom"}` exactly as
 * tamga_client_activate_machine() does -- see the comment there. */
TamgaErrorCode tamga_client_activate_machine_idempotent(
    TamgaClient *client, const char *license_id, const char *fingerprint, const char *options_json,
    const char *scope_json, bool auto_delete_on_overage, TamgaResponse **out_response) {
    char *stamped = NULL;
    TamgaErrorCode status;

    tamga_error_clear();
    if (out_response != NULL) {
        *out_response = NULL;
    }
    status = tamga_activate_precheck(client, license_id, fingerprint);
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_hw_activation_options(options_json, NULL, &stamped);
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_activate_idempotent_stamped(client, license_id, fingerprint, stamped, scope_json,
                                               auto_delete_on_overage, out_response);
    tamga_string_free(stamped);
    return status;
}

static TamgaErrorCode tamga_machine_action(TamgaClient *client, const char *machine_id,
                                           const char *action, TamgaResponse **out_response) {
    char *path;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(machine_id, "machine_id");
    if (status != TAMGA_OK) {
        return status;
    }
    path = tamga_path("/machines/", machine_id, action);
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    status = tamga_client_send(client, "POST", path, NULL, NULL, NULL, true, out_response);
    tamga_string_free(path);
    return status;
}

TamgaErrorCode tamga_client_ping_heartbeat(TamgaClient *client, const char *machine_id,
                                           TamgaResponse **out_response) {
    return tamga_machine_action(client, machine_id, "/actions/ping-heartbeat", out_response);
}

TamgaErrorCode tamga_client_reset_heartbeat(TamgaClient *client, const char *machine_id,
                                            TamgaResponse **out_response) {
    return tamga_machine_action(client, machine_id, "/actions/reset-heartbeat", out_response);
}

TamgaErrorCode tamga_client_generate_offline_proof(TamgaClient *client, const char *machine_id,
                                                   const char *dataset_json,
                                                   TamgaResponse **out_response) {
    TamgaJson *dataset = NULL;
    TamgaJson *root;
    TamgaJson *meta;
    char *path;
    char *text;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(machine_id, "machine_id");
    if (status != TAMGA_OK) {
        return status;
    }
    /* The server rejects a non-object dataset with 422 DATASET_INVALID, so
     * catching it here saves a round trip and gives a clearer message. */
    status = tamga_parse_optional_object(dataset_json, "dataset_json", &dataset);
    if (status != TAMGA_OK) {
        return status;
    }
    if (dataset == NULL) {
        dataset = tamga_json_new_object();
    }

    root = tamga_json_new_object();
    meta = tamga_json_new_object();
    if (root == NULL || meta == NULL || dataset == NULL) {
        tamga_json_free(root);
        tamga_json_free(meta);
        tamga_json_free(dataset);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    /* Attached before it is populated -- see the note in
     * tamga_client_validate_by_id for why the other order leaks. */
    if (!tamga_json_object_set(root, "meta", meta)) {
        tamga_json_free(root);
        tamga_json_free(dataset);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    if (!tamga_json_object_set(meta, "dataset", dataset)) {
        tamga_json_free(root);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    text = tamga_json_write(root, NULL);
    tamga_json_free(root);
    path = tamga_path("/machines/", machine_id, "/actions/generate-offline-proof");
    if (text == NULL || path == NULL) {
        tamga_string_free(text);
        tamga_string_free(path);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "POST", path, NULL, text, NULL, true, out_response);
    tamga_string_free(text);
    tamga_string_free(path);
    return status;
}

/* --- components and processes -------------------------------------------- */

TamgaErrorCode tamga_client_create_component(TamgaClient *client, const char *machine_id,
                                             const char *fingerprint, const char *name,
                                             const char *metadata_json,
                                             TamgaResponse **out_response) {
    TamgaJson *metadata = NULL;
    TamgaJson *root;
    char canonical[TAMGA_UUID_STRING_SIZE];
    char *text;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || fingerprint == NULL || name == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "client, fingerprint, name and out_response are required");
    }
    status = tamga_require_uuid(machine_id, "machine_id");
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_parse_optional_object(metadata_json, "metadata_json", &metadata);
    if (status != TAMGA_OK) {
        return status;
    }
    if (metadata == NULL) {
        metadata = tamga_json_new_object();
    }
    /* tamga_require_uuid above already parsed this same string with the
     * same parser, so this cannot fail -- but it is checked rather than
     * discarded, both because GCC rejects (void) as a suppression for a
     * warn_unused_result function and because an invariant that is
     * enforced survives the earlier call being moved. */
    if (!tamga_uuid_normalize(machine_id, canonical)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "machine_id must be a UUID");
    }

    /* ⚠️ Flat, not JSON:API-enveloped -- unlike machine creation. The
     * server's handler expects { machine_id, fingerprint, name, metadata }. */
    root = tamga_json_new_object();
    if (root == NULL || metadata == NULL ||
        !tamga_json_object_set(root, "machine_id",
                               tamga_json_new_string(canonical, strlen(canonical))) ||
        !tamga_json_object_set(root, "fingerprint",
                               tamga_json_new_string(fingerprint, strlen(fingerprint))) ||
        !tamga_json_object_set(root, "name", tamga_json_new_string(name, strlen(name))) ||
        !tamga_json_object_set(root, "metadata", metadata)) {
        tamga_json_free(root);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    text = tamga_json_write(root, NULL);
    tamga_json_free(root);
    if (text == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "POST", "/components", NULL, text, NULL, true, out_response);
    tamga_string_free(text);
    return status;
}

/* Shared by the two keyset-paginated listings. */
static TamgaErrorCode tamga_list(TamgaClient *client, const char *prefix, const char *id,
                                 const char *what, const char *suffix, uint32_t limit,
                                 const char *after, TamgaResponse **out_response) {
    TamgaBuf query_buf;
    char *path;
    char *query = NULL;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(id, what);
    if (status != TAMGA_OK) {
        return status;
    }
    if (after != NULL) {
        status = tamga_require_uuid(after, "after");
        if (status != TAMGA_OK) {
            return status;
        }
    }

    tamga_buf_init(&query_buf);
    if (limit > 0u) {
        tamga_buf_append_fmt(&query_buf, "limit=%lu", (unsigned long)limit);
    }
    if (after != NULL) {
        char canonical[TAMGA_UUID_STRING_SIZE];
        /* tamga_require_uuid above already parsed this same string with the
         * same parser, so this cannot fail -- but it is checked rather than
         * discarded, both because GCC rejects (void) as a suppression for a
         * warn_unused_result function and because an invariant that is
         * enforced survives the earlier call being moved. */
        if (!tamga_uuid_normalize(after, canonical)) {
            return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "after must be a UUID");
        }
        if (limit > 0u) {
            tamga_buf_append_byte(&query_buf, '&');
        }
        /* The bracket is percent-encoded: an unescaped one is legal in a
         * query string but not universally handled the same way. */
        tamga_buf_append_str(&query_buf, "page%5Bafter%5D=");
        tamga_buf_append_str(&query_buf, canonical);
    }
    /*
     * Detached unconditionally, and checked. Gating on `len > 0` instead
     * looks equivalent but is not: an append that fails part-way leaves the
     * buffer's sticky failure flag set while `len` still holds the length
     * from before the failure, so the gate passes, the detach correctly
     * returns NULL -- and a NULL query is indistinguishable from "the caller
     * asked for no pagination". The request would go out with no query string
     * and return TAMGA_OK holding the server's default first page instead of
     * the requested one.
     *
     * An empty, never-appended buffer detaches to a non-NULL empty string,
     * which tamga_client_build_url already treats as no query.
     */
    query = tamga_buf_detach_string(&query_buf, NULL);
    tamga_buf_free(&query_buf);
    if (query == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    path = tamga_path(prefix, id, suffix);
    if (path == NULL) {
        tamga_string_free(query);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "GET", path, query, NULL, NULL, false, out_response);
    tamga_string_free(path);
    tamga_string_free(query);
    return status;
}

TamgaErrorCode tamga_client_list_components(TamgaClient *client, const char *machine_id,
                                            uint32_t limit, const char *after,
                                            TamgaResponse **out_response) {
    return tamga_list(client, "/machines/", machine_id, "machine_id", "/components", limit, after,
                      out_response);
}

/* Keyset, unlike GET /machines: this nested list keeps its own hand-written
 * cursor query server-side (`limit` + `page[after]`), so
 * tamga_response_next_cursor() is the right accessor here. */
TamgaErrorCode tamga_client_list_machine_processes(TamgaClient *client, const char *machine_id,
                                                   uint32_t limit, const char *after,
                                                   TamgaResponse **out_response) {
    return tamga_list(client, "/machines/", machine_id, "machine_id", "/processes", limit, after,
                      out_response);
}

TamgaErrorCode tamga_client_create_process(TamgaClient *client, const char *machine_id,
                                           const char *pid, const char *metadata_json,
                                           TamgaResponse **out_response) {
    TamgaJson *metadata = NULL;
    TamgaJson *root;
    char canonical[TAMGA_UUID_STRING_SIZE];
    char *text;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || pid == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "client, pid and out_response are required");
    }
    status = tamga_require_uuid(machine_id, "machine_id");
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_parse_optional_object(metadata_json, "metadata_json", &metadata);
    if (status != TAMGA_OK) {
        return status;
    }
    if (metadata == NULL) {
        metadata = tamga_json_new_object();
    }
    /* tamga_require_uuid above already parsed this same string with the
     * same parser, so this cannot fail -- but it is checked rather than
     * discarded, both because GCC rejects (void) as a suppression for a
     * warn_unused_result function and because an invariant that is
     * enforced survives the earlier call being moved. */
    if (!tamga_uuid_normalize(machine_id, canonical)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "machine_id must be a UUID");
    }

    /* Flat body, same asymmetry as component creation. */
    root = tamga_json_new_object();
    if (root == NULL || metadata == NULL ||
        !tamga_json_object_set(root, "machine_id",
                               tamga_json_new_string(canonical, strlen(canonical))) ||
        !tamga_json_object_set(root, "pid", tamga_json_new_string(pid, strlen(pid))) ||
        !tamga_json_object_set(root, "metadata", metadata)) {
        tamga_json_free(root);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    text = tamga_json_write(root, NULL);
    tamga_json_free(root);
    if (text == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "POST", "/processes", NULL, text, NULL, true, out_response);
    tamga_string_free(text);
    return status;
}

TamgaErrorCode tamga_client_ping_process(TamgaClient *client, const char *process_id,
                                         TamgaResponse **out_response) {
    char *path;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(process_id, "process_id");
    if (status != TAMGA_OK) {
        return status;
    }
    path = tamga_path("/processes/", process_id, "/actions/ping");
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    status = tamga_client_send(client, "POST", path, NULL, NULL, NULL, true, out_response);
    tamga_string_free(path);
    return status;
}

/*
 * Deleting a process is not optional housekeeping.
 *
 * The server has a process reaper, but it is dead code -- nothing calls it
 * (reported upstream) -- so no process row is ever removed automatically. A
 * row that is never deleted keeps counting towards the licence's process
 * total, and the count is what `TOO_MANY_PROCESSES` is checked against. An
 * application that registers a process per run and never disposes of one
 * therefore works until it does not, and the failure lands on a later,
 * innocent run.
 *
 * Pair every tamga_client_create_process() with this on the way out,
 * including on the error paths. It answers `204` whether or not the row was
 * there, so a duplicate call at shutdown is harmless.
 */
TamgaErrorCode tamga_client_delete_process(TamgaClient *client, const char *process_id,
                                           TamgaResponse **out_response) {
    char *path;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(process_id, "process_id");
    if (status != TAMGA_OK) {
        return status;
    }
    path = tamga_path("/processes/", process_id, NULL);
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }
    status = tamga_client_send(client, "DELETE", path, NULL, NULL, NULL, false, out_response);
    tamga_string_free(path);
    return status;
}

/* --- entitlements -------------------------------------------------------- */

TamgaErrorCode tamga_client_list_entitlements(TamgaClient *client, const char *license_id,
                                              uint32_t limit, const char *after,
                                              TamgaResponse **out_response) {
    return tamga_list(client, "/licenses/", license_id, "license_id", "/entitlements", limit, after,
                      out_response);
}

TamgaErrorCode tamga_client_get_entitlement(TamgaClient *client, const char *license_id,
                                            const char *entitlement_id,
                                            TamgaResponse **out_response) {
    TamgaBuf buf;
    char canonical[TAMGA_UUID_STRING_SIZE];
    char *path;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(license_id, "license_id");
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_require_uuid(entitlement_id, "entitlement_id");
    if (status != TAMGA_OK) {
        return status;
    }

    tamga_buf_init(&buf);
    /* tamga_require_uuid above already parsed this same string with the
     * same parser, so this cannot fail -- but it is checked rather than
     * discarded, both because GCC rejects (void) as a suppression for a
     * warn_unused_result function and because an invariant that is
     * enforced survives the earlier call being moved. */
    if (!tamga_uuid_normalize(license_id, canonical)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "license_id must be a UUID");
    }
    tamga_buf_append_str(&buf, "/licenses/");
    tamga_buf_append_str(&buf, canonical);
    tamga_buf_append_str(&buf, "/entitlements/");
    /* tamga_require_uuid above already parsed this same string with the
     * same parser, so this cannot fail -- but it is checked rather than
     * discarded, both because GCC rejects (void) as a suppression for a
     * warn_unused_result function and because an invariant that is
     * enforced survives the earlier call being moved. */
    if (!tamga_uuid_normalize(entitlement_id, canonical)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "entitlement_id must be a UUID");
    }
    tamga_buf_append_str(&buf, canonical);
    path = tamga_buf_detach_string(&buf, NULL);
    tamga_buf_free(&buf);
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "GET", path, NULL, NULL, NULL, false, out_response);
    tamga_string_free(path);
    return status;
}

TamgaErrorCode tamga_client_has_entitlement(TamgaClient *client, const char *license_id,
                                            const char *code, uint32_t limit, bool *out_has) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status;
    const TamgaJson *data;
    size_t count;
    size_t i;

    tamga_error_clear();
    if (client == NULL || code == NULL || out_has == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client, code and out_has are required");
    }
    *out_has = false;

    /* 100 is the server's own maximum page size. A licence with more
     * entitlements than that needs real pagination, which is what
     * tamga_client_list_entitlements() is for -- silently checking only the
     * first page while looking exhaustive would be worse than saying so. */
    status = tamga_client_list_entitlements(client, license_id, (limit > 0u) ? limit : 100u, NULL,
                                            &response);
    if (status != TAMGA_OK || response == NULL) {
        tamga_response_free(response);
        return (status != TAMGA_OK)
                   ? status
                   : tamga_error_set(TAMGA_ERR_UNKNOWN, "the entitlement listing returned no "
                                                        "response");
    }

    data = tamga_json_object_get(response->json, "data");
    count = tamga_json_array_len(data);
    for (i = 0u; i < count; i++) {
        const TamgaJson *entitlement = tamga_json_array_at(data, i);
        const TamgaJson *attributes = tamga_json_object_get(entitlement, "attributes");
        /* Matched on `code`, the stable developer-facing identifier -- never
         * on `name`, which is a display label and may be reworded. */
        const char *value = tamga_json_as_string(tamga_json_object_get(attributes, "code"), NULL);
        if (value != NULL && strcmp(value, code) == 0) {
            *out_has = true;
            break;
        }
    }

    tamga_response_free(response);
    return TAMGA_OK;
}

/*
 * `/licenses/{license_id}/entitlements/{entitlement_id}/actions/{action}` --
 * built the same way tamga_client_get_entitlement() builds its own two-id
 * path, because tamga_path() only interpolates one.
 */
static char *tamga_entitlement_action_path(const char *license_id, const char *entitlement_id,
                                           const char *action) {
    TamgaBuf buf;
    char canonical[TAMGA_UUID_STRING_SIZE];
    char *path;

    tamga_buf_init(&buf);
    /* Both ids were already run through tamga_require_uuid() by the caller
     * with this same parser, so tamga_uuid_normalize() cannot fail here --
     * checked anyway rather than discarded, for the reasons given at every
     * other repeat of this comment in this file. */
    if (!tamga_uuid_normalize(license_id, canonical)) {
        tamga_buf_free(&buf);
        return NULL;
    }
    tamga_buf_append_str(&buf, "/licenses/");
    tamga_buf_append_str(&buf, canonical);
    tamga_buf_append_str(&buf, "/entitlements/");
    if (!tamga_uuid_normalize(entitlement_id, canonical)) {
        tamga_buf_free(&buf);
        return NULL;
    }
    tamga_buf_append_str(&buf, canonical);
    tamga_buf_append_str(&buf, "/actions/");
    tamga_buf_append_str(&buf, action);
    path = tamga_buf_detach_string(&buf, NULL);
    tamga_buf_free(&buf);
    return path;
}

/*
 * Shared by increment and decrement. `field_name` is "increment" or
 * "decrement"; `amount` 0 omits the field entirely so the server's own
 * default of 1 applies, the same "0 means let the server default it" reading
 * tamga_checkout_body() gives `ttl_seconds`. The body is a FLAT
 * `{"<field_name>": amount}`, not a JSON:API envelope -- these are actions on
 * an existing resource, the same shape tamga_client_create_component() and
 * tamga_client_create_process() already use for their own flat bodies.
 */
static TamgaErrorCode tamga_entitlement_usage_action(TamgaClient *client, const char *license_id,
                                                     const char *entitlement_id,
                                                     const char *action_suffix,
                                                     const char *field_name, uint32_t amount,
                                                     TamgaResponse **out_response) {
    char *path;
    char *body = NULL;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(license_id, "license_id");
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_require_uuid(entitlement_id, "entitlement_id");
    if (status != TAMGA_OK) {
        return status;
    }

    path = tamga_entitlement_action_path(license_id, entitlement_id, action_suffix);
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "license_id and entitlement_id must be "
                                                        "UUIDs");
    }

    if (amount > 0u) {
        TamgaJson *root = tamga_json_new_object();
        if (root == NULL) {
            tamga_string_free(path);
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
        }
        if (!tamga_json_object_set(root, field_name, tamga_json_new_int((int64_t)amount))) {
            tamga_json_free(root);
            tamga_string_free(path);
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
        }
        body = tamga_json_write(root, NULL);
        tamga_json_free(root);
        if (body == NULL) {
            tamga_string_free(path);
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
        }
    }

    status = tamga_client_send(client, "POST", path, NULL, body, NULL, true, out_response);
    tamga_string_free(path);
    tamga_string_free(body);
    return status;
}

TamgaErrorCode tamga_client_increment_entitlement_usage(TamgaClient *client, const char *license_id,
                                                        const char *entitlement_id, uint32_t amount,
                                                        TamgaResponse **out_response) {
    return tamga_entitlement_usage_action(client, license_id, entitlement_id, "increment",
                                          "increment", amount, out_response);
}

TamgaErrorCode tamga_client_decrement_entitlement_usage(TamgaClient *client, const char *license_id,
                                                        const char *entitlement_id, uint32_t amount,
                                                        TamgaResponse **out_response) {
    return tamga_entitlement_usage_action(client, license_id, entitlement_id, "decrement",
                                          "decrement", amount, out_response);
}

TamgaErrorCode tamga_client_reset_entitlement_usage(TamgaClient *client, const char *license_id,
                                                    const char *entitlement_id,
                                                    TamgaResponse **out_response) {
    char *path;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(license_id, "license_id");
    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_require_uuid(entitlement_id, "entitlement_id");
    if (status != TAMGA_OK) {
        return status;
    }

    path = tamga_entitlement_action_path(license_id, entitlement_id, "reset");
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "license_id and entitlement_id must be "
                                                        "UUIDs");
    }
    /* No body, unlike increment/decrement. */
    status = tamga_client_send(client, "POST", path, NULL, NULL, NULL, true, out_response);
    tamga_string_free(path);
    return status;
}

/* --- signing keys -------------------------------------------------------- */

/*
 * `GET /signing-keys` -- the account's whole ML-DSA-87 key history, retired keys
 * included, which is the point: a file checked out before a rotation names the
 * key that signed it, and without that key it fails verification with the same
 * error a forged file produces.
 *
 * Not paginated and takes no cursor. The route reads the whole
 * `account_signing_keys` table for the account, which is a handful of rows,
 * and answers with no `meta` -- so neither tamga_response_page() nor
 * tamga_response_next_cursor() applies here.
 *
 * ⚠️ Needs `account.read`, which `Role::LicenseToken` does not carry, so a
 * licence-key credential gets `403`. Unlike `policy.read` there is no second
 * route to the same resource, which is why tamga_signing_key_set_add_json()
 * takes bytes rather than a client: an embedded client has to be given the
 * document rather than fetch it.
 *
 * ⚠️ `{"data": []}` is the ordinary answer for an account that has never
 * rotated -- the table is written only by the rotation handler, which
 * backfills the current key on its way through. Empty means "nothing has
 * rotated yet", not "this account has no signing key".
 */
TamgaErrorCode tamga_client_list_signing_keys(TamgaClient *client, TamgaResponse **out_response) {
    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    return tamga_client_send(client, "GET", "/signing-keys", NULL, NULL, NULL, false, out_response);
}

/* --- releases ------------------------------------------------------------ */

/*
 * `204 No Content` from this route means TWO things, and the server cannot
 * tell them apart on purpose:
 *
 *   - there is no newer release (upgrade_release.rs, the `else` on
 *     `result.next_release`); or
 *   - there IS a newer release and this licence is not entitled to it,
 *     because the licence has expired under an expiration strategy that
 *     stops new builds. The server's own comment says why it answers 204
 *     rather than denying: a denial would leak "a newer version exists but
 *     you cannot have it".
 *
 * So a `204` must NOT be reported to a user as "you are up to date". The
 * honest wording is "there is no update available to you". There is no
 * client-side way to separate the two and there is not meant to be.
 *
 * A `403` is separate again and does not mean either of those: a suspended
 * licence, or a product whose distribution strategy excludes this caller.
 */
TamgaErrorCode tamga_client_check_upgrade(TamgaClient *client, const char *product_id,
                                          const char *platform, const char *filetype,
                                          const char *version, const char *channel,
                                          const char *constraint, TamgaResponse **out_response) {
    return tamga_client_check_upgrade_for_package(client, product_id, platform, filetype, version,
                                                  channel, constraint, NULL, out_response);
}

TamgaErrorCode tamga_client_check_upgrade_for_package(TamgaClient *client, const char *product_id,
                                                      const char *platform, const char *filetype,
                                                      const char *version, const char *channel,
                                                      const char *constraint, const char *package,
                                                      TamgaResponse **out_response) {
    TamgaBuf query_buf;
    bool first = true;
    bool built;
    char canonical[TAMGA_UUID_STRING_SIZE];
    char *query;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || platform == NULL || filetype == NULL || version == NULL ||
        out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "client, platform, filetype, version and out_response are "
                               "required");
    }
    status = tamga_require_uuid(product_id, "product_id");
    if (status != TAMGA_OK) {
        return status;
    }
    /* tamga_require_uuid above already parsed this same string with the same
     * parser, so this cannot fail -- but it is checked rather than discarded,
     * both because GCC rejects (void) as a suppression for a
     * warn_unused_result function and because an invariant that is enforced
     * survives the earlier call being moved. */
    if (!tamga_uuid_normalize(product_id, canonical)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "product_id must be a UUID");
    }

    /* All four of product/platform/filetype/version are required server-side:
     * UpgradeQuery declares them as non-Option fields, so omitting one is a
     * 400 at extraction rather than a defaulted search. */
    tamga_buf_init(&query_buf);
    built = tamga_query_add(&query_buf, &first, "product", canonical) &&
            tamga_query_add(&query_buf, &first, "platform", platform) &&
            tamga_query_add(&query_buf, &first, "filetype", filetype) &&
            tamga_query_add(&query_buf, &first, "version", version);
    if (built && channel != NULL) {
        built = tamga_query_add(&query_buf, &first, "channel", channel);
    }
    if (built && constraint != NULL) {
        built = tamga_query_add(&query_buf, &first, "constraint", constraint);
    }
    if (built && package != NULL) {
        built = tamga_query_add(&query_buf, &first, "package", package);
    }
    query = tamga_buf_detach_string(&query_buf, NULL);
    tamga_buf_free(&query_buf);
    if (!built || query == NULL) {
        tamga_string_free(query);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "GET", "/releases/actions/upgrade", query, NULL, NULL, false,
                               out_response);
    tamga_string_free(query);
    return status;
}

TamgaErrorCode tamga_client_list_releases(TamgaClient *client, const char *product_id,
                                          const char *channel, const char *status,
                                          uint32_t page_number, uint32_t page_size,
                                          TamgaResponse **out_response) {
    TamgaBuf query_buf;
    bool first = true;
    bool built = true;
    char canonical[TAMGA_UUID_STRING_SIZE];
    char number[16];
    char *query;
    TamgaErrorCode result;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    if (product_id != NULL) {
        result = tamga_require_uuid(product_id, "product_id");
        if (result != TAMGA_OK) {
            return result;
        }
        if (!tamga_uuid_normalize(product_id, canonical)) {
            return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "product_id must be a UUID");
        }
    }

    tamga_buf_init(&query_buf);
    if (page_number > 0u) {
        (void)snprintf(number, sizeof(number), "%lu", (unsigned long)page_number);
        built = tamga_query_add(&query_buf, &first, "page%5Bnumber%5D", number);
    }
    if (built && page_size > 0u) {
        (void)snprintf(number, sizeof(number), "%lu", (unsigned long)page_size);
        built = tamga_query_add(&query_buf, &first, "page%5Bsize%5D", number);
    }
    if (built && product_id != NULL) {
        built = tamga_query_add(&query_buf, &first, "filter%5Bproduct%5D", canonical);
    }
    if (built && channel != NULL) {
        built = tamga_query_add(&query_buf, &first, "filter%5Bchannel%5D", channel);
    }
    if (built && status != NULL) {
        built = tamga_query_add(&query_buf, &first, "filter%5Bstatus%5D", status);
    }
    query = tamga_buf_detach_string(&query_buf, NULL);
    tamga_buf_free(&query_buf);
    if (!built || (!first && query == NULL)) {
        tamga_string_free(query);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    result = tamga_client_send(client, "GET", "/releases", first ? NULL : query, NULL, NULL, false,
                               out_response);
    tamga_string_free(query);
    return result;
}

TamgaErrorCode tamga_client_get_release(TamgaClient *client, const char *release_id,
                                        TamgaResponse **out_response) {
    return tamga_get_resource(client, "/releases/", release_id, "release_id", NULL, out_response);
}

/* --- artifacts ----------------------------------------------------------- */

/*
 * Read and download only. `artifact.create`, `artifact.update` and
 * `artifact.delete` are absent from Role::LicenseToken
 * (shared/authz/mod.rs:241-268), so an embedded client cannot publish a build
 * however the SDK asks -- those routes would be a 403 for every credential
 * this library is meant to carry. `artifact.read` and `artifact.download` ARE
 * on that list, which is what makes this surface reachable.
 *
 * Only ONE of the two is new. `artifact.read` (:264) was already there, so the
 * listing and the metadata read were reachable all along and simply had no
 * SDK method; e6d317b added `artifact.download` (:265) alone. So the gap this
 * closes is not symmetric -- the metadata half was an omission on our side,
 * and the bytes half was genuinely a 403 no client could get past.
 */

TamgaErrorCode tamga_client_list_release_artifacts(TamgaClient *client, const char *release_id,
                                                   uint32_t limit, const char *after,
                                                   TamgaResponse **out_response) {
    return tamga_list(client, "/releases/", release_id, "release_id", "/artifacts", limit, after,
                      out_response);
}

TamgaErrorCode tamga_client_get_artifact(TamgaClient *client, const char *artifact_id,
                                         TamgaResponse **out_response) {
    return tamga_get_resource(client, "/artifacts/", artifact_id, "artifact_id", NULL,
                              out_response);
}

/*
 * The download action, and the reason it is not a plain GET.
 *
 * By default this route answers `303 See Other` with a Location pointing at a
 * short-lived presigned URL on the object store. A client that follows that
 * redirect with the request's headers still attached hands the caller's
 * licence key -- or bearer token -- to the storage host.
 *
 * MEASURED, against libcurl 8.7.1 driving this very transport at a local
 * server that answers 303, with CURLOPT_FOLLOWLOCATION forced to 1. Every auth
 * kind this SDK supports was driven separately, because a rule about one
 * credential is not a rule about another:
 *
 *   credential                    same-origin hop   cross-origin hop
 *   TAMGA_AUTH_LICENSE            SENT INTACT       stripped
 *   TAMGA_AUTH_BEARER             SENT INTACT       stripped
 *   TAMGA_AUTH_BASIC_*            SENT INTACT       stripped
 *   TAMGA_AUTH_QUERY_TOKEN        not sent          not sent
 *   Tamga-OTP header              SENT INTACT       SENT INTACT
 *
 * ⚠️ Read the last row before the first three. On THIS libcurl, `Tamga-OTP` --
 * which carries a one-time password -- was forwarded to a DIFFERENT HOST,
 * while `Authorization` was stripped there. So the credential most exposed is
 * the one not called `Authorization`, which is the opposite of where attention
 * naturally goes.
 *
 * Resist turning that into a rule. It is tempting to conclude that platforms
 * protect the header NAMED `Authorization` rather than credentials by nature,
 * and across this SDK family that generalisation has already failed: five
 * runtimes were measured and produced five distinct behaviours, including one
 * that strips a directly-set `Cookie` cross-origin and one that strips
 * `Authorization` even same-origin. The only claim that survived every
 * measurement is the negative one -- YOU CANNOT KNOW WHAT A REDIRECT FORWARDS
 * WITHOUT WATCHING IT -- which is precisely why the design here does not
 * depend on the answer.
 *
 * The query-token form leaks by neither route, because the Location replaces
 * the URL and the `?token=` goes with it. There is no cookie credential in
 * this SDK.
 *
 * One more thing that measurement turned up: because non-GET requests go out
 * through CURLOPT_CUSTOMREQUEST, a followed 303 was re-sent as POST rather
 * than converted to GET as 303 requires -- so a POST carrying an OTP would be
 * REPLAYED against the redirect target. Another reason the safe state is not
 * following at all.
 *
 * So the Authorization leak needs a same-origin redirect -- exactly the shape
 * the server's `s3_endpoint` + `s3_force_path_style` settings produce when
 * storage is served from the API's own origin -- while the OTP leak needs no
 * such thing. Do not generalise any of it: CURLOPT_UNRESTRICTED_AUTH's default
 * has varied across libcurl versions, and a caller-registered transport
 * follows whatever rule its own stack implements. Five runtimes measured across
 * this SDK family produced five distinct behaviours, so the table above is
 * data about one libcurl build and not a prediction about anything else.
 *
 * With FOLLOWLOCATION at 0 -- what this repo actually ships, and what the same
 * probe confirms -- no redirect is followed at all, so the question does not
 * arise and UNRESTRICTED_AUTH is moot. transport_winhttp.c sets
 * WINHTTP_OPTION_REDIRECT_POLICY_NEVER for the same reason; WinHTTP follows by
 * default, so that one is a correction rather than a default.
 *
 * But a transport registered through tamga_client_set_transport() is the
 * caller's own HTTP stack and most follow redirects out of the box, so the 303
 * is never requested in the first place: `redirect=false` makes the server
 * return the artifact resource with `redirectUrl` populated instead. The URL is
 * then the caller's to fetch with NO credentials attached -- it carries its own
 * signature, and adding an Authorization header to it is both unnecessary and
 * the leak this avoids. There is deliberately no parameter for asking for the
 * redirect form.
 *
 * There is a second reason that holds whatever any transport does about
 * headers: following the redirect streams the artifact's BYTES into the
 * response buffer before anything can reject them. Responses here are capped
 * (TAMGA_TRANSPORT_FAIL_OVERSIZED), and a real artifact routinely exceeds any
 * sane cap -- so a followed download either fails late having buffered a large
 * file, or succeeds and hands back a body no accessor in this SDK can read.
 */
TamgaErrorCode tamga_client_get_artifact_download_url(TamgaClient *client, const char *artifact_id,
                                                      uint32_t ttl_seconds,
                                                      TamgaResponse **out_response) {
    TamgaBuf query_buf;
    char *path;
    char *query;
    TamgaErrorCode status;

    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    status = tamga_require_uuid(artifact_id, "artifact_id");
    if (status != TAMGA_OK) {
        return status;
    }
    /*
     * Checked here rather than left to the server, which answers `422
     * PRESIGN_TTL_INVALID` -- a round trip that spends a request and a retry
     * budget to learn something this side already knows.
     * artifacts/service.rs's PRESIGN_TTL_MIN/PRESIGN_TTL_MAX are the bounds.
     */
    if (ttl_seconds != 0u && (ttl_seconds < TAMGA_PRESIGN_TTL_MIN_SECONDS ||
                              ttl_seconds > TAMGA_PRESIGN_TTL_MAX_SECONDS)) {
        return tamga_error_set(
            TAMGA_ERR_TTL_INVALID, "ttl must be between %u seconds and %u seconds (1 week)",
            (unsigned)TAMGA_PRESIGN_TTL_MIN_SECONDS, (unsigned)TAMGA_PRESIGN_TTL_MAX_SECONDS);
    }

    path = tamga_path("/artifacts/", artifact_id, "/actions/download");
    if (path == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    tamga_buf_init(&query_buf);
    /* Always, and never from a caller-supplied flag: see the comment above. */
    tamga_buf_append_str(&query_buf, "redirect=false");
    if (ttl_seconds != 0u) {
        tamga_buf_append_fmt(&query_buf, "&ttl=%lu", (unsigned long)ttl_seconds);
    }
    query = tamga_buf_detach_string(&query_buf, NULL);
    tamga_buf_free(&query_buf);
    if (query == NULL) {
        tamga_string_free(path);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the request");
    }

    status = tamga_client_send(client, "GET", path, query, NULL, NULL, false, out_response);
    tamga_string_free(query);
    tamga_string_free(path);
    return status;
}

/* --- health -------------------------------------------------------------- */

/*
 * The one route in this SDK that is not account-scoped.
 *
 * `/v1/health` is registered outside the account router, is on the server's
 * public-route allowlist, and bypasses the host-header middleware. Every URL
 * builder in this SDK family unconditionally prepended
 * `/v1/accounts/{account_id}`, which is why no SDK could call it -- the
 * restriction was ours, not the server's.
 *
 * Its diagnostic value is exactly that combination: if every ordinary call
 * answers `403` with "The Host header does not match any configured host"
 * while this one succeeds, the problem is the deployment's
 * `TAMGA_ALLOWED_HOSTS`, not the caller's credential.
 *
 * The body is a flat `{status, version, uptime_secs}` -- NOT a JSON:API
 * document. Do not put it through anything that expects a `data` envelope.
 *
 * A credential is still sent, because this client has no unauthenticated
 * mode and tamga_client_set_auth() is a precondition of every request. The
 * route ignores it.
 */
TamgaErrorCode tamga_client_health(TamgaClient *client, TamgaResponse **out_response) {
    tamga_error_clear();
    if (client == NULL || out_response == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "client and out_response are required");
    }
    return tamga_client_send_scoped(client, TAMGA_PATH_ORIGIN, "GET", "/v1/health", NULL, NULL,
                                    NULL, false, out_response);
}
