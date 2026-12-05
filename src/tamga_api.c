/*
 * tamga_api.c -- the public C entry points.
 *
 * A thin marshalling layer over the internal modules. Its job is the part
 * that is specific to being a C library rather than to licensing: validating
 * caller-supplied pointers and lengths before anything dereferences them,
 * owning the opaque handles, and keeping the per-thread error contract.
 *
 * Every signature here is byte-for-byte what v1.2.2 exported, including the
 * uintptr_t length parameters -- which are the wrong type for a length, and
 * are kept anyway. cbindgen chose them when it translated Rust's usize, they
 * are identical in width to size_t on every supported target, and the
 * repository's ABI-freeze commitment is worth more than the tidier
 * declaration.
 *
 * Contract, unchanged: every function clears the thread's last error on
 * entry, so a TAMGA_OK return always means tamga_last_error_message() is
 * NULL. The three free functions are the exception -- they cannot fail, and
 * clearing there would erase a message the caller is about to print.
 */
#include "tamga.h"

#include <stdio.h>
#include <string.h>

#include "checkout/key_set.h"
#include "checkout/license_file.h"
#include "checkout/machine_file.h"
#include "checkout/verify_options.h"
#include "crypto/hkdf.h"
#include "crypto/sha256.h"
#include "models/fingerprint_strength.h"
#include "proof.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/fingerprint.h"
#include "util/hex.h"
#include "util/json.h"
#include "util/rfc3339.h"

/* A handle owns the WHOLE verified payload, `{data, meta}`; `resource` is the
 * `data` member inside it, borrowed. Keeping the payload is what lets a field
 * the SDK has no accessor for yet still be read. */
struct TamgaLicenseFile {
    TamgaJson *payload;
    const TamgaJson *resource;
    TamgaFileClaims claims;
};

struct TamgaMachineFile {
    TamgaJson *payload;
    const TamgaJson *resource;
    TamgaFileClaims claims;
};

/* Shared bounds check for every (pointer, length) pair crossing the boundary.
 * Zero and absurd lengths get their own code so a caller can tell a bad
 * length from a null pointer -- they are different bugs. */
static TamgaErrorCode tamga_check_span(const void *pointer, size_t len, const char *what) {
    if (pointer == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "%s must not be null", what);
    }
    if (len == 0u || len > TAMGA_MAX_REASONABLE_LEN) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "%s length is zero or exceeds the accepted maximum", what);
    }
    return TAMGA_OK;
}

/* --- key derivation ----------------------------------------------------- */

TamgaErrorCode tamga_hkdf_derive_machine_file_key(const char *license_key, const char *fingerprint,
                                                  uint8_t *out_32_bytes) {
    tamga_error_clear();

    if (license_key == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "license_key must not be null");
    }
    if (fingerprint == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "fingerprint must not be null");
    }
    if (out_32_bytes == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_32_bytes must not be null");
    }
    if (!tamga_derive_machine_file_key(license_key, fingerprint, out_32_bytes)) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "key derivation failed");
    }
    return TAMGA_OK;
}

TamgaErrorCode tamga_hkdf_derive_license_file_key(const char *license_key, uint8_t *out_32_bytes) {
    tamga_error_clear();

    if (license_key == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "license_key must not be null");
    }
    if (out_32_bytes == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_32_bytes must not be null");
    }
    if (!tamga_derive_license_file_key(license_key, out_32_bytes)) {
        return tamga_error_set(TAMGA_ERR_UNKNOWN, "key derivation failed");
    }
    return TAMGA_OK;
}

/* --- signing keys ------------------------------------------------------- */

TamgaErrorCode tamga_signing_key_id(const char *ed25519_public_key, char *out_key_id) {
    tamga_error_clear();

    if (ed25519_public_key == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "ed25519_public_key must not be null");
    }
    if (out_key_id == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_key_id must not be null");
    }
    /*
     * No validation of the key itself, on purpose. The server hashes whatever
     * string its column holds, and an EMPTY one is the case a caller most
     * needs to be able to reproduce -- it is what an account that predates the
     * public-key backfill signs every file with. Rejecting it here would put
     * TAMGA_UNPUBLISHED_KEY_ID out of reach of the very code that has to
     * recognise it.
     */
    tamga_signing_key_id_compute(ed25519_public_key, strlen(ed25519_public_key), out_key_id);
    return TAMGA_OK;
}

TamgaErrorCode tamga_signing_key_set_new(struct TamgaSigningKeySet **out_set) {
    tamga_error_clear();

    if (out_set == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_set must not be null");
    }
    return tamga_key_set_create(out_set);
}

void tamga_signing_key_set_free(struct TamgaSigningKeySet *set) {
    /* Like the other free functions: the error slot is deliberately NOT
     * cleared, because clearing it would erase a message the caller is about
     * to print. */
    tamga_key_set_destroy(set);
}

TamgaErrorCode tamga_signing_key_set_add_public_key(struct TamgaSigningKeySet *set,
                                                    const char *ed25519_public_key) {
    tamga_error_clear();

    if (set == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "set must not be null");
    }
    if (ed25519_public_key == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "ed25519_public_key must not be null");
    }
    return tamga_key_set_add_public_key(set, ed25519_public_key);
}

TamgaErrorCode tamga_signing_key_set_add_json(struct TamgaSigningKeySet *set, const char *json,
                                              uintptr_t json_len, uintptr_t *out_added,
                                              uintptr_t *out_skipped, uintptr_t *out_mismatched) {
    size_t added = 0u;
    size_t skipped = 0u;
    size_t mismatched = 0u;
    TamgaErrorCode status;

    tamga_error_clear();

    if (set == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "set must not be null");
    }
    status = tamga_check_span(json, (size_t)json_len, "json");
    if (status != TAMGA_OK) {
        return status;
    }

    status = tamga_key_set_add_json(set, json, (size_t)json_len, &added, &skipped, &mismatched);
    if (status != TAMGA_OK) {
        /* Not one of the three is written on a failure. A caller that read a
         * count back from a call that failed would believe keys had been
         * merged that were not, and would then read the resulting
         * TAMGA_ERR_UNKNOWN_SIGNING_KEY as a rotation it had already caught up
         * with. */
        return status;
    }
    if (out_added != NULL) {
        *out_added = (uintptr_t)added;
    }
    if (out_skipped != NULL) {
        *out_skipped = (uintptr_t)skipped;
    }
    if (out_mismatched != NULL) {
        *out_mismatched = (uintptr_t)mismatched;
    }
    return TAMGA_OK;
}

bool tamga_signing_key_set_find(const struct TamgaSigningKeySet *set, const char *key_id,
                                uint8_t *out_ed25519_pubkey) {
    tamga_error_clear();
    /* A miss writes nothing, so a caller that ignores the return value reads
     * back whatever it already had rather than a key it did not earn. */
    return tamga_key_set_lookup(set, key_id, out_ed25519_pubkey);
}

uintptr_t tamga_signing_key_set_count(const struct TamgaSigningKeySet *set) {
    return (uintptr_t)tamga_key_set_count(set);
}

/* --- shared handle plumbing --------------------------------------------- */

/* Serialises a handle's resource as an owned JSON string. Both get_json
 * entry points are the same function with a different handle type. */
static TamgaErrorCode tamga_resource_to_json(const TamgaJson *resource, char **out_ptr,
                                             uintptr_t *out_len) {
    size_t len = 0u;
    char *json;

    if (resource == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "handle must not be null");
    }
    if (out_ptr == NULL || out_len == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_ptr and out_len must not be null");
    }
    json = tamga_json_write(resource, &len);
    if (json == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not serialise the resource");
    }
    *out_ptr = json;
    *out_len = (uintptr_t)len;
    return TAMGA_OK;
}

/* --- licence file ------------------------------------------------------- */

/* Wraps a verified payload in a handle, consuming it on every path. */
static TamgaErrorCode tamga_license_handle_new(TamgaJson *payload, const TamgaFileClaims *claims,
                                               struct TamgaLicenseFile **out_handle) {
    struct TamgaLicenseFile *handle = (struct TamgaLicenseFile *)tamga_calloc(1u, sizeof(*handle));

    if (handle == NULL) {
        tamga_json_free(payload);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the handle");
    }
    handle->payload = payload;
    handle->resource = tamga_json_object_get(payload, "data");
    handle->claims = *claims;
    *out_handle = handle;
    return TAMGA_OK;
}

static TamgaErrorCode tamga_machine_handle_new(TamgaJson *payload, const TamgaFileClaims *claims,
                                               struct TamgaMachineFile **out_handle) {
    struct TamgaMachineFile *handle = (struct TamgaMachineFile *)tamga_calloc(1u, sizeof(*handle));

    if (handle == NULL) {
        tamga_json_free(payload);
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the handle");
    }
    handle->payload = payload;
    handle->resource = tamga_json_object_get(payload, "data");
    handle->claims = *claims;
    *out_handle = handle;
    return TAMGA_OK;
}

/* The message the failing call just recorded, or the code's own name when it
 * recorded none, so it is never a NULL handed to "%s". */
static const char *tamga_message_or_name(TamgaErrorCode code) {
    const char *message = tamga_last_error_message();

    return (message != NULL) ? message : tamga_error_name(code);
}

/* The three licence verdicts that leave a verified file readable. */
static bool tamga_license_verdict_keeps_file(TamgaErrorCode status) {
    return status == TAMGA_ERR_EXPIRED || status == TAMGA_ERR_LICENSE_EXPIRED ||
           status == TAMGA_ERR_LICENSE_SUSPENDED;
}

/*
 * The one body behind every licence-file entry point. `options` is the
 * caller's (or NULL), `strict` demands the signed ids, and exactly one of
 * `pubkey` and `keys` is set.
 */
static TamgaErrorCode tamga_license_verify_entry(const char *pem, uintptr_t pem_len,
                                                 const uint8_t *pubkey,
                                                 const struct TamgaSigningKeySet *keys,
                                                 const char *license_key, bool strict,
                                                 const TamgaVerifyOptions *options,
                                                 struct TamgaLicenseFile **out_handle) {
    TamgaErrorCode status;
    TamgaVerifyOptions resolved;
    TamgaJson *payload = NULL;
    TamgaFileClaims claims;
    TamgaErrorCode verdict;

    status = tamga_check_span(pem, (size_t)pem_len, "pem");
    if (status != TAMGA_OK) {
        return status;
    }
    if (out_handle == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_handle must not be null");
    }
    *out_handle = NULL;
    memset(&claims, 0, sizeof(claims));

    status = tamga_verify_options_resolve(options, &resolved);
    if (status != TAMGA_OK) {
        return status;
    }
    verdict = tamga_license_file_verify_full(pem, (size_t)pem_len, pubkey, keys, license_key,
                                             strict, &resolved, &payload, &claims);
    if (verdict == TAMGA_OK) {
        return tamga_license_handle_new(payload, &claims, out_handle);
    }
    /* Only the options-taking entry points hand the file back: the older ones
     * promised a NULL handle on every failure, and that promise is part of
     * the frozen ABI harness. */
    if (strict && tamga_license_verdict_keeps_file(verdict) && payload != NULL) {
        /* The message belongs to the verdict; building the handle must not
         * replace it, and a failure to build it is the less useful news. */
        char saved[256];

        (void)snprintf(saved, sizeof(saved), "%s", tamga_message_or_name(verdict));
        if (tamga_license_handle_new(payload, &claims, out_handle) != TAMGA_OK) {
            *out_handle = NULL;
        }
        return tamga_error_set(verdict, "%s", saved);
    }
    tamga_json_free(payload);
    return verdict;
}

TamgaErrorCode tamga_license_file_verify(const char *pem, uintptr_t pem_len,
                                         const uint8_t *ed25519_pubkey, const char *license_key,
                                         struct TamgaLicenseFile **out_handle) {
    tamga_error_clear();
    if (ed25519_pubkey == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "ed25519_pubkey must not be null");
    }
    return tamga_license_verify_entry(pem, pem_len, ed25519_pubkey, NULL, license_key, false, NULL,
                                      out_handle);
}

TamgaErrorCode tamga_license_file_verify_with_key_set(const char *pem, uintptr_t pem_len,
                                                      const struct TamgaSigningKeySet *keys,
                                                      const char *license_key,
                                                      struct TamgaLicenseFile **out_handle) {
    tamga_error_clear();
    if (keys == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "keys must not be null");
    }
    return tamga_license_verify_entry(pem, pem_len, NULL, keys, license_key, false, NULL,
                                      out_handle);
}

TamgaErrorCode tamga_license_file_verify_ex(const char *pem, uintptr_t pem_len,
                                            const uint8_t *ed25519_pubkey,
                                            const struct TamgaSigningKeySet *keys,
                                            const char *license_key,
                                            const TamgaVerifyOptions *options,
                                            struct TamgaLicenseFile **out_handle) {
    tamga_error_clear();
    if ((ed25519_pubkey == NULL) == (keys == NULL)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "exactly one of ed25519_pubkey and keys must be given");
    }
    return tamga_license_verify_entry(pem, pem_len, ed25519_pubkey, keys, license_key, true,
                                      options, out_handle);
}

TamgaErrorCode tamga_license_file_get_json(const struct TamgaLicenseFile *handle, char **out_ptr,
                                           uintptr_t *out_len) {
    tamga_error_clear();
    if (handle == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "handle must not be null");
    }
    return tamga_resource_to_json(handle->resource, out_ptr, out_len);
}

TamgaErrorCode tamga_license_file_get_payload_json(const struct TamgaLicenseFile *handle,
                                                   char **out_ptr, uintptr_t *out_len) {
    tamga_error_clear();
    if (handle == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "handle must not be null");
    }
    return tamga_resource_to_json(handle->payload, out_ptr, out_len);
}

void tamga_license_file_free(struct TamgaLicenseFile *handle) {
    /* Null is a documented no-op. Double-free is documented undefined
     * behaviour and intentionally unguarded: a guard would hide the caller
     * bug rather than fix it, and cannot be made reliable anyway. */
    if (handle == NULL) {
        return;
    }
    tamga_json_free(handle->payload);
    tamga_secure_free(handle, sizeof(*handle));
}

/* The attribute named `name`, as a borrowed string or NULL. */
static const char *tamga_file_attribute_string(const TamgaJson *payload, const char *name) {
    return (payload == NULL) ? NULL : tamga_payload_attribute_string(payload, name);
}

const char *tamga_license_file_id(const struct TamgaLicenseFile *handle) {
    return (handle == NULL) ? NULL : tamga_payload_data_id(handle->payload);
}

const char *tamga_license_file_product_id(const struct TamgaLicenseFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "product_id");
}

const char *tamga_license_file_policy_id(const struct TamgaLicenseFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "policy_id");
}

const char *tamga_license_file_owner_id(const struct TamgaLicenseFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "owner_id");
}

const char *tamga_license_file_group_id(const struct TamgaLicenseFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "group_id");
}

const char *tamga_license_file_environment_id(const struct TamgaLicenseFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "environment_id");
}

static bool tamga_file_attribute_int(const TamgaJson *payload, const char *name, int64_t *out) {
    int64_t value = 0;

    if (payload == NULL || out == NULL ||
        !tamga_json_as_int(tamga_json_object_get(tamga_payload_attributes(payload), name),
                           &value)) {
        return false;
    }
    *out = value;
    return true;
}

bool tamga_license_file_max_cores(const struct TamgaLicenseFile *handle, int64_t *out) {
    return tamga_file_attribute_int((handle == NULL) ? NULL : handle->payload, "max_cores", out);
}

bool tamga_license_file_max_memory(const struct TamgaLicenseFile *handle, int64_t *out) {
    return tamga_file_attribute_int((handle == NULL) ? NULL : handle->payload, "max_memory", out);
}

bool tamga_license_file_max_disk(const struct TamgaLicenseFile *handle, int64_t *out) {
    return tamga_file_attribute_int((handle == NULL) ? NULL : handle->payload, "max_disk", out);
}

bool tamga_license_file_max_processes(const struct TamgaLicenseFile *handle, int64_t *out) {
    return tamga_file_attribute_int((handle == NULL) ? NULL : handle->payload, "max_processes",
                                    out);
}

static const TamgaJson *tamga_license_entitlements(const struct TamgaLicenseFile *handle) {
    const TamgaJson *list;

    if (handle == NULL) {
        return NULL;
    }
    list = tamga_json_object_get(tamga_payload_attributes(handle->payload), "entitlements");
    return (tamga_json_type(list) == TAMGA_JSON_ARRAY) ? list : NULL;
}

bool tamga_license_file_entitlements_available(const struct TamgaLicenseFile *handle) {
    return tamga_license_entitlements(handle) != NULL;
}

uintptr_t tamga_license_file_entitlement_count(const struct TamgaLicenseFile *handle) {
    return (uintptr_t)tamga_json_array_len(tamga_license_entitlements(handle));
}

const char *tamga_license_file_entitlement_at(const struct TamgaLicenseFile *handle,
                                              uintptr_t index) {
    return tamga_json_as_string(
        tamga_json_array_at(tamga_license_entitlements(handle), (size_t)index), NULL);
}

bool tamga_license_file_issued_at(const struct TamgaLicenseFile *handle, int64_t *out) {
    if (handle == NULL || out == NULL) {
        return false;
    }
    *out = handle->claims.issued_at;
    return true;
}

bool tamga_license_file_expires_at(const struct TamgaLicenseFile *handle, int64_t *out) {
    if (handle == NULL || out == NULL || !handle->claims.has_expiry) {
        return false;
    }
    *out = handle->claims.expiry;
    return true;
}

/* --- machine file ------------------------------------------------------- */

static TamgaErrorCode tamga_machine_verify_entry(const char *pem, uintptr_t pem_len,
                                                 uint32_t scheme, const uint8_t *pubkey,
                                                 uintptr_t pubkey_len,
                                                 const struct TamgaSigningKeySet *keys,
                                                 const char *license_key, const char *fingerprint,
                                                 bool extended, const TamgaVerifyOptions *options,
                                                 struct TamgaMachineFile **out_handle) {
    TamgaErrorCode status;
    TamgaVerifyOptions resolved;
    TamgaJson *payload = NULL;
    TamgaFileClaims claims;
    TamgaErrorCode verdict;

    status = tamga_check_span(pem, (size_t)pem_len, "pem");
    if (status != TAMGA_OK) {
        return status;
    }
    if (pubkey != NULL) {
        status = tamga_check_span(pubkey, (size_t)pubkey_len, "pubkey");
        if (status != TAMGA_OK) {
            return status;
        }
    }
    if (out_handle == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_handle must not be null");
    }
    *out_handle = NULL;
    memset(&claims, 0, sizeof(claims));

    status = tamga_verify_options_resolve(options, &resolved);
    if (status != TAMGA_OK) {
        return status;
    }
    /* `scheme` arrives as a raw uint32_t rather than the enum type on
     * purpose: a C enum has no validity range at the ABI level, so a stale
     * header or a buggy binding can pass anything. It is validated inside. */
    verdict = tamga_machine_file_verify_full(pem, (size_t)pem_len, scheme, pubkey,
                                             (size_t)pubkey_len, keys, license_key, fingerprint,
                                             &resolved, &payload, &claims);
    if (verdict == TAMGA_OK) {
        return tamga_machine_handle_new(payload, &claims, out_handle);
    }
    if (extended && verdict == TAMGA_ERR_EXPIRED && payload != NULL) {
        char saved[256];

        (void)snprintf(saved, sizeof(saved), "%s", tamga_message_or_name(verdict));
        if (tamga_machine_handle_new(payload, &claims, out_handle) != TAMGA_OK) {
            *out_handle = NULL;
        }
        return tamga_error_set(verdict, "%s", saved);
    }
    tamga_json_free(payload);
    return verdict;
}

TamgaErrorCode tamga_machine_file_verify(const char *pem, uintptr_t pem_len, uint32_t scheme,
                                         const uint8_t *pubkey, uintptr_t pubkey_len,
                                         const char *license_key, const char *fingerprint,
                                         struct TamgaMachineFile **out_handle) {
    tamga_error_clear();
    if (pubkey == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "pubkey must not be null");
    }
    return tamga_machine_verify_entry(pem, pem_len, scheme, pubkey, pubkey_len, NULL, license_key,
                                      fingerprint, false, NULL, out_handle);
}

TamgaErrorCode tamga_machine_file_verify_with_key_set(
    const char *pem, uintptr_t pem_len, uint32_t scheme, const struct TamgaSigningKeySet *keys,
    const char *license_key, const char *fingerprint, struct TamgaMachineFile **out_handle) {
    tamga_error_clear();
    if (keys == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "keys must not be null");
    }
    return tamga_machine_verify_entry(pem, pem_len, scheme, NULL, 0u, keys, license_key,
                                      fingerprint, false, NULL, out_handle);
}

TamgaErrorCode tamga_machine_file_verify_ex(const char *pem, uintptr_t pem_len, uint32_t scheme,
                                            const uint8_t *pubkey, uintptr_t pubkey_len,
                                            const struct TamgaSigningKeySet *keys,
                                            const char *license_key, const char *fingerprint,
                                            const TamgaVerifyOptions *options,
                                            struct TamgaMachineFile **out_handle) {
    tamga_error_clear();
    if ((pubkey == NULL) == (keys == NULL)) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "exactly one of pubkey and keys must be given");
    }
    return tamga_machine_verify_entry(pem, pem_len, scheme, pubkey, pubkey_len, keys, license_key,
                                      fingerprint, true, options, out_handle);
}

TamgaErrorCode tamga_machine_file_get_json(const struct TamgaMachineFile *handle, char **out_ptr,
                                           uintptr_t *out_len) {
    tamga_error_clear();
    if (handle == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "handle must not be null");
    }
    return tamga_resource_to_json(handle->resource, out_ptr, out_len);
}

TamgaErrorCode tamga_machine_file_get_payload_json(const struct TamgaMachineFile *handle,
                                                   char **out_ptr, uintptr_t *out_len) {
    tamga_error_clear();
    if (handle == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "handle must not be null");
    }
    return tamga_resource_to_json(handle->payload, out_ptr, out_len);
}

void tamga_machine_file_free(struct TamgaMachineFile *handle) {
    if (handle == NULL) {
        return;
    }
    tamga_json_free(handle->payload);
    tamga_secure_free(handle, sizeof(*handle));
}

const char *tamga_machine_file_id(const struct TamgaMachineFile *handle) {
    return (handle == NULL) ? NULL : tamga_payload_data_id(handle->payload);
}

const char *tamga_machine_file_license_id(const struct TamgaMachineFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "license_id");
}

const char *tamga_machine_file_policy_id(const struct TamgaMachineFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "policy_id");
}

const char *tamga_machine_file_owner_id(const struct TamgaMachineFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "owner_id");
}

const char *tamga_machine_file_group_id(const struct TamgaMachineFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "group_id");
}

const char *tamga_machine_file_environment_id(const struct TamgaMachineFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "environment_id");
}

const char *tamga_machine_file_fingerprint(const struct TamgaMachineFile *handle) {
    return tamga_file_attribute_string((handle == NULL) ? NULL : handle->payload, "fingerprint");
}

/* The four provenance attributes tamga-api 0.5.2 added to a machine. A file
 * issued before it omits them, and each accessor then answers its older-server
 * default; they are signed with the rest of the payload, never re-derived. */
static const TamgaJson *tamga_machine_file_attributes(const struct TamgaMachineFile *handle) {
    return (handle == NULL) ? NULL : tamga_payload_attributes(handle->payload);
}

const char *tamga_machine_file_fingerprint_scheme(const struct TamgaMachineFile *handle) {
    return tamga_machine_attr_fingerprint_scheme(tamga_machine_file_attributes(handle));
}

const char *tamga_machine_file_fingerprint_source(const struct TamgaMachineFile *handle) {
    return tamga_machine_attr_fingerprint_source(tamga_machine_file_attributes(handle));
}

const char *tamga_machine_file_fingerprint_strength(const struct TamgaMachineFile *handle) {
    if (handle == NULL) {
        return NULL;
    }
    return tamga_machine_attr_fingerprint_strength(tamga_machine_file_attributes(handle));
}

TamgaFingerprintStrength
tamga_machine_file_fingerprint_strength_enum(const struct TamgaMachineFile *handle) {
    return tamga_fingerprint_strength_parse(tamga_machine_file_fingerprint_strength(handle));
}

bool tamga_machine_file_fingerprint_below_minimum(const struct TamgaMachineFile *handle) {
    return tamga_machine_attr_fingerprint_below_minimum(tamga_machine_file_attributes(handle));
}

bool tamga_machine_file_issued_at(const struct TamgaMachineFile *handle, int64_t *out) {
    if (handle == NULL || out == NULL) {
        return false;
    }
    *out = handle->claims.issued_at;
    return true;
}

bool tamga_machine_file_expires_at(const struct TamgaMachineFile *handle, int64_t *out) {
    if (handle == NULL || out == NULL || !handle->claims.has_expiry) {
        return false;
    }
    *out = handle->claims.expiry;
    return true;
}

/* --- licence + machine, together ---------------------------------------- */

void tamga_verify_options_init(TamgaVerifyOptions *options) {
    if (options != NULL) {
        tamga_verify_options_defaults(options, 0);
    }
}

TamgaErrorCode tamga_verify_license_and_machine(const char *license_pem, uintptr_t license_pem_len,
                                                const char *machine_pem, uintptr_t machine_pem_len,
                                                const char *license_key, const char *fingerprint,
                                                const struct TamgaSigningKeySet *keys,
                                                const TamgaVerifyOptions *options,
                                                struct TamgaLicenseFile **out_license,
                                                struct TamgaMachineFile **out_machine) {
    TamgaErrorCode status;
    TamgaVerifyOptions licence_options;
    TamgaVerifyOptions machine_options;
    struct TamgaLicenseFile *licence = NULL;
    struct TamgaMachineFile *machine = NULL;
    const char *licence_id;
    const char *licence_policy;
    const char *machine_policy;
    const char *machine_licence;

    tamga_error_clear();
    if (keys == NULL || fingerprint == NULL || out_license == NULL || out_machine == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "keys, fingerprint, out_license and out_machine are required");
    }
    *out_license = NULL;
    *out_machine = NULL;

    status = tamga_verify_options_resolve(options, &licence_options);
    if (status != TAMGA_OK) {
        return status;
    }
    /* Both files are judged at the same instant, and the licence's own
     * expectations never leak onto the machine file or the reverse. */
    machine_options = licence_options;
    /* The caller's expected licence id is checked against the licence's own id
     * below, before the machine's expectation is replaced with that id. */
    machine_options.expected_product_id = NULL;
    machine_options.required_entitlements = NULL;
    machine_options.required_entitlement_count = 0u;
    machine_options.skip_license_state = true;

    status = tamga_license_verify_entry(license_pem, license_pem_len, NULL, keys, license_key, true,
                                        &licence_options, &licence);
    if (status != TAMGA_OK) {
        /* The three verdicts that keep the file readable keep it here too. */
        *out_license = licence;
        return status;
    }
    licence_id = tamga_license_file_id(licence);
    licence_policy = tamga_license_file_policy_id(licence);
    if (licence_id == NULL) {
        tamga_license_file_free(licence);
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the licence payload carries no id");
    }
    if (licence_options.expected_license_id != NULL &&
        strcmp(licence_options.expected_license_id, licence_id) != 0) {
        tamga_license_file_free(licence);
        return tamga_error_set(TAMGA_ERR_LICENSE_MISMATCH,
                               "the licence file is not the licence the caller expected");
    }
    machine_options.expected_license_id = licence_id;

    status = tamga_machine_verify_entry(machine_pem, machine_pem_len,
                                        (uint32_t)TAMGA_SCHEME_ED25519_SIGN, NULL, 0u, keys,
                                        license_key, fingerprint, true, &machine_options, &machine);
    if (status != TAMGA_OK) {
        tamga_machine_file_free(machine);
        tamga_license_file_free(licence);
        return status;
    }
    machine_licence = tamga_machine_file_license_id(machine);
    machine_policy = tamga_machine_file_policy_id(machine);
    if (machine_licence == NULL || strcmp(machine_licence, licence_id) != 0) {
        status = tamga_error_set(TAMGA_ERR_LICENSE_MISMATCH,
                                 "the machine file belongs to a different licence");
    } else if (machine_policy == NULL || licence_policy == NULL ||
               strcmp(machine_policy, licence_policy) != 0) {
        status = tamga_error_set(TAMGA_ERR_POLICY_MISMATCH,
                                 "the machine file's policy is not the licence's policy");
    }
    if (status != TAMGA_OK) {
        tamga_machine_file_free(machine);
        tamga_license_file_free(licence);
        return status;
    }

    *out_license = licence;
    *out_machine = machine;
    return TAMGA_OK;
}

/* --- offline proof ------------------------------------------------------ */

TamgaErrorCode tamga_offline_proof_verify(const char *proof_str, const uint8_t *rsa_pubkey,
                                          uintptr_t rsa_pubkey_len, const char *account_id,
                                          const char *machine_id, const char *fingerprint,
                                          const char *dataset_json, bool *out_valid) {
    TamgaErrorCode status;

    tamga_error_clear();

    status = tamga_check_span(rsa_pubkey, (size_t)rsa_pubkey_len, "rsa_pubkey");
    if (status != TAMGA_OK) {
        return status;
    }
    if (out_valid == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_valid must not be null");
    }
    *out_valid = false;

    /*
     * An invalid proof is not a call failure, so this returns TAMGA_OK with
     * *out_valid false and leaves the error slot clear. Populating an error
     * message here would break the "TAMGA_OK implies no message" contract --
     * a regression this SDK's Rust predecessor shipped and had corrected in
     * review.
     */
    return tamga_proof_verify(proof_str, rsa_pubkey, (size_t)rsa_pubkey_len, account_id, machine_id,
                              fingerprint, dataset_json, out_valid);
}

void tamga_proof_v2_options_init(TamgaProofV2Options *options) {
    if (options != NULL) {
        memset(options, 0, sizeof(*options));
        options->struct_size = sizeof(*options);
    }
}

TamgaErrorCode tamga_offline_proof_v2_verify(const char *proof,
                                             const struct TamgaSigningKeySet *keys,
                                             const TamgaProofV2Options *options,
                                             char **out_payload_json) {
    TamgaProofV2Options resolved;
    TamgaJson *payload = NULL;
    TamgaErrorCode status;
    int64_t now = 0;
    size_t known;

    tamga_error_clear();
    if (out_payload_json != NULL) {
        *out_payload_json = NULL; /* before any early return a caller may free after */
    }
    if (proof == NULL || keys == NULL || options == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "proof, keys and options are required");
    }
    if (!tamga_options_size_is_valid(options->struct_size, _Alignof(TamgaProofV2Options))) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "options->struct_size is not set or is not a size this library "
                               "knows; call tamga_proof_v2_options_init() first");
    }
    memset(&resolved, 0, sizeof(resolved));
    known = (options->struct_size < sizeof(resolved)) ? options->struct_size : sizeof(resolved);
    memcpy(&resolved, options, known);
    resolved.struct_size = sizeof(resolved);

    if (resolved.expected_account_id == NULL || resolved.expected_machine_id == NULL ||
        resolved.expected_fingerprint == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT,
                               "a proof must be checked against an expected account, machine "
                               "and fingerprint");
    }
    /* Required, and "unlimited" has to be spelled out. */
    if (resolved.max_age_seconds != TAMGA_PROOF_MAX_AGE_UNLIMITED &&
        resolved.max_age_seconds <= 0) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "max_age_seconds is required: a positive age, or "
                               "TAMGA_PROOF_MAX_AGE_UNLIMITED");
    }
    if (resolved.now_unix < 0) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID, "now_unix must not be negative");
    }
    if (resolved.now_unix == 0) {
        if (!tamga_time_now_unix(&now)) {
            return tamga_error_set(TAMGA_ERR_UNKNOWN,
                                   "the system clock could not be read, so the proof's age "
                                   "could not be checked");
        }
        resolved.now_unix = now;
    }

    status = tamga_proof_v2_verify(proof, keys, &resolved, &payload);
    if (status != TAMGA_OK) {
        return status;
    }
    if (out_payload_json != NULL) {
        *out_payload_json = tamga_json_write(payload, NULL);
        if (*out_payload_json == NULL) {
            tamga_json_free(payload);
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not serialise the proof");
        }
    }
    tamga_json_free(payload);
    return TAMGA_OK;
}

TamgaErrorCode tamga_offline_proof_generate(const char *rsa_privkey, const char *account_id,
                                            const char *machine_id, const char *fingerprint,
                                            const char *dataset_json, char **out_proof_str) {
    (void)rsa_privkey;
    (void)account_id;
    (void)machine_id;
    (void)fingerprint;
    (void)dataset_json;

    tamga_error_clear();
    if (out_proof_str != NULL) {
        *out_proof_str = NULL;
    }

    /*
     * Deliberately not implemented, and kept only so the v1.x ABI stays
     * intact.
     *
     * Proof generation is a server-side operation. This SDK is a client that
     * verifies server-issued material and holds no signing keys; adding a
     * local RSA private-key operation would introduce the highest-risk
     * primitive in the library for no protocol benefit. Use
     * tamga_client_generate_offline_proof(), which performs the real call.
     */
    return tamga_error_set(TAMGA_ERR_UNKNOWN,
                           "local proof generation is not supported: proofs are issued by "
                           "the server, and this SDK holds no signing keys. Use "
                           "tamga_client_generate_offline_proof() instead.");
}

/* --- fingerprint canonicalisation --------------------------------------- */

/*
 * Both entry points clear the error slot and validate before touching the
 * out-parameter, so TAMGA_OK always means both that a value was written and
 * that tamga_last_error_message() is NULL.
 *
 * `uintptr_t count` rather than `size_t`, matching the length parameters
 * already frozen into this ABI. They are the wrong type for a length and stay
 * that way; a second convention would be worse than one wrong one.
 */

TamgaErrorCode tamga_fingerprint_canonical(const char *const *labels, const char *const *values,
                                           uintptr_t count, char **out_canonical) {
    tamga_error_clear();
    if (out_canonical == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_canonical is required");
    }
    return tamga_fingerprint_build_canonical(labels, values, (size_t)count, out_canonical);
}

TamgaErrorCode tamga_fingerprint_compute(const char *const *labels, const char *const *values,
                                         uintptr_t count, char **out_fingerprint) {
    unsigned char digest[TAMGA_SHA256_DIGEST_LEN];
    char *canonical = NULL;
    char *hex;
    TamgaErrorCode status;

    tamga_error_clear();
    if (out_fingerprint == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_fingerprint is required");
    }
    status = tamga_fingerprint_build_canonical(labels, values, (size_t)count, &canonical);
    if (status != TAMGA_OK) {
        return status;
    }

    /* The canonical string is hashed as its own bytes, separators included --
     * the 0x1f is inside the digest, not a display convention. */
    tamga_sha256(canonical, strlen(canonical), digest);
    tamga_string_free(canonical);

    hex = (char *)tamga_malloc(TAMGA_FINGERPRINT_SIZE);
    if (hex == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not build the fingerprint");
    }
    tamga_hex_encode(digest, sizeof(digest), hex);
    *out_fingerprint = hex;
    return TAMGA_OK;
}
