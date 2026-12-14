#include "checkout/key_set.h"

#include <stdio.h>
#include <string.h>

#include "checkout/verify_options.h"
#include "tamga_error.h"
#include "tamga_mem.h"

/* The algorithm string the server writes for every key it publishes. Anything
 * else on this route is a key this SDK has no verifier for. */
static const char TAMGA_SIGNING_KEY_ALGORITHM[] = "ml_dsa_87";

/* How many held kids a refusal names before it says "and N more". The slot
 * is 512 bytes; eight ids fit with the explanation around them. */
#define TAMGA_KEY_SET_DIAGNOSTIC_KIDS 8u

/* How many entries a set makes room for the first time it grows. Small: the
 * realistic size of an account's whole key history is one or two. */
#define TAMGA_KEY_SET_INITIAL_CAPACITY 4u

typedef struct TamgaSigningKeyEntry {
    char *key_id;
    unsigned char public_key[TAMGA_ML_DSA_87_SPKI_LEN];
    /* Not published as the active key (see tamga_key_set_stage_resource()).
     * Still trusted for files and proofs signed before the rotation; never
     * for a live validation response. */
    bool retired;
} TamgaSigningKeyEntry;

struct TamgaSigningKeySet {
    TamgaSigningKeyEntry *entries;
    size_t count;
    /* Tracked separately from `count` because the array is grown in steps and
     * freed at the size it was ALLOCATED, never at the size it is used. */
    size_t capacity;
};

const char *tamga_claims_key_id(const TamgaJson *meta) {
    return tamga_json_as_string(tamga_json_object_get(meta, "kid"), NULL);
}

TamgaErrorCode tamga_key_set_create(TamgaSigningKeySet **out_set) {
    TamgaSigningKeySet *set;

    if (out_set == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "out_set must not be null");
    }
    *out_set = NULL;
    set = (TamgaSigningKeySet *)tamga_calloc(1u, sizeof(*set));
    if (set == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the key set");
    }
    *out_set = set;
    return TAMGA_OK;
}

void tamga_key_set_destroy(TamgaSigningKeySet *set) {
    size_t i;

    if (set == NULL) {
        return;
    }
    for (i = 0u; i < set->count; i++) {
        tamga_free(set->entries[i].key_id);
    }
    /*
     * Freed at CAPACITY, not at count. The array is grown in steps, so the
     * two differ whenever the last growth was not filled exactly, and passing
     * the smaller of the two to a size-taking free leaves the tail of a real
     * allocation untouched. Nothing secret lives here -- a published public
     * key and its id are public by definition -- but the size still has to be
     * the allocated one for the free to describe the block it is freeing.
     */
    tamga_free(set->entries);
    tamga_secure_free(set, sizeof(*set));
}

size_t tamga_key_set_count(const TamgaSigningKeySet *set) {
    return (set == NULL) ? 0u : set->count;
}

/* Makes room for `additional` more entries without changing what the set
 * holds, so a failure here leaves it exactly as it was. */
static TamgaErrorCode tamga_key_set_reserve(TamgaSigningKeySet *set, size_t additional) {
    size_t needed;
    size_t capacity;
    size_t bytes;
    TamgaSigningKeyEntry *entries;

    if (!tamga_checked_add(set->count, additional, &needed)) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "the key set is too large to grow");
    }
    if (needed <= set->capacity) {
        return TAMGA_OK;
    }
    capacity = (set->capacity == 0u) ? TAMGA_KEY_SET_INITIAL_CAPACITY : set->capacity;
    while (capacity < needed) {
        size_t doubled;
        if (!tamga_checked_mul(capacity, 2u, &doubled)) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "the key set is too large to grow");
        }
        capacity = doubled;
    }
    if (!tamga_checked_mul(capacity, sizeof(*entries), &bytes)) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "the key set is too large to grow");
    }
    /* realloc leaves the original block intact when it fails, so the set is
     * still whole on this path. */
    entries = (TamgaSigningKeyEntry *)tamga_realloc(set->entries, bytes);
    if (entries == NULL) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not grow the key set");
    }
    set->entries = entries;
    set->capacity = capacity;
    return TAMGA_OK;
}

/* Appends one (id, key) pair, copying the id. */
static TamgaErrorCode tamga_key_set_append(TamgaSigningKeySet *set, const char *key_id,
                                           const unsigned char *public_key, bool retired) {
    char *copy;
    TamgaErrorCode status = tamga_key_set_reserve(set, 1u);

    /* The array is checked as well as the status. A successful reserve always
     * leaves one, but that invariant lives in another function and reads back
     * here as an unchecked dereference -- to a static analyser and to the next
     * person alike. */
    if (status != TAMGA_OK || set->entries == NULL) {
        return (status != TAMGA_OK)
                   ? status
                   : tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not grow the key set");
    }
    copy = tamga_strdup(key_id);
    if (copy == NULL) {
        /*
         * An allocation failure is not "this key is unusable". Counting it as
         * a skipped row would leave the set quietly short of the key a genuine
         * file was signed with, and the caller would then read the resulting
         * TAMGA_ERR_SIGNATURE_INVALID as a forgery -- a wrong and
         * unactionable answer to being out of memory.
         */
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not copy a signing key id");
    }
    set->entries[set->count].key_id = copy;
    memcpy(set->entries[set->count].public_key, public_key, TAMGA_ML_DSA_87_SPKI_LEN);
    set->entries[set->count].retired = retired;
    set->count++;
    return TAMGA_OK;
}

TamgaErrorCode tamga_key_set_clone(const TamgaSigningKeySet *set, TamgaSigningKeySet **out_set) {
    TamgaSigningKeySet *copy = NULL;
    TamgaErrorCode status;
    size_t i;

    if (out_set != NULL) {
        *out_set = NULL;
    }
    if (set == NULL || out_set == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "set and out_set are required");
    }
    status = tamga_key_set_create(&copy);
    if (status != TAMGA_OK || copy == NULL) {
        return (status != TAMGA_OK)
                   ? status
                   : tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the key set");
    }
    for (i = 0u; i < set->count; i++) {
        status = tamga_key_set_append(copy, set->entries[i].key_id, set->entries[i].public_key,
                                      set->entries[i].retired);
        if (status != TAMGA_OK) {
            tamga_key_set_destroy(copy);
            return status;
        }
    }
    *out_set = copy;
    return TAMGA_OK;
}

static TamgaErrorCode add_pinned_key(TamgaSigningKeySet *set, const char *public_key,
                                     bool retired) {
    char key_id[TAMGA_ML_DSA_KEY_ID_SIZE];
    unsigned char decoded[TAMGA_ML_DSA_87_SPKI_LEN];
    TamgaErrorCode why;
    size_t public_key_len;

    if (set == NULL || public_key == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "set and public_key are required");
    }
    public_key_len = strlen(public_key);
    if (public_key_len > TAMGA_MAX_REASONABLE_LEN) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "the public key exceeds the accepted maximum length");
    }
    why = tamga_ml_dsa_decode_public_key(public_key, public_key_len, decoded);
    if (why == TAMGA_ERR_OUT_OF_MEMORY) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode the public key");
    }
    if (why == TAMGA_ERR_LENGTH_INVALID) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "the public key is not an ML-DSA-87 SubjectPublicKeyInfo (2614 "
                               "bytes of DER)");
    }
    if (why != TAMGA_OK) {
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64,
                               "a public key must be standard base64 of its SPKI DER");
    }
    /* Computed, not supplied: a key pinned in a binary has no server-issued id
     * to be indexed by, which is the whole reason this path exists. */
    tamga_ml_dsa_key_id(decoded, key_id);
    return tamga_key_set_append(set, key_id, decoded, retired);
}

TamgaErrorCode tamga_key_set_add_public_key(TamgaSigningKeySet *set, const char *public_key) {
    return add_pinned_key(set, public_key, false);
}

TamgaErrorCode tamga_key_set_add_retired_public_key(TamgaSigningKeySet *set,
                                                    const char *public_key) {
    return add_pinned_key(set, public_key, true);
}

/*
 * Reads one `signing-keys` resource into `staged`, or accounts for why not.
 *
 * Returns TAMGA_OK for both "added" and "skipped" -- an unusable row is a
 * normal feature of a whole key history, not a failure. Only a genuine
 * allocation failure returns non-OK, so a caller can never mistake one for
 * the other.
 */
static TamgaErrorCode tamga_key_set_stage_resource(TamgaSigningKeySet *staged,
                                                   const TamgaJson *resource, size_t *skipped,
                                                   size_t *mismatched) {
    const TamgaJson *attributes;
    const TamgaJson *served_id;
    const TamgaJson *algorithm;
    const char *public_key;
    size_t public_key_len = 0u;
    unsigned char decoded[TAMGA_ML_DSA_87_SPKI_LEN];
    char computed[TAMGA_ML_DSA_KEY_ID_SIZE];
    bool live;
    TamgaErrorCode why;

    if (resource == NULL || tamga_json_type(resource) != TAMGA_JSON_OBJECT) {
        (*skipped)++;
        return TAMGA_OK;
    }
    /* ⚠️ The resource id IS the kid, not a UUID like every other resource this
     * SDK reads. */
    served_id = tamga_json_object_get(resource, "id");
    attributes = tamga_json_object_get(resource, "attributes");
    algorithm = tamga_json_object_get(attributes, "algorithm");
    /* ⚠️ `publicKey` is camelCase inside an otherwise snake_case resource --
     * the single per-field rename on this struct. `algorithm`, `status`,
     * `created` and `retired` are all bare. */
    public_key =
        tamga_json_as_string(tamga_json_object_get(attributes, "publicKey"), &public_key_len);
    /* Every string here is compared by its stored length (tamga_json_string_is),
     * so an embedded NUL cannot cut "ml_dsa_87\u0000x" down to "ml_dsa_87". */
    if (tamga_json_as_string(served_id, NULL) == NULL ||
        tamga_json_as_string(algorithm, NULL) == NULL || public_key == NULL) {
        (*skipped)++;
        return TAMGA_OK;
    }
    if (!tamga_json_string_is(algorithm, TAMGA_SIGNING_KEY_ALGORITHM)) {
        /* A future algorithm this build has no verifier for. Skipping it keeps
         * every ML-DSA-87 key in the same response usable. */
        (*skipped)++;
        return TAMGA_OK;
    }
    why = tamga_ml_dsa_decode_public_key(public_key, public_key_len, decoded);
    if (why == TAMGA_ERR_OUT_OF_MEMORY) {
        /* Not a skip. See tamga_key_set_append(). */
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not decode a published key");
    }
    if (why != TAMGA_OK) {
        (*skipped)++;
        return TAMGA_OK;
    }

    /*
     * The kid is computed from the key, and a row whose served id differs is
     * left out. The id and the key arrive together from the same response, so
     * a disagreement means one of them is not what the server meant to
     * publish; indexing the key under either id would trust a pairing nothing
     * vouches for. Counted, so an operator can see it.
     */
    tamga_ml_dsa_key_id(decoded, computed);
    if (!tamga_json_string_is(served_id, computed)) {
        (*mismatched)++;
        return TAMGA_OK;
    }
    /*
     * An allowlist, not a denylist: live only as exactly "active" with no
     * `retired` member at all (the server omits it until the key retires).
     * "revoked", "Retired", a missing status, or any `retired` value -- null
     * included -- all leave the key usable for files and proofs only, so a
     * status this build has never heard of can never let an old key sign a
     * live verdict.
     */
    live = tamga_json_string_is(tamga_json_object_get(attributes, "status"), "active") &&
           tamga_json_object_get(attributes, "retired") == NULL;
    return tamga_key_set_append(staged, computed, decoded, !live);
}

TamgaErrorCode tamga_key_set_add_json(TamgaSigningKeySet *set, const char *json, size_t json_len,
                                      size_t *out_added, size_t *out_skipped,
                                      size_t *out_mismatched) {
    TamgaSigningKeySet *staged = NULL;
    TamgaJson *document = NULL;
    const TamgaJson *data;
    const char *parse_error = NULL;
    size_t skipped = 0u;
    size_t mismatched = 0u;
    size_t added = 0u;
    size_t count;
    size_t i;
    TamgaErrorCode status;

    if (set == NULL || json == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "set and json are required");
    }
    if (json_len == 0u || json_len > TAMGA_MAX_REASONABLE_LEN) {
        return tamga_error_set(TAMGA_ERR_LENGTH_INVALID,
                               "the key-set document's length is zero or exceeds the accepted "
                               "maximum");
    }

    document = tamga_json_parse_unique(json, json_len, &parse_error);
    if (document == NULL) {
        if (tamga_json_error_is_out_of_memory(parse_error)) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not parse the key set");
        }
        return tamga_error_set(TAMGA_ERR_INVALID_JSON, "the key set is malformed: %s",
                               (parse_error != NULL) ? parse_error : "unknown");
    }
    data = tamga_json_object_get(document, "data");
    if (data == NULL || tamga_json_type(data) != TAMGA_JSON_ARRAY) {
        tamga_json_free(document);
        return tamga_error_set(TAMGA_ERR_INVALID_JSON,
                               "a signing-key document is a JSON:API collection with a data "
                               "array; this one has none");
    }

    /*
     * Staged into a set of its own so the merge below cannot half-happen. A
     * partially merged key set is worse than an unmerged one: it verifies some
     * of the account's files and reports the rest as forged, which is the very
     * confusion this module exists to remove.
     */
    status = tamga_key_set_create(&staged);
    if (status != TAMGA_OK || staged == NULL) {
        tamga_json_free(document);
        return (status != TAMGA_OK)
                   ? status
                   : tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY, "could not allocate the key set");
    }
    count = tamga_json_array_len(data);
    for (i = 0u; i < count; i++) {
        status = tamga_key_set_stage_resource(staged, tamga_json_array_at(data, i), &skipped,
                                              &mismatched);
        if (status != TAMGA_OK) {
            tamga_key_set_destroy(staged);
            tamga_json_free(document);
            return status;
        }
    }
    tamga_json_free(document);

    /* The only allocation the merge needs, taken before anything moves. */
    added = staged->count;
    status = tamga_key_set_reserve(set, added);
    if (status != TAMGA_OK) {
        tamga_key_set_destroy(staged);
        return status;
    }
    for (i = 0u; i < added; i++) {
        set->entries[set->count + i] = staged->entries[i];
    }
    set->count += added;
    /* The ids moved rather than being copied, so the staging set must not free
     * them; it owns nothing but its own array now. */
    staged->count = 0u;
    tamga_key_set_destroy(staged);

    if (out_added != NULL) {
        *out_added = added;
    }
    if (out_skipped != NULL) {
        *out_skipped = skipped;
    }
    if (out_mismatched != NULL) {
        *out_mismatched = mismatched;
    }
    return TAMGA_OK;
}

const unsigned char *tamga_key_set_lookup(const TamgaSigningKeySet *set, const char *key_id) {
    size_t i;

    if (set == NULL || key_id == NULL) {
        return NULL;
    }
    for (i = 0u; i < set->count; i++) {
        if (strcmp(set->entries[i].key_id, key_id) == 0) {
            return set->entries[i].public_key;
        }
    }
    return NULL;
}

const unsigned char *tamga_key_set_lookup_live(const TamgaSigningKeySet *set, const char *key_id) {
    size_t i;

    if (set == NULL || key_id == NULL) {
        return NULL;
    }
    for (i = 0u; i < set->count; i++) {
        if (strcmp(set->entries[i].key_id, key_id) == 0) {
            return set->entries[i].retired ? NULL : set->entries[i].public_key;
        }
    }
    return NULL;
}

/* Tries the set's keys, all of them or only the live ones. */
static TamgaErrorCode tamga_key_set_verify_keys(const TamgaSigningKeySet *set, bool live_only,
                                                TamgaSigningContext context,
                                                const unsigned char *message, size_t message_len,
                                                const unsigned char *signature,
                                                size_t signature_len, const char *what) {
    size_t i;
    TamgaErrorCode verdict;

    if (set == NULL) {
        return tamga_error_set(TAMGA_ERR_NULL_ARGUMENT, "a required argument was null");
    }
    /* One answer for every signature that is not the right bytes: missing,
     * not base64, the wrong length or simply wrong all read the same. */
    if (signature == NULL || signature_len != TAMGA_ML_DSA_87_SIG_LEN) {
        return tamga_key_set_refuse(set, what);
    }
    for (i = 0u; i < set->count; i++) {
        if (live_only && set->entries[i].retired) {
            continue;
        }
        verdict = tamga_ml_dsa_87_verify(set->entries[i].public_key, TAMGA_ML_DSA_87_SPKI_LEN,
                                         context, message, message_len, signature, signature_len);
        if (verdict == TAMGA_OK) {
            return TAMGA_OK;
        }
        if (verdict == TAMGA_ERR_OUT_OF_MEMORY) {
            return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY,
                                   "could not allocate the signature verifier's working memory");
        }
    }
    return tamga_key_set_refuse(set, what);
}

TamgaErrorCode tamga_key_set_verify(const TamgaSigningKeySet *set, TamgaSigningContext context,
                                    const unsigned char *message, size_t message_len,
                                    const unsigned char *signature, size_t signature_len,
                                    const char *what) {
    return tamga_key_set_verify_keys(set, false, context, message, message_len, signature,
                                     signature_len, what);
}

TamgaErrorCode tamga_key_set_verify_live(const TamgaSigningKeySet *set, TamgaSigningContext context,
                                         const unsigned char *message, size_t message_len,
                                         const unsigned char *signature, size_t signature_len,
                                         const char *what) {
    return tamga_key_set_verify_keys(set, true, context, message, message_len, signature,
                                     signature_len, what);
}

TamgaErrorCode tamga_single_key_verify(const unsigned char *spki, size_t spki_len,
                                       TamgaSigningContext context, const unsigned char *message,
                                       size_t message_len, const unsigned char *signature,
                                       size_t signature_len, const char *what) {
    TamgaErrorCode verdict;

    if (signature == NULL) {
        return tamga_error_set(TAMGA_ERR_INVALID_BASE64, "the signature field is not valid base64");
    }
    if (signature_len != TAMGA_ML_DSA_87_SIG_LEN) {
        return tamga_error_set(TAMGA_ERR_SIGNATURE_INVALID,
                               "the %s signature is not the expected length", what);
    }
    verdict = tamga_ml_dsa_87_verify(spki, spki_len, context, message, message_len, signature,
                                     signature_len);
    if (verdict == TAMGA_ERR_OUT_OF_MEMORY) {
        return tamga_error_set(TAMGA_ERR_OUT_OF_MEMORY,
                               "could not allocate the signature verifier's working memory");
    }
    if (verdict != TAMGA_OK) {
        return tamga_error_set(TAMGA_ERR_SIGNATURE_INVALID, "%s signature did not verify", what);
    }
    return TAMGA_OK;
}

TamgaErrorCode tamga_key_set_refuse(const TamgaSigningKeySet *set, const char *what) {
    char kids[(TAMGA_KEY_SET_DIAGNOSTIC_KIDS * (TAMGA_ML_DSA_KEY_ID_SIZE + 1u)) + 1u];
    size_t used = 0u;
    size_t count = tamga_key_set_count(set);
    size_t shown = (count < TAMGA_KEY_SET_DIAGNOSTIC_KIDS) ? count : TAMGA_KEY_SET_DIAGNOSTIC_KIDS;
    size_t i;

    kids[0] = '\0';
    for (i = 0u; i < shown; i++) {
        /* Every held id is one this set computed from a key (or, for a fetched
         * set, one that matched it), so it is always sixteen hex characters. */
        int written = snprintf(&kids[used], sizeof(kids) - used, "%s%s", (i > 0u) ? "," : "",
                               set->entries[i].key_id);
        if (written < 0 || (size_t)written >= sizeof(kids) - used) {
            break;
        }
        used += (size_t)written;
    }
    if (count > shown) {
        return tamga_error_set(TAMGA_ERR_SIGNATURE_INVALID,
                               "%s signature did not verify under any of the %lu held key(s) "
                               "(kids %s and %lu more)",
                               what, (unsigned long)count, kids, (unsigned long)(count - shown));
    }
    return tamga_error_set(TAMGA_ERR_SIGNATURE_INVALID,
                           "%s signature did not verify under any of the %lu held key(s) "
                           "(kids %s)",
                           what, (unsigned long)count, (count == 0u) ? "none" : kids);
}
