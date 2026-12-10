/*
 * The public `kid` call and the key set that indexes by it.
 *
 * The keys are the hardening fixtures' two (tests/fixtures/hardening/
 * constants.txt, each with the kid Python computed for it) and the server's
 * machine-file key (tests/fixtures/server-machine-files/manifest.json, with
 * the kid the server's own encoder stamped). Neither set was computed by this
 * library, which is what makes them evidence.
 */
#include "tamga_test.h"

#include "checkout/key_set.h"
#include "checkout/license_file.h"
#include "tamga.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/json.h"

#include <stdio.h>
#include <string.h>

static char g_key_a[4096];
static char g_key_b[4096];
static char g_kid_a[TAMGA_KEY_ID_SIZE];
static char g_kid_b[TAMGA_KEY_ID_SIZE];
static char g_document[16384];

/* A `signing-keys` collection in the server's own shape. */
static size_t key_set_document(const char *id_a, const char *status_a, const char *algorithm_a,
                               const char *key_a, const char *id_b, const char *key_b) {
    int written = snprintf(
        g_document, sizeof(g_document),
        "{\"data\":["
        "{\"type\":\"signing-keys\",\"id\":\"%s\",\"attributes\":{\"algorithm\":\"%s\","
        "\"publicKey\":\"%s\",\"status\":\"%s\",\"created\":\"2026-01-01T00:00:00Z\","
        "\"retired\":\"2026-06-01T00:00:00Z\"}},"
        "{\"type\":\"signing-keys\",\"id\":\"%s\",\"attributes\":{\"algorithm\":\"ml_dsa_87\","
        "\"publicKey\":\"%s\",\"status\":\"active\",\"created\":\"2026-06-01T00:00:00Z\"}}"
        "]}",
        id_a, algorithm_a, key_a, status_a, id_b, key_b);

    return (written > 0 && (size_t)written < sizeof(g_document)) ? (size_t)written : 0u;
}

TT_TEST(the_key_id_of_every_fixture_key_is_reproduced) {
    char computed[TAMGA_KEY_ID_SIZE];

    TT_ASSERT_EQ_INT(tamga_signing_key_id(g_key_a, computed), TAMGA_OK);
    TT_ASSERT_EQ_STR(computed, g_kid_a);
    TT_ASSERT_EQ_INT(tamga_signing_key_id(g_key_b, computed), TAMGA_OK);
    TT_ASSERT_EQ_STR(computed, g_kid_b);
    TT_ASSERT_NULL(tamga_last_error_message());
}

TT_TEST(the_servers_own_machine_file_manifest_agrees_with_the_hash_rule) {
    static char manifest_text[65536];
    size_t len = tt_read_fixture("server-machine-files/manifest.json",
                                 (unsigned char *)manifest_text, sizeof(manifest_text) - 1u);
    TamgaJson *manifest;
    size_t i;

    TT_ASSERT(len != (size_t)-1);
    manifest = tamga_json_parse(manifest_text, len, NULL);
    TT_ASSERT_NOT_NULL(manifest);
    TT_ASSERT(tamga_json_object_len(manifest) >= 3u);
    for (i = 0u; i < tamga_json_object_len(manifest); i++) {
        const TamgaJson *entry = tamga_json_object_value_at(manifest, i);
        const char *public_key =
            tamga_json_as_string(tamga_json_object_get(entry, "public_key_b64"), NULL);
        const char *expected = tamga_json_as_string(tamga_json_object_get(entry, "kid"), NULL);
        char computed[TAMGA_KEY_ID_SIZE];

        if (public_key == NULL || expected == NULL ||
            tamga_signing_key_id(public_key, computed) != TAMGA_OK ||
            strcmp(computed, expected) != 0) {
            TT_FAIL_("manifest entry %s does not agree", tamga_json_object_key_at(manifest, i));
            break;
        }
    }
    tamga_json_free(manifest);
}

TT_TEST(a_key_that_is_not_an_ml_dsa_87_spki_has_no_id) {
    char computed[TAMGA_KEY_ID_SIZE] = "untouched";

    TT_ASSERT_EQ_INT(tamga_signing_key_id("not base64 at all", computed), TAMGA_ERR_INVALID_BASE64);
    /* An Ed25519 key, and the empty key whose id used to mean "unpublished". */
    TT_ASSERT_EQ_INT(tamga_signing_key_id("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", computed),
                     TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_EQ_INT(tamga_signing_key_id("", computed), TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_EQ_STR(computed, "untouched");
    TT_ASSERT_NOT_NULL(tamga_last_error_message());
}

/* --- the key set --------------------------------------------------------- */

TT_TEST(a_pinned_key_indexes_itself_by_its_computed_id) {
    TamgaSigningKeySet *set = NULL;
    unsigned char buffer[33];

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(tamga_signing_key_set_count(set), 0u);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, g_key_a), TAMGA_OK);
    TT_ASSERT_EQ_SIZE(tamga_signing_key_set_count(set), 1u);
    TT_ASSERT(tamga_signing_key_set_find(set, g_kid_a, NULL));
    TT_ASSERT_FALSE(tamga_signing_key_set_find(set, g_kid_b, NULL));
    TT_ASSERT_NOT_NULL(tamga_key_set_lookup(set, g_kid_a));
    TT_ASSERT_NULL(tamga_key_set_lookup(set, g_kid_b));

    /*
     * The key-copying form wrote 32 bytes, the size of the keys it was
     * designed for. An ML-DSA-87 key does not fit the caller's buffer, so it
     * answers false and zeroes those 32 bytes -- and only those -- rather
     * than overrunning it or leaving stale bytes that pass for a key.
     */
    memset(buffer, 0x5a, sizeof(buffer));
    TT_ASSERT_FALSE(tamga_signing_key_set_find(set, g_kid_a, buffer));
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "does not fit the 32-byte"));
    TT_ASSERT_EQ_INT(buffer[0], 0);
    TT_ASSERT_EQ_INT(buffer[31], 0);
    TT_ASSERT_EQ_INT(buffer[32], 0x5a);
    memset(buffer, 0x5a, sizeof(buffer));
    TT_ASSERT_FALSE(tamga_signing_key_set_find(set, g_kid_b, buffer));
    TT_ASSERT_EQ_INT(buffer[31], 0);
    tamga_signing_key_set_free(set);
}

TT_TEST(a_mistyped_pinned_key_fails_loudly_rather_than_silently) {
    TamgaSigningKeySet *set = NULL;
    char truncated[4096];

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    /*
     * The alternative -- skipping it -- produces a set that reports every
     * genuine file in the field as signed by an unknown key, at runtime, on a
     * customer's machine. A key compiled into a binary has to fail at startup.
     */
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, "not base64 at all"),
                     TAMGA_ERR_INVALID_BASE64);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, "QUJD"), TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, ""), TAMGA_ERR_LENGTH_INVALID);
    /* A key with its last base64 quantum cut off. */
    (void)snprintf(truncated, sizeof(truncated), "%.*s", (int)(strlen(g_key_a) - 4u), g_key_a);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, truncated),
                     TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_EQ_SIZE(tamga_signing_key_set_count(set), 0u);
    tamga_signing_key_set_free(set);
}

TT_TEST(a_fetched_key_set_indexes_by_the_served_id_and_keeps_retired_keys) {
    TamgaSigningKeySet *set = NULL;
    uintptr_t added = 0u;
    uintptr_t skipped = 0u;
    uintptr_t mismatched = 0u;
    size_t len = key_set_document(g_kid_a, "retired", "ml_dsa_87", g_key_a, g_kid_b, g_key_b);

    TT_ASSERT(len > 0u);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_signing_key_set_add_json(set, g_document, len, &added, &skipped, &mismatched),
        TAMGA_OK);
    TT_ASSERT_EQ_SIZE(added, 2u);
    TT_ASSERT_EQ_SIZE(skipped, 0u);
    TT_ASSERT_EQ_SIZE(mismatched, 0u);
    /*
     * Key A carries status "retired". Filtering it out would leave every file
     * checked out before the rotation unverifiable -- which is the defect a
     * key set exists to fix.
     */
    TT_ASSERT(tamga_signing_key_set_find(set, g_kid_a, NULL));
    TT_ASSERT(tamga_signing_key_set_find(set, g_kid_b, NULL));
    tamga_signing_key_set_free(set);
}

/* The id and the key arrive together; when they disagree neither is trusted,
 * so the row is left out rather than indexed under either. */
TT_TEST(a_served_id_that_disagrees_with_the_key_leaves_the_row_out) {
    TamgaSigningKeySet *set = NULL;
    uintptr_t added = 99u;
    uintptr_t skipped = 99u;
    uintptr_t mismatched = 0u;
    size_t len =
        key_set_document("aaaaaaaaaaaaaaaa", "active", "ml_dsa_87", g_key_a, g_kid_b, g_key_b);

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_signing_key_set_add_json(set, g_document, len, &added, &skipped, &mismatched),
        TAMGA_OK);
    TT_ASSERT_EQ_SIZE(added, 1u);
    TT_ASSERT_EQ_SIZE(skipped, 0u);
    TT_ASSERT_EQ_SIZE(mismatched, 1u);
    TT_ASSERT_FALSE(tamga_signing_key_set_find(set, "aaaaaaaaaaaaaaaa", NULL));
    TT_ASSERT_FALSE(tamga_signing_key_set_find(set, g_kid_a, NULL));
    TT_ASSERT(tamga_signing_key_set_find(set, g_kid_b, NULL));
    tamga_signing_key_set_free(set);
}

/* A retired row still verifies files and proofs, so it is held -- but it is
 * never a key a live validation response may be checked under. */
TT_TEST(a_retired_row_is_held_but_never_live) {
    TamgaSigningKeySet *set = NULL;
    TamgaSigningKeySet *copy = NULL;
    size_t len = key_set_document(g_kid_a, "retired", "ml_dsa_87", g_key_a, g_kid_b, g_key_b);

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(set, g_document, len, NULL, NULL, NULL),
                     TAMGA_OK);
    TT_ASSERT_NOT_NULL(tamga_key_set_lookup(set, g_kid_a));
    TT_ASSERT_NULL(tamga_key_set_lookup_live(set, g_kid_a));
    TT_ASSERT_NOT_NULL(tamga_key_set_lookup_live(set, g_kid_b));
    /* The flag survives the copy the client keeps. */
    TT_ASSERT_EQ_INT(tamga_key_set_clone(set, &copy), TAMGA_OK);
    TT_ASSERT_NULL(tamga_key_set_lookup_live(copy, g_kid_a));
    TT_ASSERT_NOT_NULL(tamga_key_set_lookup_live(copy, g_kid_b));
    tamga_signing_key_set_free(copy);
    tamga_signing_key_set_free(set);

    /* A pinned key carries no status and is never retired. */
    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, g_key_a), TAMGA_OK);
    TT_ASSERT_NOT_NULL(tamga_key_set_lookup_live(set, g_kid_a));
    tamga_signing_key_set_free(set);
}

/* A one-row `signing-keys` collection for key A, with `tail` spliced into its
 * attributes after `publicKey`. */
static size_t one_row_document(const char *id, const char *algorithm, const char *tail) {
    int written = snprintf(g_document, sizeof(g_document),
                           "{\"data\":[{\"type\":\"signing-keys\",\"id\":\"%s\",\"attributes\":{"
                           "\"algorithm\":\"%s\",\"publicKey\":\"%s\"%s}}]}",
                           id, algorithm, g_key_a, tail);

    return (written > 0 && (size_t)written < sizeof(g_document)) ? (size_t)written : 0u;
}

/* The plain hardening licence file, signed by key A, verified under `set`. */
static TamgaErrorCode licence_file_status(const TamgaSigningKeySet *set) {
    static char pem[32768];
    TamgaJson *resource = NULL;
    TamgaErrorCode status;
    size_t len = tt_read_fixture("hardening/lic_plain.lic", (unsigned char *)pem, sizeof(pem) - 1u);

    if (len == (size_t)-1) {
        return TAMGA_ERR_UNKNOWN;
    }
    status = tamga_license_file_verify_at_with_key_set(pem, len, set, NULL, 1764460800 + 3600,
                                                       &resource, NULL);
    tamga_json_free(resource);
    return status;
}

/*
 * Live is an allowlist: exactly "active" and no `retired` member. Every other
 * row is held -- it still verifies files and proofs -- but never checks a live
 * validation response.
 */
TT_TEST(only_an_active_row_without_a_retired_member_is_live) {
    static const char *const NOT_LIVE[] = {
        ",\"status\":\"revoked\"",
        ",\"status\":\"Retired\"",
        ",\"status\":\"retired\"",
        ",\"status\":\"ACTIVE\"",
        ",\"status\":\"active \"",
        ",\"status\":\"\"",
        ",\"status\":true",
        "",
        ",\"status\":\"active\",\"retired\":true",
        ",\"status\":\"active\",\"retired\":null",
        ",\"status\":\"active\",\"retired\":\"2026-06-01T00:00:00Z\"",
        /* An embedded NUL does not make "active\0x" read as "active". */
        ",\"status\":\"active\\u0000x\"",
    };
    size_t i;

    for (i = 0u; i < sizeof(NOT_LIVE) / sizeof(NOT_LIVE[0]); i++) {
        TamgaSigningKeySet *set = NULL;
        uintptr_t added = 0u;
        size_t len = one_row_document(g_kid_a, "ml_dsa_87", NOT_LIVE[i]);

        TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
        TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(set, g_document, len, &added, NULL, NULL),
                         TAMGA_OK);
        if (added != 1u || tamga_key_set_lookup(set, g_kid_a) == NULL) {
            TT_FAIL_("row with attributes '%s' was not held", NOT_LIVE[i]);
        }
        if (tamga_key_set_lookup_live(set, g_kid_a) != NULL) {
            TT_FAIL_("row with attributes '%s' is live", NOT_LIVE[i]);
        }
        if (licence_file_status(set) != TAMGA_OK) {
            TT_FAIL_("row with attributes '%s' no longer verifies a licence file", NOT_LIVE[i]);
        }
        tamga_signing_key_set_free(set);
    }

    {
        TamgaSigningKeySet *set = NULL;
        size_t len = one_row_document(g_kid_a, "ml_dsa_87", ",\"status\":\"active\"");

        TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
        TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(set, g_document, len, NULL, NULL, NULL),
                         TAMGA_OK);
        TT_ASSERT_NOT_NULL(tamga_key_set_lookup_live(set, g_kid_a));
        TT_ASSERT_EQ_INT(licence_file_status(set), TAMGA_OK);
        tamga_signing_key_set_free(set);
    }
}

/* The algorithm and the served id are compared by their stored length, so an
 * embedded NUL cannot cut either down to the string it starts with. */
TT_TEST(an_embedded_nul_never_truncates_the_algorithm_or_the_served_id) {
    char id_with_nul[TAMGA_KEY_ID_SIZE + 16];
    TamgaSigningKeySet *set = NULL;
    uintptr_t added = 0u;
    uintptr_t skipped = 0u;
    uintptr_t mismatched = 0u;
    size_t len;

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    len = one_row_document(g_kid_a, "ml_dsa_87\\u0000x", ",\"status\":\"active\"");
    TT_ASSERT_EQ_INT(
        tamga_signing_key_set_add_json(set, g_document, len, &added, &skipped, &mismatched),
        TAMGA_OK);
    TT_ASSERT_EQ_SIZE(added, 0u);
    TT_ASSERT_EQ_SIZE(skipped, 1u);
    TT_ASSERT_EQ_SIZE(mismatched, 0u);

    (void)snprintf(id_with_nul, sizeof(id_with_nul), "%s\\u0000x", g_kid_a);
    len = one_row_document(id_with_nul, "ml_dsa_87", ",\"status\":\"active\"");
    TT_ASSERT_EQ_INT(
        tamga_signing_key_set_add_json(set, g_document, len, &added, &skipped, &mismatched),
        TAMGA_OK);
    TT_ASSERT_EQ_SIZE(added, 0u);
    TT_ASSERT_EQ_SIZE(skipped, 0u);
    TT_ASSERT_EQ_SIZE(mismatched, 1u);
    TT_ASSERT_EQ_SIZE(tamga_key_set_count(set), 0u);
    tamga_signing_key_set_free(set);
}

TT_TEST(only_the_ml_dsa_87_algorithm_is_admitted) {
    static const char *const OTHERS[] = {"ed25519",   "ecdsa_p384", "ecdsa_p256", "rsa",
                                         "ML_DSA_87", "ml-dsa-87",  "ml_dsa_65",  ""};
    size_t i;

    for (i = 0u; i < sizeof(OTHERS) / sizeof(OTHERS[0]); i++) {
        TamgaSigningKeySet *set = NULL;
        uintptr_t added = 0u;
        uintptr_t skipped = 0u;
        size_t len = key_set_document(g_kid_a, "active", OTHERS[i], g_key_a, g_kid_b, g_key_b);

        TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
        /* One unusable row must not strand the usable one, so it is counted
         * rather than fatal. */
        TT_ASSERT_EQ_INT(
            tamga_signing_key_set_add_json(set, g_document, len, &added, &skipped, NULL), TAMGA_OK);
        if (added != 1u || skipped != 1u || tamga_signing_key_set_find(set, g_kid_a, NULL)) {
            TT_FAIL_("algorithm \"%s\" was admitted", OTHERS[i]);
        }
        tamga_signing_key_set_free(set);
    }
}

TT_TEST(an_undecodable_row_is_skipped_without_stranding_the_usable_ones) {
    TamgaSigningKeySet *set = NULL;
    uintptr_t added = 0u;
    uintptr_t skipped = 0u;
    size_t len = key_set_document(g_kid_a, "active", "ml_dsa_87", "QUJD", g_kid_b, g_key_b);

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(set, g_document, len, &added, &skipped, NULL),
                     TAMGA_OK);
    TT_ASSERT_EQ_SIZE(added, 1u);
    TT_ASSERT_EQ_SIZE(skipped, 1u);
    TT_ASSERT(tamga_signing_key_set_find(set, g_kid_b, NULL));
    tamga_signing_key_set_free(set);
}

TT_TEST(a_malformed_document_leaves_the_set_exactly_as_it_was) {
    TamgaSigningKeySet *set = NULL;
    uintptr_t added = 99u;
    uintptr_t skipped = 99u;
    uintptr_t mismatched = 99u;

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, g_key_a), TAMGA_OK);
    TT_ASSERT_EQ_INT(
        tamga_signing_key_set_add_json(set, "{not json", 9u, &added, &skipped, &mismatched),
        TAMGA_ERR_INVALID_JSON);
    /* An error document is well-formed JSON and still has no key set in it. */
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(set, "{\"errors\":[]}", 13u, NULL, NULL, NULL),
                     TAMGA_ERR_INVALID_JSON);
    /* Neither counter was written, and the set is untouched: a half-merged
     * set verifies some files and reports the rest as forged. */
    TT_ASSERT_EQ_SIZE(added, 99u);
    TT_ASSERT_EQ_SIZE(skipped, 99u);
    TT_ASSERT_EQ_SIZE(mismatched, 99u);
    TT_ASSERT_EQ_SIZE(tamga_signing_key_set_count(set), 1u);
    tamga_signing_key_set_free(set);
}

TT_TEST(an_empty_collection_is_a_healthy_account_and_not_an_error) {
    TamgaSigningKeySet *set = NULL;
    uintptr_t added = 99u;

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(set, "{\"data\":[]}", 11u, &added, NULL, NULL),
                     TAMGA_OK);
    TT_ASSERT_EQ_SIZE(added, 0u);
    TT_ASSERT_EQ_SIZE(tamga_signing_key_set_count(set), 0u);
    tamga_signing_key_set_free(set);
}

TT_TEST(every_null_argument_is_refused_rather_than_dereferenced) {
    TamgaSigningKeySet *set = NULL;
    char key_id[TAMGA_KEY_ID_SIZE];

    TT_ASSERT_EQ_INT(tamga_signing_key_id(NULL, key_id), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_signing_key_id(g_key_a, NULL), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(NULL), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(NULL, g_key_a), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(NULL, "{}", 2u, NULL, NULL, NULL),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_FALSE(tamga_signing_key_set_find(NULL, g_kid_a, NULL));
    TT_ASSERT_EQ_SIZE(tamga_signing_key_set_count(NULL), 0u);
    tamga_signing_key_set_free(NULL);

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, NULL), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(set, NULL, 2u, NULL, NULL, NULL),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_json(set, "{}", 0u, NULL, NULL, NULL),
                     TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_FALSE(tamga_signing_key_set_find(set, NULL, NULL));
    tamga_signing_key_set_free(set);
}

/* The refusal names what the set holds, and never anything the input says. */
TT_TEST(a_refusal_is_always_signature_invalid_and_names_the_held_kids) {
    TamgaSigningKeySet *set = NULL;
    const char *message;

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_key_set_refuse(set, "licence-file"), TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "kids none"));
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, g_key_a), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, g_key_b), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_key_set_refuse(set, "machine-file"), TAMGA_ERR_SIGNATURE_INVALID);
    message = tamga_last_error_message();
    TT_ASSERT_NOT_NULL(strstr(message, "machine-file signature"));
    TT_ASSERT_NOT_NULL(strstr(message, g_kid_a));
    TT_ASSERT_NOT_NULL(strstr(message, g_kid_b));
    TT_ASSERT_NOT_NULL(strstr(message, "2 held key(s)"));
    tamga_signing_key_set_free(set);
}

/* Past eight keys the list is cut and the rest are counted. */
TT_TEST(a_refusal_from_a_large_set_stays_inside_the_message_slot) {
    TamgaSigningKeySet *set = NULL;
    size_t i;

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&set), TAMGA_OK);
    for (i = 0u; i < 10u; i++) {
        TT_ASSERT_EQ_INT(tamga_signing_key_set_add_public_key(set, (i % 2u) ? g_key_a : g_key_b),
                         TAMGA_OK);
    }
    TT_ASSERT_EQ_INT(tamga_key_set_refuse(set, "licence-file"), TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "and 2 more"));
    tamga_signing_key_set_free(set);
}

int main(void) {
    if (!tt_fixture_string("hardening/constants.txt", "public_key_b64", g_key_a, sizeof(g_key_a)) ||
        !tt_fixture_string("hardening/constants.txt", "other_public_key_b64", g_key_b,
                           sizeof(g_key_b)) ||
        !tt_fixture_string("hardening/constants.txt", "kid", g_kid_a, sizeof(g_kid_a)) ||
        !tt_fixture_string("hardening/constants.txt", "other_kid", g_kid_b, sizeof(g_kid_b))) {
        (void)fprintf(stderr, "could not read the hardening keys\n");
        return 1;
    }
    TT_RUN(the_key_id_of_every_fixture_key_is_reproduced);
    TT_RUN(the_servers_own_machine_file_manifest_agrees_with_the_hash_rule);
    TT_RUN(a_key_that_is_not_an_ml_dsa_87_spki_has_no_id);
    TT_RUN(a_pinned_key_indexes_itself_by_its_computed_id);
    TT_RUN(a_mistyped_pinned_key_fails_loudly_rather_than_silently);
    TT_RUN(a_fetched_key_set_indexes_by_the_served_id_and_keeps_retired_keys);
    TT_RUN(a_served_id_that_disagrees_with_the_key_leaves_the_row_out);
    TT_RUN(a_retired_row_is_held_but_never_live);
    TT_RUN(only_an_active_row_without_a_retired_member_is_live);
    TT_RUN(an_embedded_nul_never_truncates_the_algorithm_or_the_served_id);
    TT_RUN(only_the_ml_dsa_87_algorithm_is_admitted);
    TT_RUN(an_undecodable_row_is_skipped_without_stranding_the_usable_ones);
    TT_RUN(a_malformed_document_leaves_the_set_exactly_as_it_was);
    TT_RUN(an_empty_collection_is_a_healthy_account_and_not_an_error);
    TT_RUN(every_null_argument_is_refused_rather_than_dereferenced);
    TT_RUN(a_refusal_is_always_signature_invalid_and_names_the_held_kids);
    TT_RUN(a_refusal_from_a_large_set_stays_inside_the_message_slot);
    return TT_SUMMARY();
}
