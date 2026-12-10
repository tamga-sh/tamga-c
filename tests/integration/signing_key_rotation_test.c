/*
 * The rotation scenario, end to end -- M22.
 *
 * When an account rotates its ML-DSA-87 signing key, a `.lic` or machine file
 * checked out BEFORE the rotation is still authentic and its licence may still
 * be perfectly valid. Verified against one embedded key it fails with exactly
 * the error a forged file produces, so a paying customer is locked out and
 * support is sent looking for tampering.
 *
 * A key set holding the old key beside the new one keeps both files opening.
 * When no held key verifies a file, the answer is TAMGA_ERR_SIGNATURE_INVALID
 * whatever the file's unsigned `kid` says, and the message names the kids the
 * set holds -- the payload is never decoded to read the kid, because nothing
 * vouches for those bytes.
 *
 * Key A and key B are the hardening fixtures' two keys
 * (tests/fixtures/hardening/constants.txt); the machine files are the
 * server's own (tests/fixtures/server-machine-files/), issued with a one-hour
 * ttl, so every machine assertion supplies its own clock.
 */
#include "tamga_test.h"

#include "machine_verify.h"

#include "checkout/license_file.h"
#include "crypto/ml_dsa.h"
#include "tamga.h"
#include "tamga_error.h"
#include "tamga_mem.h"

#include <stdio.h>
#include <string.h>

#define FILE_CAP 32768
#define KEY_CAP 4096

#define LICENCE_NOW (1764460800 + 3600)
/* The server machine fixtures' signed iat; exp is an hour later. */
#define MACHINE_NOW (1796083200 + 60)

static const char LICENCE_KEY[] = "HARDENING-LICENSE-KEY-0001";
static const char MACHINE_LICENCE_KEY[] = "TAMGA-FIXTURE-LICENSE-KEY-0001";
static const char MACHINE_FINGERPRINT[] = "fixture-fingerprint-a1b2c3";

static char g_key_a[KEY_CAP];
static char g_key_b[KEY_CAP];
static char g_kid_a[TAMGA_KEY_ID_SIZE];
static char g_kid_b[TAMGA_KEY_ID_SIZE];
static char g_server_key[KEY_CAP];
static char g_pem[FILE_CAP];

static size_t load(const char *path) {
    return tt_read_fixture(path, (unsigned char *)g_pem, sizeof(g_pem) - 1u);
}

/* A key set holding up to two base64 SPKI keys (NULL for none). */
static TamgaSigningKeySet *set_of2(const char *a, const char *b) {
    TamgaSigningKeySet *set = NULL;

    if (tamga_signing_key_set_new(&set) != TAMGA_OK ||
        (a != NULL && tamga_signing_key_set_add_public_key(set, a) != TAMGA_OK) ||
        (b != NULL && tamga_signing_key_set_add_public_key(set, b) != TAMGA_OK)) {
        tamga_signing_key_set_free(set);
        return NULL;
    }
    return set;
}

static TamgaErrorCode licence_through(const char *name, const TamgaSigningKeySet *set,
                                      const char *license_key) {
    char path[128];
    size_t len;
    TamgaJson *resource = NULL;
    TamgaErrorCode status;

    (void)snprintf(path, sizeof(path), "hardening/%s", name);
    len = load(path);
    if (len == (size_t)-1 || set == NULL) {
        return TAMGA_ERR_UNKNOWN;
    }
    status = tamga_license_file_verify_at_with_key_set(g_pem, len, set, license_key, LICENCE_NOW,
                                                       &resource, NULL);
    if (status != TAMGA_OK && resource != NULL) {
        status = TAMGA_ERR_UNKNOWN;
    }
    tamga_json_free(resource);
    return status;
}

static TamgaErrorCode machine_through(const char *file, const TamgaSigningKeySet *set,
                                      const char *license_key) {
    char path[128];
    size_t len;
    TamgaMachineFile *handle = NULL;
    TamgaErrorCode status;

    (void)snprintf(path, sizeof(path), "server-machine-files/%s", file);
    len = load(path);
    if (len == (size_t)-1 || set == NULL) {
        return TAMGA_ERR_UNKNOWN;
    }
    status = tt_machine_verify(g_pem, len, (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN, NULL, 0u, set,
                               license_key, MACHINE_FINGERPRINT, MACHINE_NOW, &handle);
    /* An expired file comes back with its handle, as the public call
     * documents; any other failure must leave none. */
    if (status != TAMGA_OK && status != TAMGA_ERR_EXPIRED && handle != NULL) {
        status = TAMGA_ERR_UNKNOWN;
    }
    if (status == TAMGA_ERR_EXPIRED && handle == NULL) {
        status = TAMGA_ERR_UNKNOWN;
    }
    tamga_machine_file_free(handle);
    return status;
}

/* --- the licence file ---------------------------------------------------- */

TT_TEST(a_licence_file_verifies_through_a_set_holding_its_key) {
    TamgaSigningKeySet *set = set_of2(g_key_b, g_key_a);

    /* Two keys, and only one of them signed this file. */
    TT_ASSERT_EQ_INT(licence_through("lic_plain.lic", set, NULL), TAMGA_OK);
    tamga_signing_key_set_free(set);
}

TT_TEST(a_stale_key_set_is_reported_as_stale_and_not_as_a_forgery) {
    TamgaSigningKeySet *stale = set_of2(g_key_b, NULL);
    unsigned char spki_b[TAMGA_ML_DSA_87_SPKI_LEN];
    TamgaJson *resource = NULL;
    size_t len = load("hardening/lic_plain.lic");

    TT_ASSERT(len != (size_t)-1);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_decode_public_key(g_key_b, strlen(g_key_b), spki_b), TAMGA_OK);
    /* Through the one wrong key: indistinguishable from a forgery. */
    TT_ASSERT_EQ_INT(tamga_license_file_verify_at(g_pem, len, spki_b, sizeof(spki_b), NULL,
                                                  LICENCE_NOW, &resource, NULL),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NULL(resource);
    /* Through a set that has not caught up: the same refusal, naming what the
     * set holds (key B) and not the kid the file claims (key A). */
    TT_ASSERT_EQ_INT(licence_through("lic_plain.lic", stale, NULL), TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "licence-file signature"));
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), g_kid_b));
    TT_ASSERT_NULL(strstr(tamga_last_error_message(), g_kid_a));
    tamga_signing_key_set_free(stale);
}

TT_TEST(an_empty_key_set_refuses_and_says_it_holds_nothing) {
    TamgaSigningKeySet *empty = set_of2(NULL, NULL);

    TT_ASSERT_EQ_INT(licence_through("lic_plain.lic", empty, NULL), TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "kids none"));
    tamga_signing_key_set_free(empty);
}

TT_TEST(a_file_whose_kid_is_held_but_whose_signature_is_not_is_refused_the_same_way) {
    TamgaSigningKeySet *set = set_of2(g_key_a, NULL);

    /* Names key A's kid, signed by key B: the unsigned kid changes nothing. */
    TT_ASSERT_EQ_INT(licence_through("lic_kid_held_signature_bad.lic", set, NULL),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "licence-file signature"));
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), g_kid_a));
    tamga_signing_key_set_free(set);
}

TT_TEST(a_file_signed_after_a_rotation_needs_the_new_key) {
    TamgaSigningKeySet *old_only = set_of2(g_key_a, NULL);
    TamgaSigningKeySet *both = set_of2(g_key_a, g_key_b);

    TT_ASSERT_EQ_INT(licence_through("lic_signed_by_other_key.lic", old_only, NULL),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(licence_through("lic_signed_by_other_key.lic", both, NULL), TAMGA_OK);
    /* And the file from before the rotation still opens through the same set. */
    TT_ASSERT_EQ_INT(licence_through("lic_plain.lic", both, NULL), TAMGA_OK);
    tamga_signing_key_set_free(old_only);
    tamga_signing_key_set_free(both);
}

TT_TEST(the_public_entry_point_verifies_against_the_wall_clock) {
    TamgaSigningKeySet *set = set_of2(g_key_a, NULL);
    TamgaLicenseFile *handle = NULL;
    char *json = NULL;
    uintptr_t json_len = 0u;
    size_t len = load("hardening/lic_no_exp.lic");

    TT_ASSERT(len != (size_t)-1);
    TT_ASSERT_NOT_NULL(set);
    /* A checkout made without a ttl carries no exp, so it verifies whatever
     * today is. */
    TT_ASSERT_EQ_INT(
        tamga_license_file_verify_with_key_set(g_pem, (uintptr_t)len, set, NULL, &handle),
        TAMGA_OK);
    TT_ASSERT_NULL(tamga_last_error_message());
    TT_ASSERT_EQ_INT(tamga_license_file_get_json(handle, &json, &json_len), TAMGA_OK);
    TT_ASSERT(json_len > 0u);
    tamga_string_free(json);
    tamga_license_file_free(handle);
    tamga_signing_key_set_free(set);
}

/*
 * The signature covers the ciphertext, so an encrypted file is verified
 * before anything is decrypted: a wrong or missing licence key is reported
 * only when the signature held, and a stale set never gets as far as the
 * cipher.
 */
TT_TEST(an_encrypted_licence_file_is_verified_before_it_is_decrypted) {
    TamgaSigningKeySet *held = set_of2(g_key_a, NULL);
    TamgaSigningKeySet *stale = set_of2(g_key_b, NULL);

    TT_ASSERT_EQ_INT(licence_through("lic_encrypted.lic", stale, "not-the-key"),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(licence_through("lic_encrypted.lic", held, "not-the-key"),
                     TAMGA_ERR_DECRYPTION_FAILED);
    TT_ASSERT_EQ_INT(licence_through("lic_encrypted.lic", held, LICENCE_KEY), TAMGA_OK);
    TT_ASSERT_EQ_INT(licence_through("lic_encrypted.lic", stale, LICENCE_KEY),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(licence_through("lic_encrypted.lic", held, NULL), TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(licence_through("lic_encrypted.lic", stale, NULL),
                     TAMGA_ERR_SIGNATURE_INVALID);
    tamga_signing_key_set_free(held);
    tamga_signing_key_set_free(stale);
}

/* --- machine files ------------------------------------------------------- */

TT_TEST(a_server_machine_file_verifies_through_the_key_it_was_signed_with) {
    TamgaSigningKeySet *set = set_of2(g_key_a, g_server_key);
    char kid[TAMGA_KEY_ID_SIZE];

    TT_ASSERT_EQ_INT(tamga_signing_key_id(g_server_key, kid), TAMGA_OK);
    TT_ASSERT_EQ_STR(kid, "182e3400effd0d0f");
    TT_ASSERT(tamga_signing_key_set_find(set, kid, NULL));
    TT_ASSERT_EQ_INT(machine_through("ml_dsa_87_plain_valid.machine", set, NULL), TAMGA_OK);
    tamga_signing_key_set_free(set);
}

TT_TEST(an_encrypted_machine_file_is_verified_before_it_is_decrypted) {
    TamgaSigningKeySet *held = set_of2(g_server_key, NULL);
    TamgaSigningKeySet *stale = set_of2(g_key_a, NULL);
    const char *file = "ml_dsa_87_encrypted_valid.machine";

    TT_ASSERT_EQ_INT(machine_through(file, stale, "not-the-key"), TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(machine_through(file, held, "not-the-key"), TAMGA_ERR_DECRYPTION_FAILED);
    TT_ASSERT_EQ_INT(machine_through(file, held, MACHINE_LICENCE_KEY), TAMGA_OK);
    TT_ASSERT_EQ_INT(machine_through(file, stale, MACHINE_LICENCE_KEY),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "machine-file signature"));
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), g_kid_a));
    tamga_signing_key_set_free(held);
    tamga_signing_key_set_free(stale);
}

TT_TEST(a_machine_file_signed_under_a_retired_scheme_is_refused_by_name) {
    TamgaSigningKeySet *set = set_of2(g_server_key, NULL);
    TamgaMachineFile *handle = NULL;
    size_t len = load("server-machine-files/ml_dsa_87_plain_valid.machine");

    TT_ASSERT(len != (size_t)-1);
    TT_ASSERT_EQ_INT(tt_machine_verify(g_pem, len, (uint32_t)TAMGA_SCHEME_ED25519_SIGN, NULL, 0u,
                                       set, NULL, MACHINE_FINGERPRINT, MACHINE_NOW, &handle),
                     TAMGA_ERR_UNSUPPORTED_SCHEME);
    TT_ASSERT_NULL(handle);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "scheme"));
    tamga_signing_key_set_free(set);
}

/* A machine file's signed exp is enforced through a key set as through a key. */
TT_TEST(a_machine_files_signed_exp_is_still_enforced_through_a_key_set) {
    TamgaSigningKeySet *set = set_of2(g_server_key, NULL);

    TT_ASSERT_EQ_INT(machine_through("ml_dsa_87_plain_expired.machine", set, NULL),
                     TAMGA_ERR_EXPIRED);
    tamga_signing_key_set_free(set);
}

static bool load_keys(void) {
    char manifest[65536];
    size_t len = tt_read_fixture("server-machine-files/manifest.json", (unsigned char *)manifest,
                                 sizeof(manifest) - 1u);
    const char *error = NULL;
    TamgaJson *json;
    const char *server;
    bool ok;

    if (len == (size_t)-1 ||
        !tt_fixture_string("hardening/constants.txt", "public_key_b64", g_key_a, sizeof(g_key_a)) ||
        !tt_fixture_string("hardening/constants.txt", "other_public_key_b64", g_key_b,
                           sizeof(g_key_b)) ||
        !tt_fixture_string("hardening/constants.txt", "kid", g_kid_a, sizeof(g_kid_a)) ||
        !tt_fixture_string("hardening/constants.txt", "other_kid", g_kid_b, sizeof(g_kid_b))) {
        return false;
    }
    json = tamga_json_parse(manifest, len, &error);
    server = tamga_json_as_string(
        tamga_json_object_get(tamga_json_object_get(json, "ml_dsa_87_plain_valid"),
                              "public_key_b64"),
        NULL);
    ok = server != NULL && strlen(server) < sizeof(g_server_key);
    if (ok) {
        memcpy(g_server_key, server, strlen(server) + 1u);
    }
    tamga_json_free(json);
    return ok;
}

int main(void) {
    if (!load_keys()) {
        (void)fprintf(stderr, "could not read the fixture keys\n");
        return 1;
    }
    TT_RUN(a_licence_file_verifies_through_a_set_holding_its_key);
    TT_RUN(a_stale_key_set_is_reported_as_stale_and_not_as_a_forgery);
    TT_RUN(an_empty_key_set_refuses_and_says_it_holds_nothing);
    TT_RUN(a_file_whose_kid_is_held_but_whose_signature_is_not_is_refused_the_same_way);
    TT_RUN(a_file_signed_after_a_rotation_needs_the_new_key);
    TT_RUN(the_public_entry_point_verifies_against_the_wall_clock);
    TT_RUN(an_encrypted_licence_file_is_verified_before_it_is_decrypted);
    TT_RUN(a_server_machine_file_verifies_through_the_key_it_was_signed_with);
    TT_RUN(an_encrypted_machine_file_is_verified_before_it_is_decrypted);
    TT_RUN(a_machine_file_signed_under_a_retired_scheme_is_refused_by_name);
    TT_RUN(a_machine_files_signed_exp_is_still_enforced_through_a_key_set);
    return TT_SUMMARY();
}
