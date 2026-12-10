/*
 * Licence-file verification, end to end, through the internal entry points.
 *
 * Driven by tests/fixtures/hardening/ (tools/fixture-generator/
 * hardening_fixtures.py, signed with Python `cryptography`'s ML-DSA-87, an
 * implementation independent of the vendored verifier). The server-produced
 * licence files are in tests/fixtures/vectors/ and run in
 * ml_dsa_vectors_test.c.
 */
#include "cert_edit.h"
#include "tamga_test.h"

#include "checkout/license_file.h"
#include "crypto/ml_dsa.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/json.h"

#include <stdio.h>
#include <string.h>

#define FILE_CAP 32768

static const char LICENCE_KEY[] = "HARDENING-LICENSE-KEY-0001";
static const int64_t ISSUED_AT = 1764460800;
static const int64_t EXPIRES_AT = 1767052800;
#define NOW (ISSUED_AT + 3600)

static char g_pem[FILE_CAP];
static unsigned char g_spki[TAMGA_ML_DSA_87_SPKI_LEN];
static unsigned char g_other_spki[TAMGA_ML_DSA_87_SPKI_LEN];

static size_t load(const char *name) {
    char path[128];

    (void)snprintf(path, sizeof(path), "hardening/%s", name);
    return tt_read_fixture(path, (unsigned char *)g_pem, sizeof(g_pem) - 1u);
}

static bool load_key(const char *constant, unsigned char out[TAMGA_ML_DSA_87_SPKI_LEN]) {
    char b64[4096];

    return tt_fixture_string("hardening/constants.txt", constant, b64, sizeof(b64)) &&
           tamga_ml_dsa_decode_public_key(b64, strlen(b64), out) == TAMGA_OK;
}

static TamgaErrorCode verify(const char *name, const unsigned char *spki, const char *key,
                             int64_t now, TamgaJson **out) {
    size_t len = load(name);

    if (len == (size_t)-1) {
        return TAMGA_ERR_UNKNOWN;
    }
    return tamga_license_file_verify_at(g_pem, len, spki, TAMGA_ML_DSA_87_SPKI_LEN, key, now, out,
                                        NULL);
}

/* The status alone; any resource handed back is freed. */
static TamgaErrorCode status_of(const char *name, const unsigned char *spki) {
    TamgaJson *resource = NULL;
    TamgaErrorCode status = verify(name, spki, NULL, NOW, &resource);

    if (status != TAMGA_OK && status != TAMGA_ERR_EXPIRED && resource != NULL) {
        status = TAMGA_ERR_UNKNOWN; /* a refusal must never hand anything back */
    }
    tamga_json_free(resource);
    return status;
}

TT_TEST(verifies_a_plain_licence_file) {
    TamgaJson *resource = NULL;
    TamgaFileClaims claims;
    size_t len = load("lic_plain.lic");
    const TamgaJson *attributes;
    int64_t machines = 0;

    TT_ASSERT(len != (size_t)-1);
    TT_ASSERT_EQ_INT(tamga_license_file_verify_at(g_pem, len, g_spki, TAMGA_ML_DSA_87_SPKI_LEN,
                                                  NULL, NOW, &resource, &claims),
                     TAMGA_OK);
    TT_ASSERT_NULL(tamga_last_error_message());
    /* The decoded resource is the licence, not the envelope. */
    TT_ASSERT_EQ_STR(tamga_json_as_string(tamga_json_object_get(resource, "type"), NULL),
                     "licenses");
    attributes = tamga_json_object_get(resource, "attributes");
    TT_ASSERT_EQ_STR(tamga_json_as_string(tamga_json_object_get(attributes, "name"), NULL),
                     "Hardening licence");
    TT_ASSERT(tamga_json_as_int(tamga_json_object_get(attributes, "max_machines"), &machines));
    TT_ASSERT_EQ_INT(machines, 3);
    TT_ASSERT_EQ_INT(claims.issued_at, ISSUED_AT);
    TT_ASSERT(claims.has_expiry);
    tamga_json_free(resource);
}

/*
 * The signed payload and the unsigned certificate are parsed strictly. Each
 * payload here carries a genuine signature, so the refusal comes from the
 * parser: a repeated key (two values, of which a lenient parser keeps one) or
 * a number past the double range is INVALID_JSON, and nothing is handed back.
 */
TT_TEST(a_repeated_key_or_an_out_of_range_number_is_refused_after_the_signature) {
    TT_ASSERT_EQ_INT(status_of("lic_duplicate_product.lic", g_spki), TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "licence payload is malformed"));
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "duplicate key"));
    TT_ASSERT_EQ_INT(status_of("lic_huge_iat.lic", g_spki), TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "number is out of range"));
    TT_ASSERT_EQ_INT(status_of("lic_cert_duplicate_alg.lic", g_spki), TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "certificate JSON is malformed"));
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "duplicate key"));
    TT_ASSERT_EQ_INT(status_of("lic_cert_huge_number.lic", g_spki), TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "number is out of range"));
}

/* The signature is checked before anything is decrypted, so a file no held
 * key verifies is refused at the signature whether or not a licence key was
 * supplied: a missing key is not reported, because the cipher is never
 * reached. */
TT_TEST(an_unverified_encrypted_file_is_never_decrypted) {
    TamgaJson *resource = NULL;

    TT_ASSERT_EQ_INT(verify("lic_encrypted.lic", g_other_spki, NULL, NOW, &resource),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NULL(resource);
    TT_ASSERT_EQ_INT(verify("lic_encrypted.lic", g_other_spki, "WRONG-KEY", NOW, &resource),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_NULL(resource);
}

TT_TEST(verifies_an_encrypted_licence_file_and_needs_its_key) {
    TamgaJson *resource = NULL;

    TT_ASSERT_EQ_INT(verify("lic_encrypted.lic", g_spki, LICENCE_KEY, NOW, &resource), TAMGA_OK);
    TT_ASSERT_EQ_STR(tamga_json_as_string(tamga_json_object_get(resource, "type"), NULL),
                     "licenses");
    tamga_json_free(resource);
    resource = NULL;

    TT_ASSERT_EQ_INT(verify("lic_encrypted.lic", g_spki, NULL, NOW, &resource),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_NULL(resource);
    /* The wrong key fails the tag check rather than producing garbage. */
    TT_ASSERT_EQ_INT(verify("lic_encrypted.lic", g_spki, "WRONG-KEY", NOW, &resource),
                     TAMGA_ERR_DECRYPTION_FAILED);
    TT_ASSERT_NULL(resource);
}

/*
 * An authentic file whose signed exp has passed is EXPIRED, not a signature
 * failure, and the allowance is 60 seconds of skew and no more.
 */
TT_TEST(an_expired_file_is_told_apart_with_sixty_seconds_of_skew) {
    TamgaJson *resource = NULL;

    TT_ASSERT_EQ_INT(verify("lic_plain.lic", g_spki, NULL, EXPIRES_AT + 60, &resource), TAMGA_OK);
    tamga_json_free(resource);
    resource = NULL;
    TT_ASSERT_EQ_INT(verify("lic_plain.lic", g_spki, NULL, EXPIRES_AT + 61, &resource),
                     TAMGA_ERR_EXPIRED);
    TT_ASSERT_NULL(resource);
    TT_ASSERT_NOT_NULL(tamga_last_error_message());
}

/*
 * `alg` sits outside the signature, so it is pinned to the two ML-DSA-87
 * strings byte for byte: a retired algorithm, a suffix and a change of case
 * are all refused before the signature is looked at.
 */
TT_TEST(only_the_two_pinned_algorithm_strings_are_accepted) {
    TT_ASSERT_REFUSED_AT(status_of("lic_alg_ed25519_v2.lic", g_spki), TAMGA_ERR_UNSUPPORTED_SCHEME,
                         "unsupported licence-file algorithm");
    TT_ASSERT_REFUSED_AT(status_of("lic_alg_ecdsa_p384.lic", g_spki), TAMGA_ERR_UNSUPPORTED_SCHEME,
                         "unsupported licence-file algorithm");
    TT_ASSERT_REFUSED_AT(status_of("lic_alg_ml_dsa_v2_suffix.lic", g_spki),
                         TAMGA_ERR_UNSUPPORTED_SCHEME, "unsupported licence-file algorithm");
    TT_ASSERT_REFUSED_AT(status_of("lic_alg_upper_case.lic", g_spki), TAMGA_ERR_UNSUPPORTED_SCHEME,
                         "unsupported licence-file algorithm");
}

/*
 * A JSON string may carry an interior NUL. The alg comparison is
 * length-aware, so "base64+ml-dsa-87" followed by a NUL and junk is not the
 * algorithm it merely prefixes. The certificate is built here because the
 * generator emits only well-formed strings; the honest twin proves the
 * refusal is the alg check and not the empty signature behind it.
 */
TT_TEST(rejects_an_algorithm_with_an_interior_nul) {
    static const char CERT_WITH_NUL[] =
        "{\"enc\":\"\",\"sig\":\"\",\"alg\":\"base64+ml-dsa-87\\u0000junk\"}";
    static const char CERT_HONEST[] = "{\"enc\":\"\",\"sig\":\"\",\"alg\":\"base64+ml-dsa-87\"}";
    const char *const certs[] = {CERT_WITH_NUL, CERT_HONEST};
    const size_t cert_lens[] = {sizeof(CERT_WITH_NUL) - 1u, sizeof(CERT_HONEST) - 1u};
    const TamgaErrorCode expected[] = {TAMGA_ERR_UNSUPPORTED_SCHEME, TAMGA_ERR_SIGNATURE_INVALID};
    size_t i;

    for (i = 0u; i < 2u; i++) {
        char pem[1024];
        char *encoded = tamga_base64_encode_alloc((const unsigned char *)certs[i], cert_lens[i]);
        TamgaJson *resource = NULL;
        int written;

        TT_ASSERT_NOT_NULL(encoded);
        written =
            snprintf(pem, sizeof(pem),
                     "-----BEGIN LICENSE FILE-----\n%s\n-----END LICENSE FILE-----\n", encoded);
        tamga_string_free(encoded);
        TT_ASSERT(written > 0 && (size_t)written < sizeof(pem));
        TT_ASSERT_EQ_INT(tamga_license_file_verify_at(pem, (size_t)written, g_spki,
                                                      TAMGA_ML_DSA_87_SPKI_LEN, NULL, NOW,
                                                      &resource, NULL),
                         expected[i]);
        TT_ASSERT_NULL(resource);
    }
}

/*
 * The signature covers enc's base64 TEXT. A file signed over the decoded
 * bytes instead -- the classic misreading of this format -- is a forgery.
 */
TT_TEST(rejects_a_signature_over_the_decoded_bytes) {
    TT_ASSERT_REFUSED_AT(status_of("lic_signed_over_decoded_bytes.lic", g_spki),
                         TAMGA_ERR_SIGNATURE_INVALID, "licence-file signature did not verify");
}

/*
 * The licence context, "tamga/license-file/v1", is passed to ML-DSA, which
 * encodes it in front of the message itself. A file signed with the empty
 * context, with the machine-file context, or with the context string glued
 * onto the message by hand is refused.
 */
TT_TEST(only_the_licence_file_context_verifies) {
    TT_ASSERT_REFUSED_AT(status_of("lic_empty_context.lic", g_spki), TAMGA_ERR_SIGNATURE_INVALID,
                         "licence-file signature did not verify");
    TT_ASSERT_REFUSED_AT(status_of("lic_machine_context.lic", g_spki), TAMGA_ERR_SIGNATURE_INVALID,
                         "licence-file signature did not verify");
    TT_ASSERT_REFUSED_AT(status_of("lic_context_prepended.lic", g_spki),
                         TAMGA_ERR_SIGNATURE_INVALID, "licence-file signature did not verify");
}

/*
 * A genuine machine file relabelled as a licence file: the label now matches,
 * but the signature was made under the machine context and the licence
 * verifier uses its own, so it is refused. A machine file left as it is is
 * refused by its label before the signature is read.
 */
TT_TEST(a_machine_file_is_never_a_licence_file) {
    TT_ASSERT_REFUSED_AT(status_of("mach_relabelled_as_licence.lic", g_spki),
                         TAMGA_ERR_SIGNATURE_INVALID, "licence-file signature did not verify");
    TT_ASSERT_REFUSED_AT(status_of("mach_plain.mach", g_spki), TAMGA_ERR_INVALID_PEM,
                         "missing the opening PEM marker");
}

TT_TEST(rejects_another_key_and_a_tampered_body) {
    TamgaJson *resource = NULL;
    size_t len;
    size_t i;

    TT_ASSERT_REFUSED_AT(status_of("lic_plain.lic", g_other_spki), TAMGA_ERR_SIGNATURE_INVALID,
                         "licence-file signature did not verify");
    TT_ASSERT_EQ_INT(status_of("lic_signed_by_other_key.lic", g_other_spki), TAMGA_OK);
    TT_ASSERT_REFUSED_AT(status_of("lic_kid_held_signature_bad.lic", g_spki),
                         TAMGA_ERR_SIGNATURE_INVALID, "licence-file signature did not verify");

    /* Flip a character well inside the base64 body. */
    len = load("lic_plain.lic");
    TT_ASSERT(len != (size_t)-1);
    for (i = 0u; i < len; i++) {
        if (g_pem[i] == '\n') {
            g_pem[i + 40u] = (g_pem[i + 40u] == 'A') ? 'B' : 'A';
            break;
        }
    }
    TT_ASSERT_REFUSED_AT(tamga_license_file_verify_at(g_pem, len, g_spki, TAMGA_ML_DSA_87_SPKI_LEN,
                                                      NULL, NOW, &resource, NULL),
                         TAMGA_ERR_SIGNATURE_INVALID, "licence-file signature did not verify");
    TT_ASSERT_NULL(resource);
}

TT_TEST(rejects_a_key_that_is_not_an_ml_dsa_87_spki) {
    TamgaJson *resource = NULL;
    size_t len = load("lic_plain.lic");

    TT_ASSERT(len != (size_t)-1);
    /* One byte short, and the right length with the SPKI prefix broken. */
    TT_ASSERT_REFUSED_AT(tamga_license_file_verify_at(g_pem, len, g_spki,
                                                      TAMGA_ML_DSA_87_SPKI_LEN - 1u, NULL, NOW,
                                                      &resource, NULL),
                         TAMGA_ERR_LENGTH_INVALID, "not an ML-DSA-87 SubjectPublicKeyInfo");
    TT_ASSERT_NULL(resource);
    g_spki[3] ^= 0x01u;
    TT_ASSERT_REFUSED_AT(tamga_license_file_verify_at(g_pem, len, g_spki, TAMGA_ML_DSA_87_SPKI_LEN,
                                                      NULL, NOW, &resource, NULL),
                         TAMGA_ERR_LENGTH_INVALID, "not an ML-DSA-87 SubjectPublicKeyInfo");
    g_spki[3] ^= 0x01u;
    TT_ASSERT_NULL(resource);
}

/* The plain licence fixture with its `sig` edited, verified under one pinned key or a key set
 * holding that same key. */
static TamgaErrorCode licence_status_with_sig(TtSigEdit edit, const char *replacement,
                                              bool with_set) {
    static char edited[FILE_CAP];
    TamgaJson *resource = NULL;
    TamgaSigningKeySet *set = NULL;
    char b64[4096];
    size_t len = load("lic_plain.lic");
    TamgaErrorCode status;

    if (len == (size_t)-1) {
        return TAMGA_ERR_UNKNOWN;
    }
    g_pem[len] = '\0';
    len = tt_rebuild_with_sig(g_pem, "LICENSE FILE", edit, replacement, edited, sizeof(edited));
    if (len == 0u) {
        return TAMGA_ERR_UNKNOWN;
    }
    if (with_set) {
        if (!tt_fixture_string("hardening/constants.txt", "public_key_b64", b64, sizeof(b64)) ||
            tamga_signing_key_set_new(&set) != TAMGA_OK ||
            tamga_signing_key_set_add_public_key(set, b64) != TAMGA_OK) {
            tamga_signing_key_set_free(set);
            return TAMGA_ERR_UNKNOWN;
        }
        status =
            tamga_license_file_verify_at_with_key_set(edited, len, set, NULL, NOW, &resource, NULL);
    } else {
        status = tamga_license_file_verify_at(edited, len, g_spki, TAMGA_ML_DSA_87_SPKI_LEN, NULL,
                                              NOW, &resource, NULL);
    }
    tamga_signing_key_set_free(set);
    if (status != TAMGA_OK && resource != NULL) {
        status = TAMGA_ERR_UNKNOWN; /* a refusal must never hand anything back */
    }
    tamga_json_free(resource);
    return status;
}

TT_TEST(licence_a_key_set_gives_one_refusal_for_every_bad_signature) {
    static const char REFUSED[] =
        "licence-file signature did not verify under any of the 1 held key(s)";

    TT_ASSERT_EQ_INT(licence_status_with_sig(TT_SIG_KEEP, NULL, true), TAMGA_OK);
    /* Not base64, unpadded, empty, and the wrong length all read as one
     * refusal naming the held kids -- the same one a wrong signature gets. */
    TT_ASSERT_REFUSED_AT(licence_status_with_sig(TT_SIG_REPLACE, "!!!!", true),
                         TAMGA_ERR_SIGNATURE_INVALID, REFUSED);
    TT_ASSERT_REFUSED_AT(licence_status_with_sig(TT_SIG_STRIP_PADDING, NULL, true),
                         TAMGA_ERR_SIGNATURE_INVALID, REFUSED);
    TT_ASSERT_REFUSED_AT(licence_status_with_sig(TT_SIG_REPLACE, "", true),
                         TAMGA_ERR_SIGNATURE_INVALID, REFUSED);
    TT_ASSERT_REFUSED_AT(licence_status_with_sig(TT_SIG_REPLACE, "AAAA", true),
                         TAMGA_ERR_SIGNATURE_INVALID, REFUSED);
}

TT_TEST(licence_one_pinned_key_needs_a_padded_signature_of_the_right_length) {
    TT_ASSERT_EQ_INT(licence_status_with_sig(TT_SIG_KEEP, NULL, false), TAMGA_OK);
    /* The server always pads `sig`; the same bytes without the padding are
     * refused, so a signature has exactly one accepted spelling. */
    TT_ASSERT_REFUSED_AT(licence_status_with_sig(TT_SIG_STRIP_PADDING, NULL, false),
                         TAMGA_ERR_INVALID_BASE64, "not valid base64");
    TT_ASSERT_REFUSED_AT(licence_status_with_sig(TT_SIG_REPLACE, "!!!!", false),
                         TAMGA_ERR_INVALID_BASE64, "not valid base64");
    TT_ASSERT_REFUSED_AT(licence_status_with_sig(TT_SIG_REPLACE, "AAAA", false),
                         TAMGA_ERR_SIGNATURE_INVALID, "signature is not the expected length");
}

TT_TEST(rejects_malformed_envelopes) {
    TamgaJson *resource = NULL;
    static const char no_markers[] = "just some text";
    static const char begin_only[] = "-----BEGIN LICENSE FILE-----\nabc\n";
    /* Short enough that the two markers would overlap. */
    static const char overlapping[] = "-----BEGIN LICENSE FILE---------END LICENSE FILE-----";
    static const char empty_body[] = "-----BEGIN LICENSE FILE-----\n\n-----END LICENSE FILE-----";
    static const char other_label[] =
        "-----BEGIN LICENSE FILEX-----\nabc\n-----END LICENSE FILEX-----";

    TT_ASSERT_EQ_INT(tamga_license_file_verify_at(no_markers, sizeof(no_markers) - 1u, g_spki,
                                                  TAMGA_ML_DSA_87_SPKI_LEN, NULL, NOW, &resource,
                                                  NULL),
                     TAMGA_ERR_INVALID_PEM);
    TT_ASSERT_EQ_INT(tamga_license_file_verify_at(begin_only, sizeof(begin_only) - 1u, g_spki,
                                                  TAMGA_ML_DSA_87_SPKI_LEN, NULL, NOW, &resource,
                                                  NULL),
                     TAMGA_ERR_INVALID_PEM);
    TT_ASSERT_EQ_INT(tamga_license_file_verify_at(overlapping, sizeof(overlapping) - 1u, g_spki,
                                                  TAMGA_ML_DSA_87_SPKI_LEN, NULL, NOW, &resource,
                                                  NULL),
                     TAMGA_ERR_INVALID_PEM);
    TT_ASSERT_EQ_INT(tamga_license_file_verify_at(other_label, sizeof(other_label) - 1u, g_spki,
                                                  TAMGA_ML_DSA_87_SPKI_LEN, NULL, NOW, &resource,
                                                  NULL),
                     TAMGA_ERR_INVALID_PEM);
    TT_ASSERT_EQ_INT(tamga_license_file_verify_at(empty_body, sizeof(empty_body) - 1u, g_spki,
                                                  TAMGA_ML_DSA_87_SPKI_LEN, NULL, NOW, &resource,
                                                  NULL),
                     TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_EQ_INT(tamga_license_file_verify_at(NULL, 10u, g_spki, TAMGA_ML_DSA_87_SPKI_LEN, NULL,
                                                  NOW, &resource, NULL),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_NULL(resource);
}

/* A NUL inside the PEM body is a malformed file, not an allocation failure. */
TT_TEST(an_interior_nul_in_the_pem_body_is_invalid_pem) {
    static const char with_nul[] = "-----BEGIN LICENSE FILE-----\neyJl\0bmMi\n"
                                   "-----END LICENSE FILE-----\n";
    TamgaJson *resource = NULL;

    TT_ASSERT_REFUSED_AT(tamga_license_file_verify_at(with_nul, sizeof(with_nul) - 1u, g_spki,
                                                      TAMGA_ML_DSA_87_SPKI_LEN, NULL, NOW,
                                                      &resource, NULL),
                         TAMGA_ERR_INVALID_PEM, "contains a NUL byte");
    TT_ASSERT_NULL(resource);
}

/* A line-wrapped body verifies: embedded whitespace is stripped first. */
TT_TEST(accepts_a_line_wrapped_body) {
    TT_ASSERT_EQ_INT(status_of("lic_wrapped.lic", g_spki), TAMGA_OK);
}

int main(void) {
    if (!load_key("public_key_b64", g_spki) || !load_key("other_public_key_b64", g_other_spki)) {
        (void)fprintf(stderr, "could not read the hardening keys\n");
        return 1;
    }
    TT_RUN(verifies_a_plain_licence_file);
    TT_RUN(verifies_an_encrypted_licence_file_and_needs_its_key);
    TT_RUN(an_expired_file_is_told_apart_with_sixty_seconds_of_skew);
    TT_RUN(only_the_two_pinned_algorithm_strings_are_accepted);
    TT_RUN(rejects_an_algorithm_with_an_interior_nul);
    TT_RUN(rejects_a_signature_over_the_decoded_bytes);
    TT_RUN(only_the_licence_file_context_verifies);
    TT_RUN(a_machine_file_is_never_a_licence_file);
    TT_RUN(rejects_another_key_and_a_tampered_body);
    TT_RUN(rejects_a_key_that_is_not_an_ml_dsa_87_spki);
    TT_RUN(rejects_malformed_envelopes);
    TT_RUN(an_interior_nul_in_the_pem_body_is_invalid_pem);
    TT_RUN(licence_a_key_set_gives_one_refusal_for_every_bad_signature);
    TT_RUN(licence_one_pinned_key_needs_a_padded_signature_of_the_right_length);
    TT_RUN(accepts_a_line_wrapped_body);
    TT_RUN(a_repeated_key_or_an_out_of_range_number_is_refused_after_the_signature);
    TT_RUN(an_unverified_encrypted_file_is_never_decrypted);
    return TT_SUMMARY();
}
