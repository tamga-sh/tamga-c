/*
 * The machine-file checks: the caller's scheme, the PEM label, the pinned
 * `alg`, the machine-file context and the argument guards.
 *
 * Driven by tests/fixtures/hardening/ (signed with Python `cryptography`'s
 * ML-DSA-87) and by synthetic certificates for the shapes no generator emits.
 * The positive end-to-end coverage against files the SERVER produced is
 * server_machine_files_test.c.
 */
#include "tamga_test.h"

#include "cert_edit.h"
#include "machine_verify.h"

#include "checkout/machine_file.h"
#include "crypto/ml_dsa.h"
#include "tamga_error.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/json.h"

#include <stdio.h>
#include <string.h>

#define FILE_CAP 32768
#define NOW (1764460800 + 3600)

static const char FINGERPRINT[] = "fp-hardening-0001";

static char g_pem[FILE_CAP];
static unsigned char g_spki[TAMGA_ML_DSA_87_SPKI_LEN];
static unsigned char g_other_spki[TAMGA_ML_DSA_87_SPKI_LEN];

static bool load_key(const char *constant, unsigned char out[TAMGA_ML_DSA_87_SPKI_LEN]) {
    char b64[4096];

    return tt_fixture_string("hardening/constants.txt", constant, b64, sizeof(b64)) &&
           tamga_ml_dsa_decode_public_key(b64, strlen(b64), out) == TAMGA_OK;
}

/* Verifies a hardening fixture under `scheme`; a refusal must hand nothing
 * back. */
static TamgaErrorCode status_of(const char *name, uint32_t scheme, const unsigned char *spki) {
    char path[128];
    size_t len;
    TamgaMachineFile *resource = NULL;
    TamgaErrorCode status;

    (void)snprintf(path, sizeof(path), "hardening/%s", name);
    len = tt_read_fixture(path, (unsigned char *)g_pem, sizeof(g_pem) - 1u);
    if (len == (size_t)-1) {
        return TAMGA_ERR_UNKNOWN;
    }
    status = tt_machine_verify(g_pem, len, scheme, spki, TAMGA_ML_DSA_87_SPKI_LEN, NULL, NULL,
                               FINGERPRINT, NOW, &resource);
    if (status != TAMGA_OK && resource != NULL) {
        status = TAMGA_ERR_UNKNOWN;
    }
    tamga_machine_file_free(resource);
    return status;
}

TT_TEST(a_genuine_machine_file_verifies_under_both_accepted_schemes) {
    TT_ASSERT_EQ_INT(status_of("mach_plain.mach", (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN, g_spki),
                     TAMGA_OK);
    /* NONE is what a licence with no scheme set means: ML-DSA-87. */
    TT_ASSERT_EQ_INT(status_of("mach_plain.mach", (uint32_t)TAMGA_SCHEME_NONE, g_spki), TAMGA_OK);
}

/*
 * Every retired scheme, and a value outside the enum entirely (a C enum has no
 * validity range at the ABI level, so that is a reachable input), is refused
 * before the file is read -- the file below would otherwise verify.
 */
TT_TEST(every_other_scheme_is_refused) {
    static const uint32_t REFUSED[] = {
        (uint32_t)TAMGA_SCHEME_ED25519_SIGN,
        (uint32_t)TAMGA_SCHEME_RSA_2048_PKCS1_SIGN,
        (uint32_t)TAMGA_SCHEME_RSA_2048_PKCS1_PSS_SIGN,
        (uint32_t)TAMGA_SCHEME_RSA_2048_JWT_RS256,
        (uint32_t)TAMGA_SCHEME_ECDSA_P256_SIGN,
        7u,
        9999u,
    };
    size_t i;

    for (i = 0u; i < sizeof(REFUSED) / sizeof(REFUSED[0]); i++) {
        if (status_of("mach_plain.mach", REFUSED[i], g_spki) != TAMGA_ERR_UNSUPPORTED_SCHEME) {
            TT_FAIL_("scheme %u was not refused", (unsigned)REFUSED[i]);
        }
    }
}

/*
 * The caller's kind picks the context and the label: a licence file -- even
 * a genuine one -- is refused by its label before the signature is read, and
 * one relabelled as a machine file is refused by the signature, because it
 * was made under the licence context.
 */
TT_TEST(a_licence_file_is_never_a_machine_file) {
    const uint32_t scheme = (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN;

    TT_ASSERT_REFUSED_AT(status_of("lic_plain.lic", scheme, g_spki), TAMGA_ERR_INVALID_PEM,
                         "missing the opening PEM marker");
    TT_ASSERT_REFUSED_AT(status_of("lic_relabelled_as_machine.mach", scheme, g_spki),
                         TAMGA_ERR_SIGNATURE_INVALID, "machine-file signature did not verify");
    TT_ASSERT_REFUSED_AT(status_of("mach_licence_context.mach", scheme, g_spki),
                         TAMGA_ERR_SIGNATURE_INVALID, "machine-file signature did not verify");
}

TT_TEST(a_retired_algorithm_and_another_key_are_refused) {
    const uint32_t scheme = (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN;

    TT_ASSERT_REFUSED_AT(status_of("mach_alg_ed25519_v2.mach", scheme, g_spki),
                         TAMGA_ERR_UNSUPPORTED_SCHEME, "unsupported machine-file algorithm");
    TT_ASSERT_REFUSED_AT(status_of("mach_plain.mach", scheme, g_other_spki),
                         TAMGA_ERR_SIGNATURE_INVALID, "machine-file signature did not verify");
    TT_ASSERT_EQ_INT(status_of("mach_signed_by_other_key.mach", scheme, g_other_spki), TAMGA_OK);
}

/* The argument guards, which run before anything is read. */
TT_TEST(rejects_missing_and_oversized_arguments) {
    TamgaMachineFile *resource = NULL;
    static const char PEM[] = "-----BEGIN MACHINE FILE-----\ne30=\n-----END MACHINE FILE-----";
    const uint32_t scheme = (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN;

    TT_ASSERT_EQ_INT(tt_machine_verify(NULL, 10u, scheme, g_spki, sizeof(g_spki), NULL, NULL, NULL,
                                       NOW, &resource),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tt_machine_verify(PEM, sizeof(PEM) - 1u, scheme, NULL, sizeof(g_spki), NULL,
                                       NULL, NULL, NOW, &resource),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_EQ_INT(tt_machine_verify(PEM, sizeof(PEM) - 1u, scheme, g_spki, 0u, NULL, NULL, NULL,
                                       NOW, &resource),
                     TAMGA_ERR_LENGTH_INVALID);
    /* A 32-byte key, as a pre-ML-DSA caller would pass, is the wrong length. */
    TT_ASSERT_EQ_INT(tt_machine_verify(PEM, sizeof(PEM) - 1u, scheme, g_spki, 32u, NULL, NULL, NULL,
                                       NOW, &resource),
                     TAMGA_ERR_LENGTH_INVALID);
    TT_ASSERT_NULL(resource);
}

/*
 * The alg parser itself, over synthetic certificates.
 *
 * Every alg a real file carries is one of two strings. These are the shapes
 * an attacker can still present: a retired algorithm, a suffix, a change of
 * case, empty segments and -- the one a length-unaware comparison gets wrong
 * -- an interior NUL. A JSON string may contain one, so `strlen(alg)` would
 * make "base64+ml-dsa-87\u0000junk" compare equal to the algorithm it merely
 * prefixes. TamgaCert carries alg_len for this reason.
 *
 * enc and sig are empty, so anything that gets PAST the alg check fails later
 * with a different code -- which is what distinguishes "refused here" from
 * "refused eventually".
 */
static TamgaErrorCode status_for_alg(const char *alg_json_literal) {
    char json[512];
    char pem[1024];
    char *body;
    int written;
    TamgaMachineFile *resource = NULL;
    TamgaErrorCode status;

    written = snprintf(json, sizeof(json), "{\"enc\":\"\",\"sig\":\"\",\"alg\":\"%s\"}",
                       alg_json_literal);
    if (written <= 0 || (size_t)written >= sizeof(json)) {
        return TAMGA_ERR_UNKNOWN;
    }

    body = tamga_base64_encode_alloc((const unsigned char *)json, (size_t)written);
    if (body == NULL) {
        return TAMGA_ERR_OUT_OF_MEMORY;
    }
    written = snprintf(pem, sizeof(pem),
                       "-----BEGIN MACHINE FILE-----\n%s\n-----END MACHINE FILE-----", body);
    tamga_free(body);
    if (written <= 0 || (size_t)written >= sizeof(pem)) {
        return TAMGA_ERR_UNKNOWN;
    }

    status = tt_machine_verify(pem, (size_t)written, (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN, g_spki,
                               sizeof(g_spki), NULL, NULL, NULL, NOW, &resource);
    if (resource != NULL) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s: a failing verify still wrote a resource\n", tt_current_);
        tamga_machine_file_free(resource);
    }
    return status;
}

static void alg_is_refused(const char *alg_json_literal) {
    TamgaErrorCode status = status_for_alg(alg_json_literal);
    if (status != TAMGA_ERR_UNSUPPORTED_SCHEME) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s: alg \"%s\" was not refused, got %s\n", tt_current_,
                      alg_json_literal, tamga_error_name(status));
    }
}

TT_TEST(the_alg_parser_is_length_aware_and_rejects_every_malformed_shape) {
    /*
     * The control, and it is not optional. Every case below is asserted to be
     * refused AT THE ALG CHECK -- but if this harness never reached that check
     * (a typo in the JSON, a PEM that does not parse) they would all be
     * refused for some other reason and the test would pass while proving
     * nothing. A well-formed alg must get PAST it and die later, on the
     * signature. Both encoding prefixes, because they are checked
     * separately.
     */
    static const char *const REFUSED[] = {
        "",
        "base64",
        "base64+",
        "+ml-dsa-87",
        "ml-dsa-87",
        /* the retired algorithms, with and without the old version marker */
        "base64+ed25519",
        "base64+ed25519+v2",
        "aes-256-gcm+ed25519+v2",
        "base64+ecdsa-p384+v2",
        "base64+ecdsa-p256+v2",
        "base64+rsa-sha256+v2",
        "base64+rsa-pss-sha256+v2",
        /* near misses */
        "base64+ml-dsa-87+v2",
        "base64+ml-dsa-87+",
        "base64+ml-dsa-65",
        "base64+ml-dsa-87 ",
        " base64+ml-dsa-87",
        "BASE64+ML-DSA-87",
        "base64+ML-DSA-87",
        "base64++ml-dsa-87",
        "xbase64+ml-dsa-87",
        "aes-256-gcm-x+ml-dsa-87",
        /* an interior NUL: only alg_len can tell these from the real thing */
        "base64+ml-dsa-87\\u0000junk",
        "base64+ml-dsa-87\\u0000",
        "base64\\u0000+ml-dsa-87",
    };
    size_t i;

    TT_ASSERT_EQ_INT(status_for_alg("base64+ml-dsa-87"), TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(status_for_alg("aes-256-gcm+ml-dsa-87"), TAMGA_ERR_SIGNATURE_INVALID);

    for (i = 0u; i < (sizeof(REFUSED) / sizeof(REFUSED[0])); i++) {
        alg_is_refused(REFUSED[i]);
    }
}

TT_TEST(the_ttl_range_matches_the_server) {
    TT_ASSERT_FALSE(tamga_machine_file_ttl_is_valid(0));
    TT_ASSERT_FALSE(tamga_machine_file_ttl_is_valid(-1));
    TT_ASSERT(tamga_machine_file_ttl_is_valid(1));
    TT_ASSERT(tamga_machine_file_ttl_is_valid(TAMGA_MACHINE_FILE_MAX_TTL_SECONDS));
    TT_ASSERT_FALSE(tamga_machine_file_ttl_is_valid(TAMGA_MACHINE_FILE_MAX_TTL_SECONDS + 1));
}

/* A genuinely signed payload with `fingerprint` twice: a lenient parser
 * would keep one of the two, and which one decides the binding. */
TT_TEST(a_repeated_key_in_a_signed_payload_is_refused_by_the_parser) {
    TT_ASSERT_EQ_INT(
        status_of("mach_duplicate_fingerprint.mach", TAMGA_SCHEME_ML_DSA_87_SIGN, g_spki),
        TAMGA_ERR_INVALID_JSON);
    TT_ASSERT_NOT_NULL(strstr(tamga_last_error_message(), "duplicate key"));
    /* Under a key that did not sign it, the parser is never reached. */
    TT_ASSERT_EQ_INT(
        status_of("mach_duplicate_fingerprint.mach", TAMGA_SCHEME_ML_DSA_87_SIGN, g_other_spki),
        TAMGA_ERR_SIGNATURE_INVALID);
}

/* The plain machine fixture with its `sig` edited, verified under one pinned key or a key set
 * holding that same key. */
static TamgaErrorCode machine_status_with_sig(TtSigEdit edit, const char *replacement,
                                              bool with_set) {
    static char edited[FILE_CAP];
    TamgaMachineFile *resource = NULL;
    TamgaSigningKeySet *set = NULL;
    char b64[4096];
    size_t len =
        tt_read_fixture("hardening/mach_plain.mach", (unsigned char *)g_pem, sizeof(g_pem) - 1u);
    TamgaErrorCode status;

    if (len == (size_t)-1) {
        return TAMGA_ERR_UNKNOWN;
    }
    g_pem[len] = '\0';
    len = tt_rebuild_with_sig(g_pem, "MACHINE FILE", edit, replacement, edited, sizeof(edited));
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
        status = tt_machine_verify(edited, len, (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN, NULL, 0u,
                                   set, NULL, FINGERPRINT, NOW, &resource);
    } else {
        status =
            tt_machine_verify(edited, len, (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN, g_spki,
                              TAMGA_ML_DSA_87_SPKI_LEN, NULL, NULL, FINGERPRINT, NOW, &resource);
    }
    tamga_signing_key_set_free(set);
    if (status != TAMGA_OK && resource != NULL) {
        status = TAMGA_ERR_UNKNOWN; /* a refusal must never hand anything back */
    }
    tamga_machine_file_free(resource);
    return status;
}

TT_TEST(machine_a_key_set_gives_one_refusal_for_every_bad_signature) {
    static const char REFUSED[] =
        "machine-file signature did not verify under any of the 1 held key(s)";

    TT_ASSERT_EQ_INT(machine_status_with_sig(TT_SIG_KEEP, NULL, true), TAMGA_OK);
    /* Not base64, unpadded, empty, and the wrong length all read as one
     * refusal naming the held kids -- the same one a wrong signature gets. */
    TT_ASSERT_REFUSED_AT(machine_status_with_sig(TT_SIG_REPLACE, "!!!!", true),
                         TAMGA_ERR_SIGNATURE_INVALID, REFUSED);
    TT_ASSERT_REFUSED_AT(machine_status_with_sig(TT_SIG_STRIP_PADDING, NULL, true),
                         TAMGA_ERR_SIGNATURE_INVALID, REFUSED);
    TT_ASSERT_REFUSED_AT(machine_status_with_sig(TT_SIG_REPLACE, "", true),
                         TAMGA_ERR_SIGNATURE_INVALID, REFUSED);
    TT_ASSERT_REFUSED_AT(machine_status_with_sig(TT_SIG_REPLACE, "AAAA", true),
                         TAMGA_ERR_SIGNATURE_INVALID, REFUSED);
}

TT_TEST(machine_one_pinned_key_needs_a_padded_signature_of_the_right_length) {
    TT_ASSERT_EQ_INT(machine_status_with_sig(TT_SIG_KEEP, NULL, false), TAMGA_OK);
    /* The server always pads `sig`; the same bytes without the padding are
     * refused, so a signature has exactly one accepted spelling. */
    TT_ASSERT_REFUSED_AT(machine_status_with_sig(TT_SIG_STRIP_PADDING, NULL, false),
                         TAMGA_ERR_INVALID_BASE64, "not valid base64");
    TT_ASSERT_REFUSED_AT(machine_status_with_sig(TT_SIG_REPLACE, "!!!!", false),
                         TAMGA_ERR_INVALID_BASE64, "not valid base64");
    TT_ASSERT_REFUSED_AT(machine_status_with_sig(TT_SIG_REPLACE, "AAAA", false),
                         TAMGA_ERR_SIGNATURE_INVALID, "signature is not the expected length");
}

int main(void) {
    if (!load_key("public_key_b64", g_spki) || !load_key("other_public_key_b64", g_other_spki)) {
        (void)fprintf(stderr, "could not read the hardening keys\n");
        return 1;
    }
    TT_RUN(a_genuine_machine_file_verifies_under_both_accepted_schemes);
    TT_RUN(every_other_scheme_is_refused);
    TT_RUN(a_licence_file_is_never_a_machine_file);
    TT_RUN(a_retired_algorithm_and_another_key_are_refused);
    TT_RUN(rejects_missing_and_oversized_arguments);
    TT_RUN(the_alg_parser_is_length_aware_and_rejects_every_malformed_shape);
    TT_RUN(the_ttl_range_matches_the_server);
    TT_RUN(a_repeated_key_in_a_signed_payload_is_refused_by_the_parser);
    TT_RUN(machine_a_key_set_gives_one_refusal_for_every_bad_signature);
    TT_RUN(machine_one_pinned_key_needs_a_padded_signature_of_the_right_length);
    return TT_SUMMARY();
}
