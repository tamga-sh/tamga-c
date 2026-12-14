/*
 * Every allocation on the offline path, failed one at a time.
 *
 * The suite could not previously reach a single TAMGA_ERR_OUT_OF_MEMORY
 * branch -- roughly thirty-five of them across proof.c, tamga_api.c,
 * checkout/ and util/ -- because nothing could make an allocation fail. They
 * were, as far as any test could prove, dead code.
 *
 * The method here is exhaustive rather than sampled: run the operation once
 * to count how many allocations it makes, then run it again N times, failing
 * allocation 1, then 2, and so on to N. Each run must either succeed or
 * fail cleanly with TAMGA_ERR_OUT_OF_MEMORY -- never crash, never return
 * TAMGA_OK with a half-built handle, and never leak, which is what makes
 * running this file under ASan/LSan the point rather than an extra.
 *
 * The HTTP sources are deliberately not linked in: this is the offline
 * surface, the one that must link against libc alone.
 */
#include "tamga_test.h"

#include "machine_verify.h"

#include "checkout/key_set.h"
#include "checkout/license_file.h"
#include "checkout/machine_file.h"
#include "crypto/ml_dsa.h"
#include "http/client.h"
#include "http/response_signature.h"
#include "offline/bundle.h"
#include "offline/offline_seed.h"
#include "offline/request.h"
#include "offline/state.h"
#include "support/failing_alloc.h"
#include "tamga.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/hw_internal.h"
#include "util/json.h"

#include <stdlib.h>
#include <string.h>

#define FILE_CAP 32768
#define KEY_CAP 4096

/*
 * The server machine fixtures' own signed `iat` as the clock, so this walk's
 * expected status stays TAMGA_OK for good -- the fixtures were issued with a
 * one-hour ttl.
 */
#define MACHINE_FIXTURE_IAT 1796083200

/* The hardening licence fixtures: an hour after their iat, before their exp. */
#define LICENCE_FIXTURE_NOW (1764460800 + 3600)

/* An operation to walk. Returns the library's status; out-params are freed
 * by the operation itself so a leak here is the library's, not the test's. */
typedef TamgaErrorCode (*AllocOp)(void);

static char g_pem[FILE_CAP];
static size_t g_pem_len;
static char g_key_a[KEY_CAP];
static char g_key_b[KEY_CAP];
static char g_kid_a[TAMGA_KEY_ID_SIZE];
static char g_kid_b[TAMGA_KEY_ID_SIZE];
static unsigned char g_machine_spki[TAMGA_ML_DSA_87_SPKI_LEN];
static char g_proof[FILE_CAP];

static bool load_hardening(const char *name) {
    char path[128];

    (void)snprintf(path, sizeof(path), "hardening/%s", name);
    g_pem_len = tt_read_fixture(path, (unsigned char *)g_pem, sizeof(g_pem) - 1u);
    return g_pem_len != (size_t)-1;
}

static bool load_hardening_keys(void) {
    return tt_fixture_string("hardening/constants.txt", "public_key_b64", g_key_a,
                             sizeof(g_key_a)) &&
           tt_fixture_string("hardening/constants.txt", "other_public_key_b64", g_key_b,
                             sizeof(g_key_b)) &&
           tt_fixture_string("hardening/constants.txt", "kid", g_kid_a, sizeof(g_kid_a)) &&
           tt_fixture_string("hardening/constants.txt", "other_kid", g_kid_b, sizeof(g_kid_b));
}

/* A key set holding key A, built inside the walk so its allocations count. */
static TamgaErrorCode key_set_a(TamgaSigningKeySet **out) {
    TamgaErrorCode status = tamga_signing_key_set_new(out);

    if (status == TAMGA_OK) {
        status = tamga_signing_key_set_add_public_key(*out, g_key_a);
    }
    return status;
}

/*
 * The encrypted licence file through the public key-set entry point: PEM,
 * certificate, the ML-DSA-87 signature, base64, HKDF, AES-GCM, the JSON
 * payload, the signed claims and the handle.
 */
static TamgaErrorCode verify_licence_file(void) {
    TamgaSigningKeySet *keys = NULL;
    TamgaLicenseFile *handle = NULL;
    TamgaVerifyOptions options;
    TamgaErrorCode status = key_set_a(&keys);

    tamga_verify_options_init(&options);
    options.now_unix = LICENCE_FIXTURE_NOW;
    if (status == TAMGA_OK) {
        status = tamga_license_file_verify_ex(g_pem, (uintptr_t)g_pem_len, NULL, keys,
                                              "HARDENING-LICENSE-KEY-0001", &options, &handle);
    }
    if (status == TAMGA_OK) {
        char *json = NULL;
        uintptr_t json_len = 0u;
        if (tamga_license_file_get_json(handle, &json, &json_len) == TAMGA_OK) {
            tamga_string_free(json);
        }
    }
    tamga_license_file_free(handle);
    tamga_signing_key_set_free(keys);
    return status;
}

/*
 * The encrypted machine-file path, which is the longer of the two: PEM,
 * certificate, signature, the "<nonce>.<ciphertext>" split, two base64
 * decodes, HKDF, AES-GCM, the JSON payload and the signed claims.
 */
static TamgaErrorCode verify_machine_file(void) {
    TamgaMachineFile *machine = NULL;
    TamgaErrorCode status =
        tt_machine_verify(g_pem, g_pem_len, (uint32_t)TAMGA_SCHEME_ML_DSA_87_SIGN, g_machine_spki,
                          sizeof(g_machine_spki), NULL, "TAMGA-FIXTURE-LICENSE-KEY-0001",
                          "fixture-fingerprint-a1b2c3", MACHINE_FIXTURE_IAT, &machine);
    tamga_machine_file_free(machine);
    return status;
}

/*
 * The key-set path, which is the one that can turn an allocation failure into
 * a VERDICT rather than into an error.
 *
 * A failed copy of a key would leave the set quietly short of the key a
 * genuine file needs, and the caller would then read the resulting
 * TAMGA_ERR_SIGNATURE_INVALID as a forgery -- a wrong and unactionable answer
 * to being out of memory.
 */
static char g_key_set_document[16384];
static size_t g_key_set_document_len;

static TamgaErrorCode build_key_set_from_json(void) {
    TamgaSigningKeySet *set = NULL;
    TamgaErrorCode status = tamga_signing_key_set_new(&set);
    uintptr_t added = 0u;

    if (status != TAMGA_OK) {
        return status;
    }
    status = tamga_signing_key_set_add_json(set, g_key_set_document,
                                            (uintptr_t)g_key_set_document_len, &added, NULL, NULL);
    if (status == TAMGA_OK) {
        /* A reported success has to be a whole one: a partially merged set
         * would verify some of the account's files and report the rest as
         * forged. */
        if (added != 2u || tamga_signing_key_set_count(set) != 2u ||
            !tamga_signing_key_set_find(set, g_kid_a, NULL) ||
            !tamga_signing_key_set_find(set, g_kid_b, NULL)) {
            status = TAMGA_ERR_UNKNOWN;
        }
    }
    tamga_signing_key_set_free(set);
    return status;
}

static TamgaErrorCode verify_licence_file_with_key_set(void) {
    TamgaSigningKeySet *set = NULL;
    TamgaJson *resource = NULL;
    TamgaErrorCode status = tamga_signing_key_set_new(&set);

    if (status == TAMGA_OK) {
        status = tamga_signing_key_set_add_json(
            set, g_key_set_document, (uintptr_t)g_key_set_document_len, NULL, NULL, NULL);
    }
    if (status == TAMGA_OK) {
        status = tamga_license_file_verify_at_with_key_set(g_pem, g_pem_len, set, NULL,
                                                           LICENCE_FIXTURE_NOW, &resource, NULL);
        /*
         * The verdict must never be manufactured by an allocation failure. A
         * SIGNATURE_INVALID here would mean a failed copy had been reported
         * as "this file was not signed by any key you hold" -- which a caller
         * acts on by accusing a customer.
         */
        if (status == TAMGA_ERR_SIGNATURE_INVALID) {
            status = TAMGA_ERR_UNKNOWN;
        }
    }
    tamga_json_free(resource);
    tamga_signing_key_set_free(set);
    return status;
}

static TamgaErrorCode verify_offline_proof(void) {
    TamgaSigningKeySet *keys = NULL;
    TamgaProofOptions options;
    char *payload = NULL;
    TamgaErrorCode status = key_set_a(&keys);

    tamga_proof_options_init(&options);
    options.expected_account_id = "01936f3e-0000-7000-8000-00000000a001";
    options.expected_machine_id = "01936f3e-0000-7000-8000-00000000e001";
    options.expected_fingerprint =
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    options.expected_license_id = "01936f3e-0000-7000-8000-00000000b001";
    options.expected_product_id = "01936f3e-0000-7000-8000-00000000d001";
    options.expected_dataset_json = "{\"nonce\":\"verifier-nonce-123\"}";
    options.max_age_seconds = TAMGA_PROOF_MAX_AGE_UNLIMITED;
    options.now_unix = LICENCE_FIXTURE_NOW;
    if (status == TAMGA_OK) {
        status = tamga_offline_proof_v3_verify(g_proof, keys, &options, &payload);
    }
    /* A verification that reports OK must hand the payload back; an
     * allocation failure must never read as "this proof is forged". */
    if (status == TAMGA_OK && payload == NULL) {
        status = TAMGA_ERR_UNKNOWN;
    }
    if (status == TAMGA_ERR_SIGNATURE_INVALID) {
        status = TAMGA_ERR_UNKNOWN;
    }
    tamga_string_free(payload);
    tamga_signing_key_set_free(keys);
    return status;
}

/*
 * Runs `op` once to learn its allocation count, then once more per
 * allocation with that one failing.
 *
 * `label` names the operation in a failure message; `expect_ok` is what the
 * unperturbed run must return, so a fixture that stops loading is caught
 * here rather than silently turning the whole walk into a no-op.
 */
static void walk_allocations_budget(const char *label, AllocOp op, TamgaErrorCode expect_ok,
                                    unsigned long budget);

/* Exactly "1": a stray TAMGA_ALLOC_WALK_EXHAUSTIVE=0 or an empty value must not switch the
 * slow walk on. */
static bool walk_is_exhaustive(void) {
    const char *value = getenv("TAMGA_ALLOC_WALK_EXHAUSTIVE");

    return value != NULL && strcmp(value, "1") == 0;
}

static void walk_allocations(const char *label, AllocOp op, TamgaErrorCode expect_ok) {
    walk_allocations_budget(label, op, expect_ok, 0uL);
}

/* As walk_allocations, but an operation that makes more than `budget` allocations is
 * sampled: every step-th one, from a phase that moves from walk to walk, so that
 * between the walks the whole sequence is covered unevenly rather than not at all. The
 * activator's operations each verify signatures (several milliseconds, three times over)
 * and make a thousand allocations; failing every one of them costs minutes under a
 * sanitizer. TAMGA_ALLOC_WALK_EXHAUSTIVE=1 fails every one regardless. A budget of 0
 * means no sampling. */
static void walk_allocations_budget(const char *label, AllocOp op, TamgaErrorCode expect_ok,
                                    unsigned long budget) {
    static unsigned long phase_counter = 0uL;
    unsigned long total;
    unsigned long n;
    unsigned long step = 1uL;
    unsigned long first = 1uL;

    tamga_test_alloc_reset();
    if (op() != expect_ok) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s: %s did not succeed before any injection\n", tt_current_,
                      label);
        return;
    }
    total = tamga_test_alloc_calls;
    if (tamga_test_alloc_live != 0uL) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s: %s leaked %lu block(s) on the success path\n", tt_current_,
                      label, tamga_test_alloc_live);
        tamga_test_alloc_reset();
        return;
    }
    if (total == 0uL) {
        tt_failures_++;
        (void)fprintf(stderr, "FAIL %s: %s allocated nothing -- the walk would prove nothing\n",
                      tt_current_, label);
        return;
    }

    if (budget != 0uL && total > budget && !walk_is_exhaustive()) {
        step = (total + budget - 1uL) / budget;
        first = 1uL + (phase_counter++ % step);
    }
    for (n = first; n <= total; n += step) {
        TamgaErrorCode status;

        tamga_test_alloc_reset();
        tamga_test_alloc_fail_at = n;
        status = op();

        /* Either the library coped and produced the real answer, or it gave
         * up and said so. Any other code means a failed allocation was
         * mistaken for a different kind of problem -- a corrupt file, say --
         * which is how an out-of-memory turns into a support ticket about a
         * licence that "stopped working". */
        if (status != expect_ok && status != TAMGA_ERR_OUT_OF_MEMORY) {
            tt_failures_++;
            (void)fprintf(stderr, "FAIL %s: %s returned %s when allocation %lu of %lu failed\n",
                          tt_current_, label, tamga_error_name(status), n, total);
            tamga_test_alloc_reset();
            return;
        }
        /* And it cleaned up after itself. Giving up part-way is fine; giving
         * up part-way while holding onto everything allocated so far is the
         * defect this whole file exists to find, and it is invisible to a
         * test that only checks the return code. */
        if (tamga_test_alloc_live != 0uL) {
            tt_failures_++;
            (void)fprintf(stderr,
                          "FAIL %s: %s leaked %lu block(s) when allocation %lu of %lu failed\n",
                          tt_current_, label, tamga_test_alloc_live, n, total);
            tamga_test_alloc_reset();
            return;
        }
        /* A reported success must be a real one: the handle was fully built
         * and the caller can use it. verify_* above already exercises the
         * handle, so reaching here with TAMGA_OK means it did. */
    }
    tamga_test_alloc_reset();
}

/*
 * An object wide enough (more than 32 members, with repeats) that duplicate
 * keys are collapsed by the sorted pass, which allocates -- the pairwise pass
 * used for ordinary documents does not.
 */
static TamgaErrorCode parse_wide_object(void) {
    char text[1024];
    size_t len = 0u;
    size_t i;
    const char *error = NULL;
    TamgaJson *value;
    TamgaJson *copy;
    char *canonical;
    TamgaErrorCode status = TAMGA_OK;

    text[len++] = '{';
    for (i = 0u; i < 60u; i++) {
        /* Every member is a dozen bytes, so this fits many times over; the
         * check is what keeps `len` from ever running past the buffer. */
        int written = snprintf(&text[len], sizeof(text) - len, "%s\"k%zu\":%zu",
                               (i > 0u) ? "," : "", i % 40u, i);
        if (written < 0 || (size_t)written >= (sizeof(text) - len)) {
            return TAMGA_ERR_UNKNOWN;
        }
        len += (size_t)written;
    }
    if (len >= sizeof(text)) {
        return TAMGA_ERR_UNKNOWN;
    }
    text[len++] = '}';

    value = tamga_json_parse(text, len, &error);
    if (value == NULL) {
        return tamga_json_error_is_out_of_memory(error) ? TAMGA_ERR_OUT_OF_MEMORY
                                                        : TAMGA_ERR_INVALID_JSON;
    }
    if (tamga_json_object_len(value) != 40u) {
        status = TAMGA_ERR_INVALID_JSON;
    }
    copy = tamga_json_clone(value);
    canonical = tamga_json_write_canonical(value, NULL);
    if (copy == NULL || canonical == NULL) {
        status = TAMGA_ERR_OUT_OF_MEMORY;
    }
    tamga_json_free(copy);
    tamga_string_free(canonical);
    tamga_json_free(value);
    return status;
}

TT_TEST(licence_file_verification_survives_every_allocation_failure) {
    TT_ASSERT(load_hardening("lic_encrypted.lic"));
    walk_allocations("tamga_license_file_verify_ex", verify_licence_file, TAMGA_OK);
}

TT_TEST(machine_file_verification_survives_every_allocation_failure) {
    static char manifest[65536];
    size_t len = tt_read_fixture("server-machine-files/manifest.json", (unsigned char *)manifest,
                                 sizeof(manifest) - 1u);
    TamgaJson *json = (len == (size_t)-1) ? NULL : tamga_json_parse(manifest, len, NULL);
    const char *key = tamga_json_as_string(
        tamga_json_object_get(tamga_json_object_get(json, "ml_dsa_87_encrypted_valid"),
                              "public_key_b64"),
        NULL);

    TT_ASSERT_NOT_NULL(key);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_decode_public_key(key, strlen(key), g_machine_spki), TAMGA_OK);
    tamga_json_free(json);
    g_pem_len = tt_read_fixture("server-machine-files/ml_dsa_87_encrypted_valid.machine",
                                (unsigned char *)g_pem, sizeof(g_pem) - 1u);
    TT_ASSERT(g_pem_len != (size_t)-1);

    walk_allocations("tamga_machine_file_verify_ex", verify_machine_file, TAMGA_OK);
}

TT_TEST(offline_proof_verification_survives_every_allocation_failure) {
    size_t proof_len = tt_read_fixture("hardening/proof_valid.txt", (unsigned char *)g_proof,
                                       sizeof(g_proof) - 1u);

    TT_ASSERT(proof_len != (size_t)-1);
    g_proof[proof_len] = '\0';
    walk_allocations("tamga_offline_proof_v3_verify", verify_offline_proof, TAMGA_OK);
}

/*
 * The fingerprint helper, walked because a failed allocation here must never
 * become a verdict about the caller's components.
 *
 * A strdup that failed and was reported as TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT
 * would send the caller to inspect a component that is perfectly valid, and no
 * amount of inspecting it would help. It also allocates per component and then
 * again for the joined string, so a failure part-way through has a partially
 * built array to release -- the shape that leaks.
 */
static TamgaErrorCode compute_fingerprint(void) {
    static const char *const LABELS[] = {"machine-id", "disk", "board", "mac"};
    static const char *const VALUES[] = {"abc123", "SN-9", "B-77", "00:11:22"};
    char *fingerprint = NULL;
    TamgaErrorCode status = tamga_fingerprint_compute(LABELS, VALUES, 4u, &fingerprint);

    /* A TAMGA_OK that wrote nothing would mean the out-parameter contract had
     * been broken by an allocation failure rather than reported. */
    if (status == TAMGA_OK && fingerprint == NULL) {
        return TAMGA_ERR_UNKNOWN;
    }
    tamga_string_free(fingerprint);
    return status;
}

/*
 * The rejection path walked separately, because it returns before the join and
 * therefore has a different set of allocations outstanding when it does. A
 * rejection must stay a rejection under injection right up until the
 * allocation that fails is the one that would have built the offending
 * component -- so either code is acceptable here, and nothing may leak.
 */
static TamgaErrorCode reject_duplicate_label(void) {
    static const char *const LABELS[] = {"id", "id"};
    static const char *const VALUES[] = {"a", "b"};
    char *fingerprint = NULL;
    TamgaErrorCode status = tamga_fingerprint_compute(LABELS, VALUES, 2u, &fingerprint);

    if (fingerprint != NULL) {
        tamga_string_free(fingerprint);
        return TAMGA_ERR_UNKNOWN;
    }
    return status;
}

TT_TEST(fingerprint_canonicalisation_survives_every_allocation_failure) {
    walk_allocations("tamga_fingerprint_compute", compute_fingerprint, TAMGA_OK);
    walk_allocations("tamga_fingerprint_compute (duplicate label)", reject_duplicate_label,
                     TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT);
}

TT_TEST(wide_object_parsing_survives_every_allocation_failure) {
    walk_allocations("tamga_json_parse (wide object)", parse_wide_object, TAMGA_OK);
}

/*
 * Verifying a signed response, with every allocation failed in turn. Running out
 * of memory is not a forged signature, and an application that reads it as one
 * would refuse a genuine answer under memory pressure. The inputs are the first
 * golden vector (a request with a body), copied into static buffers BEFORE the
 * walk so that parsing the vector file is not part of what is counted.
 */
static char g_sig_envelope[32768];
static char g_sig_expected_body[8192];
static char g_sig_request_body[2048];
static char g_sig_url[512];
static char g_sig_nonce[128];
static char g_sig_key[KEY_CAP];

static TamgaErrorCode verify_signed_response(void) {
    TamgaSigningKeySet *keys = NULL;
    TamgaSignedRequest request;
    TamgaSignedResponse response;
    char *body = NULL;
    size_t body_len = 0u;
    TamgaErrorCode status = tamga_signing_key_set_new(&keys);

    if (status == TAMGA_OK) {
        status = tamga_signing_key_set_add_public_key(keys, g_sig_key);
    }
    if (status == TAMGA_OK) {
        request.method = "POST";
        request.url = g_sig_url;
        request.nonce = g_sig_nonce;
        request.body = g_sig_request_body;
        request.body_len = strlen(g_sig_request_body);
        response.status = 200;
        response.body = g_sig_envelope;
        response.body_len = strlen(g_sig_envelope);
        status = tamga_response_signature_verify(keys, true, &request, &response, &body, &body_len);
    }
    if (status == TAMGA_OK && (body == NULL || strcmp(body, g_sig_expected_body) != 0)) {
        status = TAMGA_ERR_UNKNOWN;
    }
    if (status == TAMGA_ERR_RESPONSE_SIGNATURE_INVALID) {
        status = TAMGA_ERR_UNKNOWN; /* an allocation failure is never a forgery */
    }
    tamga_free(body);
    tamga_signing_key_set_free(keys);
    return status;
}

static void copy_into(char *out, size_t cap, const char *text) {
    (void)snprintf(out, cap, "%s", (text != NULL) ? text : "");
}

TT_TEST(signed_response_verification_survives_every_allocation_failure) {
    static char text[262144];
    const char *error = NULL;
    size_t len = tt_read_fixture("vectors/response-signature.json", (unsigned char *)text,
                                 sizeof(text) - 1u);
    TamgaJson *vectors = (len == (size_t)-1) ? NULL : tamga_json_parse(text, len, &error);
    const TamgaJson *entry = tamga_json_array_at(tamga_json_object_get(vectors, "cases"), 0u);
    const TamgaJson *request = tamga_json_object_get(entry, "request");
    const TamgaJson *response = tamga_json_object_get(entry, "response");
    const char *accept = tamga_json_as_string(
        tamga_json_object_get(tamga_json_object_get(request, "headers"), "Tamga-Accept-Signature"),
        NULL);
    char url[512];

    TT_ASSERT_NOT_NULL(vectors);
    TT_ASSERT_NOT_NULL(accept);
    TT_ASSERT_NOT_NULL(tamga_json_object_get(request, "body"));
    (void)snprintf(url, sizeof(url), "https://api.tamga.sh%s",
                   tamga_json_as_string(tamga_json_object_get(request, "path"), NULL));
    copy_into(g_sig_url, sizeof(g_sig_url), url);
    copy_into(g_sig_nonce, sizeof(g_sig_nonce), strstr(accept, "nonce=\"") + 7);
    g_sig_nonce[strlen(g_sig_nonce) - 1u] = '\0';
    copy_into(g_sig_request_body, sizeof(g_sig_request_body),
              tamga_json_as_string(tamga_json_object_get(request, "body"), NULL));
    copy_into(g_sig_envelope, sizeof(g_sig_envelope),
              tamga_json_as_string(tamga_json_object_get(response, "envelope"), NULL));
    copy_into(g_sig_expected_body, sizeof(g_sig_expected_body),
              tamga_json_as_string(tamga_json_object_get(response, "body"), NULL));
    copy_into(g_sig_key, sizeof(g_sig_key),
              tamga_json_as_string(tamga_json_object_get(vectors, "public_key_b64"), NULL));
    tamga_json_free(vectors);

    walk_allocations("tamga_response_signature_verify", verify_signed_response, TAMGA_OK);
}

TT_TEST(key_set_construction_survives_every_allocation_failure) {
    int written = snprintf(
        g_key_set_document, sizeof(g_key_set_document),
        "{\"data\":["
        "{\"type\":\"signing-keys\",\"id\":\"%s\",\"attributes\":{\"algorithm\":\"ml_dsa_87\","
        "\"publicKey\":\"%s\",\"status\":\"retired\",\"created\":\"2026-01-01T00:00:00Z\"}},"
        "{\"type\":\"signing-keys\",\"id\":\"%s\",\"attributes\":{\"algorithm\":\"ml_dsa_87\","
        "\"publicKey\":\"%s\",\"status\":\"active\",\"created\":\"2026-06-01T00:00:00Z\"}}"
        "]}",
        g_kid_a, g_key_a, g_kid_b, g_key_b);

    TT_ASSERT(written > 0 && (size_t)written < sizeof(g_key_set_document));
    g_key_set_document_len = (size_t)written;
    walk_allocations("tamga_signing_key_set_add_json", build_key_set_from_json, TAMGA_OK);
}

TT_TEST(key_set_verification_survives_every_allocation_failure) {
    TT_ASSERT(g_key_set_document_len > 0u); /* built by the test above */
    TT_ASSERT(load_hardening("lic_plain.lic"));
    walk_allocations("tamga_license_file_verify_at_with_key_set", verify_licence_file_with_key_set,
                     TAMGA_OK);
}

/* --- the HTTP request builders --------------------------------------------
 *
 * These build a JSON:API body out of several separately allocated objects
 * before handing any of them to a parent, which is exactly the shape that
 * leaked in tamga_proof_build_payload -- and the shape is repeated in eight
 * more endpoints. The transport below always succeeds, so the only thing
 * that can fail during these walks is an allocation.
 */
/* The scripted reply. A non-2xx one matters as much as a 2xx: the error path
 * reads response->json to pull the JSON:API `code` out, so an allocation
 * failure there would fall back to a generic TAMGA_ERR_API and lose the
 * specific error the server actually sent. */
static int g_reply_status = 200;
static const char *g_reply_body = "{\"data\":{\"id\":\"01926b3e-0000-7000-8000-000000000002\"}}";

/*
 * A scripted reply sequence, for the operations that make more than one
 * request. The composites are exactly where an allocation failure part-way
 * through can strand the response from an earlier leg, so they have to be
 * walkable -- and that needs each leg to get its own answer.
 *
 * Empty means "answer every call with g_reply_status/g_reply_body"; the last
 * scripted entry repeats, so a script only has to cover the interesting
 * prefix.
 */
#define SCRIPT_MAX 4
static struct {
    int status;
    const char *body;
} g_script[SCRIPT_MAX];
static size_t g_script_len;
static size_t g_script_pos;

static bool always_ok_perform(void *user_data, const char *method, const char *url,
                              const char *const *header_names, const char *const *header_values,
                              uintptr_t header_count, const char *body, uintptr_t body_len,
                              unsigned int timeout_ms, TamgaHttpResult *result) {
    int status = g_reply_status;
    const char *reply = g_reply_body;

    (void)user_data;
    (void)method;
    (void)url;
    (void)header_names;
    (void)header_values;
    (void)header_count;
    (void)body;
    (void)body_len;
    (void)timeout_ms;

    if (g_script_len > 0u) {
        size_t index = (g_script_pos < g_script_len) ? g_script_pos : (g_script_len - 1u);
        status = g_script[index].status;
        reply = g_script[index].body;
        g_script_pos++;
    }
    tamga_http_result_set_status(result, status);
    return tamga_http_result_set_body(result, reply, (uintptr_t)strlen(reply));
}

static void script_reset(void) {
    g_script_len = 0u;
    g_script_pos = 0u;
}

static void script_add(int status, const char *body) {
    if (g_script_len < SCRIPT_MAX) {
        g_script[g_script_len].status = status;
        g_script[g_script_len].body = body;
        g_script_len++;
    }
}

static TamgaClient *g_client;

/* Builds a client without counting its allocations against the walk, so a
 * walk measures only the operation under test. */
static bool open_client(void) {
    tamga_client_free(g_client);
    g_client = NULL;
    /* Each run of an op replays the same script from the top. */
    g_script_pos = 0u;
    if (tamga_client_new("01926b3e-0000-7000-8000-0000000000aa", "api.tamga.sh", &g_client) !=
        TAMGA_OK) {
        return false;
    }
    if (tamga_client_set_auth(g_client, TAMGA_AUTH_BEARER, "tok-abc123", NULL) != TAMGA_OK) {
        return false;
    }
    return tamga_client_set_transport(g_client, always_ok_perform, NULL, NULL) == TAMGA_OK;
}

/*
 * A TAMGA_OK from any of these must come with a usable response.
 *
 * The mock always replies with the same well-formed JSON, so if the call
 * succeeded, response->json parsed. A NULL tree behind a TAMGA_OK is the
 * failure mode this guards: every accessor built on it reads NULL as "the
 * field was absent" and answers false, so the caller is told a valid licence
 * is invalid, with the server's real answer still unread in the body. The
 * walk exercised that path from the day it was written and could not see it,
 * because it only checked the return code.
 */
static TamgaErrorCode response_must_be_usable(TamgaErrorCode status, TamgaResponse *response) {
    /* The parsed tree, not tamga_response_json() -- that returns the raw body
     * text, which is present either way and would prove nothing. */
    if (status == TAMGA_OK && (response == NULL || response->json == NULL)) {
        return TAMGA_ERR_INVALID_JSON; /* neither expected code: the walk fails */
    }
    return status;
}

static TamgaErrorCode create_machine(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status = tamga_client_create_machine(
        g_client, "01926b3e-0000-7000-8000-0000000000bb", "fingerprint-1",
        "{\"name\":\"a-name\",\"cores\":4,\"metadata\":{\"seat\":1}}", &response);
    status = response_must_be_usable(status, response);
    tamga_response_free(response);
    return status;
}

static TamgaErrorCode check_out_license(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status = tamga_client_check_out_license_json(
        g_client, "01926b3e-0000-7000-8000-0000000000bb", true, 3600, &response);
    status = response_must_be_usable(status, response);
    tamga_response_free(response);
    return status;
}

static TamgaErrorCode validate_by_id(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status =
        tamga_client_validate_by_id(g_client, "01926b3e-0000-7000-8000-0000000000bb",
                                    "{\"product\":\"x\"}", false, NULL, &response);
    status = response_must_be_usable(status, response);
    tamga_response_free(response);
    return status;
}

/*
 * Models a caller written against 1.3.0: it does NOT free `*out_response` on
 * a failed activation, because in 1.3.0 that pointer was always NULL there.
 *
 * That contract is preserved for every creation failure except the five
 * create-time limit codes, so this must strand nothing. If
 * tamga_client_activate_machine() were widened to hand its creation response
 * back on any failure, this op would leak one response per call and the walk
 * below would report it -- which is the whole point of writing it this way.
 * LeakSanitizer would catch it too, but it is unsupported on macOS, so this
 * counter is the check that actually runs everywhere.
 */
static TamgaErrorCode activate_machine_conflict_without_freeing(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status =
        tamga_client_activate_machine(g_client, "01926b3e-0000-7000-8000-0000000000bb",
                                      "fingerprint-1", NULL, NULL, true, &response);

    if (status != TAMGA_ERR_OUT_OF_MEMORY && response != NULL) {
        /* Deliberately not freed -- see above. Returning a code the walk does
         * not expect is how the assertion fails loudly rather than by
         * stranding a block a later reset would forget about. */
        return TAMGA_ERR_UNKNOWN;
    }
    return status;
}

/*
 * The other half: on a create-time limit the response IS handed back, so
 * ownership genuinely transfers and a single free has to balance it exactly
 * -- no leak, and no double free when an allocation failed part-way through
 * building it.
 */
static TamgaErrorCode activate_machine_limit_and_free(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status =
        tamga_client_activate_machine(g_client, "01926b3e-0000-7000-8000-0000000000bb",
                                      "fingerprint-1", NULL, NULL, true, &response);

    tamga_response_free(response);
    return status;
}

#define ALLOC_LICENSE_ID "01926b3e-0000-7000-8000-0000000000bb"
#define ALLOC_MACHINE_ID "01926b3e-0000-7000-8000-000000000002"
#define ALLOC_PRODUCT_ID "01926b3e-0000-7000-8000-000000000006"
#define ALLOC_PROCESS_ID "01926b3e-0000-7000-8000-000000000003"
#define ALLOC_ARTIFACT_ID "01926b3e-0000-7000-8000-000000000007"
#define ALLOC_RELEASE_ID "01926b3e-0000-7000-8000-000000000008"

/* One page holding the machine the lookups below are asked for. */
#define ALLOC_MACHINE_PAGE                                                                         \
    "{\"data\":[{\"id\":\"" ALLOC_MACHINE_ID "\","                                                 \
    "\"attributes\":{\"fingerprint\":\"fingerprint-1\"}}],"                                        \
    "\"meta\":{\"page\":{\"number\":1,\"size\":100,\"total\":1,\"totalPages\":1}}}"

#define ALLOC_CONFLICT                                                                             \
    "{\"errors\":[{\"status\":\"409\",\"code\":\"FINGERPRINT_TAKEN\","                             \
    "\"title\":\"Conflict\",\"detail\":\"already activated\"}]}"

#define ALLOC_VALIDATION "{\"data\":{},\"meta\":{\"valid\":true,\"code\":\"VALID\"}}"

#define ALLOC_ARTIFACT                                                                             \
    "{\"data\":{\"type\":\"artifacts\",\"id\":\"" ALLOC_ARTIFACT_ID "\",\"attributes\":{"          \
    "\"filename\":\"app.dmg\",\"filetype\":\"dmg\",\"filesize\":10,\"checksum\":null,"             \
    "\"platform\":\"macos\",\"arch\":\"arm64\",\"signature\":null,\"status\":\"UPLOADED\","        \
    "\"metadata\":{},\"redirectUrl\":\"https://storage.example.com/o\","                           \
    "\"created\":\"2026-08-01T10:00:00Z\",\"updated\":\"2026-08-01T10:00:00Z\"}}}"

static TamgaErrorCode update_machine(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status = tamga_client_update_machine(
        g_client, ALLOC_MACHINE_ID,
        "{\"hostname\":\"build-02\",\"cores\":8,\"metadata\":{\"a\":1}}", &response);
    status = response_must_be_usable(status, response);
    tamga_response_free(response);
    return status;
}

static TamgaErrorCode list_machines(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status = tamga_client_list_machines(g_client, ALLOC_LICENSE_ID, "fingerprint-1",
                                                       1u, 100u, &response);
    status = response_must_be_usable(status, response);
    tamga_response_free(response);
    return status;
}

static TamgaErrorCode check_upgrade(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status =
        tamga_client_check_upgrade(g_client, ALLOC_PRODUCT_ID, "darwin-aarch64", "dmg", "1.2.0",
                                   "beta", ">=1.2, <2", &response);
    status = response_must_be_usable(status, response);
    tamga_response_free(response);
    return status;
}

/*
 * The download builder allocates twice -- a path and a query -- and the second
 * failing after the first succeeded is the shape that leaks. A reply that is
 * reported as anything other than OUT_OF_MEMORY would mean an allocation
 * failure had been turned into a verdict about the artifact.
 */
static TamgaErrorCode get_artifact_download_url(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status =
        tamga_client_get_artifact_download_url(g_client, ALLOC_ARTIFACT_ID, 3600u, &response);
    status = response_must_be_usable(status, response);
    tamga_response_free(response);
    return status;
}

static TamgaErrorCode list_release_artifacts(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status = tamga_client_list_release_artifacts(g_client, ALLOC_RELEASE_ID, 10u,
                                                                ALLOC_ARTIFACT_ID, &response);
    status = response_must_be_usable(status, response);
    tamga_response_free(response);
    return status;
}

static TamgaErrorCode health(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status = tamga_client_health(g_client, &response);
    status = response_must_be_usable(status, response);
    tamga_response_free(response);
    return status;
}

static TamgaErrorCode delete_process(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status = tamga_client_delete_process(g_client, ALLOC_PROCESS_ID, &response);
    status = response_must_be_usable(status, response);
    tamga_response_free(response);
    return status;
}

/*
 * The lookup behind the idempotent activation, walked on its own.
 *
 * A TAMGA_OK carrying no id would mean an allocation failure had been turned
 * into "this machine is not activated" -- and the caller above reads that as
 * "the fingerprint belongs to another licence", which is a wrong and
 * unactionable answer to an out-of-memory. Returning a code the walk does not
 * expect is how that fails loudly.
 */
static TamgaErrorCode find_machine_by_fingerprint(void) {
    char *machine_id = NULL;
    TamgaErrorCode status = tamga_client_find_machine_by_fingerprint(g_client, ALLOC_LICENSE_ID,
                                                                     "fingerprint-1", &machine_id);
    if (status == TAMGA_OK && machine_id == NULL) {
        return TAMGA_ERR_NOT_FOUND;
    }
    tamga_string_free(machine_id);
    return status;
}

/*
 * Three requests in one call -- create (409), lookup, validate -- so an
 * allocation failure can land between any two of them with an earlier leg's
 * response still outstanding. That is the shape the counter below exists to
 * catch.
 */
static TamgaErrorCode activate_machine_idempotent(void) {
    TamgaResponse *response = NULL;
    TamgaErrorCode status = tamga_client_activate_machine_idempotent(
        g_client, ALLOC_LICENSE_ID, "fingerprint-1", NULL, NULL, true, &response);

    tamga_response_free(response);
    return status;
}

TT_TEST(the_added_endpoints_survive_every_allocation_failure) {
    static const struct {
        const char *label;
        AllocOp op;
        int reply_status;
        const char *reply_body;
        TamgaErrorCode expected;
        const char *script[3];
        int script_status[3];
    } CASES[] = {
        {"tamga_client_update_machine",
         update_machine,
         200,
         "{\"data\":{\"id\":\"" ALLOC_MACHINE_ID "\"}}",
         TAMGA_OK,
         {NULL, NULL, NULL},
         {0, 0, 0}},
        {"tamga_client_list_machines",
         list_machines,
         200,
         ALLOC_MACHINE_PAGE,
         TAMGA_OK,
         {NULL, NULL, NULL},
         {0, 0, 0}},
        {"tamga_client_check_upgrade",
         check_upgrade,
         200,
         "{\"data\":{\"id\":\"" ALLOC_MACHINE_ID "\"}}",
         TAMGA_OK,
         {NULL, NULL, NULL},
         {0, 0, 0}},
        {"tamga_client_get_artifact_download_url",
         get_artifact_download_url,
         200,
         ALLOC_ARTIFACT,
         TAMGA_OK,
         {NULL, NULL, NULL},
         {0, 0, 0}},
        {"tamga_client_list_release_artifacts",
         list_release_artifacts,
         200,
         "{\"data\":[]}",
         TAMGA_OK,
         {NULL, NULL, NULL},
         {0, 0, 0}},
        {"tamga_client_health",
         health,
         200,
         "{\"status\":\"ok\",\"version\":\"0.1.0\",\"uptime_secs\":42}",
         TAMGA_OK,
         {NULL, NULL, NULL},
         {0, 0, 0}},
        {"tamga_client_delete_process",
         delete_process,
         200,
         "{\"data\":{\"id\":\"" ALLOC_PROCESS_ID "\"}}",
         TAMGA_OK,
         {NULL, NULL, NULL},
         {0, 0, 0}},
        {"tamga_client_find_machine_by_fingerprint",
         find_machine_by_fingerprint,
         200,
         ALLOC_MACHINE_PAGE,
         TAMGA_OK,
         {NULL, NULL, NULL},
         {0, 0, 0}},
        {"tamga_client_activate_machine_idempotent",
         activate_machine_idempotent,
         0,
         NULL,
         TAMGA_OK,
         {ALLOC_CONFLICT, ALLOC_MACHINE_PAGE, ALLOC_VALIDATION},
         {409, 200, 200}},
    };
    size_t i;

    for (i = 0u; i < (sizeof(CASES) / sizeof(CASES[0])); i++) {
        unsigned long total;
        unsigned long n;
        size_t leg;

        script_reset();
        for (leg = 0u; leg < 3u; leg++) {
            if (CASES[i].script[leg] != NULL) {
                script_add(CASES[i].script_status[leg], CASES[i].script[leg]);
            }
        }
        g_reply_status = CASES[i].reply_status;
        g_reply_body = CASES[i].reply_body;

        TT_ASSERT(open_client());
        tamga_test_alloc_reset();
        if (CASES[i].op() != CASES[i].expected) {
            tt_failures_++;
            (void)fprintf(stderr, "FAIL %s: %s did not succeed before any injection\n", tt_current_,
                          CASES[i].label);
            continue;
        }
        total = tamga_test_alloc_calls;
        TT_ASSERT(total > 0uL);

        for (n = 1uL; n <= total; n++) {
            TamgaErrorCode status;
            unsigned long live_before;

            TT_ASSERT(open_client());
            tamga_test_alloc_reset();
            live_before = tamga_test_alloc_live;
            tamga_test_alloc_fail_at = n;
            status = CASES[i].op();

            if (status != CASES[i].expected && status != TAMGA_ERR_OUT_OF_MEMORY) {
                tt_failures_++;
                (void)fprintf(stderr, "FAIL %s: %s returned %s when allocation %lu of %lu failed\n",
                              tt_current_, CASES[i].label, tamga_error_name(status), n, total);
                break;
            }
            if (tamga_test_alloc_live != live_before) {
                tt_failures_++;
                (void)fprintf(
                    stderr, "FAIL %s: %s leaked %lu block(s) when allocation %lu of %lu failed\n",
                    tt_current_, CASES[i].label, tamga_test_alloc_live - live_before, n, total);
                break;
            }
        }
        tamga_test_alloc_reset();
    }
    script_reset();
    tamga_client_free(g_client);
    g_client = NULL;
}

TT_TEST(request_builders_survive_every_allocation_failure) {
    /* The last case is a non-2xx reply, and its expected outcome is the
     * specific error the server sent, not TAMGA_OK. Falling back to the
     * generic TAMGA_ERR_API would mean an allocation failure had swallowed
     * the JSON:API `code` -- the same defect as the 2xx case, one branch
     * over, and previously untested on this side. */
    static const struct {
        const char *label;
        AllocOp op;
        int reply_status;
        const char *reply_body;
        TamgaErrorCode expected;
    } CASES[] = {
        {"tamga_client_create_machine", create_machine, 200,
         "{\"data\":{\"id\":\"01926b3e-0000-7000-8000-000000000002\"}}", TAMGA_OK},
        {"tamga_client_check_out_license_json", check_out_license, 200,
         "{\"data\":{\"id\":\"01926b3e-0000-7000-8000-000000000002\"}}", TAMGA_OK},
        {"tamga_client_validate_by_id", validate_by_id, 200,
         "{\"data\":{\"id\":\"01926b3e-0000-7000-8000-000000000002\"}}", TAMGA_OK},
        {"tamga_client_validate_by_id (422)", validate_by_id, 422,
         "{\"errors\":[{\"status\":\"422\",\"code\":\"DATASET_INVALID\","
         "\"title\":\"Unprocessable\",\"detail\":\"dataset must be an object\"}]}",
         TAMGA_ERR_DATASET_INVALID},
        /* The two activate_machine creation-failure shapes. They differ only
         * in whether the response comes back, which is exactly the contract
         * these two ops assert from opposite sides. */
        {"tamga_client_activate_machine (409, caller frees nothing)",
         activate_machine_conflict_without_freeing, 409,
         "{\"errors\":[{\"status\":\"409\",\"code\":\"FINGERPRINT_TAKEN\","
         "\"title\":\"Conflict\",\"detail\":\"fingerprint is already taken\"}]}",
         TAMGA_ERR_FINGERPRINT_TAKEN},
        {"tamga_client_activate_machine (422 limit, caller frees)", activate_machine_limit_and_free,
         422,
         "{\"errors\":[{\"status\":\"422\",\"code\":\"MACHINE_LIMIT_EXCEEDED\","
         "\"title\":\"Unprocessable\",\"detail\":\"machine limit exceeded\"}]}",
         TAMGA_ERR_MACHINE_LIMIT_EXCEEDED},
    };
    size_t i;

    for (i = 0u; i < (sizeof(CASES) / sizeof(CASES[0])); i++) {
        unsigned long total;
        unsigned long n;

        g_reply_status = CASES[i].reply_status;
        g_reply_body = CASES[i].reply_body;

        TT_ASSERT(open_client());
        tamga_test_alloc_reset();
        if (CASES[i].op() != CASES[i].expected) {
            tt_failures_++;
            (void)fprintf(stderr, "FAIL %s: %s did not succeed before any injection\n", tt_current_,
                          CASES[i].label);
            continue;
        }
        total = tamga_test_alloc_calls;
        TT_ASSERT(total > 0uL);

        for (n = 1uL; n <= total; n++) {
            TamgaErrorCode status;
            unsigned long live_before;

            /* The client is rebuilt outside the counted region, so its own
             * allocations neither shift the injection index nor show up as
             * outstanding blocks belonging to the operation. */
            TT_ASSERT(open_client());
            tamga_test_alloc_reset();
            live_before = tamga_test_alloc_live;
            tamga_test_alloc_fail_at = n;
            status = CASES[i].op();

            if (status != CASES[i].expected && status != TAMGA_ERR_OUT_OF_MEMORY) {
                tt_failures_++;
                (void)fprintf(stderr, "FAIL %s: %s returned %s when allocation %lu of %lu failed\n",
                              tt_current_, CASES[i].label, tamga_error_name(status), n, total);
                break;
            }
            if (tamga_test_alloc_live != live_before) {
                tt_failures_++;
                (void)fprintf(
                    stderr, "FAIL %s: %s leaked %lu block(s) when allocation %lu of %lu failed\n",
                    tt_current_, CASES[i].label, tamga_test_alloc_live - live_before, n, total);
                break;
            }
        }
        tamga_test_alloc_reset();
    }
    tamga_client_free(g_client);
    g_client = NULL;
}

/*
 * Hardware fingerprint detection, with every allocation failed in turn.
 *
 * The property is stricter than "no crash, no leak". Values are heap-allocated, so a
 * failed allocation inside a reader looks like a failed read -- and a detector that
 * took it for one would move on to the NEXT source and succeed with it: the same
 * machine, a different fingerprint, from a transient shortage of memory. So a run
 * with an allocation failed must either produce EXACTLY the fingerprint of the
 * unperturbed run or report TAMGA_ERR_OUT_OF_MEMORY -- nothing else, and above all
 * not a fingerprint from a weaker source.
 *
 * Two walks: readers that go through the normalisers (a disk serial, a MAC), and a
 * reader that goes through the SMBIOS walker and the Windows serial fallback.
 */
static const char HW_NS[] = "01926b3e-0000-7000-8000-0000000000aa";
static char g_hw_reference[TAMGA_FINGERPRINT_SIZE];

static tamga_hw_reason hw_normaliser_reader(void *ctx, tamga_hw_source source, TamgaHwValue *out) {
    static const unsigned char MAC[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

    (void)ctx;
    if (source == TAMGA_HW_SOURCE_BOOT_DISK_SERIAL) {
        return tamga_hw_normalise(TAMGA_HW_KIND_SERIAL, (const unsigned char *)"  WD-WX123456  ",
                                  14u, out);
    }
    return tamga_hw_normalise(TAMGA_HW_KIND_MAC_BYTES, MAC, sizeof(MAC), out);
}

/* One type-1 structure whose serial (string 1) is "SYS-SERIAL-1". */
static tamga_hw_reason hw_smbios_reader(void *ctx, tamga_hw_source source, TamgaHwValue *out) {
    unsigned char table[27 + 14];
    TamgaHwSmbiosResult result;
    tamga_hw_reason reason;

    (void)ctx;
    if (source != TAMGA_HW_SOURCE_SMBIOS_SERIAL) {
        static const unsigned char MAC[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

        return tamga_hw_normalise(TAMGA_HW_KIND_MAC_BYTES, MAC, sizeof(MAC), out);
    }
    memset(table, 0, sizeof(table));
    table[0] = 1u;  /* type 1 */
    table[1] = 27u; /* formatted length */
    table[7] = 1u;  /* serial is string 1 */
    memcpy(table + 27, "SYS-SERIAL-1\0\0", 14u);
    memset(&result, 0, sizeof(result));
    tamga_hw_smbios_extract(2u, 6u, table, sizeof(table), &result);
    reason = tamga_hw_serial_fallback(&result.system_serial, &result.board_serial, out);
    if (reason == TAMGA_HW_OK && strcmp(out->text, "SYS-SERIAL-1") != 0) {
        reason = TAMGA_HW_REASON_IO_ERROR; /* the walker did not read what was there */
    }
    tamga_hw_smbios_result_wipe(&result);
    return reason;
}

static TamgaErrorCode hw_detect_with(TamgaHwReadFn reader, const tamga_hw_source *order) {
    tamga_hw_fingerprint fp;
    TamgaErrorCode status;

    tamga_hw_fingerprint_init(&fp);
    status = tamga_hw_detect_with(reader, NULL, order, 2u, HW_NS, NULL, &fp, NULL);
    if (status == TAMGA_OK) {
        /* The first source of the order is the one that has a value, so any success
         * from the second is a fall-through. */
        if (fp.source != order[0]) {
            return TAMGA_ERR_UNKNOWN;
        }
        if (g_hw_reference[0] == '\0') {
            memcpy(g_hw_reference, fp.value, sizeof(g_hw_reference));
        } else if (strcmp(g_hw_reference, fp.value) != 0) {
            /* A different machine identity from a transient failure: the defect. */
            return TAMGA_ERR_UNKNOWN;
        }
    }
    return status;
}

static TamgaErrorCode hw_detect_normalisers(void) {
    static const tamga_hw_source ORDER[2] = {TAMGA_HW_SOURCE_BOOT_DISK_SERIAL,
                                             TAMGA_HW_SOURCE_PERMANENT_MAC};
    return hw_detect_with(hw_normaliser_reader, ORDER);
}

static TamgaErrorCode hw_detect_smbios(void) {
    static const tamga_hw_source ORDER[2] = {TAMGA_HW_SOURCE_SMBIOS_SERIAL,
                                             TAMGA_HW_SOURCE_PERMANENT_MAC};
    return hw_detect_with(hw_smbios_reader, ORDER);
}

TT_TEST(hardware_detection_never_falls_to_a_weaker_source_when_an_allocation_fails) {
    memset(g_hw_reference, 0, sizeof(g_hw_reference));
    walk_allocations("detect (normalisers)", hw_detect_normalisers, TAMGA_OK);
    memset(g_hw_reference, 0, sizeof(g_hw_reference));
    walk_allocations("detect (SMBIOS walker and serial fallback)", hw_detect_smbios, TAMGA_OK);
}

/* --- offline activation: request, state, bundle and activator ---------------------------
 *
 * Setup goes through the library's own allocator, so it runs paused: an injected
 * failure must land on the call under test, not on the fixture. */

static void alloc_pause(void) {
    tamga_test_alloc_paused = 1;
}

static void alloc_resume(void) {
    tamga_test_alloc_paused = 0;
}

/* Allocations failed per activator operation unless the walk is made exhaustive. */
#define WALK_BUDGET 120uL

#define WALK_ACCOUNT "01936f3e-0000-7000-8000-00000000a001"
#define WALK_PRODUCT "01936f3e-0000-7000-8000-00000000d001"
#define WALK_LICENCE "01936f3e-0000-7000-8000-00000000b001"
#define WALK_MACHINE "01936f3e-0000-7000-8000-00000000c001"
#define WALK_JTI_1 "01936f3e-0000-7000-8000-00000000f001"
#define WALK_JTI_2 "01936f3e-0000-7000-8000-00000000f002"
#define WALK_FINGERPRINT "alloc-walk-fingerprint"
#define WALK_SDK "tamga-c/alloc-walk"

static TamgaErrorCode first_failure(TamgaErrorCode current, TamgaErrorCode next) {
    return current != TAMGA_OK ? current : next;
}

static TamgaOfflineMachineInfo walk_machine_info(void) {
    TamgaOfflineMachineInfo info;

    tamga_offline_machine_info_init(&info);
    info.name = "build agent";
    info.hostname = "agent-01";
    info.platform = "linux";
    info.has_cores = true;
    info.cores = 8;
    info.has_memory = true;
    info.memory = 16384;
    info.has_disk = true;
    info.disk = 512000;
    return info;
}

static TamgaOfflineRequestInputs walk_request_inputs(const TamgaOfflineMachineInfo *machine,
                                                     const char *nonce) {
    TamgaOfflineRequestInputs in;

    memset(&in, 0, sizeof(in));
    in.kind = TAMGA_OFFLINE_RENEW;
    in.account_id = WALK_ACCOUNT;
    in.product_id = WALK_PRODUCT;
    in.license_id = WALK_LICENCE;
    in.machine_id = WALK_MACHINE;
    in.fingerprint = WALK_FINGERPRINT;
    in.scheme = "tamga-hw-v1";
    in.source = "dmi";
    in.machine = machine;
    in.nonce = nonce;
    in.iat = 1764460800;
    in.sdk = WALK_SDK;
    return in;
}

static TamgaErrorCode op_request_encode(void) {
    TamgaOfflineMachineInfo machine = walk_machine_info();
    char nonce[TAMGA_OFFLINE_NONCE_LEN + 1u];
    TamgaOfflineRequestInputs in;
    TamgaOfflineRequest *request = NULL;
    TamgaErrorCode code;

    alloc_pause();
    code = tamga_offline_new_nonce(nonce);
    alloc_resume();
    if (code != TAMGA_OK) {
        return code;
    }
    in = walk_request_inputs(&machine, nonce);
    code = tamga_offline_request_encode(&in, "https://tamga.example/offline", &request);
    if (code == TAMGA_OK && (request == NULL || tamga_offline_request_text(request) == NULL)) {
        code = TAMGA_ERR_STATE_BACKEND;
    }
    tamga_offline_request_free(request);
    return code;
}

static TamgaErrorCode op_request_wrap(void) {
    TamgaOfflineMachineInfo machine = walk_machine_info();
    char nonce[TAMGA_OFFLINE_NONCE_LEN + 1u];
    TamgaOfflineRequestInputs in;
    TamgaOfflineRequest *source = NULL;
    TamgaOfflineRequest *wrapped = NULL;
    TamgaErrorCode code;

    alloc_pause();
    code = tamga_offline_new_nonce(nonce);
    in = walk_request_inputs(&machine, nonce);
    code = first_failure(code, tamga_offline_request_encode(&in, NULL, &source));
    alloc_resume();
    if (code != TAMGA_OK) {
        tamga_offline_request_free(source);
        return code;
    }
    code = tamga_offline_request_wrap(TAMGA_OFFLINE_RENEW, tamga_offline_request_text(source),
                                      nonce, WALK_ACCOUNT, WALK_FINGERPRINT,
                                      "https://tamga.example/offline", &wrapped);
    tamga_offline_request_free(wrapped);
    alloc_pause();
    tamga_offline_request_free(source);
    alloc_resume();
    return code;
}

/* A record that uses every member the encoding has. */
static bool walk_fill_state(TamgaOfflineState *state) {
    char nonce[TAMGA_OFFLINE_NONCE_LEN + 1u];
    TamgaOfflinePending pending;
    TamgaOfflineStoredReceipt receipt;
    TamgaOfflineInstalled installed;
    size_t i;

    if (tamga_offline_new_nonce(nonce) != TAMGA_OK) {
        return false;
    }
    memset(&pending, 0, sizeof(pending));
    pending.kind = TAMGA_OFFLINE_RENEW;
    memcpy(pending.nonce, nonce, sizeof(nonce));
    memset(pending.digest, 'a', TAMGA_OFFLINE_DIGEST_LEN);
    pending.created = 1764460800;
    pending.has_license_id = true;
    memcpy(pending.license_id, WALK_LICENCE, sizeof(WALK_LICENCE));
    pending.has_machine_id = true;
    memcpy(pending.machine_id, WALK_MACHINE, sizeof(WALK_MACHINE));
    if (!tamga_offline_state_set_pending(state, &pending, "tor1.pending-request-text")) {
        return false;
    }
    for (i = 0u; i < 2u; i++) {
        memset(&receipt, 0, sizeof(receipt));
        memcpy(receipt.jti, i == 0u ? WALK_JTI_1 : WALK_JTI_2, sizeof(WALK_JTI_1));
        memcpy(receipt.nonce, nonce, sizeof(nonce));
        memset(receipt.digest, 'b', TAMGA_OFFLINE_DIGEST_LEN);
        receipt.created = 1764460800 + (int64_t)i;
        memcpy(receipt.license_id, WALK_LICENCE, sizeof(WALK_LICENCE));
        memcpy(receipt.machine_id, WALK_MACHINE, sizeof(WALK_MACHINE));
        if (!tamga_offline_state_add_receipt(state, &receipt, "tor1.receipt-request-text")) {
            return false;
        }
    }
    memset(&installed, 0, sizeof(installed));
    memcpy(installed.jti, WALK_JTI_1, sizeof(WALK_JTI_1));
    installed.iat = 1764460800;
    installed.has_exp = true;
    installed.exp = 1764460800 + 3600;
    memcpy(installed.license_id, WALK_LICENCE, sizeof(WALK_LICENCE));
    memcpy(installed.machine_id, WALK_MACHINE, sizeof(WALK_MACHINE));
    if (!tamga_offline_state_set_installed(state, &installed, "-----BEGIN-----", 15u)) {
        return false;
    }
    tamga_offline_state_tombstone(state, WALK_JTI_2);
    state->high_water = 1764460900;
    state->writes = 7u;
    return true;
}

static TamgaErrorCode op_state_encode(void) {
    TamgaOfflineState state;
    char *json = NULL;
    size_t json_len = 0u;
    TamgaErrorCode code;

    tamga_offline_state_init(&state);
    alloc_pause();
    code = walk_fill_state(&state) ? TAMGA_OK : TAMGA_ERR_STATE_BACKEND;
    alloc_resume();
    if (code == TAMGA_OK) {
        code = tamga_offline_state_encode(&state, &json, &json_len);
    }
    tamga_secure_free(json, json_len);
    tamga_offline_state_clear(&state);
    return code;
}

static TamgaErrorCode op_state_decode(void) {
    TamgaOfflineState state;
    TamgaOfflineState decoded;
    char *json = NULL;
    size_t json_len = 0u;
    TamgaErrorCode code;

    tamga_offline_state_init(&state);
    tamga_offline_state_init(&decoded);
    alloc_pause();
    code = walk_fill_state(&state) ? TAMGA_OK : TAMGA_ERR_STATE_BACKEND;
    code = first_failure(code, tamga_offline_state_encode(&state, &json, &json_len));
    alloc_resume();
    if (code == TAMGA_OK) {
        code = tamga_offline_state_decode(json, json_len, &decoded);
    }
    tamga_secure_free(json, json_len);
    tamga_offline_state_clear(&state);
    tamga_offline_state_clear(&decoded);
    return code;
}

static TamgaErrorCode op_state_seal(void) {
    TamgaOfflineState state;
    TamgaOfflineSealer sealer;
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    TamgaErrorCode code;

    tamga_offline_state_init(&state);
    alloc_pause();
    code = walk_fill_state(&state) ? TAMGA_OK : TAMGA_ERR_STATE_BACKEND;
    code = first_failure(code, tamga_offline_sealer_init(&sealer, "key", WALK_ACCOUNT, WALK_PRODUCT,
                                                         WALK_FINGERPRINT));
    alloc_resume();
    if (code == TAMGA_OK) {
        code = tamga_offline_seal(&sealer, &state, &sealed, &sealed_len);
    }
    tamga_secure_free(sealed, sealed_len);
    tamga_offline_sealer_wipe(&sealer);
    tamga_offline_state_clear(&state);
    return code;
}

static TamgaErrorCode op_state_unseal(void) {
    TamgaOfflineState state;
    TamgaOfflineState opened;
    TamgaOfflineSealer sealer;
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    TamgaErrorCode code;

    tamga_offline_state_init(&state);
    tamga_offline_state_init(&opened);
    alloc_pause();
    code = walk_fill_state(&state) ? TAMGA_OK : TAMGA_ERR_STATE_BACKEND;
    code = first_failure(code, tamga_offline_sealer_init(&sealer, "key", WALK_ACCOUNT, WALK_PRODUCT,
                                                         WALK_FINGERPRINT));
    code = first_failure(code, tamga_offline_seal(&sealer, &state, &sealed, &sealed_len));
    alloc_resume();
    if (code == TAMGA_OK) {
        code = tamga_offline_unseal(&sealer, sealed, sealed_len, &opened);
    }
    tamga_secure_free(sealed, sealed_len);
    tamga_offline_sealer_wipe(&sealer);
    tamga_offline_state_clear(&state);
    tamga_offline_state_clear(&opened);
    return code;
}

/* The first bundle in the shared vectors that installs, with what its activator
 * needs. The document lives for the whole run and is not part of any walk. */
typedef struct WalkVector {
    TamgaJson *doc;
    const TamgaJson *keys;
    const char *bundle;
    OtIdentity id;
    const char *nonce;
    const char *digest;
    int64_t iat;
} WalkVector;

static WalkVector g_vector;

static bool walk_vector_load(void) {
    const TamgaJson *cases;
    size_t i;

    g_vector.doc = ot_load_json("offline/offline-bundle-v1.json");
    if (g_vector.doc == NULL) {
        return false;
    }
    cases = tamga_json_object_get(g_vector.doc, "cases");
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const TamgaJson *payload = tamga_json_object_get(c, "payload");
        const TamgaJson *attrs =
            tamga_json_object_get(tamga_json_object_get(payload, "data"), "attributes");

        if (strcmp(ot_str(c, "expect"), "ok") != 0 ||
            strcmp(ot_str(attrs, "kind"), "activate") != 0) {
            continue;
        }
        g_vector.keys = tamga_json_object_get(c, "trusted_keys");
        g_vector.bundle = ot_str(c, "bundle");
        g_vector.id.license_key = ot_str(g_vector.doc, "licence_key");
        g_vector.id.fingerprint = ot_str(g_vector.doc, "fingerprint");
        g_vector.id.account_id = ot_str(attrs, "account_id");
        g_vector.id.product_id = ot_str(attrs, "product_id");
        g_vector.nonce = ot_str(attrs, "request_nonce");
        g_vector.digest = ot_str(attrs, "request_digest");
        return tamga_json_as_int(
            tamga_json_object_get(tamga_json_object_get(payload, "meta"), "iat"), &g_vector.iat);
    }
    return false;
}

/* The activator the walks use: a memory backend whose own allocations are not the
 * subject (a real backend's failures are its own to report). */
typedef struct WalkActivator {
    OtMem mem;
    TamgaOfflineStateBackend backend;
    TamgaSigningKeySet *keys;
    TamgaOfflineActivator *act;
    int64_t now;
} WalkActivator;

static WalkActivator g_walk;

static TamgaOfflineStateStatus walk_load(void *user, TamgaOfflineStateResult *result) {
    TamgaOfflineStateStatus status;

    alloc_pause();
    status = ot_mem_load(user, result);
    alloc_resume();
    return status;
}

static int64_t walk_clock(void *user) {
    return *(const int64_t *)user;
}

/* Builds an activator over a fresh memory record; with `pending` the vector's
 * request is already waiting, with `import` its bundle is installed as well. */
static TamgaErrorCode walk_open(bool pending, bool import) {
    TamgaOfflineConfig cfg;
    TamgaOfflineVerified *verified = NULL;
    TamgaErrorCode code;
    size_t i;

    memset(&g_walk, 0, sizeof(g_walk));
    ot_mem_backend(&g_walk.mem, &g_walk.backend);
    g_walk.backend.load = walk_load;
    code = tamga_signing_key_set_new(&g_walk.keys);
    for (i = 0u; code == TAMGA_OK && i < tamga_json_array_len(g_vector.keys); i++) {
        code = tamga_signing_key_set_add_public_key(
            g_walk.keys, tamga_json_as_string(tamga_json_array_at(g_vector.keys, i), NULL));
    }
    if (code != TAMGA_OK) {
        return code;
    }
    g_walk.now = g_vector.iat + 100;
    tamga_offline_config_init(&cfg);
    cfg.license_key = g_vector.id.license_key;
    cfg.fingerprint = g_vector.id.fingerprint;
    cfg.account_id = g_vector.id.account_id;
    cfg.product_id = g_vector.id.product_id;
    cfg.trusted_keys = g_walk.keys;
    cfg.state_backend = &g_walk.backend;
    cfg.clock = walk_clock;
    cfg.clock_user_data = &g_walk.now;
    if (pending || import) {
        OtPendingSeed seed;

        memset(&seed, 0, sizeof(seed));
        seed.kind = TAMGA_OFFLINE_ACTIVATE;
        seed.nonce = g_vector.nonce;
        seed.digest = g_vector.digest;
        seed.created = g_vector.iat - 10;
        if (!ot_seed_pending(&g_walk.mem, &g_vector.id, &seed)) {
            return TAMGA_ERR_STATE_BACKEND;
        }
    }
    code = tamga_offline_activator_new(&cfg, &g_walk.act);
    if (code == TAMGA_OK && import) {
        code = tamga_offline_activator_import_bundle(g_walk.act, g_vector.bundle,
                                                     strlen(g_vector.bundle), &verified);
        tamga_offline_verified_free(verified);
    }
    return code;
}

static void walk_close(void) {
    tamga_offline_activator_free(g_walk.act);
    tamga_signing_key_set_free(g_walk.keys);
    ot_mem_free(&g_walk.mem);
    memset(&g_walk, 0, sizeof(g_walk));
}

static TamgaErrorCode op_bundle_open(void) {
    TamgaSigningKeySet *keys = NULL;
    TamgaOfflineBundle *bundle = NULL;
    TamgaErrorCode code;
    size_t i;

    alloc_pause();
    code = tamga_signing_key_set_new(&keys);
    for (i = 0u; code == TAMGA_OK && i < tamga_json_array_len(g_vector.keys); i++) {
        code = tamga_signing_key_set_add_public_key(
            keys, tamga_json_as_string(tamga_json_array_at(g_vector.keys, i), NULL));
    }
    alloc_resume();
    if (code == TAMGA_OK) {
        code = tamga_offline_bundle_open(g_vector.bundle, strlen(g_vector.bundle), keys,
                                         TAMGA_OFFLINE_KEYS_IMPORT, &bundle);
    }
    tamga_offline_bundle_free(bundle);
    tamga_signing_key_set_free(keys);
    return code;
}

static TamgaErrorCode op_activator_new(void) {
    TamgaErrorCode code;

    alloc_pause();
    code = walk_open(false, false);
    walk_close();
    alloc_resume();
    /* walk_open already built the activator once with injection off; the walk wants
     * the construction itself under injection, so build it again here. */
    {
        TamgaOfflineConfig cfg;
        TamgaOfflineActivator *act = NULL;
        TamgaSigningKeySet *keys = NULL;
        OtMem mem;
        TamgaOfflineStateBackend backend;
        int64_t now = g_vector.iat + 100;
        size_t i;

        memset(&mem, 0, sizeof(mem));
        ot_mem_backend(&mem, &backend);
        alloc_pause();
        code = first_failure(code, tamga_signing_key_set_new(&keys));
        for (i = 0u; code == TAMGA_OK && i < tamga_json_array_len(g_vector.keys); i++) {
            code = tamga_signing_key_set_add_public_key(
                keys, tamga_json_as_string(tamga_json_array_at(g_vector.keys, i), NULL));
        }
        alloc_resume();
        tamga_offline_config_init(&cfg);
        cfg.license_key = g_vector.id.license_key;
        cfg.fingerprint = g_vector.id.fingerprint;
        cfg.account_id = g_vector.id.account_id;
        cfg.product_id = g_vector.id.product_id;
        cfg.trusted_keys = keys;
        cfg.state_backend = &backend;
        cfg.clock = walk_clock;
        cfg.clock_user_data = &now;
        cfg.page_base_url = "https://tamga.example/offline";
        if (code == TAMGA_OK) {
            code = tamga_offline_activator_new(&cfg, &act);
        }
        tamga_offline_activator_free(act);
        tamga_signing_key_set_free(keys);
        ot_mem_free(&mem);
    }
    return code;
}

/* Runs `call` on an activator prepared under pause, then tears it down. */
typedef TamgaErrorCode (*ActivatorCall)(TamgaOfflineActivator *act);

static TamgaErrorCode with_activator(bool pending, bool import, ActivatorCall prepare,
                                     ActivatorCall call) {
    TamgaErrorCode code;

    alloc_pause();
    code = walk_open(pending, import);
    if (code == TAMGA_OK && prepare != NULL) {
        code = prepare(g_walk.act);
    }
    alloc_resume();
    if (code == TAMGA_OK) {
        code = call(g_walk.act);
    }
    alloc_pause();
    walk_close();
    alloc_resume();
    return code;
}

static TamgaErrorCode call_import(TamgaOfflineActivator *act) {
    TamgaOfflineVerified *verified = NULL;
    TamgaErrorCode code = tamga_offline_activator_import_bundle(act, g_vector.bundle,
                                                                strlen(g_vector.bundle), &verified);

    if (code == TAMGA_OK && verified == NULL) {
        code = TAMGA_ERR_STATE_BACKEND;
    }
    tamga_offline_verified_free(verified);
    return code;
}

static TamgaErrorCode call_verify(TamgaOfflineActivator *act) {
    TamgaOfflineVerified *verified = NULL;
    TamgaErrorCode code = tamga_offline_activator_verify_installed(act, &verified);

    if (code == TAMGA_OK && verified == NULL) {
        code = TAMGA_ERR_STATE_BACKEND;
    }
    tamga_offline_verified_free(verified);
    return code;
}

static TamgaErrorCode call_activate_request(TamgaOfflineActivator *act) {
    TamgaOfflineMachineInfo machine = walk_machine_info();
    TamgaOfflineRequest *request = NULL;
    TamgaErrorCode code =
        tamga_offline_activator_create_request(act, TAMGA_OFFLINE_ACTIVATE, &machine, &request);

    tamga_offline_request_free(request);
    return code;
}

static TamgaErrorCode call_renew_request(TamgaOfflineActivator *act) {
    TamgaOfflineRequest *request = NULL;
    TamgaErrorCode code =
        tamga_offline_activator_create_request(act, TAMGA_OFFLINE_RENEW, NULL, &request);

    tamga_offline_request_free(request);
    return code;
}

static TamgaErrorCode call_pending_request(TamgaOfflineActivator *act) {
    TamgaOfflineRequest *request = NULL;
    TamgaErrorCode code = tamga_offline_activator_pending_request(act, &request);

    tamga_offline_request_free(request);
    return code;
}

static TamgaErrorCode call_deactivate(TamgaOfflineActivator *act) {
    TamgaOfflineReceipt *receipt = NULL;
    TamgaErrorCode code = tamga_offline_activator_create_deactivation_receipt(act, &receipt);

    tamga_offline_receipt_free(receipt);
    return code;
}

static TamgaErrorCode prepare_receipt(TamgaOfflineActivator *act) {
    return call_deactivate(act);
}

static TamgaErrorCode prepare_stale_receipt(TamgaOfflineActivator *act) {
    TamgaErrorCode code = call_deactivate(act);

    g_walk.now += 8 * 24 * 60 * 60; /* past the seven-day re-mint */
    return code;
}

static TamgaErrorCode call_receipts(TamgaOfflineActivator *act) {
    TamgaOfflineReceiptList *list = NULL;
    TamgaErrorCode code = tamga_offline_activator_pending_receipts(act, &list);

    if (code == TAMGA_OK && tamga_offline_receipt_list_count(list) != 1u) {
        code = TAMGA_ERR_STATE_BACKEND;
    }
    tamga_offline_receipt_list_free(list);
    return code;
}

static TamgaErrorCode call_clear_receipt(TamgaOfflineActivator *act) {
    TamgaOfflineReceiptList *list = NULL;
    TamgaErrorCode code;
    char jti[64];

    alloc_pause();
    code = tamga_offline_activator_pending_receipts(act, &list);
    if (code == TAMGA_OK && tamga_offline_receipt_list_count(list) == 1u) {
        (void)snprintf(jti, sizeof(jti), "%s",
                       tamga_offline_receipt_jti(tamga_offline_receipt_list_at(list, 0u)));
    } else {
        code = first_failure(code, TAMGA_ERR_STATE_BACKEND);
    }
    tamga_offline_receipt_list_free(list);
    alloc_resume();
    if (code != TAMGA_OK) {
        return code;
    }
    return tamga_offline_activator_clear_deactivation_receipt(act, jti);
}

static TamgaErrorCode call_status(TamgaOfflineActivator *act) {
    TamgaOfflineStatus status = {sizeof(TamgaOfflineStatus),
                                 TAMGA_OFFLINE_STATE_NONE,
                                 TAMGA_OFFLINE_ACTIVATE,
                                 false,
                                 0,
                                 false};
    int64_t trusted = 0;
    TamgaErrorCode code = tamga_offline_activator_status(act, &status);

    return first_failure(code, tamga_offline_activator_trusted_now(act, &trusted));
}

static TamgaErrorCode op_import(void) {
    return with_activator(true, false, NULL, call_import);
}

static TamgaErrorCode op_verify(void) {
    return with_activator(false, true, NULL, call_verify);
}

static TamgaErrorCode op_activate_request(void) {
    return with_activator(false, false, NULL, call_activate_request);
}

static TamgaErrorCode op_renew_request(void) {
    return with_activator(false, true, NULL, call_renew_request);
}

static TamgaErrorCode op_pending_request(void) {
    return with_activator(false, false, call_activate_request, call_pending_request);
}

static TamgaErrorCode op_deactivate(void) {
    return with_activator(false, true, NULL, call_deactivate);
}

static TamgaErrorCode op_receipts(void) {
    return with_activator(false, true, prepare_receipt, call_receipts);
}

static TamgaErrorCode op_receipts_remint(void) {
    return with_activator(false, true, prepare_stale_receipt, call_receipts);
}

static TamgaErrorCode op_clear_receipt(void) {
    return with_activator(false, true, prepare_receipt, call_clear_receipt);
}

static TamgaErrorCode op_status(void) {
    return with_activator(false, true, NULL, call_status);
}

TT_TEST(offline_requests_survive_every_allocation_failure) {
    walk_allocations("tamga_offline_request_encode", op_request_encode, TAMGA_OK);
    walk_allocations("tamga_offline_request_wrap", op_request_wrap, TAMGA_OK);
}

TT_TEST(offline_state_survives_every_allocation_failure) {
    walk_allocations("tamga_offline_state_encode", op_state_encode, TAMGA_OK);
    walk_allocations("tamga_offline_state_decode", op_state_decode, TAMGA_OK);
    walk_allocations("tamga_offline_seal", op_state_seal, TAMGA_OK);
    walk_allocations("tamga_offline_unseal", op_state_unseal, TAMGA_OK);
}

TT_TEST(offline_bundle_open_survives_every_allocation_failure) {
    walk_allocations("tamga_offline_bundle_open", op_bundle_open, TAMGA_OK);
}

TT_TEST(offline_activator_survives_every_allocation_failure) {
    walk_allocations_budget("tamga_offline_activator_new", op_activator_new, TAMGA_OK, WALK_BUDGET);
    walk_allocations_budget("import_bundle", op_import, TAMGA_OK, WALK_BUDGET);
    walk_allocations_budget("verify_installed", op_verify, TAMGA_OK, WALK_BUDGET);
    walk_allocations_budget("create_request (activate)", op_activate_request, TAMGA_OK,
                            WALK_BUDGET);
    walk_allocations_budget("create_request (renew)", op_renew_request, TAMGA_OK, WALK_BUDGET);
    walk_allocations_budget("pending_request", op_pending_request, TAMGA_OK, WALK_BUDGET);
    walk_allocations_budget("create_deactivation_receipt", op_deactivate, TAMGA_OK, WALK_BUDGET);
    walk_allocations_budget("pending_receipts", op_receipts, TAMGA_OK, WALK_BUDGET);
    walk_allocations_budget("pending_receipts (re-mint)", op_receipts_remint, TAMGA_OK,
                            WALK_BUDGET);
    walk_allocations_budget("clear_deactivation_receipt", op_clear_receipt, TAMGA_OK, WALK_BUDGET);
    walk_allocations_budget("status and trusted_now", op_status, TAMGA_OK, WALK_BUDGET);
}

int main(void) {
    if (!load_hardening_keys()) {
        (void)fprintf(stderr, "could not read the hardening keys\n");
        return 1;
    }
    TT_RUN(licence_file_verification_survives_every_allocation_failure);
    TT_RUN(machine_file_verification_survives_every_allocation_failure);
    TT_RUN(offline_proof_verification_survives_every_allocation_failure);
    TT_RUN(wide_object_parsing_survives_every_allocation_failure);
    TT_RUN(signed_response_verification_survives_every_allocation_failure);
    TT_RUN(key_set_construction_survives_every_allocation_failure);
    TT_RUN(key_set_verification_survives_every_allocation_failure);
    TT_RUN(fingerprint_canonicalisation_survives_every_allocation_failure);
    TT_RUN(request_builders_survive_every_allocation_failure);
    TT_RUN(the_added_endpoints_survive_every_allocation_failure);
    TT_RUN(hardware_detection_never_falls_to_a_weaker_source_when_an_allocation_fails);
    if (!walk_vector_load()) {
        (void)fprintf(stderr, "could not load the offline bundle vectors\n");
        return 1;
    }
    TT_RUN(offline_requests_survive_every_allocation_failure);
    TT_RUN(offline_state_survives_every_allocation_failure);
    TT_RUN(offline_bundle_open_survives_every_allocation_failure);
    TT_RUN(offline_activator_survives_every_allocation_failure);
    tamga_json_free(g_vector.doc);
    return TT_SUMMARY();
}
