/*
 * The ML-DSA-87 layer: SPKI validation, the key id, the four context strings
 * and the length and context checks around the vendored verifier.
 *
 * Every key and signature here was made by Python `cryptography`
 * (tests/fixtures/hardening/, tests/fixtures/vectors/) or by the server
 * (tests/fixtures/server-machine-files/), never by this library, which holds
 * no signing code at all.
 */
#include "tamga_test.h"

#include "crypto/ml_dsa.h"
#include "crypto/sha512.h"
#include "tamga.h"
#include "tamga_mem.h"
#include "util/base64.h"
#include "util/hex.h"

#include <string.h>

static const unsigned char SPKI_PREFIX[22] = {0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09,
                                              0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
                                              0x13, 0x03, 0x82, 0x0a, 0x21, 0x00};

static char g_b64[4096];
static unsigned char g_spki[TAMGA_ML_DSA_87_SPKI_LEN];

static bool load_hardening_key(const char *constant) {
    return tt_fixture_string("hardening/constants.txt", constant, g_b64, sizeof(g_b64)) &&
           tamga_ml_dsa_decode_public_key(g_b64, strlen(g_b64), g_spki) == TAMGA_OK;
}

TT_TEST(the_sizes_are_the_fips_204_ones) {
    TT_ASSERT_EQ_SIZE(TAMGA_ML_DSA_87_SPKI_LEN, 2614u);
    TT_ASSERT_EQ_SIZE(TAMGA_ML_DSA_87_SIG_LEN, 4627u);
    TT_ASSERT_EQ_SIZE(TAMGA_ML_DSA_87_PUBLIC_KEY_LEN, TAMGA_ML_DSA_87_SPKI_LEN);
    TT_ASSERT_EQ_SIZE(TAMGA_ML_DSA_87_SIGNATURE_LEN, TAMGA_ML_DSA_87_SIG_LEN);
}

TT_TEST(the_context_strings_are_exact_and_unterminated) {
    static const struct {
        TamgaSigningContext context;
        const char *expected;
    } CASES[] = {
        {TAMGA_SIGNING_CONTEXT_LICENSE_FILE, "tamga/license-file/v1"},
        {TAMGA_SIGNING_CONTEXT_MACHINE_FILE, "tamga/machine-file/v1"},
        {TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF, "tamga/offline-proof/v3"},
        {TAMGA_SIGNING_CONTEXT_VALIDATION_RESPONSE, "tamga/validation-response/v1"},
        {TAMGA_SIGNING_CONTEXT_OFFLINE_BUNDLE, "tamga/offline-bundle/v1"},
    };
    size_t i;

    for (i = 0u; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        size_t len = 99u;
        const char *context = tamga_signing_context_string(CASES[i].context, &len);

        TT_ASSERT_EQ_STR(context, CASES[i].expected);
        TT_ASSERT_EQ_SIZE(len, strlen(CASES[i].expected));
    }
    TT_ASSERT_NULL(tamga_signing_context_string((TamgaSigningContext)99, NULL));
}

TT_TEST(an_spki_is_its_prefix_and_its_length_and_nothing_else) {
    unsigned char spki[TAMGA_ML_DSA_87_SPKI_LEN + 1u];
    size_t i;

    TT_ASSERT(load_hardening_key("public_key_b64"));
    TT_ASSERT_EQ_MEM(g_spki, SPKI_PREFIX, sizeof(SPKI_PREFIX));
    memcpy(spki, g_spki, TAMGA_ML_DSA_87_SPKI_LEN);
    spki[TAMGA_ML_DSA_87_SPKI_LEN] = 0u;

    TT_ASSERT(tamga_ml_dsa_spki_is_valid(spki, TAMGA_ML_DSA_87_SPKI_LEN));
    TT_ASSERT_FALSE(tamga_ml_dsa_spki_is_valid(spki, TAMGA_ML_DSA_87_SPKI_LEN - 1u));
    TT_ASSERT_FALSE(tamga_ml_dsa_spki_is_valid(spki, TAMGA_ML_DSA_87_SPKI_LEN + 1u));
    TT_ASSERT_FALSE(tamga_ml_dsa_spki_is_valid(NULL, TAMGA_ML_DSA_87_SPKI_LEN));
    /* Every byte of the prefix is load-bearing: the OID names the parameter
     * set, and an ML-DSA-65 key has a different one. */
    for (i = 0u; i < sizeof(SPKI_PREFIX); i++) {
        spki[i] ^= 0x01u;
        if (tamga_ml_dsa_spki_is_valid(spki, TAMGA_ML_DSA_87_SPKI_LEN)) {
            TT_FAIL_("prefix byte %zu was not checked", i);
        }
        spki[i] ^= 0x01u;
    }
}

TT_TEST(decoding_a_key_reports_base64_and_length_separately) {
    unsigned char out[TAMGA_ML_DSA_87_SPKI_LEN];
    char *raw_key_b64;

    TT_ASSERT(load_hardening_key("public_key_b64"));
    TT_ASSERT_EQ_INT(tamga_ml_dsa_decode_public_key("not base64!", 11u, out),
                     TAMGA_ERR_INVALID_BASE64);
    /* A 32-byte Ed25519 key, well-formed base64 of the wrong thing. */
    TT_ASSERT_EQ_INT(
        tamga_ml_dsa_decode_public_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 44u, out),
        TAMGA_ERR_LENGTH_INVALID);
    /* The 2592-byte raw key without its SPKI wrapper. */
    raw_key_b64 = tamga_base64_encode_alloc(&g_spki[22], TAMGA_ML_DSA_87_SPKI_LEN - 22u);
    TT_ASSERT_NOT_NULL(raw_key_b64);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_decode_public_key(raw_key_b64, strlen(raw_key_b64), out),
                     TAMGA_ERR_LENGTH_INVALID);
    tamga_string_free(raw_key_b64);
}

TT_TEST(a_public_key_must_carry_its_padding) {
    unsigned char out[TAMGA_ML_DSA_87_SPKI_LEN];
    char *padded;
    size_t len;

    TT_ASSERT(load_hardening_key("public_key_b64"));
    padded = tamga_base64_encode_alloc(g_spki, sizeof(g_spki));
    TT_ASSERT_NOT_NULL(padded);
    len = strlen(padded);
    /* 2614 bytes is 3n+1, so the server's encoding ends in "==". */
    TT_ASSERT(len >= 2u && padded[len - 1u] == '=' && padded[len - 2u] == '=');
    TT_ASSERT_EQ_INT(tamga_ml_dsa_decode_public_key(padded, len, out), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_decode_public_key(padded, len - 2u, out),
                     TAMGA_ERR_INVALID_BASE64);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_decode_public_key(padded, len - 1u, out),
                     TAMGA_ERR_INVALID_BASE64);
    tamga_string_free(padded);
}

/* Each fixture set states the kid of its key; the rule is reproduced for all. */
TT_TEST(the_key_id_is_sha384_over_the_spki_der_truncated_to_eight_bytes) {
    static const struct {
        const char *path;
        const char *key;
        const char *kid;
    } CASES[] = {
        {"hardening/constants.txt", "public_key_b64", "47c1e92a562defc9"},
        {"hardening/constants.txt", "other_public_key_b64", "c868977f10072d0e"},
        {"vectors/offline-proof-v3.json", "public_key_b64", "b3ff80b967190625"},
    };
    size_t i;

    for (i = 0u; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        char kid[TAMGA_KEY_ID_SIZE];

        TT_ASSERT(tt_fixture_string(CASES[i].path, CASES[i].key, g_b64, sizeof(g_b64)));
        TT_ASSERT_EQ_INT(tamga_signing_key_id(g_b64, kid), TAMGA_OK);
        TT_ASSERT_EQ_STR(kid, CASES[i].kid);
        TT_ASSERT_EQ_SIZE(strlen(kid), (size_t)TAMGA_KEY_ID_LENGTH);
    }
}

/*
 * The negative half, which is the one that bites: hashing the base64 TEXT, or
 * the raw key inside the SPKI, gives an equally well-formed sixteen-character
 * id that matches nothing the server issued.
 */
TT_TEST(the_key_id_is_never_over_the_base64_text_or_the_raw_key) {
    TamgaSha512 ctx;
    unsigned char digest[TAMGA_SHA512_DIGEST_LEN];
    char over_text[TAMGA_KEY_ID_SIZE];
    char over_raw[TAMGA_KEY_ID_SIZE];
    char kid[TAMGA_KEY_ID_SIZE];

    TT_ASSERT(load_hardening_key("public_key_b64"));
    tamga_ml_dsa_key_id(g_spki, kid);
    TT_ASSERT_EQ_STR(kid, "47c1e92a562defc9");

    tamga_sha384_init(&ctx);
    tamga_sha512_update(&ctx, g_b64, strlen(g_b64));
    tamga_sha512_final(&ctx, digest);
    tamga_hex_encode(digest, 8u, over_text);
    tamga_sha384_init(&ctx);
    tamga_sha512_update(&ctx, &g_spki[22], TAMGA_ML_DSA_87_SPKI_LEN - 22u);
    tamga_sha512_final(&ctx, digest);
    tamga_hex_encode(digest, 8u, over_raw);

    TT_ASSERT(strcmp(over_text, kid) != 0);
    TT_ASSERT(strcmp(over_raw, kid) != 0);
}

/* A genuine proof signature from the fixtures, verified directly. */
typedef struct Signed {
    char text[16384];
    const char *message;
    size_t message_len;
    unsigned char *signature;
    size_t signature_len;
} Signed;

static bool load_proof(const char *name, Signed *out) {
    char path[128];
    size_t len;
    char *first;
    char *second;

    (void)snprintf(path, sizeof(path), "hardening/%s", name);
    len = tt_read_fixture(path, (unsigned char *)out->text, sizeof(out->text) - 1u);
    if (len == (size_t)-1) {
        return false;
    }
    out->text[len] = '\0';
    first = strchr(out->text, '.');
    second = (first != NULL) ? strchr(first + 1, '.') : NULL;
    if (second == NULL) {
        return false;
    }
    out->message = first + 1;
    out->message_len = (size_t)(second - (first + 1));
    out->signature =
        tamga_base64url_decode_alloc_why(second + 1, strlen(second + 1), &out->signature_len, NULL);
    return out->signature != NULL;
}

TT_TEST(a_genuine_signature_verifies_only_under_its_own_context) {
    static Signed proof;

    TT_ASSERT(load_hardening_key("public_key_b64"));
    TT_ASSERT(load_proof("proof_valid.txt", &proof));
    TT_ASSERT_EQ_SIZE(proof.signature_len, TAMGA_ML_DSA_87_SIG_LEN);

    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki),
                                            TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            proof.signature, proof.signature_len),
                     TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki),
                                            TAMGA_SIGNING_CONTEXT_LICENSE_FILE,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            proof.signature, proof.signature_len),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki),
                                            TAMGA_SIGNING_CONTEXT_VALIDATION_RESPONSE,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            proof.signature, proof.signature_len),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki), (TamgaSigningContext)99,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            proof.signature, proof.signature_len),
                     TAMGA_ERR_SIGNATURE_INVALID);
    tamga_free(proof.signature);
}

TT_TEST(a_signature_of_any_other_length_or_over_other_bytes_is_refused) {
    static Signed proof;
    unsigned char *longer;

    TT_ASSERT(load_hardening_key("public_key_b64"));
    TT_ASSERT(load_proof("proof_valid.txt", &proof));

    /* The vendored verifier takes no length; the wrapper is what refuses a
     * short or long one before it can be read past. */
    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki),
                                            TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            proof.signature, proof.signature_len - 1u),
                     TAMGA_ERR_SIGNATURE_INVALID);
    longer = (unsigned char *)tamga_malloc(proof.signature_len + 1u);
    TT_ASSERT_NOT_NULL(longer);
    memcpy(longer, proof.signature, proof.signature_len);
    longer[proof.signature_len] = 0u;
    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki),
                                            TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            longer, proof.signature_len + 1u),
                     TAMGA_ERR_SIGNATURE_INVALID);
    tamga_free(longer);

    /* One message byte short, and one signature bit flipped. */
    TT_ASSERT_EQ_INT(
        tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki), TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
                               (const unsigned char *)proof.message, proof.message_len - 1u,
                               proof.signature, proof.signature_len),
        TAMGA_ERR_SIGNATURE_INVALID);
    proof.signature[100] ^= 0x01u;
    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki),
                                            TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            proof.signature, proof.signature_len),
                     TAMGA_ERR_SIGNATURE_INVALID);
    proof.signature[100] ^= 0x01u;

    /* Another key, an invalid SPKI, and missing inputs. */
    TT_ASSERT(load_hardening_key("other_public_key_b64"));
    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki),
                                            TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            proof.signature, proof.signature_len),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki) - 1u,
                                            TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            proof.signature, proof.signature_len),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(NULL, sizeof(g_spki),
                                            TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            proof.signature, proof.signature_len),
                     TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(
        tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki), TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF, NULL,
                               proof.message_len, proof.signature, proof.signature_len),
        TAMGA_ERR_SIGNATURE_INVALID);
    TT_ASSERT_EQ_INT(tamga_ml_dsa_87_verify(g_spki, sizeof(g_spki),
                                            TAMGA_SIGNING_CONTEXT_OFFLINE_PROOF,
                                            (const unsigned char *)proof.message, proof.message_len,
                                            NULL, proof.signature_len),
                     TAMGA_ERR_SIGNATURE_INVALID);
    tamga_free(proof.signature);
}

int main(void) {
    TT_RUN(the_sizes_are_the_fips_204_ones);
    TT_RUN(the_context_strings_are_exact_and_unterminated);
    TT_RUN(an_spki_is_its_prefix_and_its_length_and_nothing_else);
    TT_RUN(decoding_a_key_reports_base64_and_length_separately);
    TT_RUN(a_public_key_must_carry_its_padding);
    TT_RUN(the_key_id_is_sha384_over_the_spki_der_truncated_to_eight_bytes);
    TT_RUN(the_key_id_is_never_over_the_base64_text_or_the_raw_key);
    TT_RUN(a_genuine_signature_verifies_only_under_its_own_context);
    TT_RUN(a_signature_of_any_other_length_or_over_other_bytes_is_refused);
    return TT_SUMMARY();
}
