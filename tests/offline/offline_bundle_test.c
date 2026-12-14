/*
 * The offline bundle reader against the shared bundle vectors: every case must
 * get its verdict, every failure the same fixed message, and an installed
 * bundle must be read with keys that an import would refuse.
 */
#include "offline_test_util.h"

#include "crypto/sha256.h"
#include "offline/bundle.h"
#include "tamga_mem.h"
#include "util/hex.h"

#define VECTORS "offline/offline-bundle-v1.json"
/* sha256 of the committed vector file; PROVENANCE.md records the same. */
#define VECTORS_SHA256 "081d93ee528b37dbcfef91edf20422d23e9e36b64b640211acc18a6fa2643f6e"

static TamgaSigningKeySet *key_set_from(const TamgaJson *keys) {
    TamgaSigningKeySet *set = NULL;
    size_t i;

    if (tamga_signing_key_set_new(&set) != TAMGA_OK) {
        return NULL;
    }
    for (i = 0u; i < tamga_json_array_len(keys); i++) {
        const char *b64 = tamga_json_as_string(tamga_json_array_at(keys, i), NULL);

        if (b64 == NULL || tamga_signing_key_set_add_public_key(set, b64) != TAMGA_OK) {
            tamga_signing_key_set_free(set);
            return NULL;
        }
    }
    return set;
}

static void check_payload(const TamgaOfflineBundle *b, const TamgaJson *payload) {
    const TamgaJson *data = tamga_json_object_get(payload, "data");
    const TamgaJson *attrs = tamga_json_object_get(data, "attributes");
    const TamgaJson *meta = tamga_json_object_get(payload, "meta");
    int64_t number = 0;
    const char *kind = ot_str(attrs, "kind");

    TT_ASSERT_EQ_INT(b->kind,
                     strcmp(kind, "renew") == 0 ? TAMGA_OFFLINE_RENEW : TAMGA_OFFLINE_ACTIVATE);
    TT_ASSERT_EQ_STR(b->jti, ot_str(meta, "jti"));
    TT_ASSERT_EQ_STR(b->kid, ot_str(meta, "kid"));
    TT_ASSERT(tamga_json_as_int(tamga_json_object_get(meta, "iat"), &number));
    TT_ASSERT_EQ_INT(b->iat, number);
    if (tamga_json_object_get(meta, "exp") != NULL) {
        TT_ASSERT(b->has_exp);
        TT_ASSERT(tamga_json_as_int(tamga_json_object_get(meta, "exp"), &number));
        TT_ASSERT_EQ_INT(b->exp, number);
    } else {
        TT_ASSERT_FALSE(b->has_exp);
    }
    TT_ASSERT_EQ_STR(b->account_id, ot_str(attrs, "account_id"));
    TT_ASSERT_EQ_STR(b->product_id, ot_str(attrs, "product_id"));
    TT_ASSERT_EQ_STR(b->license_id, ot_str(attrs, "license_id"));
    TT_ASSERT_EQ_STR(b->machine_id, ot_str(attrs, "machine_id"));
    TT_ASSERT_EQ_STR(b->fingerprint, ot_str(attrs, "fingerprint"));
    TT_ASSERT_EQ_STR(b->request_nonce, ot_str(attrs, "request_nonce"));
    TT_ASSERT_EQ_STR(b->request_digest, ot_str(attrs, "request_digest"));
    TT_ASSERT_EQ_STR(b->license_file, ot_str(attrs, "license_file"));
    TT_ASSERT_EQ_STR(b->machine_file, ot_str(attrs, "machine_file"));
}

TT_TEST(the_vector_file_is_the_committed_one) {
    size_t len = 0u;
    char *text = ot_read_fixture(VECTORS, &len);
    unsigned char digest[TAMGA_SHA256_DIGEST_LEN];
    char hex[(2u * TAMGA_SHA256_DIGEST_LEN) + 1u];

    TT_ASSERT_NOT_NULL(text);
    if (text == NULL) {
        return;
    }
    tamga_sha256(text, len, digest);
    tamga_hex_encode(digest, sizeof(digest), hex);
    TT_ASSERT_EQ_STR(hex, VECTORS_SHA256);
    free(text);
}

static void run_vectors(TamgaOfflineKeyUse use) {
    TamgaJson *doc = ot_load_json(VECTORS);
    const TamgaJson *cases;
    size_t i;
    size_t ok = 0u;
    size_t refused = 0u;
    char first_message[256] = "";

    TT_ASSERT_NOT_NULL(doc);
    if (doc == NULL) {
        return;
    }
    cases = tamga_json_object_get(doc, "cases");
    TT_ASSERT_EQ_SIZE(tamga_json_array_len(cases), 27u);
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const char *name = ot_str(c, "name");
        const char *bundle_text = ot_str(c, "bundle");
        const char *expect = ot_str(c, "expect");
        TamgaSigningKeySet *keys = key_set_from(tamga_json_object_get(c, "trusted_keys"));
        TamgaOfflineBundle *bundle = NULL;
        TamgaErrorCode code;

        TT_ASSERT_NOT_NULL(keys);
        if (keys == NULL || bundle_text == NULL) {
            continue;
        }
        code = tamga_offline_bundle_open(bundle_text, strlen(bundle_text), keys, use, &bundle);
        if (strcmp(expect, "ok") == 0) {
            if (code != TAMGA_OK) {
                (void)fprintf(stderr, "case %s was refused: %s\n", name,
                              tamga_last_error_message());
            }
            TT_ASSERT_EQ_INT(code, TAMGA_OK);
            if (code == TAMGA_OK) {
                check_payload(bundle, tamga_json_object_get(c, "payload"));
                ok++;
            }
        } else {
            if (code != TAMGA_ERR_OFFLINE_BUNDLE_INVALID) {
                (void)fprintf(stderr, "case %s got code %d\n", name, (int)code);
            }
            TT_ASSERT_EQ_INT(code, TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
            TT_ASSERT_NULL(bundle);
            /* A9: one fixed message, whatever was wrong. */
            if (first_message[0] == '\0') {
                (void)snprintf(first_message, sizeof(first_message), "%s",
                               tamga_last_error_message());
            }
            TT_ASSERT_EQ_STR(tamga_last_error_message(), first_message);
            TT_ASSERT_EQ_STR(first_message, TAMGA_OFFLINE_BUNDLE_INVALID_MESSAGE);
            refused++;
        }
        tamga_offline_bundle_free(bundle);
        tamga_signing_key_set_free(keys);
    }
    TT_ASSERT_EQ_SIZE(ok, 5u);
    TT_ASSERT_EQ_SIZE(refused, 22u);
    tamga_json_free(doc);
}

TT_TEST(every_vector_gets_its_verdict_when_importing) {
    run_vectors(TAMGA_OFFLINE_KEYS_IMPORT);
}

TT_TEST(every_vector_gets_its_verdict_when_reading_an_installed_bundle) {
    run_vectors(TAMGA_OFFLINE_KEYS_INSTALLED);
}

TT_TEST(an_empty_argument_set_is_refused_not_crashed_on) {
    TamgaSigningKeySet *keys = NULL;
    TamgaOfflineBundle *bundle = NULL;

    TT_ASSERT_EQ_INT(tamga_signing_key_set_new(&keys), TAMGA_OK);
    TT_ASSERT_EQ_INT(tamga_offline_bundle_open(NULL, 0u, keys, TAMGA_OFFLINE_KEYS_IMPORT, &bundle),
                     TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(tamga_offline_bundle_open("", 0u, keys, TAMGA_OFFLINE_KEYS_IMPORT, &bundle),
                     TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(tamga_offline_bundle_open("x", 1u, NULL, TAMGA_OFFLINE_KEYS_IMPORT, &bundle),
                     TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
    TT_ASSERT_EQ_INT(tamga_offline_bundle_open("x", 1u, keys, TAMGA_OFFLINE_KEYS_IMPORT, NULL),
                     TAMGA_ERR_NULL_ARGUMENT);
    TT_ASSERT_NULL(bundle);
    tamga_offline_bundle_free(NULL);
    tamga_signing_key_set_free(keys);
}

int main(void) {
    TT_RUN(the_vector_file_is_the_committed_one);
    TT_RUN(every_vector_gets_its_verdict_when_importing);
    TT_RUN(every_vector_gets_its_verdict_when_reading_an_installed_bundle);
    TT_RUN(an_empty_argument_set_is_refused_not_crashed_on);
    return TT_SUMMARY();
}
