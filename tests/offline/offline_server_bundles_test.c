/*
 * Bundles minted by the server's own encoders (tests/fixtures/offline/
 * server-bundles): every one must get the verdict manifest.json names when an
 * activator imports it, at the clock the manifest names, on the device the
 * manifest names.
 */
#include "offline_seed.h"

#define MANIFEST "offline/server-bundles/manifest.json"

typedef struct Clock {
    int64_t now;
} Clock;

static int64_t clock_now(void *user) {
    return ((Clock *)user)->now;
}

typedef struct Expect {
    const char *word;
    TamgaErrorCode code;
} Expect;

static const Expect NAMED[] = {
    {"OFFLINE_BUNDLE_OUTDATED", TAMGA_ERR_OFFLINE_BUNDLE_OUTDATED},
};

static const char *text_of(const TamgaJson *object, const char *key) {
    const char *value = ot_str(object, key);

    OT_CHECK(value != NULL);
    return value != NULL ? value : "";
}

static char *fixture_text(const char *name) {
    char relative[256];

    (void)snprintf(relative, sizeof(relative), "offline/server-bundles/%s", name);
    return ot_read_fixture(relative, NULL);
}

static bool seed_for(OtMem *mem, const OtIdentity *id, const TamgaJson *c, const TamgaJson *top) {
    OtPendingSeed seed;
    bool is_renew = strcmp(text_of(c, "kind"), "renew") == 0;
    int64_t iat = 0;

    OT_CHECK(tamga_json_as_int(tamga_json_object_get(c, "iat"), &iat));
    memset(&seed, 0, sizeof(seed));
    seed.kind = is_renew ? TAMGA_OFFLINE_RENEW : TAMGA_OFFLINE_ACTIVATE;
    seed.nonce = text_of(c, "request_nonce");
    seed.digest = text_of(c, "request_digest");
    seed.created = iat - 5;
    if (is_renew) {
        seed.license_id = text_of(top, "license_id");
        seed.machine_id = text_of(top, "machine_id");
    }
    return ot_seed_pending(mem, id, &seed);
}

static TamgaErrorCode import_case(const TamgaJson *top, const TamgaJson *cases, const char *name,
                                  const char *after_name, OtMem *mem, Clock *clock,
                                  TamgaOfflineActivator **act) {
    const TamgaJson *c = tamga_json_object_get(cases, name);
    TamgaSigningKeySet *keys = NULL;
    TamgaOfflineStateBackend backend;
    TamgaOfflineConfig cfg;
    TamgaOfflineVerified *verified = NULL;
    OtIdentity id;
    char *bundle;
    TamgaErrorCode code;
    int64_t valid_at = 0;

    OT_CHECK(c != NULL);
    OT_CHECK(tamga_signing_key_set_new(&keys) == TAMGA_OK);
    OT_CHECK(tamga_signing_key_set_add_public_key(keys, text_of(top, "public_key_b64")) ==
             TAMGA_OK);
    id.license_key = text_of(top, "license_key");
    id.account_id = text_of(top, "account_id");
    id.product_id = text_of(top, "product_id");
    id.fingerprint = text_of(c, "device_fingerprint");
    ot_mem_backend(mem, &backend);
    if (after_name != NULL) {
        /* The earlier bundle goes in first, as it would have on the device. */
        const TamgaJson *earlier = tamga_json_object_get(cases, after_name);

        OT_CHECK(tamga_json_as_int(tamga_json_object_get(earlier, "valid_at"), &clock->now));
        id.fingerprint = text_of(earlier, "device_fingerprint");
        OT_CHECK(seed_for(mem, &id, earlier, top));
        tamga_offline_config_init(&cfg);
        cfg.account_id = id.account_id;
        cfg.product_id = id.product_id;
        cfg.license_key = id.license_key;
        cfg.fingerprint = id.fingerprint;
        cfg.trusted_keys = keys;
        cfg.state_backend = &backend;
        cfg.clock = clock_now;
        cfg.clock_user_data = clock;
        OT_CHECK(tamga_offline_activator_new(&cfg, act) == TAMGA_OK);
        bundle = fixture_text(text_of(earlier, "bundle_file"));
        OT_CHECK(bundle != NULL);
        OT_CHECK(tamga_offline_activator_import_bundle(*act, bundle, strlen(bundle), &verified) ==
                 TAMGA_OK);
        tamga_offline_verified_free(verified);
        verified = NULL;
        free(bundle);
        tamga_offline_activator_free(*act);
        *act = NULL;
        id.fingerprint = text_of(c, "device_fingerprint");
    }
    OT_CHECK(seed_for(mem, &id, c, top));
    OT_CHECK(tamga_json_as_int(tamga_json_object_get(c, "valid_at"), &valid_at));
    clock->now = valid_at;
    tamga_offline_config_init(&cfg);
    cfg.account_id = id.account_id;
    cfg.product_id = id.product_id;
    cfg.license_key = id.license_key;
    cfg.fingerprint = id.fingerprint;
    cfg.trusted_keys = keys;
    cfg.state_backend = &backend;
    cfg.clock = clock_now;
    cfg.clock_user_data = clock;
    OT_CHECK(tamga_offline_activator_new(&cfg, act) == TAMGA_OK);
    bundle = fixture_text(text_of(c, "bundle_file"));
    OT_CHECK(bundle != NULL);
    code = tamga_offline_activator_import_bundle(*act, bundle, strlen(bundle), &verified);
    OT_CHECK((code == TAMGA_OK) == (verified != NULL));
    tamga_offline_verified_free(verified);
    free(bundle);
    tamga_signing_key_set_free(keys);
    return code;
}

TT_TEST(every_server_minted_bundle_gets_the_verdict_the_manifest_names) {
    TamgaJson *top = ot_load_json(MANIFEST);
    const TamgaJson *cases;
    size_t seen = 0u;
    size_t i;

    TT_ASSERT_NOT_NULL(top);
    if (top == NULL) {
        return;
    }
    cases = tamga_json_object_get(top, "cases");
    for (i = 0u; i < tamga_json_object_len(cases); i++) {
        const char *name = tamga_json_object_key_at(cases, i);
        const TamgaJson *c = tamga_json_object_get(cases, name);
        const char *expect = text_of(c, "expect");
        const char *after = ot_str(c, "after");
        OtMem mem;
        Clock clock = {0};
        TamgaOfflineActivator *act = NULL;
        TamgaErrorCode code;
        size_t k;

        memset(&mem, 0, sizeof(mem));
        code = import_case(top, cases, name, after, &mem, &clock, &act);
        if (strcmp(expect, "ok") == 0) {
            if (code != TAMGA_OK) {
                (void)fprintf(stderr, "case %s was refused: %s\n", name,
                              tamga_last_error_message());
            }
            TT_ASSERT_EQ_INT(code, TAMGA_OK);
        } else if (strcmp(expect, "refused") == 0) {
            TT_ASSERT(code != TAMGA_OK);
        } else {
            bool known = false;

            for (k = 0u; k < sizeof(NAMED) / sizeof(NAMED[0]); k++) {
                if (strcmp(expect, NAMED[k].word) == 0) {
                    TT_ASSERT_EQ_INT(code, NAMED[k].code);
                    known = true;
                }
            }
            TT_ASSERT(known);
        }
        tamga_offline_activator_free(act);
        ot_mem_free(&mem);
        seen++;
    }
    TT_ASSERT_EQ_SIZE(seen, 4u);
    tamga_json_free(top);
}

int main(void) {
    TT_RUN(every_server_minted_bundle_gets_the_verdict_the_manifest_names);
    return TT_SUMMARY();
}
