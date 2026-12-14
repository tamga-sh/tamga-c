/*
 * The shared bundle vectors through the activator: every `ok` bundle installs,
 * and every other one is refused with the bare, opaque OFFLINE_BUNDLE_INVALID
 * (A24), whatever was wrong with it.
 */
#include "offline_seed.h"

#define VECTORS "offline/offline-bundle-v1.json"

static TamgaSigningKeySet *key_set_from(const TamgaJson *keys) {
    TamgaSigningKeySet *set = NULL;
    size_t i;

    OT_CHECK(tamga_signing_key_set_new(&set) == TAMGA_OK);
    for (i = 0u; i < tamga_json_array_len(keys); i++) {
        OT_CHECK(tamga_signing_key_set_add_public_key(
                     set, tamga_json_as_string(tamga_json_array_at(keys, i), NULL)) == TAMGA_OK);
    }
    return set;
}

typedef struct Clock {
    int64_t now;
} Clock;

static int64_t clock_now(void *user) {
    return ((Clock *)user)->now;
}

static void seed_for_ok_case(OtMem *mem, const OtIdentity *id, const TamgaJson *payload) {
    const TamgaJson *attrs =
        tamga_json_object_get(tamga_json_object_get(payload, "data"), "attributes");
    const TamgaJson *meta = tamga_json_object_get(payload, "meta");
    bool renew = strcmp(ot_str(attrs, "kind"), "renew") == 0;
    OtPendingSeed pending;
    int64_t iat = 0;

    OT_CHECK(tamga_json_as_int(tamga_json_object_get(meta, "iat"), &iat));
    if (renew) {
        OtInstalledSeed installed;

        installed.jti = "01936f3e-0000-7000-8000-00000000f0ee";
        installed.iat = iat - 1000;
        installed.license_id = ot_str(attrs, "license_id");
        installed.machine_id = ot_str(attrs, "machine_id");
        OT_CHECK(ot_seed_installed(mem, id, &installed));
    }
    memset(&pending, 0, sizeof(pending));
    pending.kind = renew ? TAMGA_OFFLINE_RENEW : TAMGA_OFFLINE_ACTIVATE;
    pending.nonce = ot_str(attrs, "request_nonce");
    pending.digest = ot_str(attrs, "request_digest");
    pending.created = iat - 10;
    if (renew) {
        pending.license_id = ot_str(attrs, "license_id");
        pending.machine_id = ot_str(attrs, "machine_id");
    }
    OT_CHECK(ot_seed_pending(mem, id, &pending));
}

TT_TEST(every_vector_gets_its_verdict_through_the_activator) {
    TamgaJson *doc = ot_load_json(VECTORS);
    const TamgaJson *cases;
    size_t i;
    size_t ok = 0u;
    size_t refused = 0u;

    TT_ASSERT_NOT_NULL(doc);
    if (doc == NULL) {
        return;
    }
    cases = tamga_json_object_get(doc, "cases");
    for (i = 0u; i < tamga_json_array_len(cases); i++) {
        const TamgaJson *c = tamga_json_array_at(cases, i);
        const char *name = ot_str(c, "name");
        const char *bundle = ot_str(c, "bundle");
        bool expect_ok = strcmp(ot_str(c, "expect"), "ok") == 0;
        TamgaSigningKeySet *keys = key_set_from(tamga_json_object_get(c, "trusted_keys"));
        TamgaOfflineStateBackend backend;
        TamgaOfflineConfig cfg;
        TamgaOfflineActivator *act = NULL;
        TamgaOfflineVerified *verified = NULL;
        OtMem mem;
        Clock clock = {0};
        OtIdentity id;
        TamgaErrorCode code;

        memset(&mem, 0, sizeof(mem));
        ot_mem_backend(&mem, &backend);
        id.license_key = ot_str(doc, "licence_key");
        id.fingerprint = ot_str(doc, "fingerprint");
        tamga_offline_config_init(&cfg);
        cfg.license_key = id.license_key;
        cfg.fingerprint = id.fingerprint;
        cfg.trusted_keys = keys;
        cfg.state_backend = &backend;
        cfg.clock = clock_now;
        cfg.clock_user_data = &clock;
        if (expect_ok) {
            const TamgaJson *payload = tamga_json_object_get(c, "payload");
            const TamgaJson *attrs =
                tamga_json_object_get(tamga_json_object_get(payload, "data"), "attributes");

            id.account_id = ot_str(attrs, "account_id");
            id.product_id = ot_str(attrs, "product_id");
            OT_CHECK(tamga_json_as_int(
                tamga_json_object_get(tamga_json_object_get(payload, "meta"), "iat"), &clock.now));
            clock.now += 100;
            cfg.account_id = id.account_id;
            cfg.product_id = id.product_id;
            seed_for_ok_case(&mem, &id, payload);
        } else {
            /* Refused before any identity or request check, so any identity will do. */
            cfg.account_id = "01936f3e-0000-7000-8000-00000000a001";
            cfg.product_id = "01936f3e-0000-7000-8000-00000000d001";
            clock.now = 1764460900;
        }
        code = tamga_offline_activator_new(&cfg, &act);
        if (!expect_ok && strcmp(name, "empty_trusted_set") == 0) {
            /* A10: an activator with nothing it could trust is not built at all. */
            TT_ASSERT_EQ_INT(code, TAMGA_ERR_OFFLINE_CONFIG_INVALID);
            refused++;
        } else {
            TT_ASSERT_EQ_INT(code, TAMGA_OK);
            if (code == TAMGA_OK) {
                code =
                    tamga_offline_activator_import_bundle(act, bundle, strlen(bundle), &verified);
                if (expect_ok) {
                    if (code != TAMGA_OK) {
                        (void)fprintf(stderr, "case %s was refused: %s\n", name,
                                      tamga_last_error_message());
                    }
                    TT_ASSERT_EQ_INT(code, TAMGA_OK);
                    TT_ASSERT_NOT_NULL(verified);
                    ok++;
                } else {
                    if (code != TAMGA_ERR_OFFLINE_BUNDLE_INVALID) {
                        (void)fprintf(stderr, "case %s got code %d\n", name, (int)code);
                    }
                    TT_ASSERT_EQ_INT(code, TAMGA_ERR_OFFLINE_BUNDLE_INVALID);
                    TT_ASSERT_NULL(verified);
                    refused++;
                }
            }
        }
        tamga_offline_verified_free(verified);
        tamga_offline_activator_free(act);
        tamga_signing_key_set_free(keys);
        ot_mem_free(&mem);
    }
    TT_ASSERT_EQ_SIZE(ok, 5u);
    TT_ASSERT_EQ_SIZE(refused, 22u);
    tamga_json_free(doc);
}

int main(void) {
    TT_RUN(every_vector_gets_its_verdict_through_the_activator);
    return TT_SUMMARY();
}
