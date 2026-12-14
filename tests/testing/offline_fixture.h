/*
 * A signing key, a key set, a memory state backend, a movable clock and an
 * activator, plus a mint for the bundles the activator imports. Shared by the
 * offline activator tests.
 */
#ifndef TAMGA_TESTING_OFFLINE_FIXTURE_H
#define TAMGA_TESTING_OFFLINE_FIXTURE_H

#include <stdbool.h>
#include <string.h>

#include "offline/offline_fs_util.h"
#include "offline/offline_mem_backend.h"
#include "offline/offline_test_util.h"
#include "offline/state.h"
#include "tamga.h"
#include "tamga_mem.h"
#include "tamga_test.h"
#include "tamga_testing.h"
#include "testing_helpers.h"

#define FX_T0 ((int64_t)1800000000)
#define FX_DAY ((int64_t)86400)
/* How long the files of a minted bundle live unless the test says otherwise. */
#define FX_TTL (30 * FX_DAY)

typedef struct Fx {
    TamgaTestingKey *key;
    TamgaSigningKeySet *keys;
    OtMem mem;
    TamgaOfflineStateBackend backend;
    int64_t now;
    unsigned clock_reads;
    const char *license_key;
    const char *fingerprint;
    const char *license_id;
    /* The machine the minted files and bundles are for; NULL is the default one. */
    const char *machine_id;
    /* Mint licences with no expiry date, for a test whose clock is past any calendar date. */
    bool licence_never_expires;
    TamgaOfflineActivator *act;
} Fx;

TT_MAYBE_UNUSED static int64_t fx_clock(void *user) {
    Fx *f = (Fx *)user;

    f->clock_reads++;
    return f->now;
}

/* Rebuilds the activator over the same state, optionally with other settings. */
TT_MAYBE_UNUSED static TamgaErrorCode fx_reopen(Fx *f, const TamgaSigningKeySet *keys,
                                                const char *fingerprint, const char *license_key) {
    TamgaOfflineConfig cfg;
    TamgaErrorCode code;

    tamga_offline_activator_free(f->act);
    f->act = NULL;
    tamga_offline_config_init(&cfg);
    cfg.account_id = TAMGA_TESTING_DEFAULT_ACCOUNT_ID;
    cfg.product_id = TAMGA_TESTING_DEFAULT_PRODUCT_ID;
    cfg.license_key = (license_key != NULL) ? license_key : f->license_key;
    cfg.fingerprint = (fingerprint != NULL) ? fingerprint : f->fingerprint;
    cfg.trusted_keys = (keys != NULL) ? keys : f->keys;
    cfg.license_id = f->license_id;
    cfg.state_backend = &f->backend;
    cfg.clock = fx_clock;
    cfg.clock_user_data = f;
    cfg.page_base_url = "https://app.example.test/offline";
    code = tamga_offline_activator_new(&cfg, &f->act);
    return code;
}

TT_MAYBE_UNUSED static bool fx_open(Fx *f) {
    memset(f, 0, sizeof(*f));
    f->now = FX_T0;
    f->license_key = TAMGA_TESTING_DEFAULT_LICENSE_KEY;
    f->fingerprint = TAMGA_TESTING_DEFAULT_FINGERPRINT;
    f->key = th_seeded_key(0x31u);
    f->keys = (f->key != NULL) ? th_key_set(f->key) : NULL;
    ot_mem_backend(&f->mem, &f->backend);
    return f->keys != NULL && fx_reopen(f, NULL, NULL, NULL) == TAMGA_OK;
}

TT_MAYBE_UNUSED static void fx_close(Fx *f) {
    tamga_offline_activator_free(f->act);
    tamga_signing_key_set_free(f->keys);
    tamga_testing_key_free(f->key);
    ot_mem_free(&f->mem);
}

/*
 * A `.tamga` for `request`: encrypted licence and machine files issued at `iat`,
 * living until `exp` (0: no exp), carried by a bundle of the given kind and id.
 * `key` signs everything (NULL: the fixture's key).
 */
TT_MAYBE_UNUSED static char *fx_mint(const Fx *f, const TamgaTestingKey *key,
                                     const TamgaOfflineRequest *request, const char *kind,
                                     int64_t iat, int64_t exp, const char *jti,
                                     const char *overrides) {
    TamgaTestingLicenseSpec ls;
    TamgaTestingMachineSpec ms;
    TamgaTestingBundleSpec bs;
    const TamgaTestingKey *signer = (key != NULL) ? key : f->key;
    char *lp = NULL;
    char *mp = NULL;
    char *lf = NULL;
    char *mf = NULL;
    char *bp = NULL;
    char *bundle = NULL;

    tamga_testing_license_spec_init(&ls);
    ls.issued_at = iat;
    if (f->licence_never_expires) {
        ls.expiry = NULL;
    }
    ls.file_ttl_seconds = (exp > iat) ? exp - iat : 0;
    tamga_testing_machine_spec_init(&ms);
    ms.issued_at = iat;
    ms.file_ttl_seconds = ls.file_ttl_seconds;
    ms.fingerprint = f->fingerprint;
    if (f->machine_id != NULL) {
        ms.machine_id = f->machine_id;
    }
    tamga_testing_bundle_spec_init(&bs);
    bs.kind = kind;
    bs.jti = jti;
    bs.issued_at = iat;
    bs.expires_at = exp;
    bs.fingerprint = f->fingerprint;
    if (f->machine_id != NULL) {
        bs.machine_id = f->machine_id;
    }
    bs.request_nonce = tamga_offline_request_nonce(request);
    bs.request_digest = tamga_offline_request_digest(request);
    bs.overrides_json = overrides;
    if (tamga_testing_license_payload(signer, &ls, &lp) == TAMGA_OK &&
        tamga_testing_machine_payload(signer, &ms, &mp) == TAMGA_OK &&
        tamga_testing_license_file_encrypted(signer, lp, f->license_key, &lf) == TAMGA_OK &&
        tamga_testing_machine_file_encrypted(signer, mp, f->license_key, f->fingerprint, &mf) ==
            TAMGA_OK) {
        bs.license_file = lf;
        bs.machine_file = mf;
        if (tamga_testing_bundle_payload(signer, &bs, &bp) == TAMGA_OK) {
            (void)tamga_testing_offline_bundle(signer, bp, &bundle);
        }
    }
    tamga_string_free(lp);
    tamga_string_free(mp);
    tamga_string_free(lf);
    tamga_string_free(mf);
    tamga_string_free(bp);
    return bundle;
}

/* Imports `bundle` and returns the code; the verified handle is dropped. */
TT_MAYBE_UNUSED static TamgaErrorCode fx_import(Fx *f, const char *bundle) {
    TamgaOfflineVerified *v = NULL;
    TamgaErrorCode code = tamga_offline_activator_import_bundle(f->act, bundle, strlen(bundle), &v);

    OT_CHECK((code == TAMGA_OK) == (v != NULL));
    tamga_offline_verified_free(v);
    return code;
}

TT_MAYBE_UNUSED static TamgaErrorCode fx_verify(Fx *f) {
    TamgaOfflineVerified *v = NULL;
    TamgaErrorCode code = tamga_offline_activator_verify_installed(f->act, &v);

    OT_CHECK((code == TAMGA_OK) == (v != NULL));
    tamga_offline_verified_free(v);
    return code;
}

/* Activates once: a request, a bundle for it, the import. Leaves a bundle with
 * id `jti` installed. */
TT_MAYBE_UNUSED static bool fx_install(Fx *f, int64_t iat, const char *jti) {
    TamgaOfflineRequest *req = NULL;
    char *bundle;
    bool ok = false;

    if (tamga_offline_activator_create_request(f->act, TAMGA_OFFLINE_ACTIVATE, NULL, &req) !=
        TAMGA_OK) {
        return false;
    }
    bundle = fx_mint(f, NULL, req, "activate", iat, iat + FX_TTL, jti, NULL);
    ok = bundle != NULL && fx_import(f, bundle) == TAMGA_OK;
    tamga_string_free(bundle);
    tamga_offline_request_free(req);
    return ok;
}

/* Replaces the stored record by what `edit` makes of the decoded one. */
typedef void (*FxEdit)(TamgaOfflineState *state, void *arg);

TT_MAYBE_UNUSED static bool fx_edit_state(Fx *f, FxEdit edit, void *arg) {
    TamgaOfflineSealer sealer;
    TamgaOfflineState state;
    unsigned char *sealed = NULL;
    size_t sealed_len = 0u;
    bool ok;

    if (tamga_offline_sealer_init(&sealer, f->license_key, TAMGA_TESTING_DEFAULT_ACCOUNT_ID,
                                  TAMGA_TESTING_DEFAULT_PRODUCT_ID, f->fingerprint) != TAMGA_OK) {
        return false;
    }
    tamga_offline_state_init(&state);
    if (f->mem.has && tamga_offline_unseal(&sealer, f->mem.bytes, f->mem.len, &state) != TAMGA_OK) {
        tamga_offline_sealer_wipe(&sealer);
        return false;
    }
    edit(&state, arg);
    ok = tamga_offline_seal(&sealer, &state, &sealed, &sealed_len) == TAMGA_OK;
    if (ok) {
        free(f->mem.bytes);
        f->mem.bytes = (unsigned char *)malloc(sealed_len);
        ok = f->mem.bytes != NULL;
        if (ok) {
            memcpy(f->mem.bytes, sealed, sealed_len);
            f->mem.len = sealed_len;
            f->mem.has = true;
        }
    }
    tamga_secure_free(sealed, sealed_len);
    tamga_offline_state_clear(&state);
    tamga_offline_sealer_wipe(&sealer);
    return ok;
}

#endif /* TAMGA_TESTING_OFFLINE_FIXTURE_H */
